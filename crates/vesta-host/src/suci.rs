//! USIM GET IDENTITY, TS 31.102 §7.5 and TCA SAIP Annexes D/E.
use crate::der::{next, wrap, Result};
use crate::identity::crypto;
use openssl::{
    bn::BigNumContext,
    derive::Deriver,
    ec::{EcGroup, EcKey, EcPoint, PointConversionForm},
    hash::MessageDigest,
    nid::Nid,
    pkey::{Id, PKey, Private, Public},
    sha::Sha256,
    sign::Signer,
    symm::{encrypt, Cipher},
};
use vesta_card::Sw;
use vesta_profile::InstalledProfile;
use zeroize::Zeroizing;

struct Scheme<'a> {
    id: u8,
    key_id: u8,
    key: &'a [u8],
}

const NULL: Scheme<'static> = Scheme {
    id: 0,
    key_id: 0,
    key: &[],
};

fn select_scheme(mut data: &[u8]) -> Result<Scheme<'_>> {
    let list = next(&mut data, 0xa0)?.value;
    let (pairs, tail) = list.as_chunks::<2>();
    if !tail.is_empty() {
        return Err(Sw::CONDITIONS);
    }
    let &[scheme, index] = pairs
        .iter()
        .find(|[scheme, _]| *scheme <= 2)
        .ok_or(Sw::CONDITIONS)?;
    let mut keys = if data.first() == Some(&0xa1) {
        next(&mut data, 0xa1)?.value
    } else {
        &[]
    };
    if data.iter().any(|b| *b != 0xff) {
        return Err(Sw::CONDITIONS);
    }
    let mut selected = NULL;
    let mut position = 0;
    while !keys.is_empty() {
        position += 1;
        let &[id] = next(&mut keys, 0x80)?.value else {
            return Err(Sw::CONDITIONS);
        };
        let key = next(&mut keys, 0x81)?.value;
        if scheme != 0 && position == usize::from(index) {
            let valid_key = match scheme {
                1 => key.len() == 32,
                2 => key.len() == 65 && key[0] == 4,
                _ => false,
            };
            if id == 0 || !valid_key {
                return Err(Sw::CONDITIONS);
            }
            selected = Scheme {
                id: scheme,
                key_id: id,
                key,
            };
        }
    }
    Ok(selected)
}

// TS 31.102 EF.IMSI is a length-prefixed mobile identity. EF.AD supplies
// the MNC length even when the third digit of a two-digit MNC would be zero.
pub(crate) fn imsi_digits(ef: &[u8], mnc_length: u8) -> Result<Zeroizing<Vec<u8>>> {
    let (&length, body) = ef.split_first().ok_or(Sw::CONDITIONS)?;
    let body = body.get(..usize::from(length)).ok_or(Sw::CONDITIONS)?;
    let (&first, rest) = body.split_first().ok_or(Sw::CONDITIONS)?;
    if body.len() > 8 || !matches!(first & 15, 1 | 9) || !matches!(mnc_length, 2 | 3) {
        return Err(Sw::CONDITIONS);
    }
    let mut digits = Zeroizing::new(Vec::with_capacity(1 + rest.len() * 2));
    digits.push(first >> 4);
    digits.extend(rest.iter().flat_map(|byte| [byte & 15, byte >> 4]));
    if first & 8 == 0 && digits.pop() != Some(15) {
        return Err(Sw::CONDITIONS);
    }
    if digits.len() <= 3 + usize::from(mnc_length) || digits.iter().any(|&d| d > 9) {
        return Err(Sw::CONDITIONS);
    }
    Ok(digits)
}

fn imsi_parts(ef: &[u8], mnc_length: u8) -> Result<([u8; 3], Vec<u8>)> {
    let digits = imsi_digits(ef, mnc_length)?;
    let msin = &digits[3 + usize::from(mnc_length)..];
    let mnc3 = if mnc_length == 2 { 15 } else { digits[5] };
    let plmn = [
        digits[0] | digits[1] << 4,
        digits[2] | mnc3 << 4,
        digits[3] | digits[4] << 4,
    ];
    let packed = msin
        .chunks(2)
        .map(|d| d[0] | d.get(1).copied().unwrap_or(15) << 4)
        .collect();
    Ok((plmn, packed))
}

fn protect(scheme: &Scheme<'_>, msin: &[u8]) -> Result<Vec<u8>> {
    let (own, public, peer) = match scheme.id {
        0 => return Ok(msin.to_vec()),
        1 => {
            let private = crypto(PKey::generate_x25519())?;
            let public = crypto(private.raw_public_key())?;
            let peer = crypto(PKey::public_key_from_raw_bytes(scheme.key, Id::X25519))?;
            (private, public, peer)
        }
        2 => {
            let group = crypto(EcGroup::from_curve_name(Nid::X9_62_PRIME256V1))?;
            let mut ctx = crypto(BigNumContext::new())?;
            let point = crypto(EcPoint::from_bytes(&group, scheme.key, &mut ctx))?;
            let peer = crypto(EcKey::from_public_key(&group, &point))?;
            crypto(peer.check_key())?;
            let private = crypto(EcKey::generate(&group))?;
            let public = crypto(private.public_key().to_bytes(
                &group,
                PointConversionForm::COMPRESSED,
                &mut ctx,
            ))?;
            (
                crypto(PKey::from_ec_key(private))?,
                public,
                crypto(PKey::from_ec_key(peer))?,
            )
        }
        _ => return Err(Sw::CONDITIONS),
    };
    ecies(&own, public, &peer, msin)
}

// TS 33.501 Annex C.3.4. Both profiles use the transmitted ephemeral public
// key as SharedInfo1. P-256's cofactor is one.
fn ecies(
    own: &PKey<Private>,
    mut public: Vec<u8>,
    peer: &PKey<Public>,
    msin: &[u8],
) -> Result<Vec<u8>> {
    let mut deriver = crypto(Deriver::new(own))?;
    crypto(deriver.set_peer(peer))?;
    let secret = Zeroizing::new(crypto(deriver.derive_to_vec())?);
    let block = |counter: u32| {
        let mut hash = Sha256::new();
        hash.update(&secret);
        hash.update(&counter.to_be_bytes());
        hash.update(&public);
        Zeroizing::new(hash.finish())
    };
    let cipher_key_iv = block(1);
    let mac_key = crypto(PKey::hmac(&block(2)[..]))?;
    let ciphertext = crypto(encrypt(
        Cipher::aes_128_ctr(),
        &cipher_key_iv[..16],
        Some(&cipher_key_iv[16..]),
        msin,
    ))?;
    let mut signer = crypto(Signer::new(MessageDigest::sha256(), &mac_key))?;
    let mac = crypto(signer.sign_oneshot_to_vec(&ciphertext))?;
    public.extend(ciphertext);
    public.extend_from_slice(&mac[..8]);
    Ok(public)
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn semi_octets(bytes: &[u8]) -> impl Iterator<Item = u8> + '_ {
    bytes.iter().flat_map(|b| [b & 15, b >> 4])
}

fn hex_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 15])
        .map(|n| char::from(HEX[n as usize]))
        .collect()
}

fn valid_digits(bytes: &[u8]) -> bool {
    let mut digits = semi_octets(bytes);
    if digits.next().is_none_or(|digit| digit > 9) {
        return false;
    }
    let mut padding = false;
    digits.all(|digit| {
        padding |= digit == 15;
        digit == 15 || (!padding && digit <= 9)
    })
}

fn decimal_digits(bytes: &[u8]) -> String {
    semi_octets(bytes)
        .take_while(|&digit| digit != 15)
        .map(|digit| char::from(b'0' + digit))
        .collect()
}

fn ecies_nai_fields(id: u8, key_id: u8, output: &[u8]) -> Result<String> {
    let public_length = if id == 1 { 32 } else { 33 };
    let (public, encrypted) = output
        .split_at_checked(public_length)
        .ok_or(Sw::CONDITIONS)?;
    let (ciphertext, mac) =
        encrypted.split_at(encrypted.len().checked_sub(8).ok_or(Sw::CONDITIONS)?);
    Ok(format!(
        "hnkey{}.ecckey{}.cip{}.mac{}",
        key_id,
        hex_string(public),
        hex_string(ciphertext),
        hex_string(mac)
    ))
}

fn nid_label(bytes: &[u8]) -> Result<String> {
    let (mode, value) = bytes
        .get(..6)
        .and_then(|r| r.split_first())
        .ok_or(Sw::CONDITIONS)?;
    let mode = mode & 15;
    if mode > 2 {
        return Err(Sw::CONDITIONS);
    }
    let mut label = format!("nid{mode}");
    label.extend(semi_octets(value).map(|d| char::from(HEX[d as usize])));
    Ok(label)
}

fn split_nai(value: &[u8]) -> Option<(&str, &str)> {
    let nai = std::str::from_utf8(value).ok()?;
    let (user, realm) = nai.split_once('@')?;
    if realm.is_empty()
        || realm.contains('@')
        || nai.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    Some((user, realm))
}

/// EF.SUPI_NAI has one UTF-8 identity object followed by unused FF bytes.
/// The GLI and GCI type numbers in TS 23.003 differ from their NAS format codes.
fn nai_identity(
    mut ef: &[u8],
    config: &[u8],
    routing: &[u8],
    nid: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let field = crate::der::take(&mut ef).map_err(|_| Sw::CONDITIONS)?;
    let (user, realm) = split_nai(field.value).ok_or(Sw::CONDITIONS)?;
    if ef.iter().any(|b| *b != 0xff) {
        return Err(Sw::CONDITIONS);
    }
    let (format, mut address) = match field.tag {
        0x80 => {
            let scheme = select_scheme(config)?;
            let fields = if scheme.id == 0 {
                format!("userid{user}")
            } else {
                ecies_nai_fields(
                    scheme.id,
                    scheme.key_id,
                    &protect(&scheme, user.as_bytes())?,
                )?
            };
            (
                0x11,
                format!(
                    "type1.rid{}.schid{}.{fields}",
                    decimal_digits(routing),
                    scheme.id
                ),
            )
        }
        0x81 => (0x31, format!("type2.rid0.schid0.userid{user}")),
        0x82 => (0x21, format!("type3.rid0.schid0.userid{user}")),
        _ => return Err(Sw::CONDITIONS),
    };
    address.push('@');
    if let Some(nid) = nid {
        // TS 31.102 §7.5.1.1 inserts the label between the service ID and MNC.
        let (service, plmn) = realm.split_once('.').ok_or(Sw::CONDITIONS)?;
        if !plmn
            .get(..3)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("mnc"))
        {
            return Err(Sw::CONDITIONS);
        }
        address.push_str(service);
        address.push('.');
        address.push_str(&nid_label(nid)?);
        address.push('.');
        address.push_str(plmn);
    } else {
        address.push_str(realm);
    }
    let mut value = vec![format];
    value.extend(address.bytes());
    Ok(wrap(0xa1, &value))
}

// TS 23.003 §§2.2B and 28.7.12. MSIN and routing indicator in the
// USIM use low-nibble-first digits, while ECIES fields use bytewise hex.
fn nswo_nai(
    id: u8,
    key_id: u8,
    plmn: [u8; 3],
    routing: &[u8],
    output: &[u8],
    nid: Option<&[u8]>,
) -> Result<String> {
    if output.is_empty()
        || (id == 0) != (key_id == 0)
        || semi_octets(&plmn)
            .enumerate()
            .any(|(i, d)| d > 9 && !(i == 3 && d == 15))
    {
        return Err(Sw::DATA);
    }
    if !valid_digits(routing) {
        return Err(Sw::DATA);
    }
    let fields = match id {
        0 if valid_digits(output) => format!("userid{}", decimal_digits(output)),
        1 | 2 => ecies_nai_fields(id, key_id, output)?,
        12..=15 => format!("hnkey{key_id}.out{}", hex_string(output)),
        _ => return Err(Sw::DATA),
    };
    let mut nai = format!("type0.rid{}.schid{id}.{fields}", decimal_digits(routing));
    nai.push_str("@5gc-nswo");
    if let Some(nid) = nid {
        nai.push('.');
        nai.push_str(&nid_label(nid)?);
    }
    let mcc =
        u16::from(plmn[0] & 15) * 100 + u16::from(plmn[0] >> 4) * 10 + u16::from(plmn[1] & 15);
    let mnc = u16::from(plmn[2] & 15) * 10 + u16::from(plmn[2] >> 4);
    let mnc = if plmn[1] >> 4 == 15 {
        mnc
    } else {
        mnc * 10 + u16::from(plmn[1] >> 4)
    };
    nai.push_str(&format!(".mnc{mnc:03}.mcc{mcc:03}.3gppnetwork.org"));
    Ok(nai)
}

fn snpn_nid<'a>(image: &'a InstalledProfile, aid: &[u8], ust: &[u8]) -> Result<Option<&'a [u8]>> {
    if !ust.get(18).is_some_and(|b| b & 2 != 0) {
        return Ok(None);
    }
    let root = &image.adf(aid).ok_or(Sw::CONDITIONS)?.path;
    image
        .content(&[root.as_slice(), &[0x5f, 0xe0]].concat(), 0x4f02)
        .map(Some)
        .ok_or(Sw::CONDITIONS)
}

pub(super) fn applet_identity(
    image: &InstalledProfile,
    aid: &[u8],
    context: u8,
    result: Vec<u8>,
) -> Result<Vec<u8>> {
    let value = crate::der::single(&result, 0xa1)?;
    if value.len() < 2 {
        return Err(Sw::DATA);
    }
    if context == 1 {
        return Ok(result);
    }
    let ust = vesta_card::suci_service_table(image, aid, context)?;
    let nid = snpn_nid(image, aid, ust)?;
    if ust.get(16).is_some_and(|b| b & 2 != 0) {
        // TS 31.130 getSUCI supplies a complete TLV. For non-IMSI SUPIs
        // it already carries the NAI, including any required SNPN identity.
        let prefix = match value[0] {
            0x11 => "type1.",
            0x31 => "type2.",
            0x21 => "type3.",
            _ => return Err(Sw::DATA),
        };
        let (user, realm) = split_nai(&value[1..]).ok_or(Sw::DATA)?;
        if !user.starts_with(prefix) {
            return Err(Sw::DATA);
        }
        if let Some(nid) = nid {
            let label = nid_label(nid)?;
            if !realm
                .split('.')
                .nth(1)
                .is_some_and(|s| s.eq_ignore_ascii_case(&label))
            {
                return Err(Sw::DATA);
            }
        }
        return Ok(result);
    }
    let &[1, mcc, mixed, mnc, low, high, scheme, key_id, ref output @ ..] = value else {
        return Err(Sw::DATA);
    };
    let nai = nswo_nai(scheme, key_id, [mcc, mixed, mnc], &[low, high], output, nid)?;
    let mut value = vec![1];
    value.extend(nai.bytes());
    Ok(wrap(0xa1, &value))
}

pub(super) fn identity(image: &InstalledProfile, aid: &[u8], context: u8) -> Result<Vec<u8>> {
    let ust = vesta_card::suci_service_table(image, aid, context)?;
    let root = &image.adf(aid).ok_or(Sw::CONDITIONS)?.path;
    let get = |sub: u16, fid| {
        image
            .content(&[root.as_slice(), &sub.to_be_bytes()].concat(), fid)
            .ok_or(Sw::CONDITIONS)
    };
    let config = get(0x5fd0, 0x4f01)?;
    let routing = get(0x5fc0, 0x4f0a)?.get(..2).ok_or(Sw::CONDITIONS)?;
    if !valid_digits(routing) {
        return Err(Sw::CONDITIONS);
    }
    let nid = || snpn_nid(image, aid, ust);
    let nai_available = ust.get(16).is_some_and(|b| b & 2 != 0);
    if nai_available {
        // TS 23.003 §28.7.3 retains the provisioned realm for an NSI.
        // Only an IMSI needs conversion to an NAI for NSWO.
        return nai_identity(get(0x5fc0, 0x4f09)?, config, routing, nid()?);
    }
    let scheme = select_scheme(config)?;
    let imsi = image.content(root, 0x6f07).ok_or(Sw::CONDITIONS)?;
    let ad = image.content(root, 0x6fad).ok_or(Sw::CONDITIONS)?;
    let (plmn, msin) = imsi_parts(imsi, ad.get(3).ok_or(Sw::CONDITIONS)? & 15)?;
    let mut value = vec![1];
    let output = protect(&scheme, &Zeroizing::new(msin))?;
    if context == 2 {
        value.extend(nswo_nai(scheme.id, scheme.key_id, plmn, routing, &output, nid()?)?.bytes());
    } else {
        value.extend(plmn);
        value.extend(routing);
        value.extend([scheme.id, scheme.key_id]);
        value.extend(output);
    }
    Ok(wrap(0xa1, &value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::bn::BigNum;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn ts_33501_annex_c_profile_a() {
        let private = PKey::private_key_from_raw_bytes(
            &hex("c80949f13ebe61af4ebdbd293ea4f942696b9e815d7e8f0096bbf6ed7de62256"),
            Id::X25519,
        )
        .unwrap();
        let peer = PKey::public_key_from_raw_bytes(
            &hex("5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650"),
            Id::X25519,
        )
        .unwrap();
        let result = ecies(
            &private,
            private.raw_public_key().unwrap(),
            &peer,
            &hex("00012080f6"),
        )
        .unwrap();
        assert_eq!(result,hex("b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457dcb02352410cddd9e730ef3fa87"));
    }

    #[test]
    fn ts_33501_annex_c_profile_b() {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let mut ctx = BigNumContext::new().unwrap();
        let point = |bytes: &[u8], ctx: &mut BigNumContext| {
            EcPoint::from_bytes(&group, bytes, ctx).unwrap()
        };
        let home = point(
            &hex("0272DA71976234CE833A6907425867B82E074D44EF907DFB4B3E21C1C2256EBCD1"),
            &mut ctx,
        );
        let peer = PKey::from_ec_key(EcKey::from_public_key(&group, &home).unwrap()).unwrap();
        let ephemeral = hex("039AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D1");
        let number = BigNum::from_slice(&hex(
            "99798858A1DC6A2C68637149A4B1DBFD1FDFF5ADDD62A2142F06699ED7602529",
        ))
        .unwrap();
        let private = PKey::from_ec_key(
            EcKey::from_private_components(&group, &number, &point(&ephemeral, &mut ctx)).unwrap(),
        )
        .unwrap();
        let result = ecies(&private, ephemeral.clone(), &peer, &hex("00012080f6")).unwrap();
        assert_eq!(
            result,
            [ephemeral, hex("46A33FC2716AC7DAE96AA30A4D")].concat()
        );
    }

    #[test]
    fn saip_priority_key_index_and_malformed_key() {
        let list = wrap(0xa0, &[3, 1, 1, 2, 2, 1, 0, 0]);
        let key = |id, value: &[u8]| [wrap(0x80, &[id]), wrap(0x81, value)].concat();
        let config = |second: &[u8]| {
            [
                list.clone(),
                wrap(0xa1, &[key(3, &[4; 65]), key(7, second)].concat()),
            ]
            .concat()
        };
        let data = config(&[1; 32]);
        let scheme = select_scheme(&data).unwrap();
        assert_eq!((scheme.id, scheme.key_id, scheme.key), (1, 7, &[1; 32][..]));
        assert!(select_scheme(&config(&[0; 31])).is_err());
        assert_eq!(select_scheme(&list).unwrap().id, 0);
        assert!(select_scheme(&wrap(0xa0, &[3, 1])).is_err());
        assert!(protect(
            &Scheme {
                id: 1,
                key_id: 1,
                key: &[0; 32]
            },
            &[1]
        )
        .is_err());
        assert_eq!(
            protect(&NULL, &hex("00012080f6")).unwrap(),
            hex("00012080f6")
        );
    }

    #[test]
    fn nsi_preserves_utf8_and_handles_separately_provisioned_snpn_identity() {
        let config = wrap(0xa0, &[0, 0]);
        let user = "雪".repeat(46);
        let realm = "5gc.mnc001.mcc011.3gppnetwork.org";
        let nid = [0xf0, 0x00, 0x00, 0xe7, 0x9d, 0x5d];
        let with_nid = "5gc.nid000007ed9d5.mnc001.mcc011.3gppnetwork.org";
        let expected = wrap(
            0xa1,
            &[
                &[0x11],
                format!("type1.rid678.schid0.userid{user}@{with_nid}").as_bytes(),
            ]
            .concat(),
        );
        for (domain, separate) in [(realm, Some(nid.as_slice())), (with_nid, None)] {
            let mut ef = wrap(0x80, format!("{user}@{domain}").as_bytes());
            ef.extend([0xff; 4]);
            assert_eq!(
                nai_identity(&ef, &config, &[0x76, 0xf8], separate),
                Ok(expected.clone())
            );
        }
        let duplicate = wrap(0x80, format!("{user}@{with_nid}").as_bytes());
        assert_eq!(
            nai_identity(&duplicate, &config, &[0xf0, 0xff], Some(&nid)),
            Err(Sw::CONDITIONS)
        );
    }

    #[test]
    fn ts_23003_nswo_realm_and_encrypted_fields() {
        // TS 23.003 §28.7.12, IMSI 234150999999999 and routing 678.
        let plmn = [0x32, 0xf4, 0x51];
        let routing = [0x76, 0xf8];
        let msin = hex("9099999999");
        assert_eq!(
            nswo_nai(0, 0, plmn, &routing, &msin, None).unwrap(),
            "type0.rid678.schid0.userid0999999999@5gc-nswo.mnc015.mcc234.3gppnetwork.org"
        );
        assert_eq!(
            nswo_nai(12, 7, plmn, &routing, &[0xfe, 0xdc], None).unwrap(),
            "type0.rid678.schid12.hnkey7.outfedc@5gc-nswo.mnc015.mcc234.3gppnetwork.org"
        );
        assert_eq!(nswo_nai(3, 7, plmn, &routing, &[1], None), Err(Sw::DATA));
        assert_eq!(
            nswo_nai(0, 0, plmn, &[0xfa, 0xff], &[1], None),
            Err(Sw::DATA)
        );
        let encrypted = [vec![0xe1; 32], vec![0x7a; 5], vec![0xf0; 8]].concat();
        let scheme = Scheme {
            id: 1,
            key_id: 27,
            key: &[],
        };
        assert_eq!(nswo_nai(scheme.id,scheme.key_id,plmn,&routing,&encrypted,Some(&[0xf1,0x10,0x32,0x54,0x76,0xba])).unwrap(),format!("type0.rid678.schid1.hnkey27.ecckey{}.cip{}.mac{}@5gc-nswo.nid101234567ab.mnc015.mcc234.3gppnetwork.org","e1".repeat(32),"7a".repeat(5),"f0".repeat(8)));
    }

    #[test]
    fn plmn_and_odd_length_msin() {
        let ef = hex("080910101032540636");
        assert_eq!(
            imsi_parts(&ef, 2).unwrap(),
            ([0x00, 0xf1, 0x10], hex("1032540636"))
        );
        assert_eq!(
            imsi_parts(&ef, 3).unwrap(),
            ([0x00, 0x01, 0x10], hex("21436560f3"))
        );
    }
}
