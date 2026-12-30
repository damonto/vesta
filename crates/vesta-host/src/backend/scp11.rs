//! GlobalPlatform Amendment F, MUTUAL AUTHENTICATE (SCP11a and SCP11c).
use super::scp11_cert;
use crate::{
    crypto::ec::{Curve, PrivateKey},
    der,
    scp::scp03,
};
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use vesta_card::{AraSession, Result, Sw};
use vesta_profile::security_domain::{Scp11Dek, Scp11Domain};
use zeroize::Zeroizing;

struct Request<'a> {
    scp11c: bool,
    usage: u8,
    level: u8,
    size: usize,
    host: Option<&'a [u8]>,
    ca: Option<&'a [u8]>,
    ephemeral: &'a [u8],
}

impl<'a> Request<'a> {
    fn parse(mut data: &'a [u8], inferred: bool) -> Result<Self> {
        let mut crt = der::next(&mut data, 0xa6)?.value;
        let [0x11, mode @ (1 | 3 | 5 | 7)] = der::next(&mut crt, 0x90)?.value else {
            return Err(Sw::DATA);
        };
        let scp11c = mode & 3 == 3;
        let [usage] = der::next(&mut crt, 0x95)?.value else {
            return Err(Sw::DATA);
        };
        let level = match usage {
            0x34 => 0x11,
            0x3c => 0x33,
            0x1c if scp11c => 3,
            0x74 if scp11c => 0x13,
            _ => return Err(Sw::DATA),
        };
        if der::next(&mut crt, 0x80)?.value != [0x88] {
            return Err(Sw::DATA);
        }
        let [size @ (16 | 24 | 32)] = der::next(&mut crt, 0x81)?.value else {
            return Err(Sw::DATA);
        };
        let host = (mode & 4 != 0)
            .then(|| der::next(&mut crt, 0x84).map(|v| v.value))
            .transpose()?;
        let ca = inferred
            .then(|| der::next(&mut crt, 0x42).map(|v| v.value))
            .transpose()?;
        if host.is_some_and(|id| id.is_empty() || id.len() > 255)
            || ca.is_some_and(|id| !(1..=16).contains(&id.len()))
        {
            return Err(Sw::DATA);
        }
        der::end(crt)?;
        let ephemeral = der::single(data, 0x5f49)?;
        Ok(Self {
            scp11c,
            usage: *usage,
            level,
            size: usize::from(*size),
            host,
            ca,
            ephemeral,
        })
    }

    fn shared_info(&self, domain: &Scp11Domain<'_>, reference: &[u8; 2]) -> Result<Vec<u8>> {
        let mut info = vec![self.usage, 0x88, self.size as u8];
        let mut append = |id: &[u8]| -> Result<()> {
            info.push(u8::try_from(id.len()).map_err(|_| Sw::DATA)?);
            info.extend_from_slice(id);
            Ok(())
        };
        if let Some(host) = self.host {
            append(host)?;
            if self.scp11c {
                let bundle = domain
                    .scp11_certificate_store(reference)
                    .map_err(|_| Sw::DATA)?
                    .ok_or(Sw::UNKNOWN)?;
                let mut chain = der::single(&bundle, 0xbf21)?;
                loop {
                    let cert = der::next(&mut chain, 0x7f21)?;
                    if chain.is_empty() {
                        append(scp11_cert::Certificate::parse(cert.raw)?.subject)?;
                        break;
                    }
                }
            } else {
                let sd = domain.management_data().map_err(|_| Sw::DATA)?;
                append(sd.provider_id.ok_or(Sw::UNKNOWN)?)?;
                append(sd.image_number.ok_or(Sw::UNKNOWN)?)?;
            }
        }
        Ok(info)
    }
}

fn agree(key: &PrivateKey, encoded: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if encoded.first() != Some(&4) || encoded.len() != 1 + 2 * key.curve().width() {
        return Err(Sw::DATA);
    }
    key.agree(encoded)
}

pub(super) fn start(
    db: &Connection,
    domain: &Scp11Domain<'_>,
    [version, id]: [u8; 2],
    verified: Option<&[u8]>,
    raw: &[u8],
) -> Result<(AraSession, Vec<u8>)> {
    let req = Request::parse(raw, version == 0)?;
    let mut options = None;
    let variant = if req.scp11c { 0x10 } else { 1 };
    domain
        .sd
        .for_each_supported_protocol(|protocol, flags| {
            if protocol == 0x11 && flags & variant != 0 {
                options = Some(flags);
            }
        })
        .map_err(|_| Sw::DATA)?;
    let options = options.ok_or(Sw::DATA)?;
    let stored;
    let context = match verified {
        Some(bytes) if !bytes.is_empty() => bytes,
        _ => {
            stored = scp11_cert::persistent_peer(db, domain)?.ok_or(Sw::CONDITIONS)?;
            &stored
        }
    };
    let peer = scp11_cert::checked_peer(db, domain, context)?;
    if peer.rules.is_some() && (!req.scp11c || options & 0x20 == 0) {
        return Err(Sw::DATA);
    }
    let key_ref = if let Some(ca) = req.ca {
        domain
            .scp11_ca_identifiers(true)
            .map_err(|_| Sw::DATA)?
            .into_iter()
            .find_map(|(key, name)| (name == ca).then_some(key))
            .ok_or(Sw::UNKNOWN)?
    } else {
        [id, version]
    };
    if key_ref[0] != if req.scp11c { 0x15 } else { 0x11 } {
        return Err(Sw::UNKNOWN);
    }
    let (parameter, scalar) = domain.agreement_key(key_ref[0], key_ref[1]).map_err(|e| {
        if e == vesta_profile::Error::Conflict {
            Sw::CONDITIONS
        } else {
            Sw::UNKNOWN
        }
    })?;
    if peer.parameter != parameter {
        return Err(Sw::DATA);
    }
    let curve = Curve::from_parameter(parameter).ok_or(Sw::DATA)?;
    let key = PrivateKey::import(curve, scalar)?;
    let ephemeral;
    let session_key = if req.scp11c {
        &key
    } else {
        ephemeral = PrivateKey::generate(curve)?;
        &ephemeral
    };
    let first = agree(session_key, req.ephemeral)?;
    let second = agree(&key, peer.point)?;
    let info = req.shared_info(domain, &key_ref)?;
    let dek = domain
        .data_encryption_key(key_ref[0], key_ref[1])
        .map_err(|_| Sw::DATA)?;
    let length = req.size
        * if matches!(dek, Scp11Dek::Derived) {
            5
        } else {
            4
        };
    let mut material = Zeroizing::new(Vec::with_capacity(length.next_multiple_of(32)));
    for count in 1..=length.div_ceil(32) as u32 {
        let mut hash = Sha256::new();
        hash.update(&first);
        hash.update(&second);
        hash.update(count.to_be_bytes());
        hash.update(&info);
        material.extend_from_slice(&*Zeroizing::new(<[u8; 32]>::from(hash.finalize())));
    }
    let public = session_key.public_point();
    let mut reply = der::wrap(0x5f49, &public);
    let receipt = scp03::cmac(&material[..req.size], &[raw, &reply].concat())?;
    reply.extend(der::wrap(0x86, &receipt));
    let keys = core::array::from_fn(|index| {
        Zeroizing::new(material[(index + 1) * req.size..(index + 2) * req.size].to_vec())
    });
    let (key_dek, dek_usage) = match dek {
        Scp11Dek::Derived => (&material[4 * req.size..length], 0xc8),
        Scp11Dek::Static { bytes, usage } => (bytes, usage),
        Scp11Dek::Unavailable => (&[][..], 0),
    };
    let owner = match domain.application {
        Some(app) => app.provider(),
        None => domain.sd.provider,
    };
    let level = req.level
        | if owner == Some(peer.subject) {
            0x80
        } else {
            0x40
        };
    let width = if options & 0x40 != 0 { 16 } else { 8 };
    let session = scp03::Session::from_scp11(
        keys,
        scp03::DataEncryptionKey::new(key_dek, dek_usage),
        receipt,
        width,
        level,
        req.scp11c,
        peer.rules.map(Vec::from),
    )?;
    Ok((Box::new(session), reply))
}
