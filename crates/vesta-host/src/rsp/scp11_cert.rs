//! GP Amendment F §§5.1, 6.1 and 7.5. PSO verifies each link against its predecessor.
mod peer;
mod rules;
use crate::der;
use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcKey, EcPoint},
};
pub(super) use peer::invalidate;
pub(crate) use peer::{checked_peer, persistent_peer};
pub(crate) use rules::authorize;
use rusqlite::Connection;
use vesta_card::{Result, Sw};
use vesta_profile::security_domain::{DapPublicKey, Scp11Domain};

pub(crate) struct Certificate<'a> {
    serial: &'a [u8],
    issuer: &'a [u8],
    pub(crate) subject: &'a [u8],
    pub(crate) point: &'a [u8],
    pub(crate) parameter: u8,
    pub(crate) rules: Option<&'a [u8]>,
    signing: bool,
    signed: &'a [u8],
    signature: &'a [u8],
}

fn bcd_date(date: &[u8]) -> bool {
    date.len() == 4 && date.iter().all(|b| b >> 4 <= 9 && b & 15 <= 9)
}

impl<'a> Certificate<'a> {
    pub(crate) fn parse(raw: &'a [u8]) -> Result<Self> {
        if raw.first() != Some(&0x7f) {
            return Err(Sw(0x6a87));
        }
        let body = der::single(raw, 0x7f21)?;
        let mut fields = body;
        let serial = der::next(&mut fields, 0x93)?.value;
        let issuer = der::next(&mut fields, 0x42)?.value;
        let subject = der::next(&mut fields, 0x5f20)?.value;
        if !(1..=16).contains(&issuer.len())
            || !(1..=16).contains(&serial.len())
            || subject.is_empty()
        {
            return Err(Sw::DATA);
        }
        let signing = match der::next(&mut fields, 0x95)?.value {
            [0x82] | [0x82, 0] => true,
            [0, 0x80] => false,
            _ => return Err(Sw(0x6600)),
        };
        if fields.starts_with(&[0x5f, 0x25]) && !bcd_date(der::next(&mut fields, 0x5f25)?.value) {
            return Err(Sw::DATA);
        }
        if !bcd_date(der::next(&mut fields, 0x5f24)?.value) {
            return Err(Sw::DATA);
        }
        if matches!(fields.first(), Some(0x53 | 0x73))
            && !(1..=127).contains(&der::take(&mut fields)?.value.len())
        {
            return Err(Sw::DATA);
        }
        let rules = if fields.starts_with(&[0xbf, 0x20]) {
            if signing {
                return Err(Sw::DATA);
            }
            let raw = der::next(&mut fields, 0xbf20)?.value;
            rules::Rules::parse(raw)?;
            Some(raw)
        } else {
            None
        };
        let mut key = der::next(&mut fields, 0x7f49)?.value;
        let point = der::next(&mut key, 0xb0)?.value;
        let parameter = match der::next(&mut key, 0xf0)?.value {
            [v] | [0, v] => *v,
            _ => return Err(Sw::DATA),
        };
        der::end(key)?;
        let nid = super::load_dap::curve(parameter).ok_or(Sw::DATA)?;
        let group = EcGroup::from_curve_name(nid).map_err(|_| Sw::DATA)?;
        if point.first() != Some(&4) || point.len() != 1 + 2 * group.degree().div_ceil(8) as usize {
            return Err(Sw::DATA);
        }
        let mut ctx = BigNumContext::new().map_err(|_| Sw::DATA)?;
        let ecpoint = EcPoint::from_bytes(&group, point, &mut ctx).map_err(|_| Sw::DATA)?;
        EcKey::from_public_key(&group, &ecpoint)
            .and_then(|key| key.check_key())
            .map_err(|_| Sw::DATA)?;
        let signed = &body[..body.len() - fields.len()];
        let signature = der::next(&mut fields, 0x5f37)?.value;
        der::end(fields)?;
        Ok(Self {
            serial,
            issuer,
            subject,
            point,
            parameter,
            rules,
            signing,
            signed,
            signature,
        })
    }
}

pub(super) fn verify(
    db: &Connection,
    domain: &Scp11Domain<'_>,
    [version, id]: [u8; 2],
    previous: Option<&[u8]>,
    raw: &[u8],
    last: bool,
) -> Result<Vec<u8>> {
    let mut options = 0u8;
    domain
        .sd
        .for_each_supported_protocol(|scp, flags| {
            if scp == 0x11 {
                options |= flags;
            }
        })
        .map_err(|_| Sw::DATA)?;
    if options == 0 {
        return Err(Sw(0x6a81));
    }
    if !last && options & 8 == 0 {
        return Err(Sw::PARAM);
    }
    let cert = Certificate::parse(raw)?;
    if cert.rules.is_some() && options & 0x20 == 0 {
        return Err(Sw(0x6a81));
    }
    if cert.signing == last {
        return Err(Sw(0x6600));
    }
    let (issuer, anchor) = if let Some(parent) = previous {
        let parent = checked_peer(db, domain, parent)?;
        if !parent.signing {
            return Err(Sw(0x6600));
        }
        (
            DapPublicKey::Ec {
                point: parent.point,
                parameter: parent.parameter,
            },
            None,
        )
    } else {
        let [id, version] = if version == 0 {
            domain
                .ca_kloc_key(cert.issuer)
                .map_err(|_| Sw::DATA)?
                .ok_or(Sw::UNKNOWN)?
        } else {
            [id, version]
        };
        let key = domain
            .sd
            .ca_kloc_public_key(id, version)
            .map_err(|_| Sw::UNKNOWN)?;
        (key, Some([id, version]))
    };
    if !matches!(&issuer,DapPublicKey::Ec {parameter,..} if *parameter==cert.parameter) {
        return Err(Sw(0x6600));
    }
    super::load_dap::verify_signature(issuer, cert.signed, cert.signature)
        .map_err(|_| Sw(0x6600))?;
    if let Some(reference) = anchor {
        if !domain
            .allows_scp11_serial(reference, cert.serial)
            .map_err(|_| Sw::DATA)?
        {
            return Err(Sw(0x6640));
        }
    }
    peer::present(
        db,
        domain,
        raw,
        last && options & 4 != 0 && cert.rules.is_none(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // GlobalPlatformPro TestGPCertificate.testKnownCertificate, signed on P-256.
    #[test]
    fn parses_and_verifies_known_gp_certificate() {
        let wire = crate::cli::parse_hex_octets(CERT).unwrap();
        let ca = crate::cli::parse_hex_octets(CA).unwrap();
        let cert = Certificate::parse(&wire).unwrap();
        assert_eq!(cert.issuer, &[0xa0, 0, 0, 1, 0x51, 0, 0, 0]);
        assert_eq!(cert.subject, &[0xa0, 0, 0, 1, 0x51, 0x53, 0x50, 0x41]);
        assert!(!cert.signing && cert.rules.is_none());
        super::super::load_dap::verify_signature(
            DapPublicKey::Ec {
                point: &ca,
                parameter: 0,
            },
            cert.signed,
            cert.signature,
        )
        .unwrap();
    }
    #[test]
    fn replacing_allowlist_invalidates_persistent_and_temporary_peers_atomically() {
        let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.6.22-v3.der");
        let path = crate::restart_tests::database_with_upp("scp11-peer", upp, None);
        let image = vesta_profile::install(upp).unwrap();
        let aid = image.security_domains().next().unwrap().aid;
        let domain = image.scp11_domain(aid).unwrap();
        let certificate = crate::cli::parse_hex_octets(CERT).unwrap();
        let context = {
            let db = Connection::open(&path).unwrap();
            assert!(peer::present(&db, &domain, &certificate, true)
                .unwrap()
                .is_empty());
            peer::persistent_peer(&db, &domain).unwrap().unwrap()
        };
        let mut db = Connection::open(&path).unwrap();
        assert!(peer::checked_peer(&db, &domain, &context).is_ok());
        let transaction = db.transaction().unwrap();
        peer::invalidate(&transaction, &domain.iccid, aid).unwrap();
        assert!(peer::persistent_peer(&transaction, &domain)
            .unwrap()
            .is_none());
        assert_eq!(
            peer::checked_peer(&transaction, &domain, &context).err(),
            Some(Sw::CONDITIONS)
        );
        transaction.rollback().unwrap();
        assert_eq!(
            peer::persistent_peer(&db, &domain).unwrap(),
            Some(context.clone())
        );
        peer::invalidate(&db, &domain.iccid, aid).unwrap();
        let temporary = peer::present(&db, &domain, &certificate, false).unwrap();
        assert!(peer::persistent_peer(&db, &domain).unwrap().is_none());
        assert!(peer::checked_peer(&db, &domain, &temporary).is_ok());
        assert_eq!(
            peer::checked_peer(&db, &domain, &context).err(),
            Some(Sw::CONDITIONS)
        );
        drop(db);
        std::fs::remove_file(path).unwrap();
    }

    const CERT:&str = concat!(
            "7F2181B99304010203044208A0000001510000005F2008A000000151535041950200805F250420",
            "2601015F2404203612317F4946B04104951CEEA4AA1DAFEEE5CB52527C8362BF8639BAFB34DDF9D02FE242DC8D53AFB86EB977F0075",
            "3A58A2592466EF5DFAD091BA4689D5FD6735CD6884FC39DBB7FEDF001005F3740392E53D1FC0715DE9769BF7D758A3188DAF80459D5",
            "342246751394E7E67A0B8D1511A0BA96AF384E96E23FDC93B538F9E3B3B6F021100A4CE141EDD467A949B6",
        );
    const CA: &str = concat!(
        "047E0D5C818E2B34C61247E0C58F27411C0BA782DC395B818FC5AE1F1BD9382D4BDB4CB2D4339765",
        "0436F9C2D63668F3550877B7968370F321B07639E408AAA48D",
    );
}
