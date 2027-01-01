//! C.S0065-C Annex E factory personalization and §9.4.1.4 EAP AKA.
//! An operator can provision WLAN-specific MILENAGE parameters. OTASP replaces
//! the WLAN root independently of the active 3G Access key.
use super::{
    algorithm::{Algorithm, Milenage},
    csim_success,
};
use crate::der::Result;
use crate::storage::access::credentials as credential_records;
use crate::storage::{fields, OptionalRecord, Store};
#[cfg(any(test, feature = "cli-support"))]
use crate::{
    aka::is_test_key,
    input::{parse_hex_octets, parse_iccid},
    runtime::Host,
    Error,
};
#[cfg(any(test, feature = "cli-support"))]
use std::{fs::File, io::Read, path::Path};
use vesta_card::{CardProfile, Sw};
use zeroize::Zeroizing;

#[cfg(any(test, feature = "cli-support"))]
pub fn provision(
    db: &Path,
    digits: &str,
    aid: &str,
    input: &Path,
) -> std::result::Result<(), Error> {
    let iccid = parse_iccid(digits)?;
    let aid = parse_hex_octets(aid)?;
    let host = Host::open(db, None)?;
    let profile = super::csim::installed_csim(&host, &iccid, &aid)?;
    let mut fields = Zeroizing::new(Vec::with_capacity(39));
    File::open(input)?.take(39).read_to_end(&mut fields)?;
    if fields.len() != 38 {
        return Err(
            "expected 16-byte WLAN key, 16-byte OPc, and six-byte big-endian SQN_MS".into(),
        );
    }
    let (k, tail) = fields.split_at(16);
    let (opc, sqn) = tail.split_at(16);
    // The CSIM does not have a Test USIM EF.IMSI. For this MILENAGE credential,
    // accept the two explicit Test Profile key formats from SGP.22 §2.4.5.3.
    if profile.class == 0 && !is_test_key(k) {
        return Err("WLAN key does not satisfy Test Profile key restrictions".into());
    }
    let tx = host.db.transaction()?;
    let inserted = tx.execute(
        credential_records::SAVE_CSIM_WLAN,
        fields![iccid, aid, k, opc, sqn],
    )?;
    if inserted == 0 {
        return Err("WLAN credentials already personalized for this CSIM".into());
    }
    tx.commit()?;
    Ok(())
}

pub(crate) fn authenticate(
    db: &Store,
    profile: &CardProfile,
    aid: &[u8],
    cmd: &[u8],
) -> Result<Vec<u8>> {
    let (rand, token) = cmd.split_first_chunk::<16>().ok_or(Sw::LENGTH)?;
    let [16, autn @ ..] = token else {
        return Err(Sw::LENGTH);
    };
    let autn: &[u8; 16] = autn.try_into().map_err(|_| Sw::LENGTH)?;
    let iccid = profile.wire_iccid();
    let factory = db
        .query_row(
            credential_records::READ_CSIM_WLAN,
            fields![iccid, aid],
            |r| Ok((Milenage::new(r.get(0)?, r.get(1)?), r.get::<_, [u8; 6]>(2)?)),
        )
        .optional()
        .map_err(|e| db.card_error(e))?;
    let service = vesta_card::CsimService::Wlan as u8;
    let generated = db
        .query_row(
            credential_records::READ_CSIM_SERVICE_KEY,
            fields![iccid, aid, service],
            |r| {
                Ok((
                    Zeroizing::new(r.get::<_, [u8; 16]>(0)?),
                    r.get::<_, [u8; 6]>(1)?,
                ))
            },
        )
        .optional()
        .map_err(|e| db.card_error(e))?;
    let (mut apps, limit) = super::applications(&profile.image).map_err(|_| Sw::DATA)?;
    let (mut milenage, mut last) = match (factory, &generated) {
        (Some(config), _) => config,
        (None, Some(_)) => {
            // With no independent factory parameters, use the MILENAGE
            // configuration selected by this CSIM's mapped or direct AKA PE.
            let app = apps.remove(aid).ok_or(Sw(0x6a81))?;
            let Algorithm::Milenage(milenage) = app.config.algorithm else {
                return Err(Sw(0x6a81));
            };
            (milenage, [0; 6])
        }
        (None, None) => return Err(Sw(0x6a81)),
    };
    let previous_service_sqn = generated.map(|(key, previous)| {
        milenage.key.copy_from_slice(key.as_slice());
        last = last.max(previous);
        previous
    });
    let algorithm = Algorithm::Milenage(milenage);
    super::count_authentication(db, &iccid, limit)?;
    let out = algorithm.outputs(*rand)?;
    let sqn: [u8; 6] = core::array::from_fn(|i| autn[i] ^ out.ak[i]);
    let amf = [autn[6], autn[7]];
    if !crate::crypto::equal(&algorithm.mac(*rand, sqn, amf, false)?, &autn[8..]) {
        return Err(Sw(0x9804));
    }
    // A single monotone SQN_MS belongs to this credential; never advance it on AUTS.
    let number = |[a, b, c, d, e, f]: [u8; 6]| u64::from_be_bytes([0, 0, a, b, c, d, e, f]);
    if sqn <= last || number(sqn) - number(last) > (1 << 28) {
        let mut response = vec![1];
        response.extend(last.iter().zip(out.ak_star).map(|(s, ak)| s ^ ak));
        response.extend(algorithm.mac(*rand, last, [0; 2], true)?);
        return Ok(response);
    }
    let updated = if let Some(previous) = previous_service_sqn {
        db.execute(
            credential_records::SET_CSIM_SERVICE_KEY_WLAN_SQN,
            fields![sqn, iccid, aid, service, previous],
        )
    } else {
        db.execute(
            credential_records::SET_CSIM_WLAN_SQN,
            fields![sqn, iccid, aid, last],
        )
    };
    db.card_result(updated.and_then(crate::storage::schema::expect_one))?;
    Ok(csim_success(&out))
}
