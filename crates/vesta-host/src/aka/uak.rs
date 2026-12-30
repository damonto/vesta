//! Optional 3G Access UAK personalization (C.S0065-C Annex E).
use crate::cli::{parse_hex_octets, parse_iccid};
use crate::runtime::Host;
use crate::storage::access::credentials as credential_records;
use crate::storage::fields;
use crate::Error;
use std::{fs::File, io::Read, path::Path};
use zeroize::Zeroizing;

pub(crate) fn provision(db: &Path, digits: &str, aid: &str, input: &Path) -> Result<(), Error> {
    let iccid = parse_iccid(digits)?;
    let aid = parse_hex_octets(aid)?;
    let host = Host::open(db, None)?;
    let profile = super::csim::installed_csim(&host, &iccid, &aid)?;
    // f11 is defined only for a 128-bit subscriber authentication key.
    super::permanent_csim_root(&host.db, profile, &aid)
        .map_err(|_| "UAK requires a 128-bit CSIM 3G Access key")?;
    let mut fields = Zeroizing::new(Vec::with_capacity(21));
    File::open(input)?.take(21).read_to_end(&mut fields)?;
    if fields.len() != 20 {
        return Err(
            "expected the four-byte f11 family key followed by a 16-byte initial UAK".into(),
        );
    }
    let (family, key) = fields.split_at(4);
    let tx = host.db.transaction()?;
    crate::storage::schema::execute_one(
        &tx,
        credential_records::INSERT_CSIM_UAK,
        fields![iccid, aid, family, key],
    )?;
    tx.commit()?;
    Ok(())
}
