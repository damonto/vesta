//! Synchronize BCMCS private key records with the public EF throughout a host transaction.
use rusqlite::{params, Connection};
use vesta_profile::InstalledProfile;
use zeroize::Zeroizing;

/// Operator personalization of the BCMCS Root Key (C.S0065-C Annex E).
pub(crate) fn provision(
    db: &std::path::Path,
    digits: &str,
    aid: &str,
    input: &std::path::Path,
) -> Result<(), crate::Error> {
    use std::io::Read;
    let iccid = crate::cli::parse_iccid(digits)?;
    let aid = crate::cli::parse_hex_octets(aid)?;
    let mut host = crate::runtime::Host::open(db, None)?;
    let profile = super::csim::installed_csim(&host, &iccid, &aid)?;
    let mut key = Zeroizing::new([0; 16]);
    let mut source = std::fs::File::open(input)?;
    source.read_exact(&mut *key)?;
    if source.read(&mut [0])? != 0 {
        return Err("expected a 16-byte BCMCS root key".into());
    }
    if profile.class == 0 && !super::is_test_key(key.as_slice()) {
        return Err("BCMCS root key does not satisfy Test Profile key restrictions".into());
    }
    let tx = host.db.transaction()?;
    crate::storage::schema::execute_one(
        &tx,
        "INSERT INTO csim_service_key(iccid,aid,service,service_key) VALUES(?,?,?,?)",
        params![
            iccid,
            aid,
            vesta_card::CsimService::Bcmcs as u8,
            key.as_slice()
        ],
    )?;
    tx.commit()?;
    Ok(())
}

/// ADM, RFM and applets may rewrite the public file without issuing a BCMCS
/// command. Remove the corresponding secret before committing that rewrite,
/// so restoring an earlier record's bytes later cannot restore a deleted key.
pub(crate) fn prune_records(
    db: &Connection,
    iccid: &[u8; 10],
    image: &InstalledProfile,
) -> rusqlite::Result<()> {
    let mut query = db.prepare("SELECT aid,fid,metadata FROM csim_bak WHERE iccid=?")?;
    let mut rows = query.query([iccid])?;
    let mut stale = Vec::new();
    while let Some(row) = rows.next()? {
        let aid: Vec<u8> = row.get(0)?;
        let fid: u16 = row.get(1)?;
        let metadata: Vec<u8> = row.get(2)?;
        if !contains_metadata(image, &aid, fid, &metadata) {
            stale.push((aid, fid, metadata));
        }
    }
    drop(rows);
    for (aid, fid, metadata) in stale {
        crate::storage::schema::execute_one(
            db,
            "DELETE FROM csim_bak WHERE iccid=? AND aid=? AND fid=? AND metadata=?",
            params![iccid, aid, fid, metadata],
        )?;
    }
    Ok(())
}

fn contains_metadata(image: &InstalledProfile, aid: &[u8], fid: u16, metadata: &[u8]) -> bool {
    let Some(dir) = image.adf(aid) else {
        return false;
    };
    // A deleted EF followed by a new EF at the same path has a new identity.
    if image
        .structural_invalidations()
        .any(|entry| entry == (dir.path.as_slice(), fid))
    {
        return false;
    }
    let Some(file) = image.entry(&dir.path, fid) else {
        return false;
    };
    let [kind, _, hi, lo] = file.descriptor.as_slice() else {
        return false;
    };
    let width = usize::from(u16::from_be_bytes([*hi, *lo]));
    if width == 0 || kind & 7 != if fid == 0x6f63 { 2 } else { 6 } {
        return false;
    }
    image.content(&dir.path, fid).is_some_and(|data| {
        data.chunks_exact(width).any(|record| {
            record
                .strip_prefix(metadata)
                .is_some_and(|filler| filler.iter().all(|&b| b == 0xff))
        })
    })
}
