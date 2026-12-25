//! Persist EF overlays and reconstruct file layout before applying content.
use super::schema;
use crate::{aka, Error};
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::CardProfile;
use vesta_profile::InstalledProfile;

pub(super) fn save(db: &Connection, p: &CardProfile) -> Result<(), Error> {
    let iccid = p.wire_iccid();
    let snapshot = p.image.structure_snapshot();
    if snapshot.is_some() || p.image.modified_files().next().is_some() {
        aka::bcmcs::prune_records(db, &iccid, &p.image)?;
    }
    if let Some(snapshot) = snapshot {
        schema::execute_one(
            db,
            "INSERT INTO profile_file_structure(iccid,snapshot) VALUES(?,?)
                     ON CONFLICT(iccid) DO UPDATE SET snapshot=excluded.snapshot",
            params![iccid.as_slice(), snapshot],
        )?;
        // A new entry may have the same path as a deleted EF. Its predecessor's
        // bytes, size (via cascade) and lifecycle must disappear in this transaction.
        let mut contents =
            schema::DeleteRows::prepare(db, "profile_files WHERE iccid=? AND parent=? AND fid=?")?;
        let mut statuses = schema::DeleteRows::prepare(
            db,
            "profile_file_status WHERE iccid=? AND parent=? AND fid=?",
        )?;
        let mut terminations =
            schema::DeleteRows::prepare(db, "profile_terminated_entries WHERE iccid=? AND path=?")?;
        for (parent, fid) in p.image.structural_invalidations() {
            contents.execute(params![iccid.as_slice(), parent, fid])?;
            statuses.execute(params![iccid.as_slice(), parent, fid])?;
            let path = [parent, &fid.to_be_bytes()].concat();
            terminations.execute(params![iccid.as_slice(), path])?;
        }
        for path in p.image.structural_directory_invalidations() {
            terminations.execute(params![iccid.as_slice(), path])?;
        }
    }
    for path in p.image.modified_terminations() {
        schema::execute_one(
            db,
            "INSERT INTO profile_terminated_entries VALUES(?,?)",
            params![iccid.as_slice(), path],
        )?;
    }
    for (parent, fid, content) in p.image.modified_files() {
        schema::expect_one(db.execute(
            "INSERT INTO profile_files(iccid,parent,fid,content) VALUES(?,?,?,?)
                    ON CONFLICT(iccid,parent,fid) DO UPDATE SET content=excluded.content",
            params![iccid.as_slice(), parent, fid, content],
        )?)?;
    }
    for (parent, fid, size) in p.image.resized_files() {
        schema::execute_one(
            db,
            "INSERT INTO profile_file_sizes(iccid,parent,fid,size) VALUES(?,?,?,?)
                     ON CONFLICT(iccid,parent,fid) DO UPDATE SET size=excluded.size",
            params![iccid.as_slice(), parent, fid, size],
        )?;
    }
    for (parent, fid, limits) in p.image.modified_ber_limits() {
        schema::execute_one(db,
                    "INSERT INTO profile_ber_limits(iccid,parent,fid,reserved,maximum) VALUES(?,?,?,?,?)
                     ON CONFLICT(iccid,parent,fid) DO UPDATE SET reserved=excluded.reserved,maximum=excluded.maximum",
                    params![iccid.as_slice(), parent, fid, limits.reserved, limits.maximum],
                )?;
    }
    for (parent, fid, active) in p.image.modified_statuses() {
        schema::execute_one(
                    db,
                    "INSERT INTO profile_file_status VALUES(?,?,?,?) ON CONFLICT(iccid,parent,fid) DO UPDATE SET active=excluded.active",
                    params![iccid.as_slice(), parent, fid, active],
                )?;
    }
    Ok(())
}
pub(super) fn restore_layout(
    db: &Connection,
    iccid: &[u8; 10],
    image: &mut InstalledProfile,
) -> Result<(), Error> {
    let mut dimensions = db.prepare_cached(
        "SELECT s.parent,s.fid,s.size,length(f.content) FROM profile_file_sizes s
                     LEFT JOIN profile_files f USING(iccid,parent,fid) WHERE s.iccid=?",
    )?;
    let mut sizes = Vec::new();
    let mut rows = dimensions.query([iccid.as_slice()])?;
    while let Some(row) = rows.next()? {
        let size: usize = row.get(2)?;
        if row.get::<_, Option<usize>>(3)? != Some(size) {
            return Err("inconsistent resized EF content".into());
        }
        sizes.push((row.get(0)?, row.get(1)?, size));
    }
    let structure: Option<Vec<u8>> = db
        .prepare_cached("SELECT snapshot FROM profile_file_structure WHERE iccid=?")?
        .query_row([iccid.as_slice()], |row| row.get(0))
        .optional()?;
    let ber = db
        .prepare_cached(
            "SELECT b.parent,b.fid,b.reserved,b.maximum,f.content FROM profile_ber_limits b
                     LEFT JOIN profile_files f USING(iccid,parent,fid) WHERE b.iccid=?",
        )?
        .query_map([iccid.as_slice()], |r| {
            Ok(vesta_profile::ber_file::StoredFile {
                parent: r.get(0)?,
                fid: r.get(1)?,
                limits: vesta_profile::ber_file::Limits {
                    reserved: r.get(2)?,
                    maximum: r.get(3)?,
                },
                data: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    image
        .restore_file_layout(structure.as_deref(), &sizes, ber)
        .map_err(|e| format!("invalid stored EF size or file structure: {e:?}"))?;
    Ok(())
}

pub(super) fn restore_contents(
    db: &Connection,
    iccid: &[u8; 10],
    image: &mut InstalledProfile,
) -> Result<(), Error> {
    let mut overlays = db.prepare_cached(
        "SELECT parent,fid,content FROM profile_files f WHERE iccid=?
                     AND NOT EXISTS(SELECT 1 FROM profile_ber_limits b
                         WHERE b.iccid=f.iccid AND b.parent=f.parent AND b.fid=f.fid)",
    )?;
    let mut files = overlays.query([iccid.as_slice()])?;
    while let Some(file) = files.next()? {
        let parent: Vec<u8> = file.get(0)?;
        let fid = file.get(1)?;
        if vesta_profile::is_environment_classes(&parent, fid) {
            return Err("stored Profile overrides platform environment classes".into());
        }
        image
            .restore_content(&parent, fid, file.get(2)?)
            .map_err(|e| format!("invalid stored EF: {e:?}"))?;
    }
    let mut statuses =
        db.prepare_cached("SELECT parent,fid,active FROM profile_file_status WHERE iccid=?")?;
    let mut rows = statuses.query([iccid.as_slice()])?;
    while let Some(row) = rows.next()? {
        let parent: Vec<u8> = row.get(0)?;
        let fid = row.get(1)?;
        if vesta_profile::is_environment_classes(&parent, fid) {
            return Err("stored Profile overrides platform environment classes".into());
        }
        image
            .restore_active(&parent, fid, row.get(2)?)
            .map_err(|e| format!("invalid stored EF status: {e:?}"))?;
    }
    let mut terminated =
        db.prepare_cached("SELECT path FROM profile_terminated_entries WHERE iccid=?")?;
    let mut rows = terminated.query([iccid.as_slice()])?;
    while let Some(row) = rows.next()? {
        image
            .restore_termination(&row.get::<_, Vec<u8>>(0)?)
            .map_err(|e| format!("invalid stored file termination: {e:?}"))?;
    }
    // Keys live outside the GP journal. Reapply their per-domain charge
    // to the recovered registry after replaying object replacements.
    Ok(())
}
