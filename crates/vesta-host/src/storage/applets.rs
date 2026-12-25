//! Save modified applets and load each VM snapshot on demand during recovery.
use super::schema;
use crate::{aka, Error};
use rusqlite::{params, Connection};
use vesta_card::ApduTransport;
use vesta_profile::InstalledProfile;

pub(crate) fn save_applet_fields(
    db: &Connection,
    iccid: &[u8; 10],
    image: &InstalledProfile,
) -> rusqlite::Result<()> {
    aka::gba::local::master::remove_endpoints(db, iccid, image.removed_applet_fields())?;
    // A script can reuse an AID after DELETE. Remove old snapshots before
    // saving their replacements. Package statics outlive instance deletion.
    for (selection, removed) in [
        (
            "applet_fields WHERE iccid=? AND aid=?",
            image.removed_applet_fields(),
        ),
        (
            "package_static_fields WHERE iccid=? AND aid=?",
            image.removed_package_fields(),
        ),
    ] {
        if removed.is_empty() {
            continue;
        }
        let mut delete = schema::DeleteRows::prepare(db, selection)?;
        for aid in removed {
            delete.execute(params![iccid.as_slice(), aid])?;
        }
    }
    for (aid, fields) in image.modified_package_fields() {
        db.execute(
            "INSERT INTO package_static_fields(iccid,aid,fields) VALUES(?,?,?)
                 ON CONFLICT(iccid,aid) DO UPDATE SET fields=excluded.fields",
            params![iccid.as_slice(), aid, fields],
        )
        .and_then(schema::expect_one)?;
    }
    for app in &image.applets {
        if let Some(fields) = app.modified_fields() {
            db.execute(
                "INSERT INTO applet_fields(iccid,aid,fields) VALUES(?,?,?)
                     ON CONFLICT(iccid,aid) DO UPDATE SET fields=excluded.fields",
                params![iccid.as_slice(), app.aid(), fields],
            )
            .and_then(schema::expect_one)?;
        }
    }
    Ok(())
}

pub(super) fn restore(
    db: &Connection,
    iccid: &[u8; 10],
    transport: ApduTransport,
    image: InstalledProfile,
    records: &[Vec<u8>],
) -> Result<InstalledProfile, Error> {
    // Keep only AIDs in RAM until the interpreter requests an individual
    // snapshot. Both tables are WITHOUT ROWID and keyed by (iccid, aid).
    let index =
        |query, package: bool| -> rusqlite::Result<std::collections::BTreeMap<Vec<u8>, bool>> {
            let mut stmt = db.prepare_cached(query)?;
            let rows = stmt.query_map([iccid.as_slice()], |row| Ok((row.get(0)?, package)))?;
            rows.collect()
        };
    let instances = index("SELECT aid FROM applet_fields WHERE iccid=?", false)?;
    let packages = index("SELECT aid FROM package_static_fields WHERE iccid=?", true)?;
    let image = image
        .restore_applet_state_from(transport, &instances, &packages, records, |aid, package| {
            let query = if *package {
                "SELECT fields FROM package_static_fields WHERE iccid=? AND aid=?"
            } else {
                "SELECT fields FROM applet_fields WHERE iccid=? AND aid=?"
            };
            db.prepare_cached(query)
                .and_then(|mut stmt| {
                    stmt.query_one([iccid.as_slice(), aid], |row| row.get::<_, Vec<u8>>(0))
                })
                .map(zeroize::Zeroizing::new)
                .map_err(|_| vesta_profile::Error::Encoding)
        })
        .map_err(|e| format!("invalid stored applet state: {e:?}"))?;
    Ok(image)
}
