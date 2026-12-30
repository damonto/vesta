//! Save modified applets and load each VM snapshot on demand during recovery.
use super::schema;
use crate::storage::access::registry as registry_records;
use crate::storage::{fields, Store};
use crate::{aka, Error};
use vesta_card::ApduTransport;
use vesta_profile::InstalledProfile;

pub(crate) fn save_applet_fields(
    db: &Store,
    iccid: &[u8; 10],
    image: &InstalledProfile,
) -> crate::storage::Result<()> {
    aka::gba::local::master::remove_endpoints(db, iccid, image.removed_applet_fields())?;
    // A script can reuse an AID after DELETE. Remove old snapshots before
    // saving their replacements. Package statics outlive instance deletion.
    for (selection, removed) in [
        (
            registry_records::REMOVE_APPLET_FIELDS,
            image.removed_applet_fields(),
        ),
        (
            registry_records::REMOVE_PACKAGE_STATIC_FIELDS,
            image.removed_package_fields(),
        ),
    ] {
        if removed.is_empty() {
            continue;
        }
        let delete = db.request(selection);
        for aid in removed {
            delete.execute(fields![iccid.as_slice(), aid])?;
        }
    }
    for (aid, fields) in image.modified_package_fields() {
        db.execute(
            registry_records::SAVE_PACKAGE_STATIC_FIELDS,
            fields![iccid.as_slice(), aid, fields],
        )
        .and_then(schema::expect_one)?;
    }
    for app in &image.applets {
        if let Some(fields) = app.modified_fields() {
            db.execute(
                registry_records::SAVE_APPLET_FIELDS,
                fields![iccid.as_slice(), app.aid(), fields],
            )
            .and_then(schema::expect_one)?;
        }
    }
    Ok(())
}

pub(super) fn restore(
    db: &Store,
    iccid: &[u8; 10],
    transport: ApduTransport,
    image: InstalledProfile,
    records: &[Vec<u8>],
) -> Result<InstalledProfile, Error> {
    // Keep only AIDs in RAM until the interpreter requests an individual
    // snapshot. Both snapshots are keyed by ICCID and AID.
    let index = |query,
                 package: bool|
     -> crate::storage::Result<std::collections::BTreeMap<Vec<u8>, bool>> {
        let stmt = db.request(query);
        let rows = stmt.query_map([iccid.as_slice()], |row| Ok((row.get(0)?, package)))?;
        rows.collect()
    };
    let instances = index(registry_records::APPLET_FIELDS_AID, false)?;
    let packages = index(registry_records::PACKAGE_STATIC_FIELDS_AID, true)?;
    let image = image
        .restore_applet_state_from(transport, &instances, &packages, records, |aid, package| {
            let query = if *package {
                registry_records::PACKAGE_STATIC_FIELDS_FIELDS
            } else {
                registry_records::APPLET_FIELDS_FIELDS
            };
            db.query_one(query, [iccid.as_slice(), aid], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .map(zeroize::Zeroizing::new)
            .map_err(|_| vesta_profile::Error::Encoding)
        })
        .map_err(|e| format!("invalid stored applet state: {e:?}"))?;
    Ok(image)
}
