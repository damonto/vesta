//! Read the installed directory, validating each UPP before applying its durable changes.
use crate::{
    aka, ara, download, enterprise,
    host::{platform_entropy, wire_iccid},
    Error,
};
use rusqlite::{Connection, OptionalExtension, Row};
use vesta_card::{ApduTransport, Card, CardProfile, ProfilePolicyRules};
use vesta_profile::InstalledProfile;

pub(super) fn load(db: &Connection, card: &mut Card) -> Result<(), Error> {
    let mut stmt = db.prepare("SELECT p.*, EXISTS(SELECT 1 FROM factory_test_profiles WHERE iccid=p.iccid) AS preloaded_test,
                coalesce((SELECT bytes FROM scp80_net_allocations WHERE iccid=p.iccid), 0) +
                coalesce((SELECT sum(bytes) FROM scp03_domain_allocations WHERE iccid=p.iccid), 0) AS key_allocation
             FROM profiles p ORDER BY p.rowid")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let profile = read_profile(db, card, row)?;
        let pins: zeroize::Zeroizing<Vec<u8>> = zeroize::Zeroizing::new(db.query_one(
            "SELECT state FROM pin_state WHERE iccid=?",
            [profile.wire_iccid().as_slice()],
            |row| row.get(0),
        )?);
        card.add_profile_with_pin_state(profile, &pins)
            .map_err(|_| "inconsistent profile directory")?;
    }
    Ok(())
}

fn read_profile(db: &Connection, card: &Card, row: &Row<'_>) -> Result<CardProfile, Error> {
    let upp = zeroize::Zeroizing::new(row.get::<_, Vec<u8>>("upp")?);
    let iccid: [u8; 10] = row.get("iccid")?;
    let transport = db
        .query_row(
            "SELECT ifsc,ifsd,nad FROM profile_install_t1 WHERE iccid=?",
            [iccid.as_slice()],
            |r| {
                Ok(ApduTransport::T1 {
                    ifsc: r.get(0)?,
                    ifsd: r.get(1)?,
                    nad: r.get(2)?,
                })
            },
        )
        .optional()?
        .unwrap_or_default();
    let read_fields = |query| -> rusqlite::Result<std::collections::BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut stmt = db.prepare(query)?;
        let rows = stmt.query_map([iccid.as_slice()], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect()
    };
    let instances = read_fields("SELECT aid,fields FROM applet_fields WHERE iccid=?")?;
    let packages = read_fields("SELECT aid,fields FROM package_static_fields WHERE iccid=?")?;
    let records = db
        .prepare("SELECT fields FROM gp_records WHERE iccid=? ORDER BY position")?
        .query_map([iccid.as_slice()], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<Vec<u8>>>>()?;
    let mut image = vesta_profile::relink_profile(
        &upp,
        vesta_profile::AppletSession {
            clock: card.clock(),
            ..transport.into()
        },
        platform_entropy,
    )
    .map_err(|e| format!("invalid stored profile: {e:?}"))?;
    aka::validate_profile(&image, row.get("class")?)
        .map_err(|reason| format!("invalid stored AKA parameters ({reason:?})"))?;
    if wire_iccid(&image) != iccid {
        return Err("stored ICCID mismatch".into());
    }
    let owner: Option<Vec<u8>> = db
        .query_row(
            "SELECT owner FROM profile_owner WHERE iccid=?",
            [iccid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    let policy =
        ProfilePolicyRules::from_mask(row.get("policy")?).ok_or("invalid stored profile policy")?;
    if let Some(owner_der) = owner.as_deref() {
        let operator =
            vesta_card::OperatorId::parse(owner_der).map_err(|_| "invalid stored profile owner")?;
        if policy.mask() != 0 && !card.rat().allows_operator(policy, &operator) {
            return Err("stored profile policy not authorised by factory RAT".into());
        }
        // SGP.22 §5.5.5 binds any supplied owner to the original UPP.
        // Check before applying the runtime EF overlays.
        if !operator.matches_profile(&image) {
            return Err("stored profile owner differs from installed UPP".into());
        }
    } else if policy.mask() != 0 {
        return Err("stored policy has no profile owner".into());
    }
    restore_file_layout(db, &iccid, &mut image)?;
    image
        .defer_ara_memory_restore()
        .map_err(|_| "invalid stored ARA-M grant")?;
    image = image
        .restore_applet_state(transport, &instances, &packages, &records)
        .map_err(|e| format!("invalid stored applet state: {e:?}"))?;
    restore_files(db, &iccid, &mut image)?;
    let mut allocations =
        db.prepare("SELECT aid,bytes FROM domain_key_allocations WHERE iccid=?")?;
    let mut allocation_rows = allocations.query([iccid.as_slice()])?;
    while let Some(row) = allocation_rows.next()? {
        let aid: Vec<u8> = row.get(0)?;
        image
            .restore_domain_key_allocation(&aid, row.get(1)?)
            .map_err(|_| "invalid persisted security domain key allocation")?;
    }
    image.clear_modified();
    let (icon_type, icon) = db
        .query_row(
            "SELECT kind,icon FROM profile_icons WHERE iccid=?",
            [iccid.as_slice()],
            |r| Ok((Some(r.get(0)?), r.get(1)?)),
        )
        .optional()?
        .unwrap_or_default();
    let (hri_server_address, service_bits): (Option<String>, Option<Vec<u8>>) = db
        .query_row(
            "SELECT hri_address,service_description FROM profile_services WHERE iccid=?",
            [iccid.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .unwrap_or_default();
    let service_description = service_bits
        .as_deref()
        .map(|bits| {
            vesta_card::ServiceDescription::from_der_value(bits)
                .ok_or("invalid stored service description")
        })
        .transpose()?;
    let vendor_services: Option<Vec<u8>> = db
        .query_row(
            "SELECT services FROM profile_vendor_services WHERE iccid=?",
            [iccid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(services) = &vendor_services {
        download::validate_vendor_services(services)
            .map_err(|_| "invalid stored vendor services")?;
    }
    let rpm_configuration = db
        .query_row(
            "SELECT configuration FROM profile_rpm_configuration WHERE iccid=?",
            [iccid.as_slice()],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .as_deref()
        .map(vesta_card::RpmConfiguration::parse)
        .transpose()
        .map_err(|_| "invalid stored RPM configuration")?;
    let enterprise = enterprise::load(db, &iccid)?;
    let device_change = db
        .query_row(
            "SELECT configuration FROM profile_device_change_configuration WHERE iccid=?",
            [iccid.as_slice()],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .as_deref()
        .map(vesta_card::DeviceChangeConfiguration::parse)
        .transpose()
        .map_err(|_| "invalid stored device change configuration")?;
    let lpr = db
        .query_row(
            "SELECT configuration FROM profile_lpr_configuration WHERE iccid=?",
            [iccid.as_slice()],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .as_deref()
        .map(vesta_card::LprConfiguration::parse)
        .transpose()
        .map_err(|_| "invalid stored LPR configuration")?;
    let dp_proprietary_data: Option<Vec<u8>> = db
        .query_row(
            "SELECT data FROM profile_dp_data WHERE iccid=?",
            [iccid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(raw) = &dp_proprietary_data {
        download::dp_proprietary_data(raw).map_err(|_| "invalid stored DP proprietary data")?;
    }
    let mut subs =
        db.prepare("SELECT event,address FROM subscriptions WHERE iccid=? ORDER BY rowid")?;
    let subscriptions = subs
        .query_map([iccid.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let history = db
        .prepare("SELECT aid FROM application_history WHERE iccid=? ORDER BY position")?
        .query_map([iccid.as_slice()], |r| r.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let application_history = vesta_card::ApplicationHistory::restore(&image, history)
        .map_err(|_| "invalid stored application selection history")?;
    let port: Option<u8> = row.get("esim_port")?;
    let ara = ara::load(db, &iccid)?;
    if image.ara.take().is_some() && !ara.as_ref().is_some_and(|rules| rules.has_master()) {
        return Err("missing stored ARA-M policy".into());
    }
    if let Some(rules) = &ara {
        image
            .set_ara_master_size(rules.master().len())
            .map_err(|_| "stored ARA-M exceeds its instance quota")?;
    }
    let ara_client_registry = ara::load_registry(db, &iccid, ara.as_ref(), &image)?;
    let android_carrier_rules: Option<Vec<u8>> = db
        .query_row(
            "SELECT records FROM profile_android_carrier_rules WHERE iccid=?",
            [iccid.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    let metadata_bytes = vendor_services.as_ref().map_or(0, Vec::len)
        + android_carrier_rules.as_ref().map_or(0, Vec::len);
    let client_storage = ara_client_registry.association_bytes()
        + ara.as_ref().map_or(0, |rules| rules.client_storage());
    let isdp_aid: Vec<u8> = row.get("aid")?;
    if vesta_card::isdp_aid_slot(&isdp_aid).is_none() {
        return Err("invalid stored ISD-P AID".into());
    }
    Ok(CardProfile {
        details: vesta_card::ProfileDetails {
            esim_port: port.unwrap_or(0),
            ara,
            ara_client_registry,
            preloaded_test: row.get("preloaded_test")?,
            policy,
            owner,
            application_history,
            rpm_configuration,
            device_change,
            lpr,
            enterprise,
            enterprise_modified: false,
            operator_metadata_modified: false,
            vendor_services,
            android_carrier_rules,
            dp_proprietary_data,
            hri_server_address,
            service_description,
            size: (upp.len()
                + metadata_bytes
                + client_storage
                + row.get::<_, usize>("key_allocation")?
                + image.file_tree().file_growth() as usize
                + image.profile_memory_charge().nonvolatile as usize
                + records.iter().map(Vec::len).sum::<usize>())
            .try_into()?,
            icon_type,
            icon,
            empty_notification_configuration: db.query_row(
                "SELECT EXISTS(SELECT 1 FROM profile_empty_notification_config WHERE iccid=?)",
                [iccid.as_slice()],
                |row| row.get(0),
            )?,
            subscriptions,
        },
        image,
        isdp_aid,
        provider: row.get("provider")?,
        name: row.get("name")?,
        class: row.get("class")?,
        nickname: row.get("nickname")?,
        enabled: port.is_some(),
    })
}

fn restore_file_layout(
    db: &Connection,
    iccid: &[u8; 10],
    image: &mut InstalledProfile,
) -> Result<(), Error> {
    let mut dimensions = db.prepare(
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
        .query_row(
            "SELECT snapshot FROM profile_file_structure WHERE iccid=?",
            [iccid.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    let ber = db
        .prepare(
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

fn restore_files(
    db: &Connection,
    iccid: &[u8; 10],
    image: &mut InstalledProfile,
) -> Result<(), Error> {
    let mut overlays = db.prepare(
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
        db.prepare("SELECT parent,fid,active FROM profile_file_status WHERE iccid=?")?;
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
    let mut terminated = db.prepare("SELECT path FROM profile_terminated_entries WHERE iccid=?")?;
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
