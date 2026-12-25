//! Read the installed directory, validating each UPP before applying its durable changes.
use super::{applets, files, registry, schema};
use crate::rsp;
use crate::{
    aka, ara, enterprise,
    runtime::{platform_entropy, wire_iccid},
    Error,
};
use rusqlite::params;
use rusqlite::{Connection, OptionalExtension, Row};
use vesta_card::{ApduTransport, Card, CardProfile, ProfilePolicyRules};

struct StoredPackage<'a>(rusqlite::blob::Blob<'a>);

impl vesta_profile::ProfileSource for StoredPackage<'_> {
    fn package_len(&self) -> usize {
        self.0.len()
    }

    fn read_exact_at(&mut self, offset: usize, out: &mut [u8]) -> Result<(), vesta_profile::Error> {
        self.0
            .read_at_exact(out, offset)
            .map_err(|_| vesta_profile::Error::Encoding)
    }
}

pub(crate) fn load(db: &Connection, card: &mut Card) -> Result<(), Error> {
    let mut stmt = db.prepare("SELECT p.rowid AS profile_row, p.iccid, p.aid, p.provider, p.name, p.class,
                p.nickname, p.policy, p.esim_port, typeof(p.upp) AS package_type, EXISTS(SELECT 1 FROM factory_test_profiles WHERE iccid=p.iccid) AS preloaded_test,
                coalesce((SELECT bytes FROM scp80_net_allocations WHERE iccid=p.iccid), 0) +
                coalesce((SELECT sum(bytes) FROM scp03_domain_allocations WHERE iccid=p.iccid), 0) AS key_allocation
             FROM profiles p ORDER BY p.rowid")?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let profile = read_profile(db, card, row)?;
        let pins: zeroize::Zeroizing<Vec<u8>> = zeroize::Zeroizing::new(
            db.prepare_cached("SELECT state FROM pin_state WHERE iccid=?")?
                .query_one([profile.wire_iccid().as_slice()], |row| row.get(0))?,
        );
        card.add_profile_with_pin_state(profile, &pins)
            .map_err(|_| "inconsistent profile directory")?;
    }
    Ok(())
}

fn read_profile(db: &Connection, card: &Card, row: &Row<'_>) -> Result<CardProfile, Error> {
    if row.get::<_, String>("package_type")? != "blob" {
        return Err("invalid stored package type".into());
    }
    let mut upp =
        StoredPackage(db.blob_open("main", "profiles", "upp", row.get("profile_row")?, true)?);
    let package_size = upp.0.len();
    let iccid: [u8; 10] = row.get("iccid")?;
    let transport = db
        .prepare_cached("SELECT ifsc,ifsd,nad FROM profile_install_t1 WHERE iccid=?")?
        .query_row([iccid.as_slice()], |r| {
            Ok(ApduTransport::T1 {
                ifsc: r.get(0)?,
                ifsd: r.get(1)?,
                nad: r.get(2)?,
            })
        })
        .optional()?
        .unwrap_or_default();
    let mut image = vesta_profile::relink_profile_stream(
        &mut upp,
        vesta_profile::AppletSession {
            clock: card.clock(),
            ..transport.into()
        },
        platform_entropy,
    )
    .map_err(|e| format!("invalid stored profile: {e:?}"))?;
    upp.0.close()?;
    aka::validate_profile(&image, row.get("class")?)
        .map_err(|reason| format!("invalid stored AKA parameters ({reason:?})"))?;
    if wire_iccid(&image) != iccid {
        return Err("stored ICCID mismatch".into());
    }
    let owner: Option<Vec<u8>> = db
        .prepare_cached("SELECT owner FROM profile_owner WHERE iccid=?")?
        .query_row([iccid.as_slice()], |r| r.get(0))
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
    files::restore_layout(db, &iccid, &mut image)?;
    image
        .defer_ara_memory_restore()
        .map_err(|_| "invalid stored ARA-M grant")?;
    let records = registry::load(db, &iccid)?;
    image = applets::restore(db, &iccid, transport, image, &records)?;
    files::restore_contents(db, &iccid, &mut image)?;
    let mut allocations =
        db.prepare_cached("SELECT aid,bytes FROM domain_key_allocations WHERE iccid=?")?;
    let mut allocation_rows = allocations.query([iccid.as_slice()])?;
    while let Some(row) = allocation_rows.next()? {
        let aid: Vec<u8> = row.get(0)?;
        image
            .restore_domain_key_allocation(&aid, row.get(1)?)
            .map_err(|_| "invalid persisted security domain key allocation")?;
    }
    image.clear_modified();
    let (icon_type, icon) = db
        .prepare_cached("SELECT kind,icon FROM profile_icons WHERE iccid=?")?
        .query_row([iccid.as_slice()], |r| Ok((Some(r.get(0)?), r.get(1)?)))
        .optional()?
        .unwrap_or_default();
    let (hri_server_address, service_bits): (Option<String>, Option<Vec<u8>>) = db
        .prepare_cached(
            "SELECT hri_address,service_description FROM profile_services WHERE iccid=?",
        )?
        .query_row([iccid.as_slice()], |row| Ok((row.get(0)?, row.get(1)?)))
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
        .prepare_cached("SELECT services FROM profile_vendor_services WHERE iccid=?")?
        .query_row([iccid.as_slice()], |r| r.get(0))
        .optional()?;
    if let Some(services) = &vendor_services {
        vesta_card::validate_vendor_services(services)
            .map_err(|_| "invalid stored vendor services")?;
    }
    let rpm_configuration = db
        .prepare_cached("SELECT configuration FROM profile_rpm_configuration WHERE iccid=?")?
        .query_row([iccid.as_slice()], |r| r.get::<_, Vec<u8>>(0))
        .optional()?
        .as_deref()
        .map(vesta_card::RpmConfiguration::parse)
        .transpose()
        .map_err(|_| "invalid stored RPM configuration")?;
    let enterprise = enterprise::load(db, &iccid)?;
    let device_change = db
        .prepare_cached(
            "SELECT configuration FROM profile_device_change_configuration WHERE iccid=?",
        )?
        .query_row([iccid.as_slice()], |r| r.get::<_, Vec<u8>>(0))
        .optional()?
        .as_deref()
        .map(vesta_card::DeviceChangeConfiguration::parse)
        .transpose()
        .map_err(|_| "invalid stored device change configuration")?;
    let lpr = db
        .prepare_cached("SELECT configuration FROM profile_lpr_configuration WHERE iccid=?")?
        .query_row([iccid.as_slice()], |r| r.get::<_, Vec<u8>>(0))
        .optional()?
        .as_deref()
        .map(vesta_card::LprConfiguration::parse)
        .transpose()
        .map_err(|_| "invalid stored LPR configuration")?;
    let dp_proprietary_data: Option<Vec<u8>> = db
        .prepare_cached("SELECT data FROM profile_dp_data WHERE iccid=?")?
        .query_row([iccid.as_slice()], |r| r.get(0))
        .optional()?;
    if let Some(raw) = &dp_proprietary_data {
        vesta_card::validate_dp_proprietary_data(raw)
            .map_err(|_| "invalid stored DP proprietary data")?;
    }
    let mut subs =
        db.prepare_cached("SELECT event,address FROM subscriptions WHERE iccid=? ORDER BY rowid")?;
    let subscriptions = subs
        .query_map([iccid.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let history = db
        .prepare_cached("SELECT aid FROM application_history WHERE iccid=? ORDER BY position")?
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
        .prepare_cached("SELECT records FROM profile_android_carrier_rules WHERE iccid=?")?
        .query_row([iccid.as_slice()], |r| r.get(0))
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
            size: (package_size
                + metadata_bytes
                + client_storage
                + row.get::<_, usize>("key_allocation")?
                + image.file_tree().file_growth() as usize
                + image.profile_memory_charge().nonvolatile as usize
                + records.iter().map(Vec::len).sum::<usize>())
            .try_into()?,
            icon_type,
            icon,
            empty_notification_configuration: db
                .prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM profile_empty_notification_config WHERE iccid=?)",
                )?
                .query_row([iccid.as_slice()], |row| row.get(0))?,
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

pub(super) fn save(db: &Connection, p: &CardProfile) -> Result<(), Error> {
    let iccid = p.wire_iccid();
    for (aid, allocated) in p.image.changed_domain_key_allocations() {
        schema::execute_one(
            db,
            "INSERT INTO domain_key_allocations(iccid,aid,bytes) VALUES(?,?,?)
                     ON CONFLICT(iccid,aid) DO UPDATE SET bytes=excluded.bytes",
            params![iccid, aid, allocated],
        )?;
    }
    ara::save_registry(
        db,
        &iccid,
        &p.details.ara_client_registry,
        p.details.ara.as_ref(),
    )?;
    if p.details.operator_metadata_modified {
        rsp::save_metadata(db, p)?;
    }
    if p.details.enterprise_modified {
        if let Some(config) = &p.details.enterprise {
            enterprise::save(db, &iccid, config)?;
        } else {
            schema::DeleteRows::prepare(db, "profile_enterprise_configuration WHERE iccid=?")?
                .execute(params![iccid.as_slice()])?;
        }
    }
    registry::save(db, p)?;
    if let Some(history) = p.details.application_history.modified() {
        schema::DeleteRows::prepare(db, "application_history WHERE iccid=?")?
            .execute(params![iccid.as_slice()])?;
        let mut insert =
            db.prepare("INSERT INTO application_history(iccid,aid,position) VALUES(?,?,?)")?;
        for (position, aid) in history.iter().enumerate() {
            insert
                .execute(params![iccid.as_slice(), aid, position])
                .and_then(schema::expect_one)?;
        }
    }
    applets::save_applet_fields(db, &iccid, &p.image)?;
    files::save(db, p)?;
    let port = p.assigned_port();
    let fields = params![p.nickname, port, iccid.as_slice()];
    let unchanged: bool = db
        .prepare_cached("SELECT nickname=?1 AND esim_port IS ?2 FROM profiles WHERE iccid=?3")?
        .query_row(fields, |row| row.get(0))?;
    if !unchanged {
        schema::expect_one(db.execute(
            "UPDATE profiles SET nickname=?1, esim_port=?2 WHERE iccid=?3",
            fields,
        )?)?;
    }
    Ok(())
}

pub(super) fn save_pins(db: &Connection, card: &Card) -> Result<(), Error> {
    let mut matches_pin =
        db.prepare_cached("SELECT EXISTS(SELECT 1 FROM pin_state WHERE iccid=?1 AND state=?2)")?;
    let mut save_pin = db.prepare_cached(
        "INSERT INTO pin_state VALUES(?,?) ON CONFLICT(iccid) DO UPDATE SET state=excluded.state",
    )?;
    for profile in card.touched_profiles() {
        let iccid = profile.wire_iccid();
        let bytes = card.pin_state(iccid).ok_or("missing Profile PIN state")?;
        let state = zeroize::Zeroizing::new(bytes);
        let fields = params![iccid.as_slice(), state.as_slice()];
        if !matches_pin.query_row(fields, |row| row.get::<_, bool>(0))? {
            schema::expect_one(save_pin.execute(fields)?)?;
        }
    }

    Ok(())
}
