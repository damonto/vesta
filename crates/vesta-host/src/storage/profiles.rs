//! Read the installed directory, validating each UPP before applying its durable changes.
mod image;
use super::{applets, files, layout, packages::StoredPackage, records::Record, registry, schema};
use crate::rsp;
use crate::storage::access::profiles as profile_records;
use crate::storage::access::registry as registry_records;
use crate::storage::fields;
use crate::storage::{OptionalRecord, Store};
use crate::{aka, ara, enterprise, runtime::wire_iccid, Error};
use vesta_card::{ApduTransport, Card, CardProfile, ProfilePolicyRules};

pub(crate) fn load(db: &Store, card: &mut Card) -> Result<(), Error> {
    let mut profiles = db.matching(&layout::PROFILES, &[])?;
    profiles.sort_by(|left, right| left["rowid"].cmp(&right["rowid"]));
    let allocations = registry::key_allocations(db)?;
    let mut pool = image::PackagePool::default();
    for record in profiles {
        let iccid = record.get("iccid")?;
        let key_bytes = allocations.get(&iccid).copied().unwrap_or(0).try_into()?;
        let (profile, reload) = read_profile(db, card, &record, iccid, key_bytes, &mut pool)?;
        let pins: zeroize::Zeroizing<Vec<u8>> = zeroize::Zeroizing::new(
            db.request(profile_records::PIN_STATE_STATE)
                .query_one([iccid], |row| row.get(0))?,
        );
        card.restore_profile(profile, &pins, reload)
            .map_err(|_| "inconsistent profile directory")?;
    }
    Ok(())
}

fn read_profile(
    db: &Store,
    card: &Card,
    record: &Record,
    iccid: [u8; 10],
    key_bytes: usize,
    pool: &mut image::PackagePool,
) -> Result<(CardProfile, Option<vesta_profile::ReloadProfile>), Error> {
    let package_size = record.get("package_length")?;
    let mut upp = StoredPackage::open(db, iccid, package_size)?;
    let transport = db
        .request(profile_records::READ_PROFILE_INSTALL_T1)
        .query_row([iccid.as_slice()], |r| {
            Ok(ApduTransport::T1 {
                ifsc: r.get(0)?,
                ifsd: r.get(1)?,
                nad: r.get(2)?,
            })
        })
        .optional()?
        .unwrap_or_default();
    let port: Option<u8> = record.get("esim_port")?;
    let clock = card.clock();
    let mut package = port.is_none().then(|| pool.capture(&mut upp)).transpose()?;
    let source: &mut dyn vesta_profile::ProfileSource = match &mut package {
        Some(package) => package,
        None => &mut upp,
    };
    let image = image::link(source, transport, clock)?;
    let class = record.get("class")?;
    aka::validate_profile(&image, class)
        .map_err(|reason| format!("invalid stored AKA parameters ({reason:?})"))?;
    if wire_iccid(&image) != iccid {
        return Err("stored ICCID mismatch".into());
    }
    let owner: Option<Vec<u8>> = db
        .request(profile_records::PROFILE_OWNER_OWNER)
        .query_row([iccid.as_slice()], |r| r.get(0))
        .optional()?;
    let policy = ProfilePolicyRules::from_mask(record.get("policy")?)
        .ok_or("invalid stored profile policy")?;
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
    let ara = ara::load(db, &iccid)?;
    let overlays = image::Overlays::read(db, &iccid, ara.as_ref())?;
    let journal = registry::load(db, &iccid)?;
    let journal_bytes = journal.iter().map(Vec::len).sum::<usize>();
    let (image, reload) = if let Some(package) = package {
        let dormant = image::DormantImage {
            package,
            transport,
            clock,
            overlays,
            journal,
            snapshots: applets::Snapshots::read(db, &iccid)?,
        };
        let (image, reload) = dormant.validate(image)?;
        (image, Some(reload))
    } else {
        let image = overlays.apply(image, |image| {
            applets::restore(db, &iccid, transport, image, &journal)
        })?;
        (image, None)
    };
    let (icon_type, icon) = db
        .request(profile_records::READ_PROFILE_ICONS)
        .query_row([iccid.as_slice()], |r| Ok((Some(r.get(0)?), r.get(1)?)))
        .optional()?
        .unwrap_or_default();
    let (hri_server_address, service_bits): (Option<String>, Option<Vec<u8>>) = db
        .request(profile_records::READ_PROFILE_SERVICES)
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
        .request(profile_records::PROFILE_VENDOR_SERVICES_SERVICES)
        .query_row([iccid.as_slice()], |r| r.get(0))
        .optional()?;
    if let Some(services) = &vendor_services {
        vesta_card::validate_vendor_services(services)
            .map_err(|_| "invalid stored vendor services")?;
    }
    let rpm_configuration = db
        .request(profile_records::PROFILE_RPM_CONFIGURATION_CONFIGURATION)
        .query_row([iccid.as_slice()], |r| r.get::<_, Vec<u8>>(0))
        .optional()?
        .as_deref()
        .map(vesta_card::RpmConfiguration::parse)
        .transpose()
        .map_err(|_| "invalid stored RPM configuration")?;
    let enterprise = enterprise::load(db, &iccid)?;
    let device_change = db
        .request(profile_records::PROFILE_DEVICE_CHANGE_CONFIGURATION_CONFIGURATION)
        .query_row([iccid.as_slice()], |r| r.get::<_, Vec<u8>>(0))
        .optional()?
        .as_deref()
        .map(vesta_card::DeviceChangeConfiguration::parse)
        .transpose()
        .map_err(|_| "invalid stored device change configuration")?;
    let lpr = db
        .request(profile_records::PROFILE_LPR_CONFIGURATION_CONFIGURATION)
        .query_row([iccid.as_slice()], |r| r.get::<_, Vec<u8>>(0))
        .optional()?
        .as_deref()
        .map(vesta_card::LprConfiguration::parse)
        .transpose()
        .map_err(|_| "invalid stored LPR configuration")?;
    let dp_proprietary_data: Option<Vec<u8>> = db
        .request(profile_records::PROFILE_DP_DATA_DATA)
        .query_row([iccid.as_slice()], |r| r.get(0))
        .optional()?;
    if let Some(raw) = &dp_proprietary_data {
        vesta_card::validate_dp_proprietary_data(raw)
            .map_err(|_| "invalid stored DP proprietary data")?;
    }
    let subs = db.request(profile_records::READ_SUBSCRIPTIONS);
    let subscriptions = subs
        .query_map([iccid.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<crate::storage::Result<Vec<_>>>()?;
    let history = db
        .request(profile_records::APPLICATION_HISTORY_AID)
        .query_map([iccid.as_slice()], |r| r.get(0))?
        .collect::<crate::storage::Result<Vec<_>>>()?;
    let application_history = vesta_card::ApplicationHistory::restore(&image, history)
        .map_err(|_| "invalid stored application selection history")?;
    let ara_client_registry = ara::load_registry(db, &iccid, ara.as_ref(), &image)?;
    let bf76 = db
        .request(profile_records::READ_PROFILE_BF76)
        .query_row([iccid.as_slice()], |r| r.get::<_, Vec<u8>>(0))
        .optional()?
        .as_deref()
        .map(vesta_card::Bf76Metadata::parse)
        .transpose()
        .map_err(|_| "invalid stored BF76 metadata")?;
    let metadata_bytes = crate::runtime::metadata_bytes(vendor_services.as_deref(), bf76.as_ref());
    let client_storage = ara_client_registry.association_bytes()
        + ara.as_ref().map_or(0, |rules| rules.client_storage());
    let isdp_aid: Vec<u8> = record.get("aid")?;
    if vesta_card::isdp_aid_slot(&isdp_aid).is_none() {
        return Err("invalid stored ISD-P AID".into());
    }
    Ok((
        CardProfile {
            details: vesta_card::ProfileDetails {
                esim_port: port.unwrap_or(0),
                ara,
                ara_client_registry,
                preloaded_test: db.query_one(
                    profile_records::HAS_FACTORY_TEST_PROFILES,
                    [iccid],
                    |row| row.get(0),
                )?,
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
                bf76,
                dp_proprietary_data,
                hri_server_address,
                service_description,
                size: (package_size
                    + metadata_bytes
                    + client_storage
                    + key_bytes
                    + image.file_tree().file_growth() as usize
                    + image.profile_memory_charge().nonvolatile as usize
                    + journal_bytes)
                    .try_into()?,
                icon_type,
                icon,
                empty_notification_configuration: db
                    .request(profile_records::HAS_PROFILE_EMPTY_NOTIFICATION_CONFIG)
                    .query_row([iccid.as_slice()], |row| row.get(0))?,
                subscriptions,
            },
            image: image.into(),
            isdp_aid,
            provider: record.get("provider")?,
            name: record.get("name")?,
            class,
            nickname: record.get("nickname")?,
            enabled: port.is_some(),
        },
        reload,
    ))
}

fn save_profile(db: &Store, p: &CardProfile) -> Result<(), Error> {
    let iccid = p.wire_iccid();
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
            db.execute(
                profile_records::REMOVE_PROFILE_ENTERPRISE_CONFIGURATION,
                fields![iccid.as_slice()],
            )?;
        }
    }
    if let Some(history) = p.details.application_history.modified() {
        db.execute(
            profile_records::REMOVE_APPLICATION_HISTORY,
            fields![iccid.as_slice()],
        )?;
        let insert = db.request(profile_records::INSERT_APPLICATION_HISTORY);
        for (position, aid) in history.iter().enumerate() {
            insert
                .execute(fields![iccid.as_slice(), aid, position])
                .and_then(schema::expect_one)?;
        }
    }
    if let Some(image) = p.image.resident() {
        for (aid, allocated) in image.changed_domain_key_allocations() {
            schema::execute_one(
                db,
                registry_records::SAVE_DOMAIN_KEY_ALLOCATIONS,
                fields![iccid, aid, allocated],
            )?;
        }
        registry::save(db, p)?;
        applets::save_applet_fields(db, &iccid, image)?;
        files::save(db, p)?;
    }
    let port = p.assigned_port();
    let fields = fields![p.nickname, port, iccid.as_slice()];
    let unchanged: bool = db
        .request(profile_records::PROFILE_STATE_MATCHES)
        .query_row(fields, |row| row.get(0))?;
    if !unchanged {
        schema::expect_one(db.execute(profile_records::SET_PROFILES_NICKNAME, fields)?)?;
    }
    Ok(())
}

pub(super) fn save(db: &Store, card: &Card) -> Result<(), Error> {
    let matches_pin = db.request(profile_records::HAS_PIN_STATE);
    let save_pin = db.request(profile_records::SAVE_PIN_STATE);
    for profile in card.touched_profiles() {
        save_profile(db, profile)?;
        let iccid = profile.wire_iccid();
        let bytes = card.pin_state(iccid).ok_or("missing Profile PIN state")?;
        let state = zeroize::Zeroizing::new(bytes);
        let fields = fields![iccid.as_slice(), state.as_slice()];
        if !matches_pin.query_row(fields, |row| row.get::<_, bool>(0))? {
            schema::expect_one(save_pin.execute(fields)?)?;
        }
    }

    Ok(())
}
