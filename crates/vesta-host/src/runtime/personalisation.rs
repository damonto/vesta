//! Publish a fully committed card database in one filesystem operation.
use crate::runtime::{configuration, platform_entropy, PROFILE_CAPACITY};
use crate::storage::access::card as card_records;
use crate::storage::access::profiles as profile_records;
use crate::storage::{fields, Store};
use crate::{aka, ara, private_fs, storage::schema, Error};
use std::{fs, io::Read, path::Path};
use vesta_card::{
    lsi::MepMode, Card, CardProfile, ProfileDetails, RulesAuthorisationTable, TreInfo,
};

#[cfg(test)]
pub(crate) fn init(path: &Path, eid: [u8; 16]) -> Result<(), Error> {
    personalise(path, eid, Personalisation::for_test())
}

#[derive(Default)]
pub(crate) struct Personalisation<'a> {
    pub(crate) removable: bool,
    pub(crate) roots: &'a [&'a str],
    pub(crate) rat: Option<&'a RulesAuthorisationTable>,
    pub(crate) factory_dp: Option<(&'a str, Option<[u8; 20]>)>,
    pub(crate) factory_tests: &'a [&'a Path],
    pub(crate) factory_umpc: Option<[u8; 5]>,
    pub(crate) gba_local_key_slots: Option<std::num::NonZeroU8>,
    pub(crate) gba_local_rules: &'a [aka::gba::local::Rule],
    pub(crate) factory_env_classes: Option<&'a [u8]>,
    pub(crate) ports: Option<(u8, MepMode)>,
    pub(crate) additional_euicc_info: Option<&'a [u8]>,
    pub(crate) tre: Option<&'a TreInfo>,
    pub(crate) certification_data: Option<(&'a str, &'a str)>,
    pub(crate) sas_accreditation_number: &'a str,
    pub(crate) pp_version: Option<[u8; 3]>,
}

#[cfg(test)]
impl Personalisation<'_> {
    pub(crate) fn for_test() -> Self {
        Self {
            certification_data: vesta_card::RSP_V3.then_some(("1.3.6.1.4.1.32473/Vesta test", "")),
            ..Self::default()
        }
    }
}

pub(crate) fn personalise(
    path: &Path,
    eid: [u8; 16],
    options: Personalisation<'_>,
) -> Result<(), Error> {
    log::debug!("Creating card database {} eid={eid:02X?}", path.display());
    let Personalisation {
        removable,
        roots,
        rat,
        factory_dp,
        factory_tests,
        factory_umpc,
        gba_local_key_slots,
        gba_local_rules,
        factory_env_classes,
        ports,
        additional_euicc_info,
        tre,
        certification_data,
        sas_accreditation_number,
        pp_version,
    } = options;
    // SGP.22 §§2.4.10, 3.4 and 5.7.3 constrain removable factory configurations.
    let discrete = TreInfo::default();
    let tre = if removable {
        if roots.is_empty() {
            return Err("a removable eUICC requires at least one Root SM-DS address".into());
        }
        if ports.is_some_and(|(highest, _)| highest != 0) {
            return Err("MEP is defined only for non-removable eUICCs".into());
        }
        if tre.is_some_and(|info| info.product_reference().is_some()) {
            return Err("a removable eUICC requires a discrete TRE".into());
        }
        Some(&discrete)
    } else {
        tre
    };
    let (highest_port, mode) = ports.unwrap_or((0, MepMode::B));
    let card_eid = vesta_card::Eid::try_from(eid)?;
    publish(path, |db| {
        schema::create(db)?;
        for root in roots {
            db.execute(card_records::INSERT_ROOT_DISCOVERY, [root])?;
        }
        db.execute(
            card_records::INSERT_CARD_BY_EID_MEP_MODE,
            fields![eid.as_slice(), (highest_port > 0).then_some(mode as u8)],
        )?;
        for port in 0..=highest_port {
            db.execute(card_records::INSERT_CARD_PORTS, [port])?;
        }
        if let Some(tre) = tre {
            db.execute(
                card_records::INSERT_FACTORY_TRE,
                fields![tre.product_reference(), tre.uses_remote_memory()],
            )?;
        }
        if let Some(info) = additional_euicc_info {
            db.execute(card_records::INSERT_EUM_INFO, [info])?;
        }
        if let Some((name, ci)) = factory_dp {
            db.execute(
                card_records::INSERT_FACTORY_DP,
                fields![name, ci.as_ref().map(|v| v.as_slice())],
            )?;
            db.execute(card_records::INSERT_CONFIGURED_DP, [])?;
        }
        if let Some(rat) = rat {
            db.execute(card_records::SET_FACTORY_RAT_DER, [rat.as_der()])?;
        }
        aka::gba::local::personalise(db, gba_local_key_slots, gba_local_rules)?;
        if let Some(value) = factory_umpc {
            db.execute(card_records::INSERT_FACTORY_UMPC, [value.as_slice()])?;
        }
        if let Some(value) = factory_env_classes {
            db.execute(card_records::INSERT_FACTORY_ENV_CLASSES, [value])?;
        }
        if let Some((label, url)) = certification_data {
            db.execute(
                card_records::INSERT_FACTORY_CERTIFICATION,
                fields![label, url],
            )?;
        }
        if !sas_accreditation_number.is_empty() {
            db.execute(card_records::INSERT_FACTORY_SAS, [sas_accreditation_number])?;
        }
        if let Some(version) = pp_version {
            db.execute(card_records::INSERT_FACTORY_PP, [version.as_slice()])?;
        }
        let mut card = configuration::load(db, card_eid, highest_port, mode)?;
        install_factory_tests(db, &mut card, factory_tests)
    })
}

/// SGP.22 Annex D / SGP.02 Annex H. Allocate inside the installation
/// transaction, in the same namespace for factory and downloaded Profiles.
pub(crate) fn available_isdp_aid(
    db: &Store,
    hint: u64,
    mut available: impl FnMut(&[u8; 16]) -> bool,
) -> crate::storage::Result<Option<[u8; 16]>> {
    let first = vesta_card::FIRST_ISDP_SLOT;
    let start = first + (hint % u64::from(vesta_card::ISDP_SLOT_COUNT)) as u16;
    // The big-endian slot suffix sorts in AID index order. Seek once per
    // contiguous range, including a second seek only when wrapping around.
    let occupied = db.request(profile_records::PROFILES_AID);
    for range in [start..=u16::MAX, first..=start - 1] {
        let mut candidates = range
            .filter_map(vesta_card::isdp_aid)
            .filter(&mut available);
        let Some(initial) = candidates.next() else {
            continue;
        };
        let mut rows = occupied.query([initial.as_slice()])?;
        let mut candidate = Some(initial);
        while let Some(aid) = candidate {
            let Some(row) = rows.next() else {
                return Ok(Some(aid));
            };
            match row.get_ref(0)?.as_blob()?.cmp(&aid) {
                std::cmp::Ordering::Less => continue,
                std::cmp::Ordering::Equal => candidate = candidates.next(),
                std::cmp::Ordering::Greater => return Ok(Some(aid)),
            }
        }
    }
    Ok(None)
}

fn install_factory_tests(db: &Store, card: &mut Card, profiles: &[&Path]) -> Result<(), Error> {
    if profiles.is_empty() {
        return Ok(());
    }
    let mut free = PROFILE_CAPACITY;
    for (index, source) in profiles.iter().enumerate() {
        let mut package = zeroize::Zeroizing::new(Vec::new());
        fs::File::open(source)?
            .take(u64::from(free).min(vesta_profile::MAX_PACKAGE_BYTES as u64) + 1)
            .read_to_end(&mut package)?;
        let upp_size = u32::try_from(package.len())?;
        let growth_limit = free
            .checked_sub(upp_size)
            .ok_or("no space for factory test profile")?;
        let session = vesta_profile::AppletSession {
            instance_memory: Some(vesta_profile::security_domain::LoadMemory {
                nonvolatile: growth_limit,
                volatile: card.free_ram_bytes,
            }),
            file_growth_limit: Some(growth_limit),
            file_control: Some(
                &card
                    .personalization_file_control()
                    .with_growth_limit(growth_limit),
            ),
            clock: card.clock(),
            ..vesta_card::ApduTransport::T0.into()
        };
        let mut image = vesta_profile::interpret_with_eap(
            &package,
            session,
            platform_entropy,
            Some(vesta_profile::security_domain::LoadMemory {
                nonvolatile: free,
                volatile: card.free_ram_bytes,
            }),
            None,
            |_| {},
        )
        .map_err(|e| format!("invalid factory test profile {}: {e:?}", source.display()))?;
        Card::validate_pin_personalization(&image)
            .map_err(|e| format!("invalid factory test profile PIN parameters: {e:?}"))?;
        aka::validate_profile(&image, 0).map_err(|e| {
            format!("invalid factory test profile authentication parameters: {e:?}")
        })?;
        let iccid = crate::runtime::wire_iccid(&image);
        let aid = available_isdp_aid(db, index as u64, |id| {
            !Card::profile_contains_aid(&image, id)
        })?
        .ok_or("no available ISD-P AID")?;
        let charge = image.profile_memory_charge();
        card.free_ram_bytes = card
            .free_ram_bytes
            .checked_sub(charge.volatile)
            .ok_or("no RAM for factory test profile")?;
        let size = upp_size
            .checked_add(image.file_tree().file_growth())
            .and_then(|n| n.checked_add(charge.nonvolatile))
            .ok_or("no space for factory test profile")?;
        free = free
            .checked_sub(size)
            .ok_or("no space for factory test profile")?;
        let name = format!("Factory test profile {}", index + 1);
        crate::storage::schema::execute_one(
            db,
            profile_records::INSERT_PROFILES_BY_ICCID_AID_PROVIDER_NAME,
            fields![iccid.as_slice(), aid.as_slice(), name, package.len()],
        )?;
        crate::storage::packages::save_bytes(db, &iccid, &package)?;
        crate::storage::schema::execute_one(
            db,
            profile_records::INSERT_FACTORY_TEST_PROFILES,
            [iccid.as_slice()],
        )?;
        let mut ara = image.ara.take();
        if let Some(policy) = &mut ara {
            policy.refresh = ara::refresh_tag(Some(policy.refresh))?;
            ara::insert_policy(db, &iccid, policy)?;
        }
        card.add_profile(CardProfile {
            details: ProfileDetails {
                ara,
                preloaded_test: true,
                size,
                ..Default::default()
            },
            image,
            isdp_aid: aid.to_vec(),
            provider: Some(String::new()),
            name: Some(name),
            class: 0,
            nickname: String::new(),
            enabled: false,
        })
        .map_err(|_| "inconsistent factory test profile directory")?;
    }
    crate::storage::sync(card, db, &[], None)
}

fn publish(
    target: &Path,
    initialise: impl FnOnce(&Store) -> Result<(), Error>,
) -> Result<(), Error> {
    let parent = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce)?;
    let staging = parent.join(format!(".vesta-init-{:032x}", u128::from_be_bytes(nonce)));
    private_fs::create_private_directory(&staging)?;
    let result = (|| -> Result<(), Error> {
        let source = staging.join("vesta.redb");
        let file = private_fs::create_private_file(&source)?;
        let db = Store::create(&source)?;
        let tx = db.transaction()?;
        initialise(&tx)?;
        tx.commit()?;
        drop(db);
        file.sync_all()?;
        // hard_link fails if another initialiser has already published this name.
        fs::hard_link(&source, target)?;
        #[cfg(unix)]
        fs::File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|err| {
                format!(
                    "published {} but could not sync its parent directory: {err}",
                    target.display()
                )
            })?;
        Ok(())
    })();
    let cleanup = fs::remove_dir_all(&staging);
    result?;
    cleanup.map_err(|err| {
        format!(
            "published {} but could not remove {}: {err}",
            target.display(),
            staging.display()
        )
    })?;
    log::debug!("Published card database {}", target.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::access::card as card_records;
    use crate::storage::access::profiles as profile_records;
    use std::sync::Barrier;

    #[test]
    fn isdp_allocation_wraps_past_the_last_occupied_slot() {
        let db = Store::in_memory().unwrap();

        let first = available_isdp_aid(&db, 0, |_| true).unwrap().unwrap();
        assert_eq!(
            first,
            [0xa0, 0, 0, 5, 0x59, 0x10, 0x10, 0xff, 0xff, 0xff, 0xff, 0x89, 0, 0, 0x10, 0]
        );
        let last_hint = u64::from(u16::MAX - 0x10);
        let last = available_isdp_aid(&db, last_hint, |_| true)
            .unwrap()
            .unwrap();
        assert_eq!(&last[13..], &[0xff, 0xff, 0]);
        for (index, aid) in [first.as_slice(), last.as_slice(), &first[..12]]
            .into_iter()
            .enumerate()
        {
            db.seed_profile(&[index as u8; 10], aid);
        }
        let next = available_isdp_aid(&db, last_hint, |_| true)
            .unwrap()
            .unwrap();
        assert_eq!(&next[13..], &[0, 0x11, 0]);
        db.execute(profile_records::REMOVE_PROFILES_BY_AID, [first.as_slice()])
            .unwrap();
        assert_eq!(
            available_isdp_aid(&db, last_hint, |_| true).unwrap(),
            Some(first)
        );
    }

    #[test]
    fn isdp_allocation_scans_a_dense_prefix_once_and_skips_conflicting_aids() {
        let db = Store::in_memory().unwrap();

        let aid = |index| vesta_card::isdp_aid(vesta_card::FIRST_ISDP_SLOT + index).unwrap();
        {
            let tx = db.transaction().unwrap();
            for index in (0..1000u16).chain([1001, 1003]) {
                let mut id = [0; 10];
                id[..2].copy_from_slice(&index.to_be_bytes());
                db.seed_profile(&id, &aid(index));
            }
            tx.commit().unwrap();
        }
        let before = db.operation_count();
        let found = available_isdp_aid(&db, 0, |id| *id != aid(1000)).unwrap();
        assert_eq!(found, Some(aid(1002)));
        assert_eq!(db.operation_count() - before, 1);
    }

    #[test]
    fn failed_init_can_be_retried_and_concurrent_initialisers_cannot_replace_a_card() {
        let parent = std::env::temp_dir().join(format!("vesta-publish-{}", std::process::id()));
        fs::create_dir(&parent).unwrap();
        let target = parent.join("vesta.redb");
        assert!(publish(&target, |db| {
            db.execute(card_records::INSERT_FACTORY_RAT, [])?;
            assert!(!target.exists());
            Err("interrupted".into())
        })
        .is_err());
        assert_eq!(parent.read_dir().unwrap().count(), 0);
        let barrier = Barrier::new(2);
        std::thread::scope(|scope| {
            let start = |id| {
                barrier.wait();
                publish(&target, |db| {
                    db.execute(card_records::INSERT_CARD_BY_EID, [[id; 16]])?;
                    Ok(())
                })
                .is_ok()
            };
            let first = scope.spawn(move || start(1));
            let other_won = start(2);
            assert_ne!(first.join().unwrap(), other_won);
            let db = Store::open(&target).unwrap();
            let id: [u8; 16] = db
                .query_row(card_records::CARD_EID, [], |row| row.get(0))
                .unwrap();
            assert_eq!(id, if other_won { [2; 16] } else { [1; 16] });
        });
        assert_eq!(parent.read_dir().unwrap().count(), 1);
        fs::remove_dir_all(parent).unwrap();
    }
}
