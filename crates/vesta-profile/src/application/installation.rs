//! Validate and install SAIP application instances.
use super::*;

/// Check every declared state before linking code or skipping optional instances.
/// TCA §8.7.3 applies GP table 11-4 to PE-Application.
pub(crate) fn validate_profile_states(
    mut fields: &[u8],
    position: &mut crate::PePosition,
    version: crate::PackageVersion,
) -> Result<()> {
    if fields.first() == Some(&0xa1) {
        required(&mut fields, 0xa1)?;
    }
    if fields.first() == Some(&0xa2) {
        let mut instances = required(&mut fields, 0xa2)?;
        while !instances.is_empty() {
            let mut instance = required(&mut instances, 0x30)?;
            while !instance.is_empty() {
                let (tag, value) = crate::take(&mut instance)?;
                if tag == 0xb0 && version == crate::PackageVersion::V2 {
                    position.mark(value);
                    return Err(Error::Unsupported);
                }
                if tag == 0x83 {
                    let [state] = value else {
                        return Err(Error::Encoding);
                    };
                    if ContentState::parse(*state).is_none() {
                        position.mark(value);
                        return Err(Error::Conflict);
                    }
                }
            }
        }
    }
    Ok(())
}

// A supplied ARA-M CAP can use the standard identifiers. EA describes a
// Toolkit instance whose callbacks must be checked and run by the VM.
fn native_ara(package: &[u8], class: &[u8], aid: &[u8], mut parameters: &[u8]) -> Result<bool> {
    if package != &ARA_M_AID[..8] || class != ARA_M_AID || aid != ARA_M_AID {
        return Ok(false);
    }
    while !parameters.is_empty() {
        if crate::take(&mut parameters)?.0 == 0xea {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Identify every non-native class named by a processData field before running
/// the first instance's constructor. A missing callback discards the entire PE.
fn has_personalization(
    mut fields: &[u8],
    matches_class: impl Fn(&[u8], &[u8]) -> bool,
) -> Result<bool> {
    if fields.first() == Some(&0xa1) {
        required(&mut fields, 0xa1)?;
    }
    if !fields.is_empty() {
        let mut instances = required(&mut fields, 0xa2)?;
        while !instances.is_empty() {
            let mut instance = required(&mut instances, 0x30)?;
            let package = required(&mut instance, 0x4f)?;
            let class = required(&mut instance, 0x4f)?;
            let aid = required(&mut instance, 0x4f)?;
            if native_ara(package, class, aid, instance)? {
                continue;
            }
            while !instance.is_empty() {
                if crate::take(&mut instance)?.0 == 0x30 && matches_class(package, class) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

pub(crate) fn install<'sd>(
    mut fields: &[u8],
    mandated: bool,
    installation: crate::Installation<'_>,
    domains: impl Iterator<Item = crate::security_domain::SecurityDomain<'sd>> + Clone,
    packages: &mut Vec<LoadPackage>,
    applets: &mut Vec<Applet>,
    mut implicit_apps: Option<&mut crate::security_domain::ImplicitApplications>,
) -> Result<Option<InstalledAra>> {
    validate_fields(fields, 0)?;
    let original_fields = fields;
    let original_packages = packages.len();
    if fields.first() == Some(&0xa1) {
        let mut block = required(&mut fields, 0xa1)?;
        let expected = required(&mut block, 0x4f)?;
        let owner = association(&mut block, domains.clone(), false)?;
        // TCA §8.7.2 orders the three optional load limits.
        let limits = block;
        for tag in [0xc6, 0xc7, 0xc8] {
            if block.first() == Some(&tag) {
                required(&mut block, tag.into())?;
            }
        }
        if installation.mode.is_profile() {
            let memory = match installation.mode {
                InstallMode::AdmitProfile(Some(memory)) => memory,
                _ => crate::security_domain::LoadMemory {
                    nonvolatile: u32::MAX,
                    volatile: u32::MAX,
                },
            };
            memory.check(&limits[..limits.len() - block.len()])?;
        }
        let hash = (block.first() == Some(&0xc1))
            .then(|| required(&mut block, 0xc1))
            .transpose()?;
        if !block.is_empty() && block.first() != Some(&0xc4) {
            return Err(Error::Unsupported);
        }
        let raw = required(&mut block, 0xc4)?;
        if !block.is_empty() {
            return Err(Error::Encoding);
        }
        if installation.mode.is_profile()
            && hash.is_some_and(|digest| !crate::security_domain::load_hash_matches(digest, raw))
        {
            return Err(Error::Conflict);
        }
        let retired = packages
            .iter()
            .filter(|p| p.logically_deleted)
            .map(|p| p.aid.as_slice())
            .collect::<alloc::collections::BTreeSet<_>>();
        if !retired.is_empty() {
            crate::cap::check_import_access(raw, &retired)?;
        }
        match PackageCode::link(raw, packages) {
            Ok((aid, version, code)) => {
                if aid != expected || packages.iter().any(|p| p.aid == expected) {
                    return Err(Error::Conflict);
                }
                // GP §6.5.1.1 also reserves the AIDs of native Profile applications.
                if installation.mode.is_profile()
                    && (aid == ARA_M_AID
                        || domains.clone().any(|sd| sd.aid == aid)
                        || installation.session.writable_files.is_some_and(|files| {
                            let storage = files.borrow_files();
                            let tree = files.view(&storage);
                            tree.adf(&aid).is_some()
                                || tree.provisioning().iter().any(|record| {
                                    record.rfm_instance().is_some_and(|rfm| rfm.aid == aid)
                                })
                        }))
                {
                    return Err(Error::DuplicateApplication);
                }
                // JCVM §4.2.2 assigns distinct AIDs to packages and applets.
                if applets.iter().any(|app| app.aid() == aid)
                    || packages.iter().any(|p| {
                        p.module_aids.contains(&aid)
                            || code
                                .modules()
                                .iter()
                                .any(|m| p.aid == m.class || p.module_aids.contains(&m.class))
                    })
                {
                    return Err(Error::Conflict);
                }
                if packages.len() >= MAX_PROFILE_PACKAGES {
                    return Err(Error::Limit);
                }
                packages.push(LoadPackage {
                    aid,
                    version,
                    security_domain: owner.map(Vec::from),
                    logically_deleted: false,
                    extraditions: Vec::new(),
                    module_aids: code.modules().iter().map(|m| m.class.clone()).collect(),
                    code,
                    statics: Default::default(),
                });
            }
            Err(Error::Unsupported) if !mandated => (),
            Err(e) => return Err(e),
        }
        if fields.is_empty() {
            return Ok(None);
        }
    }
    if has_personalization(original_fields, |package, class| {
        !packages.iter().any(|p| {
            p.aid == package
                && p.code
                    .modules()
                    .iter()
                    .any(|m| m.class == class && m.process_data.is_some())
        })
    })? {
        packages.truncate(original_packages);
        return Err(Error::RequiredRuntime);
    }
    let mut instances = required(&mut fields, 0xa2)?;
    if !fields.is_empty() || instances.is_empty() {
        return Err(Error::Encoding);
    }
    let mut result = None;
    while !instances.is_empty() {
        let mut instance = required(&mut instances, 0x30)?;
        let package = required(&mut instance, 0x4f)?;
        let class = required(&mut instance, 0x4f)?;
        let aid = required(&mut instance, 0x4f)?;
        if installation.mode.is_profile()
            && instance.first() != Some(&0x4f)
            && domains.clone().next().is_some_and(|sd| sd.life_cycle != 15)
        {
            return Err(Error::DomainNotPersonalized);
        }
        let (mut instance, provider) = if installation.mode.is_profile() {
            split_profile_provider(instance)?
        } else {
            (instance, None)
        };
        if !native_ara(package, class, aid, instance)? {
            if let Some((linked, statics)) = packages
                .iter()
                .find(|p| !p.logically_deleted && p.aid == package)
                .and_then(|p| {
                    Some((
                        p.code.modules().iter().find(|m| m.class == class)?,
                        &p.statics,
                    ))
                })
            {
                if !(5..=16).contains(&aid.len())
                    || applets.iter().any(|a| a.aid() == aid)
                    || packages.iter().any(|p| p.aid == aid)
                {
                    return Err(Error::Conflict);
                }
                // A native static must never resolve into a different instance's heap.
                if !linked.interfaces.native_static_roots.is_empty()
                    && applets.iter().any(|a| a.package_aid() == package)
                {
                    return Err(Error::Unsupported);
                }
                let owner = association(&mut instance, domains.clone(), true)?;
                let privileges = if instance.first() == Some(&0x82) {
                    required(&mut instance, 0x82)?
                } else {
                    &[]
                };
                let reset = implicit_apps.is_none() && matches!(privileges, [4] | [4, 0 | 1, 0]);
                let global = matches!(privileges, [0 | 4, 1, 0]);
                let plain_instance = matches!(privileges, [0] | [0, 0 | 1, 0]) || reset;
                let state = if instance.first() == Some(&0x83) {
                    let [state] = required(&mut instance, 0x83)? else {
                        return Err(Error::Encoding);
                    };
                    *state
                } else {
                    7
                };
                if reset
                    && (state != 7
                        || !domains
                            .clone()
                            .next()
                            .is_some_and(|sd| sd.has_card_reset_privilege()))
                {
                    return Err(Error::Conflict);
                }
                if let Some(content_state) = ContentState::parse(state)
                    .filter(|_| plain_instance && instance.first() == Some(&0xc9))
                {
                    let params = required(&mut instance, 0xc9)?;
                    if params.len() > 127 {
                        if mandated {
                            return Err(Error::Unsupported);
                        }
                        continue;
                    }
                    let policy = installation.parameter_dap;
                    let dynamic = matches!(installation.parameter_dap, DapPolicy::Online(_))
                        || matches!(installation.mode, InstallMode::ReplayRecord);
                    let system = if implicit_apps.is_some() || dynamic {
                        match crate::security_domain::ApplicationSystemParameters::take(
                            &mut instance,
                        ) {
                            Err(Error::Unsupported) if !mandated => continue,
                            result => result?,
                        }
                    } else {
                        None
                    };
                    let declared = system.as_ref().and_then(|s| s.global_services);
                    if declared.is_some() && !global {
                        return Err(Error::Conflict);
                    }
                    let service_directory: Shared<ServiceDirectory> = applets
                        .iter()
                        .map(|app| app.service_directory[app.current].clone())
                        .chain(core::iter::once(global.then(|| {
                            Shared::new(GlobalServices {
                                declared: declared
                                    .unwrap_or_default()
                                    .iter()
                                    .copied()
                                    .map(u16::from_be_bytes)
                                    .collect(),
                                unique: Default::default(),
                            })
                        })))
                        .collect();
                    let quota = system.as_ref().map(|s| s.quota).unwrap_or_default();
                    let channel = system
                        .as_ref()
                        .and_then(|s| s.implicit)
                        .map(crate::security_domain::contact_implicit_channel)
                        .transpose();
                    let channel = match channel {
                        Err(Error::Unsupported) if !mandated => continue,
                        result => result?.flatten(),
                    };
                    let sim = system.as_ref().and_then(|s| s.sim);
                    let mut uicc = instance;
                    let mut process_data = None;
                    {
                        if instance.first() == Some(&0xea) {
                            required(&mut instance, 0xea)?;
                        }
                        uicc = &uicc[..uicc.len() - instance.len()];
                        if instance.first() == Some(&0x30) {
                            let data = required(&mut instance, 0x30)?;
                            if data.is_empty() {
                                return Err(Error::Encoding);
                            }
                            process_data = Some(data);
                        }
                        if !instance.is_empty() {
                            if mandated {
                                return Err(Error::Unsupported);
                            }
                            continue;
                        }
                    }
                    let parameters = match sim {
                        Some(_)
                            if !uicc.is_empty() || matches!(policy, DapPolicy::Online(Some(_))) =>
                        {
                            Err(Error::Encoding)
                        }
                        Some(params) => sim_parameters(params, true)
                            .map(|(toolkit, access)| (Some(toolkit), access)),
                        None => uicc_parameters(uicc, aid, policy, true),
                    };
                    let (mut toolkit, file_access) = match parameters {
                        Err(Error::Unsupported) if !mandated => continue,
                        result => result?,
                    };
                    if let Some(config) = toolkit.as_mut().filter(|config| config.priority == 0) {
                        if !installation.mode.is_profile() {
                            return Err(Error::Encoding);
                        }
                        // ETSI TS 102 226 §8.2.1.3.2.6 reserves 00. For SAIP
                        // compatibility Vesta schedules it at 01 (highest), both
                        // on installation and on relink. Only the effective
                        // priority changes; EA/80 retains its original bytes.
                        config.priority = 1;
                    }
                    if linked.interfaces.sim_view_class.is_some() && sim.is_none() {
                        return Err(Error::Encoding);
                    }
                    if let Some(config) = &mut toolkit {
                        config.routing.apply_instance_aid(aid);
                        config.routing.validate_targets(
                            applets,
                            installation.session.writable_files,
                            domains.clone(),
                        )?;
                    }
                    // TS 102 226 §8.2.1.3.2 requires the parameters of the
                    // Toolkit API used by the instance (SIM CA or UICC EA/80).
                    if (linked.toolkit_getter.is_some()
                        || linked
                            .interfaces
                            .toolkit_interface
                            .is_some_and(|interface| {
                                linked
                                    .interfaces
                                    .implementations
                                    .contains_key(&(None, interface))
                            }))
                        && (toolkit.is_none()
                            || sim.is_some() != linked.interfaces.toolkit_package.is_none())
                    {
                        return Err(Error::Encoding);
                    }
                    if applets.len() >= MAX_APPLETS {
                        return Err(Error::Limit);
                    }
                    let exclusive_events = crate::toolkit_identifiers::ExclusiveEvents::new(
                        applets.first().map(|app| &app.exclusive_events),
                        2,
                    );
                    let timers = crate::toolkit_identifiers::Timers::new(
                        applets.first().map(|app| &app.timers),
                        toolkit.as_ref().map_or(0, |p| p.timers),
                    );
                    let services = crate::toolkit_identifiers::Services::new(
                        applets.first().map(|app| &app.services),
                        toolkit.as_ref().map_or(0, |p| p.services),
                    );
                    let menu = crate::toolkit_menu::Menu::reserve(
                        applets.iter().map(|app| &app.menu),
                        toolkit.as_ref().map_or(&[][..], |p| p.menus.as_slice()),
                        toolkit.as_ref().map_or(0, |p| p.max_text),
                    )?;
                    let bip = BipChannels::new(toolkit.as_ref().map_or(0, |p| p.channels));
                    let watches = Default::default();
                    let poll_request = Cell::new(0);
                    let account = installation
                        .grants
                        .map(|ledger| ledger.java_grant(owner, domains.clone()))
                        .transpose()?
                        .unwrap_or_default();
                    let grant = AppletGrant::new(account);
                    let field_bytes = u32::from(linked.storage_cells) * 2;
                    grant.settle(quota.charge(LoadMemory {
                        nonvolatile: field_bytes,
                        volatile: 0,
                    }))?;
                    if quota.nonvolatile.is_some_and(|n| n < field_bytes) {
                        return Err(Error::InsufficientMemory);
                    }
                    let fields = alloc::vec![Cell::new(0);linked.storage_cells.into()];
                    let arrays = RefCell::new(
                        linked
                            .interfaces
                            .static_arrays
                            .iter()
                            .map(crate::jcvm::StaticArray::heap_view)
                            .collect(),
                    );
                    let mut engines = Vec::new();
                    let mut objects = Vec::new();
                    let mut pins = Vec::new();
                    let current = applets.len();
                    let mut shareable_servers = applets
                        .last()
                        .map(|a| a.shareable_servers)
                        .unwrap_or_default();
                    shareable_servers.register(
                        current,
                        linked.shareable_getter.is_some(),
                        linked.multi_callbacks.is_some(),
                    );
                    let aids: Shared<[Vec<u8>]> = applets
                        .iter()
                        .map(|a| a.aid().into())
                        .chain(core::iter::once(aid.into()))
                        .collect();
                    let shared = statics
                        .get()
                        .cloned()
                        .unwrap_or_else(|| SharedStatics::new(&linked.initial_statics));
                    let life_cycle = Cell::new(content_state);
                    if installation.mode.is_live() {
                        if linked.multi_callbacks.is_none()
                            && installation
                                .session
                                .other_channels
                                .iter()
                                .flatten()
                                .any(|&id| {
                                    applets
                                        .get(id)
                                        .is_some_and(|app| app.package_aid() == package)
                                })
                        {
                            return Err(Error::Conflict);
                        }
                        let statics = shared.access();
                        // A failed constructor may already have written package statics
                        // outside a Java Card transaction. Keep these writes private
                        // until installation succeeds.
                        let saved: Vec<_> = statics.values.iter().map(Cell::get).collect();
                        let dirty = statics.dirty.get();
                        let saved_arrays = statics.arrays.borrow().clone();
                        let mut environment = AppletEnvironment {
                            service_directory: &service_directory,
                            card_reset_privilege: reset,
                            content_state: global.then_some(&life_cycle),
                            toolkit_priority: toolkit.as_ref().map_or(u8::MAX, |p| p.priority),
                            grant: Some(&grant),
                            toolkit_has_tar: toolkit
                                .as_ref()
                                .is_some_and(|t| !t.routing.addresses.is_empty()),
                            watches: Some(&watches),
                            exclusive_events: Some(&exclusive_events),
                            timers: Some(&timers),
                            services: Some(&services),
                            bip: Some(&bip),
                            menu: Some(&menu),
                            poll_request: Some(&poll_request),
                            peer_applets: applets,
                            quota,
                            suci_owner: owner,
                            gp_domain: owner.or_else(|| domains.clone().next().map(|sd| sd.aid)),
                            // RE §11.2 selects the new applet during install(). Its
                            // instance joins the directory after the callback returns.
                            volatile_array_contexts: shared.context_members(applets)
                                | (1_u64 << current),
                            installing_package: Some((current, linked)),
                            shareable_servers,
                            file_access: Some(&file_access),
                            ..linked.environment(
                                installation.session,
                                &aids,
                                current,
                                &statics,
                                installation.entropy,
                            )
                        };
                        environment
                            .set_instance_memory(quota, installation.session.instance_memory);
                        if let Some(available) =
                            environment.available_memory.filter(|_| quota.specified())
                        {
                            let domain = grant.limit();
                            let available = LoadMemory {
                                nonvolatile: domain.nonvolatile.unwrap_or_else(|| {
                                    available
                                        .nonvolatile
                                        .saturating_sub(environment.file_growth)
                                }),
                                volatile: domain.volatile.unwrap_or(available.volatile),
                            };
                            available.checked_sub(quota.charge(
                                crate::security_domain::LoadMemory {
                                    nonvolatile: field_bytes,
                                    volatile: 0,
                                },
                            ))?;
                        }
                        let installed = linked.installer.install(
                            linked.constructor.as_ref(),
                            environment,
                            &linked.program,
                            InstanceFields {
                                slots: &fields,
                                arrays: &mut ArrayView::new(arrays.borrow_mut(), linked, &statics)
                                    .arrays,
                                engines: &mut engines,
                                objects: &mut objects,
                                pins: &mut pins,
                            },
                            crate::jcvm::InstallParameters {
                                aid,
                                privileges,
                                application: params,
                            },
                        );
                        // A live GP INSTALL enforces the applet's TS 102 241 obligation
                        // to initialize all loaded entries. The TCA SAIP installer also
                        // accepts applets with unused slots (PE-Application-6).
                        let installed = installed.and_then(|registered| {
                            if registered != aid {
                                return Err(Error::Conflict);
                            }
                            if matches!(installation.parameter_dap, DapPolicy::Online(_))
                                && !menu.complete()
                            {
                                Err(Error::Encoding)
                            } else {
                                Ok(())
                            }
                        });
                        if let Err(error) = installed {
                            for (slot, value) in statics.values.iter().zip(saved) {
                                slot.set(value);
                            }
                            statics.arrays.replace(saved_arrays);
                            statics.dirty.set(dirty);
                            return Err(error);
                        }
                    }
                    let peer_classes = applets
                        .iter()
                        .map(|a| ShareableAppletClass::of(&a.package))
                        .chain(core::iter::once(ShareableAppletClass::of(linked)))
                        .collect();
                    let applet = Applet {
                        card_reset: reset,
                        service_directory,
                        grant,
                        quota,
                        gp_records: InstanceRecords::default(),
                        heap_pin: Shared::new(()),
                        peer_collection_pending: Cell::new(false),
                        peer_classes,
                        t0: RefCell::default(),
                        suspended: RefCell::default(),
                        poll_request,
                        menu,
                        file_access,
                        watches,
                        exclusive_events,
                        timers,
                        services,
                        bip,
                        toolkit_priority: toolkit.as_ref().map_or(u8::MAX, |p| p.priority),
                        toolkit_routing: toolkit.map(|t| t.routing).unwrap_or_default(),
                        security_domain: owner.map(Vec::from),
                        default_security_domain: if owner.is_none() {
                            domains.clone().next().map(|sd| sd.aid.to_vec())
                        } else {
                            None
                        },
                        provider: provider.map(Vec::from),
                        entropy: installation.entropy,
                        statics: shared,
                        aids,
                        current,
                        context_members: 0,
                        shareable_servers,
                        initial_state: content_state,
                        content_state: life_cycle,
                        package: linked.clone(),
                        fields,
                        arrays,
                        engines: RefCell::new(engines),
                        objects: RefCell::new(objects),
                        pins: RefCell::new(pins),
                        dirty: Cell::new(
                            installation.entropy.is_some() && installation.mode.is_live(),
                        ),
                    };
                    if let Some(mut blocks) = process_data {
                        let callback = linked.process_data.ok_or(Error::RequiredRuntime)?;
                        while !blocks.is_empty() {
                            let block = required(&mut blocks, 4)?;
                            if installation.mode.is_live() {
                                let statics = applet.statics.access();
                                let mut environment = applet
                                    .personalization_environment(installation.session, &statics);
                                environment.peer_applets = applets;
                                environment.set_instance_memory(
                                    quota,
                                    installation.session.instance_memory,
                                );
                                environment.installing_package = Some((current, linked));
                                linked
                                    .program
                                    .personalize(
                                        callback,
                                        block,
                                        0,
                                        InstanceFields {
                                            slots: &applet.fields,
                                            arrays: &mut applet.execution_arrays(&statics).arrays,
                                            engines: &mut applet.engines.borrow_mut(),
                                            objects: &mut applet.objects.borrow_mut(),
                                            pins: &mut applet.pins.borrow_mut(),
                                        },
                                        &applet.dirty,
                                        environment,
                                    )
                                    .map_err(|_| Error::Encoding)?;
                            }
                        }
                    }
                    if applet.grant.limit() != DomainGrant::default() {
                        applet.grant.settle(applet.allocated_or_reserved_memory())?;
                    }
                    applet.collect_objects();
                    applet.clear_deselect_memory();
                    if let Some(registry) =
                        implicit_apps.as_deref_mut().filter(|_| system.is_some())
                    {
                        registry.record_profile_parameter(
                            aid,
                            channel,
                            domains.clone().next().map(|sd| sd.aid),
                        )?;
                    }
                    statics.get_or_init(|| applet.statics.clone());
                    applets.push(applet);
                    continue;
                }
            }
            if mandated {
                return Err(Error::Unsupported);
            }
            continue;
        }
        if result.is_some() {
            return Err(Error::Conflict);
        }
        let owner = association(&mut instance, domains.clone(), true)?;
        if instance.first() != Some(&0x82) {
            return Err(Error::Unsupported);
        }
        let privileges = required(&mut instance, 0x82)?;
        if !matches!(privileges, [0] | [0, 0, 0]) {
            return Err(Error::Unsupported);
        }
        if instance.first() == Some(&0x83) && required(&mut instance, 0x83)? != [7] {
            return Err(Error::Unsupported);
        }
        let params = required(&mut instance, 0xc9)?;
        if !matches!(params, [] | [0])
            && !(params == [0xff]
                && instance.first() == Some(&0x30)
                && installation.mode.is_profile())
        {
            return Err(Error::Unsupported);
        }
        let system = if implicit_apps.is_some() {
            crate::security_domain::ApplicationSystemParameters::take(&mut instance)?
        } else {
            None
        };
        let quota = system.as_ref().map(|s| s.quota).unwrap_or_default();
        if system
            .as_ref()
            .is_some_and(|s| s.sim.is_some() || s.global_services.is_some())
        {
            return Err(Error::Unsupported);
        }
        let rules = if instance.is_empty() {
            RuleSet::default()
        } else {
            crate::ara::personalisation(required(&mut instance, 0x30)?)?
        };
        if !instance.is_empty() {
            return Err(Error::Unsupported);
        }
        if let (Some(system), Some(registry)) = (system, implicit_apps.as_deref_mut()) {
            registry.record_profile_parameter(
                aid,
                system
                    .implicit
                    .map(crate::security_domain::contact_implicit_channel)
                    .transpose()?
                    .flatten(),
                domains.clone().next().map(|sd| sd.aid),
            )?;
        }
        result = Some(InstalledAra {
            provider: provider.map(Vec::from),
            quota,
            rules,
            domain: owner.map(Vec::from),
        });
    }
    Ok(result)
}
