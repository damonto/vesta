//! Link load files and allocate instance state shared by installation and recovery.
use super::*;
use crate::security_domain::{ImplicitApplications, SecurityDomain};

pub(super) struct Linker<'a, D> {
    pub(super) installation: crate::Installation<'a>,
    pub(super) domains: D,
    pub(super) mandated: bool,
    pub(super) profile_parameters: bool,
}

/// No installer or personalization callback has run on this instance.
pub(super) struct LinkedApplet<'a> {
    pub(super) applet: Applet,
    pub(super) statics: &'a core::cell::OnceCell<SharedStatics>,
    pub(super) parameters: crate::jcvm::InstallParameters<'a>,
    pub(super) process_data: Option<&'a [u8]>,
    pub(super) system_parameters: bool,
    pub(super) channel: Option<u8>,
}

impl<'sd, D: Iterator<Item = SecurityDomain<'sd>> + Clone> Linker<'_, D> {
    pub(super) fn load_package(
        &self,
        mut block: &[u8],
        packages: &mut Vec<LoadPackage>,
        applets: &[Applet],
    ) -> Result<()> {
        let installation = self.installation;
        let domains = &self.domains;
        let mandated = self.mandated;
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
        Ok(())
    }

    pub(super) fn native_ara(
        &self,
        mut instance: &[u8],
        aid: &[u8],
        implicit_apps: Option<&mut ImplicitApplications>,
    ) -> Result<InstalledAra> {
        let installation = self.installation;
        let domains = &self.domains;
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
        let rules = if instance.first() == Some(&0x30) {
            crate::ara::personalisation(required(&mut instance, 0x30)?)?
        } else {
            RuleSet::default()
        };
        let provider = instance::finish_install(instance, installation.mode)?;
        if let (Some(system), Some(registry)) = (system, implicit_apps) {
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
        Ok(InstalledAra {
            provider: provider.map(Vec::from),
            quota,
            rules,
            domain: owner.map(Vec::from),
        })
    }

    fn unsupported<T>(&self) -> Result<Option<T>> {
        if self.mandated {
            Err(Error::Unsupported)
        } else {
            Ok(None)
        }
    }

    pub(super) fn link_applet<'a>(
        &self,
        package: &[u8],
        class: &[u8],
        aid: &'a [u8],
        mut instance: &'a [u8],
        packages: &'a [LoadPackage],
        applets: &[Applet],
    ) -> Result<Option<LinkedApplet<'a>>> {
        let installation = self.installation;
        let domains = &self.domains;
        let mandated = self.mandated;
        let Some((linked, statics)) = packages
            .iter()
            .find(|p| !p.logically_deleted && p.aid == package)
            .and_then(|p| {
                Some((
                    p.code.modules().iter().find(|m| m.class == class)?,
                    &p.statics,
                ))
            })
        else {
            return self.unsupported();
        };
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
        let reset = !self.profile_parameters && matches!(privileges, [4] | [4, 0 | 1, 0]);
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
        let Some(content_state) = ContentState::parse(state)
            .filter(|_| plain_instance && instance.first() == Some(&0xc9))
        else {
            return self.unsupported();
        };
        let params = required(&mut instance, 0xc9)?;
        if params.len() > 127 {
            return self.unsupported();
        }
        let policy = installation.parameter_dap;
        let dynamic = matches!(installation.parameter_dap, DapPolicy::Online(_))
            || matches!(installation.mode, InstallMode::ReplayRecord);
        let system = if self.profile_parameters || dynamic {
            match crate::security_domain::ApplicationSystemParameters::take(&mut instance) {
                Err(Error::Unsupported) if !mandated => return Ok(None),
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
            Err(Error::Unsupported) if !mandated => return Ok(None),
            result => result?.flatten(),
        };
        let sim = system.as_ref().and_then(|s| s.sim);
        let start = instance;
        if instance.first() == Some(&0xea) {
            required(&mut instance, 0xea)?;
        }
        let uicc = &start[..start.len() - instance.len()];
        let process_data = if instance.first() == Some(&0x30) {
            let data = required(&mut instance, 0x30)?;
            if data.is_empty() {
                return Err(Error::Encoding);
            }
            Some(data)
        } else {
            None
        };
        let provider = match instance::finish_install(instance, installation.mode) {
            Err(Error::Unsupported) if !mandated => return Ok(None),
            result => result?,
        };
        let parameters = match sim {
            Some(_) if !uicc.is_empty() || matches!(policy, DapPolicy::Online(Some(_))) => {
                Err(Error::Encoding)
            }
            Some(params) => {
                sim_parameters(params, true).map(|(toolkit, access)| (Some(toolkit), access))
            }
            None => uicc_parameters(uicc, aid, policy, true),
        };
        let (mut toolkit, file_access) = match parameters {
            Err(Error::Unsupported) if !mandated => return Ok(None),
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
            && (toolkit.is_none() || sim.is_some() != linked.interfaces.toolkit_package.is_none())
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

        let context_members = shared.context_members(applets) | (1_u64 << current);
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
            poll_request: Cell::new(0),
            menu,
            file_access,
            watches: Default::default(),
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
            context_members,
            shareable_servers,
            initial_state: content_state,
            content_state: Cell::new(content_state),
            package: linked.clone(),
            fields,
            arrays,
            engines: RefCell::default(),
            objects: RefCell::default(),
            pins: RefCell::default(),
            dirty: Cell::new(false),
        };
        Ok(Some(LinkedApplet {
            applet,
            statics,
            parameters: crate::jcvm::InstallParameters {
                aid,
                privileges,
                application: params,
            },
            process_data,
            system_parameters: system.is_some(),
            channel,
        }))
    }
}
