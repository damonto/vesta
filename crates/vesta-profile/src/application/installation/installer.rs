//! Live Java Card installation. No part of journal replay enters this module.
use super::*;

pub(super) struct Installer<'a> {
    pub(super) session: AppletSession<'a>,
    pub(super) online: bool,
}

impl Installer<'_> {
    /// RE §11.2 selects the new instance before it joins the registry. Run its
    /// constructor under the package lock, then release it before processData.
    pub(super) fn initialize(
        self,
        applet: &Applet,
        peers: &[Applet],
        parameters: crate::jcvm::InstallParameters<'_>,
        personalization: Option<&[u8]>,
    ) -> Result<()> {
        let active = applet.context_active(self.session);
        if active && applet.package.multi_callbacks.is_none() {
            return Err(Error::Conflict);
        }
        self.construct(applet, peers, parameters, active)?;
        if !active {
            // The package and its existing peers were cleared under the lock.
            applet.clear_deselect_instance();
        }
        // Live GP installations always need an initial snapshot, including
        // cards without an entropy source and installers that change no fields.
        applet.dirty.set(applet.entropy.is_some() || self.online);
        if let Some(blocks) = personalization {
            self.personalize(applet, peers, blocks)?;
        }
        Ok(())
    }

    fn construct(
        &self,
        applet: &Applet,
        peers: &[Applet],
        parameters: crate::jcvm::InstallParameters<'_>,
        active: bool,
    ) -> Result<()> {
        let statics = applet.statics.access();
        let package = &applet.package;
        let mut environment = applet.environment(self.session, &statics);
        environment.peer_applets = peers;
        environment.set_instance_memory(applet.quota, self.session.instance_memory);
        environment.installing_package = Some((applet.current, package));
        // Before registration only a Global Service Application may set its state.
        environment.content_state = applet.global_services().map(|_| &applet.content_state);
        environment.context_active = false;
        Self::check_memory(applet, &environment)?;

        // A constructor can modify shared statics outside a Java Card transaction.
        // Restore the old image on failure, including a rejected registration.
        let saved: Vec<_> = statics.values.iter().map(Cell::get).collect();
        let dirty = statics.dirty.get();
        let saved_arrays = statics.arrays.borrow().clone();
        let result = package
            .installer
            .install(
                package.constructor.as_ref(),
                environment,
                &package.program,
                InstanceFields {
                    slots: &applet.fields,
                    arrays: &mut applet.execution_arrays(&statics).arrays,
                    engines: &mut applet.engines.borrow_mut(),
                    objects: &mut applet.objects.borrow_mut(),
                    pins: &mut applet.pins.borrow_mut(),
                },
                parameters,
            )
            .and_then(|registered| {
                if registered != applet.aid() {
                    return Err(Error::Conflict);
                }
                // Online GP INSTALL requires all TS 102 241 entries to be initialized.
                // SAIP PE-Application-6 permits unused slots.
                if self.online && !applet.menu.complete() {
                    return Err(Error::Encoding);
                }
                Ok(())
            });
        if result.is_err() {
            for (slot, value) in statics.values.iter().zip(saved) {
                slot.set(value);
            }
            statics.arrays.replace(saved_arrays);
            statics.dirty.set(dirty);
        }
        if !active {
            applet.statics.clear_deselect_context(&statics, peers);
        }
        result
    }

    fn check_memory(applet: &Applet, environment: &AppletEnvironment<'_>) -> Result<()> {
        if let Some(available) = environment
            .available_memory
            .filter(|_| applet.quota.specified())
        {
            let domain = applet.grant.limit();
            let available = LoadMemory {
                nonvolatile: domain.nonvolatile.unwrap_or_else(|| {
                    available
                        .nonvolatile
                        .saturating_sub(environment.file_growth)
                }),
                volatile: domain.volatile.unwrap_or(available.volatile),
            };
            available.checked_sub(applet.quota.charge(LoadMemory {
                nonvolatile: u32::from(applet.package.storage_cells) * 2,
                volatile: 0,
            }))?;
        }
        Ok(())
    }

    fn personalize(&self, applet: &Applet, peers: &[Applet], blocks: &[u8]) -> Result<()> {
        let package = &applet.package;
        let callback = package.process_data.ok_or(Error::RequiredRuntime)?;
        process_blocks(blocks, |block| {
            let statics = applet.statics.access();
            let mut environment = applet.personalization_environment(self.session, &statics);
            environment.peer_applets = peers;
            environment.set_instance_memory(applet.quota, self.session.instance_memory);
            environment.installing_package = Some((applet.current, package));
            package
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
            Ok(())
        })
    }
}
