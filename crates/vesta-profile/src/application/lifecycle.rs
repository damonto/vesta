//! Applet selection, APDU processing, personalization and removal.
use super::*;

impl Applet {
    // Profile-only callers may supply siblings without mounting writable files.
    fn end_selection(&self, session: AppletSession<'_>, statics: &StaticFields, applets: &[Self]) {
        if self.context_active(session) {
            return;
        }
        // Explicit slices contain the target but may start at a nonzero slot.
        let peers = if applets.is_empty() {
            session
                .writable_files
                .map(|files| files.applets())
                .filter(|apps| {
                    apps.get(self.current)
                        .is_some_and(|app| core::ptr::eq(app, self))
                })
                .unwrap_or(core::slice::from_ref(self))
        } else {
            applets
        };
        self.statics.clear_deselect_context(statics, peers);
    }

    /// Selection by MANAGE CHANNEL calls the selection callback without process().
    pub fn select_on_channel(
        &self,
        origin: u8,
        assigned: u8,
        session: AppletSession<'_>,
    ) -> core::result::Result<(), u16> {
        let statics = self.statics.access();
        if !self.selectable_on(session) {
            return Err(0x6985);
        }
        let environment = self.environment(session, &statics);
        let result = self.package.program.select_on_channel(
            origin,
            assigned,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        if result.is_err() {
            self.end_selection(session, &statics, &[]);
        }
        result
    }

    pub(super) fn uninstall(&self, channel: u8, session: AppletSession<'_>) -> Result<()> {
        let table = &self.package.interfaces;
        let Some(&method) = table
            .applet_event
            .and_then(|id| table.implementations.get(&(None, id))?.first())
        else {
            return Ok(());
        };
        let statics = self.statics.access();
        // RE §11.3.4.1 selects the target for the duration of uninstall().
        let environment = self.environment(session, &statics);
        let result = self.package.program.uninstall(
            method,
            channel,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        // A sibling can survive deletion, or a reference can prevent it.
        self.end_selection(session, &statics, &[]);
        result.map_err(|_| Error::Conflict)
    }
    pub fn deselect(&self, channel: u8) {
        self.deselect_on_channel(channel, channel);
    }
    /// MANAGE CHANNEL may close an applet on a different channel from its caller.
    pub fn deselect_on_channel(&self, origin: u8, assigned: u8) {
        self.deselect_on_channel_with_transport(origin, assigned, ApduTransport::default());
    }
    pub fn deselect_on_channel_with_transport<'a>(
        &self,
        origin: u8,
        assigned: u8,
        transport: impl Into<AppletSession<'a>>,
    ) {
        self.deselect_callback(origin, assigned, transport.into(), false, &[]);
    }
    fn deselect_callback(
        &self,
        origin: u8,
        assigned: u8,
        session: AppletSession<'_>,
        reselecting: bool,
        applets: &[Self],
    ) {
        let statics = self.statics.access();
        let mut environment = self.environment(session, &statics);
        environment.reselecting = reselecting;
        self.package.program.deselect(
            origin,
            assigned,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        self.end_selection(session, &statics, applets);
    }
    /// Bind a GP personalization session to this exact installed instance.
    pub fn personalization_target(&self) -> Option<PersonalizationTarget> {
        self.package
            .process_data
            .map(|_| PersonalizationTarget(Shared::downgrade(&self.heap_pin)))
    }

    pub(super) fn personalization_environment<'a>(
        &'a self,
        session: AppletSession<'a>,
        statics: &'a StaticFields,
    ) -> AppletEnvironment<'a> {
        let mut environment = self.environment(session, statics);
        environment.selected_applet = None;
        environment.volatile_array_contexts = 0;
        environment.outside_selected_context = true;
        environment
    }

    /// Execute processData with the receiving Security Domain still selected.
    pub fn personalize(
        &self,
        raw: &[u8],
        channel: u8,
        session: AppletSession<'_>,
    ) -> core::result::Result<Vec<u8>, u16> {
        if self.is_locked()
            || self.suspended.borrow().is_some()
            || self.package.multi_callbacks.is_none() && self.context_active(session)
        {
            return Err(0x6985);
        }
        let callback = self.package.process_data.ok_or(0x6985u16)?;
        let statics = self.statics.access();
        let environment = self.personalization_environment(session, &statics);
        let result = self.package.program.personalize(
            callback,
            raw,
            channel,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        result
    }

    pub fn process(&self, raw: &[u8], selecting: bool) -> core::result::Result<Vec<u8>, u16> {
        self.process_with_transport(raw, selecting, ApduTransport::default())?
            .into_data()
    }
    pub fn process_with_transport<'a>(
        &self,
        raw: &[u8],
        selecting: bool,
        transport: impl Into<AppletSession<'a>>,
    ) -> core::result::Result<AppletResponse, u16> {
        self.process_command(raw, selecting, transport.into(), false, &[])
    }
    /// Continue the suspended send, or inject NO_T0_GETRESPONSE on interruption.
    pub fn resume_t0(
        &self,
        event: T0ContinuationEvent,
        session: AppletSession<'_>,
    ) -> core::result::Result<AppletResponse, u16> {
        let saved = self.t0.take().ok_or(0x6f00u16)?;
        let statics = self.statics.access();
        let mut environment = self.environment(session, &statics);
        environment.t0 = Some(&self.t0);
        let result = self.package.program.resume_t0(
            *saved,
            event,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        result
    }

    fn process_command(
        &self,
        raw: &[u8],
        selecting: bool,
        session: AppletSession<'_>,
        reselecting: bool,
        applets: &[Self],
    ) -> core::result::Result<AppletResponse, u16> {
        let statics = self.statics.access();
        if selecting && !self.content_state.get().selectable() {
            return Err(0x6985);
        }
        let mut environment = self.environment(session, &statics);
        environment.reselecting = reselecting;
        environment.t0 = session.t0_tpdu.then_some(&self.t0);
        let result = self.package.program.run_with_select(
            raw,
            selecting,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        if selecting && result.is_err() {
            self.end_selection(session, &statics, applets);
        }
        result
    }
}
impl Applet {
    pub fn deselect_from(
        applets: &[Self],
        index: usize,
        origin: u8,
        assigned: u8,
        session: AppletSession<'_>,
        reselecting: bool,
    ) {
        if let Some(app) = applets.get(index) {
            app.deselect_callback(origin, assigned, session, reselecting, applets);
        }
    }

    pub fn select_from(
        applets: &[Self],
        previous: Option<usize>,
        target: usize,
        channel: u8,
        raw: &[u8],
        session: AppletSession<'_>,
    ) -> core::result::Result<AppletResponse, u16> {
        let app = applets.get(target).ok_or(0x6a82u16)?;
        let reselecting = previous == Some(target);
        if let Some(index) = previous {
            Self::deselect_from(applets, index, channel, channel, session, reselecting);
        }
        // Profile-only callers can select an instance without mounting writable
        // files. Its siblings still participate in the remote ID namespace.
        let other_ids = || {
            let mut ids = session
                .other_profile_rmi_ids
                .map_or_else(Vec::new, |ids| ids());
            for peer in applets {
                if !core::ptr::eq(peer, app) {
                    peer.append_remote_ids(&mut ids);
                }
            }
            ids
        };
        let session = AppletSession {
            other_profile_rmi_ids: if session.writable_files.is_none() {
                Some(&other_ids)
            } else {
                session.other_profile_rmi_ids
            },
            ..session
        };
        app.process_command(raw, true, session, reselecting, applets)
    }
}

impl InstalledProfile {
    /// Run the outgoing applet's callback before closing its channel or selecting
    /// a replacement. All instances of an inactive package lose deselect memory.
    pub fn deselect_applet(
        &self,
        index: usize,
        origin: u8,
        assigned: u8,
        session: AppletSession<'_>,
        reselecting: bool,
    ) {
        Applet::deselect_from(&self.applets, index, origin, assigned, session, reselecting);
    }

    /// Replace the addressed channel's selection and deliver SELECT to the target.
    pub fn select_applet(
        &self,
        previous: Option<usize>,
        target: usize,
        channel: u8,
        raw: &[u8],
        session: AppletSession<'_>,
    ) -> core::result::Result<AppletResponse, u16> {
        Applet::select_from(&self.applets, previous, target, channel, raw, session)
    }
}
