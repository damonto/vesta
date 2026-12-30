//! Deliver suspension, toolkit, location and SUCI callbacks to an applet.
use super::*;
use crate::jcvm::SuspensionCallback;

impl Applet {
    fn suspension_methods(&self) -> Option<&[usize; 3]> {
        let table = &self.package.interfaces;
        let id = u16::from_be_bytes([table.suspend_resume_package?, 1]);
        table
            .implementations
            .get(&(None, id))?
            .as_slice()
            .try_into()
            .ok()
    }

    /// Whether this instance implements TS 102 241 SuspendMechanism.
    pub fn participates_in_suspension(&self) -> bool {
        self.suspension_methods().is_some()
    }

    fn suspension_callback(
        &self,
        callback: SuspensionCallback,
        session: AppletSession<'_>,
    ) -> Option<i16> {
        let methods = self.suspension_methods()?;
        let statics = self.statics.access();
        // §10.2.1 temporarily selects the target without select() or deselect().
        let result = self.package.program.suspension_callback(
            methods,
            callback,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            self.environment(session, &statics),
        );
        self.collect_after_entry(session);
        result.ok().flatten()
    }

    /// Return the participating applet's time limit. An exception rejects the request.
    pub fn suspend_request(
        &self,
        interval: [u8; 4],
        session: AppletSession<'_>,
    ) -> Option<[u8; 2]> {
        self.suspension_callback(SuspensionCallback::Request(interval), session)
            .map(i16::to_be_bytes)
    }

    /// Notify the instance before capturing its state. Exceptions do not veto suspension.
    pub fn suspend_operation(&self, maximum: [u8; 2], session: AppletSession<'_>) {
        self.suspension_callback(SuspensionCallback::Operation(maximum), session);
    }

    /// Notify the instance only after all applet and channel state has been restored.
    pub fn resume_indication(&self, session: AppletSession<'_>) {
        self.suspension_callback(SuspensionCallback::Resume, session);
    }

    /// Trigger the subscribed ETSI PROFILE DOWNLOAD event in the applet context.
    pub fn profile_download(
        &self,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<(), u16>> {
        self.toolkit_event(ToolkitEvent::ProfileDownload, session)
    }

    fn toolkit_registry_index(&self, event: ToolkitEvent) -> Option<usize> {
        self.package.toolkit_getter?;
        let class = self.package.interfaces.registry_class?;
        let sim = self.package.interfaces.toolkit_package.is_none();
        if matches!(event, ToolkitEvent::FirstCommandAfterGsmSelect) && !sim
            || matches!(event, ToolkitEvent::FirstCommandAfterAtr) && sim
        {
            return None;
        }
        if !self.content_state.get().selectable()
            || (matches!(
                event,
                ToolkitEvent::DataAvailable | ToolkitEvent::ChannelStatus
            ) && self.bip.is_empty())
        {
            return None;
        }
        self.objects.borrow().iter().position(|obj| {
            obj.class == Some(class)
                && (crate::jcvm::registry::subscriptions(obj) & event.mask() != 0
                    || event == ToolkitEvent::MenuSelection && self.menu.registered(false)
                    || event == ToolkitEvent::MenuSelectionHelp && self.menu.registered(true)
                    || event == ToolkitEvent::LocalConnection
                        && self.services.session().declared != 0
                    || matches!(
                        event,
                        ToolkitEvent::ExternalFileUpdate | ToolkitEvent::RemoteFileUpdate
                    ) && self
                        .watches
                        .borrow()
                        .iter()
                        .any(|watch| watch.event == event)
                    || event == ToolkitEvent::TimerExpiration && self.timers.mask() != 0
                    || event == ToolkitEvent::StatusCommand && self.poll_request.get() != 0)
        })
    }

    /// Requested proactive polling interval of a selectable instance.
    pub fn requested_poll_seconds(&self) -> Option<u16> {
        if !self.content_state.get().selectable() {
            return None;
        }
        crate::jcvm::registry::poll_seconds(self.poll_request.get())
    }

    /// A successful DECLARE SERVICE enables local connections for this card session.
    pub fn service_declared(&self, id: u8) -> bool {
        id < 8 && self.services.session().declared & (1 << id) != 0
    }

    /// TS 102 241 §6.2 routes a timer expiration only to its allocating instance.
    pub fn owns_timer(&self, id: u8) -> bool {
        (1..=8).contains(&id) && self.timers.mask() & (1 << (id - 1)) != 0
    }

    /// BIP channels allocated to this instance during the current card session.
    pub fn bip_channels(&self) -> &BipChannels {
        &self.bip
    }

    pub fn watches_file(&self, aid: &[u8], path: &[u8]) -> bool {
        self.watches_file_event(ToolkitEvent::ExternalFileUpdate, aid, path)
    }

    pub fn watches_file_event(&self, event: ToolkitEvent, aid: &[u8], path: &[u8]) -> bool {
        self.watches
            .borrow()
            .iter()
            .any(|watch| watch.event == event && watch.matches(aid, path))
    }

    // The registry query observes registration even if dispatch is inhibited.
    pub(crate) fn registered_for_available_handler(&self) -> bool {
        self.package.interfaces.registry_class.is_some_and(|class| {
            self.objects.borrow().iter().any(|entry| {
                entry.class == Some(class)
                    && crate::jcvm::registry::subscriptions(entry)
                        & ToolkitEvent::ProactiveHandlerAvailable.mask()
                        != 0
            })
        })
    }

    pub fn subscribes_to(&self, event: ToolkitEvent) -> bool {
        self.toolkit_registry_index(event).is_some()
    }

    /// Deliver a CAT event when the applet is selectable and subscribed to it.
    pub fn toolkit_event(
        &self,
        event: ToolkitEvent,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<(), u16>> {
        self.toolkit_event_with_envelope(event, None, session)
    }

    /// Provide the event-specific comprehension-TLV list for this callback.
    pub fn toolkit_event_with_envelope(
        &self,
        event: ToolkitEvent,
        envelope: Option<&[u8]>,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<(), u16>> {
        let tag = match event {
            ToolkitEvent::MenuSelection | ToolkitEvent::MenuSelectionHelp => 0xd3,
            ToolkitEvent::FormattedSmsPpEnv
            | ToolkitEvent::FormattedSmsPpUpdate
            | ToolkitEvent::UnformattedSmsPpEnv
            | ToolkitEvent::UnformattedSmsPpUpdate => 0xd1,
            ToolkitEvent::FormattedSmsCb | ToolkitEvent::UnformattedSmsCb => 0xd2,
            ToolkitEvent::UnformattedUssd | ToolkitEvent::FormattedUssd => 0xd9,
            ToolkitEvent::CallControl => 0xd4,
            ToolkitEvent::MoSmsControl => 0xd5,
            ToolkitEvent::ApplicationDeselect
            | ToolkitEvent::ExternalFileUpdate
            | ToolkitEvent::RemoteFileUpdate => 0xd8, // intra-UICC event
            ToolkitEvent::TimerExpiration => 0xd7,
            ToolkitEvent::TerminalApplications => 0xdc,
            _ => 0xd6,
        };
        self.deliver_toolkit_event(event, envelope.map(|list| (tag, list)), None, session)
    }

    /// Deliver the terminal's outer tag and share the posted response among subscribers.
    pub fn toolkit_envelope_event(
        &self,
        event: ToolkitEvent,
        tag: u8,
        payload: &[u8],
        response: Option<&mut Option<PostedEnvelope>>,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<(), u16>> {
        self.deliver_toolkit_event(event, Some((tag, payload)), response, session)
    }

    fn deliver_toolkit_event(
        &self,
        event: ToolkitEvent,
        envelope: Option<(u8, &[u8])>,
        response: Option<&mut Option<PostedEnvelope>>,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<(), u16>> {
        self.start_toolkit_event(event, envelope, response, false, session)
            .map(|result| result.map(|_| ()))
    }

    fn toolkit_session_matches(&self, session: AppletSession<'_>) -> bool {
        session.writable_files.is_none_or(|files| {
            files
                .applets()
                .get(self.current)
                .is_some_and(|app| core::ptr::eq(app, self))
        })
    }

    fn toolkit_environment<'a>(
        &'a self,
        session: AppletSession<'a>,
        statics: &'a StaticFields,
    ) -> AppletEnvironment<'a> {
        let mut environment = self.environment(session, statics);
        environment.selected_applet = session.basic_channel_applet;
        if let Some(selected) = session
            .basic_channel_applet
            .and_then(|index| environment.peer_applets.get(index))
        {
            environment.volatile_array_contexts |= selected.context_members;
        }
        let selected_here = session
            .basic_channel_applet
            .is_some_and(|id| context_member(self.context_members, id));
        environment.outside_selected_context = !selected_here;
        environment
    }

    /// Begin a callback. A returned command waits for a TERMINAL RESPONSE.
    pub fn start_toolkit_event(
        &self,
        event: ToolkitEvent,
        envelope: Option<(u8, &[u8])>,
        response: Option<&mut Option<PostedEnvelope>>,
        proactive_available: bool,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<Option<Vec<u8>>, u16>> {
        if self.suspended.borrow().is_some() {
            return Some(Err(0x9300));
        }
        if !self.toolkit_session_matches(session) {
            return Some(Err(0x6985));
        }
        let getter = self.package.toolkit_getter?;
        let index = self.toolkit_registry_index(event)?;
        if event == ToolkitEvent::ProactiveHandlerAvailable {
            if !proactive_available || session.terminal_profile.is_empty() {
                return None;
            }
            let objects = self.objects.borrow();
            let entry = &objects[index];
            let remaining = crate::jcvm::registry::subscriptions(entry) & !event.mask();
            crate::jcvm::registry::set_subscriptions(entry, remaining);
            self.dirty.set(true);
        }
        let statics = self.statics.access();
        let result = self.package.program.toolkit_event(
            crate::jcvm::ToolkitCallback {
                event,
                proactive_available,
                envelope,
                response,
            },
            getter,
            index,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            self.toolkit_environment(session, &statics),
        );
        Some(self.finish_toolkit_step(result, session))
    }

    pub fn toolkit_callback_suspended(&self) -> bool {
        self.suspended.borrow().is_some()
    }

    pub(crate) fn validate_suci_owners(
        &self,
        owners: &mut alloc::collections::BTreeSet<[i16; 9]>,
    ) -> Result<()> {
        if let Some(package) = self.package.interfaces.suci_package {
            if !crate::jcvm::suci::identities(&self.objects.borrow(), package)
                .all(|id| owners.insert(id))
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }

    pub fn has_suci_calculator(&self, aid: &[u8]) -> core::result::Result<bool, u16> {
        let Some(package) = self.package.interfaces.suci_package else {
            return Ok(false);
        };
        let objects = self.objects.try_borrow().map_err(|_| 0x6985u16)?;
        Ok(crate::jcvm::suci::record(&objects, package, aid).is_some())
    }

    pub fn calculate_suci(
        &self,
        aid: &[u8],
        channel: u8,
        session: AppletSession<'_>,
    ) -> core::result::Result<Vec<u8>, u16> {
        if !self.content_state.get().selectable() || self.suspended.borrow().is_some() {
            return Err(0x6985);
        }
        let statics = self.statics.access();
        let mut environment = self.environment(session, &statics);
        // The USIM remains selected throughout GET IDENTITY on this channel.
        environment.selected_applet = None;
        environment.volatile_array_contexts = 0;
        environment.outside_selected_context = true;
        let result = self.package.program.suci_callback(
            aid,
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

    /// Pin the exact object registered by this instance until the report arrives.
    pub fn pending_location_listener(&self) -> Option<GeographicalLocationListener> {
        self.suspended.borrow().as_ref()?.location_listener(self)
    }

    pub fn deliver_location_report(
        &self,
        listener: GeographicalLocationListener,
        report: crate::geolocation::LocationReport<'_>,
        proactive_available: bool,
        session: AppletSession<'_>,
    ) -> core::result::Result<Option<Vec<u8>>, u16> {
        if !self.content_state.get().selectable()
            || !listener.belongs_to(self)
            || !self.toolkit_session_matches(session)
            || self.suspended.borrow().is_some()
        {
            return Err(0x6985);
        }
        let statics = self.statics.access();
        let result = self.package.program.location_callback(
            listener.receiver,
            report,
            proactive_available,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            self.toolkit_environment(session, &statics),
        );
        drop(listener.heap);
        self.finish_toolkit_step(result, session)
    }

    /// Continue immediately after send, with its result or a ToolkitException reason.
    pub fn resume_toolkit_event(
        &self,
        response: &[u8],
        general_result: core::result::Result<u8, u16>,
        session: AppletSession<'_>,
    ) -> core::result::Result<Option<Vec<u8>>, u16> {
        if !self.toolkit_session_matches(session) {
            return Err(0x6985);
        }
        let saved = self
            .suspended
            .borrow_mut()
            .take_if(|saved| !saved.has_pinned_peers() || session.writable_files.is_some())
            .ok_or(0x6985u16)?;
        let statics = self.statics.access();
        let result = self.package.program.resume_toolkit(
            *saved,
            (response, general_result),
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            self.toolkit_environment(session, &statics),
        );
        self.finish_toolkit_step(result, session)
    }

    fn finish_toolkit_step(
        &self,
        result: core::result::Result<crate::jcvm::ToolkitOutcome, u16>,
        session: AppletSession<'_>,
    ) -> core::result::Result<Option<Vec<u8>>, u16> {
        let result = result.map(|pending| {
            pending.map(|(command, continuation)| {
                self.suspended.replace(Some(continuation));
                command
            })
        });
        self.collect_after_entry(session);
        result
    }

    /// Reset or ending a CAT session abandons a callback awaiting the terminal.
    pub fn cancel_toolkit_event(&self) {
        if self.suspended.take().is_some() {
            self.collect_objects();
        }
    }
}
