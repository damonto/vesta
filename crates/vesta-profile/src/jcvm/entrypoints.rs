//! Set up execution for APDUs, toolkit callbacks and application lifecycle events.
use super::*;

impl Program {
    #[cfg(test)]
    pub fn run(
        &self,
        raw: &[u8],
        selecting: bool,
        fields: &[core::cell::Cell<i16>],
        dirty: &core::cell::Cell<bool>,
    ) -> Exec<Vec<u8>> {
        self.run_with_select(
            raw,
            selecting,
            InstanceFields {
                slots: fields,
                arrays: &mut Vec::new(),
                engines: &mut Vec::new(),
                objects: &mut Vec::new(),
                pins: &mut Vec::new(),
            },
            dirty,
            AppletEnvironment::default(),
        )?
        .into_data()
    }

    pub(crate) fn run_with_select(
        &self,
        raw: &[u8],
        selecting: bool,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<AppletResponse> {
        let body =
            crate::apdu::CommandBody::parse(raw.get(4..).ok_or(0x6700u16)?).ok_or(0x6700u16)?;
        if body.extended && (!environment.extended_length || body.data.len() > i16::MAX as usize) {
            return Err(0x6700);
        }
        // At the T=0 interface P3=00 cannot distinguish a 256-byte response
        // from extended Le. The selected applet determines the API semantics.
        let expected =
            if environment.transport == ApduTransport::T0 && (raw.len() != 5 || raw[4] == 0) {
                if environment.extended_length {
                    i16::MAX
                } else {
                    256
                }
            } else {
                body.le.unwrap_or(0).min(i16::MAX as usize) as i16
            };
        let cdata_offset = if body.extended && !body.data.is_empty() {
            7
        } else {
            5
        };
        let mut buffer = [0u8; 261];
        let header_len = raw.len().min(cdata_offset);
        buffer[..header_len].copy_from_slice(&raw[..header_len]);
        let channel = util::ClaMethod::Channel.inspect(raw[0]);
        let mut cx = self.instance_execution(fields, dirty, environment, &mut buffer, channel);
        cx.command_cla = raw[0];
        cx.command_le = body.le;
        cx.incoming = body.data;
        cx.cdata_offset = cdata_offset;
        cx.expected = expected;
        if selecting {
            cx.accept_selection()?;
            cx.one_shot = [None, None, None];
            cx.crypto_slots = Default::default();
        }
        cx.processing = true;
        if cx.environment.t0.is_some() {
            // An extended command in this TPDU path is the inner APDU of a
            // case-3 ENVELOPE. Its Le does not grant a response window on
            // the outer TPDU (RE 9.4.4.1.1).
            let tpdu_le = body.le.filter(|_| !body.extended);
            cx.t0_window = Some(t0::Window::new(tpdu_le, !body.data.is_empty()));
        }
        let result = self.execute(&mut cx, &[Value::This, Value::Apdu]);
        cx.apdu_outcome(result)
    }
}

impl Execution<'_> {
    pub(super) fn apdu_outcome(mut self, result: Exec<Option<Value>>) -> Exec<AppletResponse> {
        if self.waiting_for_t0() {
            self.publish_uicc_array();
            result?;
            return self.suspend_t0();
        }
        let delivered = self.t0_window.as_ref().map_or(0, |w| w.delivered);
        // An open transaction on normal return is a runtime failure. A thrown
        // applet exception, however, can follow bytes already sent to the CAD.
        let applet_threw = result.is_err() && self.raised.is_some();
        let completion = self.finish(result).map(|_| ());
        // Once process starts its status cannot undo an accepted selection.
        // Only applet exceptions may carry partial output from a failed command.
        let mut data = if completion.is_ok() || applet_threw {
            self.output.finish(self.no_chaining)
        } else {
            Vec::new()
        };
        data.drain(..delivered.min(data.len()));
        Ok(AppletResponse {
            t0_remaining: None,
            data,
            completion,
            no_chaining: self.no_chaining,
        })
    }
}

impl Program {
    pub(super) fn instance_execution<'a>(
        &'a self,
        fields: InstanceFields<'a>,
        dirty: &'a core::cell::Cell<bool>,
        environment: AppletEnvironment<'a>,
        buffer: &'a mut [u8],
        channel: u8,
    ) -> Execution<'a> {
        Execution {
            envelope: None,
            capability_cursor: core::cell::Cell::new(-1),
            response: handler::Response::default(),
            proactive: Default::default(),
            peer_transaction: None,
            peer_global_capacity: None,
            suspended_frames: Vec::new(),
            volatile_array: None,
            one_shot: [None, None, None],
            crypto_slots: Default::default(),
            one_shot_generation: [0; 3],
            internal_methods: &self.internal_methods,
            call_depth: 0,
            library_class_refs: None,
            library_programs: None,
            delegated: None,
            foreign_statics: Default::default(),
            raised: None,
            raised_object: None,
            exception_from_applet: false,
            library_references: Vec::new(),
            sensitive_result: None,
            reasons: [0; ExceptionClass::REASON_SLOTS],
            fields: fields.slots,
            arrays: fields.arrays,
            engines: fields.engines,
            objects: fields.objects,
            pins: fields.pins,
            deleted: Default::default(),
            dirty,
            buffer,
            constructor: None,
            environment,
            processor: self,
            allocated: true,
            constructed: true,
            initialized: true,
            installing: false,
            pending_instance_aid: None,
            module_registry: None,
            incoming: &[],
            cdata_offset: 5,
            processing: false,
            geo_info: None,
            processing_toolkit: false,
            in_remote_method: false,
            command_cla: 0,
            command_le: None,
            selecting: false,
            channel,
            assigned_channel: channel,
            remaining: INSTRUCTION_BUDGET,
            transaction: None,
            waiting_peer: None,
            t0_window: None,
            output: Outgoing::Idle,
            no_chaining: false,
            csf_length_256: false,
            received: None,
            expected: 0,
        }
    }

    pub(crate) fn toolkit_event(
        &self,
        callback: ToolkitCallback<'_>,
        getter: usize,
        registry: usize,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<ToolkitOutcome> {
        let ToolkitCallback {
            proactive_available,
            event,
            envelope,
            response,
        } = callback;
        let limit = if matches!(
            event,
            registry::ToolkitEvent::FormattedSmsPpEnv
                | registry::ToolkitEvent::FormattedSmsPpUpdate
                | registry::ToolkitEvent::UnformattedSmsPpEnv
                | registry::ToolkitEvent::UnformattedSmsPpUpdate
        ) {
            crate::MAX_TOOLKIT_SMS_LIST
        } else if matches!(
            event,
            registry::ToolkitEvent::FormattedSmsCb | registry::ToolkitEvent::UnformattedSmsCb
        ) {
            // Device identities, page TLV and CBS header, up to 15 linked pages.
            4 + 4 + 6 + 15 * 82
        } else if event == registry::ToolkitEvent::FormattedUssd {
            crate::MAX_TOOLKIT_USSD_LIST
        } else {
            usize::from(u8::MAX)
        };
        if envelope.is_some_and(|(_, list)| list.len() > limit) {
            return Err(0x6700);
        }
        let envelope =
            envelope.map(|(tag, list)| handler::Envelope::new(tag, list, event.requires_tar()));
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], 0);
        let interface = self.interfaces.toolkit_interface.ok_or(FAULT)?;
        let cached = cx.objects[registry].fields[1].get();
        let receiver = if cached == 0 {
            let result = self.internal_methods[getter]
                .execute(&mut cx, &[Value::This, Value::Null, Value::Short(1)]);
            cx.finish(result)?.unwrap_or(Value::Null)
        } else {
            Value::unpack_reference(cached).ok_or(FAULT)?
        };
        let Some(&method) = cx
            .interface_targets(receiver, interface)
            .and_then(|slots| slots.first())
        else {
            return Ok(None);
        };
        if cached == 0 {
            let (ty, index) = receiver.persistent_reference(cx.pins).ok_or(FAULT)?;
            cx.objects[registry].fields[1].set(pack_object(ty, index).ok_or(FAULT)?);
            dirty.set(true);
            cx.sensitive_result = None;
            cx.one_shot = [None, None, None];
            cx.crypto_slots = Default::default();
        }
        cx.processing_toolkit = true;
        cx.envelope = envelope.as_ref();
        if event == registry::ToolkitEvent::PollIntervalNegotiation {
            let tenths = envelope
                .as_ref()
                .and_then(handler::Envelope::poll_duration_tenths)
                .ok_or(0x6a80u16)?;
            // TS 102 241 §§6.2, 6.7.1.4. Only untriggered applets retain
            // their previous maximum. A registered participant adopts the
            // proposal unless it asks for a shorter interval in this callback.
            cx.environment.poll_limit = Some((tenths / 10) as u16);
            if let Some(request) = cx.environment.poll_request.filter(|r| r.get() != 0) {
                let seconds = tenths.div_ceil(10) as i16;
                if request.replace(seconds) != seconds {
                    dirty.set(true);
                }
            }
        }
        file_view::clear_toolkit_context(&mut cx);
        cx.proactive.available = proactive_available
            && !cx.environment.terminal_profile.is_empty()
            && !matches!(
                event,
                registry::ToolkitEvent::TerminalCapability
                    | registry::ToolkitEvent::PollIntervalNegotiation
                    | registry::ToolkitEvent::FirstCommandAfterAtr
                    | registry::ToolkitEvent::FirstCommandAfterGsmSelect
                    | registry::ToolkitEvent::ApplicationDeselect
            );
        if response.as_ref().is_some_and(|slot| slot.is_none()) {
            cx.response.begin(event);
        }
        let number = match event {
            registry::ToolkitEvent::FirstCommandAfterGsmSelect => 127,
            _ => event as i16,
        };
        let result =
            self.internal_methods[method].execute(&mut cx, &[receiver, Value::Short(number)]);
        if let (Some(slot), Some(posted)) = (response, cx.response.posted.take()) {
            *slot = Some(posted);
        }
        // TS 31.130 §6.1.1 propagates only ISOException from formatted
        // SMS-PP. Other uncaught Java exceptions use the same 6F00 as an
        // explicit ISOException.throwIt(0x6f00) at the APDU entry point.
        let ignore_exception = event == registry::ToolkitEvent::FormattedSmsPpEnv
            && cx.raised.is_some_and(|class| class != ExceptionClass::Iso);
        let outcome = cx.toolkit_outcome(result);
        if ignore_exception {
            Ok(None)
        } else {
            outcome
        }
    }

    pub(crate) fn location_callback(
        &self,
        receiver: LocationReceiver,
        report: crate::geolocation::LocationReport<'_>,
        available: bool,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<ToolkitOutcome> {
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], 0);
        let package = self.interfaces.geo_package.ok_or(FAULT)?;
        let method = *cx
            .interface_targets(receiver.0, u16::from_be_bytes([package, 1]))
            .and_then(|slots| slots.first())
            .ok_or(FAULT)?;
        cx.processing_toolkit = true;
        cx.geo_info = Some(report);
        cx.proactive.available = available && !cx.environment.terminal_profile.is_empty();
        file_view::clear_toolkit_context(&mut cx);
        let result = self.internal_methods[method].execute(&mut cx, &[receiver.0, Value::GeoInfo]);
        cx.toolkit_outcome(result)
    }

    pub(crate) fn resume_toolkit(
        &self,
        saved: ToolkitContinuation,
        terminal_response: (&[u8], Exec<u8>),
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<ToolkitOutcome> {
        let (response, result) = terminal_response;
        let envelope = saved.envelope.as_ref().map(|saved| {
            let envelope = handler::Envelope::new(saved.tag, &saved.list, saved.formatted);
            envelope.selected.set(saved.selected);
            envelope.usat_selected.set(saved.usat_selected);
            envelope
        });
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], 0);
        cx.processing_toolkit = true;
        cx.envelope = envelope.as_ref();
        cx.geo_info = saved
            .geo_info
            .as_ref()
            .map(|report| report.report())
            .transpose()
            .map_err(|_| FAULT)?;
        cx.capability_cursor.set(saved.capability_cursor);
        cx.proactive = saved.proactive;
        cx.reasons = saved.reasons;
        cx.remaining = saved.remaining;
        cx.one_shot = saved.one_shot;
        cx.crypto_slots = saved.crypto_slots;
        cx.one_shot_generation = saved.one_shot_generation;
        cx.library_references = saved.library_references;
        cx.sensitive_result = saved.sensitive_result;
        cx.deleted = saved.deleted;
        cx.volatile_array = saved.volatile_array;
        if let Some(services) = cx.environment.services {
            services.finish(result.is_ok_and(|r| r < 0x10));
        }
        let geo_request = cx.proactive.geo_listener.take().is_some();
        let result = match result {
            Ok(code) if geo_request => {
                cx.proactive.receive(response);
                if code < 0x10 {
                    Ok(None)
                } else {
                    cx.raise_with_reason(ExceptionClass::Geo, if code == 0x20 { 2 } else { 3 });
                    Err(FAULT)
                }
            }
            Ok(general_result) => {
                cx.proactive.receive(response);
                Ok(Some(Value::Short(i16::from(general_result as i8))))
            }
            Err(reason) => {
                cx.raise_with_reason(ExceptionClass::Toolkit, reason);
                Err(FAULT)
            }
        };
        let result = cx.resume_frames(saved.frames, result, 0);
        cx.toolkit_outcome(result)
    }

    pub(crate) fn select_on_channel(
        &self,
        origin: u8,
        assigned: u8,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<()> {
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], origin);
        cx.assigned_channel = assigned;
        cx.accept_selection()
    }

    pub(crate) fn deselect(
        &self,
        channel: u8,
        assigned_channel: u8,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) {
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], channel);
        cx.assigned_channel = assigned_channel;
        // The runtime consumes exceptions after rolling back an open transaction.
        let _ = cx.lifecycle_callback(false);
    }

    pub(crate) fn personalize(
        &self,
        callback: PersonalizationMethod,
        data: &[u8],
        channel: u8,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<Vec<u8>> {
        let length = i16::try_from(data.len()).map_err(|_| 0x6700u16)?;
        // The GP entry point receives a temporary entry-point buffer. Input and
        // output can occupy the same APDU buffer, starting at offset zero.
        let mut buffer = vec![0; data.len().max(260)];
        buffer[..data.len()].copy_from_slice(data);
        let mut cx = self.instance_execution(fields, dirty, environment, &mut buffer, channel);
        let args = [
            Value::This,
            Value::Buffer,
            Value::Short(0),
            Value::Short(length),
            Value::Buffer,
            Value::Short(0),
        ];
        let (method, argc) = match callback {
            PersonalizationMethod::Application(method) => (method, 4),
            PersonalizationMethod::WithResponse(method) => (method, 6),
        };
        let result = self.internal_methods[method].execute(&mut cx, &args[..argc]);
        match (callback, cx.finish(result)?) {
            (PersonalizationMethod::Application(_), None) => Ok(Vec::new()),
            (PersonalizationMethod::WithResponse(_), Some(Value::Short(n))) => {
                let length = usize::try_from(n).map_err(|_| FAULT)?;
                Ok(cx.buffer.get(..length).ok_or(FAULT)?.to_vec())
            }
            _ => Err(FAULT),
        }
    }

    pub(crate) fn uninstall(
        &self,
        callback: usize,
        channel: u8,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<()> {
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], channel);
        let result = self.internal_methods[callback].execute(&mut cx, &[Value::This]);
        cx.publish_uicc_array();
        // JCRE §§7.6.2, 11.3.4.1 consume Java exceptions, including the
        // implicit exception on return with an open transaction. VM faults
        // (for example, a spent instruction budget) still fail the request.
        if cx.transaction.is_some() {
            cx.abort_transaction()?;
        }
        if cx.raised.is_some() {
            Ok(())
        } else {
            result.map(|_| ())
        }
    }

    pub(crate) fn install(
        &self,
        constructor: Option<&Program>,
        environment: AppletEnvironment<'_>,
        processor: &Program,
        fields: InstanceFields<'_>,
        params: InstallParameters<'_>,
    ) -> Result<Vec<u8>> {
        let module_registry = environment.installing_package.and_then(|(index, package)| {
            if package.class == params.aid {
                return None;
            }
            let mut registry = environment.aids.to_vec();
            registry.get_mut(index)?.clone_from(&package.class);
            Some(registry)
        });
        // GP Card 2.3 Annex A.1 supplies three consecutive LV fields. RE §11.2
        // limits bArray to 127 bytes and requires wiping it on every exit.
        let parameters = [params.aid, params.privileges, params.application];
        let size = parameters
            .iter()
            .map(|field| 1 + field.len())
            .sum::<usize>();
        let len = i8::try_from(size).map_err(|_| Error::Limit)?;
        let mut buffer = zeroize::Zeroizing::new(Vec::with_capacity(size));
        for value in parameters {
            buffer.push(value.len() as u8);
            buffer.extend_from_slice(value);
        }
        let dirty = core::cell::Cell::new(false);
        let mut cx = Execution {
            envelope: None,
            capability_cursor: core::cell::Cell::new(-1),
            response: handler::Response::default(),
            proactive: Default::default(),
            peer_transaction: None,
            peer_global_capacity: None,
            suspended_frames: Vec::new(),
            volatile_array: None,
            one_shot: [None, None, None],
            crypto_slots: Default::default(),
            one_shot_generation: [0; 3],
            internal_methods: &self.internal_methods,
            call_depth: 0,
            library_class_refs: None,
            library_programs: None,
            delegated: None,
            foreign_statics: Default::default(),
            raised: None,
            raised_object: None,
            exception_from_applet: false,
            library_references: Vec::new(),
            sensitive_result: None,
            reasons: [0; ExceptionClass::REASON_SLOTS],
            fields: fields.slots,
            arrays: fields.arrays,
            engines: fields.engines,
            objects: fields.objects,
            pins: fields.pins,
            deleted: Default::default(),
            dirty: &dirty,
            buffer: &mut buffer,
            constructor,
            environment,
            processor,
            allocated: false,
            constructed: false,
            initialized: false,
            installing: true,
            pending_instance_aid: Some(params.aid),
            module_registry: module_registry.as_deref(),
            incoming: &[],
            cdata_offset: 5,
            processing: false,
            geo_info: None,
            processing_toolkit: false,
            in_remote_method: false,
            command_cla: 0,
            command_le: None,
            selecting: false,
            channel: 0,
            assigned_channel: 0,
            remaining: INSTRUCTION_BUDGET,
            transaction: None,
            waiting_peer: None,
            t0_window: None,
            output: Outgoing::Idle,
            no_chaining: false,
            csf_length_256: false,
            received: None,
            expected: 0,
        };
        let result = self.execute(
            &mut cx,
            &[Value::Buffer, Value::Short(0), Value::Short(len.into())],
        );
        cx.publish_uicc_array();
        #[cfg(feature = "local-replay")]
        replay::record(&cx, matches!(&result, Ok(None)));
        // RE §§3.1 and 11.2 make successful registration the completion point.
        // On return to the RE, discard any transaction left open by install.
        if cx.transaction.is_some() {
            cx.abort_transaction().map_err(|_| Error::Encoding)?;
        }
        // GP Card Specification §9.7 also fails INSTALL on memory exhaustion.
        if (cx.environment.quota.specified()
            || cx
                .environment
                .grant
                .is_some_and(|g| g.limit() != crate::domain_memory::DomainGrant::default()))
            && !cx.exception_from_applet
            && cx.raised == Some(ExceptionClass::System)
            && matches!(cx.reasons[ExceptionClass::System as usize], 2 | 5)
        {
            return Err(Error::InsufficientMemory);
        }
        if cx.pending_instance_aid.is_none() && (result.is_ok() || cx.raised.is_some()) {
            Ok(cx
                .environment
                .aids
                .get(cx.environment.current)
                .cloned()
                .unwrap_or_else(|| params.aid.to_vec()))
        } else {
            Err(Error::Encoding)
        }
    }
}
