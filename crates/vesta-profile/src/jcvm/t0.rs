//! Keep the Java send invocation on its original call stack between T=0 TPDUs.
use super::*;
use alloc::boxed::Box;
mod transaction;

pub(super) struct Window {
    pub(super) delivered: usize,
    end: usize,
    first: bool,
    incoming: bool,
    waiting: bool,
}

impl Window {
    pub(super) fn new(le: Option<usize>, incoming: bool) -> Self {
        Self {
            delivered: 0,
            end: le.unwrap_or(0).min(256),
            first: true,
            incoming,
            waiting: false,
        }
    }
}

pub(crate) struct T0Continuation {
    window: Window,
    transaction: Option<Box<transaction::Parked>>,
    peer: Option<Box<shareable::SuspendedSend>>,
    output: Outgoing,
    no_chaining: bool,
    frames: Vec<SuspendedFrame>,
    _pins: Vec<Shared<()>>,
    buffer: Vec<u8>,
    incoming: Vec<u8>,
    received: Option<usize>,
    cdata_offset: usize,
    expected: i16,
    channel: u8,
    cla: u8,
    le: Option<usize>,
    selecting: bool,
    reselecting: bool,
    csf_length_256: bool,
    capability_cursor: i16,
    remaining: u32,
    reasons: [u16; ExceptionClass::REASON_SLOTS],
    volatile_array: Option<usize>,
    deleted: alloc::collections::BTreeSet<Allocation>,
    one_shot: [Option<Engine>; 3],
    crypto_slots: [one_shot_crypto::Slot; 2],
    one_shot_generation: [usize; 3],
    library_references: Vec<library_fields::ReferenceRoot>,
    sensitive_result: Option<(sensitive::Kind, Value)>,
}

impl Outgoing {
    fn transfer(&self) -> Option<(usize, &[u8])> {
        match self {
            Self::Sending { len, data, .. } => Some((*len, data)),
            Self::Complete(data) | Self::CombinedSend(data) => Some((data.len(), data)),
            _ => None,
        }
    }
}

impl Execution<'_> {
    pub(super) fn waiting_for_t0(&self) -> bool {
        self.t0_window.as_ref().is_some_and(|w| w.waiting)
    }

    pub(super) fn check_t0_send(&mut self) {
        let Some(window) = self.t0_window.as_mut() else {
            return;
        };
        let Some((len, data)) = self.output.transfer() else {
            return;
        };
        if window.first {
            window.first = false;
            if self.no_chaining {
                let ne = if window.end == 0 { 256 } else { window.end };
                window.end = if window.incoming || len < ne { 0 } else { ne };
            }
        }
        window.waiting = data.len() > window.end;
    }

    pub(super) fn suspend_t0(mut self) -> Exec<AppletResponse> {
        let mut window = self.t0_window.take().ok_or(FAULT)?;
        let (len, data) = self.output.transfer().ok_or(FAULT)?;
        let response = AppletResponse {
            data: data
                .get(window.delivered..window.end)
                .ok_or(FAULT)?
                .to_vec(),
            completion: Ok(()),
            no_chaining: self.no_chaining,
            t0_remaining: Some(len - window.end),
        };
        window.delivered = window.end;
        let pins = self.pin_suspended_peer_heaps()?;
        let transaction = transaction::Parked::capture(&mut self)?;
        self.environment
            .t0
            .ok_or(FAULT)?
            .replace(Some(Box::new(T0Continuation {
                window,
                transaction,
                peer: self.waiting_peer,
                output: self.output,
                no_chaining: self.no_chaining,
                frames: self.suspended_frames,
                _pins: pins,
                buffer: self.buffer.to_vec(),
                incoming: self.incoming.to_vec(),
                received: self.received,
                cdata_offset: self.cdata_offset,
                expected: self.expected,
                channel: self.channel,
                cla: self.command_cla,
                le: self.command_le,
                selecting: self.selecting,
                reselecting: self.environment.reselecting,
                csf_length_256: self.csf_length_256,
                capability_cursor: self.capability_cursor.get(),
                remaining: self.remaining,
                reasons: self.reasons,
                volatile_array: self.volatile_array,
                deleted: self.deleted,
                one_shot: self.one_shot,
                crypto_slots: self.crypto_slots,
                one_shot_generation: self.one_shot_generation,
                library_references: self.library_references,
                sensitive_result: self.sensitive_result,
            })));
        Ok(response)
    }
}

impl Program {
    pub(crate) fn resume_t0(
        &self,
        mut saved: T0Continuation,
        event: crate::T0ContinuationEvent,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        mut environment: AppletEnvironment<'_>,
    ) -> Exec<AppletResponse> {
        environment.reselecting = saved.reselecting;
        let mut cx =
            self.instance_execution(fields, dirty, environment, &mut saved.buffer, saved.channel);
        cx.processing = true;
        cx.command_cla = saved.cla;
        cx.command_le = saved.le;
        cx.selecting = saved.selecting;
        cx.csf_length_256 = saved.csf_length_256;
        cx.capability_cursor.set(saved.capability_cursor);
        cx.output = saved.output;
        cx.expected = saved.expected;
        cx.incoming = &saved.incoming;
        cx.received = saved.received;
        cx.cdata_offset = saved.cdata_offset;
        cx.no_chaining = saved.no_chaining;
        cx.reasons = saved.reasons;
        cx.remaining = saved.remaining;
        cx.volatile_array = saved.volatile_array;
        cx.deleted = saved.deleted;
        cx.one_shot = saved.one_shot;
        cx.crypto_slots = saved.crypto_slots;
        cx.one_shot_generation = saved.one_shot_generation;
        cx.library_references = saved.library_references;
        cx.sensitive_result = saved.sensitive_result;
        cx.waiting_peer = saved.peer;
        if let Some(parked) = saved.transaction {
            parked.resume(&mut cx)?;
        }
        saved.window.waiting = false;
        let result = if let crate::T0ContinuationEvent::GetResponse(le) = event {
            saved.window.end = saved.window.delivered.checked_add(le).ok_or(FAULT)?;
            cx.t0_window = Some(saved.window);
            cx.check_t0_send();
            if cx.waiting_for_t0() {
                cx.suspended_frames = saved.frames;
                return cx.suspend_t0();
            }
            Ok(None)
        } else {
            let (state, reason) = match event {
                crate::T0ContinuationEvent::MissingReissue => (-4, 172),
                _ => (-1, 170),
            };
            cx.output = Outgoing::Interrupted(state);
            cx.raise_with_reason(ExceptionClass::ApduError, reason);
            Err(FAULT)
        };
        let result = if let Some(peer) = cx.waiting_peer.take() {
            let interrupt = cx.raised.take().map(|class| cx.reasons[class as usize]);
            let result = cx.resume_peer_send(*peer, interrupt);
            if cx.waiting_for_t0() {
                cx.suspended_frames = saved.frames;
                return cx.apdu_outcome(result);
            }
            result
        } else {
            result
        };
        let result = cx.resume_frames(saved.frames, result, 0);
        cx.apdu_outcome(result)
    }
}
