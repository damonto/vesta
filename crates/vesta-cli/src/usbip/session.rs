//! Keep USB transfers responsive while the software ICC executes an APDU.
use super::*;
use std::{
    net::Shutdown,
    sync::atomic::{AtomicBool, Ordering},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender},
    time::Instant,
};
use vesta_ccid::{
    deferred::{ActivationResult, DeferredCard},
    PendingResponse, Protocol, T0Transport, Voltage, VoltageSupport,
};

struct Urb {
    header: [u8; 48],
    out: Vec<u8>,
}

impl Urb {
    fn read(stream: &mut impl Read) -> io::Result<Self> {
        let mut header = [0; 48];
        stream.read_exact(&mut header)?;
        log::trace!(
            "USB/IP URB command={} seq={} direction={} endpoint={} length={} header={header:02X?}",
            be32(&header, 0),
            be32(&header, 4),
            be32(&header, 12),
            be32(&header, 16),
            be32(&header, 24)
        );
        if be32(&header, 8) != DEVICE_ID {
            return Err(invalid("incorrect USB/IP device ID"));
        }
        let mut out = Vec::new();
        match be32(&header, 0) {
            2 => (),
            1 => {
                let dir = be32(&header, 12);
                let len = be32(&header, 24) as usize;
                if dir > 1 || len > MAX_URB || !matches!(be32(&header, 32), 0 | u32::MAX) {
                    return Err(invalid("bad URB shape"));
                }
                if dir == 0 {
                    out.resize(len, 0);
                    stream.read_exact(&mut out)?;
                    log::trace!("USB/IP URB seq={} OUT data={out:02X?}", be32(&header, 4));
                }
            }
            _ => return Err(invalid("unknown URB command")),
        }
        Ok(Self { header, out })
    }

    fn dispatch<C: ReaderCard>(
        self,
        device: &mut Device,
        stream: &mut impl Write,
        reader: &mut Reader<C>,
        execute: impl FnOnce(&mut Device, &mut Reader<C>, &[u8]),
    ) -> io::Result<()> {
        if be32(&self.header, 0) == 2 {
            device.unlink(stream, be32(&self.header, 4), be32(&self.header, 20))
        } else {
            device.submit_with(stream, reader, &self.header, &self.out, execute)
        }
    }
}

enum Event {
    Request(io::Result<Urb>),
    Finished(u64, Option<T0Transport>, Vec<u8>),
    Activated(u64, ActivationResult),
    WorkerStopped,
}

enum CardOperation {
    Activate(u64, VoltageSupport, Arc<AtomicBool>),
    PowerOff,
    Protocol(Protocol),
    Transfer {
        id: u64,
        t0: Option<T0Transport>,
        command: zeroize::Zeroizing<Vec<u8>>,
        cancelled: Arc<AtomicBool>,
    },
    Delivered,
    Abandoned,
}

// A blocking ICC operation may finish after ABORT. Check before issuing each
// subsequent TPDU or voltage retry in the same logical CCID command.
struct Cancellable<'a, C> {
    card: &'a mut C,
    cancelled: &'a AtomicBool,
}
impl<C: ReaderCard> ReaderCard for Cancellable<'_, C> {
    fn power_on(&mut self) -> Vec<u8> {
        self.power_on_at(Voltage::ClassC)
    }
    fn power_on_at(&mut self, voltage: Voltage) -> Vec<u8> {
        if self.cancelled.load(Ordering::Acquire) {
            return vec![];
        }
        self.card.power_on_at(voltage)
    }
    fn power_off(&mut self) {
        self.card.power_off()
    }
    fn transmit(&mut self, data: &[u8]) -> Vec<u8> {
        if self.cancelled.load(Ordering::Acquire) {
            return vec![];
        }
        self.card.transmit(data)
    }
}

fn card_loop(
    card: &mut impl ReaderCard,
    operations: Receiver<CardOperation>,
    events: Sender<Event>,
) {
    let mut pending: Option<PendingResponse> = None;
    for operation in operations {
        match operation {
            CardOperation::Activate(id, voltages, cancelled) => {
                if !cancelled.load(Ordering::Acquire) {
                    let result = ActivationResult::reset(
                        &mut Cancellable {
                            card,
                            cancelled: &cancelled,
                        },
                        voltages,
                    );
                    let _ = events.send(Event::Activated(id, result));
                }
            }
            CardOperation::PowerOff => {
                if let Some(response) = pending.take() {
                    response.abandon(card);
                }
                card.power_off();
            }
            CardOperation::Protocol(protocol) => card.set_protocol(protocol),
            CardOperation::Transfer {
                id,
                mut t0,
                command,
                cancelled,
            } => {
                if cancelled.load(Ordering::Acquire) {
                    log::debug!("CCID transfer id={id} cancelled before card execution");
                    continue;
                }
                let started = log::log_enabled!(log::Level::Debug).then(Instant::now);
                log::debug!(
                    "CCID transfer id={id} protocol=T{} APDU={:02X?}",
                    u8::from(t0.is_none()),
                    command.as_slice()
                );
                let data = if let Some(transport) = &mut t0 {
                    transport.transmit(
                        &mut Cancellable {
                            card,
                            cancelled: &cancelled,
                        },
                        &command,
                    )
                } else {
                    card.transmit(&command)
                };
                if let Some(started) = started {
                    log::debug!(
                        "CCID transfer id={id} elapsed_us={} response={data:02X?}",
                        started.elapsed().as_micros()
                    );
                }
                let response = PendingResponse::new(data);
                let _ = events.send(Event::Finished(id, t0, response.as_bytes().to_vec()));
                pending = Some(response);
            }
            CardOperation::Delivered => {
                if let Some(response) = pending.take() {
                    response.deliver(card);
                }
            }
            CardOperation::Abandoned => {
                if let Some(response) = pending.take() {
                    response.abandon(card);
                }
            }
        }
    }
    if let Some(response) = pending {
        response.abandon(card);
    }
}

struct CardPort {
    operations: SyncSender<CardOperation>,
    next_id: u64,
    pending: Option<Arc<AtomicBool>>,
}

impl CardPort {
    fn begin(&mut self) -> (u64, Arc<AtomicBool>) {
        let id = self.next_id;
        self.next_id = id.wrapping_add(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        self.pending = Some(cancelled.clone());
        (id, cancelled)
    }

    fn execute(device: &mut Device, reader: &mut Reader<Self>, frame: &[u8]) {
        let id = reader.card_mut().next_id;
        let reply = reader.exchange_deferred(frame);
        let waiting = (reader.card_mut().next_id != id).then_some(id);
        device.queue_reply(reader, frame, reply, waiting);
    }

    fn cancel_pending(&mut self) {
        if let Some(cancelled) = self.pending.take() {
            cancelled.store(true, Ordering::Release);
        }
    }

    fn enqueue(&self, operation: CardOperation) {
        // WorkerStopped terminates the session if the card has exited.
        let _ = self.operations.send(operation);
    }
}

impl DeferredCard for CardPort {
    fn start_activation(&mut self, voltages: VoltageSupport) {
        let (id, cancelled) = self.begin();
        log::debug!(
            "CCID queue activation id={id} classes={:#04x}",
            voltages.bits()
        );
        self.enqueue(CardOperation::Activate(id, voltages, cancelled));
    }

    fn start_transfer(&mut self, command: &[u8], t0: Option<T0Transport>) {
        let (id, cancelled) = self.begin();
        log::debug!("CCID queue transfer id={id}");
        self.enqueue(CardOperation::Transfer {
            id,
            t0,
            command: zeroize::Zeroizing::new(command.to_vec()),
            cancelled,
        });
    }
}

impl ReaderCard for CardPort {
    fn power_on(&mut self) -> Vec<u8> {
        unreachable!("the USB session schedules activation on the card worker")
    }

    fn power_off(&mut self) {
        self.cancel_pending();
        self.enqueue(CardOperation::PowerOff);
    }

    fn set_protocol(&mut self, protocol: Protocol) {
        self.enqueue(CardOperation::Protocol(protocol));
    }

    fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
        unreachable!("the USB session schedules APDUs on the card worker")
    }

    fn response_delivered(&mut self, _: &[u8]) {
        self.enqueue(CardOperation::Delivered);
    }

    fn response_abandoned(&mut self) {
        self.cancel_pending();
        self.enqueue(CardOperation::Abandoned);
    }
}

impl Device {
    fn waiting(&self) -> Option<u64> {
        self.bulk_in.iter().find_map(|m| match m.kind {
            ReplyKind::Waiting(id) => Some(id),
            _ => None,
        })
    }

    fn extend(&mut self) {
        if self.bulk_in.iter().any(|m| m.kind == ReplyKind::Extension) {
            return;
        }
        if let Some(message) = self
            .bulk_in
            .iter()
            .find(|m| matches!(m.kind, ReplyKind::Waiting(_)))
        {
            let mut extension = BulkResponse::from(message.data.clone());
            // CCID §6.2.6: extend by two WWT or BWT, retain bSlot and bSeq.
            extension.data[7] = 0x80;
            extension.data[8] = 2;
            extension.kind = ReplyKind::Extension;
            self.bulk_in.push_front(extension);
        }
    }

    fn finish(
        &mut self,
        reader: &mut Reader<CardPort>,
        id: u64,
        t0: Option<T0Transport>,
        data: Vec<u8>,
    ) {
        let Some(message) = self
            .bulk_in
            .iter_mut()
            .find(|m| m.kind == ReplyKind::Waiting(id))
        else {
            log::debug!("CCID discarded late card response id={id}");
            return;
        };
        reader.card_mut().pending = None;
        match reader.complete_transfer(t0, data) {
            Ok(data) => {
                message.kind = ReplyKind::Apdu;
                message.data[1..5].copy_from_slice(&(data.len() as u32).to_le_bytes());
                message.data.extend(data);
            }
            Err(error) => {
                log::debug!("CCID response validation failed id={id} error={error:02X}");
                message.kind = ReplyKind::Other;
                message.data[7] = 0x40;
                message.data[8] = error;
            }
        }
        // A partially transmitted extension must drain before the final response.
        self.bulk_in
            .retain(|m| m.kind != ReplyKind::Extension || m.sent != 0);
    }
}

fn waiting_interval(reader: &Reader<impl ReaderCard>) -> Duration {
    reader
        .time_extension_interval()
        .expect("active CCID transfer")
}

fn event_loop(
    stream: &mut TcpStream,
    reader: &mut Reader<CardPort>,
    events: Receiver<Event>,
    next_urb: Sender<()>,
) -> io::Result<()> {
    let mut device = Device::default();
    let mut timer = None;
    loop {
        let pending = device.waiting();
        if timer.map(|(id, _)| id) != pending {
            timer = pending.map(|id| (id, Instant::now() + waiting_interval(reader)));
        }
        let event = if let Some((id, deadline)) = timer {
            if Instant::now() >= deadline {
                log::trace!("CCID time extension id={id}");
                device.extend();
                device.flush_card(stream, reader.card_mut())?;
                timer = Some((id, Instant::now() + waiting_interval(reader)));
                continue;
            }
            match events.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(event) => event,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(io::ErrorKind::UnexpectedEof.into())
                }
            }
        } else {
            events.recv().map_err(|_| io::ErrorKind::UnexpectedEof)?
        };
        match event {
            Event::WorkerStopped => return Err(io::Error::other("card worker stopped")),
            Event::Request(request) => {
                let urb = request?;
                let _ = next_urb.send(());
                urb.dispatch(&mut device, stream, reader, CardPort::execute)?;
            }
            Event::Activated(id, result) => {
                if let Some(message) = device
                    .bulk_in
                    .iter_mut()
                    .find(|m| m.kind == ReplyKind::Activating(id))
                {
                    reader.card_mut().pending = None;
                    match reader.complete_activation(result) {
                        Ok(atr) => {
                            message.data[1..5].copy_from_slice(&(atr.len() as u32).to_le_bytes());
                            message.data[7] = 0;
                            message.data.extend(atr);
                            message.kind = ReplyKind::PowerOn;
                        }
                        Err(error) => {
                            message.data[7] = 0x41;
                            message.data[8] = error;
                            message.kind = ReplyKind::Other;
                        }
                    }
                    device.flush_card(stream, reader.card_mut())?;
                }
            }
            Event::Finished(id, t0, data) => {
                device.finish(reader, id, t0, data);
                device.flush_card(stream, reader.card_mut())?;
            }
        }
    }
}

pub(super) fn run(
    mut stream: TcpStream,
    card: &mut (impl ReaderCard + Send),
    pin: Option<Arc<ReaderPin>>,
) -> io::Result<()> {
    let mut input = stream.try_clone()?;
    let voltage_support = card.voltage_support();
    thread::scope(|scope| {
        let (send, events) = mpsc::channel();
        let (ops, operations) = mpsc::sync_channel(16);
        let (next, permits) = mpsc::channel();
        let network_events = send.clone();
        // Start the card worker first. If the socket worker cannot start,
        // dropping ops wakes the card worker before the scope joins it.
        thread::Builder::new()
            .name("vesta-icc".into())
            .spawn_scoped(scope, move || {
                struct OnExit(Sender<Event>);
                impl Drop for OnExit {
                    fn drop(&mut self) {
                        let _ = self.0.send(Event::WorkerStopped);
                    }
                }
                let _on_exit = OnExit(send.clone());
                card_loop(card, operations, send);
            })?;
        thread::Builder::new()
            .name("vesta-urb".into())
            .spawn_scoped(scope, move || loop {
                let request = Urb::read(&mut input);
                let finished = request.is_err();
                if network_events.send(Event::Request(request)).is_err()
                    || finished
                    || permits.recv().is_err()
                {
                    break;
                }
            })?;
        let mut reader = Reader::with_capabilities(
            CardPort {
                operations: ops,
                next_id: 0,
                pending: None,
            },
            voltage_support,
            pin,
        );
        let result = event_loop(&mut stream, &mut reader, events, next);
        let _ = stream.shutdown(Shutdown::Both);
        if !reader.is_active() && reader.card_mut().pending.is_some() {
            reader.cancel_activation();
        }
        reader.disconnect();
        result
    })
}

#[cfg(test)]
impl Device {
    pub(super) fn run<C: ReaderCard>(
        &mut self,
        stream: &mut (impl Read + Write),
        reader: &mut Reader<C>,
    ) -> io::Result<()> {
        loop {
            Urb::read(stream)?.dispatch(self, stream, reader, Self::execute_frame)?;
        }
    }

    pub(super) fn submit<C: ReaderCard>(
        &mut self,
        stream: &mut (impl Read + Write),
        reader: &mut Reader<C>,
        _: u32,
        header: &[u8; 48],
    ) -> io::Result<()> {
        let urb = Urb::read(&mut (&header[..]).chain(&mut *stream))?;
        urb.dispatch(self, stream, reader, Self::execute_frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_slot_refuses_clock_and_rate_requests() {
        let mut device = Device {
            configured: true,
            ..Default::default()
        };
        let (operations, _card) = mpsc::sync_channel(8);
        let mut reader = Reader::new(CardPort {
            operations,
            next_id: 0,
            pending: None,
        });
        CardPort::execute(&mut device, &mut reader, &[0x65, 0, 0, 0, 0, 0, 2, 0, 0, 0]);
        for (request, length) in [(2, 4), (3, 20)] {
            assert_eq!(
                device.control(&mut reader, &[0xa1, request, 0, 0, 0, 0, length, 0]),
                None
            );
        }
        assert_eq!(
            device.control(&mut reader, &[0x80, 8, 0, 0, 0, 0, 1, 0]),
            Some(vec![1])
        );
        device
            .control(&mut reader, &[0x21, 1, 0, 3, 0, 0, 0, 0])
            .unwrap();
    }

    #[test]
    fn abort_does_not_send_followup_tpdu() {
        struct Slot {
            cancelled: Arc<AtomicBool>,
            sent: usize,
        }
        impl ReaderCard for Slot {
            fn power_on(&mut self) -> Vec<u8> {
                vec![]
            }
            fn power_off(&mut self) {}
            fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
                self.sent += 1;
                self.cancelled.store(true, Ordering::Release);
                if self.sent == 1 {
                    vec![0x61, 1]
                } else {
                    vec![1, 0x90, 0]
                }
            }
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        let mut card = Slot {
            cancelled: cancelled.clone(),
            sent: 0,
        };
        let (sender, ops) = mpsc::sync_channel(1);
        let (events, _results) = mpsc::channel();
        sender
            .send(CardOperation::Transfer {
                id: 1,
                t0: Some(T0Transport::default()),
                command: vec![0, 0xa4, 0, 0, 1, 0, 1].into(),
                cancelled,
            })
            .unwrap();
        drop(sender);
        card_loop(&mut card, ops, events);
        assert_eq!(card.sent, 1);
    }

    #[test]
    fn abort_completes_before_slow_atr() {
        struct Slot(Receiver<()>, Sender<()>, bool);
        impl ReaderCard for Slot {
            fn power_on(&mut self) -> Vec<u8> {
                self.2 = true;
                self.1.send(()).unwrap();
                let _ = self.0.recv_timeout(Duration::from_secs(3));
                vec![0x3b, 0]
            }
            fn power_off(&mut self) {
                self.2 = false;
            }
            fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
                unreachable!()
            }
        }
        let (release, gate) = mpsc::channel();
        let (started, active) = mpsc::channel();
        let mut card = Slot(gate, started, false);
        let (operations, ops) = mpsc::sync_channel(8);
        let (events, _results) = mpsc::channel();
        let mut device = Device {
            configured: true,
            ..Default::default()
        };
        let mut reader = Reader::new(CardPort {
            operations,
            next_id: 0,
            pending: None,
        });
        thread::scope(|scope| {
            scope.spawn(|| card_loop(&mut card, ops, events));
            let start = Instant::now();
            CardPort::execute(&mut device, &mut reader, &[0x62, 0, 0, 0, 0, 0, 1, 1, 0, 0]);
            active.recv_timeout(Duration::from_secs(2)).unwrap();
            device
                .control(&mut reader, &[0x21, 1, 0, 3, 0, 0, 0, 0])
                .unwrap();
            CardPort::execute(&mut device, &mut reader, &[0x72, 0, 0, 0, 0, 0, 3, 0, 0, 0]);
            assert_eq!(read(&mut device, &mut reader, 64)[6..], [1, 0x41, 0xff, 0]);
            assert_eq!(read(&mut device, &mut reader, 64)[6..], [3, 1, 0, 1]);
            let elapsed = start.elapsed();
            drop(release);
            drop(reader);
            assert!(
                elapsed < Duration::from_secs(2),
                "ABORT waited for ATR: {elapsed:?}"
            );
        });
        assert!(!card.2);
    }

    #[test]
    fn cancelled_queued_apdu_never_reaches_the_chip() {
        #[derive(Default)]
        struct CountingCard(usize);
        impl ReaderCard for CountingCard {
            fn power_on(&mut self) -> Vec<u8> {
                vec![0x3b, 0]
            }
            fn power_off(&mut self) {}
            fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
                self.0 += 1;
                vec![0x90, 0]
            }
        }
        let mut card = CountingCard::default();
        let (send, operations) = mpsc::sync_channel(2);
        let (events, results) = mpsc::channel();
        for (id, cancelled) in [(7, true), (8, false)] {
            send.send(CardOperation::Transfer {
                id,
                t0: None,
                command: vec![0, 0x84, 0, 0, 8].into(),
                cancelled: Arc::new(AtomicBool::new(cancelled)),
            })
            .unwrap();
        }
        drop(send);
        card_loop(&mut card, operations, events);
        assert_eq!(card.0, 1);
        assert!(
            matches!(results.recv().unwrap(), Event::Finished(8, _, data) if data == [0x90, 0])
        );
        assert!(results.recv().is_err());
    }

    fn t0_reader(atr: &[u8]) -> Reader<impl ReaderCard + '_> {
        struct Card<'a>(&'a [u8]);
        impl ReaderCard for Card<'_> {
            fn power_on(&mut self) -> Vec<u8> {
                self.0.to_vec()
            }
            fn power_off(&mut self) {}
            fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
                unreachable!()
            }
        }
        let mut reader = Reader::new(Card(atr));
        assert_eq!(
            reader.exchange(&[0x62, 0, 0, 0, 0, 0, 1, 1, 0, 0]).unwrap()[7],
            0
        );
        reader
    }

    #[test]
    fn t0_extension_interval_depends_on_fi_across_all_advertised_rates() {
        let mut reader = t0_reader(&[0x3b, 0x10, 0x97]);
        assert_eq!(waiting_interval(&reader), Duration::from_micros(446_400));
        for fi_di in 0x94..=0x97 {
            let reply = reader
                .exchange(&[0x61, 5, 0, 0, 0, 0, 2, 0, 0, 0, fi_di, 0, 0, 10, 0])
                .unwrap();
            assert_eq!(reply[7], 0);
            assert_eq!(waiting_interval(&reader), Duration::from_micros(614_400));
        }
    }

    #[test]
    fn zero_host_waiting_integer_preserves_the_cards_waiting_interval() {
        let mut reader = t0_reader(&[0x3b, 0x80, 0x40, 2]);
        let reply = reader
            .exchange(&[0x61, 5, 0, 0, 0, 0, 2, 0, 0, 0, 0x11, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(reply[7], 0);
        assert_eq!(reply[10 + 3], 0);
        assert_eq!(waiting_interval(&reader), Duration::from_micros(89_280));
    }

    fn pending(device: &mut Device, id: u64, seq: u8) {
        device.bulk_in.push_back(BulkResponse {
            data: vec![0x80, 0, 0, 0, 0, 0, seq, 0, 0, 0],
            sent: 0,
            kind: ReplyKind::Waiting(id),
        });
    }

    fn read(device: &mut Device, reader: &mut Reader<CardPort>, count: usize) -> Vec<u8> {
        device.pending.push_back(ReadUrb {
            exact: false,
            seq: 1,
            ep: 2,
            len: count,
        });
        let mut wire = Vec::new();
        device.flush_card(&mut wire, reader.card_mut()).unwrap();
        assert_eq!(be32(&wire, 24) as usize, wire.len() - 48);
        wire.split_off(48)
    }

    #[test]
    fn missing_card_status_is_abandoned_before_usb_delivery() {
        let (operations, card) = mpsc::sync_channel(1);
        let mut reader = Reader::new(CardPort {
            operations,
            next_id: 1,
            pending: None,
        });
        let mut device = Device::default();
        pending(&mut device, 0, 7);
        device.finish(&mut reader, 0, None, Vec::new());
        assert!(matches!(card.try_recv(), Ok(CardOperation::Abandoned)));
        assert_eq!(
            read(&mut device, &mut reader, 64),
            [0x80, 0, 0, 0, 0, 0, 7, 0x40, 0xfe, 0]
        );
        assert!(card.try_recv().is_err());
    }

    #[test]
    fn partial_extension_drains_before_data_and_only_final_delivery_confirms() {
        let (operations, card) = mpsc::sync_channel(4);
        let mut reader = Reader::new(CardPort {
            operations,
            next_id: 1,
            pending: None,
        });
        let mut device = Device::default();
        pending(&mut device, 0, 7);
        device.extend();
        assert_eq!(read(&mut device, &mut reader, 6), [0x80, 0, 0, 0, 0, 0]);
        device.extend();
        device.finish(&mut reader, 0, None, vec![42, 0x90, 0]);
        assert_eq!(read(&mut device, &mut reader, 64), [7, 0x80, 2, 0]);
        assert_eq!(
            read(&mut device, &mut reader, 10),
            [0x80, 3, 0, 0, 0, 0, 7, 0, 0, 0]
        );
        assert!(card.try_recv().is_err());
        assert_eq!(read(&mut device, &mut reader, 64), [42, 0x90, 0]);
        assert!(matches!(card.try_recv().unwrap(), CardOperation::Delivered));
    }

    #[test]
    fn partial_bulk_in_write_abandons_the_apdu_once() {
        // Four APDU bytes remain after the first read. Fail both an intermediate
        // read and the final read after writing one byte of their payload.
        for len in [2, 4] {
            let (operations, card) = mpsc::sync_channel(4);
            let mut reader = Reader::new(CardPort {
                operations,
                next_id: 1,
                pending: None,
            });
            let mut device = Device::default();
            pending(&mut device, 0, 7);
            device.finish(&mut reader, 0, None, vec![0xa1, 0xa2, 0xa3, 0x90, 0]);
            assert_eq!(
                read(&mut device, &mut reader, 11),
                [0x80, 5, 0, 0, 0, 0, 7, 0, 0, 0, 0xa1]
            );
            assert!(card.try_recv().is_err());

            device.pending.push_back(ReadUrb {
                seq: 2,
                ep: 2,
                len,
                exact: false,
            });
            let mut wire = [0; 48 + 1]; // RET_SUBMIT header and one payload byte.
            let error = device
                .flush_card(&mut wire.as_mut_slice(), reader.card_mut())
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::WriteZero);
            assert_eq!(wire[48], 0xa2);
            assert!(matches!(card.try_recv(), Ok(CardOperation::Abandoned)));
            device.abort_transfer(&mut reader);
            assert!(card.try_recv().is_err());
        }
    }

    #[test]
    fn abort_and_interface_reset_cancel_queued_work_and_ignore_its_late_result() {
        for reset in [false, true] {
            let (operations, card) = mpsc::sync_channel(4);
            let cancelled = Arc::new(AtomicBool::new(false));
            let mut reader = Reader::new(CardPort {
                operations,
                next_id: 1,
                pending: Some(cancelled.clone()),
            });
            let mut device = Device {
                configured: true,
                ..Default::default()
            };
            pending(&mut device, 0, 7);
            device.extend();
            if reset {
                device
                    .control(&mut reader, &[1, 11, 0, 0, 0, 0, 0, 0])
                    .unwrap();
            } else {
                device
                    .control(&mut reader, &[0x21, 1, 0, 8, 0, 0, 0, 0])
                    .unwrap();
                assert_eq!(
                    device.bulk_write(&mut reader, &[0x72, 0, 0, 0, 0, 0, 8, 0, 0, 0]),
                    0
                );
                assert_eq!(
                    read(&mut device, &mut reader, 64),
                    [0x80, 0, 0, 0, 0, 0, 7, 0x40, 0xff, 0]
                );
                assert_eq!(read(&mut device, &mut reader, 64)[6], 8);
            }
            assert!(cancelled.load(Ordering::Acquire));
            assert!(matches!(card.try_recv().unwrap(), CardOperation::Abandoned));
            // The physical CCID sequence may already have been reused.
            pending(&mut device, 1, 7);
            device.finish(&mut reader, 0, None, vec![0, 0x90, 0]);
            assert_eq!(device.waiting(), Some(1));
            device.finish(&mut reader, 1, None, vec![1, 0x90, 0]);
            assert_eq!(read(&mut device, &mut reader, 64)[10..], [1, 0x90, 0]);
            assert!(matches!(card.try_recv().unwrap(), CardOperation::Delivered));
        }
    }
}
