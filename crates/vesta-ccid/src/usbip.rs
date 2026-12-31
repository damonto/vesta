//! USB/IP 1.1.1 management messages and non-isochronous URBs.
//! Wire integers are big-endian except for embedded USB setup packets.
mod session;
use crate::{descriptors, Reader, ReaderCard, MAX_FRAME};
use std::{
    collections::VecDeque,
    io::{self, ErrorKind, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex, TryLockError},
    thread,
    time::Duration,
};

const VERSION: u16 = 0x0111;
const BUS_ID: &[u8] = b"1-1";
const DEVICE_ID: u32 = 0x0001_0001;
const STALL: i32 = -32;
const SHORT_NOT_OK: u32 = 1; // Linux USBIP_URB_SHORT_NOT_OK
const REMOTE_IO: i32 = -121; // EREMOTEIO
const RESET: i32 = -104;
const OVERFLOW: i32 = -75; // EOVERFLOW
const MAX_URB: usize = 1024 * 1024;
const MAX_PENDING: usize = 32;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

/// Serve one virtual USB CCID device on a numeric loopback socket address.
/// The default USB/IP TCP port is 3240. The card can be attached by one host.
/// Supplying a PIN enables simulated verification (CCID bPINSupport bit 0).
pub fn serve(
    address: &str,
    card: impl ReaderCard + Send + 'static,
    pin: Option<crate::ReaderPin>,
) -> io::Result<()> {
    let pin = pin.map(Arc::new);
    let address: SocketAddr = address
        .parse()
        .map_err(|_| invalid("expected an IP address and port"))?;
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "USB/IP export requires a loopback address",
        ));
    }
    let listener = TcpListener::bind(address)?;
    log::info!(
        "USB/IP listening on {}",
        listener.local_addr().unwrap_or(address)
    );
    let reader = Arc::new(Mutex::new(card));
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::Interrupted | ErrorKind::ConnectionAborted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        // A short handshake deadline and bounded worker count keep stalled local
        // connections from blocking discovery or creating unbounded threads.
        if Arc::strong_count(&reader) >= 17 {
            log::debug!("USB/IP worker limit reached, dropping connection");
            continue;
        }
        let reader = reader.clone();
        let pin = pin.clone();
        if let Err(e) = thread::Builder::new()
            .name("vesta-usbip".into())
            .spawn(move || {
                if let Err(e) = connection(stream, &reader, pin) {
                    log::debug!("USB/IP connection ended with {e}");
                    if !matches!(
                        e.kind(),
                        ErrorKind::UnexpectedEof
                            | ErrorKind::ConnectionReset
                            | ErrorKind::BrokenPipe
                    ) {
                        eprintln!("Vesta USB/IP connection: {e}");
                    }
                }
            })
        {
            eprintln!("Vesta USB/IP worker: {e}");
        }
    }
    Ok(())
}

fn management_reply(stream: &mut TcpStream, op: u16, status: u32) -> io::Result<()> {
    let mut header = [0; 8];
    header[..2].copy_from_slice(&VERSION.to_be_bytes());
    header[2..4].copy_from_slice(&op.to_be_bytes());
    header[4..8].copy_from_slice(&status.to_be_bytes());
    log::debug!("USB/IP management reply op=0x{op:04X} status={status} header={header:02X?}");
    stream.write_all(&header)
}

fn device_info() -> [u8; 312] {
    let mut d = [0; 312];
    let path = b"/sys/devices/virtual/vesta/usb1/1-1";
    d[..path.len()].copy_from_slice(path);
    d[256..256 + BUS_ID.len()].copy_from_slice(BUS_ID);
    d[288..292].copy_from_slice(&1u32.to_be_bytes()); // busnum
    d[292..296].copy_from_slice(&1u32.to_be_bytes()); // devnum
    d[296..300].copy_from_slice(&2u32.to_be_bytes()); // full speed
    d[300..302].copy_from_slice(&descriptors::VID.to_be_bytes());
    d[302..304].copy_from_slice(&descriptors::PID.to_be_bytes());
    d[304..306].copy_from_slice(&0x0100u16.to_be_bytes());
    d[309..312].copy_from_slice(&[1, 1, 1]);
    log::trace!("USB/IP device description={d:02X?}");
    d
}

fn connection<C: ReaderCard + Send>(
    mut stream: TcpStream,
    reader: &Mutex<C>,
    pin: Option<Arc<crate::ReaderPin>>,
) -> io::Result<()> {
    log::debug!("USB/IP management connection peer={:?}", stream.peer_addr());
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut header = [0; 8];
    stream.read_exact(&mut header)?;
    log::debug!("USB/IP management request header={header:02X?}");
    if header[..2] != VERSION.to_be_bytes() || header[4..] != [0; 4] {
        return Err(invalid("bad USB/IP management header"));
    }
    match u16::from_be_bytes([header[2], header[3]]) {
        0x8005 => {
            log::debug!("USB/IP list devices");
            management_reply(&mut stream, 5, 0)?;
            stream.write_all(&1u32.to_be_bytes())?;
            stream.write_all(&device_info())?;
            stream.write_all(&[0x0b, 0, 0, 0])
        }
        0x8003 => {
            let mut id = [0; 32];
            stream.read_exact(&mut id)?;
            log::debug!("USB/IP import bus_id={id:02X?}");
            if id[..BUS_ID.len()] != *BUS_ID || id[BUS_ID.len()..].iter().any(|b| *b != 0) {
                return management_reply(&mut stream, 3, 4); // ST_NODEV
            }
            let mut reader = match reader.try_lock() {
                Ok(r) => r,
                Err(TryLockError::WouldBlock) => return management_reply(&mut stream, 3, 2),
                Err(TryLockError::Poisoned(_)) => return management_reply(&mut stream, 3, 3),
            };
            management_reply(&mut stream, 3, 0)?;
            stream.write_all(&device_info())?;
            stream.set_read_timeout(None)?;
            log::info!("USB/IP reader attached");
            let result = session::run(stream, &mut *reader, pin);
            log::info!("USB/IP reader detached");
            result
        }
        _ => Err(invalid("unknown USB/IP management operation")),
    }
}

#[derive(Default)]
struct Device {
    configured: bool,
    halted: [bool; 4], // indexed by the endpoint number in our configuration
    changed: bool,
    bulk_out: Vec<u8>,
    // An abort may complete while the response it interrupted is still draining.
    bulk_in: VecDeque<BulkResponse>,
    pending_zlp: bool,
    pending: VecDeque<ReadUrb>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplyKind {
    PowerOn,
    Activating(u64),
    CommandChainAck,
    Apdu,
    Waiting(u64),
    Extension,
    Other,
}

struct BulkResponse {
    data: Vec<u8>,
    sent: usize,
    kind: ReplyKind,
}

impl From<Vec<u8>> for BulkResponse {
    fn from(data: Vec<u8>) -> Self {
        Self {
            data,
            sent: 0,
            kind: ReplyKind::Other,
        }
    }
}

#[derive(Clone, Copy)]
struct ReadUrb {
    seq: u32,
    ep: u32,
    len: usize,
    exact: bool,
}

impl ReadUrb {
    fn complete(self, stream: &mut impl Write, data: &[u8]) -> io::Result<bool> {
        let short = self.exact && data.len() < self.len;
        let status = if short { REMOTE_IO } else { 0 };
        completion(stream, 3, self.seq, status, data.len(), data)?;
        Ok(!short)
    }
}

fn be32(buf: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(buf[offset..offset + 4].try_into().unwrap())
}

fn completion(
    stream: &mut impl Write,
    command: u32,
    seq: u32,
    status: i32,
    actual: usize,
    data: &[u8],
) -> io::Result<()> {
    let mut header = [0; 48];
    header[..4].copy_from_slice(&command.to_be_bytes());
    header[4..8].copy_from_slice(&seq.to_be_bytes());
    header[20..24].copy_from_slice(&status.to_be_bytes());
    header[24..28].copy_from_slice(&(actual as u32).to_be_bytes());
    if command == 3 {
        // USB/IP 1.1.1 RET_SUBMIT uses -1 for non-isochronous URBs.
        header[32..36].copy_from_slice(&u32::MAX.to_be_bytes());
    }
    log::trace!(
        "USB/IP completion command={command} seq={seq} status={status} actual={actual} header={header:02X?} data={data:02X?}"
    );
    stream.write_all(&header)?;
    stream.write_all(data)
}

impl Device {
    fn unlink(&mut self, stream: &mut impl Write, seq: u32, target: u32) -> io::Result<()> {
        let status = if let Some(i) = self.pending.iter().position(|u| u.seq == target) {
            self.pending.remove(i);
            RESET
        } else {
            0
        };
        completion(stream, 4, seq, status, 0, &[])
    }

    fn submit_with<C: ReaderCard>(
        &mut self,
        stream: &mut impl Write,
        reader: &mut Reader<C>,
        h: &[u8; 48],
        out: &[u8],
        execute: impl FnOnce(&mut Self, &mut Reader<C>, &[u8]),
    ) -> io::Result<()> {
        let dir = be32(h, 12);
        let ep = be32(h, 16);
        let seq = be32(h, 4);
        let len = be32(h, 24) as usize;
        let read = ReadUrb {
            seq,
            ep,
            len,
            exact: be32(h, 20) & SHORT_NOT_OK != 0,
        };
        match (ep, dir) {
            (0, _) => {
                let reset_endpoints = self.configured && matches!(h[40..42], [0, 9] | [1, 11]);
                let setup_len = usize::from(u16::from_le_bytes([h[46], h[47]]));
                let data = if (h[40] >> 7) as u32 == dir && len == setup_len {
                    self.control(reader, &h[40..48])
                } else {
                    None
                };
                if let Some(mut data) = data {
                    data.truncate(len);
                    if dir == 0 {
                        completion(stream, 3, seq, 0, len, &[])?;
                    } else {
                        read.complete(stream, &data)?;
                    }
                    if reset_endpoints {
                        for u in self.pending.drain(..) {
                            completion(stream, 3, u.seq, RESET, 0, &[])?;
                        }
                    }
                } else {
                    completion(stream, 3, seq, STALL, 0, &[])?;
                }
            }
            (1, 0) if self.configured => {
                let frame = self.accept_bulk(reader, out);
                let status = frame.as_ref().err().copied().unwrap_or(0);
                completion(
                    stream,
                    3,
                    seq,
                    status,
                    if status == 0 { len } else { 0 },
                    &[],
                )?;
                // Bulk OUT acknowledges receipt. The card may take longer than
                // the host's write timeout to produce its bulk IN response.
                if let Ok(Some(frame)) = frame {
                    execute(self, reader, &frame);
                }
            }
            (2 | 3, 1) if self.configured => {
                if self.pending.len() >= MAX_PENDING {
                    completion(stream, 3, seq, -28, 0, &[])?;
                } else {
                    self.pending.push_back(read);
                }
            }
            _ => completion(stream, 3, seq, STALL, 0, &[])?,
        }
        self.flush_card(stream, &mut reader.card)
    }

    fn flush_card(
        &mut self,
        stream: &mut impl Write,
        card: &mut impl ReaderCard,
    ) -> io::Result<()> {
        self.flush(stream, |data| match data {
            Some(data) => card.response_delivered(data),
            None => card.response_abandoned(),
        })
    }

    fn flush(
        &mut self,
        stream: &mut impl Write,
        mut finish: impl FnMut(Option<&[u8]>),
    ) -> io::Result<()> {
        let mut i = 0;
        while i < self.pending.len() {
            let u = self.pending[i];
            if self.halted[u.ep as usize] {
                self.pending.remove(i);
                completion(stream, 3, u.seq, STALL, 0, &[])?;
                continue;
            }
            if u.ep == 2 && self.pending_zlp {
                self.pending_zlp = false;
                u.complete(stream, &[])?;
            } else if u.len == 0 {
                u.complete(stream, &[])?;
            } else if u.ep == 2 && !self.bulk_in.is_empty() {
                let message = &mut self.bulk_in[0];
                if matches!(
                    message.kind,
                    ReplyKind::Waiting(_) | ReplyKind::Activating(_)
                ) {
                    i += 1;
                    continue;
                }
                let remaining = &message.data[message.sent..];
                if message.sent == 0 {
                    log::debug!(
                        "CCID response type=0x{:02X} slot={} seq={} status=0x{:02X} error=0x{:02X} frame={remaining:02X?}",
                        remaining[0], remaining[5], remaining[6], remaining[7], remaining[8]
                    );
                }
                let count = u.len.min(remaining.len());
                let accepted = u.complete(stream, &remaining[..count])?;
                message.sent += count;
                if message.sent == message.data.len() {
                    // CCID §3.1 requires a ZLP after every packet-aligned message.
                    // A longer URB consumes the terminator in this same completion.
                    self.pending_zlp = count == u.len
                        && message
                            .data
                            .len()
                            .is_multiple_of(usize::from(descriptors::BULK_PACKET));
                    if message.kind == ReplyKind::Apdu {
                        finish(accepted.then_some(&message.data[10..]));
                    }
                    self.bulk_in.pop_front();
                }
            } else if u.ep == 3 && self.changed {
                let notification = [0x50, 0x03];
                if u.len < notification.len() {
                    completion(stream, 3, u.seq, OVERFLOW, 0, &[])?;
                } else {
                    u.complete(stream, &notification)?;
                    self.changed = false;
                }
            } else {
                i += 1;
                continue;
            }
            self.pending.remove(i);
        }
        Ok(())
    }

    fn accept_bulk<C: ReaderCard>(
        &mut self,
        reader: &Reader<C>,
        out: &[u8],
    ) -> Result<Option<Vec<u8>>, i32> {
        if self.halted[1] {
            return Err(STALL);
        }
        let abort_command = self.bulk_out.first().or(out.first()) == Some(&0x72);
        let commands = self
            .bulk_in
            .iter()
            .filter(|m| m.kind != ReplyKind::Extension)
            .count();
        if commands >= 2
            || (commands != 0 && !abort_command && reader.abort.is_none())
            || reader.deferred_abort.is_some()
        {
            return Err(-16);
        }
        if self.bulk_out.len() + out.len() > MAX_FRAME {
            self.bulk_out.clear();
            self.halted[1] = true;
            return Err(STALL);
        }
        self.bulk_out.extend_from_slice(out);
        if self.bulk_out.len() < 10 {
            return Ok(None);
        }
        let length = u32::from_le_bytes(self.bulk_out[1..5].try_into().unwrap()) as usize;
        if length <= MAX_FRAME - 10 && self.bulk_out.len() < 10 + length {
            return Ok(None);
        }
        Ok(Some(core::mem::take(&mut self.bulk_out)))
    }

    fn queue_reply<C: ReaderCard>(
        &mut self,
        reader: &mut Reader<C>,
        frame: &[u8],
        reply: Option<Vec<u8>>,
        waiting: Option<u64>,
    ) {
        if let Some(reply) = reply {
            let kind = match (frame[0], reply[7] & 0xc0, reply[9]) {
                (0x62, 0, _) => waiting.map_or(ReplyKind::PowerOn, ReplyKind::Activating),
                (0x6f | 0x69, 0, 0x10) => ReplyKind::CommandChainAck,
                (0x6f | 0x69, 0, 0) => waiting.map_or(ReplyKind::Apdu, ReplyKind::Waiting),
                _ => ReplyKind::Other,
            };
            self.bulk_in.push_back(BulkResponse {
                data: reply,
                sent: 0,
                kind,
            });
        } else if reader.deferred_abort.is_some() {
            self.abort_transfer(reader);
        }
    }

    #[cfg(test)]
    fn execute_frame<C: ReaderCard>(&mut self, reader: &mut Reader<C>, frame: &[u8]) {
        let reply = reader.exchange(frame);
        self.queue_reply(reader, frame, reply, None);
    }

    #[cfg(test)]
    fn bulk_write<C: ReaderCard>(&mut self, reader: &mut Reader<C>, out: &[u8]) -> i32 {
        match self.accept_bulk(reader, out) {
            Ok(Some(frame)) => self.execute_frame(reader, &frame),
            Ok(None) => {}
            Err(status) => return status,
        }
        0
    }

    fn abort_transfer<C: ReaderCard>(&mut self, reader: &mut Reader<C>) {
        self.bulk_in
            .retain(|m| m.kind != ReplyKind::Extension || m.sent != 0);
        let Some(message) = self
            .bulk_in
            .iter_mut()
            .find(|m| !matches!(m.kind, ReplyKind::Other | ReplyKind::Extension))
        else {
            return;
        };
        // CCID §§5.3.1, 6.2.7. Once the header is on the wire, finish
        // draining that message. The host discards it while awaiting Abort.
        if message.sent == 0 {
            message.data.truncate(10);
            message.data[1..5].fill(0);
            if matches!(message.kind, ReplyKind::PowerOn | ReplyKind::Activating(_)) {
                // CCID table 6.1-2: an aborted activation leaves the ICC
                // inactive. Keep the two halves of the ABORT in progress.
                if matches!(message.kind, ReplyKind::Activating(_)) && reader.activation.is_none() {
                    reader.card.power_off();
                }
                reader.power_off();
                message.data[7] = 1;
            }
            message.data[7] |= 0x40;
            message.data[8] = 0xff; // CMD_ABORTED
            message.data[9] = 0;
        }
        if matches!(message.kind, ReplyKind::Apdu | ReplyKind::Waiting(_)) {
            reader.t0_classes.clear_pending_warning();
            reader.card.response_abandoned();
        }
        message.kind = ReplyKind::Other;
    }

    fn endpoint_halt(&mut self, address: u16) -> Option<&mut bool> {
        if self.configured && matches!(address, 1 | 0x82 | 0x83) {
            Some(&mut self.halted[usize::from(address & 0x0f)])
        } else {
            None
        }
    }

    fn reset_endpoints(&mut self) {
        self.halted.fill(false);
        self.bulk_out.clear();
        self.bulk_in.clear();
        self.pending_zlp = false;
    }

    fn control<C: ReaderCard>(&mut self, reader: &mut Reader<C>, setup: &[u8]) -> Option<Vec<u8>> {
        let value = u16::from_le_bytes([setup[2], setup[3]]);
        let index = u16::from_le_bytes([setup[4], setup[5]]);
        let len = u16::from_le_bytes([setup[6], setup[7]]) as usize;
        if setup[0] == 0xa1 && (!self.bulk_in.is_empty() || reader.deferred_abort.is_some()) {
            return None; // CCID §3.1.3: all declared slots are busy.
        }
        let mut data =
            match (setup[0], setup[1]) {
                (0x80, 6) => descriptors::descriptor(
                    (value >> 8) as u8,
                    value as u8,
                    index,
                    reader.voltage_support,
                    reader.pin.is_some(),
                )?,
                (0x80, 0) if value == 0 && index == 0 && len == 2 => vec![0, 0],
                (0x81, 0) if self.configured && value == 0 && index == 0 && len == 2 => vec![0, 0],
                (0x82, 0) if value == 0 && len == 2 => {
                    let halted = match index {
                        0 | 0x80 => false,
                        address => *self.endpoint_halt(address)?,
                    };
                    vec![u8::from(halted), 0]
                }
                (0x00, 5) if value < 128 && index == 0 && len == 0 => vec![], // SET_ADDRESS
                (0x80, 8) if value == 0 && index == 0 && len == 1 => vec![self.configured as u8],
                (0x00, 9) if value <= 1 && index == 0 && len == 0 => {
                    if reader.activation.is_none()
                        && self
                            .bulk_in
                            .iter()
                            .any(|m| matches!(m.kind, ReplyKind::Activating(_)))
                    {
                        reader.card.power_off();
                    }
                    reader.disconnect();
                    self.configured = value == 1;
                    self.changed = self.configured;
                    self.reset_endpoints();
                    vec![]
                }
                (0x81, 10) if self.configured && value == 0 && index == 0 && len == 1 => vec![0],
                (0x01, 11) if self.configured && value == 0 && index == 0 && len == 0 => {
                    // USB 2.0 §§9.1.1.5, 9.4.5. Re-selecting alternate zero
                    // reinitializes these pipes. Keep the ICC powered and its
                    // negotiated parameters, but retire unfinished CCID exchanges.
                    if self.bulk_in.iter().any(|message| {
                        matches!(message.kind, ReplyKind::Apdu | ReplyKind::Waiting(_))
                    }) {
                        reader.card.response_abandoned();
                    }
                    if self
                        .bulk_in
                        .iter()
                        .any(|m| matches!(m.kind, ReplyKind::Activating(_)))
                    {
                        reader.card.power_off();
                        reader.activation = None;
                        reader.power_off();
                    }
                    self.reset_endpoints();
                    reader.reset_exchange();
                    reader.t0_classes.clear_pending_warning();
                    vec![]
                }
                (0x02, request @ (1 | 3)) if value == 0 && len == 0 => {
                    *self.endpoint_halt(index)? = request == 3;
                    vec![]
                }
                (0xa1, 2) if self.configured && value == 0 && index == 0 => {
                    descriptors::CLOCK.to_le_bytes().to_vec()
                }
                (0xa1, 3) if self.configured && value == 0 && index == 0 => descriptors::RATES
                    .into_iter()
                    .flat_map(u32::to_le_bytes)
                    .collect(),
                (0x21, 1) if self.configured && value as u8 == 0 && index == 0 && len == 0 => {
                    self.abort_transfer(reader);
                    if let Some(reply) = reader.abort_request((value >> 8) as u8) {
                        self.bulk_in.push_back(reply.into());
                    }
                    vec![]
                }
                _ => return None,
            };
        data.truncate(len);
        Some(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Card;
    impl ReaderCard for Card {
        fn power_on(&mut self) -> Vec<u8> {
            vec![0x3b, 0x80, 1, 0x81]
        }
        fn power_off(&mut self) {}
        fn transmit(&mut self, data: &[u8]) -> Vec<u8> {
            [data, &[0x90, 0]].concat()
        }
    }

    #[test]
    fn descriptor_layout_and_enumeration() {
        let mut dev = Device::default();
        let mut r = Reader::new(Card);
        let cfg = dev
            .control(&mut r, &[0x80, 6, 0, 2, 0, 0, 0xff, 0])
            .unwrap();
        assert_eq!(usize::from(u16::from_le_bytes([cfg[2], cfg[3]])), cfg.len());
        assert_eq!(&cfg[9..18], &[9, 4, 0, 0, 3, 11, 0, 0, 0]);
        assert_eq!(&cfg[18..22], &[54, 33, 0x10, 1]);
        assert_eq!(cfg[18 + 5], 0x07); // Generic reader supplies all three voltages.
        assert_eq!(&cfg[18 + 23..18 + 27], &500_000u32.to_le_bytes());
        assert_eq!(cfg[18 + 27], 5);
        assert_eq!(cfg[72 + 2], 1);
        assert_eq!(cfg[79 + 2], 0x82);
        assert_eq!(cfg[86 + 2], 0x83);
        assert!(dev.control(&mut r, &[0xa1, 2, 0, 0, 0, 0, 4, 0]).is_none());
        assert_eq!(dev.control(&mut r, &[0, 9, 1, 0, 0, 0, 0, 0]), Some(vec![]));
        assert_eq!(
            dev.control(&mut r, &[0xa1, 2, 0, 0, 0, 0, 4, 0]),
            Some(descriptors::CLOCK.to_le_bytes().to_vec())
        );
        assert_eq!(
            dev.control(&mut r, &[0xa1, 3, 0, 0, 0, 0, 20, 0]),
            Some(
                [10_753u32, 62_500, 125_000, 250_000, 500_000]
                    .into_iter()
                    .flat_map(u32::to_le_bytes)
                    .collect()
            )
        );
        dev.pending.push_back(ReadUrb {
            exact: false,
            seq: 1,
            ep: 3,
            len: 2,
        });
        let mut reply = vec![];
        dev.flush(&mut reply, |_| {}).unwrap();
        assert_eq!(&reply[48..], &[0x50, 3]);
    }

    #[test]
    fn power_selection_obeys_the_advertised_slot_voltages() {
        use crate::{Voltage, VoltageSupport};

        struct Slot(Vec<Voltage>);
        impl ReaderCard for Slot {
            fn voltage_support(&self) -> VoltageSupport {
                VoltageSupport::from_bits(0b110).unwrap()
            }
            fn power_on(&mut self) -> Vec<u8> {
                Card.power_on() // The ICC's ATR requires class A.
            }
            fn power_on_at(&mut self, voltage: Voltage) -> Vec<u8> {
                self.0.push(voltage);
                self.power_on()
            }
            fn power_off(&mut self) {}
            fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
                unreachable!()
            }
        }

        let mut dev = Device::default();
        let mut reader = Reader::new(Slot(Vec::new()));
        let cfg = dev
            .control(&mut reader, &[0x80, 6, 0, 2, 0, 0, 0xff, 0])
            .unwrap();
        assert_eq!(cfg[18 + 5], 0x06);
        for (select, error) in [(1, 7), (2, 0xf5), (3, 0xf5), (0, 0xf5)] {
            let response = reader
                .exchange(&[0x62, 0, 0, 0, 0, 0, 1, select, 0, 0])
                .unwrap();
            assert_eq!(&response[7..], &[0x41, error, 0]);
        }
        // Neither an explicit 5 V request nor the ICC's class A ATR can
        // make the slot apply an unadvertised voltage.
        assert_eq!(
            reader.card.0,
            [Voltage::ClassB, Voltage::ClassC, Voltage::ClassC]
        );
    }

    #[test]
    fn interrupt_overflow_preserves_the_complete_slot_notification() {
        let mut dev = Device::default();
        dev.control(&mut Reader::new(Card), &[0, 9, 1, 0, 0, 0, 0, 0])
            .unwrap();
        let mut wire = Vec::new();
        for len in [1, 2] {
            dev.pending.push_back(ReadUrb {
                seq: len as u32,
                ep: 3,
                len,
                exact: false,
            });
            dev.flush(&mut wire, |_| {}).unwrap();
            if len == 1 {
                assert_eq!(be32(&wire, 20) as i32, -75);
                assert_eq!(be32(&wire, 24), 0);
            } else {
                assert_eq!(be32(&wire, 20), 0);
                assert_eq!(&wire[48..], &[0x50, 0x03]);
            }
            wire.clear();
        }
    }

    #[test]
    fn bulk_response_terminator_respects_packet_and_urb_boundaries() {
        let packet = usize::from(descriptors::BULK_PACKET);
        for (size, last_read, needs_zlp) in [
            (packet * 2, packet, true),
            (packet * 2, packet + 1, false),
            (packet + 1, 1, false),
        ] {
            let mut dev = Device::default();
            dev.bulk_in.push_back(vec![1; size].into());
            dev.bulk_in.push_back(vec![2; 10].into());
            let mut read = |len| {
                dev.pending.push_back(ReadUrb {
                    exact: false,
                    seq: 1,
                    ep: 2,
                    len,
                });
                let mut reply = Vec::new();
                dev.flush(&mut reply, |_| {}).unwrap();
                assert_eq!(be32(&reply, 24) as usize, reply.len() - 48);
                reply.split_off(48)
            };
            assert_eq!(read(packet), vec![1; packet]);
            assert_eq!(read(last_read), vec![1; size - packet]);
            if needs_zlp {
                assert!(read(packet).is_empty());
            }
            assert_eq!(read(packet), [2; 10]);
        }
    }

    #[test]
    fn fragmented_data_block_confirms_the_response_only_after_its_final_octet() {
        let mut dev = Device::default();
        let mut reader = Reader::new(Card);
        let mut wire = Vec::new();
        let mut delivered = Vec::new();
        for (seq, data) in [
            (1, vec![0x62, 0, 0, 0, 0, 0, 1, 0, 0, 0]),
            (2, vec![0x6f, 5, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0xca, 0, 0, 4]),
        ] {
            assert_eq!(dev.bulk_write(&mut reader, &data), 0);
            dev.pending.push_back(ReadUrb {
                exact: false,
                seq,
                ep: 2,
                len: 10,
            });
            dev.flush(&mut wire, |reply| delivered.push(reply.unwrap().to_vec()))
                .unwrap();
            assert!(delivered.is_empty());
            dev.pending.push_back(ReadUrb {
                exact: false,
                seq: seq + 2,
                ep: 2,
                len: 64,
            });
            dev.flush(&mut wire, |reply| delivered.push(reply.unwrap().to_vec()))
                .unwrap();
        }
        assert_eq!(delivered, [vec![0, 0xca, 0, 0, 4, 0x90, 0]]);
    }

    #[test]
    fn fragmented_bulk_frame_and_early_reads() {
        let mut dev = Device::default();
        let mut r = Reader::new(Card);
        dev.pending.push_back(ReadUrb {
            exact: false,
            seq: 1,
            ep: 2,
            len: 8,
        });
        let mut reply = vec![];
        dev.flush(&mut reply, |_| {}).unwrap();
        assert!(reply.is_empty());
        assert_eq!(dev.bulk_write(&mut r, &[0x62, 0, 0, 0]), 0);
        assert_eq!(dev.bulk_write(&mut r, &[0, 0, 12, 0, 0, 0]), 0);
        assert_eq!(dev.bulk_write(&mut r, &[0; 10]), -16);
        dev.flush(&mut reply, |_| {}).unwrap();
        assert_eq!(be32(&reply, 4), 1);
        assert_eq!(&reply[48..], &[0x80, 4, 0, 0, 0, 0, 12, 0]);
        dev.pending.push_back(ReadUrb {
            exact: false,
            seq: 2,
            ep: 2,
            len: 64,
        });
        reply.clear();
        dev.flush(&mut reply, |_| {}).unwrap();
        assert_eq!(&reply[48..], &[0, 0, 0x3b, 0x80, 1, 0x81]);
        assert!(dev.bulk_in.is_empty());
    }

    #[test]
    fn endpoint_halt_stalls_only_the_selected_pipe() {
        let mut dev = Device::default();
        let mut reader = Reader::new(Card);
        let configure = [0, 9, 1, 0, 0, 0, 0, 0];
        let status = |ep| [0x82, 0, 0, 0, ep, 0, 2, 0];
        let set_halt = |ep| [2, 3, 0, 0, ep, 0, 0, 0];
        assert!(dev.control(&mut reader, &set_halt(1)).is_none());
        dev.control(&mut reader, &configure).unwrap();

        for ep in [1, 0x82, 0x83] {
            dev.control(&mut reader, &set_halt(ep)).unwrap();
            assert_eq!(dev.control(&mut reader, &status(ep)), Some(vec![1, 0]));
        }
        assert!(dev.control(&mut reader, &status(2)).is_none());
        assert_eq!(dev.bulk_write(&mut reader, &[0x65; 10]), STALL);
        for ep in [2, 3] {
            dev.pending.push_back(ReadUrb {
                exact: false,
                seq: ep,
                ep,
                len: 64,
            });
        }
        let mut replies = vec![];
        dev.flush(&mut replies, |_| {}).unwrap();
        assert_eq!(replies.len(), 96);
        for reply in replies.as_chunks::<48>().0 {
            assert_eq!(be32(reply, 20) as i32, STALL);
        }

        dev.control(&mut reader, &[2, 1, 0, 0, 1, 0, 0, 0]).unwrap();
        assert_eq!(
            dev.bulk_write(&mut reader, &[0x65, 0, 0, 0, 0, 0, 7, 0, 0, 0]),
            0
        );
        assert_eq!(dev.control(&mut reader, &status(0x82)), Some(vec![1, 0]));
        dev.control(&mut reader, &[1, 11, 0, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(dev.control(&mut reader, &status(0x82)), Some(vec![0, 0]));
        dev.control(&mut reader, &set_halt(0x83)).unwrap();
        dev.control(&mut reader, &configure).unwrap();
        assert_eq!(dev.control(&mut reader, &status(0x83)), Some(vec![0, 0]));
    }

    #[test]
    fn aborted_data_block_does_not_confirm_delivery() {
        #[derive(Default)]
        struct ReceiptCard {
            abandoned: usize,
        }
        impl ReaderCard for ReceiptCard {
            fn power_on(&mut self) -> Vec<u8> {
                Card.power_on()
            }
            fn power_off(&mut self) {}
            fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
                vec![0xaa, 0x90, 0]
            }
            fn response_abandoned(&mut self) {
                self.abandoned += 1;
            }
        }
        for bulk_first in [false, true] {
            for header_sent in [false, true] {
                let mut dev = Device {
                    configured: true,
                    ..Default::default()
                };
                let mut reader = Reader::new(ReceiptCard::default());
                reader.exchange(&[0x62, 0, 0, 0, 0, 0, 1, 0, 0, 0]).unwrap();
                let xfr = [0x6f, 5, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0xca, 0, 0, 1];
                assert_eq!(dev.bulk_write(&mut reader, &xfr), 0);
                let read = |dev: &mut Device, len| {
                    dev.pending.push_back(ReadUrb {
                        exact: false,
                        seq: 4,
                        ep: 2,
                        len,
                    });
                    let mut wire = Vec::new();
                    dev.flush(&mut wire, |_| panic!("unexpected delivery"))
                        .unwrap();
                    wire.split_off(48)
                };
                if header_sent {
                    assert_eq!(read(&mut dev, 10), [0x80, 3, 0, 0, 0, 0, 2, 0, 0, 0]);
                }
                let abort = [0x72, 0, 0, 0, 0, 0, 3, 0, 0, 0];
                let control = [0x21, 1, 0, 3, 0, 0, 0, 0];
                if bulk_first {
                    assert_eq!(dev.bulk_write(&mut reader, &abort), 0);
                } else {
                    dev.control(&mut reader, &control).unwrap();
                }
                if header_sent {
                    assert_eq!(read(&mut dev, 64), [0xaa, 0x90, 0]);
                } else {
                    assert_eq!(read(&mut dev, 64), [0x80, 0, 0, 0, 0, 0, 2, 0x40, 0xff, 0]);
                }
                if bulk_first {
                    dev.control(&mut reader, &control).unwrap();
                } else {
                    assert_eq!(dev.bulk_write(&mut reader, &abort), 0);
                }
                assert_eq!(read(&mut dev, 64), [0x81, 0, 0, 0, 0, 0, 3, 0, 0, 0]);
                assert_eq!(reader.card.abandoned, 1);
            }
        }
    }

    #[test]
    fn aborting_unread_activation_and_chain_acknowledgements_releases_the_slot() {
        for bulk_first in [false, true] {
            for activation in [false, true] {
                let mut dev = Device {
                    configured: true,
                    ..Default::default()
                };
                let mut reader = Reader::new(Card);
                let power_on = [0x62, 0, 0, 0, 0, 0, 1, 0, 0, 0];
                let prefix = [0x6f, 2, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0xca];
                let command = if activation {
                    &power_on[..]
                } else {
                    reader.exchange(&power_on).unwrap();
                    &prefix[..]
                };
                assert_eq!(dev.bulk_write(&mut reader, command), 0);
                let abort = [0x72, 0, 0, 0, 0, 0, 2, 0, 0, 0];
                let control = [0x21, 1, 0, 2, 0, 0, 0, 0];
                if bulk_first {
                    assert_eq!(dev.bulk_write(&mut reader, &abort), 0);
                    dev.control(&mut reader, &control).unwrap();
                } else {
                    dev.control(&mut reader, &control).unwrap();
                    assert_eq!(dev.bulk_write(&mut reader, &abort), 0);
                }
                let inactive = u8::from(activation);
                let mut wire = Vec::new();
                for seq in 1..=2 {
                    dev.pending.push_back(ReadUrb {
                        exact: false,
                        seq,
                        ep: 2,
                        len: 64,
                    });
                }
                dev.flush(&mut wire, |_| panic!("unexpected APDU delivery"))
                    .unwrap();
                assert_eq!(
                    &wire[48..58],
                    &[0x80, 0, 0, 0, 0, 0, 1, 0x40 | inactive, 0xff, 0]
                );
                assert_eq!(
                    &wire[106..],
                    &[0x81, 0, 0, 0, 0, 0, 2, inactive, 0, inactive]
                );
                assert!(reader.command_chain.is_none());
                assert_eq!(reader.activation.is_none(), activation);
                assert_eq!(dev.bulk_write(&mut reader, &power_on), 0);
                assert!(reader.activation.is_some());
            }
        }
    }

    #[test]
    fn abort_pairs_control_and_bulk_without_merging_responses() {
        let mut dev = Device::default();
        let mut reader = Reader::new(Card);
        dev.control(&mut reader, &[0, 9, 1, 0, 0, 0, 0, 0]).unwrap();
        let abort = [0x72, 0, 0, 0, 0, 0, 35, 0, 0, 0];
        let control = [0x21, 1, 0, 35, 0, 0, 0, 0];
        let status = [0x81, 0, 0, 0, 0, 0, 35, 1, 0, 1];

        // Bulk arrived first. Its pending read is answered by the control request.
        assert_eq!(dev.bulk_write(&mut reader, &abort), 0);
        assert!(dev.bulk_in.is_empty());
        dev.pending.push_back(ReadUrb {
            exact: false,
            seq: 1,
            ep: 2,
            len: 64,
        });
        dev.control(&mut reader, &control).unwrap();
        let mut reply = Vec::new();
        dev.flush(&mut reply, |_| {}).unwrap();
        assert_eq!(&reply[48..], &status);

        // Control arrived first. A power-on with a different sequence must fail
        // without touching the slot. Its reply and the abort acknowledgement
        // must each complete a separate input transfer.
        dev.control(&mut reader, &control).unwrap();
        assert_eq!(
            dev.bulk_write(&mut reader, &[0x62, 0, 0, 0, 0, 0, 6, 0, 0, 0]),
            0
        );
        assert_eq!(dev.bulk_write(&mut reader, &abort[..4]), 0);
        assert_eq!(dev.bulk_write(&mut reader, &abort[4..]), 0);
        for seq in [2, 3] {
            dev.pending.push_back(ReadUrb {
                exact: false,
                seq,
                ep: 2,
                len: 64,
            });
        }
        reply.clear();
        dev.flush(&mut reply, |_| {}).unwrap();
        assert_eq!(&reply[48..58], &[0x80, 0, 0, 0, 0, 0, 6, 0x41, 0xff, 0]);
        assert_eq!(&reply[106..], &status);
        assert!(reader.activation.is_none());
        assert_eq!(
            dev.bulk_write(&mut reader, &[0x62, 0, 0, 0, 0, 0, 7, 0, 0, 0]),
            0
        );
        assert!(reader.activation.is_some());
    }
}

#[cfg(test)]
mod urb_tests {
    use super::*;
    use std::io::Cursor;

    // Duplex wire with independently readable requests and recorded responses.
    #[derive(Default)]
    struct Wire {
        requests: Cursor<Vec<u8>>,
        replies: Vec<u8>,
    }
    impl Read for Wire {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.requests.read(buf)
        }
    }
    impl Write for Wire {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.replies.write(data)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    struct Card;
    impl ReaderCard for Card {
        fn power_on(&mut self) -> Vec<u8> {
            vec![0x3b, 0x80, 1, 0x81]
        }
        fn power_off(&mut self) {}
        fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
            vec![0x90, 0]
        }
    }
    fn urb(cmd: u32, seq: u32, input: bool, ep: u32, len: u32) -> [u8; 48] {
        let mut b = [0; 48];
        for (i, n) in [cmd, seq, DEVICE_ID, u32::from(input), ep, 0, len]
            .into_iter()
            .enumerate()
        {
            b[i * 4..i * 4 + 4].copy_from_slice(&n.to_be_bytes());
        }
        b
    }
    #[test]
    fn exact_length_usb_reads_report_short_data_and_retire_the_response() {
        #[derive(Default)]
        struct Slot {
            delivered: Vec<Vec<u8>>,
            abandoned: usize,
        }
        impl ReaderCard for Slot {
            fn power_on(&mut self) -> Vec<u8> {
                vec![0x3b, 0]
            }
            fn power_off(&mut self) {}
            fn transmit(&mut self, _: &[u8]) -> Vec<u8> {
                vec![0x90, 0]
            }
            fn response_delivered(&mut self, response: &[u8]) {
                self.delivered.push(response.to_vec());
            }
            fn response_abandoned(&mut self) {
                self.abandoned += 1;
            }
        }
        let mut device = Device {
            configured: true,
            changed: true,
            ..Default::default()
        };
        let mut reader = Reader::new(Slot::default());
        let mut wire = Wire::default();
        reader.exchange(&[0x62, 0, 0, 0, 0, 0, 1, 0, 0, 0]).unwrap();
        for (seq, ep, len, status, expected_length) in [
            (1, 0, 64, REMOTE_IO, 18),
            (2, 3, 8, REMOTE_IO, 2),
            (3, 2, 64, REMOTE_IO, 12),
            (4, 2, 12, 0, 12),
            (5, 2, 64, REMOTE_IO, 0),
        ] {
            let mut header = urb(1, seq, true, ep, len);
            header[20..24].copy_from_slice(&SHORT_NOT_OK.to_be_bytes());
            match (ep, seq) {
                (0, _) => header[40..].copy_from_slice(&[0x80, 6, 0, 1, 0, 0, 64, 0]),
                (2, 5) => device.pending_zlp = true,
                (2, _) => assert_eq!(
                    device.bulk_write(
                        &mut reader,
                        &[0x6f, 4, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x84, 0, 0,]
                    ),
                    0
                ),
                _ => (),
            }
            wire.replies.clear();
            device.submit(&mut wire, &mut reader, seq, &header).unwrap();
            assert_eq!(be32(&wire.replies, 20) as i32, status);
            assert_eq!(be32(&wire.replies, 24), expected_length);
            assert_eq!(wire.replies.len() - 48, expected_length as usize);
            if ep == 2 && expected_length != 0 {
                assert_eq!(&wire.replies[58..], &[0x90, 0]);
            }
        }
        assert_eq!(reader.card.delivered, [vec![0x90, 0]]);
        assert_eq!(reader.card.abandoned, 1);
    }

    #[test]
    fn failed_bulk_out_ack_does_not_execute_an_unconfirmed_command() {
        let mut device = Device {
            configured: true,
            ..Default::default()
        };
        let mut reader = Reader::new(Card);
        // The fixed-size cursor can receive the frame but cannot send RET_SUBMIT.
        let mut frame = [0x62, 0, 0, 0, 0, 0, 1, 0, 0, 0];
        let mut wire = Cursor::new(frame.as_mut_slice());
        let error = device
            .submit(&mut wire, &mut reader, 1, &urb(1, 1, false, 1, 10))
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WriteZero);
        assert!(reader.activation.is_none());
        assert!(device.bulk_in.is_empty());
    }

    #[test]
    fn malformed_control_lengths_preserve_the_configuration_and_wire_alignment() {
        let mut device = Device::default();
        let mut reader = Reader::new(Card);
        let mut wire = Wire::default();
        for (seq, setup, input, len, status) in [
            (1, [0, 9, 1, 0, 0, 0, 0, 0], false, 0, 0),
            // A deconfiguration with a spurious OUT byte must not reset the card.
            (2, [0, 9, 0, 0, 0, 0, 0, 0], false, 1, STALL),
            (3, [0x80, 8, 0, 0, 0, 0, 2, 0], true, 2, STALL),
            (4, [0x81, 10, 0, 0, 0, 0, 0, 0], true, 0, STALL),
            (5, [0x80, 8, 0, 0, 0, 0, 1, 0], true, 1, 0),
        ] {
            let mut header = urb(1, seq, input, 0, len);
            header[40..].copy_from_slice(&setup);
            if !input {
                wire.requests.get_mut().resize(len as usize, 0xff);
            }
            wire.replies.clear();
            device.submit(&mut wire, &mut reader, seq, &header).unwrap();
            assert_eq!(be32(&wire.replies, 20) as i32, status);
            assert!(device.configured);
        }
        assert_eq!(&wire.replies[48..], &[1]);
        assert_eq!(wire.requests.position(), 1);
    }

    #[test]
    fn reselecting_interface_retires_old_transfers_and_keeps_the_icc_active() {
        let mut device = Device::default();
        let mut reader = Reader::new(Card);
        let mut wire = Wire::default();
        device
            .control(&mut reader, &[0, 9, 1, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(
            device.bulk_write(&mut reader, &[0x62, 0, 0, 0, 0, 0, 1, 0, 0, 0]),
            0
        );
        // Consume only the header of the power-on reply. Leave a slot-change
        // read queued after consuming the initial insertion notification.
        device
            .submit(&mut wire, &mut reader, 2, &urb(1, 2, true, 2, 10))
            .unwrap();
        for seq in [3, 4] {
            device
                .submit(&mut wire, &mut reader, seq, &urb(1, seq, true, 3, 2))
                .unwrap();
        }
        // Control half of ABORT has arrived, bulk half is still fragmented.
        device
            .control(&mut reader, &[0x21, 1, 0, 5, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(device.bulk_write(&mut reader, &[0x72, 0, 0]), 0);
        let mut setting = urb(1, 6, false, 0, 0);
        setting[40..].copy_from_slice(&[1, 11, 0, 0, 0, 0, 0, 0]);
        wire.replies.clear();
        device.submit(&mut wire, &mut reader, 6, &setting).unwrap();
        let (control, cancelled) = wire.replies.split_at(48);
        assert_eq!((be32(control, 4), be32(control, 20)), (6, 0));
        assert_eq!(cancelled.len(), 48);
        assert_eq!((be32(cancelled, 4), be32(cancelled, 20) as i32), (4, RESET));
        wire.replies.clear();
        assert_eq!(
            device.bulk_write(&mut reader, &[0x65, 0, 0, 0, 0, 0, 7, 0, 0, 0]),
            0
        );
        device
            .submit(&mut wire, &mut reader, 8, &urb(1, 8, true, 2, 64))
            .unwrap();
        assert_eq!(&wire.replies[48..], &[0x81, 0, 0, 0, 0, 0, 7, 0, 0, 0]);
    }

    #[test]
    fn unlink_discards_pending_read_and_keeps_next_request_aligned() {
        let mut wire = Wire::default();
        let data = wire.requests.get_mut();
        let mut config = urb(1, 1, false, 0, 0);
        config[40..48].copy_from_slice(&[0, 9, 1, 0, 0, 0, 0, 0]);
        data.extend_from_slice(&config);
        data.extend_from_slice(&urb(1, 2, true, 2, 64));
        let mut unlink = urb(2, 3, false, 0, 0);
        unlink[20..24].copy_from_slice(&2u32.to_be_bytes());
        data.extend_from_slice(&unlink);
        data.extend_from_slice(&urb(1, 4, false, 1, 10));
        data.extend_from_slice(&[0x65, 0, 0, 0, 0, 0, 12, 0, 0, 0]);
        data.extend_from_slice(&urb(1, 5, true, 2, 64));
        let mut reader = Reader::new(Card);
        let err = Device::default().run(&mut wire, &mut reader).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
        let replies = wire.replies;
        assert_eq!(replies.len(), 48 * 4 + 10);
        assert_eq!(be32(&replies, 32), u32::MAX);
        assert_eq!(be32(&replies, 48 + 32), 0);
        assert_eq!(be32(&replies, 48), 4);
        assert_eq!(be32(&replies, 48 + 4), 3);
        assert_eq!(be32(&replies, 48 + 20) as i32, RESET);
        assert_eq!(be32(&replies, 2 * 48 + 24), 10);
        assert_eq!(be32(&replies, 3 * 48 + 4), 5);
        assert_eq!(&replies[4 * 48..], &[0x81, 0, 0, 0, 0, 0, 12, 1, 0, 1]);
    }
}
