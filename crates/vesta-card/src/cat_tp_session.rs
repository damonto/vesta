//! ETSI TS 102 127 v6.13.0, version-zero CAT-TP entity.
//! One receive slot and one outstanding reliable PDU bound buffering per connection.
use crate::{Result, Sw};
use alloc::vec::Vec;
use core::mem;
use vesta_profile::security_domain::CatTpParameters;

const HEADER: usize = 18;
const SYN_HEADER: usize = HEADER + 5;
const SYN: u8 = 0x80;
const ACK: u8 = 0x40;
const EACK: u8 = 0x20;
const RST: u8 = 0x10;
const NUL: u8 = 8;
const SEG: u8 = 4;

const RTO_MS: u64 = 3000;
const CLOSE_WAIT_MS: u64 = 2000;

fn word(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn checksum(bytes: &[u8]) -> u16 {
    let (words, tail) = bytes.as_chunks::<2>();
    let mut sum: u32 = words
        .iter()
        .map(|&pair| u32::from(u16::from_be_bytes(pair)))
        .sum();
    if let [last] = tail {
        sum += u32::from(*last) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

struct Pdu<'a> {
    flags: u8,
    version: u8,
    seq: u16,
    ack: u16,
    window: u16,
    options: &'a [u8],
    data: &'a [u8],
}

impl<'a> Pdu<'a> {
    fn parse(raw: &'a [u8], local: u16, remote: u16) -> Option<Self> {
        let fixed = raw.get(..HEADER)?;
        let header = usize::from(fixed[3]);
        let options = raw.get(HEADER..header)?;
        let data = raw.get(header..)?;
        let flags = fixed[0] & 0xfc;
        if word(&fixed[4..]) != remote
            || word(&fixed[6..]) != local
            || usize::from(word(&fixed[8..])) != data.len()
            || checksum(raw) != 0
        {
            return None;
        }
        let valid = if flags & SYN != 0 {
            flags & !(SYN | ACK) == 0
                && data.is_empty()
                && options
                    .get(4)
                    .is_some_and(|len| options.len() == 5 + usize::from(*len))
        } else if flags & RST != 0 {
            flags & !(RST | ACK) == 0 && options.len() == 1 && data.is_empty()
        } else {
            flags & ACK != 0
                && (flags & NUL == 0 || data.is_empty())
                && (flags & SEG == 0 || !data.is_empty())
                && if flags & EACK == 0 {
                    options.is_empty()
                } else {
                    !options.is_empty() && options.len().is_multiple_of(2)
                }
        };
        valid.then_some(Self {
            flags,
            version: fixed[0] & 3,
            seq: word(&fixed[10..]),
            ack: word(&fixed[12..]),
            window: word(&fixed[14..]),
            options,
            data,
        })
    }

    fn reset(&self, local: u16, remote: u16, reason: u8) -> Vec<u8> {
        let acknowledged = self.flags & ACK != 0;
        Pdu {
            flags: if acknowledged { RST } else { RST | ACK },
            version: 0,
            seq: if acknowledged {
                self.ack.wrapping_add(1)
            } else {
                0
            },
            ack: if acknowledged { 0 } else { self.seq },
            window: 0,
            options: &[reason],
            data: &[],
        }
        .encode(local, remote)
    }

    fn encode(&self, local: u16, remote: u16) -> Vec<u8> {
        let mut raw = Vec::with_capacity(HEADER + self.options.len() + self.data.len());
        raw.extend([
            self.flags | self.version,
            0,
            0,
            (HEADER + self.options.len()) as u8,
        ]);
        for value in [
            local,
            remote,
            self.data.len() as u16,
            self.seq,
            self.ack,
            self.window,
            0,
        ] {
            raw.extend(value.to_be_bytes());
        }
        raw.extend(self.options);
        raw.extend(self.data);
        let check = checksum(&raw);
        raw[16..18].copy_from_slice(&check.to_be_bytes());
        raw
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OpenMode {
    Active,
    Passive,
}

#[derive(PartialEq)]
enum State {
    Listen(Vec<u8>),
    SynReceived,
    SynSent,
    Open,
    CloseWait(Option<u64>),
    Closed,
}

struct Outstanding {
    ends_sdu: bool,
    packet: Vec<u8>,
    last_sent: Option<u64>,
    retries: u8,
}

impl Outstanding {
    fn new(packet: Vec<u8>) -> Self {
        Self {
            packet,
            ends_sdu: false,
            last_sent: None,
            retries: 0,
        }
    }
}

/// Upper-layer limits and receive notification for an established CAT-TP association.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CatTpConnectionInfo {
    /// Largest SDU the application can send under the negotiated peer limit.
    pub max_send_sdu: u16,
    /// Largest SDU this card advertised in its SYN.
    pub max_receive_sdu: u16,
    /// Number of octets in the complete SDU available to the application.
    pub pending_sdu_len: Option<usize>,
}

pub(crate) struct Session {
    state: State,
    empty_peer_id: bool,
    peer_id: Vec<u8>,
    local: u16,
    remote: u16,
    limits: CatTpParameters,
    send_limits: CatTpParameters,
    next_seq: u16,
    received_seq: u16,
    peer_credit: u16,
    max_retries: u8,
    outstanding: Option<Outstanding>,
    sdu_acknowledged: bool,
    outgoing: alloc::vec::IntoIter<u8>,
    assembling: Vec<u8>,
    complete: Option<Vec<u8>>,
    ack_needed: bool,
    advertised_zero: bool,
    nul_pending: bool,
    out_of_order_nul: Option<u16>,
    control: Option<Vec<u8>>,
}

impl Session {
    pub(super) fn new(
        mode: OpenMode,
        local: u16,
        remote: u16,
        initial_seq: u16,
        limits: CatTpParameters,
        identification: &[u8],
        max_retries: u8,
    ) -> Result<Self> {
        if local == 0
            || (mode == OpenMode::Active && remote == 0)
            || identification.len() > u8::MAX as usize - SYN_HEADER
            || SYN_HEADER + identification.len() > usize::from(limits.max_pdu_size)
            || max_retries == 0
        {
            return Err(Sw::DATA);
        }
        let mut options = Vec::with_capacity(5 + identification.len());
        options.extend(limits.max_pdu_size.to_be_bytes());
        options.extend(limits.max_sdu_size.to_be_bytes());
        options.push(identification.len() as u8);
        options.extend(identification);
        let (state, outstanding) = match mode {
            OpenMode::Active => {
                let packet = Pdu {
                    flags: SYN,
                    version: 0,
                    seq: initial_seq,
                    ack: 0,
                    window: 0,
                    options: &options,
                    data: &[],
                }
                .encode(local, remote);
                (State::SynSent, Some(Outstanding::new(packet)))
            }
            OpenMode::Passive => (State::Listen(options), None),
        };
        Ok(Self {
            state,
            peer_id: Vec::new(),
            empty_peer_id: false,
            local,
            remote,
            limits,
            send_limits: limits,
            next_seq: initial_seq.wrapping_add(1),
            received_seq: 0,
            peer_credit: 0,
            max_retries,
            outstanding,
            sdu_acknowledged: false,
            outgoing: Vec::new().into_iter(),
            assembling: Vec::new(),
            complete: None,
            ack_needed: false,
            advertised_zero: false,
            nul_pending: false,
            out_of_order_nul: None,
            control: None,
        })
    }

    fn packet(&self, flags: u8, options: &[u8], data: &[u8]) -> Vec<u8> {
        Pdu {
            flags,
            version: 0,
            seq: self.next_seq,
            ack: self.received_seq,
            window: u16::from(self.complete.is_none()),
            options,
            data,
        }
        .encode(self.local, self.remote)
    }

    pub(crate) fn require_empty_peer_id(&mut self) {
        self.empty_peer_id = true;
    }

    pub(crate) fn is_closing(&self) -> bool {
        matches!(self.state, State::CloseWait(_) | State::Closed)
    }

    pub(crate) fn is_open(&self) -> bool {
        self.state == State::Open
    }

    pub(crate) fn peer(&self) -> Option<(u16, &[u8])> {
        self.is_open().then_some((self.remote, &self.peer_id))
    }

    pub(crate) fn connection_info(&self) -> Option<CatTpConnectionInfo> {
        self.is_open().then(|| CatTpConnectionInfo {
            max_send_sdu: self.send_limits.max_sdu_size,
            max_receive_sdu: self.limits.max_sdu_size,
            pending_sdu_len: self.complete.as_ref().map(Vec::len),
        })
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    pub(crate) fn send(&mut self, sdu: &[u8]) -> Result<()> {
        if !self.is_open() || self.outgoing.len() != 0 {
            return Err(Sw::CONDITIONS);
        }
        if sdu.is_empty() || sdu.len() > usize::from(self.send_limits.max_sdu_size) {
            return Err(Sw::LENGTH);
        }
        // A previous SDU can still have its final PDU in flight when a new
        // SDU is queued. Only an ACK for the newly queued SDU counts now.
        if let Some(previous) = &mut self.outstanding {
            previous.ends_sdu = false;
        }
        self.sdu_acknowledged = false;
        self.outgoing = Vec::from(sdu).into_iter();
        Ok(())
    }

    pub(crate) fn sdu_acknowledged(&self) -> bool {
        self.sdu_acknowledged
    }

    pub(crate) fn response_limit(&self) -> Option<usize> {
        (self.is_open() && self.outgoing.len() == 0)
            .then_some(usize::from(self.send_limits.max_sdu_size))
    }

    pub(crate) fn send_nul(&mut self) -> Result<()> {
        if !self.is_open() || self.outstanding.is_some() || self.nul_pending {
            return Err(Sw::CONDITIONS);
        }
        self.nul_pending = true;
        Ok(())
    }

    pub(crate) fn take_sdu(&mut self) -> Option<Vec<u8>> {
        let sdu = self.complete.take()?;
        // §5.3.3: announce a reopened window in a reliable NUL PDU.
        self.nul_pending |= self.advertised_zero;
        Some(sdu)
    }

    fn stop(&mut self, reason: Option<u8>) {
        let flags = if self.is_open() { RST | ACK } else { RST };
        self.control = reason.map(|reason| self.packet(flags, &[reason], &[]));
        self.state = State::CloseWait(None);
        self.outstanding = None;
        self.outgoing = Vec::new().into_iter();
        self.assembling.clear();
        self.complete = None;
    }

    pub(crate) fn close(&mut self) {
        match self.state {
            State::Open => self.stop(Some(0)),
            State::Listen(_) => {
                self.control = None;
                self.state = State::Closed;
            }
            State::SynReceived | State::SynSent => {
                self.stop(Some(0));
                self.state = State::Closed;
            }
            _ => (),
        }
    }

    pub(crate) fn receive(&mut self, raw: &[u8]) {
        if raw.len() > usize::from(self.limits.max_pdu_size) {
            return;
        }
        let remote = if self.remote == 0 {
            let Some(port) = raw.get(4..6) else { return };
            let port = word(port);
            if port == 0 {
                return;
            }
            port
        } else {
            self.remote
        };
        let Some(pdu) = Pdu::parse(raw, self.local, remote) else {
            return;
        };
        match self.state {
            State::Listen(_) => self.receive_listen(remote, pdu),
            State::SynReceived => self.receive_syn_received(pdu),
            State::SynSent => self.receive_handshake(pdu),
            State::Open => self.receive_open(pdu),
            _ => (),
        }
    }

    fn reset_for(&mut self, pdu: &Pdu<'_>, reason: u8) {
        self.stop(None);
        self.control = Some(pdu.reset(self.local, self.remote, reason));
        self.state = State::Closed;
    }

    fn receive_listen(&mut self, remote: u16, pdu: Pdu<'_>) {
        if pdu.flags & RST != 0 {
            return;
        }
        if pdu.flags & ACK != 0 {
            self.control = Some(pdu.reset(self.local, remote, 4));
            return;
        }
        if pdu.flags != SYN {
            return;
        }
        let peer_pdu = word(pdu.options);
        let State::Listen(options) = &self.state else {
            return;
        };
        if usize::from(peer_pdu) < HEADER + options.len() {
            self.control = Some(pdu.reset(self.local, remote, 1));
            return;
        }
        let packet = Pdu {
            flags: SYN | ACK,
            version: 0,
            seq: self.next_seq.wrapping_sub(1),
            ack: pdu.seq,
            window: 1,
            options,
            data: &[],
        }
        .encode(self.local, remote);
        self.remote = remote;
        self.received_seq = pdu.seq;
        self.set_peer_limits(&pdu);
        self.outstanding = Some(Outstanding::new(packet));
        self.state = State::SynReceived;
    }

    fn set_peer_limits(&mut self, pdu: &Pdu<'_>) {
        self.send_limits.max_pdu_size = self.limits.max_pdu_size.min(word(pdu.options));
        self.send_limits.max_sdu_size = self.limits.max_sdu_size.min(word(&pdu.options[2..]));
        self.peer_id = pdu.options[5..].into();
    }

    fn receive_syn_received(&mut self, pdu: Pdu<'_>) {
        if self
            .outstanding
            .as_ref()
            .is_none_or(|sent| sent.last_sent.is_none())
        {
            return;
        }
        if pdu.seq != self.received_seq.wrapping_add(1) {
            self.control = Some(self.packet(ACK, &[], &[]));
            return;
        }
        if pdu.flags & RST != 0 {
            self.stop(None);
            self.state = State::Closed;
        } else if pdu.flags & (SYN | EACK) != 0 || pdu.ack != self.next_seq.wrapping_sub(1) {
            self.reset_for(&pdu, 4);
        } else {
            self.outstanding = None;
            self.peer_credit = pdu.window;
            self.state = State::Open;
            self.receive_open(pdu);
        }
    }

    fn receive_handshake(&mut self, pdu: Pdu<'_>) {
        if self
            .outstanding
            .as_ref()
            .is_none_or(|sent| sent.last_sent.is_none())
        {
            return;
        }
        let acknowledges_syn = pdu.ack == self.next_seq.wrapping_sub(1);
        if pdu.flags & RST != 0 {
            if pdu.flags & ACK != 0 {
                self.stop(None);
                self.state = State::Closed;
            }
            return;
        }
        if pdu.flags != SYN | ACK {
            if pdu.flags == SYN || (pdu.flags & ACK != 0 && !acknowledges_syn) {
                self.reset_for(&pdu, 4);
            }
            return;
        }
        if !acknowledges_syn {
            return;
        }
        let peer_pdu = word(pdu.options);
        if pdu.version != 0 {
            self.reset_for(&pdu, 6);
        } else if usize::from(peer_pdu) < SYN_HEADER || self.empty_peer_id && pdu.options[4] != 0 {
            self.reset_for(&pdu, 1);
        } else {
            self.received_seq = pdu.seq;
            self.peer_credit = pdu.window;
            self.set_peer_limits(&pdu);
            self.outstanding = None;
            self.ack_needed = true;
            self.state = State::Open;
        }
    }

    fn receive_open(&mut self, pdu: Pdu<'_>) {
        let distance = pdu.seq.wrapping_sub(self.received_seq);
        let window = u16::from(self.complete.is_none());
        if distance == 0 || distance > window + 1 {
            self.ack_needed = true;
            return;
        }
        if pdu.flags & RST != 0 {
            self.stop(None);
            return;
        }
        if pdu.flags & SYN != 0 {
            // TS 102 127 figure 26. Address the reset to the new SYN, which
            // can belong to a peer that restarted during this association.
            self.reset_for(&pdu, 4);
            return;
        }

        let previous = self.next_seq.wrapping_sub(1);
        if pdu.ack == previous {
            if let Some(sent) = self.outstanding.take() {
                self.sdu_acknowledged |= sent.ends_sdu;
                self.peer_credit = self.peer_credit.saturating_sub(1);
            }
            self.peer_credit = self.peer_credit.max(pdu.window);
        } else if self.outstanding.is_some() && pdu.ack == previous.wrapping_sub(1) {
            self.peer_credit = self.peer_credit.max(pdu.window);
        }

        if pdu.flags & NUL == 0 && pdu.data.is_empty() {
            return;
        }
        self.ack_needed = true;
        // With one data slot, only a NUL may arrive out of order and
        // still be accepted one position beyond the window (§5.3.3).
        if distance == 2 && pdu.flags & NUL != 0 {
            self.out_of_order_nul = Some(pdu.seq);
        }
        if distance != 1 || (!pdu.data.is_empty() && window == 0) {
            return;
        }
        if !pdu.data.is_empty() {
            if self.assembling.len() + pdu.data.len() > usize::from(self.limits.max_sdu_size) {
                self.stop(Some(4));
                return;
            }
            self.assembling.extend(pdu.data);
            if pdu.flags & SEG == 0 {
                self.complete = Some(mem::take(&mut self.assembling));
            }
        }
        self.received_seq = self.out_of_order_nul.take().unwrap_or(pdu.seq);
    }

    /// SEND DATA may spend longer than one RTO waiting for FETCH or terminal
    /// completion. Start the peer's timeout from the confirmed transmission.
    pub(crate) fn confirm_send(&mut self, packet: &[u8], now_ms: u64) {
        if let Some(sent) = self
            .outstanding
            .as_mut()
            .filter(|sent| sent.packet == packet)
        {
            sent.last_sent = Some(now_ms);
        }
    }

    pub(crate) fn next_pdu(&mut self, now_ms: u64) -> Option<Vec<u8>> {
        if let State::CloseWait(since) = &mut self.state {
            let since = *since.get_or_insert(now_ms);
            if now_ms.saturating_sub(since) >= CLOSE_WAIT_MS {
                self.state = State::Closed;
            }
            return self.control.take();
        }
        if let Some(control) = self.control.take() {
            return Some(control);
        }
        if let Some(sent) = &mut self.outstanding {
            if sent
                .last_sent
                .is_none_or(|time| now_ms.saturating_sub(time) >= RTO_MS)
            {
                if sent.retries == self.max_retries && sent.last_sent.is_some() {
                    self.stop(None);
                    self.control = Some(self.packet(RST, &[5], &[]));
                    self.state = State::CloseWait(Some(now_ms));
                    return self.control.take();
                }
                sent.retries += u8::from(sent.last_sent.is_some());
                sent.last_sent = Some(now_ms);
                return Some(sent.packet.clone());
            }
        }
        if !self.is_open() {
            return None;
        }
        let sequence = self.out_of_order_nul.map(u16::to_be_bytes);
        let options = sequence.as_ref().map_or(&[][..], |n| n.as_slice());
        let ack = if sequence.is_some() { ACK | EACK } else { ACK };
        if mem::take(&mut self.ack_needed) {
            self.advertised_zero = self.complete.is_some();
            return Some(self.packet(ack, options, &[]));
        }
        if self.outstanding.is_some() {
            return None;
        }
        let mut ends_sdu = false;
        let packet = if mem::take(&mut self.nul_pending) {
            self.packet(NUL | ack, options, &[])
        } else if self.peer_credit != 0 && self.outgoing.len() != 0 {
            let available = usize::from(self.send_limits.max_pdu_size) - HEADER - options.len();
            let data: Vec<_> = self.outgoing.by_ref().take(available).collect();
            ends_sdu = self.outgoing.len() == 0;
            let flags = if ends_sdu { ack } else { ack | SEG };
            self.packet(flags, options, &data)
        } else {
            return None;
        };
        self.advertised_zero = self.complete.is_some();
        self.next_seq = self.next_seq.wrapping_add(1);
        self.outstanding = Some(Outstanding {
            ends_sdu,
            packet: packet.clone(),
            last_sent: Some(now_ms),
            retries: 0,
        });
        Some(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // pySim CatTpConnection's wire codec, ETSI TS 102 127 figures 38–41.
    const SYN_PACKET: &[u8] = &[
        0x80, 0, 0, 23, 0, 1, 0, 2, 0, 0, 255, 255, 0, 0, 0, 0, 0x7f, 0xa5, 0, 24, 0, 40, 0,
    ];
    const SYN_ACK: &[u8] = &[
        0xc0, 0, 0, 23, 0, 2, 0, 1, 0, 0, 255, 255, 255, 255, 0, 2, 0x3f, 0xae, 0, 23, 0, 30, 0,
    ];
    const FINAL_ACK: &[u8] = &[
        0x40, 0, 0, 18, 0, 1, 0, 2, 0, 0, 0, 0, 255, 255, 0, 1, 0xbf, 0xe9,
    ];

    fn connect() -> Session {
        Session::new(
            OpenMode::Active,
            1,
            2,
            u16::MAX,
            CatTpParameters {
                max_pdu_size: 24,
                max_sdu_size: 40,
            },
            &[],
            1,
        )
        .unwrap()
    }

    fn open() -> Session {
        let mut session = connect();
        assert_eq!(session.next_pdu(0).as_deref(), Some(SYN_PACKET));
        session.receive(SYN_ACK);
        assert!(session.is_open());
        assert_eq!(session.next_pdu(0).as_deref(), Some(FINAL_ACK));
        session
    }

    fn peer(flags: u8, seq: u16, ack: u16, window: u16, data: &[u8]) -> Vec<u8> {
        Pdu {
            flags,
            version: 0,
            seq,
            ack,
            window,
            options: &[],
            data,
        }
        .encode(2, 1)
    }

    #[test]
    fn active_open_segments_and_delivers_once_at_sequence_wrap() {
        let mut session = open();
        assert_eq!(session.send(&[0; 31]), Err(Sw::LENGTH));
        session.send(b"1234567").unwrap();
        let first = session.next_pdu(1).unwrap();
        let parsed = Pdu::parse(&first, 2, 1).unwrap();
        assert_eq!(
            (parsed.flags, parsed.seq, parsed.data),
            (ACK | SEG, 0, b"12345".as_slice())
        );
        assert!(session.next_pdu(2).is_none());
        assert_eq!(session.next_pdu(3001), Some(first));
        session.receive(&peer(ACK | SEG, 0, 0, 2, b"abcdef"));
        let ack = session.next_pdu(3002).unwrap();
        assert_eq!(Pdu::parse(&ack, 2, 1).unwrap().ack, 0);
        assert!(!session.sdu_acknowledged());
        let last = session.next_pdu(3002).unwrap();
        let parsed = Pdu::parse(&last, 2, 1).unwrap();
        assert_eq!(
            (parsed.flags, parsed.seq, parsed.data),
            (ACK, 1, b"67".as_slice())
        );
        let finish = peer(ACK, 1, 1, 2, b"g");
        let mut noise = finish.clone();
        *noise.last_mut().unwrap() ^= 1;
        session.receive(&noise);
        assert!(session.take_sdu().is_none());
        assert!(!session.sdu_acknowledged());
        session.receive(&finish);
        assert!(session.sdu_acknowledged());
        session.receive(&finish);
        let ack = session.next_pdu(3003).unwrap();
        let parsed = Pdu::parse(&ack, 2, 1).unwrap();
        assert_eq!((parsed.ack, parsed.window), (1, 0));
        assert_eq!(session.take_sdu().as_deref(), Some(b"abcdefg".as_slice()));
        assert!(session.take_sdu().is_none());
        let nul = session.next_pdu(3004).unwrap();
        let parsed = Pdu::parse(&nul, 2, 1).unwrap();
        assert_eq!((parsed.flags, parsed.window, parsed.seq), (ACK | NUL, 1, 2));
        session.receive(&peer(ACK, 2, 2, 2, &[]));
        assert!(session.next_pdu(6005).is_none());
        session.close();
        let rst = session.next_pdu(6005).unwrap();
        let parsed = Pdu::parse(&rst, 2, 1).unwrap();
        assert_eq!((parsed.flags, parsed.options), (RST | ACK, [0].as_slice()));
        assert!(session.next_pdu(8005).is_none());
        assert!(session.is_closed());
    }

    #[test]
    fn acknowledgement_of_previous_sdu_does_not_complete_the_queued_one() {
        let mut session = open();
        session.send(b"first").unwrap();
        session.next_pdu(1).unwrap();
        session.send(b"next").unwrap();
        session.receive(&peer(ACK, 0, 0, 1, &[]));
        assert!(!session.sdu_acknowledged());
        session.next_pdu(2).unwrap();
        session.receive(&peer(ACK, 0, 0, 1, &[]));
        assert!(!session.sdu_acknowledged());
        session.receive(&peer(ACK, 0, 1, 1, &[]));
        assert!(session.sdu_acknowledged());
    }

    #[test]
    fn nul_ahead_of_missing_data_is_selectively_then_cumulatively_acknowledged() {
        let mut session = open();
        let nul = peer(ACK | NUL, 1, u16::MAX, 2, &[]);
        for time in [1, 2] {
            session.receive(&nul);
            let raw = session.next_pdu(time).unwrap();
            let pdu = Pdu::parse(&raw, 2, 1).unwrap();
            assert_eq!(
                (pdu.flags, pdu.ack, pdu.options),
                (ACK | EACK, u16::MAX, &[0, 1][..])
            );
        }
        session.receive(&peer(ACK, 0, u16::MAX, 2, b"x"));
        let raw = session.next_pdu(3).unwrap();
        let pdu = Pdu::parse(&raw, 2, 1).unwrap();
        assert_eq!((pdu.flags, pdu.ack, pdu.window), (ACK, 1, 0));
        assert_eq!(session.take_sdu().as_deref(), Some(&b"x"[..]));
    }

    #[test]
    fn upper_layer_nul_is_reliable_at_zero_peer_credit() {
        let mut session = open();
        session.peer_credit = 0;
        session.send_nul().unwrap();
        let raw = session.next_pdu(1).unwrap();
        let pdu = Pdu::parse(&raw, 2, 1).unwrap();
        assert_eq!((pdu.flags, pdu.seq), (ACK | NUL, 0));
        assert_eq!(session.send_nul(), Err(Sw::CONDITIONS));
        assert_eq!(session.next_pdu(3001), Some(raw));
        session.receive(&peer(ACK, 0, 0, 0, &[]));
        assert!(session.next_pdu(6001).is_none());
    }

    #[test]
    fn push_requires_empty_identification_from_the_peer() {
        let packet = Pdu {
            flags: SYN | ACK,
            version: 0,
            seq: 3,
            ack: u16::MAX,
            window: 1,
            options: &[0, 24, 0, 40, 1, 0x01],
            data: &[],
        }
        .encode(2, 1);
        let mut ordinary = connect();
        ordinary.next_pdu(0);
        ordinary.receive(&packet);
        assert!(ordinary.is_open());
        let mut push = connect();
        push.require_empty_peer_id();
        push.next_pdu(0);
        push.receive(&packet);
        assert!(push.is_closing());
    }

    #[test]
    fn passive_handshake_binds_only_the_accepted_port_and_confirms_piggybacked_data() {
        let limits = CatTpParameters {
            max_pdu_size: 64,
            max_sdu_size: 100,
        };
        for permitted in [0, 2] {
            let mut server =
                Session::new(OpenMode::Passive, 1, permitted, u16::MAX, limits, b"s", 1).unwrap();
            assert!(server.next_pdu(0).is_none());
            let syn = Pdu {
                flags: SYN,
                version: 2,
                seq: u16::MAX,
                ack: 0,
                window: 0,
                options: &[0, 38, 0, 40, 1, b'c'],
                data: &[],
            };
            if permitted != 0 {
                server.receive(&syn.encode(3, 1));
                assert!(server.next_pdu(0).is_none());
            }
            server.receive(&syn.encode(2, 1));
            let wire = server.next_pdu(1).unwrap();
            let response = Pdu::parse(&wire, 2, 1).unwrap();
            assert_eq!(
                (response.flags, response.version, response.seq, response.ack),
                (SYN | ACK, 0, u16::MAX, u16::MAX)
            );
            assert_eq!(response.options, &[0, 64, 0, 100, 1, b's']);
            assert_eq!(server.next_pdu(1 + RTO_MS), Some(wire));
            assert_eq!(server.peer(), None);
            let confirm = Pdu {
                flags: ACK,
                version: 0,
                seq: 0,
                ack: u16::MAX,
                window: 1,
                options: &[],
                data: b"hello",
            };
            server.receive(&confirm.encode(3, 1));
            assert!(!server.is_open());
            server.receive(&confirm.encode(2, 1));
            assert_eq!(server.peer(), Some((2, b"c".as_slice())));
            assert_eq!(server.take_sdu().as_deref(), Some(b"hello".as_slice()));
            assert_eq!(server.connection_info().unwrap().max_send_sdu, 40);
        }
    }

    #[test]
    fn peer_reopening_an_established_association_receives_a_reset_for_its_syn() {
        for (flags, ack, expected_flags, expected_seq, expected_ack) in
            [(SYN, 0, RST | ACK, 0, 1), (SYN | ACK, 42, RST, 43, 0)]
        {
            let mut session = open();
            let syn = Pdu {
                flags,
                version: 0,
                seq: 1,
                ack,
                window: 1,
                options: &[0, 24, 0, 40, 0],
                data: &[],
            }
            .encode(2, 1);
            session.receive(&syn);
            let wire = session.next_pdu(1).unwrap();
            let rst = Pdu::parse(&wire, 2, 1).unwrap();
            assert_eq!(
                (rst.flags, rst.seq, rst.ack, rst.window),
                (expected_flags, expected_seq, expected_ack, 0)
            );
            assert_eq!(rst.options, [4]);
            assert!(session.is_closed());
            assert!(session.next_pdu(2).is_none());
        }
    }

    #[test]
    fn active_handshake_handles_resets_and_unexpected_acknowledgements() {
        for (flags, ack, expected, closed) in [
            (RST, 0, None, false),
            (RST | ACK, 0, None, true),
            (SYN, 0, Some((RST | ACK, 0, 9)), true),
            (ACK, 7, Some((RST, 8, 0)), true),
            (ACK, u16::MAX, None, false),
            (SYN | ACK, 7, None, false),
        ] {
            let mut session = connect();
            session.next_pdu(0);
            let options: &[u8] = if flags & SYN != 0 {
                &[0, 24, 0, 40, 0]
            } else if flags & RST != 0 {
                &[0]
            } else {
                &[]
            };
            session.receive(
                &Pdu {
                    flags,
                    version: 0,
                    seq: 9,
                    ack,
                    window: 1,
                    options,
                    data: &[],
                }
                .encode(2, 1),
            );
            let packet = session.next_pdu(1);
            let reset = packet.as_ref().map(|raw| {
                let reply = Pdu::parse(raw, 2, 1).unwrap();
                assert_eq!((reply.window, reply.options), (0, &[4][..]));
                (reply.flags, reply.seq, reply.ack)
            });
            assert_eq!(reset, expected);
            assert_eq!(session.is_closed(), closed);
        }
    }

    #[test]
    fn retry_limit_on_established_connection_emits_plain_reset() {
        let mut session = open();
        session.send(b"x").unwrap();
        let data = session.next_pdu(0).unwrap();
        assert_eq!(session.next_pdu(RTO_MS), Some(data));
        let packet = session.next_pdu(2 * RTO_MS).unwrap();
        let reset = Pdu::parse(&packet, 2, 1).unwrap();
        assert_eq!((reset.flags, reset.seq, reset.options), (RST, 1, &[5][..]));
    }

    #[test]
    fn lost_syn_retries_and_reports_retry_limit() {
        let mut session = connect();
        assert_eq!(session.next_pdu(42).as_deref(), Some(SYN_PACKET));
        assert!(session.next_pdu(2000).is_none());
        assert_eq!(session.next_pdu(3042).as_deref(), Some(SYN_PACKET));
        let rst = session.next_pdu(6042).unwrap();
        assert_eq!(Pdu::parse(&rst, 2, 1).unwrap().options, [5]);
        assert!(!session.is_open());
    }
}
