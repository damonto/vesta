//! Track modem exchanges across T=0 commands. QMI acknowledges one
//! response at a time, including intermediate status words.
#[derive(Default)]
pub(super) struct Continuity {
    activation: Activation,
    response: bool,
    proactive: bool,
    blocks: u32,
    envelope: Envelope,
}

#[derive(Default)]
enum Activation {
    // A reset can restore a suspension marker from an earlier activation.
    #[default]
    MayResume,
    Active,
    TokenIssued,
}

impl Continuity {
    pub(super) fn busy(&self) -> bool {
        !matches!(self.activation, Activation::Active)
            || self.response
            || self.proactive
            || self.blocks != 0
            || self.envelope.received != 0
    }

    pub(super) fn observe(&mut self, command: &[u8], response: &[u8]) {
        let (&[cla, ins, p1, p2, ref body @ ..], &[ref data @ .., sw1, sw2]) = (command, response)
        else {
            self.response = true;
            return;
        };
        let sw = u16::from_be_bytes([sw1, sw2]);
        let success = matches!(sw, 0x9000 | 0x9100..=0x91ff);
        let get_response = ins == 0xc0 && p1 == 0 && p2 == 0;

        // Capabilities and file reads can precede RESUME. After SUSPEND
        // only GET RESPONSE may retrieve its token without cancelling it.
        if (cla, ins, p1) == (0x80, 0x76, 0) && matches!(sw, 0x610a | 0x9000) {
            self.activation = Activation::TokenIssued;
        } else if !get_response {
            let file = matches!(cla, 0..=3 | 0x40..=0x4f)
                && (ins == 0xa4 && p1 != 4 || matches!(ins, 0xb0 | 0xb2));
            if !matches!(self.activation, Activation::MayResume)
                || !(file || (cla, ins) == (0x80, 0xaa))
            {
                self.activation = Activation::Active;
            }
        }

        // TS 102 221 §12.1.1 and Annex C.1.7. An input TPDU can
        // leave optional output after a warning. The next TPDU either
        // retrieves that output or abandons it, even on a different channel.
        let input = matches!(body, [lc, bytes @ ..] if *lc != 0 && usize::from(*lc) == bytes.len());
        // TS 51.011 §9.1 rejects an oversized GET RESPONSE with 6700
        // while retaining the pending bytes for a shorter read.
        self.response = matches!(sw1, 0x61 | 0x6c | 0x9e | 0x9f)
            || self.response && get_response && sw == 0x6700
            || input
                && data.is_empty()
                && matches!(sw, 0x6200..=0x63ff | 0x9001..=0x9fff)
                && (ins, sw) != (0xa2, 0x6282);

        // FETCH itself normally ends in 9000. Wait for TERMINAL RESPONSE,
        // which can announce the next proactive command.
        if matches!(cla, 0x80 | 0xa0) && p1 == 0 && p2 == 0 {
            match ins {
                0x12 if success => self.proactive = true,
                0x14 if success || sw == 0x6a80 => self.proactive = false,
                _ => (),
            }
        }
        self.proactive |= sw1 == 0x91 || matches!(sw, 0x62f2 | 0x63f2);

        let channel = if cla & 0x40 == 0 {
            cla & 3
        } else {
            4 + (cla & 15)
        };
        // T=0 ENVELOPE is consecutive across the whole interface. CAT
        // ENVELOPE uses a proprietary class and has no such transport header.
        if ins == 0xc2 && cla & 0x80 == 0 && sw == 0x9000 && input {
            self.envelope.append(channel, cla, &body[1..]);
        } else {
            self.envelope = Envelope::default();
        }

        // ISO command chains and GP blocks belong to one logical channel.
        // GP STORE DATA and LOAD use b8 for the last block, whereas PUT KEY,
        // DELETE and INSTALL use it for an intermediate block.
        if success && cla & 0x80 == 0 && ins == 0x70 && p1 == 0x80 && p2 < 20 {
            self.blocks &= !(1 << p2);
        }
        let more = if cla & 0x80 == 0 {
            cla & 0x10 != 0 && ins != 0xc2
        } else {
            match ins {
                0xe2 | 0xe8 => p1 & 0x80 == 0,
                0xd8 | 0xe4 | 0xe6 => p1 & 0x80 != 0,
                _ => false,
            }
        };
        if matches!(sw, 0x62f1..=0x62f3 | 0x63f1 | 0x63f2) || success && more {
            self.blocks |= 1 << channel;
        } else if !get_response
            && sw1 != 0x6c
            && !matches!((cla, ins), (0x80 | 0xa0, 0x12 | 0x14 | 0xf2))
        {
            // A 62F2/63F2 continuation survives CAT polling and FETCH.
            self.blocks &= !(1 << channel);
        }
    }
}

// ISO 7816-3 §§12.2.7–8. Only the extended header and byte count are
// needed to distinguish a partial ENVELOPE from its final 9000.
#[derive(Default)]
struct Envelope {
    channel: u8,
    header: [u8; 7],
    received: usize,
}

impl Envelope {
    fn append(&mut self, channel: u8, cla: u8, bytes: &[u8]) {
        if channel != self.channel {
            self.channel = channel;
            self.received = 0;
        }
        if let Some(rest) = self.header.get_mut(self.received..) {
            let n = rest.len().min(bytes.len());
            rest[..n].copy_from_slice(&bytes[..n]);
        }
        self.received += bytes.len();
        if self.received >= self.header.len() {
            let lc = usize::from(u16::from_be_bytes([self.header[5], self.header[6]]));
            let more = cla & 0x10 != 0 && self.header[0] & 0x90 != 0x10;
            let n = self.received - self.header.len();
            if !more && (n == lc || n == lc + 2) {
                self.received = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &[u8] = &[0x90, 0];
    const GET: &[u8] = &[0, 0xc0, 0, 0, 0];
    const STATUS: &[u8] = &[0x80, 0xf2, 0, 0x0c, 0];

    #[test]
    fn the_modem_decides_whether_to_resume() {
        let mut t = Continuity::default();
        assert!(t.busy());
        t.observe(&[0x80, 0xaa, 0, 0, 2, 0xa9, 0], OK);
        t.observe(&[0, 0xa4, 0, 4, 2, 0x2f, 0xe2], &[0x61, 20]);
        t.observe(GET, OK);
        t.observe(&[0, 0xb0, 0, 0, 1], OK);
        assert!(t.busy());
        t.observe(&[0, 0x70, 0, 0, 1], &[1, 0x90, 0]);
        assert!(!t.busy());
        t.observe(&[0x80, 0x76, 0, 0, 4, 0, 1, 0, 5], &[0x61, 10]);
        t.observe(&[0, 0xc0, 0, 0, 10], OK);
        assert!(t.busy());
        t.observe(STATUS, OK);
        assert!(!t.busy());
    }

    #[test]
    fn correction_and_warning_data_stay_with_the_modem() {
        let mut t = Continuity::default();
        for sw in [[0x61, 0], [0x9e, 3], [0x9f, 3], [0x62, 0], [0x63, 0]] {
            t.observe(&[0x80, 0xc2, 0, 0, 1, 0xd1], &sw);
            assert!(t.busy());
            t.observe(GET, &[0x6c, 3]);
            assert!(t.busy());
            t.observe(&[0, 0xc0, 0, 0, 3], &[1, 2, 3, 0x90, 0]);
            assert!(!t.busy());
        }
    }

    #[test]
    fn gsm_length_error_preserves_the_pending_response() {
        let mut t = Continuity::default();
        t.observe(&[0xa0, 0xf2, 0, 0, 0], &[0x9f, 1]);
        t.observe(&[0xa0, 0xc0, 0, 0, 2], &[0x67, 0]);
        assert!(t.busy());
        t.observe(&[0xa0, 0xc0, 0, 0, 1], &[0xff, 0x90, 0]);
        assert!(!t.busy());
    }

    #[test]
    fn a_proactive_command_can_interrupt_a_block_transfer() {
        let mut t = Continuity::default();
        t.observe(&[0x80, 0xcb, 0, 0, 1], &[0x01, 0x62, 0xf2]);
        t.observe(&[0x80, 0x12, 0, 0, 0], OK);
        t.observe(&[0x80, 0x14, 0, 0, 1, 0], OK);
        assert!(t.busy());
        t.observe(&[0x80, 0xcb, 0, 0, 1], &[0x02, 0x90, 0]);
        assert!(!t.busy());
    }

    #[test]
    fn fetch_and_terminal_response_can_repeat() {
        let mut t = Continuity::default();
        let tr = &[0x80, 0x14, 0, 0, 1, 0];
        t.observe(STATUS, &[0x91, 11]);
        for sw in [[0x91, 11], [0x90, 0]] {
            assert!(t.busy());
            t.observe(&[0x80, 0x12, 0, 0, 11], OK);
            t.observe(STATUS, OK);
            assert!(t.busy());
            t.observe(tr, &sw);
        }
        assert!(!t.busy());
    }

    #[test]
    fn channel_blocks_survive_other_channel_traffic() {
        let mut t = Continuity::default();
        t.observe(&[0x81, 0xe2, 0x11, 0, 1, 0xbf], OK);
        t.observe(&[0x12, 0xda, 0, 0, 1, 0], OK);
        t.observe(STATUS, OK);
        assert!(t.busy());
        t.observe(&[0x81, 0xe2, 0x91, 1, 2, 0x20, 0], OK);
        assert!(t.busy());
        t.observe(&[2, 0xda, 0, 0, 1, 0], OK);
        assert!(!t.busy());
    }

    #[test]
    fn split_envelope_accepts_a_fragmented_extended_header() {
        let mut t = Continuity::default();
        t.observe(&[1, 0xc2, 0, 0, 6, 1, 0x30, 0, 0, 0, 0], OK);
        assert!(t.busy());
        t.observe(&[1, 0xc2, 0, 0, 2, 2, 1], OK);
        assert!(t.busy());
        t.observe(&[1, 0xc2, 0, 0, 1, 2], OK);
        assert!(!t.busy());
        t.observe(&[0x80, 0xc2, 0, 0, 2, 0xd1, 0], OK);
        assert!(!t.busy());
    }
}
