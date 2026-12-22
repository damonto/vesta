//! ISO 7816-3 §12.2.7–8, case 3E/4E over T=0 ENVELOPE.
use super::{
    wire::{encoded_channel, Command},
    Result, Sw,
};
use alloc::vec::Vec;

const CHAINING: u8 = 0x10;

/// T=0 mapping accepts unprotected interindustry ENVELOPE on channels 0–19.
pub(super) fn channel(part: &Command<'_>) -> Option<usize> {
    (part.ins == 0xc2 && matches!(part.cla & !CHAINING, 0..=3 | 0x40..=0x4f))
        .then(|| encoded_channel(part.cla))
}

pub(super) struct Envelope {
    pub channel: usize,
    pub bytes: Vec<u8>,
    explicit_chain: bool,
}

impl Envelope {
    pub(super) fn new(channel: usize) -> Self {
        Self {
            channel,
            bytes: Vec::new(),
            explicit_chain: false,
        }
    }

    /// Accumulate short case 3 TPDUs up to the Java Card signed-short limit.
    pub(super) fn append(&mut self, part: &Command<'_>) -> Result<bool> {
        if part.p1 != 0 || part.p2 != 0 {
            return Err(Sw::PARAM);
        }
        // A chained sender can mark the end with a separate, empty TPDU
        // (ISO 7816-3 §12.2.7). Its P3=00 represents absent command data.
        let terminator = part.data.is_empty()
            && self.explicit_chain
            && part.cla & CHAINING == 0
            && matches!(part.le, None | Some(256));
        if part.extended
            || (!terminator && (part.data.is_empty() || part.le.is_some()))
            || self.bytes.len() + part.data.len() > 7 + i16::MAX as usize + 2
        {
            return Err(Sw::LENGTH);
        }
        self.bytes.extend_from_slice(part.data);
        let cla = self.bytes[0];
        if encoded_channel(cla) != self.channel {
            return Err(Sw::CLASS);
        }
        if cla & 0x80 == 0 && self.bytes.get(1) == Some(&0xc2) {
            return Err(Sw::DATA);
        }
        // ISO 7816-3 §12.2.1: wrapping an interindustry APDU that already
        // carries b5 preserves b5 on every TPDU. Otherwise the transport
        // can signal its last fragment by clearing b5.
        let more = part.cla & CHAINING != 0 && cla & (0x80 | CHAINING) != CHAINING;
        let last = self.explicit_chain && !more;
        self.explicit_chain |= more;
        if self.bytes.len() < 7 {
            return if last { Err(Sw::LENGTH) } else { Ok(false) };
        }
        let lc = usize::from(u16::from_be_bytes([self.bytes[5], self.bytes[6]]));
        if self.bytes[4] != 0 || !(1..=i16::MAX as usize).contains(&lc) {
            return Err(Sw::LENGTH);
        }
        match self.bytes.len().checked_sub(7 + lc) {
            None | Some(1) if !last => Ok(false),
            // A complete Lc body may still be followed by a separate Le.
            Some(0 | 2) => Ok(!more),
            _ => Err(Sw::LENGTH),
        }
    }
}
