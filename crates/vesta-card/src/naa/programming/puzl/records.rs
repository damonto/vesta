//! The list header ends after 52 bits. Each zone (including its CRC) can
//! also be sent by itself, so its padding is relative to the record start.
use super::Decode;
use crate::naa::{
    fields::{FieldWriter, Fields},
    programming::segments::{crc16, valid_crc},
};
use alloc::{collections::BTreeSet, vec::Vec};

#[cfg(test)]
mod tests;
mod type6;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ZoneId {
    pub id: u16,
    pub sid: u16,
}

pub(super) struct Zone {
    pub key: ZoneId,
    pub bytes: Vec<u8>,
}

impl Zone {
    pub(super) fn set_priority(&mut self, priority: u8) {
        self.bytes[0] = (self.bytes[0] & 0x87) | priority << 3;
        let (body, checksum) = self
            .bytes
            .split_last_chunk_mut::<2>()
            .expect("decoded zone CRC");
        *checksum = crc16(body);
    }

    pub(super) fn decode(bytes: &[u8]) -> Decode<Self> {
        let mut f = Fields::new(bytes);
        let entry = Self::read(&mut f)?;
        f.finish()?;
        Ok(entry)
    }

    fn read(input: &mut Fields) -> Decode<Self> {
        let mut raw = input.clone();
        let start = input.position();
        let info = input.read(1)? != 0;
        input.skip(4)?; // UZ_PRIORITY
        let id = input.read_word(16)? as u16;
        if id & 0x3000 != 0 {
            // C.S0016-D table 3.5.1.13-1 reserves bits 13 and 14.
            return Err(4);
        }
        let sid = if info {
            let sid = input.read_word(15)? as u16;
            input.skip(8)?; // UZ_NAME_ENCODING
            let name_len = usize::from(input.read(5)?);
            input.skip(8 * name_len + 1)?; // UZ_NAME and ACTIVE_FLAG
            sid
        } else {
            0
        };
        if input.read(3)? > 2 {
            // PRIORITY_CONTROL
            return Err(4);
        }
        input.skip(1 + usize::from(info) + 4)?; // Registration, notification, revision.
        let kind = input.read(3)?;
        let count = input.read(4)?;
        match (kind, count) {
            (0, 0) => (),
            (1 | 3, _) => {
                for _ in 0..count {
                    geo(input)?;
                }
            }
            (2, _) => {
                for _ in 0..count {
                    overhead(input)?;
                }
            }
            (4, 1) => separate_carrier(input)?,
            (5, 1) => type6::read(input, info)?,
            _ => return Err(4),
        }
        input.padding_from(start)?;
        input.skip(16)?;
        let size = (input.position() - start) / 8;
        if size > 0xfff {
            return Err(2);
        }
        let bytes = (0..size).map(|_| raw.read(8)).collect::<Decode<Vec<_>>>()?;
        if !valid_crc(&bytes) {
            return Err(9);
        }
        Ok(Self {
            key: ZoneId { id, sid },
            bytes,
        })
    }
}

fn geo(f: &mut Fields) -> Decode<()> {
    let start = f.position();
    let kind = f.read(3)?;
    if kind > 2 {
        return Err(4);
    }
    coordinates(f, 22)?;
    height(f)?;
    f.skip(9)?; // Anchor height magnitude
    if kind != 2 {
        f.skip(10)?; // Circle and segmented linear include a radius.
    }
    f.skip(4)?;
    if kind != 0 {
        let points = usize::from(f.read(5)?);
        f.skip(points * 22)?;
    }
    f.padding_from(start)
}

fn signed(f: &mut Fields, width: usize, min: i32, max: i32) -> Decode<()> {
    let shift = 32 - width;
    let value = (f.read_word(width)? << shift) as i32 >> shift;
    (min..=max).contains(&value).then_some(()).ok_or(4)
}

fn coordinates(f: &mut Fields, longitude_bits: usize) -> Decode<()> {
    signed(f, 23, -1_296_000, 1_296_000)?;
    signed(f, longitude_bits, -2_592_000, 2_592_000)
}

fn height(f: &mut Fields) -> Decode<()> {
    signed(f, 16, -500, 15_883)
}

fn overhead(f: &mut Fields) -> Decode<()> {
    let start = f.position();
    match f.read(3)? {
        0 => f.skip(4)?,
        kind @ 1..=3 => {
            let count = usize::from(f.read(5)?);
            let width = if kind == 3 { 22 + 23 + 4 } else { 16 + 4 };
            f.skip(count * width)?;
        }
        4 => {
            coordinates(f, 22)?;
            f.skip(10 + 4)?;
        }
        _ => return Err(4),
    }
    f.padding_from(start)
}

fn separate_carrier(f: &mut Fields) -> Decode<()> {
    let start = f.position();
    f.skip(15 + 16)?;
    if f.read(1)? != 0 {
        f.skip(9)?;
    }
    f.skip(5 + 5)?;
    let entries = f.read(4)?;
    for _ in 0..entries {
        geo(f)?;
    }
    f.padding_from(start)
}

pub(super) struct List {
    pub flags: [u8; 5],
    pub zones: Vec<Zone>,
}

impl List {
    pub(super) fn size(&self) -> usize {
        7 + self
            .zones
            .iter()
            .map(|zone| zone.bytes.len())
            .sum::<usize>()
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        let mut bits = FieldWriter::default();
        for &byte in &self.flags {
            bits.push(8, u32::from(byte));
        }
        bits.push(12, self.zones.len() as u32);
        for zone in &self.zones {
            for &byte in &zone.bytes {
                bits.push(8, u32::from(byte));
            }
        }
        bits.finish()
    }
    pub(super) fn read(file: &[u8], replace_flags: bool) -> Decode<Self> {
        if file.len() < 7 {
            return Err(2);
        }
        if file.iter().all(|&b| b == 0xff) || replace_flags && file[5] == 0 && file[6] >> 4 == 0 {
            return Ok(Self {
                flags: [0, 0, 2, 0, 0],
                zones: Vec::new(),
            });
        }
        let flags = *file.first_chunk::<5>().ok_or(2)?;
        if flags[2] != 2 || flags[3] & 0xc0 != 0 {
            return Err(4);
        }
        let mut f = Fields::new(file);
        f.skip(40)?;
        let count = f.read_word(12)?;
        let mut keys = BTreeSet::new();
        let mut zones = Vec::new();
        for _ in 0..count {
            let zone = Zone::read(&mut f)?;
            if !keys.insert(zone.key) {
                return Err(4);
            }
            zones.push(zone);
        }
        Ok(Self { flags, zones })
    }
}
