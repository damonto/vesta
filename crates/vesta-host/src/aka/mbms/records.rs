//! TS 31.102 §§4.2.80 and 4.2.81. Only identifiers and counters are published in EFs.
use super::mikey::Ids;
use crate::der::{next, wrap, Result};
use vesta_card::{CardProfile, Sw};

pub(super) const MSK: u16 = 0x6fd7;
pub(super) const MUK: u16 = 0x6fd8;
pub(super) const NAF: u16 = 0x6fda;

pub(super) struct Records<'a> {
    fid: u16,
    bytes: &'a [u8],
    width: usize,
}

impl<'a> Records<'a> {
    pub fn read(profile: &'a CardProfile, path: &[u8], fid: u16) -> Result<Self> {
        let entry = profile.image.lookup(path, fid).ok_or(Sw::CONDITIONS)?;
        let [flags, _, hi, lo] = entry.descriptor.as_slice() else {
            return Err(Sw::CONDITIONS);
        };
        let width = usize::from(u16::from_be_bytes([*hi, *lo]));
        let bytes = profile.image.content(path, fid).ok_or(Sw::CONDITIONS)?;
        if flags & 0x3f != 2
            || width == 0
            || bytes.is_empty()
            || !bytes.len().is_multiple_of(width)
            || fid == MSK && (width < 20 || (width - 4) % 8 != 0)
        {
            return Err(Sw::CONDITIONS);
        }
        Ok(Self { fid, bytes, width })
    }

    pub fn record(&self, index: usize) -> Result<&'a [u8]> {
        self.bytes
            .chunks_exact(self.width)
            .nth(index)
            .ok_or(Sw::CONDITIONS)
    }

    pub fn user(&self, initiator: &[u8]) -> Result<Option<(usize, Ids<'a>, u32)>> {
        for (index, mut slot) in self.bytes.chunks_exact(self.width).enumerate() {
            if slot.iter().all(|&b| b == 0xff) {
                continue;
            }
            let ids = decode_ids(next(&mut slot, 0xa0)?.value)?;
            let counter = next(&mut slot, 0x81)?
                .value
                .try_into()
                .map_err(|_| Sw::DATA)?;
            if !slot.iter().all(|&b| b == 0xff) {
                return Err(Sw::DATA);
            }
            if ids.initiator == initiator {
                return Ok(Some((index, ids, u32::from_be_bytes(counter))));
            }
        }
        Ok(None)
    }

    pub fn group(
        &self,
        domain: &[u8; 3],
        group: &[u8],
    ) -> Result<Option<(usize, Vec<ServiceSlot>)>> {
        for (index, slot) in self.bytes.chunks_exact(self.width).enumerate() {
            if &slot[..3] != domain || slot[3] == 0 || slot.iter().all(|&b| b == 0xff) {
                continue;
            }
            if !matches!(slot[3], 1 | 2) {
                return Err(Sw::DATA);
            }
            if &slot[4..6] != group {
                continue;
            }
            let mut slots = Vec::new();
            let (pairs, _) = slot[4..].as_chunks::<8>();
            for pair in &pairs[..usize::from(slot[3])] {
                let id: [u8; 4] = pair[..4].try_into().map_err(|_| Sw::DATA)?;
                if id[..2] != *group || slots.iter().any(|slot: &ServiceSlot| slot.id == id) {
                    return Err(Sw::DATA);
                }
                slots.push(ServiceSlot {
                    id,
                    timestamp: u32::from_be_bytes(pair[4..].try_into().map_err(|_| Sw::DATA)?),
                });
            }
            return Ok(Some((index, slots)));
        }
        Ok(None)
    }

    pub fn vacant(&self) -> Result<usize> {
        self.bytes
            .chunks_exact(self.width)
            .position(|s| s.iter().all(|&b| b == 0xff) || self.fid == MSK && s[3] == 0)
            .ok_or(if self.fid == MSK {
                Sw(0x9866)
            } else {
                Sw(0x9867)
            })
    }

    pub fn edit(&self, index: usize, data: &[u8]) -> Result<RecordEdit> {
        self.record(index)?;
        if data.len() > self.width {
            return Err(if self.fid == MUK {
                Sw(0x9867)
            } else {
                Sw::CONDITIONS
            });
        }
        let mut bytes = vec![0xff; self.width];
        bytes[..data.len()].copy_from_slice(data);
        Ok(RecordEdit {
            fid: self.fid,
            offset: index * self.width,
            bytes,
        })
    }
}

pub(super) struct RecordEdit {
    fid: u16,
    offset: usize,
    bytes: Vec<u8>,
}
impl RecordEdit {
    pub fn apply(self, profile: &mut CardProfile, path: &[u8]) -> crate::storage::Result<()> {
        profile
            .image
            .contents_mut(path, self.fid)
            .and_then(|contents| contents.get_mut(self.offset..self.offset + self.bytes.len()))
            .ok_or("cannot update the selected MBMS record")?
            .copy_from_slice(&self.bytes);
        Ok(())
    }
}

pub(super) fn decode_ids(mut fields: &[u8]) -> Result<Ids<'_>> {
    let responder = next(&mut fields, 0x80)?.value;
    let initiator = next(&mut fields, 0x82)?.value;
    if responder.is_empty() || initiator.is_empty() || !fields.is_empty() {
        return Err(Sw::DATA);
    }
    Ok(Ids {
        initiator,
        responder,
    })
}

pub(super) fn user_record(ids: Ids<'_>, timestamp: u32) -> Vec<u8> {
    let ids = [wrap(0x80, ids.responder), wrap(0x82, ids.initiator)].concat();
    [wrap(0xa0, &ids), wrap(0x81, &timestamp.to_be_bytes())].concat()
}

pub(super) struct ServiceSlot {
    pub id: [u8; 4],
    pub timestamp: u32,
}

pub(super) fn service_record(domain: &[u8; 3], slots: &[ServiceSlot]) -> Vec<u8> {
    let mut bytes = Vec::from(*domain);
    bytes.push(slots.len() as u8);
    for slot in slots {
        bytes.extend(slot.id);
        bytes.extend(slot.timestamp.to_be_bytes());
    }
    bytes
}
