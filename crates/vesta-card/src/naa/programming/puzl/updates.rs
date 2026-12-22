//! Volatile revision-2 downloads. Segments are numbered independently for each zone.
use super::records::{List, Zone, ZoneId};
use super::{Decode, Limits};
use alloc::{collections::BTreeMap, vec, vec::Vec};

#[derive(Clone, Default)]
struct Transfer {
    parts: BTreeMap<u8, Vec<u8>>,
    last: Option<u8>,
}

impl Transfer {
    fn size(&self) -> usize {
        self.parts.values().map(Vec::len).sum()
    }

    fn store(&mut self, seq: u8, last: bool, fragment: &[u8], max: usize) -> Decode<()> {
        if fragment.is_empty() || (!last && seq == 255) {
            return Err(2);
        }
        if self.last.is_some_and(|end| seq > end || last && seq != end)
            || last && self.parts.last_key_value().is_some_and(|(&n, _)| n > seq)
        {
            return Err(4);
        }
        if last {
            self.last = Some(seq);
        } else if self.last == Some(seq) {
            self.last = None;
        }
        self.parts.insert(seq, fragment.to_vec());
        let (&highest, _) = self.parts.last_key_value().expect("just inserted");
        let missing = usize::from(highest) + 1 - self.parts.len();
        if self.size() + missing > max {
            return Err(2);
        }
        Ok(())
    }

    fn zone(&self, key: ZoneId) -> Decode<Option<Zone>> {
        if !self
            .last
            .is_some_and(|n| usize::from(n) + 1 == self.parts.len())
        {
            return Ok(None);
        }
        let mut bytes = Vec::with_capacity(self.size());
        for part in self.parts.values() {
            bytes.extend_from_slice(part);
        }
        let zone = Zone::decode(&bytes)?;
        if zone.key != key {
            return Err(4);
        }
        Ok(Some(zone))
    }
}

#[derive(Clone, Default)]
enum Content {
    #[default]
    Keep,
    Insert(Transfer),
    Replace(Transfer),
    Delete,
}

#[derive(Clone, Default)]
struct Edit {
    content: Content,
    priority: Option<u8>,
}

#[derive(Default)]
pub(in crate::naa) struct Updates {
    flags: Option<[u8; 5]>,
    edits: BTreeMap<ZoneId, Edit>,
}

impl Updates {
    pub(in crate::naa::programming) fn is_empty(&self) -> bool {
        self.flags.is_none() && self.edits.is_empty()
    }

    pub(super) fn has_flags(&self) -> bool {
        self.flags.is_some()
    }

    pub(super) fn download(
        &mut self,
        list: &List,
        limits: Limits,
        block: u8,
        data: &[u8],
    ) -> Vec<u8> {
        if block == 4 {
            let result = match <[u8; 5]>::try_from(data) {
                Err(_) => 2,
                Ok(flags) if flags[2] != 2 || flags[3] & 0xc0 != 0 => 4,
                Ok(flags) => {
                    self.flags = Some(flags);
                    0
                }
            };
            return vec![block, result, 0];
        }
        let &[a, b, c, d, ref rest @ ..] = data else {
            return vec![block, 2, 0];
        };
        let id = u16::from_be_bytes([a, b]);
        if id & 0x3000 != 0 {
            return vec![block, 4, 0];
        }
        let sid = u16::from_be_bytes([c, d]) >> 1;
        let key = ZoneId { id, sid };
        let outcome = self.stage(list, limits, key, block, d & 1, rest);
        let code = outcome.err().unwrap_or(0);
        if matches!(code, 0 | 0x0f | 0x10) {
            let [hi, lo] = sid.to_be_bytes();
            // C.S0023-D §4.5.11 puts IDS_PRESENT in b1 of its own octet.
            vec![block, code, 1, a, b, hi, lo]
        } else {
            vec![block, code, 0]
        }
    }

    fn stage(
        &mut self,
        list: &List,
        limits: Limits,
        key: ZoneId,
        block: u8,
        bit: u8,
        data: &[u8],
    ) -> Decode<()> {
        let exists = list.zones.iter().any(|z| z.key == key);
        // Work on one candidate so a malformed retransmission cannot replace
        // an accepted segment or a pending priority change.
        let mut edit = self.edits.get(&key).cloned().unwrap_or_default();
        match (block, data) {
            (0 | 1, &[seq, size, ref fragment @ ..]) if usize::from(size) == fragment.len() => {
                if exists == (block == 0) {
                    return Err(if exists { 0x0f } else { 0x10 });
                }
                let mut transfer = match edit.content {
                    Content::Insert(t) if block == 0 => t,
                    Content::Replace(t) if block == 1 => t,
                    _ => Transfer::default(),
                };
                transfer.store(seq, bit != 0, fragment, limits.max_zone())?;
                transfer.zone(key)?;
                edit.content = if block == 0 {
                    Content::Insert(transfer)
                } else {
                    Content::Replace(transfer)
                };
            }
            (2, []) => {
                if bit != 0 {
                    return Err(4);
                }
                if !exists {
                    return Err(0x10);
                }
                edit = Edit {
                    content: Content::Delete,
                    priority: None,
                };
            }
            (3, &[priority]) => {
                if priority & 0x1f != 0 {
                    return Err(4);
                }
                if !exists {
                    return Err(0x10);
                }
                edit.priority = Some(bit << 3 | priority >> 5);
            }
            _ => return Err(2),
        }
        let previous = self.edits.insert(key, edit);
        if !self.fits(list, limits) {
            if let Some(old) = previous {
                self.edits.insert(key, old);
            } else {
                self.edits.remove(&key);
            }
            return Err(2);
        }
        Ok(())
    }

    fn fits(&self, list: &List, limits: Limits) -> bool {
        let mut count = 0;
        let mut size = 7;
        let mut matched = 0;
        for zone in &list.zones {
            let edit = self.edits.get(&zone.key);
            matched += usize::from(edit.is_some());
            match edit.map(|e| &e.content) {
                Some(Content::Delete) => continue,
                Some(Content::Replace(transfer)) => size += transfer.size(),
                Some(Content::Insert(_)) => return false,
                _ => size += zone.bytes.len(),
            }
            count += 1;
        }
        for edit in self.edits.values() {
            if let Content::Insert(transfer) = &edit.content {
                count += 1;
                size += transfer.size();
                matched += 1;
            }
        }
        matched == self.edits.len() && limits.fits(size, count)
    }

    pub(super) fn apply(&self, file: &[u8], limits: Limits) -> Decode<Vec<u8>> {
        let mut list = List::read(file, self.has_flags())?;
        if !self.fits(&list, limits) {
            return Err(2);
        }
        if let Some(flags) = self.flags {
            list.flags = flags;
            if self.edits.is_empty() {
                let mut bytes = file.to_vec();
                if file.iter().all(|&b| b == 0xff) {
                    bytes[5..7].fill(0);
                }
                bytes[..5].copy_from_slice(&flags);
                return Ok(bytes);
            }
        }
        let mut zones = Vec::with_capacity(list.zones.len());
        for mut zone in list.zones {
            if let Some(edit) = self.edits.get(&zone.key) {
                match &edit.content {
                    Content::Keep => (),
                    Content::Delete => continue,
                    Content::Insert(_) => return Err(0x0f),
                    Content::Replace(t) => zone = t.zone(zone.key)?.ok_or(2)?,
                }
                if let Some(priority) = edit.priority {
                    zone.set_priority(priority);
                }
            }
            zones.push(zone);
        }
        for (&key, edit) in &self.edits {
            if let Content::Insert(t) = &edit.content {
                zones.push(t.zone(key)?.ok_or(2)?);
            }
        }
        list.zones = zones;
        let mut bytes = list.encode();
        bytes.resize(file.len(), 0xff);
        Ok(bytes)
    }
}
