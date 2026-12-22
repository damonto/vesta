//! CSIM MMS URI programming, C.S0065-C §§5.2.66 and 9.4.2.4–5.
use super::{ProgrammingFiles, Result, Sw};
use crate::naa::fields::{FieldWriter, Fields};
use crate::wire;
use alloc::{collections::BTreeMap, vec, vec::Vec};
mod relay;

pub(super) const EF_MMSICP: u16 = 0x6f67;
const MAX_BLOCK: usize = 253; // Short APDU, three response header octets.
const MAX_URI: usize = MAX_BLOCK - 2; // Count, index and URI length for one entry.

// Each issuer-provisioned connectivity set has one relay URI (tag 81).
// Retain every other TLV verbatim, including bearer order and authentication.
struct Connectivity<'a> {
    before: &'a [u8],
    uri: &'a [u8],
    after: &'a [u8],
}

impl<'a> Connectivity<'a> {
    fn parse(body: &'a [u8]) -> Result<Self> {
        let mut tail = body;
        if !matches!(wire::take(&mut tail)?, (0x80, [_])) {
            return Err(Sw::DATA);
        }
        let before = &body[..body.len() - tail.len()];
        let (0x81, uri) = wire::take(&mut tail)? else {
            return Err(Sw::DATA);
        };
        let after = tail;
        while !tail.is_empty() {
            if matches!(wire::read_tag(&mut tail)?, Some(0x80 | 0x81)) {
                return Err(Sw::DATA);
            }
            wire::take_value(&mut tail)?;
        }
        Ok(Self { before, uri, after })
    }

    fn encoded_len(&self, uri_len: usize) -> usize {
        tlv_len(self.before.len() + tlv_len(uri_len) + self.after.len())
    }

    fn append(&self, out: &mut Vec<u8>) {
        let mut body = self.before.to_vec();
        wire::put(&mut body, 0x81, self.uri);
        body.extend_from_slice(self.after);
        wire::put(out, 0xab, &body);
    }
}

// Single-octet tags with shortest definite BER lengths, as emitted by wire::put.
fn tlv_len(len: usize) -> usize {
    let long = if len < 128 {
        0
    } else {
        len.ilog2() as usize / 8 + 1
    };
    2 + long + len
}

struct UriTable<'a> {
    sets: Vec<Connectivity<'a>>,
    capacity: usize,
}

impl<'a> UriTable<'a> {
    fn parse(file: &'a [u8]) -> Result<Self> {
        let mut tail = file;
        let mut sets = Vec::new();
        while !tail.is_empty() && tail[0] != 0xff {
            let (0xab, body) = wire::take(&mut tail)? else {
                return Err(Sw::DATA);
            };
            if sets.len() == 15 {
                return Err(Sw::DATA);
            }
            sets.push(Connectivity::parse(body)?);
        }
        if tail.iter().any(|&byte| byte != 0xff) {
            return Err(Sw::DATA);
        }
        Ok(Self {
            sets,
            capacity: file.len(),
        })
    }

    fn max_uri_len(&self) -> u8 {
        let empty_size: usize = self.sets.iter().map(|s| s.encoded_len(0)).sum();
        let free = self.capacity - empty_size;
        (1..=free.min(MAX_URI))
            .rev()
            .find(|&len| {
                self.sets
                    .iter()
                    .any(|s| s.encoded_len(len) - s.encoded_len(0) <= free)
            })
            .unwrap_or(0) as u8
    }

    fn parameters(&self) -> Option<Vec<u8>> {
        if self.parameter_bits() > MAX_BLOCK * 8 {
            return None;
        }
        let populated = self.sets.iter().filter(|s| !s.uri.is_empty()).count();
        let mut bits = FieldWriter::default();
        bits.push(4, populated as u32);
        for (index, set) in self
            .sets
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.uri.is_empty())
        {
            bits.push(4, index as u32);
            bits.push(8, set.uri.len() as u32);
            for &byte in set.uri {
                bits.push(8, u32::from(byte));
            }
        }
        Some(bits.finish())
    }

    fn capabilities(&self) -> Vec<u8> {
        // §3.5.12.2 requires octet alignment after the 4 + 8 defined bits.
        let mut bits = FieldWriter::default();
        bits.push(4, self.sets.len() as u32);
        bits.push(8, u32::from(self.max_uri_len()));
        bits.finish()
    }

    fn updated(mut self, updates: &'a MmsUpdates) -> core::result::Result<Self, u8> {
        for (&index, uri) in &updates.0 {
            self.sets.get_mut(usize::from(index)).ok_or(4)?.uri = uri;
        }
        let file_size: usize = self.sets.iter().map(|s| s.encoded_len(s.uri.len())).sum();
        if file_size > self.capacity || self.parameter_bits() > MAX_BLOCK * 8 {
            return Err(0x2d);
        }
        Ok(self)
    }

    fn parameter_bits(&self) -> usize {
        4 + self
            .sets
            .iter()
            .filter(|s| !s.uri.is_empty())
            .map(|s| 12 + 8 * s.uri.len())
            .sum::<usize>()
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for set in &self.sets {
            set.append(&mut out);
        }
        out
    }
}

/// Pending updates refer to issuer table indices. Re-read the EF at COMMIT so
/// separate terminal updates to other connectivity parameters survive.
#[derive(Clone, Default)]
pub(in crate::naa) struct MmsUpdates(BTreeMap<u8, Vec<u8>>);

impl MmsUpdates {
    fn stage(&mut self, table: UriTable, block: &[u8]) -> core::result::Result<(), u8> {
        let mut fields = Fields::new(block);
        let count = fields.read(4)?;
        if usize::from(count) > table.sets.len() {
            return Err(0x2c);
        }
        let max_length = table.max_uri_len();
        let mut next = self.clone();
        let mut seen = 0u16;
        for _ in 0..count {
            let index = fields.read(4)?;
            if usize::from(index) >= table.sets.len() || seen & (1 << index) != 0 {
                return Err(4);
            }
            seen |= 1 << index;
            let length = fields.read(8)?;
            let uri = (0..length)
                .map(|_| fields.read(8))
                .collect::<core::result::Result<Vec<_>, _>>()?;
            if length > max_length {
                return Err(0x2d);
            }
            if !relay::valid(&uri) {
                return Err(0x2e);
            }
            next.0.insert(index, uri);
        }
        fields.finish()?;
        table.updated(&next)?;
        *self = next;
        Ok(())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl ProgrammingFiles<'_> {
    fn mms_table(&self, write: bool) -> Result<Option<UriTable<'_>>> {
        if !self.service(19)? || self.image.entry(self.path, EF_MMSICP).is_none() {
            return Ok(None);
        }
        UriTable::parse(self.binary(EF_MMSICP, write)?).map(Some)
    }

    pub(super) fn mms_configuration(&self, block: u8, locked: bool) -> Result<Vec<u8>> {
        // C.S0023-D v2.0 §4.5.19 places length before result.
        if locked {
            return Ok(vec![block, 0, 10]);
        }
        if block > 1 {
            return Ok(vec![block, 0, 7]);
        }
        let Some(table) = self.mms_table(false)? else {
            return Ok(vec![block, 0, 7]);
        };
        let data = if block == 0 {
            let Some(parameters) = table.parameters() else {
                return Ok(vec![block, 0, 2]);
            };
            parameters
        } else {
            table.capabilities()
        };
        let mut response = vec![block, data.len() as u8, 0];
        response.extend(data);
        Ok(response)
    }

    pub(super) fn download_mms(
        &self,
        pending: &mut MmsUpdates,
        block: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        if block != 0 {
            return Ok(vec![block, 7]);
        }
        let Some(table) = self.mms_table(true)? else {
            return Ok(vec![block, 7]);
        };
        Ok(vec![block, pending.stage(table, data).err().unwrap_or(0)])
    }

    pub(super) fn mms_write(&self, pending: &MmsUpdates) -> Result<Option<Vec<u8>>> {
        Ok(self
            .mms_table(true)?
            .and_then(|t| t.updated(pending).ok())
            .map(|t| t.encode()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unaligned_entries_merge_by_index_and_preserve_bearers() {
        // Two issuer slots with different additional TLVs. The second index
        // and length in a two-entry air block straddle octet boundaries.
        let slot0 = b"\xab\x11\x80\x01\x01\x81\x08http://a\x82\x00\x83\x00";
        let slot1 = b"\xab\x0f\x80\x01\x04\x81\x05sip:b\x84\x00\x85\x01u";
        let file = [slot0.as_slice(), slot1, &[0xff; 20]].concat();
        let table = || UriTable::parse(&file).unwrap();
        let packed = [
            0x20, 8, 0x68, 0x74, 0x74, 0x70, 0x3a, 0x2f, 0x2f, 0x61, 0x10, 0x57, 0x36, 0x97, 3,
            0xa6, 0x20,
        ];
        assert_eq!(table().parameters().unwrap(), packed);
        let mut pending = MmsUpdates::default();
        pending.stage(table(), &packed).unwrap();
        pending.stage(table(), b"\x11\x05sip:c").unwrap();
        pending.stage(table(), b"\x10\x08http://d").unwrap();

        let mut duplicate = packed;
        duplicate[10] = 0;
        assert_eq!(pending.stage(table(), &duplicate), Err(4));
        let mut bad_padding = packed;
        bad_padding[16] |= 1;
        assert_eq!(pending.stage(table(), &bad_padding), Err(4));
        assert_eq!(pending.stage(table(), &[0x0f]), Err(4));
        assert_eq!(pending.stage(table(), &[0, 0]), Err(2));
        let mut expected = [slot0.as_slice(), slot1].concat();
        expected[14] = b'd';
        expected[slot0.len() + 11] = b'c';
        assert_eq!(table().updated(&pending).unwrap().encode(), expected);
    }

    #[test]
    fn ber_length_growth_and_short_apdu_capacity_bound_the_longest_uri() {
        for (capacity, limit) in [
            (10, 3),
            (130, 122),
            (132, 124),
            (136, 127),
            (137, 128),
            (1024, 251),
        ] {
            let mut file = b"\xab\x05\x80\x01\x01\x81\x00".to_vec();
            file.resize(capacity, 0xff);
            let table = || UriTable::parse(&file).unwrap();
            assert_eq!(table().max_uri_len(), limit);
            if limit < 9 {
                continue;
            }
            let mut params = vec![0x10, limit];
            params.extend_from_slice(b"http://h/");
            params.resize(2 + usize::from(limit), b'x');
            let mut pending = MmsUpdates::default();
            pending.stage(table(), &params).unwrap();
            let encoded = table().updated(&pending).unwrap().encode();
            assert_eq!(
                UriTable::parse(&encoded).unwrap().parameters().unwrap(),
                params
            );
            params[1] += 1;
            params.push(b'x');
            assert_eq!(pending.stage(table(), &params), Err(0x2d));
        }
    }
}
