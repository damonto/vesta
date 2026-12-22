//! CSIM System Tag configuration and downloads (C.S0016-D §§3.5.10–11, 4.5.9).
use super::{segments::valid_crc, ProgrammingFiles, Result, SegmentedDownload, Sw};
use crate::naa::fields::Fields;
use alloc::{vec, vec::Vec};

const EF_HOME_TAG: u16 = 0x6f70;
const FORMAT_MISMATCH: u8 = 0x2b;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TagList {
    Group,
    Specific,
    CallPrompt,
}

impl TagList {
    fn download(block: u8) -> Option<Self> {
        match block {
            1 => Some(Self::Group),
            2 => Some(Self::Specific),
            3 => Some(Self::CallPrompt),
            _ => None,
        }
    }

    fn fid(self) -> u16 {
        match self {
            Self::Group => 0x6f71,
            Self::Specific => 0x6f72,
            Self::CallPrompt => 0x6f73,
        }
    }

    fn header_size(self) -> usize {
        if self == Self::Group {
            7
        } else {
            8
        }
    }

    fn record_count(self, list: &[u8]) -> Option<u16> {
        if self == Self::Group {
            return list.get(6).copied().map(u16::from);
        }
        let packed = u16::from_be_bytes(*list.get(6..)?.first_chunk()?);
        (packed & 3 == 0).then_some(packed >> 2)
    }

    /// Only the length declared in the list is visible in a configuration response.
    fn current(self, file: &[u8]) -> Result<&[u8]> {
        let length = u16::from_be_bytes(*file.first_chunk().ok_or(Sw::DATA)?);
        // The TS.48 initial image uses empty (zero-filled) fixed-capacity EFs.
        if (length == 0 || length == u16::MAX) && file.iter().all(|b| *b == file[0]) {
            return Ok(&[]);
        }
        let list = file.get(..usize::from(length)).ok_or(Sw::DATA)?;
        if list.len() < self.header_size() + 2 || list[4] != 1 || self.record_count(list).is_none()
        {
            return Err(Sw::DATA);
        }
        Ok(list)
    }

    fn validate(self, list: &[u8]) -> core::result::Result<(), u8> {
        if !valid_crc(list) {
            return Err(9);
        }
        if !self
            .current(list)
            .is_ok_and(|current| current.len() == list.len() && !current.is_empty())
        {
            return Err(FORMAT_MISMATCH);
        }
        let count = self.record_count(list).ok_or(FORMAT_MISMATCH)?;
        if self == Self::CallPrompt && count > u16::from(u8::MAX) {
            // The dimensions block has an eight-bit NUM_CALL_PRMPT_RECS.
            return Err(FORMAT_MISMATCH);
        }
        let mut fields = Fields::new(&list[self.header_size()..list.len() - 2]);
        for _ in 0..count {
            self.record(&mut fields).map_err(|_| FORMAT_MISMATCH)?;
        }
        fields.finish().map_err(|_| FORMAT_MISMATCH)
    }

    fn record(self, f: &mut Fields<'_>) -> core::result::Result<(), u8> {
        if self == Self::CallPrompt {
            f.skip(5)?; // CALL_PRMPT
            if f.read(2)? > 1 {
                return Err(4);
            }
            optional_field(f, 5)?; // PRMPT_ENCODING
        } else {
            let kind = f.read(3)?;
            if kind > 1 || f.read(4)? > 2 {
                return Err(4);
            }
            optional_field(f, 5)?; // TAG_ENCODING
            if self == Self::Group && kind == 0 {
                f.skip(8)?; // ROAM_IND precedes CALL_PRMPT_INCL in this record.
                optional_field(f, 5)?;
            } else {
                optional_field(f, 5)?; // CALL_PRMPT
                let width = if self == Self::Specific { 15 } else { 8 };
                let low = f.read_word(width)?;
                if kind == 1 && (f.read_word(width)? < low || f.read(3)? == 0) {
                    return Err(4);
                }
            }
        }
        let length = usize::from(f.read(5)?);
        f.skip(length * 8)?;
        f.padding()
    }

    fn dimensions(self, block: u8, list: &[u8], capacity: usize) -> Result<Vec<u8>> {
        let mut response = vec![block, 0, if self == Self::Specific { 9 } else { 8 }];
        response.extend_from_slice(&u16::try_from(capacity).unwrap_or(u16::MAX).to_be_bytes());
        response.extend_from_slice(&(list.len() as u16).to_be_bytes());
        response.extend_from_slice(list.get(2..5).unwrap_or(&[0; 3])); // list ID and revision
        let count = self.record_count(list).unwrap_or(0);
        if self == Self::Specific {
            response.extend_from_slice(&(count << 2).to_be_bytes());
        } else {
            response.push(u8::try_from(count).map_err(|_| Sw::DATA)?);
        }
        Ok(response)
    }
}

fn optional_field(f: &mut Fields<'_>, width: usize) -> core::result::Result<(), u8> {
    if f.read(1)? != 0 {
        f.skip(width)?;
    }
    Ok(())
}

fn target(block: u8) -> Option<u16> {
    if block == 0 {
        Some(EF_HOME_TAG)
    } else {
        TagList::download(block).map(TagList::fid)
    }
}

impl ProgrammingFiles<'_> {
    pub(super) fn system_tag(&self, block: u8, offset: u16, maximum: u8) -> Result<Vec<u8>> {
        // Each list has a dimensions query followed by a segment query.
        let download_block = block.div_ceil(2);
        let Some(fid) =
            target(download_block).filter(|&fid| self.image.entry(self.path, fid).is_some())
        else {
            return Ok(vec![block, 7, 0]);
        };
        let file = self.binary(fid, false)?;
        let Some(kind) = TagList::download(download_block) else {
            let &[first, second, ref tag @ ..] = file else {
                return Err(Sw::DATA);
            };
            if first == 0xff && file.iter().all(|b| *b == 0xff) {
                return Ok(vec![0, 0, 2, 0, 0]);
            }
            let len = second & 31;
            let mut reply = vec![
                0,
                0,
                2 + len,
                if first & 0x80 == 0 { first & 3 } else { first },
                second,
            ];
            reply.extend_from_slice(tag.get(..usize::from(len)).ok_or(Sw::DATA)?);
            return Ok(reply);
        };
        let list = kind.current(file)?;
        if block % 2 == 1 {
            return kind.dimensions(block, list, file.len());
        }
        let [hi, lo] = offset.to_be_bytes();
        let start = usize::from(offset);
        let rev = list.get(4).copied().unwrap_or(0);
        if start >= list.len() {
            return Ok(vec![block, 2, 5, rev, 0, hi, lo, 0]);
        }
        // Three APDU result octets and five segment header octets.
        let count = (list.len() - start).min(usize::from(maximum.min(248)));
        let last = u8::from(start + count == list.len());
        let mut reply = vec![block, 0, 5 + count as u8, rev, last, hi, lo, count as u8];
        reply.extend_from_slice(&list[start..start + count]);
        Ok(reply)
    }

    pub(super) fn download_system_tag(
        &self,
        pending: &mut Option<SegmentedDownload>,
        block: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let empty_reply = |code| vec![block, code, 0, 0, 0];
        let Some(fid) = target(block).filter(|&fid| self.image.entry(self.path, fid).is_some())
        else {
            return Ok(empty_reply(7));
        };
        let capacity = self.binary(fid, true)?.len();
        if block == 0 {
            let &[first, second, ref tag @ ..] = data else {
                return Ok(empty_reply(2));
            };
            if tag.len() != usize::from(second & 31) || data.len() > capacity {
                return Ok(empty_reply(2));
            }
            if first & 0xfc != 0 {
                return Ok(empty_reply(4));
            }
            if SegmentedDownload::reject_block_change(pending, block) {
                return Ok(empty_reply(0x2a));
            }
            let d = pending.get_or_insert_with(|| SegmentedDownload::new(block));
            // §4.5.9.1 has no segmentation or CRC field.
            d.replace_complete(data);
            return Ok(empty_reply(0));
        }
        let &[revision, flags, hi, lo, size, ref payload @ ..] = data else {
            return Ok(empty_reply(2));
        };
        let reply = |code| vec![block, code, hi, lo, size];
        if usize::from(size) != payload.len() {
            return Ok(reply(2));
        }
        if revision != 1 || flags > 1 {
            return Ok(reply(FORMAT_MISMATCH));
        }
        if SegmentedDownload::reject_block_change(pending, block) {
            return Ok(empty_reply(0x2a));
        }
        let d = pending.get_or_insert_with(|| SegmentedDownload::new(block));
        let offset = u16::from_be_bytes([hi, lo]);
        if usize::from(offset) + payload.len() > capacity.min(usize::from(u16::MAX)) {
            return Ok(reply(FORMAT_MISMATCH));
        }
        let kind = TagList::download(block).expect("validated list block");
        let result = d.store(offset, payload, flags == 1, |list| kind.validate(list));
        Ok(reply(result.err().unwrap_or(0)))
    }

    pub(super) fn system_tag_write<'a>(
        &self,
        download: &'a SegmentedDownload,
    ) -> Result<Option<(u16, &'a [u8])>> {
        let Some(fid) =
            target(download.block).filter(|&fid| self.image.entry(self.path, fid).is_some())
        else {
            return Ok(None);
        };
        let capacity = self.binary(fid, true)?.len();
        Ok(download
            .complete()
            .filter(|bytes| bytes.len() <= capacity)
            .map(|bytes| (fid, bytes)))
    }
}

pub(super) fn write(target: &mut [u8], fid: u16, bytes: &[u8]) {
    // The Home System Tag download has no CALL_PRMPT, unlike its stored form.
    let prompt =
        if fid == EF_HOME_TAG && target[0] & 0x80 != 0 && !target.iter().all(|b| *b == 0xff) {
            target[0] & 0xfc
        } else {
            0
        };
    let (value, unused) = target.split_at_mut(bytes.len());
    value.copy_from_slice(bytes);
    value[0] |= prompt;
    unused.fill(0xff);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_records_check_indicator_bounds_and_increment_after_optional_fields() {
        // Group and specific ranges with tag encoding 2, call prompt 8,
        // identifiers 3..=21, increment 2 and text "HI". Each CRC covers
        // the whole list, including padding at the end of the record.
        let group = [
            0, 17, 0x12, 0x34, 1, 2, 1, 0x25, 0x15, 0, 0x62, 0xa8, 0x49, 9, 0x20, 0x7b, 0x3a,
        ];
        assert_eq!(TagList::Group.validate(&group), Ok(()));
        let mut reversed = group;
        reversed[9..11].copy_from_slice(&[2, 0xc2]);
        reversed[15..].copy_from_slice(&[0xda, 0x1e]);
        assert_eq!(TagList::Group.validate(&reversed), Err(FORMAT_MISMATCH));

        let specific = [
            0, 20, 0x12, 0x34, 1, 2, 0, 4, 0x25, 0x15, 0, 0, 0xc0, 0x0a, 0xa1, 0x24, 0x24, 0x80,
            0xd6, 0xcd,
        ];
        assert_eq!(TagList::Specific.validate(&specific), Ok(()));
        let mut no_increment = specific;
        no_increment[14] = 0x81;
        no_increment[18..].copy_from_slice(&[0xe1, 0x83]);
        assert_eq!(
            TagList::Specific.validate(&no_increment),
            Err(FORMAT_MISMATCH)
        );
    }
}
