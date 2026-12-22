//! MMSS configuration and segmented downloads (C.S0065-C §9.4.2).
use super::{ProgrammingFiles, Result, Sw, DF_MMSS, EF_MMSS_MODE};
use crate::naa::fields::Fields;
use alloc::{vec, vec::Vec};
use core::ops::Range;

impl ProgrammingFiles<'_> {
    // C.S0065-C §§5.5.4 and 9.4.2.4(g). MMSS files reside under
    // DF.TELECOM and retain their own access rules and sharing constraints.
    pub(super) fn mmss(&self, block: u8, offset: u16, maximum: u8) -> Result<Vec<u8>> {
        let fid = match block {
            1 => EF_MMSS_MODE,
            2 => List::Location.fid(),
            3 => List::System.fid(),
            _ => return Ok(vec![block, 7, 0]),
        };
        if self.image.entry(DF_MMSS, fid).is_none() {
            return Ok(vec![block, 7, 0]);
        }
        let data = self.binary_at(DF_MMSS, fid, false)?;
        if block == 1 {
            let &[mode] = data else { return Err(Sw::DATA) };
            return Ok(vec![block, 0, 1, mode & 7]);
        }
        // MLPL_SIZE and MSPL_SIZE include the two size octets. The EF
        // can be larger than the list (C.S0016-D §§3.5.13.3–4).
        let size = data.first_chunk::<2>().ok_or(Sw::DATA)?;
        let size = usize::from(u16::from_be_bytes(*size));
        let minimum = if block == 2 {
            List::Location.header()
        } else {
            List::System.header()
        };
        if size < minimum || size > data.len() {
            return Err(Sw::DATA);
        }
        let offset = usize::from(offset);
        if offset >= size {
            return Ok(vec![block, 2, 0]);
        }
        let count = usize::from(maximum.min(253)).min(size - offset);
        let mut reply = vec![block, 0, count as u8];
        reply.extend_from_slice(&data[offset..offset + count]);
        Ok(reply)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    Location,
    System,
}

type DownloadResult = core::result::Result<(), u8>;

impl List {
    fn fid(self) -> u16 {
        match self {
            Self::Location => 0x4f20,
            Self::System => 0x4f21,
        }
    }

    fn header(self) -> usize {
        match self {
            Self::Location => 7,
            Self::System => 6,
        }
    }

    // C.S0016-D §§4.5.11.2–3. store() checks the size and revision
    // before passing a complete candidate here.
    fn validate(self, bytes: &[u8], capacity: usize) -> DownloadResult {
        let (header, body) = bytes.split_at(self.header());
        let mut fields = Fields::new(body);
        match self {
            Self::Location => {
                // Even a default location record needs a type and an MSPL index.
                if usize::from(header[6]) > (capacity - header.len()) / 2 {
                    return Err(0x2f);
                }
                for _ in 0..header[6] {
                    location_record(&mut fields)?;
                }
            }
            Self::System => {
                let mut ids = [0u8; 32];
                for _ in 0..header[5] {
                    let id = usize::from(fields.read(8)?);
                    let mask = 1 << (id % 8);
                    if ids[id / 8] & mask != 0 {
                        return Err(4);
                    }
                    ids[id / 8] |= mask;
                    let count = usize::from(fields.read(8)?);
                    // A single ID consumes two octets and each of its
                    // priority records needs at least 17 bits.
                    if header.len() + 2 + (count * 17).div_ceil(8) > capacity {
                        return Err(0x30);
                    }
                    for _ in 0..count {
                        if fields.read(8)? > 7 || !matches!(fields.read(4)?, 0 | 1 | 15) {
                            return Err(4);
                        }
                        // All values of SYS_PRI and HIGHER_PRI_SRCH_TIME fit.
                        // TS.48 sets SYS_PRI even in the last priority record.
                        fields.skip(4)?;
                        if fields.read(1)? != 0 && fields.read(6)? != 0 {
                            return Err(4);
                        }
                    }
                }
            }
        }
        fields.finish()
    }
}

fn location_record(fields: &mut Fields<'_>) -> DownloadResult {
    let flags = fields.read(8)?;
    if flags > 7 {
        return Err(4);
    }
    if flags & 1 != 0 {
        bcd_digits(fields, 3, None)?; // MCC
    }
    if flags & 2 != 0 {
        bcd_digits(fields, 3, Some(2))?; // MNC with optional trailing F
    }
    if flags & 4 != 0 {
        for _ in 0..fields.read(8)? {
            location_tag(fields)?;
        }
    }
    // LOC_PARAM_VAL pads to a whole octet before MSPL_INDEX.
    fields.padding()?;
    fields.skip(8)
}

fn bcd_digits(fields: &mut Fields<'_>, count: usize, filler: Option<usize>) -> DownloadResult {
    for i in 0..count {
        let nibble = fields.read(4)?;
        if nibble > 9 && !(nibble == 15 && filler == Some(i)) {
            return Err(4);
        }
    }
    Ok(())
}

fn location_tag(fields: &mut Fields<'_>) -> DownloadResult {
    let system = fields.read(8)?;
    let width = usize::from(fields.read(8)?);
    match system {
        0 | 3 if width == 5 => {
            if fields.read(1)? != 0 {
                return Err(4);
            }
            fields.skip(39)
        }
        1 | 5..=7 if width == 4 => {
            // In a 3GPP PLMN identity, the high nibble of octet 2 is
            // MNC digit 3 (or F for a two-digit MNC).
            bcd_digits(fields, 6, Some(2))?;
            fields.skip(8) // PLMN_RANGE
        }
        2 => fields.skip(width * 8), // WiMAX location data is opaque to the CSIM.
        4 if width > 0 => {
            let prefix = usize::from(fields.read(8)?);
            if prefix > 128 || width != 1 + prefix.div_ceil(8) {
                return Err(4);
            }
            fields.skip(prefix)?;
            let padding = (8 - prefix % 8) % 8;
            (fields.read(padding)? == 0).then_some(()).ok_or(4)
        }
        _ => Err(4),
    }
}

// Each CSIM user session can assemble both lists independently. Ranges
// are disjoint and ordered; bytes in the gaps have never been downloaded.
pub(in crate::naa) struct ListDownload {
    list: List,
    bytes: Vec<u8>,
    received: Vec<Range<u16>>,
}

impl ListDownload {
    fn new(list: List) -> Self {
        Self {
            list,
            bytes: Vec::new(),
            received: Vec::new(),
        }
    }

    fn stored_byte(&self, at: u16) -> Option<u8> {
        let i = self.received.partition_point(|r| r.end <= at);
        self.received
            .get(i)?
            .contains(&at)
            .then(|| self.bytes[usize::from(at)])
    }

    fn store(&mut self, offset: u16, fragment: &[u8], capacity: usize) -> DownloadResult {
        let count = u16::try_from(fragment.len()).map_err(|_| 2)?;
        let end = offset.checked_add(count).ok_or(2)?;
        if fragment.is_empty() || usize::from(end) > capacity {
            return Err(2);
        }
        let incoming = offset..end;
        let byte = |at: u16| {
            if incoming.contains(&at) {
                Some(fragment[usize::from(at - offset)])
            } else {
                self.stored_byte(at)
            }
        };
        let size = byte(0)
            .zip(byte(1))
            .map(|(hi, lo)| u16::from_be_bytes([hi, lo]));
        if size.is_some_and(|n| {
            usize::from(n) < self.list.header() || usize::from(n) > capacity || end > n
        }) {
            return Err(2);
        }
        if byte(2).is_some_and(|revision| revision != 1) {
            return Err(4);
        }

        let first = self.received.partition_point(|r| r.end < offset);
        let last = self.received.partition_point(|r| r.start <= end);
        let overlap = &self.received[first..last];
        let start = overlap.first().map_or(offset, |r| r.start.min(offset));
        let finish = overlap.last().map_or(end, |r| r.end.max(end));
        let a = usize::from(offset);
        let b = usize::from(end);
        let complete = size.filter(|n| start == 0 && finish >= *n);
        // Only the incoming APDU's bytes need an undo copy. In particular,
        // retransmitting part of a complete list never allocates a second list.
        let old_len = self.bytes.len();
        let overwritten = if complete.is_some() {
            self.bytes[a..b.min(old_len)].to_vec()
        } else {
            Vec::new()
        };
        if b > old_len {
            self.bytes.resize(b, 0);
        }
        self.bytes[a..b].copy_from_slice(fragment);
        if let Some(n) = complete {
            if let Err(code) = self.list.validate(&self.bytes[..usize::from(n)], capacity) {
                self.bytes[a..a + overwritten.len()].copy_from_slice(&overwritten);
                self.bytes.truncate(old_len);
                return Err(code);
            }
        }
        self.received
            .splice(first..last, core::iter::once(start..finish));
        if let Some(n) = size.filter(|n| usize::from(*n) < self.bytes.len()) {
            self.bytes.truncate(usize::from(n));
            self.received
                .truncate(self.received.partition_point(|r| r.start < n));
            if let Some(tail) = self.received.last_mut() {
                tail.end = tail.end.min(n);
            }
        }
        Ok(())
    }

    pub(super) fn write<'a>(
        &'a self,
        files: &ProgrammingFiles<'_>,
    ) -> Result<Option<(u16, &'a [u8])>> {
        let fid = self.list.fid();
        if files.image.entry(DF_MMSS, fid).is_none() {
            return Ok(None);
        }
        let capacity = files.binary_at(DF_MMSS, fid, true)?.len();
        let Some(header) = self.bytes.first_chunk::<2>() else {
            return Ok(None);
        };
        let size = u16::from_be_bytes(*header);
        let complete = matches!(&self.received[..], [whole] if *whole == (0..size));
        Ok(
            (complete && usize::from(size) <= capacity && self.bytes.len() == usize::from(size))
                .then_some((fid, self.bytes.as_slice())),
        )
    }
}

impl ProgrammingFiles<'_> {
    pub(super) fn download_list(
        &self,
        pending: &mut Vec<ListDownload>,
        block: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let list = match block {
            1 => List::Location,
            2 => List::System,
            _ => return Ok(vec![block, 7, 0, 0, 0]),
        };
        let Some((&[hi, lo], fragment)) = data.split_first_chunk::<2>() else {
            return Ok(vec![block, 2, 0, 0, 0]);
        };
        let reply = |code| vec![block, code, hi, lo, fragment.len() as u8];
        if self.image.entry(DF_MMSS, list.fid()).is_none() {
            return Ok(reply(7));
        }
        let capacity = self.binary_at(DF_MMSS, list.fid(), true)?.len();
        let offset = u16::from_be_bytes([hi, lo]);
        let result = if let Some(existing) = pending.iter_mut().find(|d| d.list == list) {
            existing.store(offset, fragment, capacity)
        } else {
            let mut download = ListDownload::new(list);
            download
                .store(offset, fragment, capacity)
                .map(|()| pending.push(download))
        };
        Ok(reply(result.err().unwrap_or(0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_location_records_cover_every_byte_and_allow_retries() {
        // MCC 310/MNC 26 (two-digit MNC with filler F), one cdma2000 1x
        // tag and one five-bit HRPD prefix, then a default location record.
        let bytes = [
            0, 26, 1, 0, 2, 1, 2, 7, 0x31, 0x02, 0x6f, 2, 3, 5, 0, 5, 0, 40, 0, 4, 2, 5, 0xa8, 1,
            0, 2,
        ];
        let mut list = ListDownload::new(List::Location);
        list.store(20, &bytes[20..], 32).unwrap();
        list.store(1, &bytes[1..15], 32).unwrap();
        list.store(0, &bytes[..4], 32).unwrap();
        assert_eq!(list.received, [0..15, 20..26]);
        list.store(13, &bytes[13..22], 32).unwrap();
        assert_eq!(list.bytes, bytes);
        assert!(matches!(&list.received[..], [r] if *r == (0..26)));

        for (at, value, code) in [
            (7, 8, 4),     // reserved type
            (8, 0xa1, 4),  // non-decimal MCC
            (13, 6, 4),    // 1x tag geometry
            (22, 0xab, 4), // HRPD padding
            (6, 40, 0x2f), // record count beyond this EF's capacity
            (2, 0, 4),     // undefined list revision
        ] {
            assert_eq!(list.store(at, &[value], 32), Err(code));
            assert_eq!(list.bytes, bytes);
        }
        let short = [0, 11, 1, 0, 3, 1, 1, 1, 0x31, 0x00, 2];
        list.store(0, &short, 32).unwrap();
        assert_eq!(list.bytes, short);
        assert!(matches!(&list.received[..], [r] if *r == (0..11)));

        let mut list = ListDownload::new(List::Location);
        list.store(0, &short[..9], 32).unwrap();
        // Final APDU overwrites an accepted MCC digit and grows the buffer.
        // A rejection must restore both the old byte and the old extent.
        assert_eq!(list.store(8, &[0xa1, 0, 2], 32), Err(4));
        assert_eq!(list.bytes, short[..9]);
        assert!(matches!(&list.received[..], [r] if *r == (0..9)));
        list.store(9, &short[9..], 32).unwrap();
        assert_eq!(list.bytes, short);
    }

    #[test]
    fn packed_system_priorities_validate_optional_fields_and_final_padding() {
        // Published TS.48 three-record MSPL and a voice-and-data GERAN record.
        let ts48 = [0, 15, 1, 0, 1, 1, 1, 3, 7, 8, 2, 12, 0, 0x3e, 0];
        let mut list = ListDownload::new(List::System);
        list.store(0, &ts48, 18).unwrap();
        let data = [0, 11, 1, 0, 2, 1, 1, 1, 5, 0x10, 0x80];
        list.store(0, &data, 18).unwrap();
        for (at, value, code) in [
            (8, 8, 4),
            (9, 0x20, 4),
            (10, 0x82, 4),
            (10, 0x81, 4),
            (7, 0xff, 0x30),
            (5, 2, 2),
        ] {
            assert_eq!(list.store(at, &[value], 18), Err(code));
            assert_eq!(list.bytes, data);
        }
        assert_eq!(list.store(11, &[0xff], 18), Err(2));
        assert_eq!(list.store(u16::MAX, &[0], usize::from(u16::MAX)), Err(2));
    }

    #[test]
    fn location_plmn_start_and_unaligned_system_table_ids() {
        // A two-digit MNC in an EUTRAN PLMN_START uses the upper nibble
        // of octet two for its filler, unlike a standalone OTASP MNC.
        let mlpl = [0, 16, 1, 0, 1, 1, 1, 4, 1, 7, 4, 0x13, 0xf0, 0x62, 0, 1];
        let mut location = ListDownload::new(List::Location);
        location.store(0, &mlpl, 16).unwrap();
        assert_eq!(location.store(12, &[0xe0], 16), Err(4));
        assert_eq!(location.store(13, &[0xf2], 16), Err(4));
        assert_eq!(location.bytes, mlpl);

        // Table 80 with one 17-bit priority record, then table 81 and
        // another 17-bit record. The second table starts inside an octet.
        let mspl = [
            0, 15, 1, 0, 1, 2, 0x80, 1, 7, 0x10, 0x40, 0x80, 0x83, 0x88, 0,
        ];
        let mut system = ListDownload::new(List::System);
        system.store(0, &mspl, 15).unwrap();
        assert_eq!(system.store(11, &[0], 15), Err(4)); // duplicate MSPL_ID 80
        assert_eq!(system.bytes, mspl);
    }
}
