use super::{segments::valid_crc, ProgrammingFiles, Result, SegmentedDownload, Sw};
use alloc::{vec, vec::Vec};

impl ProgrammingFiles<'_> {
    // C.S0016-D §§3.3.1 item 8, 3.5.3 and 3.5.5. Extended-capable
    // terminals use the extended EF when available (C.S0065-C §7.1.17).
    pub(super) fn roaming(
        &self,
        block: u8,
        offset: u16,
        maximum: u8,
        revision: u8,
    ) -> Result<Vec<u8>> {
        if block > 2 || block == 2 && revision < 3 {
            return Ok(vec![block, 7, 0]);
        }
        let extended = revision >= 3
            && self
                .image
                .entry(self.path, 0x6f5a)
                .is_some_and(|file| matches!(file.life_cycle, 5 | 7));
        if extended && block == 0 {
            return Ok(vec![block, 0x23, 0]);
        }
        let data = self.binary(if extended { 0x6f5a } else { 0x6f30 }, false)?;
        let &size = data.first_chunk::<2>().ok_or(Sw::DATA)?;
        let list = data
            .get(..usize::from(u16::from_be_bytes(size)))
            .ok_or(Sw::DATA)?;
        if list.len() < if extended { 13 } else { 10 } || extended && list[4] != 3 {
            return Err(Sw::DATA);
        }
        if block == 1 {
            let start = usize::from(offset);
            let [high, low] = offset.to_be_bytes();
            if start >= list.len() {
                return Ok(vec![1, 2, 4, 0, high, low, 0]);
            }
            // A short response leaves 249 octets after the two headers.
            let segment = &list[start..(start + usize::from(maximum.min(249))).min(list.len())];
            let count = segment.len() as u8;
            let last = start + segment.len() == list.len();
            let mut response = vec![1, 0, 4 + count, u8::from(last), high, low, count];
            response.extend_from_slice(segment);
            return Ok(response);
        }
        let limit = self
            .roaming_capacity(u8::from(extended), data.len())?
            .to_be_bytes();
        let mut reply = vec![block, 0, 0, limit[0], limit[1]];
        reply.extend_from_slice(&list[..4]);
        if block == 2 {
            reply.push(if extended { 3 } else { 1 });
        }
        if extended {
            // Skip PREF_ONLY and DEF_ROAM_IND. Copy the next 32 count bits.
            for pair in list[6..11].windows(2) {
                reply.push(pair[0] << 1 | pair[1] >> 7);
            }
        } else {
            reply.extend([list[5] & 0x7f, list[6], list[7]]);
        }
        reply[2] = (reply.len() - 3) as u8;
        Ok(reply)
    }
}

fn fid(block: u8) -> u16 {
    if block == 0 {
        0x6f30
    } else {
        0x6f5a
    }
}

fn valid_list(block: u8, bytes: &[u8]) -> bool {
    let minimum = if block == 0 { 10 } else { 13 };
    if bytes.len() < minimum
        || usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) != bytes.len()
        || block == 1 && bytes[4] != 3
    {
        return false;
    }
    valid_crc(bytes)
}

type FileWrites<'a> = Vec<(u16, &'a [u8])>;

impl ProgrammingFiles<'_> {
    // EF.MAXPRL and the allocated transparent EF both bound the download.
    // Read and update use the same limit and their respective EF access rules.
    fn roaming_capacity(&self, block: u8, allocated: usize) -> Result<u16> {
        let limits = self.binary(0x6f45, false)?;
        let size = match (block, limits) {
            (0, [a, b] | [a, b, _, _]) | (1, [_, _, a, b]) => u16::from_be_bytes([*a, *b]),
            _ => return Err(Sw::DATA),
        };
        Ok(size.min(u16::try_from(allocated).unwrap_or(u16::MAX)))
    }

    pub(super) fn download_roaming(
        &self,
        pending: &mut Option<SegmentedDownload>,
        revision: u8,
        block: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        if block > 1
            || block == 1 && (revision < 3 || self.image.entry(self.path, fid(block)).is_none())
        {
            return Ok(vec![block, 7, 0, 0, 0]);
        }
        let &[flags, high, low, size, ref payload @ ..] = data else {
            return Ok(vec![block, 2, 0, 0, 0]);
        };
        let reply = |code| vec![block, code, high, low, size];
        if payload.len() != usize::from(size) {
            return Ok(reply(2));
        }
        if flags > 1 {
            return Ok(reply(4));
        }
        if SegmentedDownload::reject_block_change(pending, block) {
            return Ok(vec![block, 0x22, 0, 0, 0]);
        }
        let target = self.binary(fid(block), true)?;
        let capacity = usize::from(self.roaming_capacity(block, target.len())?);
        let offset = u16::from_be_bytes([high, low]);
        let download = pending.get_or_insert_with(|| SegmentedDownload::new(block));
        if usize::from(offset) + payload.len() > capacity {
            return Ok(reply(8));
        }
        let result = download.store(offset, payload, flags == 1, |list| {
            valid_list(block, list).then_some(()).ok_or(9)
        });
        Ok(reply(result.err().unwrap_or(0)))
    }

    pub(super) fn roaming_writes<'a>(
        &self,
        download: &'a SegmentedDownload,
        revision: u8,
    ) -> Result<Option<FileWrites<'a>>> {
        let Some(list) = download.complete() else {
            return Ok(None);
        };
        let block = download.block;
        if block == 1 && revision < 3 {
            return Ok(None);
        }
        let target = self.binary(fid(block), true)?;
        if list.len() > usize::from(self.roaming_capacity(block, target.len())?) {
            return Ok(None);
        }
        let mut writes = vec![(fid(block), list)];
        if block == 1 && self.image.entry(self.path, 0x6f58).is_some() {
            if self.binary(0x6f58, true)?.len() != 1 {
                return Err(Sw::DATA);
            }
            writes.push((0x6f58, &list[4..5]));
        }
        Ok(Some(writes))
    }
}
