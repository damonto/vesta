//! ETSI TS 102 221 §§11.1.7–8.
use super::*;

impl Card {
    pub(super) fn record_operation(&mut self, i: usize, c: &Command) -> Result<Vec<u8>> {
        let increase = c.ins == 0x32;
        // GSM SEEK uses P2 for type/direction and always addresses the current EF.
        let sim_seek = (c.cla, c.ins) == (0xa0, 0xa2);
        let sfi = if sim_seek { 0 } else { files::command_sfi(c)? };
        let ch = self.port.channels[i].as_ref().ok_or(Sw::CONDITIONS)?;
        if ch.platform.is_some() || ch.ara.is_some() {
            return Err(Sw(0x6986));
        }
        if self.current_factory_file(ch, sfi).is_some() {
            return Err(Sw(0x6981)); // Transparent EF
        }
        let (profile, fid) =
            files::selected_profile_file(&mut self.profiles, self.port.number, ch, sfi)?;
        let pins = self
            .pin_sets
            .iter()
            .find(|p| p.iccid == profile.wire_iccid());
        let image = &mut profile.image;
        let ef = image.entry(&ch.directory, fid).ok_or(Sw::NOT_FOUND)?;
        files::check_sharing(
            self.port.channels.file_contexts(),
            i,
            image,
            &ch.directory,
            Some(fid),
        )?;
        // TS 51.011 §9.2.7 uses the READ condition for SEEK, including
        // a Profile that personalizes its EF.ARR by instruction header.
        let read_record;
        let access_command = if sim_seek {
            read_record = Command {
                ins: 0xb2,
                p1: 0,
                p2: 4,
                ..*c
            };
            &read_record
        } else {
            c
        };
        ch.check_file_access(
            image,
            &ch.directory,
            ef,
            pins,
            access_command,
            if increase { 0 } else { 1 },
        )?;
        let limit = match (c.le, self.transport) {
            (Some(le), _) => le,
            // T=0 strips Le from a case 4 TPDU. Keep output for GET RESPONSE.
            (None, ApduTransport::T0) => 256,
            (None, _) if increase => return Err(Sw::LENGTH),
            (None, _) => 0, // SEARCH RECORD can set the pointer without returning matches.
        };
        let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
        let (result, updated) = apply(image, ch, fid, sfi, c, limit)?;
        if let Some(size) = updated {
            self.external_file_range_update(i, 1, size);
        }
        Ok(result)
    }
}

/// Execute SEARCH RECORD or INCREASE on an authorized file and advance the
/// caller's record pointer. INCREASE returns the length of its updated record.
pub(super) fn apply(
    image: &mut InstalledProfile,
    ch: &mut Channel,
    fid: u16,
    sfi: u8,
    c: &Command,
    limit: usize,
) -> Result<(Vec<u8>, Option<u16>)> {
    let ef = image.entry(&ch.directory, fid).ok_or(Sw::NOT_FOUND)?;
    let increase = c.ins == 0x32;
    let [desc, _, hi, lo] = ef.descriptor.as_slice() else {
        return Err(Sw(0x6981));
    };
    let cyclic = desc & 7 == 6;
    if !cyclic && (increase || desc & 7 != 2) {
        return Err(Sw(0x6981));
    }
    let record_len = u16::from_be_bytes([*hi, *lo]);
    let size = usize::from(record_len);
    let bytes = image.content(&ch.directory, fid).ok_or(Sw::DATA)?;
    if size == 0 || bytes.is_empty() || !bytes.len().is_multiple_of(size) {
        return Err(Sw::DATA);
    }
    let current = if sfi == 0 { ch.record } else { None };
    let (result, record) = if increase {
        if size > 127 || !(1..128).contains(&c.data.len()) {
            return Err(Sw::LENGTH);
        }
        if limit < size + c.data.len() {
            return Err(Sw::correct_length(size + c.data.len()));
        }
        let mut sum = vesta_profile::increased_record(&bytes[..size], c.data).ok_or(Sw(0x9850))?;
        let target = image.contents_mut(&ch.directory, fid).ok_or(Sw::DATA)?;
        target.rotate_right(size);
        target[..size].copy_from_slice(&sum);
        sum.extend_from_slice(c.data);
        (sum, Some(0))
    } else {
        let (matches, first) = if (c.cla, c.ins) == (0xa0, 0xa2) {
            if cyclic {
                return Err(Sw(0x6981));
            }
            sim_seek(c, bytes, size, current)?
        } else {
            search(c, bytes, size, current, cyclic, limit)?
        };
        (matches, first.or(current))
    };
    if ch.fid != Some(fid) {
        ch.object = None;
    }
    ch.fid = Some(fid);
    ch.binary_offset = 0;
    ch.record = record;
    Ok((result, increase.then_some(record_len)))
}

// TS 51.011 §9.2.7 compares the prefix of each linear fixed record.
fn sim_seek(
    c: &Command,
    bytes: &[u8],
    size: usize,
    current: Option<usize>,
) -> Result<(Vec<u8>, Option<usize>)> {
    if c.p1 != 0 || c.p2 & !0x13 != 0 {
        return Err(Sw::PARAM);
    }
    if c.data.is_empty() || c.data.len() > size {
        return Err(Sw::LENGTH);
    }
    let at = vesta_profile::record_search::gsm_seek(bytes, size, c.p2 & 3, current, c.data)
        .ok_or(Sw::NOT_FOUND)?;
    let data = if c.p2 & 0x10 == 0 {
        Vec::new()
    } else {
        vec![u8::try_from(at + 1).map_err(|_| Sw::DATA)?]
    };
    Ok((data, Some(at)))
}

fn search(
    c: &Command,
    bytes: &[u8],
    size: usize,
    current: Option<usize>,
    cyclic: bool,
    limit: usize,
) -> Result<(Vec<u8>, Option<usize>)> {
    use vesta_profile::record_search::{RecordSearch, SearchError};
    let map_error = |e| match e {
        SearchError::InvalidMode => Sw::PARAM,
        SearchError::RecordNotFound => Sw(0x6a83),
        SearchError::InvalidLayout => Sw::DATA,
    };
    let mode = c.p2 & 7;
    let (indication, pattern) = match (mode, c.data) {
        (4 | 5, p) => ([0, 0], p),
        (6, [ind, offset, p @ ..]) => ([*ind, *offset], p),
        (6, _) => return Err(Sw::LENGTH),
        (7, _) => return Err(Sw(0x6a81)),
        _ => return Err(Sw::PARAM),
    };
    let search = RecordSearch::new(mode, c.p1, indication).map_err(map_error)?;
    if pattern.is_empty() {
        return Err(Sw::LENGTH);
    }
    let current = current
        .map(|n| u8::try_from(n + 1))
        .transpose()
        .map_err(|_| Sw::DATA)?;
    let result = search
        .find(bytes, size, current, cyclic, pattern, limit)
        .map_err(map_error)?;
    Ok((result.records, result.first.map(|n| usize::from(n) - 1)))
}
