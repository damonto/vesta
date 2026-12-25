//! Resolve file descriptors, links and initial contents from SAIP and administrative FCPs.
use super::*;

pub(super) struct FileLink<'a> {
    pub(super) path: &'a [u8],
    pub(super) inherit_life_cycle: bool,
}

pub(super) enum FileDefinition<'a> {
    DoNotCreate,
    Skipped(u16),
    Create(InstalledFile, Option<FileLink<'a>>),
}

const EF_ENV_CLASSES: u16 = 0x2f07;

/// SGP.22 §3.4.3 reserves MF/EF.ENV-CLASSES for the eUICC's default file system.
pub fn is_environment_classes(parent: &[u8], fid: u16) -> bool {
    parent.is_empty() && fid == EF_ENV_CLASSES
}

#[cfg(test)]
pub(super) fn read_file<'a>(
    object: &'a [u8],
    aid: &[u8],
    budget: &mut usize,
    default: Option<&templates::Ef>,
    next_fid: Option<u16>,
) -> Result<FileDefinition<'a>> {
    parse_file_definition(object, aid, budget, (default, next_fid), PackageVersion::V2)
}

pub(super) fn parse_file_definition<'a>(
    mut object: &'a [u8],
    aid: &[u8],
    budget: &mut usize,
    (default, next_fid): (Option<&templates::Ef>, Option<u16>),
    version: PackageVersion,
) -> Result<FileDefinition<'a>> {
    if object == [0x80, 0] {
        return Ok(FileDefinition::DoNotCreate);
    }
    let (tag, fcp) = if matches!(object.first(), Some(0xa1 | 0x62)) {
        take(&mut object)?
    } else if default.is_some() {
        (0xa1, &[][..])
    } else {
        return Err(Error::Unsupported);
    };
    let source = if tag == 0x62 {
        FileSource::Generic(version)
    } else {
        FileSource::Template(version)
    };
    initialize_file(source, fcp, object, aid, budget, (default, next_fid))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FileSource<'a> {
    Iot(&'a [&'a [u8]]),
    Template(PackageVersion),
    Generic(PackageVersion),
    Administrative,
}

pub(super) fn initialize_file<'a>(
    source: FileSource<'_>,
    mut fcp: &'a [u8],
    mut object: &'a [u8],
    aid: &[u8],
    budget: &mut usize,
    (default, next_fid): (Option<&templates::Ef>, Option<u16>),
) -> Result<FileDefinition<'a>> {
    let version3 = matches!(
        source,
        FileSource::Iot(_)
            | FileSource::Template(PackageVersion::V3)
            | FileSource::Generic(PackageVersion::V3)
    );
    let mut maximum = None;
    let mut der_details = false;
    // An empty linkPath changes this default link into an independent EF.
    let default_arr_link =
        matches!(source, FileSource::Iot(_)) && default.is_some_and(|ef| ef.fid == 0x6f06);
    let mut link = default_arr_link.then_some(&[0x2f, 6][..]);
    let mut fid = None;
    let mut descriptor = &[][..];
    let mut arr = &[][..];

    let mut short_id = None;
    let mut life_cycle = 5;
    let mut high_update_activity = default.is_some_and(|ef| ef.high_update_activity);
    let mut accessible_when_deactivated = false;
    let mut size = None;
    let mut pattern = &[][..];
    let mut repeat = false;
    let mut seen = BTreeSet::new();
    while !fcp.is_empty() {
        let (t, b) = take(&mut fcp)?;
        if !seen.insert(t) {
            return Err(Error::Encoding);
        }
        match t {
            0x82 if (2..=4).contains(&b.len()) => descriptor = b,
            0x82 => return Err(Error::Encoding),
            0x83 => {
                fid = Some(u16::from_be_bytes(
                    b.try_into().map_err(|_| Error::Encoding)?,
                ))
            }
            0xc7 => {
                if version3 && !(default_arr_link && b.is_empty()) {
                    PackageVersion::V3.check_link(b)?;
                }
                link = (!b.is_empty()).then_some(b);
            }
            0x88 => {
                short_id = Some(match b {
                    [] => None,
                    [n] if n & 7 == 0 && (1..=30).contains(&(n >> 3)) => Some(n >> 3),
                    _ => return Err(Error::Encoding),
                })
            }
            0x8a => life_cycle = *b.first().filter(|_| b.len() == 1).ok_or(Error::Encoding)?,
            0x8b if access::valid_reference(b) => arr = b,
            0x8b => return Err(Error::Encoding),
            // SAIP Fcp has only securityAttributesReferenced. An inline rule
            // must never be discarded in favour of a template's default ARR.
            0x8c | 0xab if source != FileSource::Administrative => return Err(Error::Unsupported),
            0x80 => size = Some(usize::from(file_size(b)?)),
            0xa5 => {
                let mut props = b;
                while !props.is_empty() {
                    let (t, v) = take_file_property(&mut props)?;
                    if version3 {
                        match t {
                            0x86 if maximum.is_none() && !matches!(v, [0, _, ..]) => {
                                maximum = Some(file_size(v)?)
                            }
                            0x84 if !der_details && v == [1] => der_details = true,
                            0x84 | 0x86 => return Err(Error::Encoding),
                            _ => (),
                        }
                    }
                    if t == 0xc0 {
                        let [flags] = v else {
                            return Err(Error::Encoding);
                        };
                        high_update_activity = flags & 0x80 != 0;
                        accessible_when_deactivated = flags & 0x40 != 0;
                    }
                    if matches!(t, 0xc1 | 0xc2) {
                        if !pattern.is_empty()
                            || v.is_empty()
                            || (source != FileSource::Administrative && v.len() > 200)
                        {
                            return Err(Error::Encoding);
                        }
                        pattern = v;
                        repeat = t == 0xc2;
                    }
                }
            }
            _ => {}
        }
    }
    let fid = fid.or(default.and(next_fid)).ok_or(Error::Encoding)?;
    if is_environment_classes(aid, fid) {
        return Ok(FileDefinition::Skipped(fid));
    }
    let default_descriptor;
    let default_rule;
    let explicit_pattern = !pattern.is_empty();
    if let Some(d) = default {
        if !descriptor.is_empty() && descriptor[0] & 0x3f != d.kind & 0x3f && link.is_none() {
            return Err(Error::Conflict);
        }
        if descriptor.is_empty() && link.is_none() {
            default_descriptor = [d.kind, 0x21, (d.length >> 8) as u8, d.length as u8];
            descriptor = if matches!(d.kind, 0x41 | 0x79) {
                &default_descriptor[..2]
            } else {
                &default_descriptor
            };
        }
        if arr.is_empty() {
            default_rule = [d.rule];
            arr = &default_rule;
        }
        if pattern.is_empty() {
            pattern = d.fill;
            repeat = d.repeat_pattern;
        }
        if short_id.is_none() {
            short_id = Some((d.sfi != 0).then_some(d.sfi));
        }
    }
    if descriptor.is_empty() && link.is_none() {
        return Err(Error::Encoding);
    }
    // TS 102 221 §11.1.1.4.3. Record addressing leaves FF reserved.
    let (descriptor, record_len) = match *descriptor {
        [d, coding, 0, width @ 1..=255] if matches!(d & 7, 2 | 6) => (
            FileDescriptor::Record([d, coding, 0, width]),
            Some(usize::from(width)),
        ),
        [d, coding] if !matches!(d & 7, 2 | 6) => (FileDescriptor::Basic([d, coding]), None),
        [] if link.is_some() => (FileDescriptor::Inherited, None),
        _ => return Err(Error::Encoding),
    };
    if size.is_none() && link.is_none() {
        let d = default.ok_or(Error::Encoding)?;
        let unit = record_len.unwrap_or(d.length);
        if d.count == 0 || unit == 0 {
            return Err(Error::Encoding);
        }
        size = Some(unit.checked_mul(d.count).ok_or(Error::Limit)?);
    }
    if link.is_some() && (size.is_some() || !object.is_empty()) {
        return Err(Error::Encoding);
    }
    let dynamic_ber =
        version3 && link.is_none() && descriptor.first().is_some_and(|d| d & 0x3f == 0x39);
    if !dynamic_ber && (maximum.is_some() || der_details) {
        return Err(Error::Encoding);
    }
    let ber = if dynamic_ber {
        let reserved = u16::try_from(size.ok_or(Error::Encoding)?).map_err(|_| Error::Limit)?;
        Some(ber_file::BerFile::new(ber_file::Limits {
            reserved,
            maximum,
        }))
    } else {
        None
    };
    let fill_limit = ber
        .map(|b| b.limits.ceiling())
        .or(size)
        .unwrap_or(usize::from(u16::MAX));
    let mut data = Vec::new();
    if let FileSource::Iot(records) = source {
        // Annex A §9.10.3. Preserve non-pattern defaults in untouched ranges.
        // Personalization can replace the pattern, record geometry or individual bytes.
        if !records.is_empty() && !explicit_pattern && link.is_none() {
            let size = size.ok_or(Error::Encoding)?;
            if size > *budget {
                return Err(Error::InsufficientMemory);
            }
            data.resize(size, 0xff);
            for (dst, src) in data
                .chunks_mut(record_len.unwrap_or(size).max(1))
                .zip(records)
            {
                let n = dst.len().min(src.len());
                dst[..n].copy_from_slice(&src[..n]);
            }
        }
    }
    let mut pos = 0usize;
    while !object.is_empty() {
        let (t, b) = take(&mut object)?;
        match t {
            0x82 if !dynamic_ber => {
                pos = pos
                    .checked_add(usize::from(unsigned(b)?))
                    .ok_or(Error::Limit)?;
                if pos > size.unwrap_or(65535) {
                    return Err(Error::Limit);
                }
            }
            0x83 => {
                let end = pos.checked_add(b.len()).ok_or(Error::Limit)?;
                if end > fill_limit {
                    return Err(Error::Limit);
                }
                if end > *budget {
                    return Err(Error::InsufficientMemory);
                }
                if end > data.len() {
                    extend(&mut data, end, pattern, repeat, record_len);
                }
                data[pos..end].copy_from_slice(b);
                pos = end
            }
            _ => return Err(Error::Unsupported),
        }
    }
    let len = if let Some(ber) = ber {
        if ber_file::used(&data)? != data.len() {
            return Err(Error::Encoding);
        }
        ber.allocation(data.len(), 0)
    } else {
        size.unwrap_or(data.len())
    };
    if link.is_none()
        && record_len
            .is_some_and(|width| !len.is_multiple_of(width) || !(1..=254).contains(&(len / width)))
    {
        return Err(Error::Encoding);
    }
    if len > *budget {
        return Err(Error::InsufficientMemory);
    }
    *budget -= len;
    if !dynamic_ber {
        extend(&mut data, len, pattern, repeat, record_len);
    }
    Ok(FileDefinition::Create(
        InstalledFile {
            entry_state: Default::default(),
            fid,
            descriptor,
            life_cycle,
            high_update_activity,
            accessible_when_deactivated,
            arr: expanded_reference(arr, aid.is_empty()),
            provisioned_size: len,
            data,
            aid: aid.into(),
            content_index: 0,
            sfi: short_id.unwrap_or_else(|| {
                let n = fid as u8 & 31;
                (!matches!(source, FileSource::Template(_) | FileSource::Iot(_))
                    && (1..=30).contains(&n))
                .then_some(n)
            }),
            modified: false,
            modified_status: false,
            resized: false,
            record_limit: None,
            ber,
            ber_pending: 0,
        },
        link.map(|path| FileLink {
            path,
            inherit_life_cycle: !matches!(source, FileSource::Template(_) | FileSource::Iot(_))
                && !seen.contains(&0x8a),
        }),
    ))
}
pub(super) fn expanded_reference(reference: &[u8], uses_mf: bool) -> Vec<u8> {
    if let [record] = reference {
        vec![if uses_mf { 0x2f } else { 0x6f }, 0x06, *record]
    } else {
        reference.to_vec()
    }
}
fn extend(data: &mut Vec<u8>, n: usize, pattern: &[u8], repeat: bool, record_len: Option<usize>) {
    let start = data.len();
    data.resize(n, 0xff);
    fill_pattern(&mut data[start..], start, pattern, repeat, record_len);
}

/// Apply a TS 102 222 filling/repeat pattern. Personalization may start in the
/// middle of an initialized record; RESIZE starts at the new extension.
pub(crate) fn fill_pattern(
    bytes: &mut [u8],
    start: usize,
    pattern: &[u8],
    repeat: bool,
    record_len: Option<usize>,
) {
    if pattern.is_empty() {
        return;
    }
    for (index, byte) in bytes.iter_mut().enumerate() {
        let position = start + index;
        let offset = record_len.map_or(position, |width| position % width);
        *byte = pattern[if repeat {
            offset % pattern.len()
        } else {
            offset.min(pattern.len() - 1)
        }];
    }
}
// FCP sizes are unsigned byte strings (TS 102 221 §11.1.1.4).
pub(crate) fn file_size(input: &[u8]) -> Result<u16> {
    if input.is_empty() {
        return Err(Error::Encoding);
    }
    input.iter().try_fold(0u16, |size, &byte| {
        size.checked_mul(256)
            .map(|size| size + u16::from(byte))
            .ok_or(Error::Limit)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn default_fill_and_repeat_restart_at_each_record() {
        let mut data = Vec::new();
        extend(&mut data, 8, &[1, 2], false, Some(4));
        assert_eq!(data, [1, 2, 2, 2, 1, 2, 2, 2]);
        data.clear();
        extend(&mut data, 8, &[1, 2, 3], true, Some(4));
        assert_eq!(data, [1, 2, 3, 1, 1, 2, 3, 1]);
    }
}
