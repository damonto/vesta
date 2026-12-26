//! TS 102 241 external and remote file update registrations. Paths use the terminal's
//! 3F00/7FFF convention so a restored registration is independent of tree indices.
use crate::{Error, ProfileFiles, Result, ToolkitEvent};
use alloc::vec::Vec;
use core::cell::RefCell;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Watch {
    pub(crate) event: ToolkitEvent,
    aid: Vec<u8>,
    path: Vec<u8>,
}

const MF: [u8; 2] = [0x3f, 0];
const ADF: [u8; 2] = [0x7f, 0xff];
pub(crate) const MAX_WATCHES: usize = 64;
pub(crate) type Watches = RefCell<Vec<Watch>>;

impl<'a> ProfileFiles<'a> {
    /// Encode an addressed directory or EF for the CAT File List and AID data objects.
    pub fn toolkit_path(self, dir: &[u8], fid: Option<u16>) -> Option<(&'a [u8], Vec<u8>)> {
        let aid = &self.directory(dir)?.application;
        let mut path = MF.to_vec();
        if aid.is_empty() {
            path.extend(dir);
        } else {
            path.extend(ADF);
            path.extend(dir.strip_prefix(self.adf(aid)?.path.as_slice())?);
        }
        if let Some(fid) = fid {
            path.extend(fid.to_be_bytes());
        }
        Some((aid, path))
    }

    /// Decode a CAT File List path into an addressed path in the profile tree.
    pub fn resolve_toolkit_path(self, aid: &[u8], path: &[u8]) -> Option<Vec<u8>> {
        let path = path.strip_prefix(&MF)?;
        if aid.is_empty() {
            return (!path.starts_with(&ADF)).then(|| path.to_vec());
        }
        Some([self.adf(aid)?.path.as_slice(), path.strip_prefix(&ADF)?].concat())
    }
}

impl Watch {
    fn new(aid: &[u8], path: &[u8]) -> Option<Self> {
        if !(aid.is_empty() || (5..=16).contains(&aid.len()))
            || !(2..=12).contains(&path.len())
            || !path.len().is_multiple_of(2)
            || !path.starts_with(&MF)
            || path[2..].starts_with(&ADF) == aid.is_empty()
            || path[2..].as_chunks::<2>().0.contains(&MF)
            || path
                .get(4..)
                .unwrap_or_default()
                .as_chunks::<2>()
                .0
                .contains(&ADF)
        {
            return None;
        }
        Some(Self {
            event: ToolkitEvent::ExternalFileUpdate,
            aid: aid.to_vec(),
            path: path.to_vec(),
        })
    }

    pub(crate) fn matches(&self, aid: &[u8], path: &[u8]) -> bool {
        self.aid == aid
            && (self.path == path || path.get(..path.len().saturating_sub(2)) == Some(&self.path))
    }

    pub(crate) fn from_selection(
        tree: ProfileFiles<'_>,
        dir: &[u8],
        fid: Option<u16>,
    ) -> Option<Self> {
        let (aid, path) = tree.toolkit_path(dir, fid)?;
        Self::new(aid, &path)
    }

    // TS 102 241 Annex A, ToolkitRegistry.registerFileEvent: a File List
    // names paths, including optional files not present in this profile.
    // A FileView instead identifies an actual selection. In both cases
    // reject terminated targets and paths crossing application boundaries.
    pub(crate) fn validate(
        &self,
        tree: ProfileFiles<'_>,
        file_list: bool,
    ) -> core::result::Result<(), u16> {
        let path = tree
            .resolve_toolkit_path(&self.aid, &self.path)
            .ok_or(4u16)?;
        let mut current = path.as_slice();
        loop {
            if let Some(directory) = tree.directory(current) {
                if directory.application != self.aid {
                    return Err(4);
                }
                return if tree.is_directory_terminated(current) {
                    Err(11)
                } else {
                    Ok(())
                };
            }
            let (dir, fid) = current.split_last_chunk::<2>().ok_or(4u16)?;
            if let Some(entry) = tree.entry(dir, u16::from_be_bytes(*fid)) {
                if current != path
                    || !tree
                        .directory(dir)
                        .is_some_and(|d| d.application == self.aid)
                {
                    return Err(4);
                }
                return if entry.is_terminated() || tree.file_in_terminated_subtree(dir, entry) {
                    Err(11)
                } else {
                    Ok(())
                };
            }
            // A missing component can only be watched if CREATE FILE could
            // provision it later. MF and ADF anchors were resolved above.
            if !file_list || crate::tree::reserved_create_fid(u16::from_be_bytes(*fid)) {
                return Err(4);
            }
            // Check the closest existing ancestor of an unresolved path.
            current = dir;
        }
    }

    pub(crate) fn bytes(&self) -> usize {
        2 + self.aid.len() + self.path.len()
    }
}

pub(crate) fn parse_list(input: &[u8], aid: &[u8]) -> Option<Vec<Watch>> {
    let (&count, paths) = input.split_first()?;
    if count == 0 || paths.len() > usize::from(count) * 12 || !paths.len().is_multiple_of(2) {
        return None;
    }
    let mut result = Vec::new();
    let mut start = 0;
    for (i, fid) in paths.as_chunks::<2>().0.iter().enumerate().skip(1) {
        if *fid == MF {
            if result.len() + 1 >= usize::from(count) {
                return None;
            }
            result.push(Watch::new(aid, &paths[start..2 * i])?);
            start = 2 * i;
        }
    }
    result.push(Watch::new(aid, &paths[start..])?);
    (result.len() == usize::from(count)).then_some(result)
}

pub(crate) fn encode(values: &[Watch], out: &mut Vec<u8>) {
    if values.is_empty() {
        return;
    }
    out.extend([b'F', b'W', values.len() as u8]);
    for v in values {
        // Existing FW records have zero in the high bits of the AID length.
        let remote = u8::from(v.event == ToolkitEvent::RemoteFileUpdate) << 7;
        out.extend([remote | v.aid.len() as u8, v.path.len() as u8]);
        out.extend(&v.aid);
        out.extend(&v.path);
    }
}

pub(crate) fn decode(input: &mut &[u8]) -> Result<Vec<Watch>> {
    let Some(tail) = input.strip_prefix(b"FW") else {
        return Ok(Vec::new());
    };
    let (&count, mut rest) = tail.split_first().ok_or(Error::Encoding)?;
    if !(1..=MAX_WATCHES).contains(&usize::from(count)) {
        return Err(Error::Encoding);
    }
    let mut watches = Vec::new();
    for _ in 0..count {
        let ([a, p], tail) = rest.split_first_chunk::<2>().ok_or(Error::Encoding)?;
        let (aid, tail) = tail
            .split_at_checked(usize::from(*a & 0x7f))
            .ok_or(Error::Encoding)?;
        let (path, tail) = tail
            .split_at_checked(usize::from(*p))
            .ok_or(Error::Encoding)?;
        let mut watch = Watch::new(aid, path).ok_or(Error::Encoding)?;
        if *a & 0x80 != 0 {
            watch.event = ToolkitEvent::RemoteFileUpdate;
        }
        if watches.last().is_some_and(|w| w >= &watch) {
            return Err(Error::Encoding);
        }
        watches.push(watch);
        rest = tail;
    }
    *input = rest;
    Ok(watches)
}
