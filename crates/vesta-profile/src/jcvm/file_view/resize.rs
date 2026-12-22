//! File size and initialization data from the TS 102 222 §6.10 RESIZE FILE FCP.
use super::super::Transaction;
use super::{Error, ExceptionClass, Execution, FileUndo, InstalledFile, ScopedFiles, NOT_FOUND};
use crate::ber_file::{self, BerFile, ResizeMode};
use crate::{InstalledProfile, ProfileFiles, WritableFiles};
use alloc::vec::Vec;
use zeroize::Zeroize;

type Failure = (ExceptionClass, u16);
const PARAMETERS: Failure = (ExceptionClass::UiccAdmin, 1);
const SPACE: Failure = (ExceptionClass::UiccAdmin, 4);

pub(super) struct Request<'a> {
    pub fid: u16,
    size: Option<usize>,
    directory: bool,
    maximum: Option<u16>,
    pattern: Option<(&'a [u8], bool)>,
}

pub(super) struct Resize {
    pub size: usize,
    pub width: Option<usize>,
    ber: Option<BerFile>,
    ber_pending: usize,
}

fn size(bytes: &[u8]) -> Result<u16, Failure> {
    crate::file_size(bytes).map_err(|error| match error {
        Error::Limit => SPACE,
        _ => PARAMETERS,
    })
}

impl<'a> Request<'a> {
    pub fn parse(mut data: &'a [u8]) -> Result<Self, Failure> {
        let fid = crate::required(&mut data, 0x83).map_err(|_| PARAMETERS)?;
        let fid = u16::from_be_bytes(fid.try_into().map_err(|_| PARAMETERS)?);
        let mut request = Self {
            fid,
            size: None,
            directory: false,
            maximum: None,
            pattern: None,
        };
        if matches!(data.first(), Some(0x80 | 0x81)) {
            let (tag, value) = crate::take(&mut data).map_err(|_| PARAMETERS)?;
            request.size = Some(usize::from(size(value)?));
            request.directory = tag == 0x81;
        }
        if !data.is_empty() {
            let (tag, mut proprietary) = crate::take(&mut data).map_err(|_| PARAMETERS)?;
            if !data.is_empty() || !matches!(tag, 0x85 | 0xa5) {
                return Err(PARAMETERS);
            }
            if tag == 0xa5 {
                if matches!(proprietary.first(), Some(0xc1 | 0xc2)) {
                    let (tag, pattern) = crate::take(&mut proprietary).map_err(|_| PARAMETERS)?;
                    if pattern.is_empty() || request.directory {
                        return Err(PARAMETERS);
                    }
                    request.pattern = Some((pattern, tag == 0xc2));
                }
                if proprietary.first() == Some(&0x86) {
                    if request.directory {
                        return Err(PARAMETERS);
                    }
                    let value = crate::required(&mut proprietary, 0x86).map_err(|_| PARAMETERS)?;
                    request.maximum = Some(size(value)?);
                }
                while !proprietary.is_empty() {
                    let (tag, _) =
                        crate::take_file_property(&mut proprietary).map_err(|_| PARAMETERS)?;
                    let first = if tag > 255 { tag >> 8 } else { tag };
                    if first & 0xc0 != 0xc0 || matches!(tag, 0xc1 | 0xc2) {
                        return Err(PARAMETERS);
                    }
                }
            }
        }
        if request.size.is_none() && request.maximum.is_none() {
            return Err(PARAMETERS);
        }
        Ok(request)
    }

    /// Resolve the direct child within the object's grant, including the access rule of a link.
    pub(super) fn target(
        &self,
        files: ScopedFiles<'_>,
        path: &[u8],
        cx: &Execution<'_>,
    ) -> Result<(usize, Resize), Failure> {
        let fid = self.fid;
        let Some(entry) = files.entry(path, fid) else {
            let directory = files.select(path, fid).is_some_and(|(_, ef)| ef.is_none());
            return Err(match (directory, self.directory) {
                (true, true) => (ExceptionClass::UiccAdmin, 3), // dynamically allocated directories
                (true, false) => PARAMETERS,
                _ => (ExceptionClass::UiccAccess, NOT_FOUND),
            });
        };
        let file = files
            .accessible(0, path, fid, [0x80, 0xd4, 0, 0])
            .map_err(|reason| (ExceptionClass::UiccAccess, reason))?;
        if self.directory {
            return Err(PARAMETERS);
        }
        let shared = entry.descriptor[0] & file.descriptor[0] & 0x40 != 0;
        if !shared {
            let busy_terminal = cx
                .environment
                .file_control
                .is_some_and(|control| !control.allows_resize(files.tree, path, fid, cx.channel));
            let busy_applet = cx
                .environment
                .peer_applets
                .iter()
                .enumerate()
                .any(|(index, app)| {
                    index != cx.environment.current
                        && app.holds_file_view(files.tree, file.content_index)
                });
            if busy_terminal || busy_applet {
                return Err((ExceptionClass::UiccAdmin, 3));
            }
        }
        let plan = self
            .plan(
                files.tree,
                file,
                cx.file_growth_limit(),
                ResizeMode::ClearIfTooSmall,
            )
            .map_err(|err| match err {
                Error::InsufficientMemory | Error::Limit => SPACE,
                Error::Unsupported => (ExceptionClass::UiccAccess, 2),
                Error::Conflict => (ExceptionClass::UiccAdmin, 3),
                _ => PARAMETERS,
            })?;
        Ok((file.content_index, plan))
    }

    fn plan(
        &self,
        tree: ProfileFiles<'_>,
        file: &InstalledFile,
        growth_limit: Option<u32>,
        mode: ResizeMode,
    ) -> crate::Result<Resize> {
        if file.is_ber() {
            if self.pattern.is_some() {
                return Err(Error::Encoding);
            }
            let mut ber = file.ber.unwrap_or_else(|| BerFile::new(file.ber_limits()));
            let mut pending = file.ber_pending;
            if let Some(reserved) = self.size {
                ber.limits.reserved = u16::try_from(reserved).map_err(|_| Error::Limit)?;
            }
            if let Some(maximum) = self.maximum {
                ber.limits.maximum = Some(maximum);
            }
            let mut used = if file.ber.is_some() {
                file.data.len()
            } else {
                ber_file::used(&file.data)?
            };
            if used + pending > ber.limits.ceiling() {
                if mode == ResizeMode::RejectIfTooSmall {
                    return Err(Error::Conflict);
                }
                used = 0;
                pending = 0;
                ber.cleared = true;
            }
            tree.check_file_allocation(file, ber.allocation(used, pending), growth_limit)?;
            return Ok(Resize {
                size: used,
                width: None,
                ber: Some(ber),
                ber_pending: pending,
            });
        }
        let size = self
            .size
            .filter(|_| self.maximum.is_none())
            .ok_or(Error::Encoding)?;
        tree.check_resize(file, size, growth_limit)?;
        let width = file
            .descriptor
            .get(2..4)
            .map(|bytes| usize::from(u16::from_be_bytes([bytes[0], bytes[1]])));
        Ok(Resize {
            size,
            width,
            ber: None,
            ber_pending: 0,
        })
    }

    /// Reserve capacity and journal only bytes that truncation would discard.
    pub(super) fn apply(
        &self,
        storage: &dyn crate::WritableFiles,
        file: &mut InstalledFile,
        plan: Resize,
        transaction: &mut Option<Transaction>,
    ) -> Result<(), Failure> {
        let old_size = file.data.len();
        let size = plan.size;
        if size == old_size && plan.ber == file.ber {
            return Ok(());
        }
        file.data
            .try_reserve(size.saturating_sub(old_size))
            .map_err(|_| SPACE)?;
        if let Some(tx) = transaction {
            let removed = file.data.get(size..).unwrap_or_default();
            let cost = core::mem::size_of::<FileUndo>() + removed.len();
            if cost > tx.unused_capacity as usize {
                return Err((ExceptionClass::Transaction, 3));
            }
            tx.unused_capacity -= cost as i16;
            tx.files.push(FileUndo::Resize {
                index: file.content_index,
                old_size,
                removed: zeroize::Zeroizing::new(removed.to_vec()),
                modified: file.modified,
                resized: file.resized,
                record_limit: file.record_limit,
                ber: file.ber,
                ber_pending: file.ber_pending,
            });
        }
        storage.before_write(file.content_index, file);
        if let Some(width) = plan.width.filter(|_| size < old_size) {
            let count = (size / width) as u8;
            file.record_limit = Some(file.record_limit.unwrap_or(count).min(count));
        }
        if let Some(removed) = file.data.get_mut(size..) {
            removed.zeroize();
        }
        file.data.resize(size, 0xff);
        if size > old_size {
            self.fill(&mut file.data[old_size..], plan.width);
        }
        file.ber = plan.ber;
        file.ber_pending = plan.ber_pending;
        file.mark_resized();
        Ok(())
    }

    pub fn fill(&self, data: &mut [u8], record_size: Option<usize>) {
        let (pattern, repeat) = self.pattern.unwrap_or((&[0xff], false));
        crate::fill_pattern(data, 0, pattern, repeat, record_size);
    }
}

impl InstalledProfile {
    /// Resize an EF the terminal has been authorized to administer.
    pub fn resize_file(
        &mut self,
        path: &[u8],
        fcp: &[u8],
        growth_limit: u32,
        mode: ResizeMode,
    ) -> crate::Result<()> {
        let request = Request::parse(fcp).map_err(|failure| match failure {
            SPACE => Error::InsufficientMemory,
            _ => Error::Encoding,
        })?;
        if request.directory {
            return Err(Error::Encoding);
        }
        let tree = self.file_tree();
        let entry = tree.entry(path, request.fid).ok_or(Error::Conflict)?;
        let index = entry.content_index;
        let file = &self.files[index];
        let plan = request.plan(tree, file, Some(growth_limit), mode)?;
        let shared = entry.descriptor[0] & file.descriptor[0] & 0x40 != 0;
        let mut views = Vec::new();
        for (peer, applet) in self.applets.iter().enumerate() {
            if !shared && applet.holds_file_view(tree, index) {
                return Err(Error::Conflict);
            }
            if let Some(width) = plan.width.filter(|_| plan.size < file.data.len()) {
                applet
                    .truncated_record_views(tree, index, plan.size / width, |array, next| {
                        views.push((peer, array, next));
                    })
                    .ok_or(Error::Conflict)?;
            }
        }
        {
            let (_, storage) = self.applet_files();
            let mut files = storage.borrow_files();
            request
                .apply(&storage, &mut files[index], plan, &mut None)
                .map_err(|_| Error::InsufficientMemory)?;
        }
        for (peer, array, next) in views {
            self.applets[peer].replace_view(super::ViewUpdate::Selection(array, next));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_duplicate_fields_invalid_patterns_and_unrepresentable_lengths() {
        let valid = [0x83, 2, 0x2f, 0x31, 0x80, 1, 0];
        assert_eq!(Request::parse(&valid).unwrap().size, Some(0));
        for invalid in [
            &[0x83, 2, 0x2f, 0x31][..],
            &[0x80, 1, 0x01],
            &[0xa5, 2, 0xc2, 0],
            &[0xa5, 6, 0xc1, 1, 0xff, 0xc2, 1, 0xff],
            &[0xa5, 2, 0x86, 0],
        ] {
            assert_eq!(
                Request::parse(&[valid.as_slice(), invalid].concat()).err(),
                Some(PARAMETERS)
            );
        }
        assert_eq!(
            Request::parse(&[0x83, 2, 0x2f, 0x31, 0x80, 3, 1, 0, 0]).err(),
            Some(SPACE)
        );
    }
    #[test]
    fn private_properties_follow_the_standard_resize_fields() {
        let fid = [0x83, 2, 0x2f, 1];
        let maximum = [0x86, 1, 10];
        let private = [0xdf, 0x81, 1, 2, 0x86, 0];
        let prefix = [0xa5, 9];
        let valid = [&fid[..], &prefix, &maximum, &private].concat();
        assert_eq!(Request::parse(&valid).unwrap().maximum, Some(10));
        let misplaced = [&fid[..], &prefix, &private, &maximum].concat();
        assert_eq!(Request::parse(&misplaced).err(), Some(PARAMETERS));
    }

    #[test]
    fn long_repeat_pattern_initializes_all_new_bytes() {
        let mut data = Vec::from([0x83, 2, 0x2f, 1, 0x80, 2, 1, 0, 0xa5, 0x81, 204]);
        data.extend([0xc2, 0x81, 201]);
        data.extend(0..201);
        let request = Request::parse(&data).unwrap();
        let mut output = [0; 256];
        request.fill(&mut output, None);
        assert!(output.into_iter().eq((0..201).cycle().take(256)));
    }

    #[test]
    fn initialization_patterns_restart_at_each_new_record() {
        for (tag, expected) in [(0xc1, [1, 2, 2, 1, 2, 2]), (0xc2, [1, 2, 1, 1, 2, 1])] {
            let data = [0x83, 2, 0x2f, 1, 0x80, 1, 6, 0xa5, 4, tag, 2, 1, 2];
            let request = Request::parse(&data).unwrap();
            let mut output = [0; 6];
            request.fill(&mut output, Some(3));
            assert_eq!(output, expected);
        }
    }
}
