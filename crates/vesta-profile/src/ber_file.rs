//! Storage and framing of data objects in BER-TLV EFs (ETSI TS 102 221 §11.3).
use crate::{Error, InstalledFile, InstalledProfile, ProfileFiles, Result, PROFILE_FILE_BUDGET};
use alloc::{collections::BTreeSet, vec::Vec};
use zeroize::Zeroize;

const MAX_FILE_SIZE: usize = u16::MAX as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub reserved: u16,
    pub maximum: Option<u16>,
}

/// Persisted limits and completed TLVs, keyed by the physical file entry.
#[derive(Clone)]
pub struct StoredFile {
    pub parent: Vec<u8>,
    pub fid: u16,
    pub limits: Limits,
    pub data: Vec<u8>,
}

impl Limits {
    pub(crate) fn ceiling(self) -> usize {
        self.maximum.map_or(MAX_FILE_SIZE, usize::from)
    }
}

/// TS 102 222 §6.10 specifies both behaviors when objects exceed the new maximum.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ResizeMode {
    ClearIfTooSmall,
    RejectIfTooSmall,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct BerFile {
    pub limits: Limits,
    pub cleared: bool,
}

impl BerFile {
    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            limits,
            cleared: false,
        }
    }

    pub(crate) fn allocation(self, used: usize, pending: usize) -> usize {
        (used + pending).max(usize::from(self.limits.reserved))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectError {
    Data,
    Length,
}

pub fn tag_length(input: &[u8]) -> core::result::Result<usize, ObjectError> {
    let first = *input.first().ok_or(ObjectError::Data)?;
    if first & 0xc0 != 0x80 {
        return Err(ObjectError::Data);
    }
    if first & 31 != 31 {
        return Ok(1);
    }
    match input.get(1..) {
        Some([0x1f..=0x7f, ..]) => Ok(2),
        Some([0x81..=0xff, 0..=0x7f, ..]) => Ok(3),
        _ => Err(ObjectError::Data),
    }
}

/// Full encoded length from the tag and length header of an incoming object.
pub fn object_size(input: &[u8], tag: usize) -> core::result::Result<usize, ObjectError> {
    let encoded = input.get(tag..).ok_or(ObjectError::Length)?;
    let (&lead, encoded) = encoded.split_first().ok_or(ObjectError::Length)?;
    if lead < 128 {
        return Ok(tag + 1 + usize::from(lead));
    }
    let count = usize::from(lead & 127);
    if !(1..=3).contains(&count) {
        return Err(ObjectError::Data);
    }
    let length = encoded.get(..count).ok_or(ObjectError::Length)?;
    if length[0] == 0 || (count == 1 && length[0] < 128) {
        return Err(ObjectError::Data);
    }
    let length = length.iter().fold(0, |n, b| n * 256 + usize::from(*b));
    Ok(tag + 1 + count + length)
}

/// Iterate over packed objects. Only erased FF padding may follow the last TLV.
pub fn objects(
    mut input: &[u8],
) -> impl Iterator<Item = core::result::Result<(&[u8], &[u8]), ObjectError>> {
    core::iter::from_fn(move || {
        let bytes = core::mem::take(&mut input);
        if bytes.first() == Some(&0xff) || bytes.is_empty() {
            return bytes
                .iter()
                .any(|&b| b != 0xff)
                .then_some(Err(ObjectError::Data));
        }
        Some((|| {
            let tag = tag_length(bytes)?;
            let size = object_size(bytes, tag)?;
            let (object, tail) = bytes.split_at_checked(size).ok_or(ObjectError::Data)?;
            input = tail;
            Ok((&object[..tag], object))
        })())
    })
}

pub(crate) fn used(data: &[u8]) -> Result<usize> {
    let mut tags = BTreeSet::new();
    objects(data).try_fold(0, |size, item| {
        let (tag, object) = item.map_err(|_| Error::Encoding)?;
        if !tags.insert(tag) {
            return Err(Error::Conflict);
        }
        Ok(size + object.len())
    })
}

impl InstalledFile {
    pub(crate) fn restore_ber_file(&mut self, limits: Limits, data: Vec<u8>) -> Result<()> {
        if !self.is_ber() || data.len() > limits.ceiling() || used(&data)? != data.len() {
            return Err(Error::Encoding);
        }
        self.data.zeroize();
        self.data = data;
        self.ber = Some(BerFile::new(limits));
        self.ber_pending = 0;
        Ok(())
    }

    pub(crate) fn is_ber(&self) -> bool {
        self.descriptor.first().is_some_and(|d| d & 0x3f == 0x39)
    }

    pub(crate) fn ber_limits(&self) -> Limits {
        self.ber.map_or_else(
            || {
                // SAIP files with a preallocated body retain their fixed allocation until resized.
                let size = self.data.len() as u16;
                Limits {
                    reserved: size,
                    maximum: Some(size),
                }
            },
            |ber| ber.limits,
        )
    }

    pub(crate) fn allocated_bytes(&self) -> usize {
        if self.entry_state.deleted {
            0
        } else {
            self.ber.map_or(self.data.len(), |ber| {
                ber.allocation(self.data.len(), self.ber_pending)
            })
        }
    }
}

impl ProfileFiles<'_> {
    fn check_ber_space(
        self,
        file: &InstalledFile,
        used: usize,
        pending: usize,
        growth_limit: u32,
    ) -> Result<()> {
        if !file.is_ber() || file.entry_state.deleted {
            return Err(Error::Conflict);
        }
        if used.checked_add(pending).ok_or(Error::Limit)? > file.ber_limits().ceiling() {
            return Err(Error::InsufficientMemory);
        }
        if let Some(ber) = file.ber {
            self.check_file_allocation(file, ber.allocation(used, pending), Some(growth_limit))?;
        }
        Ok(())
    }

    /// The object's file limit and the largest allocation possible with current free NVM.
    pub fn ber_capacity(self, id: usize, free: u32) -> Option<(Limits, usize)> {
        let file = self
            .files
            .get(id)
            .filter(|f| !f.entry_state.deleted && f.is_ber())?;
        let limits = file.ber_limits();
        let profile_free = PROFILE_FILE_BUDGET.saturating_sub(self.allocated_file_bytes());
        let capacity = file.allocated_bytes() + profile_free.min(free as usize);
        Some((limits, capacity.min(limits.ceiling())))
    }
}

impl InstalledProfile {
    /// Replace the complete encoded objects after a successful SET DATA step.
    pub fn write_ber_objects(
        &mut self,
        id: usize,
        packed: Vec<u8>,
        pending: usize,
        growth_limit: u32,
    ) -> Result<()> {
        let file = self.files.get(id).ok_or(Error::Conflict)?;
        self.file_tree()
            .check_ber_space(file, packed.len(), pending, growth_limit)?;
        if used(&packed)? != packed.len() {
            return Err(Error::Encoding);
        }
        let file = &mut self.files[id];
        if file.ber.is_some() {
            file.data.zeroize();
            file.data = packed;
        } else {
            file.data[..packed.len()].copy_from_slice(&packed);
            file.data[packed.len()..].fill(0xff);
        }
        file.ber_pending = pending;
        file.modified = true;
        Ok(())
    }

    /// Move a channel's incomplete allocation between two EFs. On error the
    /// earlier allocation and its transfer remain available for continuation.
    pub fn replace_ber_transfer(
        &mut self,
        id: usize,
        packed: Vec<u8>,
        pending: usize,
        growth_limit: u32,
        previous: Option<(usize, usize)>,
    ) -> Result<()> {
        let Some((old, reserved)) = previous.filter(|&(old, n)| old != id && n != 0) else {
            return self.write_ber_objects(id, packed, pending, growth_limit);
        };
        let file = self.files.get_mut(old).ok_or(Error::Conflict)?;
        let before = file.ber_pending;
        file.ber_pending = before.checked_sub(reserved).ok_or(Error::Conflict)?;
        let result = self.write_ber_objects(id, packed, pending, growth_limit);
        if result.is_err() {
            self.files[old].ber_pending = before;
        }
        result
    }

    /// Restore the space held by a persisted incomplete SET DATA. The EF
    /// overlay already contains its completed objects and any fixed padding.
    pub fn restore_ber_reservation(
        &mut self,
        id: usize,
        pending: usize,
        growth_limit: u32,
    ) -> Result<()> {
        let file = self.files.get(id).ok_or(Error::Conflict)?;
        if file.ber_pending != 0 {
            return Err(Error::Conflict);
        }
        let length = used(&file.data)?;
        self.file_tree()
            .check_ber_space(file, length, pending, growth_limit)?;
        self.files[id].ber_pending = pending;
        Ok(())
    }

    /// Restore all space held by suspended terminal writes, or leave every EF unchanged.
    pub fn restore_ber_reservations(&mut self, files: &[(usize, usize)], limit: u32) -> Result<()> {
        for (index, &(file, pending)) in files.iter().enumerate() {
            if let Err(error) = self.restore_ber_reservation(file, pending, limit) {
                for &(restored, _) in &files[..index] {
                    self.files[restored].ber_pending = 0;
                }
                return Err(error);
            }
        }
        Ok(())
    }

    pub fn take_erased_ber_files(&mut self) -> impl Iterator<Item = usize> + '_ {
        self.files
            .iter_mut()
            .enumerate()
            .filter_map(|(id, file)| core::mem::take(&mut file.ber.as_mut()?.cleared).then_some(id))
    }

    /// Release space for incomplete writes abandoned by a terminal channel.
    pub fn release_ber_reservations(&mut self, active: impl Fn(usize) -> usize) -> u32 {
        let mut released = 0;
        for (id, file) in self.files.iter_mut().enumerate() {
            if file.ber_pending == 0 || file.entry_state.deleted {
                continue;
            }
            let previous = file.allocated_bytes().saturating_sub(file.provisioned_size);
            file.ber_pending = file.ber_pending.min(active(id));
            let current = file.allocated_bytes().saturating_sub(file.provisioned_size);
            released += (previous - current) as u32;
        }
        released
    }

    pub fn modified_ber_limits(&self) -> impl Iterator<Item = (&[u8], u16, Limits)> {
        self.files.iter().filter_map(|file| {
            let ber = file.ber?;
            (!file.entry_state.deleted && (file.resized || file.modified)).then_some((
                file.aid.as_slice(),
                file.fid,
                ber.limits,
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_reservation_respects_fixed_padding_and_dynamic_growth() {
        let upp = include_bytes!("../../vesta-testkit/fixtures/tca/csim-v1.der");
        let mut image = crate::install(upp).unwrap();
        let id = image.content_id(&[], 0x2fe2).unwrap();
        let file = &mut image.files[id];
        // Model a SAIP file with preallocated storage and a three-byte object.
        file.descriptor[0] = 0x79;
        file.data.fill(0xff);
        file.data[..3].copy_from_slice(&[0x81, 1, 5]);
        let padded = file.data.clone();
        assert_eq!(
            image.restore_ber_reservation(id, padded.len() - 2, 0),
            Err(Error::InsufficientMemory)
        );
        image
            .restore_ber_reservation(id, padded.len() - 3, 0)
            .unwrap();
        assert_eq!(image.release_ber_reservations(|_| 0), 0);
        assert_eq!(image.files[id].data, padded);

        // A resized file contains packed objects and can grow beyond its
        // provisioned size only within the Profile's allocation budget.
        let limits = Limits {
            reserved: 0,
            maximum: Some(50),
        };
        image.files[id]
            .restore_ber_file(limits, padded[..3].to_vec())
            .unwrap();
        let pending = padded.len();
        assert_eq!(
            image.restore_ber_reservation(id, pending, 2),
            Err(Error::InsufficientMemory)
        );
        image.restore_ber_reservation(id, pending, 3).unwrap();
        assert_eq!(
            image.restore_ber_reservation(id, 1, 3),
            Err(Error::Conflict)
        );
        assert_eq!(image.release_ber_reservations(|_| 0), 3);
        assert_eq!(image.files[id].data, padded[..3]);
    }
}
