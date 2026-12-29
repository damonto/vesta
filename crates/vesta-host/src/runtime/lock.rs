//! Keep one Vesta owner per card across all handles to the database.
use crate::Error;
use std::{fs::File, path::Path};

pub(super) struct CardLock(File);

impl CardLock {
    pub(super) fn acquire(path: &Path) -> Result<Self, Error> {
        let file = File::options().read(true).write(true).open(path)?;
        #[cfg(not(windows))]
        file.try_lock()?;
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::LockFile;
            // Windows byte-range locks also deny I/O by SQLite's separate handle.
            // Reserve one byte at 2^62, beyond any SQLite page or lock byte.
            if unsafe { LockFile(file.as_raw_handle(), 0, Self::OFFSET_HIGH, 1, 0) } == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        Ok(Self(file))
    }

    #[cfg(windows)]
    const OFFSET_HIGH: u32 = 1 << 30;
}

impl Drop for CardLock {
    fn drop(&mut self) {
        // Explicitly release the lock even if a child briefly inherited the handle.
        #[cfg(not(windows))]
        let _ = self.0.unlock();
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::UnlockFile;
            unsafe { UnlockFile(self.0.as_raw_handle(), 0, Self::OFFSET_HIGH, 1, 0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::runtime::{personalisation::init, Host};

    #[test]
    fn closing_database_owner_releases_even_with_a_duplicated_descriptor() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("card.db");
        init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
        let owner = Host::open(&path, None).unwrap();
        let duplicate = owner._lock.0.try_clone().unwrap();
        assert!(Host::open(&path, None).is_err());
        drop(owner);
        let reopened = Host::open(&path, None).unwrap();
        drop(duplicate);
        assert!(Host::open(&path, None).is_err());
        drop(reopened);
    }
}
