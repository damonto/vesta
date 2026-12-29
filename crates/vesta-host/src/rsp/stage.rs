//! Private staging for one authenticated download. Keep small UPPs in memory
//! and spill larger ones to an anonymous file until the APDU commits.
use crate::backend::sql;
use crate::download::{InstallResult, Reason, Stage};
use rusqlite::Connection;
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
};
use vesta_card::Sw;
use vesta_profile::{
    security_domain::LoadMemory, AppletSession, EapClient, InstalledProfile, PeStatus,
    ProfileSource, MAX_PACKAGE_BYTES,
};
use zeroize::Zeroizing;

const BUFFER_BYTES: usize = 64 * 1024;

enum Storage {
    Memory(Zeroizing<Vec<u8>>),
    File(File),
}

impl Default for Storage {
    fn default() -> Self {
        Self::Memory(Default::default())
    }
}

#[derive(Default)]
pub(super) struct Package {
    storage: Storage,
    size: usize,
    failed: bool,
}

impl Stage for Package {
    fn append(&mut self, plaintext: &[u8]) -> InstallResult<()> {
        let size = self
            .size
            .checked_add(plaintext.len())
            .filter(|n| *n <= MAX_PACKAGE_BYTES)
            .ok_or(Reason::InsufficientMemory)?;
        match &mut self.storage {
            Storage::Memory(bytes) if size <= BUFFER_BYTES => {
                // Reserve once so reallocations cannot leave plaintext behind.
                if bytes.capacity() == 0 {
                    bytes
                        .try_reserve_exact(BUFFER_BYTES)
                        .map_err(|_| Reason::InsufficientMemory)?;
                }
                bytes.extend_from_slice(plaintext);
            }
            Storage::Memory(bytes) => {
                let mut file = tempfile::tempfile().map_err(|_| Reason::InsufficientMemory)?;
                file.write_all(bytes)
                    .and_then(|_| file.write_all(plaintext))
                    .map_err(|_| Reason::InsufficientMemory)?;
                self.storage = Storage::File(file);
            }
            Storage::File(file) => file
                .seek(SeekFrom::Start(self.size as u64))
                .and_then(|_| file.write_all(plaintext))
                .map_err(|_| Reason::InsufficientMemory)?,
        }
        self.size = size;
        Ok(())
    }
}

impl ProfileSource for Package {
    fn package_len(&self) -> usize {
        self.size
    }
    fn read_exact_at(&mut self, offset: usize, out: &mut [u8]) -> Result<(), vesta_profile::Error> {
        match &mut self.storage {
            Storage::Memory(bytes) => {
                let range = bytes
                    .get(offset..)
                    .and_then(|tail| tail.get(..out.len()))
                    .ok_or(vesta_profile::Error::Encoding)?;
                out.copy_from_slice(range);
                Ok(())
            }
            Storage::File(file) => file
                .seek(SeekFrom::Start(offset as u64))
                .and_then(|_| file.read_exact(out))
                .map_err(|_| {
                    self.failed = true;
                    vesta_profile::Error::Encoding
                }),
        }
    }
}

impl Package {
    pub(super) fn len(&self) -> usize {
        self.size
    }
    pub(super) fn read_failed(&self) -> bool {
        self.failed
    }
    /// Parse an in-memory UPP directly, avoiding a second buffer per encoded element.
    pub(super) fn interpret(
        &mut self,
        session: AppletSession<'_>,
        memory: LoadMemory,
        provider: Option<&dyn Fn(EapClient<'_>) -> bool>,
        report: impl FnMut(PeStatus),
    ) -> Result<InstalledProfile, vesta_profile::Error> {
        use crate::runtime::platform_entropy;
        match &self.storage {
            Storage::Memory(bytes) => vesta_profile::interpret_with_eap(
                bytes,
                session,
                platform_entropy,
                Some(memory),
                provider,
                report,
            ),
            Storage::File(_) => vesta_profile::interpret_stream(
                self,
                session,
                platform_entropy,
                Some(memory),
                provider,
                report,
            ),
        }
    }
    pub(super) fn persist(&mut self, db: &Connection) -> Result<(), Sw> {
        let mut blob = sql(db.blob_open("main", "profiles", "upp", db.last_insert_rowid(), false))?;
        if blob.len() != self.size {
            return Err(Sw(0x6581));
        }
        if let Storage::Memory(bytes) = &self.storage {
            sql(blob.write_at(bytes, 0))?;
        } else {
            let mut buf = Zeroizing::new(vec![0u8; BUFFER_BYTES]);
            for offset in (0..self.size).step_by(buf.len()) {
                let n = (self.size - offset).min(buf.len());
                self.read_exact_at(offset, &mut buf[..n])
                    .map_err(|_| Sw(0x6581))?;
                sql(blob.write_at(&buf[..n], offset))?;
            }
        }
        sql(blob.close())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spill_preserves_bytes_across_the_boundary_and_positioned_reads() {
        let mut source = Package::default();
        source.append(&vec![0x11; BUFFER_BYTES]).unwrap();
        assert!(matches!(source.storage, Storage::Memory(_)));
        let mut pair = [0; 2];
        source.read_exact_at(BUFFER_BYTES - 2, &mut pair).unwrap();
        assert_eq!(pair, [0x11, 0x11]);
        source.append(&[0x22]).unwrap();
        assert!(matches!(source.storage, Storage::File(_)));
        source.read_exact_at(BUFFER_BYTES - 1, &mut pair).unwrap();
        assert_eq!(pair, [0x11, 0x22]);
        source.read_exact_at(0, &mut pair).unwrap();
        source.append(&[0x33]).unwrap();
        source.read_exact_at(BUFFER_BYTES, &mut pair).unwrap();
        assert_eq!(pair, [0x22, 0x33]);
    }

    #[test]
    fn one_upp_is_limited_to_the_interpreter_budget() {
        let mut source = Package::default();
        let chunk = vec![1; BUFFER_BYTES];
        for part in (0..MAX_PACKAGE_BYTES).step_by(BUFFER_BYTES) {
            source
                .append(&chunk[..(MAX_PACKAGE_BYTES - part).min(BUFFER_BYTES)])
                .unwrap();
        }
        assert_eq!(source.append(&[0]), Err(Reason::InsufficientMemory));
        assert_eq!(source.len(), MAX_PACKAGE_BYTES);
    }

    #[test]
    fn short_read_after_one_blob_chunk_rolls_back_and_reopen_returns_previous_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stage.db");
        let mut db = Connection::open(&path).unwrap();
        db.execute_batch("CREATE TABLE profiles(upp BLOB NOT NULL)")
            .unwrap();
        for size in [2501, BUFFER_BYTES * 2 + 1, BUFFER_BYTES + 1] {
            let mut source = Package::default();
            let payload = vec![0x42; size];
            for part in payload.chunks(97) {
                source.append(part).unwrap();
            }
            let tx = db.transaction().unwrap();
            tx.execute("INSERT INTO profiles VALUES(zeroblob(?))", [payload.len()])
                .unwrap();
            if size == BUFFER_BYTES + 1 {
                let Storage::File(file) = &source.storage else {
                    panic!()
                };
                file.set_len(BUFFER_BYTES as u64).unwrap();
                assert_eq!(source.persist(&tx), Err(Sw(0x6581)));
                assert!(source.read_failed());
                tx.rollback().unwrap();
            } else {
                source.persist(&tx).unwrap();
                tx.commit().unwrap();
            }
        }
        drop(db);
        let reopened = Connection::open(&path).unwrap();
        let mut stmt = reopened
            .prepare("SELECT upp FROM profiles ORDER BY rowid")
            .unwrap();
        let rows = stmt
            .query_map([], |r| r.get::<_, Vec<u8>>(0))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(rows, [vec![0x42; 2501], vec![0x42; BUFFER_BYTES * 2 + 1]]);
    }
}
