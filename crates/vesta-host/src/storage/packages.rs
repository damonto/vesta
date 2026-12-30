use super::database::{Result, Store, PACKAGES};
use vesta_profile::{Error, ProfileSource, MAX_PACKAGE_BYTES};
use zeroize::Zeroizing;

pub(crate) const CHUNK_BYTES: usize = 64 * 1024;

pub(crate) fn save_bytes(store: &Store, iccid: &[u8; 10], bytes: &[u8]) -> Result<()> {
    struct Source<'data>(&'data [u8]);
    impl ProfileSource for Source<'_> {
        fn package_len(&self) -> usize {
            self.0.len()
        }
        fn read_exact_at(
            &mut self,
            offset: usize,
            output: &mut [u8],
        ) -> std::result::Result<(), Error> {
            let bytes = self
                .0
                .get(offset..)
                .and_then(|rest| rest.get(..output.len()))
                .ok_or(Error::Encoding)?;
            output.copy_from_slice(bytes);
            Ok(())
        }
    }
    save(store, iccid, &mut Source(bytes))
}

fn chunk_key(iccid: &[u8; 10], position: usize) -> [u8; 12] {
    let mut key = [0; 12];
    key[..10].copy_from_slice(iccid);
    key[10..].copy_from_slice(&((position / CHUNK_BYTES) as u16).to_be_bytes());
    key
}

pub(crate) fn save(store: &Store, iccid: &[u8; 10], source: &mut impl ProfileSource) -> Result<()> {
    let length = source.package_len();
    if !(1..=MAX_PACKAGE_BYTES).contains(&length) {
        return Err("invalid Profile package size".into());
    }
    let write = || -> Result<()> {
        let mut buffer = Zeroizing::new(vec![0; length.min(CHUNK_BYTES)]);
        for position in (0..length).step_by(CHUNK_BYTES) {
            let key = chunk_key(iccid, position);
            if store.get(PACKAGES, &key)?.is_some() {
                return Err("Profile package already exists".into());
            }
            let count = (length - position).min(CHUNK_BYTES);
            source
                .read_exact_at(position, &mut buffer[..count])
                .map_err(|_| "could not read Profile package")?;
            store.change(PACKAGES, &key, Some(&buffer[..count]))?;
        }
        Ok(())
    };
    store.with_savepoint(write, Result::is_ok)?
}

pub(super) fn remove(store: &Store, iccid: &[u8; 10], length: usize) -> Result<()> {
    if !(1..=MAX_PACKAGE_BYTES).contains(&length) {
        return Err("invalid stored Profile package size".into());
    }
    for position in (0..length).step_by(CHUNK_BYTES) {
        store.change(PACKAGES, &chunk_key(iccid, position), None)?;
    }
    Ok(())
}

pub(crate) struct StoredPackage<'store> {
    store: &'store Store,
    iccid: [u8; 10],
    length: usize,
    cached_start: Option<usize>,
    chunk: Zeroizing<Vec<u8>>,
}

impl<'store> StoredPackage<'store> {
    pub(crate) fn open(store: &'store Store, iccid: [u8; 10], length: usize) -> Result<Self> {
        if !(1..=MAX_PACKAGE_BYTES).contains(&length) {
            return Err("invalid stored Profile package size".into());
        }
        Ok(Self {
            store,
            iccid,
            length,
            cached_start: None,
            chunk: Zeroizing::default(),
        })
    }
}

impl ProfileSource for StoredPackage<'_> {
    fn package_len(&self) -> usize {
        self.length
    }

    fn read_exact_at(
        &mut self,
        mut offset: usize,
        mut output: &mut [u8],
    ) -> std::result::Result<(), Error> {
        if offset
            .checked_add(output.len())
            .is_none_or(|end| end > self.length)
        {
            return Err(Error::Encoding);
        }
        while !output.is_empty() {
            let within = offset % CHUNK_BYTES;
            let start = offset - within;
            if self.cached_start != Some(start) {
                let key = chunk_key(&self.iccid, start);
                let chunk = self
                    .store
                    .get(PACKAGES, &key)
                    .map_err(|_| Error::Encoding)?
                    .ok_or(Error::Encoding)?;
                if chunk.len() != (self.length - start).min(CHUNK_BYTES) {
                    return Err(Error::Encoding);
                }
                self.chunk = Zeroizing::new(chunk);
                self.cached_start = Some(start);
            }
            let count = output.len().min(self.chunk.len() - within);
            output[..count].copy_from_slice(&self.chunk[within..within + count]);
            offset += count;
            output = &mut output[count..];
        }
        Ok(())
    }
}
