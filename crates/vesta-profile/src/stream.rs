//! Incremental access to a staged SAIP package.
use crate::{
    interpret_package, recovery, security_domain, take_extensible, take_length, AppletSession,
    EapClient, EntropySource, Error, InstalledProfile, PePosition, PeStatus, Result,
};
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};

/// Maximum plaintext size accepted by the SAIP interpreter for one UPP.
pub const MAX_PACKAGE_BYTES: usize = 8 * 1024 * 1024;

/// A stable, authenticated UPP in staging storage or a committed package in NVM.
/// The source must return the same bytes until interpretation completes.
pub trait ProfileSource {
    /// Total plaintext bytes. Used to account for package space before an installer runs.
    fn package_len(&self) -> usize;

    /// Fill the whole range or fail. Reads for one pass are sequential from offset zero.
    fn read_exact_at(&mut self, offset: usize, out: &mut [u8]) -> Result<()>;

    /// Maximum encoded size of one supported Profile Element, including its DER header.
    /// Set this to the platform's input buffer budget. The image has separate costs.
    fn element_limit(&self) -> usize {
        MAX_PACKAGE_BYTES
    }
}

/// Interpret a staged package with the same admission and PE reporting as
/// [`crate::interpret_with_eap`]. Only one encoded PE is buffered at a time.
/// The caller must discard the staged package on failure.
pub fn interpret_stream(
    source: &mut dyn ProfileSource,
    session: AppletSession<'_>,
    entropy: EntropySource,
    memory: Option<security_domain::LoadMemory>,
    provider: Option<&dyn Fn(EapClient<'_>) -> bool>,
    report: impl FnMut(PeStatus),
) -> Result<InstalledProfile> {
    interpret_package(
        &mut Staged::new(source),
        session,
        entropy,
        memory,
        provider,
        report,
    )
}

/// Relink one committed package PE by PE without rerunning applet installers.
/// Apply persisted file changes before [`InstalledProfile::restore_applet_state`].
pub fn relink_profile_stream(
    source: &mut dyn ProfileSource,
    session: AppletSession<'_>,
    entropy: EntropySource,
) -> Result<InstalledProfile> {
    recovery::relink_package(&mut Staged::new(source), session, entropy)
}

pub(super) trait Elements {
    fn remaining(&self) -> usize;
    /// Return the tag, fields, and whether the PE exhausts the package.
    fn next(&mut self, position: &mut PePosition) -> Result<(u16, &[u8], bool)>;
}

impl Elements for &[u8] {
    fn remaining(&self) -> usize {
        self.len()
    }

    fn next(&mut self, position: &mut PePosition) -> Result<(u16, &[u8], bool)> {
        position.begin(self);
        if self.first().is_none_or(|tag| tag & 0xe0 != 0xa0) {
            return Err(Error::Encoding);
        }
        let (tag, fields) = take_extensible(self)?;
        Ok((tag, fields, self.is_empty()))
    }
}

struct Staged<'a> {
    source: &'a mut dyn ProfileSource,
    size: usize,
    offset: usize,
    limit: usize,
    buffer: Zeroizing<Vec<u8>>,
}

impl<'a> Staged<'a> {
    fn new(source: &'a mut dyn ProfileSource) -> Self {
        Self {
            size: source.package_len(),
            limit: source.element_limit().min(MAX_PACKAGE_BYTES),
            source,
            offset: 0,
            buffer: Zeroizing::new(Vec::new()),
        }
    }

    fn append(&mut self, n: usize) -> Result<()> {
        if n == 0 {
            return Ok(());
        }
        if n > self.remaining() {
            return Err(Error::Encoding);
        }
        let start = self.buffer.len();
        let end = start + n;
        if end > self.limit {
            return Err(Error::InsufficientMemory);
        }
        if end > self.buffer.capacity() {
            // Amortize long extension tags while never reserving past the PE limit.
            let target = end.max(start * 2).min(self.limit);
            self.buffer
                .try_reserve_exact(target - start)
                .map_err(|_| Error::InsufficientMemory)?;
        }
        self.buffer.resize(end, 0);
        self.source
            .read_exact_at(self.offset, &mut self.buffer[start..])?;
        self.offset += n;
        Ok(())
    }
}

impl Elements for Staged<'_> {
    fn remaining(&self) -> usize {
        self.size - self.offset
    }

    fn next(&mut self, position: &mut PePosition) -> Result<(u16, &[u8], bool)> {
        position.offset = 0;
        self.buffer.as_mut_slice().zeroize();
        self.buffer.clear();
        self.append(2)?;
        if self.buffer[0] & 0xe0 != 0xa0 {
            return Err(Error::Encoding);
        }
        // X.690 §§8.1.2–3, 10.1. Future PEs may have multi-octet tag numbers.
        if self.buffer[0] & 31 == 31 {
            if !matches!(self.buffer[1], 0x1f..=0x7f | 0x81..=0xff) {
                return Err(Error::Encoding);
            }
            while self.buffer[self.buffer.len() - 1] & 0x80 != 0 {
                self.append(1)?;
            }
            self.append(1)?;
        }
        let length_start = self.buffer.len() - 1;
        let first = self.buffer[length_start];
        if let 0x81..=0x83 = first {
            self.append(usize::from(first & 127))?;
        }
        let length = take_length(&mut &self.buffer[length_start..])?;
        self.append(length)?;
        position.begin(&self.buffer);
        let (tag, fields) = take_extensible(&mut self.buffer.as_slice())?;
        Ok((tag, fields, self.remaining() == 0))
    }
}
