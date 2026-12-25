//! A single open Linux card, its owner lock and per-port sessions.
pub(crate) mod configuration;
mod memory_reset;
pub(crate) mod personalisation;
mod reader;
mod recovery;
mod resources;
mod transaction;

use crate::{
    identity::{self, Identity},
    rsp, Error,
};
use rusqlite::Connection;
use std::{fs::File, path::Path};
use vesta_card::{lsi::LsiBase, ApduTransport, Card};
use vesta_profile::InstalledProfile;

#[cfg(test)]
pub(crate) use resources::free_profile_space;
pub(crate) use resources::{
    available_profile_space, available_ram, PROFILE_CAPACITY, RAM_CAPACITY,
};

pub(crate) fn monotonic_micros() -> u64 {
    use std::{sync::OnceLock, time::Instant};
    static START: OnceLock<Instant> = OnceLock::new();
    u64::try_from(START.get_or_init(Instant::now).elapsed().as_micros()).unwrap_or(u64::MAX)
}

pub(crate) fn platform_entropy(out: &mut [u8]) -> Result<(), vesta_profile::EntropyUnavailable> {
    openssl::rand::rand_bytes(out).map_err(|_| vesta_profile::EntropyUnavailable)
}

pub(crate) fn profile_image(data: &[u8]) -> Result<InstalledProfile, Error> {
    vesta_profile::interpret_with_clock(
        data,
        ApduTransport::default(),
        platform_entropy,
        Some(vesta_profile::CardClock::new(monotonic_micros)),
        |_| {},
    )
    .map_err(|e| format!("invalid profile: {e:?}").into())
}
pub(crate) fn wire_iccid(p: &InstalledProfile) -> [u8; 10] {
    vesta_profile::swap_iccid_nibbles(p.iccid)
}

// Release the open-file-description lock when the owner closes, even if a
// child process briefly inherited a descriptor between fork and exec.
struct CardLock(File);

impl Drop for CardLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

pub(crate) struct Host {
    pub(crate) card: Card,
    pub(crate) db: Connection,
    pub(crate) session: rsp::Session,
    pub(crate) id: Option<Identity>,
    pub(crate) eid: [u8; 16],
    pub(crate) failed: bool,
    pub(crate) base: Option<LsiBase>,
    _lock: CardLock,
}
pub(crate) struct IdentityConfig<'a> {
    pub(crate) directory: &'a Path,
    pub(crate) server: &'a str,
    pub(crate) token: Option<identity::TokenConfig<'a>>,
}

#[cfg(test)]
mod tests {
    use super::Host;
    use crate::runtime::personalisation::init;

    #[test]
    fn closing_database_owner_releases_even_with_a_duplicated_descriptor() {
        let path = std::env::temp_dir().join(format!("vesta-owner-lock-{}.db", std::process::id()));
        init(&path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
        let owner = Host::open(&path, None).unwrap();
        let duplicate = owner._lock.0.try_clone().unwrap();
        assert!(Host::open(&path, None).is_err());
        drop(owner);
        let reopened = Host::open(&path, None).unwrap();
        drop(duplicate);
        assert!(Host::open(&path, None).is_err());
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }
}
