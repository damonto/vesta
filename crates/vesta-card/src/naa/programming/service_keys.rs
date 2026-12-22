//! Service-key generation and staging (C.S0016-D §§3.3.1.21, 3.3.10).
use super::derivation::{f0, f3};
use crate::{CardProfile, CsimBackend, CsimService, Result, Sw};
use zeroize::Zeroizing;

const SERVICES: [(CsimService, &[u8]); 3] = [
    (CsimService::Ims, b"IMS"),
    (CsimService::Bcmcs, b"BCMCS"),
    (CsimService::Wlan, b"WLAN"),
];

#[derive(Default)]
pub(in crate::naa) struct ServiceKeys([Option<Zeroizing<[u8; 16]>>; 3]);

impl ServiceKeys {
    pub(super) fn is_empty(&self) -> bool {
        self.0.iter().all(Option::is_none)
    }

    pub(super) fn generate(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        mask: u8,
        rsp: &mut impl CsimBackend,
    ) -> Result<u8> {
        if mask == 0 {
            return Ok(0);
        }
        // RKp denotes the committed root even when RK_TEMP is in the same session.
        let root = match rsp.csim_root_key(profile, aid) {
            Ok(key) => key,
            Err(Sw::CONDITIONS) => return Ok(1),
            Err(sw) => return Err(sw),
        };
        let mut intermediate = Zeroizing::new([0; 16]);
        for (i, half) in intermediate.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            half.copy_from_slice(f0(&root, b"SKGK", i as u64).as_slice());
        }
        let mut requested = Self::default();
        for (slot, (service, label)) in requested.0.iter_mut().zip(SERVICES) {
            if mask & service as u8 != 0 {
                let mut salt = [0; 16];
                salt[..label.len()].copy_from_slice(label);
                let key = f3(&intermediate, b"SKGK", &salt);
                if profile.class == 0 && !vesta_profile::is_test_network_key(key.as_slice()) {
                    return Ok(1);
                }
                *slot = Some(key);
            }
        }
        for (slot, new) in self.0.iter_mut().zip(requested.0) {
            if new.is_some() {
                *slot = new;
            }
        }
        Ok(0)
    }

    pub(super) fn store(
        &self,
        profile: &CardProfile,
        aid: &[u8],
        rsp: &mut impl CsimBackend,
    ) -> Result<()> {
        for (key, (service, _)) in self.0.iter().zip(SERVICES) {
            if let Some(key) = key {
                rsp.store_csim_service_key(&profile.wire_iccid(), aid, service, key)?;
            }
        }
        Ok(())
    }
}
