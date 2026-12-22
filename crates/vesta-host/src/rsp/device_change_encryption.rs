//! SGP.22 §§2.6.4 and 5.7.27. Device Change uses a fresh BSP context for each verification.
use super::{end, next, EcKey, Private};
use crate::bsp::{Bsp, ControlRefTemplate};
use zeroize::Zeroizing;

pub(super) struct PreparedChange {
    pub(super) key: EcKey<Private>,
    pub(super) signature: Vec<u8>,
}

impl PreparedChange {
    pub(super) fn decrypt(
        &self,
        mut fields: &[u8],
        eid: &[u8; 16],
    ) -> Result<Zeroizing<Vec<u8>>, u32> {
        const INVALID_DATA: u32 = 7;
        const UNSUPPORTED_CRT: u32 = 6;
        let crt = next(&mut fields, 0xa6).map_err(|_| INVALID_DATA)?;
        let crt = ControlRefTemplate::parse(crt.value).map_err(|_| INVALID_DATA)?;
        let host = crt.aes128_host().ok_or(UNSUPPORTED_CRT)?;
        let peer = next(&mut fields, 0x5f49).map_err(|_| INVALID_DATA)?;
        let mut blocks = next(&mut fields, 0xa1).map_err(|_| INVALID_DATA)?.value;
        end(fields).map_err(|_| INVALID_DATA)?;
        let mut bsp = Bsp::derive(&self.key, peer.value, host, eid).map_err(|_| INVALID_DATA)?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(blocks.len()));
        while !blocks.is_empty() {
            let block = next(&mut blocks, 0x87).map_err(|_| INVALID_DATA)?;
            let part = bsp.open(block.raw, 0x87).map_err(|_| INVALID_DATA)?;
            plaintext.extend_from_slice(&part);
        }
        Ok(plaintext)
    }
}
