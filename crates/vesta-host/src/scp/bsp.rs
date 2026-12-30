//! AES-128 BPP security protocol, SGP.22 section 2.6.4.
use crate::crypto::{certificate::X509, ec::PrivateKey};
use crate::download::InstallResult;
use crate::identity::verify;
use vesta_card::Result;
pub use vesta_scp::bsp::Bsp;
pub fn start(
    input: &[u8],
    transaction: &[u8],
    key: &PrivateKey,
    otpk: &[u8],
    pb: &X509,
    eid: &[u8; 16],
) -> InstallResult<Bsp> {
    let (point, host) =
        crate::download::initialize_channel(input, transaction, otpk, |signed, sig| {
            verify(pb, signed, sig).is_ok()
        })?;
    Ok(derive(key, point, host, eid)?)
}

pub(crate) fn derive(key: &PrivateKey, point: &[u8], host: &[u8], eid: &[u8; 16]) -> Result<Bsp> {
    let secret = key.agree(point)?;
    Bsp::derive(&secret, host, eid)
}
