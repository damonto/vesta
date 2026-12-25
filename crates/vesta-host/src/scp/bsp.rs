//! AES-128 BPP security protocol, SGP.22 section 2.6.4.
use crate::download::InstallResult;
use crate::identity::{crypto, verify};
use openssl::{
    bn::BigNumContext,
    derive::Deriver,
    ec::{EcKey, EcPoint},
    pkey::{PKey, Private},
    symm::{Cipher, Crypter, Mode},
    x509::X509,
};
use vesta_card::Result;
pub use vesta_scp::bsp::Bsp;
use zeroize::Zeroizing;
pub fn start(
    input: &[u8],
    transaction: &[u8],
    key: &EcKey<Private>,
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

pub(crate) fn derive(
    key: &EcKey<Private>,
    point: &[u8],
    host: &[u8],
    eid: &[u8; 16],
) -> Result<Bsp> {
    let mut ctx = crypto(BigNumContext::new())?;
    let point = crypto(EcPoint::from_bytes(key.group(), point, &mut ctx))?;
    let peer = crypto(EcKey::from_public_key(key.group(), &point))?;
    crypto(peer.check_key())?;
    let local = crypto(PKey::from_ec_key(key.clone()))?;
    let peer = crypto(PKey::from_ec_key(peer))?;
    let mut derive = crypto(Deriver::new(&local))?;
    crypto(derive.set_peer(&peer))?;
    let secret = Zeroizing::new(crypto(derive.derive_to_vec())?);
    Bsp::derive(&secret, host, eid)
}
pub(crate) fn crypt(
    cipher: Cipher,
    mode: Mode,
    key: &[u8],
    iv: Option<&[u8]>,
    input: &[u8],
) -> Result<Vec<u8>> {
    let mut c = crypto(Crypter::new(cipher, mode, key, iv))?;
    c.pad(false);
    let mut out = vec![0; input.len() + cipher.block_size()];
    let n = crypto(c.update(input, &mut out))?;
    let m = crypto(c.finalize(&mut out[n..]))?;
    out.truncate(n + m);
    Ok(out)
}
