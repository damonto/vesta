pub(crate) mod certificate;
pub(crate) mod tls_psk;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
pub(crate) use vesta_host::ec;

pub(crate) fn sha256(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

pub(crate) fn equal(first: &[u8], second: &[u8]) -> bool {
    first.ct_eq(second).into()
}

pub(crate) fn aes128_ctr(key: &[u8], iv: &[u8], input: &[u8]) -> vesta_card::Result<Vec<u8>> {
    use aes::cipher::{KeyIvInit, StreamCipher};
    let mut cipher =
        ctr::Ctr128BE::<aes::Aes128>::new_from_slices(key, iv).map_err(|_| vesta_card::Sw::DATA)?;
    let mut bytes = input.to_vec();
    cipher
        .try_apply_keystream(&mut bytes)
        .map_err(|_| vesta_card::Sw::DATA)?;
    Ok(bytes)
}

pub(crate) fn tdes_cbc(key: &[u8], encrypt: bool, input: &[u8]) -> vesta_card::Result<Vec<u8>> {
    use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
    use vesta_card::Sw;
    let mut bytes = input.to_vec();
    if encrypt {
        cbc::Encryptor::<des::TdesEde3>::new_from_slices(key, &[0; 8])
            .map_err(|_| Sw::DATA)?
            .encrypt_padded::<NoPadding>(&mut bytes, input.len())
            .map_err(|_| Sw::DATA)?;
    } else {
        cbc::Decryptor::<des::TdesEde3>::new_from_slices(key, &[0; 8])
            .map_err(|_| Sw::DATA)?
            .decrypt_padded::<NoPadding>(&mut bytes)
            .map_err(|_| Sw::DATA)?;
    }
    Ok(bytes)
}
