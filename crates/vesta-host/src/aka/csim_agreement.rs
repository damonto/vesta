//! Mobile station OTASP key exchanges (C.S0016-D §§5.1, 5.3, 5.5, 5.7 and 5.9).
mod enhanced;
use crate::{der::Result, identity::crypto};
use crypto_bigint::{
    modular::{FixedMontyForm, FixedMontyParams},
    Odd, U1024, U384, U512,
};
#[cfg(any(test, feature = "cli-support"))]
pub use enhanced::provision_password;
pub(crate) use enhanced::start_enhanced;
use vesta_card::{CsimKeyAgreement, CsimRootKeyAgreement, Sw};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(crate) enum Root {
    Access,
    Ehrpd,
}

const MODP_1024: U1024 = U1024::from_be_hex(concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
));
type Params = FixedMontyParams<{ U1024::LIMBS }>;
type Residue = FixedMontyForm<{ U1024::LIMBS }>;

fn group(prime: U1024) -> Result<Params> {
    Ok(Params::new(Odd::new(prime).into_option().ok_or(Sw::DATA)?))
}

fn integer(input: &[u8]) -> Result<U1024> {
    if !(1..=128).contains(&input.len()) {
        return Err(Sw::DATA);
    }
    let mut bytes = [0; 128];
    bytes[128 - input.len()..].copy_from_slice(input);
    Ok(U1024::from_be_slice(&bytes))
}

fn exponent<const N: usize>() -> Result<Zeroizing<U384>> {
    let mut random = Zeroizing::new([0; 48]);
    loop {
        crypto(getrandom::fill(&mut random[48 - N..]))?;
        let value = Zeroizing::new(U384::from_be_slice(&random[..]));
        if *value >= U384::from_u8(4) {
            return Ok(value);
        }
    }
}

struct Agreement<const WIDTH: usize> {
    params: Params,
    subgroup_order: Option<U1024>,
    exponent: Zeroizing<U384>,
    ms_result: [u8; WIDTH],
}

pub(crate) fn start(prime: &[u8; 64], generator: &[u8; 20]) -> Result<Box<dyn CsimKeyAgreement>> {
    let prime = U512::from_be_slice(prime);
    let generator = integer(generator)?;
    if prime.bit_width_vartime() != 512
        || generator < U1024::from_u8(2)
        || !crypto_primes::is_prime(crypto_primes::Flavor::Any, &prime)
    {
        return Err(Sw::DATA);
    }
    Ok(Box::new(Agreement::<64>::new::<20>(
        prime.resize(),
        generator,
        None,
    )?))
}

pub(crate) fn start_root(root: Root) -> Result<Box<dyn CsimRootKeyAgreement>> {
    let order = Some(MODP_1024.shr_vartime(1));
    let generator = U1024::from_u8(2);
    let agreement = match root {
        Root::Access => Agreement::<128>::new::<32>(MODP_1024, generator, order)?,
        Root::Ehrpd => Agreement::<128>::new::<48>(MODP_1024, generator, order)?,
    };
    Ok(Box::new(agreement))
}

impl<const WIDTH: usize> Agreement<WIDTH> {
    fn new<const ENTROPY: usize>(
        prime: U1024,
        generator: U1024,
        subgroup_order: Option<U1024>,
    ) -> Result<Self> {
        let params = group(prime)?;
        let exponent = exponent::<ENTROPY>()?;
        let bytes = Residue::new(&generator, &params)
            .pow(&exponent)
            .retrieve()
            .to_be_bytes();
        let ms_result = *bytes.last_chunk().ok_or(Sw::DATA)?;
        Ok(Self {
            params,
            exponent,
            subgroup_order,
            ms_result,
        })
    }
    fn derive<const N: usize>(&self, input: &[u8]) -> Result<Zeroizing<[u8; N]>> {
        if input.len() > WIDTH {
            return Err(Sw::DATA);
        }
        let peer = integer(input)?;
        if peer < U1024::from_u8(2)
            || peer >= self.params.modulus().as_ref().wrapping_sub(&U1024::ONE)
        {
            return Err(Sw::DATA);
        }
        let base = Residue::new(&peer, &self.params);
        if self
            .subgroup_order
            .is_some_and(|order| base.pow(&order).retrieve() != U1024::ONE)
        {
            return Err(Sw::DATA);
        }
        let shared = Zeroizing::new(base.pow(&self.exponent).retrieve().to_be_bytes());
        Ok(Zeroizing::new(*shared.last_chunk().ok_or(Sw::DATA)?))
    }
}

impl CsimKeyAgreement for Agreement<64> {
    fn ms_result(&self) -> &[u8; 64] {
        &self.ms_result
    }

    fn derive_a_key(&self, bs_result: &[u8]) -> Result<Zeroizing<[u8; 8]>> {
        self.derive(bs_result)
    }
}

impl CsimRootKeyAgreement for Agreement<128> {
    fn ms_result(&self) -> &[u8; 128] {
        &self.ms_result
    }

    fn derive_root_key(&self, bs_result: &[u8]) -> Result<Zeroizing<[u8; 16]>> {
        self.derive(bs_result)
    }
}
