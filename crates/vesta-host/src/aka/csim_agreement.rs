//! Mobile station OTASP key exchanges (C.S0016-D §§5.1, 5.3, 5.5, 5.7 and 5.9).
mod enhanced;
use crate::{der::Result, identity::crypto};
pub(crate) use enhanced::{provision_password, start_enhanced};
use openssl::bn::{BigNum, BigNumContext};
use vesta_card::{CsimKeyAgreement, CsimRootKeyAgreement, Sw};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(crate) enum Root {
    Access,
    Ehrpd,
}

struct Secret(BigNum);

impl Secret {
    fn new() -> Result<Self> {
        let mut value = crypto(BigNum::new_secure())?;
        value.set_const_time();
        Ok(Self(value))
    }

    fn exponent<const N: usize>() -> Result<Self> {
        // C.S0023-D §4.3.2.2 permits a card RNG independent of the ME's RANDSeed.
        let mut random = Zeroizing::new([0u8; N]);
        let mut exponent = Self::new()?;
        loop {
            crypto(openssl::rand::rand_priv_bytes(&mut random[..]))?;
            crypto(exponent.0.copy_from_slice(&random[..]))?;
            if exponent.0.num_bits() >= 3 {
                return Ok(exponent);
            }
        }
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.clear();
    }
}

struct Agreement<const WIDTH: usize> {
    prime: BigNum,
    subgroup_order: Option<BigNum>,
    exponent: Secret,
    ms_result: [u8; WIDTH],
}

pub(crate) fn start(prime: &[u8; 64], generator: &[u8; 20]) -> Result<Box<dyn CsimKeyAgreement>> {
    let prime = crypto(BigNum::from_slice(prime))?;
    let generator = crypto(BigNum::from_slice(generator))?;
    let mut ctx = crypto(BigNumContext::new_secure())?;
    if prime.num_bits() != 512
        || !prime.is_odd()
        || generator.num_bits() < 2
        || !crypto(prime.is_prime(64, &mut ctx))?
    {
        return Err(Sw::DATA);
    }

    Ok(Box::new(Agreement::<64>::new::<20>(
        prime, generator, None, &mut ctx,
    )?))
}

pub(crate) fn start_root(root: Root) -> Result<Box<dyn CsimRootKeyAgreement>> {
    // §§5.3.1, 5.7.1 share the group and generator. Revision 7
    // requires the 384-bit exponent distribution from §5.5.1.
    let prime = crypto(BigNum::get_rfc2409_prime_1024())?;
    let mut order = crypto(BigNum::new())?;
    crypto(order.rshift1(&prime))?;
    let generator = crypto(BigNum::from_u32(2))?;
    let mut ctx = crypto(BigNumContext::new_secure())?;
    let exchange = match root {
        Root::Access => Agreement::<128>::new::<32>(prime, generator, Some(order), &mut ctx)?,
        Root::Ehrpd => Agreement::<128>::new::<48>(prime, generator, Some(order), &mut ctx)?,
    };
    Ok(Box::new(exchange))
}

impl<const WIDTH: usize> Agreement<WIDTH> {
    fn new<const ENTROPY: usize>(
        prime: BigNum,
        generator: BigNum,
        subgroup_order: Option<BigNum>,
        ctx: &mut BigNumContext,
    ) -> Result<Self> {
        let exponent = Secret::exponent::<ENTROPY>()?;
        let mut result = crypto(BigNum::new())?;
        crypto(result.mod_exp(&generator, &exponent.0, &prime, ctx))?;
        let ms_result = crypto(result.to_vec_padded(WIDTH as i32))?
            .try_into()
            .map_err(|_| Sw::DATA)?;
        Ok(Self {
            prime,
            subgroup_order,
            exponent,
            ms_result,
        })
    }

    fn derive<const N: usize>(&self, bs_result: &[u8]) -> Result<Zeroizing<[u8; N]>> {
        if !(1..=WIDTH).contains(&bs_result.len()) {
            return Err(Sw::DATA);
        }
        let public = crypto(BigNum::from_slice(bs_result))?;
        let mut limit = crypto(self.prime.to_owned())?;
        crypto(limit.sub_word(1))?;
        if public.num_bits() < 2 || public >= limit {
            return Err(Sw::DATA);
        }
        let mut ctx = crypto(BigNumContext::new_secure())?;
        if let Some(order) = &self.subgroup_order {
            let mut check = crypto(BigNum::new())?;
            crypto(check.mod_exp(&public, order, &self.prime, &mut ctx))?;
            if check.num_bits() != 1 {
                return Err(Sw::DATA);
            }
        }
        let mut shared = Secret(crypto(BigNum::new_secure())?);
        crypto(
            shared
                .0
                .mod_exp(&public, &self.exponent.0, &self.prime, &mut ctx),
        )?;
        let bytes = Zeroizing::new(crypto(shared.0.to_vec_padded(WIDTH as i32))?);
        Ok(Zeroizing::new(*bytes.last_chunk::<N>().ok_or(Sw::DATA)?))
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
