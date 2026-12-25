//! C.S0016-D §§5.5 and 5.9. Only the password-masked mobile result crosses the card interface.
use super::{
    crypto, BigNum, BigNumContext, CsimRootKeyAgreement, Result, Root, Secret, Sw, Zeroizing,
};
use crate::cli::{parse_hex_octets, parse_iccid};
use crate::runtime::Host;
use crate::{aka::csim::installed_csim, Error};
use openssl::sha::{sha1, sha256};
use rusqlite::{params, Connection, OptionalExtension};
use std::{fs::File, io::Read, path::Path};

pub(crate) fn provision_password(
    db: &Path,
    digits: &str,
    aid: &str,
    input: &Path,
) -> std::result::Result<(), Error> {
    let iccid = parse_iccid(digits)?;
    let aid = parse_hex_octets(aid)?;
    let mut host = Host::open(db, None)?;
    installed_csim(&host, &iccid, &aid)?;
    let mut password = Zeroizing::new(Vec::with_capacity(17));
    File::open(input)?.take(17).read_to_end(&mut password)?;
    if password.len() != 16 {
        return Err("expected a 16-byte OTASP MS_PW".into());
    }
    let tx = host.db.transaction()?;
    tx.query_row(
        "INSERT INTO csim_otasp_password(iccid,aid,password) VALUES(?,?,?) RETURNING 1",
        params![iccid, aid, password.as_slice()],
        |_| Ok(()),
    )?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn start_enhanced(
    db: &Connection,
    iccid: &[u8; 10],
    aid: &[u8],
    root: Root,
) -> Result<Box<dyn CsimRootKeyAgreement>> {
    let password = db
        .query_row(
            "SELECT password FROM csim_otasp_password WHERE iccid=? AND aid=?",
            params![iccid, aid],
            |r| r.get::<_, [u8; 16]>(0).map(Zeroizing::new),
        )
        .optional()
        .map_err(|_| crate::aka::STORE)?
        .ok_or(Sw::CONDITIONS)?;
    Ok(Box::new(Enhanced::new(password, root)?))
}

impl Root {
    fn hash_tail(self, input: &[u8], output: &mut [u8]) {
        let mut copy_tail = |digest: &[u8]| {
            output.copy_from_slice(&digest[digest.len() - output.len()..]);
        };
        match self {
            Self::Access => copy_tail(Zeroizing::new(sha1(input)).as_slice()),
            Self::Ehrpd => copy_tail(Zeroizing::new(sha256(input)).as_slice()),
        }
    }
}

/// The two password masks have different role prefixes (MS=1, BS=2).
fn password_mask(role: u32, password: &[u8; 16], root: Root) -> Result<Secret> {
    let mut input = Zeroizing::new([0; 24]);
    input[..4].copy_from_slice(&role.to_be_bytes());
    input[8..].copy_from_slice(password);
    let mut mask = Zeroizing::new([0u8; 144]);
    // Both masks are 1152 bits. §5.5.2 takes nine 128-bit suffixes;
    // §5.9.2 takes four full SHA-256 digests and a final 128-bit suffix.
    let width = match root {
        Root::Access => 16,
        Root::Ehrpd => 32,
    };
    for (counter, part) in (1u32..).zip(mask.chunks_mut(width)) {
        input[4..8].copy_from_slice(&counter.to_be_bytes());
        root.hash_tail(input.as_slice(), part);
    }
    let mut value = Secret::new()?;
    crypto(value.0.copy_from_slice(mask.as_slice()))?;
    Ok(value)
}

struct Enhanced {
    root: Root,
    prime: BigNum,
    exponent: Secret,
    password: Zeroizing<[u8; 16]>,
    mobile_public: Secret,
    inverse_bs_mask: Secret,
    ms_result: [u8; 128],
}

impl Enhanced {
    fn new(password: Zeroizing<[u8; 16]>, root: Root) -> Result<Self> {
        let prime = crypto(BigNum::get_rfc2409_prime_1024())?;
        let generator = crypto(BigNum::from_u32(13))?;
        let mut ctx = crypto(BigNumContext::new_secure())?;
        let exponent = Secret::exponent::<48>()?;
        let mut mobile_public = Secret::new()?;
        crypto(
            mobile_public
                .0
                .mod_exp(&generator, &exponent.0, &prime, &mut ctx),
        )?;
        let ms_mask = password_mask(1, &password, root)?;
        let mut masked = crypto(BigNum::new())?;
        crypto(masked.mod_mul(&ms_mask.0, &mobile_public.0, &prime, &mut ctx))?;
        if masked.num_bits() == 0 {
            return Err(Sw::CONDITIONS);
        }
        let bs_mask = password_mask(2, &password, root)?;
        let mut inverse_bs_mask = Secret::new()?;
        crypto(inverse_bs_mask.0.mod_inverse(&bs_mask.0, &prime, &mut ctx))?;
        Ok(Self {
            root,
            prime,
            exponent,
            password,
            mobile_public,
            inverse_bs_mask,
            ms_result: crypto(masked.to_vec_padded(128))?
                .try_into()
                .map_err(|_| Sw::DATA)?,
        })
    }
}

impl CsimRootKeyAgreement for Enhanced {
    fn ms_result(&self) -> &[u8; 128] {
        &self.ms_result
    }

    fn derive_root_key(&self, bs_result: &[u8]) -> Result<Zeroizing<[u8; 16]>> {
        if !(1..=128).contains(&bs_result.len()) {
            return Err(Sw::DATA);
        }
        let masked = crypto(BigNum::from_slice(bs_result))?;
        if masked.num_bits() == 0 || masked >= self.prime {
            return Err(Sw::DATA);
        }
        let mut ctx = crypto(BigNumContext::new_secure())?;
        let mut base_public = Secret::new()?;
        crypto(
            base_public
                .0
                .mod_mul(&masked, &self.inverse_bs_mask.0, &self.prime, &mut ctx),
        )?;
        let mut limit = crypto(self.prime.to_owned())?;
        crypto(limit.sub_word(1))?;
        if base_public.0.num_bits() < 2 || base_public.0 >= limit {
            return Err(Sw::DATA);
        }
        let mut shared = Secret::new()?;
        crypto(
            shared
                .0
                .mod_exp(&base_public.0, &self.exponent.0, &self.prime, &mut ctx),
        )?;
        // §§5.5.3 and 5.9.3 hash the 3200-bit MS_PARAM twice, with one header.
        const PARAM_LEN: usize = 16 + 3 * 128;
        let mut input = Zeroizing::new(Vec::with_capacity(8 + 2 * PARAM_LEN));
        input.extend_from_slice(&3u32.to_be_bytes());
        input.extend_from_slice(&((PARAM_LEN * 8) as u32).to_be_bytes());
        input.extend_from_slice(self.password.as_slice());
        for field in [&self.mobile_public, &base_public, &shared] {
            input.extend_from_slice(&Zeroizing::new(crypto(field.0.to_vec_padded(128))?));
        }
        input.extend_from_within(8..);
        let mut key = Zeroizing::new([0; 16]);
        self.root.hash_tail(&input, key.as_mut_slice());
        Ok(key)
    }
}
