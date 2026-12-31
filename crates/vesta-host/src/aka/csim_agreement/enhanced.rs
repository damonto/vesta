//! C.S0016-D §§5.5 and 5.9. Only the password-masked mobile result crosses the card interface.
use super::{
    exponent, group, integer, CsimRootKeyAgreement, Residue, Result, Root, Sw, Zeroizing, MODP_1024,
};
use crate::crypto::sha256;
use crate::storage::access::credentials as credential_records;
use crate::storage::{fields, OptionalRecord, Store};
#[cfg(any(test, feature = "cli-support"))]
use crate::{
    aka::csim::installed_csim,
    input::{parse_hex_octets, parse_iccid},
    runtime::Host,
    Error,
};
use crypto_bigint::{NonZero, U1024, U2048, U384};
use sha1::{Digest, Sha1};
#[cfg(any(test, feature = "cli-support"))]
use std::{fs::File, io::Read, path::Path};

#[cfg(any(test, feature = "cli-support"))]
pub fn provision_password(
    db: &Path,
    digits: &str,
    aid: &str,
    input: &Path,
) -> std::result::Result<(), Error> {
    let iccid = parse_iccid(digits)?;
    let aid = parse_hex_octets(aid)?;
    let host = Host::open(db, None)?;
    installed_csim(&host, &iccid, &aid)?;
    let mut password = Zeroizing::new(Vec::with_capacity(17));
    File::open(input)?.take(17).read_to_end(&mut password)?;
    if password.len() != 16 {
        return Err("expected a 16-byte OTASP MS_PW".into());
    }
    let tx = host.db.transaction()?;
    tx.query_row(
        credential_records::INSERT_CSIM_OTASP_PASSWORD,
        fields![iccid, aid, password.as_slice()],
        |_| Ok(()),
    )?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn start_enhanced(
    db: &Store,
    iccid: &[u8; 10],
    aid: &[u8],
    root: Root,
) -> Result<Box<dyn CsimRootKeyAgreement>> {
    let password = db
        .query_row(
            credential_records::CSIM_OTASP_PASSWORD_PASSWORD,
            fields![iccid, aid],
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
            Self::Access => {
                copy_tail(Zeroizing::new(<[u8; 20]>::from(Sha1::digest(input))).as_slice())
            }
            Self::Ehrpd => copy_tail(Zeroizing::new(sha256(input)).as_slice()),
        }
    }
}

/// The two password masks have different role prefixes (MS=1, BS=2).
fn password_mask(role: u32, password: &[u8; 16], root: Root) -> Result<Zeroizing<Residue>> {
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
    let mut wide = Zeroizing::new([0; 256]);
    wide[112..].copy_from_slice(mask.as_slice());
    let value = Zeroizing::new(U2048::from_be_slice(wide.as_slice()));
    let reduced = Zeroizing::new(value.rem(&NonZero::new(MODP_1024).unwrap()));
    Ok(Zeroizing::new(Residue::new(&reduced, &group(MODP_1024)?)))
}

struct Enhanced {
    root: Root,
    exponent: Zeroizing<U384>,
    password: Zeroizing<[u8; 16]>,
    mobile_public: Zeroizing<U1024>,
    inverse_bs_mask: Zeroizing<Residue>,
    ms_result: [u8; 128],
}

impl Enhanced {
    fn new(password: Zeroizing<[u8; 16]>, root: Root) -> Result<Self> {
        let params = group(MODP_1024)?;
        let exponent = exponent::<48>()?;
        let mobile = Zeroizing::new(Residue::new(&U1024::from_u8(13), &params).pow(&exponent));
        let mobile_public = Zeroizing::new(mobile.retrieve());
        let mobile_mask = password_mask(1, &password, root)?;
        let masked = mobile.mul(&mobile_mask).retrieve();
        if masked == U1024::ZERO {
            return Err(Sw::CONDITIONS);
        }
        let inverse_bs_mask = Zeroizing::new(
            Option::from(password_mask(2, &password, root)?.invert()).ok_or(Sw::CONDITIONS)?,
        );
        Ok(Self {
            root,
            exponent,
            password,
            mobile_public,
            inverse_bs_mask,
            ms_result: masked.to_be_bytes().into(),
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
        let masked = integer(bs_result)?;
        if masked == U1024::ZERO || masked >= MODP_1024 {
            return Err(Sw::DATA);
        }
        let base = Zeroizing::new(
            Residue::new(&masked, self.inverse_bs_mask.params()).mul(&self.inverse_bs_mask),
        );
        let base_public = Zeroizing::new(base.retrieve());
        if *base_public < U1024::from_u8(2) || *base_public >= MODP_1024.wrapping_sub(&U1024::ONE) {
            return Err(Sw::DATA);
        }
        let shared = Zeroizing::new(base.pow(&self.exponent).retrieve());
        // §§5.5.3 and 5.9.3 hash the 3200-bit MS_PARAM twice, with one header.
        const PARAM_LEN: usize = 16 + 3 * 128;
        let mut input = Zeroizing::new(Vec::with_capacity(8 + 2 * PARAM_LEN));
        input.extend_from_slice(&3u32.to_be_bytes());
        input.extend_from_slice(&((PARAM_LEN * 8) as u32).to_be_bytes());
        input.extend_from_slice(self.password.as_slice());
        for field in [&self.mobile_public, &base_public, &shared] {
            input.extend_from_slice(Zeroizing::new(field.to_be_bytes()).as_slice());
        }
        input.extend_from_within(8..);
        let mut key = Zeroizing::new([0; 16]);
        self.root.hash_tail(&input, key.as_mut_slice());
        Ok(key)
    }
}
