//! C.S0023-D §§4.5.1–2, with the CSIM instruction coding in C.S0065-C §8.
use super::{derivation::f0, Command, Result, Sw};
use crate::{
    naa::{ProgrammingSession, StagedKey},
    CsimBackend, CsimKeyAgreement, CsimRootKeyAgreement,
};
use alloc::{boxed::Box, vec, vec::Vec};
use zeroize::Zeroizing;

pub(in crate::naa) enum Agreement {
    AKey(Box<dyn CsimKeyAgreement>),
    Combined(Box<dyn CsimRootKeyAgreement>),
    RootKey {
        revision: u8,
        exchange: Box<dyn CsimRootKeyAgreement>,
    },
}

#[derive(Default)]
struct Credentials {
    a_key: Option<Zeroizing<[u8; 8]>>,
    root_key: Option<Zeroizing<[u8; 16]>>,
}

impl Agreement {
    fn revision(&self) -> u8 {
        match self {
            Self::AKey(_) => 2,
            Self::Combined(_) => 3,
            Self::RootKey { revision, .. } => *revision,
        }
    }

    fn public_value(&self) -> &[u8] {
        match self {
            Self::AKey(exchange) => exchange.ms_result(),
            Self::Combined(exchange) | Self::RootKey { exchange, .. } => exchange.ms_result(),
        }
    }

    fn derive(&self, peer: &[u8], test_profile: bool) -> Result<Credentials> {
        let mut keys = Credentials::default();
        match self {
            Self::AKey(exchange) => keys.a_key = Some(exchange.derive_a_key(peer)?),
            Self::RootKey { exchange, .. } => keys.root_key = Some(exchange.derive_root_key(peer)?),
            Self::Combined(exchange) => {
                // C.S0016-D §5.3.3 assigns the first 64 bits to A-key and the next 128 to RK.
                let seed = exchange.derive_root_key(peer)?;
                keys.a_key = Some(f0(&seed, b"AHAG", 0));
                let mut root = Zeroizing::new([0; 16]);
                root[..8].copy_from_slice(f0(&seed, b"AHAG", 1).as_slice());
                root[8..].copy_from_slice(f0(&seed, b"AHAG", 2).as_slice());
                keys.root_key = Some(root);
            }
        }
        if test_profile
            && (keys
                .a_key
                .as_ref()
                .is_some_and(|k| !vesta_profile::is_test_network_key(k.as_slice()))
                || keys
                    .root_key
                    .as_ref()
                    .is_some_and(|k| !vesta_profile::is_test_network_key(k.as_slice())))
        {
            return Err(Sw::DATA);
        }
        Ok(keys)
    }
}

pub(super) enum Request<'a> {
    Start {
        revision: u8,
        prime: &'a [u8],
        generator: &'a [u8],
    },
    Finish(&'a [u8]),
}

impl<'a> Request<'a> {
    pub(super) fn parse(c: &Command<'a>) -> Result<Self> {
        if c.p2 == 1 {
            let (&length, value) = c.data.split_first().ok_or(Sw::LENGTH)?;
            if usize::from(length) != value.len() {
                return Err(Sw::LENGTH);
            }
            return Ok(Self::Finish(value));
        }
        if c.le.is_some_and(|le| le != 1) {
            return Err(Sw::correct_length(1));
        }
        let (_, fields) = c.data.split_first_chunk::<20>().ok_or(Sw::LENGTH)?;
        let (&[revision, p_len, g_len], values) = fields.split_first_chunk().ok_or(Sw::LENGTH)?;
        let (prime, generator) = values
            .split_at_checked(usize::from(p_len))
            .ok_or(Sw::LENGTH)?;
        if generator.len() != usize::from(g_len) {
            return Err(Sw::LENGTH);
        }
        if (revision == 2 && (p_len, g_len) != (64, 20))
            || (revision > 2 && (p_len, g_len) != (0, 0))
        {
            return Err(Sw::DATA);
        }
        Ok(Self::Start {
            revision,
            prime,
            generator,
        })
    }

    pub(super) fn execute(
        self,
        session: &mut ProgrammingSession,
        features: &[[u8; 2]],
        locked: bool,
        profile: &crate::CardProfile,
        le: Option<usize>,
        rsp: &mut impl CsimBackend,
    ) -> Result<Vec<u8>> {
        match self {
            Self::Start {
                revision,
                prime,
                generator,
            } => {
                // Only the most recent MS KEY REQUEST can be completed.
                session.agreement = None;
                if locked {
                    return Ok(vec![10]);
                }
                if !features.contains(&[1, revision]) {
                    return Ok(vec![3]);
                }
                let agreement = match revision {
                    2 => rsp
                        .csim_key_agreement(
                            prime.try_into().map_err(|_| Sw::DATA)?,
                            generator.try_into().map_err(|_| Sw::DATA)?,
                        )
                        .map(Agreement::AKey),
                    3 => rsp
                        .csim_root_key_agreement(profile, &session.aid)
                        .map(Agreement::Combined),
                    4 => rsp
                        .csim_root_key_agreement(profile, &session.aid)
                        .map(|exchange| Agreement::RootKey { revision, exchange }),
                    5 => rsp
                        .csim_enhanced_root_key_agreement(profile, &session.aid)
                        .map(|exchange| Agreement::RootKey { revision, exchange }),
                    7 | 8 => rsp
                        .csim_ehrpd_agreement(&profile.wire_iccid(), &session.aid, revision == 8)
                        .map(|exchange| Agreement::RootKey { revision, exchange }),
                    _ => return Ok(vec![3]),
                };
                match agreement {
                    Ok(value) => session.agreement = Some(value),
                    Err(Sw(0x6a81)) => return Ok(vec![3]),
                    Err(_) => return Ok(vec![1]),
                }
                Ok(vec![0])
            }
            Self::Finish(peer) => {
                let reject = |session: &mut ProgrammingSession, code| {
                    if le.is_some_and(|length| length < 2) {
                        return Err(Sw::correct_length(2));
                    }
                    session.agreement = None;
                    Ok(vec![code, 0])
                };
                if locked {
                    return reject(session, 10);
                }
                let Some(agreement) = session
                    .agreement
                    .as_ref()
                    .filter(|exchange| features.contains(&[1, exchange.revision()]))
                else {
                    return reject(session, 6);
                };
                let Ok(keys) = agreement.derive(peer, profile.class == 0) else {
                    return reject(session, 1);
                };
                let public = agreement.public_value();
                let length = 2 + public.len();
                if le.is_some_and(|le| le < length) {
                    return Err(Sw::correct_length(length));
                }
                let mut reply = Vec::with_capacity(length);
                reply.extend_from_slice(&[0, public.len() as u8]);
                reply.extend_from_slice(public);
                let revision = agreement.revision();
                session.agreement = None;
                if let Some(value) = keys.a_key {
                    session.staged_a_key = Some(StagedKey { revision, value });
                    session.pending_ssd = None;
                    session.staged_ssd = None;
                }
                if let Some(value) = keys.root_key {
                    let slot = if matches!(revision, 7 | 8) {
                        &mut session.staged_ehrpd_key
                    } else {
                        &mut session.staged_root_key
                    };
                    *slot = Some(StagedKey { revision, value });
                }
                Ok(reply)
            }
        }
    }
}
