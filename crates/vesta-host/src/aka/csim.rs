//! CSIM application lookup and packet data authentication (C.S0065 §9.4.4, C.S0023 §4.8.1).
use crate::der::Result;
use crate::identity::crypto;
use openssl::hash::{Hasher, MessageDigest};
use vesta_card::{CardProfile, CsimPacketKey, Sw};
use vesta_profile::InstalledProfile;
use zeroize::Zeroizing;

pub(super) fn installed_csim<'a>(
    host: &'a crate::runtime::Host,
    iccid: &[u8; 10],
    aid: &[u8],
) -> std::result::Result<&'a CardProfile, crate::Error> {
    let profile = host
        .card
        .profiles()
        .iter()
        .find(|p| p.wire_iccid() == *iccid)
        .ok_or("unknown ICCID")?;
    profile
        .image
        .adf(aid)
        .filter(|d| {
            d.is_provisioned() && d.application.starts_with(&[0xa0, 0, 0, 3, 0x43, 0x10, 2])
        })
        .ok_or("expected an installed CSIM AID")?;
    Ok(profile)
}

fn secret(
    image: &InstalledProfile,
    aid: &[u8],
    key: CsimPacketKey,
    stored: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>> {
    let data = match stored {
        Some(data) => data,
        None => key
            .parameters()
            .personalized(image, aid)?
            .ok_or(Sw::CONDITIONS)?,
    };
    key.select(data)
}

fn digest(parts: &[&[u8]]) -> Result<Vec<u8>> {
    let mut hash = crypto(Hasher::new(MessageDigest::md5()))?;
    for part in parts {
        crypto(hash.update(part))?;
    }
    Ok(crypto(hash.finish())?.to_vec())
}

pub(crate) fn chap(
    db: &rusqlite::Connection,
    profile: &CardProfile,
    aid: &[u8],
    option: u8,
    data: &[u8],
) -> Result<Vec<u8>> {
    let (&id, data) = data.split_first().ok_or(Sw::LENGTH)?;
    let (index, challenge) = match option {
        0 => {
            let (&index, challenge) = data.split_first().ok_or(Sw::LENGTH)?;
            (Some(index), challenge)
        }
        4 => (None, data),
        _ => return Err(Sw::PARAM),
    };
    if challenge.is_empty() {
        return Err(Sw::LENGTH);
    }
    let key = index.map_or(CsimPacketKey::Hrpd, CsimPacketKey::Simple);
    let stored = crate::backend::sql(crate::csim_packet::read(
        db,
        &profile.wire_iccid(),
        aid,
        key.parameters(),
    ))?;
    let secret = secret(
        &profile.image,
        aid,
        key,
        stored.as_ref().map(|s| s.as_slice()),
    )?;
    digest(&[&[id], &secret, challenge])
}

/// C.S0023 §4.8.1.2–4.8.1.4. Stream each block so memory use is independent
/// of UDP registration length. Release all context on channel close or reset.
#[derive(Default)]
pub(crate) struct MobileIp {
    stage: Stage,
    parameters: Option<Zeroizing<Vec<u8>>>,
}

impl MobileIp {
    pub(crate) fn new(parameters: Option<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            parameters,
            stage: Stage::Idle,
        }
    }
}

#[derive(Default)]
enum Stage {
    #[default]
    Idle,
    Registration(Hasher, Zeroizing<Vec<u8>>),
    Registered,
    Request(Hasher),
    RequestHash([u8; 16]),
}

impl vesta_card::MobileIpSession for MobileIp {
    fn command(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        option: u8,
        block: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let previous = std::mem::take(&mut self.stage);
        let stored = self.parameters.as_ref().map(|s| s.as_slice());
        match option {
            1 => {
                let (mut hash, key, registration) = match block {
                    0 | 2 => {
                        let (&index, body) = data.split_first().ok_or(Sw::LENGTH)?;
                        let key =
                            secret(&profile.image, aid, CsimPacketKey::MobileHa(index), stored)?;
                        let mut hash = crypto(Hasher::new(MessageDigest::md5()))?;
                        crypto(hash.update(&key))?;
                        (hash, key, body)
                    }
                    1 | 3 => match previous {
                        Stage::Registration(hash, key) => (hash, key, data),
                        _ => return Err(Sw(0x9834)),
                    },
                    _ => return Err(Sw::PARAM),
                };
                if registration.len() > 254 {
                    return Err(Sw::LENGTH);
                }
                crypto(hash.update(registration))?;
                if block < 2 {
                    self.stage = Stage::Registration(hash, key);
                    Ok(vec![])
                } else {
                    crypto(hash.update(&key))?;
                    let result = crypto(hash.finish())?.to_vec();
                    self.stage = Stage::Registered;
                    Ok(result)
                }
            }
            2 => {
                let mut hash = match (block, previous) {
                    (0 | 2, Stage::Registered) => crypto(Hasher::new(MessageDigest::md5()))?,
                    (1 | 3, Stage::Request(hash)) => hash,
                    _ => return Err(Sw(0x9834)),
                };
                if block >= 2 && data.len() < 8 {
                    return Err(Sw::LENGTH);
                }
                crypto(hash.update(data))?;
                self.stage = if block < 2 {
                    Stage::Request(hash)
                } else {
                    Stage::RequestHash(
                        crypto(hash.finish())?
                            .as_ref()
                            .try_into()
                            .map_err(|_| Sw::DATA)?,
                    )
                };
                Ok(vec![])
            }
            3 => {
                let Stage::RequestHash(hash) = previous else {
                    return Err(Sw(0x9834));
                };
                let (&index, challenge) = data.split_first().ok_or(Sw::LENGTH)?;
                let first = challenge.first_chunk::<1>().ok_or(Sw::LENGTH)?;
                if challenge.len() > 238 {
                    return Err(Sw::LENGTH);
                }
                let key = secret(&profile.image, aid, CsimPacketKey::MobileAaa(index), stored)?;
                digest(&[
                    first,
                    &key,
                    &hash,
                    &challenge[challenge.len().saturating_sub(237)..],
                ])
            }
            _ => Err(Sw::PARAM),
        }
    }
}
