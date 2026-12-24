//! OTASP secure mode (C.S0016-D §3.3.8 and C.S0023-D §§4.5.14–15).
use super::derivation::f3;
use crate::naa::ProgrammingSession;
use crate::{ApduTransport, CardProfile, Channel, Command, CsimBackend, Result, Sw};
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use alloc::{collections::BTreeMap, vec, vec::Vec};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const AUTH_FAILED: Sw = Sw(0x9804);
const FRESH_COUNT: u16 = 1 << 15;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::naa) enum KeySource {
    Ssd,
    Root,
}

impl KeySource {
    pub(super) fn supported(self, features: &[[u8; 2]]) -> Result<()> {
        let supported =
            features.contains(&[7, 2]) || matches!(self, Self::Ssd) && features.contains(&[7, 1]);
        supported.then_some(()).ok_or(Sw(0x6a81))
    }

    fn permanent(
        self,
        profile: &CardProfile,
        aid: &[u8],
        rsp: &mut impl CsimBackend,
    ) -> Result<Zeroizing<[u8; 16]>> {
        if matches!(self, Self::Root) {
            return rsp.csim_root_key(profile, aid);
        }
        if let Some(ssd) = rsp.csim_ssd(&profile.wire_iccid(), aid)? {
            return Ok(ssd);
        }
        let record = profile
            .image
            .cdma_parameter_record(aid)
            .ok_or(Sw::CONDITIONS)?;
        let parameters =
            vesta_profile::CdmaParameters::parse(&record.encoded_fields).map_err(|_| Sw::DATA)?;
        let value = parameters.ssd.ok_or(Sw::CONDITIONS)?;
        Ok(Zeroizing::new(value.try_into().map_err(|_| Sw::DATA)?))
    }
}

pub(super) enum Control {
    Start(KeySource, [u8; 8]),
    Stop,
    GetFresh,
    PutFresh(u16),
}

impl Control {
    pub(super) fn parse(c: &Command, transport: ApduTransport) -> Result<Self> {
        let expected = match (c.ins, c.p1, c.p2) {
            (0x4a, 0, 0..=1) | (0x4a, 1, 0) => Some(1),
            (0x4c, 0, 0) => None,
            (0x4c, 1, 0) => Some(2),
            _ => return Err(Sw::PARAM),
        };
        if c.extended {
            return Err(Sw::LENGTH);
        }
        let request = match (c.ins, c.p1, c.data) {
            (0x4a, 0, data) => Self::Start(
                if c.p2 == 0 {
                    KeySource::Ssd
                } else {
                    KeySource::Root
                },
                data.try_into().map_err(|_| Sw::LENGTH)?,
            ),
            (0x4a, 1, []) => Self::Stop,
            (0x4c, 0, &[a, b]) if a < 0x80 => Self::PutFresh(u16::from_be_bytes([a, b])),
            (0x4c, 0, [_, _]) => return Err(Sw::DATA),
            (0x4c, 1, []) => Self::GetFresh,
            _ => return Err(Sw::LENGTH),
        };
        match (expected, c.le) {
            (Some(n), Some(le)) if n != le => Err(Sw::correct_length(n)),
            (Some(_), None) if transport != ApduTransport::T0 || c.data.is_empty() => {
                Err(Sw::LENGTH)
            }
            (None, Some(_)) => Err(Sw::LENGTH),
            _ => Ok(request),
        }
    }

    pub(super) fn execute(
        self,
        session: &mut ProgrammingSession,
        channel: usize,
        features: &[[u8; 2]],
        locked: bool,
        profile: &CardProfile,
        rsp: &mut impl crate::CardBackend,
    ) -> Result<Vec<u8>> {
        // Either known revision implements STOP and FRESH.
        KeySource::Ssd.supported(features)?;
        match self {
            Self::Start(source, random) => {
                source.supported(features)?;
                if locked {
                    return Ok(vec![10]);
                }
                let permanent = match source.permanent(profile, &session.aid, rsp) {
                    Ok(value) => value,
                    Err(Sw::CONDITIONS) => return Ok(vec![1]),
                    Err(error) => return Err(error),
                };
                let mut salt = [0; 16];
                salt[..8].copy_from_slice(&random);
                salt[8..].copy_from_slice(&random);
                let key = f3(&permanent, b"AHAG", &salt);
                if let Some(mode) = &mut session.secure_mode {
                    if bool::from(mode.key.ct_eq(key.as_slice())) {
                        // A retried START using the same SMCK must not rewind FRESH.
                        mode.messages.clear();
                        mode.source = source;
                        return Ok(vec![0]);
                    }
                }
                let mut origin = [0; 2];
                rsp.random_bytes(&mut origin)?;
                session.secure_mode = Some(SecureMode {
                    source,
                    key,
                    origin: u16::from_be_bytes(origin) & (FRESH_COUNT - 1),
                    issued: 0,
                    messages: BTreeMap::new(),
                });
                Ok(vec![0])
            }
            Self::Stop => {
                if locked {
                    return Ok(vec![10]);
                }
                session.secure_mode = None;
                Ok(vec![0])
            }
            Self::GetFresh | Self::PutFresh(_) => {
                let mode = session.secure_mode.as_mut().ok_or(AUTH_FAILED)?;
                mode.check_feature(features)?;
                if locked {
                    return Err(Sw(0x6982));
                }
                if let Self::PutFresh(value) = self {
                    mode.messages.insert(channel, Message::Download(value));
                    Ok(Vec::new())
                } else {
                    Ok(mode.issue(channel)?.to_be_bytes().to_vec())
                }
            }
        }
    }
}

enum Message {
    Configuration { fresh: u16, sent: [u8; 32] },
    Download(u16),
}

pub(in crate::naa) struct SecureMode {
    source: KeySource,
    key: Zeroizing<[u8; 16]>,
    origin: u16,
    issued: u16,
    messages: BTreeMap<usize, Message>,
}

impl SecureMode {
    pub(super) fn source(&self) -> KeySource {
        self.source
    }

    pub(super) fn check_feature(&self, features: &[[u8; 2]]) -> Result<()> {
        self.source.supported(features)
    }

    fn issue(&mut self, channel: usize) -> Result<u16> {
        if self.issued == FRESH_COUNT {
            self.messages.remove(&channel);
            return Err(AUTH_FAILED);
        }
        let fresh = (self.origin + self.issued) & (FRESH_COUNT - 1);
        self.issued += 1;
        self.messages.insert(
            channel,
            Message::Configuration {
                fresh,
                sent: [0; 32],
            },
        );
        Ok(fresh)
    }

    pub(in crate::naa) fn retain_selected(&mut self, channels: &[Option<Channel>], aid: &[u8]) {
        self.messages.retain(|&i, _| {
            channels
                .get(i)
                .and_then(Option::as_ref)
                .is_some_and(|ch| ch.aid == aid)
        });
    }

    pub(super) fn configuration(
        &mut self,
        channel: usize,
        block: u8,
        render: impl FnOnce() -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let Some(Message::Configuration { fresh, sent }) = self.messages.get_mut(&channel) else {
            return Err(Sw(0x6982));
        };
        let bit = 1 << (block % 8);
        let used = &mut sent[usize::from(block / 8)];
        if *used & bit != 0 {
            return Err(Sw(0x6982));
        }
        let mut reply = render()?;
        // All CSIM configuration responses put the block ID, result and length
        // before PARAM_DATA, including the variants that put the length second.
        let data = reply.get_mut(3..).ok_or(Sw::DATA)?;
        if !data.is_empty() {
            mask(&self.key, &synchronizer(*fresh, false, block), data);
            *used |= bit;
        }
        Ok(reply)
    }

    pub(super) fn download(
        &self,
        channel: usize,
        block: u8,
        data: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let Some(Message::Download(fresh)) = self.messages.get(&channel) else {
            return Err(Sw(0x6982));
        };
        let mut plain = Zeroizing::new(data.to_vec());
        mask(&self.key, &synchronizer(*fresh, true, block), &mut plain);
        Ok(plain)
    }
}

fn synchronizer(fresh: u16, download: bool, block: u8) -> [u8; 3] {
    let [high, low] = ((fresh << 1) | u16::from(download)).to_be_bytes();
    [high, low, block]
}

// S.S0078-B §2.3.3.3. OTASP PARAM_DATA starts on an octet boundary.
pub(in crate::naa) fn mask(key: &[u8; 16], fresh: &[u8], data: &mut [u8]) {
    let cipher = aes::Aes128::new(key.into());
    for (index, chunk) in data.chunks_mut(16).enumerate() {
        let mut stream = Zeroizing::new([0; 16]);
        for word in stream.as_chunks_mut::<4>().0 {
            word.copy_from_slice(&(index as u32).to_be_bytes());
        }
        stream[..fresh.len()].copy_from_slice(fresh);
        cipher.encrypt_block((&mut *stream).into());
        for (byte, mask) in chunk.iter_mut().zip(stream.iter()) {
            *byte ^= mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_multiblock_privacy_vector() {
        let mut bytes = [0; 41];
        mask(b"Test key 128bits", &1u64.to_be_bytes(), &mut bytes);
        assert_eq!(
            bytes,
            [
                0xad, 0x23, 0x08, 0xad, 0x19, 0x1d, 0x93, 0x71, 0xd9, 0x50, 0xf4, 0xd7, 0xa3, 0xa1,
                0x48, 0x0c, 0x7b, 0x9c, 0xce, 0x3d, 0x62, 0x9a, 0x33, 0x39, 0x61, 0x67, 0xe6, 0xa2,
                0xa0, 0xec, 0x3c, 0xc6, 0x7b, 0x3a, 0x2a, 0x73, 0xb5, 0xf8, 0x9b, 0x0a, 0x98,
            ]
        );
    }

    #[test]
    fn fresh_space_is_shared_by_channels_and_stops_before_reuse() {
        let mut mode = SecureMode {
            source: KeySource::Ssd,
            key: Zeroizing::new([0; 16]),
            origin: FRESH_COUNT - 1,
            issued: 0,
            messages: BTreeMap::new(),
        };
        for i in 0..FRESH_COUNT {
            assert_eq!(
                mode.issue(usize::from(i % 2)),
                Ok((mode.origin + i) % FRESH_COUNT)
            );
        }
        assert_eq!(mode.issue(1), Err(AUTH_FAILED));
        assert!(!mode.messages.contains_key(&1));
    }
}
