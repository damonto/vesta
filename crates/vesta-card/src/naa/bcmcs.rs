//! BCMCS key management (C.S0065-C §9.4.5 and C.S0023-D §§4.9, 6).
use super::{files, programming, require_csim_service, verified_adf, ApduTransport, Card, Command};
use crate::{wire, CsimBackend, CsimService, Result, Sw};
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use alloc::vec::Vec;
use vesta_profile::InstalledProfile;
use zeroize::Zeroizing;

const CURRENT: u16 = 0x6f63;
const UPDATED: u16 = 0x6f64;
const ABSENT: Sw = Sw(0x6a88);

fn field<'a>(input: &mut &'a [u8], expected: u16) -> Result<&'a [u8]> {
    let (tag, value) = wire::take(input)?;
    if tag != expected || value.is_empty() {
        return Err(Sw::DATA);
    }
    Ok(value)
}

enum Action<'a> {
    Retrieve {
        random: &'a [u8; 4],
        srtp: bool,
    },
    Update {
        expire: &'a [u8; 4],
        random: &'a [u8; 8],
        encrypted: &'a [u8; 16],
    },
    Delete,
    Authorize(&'a [u8]),
}

struct Request<'a> {
    flow: &'a [u8],
    id: u8,
    action: Action<'a>,
}

impl<'a> Request<'a> {
    fn parse(p1: u8, data: &'a [u8]) -> Result<Self> {
        let [1, fields @ ..] = data else {
            return Err(Sw::DATA);
        };
        let mut input = fields;
        let flow = field(&mut input, 0x80)?;
        let &[id] = field(&mut input, 0x81)? else {
            return Err(Sw::DATA);
        };
        if !(2..=4).contains(&flow.len()) {
            return Err(Sw::DATA);
        }
        let action = match p1 {
            0 | 3 => {
                let random = field(&mut input, 0x82)?.try_into().map_err(|_| Sw::DATA)?;
                // X.S0022-A §11.3.2 fixes the SRTP key derivation rate at zero.
                if p1 == 3 && field(&mut input, 0x84)?.len() != 6 {
                    return Err(Sw::DATA);
                }
                Action::Retrieve {
                    random,
                    srtp: p1 == 3,
                }
            }
            1 => {
                let expire = field(&mut input, 0x83)?.try_into().map_err(|_| Sw::DATA)?;
                let random = field(&mut input, 0x82)?.try_into().map_err(|_| Sw::DATA)?;
                let encrypted = core::mem::take(&mut input)
                    .try_into()
                    .map_err(|_| Sw::DATA)?;
                Action::Update {
                    expire,
                    random,
                    encrypted,
                }
            }
            2 => Action::Delete,
            4 => {
                let time = field(&mut input, 0x86)?;
                if time.len() > 32 {
                    return Err(Sw::DATA);
                }
                Action::Authorize(time)
            }
            _ => return Err(Sw::PARAM),
        };
        if !input.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(Self { flow, id, action })
    }

    fn prefix(&self) -> Vec<u8> {
        let mut prefix = Vec::with_capacity(3 + self.flow.len());
        prefix.push(self.flow.len() as u8);
        prefix.extend_from_slice(self.flow);
        prefix.extend([1, self.id]);
        prefix
    }
}

struct Records<'a> {
    data: &'a [u8],
    width: usize,
}

impl<'a> Records<'a> {
    fn open(image: &'a InstalledProfile, path: &[u8], fid: u16) -> Result<Self> {
        let file = image.entry(path, fid).ok_or(Sw::CONDITIONS)?;
        let [desc, _, hi, lo] = file.descriptor.as_slice() else {
            return Err(Sw::CONDITIONS);
        };
        let width = usize::from(u16::from_be_bytes([*hi, *lo]));
        let data = image.content(path, fid).ok_or(Sw::CONDITIONS)?;
        if !matches!(file.life_cycle, 5 | 7)
            || image.file_tree().file_in_terminated_subtree(path, file)
            || desc & 7 != if fid == CURRENT { 2 } else { 6 }
            || width == 0
            || data.is_empty()
            || !data.len().is_multiple_of(width)
        {
            return Err(Sw::CONDITIONS);
        }
        Ok(Self { data, width })
    }

    fn find(&self, prefix: &[u8]) -> Option<usize> {
        self.data
            .chunks_exact(self.width)
            .position(|r| r.starts_with(prefix))
    }

    fn record(&self, index: usize) -> &[u8] {
        &self.data[index * self.width..(index + 1) * self.width]
    }
}

// The host binds the secret to the public identity in the record. Exclude FF
// filler so different record widths in the two EFs preserve the association.
fn metadata(record: &[u8]) -> Option<&[u8]> {
    let flow = usize::from(*record.first()?);
    let len = flow + 8;
    ((2..=4).contains(&flow)
        && record.get(flow + 1) == Some(&1)
        && record.get(flow + 3) == Some(&4)
        && record.get(len..)?.iter().all(|&b| b == 0xff))
    .then(|| &record[..len])
}

fn short_key(bak: &[u8; 16], random: &[u8; 4], srtp: bool) -> Zeroizing<[u8; 16]> {
    if srtp {
        // RFC 3711 §4.3.3, label 0 and r=0. Zero-extend the salt to
        // 112 bits, then shift it left by 16 bits before the first AES block.
        let mut block = Zeroizing::new([0; 16]);
        block[10..14].copy_from_slice(random);
        aes::Aes128::new(bak.into()).encrypt_block((&mut *block).into());
        block
    } else {
        let mut rand = [0; 16];
        rand.as_chunks_mut::<4>().0.fill(*random);
        programming::derivation::f3(bak, b"BCGK", &rand)
    }
}

// C.S0005-E §2.6.13.9 selects the four-octet EHMAC-SHA output.
// The timestamp fits in a single block, as defined in S.S0078-B §2.1.2.1.
fn authorization_signature(bak: &[u8; 16], time: &[u8], bits: usize) -> [u8; 4] {
    let mut pad = Zeroizing::new([0x5c; 64]);
    for (byte, key) in pad.iter_mut().zip(bak) {
        *byte ^= key;
    }
    let mut state = Zeroizing::new([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]);
    sha1::block_api::compress(&mut state, core::slice::from_ref(&*pad));
    let mut block = [0; 64];
    block[..time.len()].copy_from_slice(time);
    let end = 0x80 >> (bits % 8);
    block[bits / 8] = (block[bits / 8] & !(end | (end - 1))) | end;
    sha1::block_api::compress(&mut state, core::slice::from_ref(&block));
    state[0].to_be_bytes()
}

impl Card {
    pub(crate) fn csim_bcmcs(
        &mut self,
        channel: usize,
        c: &Command,
        rsp: &mut impl CsimBackend,
    ) -> Result<Vec<u8>> {
        if c.p2 != 0 || c.p1 > 5 {
            return Err(Sw::PARAM);
        }
        if c.p1 == 5 {
            return Err(Sw(0x6a81));
        }
        let returns = matches!(c.p1, 0 | 3 | 4);
        if c.data.len() > 255
            || c.data.is_empty()
            || self.transport != ApduTransport::T0 && c.le.is_some() != returns
        {
            return Err(Sw::LENGTH);
        }
        let length = if c.p1 == 4 { 6 } else { 18 };
        if returns && c.le.is_some_and(|le| le < length) {
            return Err(Sw::correct_length(length));
        }
        let req = Request::parse(c.p1, c.data)?;
        let ch = self.port.channels[channel].as_ref().ok_or(Sw::CONDITIONS)?;
        let profile = self
            .profiles
            .iter_mut()
            .find(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::CONDITIONS)?;
        let adf = verified_adf(profile, ch, &self.pin_sets)?;
        let aid = &ch.aid;
        require_csim_service(profile, aid, 18)?;
        let path = adf.path.clone();
        let iccid = profile.wire_iccid();
        let image = &mut profile.image;
        let prefix = req.prefix();
        let current = Records::open(image, &path, CURRENT)?;
        let updated = Records::open(image, &path, UPDATED)?;
        for fid in [CURRENT, UPDATED] {
            files::check_sharing(
                self.port.channels.file_contexts(),
                channel,
                image,
                &path,
                Some(fid),
            )?;
        }

        if let Action::Update {
            expire,
            random,
            encrypted,
        } = req.action
        {
            let mut record = prefix;
            record.push(4);
            record.extend_from_slice(expire);
            if record.len() > updated.width {
                return Err(Sw(0x6a84));
            }
            let root = rsp
                .csim_service_key(&iccid, aid, CsimService::Bcmcs)?
                .ok_or(Sw::CONDITIONS)?;
            let mut salt = [0; 16];
            salt[..8].copy_from_slice(random);
            salt[8..].copy_from_slice(random);
            let tk = programming::derivation::f3(&root, b"BCGK", &salt);
            let mut bak = Zeroizing::new(*encrypted);
            programming::privacy_mask(&tk, random, &mut *bak);
            let width = updated.width;
            // Refresh an existing pair in place. New entries become the first
            // cyclic record and displace the oldest record when the EF is full.
            let existing = updated.find(&record[..req.flow.len() + 3]);
            let target = existing.unwrap_or(updated.data.len() / width - 1);
            if let Some(old) = metadata(updated.record(target)) {
                rsp.set_csim_bak(&iccid, aid, UPDATED, old, None)?;
            }
            rsp.set_csim_bak(&iccid, aid, UPDATED, &record, Some(&bak))?;
            let data = image.contents_mut(&path, UPDATED).ok_or(Sw::CONDITIONS)?;
            if existing.is_none() {
                data.rotate_right(width);
            }
            let start = existing.unwrap_or(0) * width;
            let dest = &mut data[start..start + width];
            dest.fill(0xff);
            dest[..record.len()].copy_from_slice(&record);
            return Ok(Vec::new());
        }
        let selected = current
            .find(&prefix)
            .map(|i| (CURRENT, i, &current))
            .or_else(|| updated.find(&prefix).map(|i| (UPDATED, i, &updated)));
        let Some((fid, index, table)) = selected else {
            let flow = &prefix[..1 + req.flow.len()];
            return Err(if matches!(req.action, Action::Delete) {
                if current.find(flow).is_some() || updated.find(flow).is_some() {
                    Sw(0x9402)
                } else {
                    Sw(0x9404)
                }
            } else {
                ABSENT
            });
        };
        let meta = metadata(table.record(index)).ok_or(ABSENT)?.to_vec();
        let width = table.width;
        if matches!(req.action, Action::Delete) {
            rsp.set_csim_bak(&iccid, aid, fid, &meta, None)?;
            image.contents_mut(&path, fid).ok_or(Sw::CONDITIONS)?
                [index * width..(index + 1) * width]
                .fill(0xff);
            return Ok(Vec::new());
        }
        let bak = rsp.csim_bak(&iccid, aid, fid, &meta)?.ok_or(ABSENT)?;
        if let Action::Authorize(time) = req.action {
            return Ok(wire::tlv(
                0x87,
                &authorization_signature(&bak, time, time.len() * 8),
            ));
        }
        let Action::Retrieve { random, srtp } = req.action else {
            return Err(Sw::PARAM);
        };
        if fid == UPDATED {
            let flow = &prefix[..1 + req.flow.len()];
            let slot = current
                .find(flow)
                .or_else(|| {
                    current
                        .data
                        .chunks_exact(current.width)
                        .position(|r| r.iter().all(|&b| b == 0xff))
                })
                .ok_or(Sw(0x6a84))?;
            let current_width = current.width;
            if meta.len() > current_width {
                return Err(Sw(0x6a84));
            }
            if let Some(old) = metadata(current.record(slot)) {
                rsp.set_csim_bak(&iccid, aid, CURRENT, old, None)?;
            }
            rsp.set_csim_bak(&iccid, aid, CURRENT, &meta, Some(&bak))?;
            let data = &mut image.contents_mut(&path, CURRENT).ok_or(Sw::CONDITIONS)?
                [slot * current_width..(slot + 1) * current_width];
            data.fill(0xff);
            data[..meta.len()].copy_from_slice(&meta);
        }
        Ok(wire::tlv(0x85, short_key(&bak, random, srtp).as_slice()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_ehmac_matches_published_test() {
        let key = 0xc1436525fa607f1792fca89fb2a7bc4au128.to_be_bytes();
        assert_eq!(
            authorization_signature(&key, b"ab", 12),
            [0xf3, 0x61, 0x35, 0x21]
        );
    }
}
