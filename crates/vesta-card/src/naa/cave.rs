//! CSIM CAVE authentication and shared secret updates, C.S0065-C §9.4.1.
mod algorithm;

use super::{
    programming::authentication_imsi, verified_adf, ApduTransport, Card, Command, Result, Sw,
};
use crate::CardBackend;
use alloc::{boxed::Box, vec, vec::Vec};
use subtle::ConstantTimeEq;
use vesta_profile::{CdmaParameters, InstalledProfile};
use zeroize::Zeroizing;

const SEQUENCE: Sw = Sw(0x9834);

pub(super) struct Candidate {
    ssd: Zeroizing<[u8; 16]>,
    signature: Zeroizing<[u8; 3]>,
}

impl Candidate {
    fn new(a_key: &[u8; 8], random: [u8; 7], challenge: [u8; 4], id: &Identity) -> Self {
        let [d0, d1, d2, r0, r1, r2, r3] = random;
        let ssd = algorithm::Registers::calculate(a_key, [r0, r1, r2, r3], [d0, d1, d2], id.esn)
            .shared_secret();
        let [_, a, b, c] = id.imsi_s1.to_be_bytes();
        let ssd_a = ssd
            .first_chunk()
            .expect("SSD contains eight bytes of SSD_A");
        let signature =
            algorithm::Registers::calculate(ssd_a, challenge, [a, b, c], id.esn).signature();
        Self {
            ssd,
            signature: Zeroizing::new(signature),
        }
    }

    fn confirm(self, response: [u8; 3]) -> Result<Zeroizing<[u8; 16]>> {
        if bool::from(self.signature.ct_eq(&response)) {
            Ok(self.ssd)
        } else {
            Err(Sw(0x6982))
        }
    }
}

enum Update {
    Challenge([u8; 4]),
    Immediate(Candidate),
    // The associated candidate belongs to the programming session that
    // supplied the temporary A-key. Ending that session invalidates it.
    Programming,
}

pub(super) struct AccessKeys {
    pub(super) ck_ik: Zeroizing<[u8; 32]>,
    pub(super) uak: Option<Zeroizing<[u8; 16]>>,
}

#[derive(Default)]
pub(crate) struct CsimSession {
    pub(super) access_keys: Option<AccessKeys>,
    update: Option<Update>,
    // C.S0023-D §4.2.2 permits repeated and overlapping VPM range requests.
    key_and_vpm: Option<Box<Zeroizing<[u8; 73]>>>,
}

impl CsimSession {
    pub(crate) fn is_idle(&self) -> bool {
        self.access_keys.is_none() && self.update.is_none() && self.key_and_vpm.is_none()
    }
}

struct Identity {
    esn: [u8; 4],
    imsi_s1: u32,
    imsi_s2_low: u8,
}

impl Identity {
    fn load(image: &InstalledProfile, path: &[u8], supplied_esn: [u8; 4]) -> Result<Self> {
        let tree = image.file_tree();
        let binary = |fid| {
            let file = tree.entry(path, fid).ok_or(Sw::CONDITIONS)?;
            if !matches!(file.descriptor.as_slice(), [kind, _] if kind & 0x3f == 1)
                || !matches!(file.life_cycle, 5 | 7)
                || tree.file_in_terminated_subtree(path, file)
            {
                return Err(Sw::CONDITIONS);
            }
            tree.content(path, fid).ok_or(Sw::CONDITIONS)
        };
        let &[usage] = binary(0x6f42)? else {
            return Err(Sw::DATA);
        };
        let little = if usage & 1 == 0 {
            supplied_esn
        } else {
            match binary(0x6f31)? {
                [4, a, b, c, d] | [4, a, b, c, d, _, _, _] => [*a, *b, *c, *d],
                _ => return Err(Sw::DATA),
            }
        };
        let esn = u32::from_le_bytes(little);
        let imsi_m: &[u8; 10] = binary(0x6f22)?.try_into().map_err(|_| Sw::DATA)?;
        let imsi = if imsi_m[7] & 0x80 != 0 {
            imsi_m
        } else {
            binary(0x6f23)?.try_into().map_err(|_| Sw::DATA)?
        };
        let (imsi_s1, imsi_s2_low) = authentication_imsi(imsi, esn)?;
        Ok(Self {
            esn: esn.to_be_bytes(),
            imsi_s1,
            imsi_s2_low,
        })
    }

    fn input(
        &self,
        kind: u8,
        random: [u8; 4],
        width: u8,
        digits: [u8; 3],
    ) -> Result<([u8; 4], [u8; 3])> {
        if width > 24 || !width.is_multiple_of(4) || kind > 1 || (kind == 1 && width != 0) {
            return Err(Sw::DATA);
        }
        let digits = u32::from_be_bytes([0, digits[0], digits[1], digits[2]]);
        let mask = (1u32 << width) - 1;
        if digits & !mask != 0 {
            return Err(Sw::DATA);
        }
        // C.S0004-E §2.1.1.1.2.1: retain the high IMSI_S1 bits for short dial strings.
        let [_, a, b, c] = ((self.imsi_s1 & !mask) | digits).to_be_bytes();
        let random = if kind == 0 {
            random
        } else {
            [random[1], random[2], random[3], self.imsi_s2_low]
        };
        Ok((random, [a, b, c]))
    }
}

/// C.S0016-D §3.3.7. The network and the CSIM use the confirmed SSD_A
/// and A-key, independently of an A-key exchange or SSD update in progress.
pub(super) fn spasm_signature(
    profile: &crate::CardProfile,
    aid: &[u8],
    path: &[u8],
    random: [u8; 4],
    esn: [u8; 4],
    rsp: &mut impl CardBackend,
) -> Result<Zeroizing<[u8; 3]>> {
    let identity = Identity::load(&profile.image, path, esn)?;
    let record = profile.image.cdma_parameter_record(aid).ok_or(Sw(0x6a81))?;
    let parameters = CdmaParameters::parse(&record.encoded_fields).map_err(|_| Sw::DATA)?;
    let iccid = profile.wire_iccid();
    let stored_key = rsp.csim_a_key(&iccid, aid)?;
    let a_key = stored_key
        .as_deref()
        .unwrap_or(parameters.authentication_key);
    let stored_ssd = rsp.csim_ssd(&iccid, aid)?;
    let ssd = stored_ssd
        .as_ref()
        .map(|s| s.as_slice())
        .or(parameters.ssd)
        .unwrap_or(&[0; 16]);
    let key = Zeroizing::new(core::array::from_fn(|i| a_key[i] ^ ssd[i]));
    let [_, a, b, c] = identity.imsi_s1.to_be_bytes();
    Ok(Zeroizing::new(
        algorithm::Registers::calculate(&key, random, [a, b, c], identity.esn).signature(),
    ))
}

enum Operation {
    Challenge,
    Update {
        random: [u8; 7],
        defer: bool,
        esn: [u8; 4],
    },
    Confirm([u8; 3]),
    Authenticate {
        kind: u8,
        random: [u8; 4],
        width: u8,
        digits: [u8; 3],
        control: u8,
        esn: [u8; 4],
    },
    Generate {
        start: usize,
        len: usize,
    },
}

impl Operation {
    fn parse(c: &Command, transport: ApduTransport) -> Result<Self> {
        if c.p1 != 0
            || !matches!(
                (c.ins, c.p2),
                (0x88, 0x80) | (0x82, 0 | 1) | (0x8a | 0x8e, 0)
            )
        {
            return Err(Sw::PARAM);
        }
        if c.extended
            || (c.le.is_some() && c.ins == 0x82)
            || (c.le.is_none() && c.ins != 0x82 && transport != ApduTransport::T0)
        {
            return Err(Sw::LENGTH);
        }
        let (operation, length) = match (c.ins, c.p2, c.data) {
            (0x8a, _, [_, _, _, _]) => (Self::Challenge, 4),
            (0x82, 0, mut data) => {
                let random = field(&mut data)?;
                let (control, esn) = control_and_esn(data, true)?;
                (
                    Self::Update {
                        random,
                        defer: control & 4 != 0,
                        esn,
                    },
                    0,
                )
            }
            (0x82, 1, data) => (Self::Confirm(data.try_into().map_err(|_| Sw::LENGTH)?), 0),
            (0x88, _, mut data) => {
                let [kind] = field(&mut data)?;
                let random = field(&mut data)?;
                let [width] = field(&mut data)?;
                let digits = field(&mut data)?;
                let (control, esn) = control_and_esn(data, false)?;
                (
                    Self::Authenticate {
                        kind,
                        random,
                        width,
                        digits,
                        control,
                        esn,
                    },
                    3,
                )
            }
            (0x8e, _, &[start, end]) => {
                let (start, len) = match (start, end) {
                    (255, 255) => (0, 0),
                    (a, b) if a <= b && b <= 64 => (usize::from(a), usize::from(b - a + 1)),
                    _ => return Err(Sw::DATA),
                };
                (Self::Generate { start, len }, 8 + len)
            }
            _ => return Err(Sw::LENGTH),
        };
        if c.le.is_some_and(|le| le < length) {
            return Err(Sw::correct_length(length));
        }
        Ok(operation)
    }
}

fn field<const N: usize>(data: &mut &[u8]) -> Result<[u8; N]> {
    let (value, remaining) = data.split_first_chunk().ok_or(Sw::LENGTH)?;
    *data = remaining;
    Ok(*value)
}

fn control_and_esn(mut data: &[u8], update: bool) -> Result<(u8, [u8; 4])> {
    let [control] = field(&mut data)?;
    let esn = field(&mut data)?;
    let padding: &[u8; 3] = data.try_into().map_err(|_| Sw::LENGTH)?;
    if control & !0x14 != 0 || update && *padding != [0; 3] {
        return Err(Sw::DATA);
    }
    Ok((control, esn))
}

impl Card {
    pub(crate) fn csim_cave(
        &mut self,
        index: usize,
        c: &Command,
        rsp: &mut impl CardBackend,
    ) -> Result<Vec<u8>> {
        let op = Operation::parse(c, self.transport)?;
        let ch = self.port.channels[index].as_ref().ok_or(Sw::CONDITIONS)?;
        let pins = self.profiles.active_pins(self.port.number);
        let profile = self
            .profiles
            .active(self.port.number)
            .ok_or(Sw::CONDITIONS)?;
        let adf = verified_adf(profile, ch, pins)?;
        if !matches!(adf.life_cycle, 5 | 7) {
            return Err(Sw::CONDITIONS);
        }
        let aid = adf.application.as_slice();
        let record = profile.image.cdma_parameter_record(aid).ok_or(Sw(0x6a81))?;
        let parameters = CdmaParameters::parse(&record.encoded_fields).map_err(|_| Sw::DATA)?;
        let iccid = profile.wire_iccid();
        let session = self.port.csim_programming.iter_mut().find(|p| p.aid == aid);
        let channels = &mut self.port.channels;
        match op {
            Operation::Challenge => {
                // Each new BASE STATION CHALLENGE restarts this CSIM's update sequence.
                let mut value = [0; 4];
                if let Some(session) = session {
                    session.pending_ssd = None;
                }
                for ch in channels.iter_mut().flatten().filter(|ch| ch.aid == aid) {
                    ch.csim.update = None;
                }
                rsp.random_bytes(&mut value)?;
                channels[index].as_mut().ok_or(Sw::CONDITIONS)?.csim.update =
                    Some(Update::Challenge(value));
                Ok(value.to_vec())
            }
            Operation::Update { random, defer, esn } => {
                let csim = &mut channels[index].as_mut().ok_or(Sw::CONDITIONS)?.csim;
                let Some(Update::Challenge(challenge)) = csim.update.take() else {
                    return Err(SEQUENCE);
                };
                let id = Identity::load(&profile.image, &adf.path, esn)?;
                if defer {
                    let session = session.ok_or(SEQUENCE)?;
                    let a_key = &session.staged_a_key.as_ref().ok_or(SEQUENCE)?.value;
                    session.pending_ssd = Some(Candidate::new(a_key, random, challenge, &id));
                    csim.update = Some(Update::Programming);
                } else {
                    let saved = rsp.csim_a_key(&iccid, aid)?;
                    let a_key = saved.as_deref().unwrap_or(parameters.authentication_key);
                    csim.update = Some(Update::Immediate(Candidate::new(
                        a_key, random, challenge, &id,
                    )));
                }
                Ok(Vec::new())
            }
            Operation::Confirm(value) => {
                let csim = &mut channels[index].as_mut().ok_or(Sw::CONDITIONS)?.csim;
                match csim.update.take() {
                    Some(Update::Immediate(candidate)) => {
                        let ssd = candidate.confirm(value)?;
                        rsp.store_csim_ssd(&iccid, aid, &ssd)?;
                    }
                    Some(Update::Programming) => {
                        let session = session.ok_or(SEQUENCE)?;
                        let candidate = session.pending_ssd.take().ok_or(SEQUENCE)?;
                        session.staged_ssd = Some(candidate.confirm(value)?);
                    }
                    _ => return Err(SEQUENCE),
                }
                Ok(Vec::new())
            }
            Operation::Authenticate {
                kind,
                random,
                width,
                digits,
                control,
                esn,
            } => {
                let id = Identity::load(&profile.image, &adf.path, esn)?;
                let (challenge, data) = id.input(kind, random, width, digits)?;
                let staged = if control & 4 != 0 {
                    session.ok_or(Sw::CONDITIONS)?.staged_ssd.as_deref()
                } else {
                    None
                };
                // A newly provisioned A-key has zero SSD until updated (S.S0053 §2.2.2).
                let stored;
                let ssd = if let Some(ssd) = staged {
                    ssd.as_slice()
                } else {
                    stored = rsp.csim_ssd(&iccid, aid)?;
                    stored
                        .as_ref()
                        .map(|s| s.as_slice())
                        .or(parameters.ssd)
                        .unwrap_or(&[0; 16])
                };
                let (ssd_a, ssd_b) = ssd.split_first_chunk::<8>().ok_or(Sw::DATA)?;
                let registers = algorithm::Registers::calculate(ssd_a, challenge, data, id.esn);
                let signature = registers.signature();
                if control & 0x10 != 0 {
                    let material = registers.key_and_vpm(
                        ssd_b.try_into().map_err(|_| Sw::DATA)?,
                        challenge,
                        data,
                        id.esn,
                    );
                    for ch in channels.iter_mut().flatten().filter(|ch| ch.aid == aid) {
                        ch.csim.key_and_vpm = None;
                    }
                    channels[index]
                        .as_mut()
                        .ok_or(Sw::CONDITIONS)?
                        .csim
                        .key_and_vpm = Some(Box::new(material));
                }
                Ok(signature.to_vec())
            }
            Operation::Generate { start, len } => {
                let csim = &channels[index].as_ref().ok_or(Sw::CONDITIONS)?.csim;
                let keys = csim.key_and_vpm.as_ref().ok_or(SEQUENCE)?;
                let mut reply = vec![0; 8 + len];
                reply[..8].copy_from_slice(&keys[..8]);
                reply[8..].copy_from_slice(&keys[8 + start..8 + start + len]);
                Ok(reply)
            }
        }
    }
}
