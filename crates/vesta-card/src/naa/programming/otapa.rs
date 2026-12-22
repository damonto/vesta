//! Network-initiated programming, C.S0065-C §9.4.2.6 and C.S0016-D §3.2.2.
use super::{ApduTransport, Card, Command, InstalledProfile, ProgrammingFiles, Result, Sw};
use crate::naa::{cave::spasm_signature, fields::Fields, ProgrammingSession};
use alloc::{vec, vec::Vec};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(in crate::naa) const EF_NAMLOCK: u16 = 0x6f35;
pub(super) const EF_OTAPASPC: u16 = 0x6f34;

pub(in crate::naa) struct NetworkSession {
    lock_file: usize,
    pub(in crate::naa) consent_file: usize,
    permanent: bool,
    pending: bool,
    // A signature exists only while the current session still needs SPASM.
    signature: Option<Zeroizing<[u8; 3]>>,
    mismatches: u8,
}

impl ProgrammingFiles<'_> {
    fn allows_otapa(&self) -> Result<bool> {
        let &[policy] = self.binary(EF_OTAPASPC, false)? else {
            return Err(Sw::DATA);
        };
        Ok(policy & 1 == 0 && self.features()?.contains(&[4, 1]))
    }
}

impl NetworkSession {
    pub(super) fn check(&self, files: &ProgrammingFiles<'_>, nam: u8) -> Result<()> {
        if files.image.content_id(files.path, EF_NAMLOCK) != Some(self.lock_file)
            || files.image.content_id(files.path, EF_OTAPASPC) != Some(self.consent_file)
            || (nam & 2 != 0) != self.permanent
            || (nam & 1 != 0) != self.signature.is_some()
            || !files.allows_otapa()?
        {
            return Err(Sw::CONDITIONS);
        }
        Ok(())
    }

    pub(super) fn validate(&mut self, data: &[u8]) -> u8 {
        let (received, pending) = match validation_fields(data) {
            Ok(fields) => fields,
            Err(result) => return result,
        };
        if let Some(expected) = &self.signature {
            if !received.is_some_and(|signature| bool::from(expected.ct_eq(&signature))) {
                self.mismatches += 1;
                return 0x0d;
            }
            self.signature = None;
        }
        self.pending = pending;
        0
    }

    pub(super) fn exhausted(&self) -> bool {
        self.mismatches >= 6
    }

    pub(super) fn commit(&mut self, image: &mut InstalledProfile, path: &[u8]) {
        if self.pending != self.permanent {
            let lock = &mut image
                .contents_mut(path, EF_NAMLOCK)
                .expect("validated NAM lock")[0];
            *lock = (*lock & !2) | (u8::from(self.pending) << 1);
            self.permanent = self.pending;
        }
    }
}

// C.S0016-D §4.5.4.3, MSB first. AUTH_OTAPA occupies 18 bits when present.
fn validation_fields(data: &[u8]) -> core::result::Result<(Option<[u8; 3]>, bool), u8> {
    let mut fields = Fields::new(data);
    let signature = if fields.read(1)? == 1 {
        let [_, a, b, c] = fields.read_word(18)?.to_be_bytes();
        Some([a, b, c])
    } else {
        None
    };
    let lock = fields.read(1)? == 1;
    fields.finish()?;
    Ok((signature, lock))
}

impl Card {
    pub(crate) fn csim_otapa(
        &mut self,
        index: usize,
        c: &Command,
        rsp: &mut impl crate::CardBackend,
    ) -> Result<Vec<u8>> {
        if c.p1 != 0 || c.p2 != 0 {
            return Err(Sw::PARAM);
        }
        let Ok(body) = <&[u8; 12]>::try_from(c.data) else {
            return Err(Sw::LENGTH);
        };
        if c.extended || c.le.is_none() && self.transport != ApduTransport::T0 {
            return Err(Sw::LENGTH);
        }
        let action = body[0];
        if !matches!(action, 0 | 0x80) || body[9..] != [0; 3] {
            return Err(Sw::DATA);
        }
        if c.le.is_some_and(|n| n < 2) {
            return Err(Sw::correct_length(2));
        }
        let profile = self
            .profiles
            .iter_mut()
            .find(|profile| profile.enabled_on(self.port.number))
            .ok_or(Sw::CONDITIONS)?;
        let files = ProgrammingFiles::selected(
            profile,
            self.port.channels.file_contexts(),
            index,
            c.cla,
            &self.pin_sets,
        )?;
        let &[nam] = files.binary(EF_NAMLOCK, false)? else {
            return Err(Sw::DATA);
        };
        let aid = &files.channel.aid;
        if nam & 4 == 0
            || !files.allows_otapa()?
            || self
                .barred_csim
                .iter()
                .any(|(owner, app)| *owner == profile.wire_iccid() && app == aid)
        {
            return Ok(vec![6, 0]);
        }
        let lock_file = files
            .image
            .content_id(files.path, EF_NAMLOCK)
            .ok_or(Sw::NOT_FOUND)?;
        let permanent = nam & 2 != 0;
        let mut reply = vec![0, 0];
        let session = if action == 0x80 {
            let signature = if permanent {
                if c.le.is_some_and(|n| n < 6) {
                    return Err(Sw::correct_length(6));
                }
                // Use the card RNG, independent of the RANDSeed supplied by the terminal.
                let mut random = [0; 4];
                rsp.random_bytes(&mut random)?;
                reply[1] = 1;
                reply.extend_from_slice(&random);
                let esn = [body[5], body[6], body[7], body[8]];
                Some(spasm_signature(profile, aid, files.path, random, esn, rsp)?)
            } else {
                None
            };
            let network = NetworkSession {
                lock_file,
                consent_file: files
                    .image
                    .content_id(files.path, EF_OTAPASPC)
                    .ok_or(Sw::NOT_FOUND)?,
                permanent,
                pending: permanent,
                signature,
                mismatches: 0,
            };
            Some(ProgrammingSession::new(
                aid.clone(),
                files.image,
                files.path,
                Some(network),
            ))
        } else {
            None
        };
        let path = files.path.to_vec();
        profile
            .image
            .contents_mut(&path, EF_NAMLOCK)
            .expect("validated NAM lock")[0] = (nam & !1) | u8::from(permanent);
        self.port
            .replace_csim_programming(&profile.image, lock_file, session);
        Ok(reply)
    }
}
