//! Service programming lock (C.S0016-D §§3.2.1, 3.3.1.10, 3.4).
use super::{otapa::EF_OTAPASPC, FilePart, InstalledProfile, ProgrammingFiles, Result, Sw};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub(super) const EF_SPC: u16 = 0x6f33;
pub(super) const EF_SPCS: u16 = 0x6f46;

pub(in crate::naa) struct ServiceProgrammingCode {
    // A terminal administrator may replace the file during an OTA session.
    // An earlier verification authorizes only this file and credential.
    original: Option<(usize, Zeroizing<[u8; 3]>)>,
    pending: Option<Zeroizing<[u8; 3]>>,
    locked: bool,
    mismatches: u8,
}

impl ProgrammingFiles<'_> {
    // EF.SPC is ADM-readable and EF.SPCS has UPDATE NEVER. The CSIM operates
    // on them internally after checking the selected ADF, PIN and OTA session.
    fn card_field<const N: usize>(&self, fid: u16) -> Result<&[u8; N]> {
        let file = self.image.entry(self.path, fid).ok_or(Sw::NOT_FOUND)?;
        self.file_contents(self.path, file, FilePart::Binary)?
            .try_into()
            .map_err(|_| Sw::DATA)
    }

    fn allows_spc_change(&self) -> Result<bool> {
        let &[policy] = self.binary(EF_OTAPASPC, false)? else {
            return Err(Sw::DATA);
        };
        // C.S0065-C §5.2.20, b5. Zero permits a change from the default.
        Ok(policy & 0x10 == 0)
    }
}

impl ServiceProgrammingCode {
    pub(in crate::naa) fn new(image: &InstalledProfile, path: &[u8]) -> Self {
        let original = image.content_id(path, EF_SPC).and_then(|id| {
            let value: &[u8; 3] = image.content(path, EF_SPC)?.try_into().ok()?;
            Some((id, Zeroizing::new(*value)))
        });
        Self {
            locked: original.as_ref().is_none_or(|(_, value)| **value != [0; 3]),
            original,
            pending: None,
            mismatches: 0,
        }
    }

    fn permanent(&self, files: &ProgrammingFiles<'_>) -> Result<&[u8; 3]> {
        let (id, original) = self.original.as_ref().ok_or(Sw::CONDITIONS)?;
        if files.image.content_id(files.path, EF_SPC) != Some(*id)
            || !bool::from(original.ct_eq(files.card_field::<3>(EF_SPC)?))
        {
            return Err(Sw::CONDITIONS);
        }
        Ok(original)
    }

    pub(super) fn locked(&self, files: &ProgrammingFiles<'_>) -> Result<bool> {
        if !self.locked {
            self.permanent(files)?;
        }
        Ok(self.locked)
    }

    pub(super) fn validate(
        &mut self,
        files: &ProgrammingFiles<'_>,
        block: u8,
        value: &[u8],
    ) -> Result<u8> {
        let Ok(value) = <&[u8; 3]>::try_from(value) else {
            return Ok(2);
        };
        if value.iter().any(|b| b >> 4 > 9 || b & 15 > 9) {
            return Ok(4);
        }
        let permanent = self.permanent(files)?;
        // Verify against SPCs, including a previously accepted Change SPC.
        let current = self.pending.as_deref().unwrap_or(permanent);
        match block {
            0 if !bool::from(current.ct_eq(value)) => {
                self.mismatches += 1;
                Ok(0x0b)
            }
            0 => {
                self.locked = false;
                Ok(0)
            }
            1 if self.locked => Ok(0x0a),
            1 if *current == [0; 3] && *value != [0; 3] && !files.allows_spc_change()? => Ok(0x0c),
            1 => {
                self.pending =
                    (!bool::from(permanent.ct_eq(value))).then(|| Zeroizing::new(*value));
                Ok(0)
            }
            _ => Ok(7),
        }
    }

    pub(super) fn exhausted(&self) -> bool {
        self.mismatches >= 6
    }

    pub(super) fn has_change(&self) -> bool {
        self.pending.is_some()
    }

    pub(super) fn can_commit(&self, files: &ProgrammingFiles<'_>) -> Result<bool> {
        let permanent = self.permanent(files)?;
        files.card_field::<1>(EF_SPCS)?;
        Ok(*permanent != [0; 3] || files.allows_spc_change()?)
    }

    pub(super) fn commit(&mut self, image: &mut InstalledProfile, path: &[u8]) {
        if let Some(value) = self.pending.take() {
            image
                .contents_mut(path, EF_SPC)
                .expect("validated SPC")
                .copy_from_slice(&*value);
            let status = &mut image
                .contents_mut(path, EF_SPCS)
                .expect("validated SPC status")[0];
            *status = (*status & !1) | u8::from(*value != [0; 3]);
            self.original.as_mut().expect("validated SPC").1 = value;
        }
    }
}
