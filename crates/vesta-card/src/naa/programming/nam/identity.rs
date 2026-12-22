//! C.S0005-E §2.3.1 and C.S0065-C §§5.2.2–3. The air interface
//! packs 55 bits MSB first; the CSIM EFs store each component LSB first.
use super::{ProgrammingFiles, Result, Sw};
use crate::naa::fields::{FieldWriter, Fields};
use sha1::{Digest, Sha1};

pub(in crate::naa::programming) struct CdmaImsi {
    class_and_length: u8,
    mcc: u16,
    digits_11_12: u8,
    s2: u16,
    s1: u32,
}

impl CdmaImsi {
    pub(super) fn read(fields: &mut Fields<'_>) -> core::result::Result<Self, u8> {
        let imsi = Self {
            class_and_length: fields.read(4)?,
            mcc: fields.read_word(10)? as u16,
            digits_11_12: fields.read(7)?,
            s2: fields.read_word(10)? as u16,
            s1: fields.read_word(24)?,
        };
        imsi.validate().then_some(imsi).ok_or(4)
    }

    fn validate(&self) -> bool {
        !matches!(self.class_and_length, 1..=7)
            && self.mcc <= 999
            && self.digits_11_12 <= 99
            && self.s2 <= 999
            && self.s1 >> 14 <= 999
            && matches!((self.s1 >> 10) & 15, 1..=10)
            && self.s1 & 0x3ff <= 999
    }

    pub(super) fn encode(&self, fields: &mut FieldWriter) {
        fields.push(4, self.class_and_length.into());
        fields.push(10, self.mcc.into());
        fields.push(7, self.digits_11_12.into());
        fields.push(10, self.s2.into());
        fields.push(24, self.s1);
    }

    pub(super) fn last_decimal_digit(&self) -> u8 {
        // Each decimal digit of the last three-digit group was reduced by one.
        (((self.s1 & 0x3ff) + 1) % 10) as u8
    }

    pub(in crate::naa::programming) fn program(&self, file: &mut [u8]) {
        // Only the defined fields change. Byte eight also records that the
        // subscriber identity has been programmed.
        file[0] = (file[0] & !1) | (self.class_and_length >> 3);
        let [lo, hi] = self.s2.to_le_bytes();
        file[1] = lo;
        file[2] = (file[2] & !3) | hi;
        file[3..6].copy_from_slice(&self.s1.to_le_bytes()[..3]);
        file[6] = (file[6] & 0x80) | self.digits_11_12;
        file[7] = (file[7] & 0x78) | 0x80 | (self.class_and_length & 7);
        let [lo, hi] = self.mcc.to_le_bytes();
        file[8] = lo;
        file[9] = (file[9] & !3) | hi;
    }

    fn from_esn(esn: u32) -> Self {
        // C.S0016-D §3.1: zero-prefix the last four decimal digits of the ESN.
        // In a three-digit group each zero takes the value 10 before subtracting 111.
        let digit = |n| if n == 0 { 10 } else { n };
        let last = esn % 10_000;
        let group =
            digit(last / 100 % 10) * 100 + digit(last / 10 % 10) * 10 + digit(last % 10) - 111;
        Self {
            class_and_length: 0,
            mcc: 999,
            digits_11_12: 99,
            s2: 999,
            s1: (999 << 14) | (digit(last / 1000) << 10) | group,
        }
    }
}

impl ProgrammingFiles<'_> {
    pub(super) fn cdma_imsi(&self, fid: u16) -> Result<CdmaImsi> {
        self.identity_from_file(self.binary(fid, false)?.try_into().map_err(|_| Sw::DATA)?)
    }

    pub(super) fn identity_from_file(&self, file: &[u8; 10]) -> Result<CdmaImsi> {
        identity(file, || self.identification_esn())
    }

    fn identification_esn(&self) -> Result<u32> {
        let &[usage] = self.binary(0x6f42, false)? else {
            return Err(Sw::DATA);
        };
        let use_uimid = usage & 1 != 0;
        let file = self.binary(if use_uimid { 0x6f31 } else { 0x6f38 }, false)?;
        match file {
            [4, a, b, c, d, ..] if matches!(file.len(), 5 | 8) => {
                Ok(u32::from_le_bytes([*a, *b, *c, *d]))
            }
            [7, g, f, e, d, c, b, a] if !use_uimid => {
                // C.S0005-E §2.3.2.1: the MEID enters SHA-1 most significant octet first.
                let digest = Sha1::digest([*a, *b, *c, *d, *e, *f, *g]);
                Ok(u32::from_be_bytes([
                    0x80, digest[17], digest[18], digest[19],
                ]))
            }
            _ => Err(Sw::DATA),
        }
    }
}

fn identity(file: &[u8; 10], default_esn: impl FnOnce() -> Result<u32>) -> Result<CdmaImsi> {
    let &[class, s2_lo, s2_hi, a, b, c, digits, status, mcc_lo, mcc_hi] = file;
    if status & 0x80 == 0 {
        return Ok(CdmaImsi::from_esn(default_esn()?));
    }
    let imsi = CdmaImsi {
        class_and_length: if class & 1 == 0 { 0 } else { 8 | (status & 7) },
        mcc: u16::from_le_bytes([mcc_lo, mcc_hi & 3]),
        digits_11_12: digits & 0x7f,
        s2: u16::from_le_bytes([s2_lo, s2_hi & 3]),
        s1: u32::from_le_bytes([a, b, c, 0]),
    };
    imsi.validate().then_some(imsi).ok_or(Sw::DATA)
}

pub(in crate::naa) fn authentication_imsi(file: &[u8; 10], esn: u32) -> Result<(u32, u8)> {
    let imsi = identity(file, || Ok(esn))?;
    Ok((imsi.s1, imsi.s2 as u8))
}
