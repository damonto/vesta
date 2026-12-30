use super::{tls12, tls13, wire, Result, INVALID, MAX_PLAIN};

#[derive(Default)]
pub(super) enum Cipher {
    #[default]
    Plain,
    Tls12(tls12::Keys),
    Tls13(tls13::Keys),
}

#[derive(Default)]
pub(super) struct Direction {
    cipher: Cipher,
    sequence: u64,
}

impl Direction {
    pub(super) fn install(&mut self, cipher: Cipher) {
        self.cipher = cipher;
        self.sequence = 0;
    }

    pub(super) fn tls13(&self) -> Result<&tls13::Keys> {
        match &self.cipher {
            Cipher::Tls13(keys) => Ok(keys),
            _ => Err(INVALID),
        }
    }

    pub(super) fn update(&mut self) -> Result<()> {
        self.install(Cipher::Tls13(self.tls13()?.update()?));
        Ok(())
    }

    pub(super) fn max_record(&self) -> usize {
        match self.cipher {
            Cipher::Plain => MAX_PLAIN,
            Cipher::Tls12(_) => MAX_PLAIN + 2048,
            Cipher::Tls13(_) => MAX_PLAIN + 256,
        }
    }

    pub(super) fn open(&mut self, kind: u8, data: Vec<u8>) -> Result<(u8, Vec<u8>)> {
        let (kind, plain) = match &self.cipher {
            Cipher::Plain => return Ok((kind, data)),
            Cipher::Tls12(keys) => (kind, keys.open(self.sequence, kind, &data)?),
            Cipher::Tls13(keys) if kind == 23 => keys.open(self.sequence, &data)?,
            Cipher::Tls13(_) => return Err(INVALID),
        };
        self.sequence = self.sequence.checked_add(1).ok_or(INVALID)?;
        if plain.len() > MAX_PLAIN {
            return Err(INVALID);
        }
        Ok((kind, plain))
    }

    pub(super) fn seal(&mut self, kind: u8, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > MAX_PLAIN {
            return Err(INVALID);
        }
        let (outer, payload) = match &self.cipher {
            Cipher::Plain => (kind, data.to_vec()),
            Cipher::Tls12(keys) => (kind, keys.seal(self.sequence, kind, data)?),
            Cipher::Tls13(keys) => (23, keys.seal(self.sequence, kind, data)?),
        };
        self.sequence = self.sequence.checked_add(1).ok_or(INVALID)?;
        let mut record = wire::header(outer, payload.len())?.to_vec();
        record.extend(payload);
        Ok(record)
    }
}
