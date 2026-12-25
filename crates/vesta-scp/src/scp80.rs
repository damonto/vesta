//! SCP80 command and proof of receipt for SMS (TS 31.115) and CAT-TP (TS 102 225 §6).
//! Header access is for routing only. Only Verified exposes the command data.
use crate::scp03;
use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use vesta_card::{Result, Sw};
use vesta_profile::security_domain::{Scp80Key, Scp80Keyset, SecurityDomain};
use zeroize::Zeroizing;

const SECURITY: Sw = Sw(0x6982);
pub const REPORT_LIMIT: usize = 128;

pub const SMS_LIMIT: usize = 3 + (140 - 7) * 255 - 2;
pub const USSD_LIMIT: usize = 156 * 255;

/// Legacy TDES CBC with a zero IV, padding already applied. The key is expanded to 24 bytes.
pub type TdesCbc = fn(key: &[u8], encrypt: bool, data: &[u8]) -> Result<Vec<u8>>;
struct Key {
    bytes: Zeroizing<Vec<u8>>,
    tdes: Option<TdesCbc>,
    mac_len: usize,
}
impl Key {
    fn select(key: Scp80Key<'_>, algorithm: u8, tdes: TdesCbc) -> Result<Self> {
        let expected = match (key.aes, key.bytes.len()) {
            (true, 16 | 24 | 32) => 2,
            (false, 16) => 5,
            (false, 24) => 9,
            _ => return Err(Sw::DATA),
        };
        if algorithm != 0 && algorithm != expected {
            return Err(SECURITY);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(if key.aes {
            key.bytes.len()
        } else {
            24
        }));
        bytes.extend_from_slice(key.bytes);
        if !key.aes && key.bytes.len() == 16 {
            bytes.extend_from_slice(&key.bytes[..8]);
        }
        Ok(Self {
            bytes,
            tdes: (!key.aes).then_some(tdes),
            mac_len: key.mac_len,
        })
    }
    fn block_size(&self) -> usize {
        if self.tdes.is_some() {
            8
        } else {
            16
        }
    }
    fn cbc(&self, encrypt: bool, data: &[u8]) -> Result<Vec<u8>> {
        if let Some(tdes) = self.tdes {
            return tdes(&self.bytes, encrypt, data);
        }
        let mut out = data.to_vec();
        scp03::cbc(&self.bytes, encrypt, &[0; 16], &mut out)?;
        Ok(out)
    }
    fn checksum(&self, parts: &[&[u8]]) -> Result<Vec<u8>> {
        let mut input = Zeroizing::new(parts.concat());
        if self.tdes.is_none() {
            return Ok(scp03::cmac(&self.bytes, &input)?[..self.mac_len].to_vec());
        }
        let len = input.len().next_multiple_of(8);
        input.resize(len, 0);
        let blocks = self.cbc(true, &input)?;
        Ok(blocks.last_chunk::<8>().ok_or(SECURITY)?.to_vec())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Bearer {
    Sms,
    CatTp,
    Ussd,
}

pub struct SecuredCommand<'a> {
    bearer: Bearer,
    header: &'a [u8],
    parameters: &'a [u8; 7], // SPI, KIc, KID, TAR
    body: &'a [u8],
    chl: u8,
}

impl<'a> SecuredCommand<'a> {
    pub fn sms(packet: &'a [u8]) -> Result<Self> {
        let header = packet.get(..3).ok_or(Sw::DATA)?;
        if usize::from(u16::from_be_bytes([header[0], header[1]])) != packet.len() - 2 {
            return Err(Sw::DATA);
        }
        Self::parse(Bearer::Sms, packet, 3, header[2])
    }

    pub fn cat_tp(packet: &'a [u8]) -> Result<Self> {
        Self::generic(packet, Bearer::CatTp, 1)
    }

    pub fn ussd(packet: &'a [u8]) -> Result<Self> {
        Self::generic(packet, Bearer::Ussd, 3)
    }

    fn generic(packet: &'a [u8], bearer: Bearer, identifier: u16) -> Result<Self> {
        let mut input = packet;
        let object = vesta_card::der::next(&mut input, identifier)?;
        vesta_card::der::end(input)?;
        // The header identifier is absent; both supported CC lengths use short CHL.
        let (&chl, _) = object.value.split_first().ok_or(Sw::DATA)?;
        Self::parse(bearer, packet, packet.len() - object.value.len() + 1, chl)
    }

    fn parse(bearer: Bearer, packet: &'a [u8], start: usize, chl: u8) -> Result<Self> {
        let (parameters, body) = packet[start..].split_first_chunk::<7>().ok_or(Sw::DATA)?;
        let [spi, por, kic, kid, ..] = *parameters;
        // Only a command CC with a replay counter may reach the recipient.
        // TS 102 225 §5.1.1: the response may omit a check, or use the same
        // check as the command. Reserved high bits remain in the signed header.
        let ciphered = spi & 4 != 0;
        if !matches!(chl, 17 | 21)
            || spi & 3 != 2
            || spi & 16 == 0
            || kid >> 4 == 0
            || (ciphered || kic != 0) && kic >> 4 != kid >> 4
            || por & 3 == 3
            || !matches!(por & 0x0c, 0 | 8)
            || por & 16 != 0 && !ciphered
        {
            return Err(SECURITY);
        }
        Ok(Self {
            bearer,
            header: &packet[..start + 7],
            parameters,
            body,
            chl,
        })
    }

    pub fn tar(&self) -> [u8; 3] {
        [self.parameters[4], self.parameters[5], self.parameters[6]]
    }

    pub fn version(&self) -> u8 {
        self.parameters[3] >> 4
    }

    pub fn requires_receipt(&self) -> bool {
        self.parameters[1] & 3 != 0
    }

    pub fn success_receipt(&self) -> bool {
        self.parameters[1] & 3 == 1
    }

    pub fn submit_receipt(&self) -> bool {
        self.bearer == Bearer::Sms && self.requires_receipt() && self.parameters[1] & 0x20 != 0
    }

    pub fn spi1(&self) -> u8 {
        self.parameters[0]
    }

    /// The TAR selects the recipient, while the credential owner supplies the shared incoming counter.
    pub fn authenticate_target<'d>(
        &self,
        authenticate: impl Fn(&SecurityDomain<'_>) -> Result<Verified>,
        profile: &'d vesta_card::CardProfile,
        target: vesta_card::OtaTarget<'d>,
        backend: &mut dyn vesta_card::CardBackend,
    ) -> Result<(SecurityDomain<'d>, Verified)> {
        if matches!(
            target.application,
            vesta_card::OtaApplication::ApplicationManagement
        ) {
            if let Some(parent) =
                profile.initial_ram_owner(&target.domain, self.version(), backend)?
            {
                let mut verified = authenticate(&parent)?;
                verified.origin = target
                    .initial_registry_origin(self.tar(), &verified.data)
                    .ok_or(SECURITY)?;
                return Ok((parent, verified));
            }
            if let Some(owner) = profile.confidential_ram_owner(&target.domain, backend)? {
                let mut verified = authenticate(&owner)?;
                verified.origin = target
                    .confidential_ram_origin(self.tar(), &verified.data)
                    .ok_or(SECURITY)?;
                return Ok((owner, verified));
            }
        }
        let verified = authenticate(&target.domain)?;
        Ok((target.domain, verified))
    }

    /// The callback receives the complete deciphered body only after its CC
    /// and padding length have been validated. CBS retains the command header.
    pub fn open_with(
        &self,
        keys: Scp80Keyset<'_>,
        tdes: TdesCbc,
        verified_body: impl FnOnce(&[u8]),
    ) -> Result<Verified> {
        let integrity = Key::select(keys.integrity, self.parameters[3] & 15, tdes)?;
        if usize::from(self.chl) != 13usize.checked_add(integrity.mac_len).ok_or(SECURITY)? {
            return Err(SECURITY);
        }
        let cipher = if self.spi1() & 4 != 0 {
            Some(Key::select(
                keys.cipher.ok_or(SECURITY)?,
                self.parameters[2] & 15,
                tdes,
            )?)
        } else {
            None
        };
        let plaintext = Zeroizing::new(match &cipher {
            Some(key) => {
                if !self.body.len().is_multiple_of(key.block_size()) {
                    return Err(SECURITY);
                }
                key.cbc(false, self.body)?
            }
            None => self.body.to_vec(),
        });
        let (prefix, tail) = plaintext.split_first_chunk::<6>().ok_or(SECURITY)?;
        let (cc, data) = tail.split_at_checked(integrity.mac_len).ok_or(SECURITY)?;
        let expected = integrity.checksum(&[self.header, prefix, data])?;
        if !bool::from(cc.ct_eq(&expected)) {
            return Err(SECURITY);
        }
        let padding = usize::from(prefix[5]);
        if padding >= cipher.as_ref().map_or(1, |key| key.block_size()) {
            return Err(SECURITY);
        }
        let length = data.len().checked_sub(padding).ok_or(SECURITY)?;
        let counter = prefix[..5]
            .iter()
            .fold(0u64, |n, b| (n << 8) | u64::from(*b));
        verified_body(&plaintext);
        Ok(Verified {
            bearer: self.bearer,
            initial_counter: keys.initial_counter,
            counter,
            strict_counter: self.spi1() & 8 != 0,
            data: Zeroizing::new(data[..length].to_vec()),
            origin: vesta_card::OtaOrigin::authenticated(self.tar(), self.version())?,
            por: self.parameters[1] & 0x1f,
            integrity,
            cipher,
        })
    }
}

pub struct Verified {
    bearer: Bearer,
    pub initial_counter: u64,
    pub counter: u64,
    pub strict_counter: bool,
    pub data: Zeroizing<Vec<u8>>,
    pub origin: vesta_card::OtaOrigin,
    por: u8,
    integrity: Key,
    cipher: Option<Key>,
}

impl Verified {
    fn response_mac_len(&self) -> usize {
        if self.por & 8 != 0 {
            self.integrity.mac_len
        } else {
            0
        }
    }

    fn response_block(&self) -> usize {
        self.cipher
            .as_ref()
            .filter(|_| self.por & 16 != 0)
            .map_or(1, |key| key.block_size())
    }

    pub fn response_header_len(&self) -> usize {
        10 + self.response_mac_len()
    }

    fn response_body_capacity(&self, limit: usize) -> usize {
        // 3 UDH + 2 RPL + 1 RHL + 3 TAR; the remaining fields may be ciphered.
        let block = self.response_block();
        let content = match self.bearer {
            Bearer::Sms => limit.saturating_sub(9),
            Bearer::CatTp | Bearer::Ussd => {
                // Largest BER value that fits the peer SDU, including RPI and RPL.
                let value = [(2, 127), (3, 255), (4, 65535)]
                    .into_iter()
                    .map(|(header, max)| limit.saturating_sub(header).min(max))
                    .max()
                    .unwrap_or(0);
                value.saturating_sub(4) // RHL and TAR
            }
        };
        content / block * block
    }

    pub fn max_response_data(&self, limit: usize) -> usize {
        self.response_body_capacity(limit)
            .saturating_sub(7 + self.response_mac_len())
    }

    /// Error-only PoR carries the status without an application response.
    pub fn script_budget(&self, limit: usize) -> Result<usize> {
        match self.por & 3 {
            1 => Ok(self.max_response_data(limit)),
            2 if self.response_body_capacity(limit) < 7 + self.response_mac_len() => {
                Err(Sw::LENGTH)
            }
            _ => Ok(usize::from(u16::MAX)),
        }
    }

    pub fn receipt(&self, status: u8, additional: &[u8]) -> Result<Vec<u8>> {
        if self.por & 3 == 0 || self.por & 3 == 2 && status == 0 {
            return Ok(Vec::new());
        }
        let limit = match self.bearer {
            Bearer::Sms => SMS_LIMIT,
            Bearer::CatTp => usize::from(u16::MAX),
            Bearer::Ussd => USSD_LIMIT,
        };
        if additional.len() > self.max_response_data(limit) || status != 0 && !additional.is_empty()
        {
            return Err(Sw::LENGTH);
        }
        let used = 7 + self.response_mac_len() + additional.len();
        let padded = used.next_multiple_of(self.response_block());
        let mut header = Vec::new();
        let length = (4 + padded) as u16;
        match self.bearer {
            Bearer::Sms => {
                header.extend_from_slice(&[2, 0x71, 0]);
                header.extend_from_slice(&length.to_be_bytes());
            }
            Bearer::CatTp | Bearer::Ussd => {
                header.push(if self.bearer == Bearer::Ussd { 4 } else { 2 });
                vesta_card::der::put_length(&mut header, usize::from(length));
            }
        }
        header.push(self.response_header_len() as u8);
        header.extend_from_slice(&self.origin.tar());
        let mut body = Zeroizing::new(Vec::with_capacity(padded));
        body.extend_from_slice(&self.counter.to_be_bytes()[3..]);
        body.extend([(padded - used) as u8, status]);
        let mut data = Zeroizing::new(additional.to_vec());
        data.resize(additional.len() + padded - used, 0);
        if self.response_mac_len() != 0 {
            let cc = self.integrity.checksum(&[&header, &body, &data])?;
            body.extend(cc);
        }
        body.extend_from_slice(&data);
        if self.por & 16 != 0 {
            header.extend(self.cipher.as_ref().ok_or(SECURITY)?.cbc(true, &body)?);
        } else {
            header.extend_from_slice(&body);
        }
        Ok(header)
    }
}
