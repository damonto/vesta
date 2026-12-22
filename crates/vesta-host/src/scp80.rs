//! SCP80 command and proof of receipt for SMS (TS 31.115) and CAT-TP (TS 102 225 §6).
//! Header access is for routing only. Only Verified exposes the command data.
pub(crate) mod keys;
use crate::{bsp::crypt, scp03};
use openssl::{
    memcmp,
    symm::{Cipher, Mode},
};
use vesta_card::{Result, Sw};
use vesta_profile::security_domain::{Scp80Key, Scp80Keyset, SecurityDomain};
use zeroize::Zeroizing;

const SECURITY: Sw = Sw(0x6982);
pub(super) const REPORT_LIMIT: usize = 128;

struct Key {
    bytes: Zeroizing<Vec<u8>>,
    cipher: Cipher,
    aes: bool,
    mac_len: usize,
}

impl Key {
    fn select(key: Scp80Key<'_>, algorithm: u8) -> Result<Self> {
        let (cipher, expected) = if key.aes {
            (scp03::cbc(key.bytes.len())?, 2)
        } else {
            (
                Cipher::des_ede3_cbc(),
                if key.bytes.len() == 16 { 5 } else { 9 },
            )
        };
        if algorithm != 0 && algorithm != expected {
            return Err(SECURITY);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(cipher.key_len()));
        bytes.extend_from_slice(key.bytes);
        if !key.aes && key.bytes.len() == 16 {
            bytes.extend_from_slice(&key.bytes[..8]);
        }
        Ok(Self {
            bytes,
            cipher,
            aes: key.aes,
            mac_len: key.mac_len,
        })
    }

    fn cbc(&self, mode: Mode, data: &[u8]) -> Result<Vec<u8>> {
        let iv = [0; 16];
        crypt(
            self.cipher,
            mode,
            &self.bytes,
            Some(&iv[..self.cipher.block_size()]),
            data,
        )
    }

    fn checksum(&self, parts: &[&[u8]]) -> Result<Vec<u8>> {
        let mut input = Zeroizing::new(parts.concat());
        if self.aes {
            return Ok(scp03::cmac(&self.bytes, &input)?[..self.mac_len].to_vec());
        }
        let len = input.len().next_multiple_of(8);
        input.resize(len, 0);
        let blocks = self.cbc(Mode::Encrypt, &input)?;
        Ok(blocks.last_chunk::<8>().ok_or(SECURITY)?.to_vec())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Bearer {
    Sms,
    CatTp,
    Ussd,
}

pub(crate) struct SecuredCommand<'a> {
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
        let object = crate::der::next(&mut input, identifier)?;
        crate::der::end(input)?;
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
        db: &rusqlite::Connection,
        profile: &'d vesta_card::CardProfile,
        target: vesta_card::OtaTarget<'d>,
        backend: &mut dyn vesta_card::CardBackend,
    ) -> Result<(SecurityDomain<'d>, Verified)> {
        let iccid = profile.wire_iccid();
        if matches!(
            target.application,
            vesta_card::OtaApplication::ApplicationManagement
        ) {
            if let Some(parent) =
                profile.initial_ram_owner(&target.domain, self.version(), backend)?
            {
                let mut verified = self.authenticate(db, &iccid, &parent)?;
                verified.origin = target
                    .initial_registry_origin(self.tar(), &verified.data)
                    .ok_or(SECURITY)?;
                return Ok((parent, verified));
            }
            if let Some(owner) = profile.confidential_ram_owner(&target.domain, backend)? {
                let mut verified = self.authenticate(db, &iccid, &owner)?;
                verified.origin = target
                    .confidential_ram_origin(self.tar(), &verified.data)
                    .ok_or(SECURITY)?;
                return Ok((owner, verified));
            }
        }
        let verified = self.authenticate(db, &iccid, &target.domain)?;
        Ok((target.domain, verified))
    }

    pub fn authenticate(
        &self,
        db: &rusqlite::Connection,
        iccid: &[u8; 10],
        domain: &SecurityDomain<'_>,
    ) -> Result<Verified> {
        self.authenticate_with_body(db, iccid, domain, |_| ())
    }

    /// The callback receives the complete deciphered body only after its CC
    /// and padding length have been validated. CBS retains the command header.
    pub fn authenticate_with_body(
        &self,
        db: &rusqlite::Connection,
        iccid: &[u8; 10],
        domain: &SecurityDomain<'_>,
        verified_body: impl FnOnce(&[u8]),
    ) -> Result<Verified> {
        let version = self.version();
        let stored = keys::TransportKeys::load(db, iccid, domain.aid, version)?;
        let keys = stored.transport(domain, version).map_err(|err| {
            if err == Sw::UNKNOWN {
                SECURITY
            } else {
                err
            }
        })?;
        self.open_with(keys, verified_body)
    }

    #[cfg(test)]
    fn open(&self, keys: Scp80Keyset<'_>) -> Result<Verified> {
        self.open_with(keys, |_| ())
    }

    fn open_with(
        &self,
        keys: Scp80Keyset<'_>,
        verified_body: impl FnOnce(&[u8]),
    ) -> Result<Verified> {
        let integrity = Key::select(keys.integrity, self.parameters[3] & 15)?;
        if usize::from(self.chl) != 13 + integrity.mac_len {
            return Err(SECURITY);
        }
        let cipher = if self.spi1() & 4 != 0 {
            Some(Key::select(
                keys.cipher.ok_or(SECURITY)?,
                self.parameters[2] & 15,
            )?)
        } else {
            None
        };
        let plaintext = Zeroizing::new(match &cipher {
            Some(key) => {
                if !self.body.len().is_multiple_of(key.cipher.block_size()) {
                    return Err(SECURITY);
                }
                key.cbc(Mode::Decrypt, self.body)?
            }
            None => self.body.to_vec(),
        });
        let (prefix, tail) = plaintext.split_first_chunk::<6>().ok_or(SECURITY)?;
        let (cc, data) = tail.split_at_checked(integrity.mac_len).ok_or(SECURITY)?;
        let expected = integrity.checksum(&[self.header, prefix, data])?;
        if !memcmp::eq(cc, &expected) {
            return Err(SECURITY);
        }
        let padding = usize::from(prefix[5]);
        if padding >= cipher.as_ref().map_or(1, |key| key.cipher.block_size()) {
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

pub(crate) struct Verified {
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
            .map_or(1, |key| key.cipher.block_size())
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
            Bearer::Sms => crate::sms_pp::submit::PACKET_LIMIT,
            Bearer::CatTp => usize::from(u16::MAX),
            Bearer::Ussd => crate::ussd_submit::PACKET_LIMIT,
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
                crate::der::put_length(&mut header, usize::from(length));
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
            header.extend(
                self.cipher
                    .as_ref()
                    .ok_or(SECURITY)?
                    .cbc(Mode::Encrypt, &body)?,
            );
        } else {
            header.extend_from_slice(&body);
        }
        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_modes_follow_the_authenticated_request_and_bearer() {
        // pySim OtaDialectSms and OtaDialectCatTp, TS 102 225 §§5.1.1, 5.2.
        let enc: Vec<_> = (0..16).collect();
        let mac: Vec<_> = (16..32).collect();
        for (bearer, command, submit, status, receipt) in [
            (Bearer::Sms, "0028151e211212b000116a5ebb2e08d7126a65b2adc0394969e47d8516fc8b590ba95009e7170fae3960", true, 0,
             "02710000100ab0001101020304050000019000aabb"),
            (Bearer::Sms, "001b1512e11212b00011010203040500dbdb6af1989da62300b0000002", true, 0,
             "02710000100ab0001101020304050000019000aabb"),
            (Bearer::CatTp, "0128151e311212b0001133d46374fce97d9c553c07770793072d28cd1b869a7f9342fc29b0ef68d56028", false, 0,
             "02140ab00011ace8ee9023fcf8aa65338970d63d746e"),
            (Bearer::Sms, "0028151e201212b000116a1b04b1315c4faa3d3ca6b18a56184c2fe9a161d7a01834782ef51b1cb0c56f", false, 2, ""),
            (Bearer::CatTp, "0128151e021212b00011ca91ebff5fca3e53c88a3d9c8f9a1b83fc70dd388027d8564585647b6193d606", false, 2,
             "020b0ab0001101020304050002"),
        ] {
            let packet = crate::cli::parse_hex_octets(command).unwrap();
            let command = match bearer {
                Bearer::Sms => SecuredCommand::sms(&packet),
                Bearer::CatTp => SecuredCommand::cat_tp(&packet),
                Bearer::Ussd => SecuredCommand::ussd(&packet),
            }.unwrap();
            assert_eq!(command.submit_receipt(), submit);
            let verified = command.open(Scp80Keyset {
                cipher: Some(Scp80Key { bytes: &enc, aes: true, mac_len: 8 }),
                integrity: Scp80Key { bytes: &mac, aes: true, mac_len: 8 },
                initial_counter: 0,
            }).unwrap();
            assert_eq!(verified.response_header_len(), 10);
            let data: &[u8] = if status == 0 { &[1, 0x90, 0, 0xaa, 0xbb] } else { &[] };
            let response = verified.receipt(status, data).unwrap();
            assert_eq!(response, crate::cli::parse_hex_octets(receipt).unwrap());
            if status != 0 {
                assert!(verified.receipt(0, &[]).unwrap().is_empty());
            }
        }
    }

    #[test]
    fn three_key_tdes_and_aes_192_256_with_four_byte_cc() {
        // Independent PyCryptodome CBC/CMAC vectors for strict CNTR without PoR.
        for (width, aes, vector) in [
            (24, false, "0020151e001919b00011527f2cf5f1875e61003b34090943bf9454926004e13dc29f"),
            (24, true, "0028111e001212b00011de088f933c619dfcbf658af7d48bf0024f8d6ef5b4b603065c0feb7a0094a0cf"),
            (32, true, "0028111e001212b00011e23a376c033427288f63eb390e419a9c8676cf18c58d5c591944d14380f5168f"),
        ] {
            let enc: Vec<_> = (0..width).collect();
            let mac: Vec<_> = (32..32 + width).collect();
            let packet = crate::cli::parse_hex_octets(vector).unwrap();
            let command = SecuredCommand::sms(&packet).unwrap().open(Scp80Keyset {
                cipher: Some(Scp80Key { bytes: &enc, aes, mac_len: 8 }),
                integrity: Scp80Key { bytes: &mac, aes, mac_len: if aes { 4 } else { 8 } },
                initial_counter: 0,
            }).unwrap();
            assert!(command.strict_counter);
            assert_eq!(command.counter, 0x0a00000001);
            assert_eq!(&*command.data, &[0, 0xa4, 0, 12, 2, 0x3f, 0]);
            assert!(command.receipt(0, &[]).unwrap().is_empty());
        }
    }

    // pySim OtaDialectSms.encode_cmd and decode_resp, normal READ BINARY.
    // Unciphered command vectors include the TS 31.115 CPL on the wire.
    #[test]
    fn pysim_command_and_delivery_report_vectors() {
        let enc: Vec<_> = (0..16).collect();
        let mac: Vec<_> = (16..32).collect();
        for (aes, command, receipt) in [
            (false, "001b1512091515b0001101020304050005c36cba652ed76f00b0000002",
             "027100001812b00011010203040500001d5c31209d1798b0019000aabb"),
            (false, "00201516191515b00011e9151aa85e2feb7e9b4a9fa9b6219482368021d59c75ba18",
             "027100001c12b00011ef040c572fe8181d70c2c20e035f06430a3d260f9e8c27e0"),
            (true, "001b1512091212b00011010203040500cb66568cf9da3ab100b0000002",
             "027100001812b0001101020304050000449c1ee2b65951d4019000aabb"),
            (true, "00281516191212b00011ec871034edaf4606ff36e4863d23e16a07a0798eefbe672d01851e61b8aeebf8",
             "027100002412b00011f76036c6f90c4a145fc5e3305e78fa73ed60619c00f91e64d5ed7d381e9fab9d"),
        ] {
            let keys = || Scp80Keyset {
                cipher: Some(Scp80Key { bytes: &enc, aes, mac_len: 8 }),
                integrity: Scp80Key { bytes: &mac, aes, mac_len: 8 },
                initial_counter: 17,
            };
            let mut input = crate::cli::parse_hex_octets(command).unwrap();
            let frame = SecuredCommand::sms(&input).unwrap();
            assert_eq!(frame.tar(), [0xb0, 0, 0x11]);
            assert_eq!(frame.version(), 1);
            let checked = frame.open(keys()).unwrap();
            assert_eq!(checked.counter, 0x0102030405);
            assert_eq!(checked.initial_counter, 17);
            assert!(!checked.strict_counter);
            assert_eq!(&*checked.data, &[0, 0xb0, 0, 0, 2]);
            assert_eq!(
                checked.receipt(0, &[1, 0x90, 0, 0xaa, 0xbb]).unwrap(),
                crate::cli::parse_hex_octets(receipt).unwrap(),
            );
            let max = checked.max_response_data(REPORT_LIMIT);
            assert!(checked.receipt(0, &vec![0; max]).unwrap().len() <= REPORT_LIMIT);
            assert!(checked.receipt(0, &vec![0; max + 1]).unwrap().len() > REPORT_LIMIT);
            input[9] ^= 1;
            assert!(SecuredCommand::sms(&input).unwrap().open(keys()).is_err());
        }
    }
}
