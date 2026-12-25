//! GlobalPlatform Amendment D, SCP03 S8 and S16 with random challenges and AES.
use aes::cipher::{block_padding::NoPadding, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use alloc::{vec, vec::Vec};
use cmac::{Cmac, KeyInit, Mac};
use subtle::ConstantTimeEq;
use vesta_card::{AraManagement, Result, Sw};
use zeroize::Zeroizing;

pub fn cmac(key: &[u8], input: &[u8]) -> Result<[u8; 16]> {
    macro_rules! mac {
        ($aes:ty) => {{
            let mut mac = Cmac::<$aes>::new_from_slice(key).map_err(|_| Sw::DATA)?;
            mac.update(input);
            Ok(mac.finalize().into_bytes().into())
        }};
    }
    match key.len() {
        16 => mac!(aes::Aes128),
        24 => mac!(aes::Aes192),
        32 => mac!(aes::Aes256),
        _ => Err(Sw::DATA),
    }
}

pub(crate) fn cbc(key: &[u8], encrypt: bool, iv: &[u8], data: &mut [u8]) -> Result<()> {
    macro_rules! apply {
        ($aes:ty) => {{
            if encrypt {
                cbc::Encryptor::<$aes>::new_from_slices(key, iv)
                    .map_err(|_| Sw::DATA)?
                    .encrypt_padded::<NoPadding>(data, data.len())
                    .map_err(|_| Sw::DATA)?;
            } else {
                cbc::Decryptor::<$aes>::new_from_slices(key, iv)
                    .map_err(|_| Sw::DATA)?
                    .decrypt_padded::<NoPadding>(data)
                    .map_err(|_| Sw::DATA)?;
            }
            Ok(())
        }};
    }
    match key.len() {
        16 => apply!(aes::Aes128),
        24 => apply!(aes::Aes192),
        32 => apply!(aes::Aes256),
        _ => Err(Sw::DATA),
    }
}
/// Unwrap one GP AES component and verify the three-octet key check value.
pub fn unwrap_aes_component(
    dek: &[u8],
    encrypted: &[u8],
    expected: &[u8; 3],
    output: &mut [u8],
) -> Result<()> {
    if !matches!(output.len(), 16 | 24 | 32) {
        return Err(Sw::DATA);
    }
    if encrypted.len() != output.len().next_multiple_of(16) {
        return Err(Sw::DATA);
    }
    let mut clear = Zeroizing::new(encrypted.to_vec());
    cbc(dek, false, &[0; 16], &mut clear)?;
    let key = &clear[..output.len()];
    let mut check = Zeroizing::new([1u8; 16]);
    cbc(key, true, &[0; 16], check.as_mut_slice())?;
    if !bool::from(check[..3].ct_eq(expected)) {
        return Err(Sw(0x6982));
    }
    output.copy_from_slice(key);
    Ok(())
}

fn derive(key: &[u8], label: u8, output: &mut [u8], context: &[u8]) -> Result<()> {
    let mut input = vec![0; 16 + context.len()];
    input[11] = label;
    input[13..15].copy_from_slice(&((output.len() * 8) as u16).to_be_bytes());
    input[16..].copy_from_slice(context);
    for (i, block) in output.chunks_mut(16).enumerate() {
        input[15] = (i + 1) as u8;
        block.copy_from_slice(&cmac(key, &input)?[..block.len()]);
    }
    Ok(())
}

pub struct DataEncryptionKey {
    bytes: Zeroizing<Vec<u8>>,
    usage: u8,
}

impl DataEncryptionKey {
    pub fn new(bytes: &[u8], usage: u8) -> Self {
        Self {
            bytes: Zeroizing::new(bytes.to_vec()),
            usage,
        }
    }

    fn for_operation(&self, encrypt: bool) -> Result<&[u8]> {
        let direction = if encrypt { 0x80 } else { 0x40 };
        (self.usage & direction != 0)
            .then_some(&self.bytes[..])
            .ok_or(Sw::CONDITIONS)
    }
}

pub struct Session {
    version: u8,
    dek: DataEncryptionKey,
    mac: Zeroizing<Vec<u8>>,
    enc: Zeroizing<Vec<u8>>,
    chain: [u8; 16],
    mac_len: usize,
    host_proof: Option<Zeroizing<Vec<u8>>>,
    security_level: u8,
    counter: u64,
    option: u8,
    rmac: Zeroizing<Vec<u8>>,
    base_level: Option<u8>,
    scp11: Option<(bool, Option<Vec<u8>>)>,
}

impl Session {
    pub fn from_scp11(
        keys: [Zeroizing<Vec<u8>>; 3],
        dek: DataEncryptionKey,
        receipt: [u8; 16],
        width: usize,
        level: u8,
        scp11c: bool,
        rules: Option<Vec<u8>>,
    ) -> Result<Self> {
        let [enc, mac, rmac] = keys;
        if !matches!(width, 8 | 16)
            || !matches!(enc.len(), 16 | 24 | 32)
            || mac.len() != enc.len()
            || rmac.len() != enc.len()
        {
            return Err(Sw::LENGTH);
        }
        Ok(Self {
            version: 0,
            dek,
            mac,
            enc,
            rmac,
            chain: receipt,
            mac_len: width,
            host_proof: None,
            security_level: level,
            counter: 0,
            option: 0,
            base_level: None,
            scp11: Some((scp11c, rules)),
        })
    }

    #[cfg(test)]
    fn with_challenge(
        version: u8,
        keys: [&[u8]; 3],
        host: &[u8],
        card: &[u8],
    ) -> Result<(Self, Vec<u8>)> {
        Self::with_option_and_challenge(version, keys, host, card, u8::from(host.len() == 16))
    }

    /// The platform supplies a fresh random card challenge of the negotiated width.
    pub fn with_option_and_challenge(
        version: u8,
        keys: [&[u8]; 3],
        host: &[u8],
        card: &[u8],
        option: u8,
    ) -> Result<(Self, Vec<u8>)> {
        if option & 1 != u8::from(host.len() == 16) || !matches!(option & !1, 0 | 0x20 | 0x60) {
            return Err(Sw::DATA);
        }
        if !matches!(host.len(), 8 | 16) || host.len() != card.len() {
            return Err(Sw::LENGTH);
        }
        let [kenc, kmac, kdek] = keys;
        if !matches!(kenc.len(), 16 | 24 | 32)
            || kmac.len() != kenc.len()
            || kdek.len() != kenc.len()
        {
            return Err(Sw::DATA);
        }
        let context = [host, card].concat();
        let mac_len = host.len();
        let mut mac = Zeroizing::new(vec![0; kmac.len()]);
        let mut enc = Zeroizing::new(vec![0; kenc.len()]);
        derive(kmac, 6, &mut mac, &context)?;
        derive(kenc, 4, &mut enc, &context)?;
        let mut card_proof = vec![0; mac_len];
        let mut host_proof = Zeroizing::new(vec![0; mac_len]);
        derive(&mac, 0, &mut card_proof, &context)?;
        derive(&mac, 1, &mut host_proof, &context)?;
        let mut rmac = Zeroizing::new(Vec::new());
        if option & 0x20 != 0 {
            rmac.resize(kmac.len(), 0);
            derive(kmac, 7, &mut rmac, &context)?;
        }
        let reply = [&[0; 10][..], &[version, 3, option], card, &card_proof].concat();
        Ok((
            Self {
                version,
                dek: DataEncryptionKey::new(kdek, 0xc8),
                mac,
                enc,
                chain: [0; 16],
                mac_len,
                host_proof: Some(host_proof),
                security_level: 0,
                counter: 0,
                option,
                rmac,
                base_level: None,
                scp11: None,
            },
            reply,
        ))
    }
    fn iv(&self, response: bool) -> Result<Vec<u8>> {
        let mut block = u128::from(self.counter).to_be_bytes();
        if response {
            block[0] = 0x80;
        }
        cbc(&self.enc, true, &[0; 16], &mut block)?;
        Ok(block.to_vec())
    }

    fn permits_level(&self, level: u8) -> bool {
        match level {
            0 | 1 | 3 => true,
            0x11 | 0x13 => self.option & 0x20 != 0,
            0x33 => self.option & 0x60 == 0x60,
            _ => false,
        }
    }
}

impl AraManagement for Session {
    fn is_scp11c(&self) -> bool {
        matches!(self.scp11, Some((true, _)))
    }

    fn authorize_domain_command(
        &self,
        profile: &vesta_card::CardProfile,
        aid: &[u8],
        header: [u8; 4],
        clear: &[u8],
        recipient: Option<&[u8]>,
    ) -> Result<()> {
        if self.security_level & 0x40 != 0 {
            let (scp11c, rules) = self.scp11.as_ref().ok_or(Sw::CONDITIONS)?;
            if !scp11c {
                // Single-byte SCP11 v1.3 options enable BF20 only for SCP11c.
                // Token-verified content management has its own authorization path.
                if matches!(header[1], 0xd8 | 0xe2 | 0xe4 | 0xe6 | 0xe8 | 0xf0 | 0xf2) {
                    return Err(Sw(0x6982));
                }
                return Ok(());
            }
            return crate::rules::authorize(
                rules.as_deref(),
                profile,
                aid,
                header,
                clear,
                recipient,
            );
        }
        Ok(())
    }

    fn command_mac_len(&self) -> usize {
        self.mac_len
    }

    fn current_security_level(&self) -> u8 {
        self.security_level
    }

    fn response_security_control(
        &mut self,
        ins: u8,
        p1: u8,
        p2: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        if self.scp11.is_some() {
            return Err(Sw::CONDITIONS);
        }
        let current = self.security_level;
        let next = match (ins, p1, p2) {
            (0x7a, 0x10 | 0x30, 1) => {
                if self.base_level.is_some()
                    || current & p1 == p1
                    || !self.permits_level((current & 3) | p1)
                {
                    return Err(Sw::CONDITIONS);
                }
                if !matches!(data, [n, value @ ..] if usize::from(*n) == value.len()) {
                    return Err(Sw::DATA);
                }
                current | p1
            }
            (0x78, 0, 3) if data.is_empty() => self.base_level.ok_or(Sw::CONDITIONS)?,
            (0x78, 0, 3) => return Err(Sw::DATA),
            _ => return Err(Sw::PARAM),
        };
        let reply = self.protect_response(Vec::new(), 0x9000)?;
        self.base_level = (ins == 0x7a).then_some(current);
        self.security_level = next;
        Ok(reply)
    }

    fn protect_response(&self, mut data: Vec<u8>, sw: u16) -> Result<Vec<u8>> {
        if self.security_level & 0x10 == 0 {
            return Ok(data);
        }
        if self.security_level & 0x20 != 0 && !data.is_empty() {
            let mut padded = Zeroizing::new(data);
            padded.push(0x80);
            let length = padded.len().next_multiple_of(16);
            padded.resize(length, 0);
            cbc(&self.enc, true, &self.iv(true)?, &mut padded)?;
            data = core::mem::take(&mut *padded);
        }
        let mac = cmac(
            &self.rmac,
            &[self.chain.as_slice(), &data, &sw.to_be_bytes()].concat(),
        )?;
        data.extend_from_slice(&mac[..self.mac_len]);
        Ok(data)
    }

    fn unwrap_scp03_keyset(
        &self,
        version: u8,
        fields: &[u8],
        width: usize,
        keys: &mut [u8],
    ) -> Result<[u8; 9]> {
        // PUT KEY P1 names the target SCP03 keys independently of SCP11a's ECKA key.
        if self.security_level & 0x81 != 0x81
            || self.is_scp11c()
            || (self.scp11.is_none() && version != 0 && version != self.version)
        {
            return Err(Sw(0x6982));
        }
        let dek = self.dek.for_operation(false)?;
        let (&new_version, mut fields) = fields.split_first().ok_or(Sw::DATA)?;
        if !(0x30..=0x3f).contains(&new_version)
            || !matches!(width, 16 | 24 | 32)
            || !keys.len().is_multiple_of(width)
            || !(1..=3).contains(&(keys.len() / width))
        {
            return Err(Sw::DATA);
        }
        let mut checks = [0; 9];
        for (key, check) in keys
            .chunks_exact_mut(width)
            .zip(checks.as_chunks_mut::<3>().0)
        {
            let [0x88, size, rest @ ..] = fields else {
                return Err(Sw::DATA);
            };
            let (component, rest) = rest.split_at_checked(usize::from(*size)).ok_or(Sw::DATA)?;
            // GP §11.8.2.3.3 allows block-aligned components without a length.
            // Amendment D §7.2.1 also defines an explicit clear-key length.
            let padded_size = width.next_multiple_of(16);
            let encrypted = match component {
                bytes if bytes.len() == width && width == padded_size => bytes,
                [length, bytes @ ..]
                    if usize::from(*length) == width && bytes.len() == padded_size =>
                {
                    bytes
                }
                _ => return Err(Sw::DATA),
            };
            let [3, a, b, c, next @ ..] = rest else {
                return Err(Sw::DATA);
            };
            *check = [*a, *b, *c];
            unwrap_aes_component(dek, encrypted, check, key)?;
            fields = next;
        }
        if !fields.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(checks)
    }

    fn open(&mut self, header: [u8; 4], protected: &[u8]) -> Result<Vec<u8>> {
        self.verify_command(header, protected, None)
    }

    fn open_application(
        &mut self,
        header: [u8; 4],
        protected: &[u8],
        extended: bool,
    ) -> Result<Vec<u8>> {
        if self.host_proof.is_some() || self.security_level & 1 == 0 {
            return Err(Sw(0x6982));
        }
        self.verify_command(header, protected, Some(extended))
    }

    fn sensitive_data(&self, data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
        if self.host_proof.is_some() || self.security_level & 0xc0 == 0 {
            return Err(Sw::CONDITIONS);
        }
        let dek = self.dek.for_operation(encrypt)?;
        // Amendment D §6.2.8: padding for application data is application specific.
        if data.is_empty() || !data.len().is_multiple_of(16) {
            return Err(Sw::LENGTH);
        }
        let mut result = data.to_vec();
        cbc(dek, encrypt, &[0; 16], &mut result)?;
        Ok(result)
    }
}

impl Session {
    fn verify_command(
        &mut self,
        mut header: [u8; 4],
        protected: &[u8],
        application_extended: Option<bool>,
    ) -> Result<Vec<u8>> {
        let security = Sw(0x6982);
        let length = u16::try_from(protected.len()).map_err(|_| Sw::LENGTH)?;
        let [hi, lo] = length.to_be_bytes();
        let encoded = [0, hi, lo];
        let application = application_extended.is_some();
        let lc = if hi == 0 && application_extended != Some(true) {
            &encoded[2..]
        } else if application_extended == Some(true)
            || !application && matches!(header[1], 0xe4 | 0xe6)
        {
            // GP §11.1.5.1: length of the complete secured DELETE or INSTALL command.
            &encoded[..]
        } else {
            return Err(Sw::LENGTH);
        };
        let (data, tag) =
            protected.split_at(protected.len().checked_sub(self.mac_len).ok_or(security)?);
        header[0] = if application {
            (header[0] & 0x90) | 4
        } else {
            0x84
        }; // Channel zero for the MAC calculation (Amendment D §6.2.4).
        let next = cmac(
            &self.mac,
            &[self.chain.as_slice(), &header, lc, data].concat(),
        )?;
        if !bool::from(tag.ct_eq(&next[..self.mac_len])) {
            return Err(security);
        }
        self.chain = next;
        if let Some(proof) = &self.host_proof {
            if header[1] != 0x82
                || !self.permits_level(header[2])
                || header[3] != 0
                || data.len() != self.mac_len
                || !bool::from(data.ct_eq(proof))
            {
                return Err(security);
            }
            self.host_proof = None;
            self.security_level = 0x80 | header[2];
            return Ok(Vec::new());
        }
        if !application
            && !(self.scp11.is_some() && matches!(header[1], 0x2a | 0x12))
            && !matches!(
                header[1],
                0x78 | 0x7a | 0xca | 0xd8 | 0xe2 | 0xe4 | 0xe6 | 0xe8 | 0xf0 | 0xf2
            )
        {
            return Err(security);
        }
        if self.security_level & 2 == 0 {
            return Ok(data.to_vec());
        }
        self.counter = self.counter.checked_add(1).ok_or(security)?;
        if data.is_empty() {
            return Ok(Vec::new());
        }
        if !data.len().is_multiple_of(16) {
            return Err(Sw::DATA);
        }
        let iv = self.iv(false)?;
        let mut plain = data.to_vec();
        cbc(&self.enc, false, &iv, &mut plain)?;
        let pad = plain.iter().rposition(|x| *x != 0).ok_or(Sw::DATA)?;
        if plain[pad] != 0x80 || plain.len() - pad > 16 {
            return Err(Sw::DATA);
        }
        plain.truncate(pad);
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scp11_import_checks_mac_width_and_session_keys() {
        for (width, sizes) in [
            (17, [16; 3]),
            (8, [15; 3]),
            (16, [16, 24, 16]),
            (8, [16, 16, 0]),
        ] {
            let session = Session::from_scp11(
                sizes.map(|n| Zeroizing::new(alloc::vec![0; n])),
                DataEncryptionKey::new(&[], 0),
                [0; 16],
                width,
                0,
                false,
                None,
            );
            assert!(matches!(session, Err(Sw::LENGTH)));
        }
    }
    fn bytes(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }
    #[test]
    fn pysim_scp03_s8_cmac_and_encryption() {
        // pySim tests/unittests/test_globalplatform.py, SCP03_Test_AES{128,192,256}_03.
        for (size, version, host, card, proof, auth, command) in [
            (
                16,
                0x30,
                "8e1552d0513c60f3",
                "30760cd2c47c1dd3",
                "95065fe5ead8a9d7",
                "fd4721a14d9b07003c451d2f8ae6bb21",
                "ca9c00f6713d79bc8baa642bdff51c3f6a4082d3bd9ad26c",
            ),
            (
                24,
                0x31,
                "69c65da8202bf19f",
                "b570a67be3844671",
                "7729d6dd3d2ec5b1",
                "65df4f1a356a887905466516d9e5b7c1",
                "d2c6fb477c5d4afe4fd4d21f17eff10d3578ec1774a12a2d",
            ),
            (
                32,
                0x32,
                "c6066990fc426e1d",
                "8682cd81bbd8919f",
                "2de3f2664581f118",
                "77c493b632edadaf865a1e64acc07ce9",
                "3ddaa60594963befaada3525b492ede23c2ab2c1ce3afe44",
            ),
        ] {
            let keys =
                [0, 16, 32].map(|base| (0..size).map(|i| base + i % 16).collect::<Vec<u8>>());
            let (mut session, reply) = Session::with_challenge(
                version,
                keys.each_ref().map(Vec::as_slice),
                &bytes(host),
                &bytes(card),
            )
            .unwrap();
            assert_eq!(&reply[21..], bytes(proof));
            session.open([0x84, 0x82, 3, 0], &bytes(auth)).unwrap();
            let protected = bytes(command);
            let header = [0x84, 0xe2, 0x91, 0];
            assert_eq!(
                session.open(header, &protected).unwrap(),
                bytes("bf3e035c015a")
            );
            assert_eq!(session.open(header, &protected), Err(Sw(0x6982)));
        }
    }

    #[test]
    fn pysim_scp03_s16_authenticates_and_protects_both_directions() {
        // pySim aa5048d, SCP03(s_mode=16), security level 0x33.
        let host = bytes("000102030405060708090a0b0c0d0e0f");
        let card = bytes("101112131415161718191a1b1c1d1e1f");
        for (width, proof, auth, query, response) in [
            (
                16,
                "656ab04634d1da9c5c70665259340852",
                "e10f25d48dce684a5b56eb04aef877b015ff03bcfcc2a4cd42b1f8981bf1e01e",
                "31eed0b04c6b1f351ea8c038ee09ad8bff1717229e742d85b2f592e59fb14b26",
                "1f8c0e6bbf67b8230ba42101161ae35fcda8547da6277bd7c4a739071c014f48",
            ),
            (
                24,
                "f7a58f47dff0360668e4a9d0545f0523",
                "addfea2f5a8d1438cd377b31f1cf3e19595ba01c63a1c62831d2c6b6b3e9f5be",
                "dc126c2e76bef46dfa6660df60b4aa070ce1a3ad602b2e2fb64afc1ca43052e6",
                "566a9971fb5fc99982d0aedd537290216ee746440bcd94bf8606a995b9ffc699",
            ),
            (
                32,
                "c387f24ef3a31cb9bce0024d0a7a2cb7",
                "f6af9d97b14aed25681a8ad5378df5b80b0bdeb9641038515b4e35f9da07d314",
                "6d14aee548f868528940c6267c0d5322f47f323bee4a86b06a7ae8d12f7b7678",
                "bd33e0f370388e0ec7ada604b109288d798834942914248e8f68851dde621ec7",
            ),
        ] {
            let keys =
                [0, 16, 32].map(|base| (0..width).map(|i| base + i % 16).collect::<Vec<_>>());
            let (mut session, reply) = Session::with_option_and_challenge(
                0x30,
                keys.each_ref().map(Vec::as_slice),
                &host,
                &card,
                0x61,
            )
            .unwrap();
            assert_eq!(
                reply,
                [
                    bytes("00000000000000000000300361"),
                    card.clone(),
                    bytes(proof)
                ]
                .concat()
            );
            session.open([0x84, 0x82, 0x33, 0], &bytes(auth)).unwrap();
            assert_eq!(
                session.open([0x84, 0xf2, 0x40, 2], &bytes(query)).unwrap(),
                bytes("4f00")
            );
            assert_eq!(
                session
                    .protect_response(bytes("e3049f700107"), 0x9000)
                    .unwrap(),
                bytes(response)
            );
        }
    }

    #[test]
    fn pysim_response_protection_with_long_aes_keys() {
        // pySim tests/unittests/test_globalplatform.py, AES192_11 and AES256_33.
        let response = bytes("bf3e125a1089882119900000000000000000000005");
        for (width, version, level, host, card, auth, command, expected) in [
            (
                24,
                0x31,
                0x11,
                "7396430b768b085b",
                "8cfc23522ffdbf1e",
                "2145ed30b146f5db252fb7e624cec244",
                "bf3e035c015aff42cf801d143944",
                "bf3e125a1089882119900000000000000000000005162fbd33e04940a9",
            ),
            (
                32,
                0x32,
                0x33,
                "97b2055fe58599fd",
                "a8439a22cedf045f",
                "508a0fd959d2e547c6b33154a6be2057",
                "7a5ef717eaf1e135ae92fe54429d0e465decda65f5fe5aea",
                "ea90dbfa648a67c5eb6abc57f8530b97d0cd5647c5e8732016b55203b078dd2ace7f8bc5d1c1cd99",
            ),
        ] {
            let keys =
                [0, 16, 32].map(|base| (0..width).map(|i| base + i % 16).collect::<Vec<_>>());
            let (mut session, _) = Session::with_option_and_challenge(
                version,
                keys.each_ref().map(Vec::as_slice),
                &bytes(host),
                &bytes(card),
                0x60,
            )
            .unwrap();
            session.open([0x84, 0x82, level, 0], &bytes(auth)).unwrap();
            assert_eq!(
                session
                    .open([0x84, 0xe2, 0x91, 0], &bytes(command))
                    .unwrap(),
                bytes("bf3e035c015a")
            );
            assert_eq!(
                session.protect_response(response.clone(), 0x9000).unwrap(),
                bytes(expected)
            );
        }
    }

    #[test]
    fn reassembled_install_verifies_the_final_header_and_three_byte_lc() {
        // Build a sender's S8 command with an explicit protected Lc of 0x0108.
        let mut session = Session {
            version: 0x30,
            dek: DataEncryptionKey::new(&[0x29; 16], 0xc8),
            mac: Zeroizing::new(vec![0x18; 16]),
            enc: Zeroizing::new(vec![0x23; 16]),
            chain: [0x12; 16],
            mac_len: 8,
            host_proof: None,
            security_level: 0x81,
            counter: 0,
            option: 0,
            rmac: Default::default(),
            base_level: None,
            scp11: None,
        };
        let payload = vec![0x51; 256];
        let header = [0x84, 0xe6, 2, 0];
        let sender_input = [&session.chain[..], &header, &[0, 1, 8], &payload].concat();
        let mac = cmac(&session.mac, &sender_input).unwrap();
        let protected = [&payload[..], &mac[..8]].concat();
        assert_eq!(session.open(header, &protected).unwrap(), payload);
    }
}
