//! TS 33.246 §6.4. The BM-SC transports keys in pre-shared-key MIKEY messages.
use crate::der::Result;
use openssl::{hash::MessageDigest, memcmp, pkey::PKey, sign::Signer, symm};
use vesta_card::Sw;
use zeroize::Zeroizing;

const EXTENSION: u8 = 21;
const KEMAC: u8 = 1;
const TIMESTAMP: u8 = 5;
const ID: u8 = 6;
const VERIFY: u8 = 9;
const POLICY: u8 = 10;
const RAND: u8 = 11;
const STORE: Sw = super::super::STORE;

fn take<'a>(input: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (field, rest) = input.split_at_checked(n).ok_or(Sw::DATA)?;
    *input = rest;
    Ok(field)
}

fn octet(input: &mut &[u8]) -> Result<u8> {
    Ok(take(input, 1)?[0])
}

fn sized<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = u16::from_be_bytes(fixed(input)?);
    take(input, n.into())
}

fn fixed<const N: usize>(input: &mut &[u8]) -> Result<[u8; N]> {
    take(input, N)?.try_into().map_err(|_| Sw::DATA)
}

struct Chain<'a> {
    next: u8,
    body: &'a [u8],
}

impl<'a> Chain<'a> {
    fn next_kind(&mut self) -> Result<u8> {
        // Unknown general extensions are opaque and remain in the authenticated message.
        while self.next == EXTENSION && self.body.get(1) != Some(&3) {
            self.next = octet(&mut self.body)?;
            octet(&mut self.body)?;
            sized(&mut self.body)?;
        }
        Ok(self.next)
    }

    fn payload(&mut self, kind: u8) -> Result<()> {
        if self.next_kind()? != kind {
            return Err(Sw::DATA);
        }
        self.next = octet(&mut self.body)?;
        Ok(())
    }

    fn identity(&mut self, responder: bool) -> Result<&'a [u8]> {
        self.payload(ID)?;
        let kind = octet(&mut self.body)?;
        let value = sized(&mut self.body)?;
        // TS 33.246 ignores the initiator ID type. Both ID strings are UTF-8.
        if responder && kind != 0 || value.is_empty() || core::str::from_utf8(value).is_err() {
            return Err(Sw::DATA);
        }
        Ok(value)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Ids<'a> {
    pub initiator: &'a [u8],
    pub responder: &'a [u8],
}

pub(super) enum Delivery<'a> {
    Service {
        ids: Ids<'a>,
        random: &'a [u8],
        acknowledge: bool,
        streaming: bool,
    },
    Traffic {
        sequence: u16,
    },
}

pub(super) struct Message<'a> {
    pub domain: [u8; 3],
    pub service_id: [u8; 4],
    pub timestamp: u32,
    pub delivery: Delivery<'a>,
    csb: [u8; 4],
    authenticated: &'a [u8],
    mac: &'a [u8],
    ciphertext: &'a [u8],
}

fn identifier<const N: usize>(input: &mut &[u8], kind: u8) -> Result<[u8; N]> {
    if take(input, 2)? != [kind, N as u8] {
        return Err(Sw::DATA);
    }
    fixed(input)
}

impl<'a> Message<'a> {
    pub fn parse(packet: &'a [u8], service: bool) -> Result<Self> {
        let mut body = packet;
        if take(&mut body, 2)? != [1, 0] {
            return Err(Sw::DATA);
        }
        let next = octet(&mut body)?;
        let flags = octet(&mut body)?;
        let csb = fixed(&mut body)?;
        let policy = match take(&mut body, 2)? {
            [0, 1] => None, // RFC 4563 empty map (download or MTK delivery).
            [1, 0] if service => Some(take(&mut body, 9)?[0]), // RFC 3830 SRTP-ID.
            _ => return Err(Sw::DATA),
        };
        if flags != 0 && !(service && flags == 0x80) {
            return Err(Sw::DATA);
        }
        let mut chain = Chain { next, body };
        chain.payload(EXTENSION)?;
        if octet(&mut chain.body)? != 3 {
            return Err(Sw::DATA);
        }
        let mut ids = sized(&mut chain.body)?;
        let domain = identifier(&mut ids, 0)?;
        let service_id = identifier(&mut ids, 1)?;
        let sequence = if service {
            None
        } else {
            Some(u16::from_be_bytes(identifier(&mut ids, 2)?))
        };
        if !ids.is_empty() {
            return Err(Sw::DATA);
        }
        chain.payload(TIMESTAMP)?;
        if octet(&mut chain.body)? != 2 {
            return Err(Sw::DATA);
        }
        let timestamp = u32::from_be_bytes(fixed(&mut chain.body)?);
        let delivery = if let Some(sequence) = sequence {
            Delivery::Traffic { sequence }
        } else {
            chain.payload(RAND)?;
            let len = octet(&mut chain.body)?;
            if len < 16 {
                return Err(Sw::DATA);
            }
            let random = take(&mut chain.body, len.into())?;
            let ids = Ids {
                initiator: chain.identity(false)?,
                responder: chain.identity(true)?,
            };
            if chain.next_kind()? == POLICY {
                chain.payload(POLICY)?;
                let number = octet(&mut chain.body)?;
                if Some(number) != policy || octet(&mut chain.body)? != 0 {
                    return Err(Sw::DATA);
                }
                // Applying SRTP parameters is the ME's responsibility.
                sized(&mut chain.body)?;
            }
            Delivery::Service {
                ids,
                random,
                acknowledge: flags != 0,
                streaming: policy.is_some(),
            }
        };
        chain.payload(KEMAC)?;
        if chain.next != 0 || octet(&mut chain.body)? != 1 {
            return Err(Sw::DATA);
        }
        let ciphertext = sized(&mut chain.body)?;
        if octet(&mut chain.body)? != 1 || chain.body.len() != 20 {
            return Err(Sw::DATA);
        }
        Ok(Self {
            domain,
            service_id,
            timestamp,
            delivery,
            csb,
            ciphertext,
            authenticated: &packet[..packet.len() - 20],
            mac: chain.body,
        })
    }

    fn derive<const N: usize>(
        &self,
        secret: &[u8],
        random: &[u8],
        constant: u32,
    ) -> Result<Zeroizing<[u8; N]>> {
        // All three transforms need at most one 160-bit P-function output per
        // 256-bit input chunk (RFC 3830 §§4.1.2, 4.1.4).
        const { assert!(N <= 20) };
        let label = [&constant.to_be_bytes()[..], &[0xff], &self.csb, random].concat();
        let mut result = Zeroizing::new([0; N]);
        for part in secret.chunks(32) {
            let first = mac(part, &[&label])?;
            let block = mac(part, &[first.as_slice(), &label])?;
            for (byte, derived) in result.iter_mut().zip(block.iter()) {
                *byte ^= derived;
            }
        }
        Ok(result)
    }

    pub fn authenticate(&self, secret: &[u8], random: &[u8]) -> Result<Zeroizing<[u8; 20]>> {
        let key = self.derive::<20>(secret, random, 0x2d22ac75)?;
        let expected = mac(key.as_slice(), &[self.authenticated])?;
        if !memcmp::eq(expected.as_slice(), self.mac) {
            return Err(Sw(0x9862));
        }
        Ok(key)
    }

    pub fn decrypt(&self, secret: &[u8], random: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let key = self.derive::<16>(secret, random, 0x150533e1)?;
        let salt = self.derive::<14>(secret, random, 0x29b88916)?;
        let mut iv = Zeroizing::new([0u8; 16]);
        iv[2..6].copy_from_slice(&self.csb);
        iv[10..14].copy_from_slice(&self.timestamp.to_be_bytes());
        for (byte, mask) in iv.iter_mut().zip(salt.iter()) {
            *byte ^= mask;
        }
        symm::decrypt(
            symm::Cipher::aes_128_ctr(),
            key.as_slice(),
            Some(iv.as_slice()),
            self.ciphertext,
        )
        .map(Zeroizing::new)
        .map_err(|_| STORE)
    }

    pub fn verification(&self, key: &[u8], ids: Ids<'_>) -> Result<Vec<u8>> {
        let time = self.timestamp.to_be_bytes();
        let mut out = vec![1, 1, TIMESTAMP, 0];
        out.extend(self.csb);
        out.extend([0, 1, ID, 2]);
        out.extend(time);
        out.extend([VERIFY, 0]);
        out.extend(
            u16::try_from(ids.responder.len())
                .map_err(|_| Sw::DATA)?
                .to_be_bytes(),
        );
        out.extend(ids.responder);
        out.extend([0, 1]);
        let verification = mac(key, &[&out, ids.initiator, ids.responder, &time])?;
        out.extend_from_slice(&verification);
        Ok(out)
    }
}

fn mac(key: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>> {
    let key = PKey::hmac(key).map_err(|_| STORE)?;
    let mut signer = Signer::new(MessageDigest::sha1(), &key).map_err(|_| STORE)?;
    for part in parts {
        signer.update(part).map_err(|_| STORE)?;
    }
    signer.sign_to_vec().map(Zeroizing::new).map_err(|_| STORE)
}

pub(super) struct ServiceKey<'a> {
    pub key: &'a [u8],
    pub lower: u16,
    pub upper: u16,
}

impl<'a> ServiceKey<'a> {
    pub fn parse(mut data: &'a [u8]) -> Result<Self> {
        if take(&mut data, 2)? != [0, 0x22] {
            return Err(Sw::DATA);
        }
        let key = sized(&mut data)?;
        if !key.is_empty() && key.len() < 16 || octet(&mut data)? != 2 {
            return Err(Sw::DATA);
        }
        let lower = u16::from_be_bytes(fixed(&mut data)?);
        if octet(&mut data)? != 2 {
            return Err(Sw::DATA);
        }
        let upper = u16::from_be_bytes(fixed(&mut data)?);
        if upper == u16::MAX || !data.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(Self { key, lower, upper })
    }
}

pub(super) fn traffic_key(mut data: &[u8], streaming: bool) -> Result<Vec<u8>> {
    if take(&mut data, 2)? != [0, if streaming { 0x30 } else { 0 }] {
        return Err(Sw::DATA);
    }
    let key = sized(&mut data)?;
    if !matches!(key.len(), 16 | 24 | 32) {
        return Err(Sw::DATA);
    }
    let salt = if streaming {
        let salt = sized(&mut data)?;
        if salt.len() != 14 {
            return Err(Sw::DATA);
        }
        salt
    } else {
        &[]
    };
    if !data.is_empty() {
        return Err(Sw::DATA);
    }
    Ok([key, salt].concat())
}
