//! Java Card Signature engines for HMAC, AES-CMAC, CBC-MAC and ISO 9797-1 algorithm 3. Only the algorithm, mode and key reference
//! survive reset. RustCrypto holds bounded incremental state outside transactions.
use super::{
    secret_key, util, Error, ExceptionClass, Execution, HeapArray, HeapObject, MethodType, Value,
    MAX_OBJECTS,
};
use alloc::{boxed::Box, vec};
use hmac::digest::DynDigest;
use hmac::{HmacReset, KeyInit};
use subtle::ConstantTimeEq;
use util::UtilError;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Method {
    New,
    NewParts,
    Open,
    Close,
    Algorithm,
    Digest,
    Cipher,
    Padding,
    Length,
    Init,
    InitParams,
    Update,
    Sign,
    Verify,
    InitialDigest,
    SignHash,
    VerifyHash,
}

impl Method {
    pub(super) fn resolve(op: u8, kind: u8, token: u8, once: bool) -> Result<Self, Error> {
        Ok(match (op, kind, token) {
            (0x8d, 6, 0) if once => Self::Open,
            (0x8b, 3, 14) if once => Self::Close,
            (0x8d, 6, 0) => Self::New,
            (0x8d, 6, 2) if !once => Self::NewParts,
            (0x8b, 3, 1..=13) => [
                Self::Algorithm,
                Self::Length,
                Self::Init,
                Self::InitParams,
                Self::Sign,
                Self::Update,
                Self::Verify,
                Self::InitialDigest,
                Self::SignHash,
                Self::VerifyHash,
                Self::Digest,
                Self::Cipher,
                Self::Padding,
            ][usize::from(token - 1)],
            _ => return Err(Error::Unsupported),
        })
    }

    pub(super) fn factory(self) -> bool {
        matches!(self, Self::New | Self::NewParts | Self::Open)
    }

    pub(super) fn arguments(
        self,
        owner: u16,
    ) -> impl ExactSizeIterator<Item = MethodType> + DoubleEndedIterator {
        use MethodType::{Buffer, Helper, Interface, Short};
        let mut types = [Short; 7];
        types[0] = Helper(owner);
        let params: &[MethodType] = match self {
            Self::Open => &[Short, Short, Short],
            Self::New => &[Short, Short],
            Self::NewParts => &[Short, Short, Short, Short],
            Self::Init => &[Interface(owner & 0xff00), Short],
            Self::InitParams => &[Interface(owner & 0xff00), Short, Buffer, Short, Short],
            Self::Update => &[Buffer, Short, Short],
            Self::Sign | Self::SignHash => &[Buffer, Short, Short, Buffer, Short],
            Self::Verify | Self::VerifyHash | Self::InitialDigest => {
                &[Buffer, Short, Short, Buffer, Short, Short]
            }
            _ => &[],
        };
        let start = usize::from(!self.factory());
        let end = start + params.len();
        types[start..end].copy_from_slice(params);
        types.into_iter().take(end)
    }

    pub(super) fn result(self, owner: u16) -> Option<MethodType> {
        match self {
            Self::New | Self::NewParts | Self::Open => Some(MethodType::Helper(owner)),
            Self::Init | Self::InitParams | Self::Update | Self::InitialDigest | Self::Close => {
                None
            }
            _ => Some(MethodType::Short),
        }
    }

    pub(super) fn invoke(
        self,
        owner: u16,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<Value>, UtilError> {
        use Value::Short;
        if self.factory() {
            let algorithm = match args {
                [Short(id), Short(0)] => algorithm(*id),
                [Short(digest), Short(cipher), Short(padding)]
                | [Short(digest), Short(cipher), Short(padding), Short(0)] => ALGORITHMS
                    .iter()
                    .find(|a| a.parts == [*digest, *cipher, *padding]),
                _ => None,
            };
            let Some(algorithm) = algorithm else {
                return crypto_error(cx, 3);
            };
            let object = HeapObject {
                class: Some(owner & 0xff00 | 15),
                fields: vec![algorithm.id.into(), 0.into(), 0.into()],
                ..Default::default()
            };
            if self == Self::Open {
                return cx.open_crypto(super::one_shot_crypto::Kind::Signature, object, None);
            }
            if cx.objects.len() >= MAX_OBJECTS || cx.remaining_heap_bytes() < 3 * size_of::<i16>() {
                cx.raise_with_reason(ExceptionClass::System, 5);
                return Ok(None);
            }
            let id = cx.objects.len();
            cx.objects.push(object);
            return Ok(Some(Value::Object(id)));
        }
        match args {
            [Value::OneShotCrypto(handle), rest @ ..] => cx.invoke_crypto(
                *handle,
                self == Self::Close,
                self == Self::Update,
                rest.first()
                    .copied()
                    .filter(|_| matches!(self, Self::Init | Self::InitParams)),
                |cx, id| self.invoke_instance(owner & 0xff00 | 15, cx, id, rest),
            ),
            [Value::Object(id), rest @ ..] => self.invoke_instance(owner, cx, *id, rest),
            [Value::Null, ..] => Err(UtilError::Raised(ExceptionClass::NullPointer)),
            _ => Err(UtilError::InvalidArguments),
        }
    }

    fn invoke_instance(
        self,
        owner: u16,
        cx: &mut Execution<'_>,
        id: usize,
        rest: &[Value],
    ) -> Result<Option<Value>, UtilError> {
        use Value::Short;
        let obj = cx
            .objects
            .get(id)
            .filter(|obj| obj.class == Some(owner))
            .ok_or(UtilError::InvalidArguments)?;
        let [algorithm_id, mode, key_ref] = obj.fields.as_slice() else {
            return Err(UtilError::InvalidArguments);
        };
        let algorithm = algorithm(algorithm_id.get()).ok_or(UtilError::InvalidArguments)?;
        let mode = mode.get();
        let size = algorithm.tag_length;
        match self {
            Self::Algorithm => return Ok(Some(Short(algorithm.id))),
            Self::Digest => return Ok(Some(Short(algorithm.parts[0]))),
            Self::Cipher => return Ok(Some(Short(algorithm.parts[1]))),
            Self::Padding => return Ok(Some(Short(algorithm.parts[2]))),
            Self::InitParams if algorithm.cbc_block_size().is_none() => return crypto_error(cx, 1),
            Self::InitialDigest => return crypto_error(cx, 5),
            Self::Init | Self::InitParams => {
                let [key, Short(direction), params @ ..] = rest else {
                    return Err(UtilError::InvalidArguments);
                };
                let key = match key {
                    Value::Object(i) => *i,
                    Value::Null => return Err(UtilError::Raised(ExceptionClass::NullPointer)),
                    _ => return crypto_error(cx, 1),
                };
                if !matches!(direction, 1 | 2)
                    || cx.objects[key].class
                        != Some(owner & 0xff00 | u16::from(algorithm.key_class()))
                {
                    return crypto_error(cx, 1);
                }
                let bytes = material(cx, key, algorithm.key_class())?;
                if bytes.is_empty() {
                    return crypto_error(cx, 2);
                }
                if algorithm.retail_mac() && bytes.len() != 16 {
                    return crypto_error(cx, 1);
                }
                let state = if let [iv, Short(off), Short(len)] = params {
                    if Some(*len) != algorithm.cbc_block_size() {
                        return crypto_error(cx, 1);
                    }
                    let src = util::read(*iv, cx.buffer, cx.arrays)?;
                    let iv = &src[util::range(*off, *len, src.len())?];
                    Some(cbc_mac(algorithm, bytes, iv)?)
                } else {
                    None
                };
                obj.fields[1].set(*direction);
                key_ref.set((key + 1) as i16);
                cx.objects[id].mac = state;
                cx.dirty.set(true);
                return Ok(None);
            }
            _ => (),
        }
        if mode == 0
            || (matches!(self, Self::Sign | Self::SignHash) && mode != 1)
            || (matches!(self, Self::Verify | Self::VerifyHash) && mode != 2)
        {
            return crypto_error(cx, 4);
        }
        let key = usize::try_from(key_ref.get())
            .ok()
            .and_then(|v| v.checked_sub(1))
            .ok_or(UtilError::InvalidArguments)?;
        let key_bytes = material(cx, key, algorithm.key_class())?;
        if key_bytes.is_empty() {
            return crypto_error(cx, 2);
        }
        if self == Self::Length {
            return Ok(Some(Short(size)));
        }
        if matches!(self, Self::SignHash | Self::VerifyHash) {
            cx.objects[id].mac = None;
            return crypto_error(cx, 5);
        }
        let [src, Short(off), Short(len), output @ ..] = rest else {
            return Err(UtilError::InvalidArguments);
        };
        let data = util::read(*src, cx.buffer, cx.arrays)?;
        let data = &data[util::range(*off, *len, data.len())?];
        // Validate even an overlapping destination before consuming input.
        let target = match output {
            [] => None,
            [dst, Short(at), tail @ ..] => {
                let length = match tail {
                    [] => size,
                    [Short(n)] => *n,
                    _ => return Err(UtilError::InvalidArguments),
                };
                let bytes = util::read(*dst, cx.buffer, cx.arrays)?;
                if self == Self::Sign && matches!(dst, Value::Array(i,_) if cx.arrays[*i].read_only)
                {
                    return Err(UtilError::Raised(ExceptionClass::Security));
                }
                Some((*dst, util::range(*at, length, bytes.len())?))
            }
            _ => return Err(UtilError::InvalidArguments),
        };
        // Materialize a stream on first use, including the first call after reset.
        let fresh = obj
            .mac
            .is_none()
            .then(|| engine(algorithm, key_bytes))
            .transpose()?;
        let slot = &mut cx.objects[id].mac;
        if let Some(new) = fresh {
            *slot = Some(new);
        }
        let mac = slot.as_mut().ok_or(UtilError::InvalidArguments)?;
        mac.absorb(data);
        let Some((dst, span)) = target else {
            return Ok(None);
        };
        let mut tag = [0; 64];
        let tag = &mut tag[..size as usize];
        let complete = mac.finish(tag);
        *slot = None;
        if !complete {
            return crypto_error(cx, 5);
        }
        if self == Self::Verify {
            let expected = &util::read(dst, cx.buffer, cx.arrays)?[span];
            return Ok(Some(Short(i16::from(bool::from(tag.ct_eq(expected))))));
        }
        util::write(dst, cx.buffer, cx.arrays)?[span.clone()].copy_from_slice(tag);
        cx.record_mutation(util::mutation(dst, span, false));
        Ok(Some(Short(size)))
    }
}

const AES_CBC_MAC: i16 = 18;
const AES_CMAC: i16 = 49;

struct Algorithm {
    id: i16,
    // Java Card Signature factory parameters: digest, cipher and padding.
    parts: [i16; 3],
    tag_length: i16,
}

impl Algorithm {
    const fn hmac(id: i16, digest: i16, tag_length: i16) -> Self {
        Self {
            id,
            parts: [digest, 7, 0],
            tag_length,
        }
    }

    const fn des(id: i16, cipher: i16, padding: i16, tag_length: i16) -> Self {
        Self {
            id,
            parts: [0, cipher, padding],
            tag_length,
        }
    }

    fn retail_mac(&self) -> bool {
        matches!(self.id, 19 | 20 | 47 | 48)
    }

    fn cbc_block_size(&self) -> Option<i16> {
        match self.id {
            1..=8 | 19 | 20 | 47 | 48 => Some(8),
            AES_CBC_MAC => Some(16),
            _ => None,
        }
    }

    fn key_class(&self) -> u8 {
        match self.id {
            1..=8 | 19 | 20 | 47 | 48 => 10,
            AES_CBC_MAC | AES_CMAC => 20,
            _ => 23,
        }
    }
}

const ALGORITHMS: &[Algorithm] = &[
    Algorithm::des(1, 1, 1, 4),
    Algorithm::des(2, 2, 1, 8),
    Algorithm::des(3, 1, 2, 4),
    Algorithm::des(4, 2, 2, 8),
    Algorithm::des(5, 1, 3, 4),
    Algorithm::des(6, 2, 3, 8),
    Algorithm::des(7, 1, 6, 4),
    Algorithm::des(8, 2, 6, 8),
    Algorithm::des(19, 1, 5, 4),
    Algorithm::des(20, 2, 5, 8),
    Algorithm::des(47, 1, 4, 4),
    Algorithm::des(48, 2, 4, 8),
    Algorithm::hmac(24, 1, 20),
    Algorithm::hmac(25, 4, 32),
    Algorithm::hmac(26, 5, 48),
    Algorithm::hmac(27, 6, 64),
    Algorithm::hmac(28, 2, 16),
    Algorithm::hmac(29, 3, 20),
    Algorithm {
        id: AES_CBC_MAC,
        parts: [0, 6, 1],
        tag_length: 16,
    },
    Algorithm {
        id: AES_CMAC,
        parts: [0, 10, 3],
        tag_length: 16,
    },
];

fn algorithm(id: i16) -> Option<&'static Algorithm> {
    ALGORITHMS.iter().find(|a| a.id == id)
}

pub(crate) trait MacStream: Send {
    fn absorb(&mut self, bytes: &[u8]);
    fn finish(&mut self, output: &mut [u8]) -> bool;
}

impl<M: DynDigest + Send> MacStream for M {
    fn absorb(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
    fn finish(&mut self, output: &mut [u8]) -> bool {
        self.finalize_into_reset(output).is_ok()
    }
}

struct CbcMac<C> {
    cipher: C,
    chain: zeroize::Zeroizing<[u8; 16]>,
    offset: usize,
    has_block: bool,
    padding: i16,
}

impl<C: aes::cipher::KeyInit> CbcMac<C> {
    fn new(key: &[u8], iv: &[u8], padding: i16) -> Result<Self, UtilError> {
        let mut chain = zeroize::Zeroizing::new([0; 16]);
        chain
            .get_mut(..iv.len())
            .ok_or(UtilError::InvalidArguments)?
            .copy_from_slice(iv);
        Ok(Self {
            cipher: C::new_from_slice(key).map_err(|_| UtilError::InvalidArguments)?,
            chain,
            padding,
            offset: 0,
            has_block: false,
        })
    }
}

impl<C: aes::cipher::BlockCipherEncrypt + Send> MacStream for CbcMac<C> {
    fn absorb(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let count = bytes.len().min(C::block_size() - self.offset);
            let (head, rest) = bytes.split_at(count);
            for (dst, b) in self.chain[self.offset..].iter_mut().zip(head) {
                *dst ^= b;
            }
            bytes = rest;
            self.offset += count;
            if self.offset == C::block_size() {
                self.cipher.encrypt_block(
                    (&mut self.chain[..C::block_size()])
                        .try_into()
                        .expect("exact cipher block"),
                );
                self.offset = 0;
                self.has_block = true;
            }
        }
    }
    fn finish(&mut self, output: &mut [u8]) -> bool {
        let length = C::block_size() - self.offset;
        let mut pad = [0; 16];
        match self.padding {
            1 if self.offset != 0 || !self.has_block => return false,
            1 => (),
            2 | 4 if self.offset == 0 && self.has_block => (),
            2 | 4 => self.absorb(&pad[..length]),
            3 | 5 => {
                pad[0] = 0x80;
                self.absorb(&pad[..length]);
            }
            6 => {
                pad[..length].fill(length as u8);
                self.absorb(&pad[..length]);
            }
            _ => return false,
        }
        output.copy_from_slice(&self.chain[..output.len()]);
        true
    }
}

/// ISO 9797-1 algorithm 3 uses single DES for the CBC pass and a final
/// decrypt/encrypt transform with the two halves of a double-length key.
struct RetailMac {
    cbc: CbcMac<des::Des>,
    second: des::Des,
}

impl MacStream for RetailMac {
    fn absorb(&mut self, input: &[u8]) {
        self.cbc.absorb(input);
    }

    fn finish(&mut self, output: &mut [u8]) -> bool {
        use des::cipher::{BlockCipherDecrypt, BlockCipherEncrypt};
        let mut full = zeroize::Zeroizing::new([0; 8]);
        if !self.cbc.finish(&mut full[..]) {
            return false;
        }
        self.second.decrypt_block((&mut *full).into());
        self.cbc.cipher.encrypt_block((&mut *full).into());
        output.copy_from_slice(&full[..output.len()]);
        true
    }
}

/// ISO 9797-1 algorithm 3 with method 1 padding, as used by TS 102 484 §7.3.
pub fn retail_mac_method_1(key: &[u8; 16], data: &[u8]) -> Option<[u8; 8]> {
    retail_checksum(key, data, 2)
}

/// GP Appendix B.1.2.2 uses ISO 9797-1 algorithm 3 with method 2 padding.
pub(crate) fn verify_retail_mac(key: &[u8; 16], data: &[u8], tag: &[u8]) -> bool {
    retail_mac_method_2(key, data).is_some_and(|value| bool::from(value.ct_eq(tag)))
}

pub(crate) fn retail_mac_method_2(key: &[u8; 16], data: &[u8]) -> Option<[u8; 8]> {
    retail_checksum(key, data, 3)
}

fn retail_checksum(key: &[u8; 16], data: &[u8], padding: i16) -> Option<[u8; 8]> {
    use des::cipher::KeyInit;
    let mut mac = RetailMac {
        cbc: CbcMac::new(&key[..8], &[], padding).ok()?,
        second: des::Des::new_from_slice(&key[8..]).ok()?,
    };
    let mut result = [0; 8];
    mac.absorb(data);
    mac.finish(&mut result).then_some(result)
}

fn cbc_mac(alg: &Algorithm, key: &[u8], iv: &[u8]) -> Result<Box<dyn MacStream>, UtilError> {
    use aes::cipher::KeyInit;
    let padding = alg.parts[2];
    if alg.retail_mac() {
        let (left, right) = key.split_at_checked(8).ok_or(UtilError::InvalidArguments)?;
        return Ok(Box::new(RetailMac {
            cbc: CbcMac::new(left, iv, padding)?,
            second: des::Des::new_from_slice(right).map_err(|_| UtilError::InvalidArguments)?,
        }));
    }
    Ok(match (alg.key_class(), key.len()) {
        (10, 8) => Box::new(CbcMac::<des::Des>::new(key, iv, padding)?),
        (10, 16) => Box::new(CbcMac::<des::TdesEde2>::new(key, iv, padding)?),
        (10, 24) => Box::new(CbcMac::<des::TdesEde3>::new(key, iv, padding)?),
        (20, 16) => Box::new(CbcMac::<aes::Aes128>::new(key, iv, padding)?),
        (20, 24) => Box::new(CbcMac::<aes::Aes192>::new(key, iv, padding)?),
        (20, 32) => Box::new(CbcMac::<aes::Aes256>::new(key, iv, padding)?),
        _ => return Err(UtilError::InvalidArguments),
    })
}

fn engine(alg: &Algorithm, key: &[u8]) -> Result<Box<dyn MacStream>, UtilError> {
    macro_rules! engine {
        ($mac:ty) => {
            Box::new(<$mac>::new_from_slice(key).map_err(|_| UtilError::InvalidArguments)?)
        };
    }
    Ok(match alg.id {
        24 => engine!(HmacReset<sha1::Sha1>),
        25 => engine!(HmacReset<sha2::Sha256>),
        26 => engine!(HmacReset<sha2::Sha384>),
        27 => engine!(HmacReset<sha2::Sha512>),
        28 => engine!(HmacReset<md5::Md5>),
        29 => engine!(HmacReset<ripemd::Ripemd160>),
        1..=8 | 19 | 20 | 47 | 48 | AES_CBC_MAC => return cbc_mac(alg, key, &[]),
        AES_CMAC => match key.len() {
            16 => engine!(cmac::Cmac<aes::Aes128>),
            24 => engine!(cmac::Cmac<aes::Aes192>),
            32 => engine!(cmac::Cmac<aes::Aes256>),
            _ => return Err(UtilError::InvalidArguments),
        },
        _ => return Err(UtilError::InvalidArguments),
    })
}

fn crypto_error(cx: &mut Execution<'_>, reason: u16) -> Result<Option<Value>, UtilError> {
    cx.raise_with_reason(ExceptionClass::Crypto, reason);
    Ok(None)
}

// Only Signature objects carry a MAC. Their third persistent field identifies
// the key object and follows heap compaction like any other object reference.
pub(super) fn invalidate_key(objects: &mut [HeapObject], key: usize) {
    for obj in objects {
        if obj.mac.is_some() && obj.fields[2].get() == (key + 1) as i16 {
            obj.mac = None;
        }
    }
}

pub(super) fn key_array(obj: &HeapObject, objects: &[HeapObject]) -> Option<usize> {
    let key = usize::try_from(obj.fields.get(2)?.get())
        .ok()?
        .checked_sub(1)?;
    objects.get(key)?.private_bytes()
}

pub(crate) fn clear_deselect(objects: &mut [HeapObject], arrays: &[HeapArray]) {
    for index in 0..objects.len() {
        let obj = &objects[index];
        if obj.mac.is_some()
            && key_array(obj, objects)
                .and_then(|id| arrays.get(id))
                .is_some_and(|a| a.lifetime == super::Lifetime::Deselect)
        {
            objects[index].mac = None;
        }
    }
}

fn material<'a>(cx: &'a Execution<'_>, id: usize, key_class: u8) -> Result<&'a [u8], UtilError> {
    let data = cx
        .objects
        .get(id)
        .and_then(HeapObject::private_bytes)
        .and_then(|i| cx.arrays.get(i))
        .ok_or(UtilError::InvalidArguments)?;
    let (used, bytes) =
        secret_key::key_parts(key_class, &data.bytes).ok_or(UtilError::InvalidArguments)?;
    Ok(&bytes[..used])
}

pub(super) fn validate(obj: &HeapObject, objects: &[HeapObject], package: u8) -> Result<(), Error> {
    let [id, mode, key] = obj.fields.as_slice() else {
        return Err(Error::Encoding);
    };
    let algorithm = algorithm(id.get()).ok_or(Error::Encoding)?;
    match (mode.get(), key.get()) {
        (0, 0) => Ok(()),
        (1 | 2, n @ 1..)
            if objects.get(n as usize - 1).and_then(|o| o.class)
                == Some(u16::from_be_bytes([package, algorithm.key_class()])) =>
        {
            Ok(())
        }
        _ => Err(Error::Encoding),
    }
}
