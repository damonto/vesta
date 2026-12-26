//! Symmetric ciphers retain only the key reference and mode across card resets.
//! CBC chaining and partial blocks occupy private CLEAR_ON_RESET storage.
use super::{
    util, ArrayKind, Error, ExceptionClass, Execution, HeapArray, HeapObject, Lifetime, MethodType,
    Value, MAX_OBJECTS,
};
use aes::{
    cipher::{consts::U16, Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit},
    Aes128, Aes192, Aes256,
};
use alloc::vec;
use des::{Des, TdesEde2, TdesEde3};
use util::UtilError;
use zeroize::Zeroizing;

const DES_CBC: i16 = 1;
const DES_ECB: i16 = 5;
const CBC: i16 = 13;
const ECB: i16 = 14;
const CTR: i16 = -16;
const CFB: i16 = 28;
// Combined ID, raw cipher and padding IDs from the Java Card exports.
const ALGORITHMS: &[(i16, i16, i16)] = &[
    (DES_CBC, 3, 1),
    (2, 3, 2),
    (3, 3, 3),
    (4, 3, 6),
    (DES_ECB, 4, 1),
    (6, 4, 2),
    (7, 4, 3),
    (8, 4, 6),
    (CBC, 1, 1),
    (22, 1, 2),
    (23, 1, 3),
    (24, 1, 6),
    (ECB, 2, 1),
    (25, 2, 2),
    (26, 2, 3),
    (27, 2, 6),
    (CTR, 8, 0),
    (CFB, 9, 0),
];

fn parameters(algorithm: i16) -> Option<(i16, i16)> {
    ALGORITHMS
        .iter()
        .find(|&&(id, _, _)| id == algorithm)
        .map(|&(_, raw, pad)| (raw, pad))
}

fn key_class(raw: i16) -> u8 {
    if matches!(raw, 3 | 4) {
        10
    } else {
        20
    }
}

// Chaining value, partial block, partial length and a flag recording nonempty updates.
const STATE_LEN: usize = 34;

#[derive(Clone, Copy, PartialEq)]
enum Method {
    New,
    NewParts,
    Open,
    Close,
    Init,
    InitIv,
    Update,
    Final,
    Algorithm,
    RawAlgorithm,
    Padding,
}

#[derive(Clone, Copy)]
pub(super) struct Call {
    pub(super) class: u16,
    pub(super) token: u8,
    key_interface: u16,
    method: Method,
}

pub(super) fn aead_signature(
    package: u8,
    security: Option<u8>,
    token: u8,
) -> Result<super::MethodSignature, Error> {
    use MethodType::{Buffer, Helper, Interface, Short};
    let owner = u16::from_be_bytes([package, 3]);
    let key = || {
        security
            .map(|p| Interface(u16::from_be_bytes([p, 0])))
            .ok_or(Error::Encoding)
    };
    let mut arguments = vec![Helper(owner)];
    let (params, result): (&[MethodType], _) = match token {
        1 | 5 => (&[Buffer, Short, Short, Buffer, Short], Some(Short)),
        2 | 6 | 7 => (&[], Some(Short)),
        3 => (&[key()?, Short], None),
        4 => (&[key()?, Short, Buffer, Short, Short], None),
        8 => (
            &[key()?, Short, Buffer, Short, Short, Short, Short, Short],
            None,
        ),
        9 => (&[Buffer, Short, Short], None),
        10 => (&[Buffer, Short, Short], Some(Short)),
        11 => (&[Buffer, Short, Short, Short], Some(Short)),
        _ => return Err(Error::Unsupported),
    };
    arguments.extend_from_slice(params);
    Ok(super::MethodSignature {
        arguments: arguments.into(),
        invocation: super::Invocation::HelperVirtual(owner, token),
        result,
    })
}

impl Call {
    pub(super) fn resolve(
        op: u8,
        kind: u8,
        token: u8,
        package: u8,
        security: Option<u8>,
        once: bool,
    ) -> Result<Self, Error> {
        let method = match (op, kind, token) {
            (0x8d, 6, 0) if once => Method::Open,
            (0x8b, 3, 8) if once => Method::Close,
            (0x8d, 6, 0) => Method::New,
            (0x8d, 6, 2) if !once => Method::NewParts,
            (0x8b, 3, 1) => Method::Final,
            (0x8b, 3, 2) => Method::Algorithm,
            (0x8b, 3, 3) => Method::Init,
            (0x8b, 3, 4) => Method::InitIv,
            (0x8b, 3, 5) => Method::Update,
            (0x8b, 3, 6) => Method::RawAlgorithm,
            (0x8b, 3, 7) => Method::Padding,
            _ => return Err(Error::Unsupported),
        };
        if matches!(method, Method::Init | Method::InitIv) && security.is_none() {
            return Err(Error::Encoding);
        }
        Ok(Self {
            token,
            class: u16::from_be_bytes([package, if once { 2 } else { 1 }]),
            key_interface: u16::from_be_bytes([security.unwrap_or_default(), 0]),
            method,
        })
    }

    pub(super) fn factory(self) -> bool {
        matches!(self.method, Method::New | Method::NewParts | Method::Open)
    }
    pub(super) fn data_method(self) -> bool {
        matches!(self.method, Method::Update | Method::Final)
    }
    pub(super) fn arity(self) -> usize {
        match self.method {
            Method::New | Method::Open | Method::Init => 2,
            Method::NewParts => 3,
            Method::InitIv | Method::Final | Method::Update => 5,
            _ => 0,
        }
    }
    pub(super) fn arguments(self) -> impl DoubleEndedIterator<Item = MethodType> {
        use MethodType::{Buffer, Interface, Short};
        let args = match self.method {
            Method::Init | Method::InitIv => {
                [Interface(self.key_interface), Short, Buffer, Short, Short]
            }
            Method::Update | Method::Final => [Buffer, Short, Short, Buffer, Short],
            _ => [Short; 5],
        };
        args.into_iter().take(self.arity())
    }
    pub(super) fn result(self) -> Option<MethodType> {
        match self.method {
            Method::Init | Method::InitIv | Method::Close => None,
            Method::New | Method::NewParts | Method::Open => Some(MethodType::Helper(self.class)),
            _ => Some(MethodType::Short),
        }
    }

    pub(super) fn invoke(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<Value>, UtilError> {
        use Value::Short;
        if self.factory() {
            // Both getInstance overloads allow externalAccess=true. The
            // private chaining buffer uses CLEAR_ON_RESET, so an invocation
            // via a Shareable interface needs no CLEAR_ON_DESELECT storage.
            let algo = match (self.method, args) {
                (Method::New, [Short(id), Short(0 | 1)]) if parameters(*id).is_some() => *id,
                (Method::Open, [Short(raw), Short(pad)])
                | (Method::NewParts, [Short(raw), Short(pad), Short(0 | 1)]) => {
                    let Some(&(id, _, _)) =
                        ALGORITHMS.iter().find(|&&(_, r, p)| (r, p) == (*raw, *pad))
                    else {
                        return crypto_error(cx, 3);
                    };
                    id
                }
                _ => return crypto_error(cx, 3),
            };
            if self.method == Method::Open {
                let object = HeapObject {
                    class: Some(self.class & 0xff00 | 1),
                    fields: vec![algo.into(), 0.into(), 0.into(), 0.into()],
                    ..Default::default()
                };
                let work = HeapArray {
                    kind: ArrayKind::Byte,
                    bytes: vec![0; STATE_LEN],
                    lifetime: Lifetime::Reset,
                    ..Default::default()
                };
                return cx.open_crypto(super::one_shot_crypto::Kind::Cipher, object, Some(work));
            }
            if cx.objects.len() >= MAX_OBJECTS
                || cx.heap_headroom() < STATE_LEN + 4 * size_of::<i16>()
                || cx.remaining_heap_bytes() < 4 * size_of::<i16>()
                || cx.available_data(Lifetime::Reset) < STATE_LEN
            {
                cx.raise_with_reason(ExceptionClass::System, 5);
                return Ok(None);
            }
            let Some(Value::Array(work, _)) =
                cx.allocate_array(ArrayKind::Byte, STATE_LEN as i16, Lifetime::Reset, false)
            else {
                return Ok(None);
            };
            let id = cx.objects.len();
            cx.objects.push(HeapObject {
                class: Some(self.class),
                fields: vec![algo.into(), 0.into(), 0.into(), ((work + 1) as i16).into()],
                ..Default::default()
            });
            return Ok(Some(Value::Object(id)));
        }
        match args {
            [Value::OneShotCrypto(handle), rest @ ..] => cx.invoke_crypto(
                *handle,
                self.method == Method::Close,
                self.method == Method::Update,
                rest.first()
                    .copied()
                    .filter(|_| matches!(self.method, Method::Init | Method::InitIv)),
                |cx, id| self.invoke_instance(cx, id, rest),
            ),
            [Value::Object(id), rest @ ..] => self.invoke_instance(cx, *id, rest),
            [Value::Null, ..] => Err(UtilError::Raised(ExceptionClass::NullPointer)),
            _ => Err(UtilError::InvalidArguments),
        }
    }
    fn invoke_instance(
        self,
        cx: &mut Execution<'_>,
        id: usize,
        rest: &[Value],
    ) -> Result<Option<Value>, UtilError> {
        use Value::Short;
        let obj = cx
            .objects
            .get(id)
            .filter(|o| o.class == Some(self.class & 0xff00 | 1))
            .ok_or(UtilError::InvalidArguments)?;
        let [alg, mode, key, work] = obj.fields.as_slice() else {
            return Err(UtilError::InvalidArguments);
        };
        let algorithm = alg.get();
        let (raw, padding) = parameters(algorithm).ok_or(UtilError::InvalidArguments)?;
        let des = key_class(raw) == 10;
        let block_size = if des { 8 } else { 16 };
        let work = index(work.get()).ok_or(UtilError::InvalidArguments)?;
        match self.method {
            Method::Algorithm => Ok(Some(Short(algorithm))),
            Method::Padding => Ok(Some(Short(padding))),
            Method::RawAlgorithm => Ok(Some(Short(raw))),
            Method::Init | Method::InitIv => {
                let [key_value, Short(direction), params @ ..] = rest else {
                    return Err(UtilError::InvalidArguments);
                };
                let key_id = match key_value {
                    Value::Object(id) => *id,
                    Value::Null => return Err(UtilError::Raised(ExceptionClass::NullPointer)),
                    _ => return crypto_error(cx, 1),
                };
                let Some(key_obj) = cx.objects.get(key_id) else {
                    return Err(UtilError::InvalidArguments);
                };
                if !matches!(*direction, 1 | 2)
                    || key_obj.class != Some(self.key_interface | u16::from(key_class(raw)))
                {
                    return crypto_error(cx, 1);
                }
                if material(key_obj, cx.arrays)?.is_none() {
                    return crypto_error(cx, 2);
                }
                let mut iv = [0u8; 16];
                if let [src, Short(offset), Short(len)] = params {
                    if matches!(raw, 2 | 4) || *len != block_size as i16 {
                        return crypto_error(cx, 1);
                    }
                    let input = util::read(*src, cx.buffer, cx.arrays)?;
                    iv[..block_size]
                        .copy_from_slice(&input[util::range(*offset, *len, input.len())?]);
                }
                mode.set(*direction);
                key.set((key_id + 1) as i16);
                cx.arrays[work].bytes.fill(0);
                cx.arrays[work].bytes[..16].copy_from_slice(&iv);
                cx.dirty.set(true);
                Ok(None)
            }
            Method::Final | Method::Update => {
                let Some(key_id) = index(key.get()) else {
                    return crypto_error(cx, 4);
                };
                let Some(key) = material(&cx.objects[key_id], cx.arrays)? else {
                    return crypto_error(cx, 2);
                };
                let [src, Short(off), Short(len), dst, Short(at)] = *rest else {
                    return Err(UtilError::InvalidArguments);
                };
                if matches!(algorithm, CTR | CFB) {
                    if self.method == Method::Final && len == 0 && cx.arrays[work].bytes[33] == 0 {
                        return crypto_error(cx, 5);
                    }
                    let mut key_bytes = Zeroizing::new([0u8; 32]);
                    let key_size = key.len();
                    key_bytes[..key_size].copy_from_slice(key);
                    let range = util::range(at, len, util::read(dst, cx.buffer, cx.arrays)?.len())?;
                    util::copy((src, off), (dst, at), len, cx.buffer, cx.arrays)?;
                    let mut state = Zeroizing::new([0u8; STATE_LEN]);
                    state.copy_from_slice(&cx.arrays[work].bytes);
                    let output = &mut util::write(dst, cx.buffer, cx.arrays)?[range.clone()];
                    let key = &key_bytes[..key_size];
                    let encrypt = mode.get() == 2;
                    match key_size {
                        16 => stream::<Aes128>(key, output, &mut state, algorithm, encrypt),
                        24 => stream::<Aes192>(key, output, &mut state, algorithm, encrypt),
                        32 => stream::<Aes256>(key, output, &mut state, algorithm, encrypt),
                        _ => return Err(UtilError::InvalidArguments),
                    }
                    if self.method == Method::Final {
                        state.fill(0);
                    } else {
                        state[33] |= u8::from(len > 0);
                    }
                    cx.arrays[work].bytes.copy_from_slice(&*state);
                    cx.record_mutation(util::mutation(dst, range, false));
                    return Ok(Some(Short(len)));
                }
                let input = util::read(src, cx.buffer, cx.arrays)?;
                let input = &input[util::range(off, len, input.len())?];
                let state = &cx.arrays[work].bytes;
                let pending = usize::from(state[32]);
                let total = pending + input.len();
                let remainder = total % block_size;
                let final_call = self.method == Method::Final;
                let encrypt = mode.get() == 2;
                let strip = !encrypt && matches!(padding, 3 | 6);
                let cbc = matches!(raw, 1 | 3);
                let mut iv: [u8; 16] = state[..16]
                    .try_into()
                    .map_err(|_| UtilError::InvalidArguments)?;
                let prefix = &state[16..16 + pending];
                // Keep the last block private until doFinal can validate its padding.
                let buffered = if strip && remainder == 0 && total != 0 {
                    block_size
                } else {
                    remainder
                };
                let whole = total - buffered;
                let mut tail = Zeroizing::new([0u8; 16]);
                let tail_bytes = &mut tail[..block_size];
                if whole == 0 {
                    tail_bytes[..pending].copy_from_slice(prefix);
                    tail_bytes[pending..total].copy_from_slice(input);
                } else {
                    tail_bytes[..buffered].copy_from_slice(&input[input.len() - buffered..]);
                }
                let mut last_output = 0;
                if final_call {
                    let empty_message = total == 0 && state[33] == 0;
                    if strip {
                        if buffered != block_size {
                            return invalid_padded_message(cx, work);
                        }
                        // The preceding ciphertext may straddle the previous update and this APDU.
                        let mut previous = iv;
                        if cbc && whole != 0 {
                            for (out, byte) in previous.iter_mut().zip(
                                prefix
                                    .iter()
                                    .chain(input)
                                    .skip(whole - block_size)
                                    .take(block_size),
                            ) {
                                *out = *byte;
                            }
                        }
                        crypt_blocks(des, key, tail_bytes, &mut previous, cbc, false)?;
                        let Some(length) = unpadded_length(tail_bytes, padding) else {
                            return invalid_padded_message(cx, work);
                        };
                        last_output = length;
                    } else if encrypt
                        && (matches!(padding, 3 | 6)
                            || padding == 2 && (remainder != 0 || empty_message))
                    {
                        match padding {
                            3 => tail_bytes[remainder] = 0x80,
                            6 => tail_bytes[remainder..].fill((block_size - remainder) as u8),
                            _ => (),
                        }
                        last_output = block_size;
                    } else if remainder != 0 || empty_message {
                        return crypto_error(cx, 5);
                    }
                }
                let count = i16::try_from(whole + last_output)
                    .map_err(|_| UtilError::Raised(ExceptionClass::ArrayBounds))?;
                let range = util::range(at, count, util::read(dst, cx.buffer, cx.arrays)?.len())?;
                let mut saved_prefix = Zeroizing::new([0; 16]);
                saved_prefix[..pending].copy_from_slice(prefix);
                let mut raw_key = Zeroizing::new([0; 32]);
                let key_length = key.len();
                raw_key[..key_length].copy_from_slice(key);
                let key = &raw_key[..key_length];
                if whole != 0 {
                    util::copy(
                        (src, off),
                        (dst, at + pending as i16),
                        (whole - pending) as i16,
                        cx.buffer,
                        cx.arrays,
                    )?;
                    let blocks = &mut util::write(dst, cx.buffer, cx.arrays)?
                        [range.start..range.start + whole];
                    blocks[..pending].copy_from_slice(&saved_prefix[..pending]);
                    crypt_blocks(des, key, blocks, &mut iv, cbc, encrypt)?;
                }
                if last_output != 0 {
                    if encrypt {
                        crypt_blocks(des, key, tail_bytes, &mut iv, cbc, true)?;
                    }
                    util::write(dst, cx.buffer, cx.arrays)?[range.start + whole..range.end]
                        .copy_from_slice(&tail_bytes[..last_output]);
                }
                let state = &mut cx.arrays[work].bytes;
                if final_call {
                    state.fill(0);
                } else {
                    state[..16].copy_from_slice(&iv);
                    state[16..32].copy_from_slice(&*tail);
                    state[32] = buffered as u8;
                    state[33] |= u8::from(len > 0);
                }
                cx.record_mutation(util::mutation(dst, range, false));
                Ok(Some(Short(count)))
            }
            _ => Err(UtilError::InvalidArguments),
        }
    }
}

// CFB128 feeds ciphertext back one segment at a time. CTR advances the
// counter when generating a block, even if only one byte is consumed.
fn stream<C>(
    key: &[u8],
    data: &mut [u8],
    state: &mut [u8; STATE_LEN],
    algorithm: i16,
    encrypt: bool,
) where
    C: BlockCipherEncrypt<BlockSize = U16> + KeyInit,
{
    let engine = C::new_from_slice(key).expect("validated cipher key size");
    let mut offset = usize::from(state[32]);
    for byte in data {
        if offset == 0 {
            state.copy_within(..16, 16);
            engine.encrypt_block((&mut state[16..32]).try_into().expect("16-byte block"));
            if algorithm == CTR {
                for digit in state[..16].iter_mut().rev() {
                    *digit = digit.wrapping_add(1);
                    if *digit != 0 {
                        break;
                    }
                }
            }
        }
        let input = *byte;
        *byte ^= state[16 + offset];
        if algorithm == CFB {
            state[offset] = if encrypt { *byte } else { input };
        }
        offset = (offset + 1) % 16;
    }
    state[32] = offset as u8;
}

// Scan the entire final block before reporting invalid padding.
fn unpadded_length(block: &[u8], padding: i16) -> Option<usize> {
    use subtle::{Choice, ConstantTimeEq, ConstantTimeLess};
    let n = block.len() as u8;
    let last = block[block.len() - 1];
    let mut count = 0u8;
    let mut scanning = Choice::from(1);
    let mut valid = Choice::from(1);
    for (index, &byte) in block.iter().rev().enumerate() {
        if padding == 3 {
            count += scanning.unwrap_u8();
            valid &= !scanning | byte.ct_eq(&0) | byte.ct_eq(&0x80);
            scanning &= byte.ct_eq(&0);
        } else {
            let padded = (index as u8).ct_lt(&last);
            valid &= !padded | byte.ct_eq(&last);
            count += padded.unwrap_u8();
        }
    }
    valid &= if padding == 3 {
        !scanning
    } else {
        !last.ct_eq(&0) & !n.ct_lt(&last)
    };
    bool::from(valid).then_some(usize::from(n - count))
}

/// Decrypt a GP Load File Data Block with ISO 9797 method 2 padding.
pub(crate) fn decrypt_load_blocks(
    des: bool,
    key: &[u8],
    iv: &[u8],
    data: &mut [u8],
) -> Option<usize> {
    let block = if des { 8 } else { 16 };
    if iv.len() != block || data.is_empty() || !data.len().is_multiple_of(block) {
        return None;
    }
    let mut chain = [0; 16];
    chain[..block].copy_from_slice(iv);
    crypt_blocks(des, key, data, &mut chain, true, false).ok()?;
    let last = data.len() - block;
    Some(last + unpadded_length(&data[last..], 3)?)
}

fn crypt_blocks(
    des: bool,
    key: &[u8],
    data: &mut [u8],
    iv: &mut [u8; 16],
    cbc: bool,
    encrypt: bool,
) -> Result<(), UtilError> {
    match (des, key.len()) {
        (true, 8) => crypt::<Des>(key, data, iv, cbc, encrypt),
        (true, 16) => crypt::<TdesEde2>(key, data, iv, cbc, encrypt),
        (true, 24) => crypt::<TdesEde3>(key, data, iv, cbc, encrypt),
        (false, 16) => crypt::<Aes128>(key, data, iv, cbc, encrypt),
        (false, 24) => crypt::<Aes192>(key, data, iv, cbc, encrypt),
        (false, 32) => crypt::<Aes256>(key, data, iv, cbc, encrypt),
        _ => return Err(UtilError::InvalidArguments),
    }
    Ok(())
}

fn crypt<C>(key: &[u8], data: &mut [u8], chain: &mut [u8; 16], cbc: bool, encrypt: bool)
where
    C: BlockCipherEncrypt + BlockCipherDecrypt + KeyInit,
{
    let engine = C::new_from_slice(key).expect("validated cipher key size");
    for bytes in data.chunks_exact_mut(C::block_size()) {
        let block: &mut Block<C> = bytes.try_into().expect("exact cipher block");
        if encrypt {
            if cbc {
                for (b, v) in block.iter_mut().zip(*chain) {
                    *b ^= v;
                }
            }
            engine.encrypt_block(block);
            if cbc {
                chain[..C::block_size()].copy_from_slice(block);
            }
        } else {
            let previous = *chain;
            if cbc {
                chain[..C::block_size()].copy_from_slice(block);
            }
            engine.decrypt_block(block);
            if cbc {
                for (b, v) in block.iter_mut().zip(previous) {
                    *b ^= v;
                }
            }
        }
    }
}

fn crypto_error(cx: &mut Execution<'_>, reason: u16) -> Result<Option<Value>, UtilError> {
    cx.raise_with_reason(ExceptionClass::Crypto, reason);
    Ok(None)
}

fn invalid_padded_message(cx: &mut Execution<'_>, work: usize) -> Result<Option<Value>, UtilError> {
    // doFinal ends the message. Retain the initialized key and mode, but never
    // feed a rejected ciphertext prefix or its CBC chain into the next message.
    cx.arrays[work].bytes.fill(0);
    crypto_error(cx, 5)
}

fn index(word: i16) -> Option<usize> {
    usize::try_from(word).ok()?.checked_sub(1)
}
fn material<'a>(key: &HeapObject, arrays: &'a [HeapArray]) -> Result<Option<&'a [u8]>, UtilError> {
    let (flag, bytes) = key
        .private_bytes()
        .and_then(|id| arrays.get(id))
        .and_then(|a| a.bytes.split_first())
        .ok_or(UtilError::InvalidArguments)?;
    Ok((*flag == 1).then_some(bytes))
}
pub(super) fn validate(
    obj: &HeapObject,
    arrays: &[HeapArray],
    objects: &[HeapObject],
    security_package: Option<u8>,
) -> Result<(), Error> {
    let [alg, mode, key, work] = obj.fields.as_slice() else {
        return Err(Error::Encoding);
    };
    let state = index(work.get())
        .and_then(|id| arrays.get(id))
        .ok_or(Error::Encoding)?;
    let (raw, padding) = parameters(alg.get()).ok_or(Error::Encoding)?;
    if !matches!((mode.get(), key.get()), (0, 0) | (1 | 2, 1..))
        || (key.get() != 0
            && !security_package.is_some_and(|package| {
                index(key.get())
                    .and_then(|i| objects.get(i))
                    .and_then(|o| o.class)
                    == Some(u16::from_be_bytes([package, key_class(raw)]))
            }))
        || state.kind != ArrayKind::Byte
        || state.lifetime != Lifetime::Reset
        || state.global
        || state.read_only
        || state.bytes.len() != STATE_LEN
        || usize::from(state.bytes[32])
            > (if key_class(raw) == 10 { 7 } else { 15 })
                + usize::from(mode.get() == 1 && matches!(padding, 3 | 6))
        || state.bytes[33] > 1
    {
        return Err(Error::Encoding);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // FIPS 197 examples for the same plaintext with sequential key bytes.
    #[test]
    fn aes192_and_aes256_ecb_match_standard_vectors_in_both_directions() {
        let clear = [
            0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff,
        ];
        let key = core::array::from_fn::<u8, 32, _>(|n| n as u8);
        let mut block = clear;
        let mut iv = [0; 16];
        crypt::<Aes192>(&key[..24], &mut block, &mut iv, false, true);
        assert_eq!(
            block,
            [
                0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d,
                0x71, 0x91
            ]
        );
        crypt::<Aes192>(&key[..24], &mut block, &mut iv, false, false);
        assert_eq!(block, clear);
        crypt::<Aes256>(&key, &mut block, &mut iv, false, true);
        assert_eq!(
            block,
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89
            ]
        );
        crypt::<Aes256>(&key, &mut block, &mut iv, false, false);
        assert_eq!(block, clear);
    }
}
