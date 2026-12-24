//! Java Card security engines share allocation, reference and snapshot handling.
use super::{
    checksum::ChecksumState, digest::DigestState, random::RandomState, util, Error, ExceptionClass,
    Execution, FieldType, MethodType, Result, Value,
};
use alloc::{boxed::Box, vec::Vec};
use util::UtilError;

pub(crate) const MAX_ENGINES: usize = 64;

pub(crate) enum Engine {
    Digest {
        state: Box<DigestState>,
        updated: bool,
        initializable: bool,
        initial: Option<Box<super::digest::InitialDigest>>,
    },
    Checksum(ChecksumState),
    Random(RandomState),
}

impl Engine {
    fn new_digest(algorithm: i16, initializable: bool) -> Option<Self> {
        if initializable && !matches!(algorithm, 4..=7) {
            return None;
        }
        DigestState::new(algorithm).map(|state| Self::Digest {
            state: Box::new(state),
            updated: false,
            initializable,
            initial: None,
        })
    }

    pub(crate) fn initializable(&self) -> bool {
        matches!(
            self,
            Self::Digest {
                initializable: true,
                ..
            }
        )
    }

    pub(crate) fn can_suspend(&self) -> bool {
        !matches!(self, Self::Digest { updated: true, .. })
    }

    // Only a quiescent digest can be reconstructed from its algorithm ID.
    // Checksum registers and RandomData's optional supplemental seed have a
    // bounded representation; fresh randomness still comes from the platform.
    pub(crate) fn encode_session(&self, out: &mut Vec<u8>) {
        match self {
            Self::Digest { .. } => (),
            Self::Checksum(ChecksumState::Crc16(crc)) => out.extend(crc.to_be_bytes()),
            Self::Checksum(ChecksumState::Crc32(crc)) => out.extend(crc.to_be_bytes()),
            Self::Random(random) => random.encode_session(out),
        }
    }

    pub(crate) fn restore_session(&mut self, input: &mut &[u8]) -> Result<()> {
        match self {
            Self::Digest { .. } => (),
            Self::Checksum(ChecksumState::Crc16(crc)) => {
                let (register, rest) = input.split_first_chunk::<2>().ok_or(Error::Encoding)?;
                *crc = u16::from_be_bytes(*register);
                *input = rest;
            }
            Self::Checksum(ChecksumState::Crc32(crc)) => {
                let (register, rest) = input.split_first_chunk::<4>().ok_or(Error::Encoding)?;
                *crc = u32::from_be_bytes(*register);
                *input = rest;
            }
            Self::Random(random) => random.restore_session(input)?,
        }
        Ok(())
    }

    pub(crate) fn field_type(&self) -> FieldType {
        match self {
            Self::Digest { .. } => FieldType::Digest,
            Self::Checksum(_) => FieldType::Checksum,
            Self::Random(_) => FieldType::RandomData,
        }
    }

    fn algorithm(&self) -> i16 {
        match self {
            Self::Digest { state, .. } => state.algorithm(),
            Self::Checksum(s) => s.algorithm(),
            Self::Random(s) => i16::from(s.algorithm),
        }
    }

    // The high bits encode the factory. Reset retains the digest's concrete class
    // while discarding any initial chaining value and subsequent input.
    pub(crate) fn snapshot_tag(&self) -> u8 {
        self.algorithm() as u8
            | match self {
                Self::Digest {
                    initializable: true,
                    ..
                } => 0xc0,
                Self::Digest { .. } => 0,
                Self::Random(_) => 0x40,
                Self::Checksum(_) => 0x80,
            }
    }

    pub(crate) fn restore(tag: u8) -> Option<Self> {
        match tag & 0xc0 {
            0 => Self::new_digest(tag.into(), false),
            0xc0 => Self::new_digest(i16::from(tag & 0x3f), true),
            0x40 => RandomState::new(tag & 0x3f).map(Self::Random),
            0x80 => ChecksumState::new(i16::from(tag & 0x3f)).map(Self::Checksum),
            _ => None,
        }
    }

    pub(crate) fn reset(&mut self) {
        match self {
            Self::Digest {
                state,
                updated,
                initial,
                ..
            } => {
                *initial = None;
                state.engine().reset();
                *updated = false;
            }
            Self::Checksum(s) => s.reset(),
            Self::Random(s) => s.reset(),
        }
    }

    fn output_size(&mut self) -> core::result::Result<i16, UtilError> {
        match self {
            Self::Digest { state, .. } => Ok(state.engine().output_size() as i16),
            Self::Checksum(s) => Ok(s.length() as i16),
            Self::Random(_) => Err(UtilError::InvalidArguments),
        }
    }

    fn update(&mut self, data: &[u8]) -> core::result::Result<(), UtilError> {
        match self {
            Self::Digest { state, updated, .. } => {
                state.engine().update(data);
                *updated |= !data.is_empty();
            }
            Self::Checksum(s) => s.update(data),
            Self::Random(_) => return Err(UtilError::InvalidArguments),
        }
        Ok(())
    }

    fn finalize_reset(&mut self, out: &mut [u8]) -> core::result::Result<(), UtilError> {
        match self {
            Self::Digest { state, updated, .. } => {
                state
                    .engine()
                    .finalize_into_reset(out)
                    .map_err(|_| UtilError::InvalidArguments)?;
                *updated = false;
                Ok(())
            }
            Self::Random(_) => Err(UtilError::InvalidArguments),
            Self::Checksum(s) => {
                s.finalize_reset(out);
                Ok(())
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OneShotKind {
    Random,
    Digest,
    InitializedDigest,
}

impl OneShotKind {
    pub(super) fn from_class(class: u8) -> Option<Self> {
        match class {
            30 => Some(Self::Digest),
            31 => Some(Self::InitializedDigest),
            32 => Some(Self::Random),
            _ => None,
        }
    }

    pub(crate) fn class(self) -> u8 {
        match self {
            Self::Digest => 30,
            Self::InitializedDigest => 31,
            Self::Random => 32,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum SecurityMethod {
    NewRandom,
    Open(OneShotKind),
    Close(OneShotKind),
    RandomAlgorithm,
    GenerateRandom,
    NextRandom,
    SeedRandom,
    NewDigest,
    NewInitializedDigest(u16),
    SetInitialDigest,
    NewChecksum,
    FinalDigest,
    FinalChecksum,
    DigestAlgorithm,
    ChecksumAlgorithm,
    DigestLength,
    DigestReset,
    ChecksumInit,
    UpdateDigest,
    UpdateChecksum,
}

impl SecurityMethod {
    pub(super) fn resolve(opcode: u8, kind: u8, class: u8, token: u8) -> Result<Self> {
        Ok(match (opcode, kind, class, token) {
            (0x8d, 6, 32, 0) => Self::Open(OneShotKind::Random),
            (0x8b, 3, 32, 5) => Self::Close(OneShotKind::Random),
            (0x8d, 6, 14, 0) => Self::NewRandom,
            (0x8b, 3, 14 | 32, 1) => Self::GenerateRandom,
            (0x8b, 3, 14 | 32, 2) => Self::SeedRandom,
            (0x8b, 3, 14 | 32, 3) => Self::NextRandom,
            (0x8b, 3, 14 | 32, 4) => Self::RandomAlgorithm,
            (0x8d, 6, 31, 0) => Self::Open(OneShotKind::InitializedDigest),
            (0x8b, 3, 31, 7) => Self::Close(OneShotKind::InitializedDigest),
            (0x8b, 3, 26 | 31, 6) => Self::SetInitialDigest,
            (0x8d, 6, 30, 0) => Self::Open(OneShotKind::Digest),
            (0x8b, 3, 30, 6) => Self::Close(OneShotKind::Digest),
            (0x8d, 6, 11, 0) => Self::NewDigest,
            (0x8d, 6, 21, 0) => Self::NewChecksum,
            (0x8b, 3, 11 | 26 | 30 | 31, 1) => Self::FinalDigest,
            (0x8b, 3, 11 | 26 | 30 | 31, 2) => Self::DigestAlgorithm,
            (0x8b, 3, 11 | 26 | 30 | 31, 3) => Self::DigestLength,
            (0x8b, 3, 11 | 26 | 30 | 31, 4) => Self::DigestReset,
            (0x8b, 3, 11 | 26 | 30 | 31, 5) => Self::UpdateDigest,
            (0x8b, 3, 21, 1) => Self::ChecksumInit,
            (0x8b, 3, 21, 2) => Self::ChecksumAlgorithm,
            (0x8b, 3, 21, 3) => Self::FinalChecksum,
            (0x8b, 3, 21, 4) => Self::UpdateChecksum,
            _ => return Err(Error::Unsupported),
        })
    }

    pub(super) fn arguments(self) -> &'static [MethodType] {
        use MethodType::{Buffer, Checksum, Digest, RandomData, Short};
        match self {
            Self::NewRandom | Self::Open(_) => &[Short],
            Self::Close(OneShotKind::Random) => &[MethodType::OneShot(OneShotKind::Random)],
            Self::Close(OneShotKind::InitializedDigest) => {
                &[MethodType::OneShot(OneShotKind::InitializedDigest)]
            }
            Self::SetInitialDigest => &[
                MethodType::OneShot(OneShotKind::InitializedDigest),
                Buffer,
                Short,
                Short,
                Buffer,
                Short,
                Short,
            ],
            Self::Close(OneShotKind::Digest) => &[MethodType::OneShot(OneShotKind::Digest)],
            Self::RandomAlgorithm => &[RandomData],
            Self::GenerateRandom | Self::NextRandom | Self::SeedRandom => {
                &[RandomData, Buffer, Short, Short]
            }
            Self::NewChecksum | Self::NewDigest | Self::NewInitializedDigest(_) => &[Short, Short],
            Self::FinalDigest => &[Digest, Buffer, Short, Short, Buffer, Short],
            Self::FinalChecksum => &[Checksum, Buffer, Short, Short, Buffer, Short],
            Self::DigestAlgorithm | Self::DigestLength | Self::DigestReset => &[Digest],
            Self::ChecksumAlgorithm => &[Checksum],
            Self::UpdateDigest => &[Digest, Buffer, Short, Short],
            Self::ChecksumInit | Self::UpdateChecksum => &[Checksum, Buffer, Short, Short],
        }
    }
    pub(super) fn result(self) -> Option<MethodType> {
        match self {
            Self::Open(kind) => Some(MethodType::OneShot(kind)),
            Self::NewRandom => Some(MethodType::RandomData),
            Self::NewDigest => Some(MethodType::Digest),
            Self::NewInitializedDigest(class) => Some(MethodType::Helper(class)),
            Self::NewChecksum => Some(MethodType::Checksum),
            Self::RandomAlgorithm
            | Self::NextRandom
            | Self::FinalDigest
            | Self::FinalChecksum
            | Self::DigestAlgorithm
            | Self::ChecksumAlgorithm
            | Self::DigestLength => Some(MethodType::Short),
            _ => None,
        }
    }
    pub(super) fn peer_callable(self) -> bool {
        matches!(
            self,
            Self::Open(_)
                | Self::Close(_)
                | Self::SetInitialDigest
                | Self::DigestAlgorithm
                | Self::DigestLength
                | Self::DigestReset
                | Self::FinalDigest
                | Self::UpdateDigest
                | Self::GenerateRandom
                | Self::NextRandom
                | Self::RandomAlgorithm
                | Self::SeedRandom
        )
    }

    pub(super) fn is_static(self) -> bool {
        matches!(
            self,
            Self::NewDigest
                | Self::NewInitializedDigest(_)
                | Self::NewChecksum
                | Self::NewRandom
                | Self::Open(_)
        )
    }
    pub(super) fn invoke(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> core::result::Result<Option<Value>, UtilError> {
        use util::UtilError::InvalidArguments;
        use Value::Short;
        if self.is_static() {
            let id = cx.engines.len();
            let new = match (self, args) {
                (Self::NewRandom | Self::Open(OneShotKind::Random), [Short(alg)]) => {
                    u8::try_from(*alg)
                        .ok()
                        .and_then(RandomState::new)
                        .filter(|_| cx.environment.entropy.is_some())
                        .map(|s| (Value::RandomData(id), Engine::Random(s)))
                }
                (Self::NewInitializedDigest(_), [Short(alg), Short(0)])
                | (Self::Open(OneShotKind::InitializedDigest), [Short(alg)]) => {
                    Engine::new_digest(*alg, true).map(|state| (Value::Digest(id), state))
                }
                (Self::NewDigest, [Short(alg), Short(0)])
                | (Self::Open(OneShotKind::Digest), [Short(alg)]) => {
                    Engine::new_digest(*alg, false).map(|state| (Value::Digest(id), state))
                }
                (Self::NewChecksum, [Short(alg), Short(0)]) => {
                    ChecksumState::new(*alg).map(|s| (Value::Checksum(id), Engine::Checksum(s)))
                }
                (
                    Self::NewDigest | Self::NewInitializedDigest(_) | Self::NewChecksum,
                    [Short(_), Short(_)],
                ) => None,
                _ => return Err(InvalidArguments),
            };
            let Some((reference, engine)) = new else {
                cx.raise_with_reason(ExceptionClass::Crypto, 3);
                return Ok(None);
            };
            if let Self::Open(kind) = self {
                let slot = kind as usize;
                if cx.one_shot[slot].is_some() {
                    cx.raise_with_reason(ExceptionClass::System, 5);
                    return Ok(None);
                }
                cx.one_shot_generation[slot] += 1;
                cx.one_shot[slot] = Some(engine);
                return Ok(Some(Value::OneShot(
                    kind,
                    cx.one_shot_generation[slot],
                    u8::try_from(cx.environment.current).map_err(|_| InvalidArguments)?,
                )));
            }
            if id >= MAX_ENGINES || cx.remaining_heap_bytes() == 0 {
                cx.raise_with_reason(ExceptionClass::System, 5);
                return Ok(None);
            }
            cx.engines.push(engine);
            return Ok(Some(reference));
        }
        let Some((&reference, args)) = args.split_first() else {
            return Err(InvalidArguments);
        };
        if reference == Value::Null {
            return Err(UtilError::Raised(ExceptionClass::NullPointer));
        }
        let state = if let Value::OneShot(kind, generation, opener) = reference {
            let slot = kind as usize;
            if matches!(self, Self::UpdateDigest) {
                cx.raise_with_reason(ExceptionClass::Crypto, 5);
                return Ok(None);
            }
            if !cx.environment.in_opener_context(opener) {
                return Err(UtilError::Raised(ExceptionClass::Security));
            }
            if matches!(self, Self::Close(_)) {
                if generation == cx.one_shot_generation[slot] {
                    cx.one_shot[slot] = None;
                }
                return Ok(None);
            }
            let Some(state) = cx.one_shot[slot]
                .as_mut()
                .filter(|_| generation == cx.one_shot_generation[slot])
            else {
                cx.raise_with_reason(ExceptionClass::Crypto, 5);
                return Ok(None);
            };
            state
        } else {
            let (id, declared) = match reference {
                Value::RandomData(id) => (id, FieldType::RandomData),
                Value::Digest(id) => (id, FieldType::Digest),
                Value::Checksum(id) => (id, FieldType::Checksum),
                _ => return Err(InvalidArguments),
            };
            cx.engines
                .get_mut(id)
                .filter(|s| s.field_type() == declared)
                .ok_or(InvalidArguments)?
        };
        match (self, args) {
            (Self::SeedRandom, [source, Short(offset), Short(length)]) => {
                let Engine::Random(random) = state else {
                    return Err(InvalidArguments);
                };
                let input = util::read(*source, cx.buffer, cx.arrays)?;
                random.set_seed(&input[util::range(*offset, *length, input.len())?]);
                Ok(None)
            }
            (Self::NextRandom | Self::GenerateRandom, [dest, Short(offset), Short(length)]) => {
                if *length == 0 {
                    cx.raise_with_reason(ExceptionClass::Crypto, 1);
                    return Ok(None);
                }
                let Engine::Random(random) = state else {
                    return Err(InvalidArguments);
                };
                let out = util::write(*dest, cx.buffer, cx.arrays)?;
                let dst = util::range(*offset, *length, out.len())?;
                // A provider may write a partial result before reporting failure.
                let mut bytes = alloc::vec![0; dst.len()];
                if cx
                    .environment
                    .entropy
                    .is_none_or(|entropy| random.fill(entropy, &mut bytes).is_err())
                {
                    cx.raise_with_reason(ExceptionClass::Crypto, 4);
                    return Ok(None);
                }
                let end = dst.end as i16;
                if util::store_bytes(cx, *dest, *offset, &bytes)?.is_none() {
                    return Ok(None);
                }
                Ok(matches!(self, Self::NextRandom).then_some(Short(end)))
            }
            (Self::RandomAlgorithm | Self::DigestAlgorithm | Self::ChecksumAlgorithm, []) => {
                Ok(Some(Short(state.algorithm())))
            }
            (Self::DigestLength, []) => Ok(Some(Short(state.output_size()?))),
            (Self::DigestReset, []) => {
                state.reset();
                Ok(None)
            }
            (
                Self::SetInitialDigest,
                [hash, Short(offset), Short(length), count, Short(start), Short(size)],
            ) => {
                let Engine::Digest {
                    initializable: true,
                    initial,
                    updated,
                    state: hash_engine,
                } = state
                else {
                    return Err(InvalidArguments);
                };
                let hash = util::read(*hash, cx.buffer, cx.arrays)?;
                let count = util::read(*count, cx.buffer, cx.arrays)?;
                let Some(prefix) = super::digest::InitialDigest::new(
                    hash_engine.algorithm(),
                    &hash[util::range(*offset, *length, hash.len())?],
                    &count[util::range(*start, *size, count.len())?],
                ) else {
                    cx.raise_with_reason(ExceptionClass::Crypto, 1);
                    return Ok(None);
                };
                hash_engine.engine().reset();
                *updated = true;
                *initial = Some(Box::new(prefix));
                Ok(None)
            }
            (Self::ChecksumInit, [source, Short(offset), Short(length)]) => {
                let Engine::Checksum(crc) = state else {
                    return Err(InvalidArguments);
                };
                let bytes = util::read(*source, cx.buffer, cx.arrays)?;
                if *length != crc.length() as i16 {
                    cx.raise_with_reason(ExceptionClass::Crypto, 1);
                } else {
                    let src = util::range(*offset, *length, bytes.len())?;
                    if !crc.init(&bytes[src]) {
                        return Err(InvalidArguments);
                    }
                }
                Ok(None)
            }
            (Self::UpdateDigest | Self::UpdateChecksum, [source, Short(offset), Short(length)]) => {
                let bytes = util::read(*source, cx.buffer, cx.arrays)?;
                let input = &bytes[util::range(*offset, *length, bytes.len())?];
                if let Engine::Digest {
                    initial: Some(prefix),
                    ..
                } = state
                {
                    if prefix.update(input).is_none() {
                        cx.raise_with_reason(ExceptionClass::Crypto, 5);
                    }
                } else {
                    state.update(input)?;
                }
                Ok(None)
            }
            (
                Self::FinalDigest | Self::FinalChecksum,
                [source, Short(offset), Short(length), output, Short(dest)],
            ) => {
                let input = util::read(*source, cx.buffer, cx.arrays)?;
                let src = util::range(*offset, *length, input.len())?;
                let out_len = util::read(*output, cx.buffer, cx.arrays)?.len();
                let size = state.output_size()?;
                util::range(*dest, size, out_len)?;
                if matches!(output, Value::Array(id, _) if cx.arrays[*id].read_only) {
                    return Err(UtilError::Raised(ExceptionClass::Security));
                }
                let mut digest = [0; 64];
                let digest = &mut digest[..size as usize];
                if let Engine::Digest {
                    initial: Some(prefix),
                    ..
                } = state
                {
                    if prefix.finish(&input[src], digest).is_none() {
                        cx.raise_with_reason(ExceptionClass::Crypto, 5);
                        return Ok(None);
                    }
                    state.reset();
                } else {
                    state.update(&input[src])?;
                    state.finalize_reset(digest)?;
                }
                if util::store_bytes(cx, *output, *dest, digest)?.is_none() {
                    return Ok(None);
                }
                Ok(Some(Short(size)))
            }
            _ => Err(InvalidArguments),
        }
    }
}
