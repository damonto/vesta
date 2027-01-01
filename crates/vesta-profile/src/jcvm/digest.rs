//! javacard.security.MessageDigest operations on per-instance digest objects.
use md5::Md5;
use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{
    block_api::{compress256, compress512},
    digest::{
        array::Array,
        block_buffer::EagerBuffer,
        consts::{U128, U64},
        DynDigest,
    },
    Sha224, Sha256, Sha384, Sha512,
};
use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
use sm3::Sm3;

// Use the same table for snapshot identifiers and runtime dispatch.
macro_rules! digest_algorithms {
    ($($id:literal => $engine:ident),+ $(,)?) => {
        #[derive(Clone)]
        pub(crate) enum DigestState {
            $($engine($engine)),+
        }

        impl DigestState {
            pub(crate) fn new(algorithm: i16) -> Option<Self> {
                match algorithm {
                    $($id => Some(Self::$engine($engine::default())),)+
                    _ => None,
                }
            }

            pub(crate) fn algorithm(&self) -> i16 {
                match self {
                    $(Self::$engine(_) => $id),+
                }
            }

            pub(super) fn engine(&mut self) -> &mut dyn DynDigest {
                match self {
                    $(Self::$engine(state) => state),+
                }
            }
        }
    };
}

digest_algorithms! {
    1 => Sha1, 2 => Md5, 3 => Ripemd160,
    4 => Sha256, 5 => Sha384, 6 => Sha512, 7 => Sha224,
    8 => Sha3_224, 9 => Sha3_256, 10 => Sha3_384, 11 => Sha3_512,
    12 => Sm3,
}

/// SHA-224 and SHA-384 retain all eight intermediate words until finalization.
/// Each width uses the same block buffering and padding as its full-size variant.
pub(crate) enum InitialDigest {
    Small {
        words: [u32; 8],
        bytes: u64,
        pending: EagerBuffer<U64>,
    },
    Large {
        words: [u64; 8],
        bytes: u128,
        pending: EagerBuffer<U128>,
    },
}

impl InitialDigest {
    pub(super) fn new(algorithm: i16, hash: &[u8], length: &[u8]) -> Option<Self> {
        let bytes = length.iter().try_fold(0u128, |n, &b| {
            n.checked_mul(256)?.checked_add(u128::from(b))
        })?;
        if bytes == 0 {
            return None;
        }
        match algorithm {
            4 | 7 if bytes % 64 == 0 && bytes <= u128::from(u64::MAX / 8) => {
                let hash: &[u8; 32] = hash.try_into().ok()?;
                Some(Self::Small {
                    words: core::array::from_fn(|i| u32::from_be_bytes(hash.as_chunks::<4>().0[i])),
                    bytes: bytes as u64,
                    pending: EagerBuffer::default(),
                })
            }
            5 | 6 if bytes % 128 == 0 && bytes <= u128::MAX / 8 => {
                let hash: &[u8; 64] = hash.try_into().ok()?;
                Some(Self::Large {
                    words: core::array::from_fn(|i| u64::from_be_bytes(hash.as_chunks::<8>().0[i])),
                    bytes,
                    pending: EagerBuffer::default(),
                })
            }
            _ => None,
        }
    }

    pub(super) fn update(&mut self, input: &[u8]) -> Option<()> {
        // Check the total bit length before changing the chaining value.
        match self {
            Self::Small {
                words,
                bytes,
                pending,
            } => {
                let total = bytes.checked_add(input.len() as u64)?;
                total.checked_mul(8)?;
                pending.digest_blocks(input, |blocks| {
                    compress256(words, Array::cast_slice_to_core(blocks))
                });
                *bytes = total;
            }
            Self::Large {
                words,
                bytes,
                pending,
            } => {
                let total = bytes.checked_add(input.len() as u128)?;
                total.checked_mul(8)?;
                pending.digest_blocks(input, |blocks| {
                    compress512(words, Array::cast_slice_to_core(blocks))
                });
                *bytes = total;
            }
        }
        Some(())
    }

    pub(super) fn finish(&mut self, suffix: &[u8], digest: &mut [u8]) -> Option<()> {
        self.update(suffix)?;
        match self {
            Self::Small {
                words,
                bytes,
                pending,
            } => {
                pending.len64_padding_be(*bytes * 8, |block| {
                    compress256(words, core::slice::from_ref(&block.0));
                });
                for (out, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(words) {
                    *out = word.to_be_bytes();
                }
            }
            Self::Large {
                words,
                bytes,
                pending,
            } => {
                pending.len128_padding_be(*bytes * 8, |block| {
                    compress512(words, core::slice::from_ref(&block.0));
                });
                for (out, word) in digest.as_chunks_mut::<8>().0.iter_mut().zip(words) {
                    *out = word.to_be_bytes();
                }
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use crate::jcvm::{security::SecurityMethod, ExceptionClass};
    use crate::jcvm::{Native, Op, Program, StackOp};
    use alloc::vec;
    use sha2::{Digest, Sha256};

    #[test]
    fn abort_preserves_digest_progress_and_invalidates_only_new_objects() {
        // Hash the CLA inside a transaction. The second object on the operand
        // stack was allocated after beginTransaction and must become null.
        let program = Program {
            interfaces: Default::default(),
            handlers: vec![],
            internal_methods: Default::default(),
            peer_callable: false,
            arguments: 2,
            locals: 3,
            stack: 6,
            switches: vec![],
            ops: vec![
                Op::Push(4),
                Op::Push(0),
                Op::Native(Native::Security(SecurityMethod::NewDigest, None, (0, 0))),
                Op::Store(2, true),
                Op::Native(Native::System(1)),
                Op::Load(2, true),
                Op::Native(Native::CurrentBuffer),
                Op::Push(0),
                Op::Push(1),
                Op::Native(Native::Security(SecurityMethod::UpdateDigest, None, (0, 5))),
                Op::Push(4),
                Op::Push(0),
                Op::Native(Native::Security(SecurityMethod::NewDigest, None, (0, 0))),
                Op::Native(Native::System(0)),
                Op::Test(0x66, 17), // ifnull
                Op::Push(0x6985),
                Op::Native(Native::Raise(ExceptionClass::Iso)),
                Op::Load(2, true),
                Op::Native(Native::CurrentBuffer),
                Op::Push(0),
                Op::Push(0),
                Op::Native(Native::CurrentBuffer),
                Op::Push(0),
                Op::Native(Native::Security(SecurityMethod::FinalDigest, None, (0, 1))),
                Op::Stack(StackOp::Pop(1)),
                Op::Load(1, true),
                Op::Push(0),
                Op::Push(32),
                Op::Native(Native::Apdu(8)),
                Op::Return(None),
            ],
        };
        program.verify_process().unwrap();
        let response = program
            .run(&[0x80, 0x50, 0, 0, 32], false, &[], &false.into())
            .unwrap();
        assert_eq!(response[..], Sha256::digest([0x80])[..]);
    }
}
