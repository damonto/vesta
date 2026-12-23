//! javacard.security.MessageDigest operations on per-instance digest objects.
use md5::Md5;
use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{digest::DynDigest, Sha224, Sha256, Sha384, Sha512};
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

/// Chaining value and processed byte count supplied to setInitialDigest.
pub(crate) struct InitialSha256 {
    words: [u32; 8],
    bytes: u64,
}

impl InitialSha256 {
    pub(super) fn new(hash: &[u8], length: &[u8]) -> Option<Self> {
        let hash: &[u8; 32] = hash.try_into().ok()?;
        let bytes = length
            .iter()
            .try_fold(0u64, |n, &b| n.checked_mul(256)?.checked_add(u64::from(b)))?;
        if bytes == 0 || bytes % 64 != 0 || bytes > u64::MAX / 8 {
            return None;
        }
        Some(Self {
            words: core::array::from_fn(|i| u32::from_be_bytes(hash.as_chunks::<4>().0[i])),
            bytes,
        })
    }

    pub(super) fn finish(&self, suffix: &[u8]) -> Option<[u8; 32]> {
        use sha2::digest::{block_buffer::EagerBuffer, consts::U64};
        let bits = self
            .bytes
            .checked_add(suffix.len() as u64)?
            .checked_mul(8)?;
        let mut words = self.words;
        let mut buffer = EagerBuffer::<U64>::default();
        buffer.digest_blocks(suffix, |blocks| sha2::compress256(&mut words, blocks));
        buffer.len64_padding_be(bits, |block| {
            sha2::compress256(&mut words, core::slice::from_ref(block));
        });
        let mut digest = [0; 32];
        for (out, word) in digest.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *out = word.to_be_bytes();
        }
        Some(digest)
    }
}

#[cfg(test)]
mod tests {
    use crate::jcvm::{security::SecurityMethod, ExceptionClass};
    use crate::jcvm::{Op, Program, StackOp};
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
                Op::Security(SecurityMethod::NewDigest, None, (0, 0)),
                Op::Store(2, true),
                Op::Call([8, 1]),
                Op::Load(2, true),
                Op::CurrentBuffer,
                Op::Push(0),
                Op::Push(1),
                Op::Security(SecurityMethod::UpdateDigest, None, (0, 5)),
                Op::Push(4),
                Op::Push(0),
                Op::Security(SecurityMethod::NewDigest, None, (0, 0)),
                Op::Call([8, 0]),
                Op::Test(0x66, 17), // ifnull
                Op::Push(0x6985),
                Op::Raise(ExceptionClass::Iso),
                Op::Load(2, true),
                Op::CurrentBuffer,
                Op::Push(0),
                Op::Push(0),
                Op::CurrentBuffer,
                Op::Push(0),
                Op::Security(SecurityMethod::FinalDigest, None, (0, 1)),
                Op::Stack(StackOp::Pop(1)),
                Op::Load(1, true),
                Op::Push(0),
                Op::Push(32),
                Op::Call([10, 8]),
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
