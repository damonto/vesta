//! Volatile PRL and System Tag downloads with an explicit LAST_SEGMENT.
use alloc::vec::Vec;

pub(in crate::naa) struct SegmentedDownload {
    pub(super) block: u8,
    // C.S0016-D §3.3.1 retains the current block ID after a CRC error.
    segments: Option<Segments>,
}

#[derive(Default)]
struct Segments {
    bytes: Vec<u8>,
    received: Vec<bool>,
    complete: bool,
}

impl SegmentedDownload {
    pub(super) fn new(block: u8) -> Self {
        Self {
            block,
            segments: None,
        }
    }

    pub(super) fn reject_block_change(pending: &mut Option<Self>, block: u8) -> bool {
        if pending.as_ref().is_some_and(|d| d.block != block) {
            *pending = None;
            true
        } else {
            false
        }
    }

    pub(super) fn has_segments(&self) -> bool {
        self.segments.is_some()
    }

    pub(super) fn complete(&self) -> Option<&[u8]> {
        self.segments
            .as_ref()
            .filter(|s| s.complete)
            .map(|s| s.bytes.as_slice())
    }

    pub(super) fn discard_segments(&mut self) {
        self.segments = None;
    }

    pub(super) fn replace_complete(&mut self, bytes: &[u8]) {
        self.segments = Some(Segments {
            bytes: bytes.to_vec(),
            received: alloc::vec![true; bytes.len()],
            complete: true,
        });
    }

    /// The caller checks the target EF's capacity before storing a segment.
    pub(super) fn store(
        &mut self,
        offset: u16,
        fragment: &[u8],
        last: bool,
        validate: impl FnOnce(&[u8]) -> core::result::Result<(), u8>,
    ) -> core::result::Result<(), u8> {
        let start = usize::from(offset);
        let end = start + fragment.len();
        let s = self.segments.get_or_insert_with(Segments::default);
        if end > s.bytes.len() {
            s.bytes.resize(end, 0);
            s.received.resize(end, false);
        }
        s.bytes[start..end].copy_from_slice(fragment);
        s.received[start..end].fill(true);
        s.complete = last;
        if last {
            let result = if end == s.bytes.len() && s.received.iter().all(|&bit| bit) {
                validate(&s.bytes)
            } else {
                Err(9) // CRC cannot be verified on an incomplete list.
            };
            if result.is_err() {
                self.discard_segments();
            }
            result
        } else {
            Ok(())
        }
    }
}

/// C.S0016-D §§3.5.5.1 and 3.5.11.1, including the transmitted complement.
pub(super) fn valid_crc(bytes: &[u8]) -> bool {
    let Some((body, checksum)) = bytes.split_last_chunk::<2>() else {
        return false;
    };
    *checksum == crc16(body)
}

pub(super) fn crc16(body: &[u8]) -> [u8; 2] {
    let mut crc = 0xffffu16;
    for &byte in body {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = (crc << 1) ^ if crc & 0x8000 != 0 { 0x1021 } else { 0 };
        }
    }
    (!crc).to_be_bytes()
}
