//! Version 1 local ES10 framing. Lengths and device numbers are big-endian.
use std::io::{self, Read};

const VERSION: u8 = 1;
const MAX_COMMAND: usize = 261;

// IPC errors have their own namespace. Card status words travel inside
// successful Exchange replies, including card-level rejections.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(in super::super) enum Status {
    Invalid = 1,
    Stale = 2,
    Busy = 3,
    Unsupported = 4,
    Failed = 5,
}

pub(super) enum Request<'a> {
    Describe,
    Open(&'a [u8]),
    Exchange(&'a [u8]),
    Close,
    Capabilities,
}

impl<'a> Request<'a> {
    pub(super) fn decode(frame: &'a [u8]) -> Result<Self, Status> {
        match frame.get(4..).ok_or(Status::Invalid)? {
            [VERSION, 1] => Ok(Self::Describe),
            [VERSION, 2, token @ ..] => Ok(Self::Open(token)),
            [VERSION, 3, apdu @ ..] => Ok(Self::Exchange(apdu)),
            [VERSION, 4] => Ok(Self::Close),
            [VERSION, 5] => Ok(Self::Capabilities),
            _ => Err(Status::Invalid),
        }
    }
}

/// Read at most one prefix or body fragment per poll. Every successful
/// call consumes bytes, including those returning an incomplete frame.
pub(super) fn read_frame(
    stream: &mut impl Read,
    input: &mut Vec<u8>,
) -> io::Result<Option<Vec<u8>>> {
    let target = if let Some(prefix) = input.first_chunk() {
        let len = u32::from_be_bytes(*prefix) as usize;
        if !(2..=2 + MAX_COMMAND).contains(&len) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        len + 4
    } else {
        4
    };
    let mut buf = [0; MAX_COMMAND + 6];
    let n = stream.read(&mut buf[..target - input.len()])?;
    if n == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    input.extend_from_slice(&buf[..n]);
    if input.len() != target || target == 4 {
        return Ok(None);
    }
    Ok(Some(std::mem::take(input)))
}

pub(super) fn reply(output: &mut Vec<u8>, result: Result<Vec<u8>, Status>) {
    let (status, data) = match result {
        Ok(d) => (0, d),
        Err(e) => (e as u8, Vec::new()),
    };
    output.extend(((data.len() + 2) as u32).to_be_bytes());
    output.extend([VERSION, status]);
    output.extend(data);
}

pub(super) fn describe(
    slot: u8,
    token: [u8; 16],
    rdev: u64,
    eid: Option<[u8; 16]>,
    active: Option<[u8; 10]>,
    device: &str,
) -> Vec<u8> {
    let mut result = Vec::with_capacity(52 + device.len());
    result.extend([slot, u8::from(eid.is_some())]);
    result.extend(token);
    result.extend(rdev.to_be_bytes());
    result.extend(eid.unwrap_or([0; 16]));
    result.extend(active.unwrap_or([0xff; 10]));
    result.extend_from_slice(device.as_bytes());
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_exchange_stops_at_the_frame_boundary() {
        let mut input = Vec::new();
        for byte in [0, 0, 1, 7, 1, 3] {
            assert!(read_frame(&mut &[byte][..], &mut input).unwrap().is_none());
        }
        let mut data = vec![0x81; 261];
        data.extend([0, 0, 0, 2, 1, 4]);
        let mut incoming = data.as_slice();
        let frame = read_frame(&mut incoming, &mut input).unwrap().unwrap();
        assert!(
            matches!(Request::decode(&frame), Ok(Request::Exchange(apdu)) if apdu == [0x81; 261])
        );
        assert!(input.is_empty());
        assert_eq!(incoming, [0, 0, 0, 2, 1, 4]);
    }

    #[test]
    fn invalid_length_closes_the_stream_but_bad_opcodes_get_a_reply() {
        for len in [0, 1, 264, u32::MAX] {
            let mut input = len.to_be_bytes().to_vec();
            let error = read_frame(&mut &[][..], &mut input).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
        for frame in [[0, 0, 0, 2, 1, 6], [0, 0, 0, 2, 2, 1]] {
            let mut output = Vec::new();
            reply(&mut output, Request::decode(&frame).map(|_| Vec::new()));
            assert_eq!(output, [0, 0, 0, 2, 1, 1]);
        }
        let mut output = Vec::new();
        reply(&mut output, Ok(vec![0x69, 0x85]));
        assert_eq!(output, [0, 0, 0, 4, 1, 0, 0x69, 0x85]);
    }
}
