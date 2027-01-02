//! QMI UIM Remote v01 service TLVs. All service integers are little-endian.
use std::io;

pub(super) const EVENT: u16 = 0x0021;
pub(super) const APDU: u16 = 0x0022;
pub(super) const MAX_SEGMENT: usize = 1024;
const CONNECT: u16 = 0x0023;
const DISCONNECT: u16 = 0x0024;
const POWER_UP: u16 = 0x0025;
const POWER_DOWN: u16 = 0x0026;
const RESET: u16 = 0x0027;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Command {
    Plain(Vec<u8>),
    Encrypted(Vec<u8>),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Indication {
    Connect,
    Disconnect,
    PowerUp,
    PowerDown,
    Reset,
    Apdu { id: u32, command: Command },
}

fn invalid(description: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, description)
}

struct Fields<'a>([Option<&'a [u8]>; 256]);

impl<'a> Fields<'a> {
    fn parse(mut body: &'a [u8]) -> io::Result<Self> {
        let mut fields = Self([None; 256]);
        while !body.is_empty() {
            let ([tag, lo, hi], rest) = body
                .split_first_chunk()
                .ok_or_else(|| invalid("truncated QMI TLV header"))?;
            let len = usize::from(u16::from_le_bytes([*lo, *hi]));
            let (value, tail) = rest
                .split_at_checked(len)
                .ok_or_else(|| invalid("truncated QMI TLV value"))?;
            if fields.0[usize::from(*tag)].replace(value).is_some() {
                return Err(invalid("duplicate QMI TLV"));
            }
            body = tail;
        }
        Ok(fields)
    }

    fn required(&self, tag: u8) -> io::Result<&'a [u8]> {
        self.0[usize::from(tag)].ok_or_else(|| invalid("missing required QMI TLV"))
    }

    fn word(&self, tag: u8) -> io::Result<u32> {
        self.required(tag)?
            .try_into()
            .map(u32::from_le_bytes)
            .map_err(|_| invalid("invalid length for QMI integer"))
    }
}

fn counted(field: &[u8], allowed: std::ops::RangeInclusive<usize>) -> io::Result<&[u8]> {
    let (len, bytes) = field
        .split_first_chunk()
        .ok_or_else(|| invalid("missing UIM Remote command length"))?;
    if usize::from(u16::from_le_bytes(*len)) != bytes.len() || !allowed.contains(&bytes.len()) {
        return Err(invalid("invalid UIM Remote command length"));
    }
    Ok(bytes)
}

pub(super) fn parse_indication(id: u16, body: &[u8], slot: u32) -> io::Result<Option<Indication>> {
    if !(APDU..=RESET).contains(&id) {
        return Ok(None);
    }
    let fields = Fields::parse(body)?;
    if fields.word(0x01)? != slot {
        return Ok(None);
    }
    let indication = match id {
        APDU => {
            let plain = fields.required(0x03)?;
            let command = if let Some(encrypted) = fields.0[0x10] {
                counted(plain, 0..=261)?;
                Command::Encrypted(counted(encrypted, 1..=400)?.to_vec())
            } else {
                Command::Plain(counted(plain, 1..=261)?.to_vec())
            };
            Indication::Apdu {
                id: fields.word(0x02)?,
                command,
            }
        }
        CONNECT => Indication::Connect,
        DISCONNECT => Indication::Disconnect,
        POWER_UP => {
            log::debug!(
                "Remote UIM slot={slot} power up timeout_ms={:?} voltage={:?}",
                fields.word(0x10).ok(),
                fields.word(0x11).ok()
            );
            Indication::PowerUp
        }
        POWER_DOWN => {
            log::debug!(
                "Remote UIM slot={slot} power down mode={:?}",
                fields.word(0x10).ok()
            );
            Indication::PowerDown
        }
        RESET => Indication::Reset,
        _ => unreachable!(),
    };
    Ok(Some(indication))
}

/// Only an explicit failure result establishes that the modem rejected a
/// request. A malformed or missing reply leaves the outcome unknown.
#[derive(Debug)]
pub(super) enum ReplyError {
    Rejected(u16),
    Io(io::Error),
}

pub(super) const ACCESS_DENIED: u16 = 0x0052;

impl From<io::Error> for ReplyError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ReplyError> for io::Error {
    fn from(error: ReplyError) -> Self {
        match error {
            ReplyError::Rejected(code) => {
                io::Error::other(format!("QMI request rejected (error {code:#06x})"))
            }
            ReplyError::Io(error) => error,
        }
    }
}

pub(super) fn check_result(body: &[u8]) -> Result<(), ReplyError> {
    let fields = Fields::parse(body)?;
    let &[lo, hi, error_lo, error_hi] = fields.required(0x02)? else {
        return Err(invalid("invalid QMI result length").into());
    };
    match u16::from_le_bytes([lo, hi]) {
        0 => Ok(()),
        1 => Err(ReplyError::Rejected(u16::from_le_bytes([
            error_lo, error_hi,
        ]))),
        _ => Err(invalid("invalid QMI result code").into()),
    }
}

fn put(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    // All callers use fixed-size fields or arrays bounded by the service IDL.
    out.push(tag);
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
}

fn pair(first: u32, second: u32) -> [u8; 8] {
    let mut value = [0; 8];
    value[..4].copy_from_slice(&first.to_le_bytes());
    value[4..].copy_from_slice(&second.to_le_bytes());
    value
}

pub(super) enum Event<'a> {
    Unavailable,
    Available,
    CardError,
    CardReset(&'a [u8]),
}

pub(super) fn event(slot: u32, event: Event<'_>) -> io::Result<Vec<u8>> {
    let kind = match event {
        Event::Unavailable => 0,
        Event::Available => 1,
        Event::CardError => 4,
        Event::CardReset(_) => 5,
    };
    let mut out = Vec::new();
    put(&mut out, 0x01, &pair(kind, slot));
    match event {
        Event::CardReset(atr) => {
            if !(1..=32).contains(&atr.len()) {
                return Err(invalid("invalid UIM Remote ATR length"));
            }
            let mut value = vec![atr.len() as u8];
            value.extend_from_slice(atr);
            put(&mut out, 0x10, &value);
        }
        Event::CardError => put(&mut out, 0x12, &0_u32.to_le_bytes()), // unknown cause
        Event::Unavailable | Event::Available => {}
    }
    Ok(out)
}

/// The segment describes the total response (including SW), its offset, and its bytes.
/// A transport failure carries mandatory fields only.
pub(super) fn apdu_response(
    slot: u32,
    id: u32,
    segment: Option<(usize, usize, &[u8])>,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    put(&mut out, 0x01, &u16::from(segment.is_none()).to_le_bytes());
    put(&mut out, 0x02, &slot.to_le_bytes());
    put(&mut out, 0x03, &id.to_le_bytes());
    if let Some((total, offset, bytes)) = segment {
        if total < 2
            || total > u32::MAX as usize
            || !(1..=MAX_SEGMENT).contains(&bytes.len())
            || total
                .checked_sub(offset)
                .is_none_or(|remaining| bytes.len() > remaining)
        {
            return Err(invalid("invalid UIM Remote response segment"));
        }
        put(&mut out, 0x10, &pair(total as u32, offset as u32));
        let mut value = (bytes.len() as u16).to_le_bytes().to_vec();
        value.extend_from_slice(bytes);
        put(&mut out, 0x11, &value);
    }
    Ok(out)
}

pub(super) fn field(body: &[u8], tag: u8) -> io::Result<&[u8]> {
    Fields::parse(body)?.required(tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_event_carries_actual_atr_in_an_octet_counted_array() {
        assert_eq!(
            event(2, Event::CardReset(&[0x3b, 0])).unwrap(),
            [1, 8, 0, 5, 0, 0, 0, 2, 0, 0, 0, 0x10, 3, 0, 2, 0x3b, 0]
        );
        assert!(event(1, Event::CardReset(&[])).is_err());
        assert!(event(1, Event::CardReset(&[0; 33])).is_err());
    }

    #[test]
    fn parses_unordered_apdu_fields_and_validates_both_lengths() {
        let mut packet = vec![
            0x03, 6, 0, 4, 0, 0, 0x70, 0, 0, 0x02, 4, 0, 0xff, 0xee, 0xdd, 0xcc, 0x01, 4, 0, 3, 0,
            0, 0, 0x85, 1, 0, 0xbb,
        ];
        assert_eq!(
            parse_indication(APDU, &packet, 3).unwrap(),
            Some(Indication::Apdu {
                id: 0xccddeeff,
                command: Command::Plain(vec![0, 0x70, 0, 0])
            })
        );
        packet[3] = 3;
        assert!(parse_indication(APDU, &packet, 3).is_err());
        packet[3] = 4;
        packet.pop();
        assert!(parse_indication(APDU, &packet, 3).is_err());
        assert!(parse_indication(APDU, &[1, 0], 3).is_err());
    }

    #[test]
    fn encrypted_apdu_on_another_slot_does_not_terminate_this_session() {
        let encrypted = [0x10, 2, 0, 0, 0, 1, 4, 0, 2, 0, 0, 0];
        assert_eq!(parse_indication(APDU, &encrypted, 1).unwrap(), None);
        assert_eq!(
            parse_indication(APDU, &encrypted, 2).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn offset_and_inner_length_can_exceed_one_byte() {
        let response = [0x6a; MAX_SEGMENT];
        let packet = apdu_response(3, 0x12345678, Some((2048, 1024, &response))).unwrap();
        assert_eq!(
            &packet[..35],
            &[
                1, 2, 0, 0, 0, 2, 4, 0, 3, 0, 0, 0, 3, 4, 0, 0x78, 0x56, 0x34, 0x12, 0x10, 8, 0, 0,
                8, 0, 0, 0, 4, 0, 0, 0x11, 2, 4, 0, 4
            ]
        );
        assert_eq!(&packet[35..], &response);
        assert!(apdu_response(1, 1, Some((2, usize::MAX, &[0]))).is_err());
        assert!(apdu_response(1, 1, Some((MAX_SEGMENT + 1, 0, &[0; MAX_SEGMENT + 1]))).is_err());
        assert_eq!(
            apdu_response(3, 1, None).unwrap(),
            [1, 2, 0, 1, 0, 2, 4, 0, 3, 0, 0, 0, 3, 4, 0, 1, 0, 0, 0]
        );
    }

    #[test]
    fn acknowledges_only_a_well_formed_success() {
        let success = [2, 4, 0, 0, 0, 0, 0];
        assert!(check_result(&success).is_ok());
        assert!(matches!(
            check_result(&[2, 4, 0, 1, 0, 0x52, 0]),
            Err(ReplyError::Rejected(ACCESS_DENIED))
        ));
        assert!(matches!(
            check_result(&[2, 4, 0, 2, 0, 0x52, 0]),
            Err(ReplyError::Io(_))
        ));
        assert!(check_result(&success.repeat(2)).is_err());
        assert!(check_result(&[0x40, 1, 0, 0x01]).is_err());
    }
}
