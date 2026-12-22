//! USAT geographical location reports (TS 31.111 §§7.10, 8.95–96 and TS 31.130 §8).
//! All decoded fields borrow from the terminal's report and require no allocation.

/// Reason codes used by the TS 31.130 GeoLocationException.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum LocationError {
    IncorrectParameters = 1,
    FunctionDisabled = 2,
    UnableToProcessCommand = 3,
    IncorrectInformation = 5,
}

use alloc::vec::Vec;
use LocationError::{IncorrectInformation, IncorrectParameters, UnableToProcessCommand};

#[derive(Clone, Copy, Debug)]
enum Source<'a> {
    Empty,
    Gad {
        shape: &'a [u8],
        count: usize,
        velocity: &'a [u8],
    },
    Nmea,
}

/// A single report. The GAD constructor takes the entire GAD shapes TLV value.
#[derive(Clone, Copy, Debug)]
pub struct LocationReport<'a> {
    raw: &'a [u8],
    source: Source<'a>,
}

// A callback may suspend on another proactive command. Retain its report
// only until that callback completes (or the session is reset).
pub(crate) enum SavedReport {
    Empty,
    Gad(Vec<u8>),
    Nmea(Vec<u8>),
}

impl SavedReport {
    pub(crate) fn report(&self) -> Result<LocationReport<'_>, LocationError> {
        match self {
            Self::Empty => Ok(LocationReport::no_fix()),
            Self::Gad(bytes) => LocationReport::from_gad(bytes),
            Self::Nmea(bytes) => LocationReport::from_nmea(bytes),
        }
    }
}

impl<'a> LocationReport<'a> {
    pub(crate) fn save(&self) -> SavedReport {
        match self.source {
            Source::Empty => SavedReport::Empty,
            Source::Gad { .. } => SavedReport::Gad(self.raw.into()),
            Source::Nmea => SavedReport::Nmea(self.raw.into()),
        }
    }

    /// The terminal returned device identities only.
    pub fn no_fix() -> Self {
        Self {
            raw: &[],
            source: Source::Empty,
        }
    }

    pub fn from_gad(raw: &'a [u8]) -> Result<Self, LocationError> {
        let (&len, rest) = raw.split_first().ok_or(IncorrectInformation)?;
        let (shape, rest) = rest
            .split_at_checked(usize::from(len))
            .ok_or(IncorrectInformation)?;
        let (&length, rest) = rest.split_first().ok_or(IncorrectInformation)?;
        // TS 31.111 §8.95 bounds velocity separately from the outer TLV.
        let velocity = rest
            .get(..usize::from(length))
            .ok_or(IncorrectInformation)?;
        let shape_type = *shape.first().ok_or(IncorrectInformation)? >> 4;
        let count = if shape_type == 5 {
            usize::from(shape[0] & 15)
        } else {
            1
        };
        let expected = match shape_type {
            0 => 7,
            1 => 8,
            3 => 11,
            5 if count >= 3 => 1 + count * 6,
            8 => 9,
            9 => 14,
            10 => 13,
            _ => return Err(UnableToProcessCommand),
        };
        if shape.len() != expected {
            return Err(IncorrectInformation);
        }
        if let Some(header) = velocity.first() {
            let kind = header >> 4;
            let expected = match kind {
                0 => 4,
                1 | 2 => 5,
                3 => 7,
                _ => return Err(UnableToProcessCommand),
            };
            if velocity.len() != expected {
                return Err(IncorrectInformation);
            }
        }
        Ok(Self {
            raw,
            source: Source::Gad {
                shape,
                count,
                velocity,
            },
        })
    }

    pub fn from_nmea(raw: &'a [u8]) -> Result<Self, LocationError> {
        if !raw.is_ascii() {
            return Err(IncorrectInformation);
        }
        // Include line termination if supplied. getResponseBuffer copies the
        // original sentence, including its checksum and delimiters.
        let sentence = raw
            .split_inclusive(|b| *b == b'\n')
            .find(|line| {
                matches!(line.get(..7), Some([b'$', a, b, kind @ .., b','])
                if a.is_ascii_uppercase() && b.is_ascii_uppercase() &&
                   matches!(kind, b"RMC" | b"GGA" | b"GLL" | b"GNS"))
            })
            .unwrap_or_default();
        Ok(Self {
            raw: sentence,
            source: Source::Nmea,
        })
    }

    /// Bytes available to GeoLocationInfo.getResponseBuffer.
    pub fn response_buffer(&self) -> &'a [u8] {
        self.raw
    }

    fn nmea_field(&self, index: usize) -> Result<&[u8], LocationError> {
        self.raw
            .split(|b| matches!(b, b'*' | b'\r' | b'\n'))
            .next()
            .and_then(|line| line.split(|b| *b == b',').nth(index))
            .filter(|field| !field.is_empty())
            .ok_or(UnableToProcessCommand)
    }

    fn coordinate(&self, longitude: bool) -> Result<i32, LocationError> {
        match self.source {
            Source::Empty => Err(IncorrectInformation),
            Source::Gad { shape, count, .. } => {
                let mut sum = 0i64;
                for point in shape[1..1 + count * 6].as_chunks::<6>().0 {
                    let coord = if longitude {
                        i32::from_be_bytes([
                            if point[3] & 0x80 == 0 { 0 } else { 0xff },
                            point[3],
                            point[4],
                            point[5],
                        ])
                    } else {
                        let magnitude =
                            i32::from_be_bytes([0, point[0] & 0x7f, point[1], point[2]]);
                        if point[0] & 0x80 == 0 {
                            magnitude
                        } else {
                            -magnitude
                        }
                    };
                    sum += i64::from(coord);
                }
                let limit = if longitude { 180 } else { 90 };
                let seconds = sum.unsigned_abs() * limit * 3600 / ((1 << 23) * count as u64);
                Ok(pack_coordinate(sum < 0, seconds))
            }
            Source::Nmea => {
                let first = match self.raw.get(3..6) {
                    Some(b"RMC") => 3,
                    Some(b"GGA" | b"GNS") => 2,
                    Some(b"GLL") => 1,
                    _ => return Err(UnableToProcessCommand),
                } + if longitude { 2 } else { 0 };
                let field = self.nmea_field(first)?;
                let sign = match (longitude, self.nmea_field(first + 1)?) {
                    (true, b"E") | (false, b"N") => false,
                    (true, b"W") | (false, b"S") => true,
                    _ => return Err(IncorrectInformation),
                };
                let degrees_len = if longitude { 3 } else { 2 };
                let (whole, fraction) =
                    field.split_at(field.iter().position(|b| *b == b'.').unwrap_or(field.len()));
                if whole.len() != degrees_len + 2
                    || !whole.iter().all(u8::is_ascii_digit)
                    || !fraction
                        .get(1..)
                        .unwrap_or_default()
                        .iter()
                        .all(u8::is_ascii_digit)
                {
                    return Err(IncorrectInformation);
                }
                let number = |s: &[u8]| s.iter().fold(0u64, |n, b| n * 10 + u64::from(b - b'0'));
                let degrees = number(&whole[..degrees_len]);
                let minutes = number(&whole[degrees_len..]);
                // Compute floor(60 * decimal fraction) without rounding up or
                // overflowing, even for a sentence with many fractional digits.
                let frac = fraction.get(1..).unwrap_or_default();
                let seconds = frac
                    .iter()
                    .rev()
                    .fold(0u64, |carry, d| (60 * u64::from(d - b'0') + carry) / 10);
                let limit = if longitude { 180 } else { 90 };
                if minutes >= 60
                    || degrees > limit
                    || (degrees == limit && (minutes != 0 || frac.iter().any(|d| *d != b'0')))
                {
                    return Err(IncorrectInformation);
                }
                Ok(pack_coordinate(
                    sign,
                    degrees * 3600 + minutes * 60 + seconds,
                ))
            }
        }
    }

    /// Degrees, minutes and seconds in the TS 31.130 signed four-octet representation.
    pub fn latitude(&self) -> Result<i32, LocationError> {
        self.coordinate(false)
    }

    pub fn longitude(&self) -> Result<i32, LocationError> {
        self.coordinate(true)
    }

    pub fn altitude(&self) -> Result<i32, LocationError> {
        match self.source {
            Source::Empty => Err(IncorrectInformation),
            Source::Gad { shape, .. } => {
                if !matches!(shape[0] >> 4, 8 | 9) {
                    return Err(UnableToProcessCommand);
                }
                let [hi, lo] = [shape[7], shape[8]];
                let altitude = i32::from(u16::from_be_bytes([hi & 0x7f, lo]));
                Ok(if hi & 0x80 == 0 { altitude } else { -altitude })
            }
            Source::Nmea => {
                let (height, separation) = match self.raw.get(3..6) {
                    Some(b"GGA") => (9, 11),
                    Some(b"GNS") => (9, 10),
                    _ => return Err(UnableToProcessCommand),
                };
                let meters =
                    decimal(self.nmea_field(height)?)? + decimal(self.nmea_field(separation)?)?;
                if !(f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&meters) {
                    return Err(IncorrectInformation);
                }
                Ok(meters as i32)
            }
        }
    }

    /// TS 31.130 velocity field selector (0–3) and packed return value.
    pub fn velocity(&self, field: u8) -> Result<i32, LocationError> {
        if field > 3 {
            return Err(IncorrectParameters);
        }
        match self.source {
            Source::Empty => Err(IncorrectInformation),
            Source::Gad { velocity, .. } => {
                let header = *velocity.first().ok_or(UnableToProcessCommand)?;
                let kind = header >> 4;
                let mut result = [header & 0xf0 | field << 2, 0, 0, 0];
                match (field, kind) {
                    (0, _) => {
                        result[0] |= header & 1;
                        result[1..].copy_from_slice(&velocity[1..4]);
                    }
                    (1, 1 | 3) => {
                        result[0] |= header & 2;
                        result[3] = velocity[4];
                    }
                    (2, 2) => result[3] = velocity[4],
                    (2, 3) => result[3] = velocity[5],
                    (3, 3) => result[3] = velocity[6],
                    _ => return Err(UnableToProcessCommand),
                }
                Ok(i32::from_be_bytes(result))
            }
            Source::Nmea => {
                if field != 0 || self.raw.get(3..6) != Some(b"RMC") {
                    return Err(UnableToProcessCommand);
                }
                let speed = decimal(self.nmea_field(7)?)? * 1.852;
                let course = decimal(self.nmea_field(8)?)?;
                if !(0.0..65536.0).contains(&speed) || !(0.0..360.0).contains(&course) {
                    return Err(IncorrectInformation);
                }
                let [a, b] = (course as u16).to_be_bytes();
                let [c, d] = (speed as u16).to_be_bytes();
                Ok(i32::from_be_bytes([0x80 | a, b, c, d]))
            }
        }
    }
}

fn pack_coordinate(negative: bool, seconds: u64) -> i32 {
    i32::from_be_bytes([
        if negative { 0x80 } else { 0 },
        (seconds / 3600) as u8,
        (seconds / 60 % 60) as u8,
        (seconds % 60) as u8,
    ])
}

fn decimal(field: &[u8]) -> Result<f64, LocationError> {
    let digits = field
        .strip_prefix(b"-")
        .or_else(|| field.strip_prefix(b"+"))
        .unwrap_or(field);
    if !digits.iter().all(|b| b.is_ascii_digit() || *b == b'.') {
        return Err(IncorrectInformation);
    }
    core::str::from_utf8(field)
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or(IncorrectInformation)
}
