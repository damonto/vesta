//! Text encodings used by host provisioning files and commands.
use crate::Error;

pub fn parse_iccid(digits: &str) -> Result<[u8; 10], Error> {
    if !(19..=20).contains(&digits.len()) || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err("expected a 19 or 20 digit ICCID".into());
    }
    let mut result = [0xff; 10];
    for (byte, pair) in result.iter_mut().zip(digits.as_bytes().chunks(2)) {
        *byte = (pair[0] - b'0') | pair.get(1).map_or(15, |c| c - b'0') << 4;
    }
    Ok(result)
}

pub fn parse_hex_octets(input: &str) -> Result<Vec<u8>, Error> {
    if !input.len().is_multiple_of(2) || !input.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected hexadecimal octets".into());
    }
    (0..input.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&input[i..i + 2], 16)?))
        .collect()
}

#[cfg(test)]
pub(crate) fn parse_eid(s: &str) -> Result<[u8; 16], Error> {
    Ok(s.parse::<vesta_card::Eid>()?.into_bytes())
}
