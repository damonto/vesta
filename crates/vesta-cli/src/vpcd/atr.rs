use super::{invalid, Protocol};
use std::io;

pub(super) fn for_protocol(raw: &[u8], protocol: Protocol) -> io::Result<Vec<u8>> {
    if raw.len() < 10
        || raw[0] != 0x3b
        || raw[1] & 0xf0 != 0x90
        || raw[2..8] != vesta_card::ATR[2..8]
        || raw[8] & !1 != vesta_card::ATR[8]
        || raw.len() != 10 + usize::from(raw[1] & 15)
        || raw[1..].iter().fold(0, |checksum, byte| checksum ^ byte) != 0
    {
        return Err(invalid("invalid Vesta ATR"));
    }
    let mut atr = raw[..raw.len() - 1].to_vec();
    match protocol {
        Protocol::T0 => {
            atr[4] = 0x80;
            atr.remove(5);
        }
        Protocol::T1 => atr[3] = 0x81,
    }
    atr.push(atr[1..].iter().fold(0, |checksum, byte| checksum ^ byte));
    Ok(atr)
}
