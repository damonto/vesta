use super::{Result, INVALID};
use std::collections::BTreeMap;

pub(super) fn take<'a>(input: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    input.split_off(..len).ok_or(INVALID)
}
pub(super) fn byte(input: &mut &[u8]) -> Result<u8> {
    input.split_off_first().copied().ok_or(INVALID)
}
pub(super) fn word(input: &mut &[u8]) -> Result<u16> {
    Ok(u16::from_be_bytes(
        take(input, 2)?.try_into().map_err(|_| INVALID)?,
    ))
}
pub(super) fn vector8<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = byte(input)?;
    take(input, usize::from(len))
}
pub(super) fn vector16<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = word(input)?;
    take(input, usize::from(len))
}
pub(super) fn end(input: &[u8]) -> Result<()> {
    input.is_empty().then_some(()).ok_or(INVALID)
}
pub(super) fn put_vector(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    out.extend(
        u16::try_from(value.len())
            .map_err(|_| INVALID)?
            .to_be_bytes(),
    );
    out.extend_from_slice(value);
    Ok(())
}
pub(super) fn extension(out: &mut Vec<u8>, kind: u16, value: &[u8]) -> Result<()> {
    out.extend(kind.to_be_bytes());
    put_vector(out, value)
}
pub(super) fn extensions(mut input: &[u8]) -> Result<BTreeMap<u16, &[u8]>> {
    let mut entries = vector16(&mut input)?;
    end(input)?;
    let mut result = BTreeMap::new();
    while !entries.is_empty() {
        let kind = word(&mut entries)?;
        if result.insert(kind, vector16(&mut entries)?).is_some() {
            return Err(INVALID);
        }
    }
    Ok(result)
}
pub(super) fn handshake(kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(body.len()).map_err(|_| INVALID)?;
    if len > 0xff_ffff {
        return Err(INVALID);
    }
    let mut message = vec![kind];
    message.extend_from_slice(&len.to_be_bytes()[1..]);
    message.extend_from_slice(body);
    Ok(message)
}
pub(super) fn header(kind: u8, len: usize) -> Result<[u8; 5]> {
    let [high, low] = u16::try_from(len).map_err(|_| INVALID)?.to_be_bytes();
    Ok([kind, 3, 3, high, low])
}
