use std::collections::BTreeMap;

/// TS.48 file-control templates use one-byte tags and short-form lengths.
/// Only inspect direct children of the FCP, ignoring tag bytes in nested values.
pub fn fields(response: &[u8]) -> BTreeMap<u8, &[u8]> {
    fields_with_status(response, [0x90, 0])
}

pub fn fields_with_status(response: &[u8], expected: [u8; 2]) -> BTreeMap<u8, &[u8]> {
    let mut fields = BTreeMap::new();
    assert_eq!(response[0], 0x62);
    assert_eq!(response.last_chunk(), Some(&expected));
    let mut body = &response[2..response.len() - 2];
    assert_eq!(usize::from(response[1]), body.len());
    while !body.is_empty() {
        let (tag, len) = (body[0], usize::from(body[1]));
        let (value, rest) = body[2..].split_at(len);
        assert!(fields.insert(tag, value).is_none());
        body = rest;
    }
    fields
}
