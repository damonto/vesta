/// Return the content start and end of a TLV in a known-good fixture.
pub fn tlv(data: &[u8], start: usize) -> (usize, usize) {
    let mut length = start + 1;
    if data[start] & 31 == 31 {
        while data[length] & 0x80 != 0 {
            length += 1;
        }
        length += 1;
    }
    let first = data[length];
    if first < 128 {
        (length + 1, length + 1 + usize::from(first))
    } else {
        let content = length + 1 + usize::from(first & 127);
        let size = data[length + 1..content]
            .iter()
            .fold(0usize, |n, b| n * 256 + usize::from(*b));
        (content, content + size)
    }
}
