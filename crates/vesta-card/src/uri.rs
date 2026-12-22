//! URI fields shared by discovery URLs and MMS relay addresses.
use crate::addresses::Addresses;

pub(crate) fn host_port(authority: &str) -> bool {
    let port = if let Some(literal) = authority.strip_prefix('[') {
        let Some((address, tail)) = literal.split_once(']') else {
            return false;
        };
        if address.parse::<core::net::Ipv6Addr>().is_err() {
            return false;
        }
        tail
    } else {
        let end = authority.find(':').unwrap_or(authority.len());
        let (host, tail) = authority.split_at(end);
        if Addresses::validate_name(host).is_err() {
            return false;
        }
        tail
    };
    port.is_empty()
        || port.strip_prefix(':').is_some_and(|v| {
            !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && v.parse::<u16>().is_ok()
        })
}

pub(crate) fn component(text: &str, extra: &[u8]) -> bool {
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !(0..2).all(|_| bytes.next().is_some_and(|b| b.is_ascii_hexdigit())) {
                return false;
            }
        } else if !(byte.is_ascii_alphanumeric()
            || b"-_.!~*'()".contains(&byte)
            || extra.contains(&byte))
        {
            return false;
        }
    }
    true
}
