use crate::uri::{component, host_port};
use iri_string::types::UriAbsoluteStr;

pub(super) fn valid(bytes: &[u8]) -> bool {
    let Ok(text) = core::str::from_utf8(bytes) else {
        return false;
    };
    // RFC 3261 §25.1 puts a bracketed IPv6 host in the SIP scheme-specific
    // part. An RFC 3986 path parser alone rejects that address.
    if let Some((scheme, address)) = text.split_once(':') {
        if scheme.eq_ignore_ascii_case("sip") || scheme.eq_ignore_ascii_case("sips") {
            return sip(address);
        }
    }
    let Ok(uri) = UriAbsoluteStr::new(text) else {
        return false;
    };
    if let Some(authority) = uri.authority_components() {
        return !authority.host().is_empty();
    }
    !uri.path_str().is_empty()
        && !["http", "https", "imap", "imaps"]
            .iter()
            .any(|scheme| uri.scheme_str().eq_ignore_ascii_case(scheme))
}

fn sip(address: &str) -> bool {
    let mut server = address;
    if let Some((userinfo, rest)) = address.split_once('@') {
        let (user, password) = userinfo.split_once(':').unwrap_or((userinfo, ""));
        if user.is_empty() || !component(user, b"&=+$,;?/") || !component(password, b"&=+$,") {
            return false;
        }
        server = rest;
    }
    let (location, headers) = server
        .split_once('?')
        .map_or((server, None), |(s, h)| (s, Some(h)));
    let mut parts = location.split(';');
    let hostport = parts.next().unwrap_or_default();
    if !host_port(hostport) {
        return false;
    }
    if !parts.all(|p| {
        let (name, value) = p.split_once('=').map_or((p, None), |(n, v)| (n, Some(v)));
        !name.is_empty()
            && component(name, b"[]/:&+$")
            && value.is_none_or(|v| !v.is_empty() && component(v, b"[]/:&+$"))
    }) {
        return false;
    }
    headers.is_none_or(|h| {
        h.split('&').all(|pair| {
            pair.split_once('=').is_some_and(|(name, value)| {
                !name.is_empty() && component(name, b"[]/?:+$") && component(value, b"[]/?:+$")
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::valid;

    #[test]
    fn absolute_and_sip_relay_addresses() {
        for text in [
            "http://[::1]/mms",
            "imaps://server.test/inbox",
            "SIPS:a;b?p@[2001:db8::1]:5061;transport=tcp?subject=hi%20there",
        ] {
            assert!(valid(text.as_bytes()), "{text}");
        }
        for text in [
            "/relative",
            "http:/",
            "http://:80/mms",
            "sip:",
            "sip:[bad]",
            "sip:a@host:bad",
            "sip:a@b@c",
            "sip:a;=x",
            "sip:a?x",
            "sip:x%zz@host",
        ] {
            assert!(!valid(text.as_bytes()), "{text}");
        }
    }
}
