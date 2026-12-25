//! GlobalPlatform Amendment B §3.4. Each administration POST has one response.
use alloc::{format, string::String, vec::Vec};
use core::{fmt::Write, mem, str};
use httparse::{Status, EMPTY_HEADER};
use iri_string::types::UriReferenceStr;
use vesta_card::{Result, Scp81Delivery, Sw};

const PROTOCOL: &str = "globalplatform-remote-admin/1.0";
const COMMAND_TYPE: &str = "application/vnd.globalplatform.card-content-mgt";
const RESPONSE_TYPE: &str = "application/vnd.globalplatform.card-content-mgt-response;version=1.0";
const MAX_HEADERS: usize = 16 * 1024;
const MAX_SCRIPT: usize = 1024 * 1024;

pub struct Config {
    host: String,
    from: String,
    pub uri: String,
    decoder: Decoder,
}

pub struct Reply {
    pub script: Vec<u8>,
    pub target: Option<Vec<u8>>,
    pub next: bool,
}

fn visible(value: &[u8]) -> Result<&str> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_graphic) {
        return Err(Sw::DATA);
    }
    str::from_utf8(value).map_err(|_| Sw::DATA)
}

fn path(value: &[u8]) -> Result<&str> {
    let text = visible(value)?;
    let uri = UriReferenceStr::new(text).map_err(|_| Sw::DATA)?;
    if !text.starts_with('/') || uri.authority_str().is_some() || uri.fragment_str().is_some() {
        return Err(Sw::DATA);
    }
    Ok(text)
}

fn authority(value: &[u8]) -> Result<&str> {
    let host = visible(value)?;
    let text = format!("//{host}");
    let uri = UriReferenceStr::new(&text).map_err(|_| Sw::DATA)?;
    let authority = uri.authority_components().ok_or(Sw::DATA)?;
    if uri.authority_str() != Some(host)
        || authority.host().is_empty()
        || authority.userinfo().is_some()
    {
        return Err(Sw::DATA);
    }
    if let Some(port) = authority.port() {
        if port.parse::<u16>().map_err(|_| Sw::DATA)? == 0 {
            return Err(Sw::DATA);
        }
    }
    Ok(host)
}

impl Config {
    pub fn new(host: &[u8], from: &[u8], uri: &[u8]) -> Result<Self> {
        Ok(Self {
            host: authority(host)?.into(),
            from: visible(from)?.into(),
            uri: path(uri)?.into(),
            decoder: Decoder::default(),
        })
    }

    pub fn restore_uri(&mut self, uri: &[u8]) -> Result<()> {
        self.uri = path(uri)?.into();
        Ok(())
    }

    pub fn discard_partial_response(&mut self) {
        self.decoder = Decoder::default();
    }

    pub fn post(&self, response: Option<&Scp81Delivery>, resume: bool) -> Vec<u8> {
        let mut head = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nX-Admin-Protocol: {PROTOCOL}\r\nX-Admin-From: {}\r\n",
            self.uri, self.host, self.from
        );
        if resume {
            head.push_str("X-Admin-Resume: true\r\n");
        }
        if let Some(Scp81Delivery::Delivered(body)) = response {
            write!(head, "Content-Type: {RESPONSE_TYPE}\r\nContent-Length: {}\r\nX-Admin-Script-Status: ok\r\n", body.len()).expect("format into String");
        }
        if let Some(status) = match response {
            Some(Scp81Delivery::UnknownApplication) => Some("unknown-application"),
            Some(Scp81Delivery::NotSecurityDomain) => Some("not-a-security-domain"),
            Some(Scp81Delivery::SecurityError) => Some("security-error"),
            _ => None,
        } {
            write!(head, "X-Admin-Script-Status: {status}\r\n").expect("format into String");
        }
        head.push_str("\r\n");
        let mut request = head.into_bytes();
        if let Some(Scp81Delivery::Delivered(body)) = response {
            request.extend_from_slice(body);
        }
        request
    }

    /// Feed newly decrypted bytes. A complete message may update the URI of the next POST.
    pub fn read_response(&mut self, mut data: &[u8]) -> Result<Option<Reply>> {
        let decoder = &mut self.decoder;
        while !data.is_empty() {
            let complete = decoder.consume(&mut data, true)?;
            if complete {
                if !data.is_empty() {
                    return Err(Sw::DATA); // The client never pipelines administration requests.
                }
                let Decoder {
                    script,
                    target,
                    next_uri,
                    ..
                } = mem::take(decoder);
                if !script.is_empty() && !matches!(script[0], 0xaa | 0xae) {
                    return Err(Sw::DATA);
                }
                let next = next_uri.is_some();
                if let Some(uri) = next_uri {
                    self.uri = uri;
                }
                return Ok(Some(Reply {
                    script,
                    target,
                    next,
                }));
            }
        }
        Ok(None)
    }
}

#[derive(Default)]
enum Stage {
    #[default]
    Head,
    Body(usize),
    ChunkSize,
    Chunk(usize),
    ChunkEnd,
    Trailers,
}

#[derive(Default)]
pub struct Decoder {
    stage: Stage,
    framing: Vec<u8>,
    script: Vec<u8>,
    next_uri: Option<String>,
    target: Option<Vec<u8>>,
    metadata_bytes: usize,
}

// Scan each octet once, even when BIP delivers a single byte per TLS read.
fn take_until(buf: &mut Vec<u8>, data: &mut &[u8], end: &[u8], limit: usize) -> Result<bool> {
    for (i, &byte) in data.iter().enumerate() {
        if buf.len() >= limit {
            return Err(Sw::LENGTH);
        }
        if (byte == b'\n') != (buf.last() == Some(&b'\r')) {
            return Err(Sw::DATA);
        }
        buf.push(byte);
        if buf.ends_with(end) {
            *data = &data[i + 1..];
            return Ok(true);
        }
    }
    *data = &[];
    Ok(false)
}

fn header<'a>(fields: &[httparse::Header<'a>], names: &[&str]) -> Result<Option<&'a [u8]>> {
    let mut matches = fields
        .iter()
        .filter(|h| names.iter().any(|name| h.name.eq_ignore_ascii_case(name)));
    let value = matches.next().map(|h| h.value);
    if matches.next().is_some() {
        Err(Sw::DATA)
    } else {
        Ok(value)
    }
}

fn target_aid(value: &[u8]) -> Result<Vec<u8>> {
    let (rid, pix) = visible(value)?
        .strip_prefix("//aid/")
        .and_then(|s| s.split_once('/'))
        .ok_or(Sw::DATA)?;
    if rid.len() != 10 || pix.len() > 22 || !pix.len().is_multiple_of(2) {
        return Err(Sw::DATA);
    }
    if !rid
        .bytes()
        .chain(pix.bytes())
        .all(|b| b.is_ascii_hexdigit())
    {
        return Err(Sw::DATA);
    }
    let hex = format!("{rid}{pix}");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| Sw::DATA))
        .collect()
}

fn command_type(raw: &[u8]) -> bool {
    let Some((media, params)) = str::from_utf8(raw).ok().and_then(|s| s.split_once(';')) else {
        return false;
    };
    let Some((name, value)) = params.trim().split_once('=') else {
        return false;
    };
    media.trim().eq_ignore_ascii_case(COMMAND_TYPE)
        && name.trim().eq_ignore_ascii_case("version")
        && matches!(value.trim(), "1.0" | "\"1.0\"")
}

impl Decoder {
    fn head(&mut self, administration: bool) -> Result<bool> {
        let mut headers = [EMPTY_HEADER; 64];
        let mut response = httparse::Response::new(&mut headers);
        let parsed = response.parse(&self.framing).map_err(|_| Sw::DATA)?;
        if parsed != Status::Complete(self.framing.len()) || response.version != Some(1) {
            return Err(Sw::DATA);
        }
        let fields = response.headers;
        if administration {
            if header(fields, &["X-Admin-Protocol"])? != Some(PROTOCOL.as_bytes()) {
                return Err(Sw::DATA);
            }
            self.target = header(fields, &["X-Admin-Targeted-Application"])?
                .map(target_aid)
                .transpose()?;
            self.next_uri = header(fields, &["X-Admin-Next-URI", "SCWS-Next-URI"])?
                .map(path)
                .transpose()?
                .map(String::from);
        }
        let length = header(fields, &["Content-Length"])?;
        let coding = header(fields, &["Transfer-Encoding"])?;
        let media = header(fields, &["Content-Type"])?;
        match response.code {
            Some(204) if administration && coding.is_none() && length.is_none_or(|v| v == b"0") => {
                return Ok(true)
            }
            Some(200)
                if media.is_some_and(|v| {
                    if administration {
                        command_type(v)
                    } else {
                        v.split(|b| *b == b';').next().is_some_and(|m| {
                            m.trim_ascii()
                                .eq_ignore_ascii_case(b"application/3gpp-prose-pc3ch+xml")
                        })
                    }
                }) => {}
            _ => return Err(Sw::DATA),
        }
        self.stage = match (length, coding) {
            (Some(n), None) if n.iter().all(u8::is_ascii_digit) => {
                let n = visible(n)?.parse::<usize>().map_err(|_| Sw::LENGTH)?;
                if !(1..=MAX_SCRIPT).contains(&n) {
                    return Err(Sw::LENGTH);
                }
                Stage::Body(n)
            }
            (None, Some(v)) if v.eq_ignore_ascii_case(b"chunked") => Stage::ChunkSize,
            _ => return Err(Sw::DATA),
        };
        Ok(false)
    }

    pub fn prose_body(&mut self, mut data: &[u8]) -> Result<Option<Vec<u8>>> {
        while !data.is_empty() {
            if self.consume(&mut data, false)? {
                if !data.is_empty() {
                    return Err(Sw::DATA);
                }
                return Ok(Some(mem::take(&mut self.script)));
            }
        }
        Ok(None)
    }
    fn consume(&mut self, data: &mut &[u8], administration: bool) -> Result<bool> {
        let complete = match self.stage {
            Stage::Head => {
                if !take_until(&mut self.framing, data, b"\r\n\r\n", MAX_HEADERS)? {
                    return Ok(false);
                }
                self.head(administration)?
            }
            Stage::Body(ref mut remaining) | Stage::Chunk(ref mut remaining) => {
                let take = data.len().min(*remaining);
                self.script.extend_from_slice(&data[..take]);
                *data = &data[take..];
                *remaining -= take;
                if *remaining != 0 {
                    return Ok(false);
                }
                if matches!(self.stage, Stage::Body(_)) {
                    return Ok(true);
                }
                self.stage = Stage::ChunkEnd;
                false
            }
            Stage::ChunkSize | Stage::ChunkEnd | Stage::Trailers => {
                if !take_until(&mut self.framing, data, b"\r\n", MAX_HEADERS)? {
                    return Ok(false);
                }
                self.metadata_bytes += self.framing.len();
                // Includes sizes, extensions, delimiters and trailers, even for single-byte chunks.
                if self.metadata_bytes > 6 * MAX_SCRIPT + MAX_HEADERS {
                    return Err(Sw::LENGTH);
                }
                self.chunk_line()?
            }
        };
        self.framing.clear();
        Ok(complete)
    }

    fn chunk_line(&mut self) -> Result<bool> {
        match self.stage {
            Stage::ChunkSize => {
                if !self.framing.first().is_some_and(u8::is_ascii_hexdigit) {
                    return Err(Sw::DATA);
                }
                let Status::Complete((used, n)) =
                    httparse::parse_chunk_size(&self.framing).map_err(|_| Sw::DATA)?
                else {
                    return Err(Sw::DATA);
                };
                if used != self.framing.len() {
                    return Err(Sw::DATA);
                }
                let n = usize::try_from(n).map_err(|_| Sw::LENGTH)?;
                if n > MAX_SCRIPT - self.script.len() {
                    return Err(Sw::LENGTH);
                }
                self.stage = if n == 0 {
                    Stage::Trailers
                } else {
                    Stage::Chunk(n)
                };
            }
            Stage::ChunkEnd if self.framing == b"\r\n" => self.stage = Stage::ChunkSize,
            Stage::Trailers if self.framing == b"\r\n" => {
                return (!self.script.is_empty()).then_some(true).ok_or(Sw::DATA)
            }
            Stage::Trailers => {
                self.framing.extend_from_slice(b"\r\n");
                let mut fields = [EMPTY_HEADER; 1];
                let Status::Complete((used, [field])) =
                    httparse::parse_headers(&self.framing, &mut fields).map_err(|_| Sw::DATA)?
                else {
                    return Err(Sw::DATA);
                };
                if used != self.framing.len()
                    || [
                        "Content-Length",
                        "Transfer-Encoding",
                        "Content-Type",
                        "X-Admin-Protocol",
                        "X-Admin-Next-URI",
                        "SCWS-Next-URI",
                        "X-Admin-Targeted-Application",
                    ]
                    .iter()
                    .any(|k| field.name.eq_ignore_ascii_case(k))
                {
                    return Err(Sw::DATA);
                }
            }
            _ => return Err(Sw::DATA),
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const CONTENT: &str =
        "Content-Type: application/vnd.globalplatform.card-content-mgt;version=1.0\r\n";

    fn test_config() -> Config {
        Config::new(b"localhost:8001", b"//se-id/example", b"/start").unwrap()
    }

    fn response(code: u16, fields: &str, body: &[u8]) -> Vec<u8> {
        let mut response =
            format!("HTTP/1.1 {code} Status\r\nX-Admin-Protocol: {PROTOCOL}\r\n{fields}\r\n")
                .into_bytes();
        response.extend_from_slice(body);
        response
    }

    #[test]
    fn annex_a_post_sequence() {
        let mut config = test_config();
        assert_eq!(config.post(None, false), b"POST /start HTTP/1.1\r\nHost: localhost:8001\r\nX-Admin-Protocol: globalplatform-remote-admin/1.0\r\nX-Admin-From: //se-id/example\r\n\r\n");
        let body = b"\xaa\x07\x22\x05\x80\xca\x00\x45\x00";
        let packet = response(200, &format!("{CONTENT}Content-Length: 9\r\nX-Admin-Targeted-Application: //aid/A000000001/0042\r\nX-Admin-Next-URI: /step?cmd=2\r\n"), body);
        for split in 0..packet.len() {
            let mut config = test_config();
            assert!(config.read_response(&packet[..split]).unwrap().is_none());
            let reply = config.read_response(&packet[split..]).unwrap().unwrap();
            assert_eq!(reply.script, body);
            assert!(reply.next);
            let post = config.post(Some(&Scp81Delivery::Delivered(vec![0xab, 0])), false);
            assert!(post.starts_with(b"POST /step?cmd=2 HTTP/1.1\r\n"));
            assert!(
                post.ends_with(b"Content-Length: 2\r\nX-Admin-Script-Status: ok\r\n\r\n\xab\x00")
            );
        }
        let terminal = response(204, "", b"");
        let reply = config.read_response(&terminal).unwrap().unwrap();
        assert!(!reply.next && reply.script.is_empty());
        let resumed = response(204, "SCWS-Next-URI: /poll\r\n", b"");
        let reply = config.read_response(&resumed).unwrap().unwrap();
        assert!(reply.next && reply.script.is_empty());
        assert!(config.post(None, false).starts_with(b"POST /poll "));
    }

    #[test]
    fn fragmented_chunks_extensions_and_trailers() {
        let packet = response(
            200,
            &format!("{CONTENT}Transfer-Encoding: chunked\r\nUnrelated: OK\r\n"),
            b"1;foo=bar\r\n\xae\r\n3\r\n\x80\0\0\r\n0\r\nChecksum: ignored\r\n\r\n",
        );
        let mut config = test_config();
        for &byte in &packet[..packet.len() - 1] {
            assert!(config.read_response(&[byte]).unwrap().is_none());
        }
        let reply = config
            .read_response(packet.last_chunk::<1>().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(reply.script, b"\xae\x80\0\0");
        assert!(!reply.next);
    }

    #[test]
    fn explicit_other_application_is_an_http_delivery_target() {
        let message = response(200, &format!("{CONTENT}Content-Length: 2\r\nX-Admin-Targeted-Application: //aid/A000000001/42\r\n"), b"\xaa\0");
        let reply = test_config().read_response(&message).unwrap().unwrap();
        assert_eq!(reply.script, b"\xaa\0");
        assert_eq!(reply.target.as_deref(), Some(&[0xa0, 0, 0, 0, 1, 0x42][..]));
    }

    #[test]
    fn malformed_framing_and_targets_are_rejected() {
        for (fields, body) in [
            (
                "Content-Length: 2\r\nTransfer-Encoding: chunked\r\n",
                b"\xaa\0".as_slice(),
            ),
            ("Content-Length: 2\r\ncontent-length: 2\r\n", b"\xaa\0"),
            ("Content-Length: 2\r\n", b"\xaa\0X"),
            (
                "Content-Length: 2\r\nX-Admin-Targeted-Application: //aid/A000000001/4\r\n",
                b"\xaa\0",
            ),
            (
                "Transfer-Encoding: chunked\r\n",
                b"1\r\n\xaa\r\n0\r\nX-Admin-Next-URI: /x\r\n\r\n",
            ),
            ("Transfer-Encoding: chunked\r\n", b"100001\r\n"),
            ("Content-Length: 1048577\r\n", b""),
            ("Content-Length: 1\r\n", b"\x80"),
            (
                "Content-Length: 2\r\nX-Admin-Next-URI: https://elsewhere/\r\n",
                b"\xaa\0",
            ),
        ] {
            assert!(test_config()
                .read_response(&response(200, &format!("{CONTENT}{fields}"), body))
                .is_err());
        }
        assert!(test_config()
            .read_response(b"HTTP/1.1 204 OK\r\n\r\n")
            .is_err());
        assert!(test_config()
            .read_response(&response(204, "", b"x"))
            .is_err());
        assert!(test_config()
            .read_response(&[b'x'; MAX_HEADERS + 1])
            .is_err());
    }

    #[test]
    fn delivery_errors_have_no_response_string() {
        let config = test_config();
        for (delivery, status) in [
            (Scp81Delivery::UnknownApplication, "unknown-application"),
            (Scp81Delivery::NotSecurityDomain, "not-a-security-domain"),
            (Scp81Delivery::SecurityError, "security-error"),
        ] {
            let request = String::from_utf8(config.post(Some(&delivery), false)).unwrap();
            assert!(request.ends_with(&format!("X-Admin-Script-Status: {status}\r\n\r\n")));
            assert!(!request.contains("Content-"));
        }
    }

    #[test]
    fn validated_request_fields() {
        assert!(Config::new(b"[::1]:443", b"test", b"/v1?q=yes").is_ok());
        for host in [
            b"a@localhost".as_slice(),
            b"[::1]:65536",
            b"x\r\nHost:bad",
            b"a:",
        ] {
            assert!(Config::new(host, b"x", b"/").is_err());
        }
        for uri in [b"//elsewhere/".as_slice(), b"/some path", b"/p#f", b"/\\h"] {
            assert!(Config::new(b"localhost", b"x", uri).is_err());
        }
        assert!(Config::new(b"localhost", b"x\r\nOther: injected", b"/").is_err());
    }
}
