//! GlobalPlatform Amendment B administration over the card's BIP stream.
pub(crate) use vesta_scp::http;
pub(crate) mod recovery;
use vesta_scp::scp81::{self, Tls};

use openssl::ssl::{
    ErrorCode, Ssl, SslContext, SslMethod, SslOptions, SslStream, SslVerifyMode, SslVersion,
};
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
};
use vesta_card::{Card, Result, Sw};
use zeroize::Zeroizing;

fn query_id() -> Result<u16> {
    let mut id = [0; 2];
    openssl::rand::rand_bytes(&mut id).map_err(|_| Sw(0x6581))?;
    Ok(u16::from_be_bytes(id))
}
pub(crate) fn trigger(card: &mut Card, tar: [u8; 3], trigger: &[u8]) -> Result<Vec<u8>> {
    scp81::trigger::<Transport>(card, tar, trigger, query_id)
}
// OpenSSL reads and writes TLS records here. Only BIP terminal responses and
// proactive SEND DATA commands move bytes across the card boundary.
#[derive(Default)]
pub(crate) struct Records {
    pub(crate) input: VecDeque<u8>,
    pub(crate) output: Vec<u8>,
    pub(crate) sent: usize,
}

impl Read for Records {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if self.input.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.input.read(bytes)
    }
}
impl Write for Records {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() + self.output.len() > 160 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.output.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Transport {
    context: SslContext,
    stream: SslStream<Records>,
}
impl Tls for Transport {
    fn new(identity: &[u8], psk: &[u8], versions: u8) -> Result<Self> {
        let err = |_| Sw(0x6581);
        let mut ctx = SslContext::builder(SslMethod::tls_client()).map_err(err)?;
        let (min, max) = match versions {
            4 => (SslVersion::TLS1_2, SslVersion::TLS1_2),
            8 => (SslVersion::TLS1_3, SslVersion::TLS1_3),
            12 => (SslVersion::TLS1_2, SslVersion::TLS1_3),
            _ => return Err(Sw(0x6a81)),
        };
        ctx.set_min_proto_version(Some(min)).map_err(err)?;
        ctx.set_max_proto_version(Some(max)).map_err(err)?;
        ctx.set_cipher_list("PSK-AES128-CBC-SHA256").map_err(err)?;
        ctx.set_ciphersuites("TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256")
            .map_err(err)?;
        // A certificate-based full handshake must never authorize a RAM script.
        ctx.set_verify_callback(SslVerifyMode::PEER, |_, _| false);
        ctx.set_options(SslOptions::NO_RENEGOTIATION | SslOptions::NO_COMPRESSION);
        let identity = identity.to_vec();
        let key = Zeroizing::new(psk.to_vec());
        ctx.set_psk_client_callback(move |_, _, id, secret| {
            if identity.len() >= id.len() || key.len() > secret.len() {
                return Ok(0);
            }
            id[..identity.len()].copy_from_slice(&identity);
            id[identity.len()] = 0;
            secret[..key.len()].copy_from_slice(&key);
            Ok(key.len())
        });
        let context = ctx.build();
        let ssl = Ssl::new(&context).map_err(err)?;
        let stream = SslStream::new(ssl, Records::default()).map_err(err)?;

        Ok(Self { context, stream })
    }
    fn write(&mut self, data: &[u8]) -> Result<()> {
        self.stream.write_all(data).map_err(|_| Sw::DATA)
    }
    fn close(&mut self) -> Result<()> {
        match self.stream.shutdown() {
            Ok(_) => Ok(()),
            Err(e) if e.code() == ErrorCode::WANT_READ => Ok(()),
            Err(_) => Err(Sw::DATA),
        }
    }

    fn input(&mut self, data: &[u8]) {
        self.stream.get_mut().input.extend(data)
    }
    fn handshake(&mut self) -> Result<bool> {
        match self.stream.connect() {
            Ok(()) => {
                let ssl = self.stream.ssl();
                // OpenSSL reports external-PSK handshakes as resumed in TLS 1.3.
                if ssl.version2() == Some(SslVersion::TLS1_3) && !ssl.session_reused() {
                    return Err(Sw(0x6982));
                }

                Ok(true)
            }
            Err(e) if e.code() == ErrorCode::WANT_READ => Ok(false),
            Err(_) => Err(Sw::DATA),
        }
    }
    fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>> {
        match self.stream.ssl_read(buf) {
            Ok(n) => Ok(Some(n)),
            Err(e) if e.code() == ErrorCode::WANT_READ => Ok(None),
            Err(_) => Err(Sw::DATA),
        }
    }
    fn output(&self) -> &[u8] {
        let io = self.stream.get_ref();
        &io.output[io.sent..]
    }
    fn sent(&mut self, count: usize) {
        let io = self.stream.get_mut();
        io.sent += count;
        if io.sent == io.output.len() {
            io.output.clear();
            io.sent = 0;
        }
    }
    fn reconnect(&mut self) -> Result<()> {
        let ssl = Ssl::new(&self.context).map_err(|_| Sw(0x6581))?;
        self.stream = SslStream::new(ssl, Records::default()).map_err(|_| Sw(0x6581))?;

        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use http::Config;
    use vesta_card::Scp81Client;

    #[test]
    fn tls13_psk_authentication_before_first_post() {
        let psk = [0x42; 32];
        let mut ctx = SslContext::builder(SslMethod::tls_server()).unwrap();
        ctx.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        ctx.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        ctx.set_ciphersuites("TLS_AES_128_GCM_SHA256").unwrap();
        ctx.set_psk_server_callback(move |_, identity, secret| {
            if identity != Some(b"test".as_slice()) {
                return Ok(0);
            }
            secret[..psk.len()].copy_from_slice(&psk);
            Ok(psk.len())
        });
        let ctx = ctx.build();
        for (key, accepted) in [([0x42; 32], true), ([0x51; 32], false)] {
            let mut server = SslStream::new(Ssl::new(&ctx).unwrap(), Records::default()).unwrap();
            let config = Config::new(b"localhost", b"test", b"/admin").unwrap();
            let mut client = scp81::Client::new(Transport::new(b"test", &key, 8).unwrap(), config);
            client.receive(&[]).unwrap();
            let mut authenticated = false;
            for _ in 0..16 {
                let bytes = client.output();
                server.get_mut().input.extend(bytes);
                client.sent(bytes.len());
                match server.accept() {
                    Ok(()) => {
                        authenticated = true;
                        break;
                    }
                    Err(e) if e.code() == ErrorCode::WANT_READ => (),
                    Err(_) if !accepted => break,
                    Err(e) => panic!("{e}"),
                }
                let records = std::mem::take(&mut server.get_mut().output);
                for chunk in records.chunks(79) {
                    client.receive(chunk).unwrap();
                }
            }
            assert_eq!(authenticated, accepted);
            assert_eq!(client.established(), accepted);
            if accepted {
                let mut bytes = [0u8; 512];
                let n = server.ssl_read(&mut bytes).unwrap();
                assert!(bytes[..n].starts_with(b"POST /admin HTTP/1.1\r\n"));
                assert!(server.ssl().session_reused());
            }
        }
    }
}
