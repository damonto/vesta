//! Issuer-provisioned ISIM HTTP Digest for TS 31.103 §7.1.2.2.
//! The APDU has no request line or nonce count. This provider handles the
//! initial MD5-sess request for a fixed method and URI with qop=auth.
use super::crypto;
use crate::cli::{parse_hex_octets, parse_iccid};
use crate::Error;
use openssl::hash::{Hasher, MessageDigest};
use std::{fs, io::ErrorKind, path::Path};
use vesta_card::{IsimDigestResponse, Sw};
use zeroize::Zeroizing;

struct Credential {
    iccid: [u8; 10],
    aid: Vec<u8>,
    realm: String,
    initial_hash: Zeroizing<String>,
    request_hash: [u8; 32],
}

pub(crate) struct Credentials(Vec<Credential>);

fn md5(fields: &[&[u8]]) -> Result<Vec<u8>, Sw> {
    let mut hash = crypto(Hasher::new(MessageDigest::md5()))?;
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            crypto(hash.update(b":"))?;
        }
        crypto(hash.update(field))?;
    }
    Ok(crypto(hash.finish())?.to_vec())
}

fn hexadecimal(bytes: &[u8]) -> [u8; 32] {
    let digits = b"0123456789abcdef";
    let mut result = [0; 32];
    for (pair, &byte) in result.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
        pair[0] = digits[(byte >> 4) as usize];
        pair[1] = digits[(byte & 15) as usize];
    }
    result
}

impl Credentials {
    pub(super) fn load(dir: &Path) -> Result<Self, Error> {
        let contents = match fs::read(dir.join("isim-digest.tsv")) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self(Vec::new())),
            Err(e) => return Err(e.into()),
        };
        Self::parse(std::str::from_utf8(&contents)?)
    }

    fn parse(contents: &str) -> Result<Self, Error> {
        let mut entries = Self(Vec::new());
        for (i, line) in contents.lines().enumerate() {
            let invalid = || {
                format!(
                    "invalid ISIM Digest credential in isim-digest.tsv line {}",
                    i + 1
                )
            };
            let mut fields = line.split('\t');
            let iccid = parse_iccid(fields.next().ok_or_else(invalid)?)?;
            let aid = parse_hex_octets(fields.next().ok_or_else(invalid)?)?;
            let realm = fields.next().ok_or_else(invalid)?;
            let method = fields.next().ok_or_else(invalid)?;
            let uri = fields.next().ok_or_else(invalid)?;
            let initial_hash = fields.next().ok_or_else(invalid)?;
            if fields.next().is_some()
                || !aid.starts_with(vesta_profile::ISIM_PREFIX)
                || aid.len() > 16
                || !(1..=255).contains(&realm.len())
                || realm.chars().any(char::is_control)
                || method.is_empty()
                || !method.bytes().all(|b| b.is_ascii_graphic() && b != b':')
                || uri.is_empty()
                || !uri.bytes().all(|b| b.is_ascii_graphic())
                || initial_hash.len() != 32
                || !initial_hash.bytes().all(|b| b.is_ascii_hexdigit())
                || entries.find(&iccid, &aid, realm.as_bytes()).is_some()
            {
                return Err(invalid().into());
            }
            let request = md5(&[method.as_bytes(), uri.as_bytes()])
                .map_err(|_| "ISIM Digest MD5 unavailable")?;
            entries.0.push(Credential {
                iccid,
                aid,
                realm: realm.to_owned(),
                initial_hash: Zeroizing::new(initial_hash.to_ascii_lowercase()),
                request_hash: hexadecimal(&request),
            });
        }
        Ok(entries)
    }

    fn find(&self, iccid: &[u8; 10], aid: &[u8], realm: &[u8]) -> Option<&Credential> {
        self.0
            .iter()
            .find(|c| c.iccid == *iccid && c.aid == aid && c.realm.as_bytes() == realm)
    }

    pub(crate) fn authenticate(
        &self,
        iccid: &[u8; 10],
        aid: &[u8],
        realm: &[u8],
        nonce: &[u8],
        cnonce: &[u8],
    ) -> Result<IsimDigestResponse, Sw> {
        let entry = self.find(iccid, aid, realm).ok_or(Sw(0x9864))?;
        if nonce.is_empty() || cnonce.is_empty() {
            return Err(Sw::DATA);
        }
        // RFC 2617 §§3.2.2.1–3.2.2.3. Keep the issuer's long-lived
        // H(username:realm:password) private. Return only the session H(A1).
        let session = Zeroizing::new(md5(&[entry.initial_hash.as_bytes(), nonce, cnonce])?);
        let encoded = Zeroizing::new(hexadecimal(&session));
        let response = md5(&[
            encoded.as_slice(),
            nonce,
            b"00000001",
            cnonce,
            b"auth",
            &entry.request_hash,
        ])?;
        Ok(IsimDigestResponse {
            response: hexadecimal(&response).into(),
            session_key: session.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 2617 §3.5 inputs with MD5-sess in place of MD5.
    const ROW: &str = "89000123456789012341\ta0000000871004ff49ff0589\ttestrealm@host.com\tGET\t/dir/index.html\t939e7578ed9e3c518a452acee763bce9";

    #[test]
    fn credential_is_scoped_to_profile_application_and_realm() {
        let credentials = Credentials::parse(ROW).unwrap();
        let id = parse_iccid("89000123456789012341").unwrap();
        let aid = parse_hex_octets("a0000000871004ff49ff0589").unwrap();
        let realm = b"testrealm@host.com";
        let nonce = b"dcd98b7102dd2f0e8b11d0f600bfb0c093";
        let cnonce = b"0a4f113b";
        let reply = credentials
            .authenticate(&id, &aid, realm, nonce, cnonce)
            .unwrap();
        assert_eq!(reply.response, b"8e3825c57e897f5a0dec6c2d4e5059d0");
        assert_eq!(
            reply.session_key,
            parse_hex_octets("5edb191b66dce1584c16cb7e7346fcee").unwrap()
        );
        for (n, c) in [(nonce.as_slice(), b"other".as_slice()), (b"other", cnonce)] {
            let other = credentials.authenticate(&id, &aid, realm, n, c).unwrap();
            assert_ne!(other.response, reply.response);
            assert_ne!(other.session_key, reply.session_key);
        }
        for invalid in [
            credentials.authenticate(&[0; 10], &aid, realm, nonce, cnonce),
            credentials.authenticate(&id, &aid[..7], realm, nonce, cnonce),
            credentials.authenticate(&id, &aid, b"other", nonce, cnonce),
        ] {
            assert_eq!(invalid.err(), Some(Sw(0x9864)));
        }
        for (n, c) in [(nonce.as_slice(), b"".as_slice()), (b"", cnonce)] {
            assert_eq!(
                credentials.authenticate(&id, &aid, realm, n, c).err(),
                Some(Sw::DATA)
            );
        }
    }

    #[test]
    fn rejects_invalid_or_duplicate_issuer_credentials() {
        for invalid in [
            ROW.replace("8900", "89X0"),
            ROW.replace("871004", "871002"),
            ROW.replace("testrealm@host.com", ""),
            ROW.replace("GET", "BAD METHOD"),
            ROW.replace("/dir/index.html", ""),
            ROW.replace("939e", "ZZZZ"),
            format!("{ROW}0"),
            format!("{ROW}\t"),
            format!("{ROW}\n{ROW}"),
        ] {
            assert!(Credentials::parse(&invalid).is_err());
        }
    }
}
