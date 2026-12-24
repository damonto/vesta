//! Issuer bindings for EAP-MD5 and EAP-SIM. Only MD5 has a separate
//! test secret. EAP-SIM uses the selected USIM's existing GSM credentials.
use super::crypto;
use crate::cli::{parse_hex_octets, parse_iccid};
use crate::Error;
use openssl::hash::{Hasher, MessageDigest};
use std::{fs, io::ErrorKind, path::Path};
use vesta_card::Sw;
use zeroize::Zeroizing;

enum Method {
    Md5(Zeroizing<Vec<u8>>),
    Sim,
}

impl Method {
    fn code(&self) -> u8 {
        match self {
            Self::Md5(_) => 4,
            Self::Sim => 18,
        }
    }
}

// RFC 4186 §4.2.1.6. The lab accepts IMSI-based permanent usernames.
// Bound the NAI to leave room for AT_IDENTITY in a short SIM/Start reply.
fn sim_identity(name: &str) -> bool {
    let Some(user) = name.strip_prefix('1') else {
        return false;
    };
    let imsi = match user.split_once('@') {
        Some((_, realm)) if realm.is_empty() || realm.contains('@') => return false,
        Some((imsi, _)) => imsi,
        None => user,
    };
    name.len() <= 208 && (5..=15).contains(&imsi.len()) && imsi.bytes().all(|c| c.is_ascii_digit())
}

struct Credential {
    iccid: [u8; 10],
    aid: Vec<u8>,
    df: u16,
    key: u8,
    name: String,
    method: Method,
}

pub(crate) struct Credentials(Vec<Credential>);

impl Credentials {
    pub(super) fn load(dir: &Path) -> Result<Self, Error> {
        let mut credentials = Self(Vec::new());
        for file in ["eap-md5.tsv", "eap-sim.tsv"] {
            let bytes = match fs::read(dir.join(file)) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            credentials.add(file, std::str::from_utf8(&bytes)?)?;
        }
        Ok(credentials)
    }

    fn add(&mut self, file: &str, contents: &str) -> Result<(), Error> {
        for (index, line) in contents.lines().enumerate() {
            let invalid = || format!("invalid {file} credential on line {}", index + 1);
            let fields: Vec<_> = line.split('\t').collect();
            let &[iccid, aid, df, key, name, ref extra @ ..] = fields.as_slice() else {
                return Err(invalid().into());
            };
            let iccid = parse_iccid(iccid)?;
            let aid = parse_hex_octets(aid)?;
            let df = u16::from_be_bytes(parse_hex_octets(df)?.try_into().map_err(|_| invalid())?);
            let [key]: [u8; 1] = parse_hex_octets(key)?.try_into().map_err(|_| invalid())?;
            let method = match (file, extra) {
                // A short response must fit its 6-byte header, 16-byte value and name.
                ("eap-md5.tsv", [secret]) if !secret.is_empty() && name.len() <= 234 => {
                    Method::Md5(Zeroizing::new(parse_hex_octets(secret)?))
                }
                ("eap-sim.tsv", []) if vesta_profile::is_usim_aid(&aid) && sim_identity(name) => {
                    Method::Sim
                }
                _ => return Err(invalid().into()),
            };
            if !(5..=16).contains(&aid.len())
                || matches!(df, 0 | 0xffff | 0x3f00 | 0x7fff)
                || !matches!(key, 0 | 0x81..=0x9f)
                || name.is_empty()
                || name.chars().any(|ch| ch.is_control() || ch.is_whitespace())
                || self.find(method.code(), &iccid, &aid, df, key).is_some()
            {
                return Err(invalid().into());
            }
            self.0.push(Credential {
                iccid,
                aid,
                df,
                key,
                name: name.to_owned(),
                method,
            });
        }
        Ok(())
    }

    pub(crate) fn configured(&self) -> bool {
        !self.0.is_empty()
    }

    pub(crate) fn supports(&self, client: vesta_profile::EapClient<'_>) -> bool {
        self.0.iter().any(|entry| {
            client.method == [entry.method.code()]
                && (!matches!(entry.method, Method::Sim) || client.gsm_authentication)
                && entry.iccid == client.iccid
                && entry.aid == client.aid
                && entry.df == client.fid
        })
    }

    fn find(
        &self,
        method: u8,
        iccid: &[u8; 10],
        aid: &[u8],
        df: u16,
        key: u8,
    ) -> Option<&Credential> {
        self.0.iter().find(|c| {
            c.method.code() == method
                && c.iccid == *iccid
                && c.aid == aid
                && c.df == df
                && c.key == key
        })
    }

    pub(crate) fn sim_identity(
        &self,
        iccid: &[u8; 10],
        aid: &[u8],
        df: u16,
        key: u8,
    ) -> Result<Vec<u8>, Sw> {
        let cred = self.find(18, iccid, aid, df, key).ok_or(Sw(0x6a81))?;
        Ok(cred.name.as_bytes().to_vec())
    }

    pub(crate) fn authenticate_md5(
        &self,
        iccid: &[u8; 10],
        aid: &[u8],
        df: u16,
        key: u8,
        packet: &[u8],
    ) -> Result<Vec<u8>, Sw> {
        let Some(Credential {
            name: identity,
            method: Method::Md5(secret),
            ..
        }) = self.find(4, iccid, aid, df, key)
        else {
            return Err(Sw(0x6a81));
        };
        let &[code, id, hi, lo, ref body @ ..] = packet else {
            return Err(Sw(0x6200));
        };
        if usize::from(u16::from_be_bytes([hi, lo])) != packet.len() {
            return Err(Sw(0x6200));
        }
        if matches!(code, 3 | 4) && body.is_empty() {
            return Ok(Vec::new());
        }
        let (kind, payload) = vesta_profile::split_eap_type(body).ok_or(Sw(0x6200))?;
        let mut reply = vec![2, id, 0, 0];
        // Mirror expanded IETF types when possible. A long identity can
        // require the equivalent compact type to fit a short APDU.
        let header = &body[..body.len() - payload.len()];
        if kind == [4] && 4 + header.len() + 17 + identity.len() > 256 {
            reply.extend(kind);
        } else {
            reply.extend(header);
        }
        match (code, kind, payload) {
            (1, [1], _) => reply.extend(identity.as_bytes()),
            (1, [2], _) => (),
            (1, [4], [n @ 1..=255, data @ ..]) => {
                let challenge = data.get(..usize::from(*n)).ok_or(Sw(0x6200))?;
                // RFC 1994 §4.1 excludes both the size and the optional server name.
                let mut hash = crypto(Hasher::new(MessageDigest::md5()))?;
                crypto(hash.update(&[id]))?;
                crypto(hash.update(secret))?;
                crypto(hash.update(challenge))?;
                reply.push(16);
                reply.extend(crypto(hash.finish())?.as_ref());
                reply.extend(identity.as_bytes());
            }
            (2, [1], name) if name == identity.as_bytes() => return Ok(Vec::new()),
            _ => return Err(Sw(0x6200)),
        }
        let length = (reply.len() as u16).to_be_bytes();
        reply[2..4].copy_from_slice(&length);
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn md5(contents: &str) -> Result<Credentials, Error> {
        let mut creds = Credentials(Vec::new());
        creds.add("eap-md5.tsv", contents)?;
        Ok(creds)
    }

    const SIM: &str =
        "89000123456789012341\ta0000000871002ff49ff0589\t6d34\t00\t1244070100000001@eapsim.foo";

    #[test]
    fn sim_binding_is_specific_to_subscription_application_df_key_and_method() {
        let iccid = parse_iccid("89000123456789012341").unwrap();
        let aid = parse_hex_octets("a0000000871002ff49ff0589").unwrap();
        let client = |method| vesta_profile::EapClient {
            iccid,
            aid: &aid,
            fid: 0x6d34,
            gsm_authentication: true,
            method,
        };
        let mut creds = Credentials(Vec::new());
        assert!(!creds.configured());
        creds.add("eap-sim.tsv", SIM).unwrap();
        assert!(creds.configured());
        assert!(creds.supports(client(&[18])));
        assert!(!creds.supports(client(&[4])));
        let packet = [1, 4, 0, 5, 1];
        assert_eq!(
            creds.authenticate_md5(&iccid, &aid, 0x6d34, 0, &packet),
            Err(Sw(0x6a81))
        );
        creds.add("eap-md5.tsv", ROW).unwrap();
        assert!(creds.configured());
        assert!(creds.supports(client(&[18])));
        assert!(creds.supports(client(&[4])));
        assert!(creds
            .authenticate_md5(&iccid, &aid, 0x6d34, 0, &packet)
            .is_ok());
        assert_eq!(
            creds.sim_identity(&iccid, &aid, 0x6d34, 0).unwrap(),
            b"1244070100000001@eapsim.foo"
        );
        for missing in [
            creds.sim_identity(&[0; 10], &aid, 0x6d34, 0),
            creds.sim_identity(&iccid, &aid[..7], 0x6d34, 0),
            creds.sim_identity(&iccid, &aid, 0x6d35, 0),
            creds.sim_identity(&iccid, &aid, 0x6d34, 0x81),
        ] {
            assert_eq!(missing, Err(Sw(0x6a81)));
        }
    }

    #[test]
    fn sim_bindings_reject_duplicate_keys_and_malformed_permanent_identities() {
        let valid = |s: &str| Credentials(Vec::new()).add("eap-sim.tsv", s).is_ok();
        for bad in [
            format!("{SIM}\n{SIM}"),
            format!("{SIM}\t00"),
            SIM.replace("871002", "871004"),
            SIM.replace("6d34", "3f00"),
            SIM.replace("\t00\t", "\t80\t"),
            SIM.replace("1244070100000001", "12440"),
            SIM.replace("1244070100000001", "12440701000000011"),
            SIM.replace("124407", "224407"),
            SIM.replace("124407", "1A4407"),
            SIM.replace("eapsim.foo", ""),
            SIM.replace("eapsim.foo", "a@b"),
            SIM.replace("eapsim.foo", "a b"),
            SIM.replace("eapsim.foo", &"a".repeat(192)),
        ] {
            assert!(!valid(&bad));
        }
        assert!(valid(&SIM.replace("@eapsim.foo", "")));
        assert!(valid(&SIM.replace("eapsim.foo", &"a".repeat(191))));
    }

    const ROW: &str =
        "89000123456789012341\ta0000000871002ff49ff0589\t6d34\t00\tlab@example.org\t736563726574";

    #[test]
    fn long_identity_uses_the_compact_md5_alias_to_fit_a_short_apdu() {
        let creds = md5(&ROW.replace("lab@example.org", &"A".repeat(234))).unwrap();
        let iccid = parse_iccid("89000123456789012341").unwrap();
        let aid = parse_hex_octets("a0000000871002ff49ff0589").unwrap();
        let request = parse_hex_octets("012b000efe0000000000000401bb").unwrap();
        let reply = creds
            .authenticate_md5(&iccid, &aid, 0x6d34, 0, &request)
            .unwrap();
        assert_eq!(reply.len(), 256);
        assert_eq!(&reply[..6], &[2, 43, 1, 0, 4, 16]);
        assert_eq!(&reply[22..], &[b'A'; 234]);
    }

    #[test]
    fn scoped_credentials_and_challenge_value() {
        let creds = md5(ROW).unwrap();
        let iccid = parse_iccid("89000123456789012341").unwrap();
        let aid = parse_hex_octets("a0000000871002ff49ff0589").unwrap();
        let challenge =
            parse_hex_octets("012b00190410000102030405060708090a0b0c0d0e0f737276").unwrap();
        let mut expected =
            parse_hex_octets("022b002504108da5f75b07cc04d8d31ef325d97bfc71").unwrap();
        expected.extend(b"lab@example.org");
        let check = |input| creds.authenticate_md5(&iccid, &aid, 0x6d34, 0, input);
        assert_eq!(check(&challenge).unwrap(), expected);
        assert_eq!(check(&[1, 4, 0, 5, 2]).unwrap(), [2, 4, 0, 5, 2]);
        assert_eq!(check(&[1, 4, 0, 6, 4, 0]), Err(Sw(0x6200)));
        assert_eq!(check(&[1, 4, 0, 7, 4, 2, 3]), Err(Sw(0x6200)));
        for missing in [
            creds.authenticate_md5(&[0; 10], &aid, 0x6d34, 0, &challenge),
            creds.authenticate_md5(&iccid, &aid[..7], 0x6d34, 0, &challenge),
            creds.authenticate_md5(&iccid, &aid, 0x6d35, 0, &challenge),
            creds.authenticate_md5(&iccid, &aid, 0x6d34, 0x81, &challenge),
        ] {
            assert_eq!(missing, Err(Sw(0x6a81)));
        }
    }

    #[test]
    fn reject_ambiguous_or_invalid_credentials() {
        for bad in [
            format!("{ROW}\n{ROW}"),
            ROW.replace("6d34", "6d"),
            ROW.replace("\t00\t", "\t80\t"),
            ROW.replace("lab@example.org", &"x".repeat(235)),
            ROW.replace("736563726574", ""),
            format!("{ROW}z"),
        ] {
            assert!(md5(&bad).is_err());
        }
    }
}
