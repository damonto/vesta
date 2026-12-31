//! Bind an endpoint only after the host has recovered the installed applications.
use crate::Error;
use std::{fs::File, io::Read, path::Path};
use vesta_host::{
    cli_support::{parse_hex_octets, parse_iccid, EcatProtection},
    Card,
};
use zeroize::Zeroizing;

pub(super) fn bind(card: &mut Card, path: &Path) -> Result<(), Error> {
    // The combined endpoint labels fit a short TERMINAL RESPONSE. Bound
    // input before parsing it, and never echo a line containing key material.
    let mut bytes = Zeroizing::new(Vec::with_capacity(641));
    File::open(path)?.take(641).read_to_end(&mut bytes)?;
    if bytes.len() > 640 {
        return Err("eCAT endpoint file too large".into());
    }
    configure(card, std::str::from_utf8(&bytes)?)
}

fn configure(card: &mut Card, text: &str) -> Result<(), Error> {
    let mut rows = text.lines();
    let mut fields = rows.next().unwrap_or_default().split('\t');
    let [Some(mode), Some(id), Some(app), Some(terminal), Some(name), Some(psk)] =
        std::array::from_fn(|_| fields.next())
    else {
        return Err("expected six tab-separated eCAT endpoint fields".into());
    };
    if fields.next().is_some() || rows.next().is_some() {
        return Err("expected exactly one eCAT endpoint with six fields".into());
    }
    let protection = match mode {
        "encrypted" => EcatProtection::Encrypted,
        "integrity" => EcatProtection::Integrity,
        _ => return Err("expected eCAT mode encrypted or integrity".into()),
    };
    let iccid = parse_iccid(id)?;
    let aid = parse_hex_octets(app)?;
    let terminal = parse_hex_octets(terminal)?;
    let key = Zeroizing::new(parse_hex_octets(psk)?);
    let key: &[u8; 32] = key
        .as_slice()
        .try_into()
        .map_err(|_| "expected a 32-byte eCAT PSK")?;
    protection.bind(card, iccid, &aid, &terminal, name, *key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_invalid_or_multiple_endpoints_without_echoing_keys() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vesta.redb");
        vesta_host::create_card(&path, &crate::reader_tests::factory()).unwrap();
        let mut card = Card::open(&path, Default::default()).unwrap();
        let key = "42".repeat(32);
        let row =
            format!("encrypted\t89000123456789012341\ta0000000871002ff49ff0589\t54\tA\t{key}");
        for invalid in [
            String::new(),
            row.replace("encrypted", "plain"),
            row.replace("890001", "89001a"),
            row.replace("a00000", "a0000"),
            row.replace("\t54\t", "\t5x\t"),
            row.replace(&key, &key[2..]),
            format!("{row}\textra"),
            format!("{row}\n{row}"),
        ] {
            let message = configure(&mut card, &invalid).unwrap_err().to_string();
            assert!(!message.contains(&key[..16]));
            assert!(!message.starts_with("cannot bind"));
        }
        // A well-formed record still requires a matching installed application.
        assert!(configure(&mut card, &row)
            .unwrap_err()
            .to_string()
            .starts_with("cannot bind"));
    }
}
