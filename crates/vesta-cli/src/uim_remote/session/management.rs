//! Modem-side policy when the CLI provides the device LPA.
use vesta_card::{der, ISDR};
use vesta_host::cli_support::ReaderBackend;
use vesta_profile::apdu::CommandBody;

pub(super) fn conflicts(reader: &impl ReaderBackend, command: &[u8]) -> bool {
    match command {
        // GP registry selection (first / next) also permits a partial AID.
        [0..=3 | 0x40..=0x4f, 0xa4, 4, p2, body @ ..] => {
            CommandBody::parse(body).is_some_and(|c| {
                c.data == ISDR
                    || matches!(p2, 0 | 2) && !c.data.is_empty() && ISDR.starts_with(c.data)
            })
        }
        // A suspended card may restore an existing ISD-R selection.
        [cla, 0xe2, ..] if cla & 0x80 != 0 => {
            let channel = if cla & 0x40 == 0 {
                cla & 3
            } else {
                4 + (cla & 15)
            };
            reader.isdr_selected(channel)
        }
        _ => false,
    }
}

// TS 102 221 §11.1.19.2. The modem and local LPA form a single terminal.
// Keep the three ES10 capabilities negotiated at activation. Preserve all
// other fields, including opaque private tags following the standard ones.
pub(super) fn with_lpa(command: &[u8]) -> Option<Vec<u8>> {
    let [0x80..=0x83 | 0xc0..=0xcf, 0xaa, 0, 0, lc, data @ ..] = command else {
        return None;
    };
    if usize::from(*lc) != data.len() {
        return None;
    }
    let mut fields = der::single(data, 0xa9).ok()?;
    while !fields.is_empty() {
        let field = der::take(&mut fields).ok()?;
        if field.tag == 0x83 {
            if field.value.first()? & 7 == 7 {
                return None;
            }
            let mut adjusted = command.to_vec();
            adjusted[command.len() - fields.len() - field.value.len()] |= 7;
            return Some(adjusted);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_capability_preserves_extensions_and_private_fields() {
        let mut cmd = [
            0x80, 0xaa, 0, 0, 13, 0xa9, 11, 0x81, 0, 0x83, 2, 0x90, 1, 0xdf, 0x81, 1, 1, 2,
        ];
        let merged = with_lpa(&cmd).unwrap();
        cmd[11] = 0x97;
        assert_eq!(merged, cmd);
        assert_eq!(with_lpa(&cmd), None);
        assert_eq!(with_lpa(&[0x80, 0xaa, 0, 0, 2, 0xa9, 0]), None);
        assert_eq!(with_lpa(&cmd[..12]), None);
    }
}
