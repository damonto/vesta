//! ES10b session ownership and cancellation.
use crate::{der::*, provisioning::parse_int};
use alloc::vec::Vec;
use vesta_card::Sw;

#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Unsupported,
    Discard,
    Busy,
    Authentication,
    Other,
}
/// SGP.22 §3.1.5. A foreign port consumes a session, while an authentication
/// command during active SBPP delivery must leave it intact.
pub fn step(raw: &[u8], owner: Option<u8>, port: u8, downloading: bool) -> Step {
    if !vesta_card::RSP_V3 && matches!(raw, [0xbf, 0x44 | 0x45 | 0x4b | 0x4d | 0x60 | 0x62, ..]) {
        return Step::Unsupported;
    }
    let auth_step = matches!(raw, [0xbf, 0x21 | 0x38 | 0x45 | 0x4d | 0x60 | 0x62, ..]);
    let session_step =
        auth_step || matches!(raw, [0xbf, 0x36 | 0x41, ..] | [0xa0..=0xa3 | 0x86..=0x88, ..]);

    if session_step && owner.is_some_and(|p| p != port) {
        Step::Discard
    } else if auth_step && downloading {
        Step::Busy
    } else if auth_step {
        Step::Authentication
    } else {
        Step::Other
    }
}

pub struct Cancellation {
    pub reply: Vec<u8>,
    pub discard: bool,
}
pub fn cancel(
    mut body: &[u8],
    transaction: &[u8],
    server_oid: Option<&[u8]>,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<Cancellation> {
    let tag = 0xbf41;
    let tx = next(&mut body, 0x80)?;
    if !(1..=16).contains(&tx.value.len()) {
        return Err(Sw::DATA);
    }
    let reason = next(&mut body, 0x81)?;
    end(body)?;
    let code = parse_int(reason.value)?;
    if !(matches!(code, 0..=5 | 127) || vesta_card::RSP_V3 && matches!(code, 16..=25 | 27..=30)) {
        return Err(Sw::DATA);
    }

    if tx.value != transaction {
        return Ok(Cancellation {
            reply: wrap(tag, &uint(0x81, 5)),
            discard: transaction.is_empty(),
        });
    }
    let oid = server_oid.ok_or(Sw::CONDITIONS)?;
    let signed = wrap(
        0x30,
        &[tx.raw, &wrap(0x81, oid), &wrap(0x82, reason.value)].concat(),
    );
    let signature = sign(&signed)?;

    Ok(Cancellation {
        reply: wrap(tag, &wrap(0xa0, &[signed, signature].concat())),
        discard: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_foreign_session_commands_discard_an_active_download() {
        assert_eq!(step(&[0xbf, 0x21], Some(1), 1, true), Step::Busy);
        assert_eq!(step(&[0xbf, 0x21], Some(1), 2, true), Step::Discard);
        assert_eq!(step(&[0xbf, 0x28], Some(1), 2, true), Step::Other);
        let body = [0x80, 1, 2, 0x81, 1, 0];
        let mismatch = cancel(&body, &[3], None, |_| unreachable!()).unwrap();
        assert!(!mismatch.discard);
        assert_eq!(mismatch.reply, wrap(0xbf41, &[0x81, 1, 5]));
    }
}
