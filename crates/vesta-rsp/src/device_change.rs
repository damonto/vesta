//! SGP.22 §§5.7.26–29. Device Change and Profile Recovery on the old eUICC.
use crate::{der::*, provisioning::protocol_error};
use alloc::vec::Vec;
use vesta_card::{Card, Sw};
use zeroize::Zeroizing;

/// A successful preparation binds the next request to this key and proof.
pub struct Prepared<K> {
    pub key: K,
    pub signature: Vec<u8>,
}

/// SGP.22 §5.7.27. Derive a fresh BSP context for this verification only.
pub fn decrypt<C: crate::download::SecureChannel>(
    mut fields: &[u8],
    derive: impl FnOnce(&[u8], &[u8]) -> Result<C>,
) -> core::result::Result<Zeroizing<Vec<u8>>, u32> {
    const INVALID_DATA: u32 = 7;
    const UNSUPPORTED_CRT: u32 = 6;
    let crt = next(&mut fields, 0xa6).map_err(|_| INVALID_DATA)?;
    let crt = crate::download::ControlRefTemplate::parse(crt.value).map_err(|_| INVALID_DATA)?;
    let host = crt.aes128_host().ok_or(UNSUPPORTED_CRT)?;
    let peer = next(&mut fields, 0x5f49).map_err(|_| INVALID_DATA)?;
    let blocks = next(&mut fields, 0xa1).map_err(|_| INVALID_DATA)?.value;
    end(fields).map_err(|_| INVALID_DATA)?;
    let mut bsp = derive(peer.value, host).map_err(|_| INVALID_DATA)?;
    crate::download::open_control_blocks(&mut bsp, blocks).map_err(|_| INVALID_DATA)
}

pub fn verify_response(
    tag: u16,
    mut body: &[u8],
    transaction: &[u8],
    proof: &[u8],
    verify: impl FnOnce(&[u8], &[u8]) -> bool,
) -> Result<Vec<u8>> {
    let error = |reason| wrap(tag, &uint(0x81, reason));
    let signed = next(&mut body, 0x30)?;
    let signature = next(&mut body, 0x5f37)?;
    end(body)?;
    if !verify(&[signed.raw, proof].concat(), signature.value) {
        return Ok(error(2));
    }
    let mut fields = signed.value;
    let tx = next(&mut fields, 0x80)?.value;
    if tx != transaction {
        return Ok(error(5));
    }
    match tag {
        0xbf60 => {
            let mut retry = next(&mut fields, 0xa0)?.value;
            // Validate the DER interval without narrowing to a machine integer.
            unsigned_magnitude(next(&mut retry, 0x80)?.value)?;
            if !(1..=16).contains(&next(&mut retry, 0x81)?.value.len()) {
                return Err(Sw::DATA);
            }
            end(retry)?;
        }
        0xbf62 => {
            if !matches!(next(&mut fields, 1)?.value, [0] | [0xff]) {
                return Err(Sw::DATA);
            }
            if !fields.is_empty() {
                activation_code(next(&mut fields, 0x81)?.value)?;
            }
        }
        0xbf45 => return Ok(wrap(tag, &wrap(0x80, &[]))), // SM-DS signs additional fields.
        _ => return Err(Sw::UNKNOWN),
    }
    end(fields)?;
    Ok(wrap(tag, &wrap(0x80, &[])))
}

pub fn prepare<K>(
    mut body: &[u8],
    transaction: &[u8],
    proof: &[u8],
    verify: impl FnOnce(&[u8], &[u8]) -> Option<bool>,
    ephemeral: impl FnOnce() -> Result<(K, Vec<u8>)>,
    sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<(Vec<u8>, Option<Prepared<K>>)> {
    let signed = next(&mut body, 0x30)?;
    let signature = next(&mut body, 0x5f37)?;
    let hash = if body.is_empty() {
        None
    } else {
        Some(next(&mut body, 4)?)
    };
    end(body)?;
    let mut fields = signed.value;
    let tx = next(&mut fields, 0x80)?;
    if !(1..=16).contains(&tx.value.len()) {
        return Err(Sw::DATA);
    }
    match verify(&[signed.raw, proof].concat(), signature.value) {
        None => return Ok((protocol_error(0xbf4d, tx.value, 4), None)),
        Some(false) => return Ok((protocol_error(0xbf4d, tx.value, 2), None)),
        Some(true) => (),
    }
    if transaction != tx.value {
        return Ok((protocol_error(0xbf4d, transaction, 5), None));
    }
    let flag = next(&mut fields, 1)?;
    if !matches!((flag.value, hash), ([0], None) | ([0xff], Some(_)))
        || hash.is_some_and(|h| h.value.len() != 32)
    {
        return Err(Sw::DATA);
    }
    if !fields.is_empty() {
        activation_code(next(&mut fields, 0x81)?.value)?;
    }
    end(fields)?;
    let (key, public) = ephemeral()?;
    let signed3 = wrap(
        0x30,
        &[
            tx.raw,
            &wrap(0x5f49, &public),
            hash.map(|h| h.raw).unwrap_or_default(),
        ]
        .concat(),
    );
    let proof = sign(&[signed3.as_slice(), signature.raw].concat())?;
    let response = wrap(0xbf4d, &wrap(0xa0, &[signed3.as_slice(), &proof].concat()));
    Ok((
        response,
        Some(Prepared {
            key,
            signature: proof,
        }),
    ))
}

pub struct Confirmation {
    pub response: Vec<u8>,
    /// Only a Profile awaiting disable permits a retry with the same key.
    pub retry: bool,
}

pub fn confirm(
    card: &mut Card,
    mut body: &[u8],
    transaction: &[u8],
    proof: &[u8],
    verify: impl FnOnce(&[u8], &[u8]) -> Result<bool>,
    decrypt: impl FnOnce(&[u8]) -> core::result::Result<Zeroizing<Vec<u8>>, u32>,
    notify: impl FnOnce(&[u8; 10], Option<&str>) -> Result<()>,
) -> Result<Confirmation> {
    let error = |code| Confirmation {
        response: wrap(0xbf4b, &uint(0x81, code)),
        retry: false,
    };
    let signed = next(&mut body, 0x30)?;
    let signature = next(&mut body, 0x5f37)?;
    end(body)?;
    if !verify(&[signed.raw, proof].concat(), signature.value)? {
        return Ok(error(2));
    }
    let mut fields = signed.value;
    if next(&mut fields, 0x80)?.value != transaction {
        return Ok(error(5));
    }
    let mut response = next(&mut fields, 0xa1)?.value;
    end(fields)?;
    let data = take(&mut response)?;
    end(response)?;
    let decrypted;
    let fields = match data.tag {
        0xa0 => data.value,
        0xa1 => {
            decrypted = match decrypt(data.value) {
                Ok(plaintext) => plaintext,
                Err(code) => return Ok(error(code)),
            };
            let mut plaintext = decrypted.as_slice();
            match next(&mut plaintext, 0x30) {
                Ok(sequence) if plaintext.is_empty() => sequence.value,
                _ => return Ok(error(7)),
            }
        }
        _ => return Ok(error(7)),
    };
    let Ok(change) = DeviceChange::parse(fields) else {
        return Ok(error(7));
    };
    if change.delete {
        let code = card.delete_for_device_change(change.iccid)?;
        if code != 0 {
            return Ok(Confirmation {
                retry: code == 8,
                ..error(code.into())
            });
        }

        notify(change.iccid, change.last_address)?;
    }
    Ok(Confirmation {
        response: wrap(0xbf4b, &wrap(0xa0, fields)),
        retry: false,
    })
}
fn activation_code(bytes: &[u8]) -> Result<()> {
    let value = core::str::from_utf8(bytes).map_err(|_| Sw::DATA)?;
    if value.chars().count() > 255 {
        return Err(Sw::DATA);
    }
    Ok(())
}

struct DeviceChange<'a> {
    iccid: &'a [u8; 10],
    delete: bool,
    last_address: Option<&'a str>,
}

impl<'a> DeviceChange<'a> {
    fn parse(mut fields: &'a [u8]) -> Result<Self> {
        let iccid = next(&mut fields, 0x5a)?
            .value
            .try_into()
            .map_err(|_| Sw::DATA)?;
        activation_code(next(&mut fields, 0x80)?.value)?;
        let delete = optional_null(&mut fields, 0x81)?;
        let dc_notification = optional_null(&mut fields, 0x82)?;
        let address = if fields.first() == Some(&0x83) {
            let address =
                core::str::from_utf8(next(&mut fields, 0x83)?.value).map_err(|_| Sw::DATA)?;
            vesta_card::Addresses::validate_name(address)?;
            Some(address)
        } else {
            None
        };
        optional_null(&mut fields, 0x84)?;
        if fields.first() == Some(&0x85) {
            let time = next(&mut fields, 0x85)?.value;
            let utc = time.strip_suffix(b"Z").ok_or(Sw::DATA)?;
            let (seconds, fraction) = utc.split_at_checked(14).ok_or(Sw::DATA)?;
            if !seconds.iter().all(u8::is_ascii_digit)
                || (!fraction.is_empty()
                    && (fraction[0] != b'.'
                        || fraction.len() == 1
                        || fraction.last() == Some(&b'0')
                        || !fraction[1..].iter().all(u8::is_ascii_digit)))
            {
                return Err(Sw::DATA);
            }
            // X.690 §11.7, Gregorian UTC calendar with mandatory seconds.
            let pair =
                |i: usize| u16::from(seconds[i] - b'0') * 10 + u16::from(seconds[i + 1] - b'0');
            let year = pair(0) * 100 + pair(2);
            let leap =
                year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
            let days = match pair(4) {
                2 => 28 + u16::from(leap),
                4 | 6 | 9 | 11 => 30,
                1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
                _ => return Err(Sw::DATA),
            };
            if !(1..=days).contains(&pair(6)) || pair(8) > 23 || pair(10) > 59 || pair(12) > 59 {
                return Err(Sw::DATA);
            }
        }
        end(fields)?;
        Ok(Self {
            iccid,
            delete,
            last_address: address.filter(|_| dc_notification),
        })
    }
}

fn optional_null(fields: &mut &[u8], tag: u8) -> Result<bool> {
    if fields.first() != Some(&tag) {
        return Ok(false);
    }
    end(next(fields, tag.into())?.value)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recovery_validity_period_uses_der_generalized_time() {
        let fields = [wrap(0x5a, &[0; 10]), wrap(0x80, b""), wrap(0x84, &[])].concat();
        // X.690 §11.7, including its normative encoding rules for midnight and fractions.
        for (value, valid) in [
            ("19920521000000Z", true),
            ("19920622123421Z", true),
            ("19920722132100.3Z", true),
            ("20000229000000.00000000001Z", true),
            ("19920520240000Z", false),
            ("19920622123421.0Z", false),
            ("19920722132100.30Z", false),
            ("19920722132100,3Z", false),
            ("199207221321Z", false),
            ("19920722132100+0000", false),
            ("21000229000000Z", false),
        ] {
            let input = [fields.as_slice(), &wrap(0x85, value.as_bytes())].concat();
            assert_eq!(DeviceChange::parse(&input).is_ok(), valid, "{value}");
        }
    }

    #[test]
    fn device_change_notification_address_is_a_domain_name() {
        let fields = [wrap(0x5a, &[0; 10]), wrap(0x80, b""), wrap(0x82, &[])].concat();
        for (address, valid) in [("dc.example.", true), ("dc.example/path", false)] {
            let input = [fields.as_slice(), &wrap(0x83, address.as_bytes())].concat();
            let result = DeviceChange::parse(&input);
            if valid {
                assert_eq!(result.unwrap().last_address, Some(address));
            } else {
                assert_eq!(result.err(), Some(Sw::DATA));
            }
        }
    }
}
