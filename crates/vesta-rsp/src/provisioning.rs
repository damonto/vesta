//! SGP.22 installation results and authentication parameters.
use crate::{der::*, download::Reason};
use alloc::vec::Vec;
use vesta_card::Sw;

pub fn failure_outcome(command: u32, reason: Reason) -> Vec<u8> {
    let code = reason as u32;
    let code = if !vesta_card::RSP_V3 && (16..127).contains(&code) {
        Reason::Unknown as u32
    } else {
        code
    };
    wrap(0xa1, &[uint(0x80, command), uint(0x81, code)].concat())
}

pub fn append_pe_status(statuses: &mut Vec<u8>, pe: vesta_profile::PeStatus) {
    let mut entry = uint(0x80, pe.status.into());
    if let Some(id) = pe.identification {
        entry.extend(uint(0x81, id.into()));
    }
    if let Some(info) = pe.additional_information {
        entry.extend(uint(0x82, info.into()));
    }
    if let Some(offset) = pe.offset {
        entry.extend(uint(0x83, offset));
    }
    statuses.extend(wrap(0x30, &entry));
}

pub fn interpreter_response(statuses: &[u8], aborted: bool) -> Vec<u8> {
    let mut fields = wrap(0xa0, statuses);
    if aborted {
        fields.extend(wrap(0x81, &[]));
    }
    wrap(0x30, &fields)
}

pub fn interpreter_failure(final_status: u8, statuses: &[u8]) -> Vec<u8> {
    // SGP.22 Table 4b applies equally to errors found during personalization.
    let reason = if final_status == 4 {
        Reason::InsufficientMemory
    } else {
        Reason::Profile
    };
    wrap(
        0xa1,
        &[
            uint(0x80, 5),
            uint(0x81, reason as u32),
            wrap(0x82, &interpreter_response(statuses, true)),
        ]
        .concat(),
    )
}

pub fn parse_int(v: &[u8]) -> Result<u32> {
    let magnitude = unsigned_magnitude(v)?;
    if magnitude.len() > 4 {
        return Err(Sw::DATA);
    }
    Ok(magnitude.iter().fold(0, |a, b| a * 256 + u32::from(*b)))
}

// ES10b uses an unconstrained ASN.1 INTEGER. A canonical value outside
// the SQLite counter's range cannot match a stored notification.
pub fn notification_filter(bytes: &[u8]) -> Result<Option<i64>> {
    match bytes {
        [] => Err(Sw::DATA),
        [0, next, ..] if next & 0x80 == 0 => Err(Sw::DATA),
        [0xff, next, ..] if next & 0x80 != 0 => Err(Sw::DATA),
        [first, ..] if first & 0x80 != 0 || bytes.len() > 8 => Ok(None),
        _ => Ok(Some(bytes.iter().fold(0, |n, b| (n << 8) | i64::from(*b)))),
    }
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct DeviceCapabilities {
    pub enterprise: bool,
    pub lpa_proxy: bool,
}

impl DeviceCapabilities {
    // SGP.22 §§3.4.2, 5.7.13: only TERMINAL CAPABILITY determines
    // installation policy. The signed DeviceInfo is for the server.
    pub fn from_terminal(bits: u8) -> Self {
        Self {
            enterprise: bits & 0x20 != 0,
            lpa_proxy: bits & 0x80 != 0,
        }
    }
}

/// DER omits trailing zero bits from a named BIT STRING (X.690 §11.2).
pub fn named_bits(value: &[u8]) -> Result<&[u8]> {
    let (&unused, bits) = value.split_first().ok_or(Sw::DATA)?;
    match bits.last() {
        None if unused == 0 => Ok(bits),
        Some(last) if unused < 8 && last.trailing_zeros() == u32::from(unused) => Ok(bits),
        _ => Err(Sw::DATA),
    }
}

/// Negotiation fields covered by serverSignature1 (SGP.22 §5.7.13).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ServerOptions<'a> {
    pub stapled: bool,
    pub signing_key_v3: Option<&'a [u8]>,
}

pub fn server_options(mut fields: &[u8]) -> Result<ServerOptions<'_>> {
    let mut options = ServerOptions::default();
    if fields.first() == Some(&0xa5) {
        let mut ctx = next(&mut fields, 0xa5)?.value;
        if next(&mut ctx, 0x80)?.value.len() != 3 {
            return Err(Sw::DATA);
        }
        match next(&mut ctx, 0x81)?.value {
            [0] => (),
            [0xff] => options.stapled = true,
            _ => return Err(Sw::DATA),
        }
        if ctx.first() == Some(&0x82) {
            options.signing_key_v3 = Some(next(&mut ctx, 0x82)?.value);
        }
        if ctx.first() == Some(&0xa3) {
            let mut oids = next(&mut ctx, 0xa3)?.value;
            while !oids.is_empty() {
                validate_oid(next(&mut oids, 6)?.value)?;
            }
        }
        end(ctx)?;
    }
    if fields.first() == Some(&0x86) {
        named_bits(next(&mut fields, 0x86)?.value)?;
    }
    end(fields)?;
    Ok(options)
}
// Keep the SGP.22 v2.1 validation baseline when advertising v2.5.
// Later DeviceInfo fields remain opaque, well-formed DER extensions.
pub fn legacy_authentication_context(mut common: &[u8]) -> Result<()> {
    if common.first() == Some(&0x80) {
        core::str::from_utf8(next(&mut common, 0x80)?.value).map_err(|_| Sw::DATA)?;
    }
    let mut device = next(&mut common, 0xa1)?.value;
    end(common)?;
    if next(&mut device, 0x80)?.value.len() != 4 {
        return Err(Sw::DATA);
    }
    let mut capabilities = next(&mut device, 0xa1)?.value;
    for tag in 0x80..=0x87 {
        if capabilities.first() == Some(&tag)
            && next(&mut capabilities, tag.into())?.value.len() != 3
        {
            return Err(Sw::DATA);
        }
    }
    // Forward well-formed extensions from newer terminals in the signed
    // DeviceInfo. They do not grant any card-side capability (§2.8).
    while !capabilities.is_empty() {
        if matches!(skip_der_object(&mut capabilities)?, Some(0x80..=0x87)) {
            return Err(Sw::DATA);
        }
    }
    if device.first() == Some(&0x82) && next(&mut device, 0x82)?.value.len() != 8 {
        return Err(Sw::DATA);
    }
    while !device.is_empty() {
        if matches!(skip_der_object(&mut device)?, Some(0x80 | 0xa1 | 0x82)) {
            return Err(Sw::DATA);
        }
    }
    Ok(())
}

pub fn protocol_error(tag: u16, tx: &[u8], reason: u32) -> Vec<u8> {
    log::debug!("RSP protocol error tag={tag:04X} transaction={tx:02X?} reason={reason}");
    wrap(
        tag,
        &wrap(0xa1, &[wrap(0x80, tx), uint(2, reason)].concat()),
    )
}

/// Assemble the metadata and unsigned ProfileInstallationResultData.
/// Return both so the platform can store the exact bytes covered by the signature.
pub fn installation_result(
    seq: u64,
    iccid: Option<[u8; 10]>,
    server_address: &[u8],
    tx: &[u8],
    oid: &[u8],
    outcome: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut fields = [
        uint64(0x80, seq),
        wrap(0x81, &[7, 0x80]),
        wrap(0x0c, server_address),
    ]
    .concat();
    if let Some(iccid) = iccid {
        fields.extend(wrap(0x5a, &iccid))
    }
    let meta = wrap(0xbf2f, &fields);
    let pir = wrap(
        0xbf27,
        &[
            wrap(0x80, tx),
            meta.clone(),
            wrap(6, oid),
            wrap(0xa2, outcome),
        ]
        .concat(),
    );
    (meta, pir)
}
#[cfg(test)]
mod compatibility_tests {
    use super::*;

    fn context(capabilities: &[u8]) -> Vec<u8> {
        wrap(
            0xa1,
            &[wrap(0x80, &[1, 2, 3, 4]), wrap(0xa1, capabilities)].concat(),
        )
    }

    #[test]
    fn v25_declaration_keeps_v21_device_info_validation() {
        // v2.1 does not interpret these later release and NAI fields.
        for extension in [
            wrap(0x88, &[17]),
            wrap(0x89, &[]),
            wrap(0x8a, &[17, 0, 0, 0]),
            wrap(0xae, &wrap(0x80, &[17])),
            wrap(0x9f20, &[1, 2]),
        ] {
            assert_eq!(legacy_authentication_context(&context(&extension)), Ok(()));
        }
        // Existing known-field and DER framing checks still apply.
        assert_eq!(
            legacy_authentication_context(&context(&wrap(0x80, &[17]))),
            Err(Sw::DATA)
        );
        assert_eq!(
            legacy_authentication_context(&context(&[0x88, 3, 17])),
            Err(Sw::DATA)
        );
    }
}
