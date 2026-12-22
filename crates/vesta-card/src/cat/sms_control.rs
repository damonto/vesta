//! MO short message control (TS 31.111 §7.3.2 and C.S0035-B §7.3.1.9).
use super::{call_control::check_address, csim, ims, take, Result, Sw};
use vesta_profile::InstalledProfile;

pub(super) struct Destinations {
    types: [u16; 2],
    cdma: bool,
}

pub(super) fn request(
    image: &InstalledProfile,
    selected: Option<&[u8]>,
    mut payload: &[u8],
    technology: Option<u8>,
    native_sim: bool,
) -> Result<Destinations> {
    let csim = if native_sim {
        None
    } else {
        csim::Control::resolve(image, selected)?
    };
    let supports_uri = if native_sim {
        false
    } else if let Some(services) = csim {
        if !services.sms {
            return Err(Sw::CONDITIONS);
        }
        false
    } else {
        let services = ims::Services::read(image, selected);
        if !services.usim_supports(31) {
            return Err(Sw::CONDITIONS);
        }
        services.supports(105, 14)
    };
    // C.S0035-B §7.3.1.9 requires location on a 3GPP2 access technology.
    let cdma_location = csim.is_some() && csim::cdma_mode(technology, crate::naa::CSIM);
    let mut devices = false;
    let mut location = false;
    let mut types = [0; 2];
    let mut addresses = 0;
    while let Some((tag, required, value)) = take(&mut payload)? {
        match tag {
            2 if !devices => {
                if !value.starts_with(&[0x82, 0x81]) {
                    return Err(Sw::DATA);
                }
                devices = true;
            }
            6 if addresses < 2 => {
                check_address(value, csim.is_some())?;
                types[addresses] = tag;
                addresses += 1;
            }
            0x31 if addresses < 2 => {
                if !supports_uri {
                    return Err(Sw::CONDITIONS);
                }
                ims::validate_uri(value)?;
                types[addresses] = tag;
                addresses += 1;
            }
            // Only the first two address objects describe RP-DA and TP-DA.
            2 | 6 | 0x31 => (),
            // TS 51.014 §9.2.2 requires MCC/MNC, LAC and the GSM cell identity.
            0x13 if native_sim => {
                if !location && value.len() < 7 {
                    return Err(Sw::DATA);
                }
                location = true;
            }
            0x13 if cdma_location => {
                if !location && !csim::location(value, technology) {
                    return Err(Sw::DATA);
                }
                location = true;
            }
            0x13 if value.len() == 7
                || super::satellite_location(value, false)
                || super::satellite_location(value, true) => {}
            _ if !required => (),
            _ => return Err(Sw::DATA),
        }
    }
    if !devices || addresses != 2 || (native_sim || cdma_location) && !location {
        return Err(Sw::DATA);
    }
    Ok(Destinations {
        types,
        cdma: csim.is_some(),
    })
}

/// TS 31.111 §7.3.2.2 requires both replacement addresses, in their original forms.
pub(super) fn check_response(data: &[u8], request: Destinations) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let (result, mut fields) = super::wire::single(data)?;
    let mut addresses = 0;
    let mut alpha = false;
    while let Some((tag, required, value)) = take(&mut fields)? {
        match tag {
            6 | 0x31 if result == 2 && !alpha && request.types.get(addresses) == Some(&tag) => {
                if tag == 6 {
                    check_address(value, request.cdma)?;
                } else {
                    ims::validate_uri(value)?;
                }
                addresses += 1;
            }
            5 if !alpha => alpha = true,
            5 | 6 | 0x31 => return Err(Sw::DATA),
            _ if !required => (),
            _ => return Err(Sw::DATA),
        }
    }
    match (result, addresses) {
        (0 | 1, 0) | (2, 2) => Ok(()),
        _ => Err(Sw::DATA),
    }
}
