//! CDMA Card Application Toolkit (C.S0035-B §§7.3.1, 8.1 and 8.19).
use super::{Result, Sw, ISIM_PREFIX};
use crate::naa::{has_service, CSIM};
use crate::{CardProfile, CdmaSmsDownload, MessagingBackend};
use alloc::vec::Vec;
use vesta_profile::{is_usim_aid, InstalledProfile};

#[derive(Clone, Copy)]
pub(super) struct Control {
    pub voice: bool,
    pub ussd: bool,
    pub sms: bool,
}

/// Resolve the CSIM on the basic channel, including an unambiguous CSIM at MF.
pub(super) fn application<'a>(
    image: &'a InstalledProfile,
    selected: Option<&[u8]>,
) -> Result<Option<&'a [u8]>> {
    let naa = super::application(image, selected, |a| {
        a.starts_with(CSIM) || is_usim_aid(a) || a.starts_with(ISIM_PREFIX)
    });
    if naa.is_none() && selected.is_some_and(|a| a.starts_with(CSIM)) {
        return Err(Sw::CONDITIONS);
    }
    Ok(naa.filter(|a| a.starts_with(CSIM)))
}

impl Control {
    pub fn resolve(image: &InstalledProfile, selected: Option<&[u8]>) -> Result<Option<Self>> {
        let Some(aid) = application(image, selected)? else {
            return Ok(None);
        };
        let table = image.application_content(aid, 0x6f32);
        Ok(Some(Self {
            voice: has_service(table, 13),
            ussd: has_service(table, 44),
            sms: has_service(table, 43),
        }))
    }
}

pub(super) fn location(value: &[u8], technology: Option<u8>) -> bool {
    // Base station, optional height/uncertainty and optional HRPD sector.
    match technology {
        Some(6) => matches!(value.len(), 15 | 19),
        Some(7 | 9) => matches!(value.len(), 42 | 46),
        _ => matches!(value.len(), 15 | 19 | 42 | 46),
    }
}

pub(super) fn supports_ussd_submit(terminal: &[u8]) -> bool {
    terminal.get(3).is_some_and(|b| b & 8 != 0) && terminal.get(22).is_some_and(|b| b & 0x80 != 0)
}

pub(super) fn supports_cdma_ussd(terminal: &[u8]) -> bool {
    terminal.get(19).is_some_and(|b| b & 8 != 0)
}

pub(super) fn cdma_mode(technology: Option<u8>, aid: &[u8]) -> bool {
    match technology {
        Some(5..=7 | 9) => true,
        Some(0..=4 | 8 | 10..=12) => false,
        // Before a terminal reports its current RAT, use the originating NAA.
        _ => aid.starts_with(CSIM),
    }
}

/// A selected NAA determines the format. At the MF the CDMA-specific
/// TPDU object can also address a unique CSIM in a mixed profile.
pub(super) fn sms_application<'a>(
    image: &'a InstalledProfile,
    selected: Option<&[u8]>,
    mut payload: &[u8],
) -> Result<Option<&'a [u8]>> {
    let csim = application(image, selected)?;
    if csim.is_some()
        || selected.is_some_and(|aid| is_usim_aid(aid) || aid.starts_with(ISIM_PREFIX))
    {
        return Ok(csim);
    }
    while let Some((tag, _, _)) = super::take(&mut payload)? {
        if tag == 0x48 {
            return super::application(image, selected, |a| a.starts_with(CSIM))
                .map(Some)
                .ok_or(Sw::CONDITIONS);
        }
    }
    Ok(None)
}

pub(super) fn download_sms(
    profile: &CardProfile,
    aid: &[u8],
    kind: CdmaSmsDownload,
    payload: &[u8],
    backend: &mut impl MessagingBackend,
    status: &mut u16,
) -> Result<Vec<u8>> {
    if !has_service(
        profile.image.application_content(aid, 0x6f32),
        kind.service(),
    ) {
        return Err(Sw::CONDITIONS);
    }
    let [Some([0x83, 0x81, ..]), Some(tpdu)] = super::envelope_fields(payload, [2, 0x48])? else {
        return Err(Sw::DATA);
    };
    kind.check(tpdu)?;
    let reply = backend.receive_cdma_sms(&profile.wire_iccid(), aid, kind, tpdu)?;
    if reply.data.len() > 128 || kind == CdmaSmsDownload::Broadcast && !reply.data.is_empty() {
        return Err(Sw::DATA);
    }
    *status = if reply.success { 0x9000 } else { 0x6200 };
    Ok(reply.data)
}
