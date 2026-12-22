//! IMS capabilities can be advertised by the selected USIM or ISIM.
use super::{application, Result, Sw, ISIM_PREFIX};
use crate::naa::has_service;
use vesta_profile::is_usim_aid;
use vesta_profile::InstalledProfile;

#[derive(Default)]
pub(super) struct Services<'a> {
    pub(super) usim: Option<&'a [u8]>,
    pub(super) ust: Option<&'a [u8]>,
    ist: Option<&'a [u8]>,
}

impl<'a> Services<'a> {
    pub(super) fn read(image: &'a InstalledProfile, selected: Option<&[u8]>) -> Self {
        let usim = application(image, selected, is_usim_aid);
        Self {
            usim,
            ust: usim.and_then(|aid| image.application_content(aid, 0x6f38)),
            ist: application(image, selected, |aid| aid.starts_with(ISIM_PREFIX))
                .and_then(|aid| image.application_content(aid, 0x6f07)),
        }
    }

    pub(super) fn usim_supports(&self, service: usize) -> bool {
        has_service(self.ust, service)
    }

    pub(super) fn supports(&self, usim: usize, isim: usize) -> bool {
        self.usim_supports(usim) || has_service(self.ist, isim)
    }

    /// D1 carries no application AID. Honor the NAA active on the basic
    /// channel, or use the default USIM when the terminal has selected none.
    pub(super) fn sms_pp_recipient(
        &self,
        image: &'a InstalledProfile,
        selected: Option<&[u8]>,
    ) -> Option<&'a [u8]> {
        let sms_naa = |aid: &[u8]| is_usim_aid(aid) || aid.starts_with(ISIM_PREFIX);
        let default_usim = self.usim.filter(|_| !selected.is_some_and(sms_naa));
        let aid = default_usim.or_else(|| application(image, selected, sms_naa))?;
        let enabled = if is_usim_aid(aid) {
            self.usim_supports(28)
        } else {
            // TS 31.103 §4.2.7: IST service 8 includes SMS-PP data download.
            has_service(self.ist, 8)
        };
        enabled.then_some(aid)
    }
}

pub(super) fn check_media_type(value: &[u8]) -> Result<()> {
    match value {
        [flags, ..] if flags & !3 == 0 => Ok(()),
        _ => Err(Sw::DATA),
    }
}

/// TS 31.111 §§7.5.21 and 8.111–112. A successful registration can
/// report zero public identities when the network lists no active contacts.
pub(super) fn check_registration_result(tag: u16, mut value: &[u8]) -> Result<()> {
    if tag == 0x78 {
        return match value {
            [b'3'..=b'6', b'0'..=b'9', b'0'..=b'9'] => Ok(()),
            _ => Err(Sw::DATA),
        };
    }
    while !value.is_empty() {
        let (tag, uri) = super::wire::take(&mut value).map_err(|_| Sw::DATA)?;
        if tag != 0x80 || uri.is_empty() || core::str::from_utf8(uri).is_err() {
            return Err(Sw::DATA);
        }
    }
    Ok(())
}

pub(super) fn validate_uri(value: &[u8]) -> Result<()> {
    let Some(colon) = value.iter().position(|b| *b == b':') else {
        return Err(Sw::DATA);
    };
    let (scheme, body) = (&value[..colon], &value[colon + 1..]);
    if !(scheme.eq_ignore_ascii_case(b"sip") || scheme.eq_ignore_ascii_case(b"tel"))
        || body.is_empty()
        || !body.iter().all(u8::is_ascii_graphic)
    {
        return Err(Sw::DATA);
    }
    Ok(())
}
