//! TS 31.111 §7.12, LTE ProSe usage information reporting.
use super::{application, envelope_fields, wire, Card, Result, Sw};
use crate::naa::has_service;
use crate::MessagingBackend;
use alloc::vec::Vec;
use vesta_profile::{is_usim_aid, InstalledProfile};

fn enabled_file<'a>(image: &'a InstalledProfile, path: &[u8], fid: u16) -> Option<&'a [u8]> {
    let tree = image.file_tree();
    let file = tree.entry(path, fid)?;
    if !matches!(file.life_cycle, 5 | 7) || tree.file_in_terminated_subtree(path, file) {
        return None;
    }
    image.content(path, fid)
}

/// TS 24.333 §§5.2.60–61, in minutes, as a three-octet unsigned integer.
fn minutes(value: &[u8]) -> Option<u32> {
    let &[a, b, c] = value else { return None };
    let minutes = u32::from_be_bytes([0, a, b, c]);
    (minutes <= 129600).then_some(minutes)
}

struct Configuration<'a> {
    server: &'a [u8],
    reporting_window: u32,
}

fn configuration(mut config: &[u8]) -> Option<Configuration<'_>> {
    let mut server = None;
    let mut period = None;
    let mut window = None;
    while !config.is_empty() && config[0] != 0xff {
        let (tag, value) = wire::take(&mut config).ok()?;
        match tag {
            0x80 if server.is_none() => {
                core::str::from_utf8(value)
                    .ok()?
                    .parse::<core::net::IpAddr>()
                    .ok()?;
                server = Some(value);
            }
            0x81 if period.is_none() => period = Some(minutes(value)?),
            0x82 if window.is_none() => window = Some(minutes(value)?),
            0x80..=0x82 => return None,
            _ => {}
        }
    }
    if period.is_none() || !config.iter().all(|b| *b == 0xff) {
        return None;
    }
    Some(Configuration {
        server: server?,
        reporting_window: window?,
    })
}

impl Card {
    pub(crate) fn prose_recipient(
        &self,
        for_upload: bool,
    ) -> Result<(&crate::CardProfile, &[u8], &[u8])> {
        let active = self.active_profile().ok_or(Sw::CONDITIONS)?;
        let image = &active.image;
        let selected = self.port.channels[0].as_ref().map(|ch| ch.aid.as_slice());
        let aid = application(image, selected, is_usim_aid).ok_or(Sw::CONDITIONS)?;
        let adf = image.adf(aid).ok_or(Sw::CONDITIONS)?;
        if self
            .port
            .terminal_profile
            .get(32)
            .is_none_or(|b| b & 8 == 0)
            || !matches!(adf.life_cycle, 5 | 7)
            || !has_service(enabled_file(image, &adf.path, 0x6f38), 101)
        {
            return Err(Sw::CONDITIONS);
        }
        let mut path = adf.path.clone();
        path.extend_from_slice(&[0x5f, 0x90]);
        let pst = enabled_file(image, &path, 0x4f10);
        if !has_service(pst, 8)
            || !has_service(pst, 9)
            || image
                .directory(&path)
                .is_none_or(|dir| !matches!(dir.life_cycle, 5 | 7))
        {
            return Err(Sw::CONDITIONS);
        }
        let config = enabled_file(image, &path, 0x4f11)
            .and_then(configuration)
            .ok_or(Sw::CONDITIONS)?;
        if for_upload && config.reporting_window == 0 {
            return Err(Sw::CONDITIONS);
        }
        Ok((active, aid, config.server))
    }

    pub(super) fn receive_prose(
        &self,
        payload: &[u8],
        rsp: &mut impl MessagingBackend,
    ) -> Result<Vec<u8>> {
        let (active, aid, server) = self.prose_recipient(false)?;
        let [devices, fragment, last] = envelope_fields(payload, [2, 0x74, 0x70])?;
        if !matches!(devices, Some([0x82, 0x81, ..])) || last.is_some_and(|v| !v.is_empty()) {
            return Err(Sw::DATA);
        }
        let fragment = fragment
            .filter(|v| (1..=243).contains(&v.len()))
            .ok_or(Sw::DATA)?;
        rsp.receive_prose_fragment(&active.wire_iccid(), aid, server, fragment, last.is_some())?;
        Ok(Vec::new())
    }
}
