//! Call control by the active NAA (TS 31.111 §7.3.1 and C.S0035-B §7.3.1).
use super::{csim, take, Result, Sw};
use crate::GsmDiallingNumber;
use alloc::{vec, vec::Vec};
use vesta_profile::gsm_files::DF_TELECOM;
use vesta_profile::is_usim_aid;
use vesta_profile::InstalledProfile;

impl super::Card {
    // TS 102 223 §§7.3.1, 7.9.1: the client submits its own call, independent
    // of the terminal's NAA service table. The applet sees the inner envelope.
    pub(super) fn control_encapsulated_call(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let original = call_request(payload, false, None, false)?;
        let posted =
            self.dispatch_toolkit_event(super::ToolkitEvent::CallControl, Some((0xd4, payload)))?;
        let data = posted
            .as_ref()
            .map_or(&[][..], |reply| reply.data.as_slice());
        let decision = CallDecision::parse(data, original, false)?;
        // The outer response carries comprehension TLVs, beginning with
        // Call control result (§8.97), followed by the applet's optional TLVs.
        let mut response = vec![0x91, 1, decision.result];
        response.extend_from_slice(decision.fields);
        Ok(response)
    }

    pub(super) fn control_call(
        &mut self,
        payload: &[u8],
        native_sim: bool,
        rsp: &mut impl crate::NetworkBackend,
    ) -> Result<Vec<u8>> {
        let csim = self.csim_call_services(native_sim)?;
        let original = call_request(
            payload,
            csim.is_some(),
            self.port.event_list.current_access,
            native_sim,
        )?;
        let native = self.native_call_decision(original, csim, native_sim, rsp)?;
        let posted =
            self.dispatch_toolkit_event(super::ToolkitEvent::CallControl, Some((0xd4, payload)))?;
        let Some(reply) = posted.filter(|_| native.is_empty()) else {
            return Ok(native);
        };
        // TS 102 241 §6.5 ignores the applet's post() success flag for this event.
        // A changed destination still has to satisfy the active SIM application's dialling policy.
        let decision = CallDecision::parse(&reply.data, original, csim.is_some())?;
        if let Some(request) = decision.modified {
            let veto = self.native_call_decision(
                request,
                self.csim_call_services(native_sim)?,
                native_sim,
                rsp,
            )?;
            if !veto.is_empty() {
                return Ok(veto);
            }
        }
        Ok(reply.data)
    }

    fn csim_call_services(&self, native_sim: bool) -> Result<Option<csim::Control>> {
        if native_sim {
            return Ok(None);
        }
        let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
        let selected = self.port.channels[0].as_ref().map(|ch| ch.aid.as_slice());
        csim::Control::resolve(&profile.image, selected)
    }

    fn native_call_decision(
        &self,
        request: Request<'_>,
        csim: Option<csim::Control>,
        native_sim: bool,
        rsp: &mut impl crate::NetworkBackend,
    ) -> Result<Vec<u8>> {
        if native_sim {
            let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
            let image = &profile.image;
            if !image.file_tree().gsm_service(28) {
                return Err(Sw::CONDITIONS);
            }
            return match request {
                Request::Dialling(address) | Request::SupplementaryService(address) => {
                    let ext4 = image.file_tree().gsm_service(32).then_some(0x6f4e);
                    if image.file_tree().gsm_bdn_enabled()
                        && barred(
                            image,
                            DF_TELECOM,
                            address,
                            ext4,
                            |method, stored, requested| {
                                rsp.matches_gsm_bdn(
                                    &profile.wire_iccid(),
                                    method,
                                    matches!(request, Request::SupplementaryService(_)),
                                    stored,
                                    requested,
                                )
                            },
                        )?
                    {
                        Ok(vec![1, 0])
                    } else {
                        Ok(Vec::new())
                    }
                }
                Request::Ussd if image.file_tree().gsm_service(41) => Ok(Vec::new()),
                Request::Ussd => Err(Sw::CONDITIONS),
                _ => Err(Sw::DATA),
            };
        }
        if let Some(services) = csim {
            return match request {
                Request::Dialling(_) if services.voice => Ok(Vec::new()),
                Request::Ussd if services.voice && services.ussd => Ok(Vec::new()),
                Request::Dialling(_) | Request::Ussd => Err(Sw::CONDITIONS),
                _ => Err(Sw::DATA),
            };
        }
        let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
        let selected = self.port.channels[0]
            .as_ref()
            .map(|channel| channel.aid.as_slice());
        decide(profile, selected, request, rsp)
    }
}

struct CallDecision<'a> {
    result: u8,
    fields: &'a [u8],
    modified: Option<Request<'a>>,
}

impl<'a> CallDecision<'a> {
    fn parse(data: &'a [u8], original: Request<'a>, cdma: bool) -> Result<Self> {
        let (result, fields) = if data.is_empty() {
            (0, data)
        } else {
            super::wire::single(data)?
        };
        let modified = match result {
            0 | 1 => {
                let mut tail = fields;
                while take(&mut tail)?.is_some() {}
                None
            }
            2 => modified_operation(fields, original, cdma)?,
            _ => return Err(Sw::DATA),
        };
        Ok(Self {
            result: result as u8,
            fields,
            modified,
        })
    }
}

// TS 31.111 §7.3.1.6. An applet may modify an optional object alone, for
// example the bearer capability, or may replace the operation or destination.
fn modified_operation<'a>(
    mut fields: &'a [u8],
    original: Request<'a>,
    cdma: bool,
) -> Result<Option<Request<'a>>> {
    if fields.is_empty() {
        return Err(Sw::DATA);
    }
    let mut request = None;
    let mut media = false;
    while let Some((tag, _, value)) = take(&mut fields)? {
        if is_operation(tag) {
            if request.is_some() {
                return Err(Sw::DATA);
            }
            request = Some(operation(tag, value, cdma)?);
        } else if tag == 0x7e && !media {
            super::ims::check_media_type(value)?;
            media = true;
        }
    }
    if media {
        return request
            .unwrap_or(original)
            .ims_options(true, false)
            .map(Some);
    }
    Ok(request)
}

fn decide(
    profile: &crate::CardProfile,
    selected: Option<&[u8]>,
    request: Request<'_>,
    rsp: &mut impl crate::NetworkBackend,
) -> Result<Vec<u8>> {
    let image = &profile.image;
    if let Request::Ims {
        uri,
        media,
        truncated,
    } = request
    {
        return ims_decision(profile, selected, uri, media, truncated, rsp);
    }
    let aid = super::application(image, selected, is_usim_aid).ok_or(Sw::CONDITIONS)?;
    let ust = image.application_content(aid, 0x6f38);
    let service = match request {
        Request::Pdp => 54,
        Request::Pdn => 87,
        Request::Pdu => 128,
        _ => 30,
    };
    if !crate::naa::has_service(ust, service) {
        return Err(Sw::CONDITIONS);
    }
    let address = match request {
        Request::Dialling(address) | Request::SupplementaryService(address) => address,
        _ => return Ok(Vec::new()),
    };
    if usim_bdn_enabled(image, aid, ust)?
        && barred(
            image,
            &image.adf(aid).ok_or(Sw::CONDITIONS)?.path,
            address,
            crate::naa::has_service(ust, 7).then_some(0x6f55),
            |method, stored, requested| {
                rsp.matches_usim_bdn(
                    &profile.wire_iccid(),
                    aid,
                    method,
                    matches!(request, Request::SupplementaryService(_)),
                    stored,
                    requested,
                )
            },
        )?
    {
        return Ok(vec![1, 0]); // not allowed, no alpha identifier
    }
    Ok(Vec::new()) // allowed without modification
}

// TS 31.102 §4.2.47 assigns UST 6 and EST 2 to the same BDN service.
fn usim_bdn_enabled(image: &InstalledProfile, aid: &[u8], ust: Option<&[u8]>) -> Result<bool> {
    if !crate::naa::has_service(ust, 6) {
        return Ok(false);
    }
    let flags = image
        .application_content(aid, 0x6f56)
        .and_then(|est| est.first())
        .ok_or(Sw::CONDITIONS)?;
    Ok(flags & 2 != 0)
}

// TS 31.111 §7.3.1.9 and TS 31.103 §5.3.2 use the same ENVELOPE.
// BDN is an independently enabled USIM policy even when IST authorizes IMS.
fn ims_decision(
    profile: &crate::CardProfile,
    selected: Option<&[u8]>,
    uri: &[u8],
    media: bool,
    truncated: bool,
    rsp: &mut impl crate::NetworkBackend,
) -> Result<Vec<u8>> {
    let image = &profile.image;
    let services = super::ims::Services::read(image, selected);
    if services.ust.is_none()
        && image
            .directories()
            .any(|dir| !dir.is_terminated() && is_usim_aid(&dir.application))
    {
        return Err(Sw::CONDITIONS);
    }
    if !services.supports(93, 9) || media && !services.supports(103, 12) {
        return Err(Sw::CONDITIONS);
    }
    let Some(aid) = services.usim else {
        return Ok(Vec::new());
    };
    if !usim_bdn_enabled(image, aid, services.ust)? {
        return Ok(Vec::new());
    }
    // An incomplete destination cannot establish that a BDN rule is satisfied.
    if truncated || services.usim_supports(99) && barred_uri(image, aid, uri)? {
        return Ok(vec![1, 0]);
    }
    if let Some((ton, digits)) = telephone_number(uri) {
        if barred_digits(
            image,
            &image.adf(aid).ok_or(Sw::CONDITIONS)?.path,
            ton,
            &digits,
            services.usim_supports(7).then_some(0x6f55),
            |method, stored, requested| {
                rsp.matches_usim_bdn(&profile.wire_iccid(), aid, method, false, stored, requested)
            },
        )? {
            return Ok(vec![1, 0]);
        }
    }
    Ok(Vec::new())
}

// TS 31.102 §4.2.98 permits an alpha identifier after the URI TLV and makes
// the file optional. The native issuer compares complete URI destinations.
fn barred_uri(image: &InstalledProfile, aid: &[u8], uri: &[u8]) -> Result<bool> {
    if image.lookup(aid, 0x6fee).is_none() {
        return Ok(false);
    }
    for mut record in records(image, &image.adf(aid).ok_or(Sw::CONDITIONS)?.path, 0x6fee)? {
        if record.iter().all(|b| *b == 0xff) {
            continue;
        }
        let (tag, value) = super::wire::take(&mut record).map_err(|_| Sw::CONDITIONS)?;
        if tag != 0x80 {
            return Err(Sw::CONDITIONS);
        }
        super::ims::validate_uri(value).map_err(|_| Sw::CONDITIONS)?;
        if same_destination(uri, value) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn same_destination(a: &[u8], b: &[u8]) -> bool {
    // Only validated SIP and tel URIs reach this point. Match the user part
    // of a SIP address case-sensitively and the host case-insensitively.
    if !a[..4].eq_ignore_ascii_case(&b[..4]) {
        return false;
    }
    if a[..3].eq_ignore_ascii_case(b"tel") {
        let significant = |c: &&u8| !matches!(c, b'-' | b'.' | b'(' | b')');
        return a[4..]
            .iter()
            .filter(significant)
            .map(u8::to_ascii_lowercase)
            .eq(b[4..]
                .iter()
                .filter(significant)
                .map(u8::to_ascii_lowercase));
    }
    fn sip_parts(uri: &[u8]) -> (&[u8], &[u8], &[u8]) {
        let body = &uri[4..];
        let user_end = body.iter().position(|b| *b == b'@').map_or(0, |i| i + 1);
        let (user, rest) = body.split_at(user_end);
        let end = rest
            .iter()
            .position(|b| matches!(b, b';' | b'?'))
            .unwrap_or(rest.len());
        let (host, params) = rest.split_at(end);
        (user, host, params)
    }
    let (user, host, params) = sip_parts(a);
    let (other_user, other_host, other_params) = sip_parts(b);
    user == other_user && host.eq_ignore_ascii_case(other_host) && params == other_params
}

fn telephone_number(uri: &[u8]) -> Option<(u8, Vec<u8>)> {
    if !uri[..4].eq_ignore_ascii_case(b"tel:") {
        return None;
    }
    let number = uri[4..].split(|b| *b == b';').next()?;
    let (ton, body) = match number.strip_prefix(b"+") {
        Some(global) => (0x91, global),
        None => (0x81, number),
    };
    let mut digits = Vec::new();
    for b in body {
        match b {
            b'0'..=b'9' => digits.push(b - b'0'),
            b'*' => digits.push(10),
            b'#' => digits.push(11),
            b'-' | b'.' | b'(' | b')' => (),
            _ => return None,
        }
    }
    Some((ton, digits))
}

#[derive(Clone, Copy)]
enum Request<'a> {
    Ims {
        uri: &'a [u8],
        media: bool,
        truncated: bool,
    },
    Dialling(&'a [u8]),
    SupplementaryService(&'a [u8]),
    Ussd,
    Pdp,
    Pdn,
    Pdu,
}

impl Request<'_> {
    fn ims_options(self, media: bool, truncated: bool) -> Result<Self> {
        match self {
            Self::Ims {
                uri,
                media: old_media,
                truncated: old_truncated,
            } => Ok(Self::Ims {
                uri,
                media: old_media || media,
                truncated: old_truncated || truncated,
            }),
            _ if media || truncated => Err(Sw::DATA),
            _ => Ok(self),
        }
    }
}

fn is_operation(tag: u16) -> bool {
    matches!(tag, 6 | 9 | 10 | 0x0c | 0x31 | 0x52 | 0x7c)
}

fn operation(tag: u16, value: &[u8], cdma: bool) -> Result<Request<'_>> {
    Ok(match tag {
        _ if cdma && !matches!(tag, 6 | 10) => return Err(Sw::DATA),
        6 | 9 => {
            check_address(value, cdma)?;
            if tag == 6 {
                Request::Dialling(value)
            } else {
                Request::SupplementaryService(value)
            }
        }
        10 if (2..=161).contains(&value.len()) => Request::Ussd,
        0x31 => {
            super::ims::validate_uri(value)?;
            Request::Ims {
                uri: value,
                media: false,
                truncated: false,
            }
        }
        // The native policy leaves the terminal's NAS message unchanged.
        0x52 if !value.is_empty() => Request::Pdp,
        0x7c if !value.is_empty() => Request::Pdn,
        0x0c if !value.is_empty() => Request::Pdu,
        _ => return Err(Sw::DATA),
    })
}

fn call_request(
    mut payload: &[u8],
    cdma: bool,
    technology: Option<u8>,
    native_sim: bool,
) -> Result<Request<'_>> {
    let mut devices = false;
    let mut request = None;
    let mut operation_tag = None;
    let mut bearers = 0;
    let mut subaddress = false;
    let mut repeat = false;
    let mut media = false;
    let mut truncated = false;
    let mut location = false;
    while let Some((tag, required, value)) = take(&mut payload)? {
        match tag {
            2 if devices => (),
            2 if value.starts_with(&[0x82, 0x81]) => devices = true,
            2 => return Err(Sw::DATA),
            // C.S0035-B §7.3.1.6: PDP/EPS activation and bearer capabilities
            // have no meaning for a CDMA call. Ignore them even with CR set.
            7 | 0x2a | 0x52 | 0x7c if cdma => (),
            tag if is_operation(tag) => {
                // TS 102 223 §6.10 uses the first occurrence. Distinct
                // operations are mutually exclusive under TS 31.111 §7.3.1.6.
                if let Some(previous) = operation_tag {
                    if previous != tag {
                        return Err(Sw::DATA);
                    }
                    continue;
                }
                operation_tag = Some(tag);
                request = Some(operation(tag, value, cdma)?);
            }
            7 if bearers < 2 => bearers += 1,
            7 => (),
            8 => subaddress = true,
            0x7e if !media => {
                super::ims::check_media_type(value)?;
                media = true;
            }
            0x73 if !truncated && !value.is_empty() => return Err(Sw::DATA),
            0x73 => truncated = true,
            0x7e => (),
            0x13 if !location => {
                if cdma && !csim::location(value, technology) || native_sim && value.len() < 7 {
                    return Err(Sw::DATA);
                }
                location = true;
            }
            0x13 => (),
            0x2a if repeat || !value.is_empty() => repeat = true,
            _ if !required => (),
            _ => return Err(Sw::DATA),
        }
    }
    if !devices
        || (cdma || native_sim) && !location
        || repeat && bearers != 2
        || (bearers != 0 || subaddress) && !matches!(request, Some(Request::Dialling(_)))
    {
        return Err(Sw::DATA);
    }
    request.ok_or(Sw::DATA)?.ims_options(media, truncated)
}

pub(super) fn check_address(value: &[u8], cdma: bool) -> Result<()> {
    match value {
        // C.S0035-B §8.1 requires unknown TON and NPI for a null dialling string.
        [0x80] if cdma => Ok(()),
        [ton, digits @ ..] if ton & 0x80 != 0 && !digits.is_empty() => validate_digits(digits),
        _ => Err(Sw::DATA),
    }
}

fn validate_digits(bytes: &[u8]) -> Result<()> {
    for (i, &byte) in bytes.iter().enumerate() {
        if byte & 15 >= 14 || byte >> 4 == 14 || byte >> 4 == 15 && i + 1 != bytes.len() {
            return Err(Sw::DATA);
        }
    }
    Ok(())
}

fn digits(bytes: &[u8]) -> impl Iterator<Item = u8> + '_ {
    bytes
        .iter()
        .flat_map(|&b| [b & 15, b >> 4])
        .take_while(|&d| d != 15)
}

// TS 31.102 §§4.2.44–46. Vesta's default issuer policy compares the
// TON/NPI and dialled digits up to the DTMF separator. Each D matches one digit.
fn barred(
    image: &InstalledProfile,
    path: &[u8],
    address: &[u8],
    ext4: Option<u16>,
    issuer: impl FnMut(u8, GsmDiallingNumber<'_>, GsmDiallingNumber<'_>) -> Result<bool>,
) -> Result<bool> {
    let number: Vec<_> = digits(&address[1..]).collect();
    barred_digits(image, path, address[0], &number, ext4, issuer)
}

fn barred_digits(
    image: &InstalledProfile,
    path: &[u8],
    ton_npi: u8,
    number: &[u8],
    ext4: Option<u16>,
    mut issuer: impl FnMut(u8, GsmDiallingNumber<'_>, GsmDiallingNumber<'_>) -> Result<bool>,
) -> Result<bool> {
    let chunks = records(image, path, 0x6f4d)?;
    for record in chunks {
        let bdn = record.last_chunk::<15>().ok_or(Sw::CONDITIONS)?;
        let length = usize::from(bdn[0]);
        if length == 255 {
            continue;
        }
        if !(2..=11).contains(&length) {
            return Err(Sw::CONDITIONS);
        }
        // TS 51.011 §10.5.16: a GSM CMI record ending in FF selects the
        // default method. Other identifiers need the issuer's comparison rules.
        let method = match bdn[14] {
            0xff => 0xff,
            index @ 1..=254 => *records(image, path, 0x6f58)?
                .nth(usize::from(index) - 1)
                .and_then(|record| record.last())
                // In a referenced USIM CMI record FF denotes an empty field (§4.2.46).
                .filter(|&&id| id != 0xff || path == DF_TELECOM)
                .ok_or(Sw::CONDITIONS)?,
            _ => return Err(Sw::CONDITIONS),
        };
        let mut pattern = Vec::new();
        append_digits(&mut pattern, &bdn[2..=length])?;
        if bdn[13] != 0xff {
            append_extensions(
                image,
                path,
                ext4.ok_or(Sw::CONDITIONS)?,
                bdn[13],
                &mut pattern,
            )?;
        }
        if method != 0xff {
            if issuer(
                method,
                GsmDiallingNumber {
                    ton_npi: bdn[1],
                    digits: &pattern,
                },
                GsmDiallingNumber {
                    ton_npi,
                    digits: number,
                },
            )? {
                return Ok(true);
            }
            continue;
        }
        let number = number
            .split(|&digit| digit == 12)
            .next()
            .unwrap_or_default();
        let dialled = &pattern[..pattern
            .iter()
            .position(|&d| d == 12)
            .unwrap_or(pattern.len())];
        if bdn[1] == ton_npi
            && dialled.len() == number.len()
            && dialled
                .iter()
                .zip(number)
                .all(|(&p, &n)| p == n || p == 13 && n <= 9)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn append_digits(pattern: &mut Vec<u8>, packed: &[u8]) -> Result<()> {
    validate_digits(packed).map_err(|_| Sw::CONDITIONS)?;
    pattern.extend(digits(packed));
    Ok(())
}

fn records<'a>(
    image: &'a InstalledProfile,
    path: &[u8],
    fid: u16,
) -> Result<core::slice::ChunksExact<'a, u8>> {
    let file = image.entry(path, fid).ok_or(Sw::CONDITIONS)?;
    let [kind, _, hi, lo] = file.descriptor.as_slice() else {
        return Err(Sw::CONDITIONS);
    };
    let size = usize::from(u16::from_be_bytes([*hi, *lo]));
    let data = image.content(path, fid).ok_or(Sw::CONDITIONS)?;
    if kind & 7 != 2
        || size == 0
        || !data.len().is_multiple_of(size)
        || !matches!(file.life_cycle, 5 | 7)
        || image.file_tree().file_in_terminated_subtree(path, file)
    {
        return Err(Sw::CONDITIONS);
    }
    Ok(data.chunks_exact(size))
}

fn append_extensions(
    image: &InstalledProfile,
    path: &[u8],
    fid: u16,
    mut id: u8,
    pattern: &mut Vec<u8>,
) -> Result<()> {
    let records = records(image, path, fid)?;
    // EXT4 links are one-byte record numbers; 00 and FF are reserved.
    let mut visited = [0u8; 32];
    loop {
        let index = id.checked_sub(1).ok_or(Sw::CONDITIONS)?;
        let seen = &mut visited[usize::from(index / 8)];
        let mask = 1 << (index % 8);
        if *seen & mask != 0 {
            return Err(Sw::CONDITIONS);
        }
        *seen |= mask;
        let ext = records
            .clone()
            .nth(usize::from(index))
            .ok_or(Sw::CONDITIONS)?;
        let &[kind, len, ref bytes @ .., next] = ext else {
            return Err(Sw::CONDITIONS);
        };
        if bytes.len() != 10 {
            return Err(Sw::CONDITIONS);
        }
        match kind {
            2 if (1..=10).contains(&len) => append_digits(pattern, &bytes[..usize::from(len)])?,
            1 => (), // a called-party subaddress does not extend the number
            _ => return Err(Sw::CONDITIONS),
        }
        if next == 0xff {
            return Ok(());
        }
        id = next;
    }
}
