//! SAIP package admission, element interpretation and result reporting.
use super::*;

// Some legacy v2 profiles copy the USIM C6 list to both DF.TELECOM and
// generic DFs under MF. ETSI TS 102 221 §9.4.3 gives a USIM local PIN no
// rights there. Only recognize the repeated list when removing its leading
// PIN2 yields the exact MF list. Never change PIN definitions or access rules.
fn normalize_copied_pin_lists(image: &mut InstalledProfile, pe_types: &BTreeMap<u32, u16>) {
    let Some(mf) = image.directory(&[]) else {
        return;
    };
    if !mf.references.contains(&1) || mf.references.iter().any(|key| key & 0x80 != 0) {
        return;
    }
    let matches = |d: &Directory| {
        d.pin_objects.is_none()
            && d.references.strip_prefix(&[0x81]) == Some(mf.references.as_slice())
    };
    if !image.directories().any(|d| {
        d.is_application()
            && is_usim_aid(&d.application)
            && matches(d)
            && image
                .provisioning
                .iter()
                .any(|p| p.tag == 0xa2 && p.scope == d.application)
    }) {
        return;
    }
    // A linked DF inherits its target's references at creation. Only a
    // physical DF can supply evidence of a second, independently encoded
    // list. Apply the correction to aliases only when their own scope is MF
    // and the corresponding physical directory also qualifies.
    let candidate = |dir: &Directory| {
        !dir.path.is_empty()
            && dir.application.is_empty()
            && matches(dir)
            && matches!(pe_types.get(&dir.element), Some(0xb2 | 0xa1))
            && image.pin_scope_for_path(&dir.path) == Some(&[])
    };
    let mut copies = Vec::new();
    let mut telecom = false;
    let mut generic = false;
    for (index, dir) in image.directories.iter().enumerate() {
        if !candidate(dir) {
            continue;
        }
        let Some(target) = image.directory_id(&dir.path) else {
            continue;
        };
        if index != target {
            if !candidate(&image.directories[target]) {
                continue;
            }
        } else if dir.path.len() == 2 {
            telecom |= pe_types.get(&dir.element) == Some(&0xb2);
            generic |= pe_types.get(&dir.element) == Some(&0xa1);
        }
        copies.push(index);
    }
    if telecom && generic {
        for index in copies {
            image.directories[index].references.remove(0);
        }
    }
}

fn element_header<'a>(fields: &mut &'a [u8]) -> Result<(u16, bool, &'a [u8])> {
    let mut hdr = required(fields, 0xa0)?;
    let mandated = hdr.first() == Some(&0x80);
    if mandated && !required(&mut hdr, 0x80)?.is_empty() {
        return Err(Error::Encoding);
    }
    let id = unsigned(required(&mut hdr, 0x81)?)?;
    if id > 32767 {
        return Err(Error::Encoding);
    }
    Ok((id, mandated, hdr))
}
fn template(pe: u16, version: PackageVersion) -> Option<u8> {
    let snpn_prose = version == PackageVersion::V3;
    match pe {
        0xb0 => Some(1),
        0xb1 => Some(2),
        0xb7 => Some(6),
        0xb2 => Some(3),
        0xb3 => Some(4),
        0xb4 => Some(5),
        0xb5 => Some(8),
        0xb6 => Some(9),
        0xb8 => Some(7),
        0xb9 => Some(10),
        0xba => Some(11),
        0xbb => Some(12),
        0xbc => Some(13),
        0xbd => Some(14),
        0xbe if snpn_prose => Some(15),
        0xbf1f if snpn_prose => Some(16),
        0xbf20 if version == PackageVersion::V3 => Some(17),
        0xbf21 if version == PackageVersion::V3 => Some(18),
        _ => None,
    }
}
pub(super) fn template_oid(oid: &[u8], version: PackageVersion) -> Result<(u8, u8)> {
    // Each subidentifier uses a minimal base-128 representation (X.690 §8.19).
    let mut at_start = true;
    for &byte in oid {
        if at_start && byte == 0x80 {
            return Err(Error::Encoding);
        }
        at_start = byte & 0x80 == 0;
    }
    if oid.is_empty() || !at_start {
        return Err(Error::Encoding);
    }
    match oid {
        [0x67, 0x81, 0x0f, 1, 2, id, rev]
            if matches!((id, rev), (5, 3) | (13, 4)) && version == PackageVersion::V3 =>
        {
            Ok((*id, *rev))
        }
        [0x67, 0x81, 0x0f, 1, 2, n @ (17 | 18)] if version == PackageVersion::V3 => Ok((*n, 1)),
        [0x67, 0x81, 0x0f, 1, 2, n @ (15 | 16)] if version == PackageVersion::V3 => Ok((*n, 1)),
        [0x67, 0x81, 0x0f, 1, 2, n @ 1..=14] => Ok((*n, 1)),
        [0x67, 0x81, 0x0f, 1, 2, id @ (3..=5 | 9), 2] if version == PackageVersion::V3 => {
            Ok((*id, 2))
        }
        [0x67, 0x81, 0x0f, 1, 2, n @ (10 | 11), 2] => Ok((*n, 2)),
        [0x67, 0x81, 0x0f, 1, 2, 13, v @ (2 | 3)] => Ok((13, *v)),
        _ => Err(Error::RequiredTemplate),
    }
}
pub fn install(der: &[u8]) -> Result<InstalledProfile> {
    install_with_transport(der, ApduTransport::default())
}

/// Instantiate profile applets with the transport of the installation APDU.
pub fn install_with_transport(der: &[u8], transport: ApduTransport) -> Result<InstalledProfile> {
    load_profile(der, transport.into())
}

/// Supply the platform random source to install, select, process and deselect.
pub fn install_with_entropy(
    der: &[u8],
    transport: ApduTransport,
    entropy: EntropySource,
) -> Result<InstalledProfile> {
    load_profile(
        der,
        Installation {
            grants: None,
            parameter_dap: parameter_dap::Policy::ProfilePackage,
            session: transport.into(),
            entropy: Some(entropy),
            mode: InstallMode::AdmitProfile(None),
        },
    )
}

/// TCA Profile Package Interpreter status. Only numbered elements carry an ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeStatus {
    pub status: u8,
    pub identification: Option<u16>,
    pub additional_information: Option<u8>,
    /// Approximate byte position from the beginning of the encoded PE (TCA §8.11).
    pub offset: Option<u32>,
}

impl PeStatus {
    /// SAIP §8.11 terminal success, without a Profile Element identification.
    pub const OK: Self = Self {
        status: 0,
        identification: None,
        additional_information: None,
        offset: None,
    };

    pub fn for_error(error: &Error, identification: Option<u16>) -> Self {
        Self {
            status: error.pe_status(),
            identification,
            additional_information: matches!(error, Error::UnsupportedMbms).then_some(2),
            offset: None,
        }
    }

    /// PIN and AKA personalization are checked after the full package is decoded.
    /// Recover the beginning of the implicated PE's payload only on that error path.
    pub fn locate_personalization(mut self, mut package: &[u8]) -> Self {
        if self.offset.is_some() {
            return self;
        }
        self.offset = Some(0);
        while !package.is_empty() {
            let before = package.len();
            let Ok((tag, mut fields)) = take_extensible(&mut package) else {
                break;
            };
            if tag != 0xa0
                && element_header(&mut fields)
                    .is_ok_and(|(id, _, tail)| tail.is_empty() && Some(id) == self.identification)
            {
                self.offset = Some((before - package.len() - fields.len()) as u32);
                break;
            }
        }
        self
    }
}

impl Error {
    /// SAIP §8.11 status reported by the Profile Package Interpreter.
    pub fn pe_status(&self) -> u8 {
        match self {
            Self::UnsupportedElement => 1,
            Self::Conflict | Self::DuplicateApplication => 3,
            Self::InsufficientMemory => 4,
            Self::Encoding => 5,
            Self::Limit | Self::Unsupported | Self::DomainNotPersonalized => 6,
            Self::RequiredRuntime => 7,
            Self::RequiredLibrary => 8,
            Self::RequiredTemplate => 9,
            Self::RequiredService | Self::UnsupportedMbms | Self::UnsupportedKey => 10,
            Self::ProfileVersion => 31,
        }
    }
}

/// Emit warnings in processing order, followed by the terminal PE status.
pub fn interpret_with_entropy(
    der: &[u8],
    transport: ApduTransport,
    entropy: EntropySource,
    report: impl FnMut(PeStatus),
) -> Result<InstalledProfile> {
    interpret_with_clock(der, transport, entropy, None, report)
}

/// Interpret a downloaded profile against the active card's monotonic clock.
pub fn interpret_with_clock(
    der: &[u8],
    transport: ApduTransport,
    entropy: EntropySource,
    clock: Option<CardClock>,
    report: impl FnMut(PeStatus),
) -> Result<InstalledProfile> {
    interpret_with_session(
        der,
        AppletSession {
            clock,
            ..transport.into()
        },
        entropy,
        report,
    )
}

/// Run PE-Application installers with the card state at LoadProfileElements.
pub fn interpret_with_session(
    der: &[u8],
    session: AppletSession<'_>,
    entropy: EntropySource,
    report: impl FnMut(PeStatus),
) -> Result<InstalledProfile> {
    interpret_with_eap(der, session, entropy, None, None, report)
}

/// Check load-file minima against the platform resources available at installation.
/// Admit mandatory EAP only when the platform can serve all personalized clients.
/// USIM EAP-AKA uses the installed subscription. Other methods need a provider.
pub fn interpret_with_eap(
    mut der: &[u8],
    session: AppletSession<'_>,
    entropy: EntropySource,
    memory: Option<security_domain::LoadMemory>,
    provider: Option<&dyn Fn(EapClient<'_>) -> bool>,
    report: impl FnMut(PeStatus),
) -> Result<InstalledProfile> {
    interpret_package(&mut der, session, entropy, memory, provider, report)
}

pub(super) fn interpret_package(
    package: &mut dyn stream::Elements,
    session: AppletSession<'_>,
    entropy: EntropySource,
    memory: Option<security_domain::LoadMemory>,
    provider: Option<&dyn Fn(EapClient<'_>) -> bool>,
    mut report: impl FnMut(PeStatus),
) -> Result<InstalledProfile> {
    let mut interpreter = Interpreter::new(&mut report);
    interpreter.eap = provider;
    let result = interpret_profile(
        package,
        Installation {
            grants: None,
            parameter_dap: parameter_dap::Policy::ProfilePackage,
            session,
            entropy: Some(entropy),
            mode: InstallMode::AdmitProfile(memory),
        },
        &mut interpreter,
    );
    match &result {
        Ok(_) => report(PeStatus::OK),
        Err(error) => interpreter.report_status(error, Some(interpreter.position.offset)),
    }
    result
}

// All marked slices come from the same encoded PE in the bounded input package.
// Addresses let nested DER fields retain their original position without copying.
#[derive(Default)]
pub(super) struct PePosition {
    start: usize,
    pub(super) offset: u32,
}

impl PePosition {
    pub(super) fn finish_sequence(&mut self, tail: &[u8], last_component: u8) -> Result<()> {
        self.finish_tagged_sequence(tail, |number| number <= last_component)
    }

    pub(super) fn finish_tagged_sequence(
        &mut self,
        tail: &[u8],
        known: impl Fn(u8) -> bool,
    ) -> Result<()> {
        if tail.is_empty() {
            return Ok(());
        }
        self.mark(tail);
        if has_unknown_component(tail, known)? {
            Err(Error::Unsupported)
        } else {
            Err(Error::Encoding)
        }
    }

    pub(super) fn required<'s>(&mut self, input: &mut &'s [u8], tag: u16) -> Result<&'s [u8]> {
        self.mark(input);
        required(input, tag)
    }

    pub(super) fn begin(&mut self, input: &[u8]) {
        self.start = input.as_ptr().addr();
        self.offset = 0;
    }

    pub(super) fn mark(&mut self, field: &[u8]) {
        self.offset = (field.as_ptr().addr() - self.start) as u32;
    }
}

pub(super) struct Interpreter<'a> {
    eap: Option<&'a dyn Fn(EapClient<'_>) -> bool>,
    identification: Option<u16>,
    position: PePosition,
    report: &'a mut dyn FnMut(PeStatus),
}

impl<'a> Interpreter<'a> {
    pub(super) fn new(report: &'a mut dyn FnMut(PeStatus)) -> Self {
        Self {
            identification: None,
            position: PePosition::default(),
            eap: None,
            report,
        }
    }

    fn report_status(&mut self, error: &Error, offset: Option<u32>) {
        let mut status = PeStatus::for_error(error, self.identification);
        status.offset = offset;
        log::debug!("SAIP element error={error:?} status={status:?}");
        (self.report)(status);
    }
}

fn load_profile(mut der: &[u8], installation: Installation<'_>) -> Result<InstalledProfile> {
    interpret_profile(&mut der, installation, &mut Interpreter::new(&mut |_| {}))
}

pub(super) fn interpret_profile(
    package: &mut dyn stream::Elements,
    installation: Installation<'_>,
    interpreter: &mut Interpreter<'_>,
) -> Result<InstalledProfile> {
    // A standalone UPP has no card session to supply the command array.
    // Give all its installers one buffer, scoped to this interpretation.
    let command_array = core::cell::Cell::new([0; 256]);
    let mut installation = installation;
    installation
        .session
        .uicc_command_array
        .get_or_insert(&command_array);
    let package_size = package.remaining();
    log::debug!(
        "SAIP interpreter mode={:?} bytes={package_size}",
        installation.mode
    );
    if package_size > stream::MAX_PACKAGE_BYTES {
        return Err(Error::InsufficientMemory);
    }
    let (tag, mut header, _) = package.next(&mut interpreter.position)?;
    if tag != 0xa0 {
        return Err(Error::Encoding);
    }
    let major = u8::try_from(unsigned(interpreter.position.required(&mut header, 0x80)?)?)
        .map_err(|_| Error::Encoding)?;
    let version = match major {
        2 => PackageVersion::V2,
        3 => PackageVersion::V3,
        _ => return Err(Error::ProfileVersion),
    };
    // TCA §8.2: the minor version is informative. Mandatory services,
    // templates and individual PEs determine whether installation can proceed.
    u8::try_from(unsigned(interpreter.position.required(&mut header, 0x81)?)?)
        .map_err(|_| Error::Encoding)?;
    if header.first() == Some(&0x82) {
        let name = core::str::from_utf8(interpreter.position.required(&mut header, 0x82)?)
            .map_err(|_| Error::Encoding)?;
        if !(1..=100).contains(&name.chars().count()) {
            return Err(Error::Encoding);
        }
    }
    // SGP.22 §5.5.5 takes the card identifier from EF.ICCID at installation.
    let header_iccid: &[u8; 10] = interpreter
        .position
        .required(&mut header, 0x83)?
        .try_into()
        .map_err(|_| Error::Encoding)?;
    log::debug!("SAIP header major={major} ICCID={header_iccid:02X?}");
    // TCA §8.2.1 and SGP.22 §4.4.2: Consumer policy comes from
    // ES8+.StoreMetadata. Consume the optional M2M OCTET STRING as opaque data.
    if header.first() == Some(&0x84) {
        interpreter.position.required(&mut header, 0x84)?;
    }
    let mut services = interpreter.position.required(&mut header, 0xa5)?;
    let mut required_eap = None;
    let mut previous_service = 0;
    let mut base_naa = 0u8;
    while !services.is_empty() {
        interpreter.position.mark(services);
        // ServicesList defines context-specific components [0] through [29].
        // Validate the framing before reporting an unknown extension (TCA §8.11).
        if services[0] & 0xc0 != 0x80 || services[0] & 31 > 29 {
            validate_field(&mut services, 0)?;
            return Err(Error::Unsupported);
        }
        let (tag, value) = take(&mut services)?;
        // Every defined component is an implicitly tagged, primitive NULL.
        if tag & 0x20 != 0 || tag <= previous_service || !value.is_empty() {
            return Err(Error::Encoding);
        }
        previous_service = tag;
        match tag {
            0x81..=0x83 => base_naa |= 1 << (tag - 0x81),
            // TCA §8.2 requires the corresponding base service in this header.
            0x8d..=0x8f => {
                let bit = 1 << (tag - 0x8d);
                if base_naa & bit == 0 {
                    return Err(Error::Encoding);
                }
            }
            0x8a => {
                required_eap = Some(interpreter.position.offset);
            }
            0x8c => return Err(Error::RequiredRuntime), // MULTOS
            0x84..=0x89 | 0x8b | 0x90..=0x9d => (),
            _ => return Err(Error::RequiredService),
        }
    }
    let mut templates = interpreter.position.required(&mut header, 0xa6)?;
    while !templates.is_empty() {
        template_oid(interpreter.position.required(&mut templates, 6)?, version)?;
    }
    if header.first() == Some(&0x87) {
        // TCA §8.2 M2M connectivityParameters; unsupported on this card.
        interpreter.position.required(&mut header, 0x87)?;
        return Err(Error::Unsupported);
    }
    if header.first() == Some(&0xa8) {
        let mut libraries = interpreter.position.required(&mut header, 0xa8)?;
        while !libraries.is_empty() {
            let mut entry = interpreter.position.required(&mut libraries, 0x30)?;
            let aid = interpreter.position.required(&mut entry, 0x80)?;
            let [major, minor] = interpreter.position.required(&mut entry, 0x81)? else {
                return Err(Error::Encoding);
            };
            if !(5..=16).contains(&aid.len()) {
                return Err(Error::Encoding);
            }
            interpreter.position.finish_sequence(entry, 1)?;
            interpreter.position.mark(aid);
            cap::Library::resolve(aid, *major, *minor)?;
        }
    }
    let iot = if header.first() == Some(&0xa9) && version == PackageVersion::V3 {
        let mut options = interpreter.position.required(&mut header, 0xa9)?;
        let pix = interpreter.position.required(&mut options, 0x80)?;
        if !(7..=11).contains(&pix.len()) {
            return Err(Error::Encoding);
        }
        interpreter.position.finish_sequence(options, 0)?;
        Some(tree::IotHeader::new(header_iccid, pix))
    } else {
        None
    };
    interpreter
        .position
        .finish_sequence(header, if version == PackageVersion::V2 { 8 } else { 9 })?;
    let mut img = InstalledProfile {
        rfm_changes: Default::default(),
        registry_states: Default::default(),
        additional_open_restrictions: 0,
        domain_restrictions: Default::default(),
        domain_memory: Default::default(),
        domain_process_data: Default::default(),
        domain_objects: Default::default(),
        implicit_apps: Default::default(),
        dynamic_domains: Default::default(),
        dynamic_loads: Default::default(),
        removed_applet_fields: Vec::new(),
        removed_package_fields: Vec::new(),
        removed_gp: Vec::new(),
        reclaimed_load_bytes: 0,
        pending_gp: Vec::new(),
        entropy: installation.entropy,
        packages: Vec::new(),
        applets: Vec::new(),
        ara: None,
        ara_domain: None,
        ara_provider: None,
        ara_element: None,
        ara_memory: Default::default(),
        iccid: [0; 10],
        provisioning: vec![],
        directories: vec![],

        files: vec![],
    };
    let mut app = Vec::new();
    let mut scope = Vec::new();
    let mut budget = PROFILE_FILE_BUDGET;
    let mut pe_types = BTreeMap::new();
    let mut optional_naa_templates = BTreeSet::new();
    let mut packages: Vec<application::LoadPackage> = Vec::new();
    let mut rfm_aids = BTreeSet::new();
    let mut ota_targets = BTreeSet::new();
    loop {
        interpreter.identification = None;
        let previous_pe_bytes = package_size - package.remaining();
        let (pe, mut fields, last) = package.next(&mut interpreter.position)?;
        if pe == 0xa0 {
            return Err(Error::Conflict);
        }
        interpreter.position.mark(fields);
        let (identification, mandated, header_tail) = element_header(&mut fields)?;
        interpreter.identification = Some(identification);
        log::trace!("SAIP element offset={previous_pe_bytes} tag={pe:04X} id={identification} mandated={mandated} fields={fields:02X?}");
        interpreter.position.finish_sequence(header_tail, 1)?;
        // TCA §8.1.3 uses the wire label for diagnostics. §7.2 leaves handling
        // of an invalid package unspecified; repeated labels need not alias
        // objects or prevent otherwise well-defined installation. The UPP
        // position is stable when rebuilding the same profile after reopening.
        let element = u32::try_from(previous_pe_bytes).map_err(|_| Error::Limit)?;
        pe_types.insert(element, pe);
        if !fields.is_empty() {
            interpreter.position.mark(fields);
        }
        if iot.is_some() {
            // The optional PUK and global PIN may precede the first filesystem PE.
            match pe {
                0xa3 if pe_types.len() != 1 => return Err(Error::Conflict),
                0xa2 if img.directories.is_empty()
                    && img.provisioning.iter().any(|r| r.tag == 0xa2) =>
                {
                    return Err(Error::Conflict);
                }
                0xa2 | 0xa3 | 0xbf20 => (),
                0xb0 => return Err(Error::Conflict),
                _ if img.directories.is_empty() => return Err(Error::Conflict),
                _ => (),
            }
        }
        if pe == 0xaa {
            if !last {
                return Err(Error::Encoding);
            }
            interpreter.position.finish_sequence(fields, 0)?;
            let bytes: [u8; 10] = img
                .content(&[], 0x2fe2)
                .ok_or(Error::Encoding)?
                .try_into()
                .map_err(|_| Error::Encoding)?;
            img.iccid = swap_iccid_nibbles(bytes);
            if img
                .iccid
                .iter()
                .enumerate()
                .any(|(i, b)| b >> 4 > 9 || b & 15 > 9 && !(i == 9 && b & 15 == 15))
            {
                return Err(Error::Encoding);
            }
            if img.applets.iter().any(|a| {
                img.has_aid(a.aid()) || (img.ara_element.is_some() && a.aid() == ARA_M_AID)
            }) {
                return Err(Error::Conflict);
            }
            // SGP.22 §2.4.5 specifies one MNO-SD per consumer Profile.
            // Vesta also accepts legacy packages that omit it.
            let mut domain_states = alloc::collections::BTreeMap::new();
            let mut mno = None;
            for record in img.provisioning.iter().filter(|record| record.tag == 0xa6) {
                interpreter.identification = Some(record.identification);
                interpreter.position.offset = record.fields_offset;
                let sd = security_domain::SecurityDomain::parse(&record.encoded_fields)?;
                // TCA §8.6.2 and §8.7.3 allow a self-extradited SSD. Some
                // profiles also name the MNO-SD itself as its own parent.
                // Only subsequent domains default to the MNO-SD.
                if let Some(parent) = sd.parent.or(mno) {
                    let state = if parent == sd.aid {
                        sd.life_cycle
                    } else {
                        *domain_states.get(parent).ok_or(Error::Conflict)?
                    };
                    if state != 15 {
                        return Err(Error::DomainNotPersonalized);
                    }
                }
                mno.get_or_insert(sd.aid);
                if domain_states.insert(sd.aid, sd.life_cycle).is_some()
                    || img.has_aid(sd.aid)
                    || sd.aid == ARA_M_AID
                    || img.applets.iter().any(|app| app.aid() == sd.aid)
                {
                    return Err(Error::Conflict);
                }
            }
            for record in &img.provisioning {
                let Some(rfm) = record.rfm_instance() else {
                    continue;
                };
                if img.has_aid(rfm.aid)
                    || domain_states.contains_key(rfm.aid)
                    || rfm.aid == ARA_M_AID
                    || img.applets.iter().any(|a| a.aid() == rfm.aid)
                {
                    interpreter.identification = Some(record.identification);
                    interpreter.position.offset = record.fields_offset;
                    return Err(Error::DuplicateApplication);
                }
            }
            interpreter.identification = Some(identification);
            interpreter.position.offset = 0;
            // A later PE may have personalized EF.SUME after the menu owners.
            let title = MenuTitle::read(img.content(&[0x7f, 0x10], 0x6f54).unwrap_or_default());
            if !img.menu_fits_title(&title) {
                return Err(Error::Limit);
            }
            if let InstallMode::AdmitProfile(Some(pool)) = installation.mode {
                pool.checked_sub(img.profile_memory_charge())?.checked_sub(
                    security_domain::LoadMemory {
                        nonvolatile: package_size as u32 + img.file_tree().file_growth(),
                        volatile: 0,
                    },
                )?;
            }
            // Relink the committed UPP without requiring external credentials.
            // The live backend still checks those on every AUTHENTICATE.
            if let Some(offset) = required_eap {
                let relink = matches!(installation.mode, InstallMode::RelinkProfile);
                if !img.supports_eap(&|client| relink || interpreter.eap.is_some_and(|f| f(client)))
                {
                    interpreter.identification = None;
                    interpreter.position.offset = offset;
                    return Err(Error::RequiredService);
                }
            }
            if version == PackageVersion::V2 {
                normalize_copied_pin_lists(&mut img, &pe_types);
            }
            // Release spare installation capacity before the directory keeps
            // these tables resident for the lifetime of the Profile.
            img.files.shrink_to_fit();
            img.directories.shrink_to_fit();
            img.provisioning.shrink_to_fit();
            img.packages = packages;
            Applet::finish_registry(&mut img.applets);
            log::debug!(
                "SAIP complete ICCID={:02X?} files={} packages={} applets={}",
                img.iccid,
                img.files.len(),
                img.packages.len(),
                img.applets.len()
            );
            return Ok(img);
        }
        let previous_directories = img.directories.len();
        let mut assigned_ssd_privileges = None;
        let encoded_fields = fields;
        let fields_offset = interpreter.position.offset;
        let mut file_policy = tree::FilePolicy::new(identification, version);
        if let Some(expected) = template(pe, version) {
            if matches!(pe, 0xbf20 | 0xbf21)
                && (iot.is_none() || img.provisioning.iter().any(|r| r.tag == pe))
            {
                return Err(Error::Conflict);
            }
            // §§8.3.4.2–3 permit one CD and one TELECOM PE, even with custom FIDs.
            if matches!(pe, 0xb1 | 0xb2) && img.provisioning.iter().any(|record| record.tag == pe) {
                return Err(Error::Conflict);
            }
            let oid = required(&mut fields, 0x81)?;
            // TCA §8.11 marks MF, DF.CD, DF.TELECOM and the base IoT template
            // "A" even without mandated.
            let required = mandated || (matches!(pe, 0xb0..=0xb2 | 0xbf20));
            let revision = match template_oid(oid, version) {
                Ok((actual, _)) if actual != expected => return Err(Error::Conflict),
                Ok((_, revision)) => revision,
                Err(Error::RequiredTemplate) if !required => {
                    interpreter.report_status(&Error::RequiredTemplate, None);
                    continue;
                }
                Err(error) => return Err(error),
            };
            // TCA §§8.3.4.4–6 allow one optional file template per matching NAA.
            // Reopening an existing UPP must reproduce the file tree it originally created.
            if matches!(pe, 0xb4 | 0xb6 | 0xba) {
                let adf = img
                    .directory(&app)
                    .filter(|d| d.is_application())
                    .ok_or(Error::Conflict)?;
                let matches_naa = match (pe_types.get(&adf.element), pe) {
                    (Some(0xb3 | 0xbf20), 0xb4) | (Some(0xb5), 0xb6) | (Some(0xb9), 0xba) => true,
                    (Some(0xa1), 0xb4) => is_usim_aid(&adf.application),
                    (Some(0xa1), 0xb6) => adf.application.starts_with(ISIM_PREFIX),
                    (Some(0xa1), 0xba) => adf.application.starts_with(CSIM_PREFIX),
                    _ => false,
                };
                if !matches_naa || !optional_naa_templates.insert(app.clone()) {
                    return Err(Error::Conflict);
                }
            }
            let file_template = templates::FileTemplate { pe, revision };
            if file_template.is_usim_df() {
                let adf = img
                    .directory(&app)
                    .filter(|d| d.is_application())
                    .ok_or(Error::Conflict)?;
                // PE-USIM can create an ADF with an application-specific AID.
                let usim = match pe_types.get(&adf.element) {
                    Some(0xb3 | 0xbf20) => true,
                    Some(0xa1) => is_usim_aid(&adf.application),
                    _ => false,
                };
                if !usim {
                    return Err(Error::Conflict);
                }
                if img
                    .provisioning
                    .iter()
                    .any(|r| r.tag == pe && r.scope.starts_with(&app))
                {
                    return Err(Error::Conflict);
                }
            }
            if matches!(pe, 0xbf20 | 0xbf21) {
                tree::iot_files(
                    &mut img,
                    iot.as_ref().ok_or(Error::Conflict)?,
                    pe == 0xbf21,
                    fields,
                    (&mut app, &mut scope),
                    &mut file_policy,
                    &mut budget,
                )?;
            } else {
                tree::template_files(
                    &mut img,
                    file_template,
                    fields,
                    &mut app,
                    &mut scope,
                    &mut file_policy,
                    &mut budget,
                )?;
            }
        } else if pe == 0xa1 {
            tree::generic_files(
                &mut img,
                fields,
                (&mut app, &mut scope),
                &mut file_policy,
                &mut budget,
                &mut interpreter.position,
            )?;
        } else if pe == 0xa8 {
            // TCA Profile Package §8.6.2 requires the MNO-SD to precede applications,
            // including those that omit their associated domain AID.
            if img.security_domains().next().is_none() {
                return Err(Error::Encoding);
            }
            application::validate_profile_instances(fields, &mut interpreter.position, version)?;
            // Admission starts at the load block, not the last preflighted instance.
            interpreter.position.offset = fields_offset;
            // Earlier PEs and file growth are already charged when the next
            // load file asks for a minimum. Its own code has yet to be loaded.
            let mut installation = installation;
            if let InstallMode::AdmitProfile(Some(memory)) = &mut installation.mode {
                *memory = memory.checked_sub(img.profile_memory_charge())?;
                memory.nonvolatile = memory
                    .nonvolatile
                    .checked_sub(previous_pe_bytes as u32)
                    .and_then(|n| n.checked_sub(img.file_tree().file_growth()))
                    .ok_or(Error::InsufficientMemory)?;
            }
            // The VM subtracts other Java heaps from its pool. Native allocations
            // and unused domain grants are outside that heap inventory.
            let admission_pool = installation.session.instance_memory;
            installation.session.instance_memory = admission_pool
                .map(|pool| {
                    pool.checked_sub(img.ara_master_charge())?
                        .checked_sub(img.domain_memory_reservation())
                })
                .transpose()?;
            installation.grants = Some(&img.domain_memory);
            let first_applet = img.applets.len();
            let storage = AppletFiles::new(
                &mut img.files,
                &mut img.directories,
                &img.provisioning,
                img.iccid,
            );
            match storage.installing(&mut img.applets, |files, peers| {
                application::install(
                    fields,
                    mandated,
                    installation.with_files(files),
                    security_domain::registry(&img.provisioning, &img.registry_states),
                    &mut packages,
                    peers,
                    Some(&mut img.implicit_apps),
                )
            }) {
                Ok(Some(policy)) => {
                    img.ara_domain = policy.domain;
                    img.ara_provider = policy.provider;
                    img.replace_ara_memory(ara::MasterMemory::new(
                        policy.quota,
                        policy.rules.master().len(),
                    )?)?;
                    if let Some(pool) = admission_pool.filter(|_| img.has_ara_master_quota()) {
                        pool.checked_sub(img.profile_memory_charge())?.checked_sub(
                            security_domain::LoadMemory {
                                nonvolatile: img.file_tree().file_growth(),
                                volatile: 0,
                            },
                        )?;
                    }
                    img.ara_element = Some(element);
                    if img.ara.replace(policy.rules).is_some() {
                        return Err(Error::Conflict);
                    }
                }
                Ok(None) => (),
                // Linking precedes publication of both the load file and its instances.
                Err(e @ (Error::RequiredLibrary | Error::RequiredRuntime)) if !mandated => {
                    interpreter.report_status(&e, None);
                }
                Err(e) => return Err(e),
            }
            for tar in img.applets[first_applet..]
                .iter()
                .flat_map(Applet::toolkit_addresses)
            {
                if !ota_targets.insert(*tar) {
                    return Err(Error::Conflict);
                }
            }
            // A PE-Application constructor may have resized files that precede it.
            budget = PROFILE_FILE_BUDGET
                .checked_sub(img.file_tree().allocated_file_bytes())
                .ok_or(Error::InsufficientMemory)?;
            continue;
        } else if matches!(pe, 0xa2..=0xa4) {
            // TCA §§8.4–8.5. Check the PE envelope here so diagnostics identify
            // the extension even though PIN and AKA values are provisioned later.
            let mut tail = fields;
            required(&mut tail, 0xa1)?;
            if pe == 0xa4 {
                for tag in [0x82, 0x83, 0x84, 0xa5] {
                    if tail.first() == Some(&tag) {
                        take(&mut tail)?;
                    }
                }
                interpreter.position.finish_sequence(tail, 5)?;
            } else {
                interpreter.position.finish_sequence(tail, 1)?;
            }
        } else if pe == 0xa5 {
            CdmaParameters::parse_profile(fields, &mut interpreter.position)?;
            let directory = img.directory(&app).ok_or(Error::Conflict)?;
            let aid = &directory.application;
            let from_csim_template = img
                .provisioning
                .iter()
                .any(|record| record.tag == 0xb9 && record.element == directory.element);
            if !(from_csim_template || aid.starts_with(CSIM_PREFIX))
                || img
                    .provisioning
                    .iter()
                    .any(|record| record.tag == 0xa5 && &record.scope == aid)
            {
                return Err(Error::Conflict);
            }
        } else if pe == 0xa6 {
            let domain =
                security_domain::SecurityDomain::parse_profile(fields, &mut interpreter.position)?;
            if packages.iter().any(|package| package.aid == domain.aid) {
                return Err(Error::DuplicateApplication);
            }
            if version == PackageVersion::V2 && domain.provider.is_some() {
                return Err(Error::Unsupported);
            }
            interpreter.position.offset = fields_offset;
            domain.personalized_by_first_scp03_set()?;
            domain.validate_keys(&mut interpreter.position)?;
            // SGP.22 Annex A adopts SGP.02 Annex C: Card Lock, Card Terminate
            // and Final Application cannot be assigned to a Profile component.
            if domain.conflicting_management_privileges()
                || domain.privileges[0] & 0x18 != 0
                || (domain.has_card_reset_privilege()
                    && img
                        .security_domains()
                        .any(|sd| sd.has_card_reset_privilege()))
                || domain
                    .privileges
                    .get(1)
                    .is_some_and(|byte| byte & 0x02 != 0)
            {
                interpreter.position.mark(domain.privileges);
                return Err(Error::Conflict);
            }
            if domain
                .ram_parameters()?
                .1
                .iter()
                .any(|tar| !ota_targets.insert(*tar))
            {
                return Err(Error::Conflict);
            }
            {
                if let Some(parameter) = domain.implicit_parameter()? {
                    let issuer = security_domain::registry(&img.provisioning, &img.registry_states)
                        .next()
                        .map(|sd| sd.aid);
                    img.implicit_apps.record_profile_parameter(
                        domain.aid,
                        security_domain::contact_implicit_channel(parameter)?,
                        issuer,
                    )?;
                }
            }
            {
                let available = match installation.mode {
                    InstallMode::AdmitProfile(Some(pool)) => Some(
                        pool.checked_sub(security_domain::LoadMemory {
                            nonvolatile: package_size as u32 + img.file_tree().file_growth(),
                            volatile: 0,
                        })?
                        .checked_sub(img.instance_memory_charge())?,
                    ),
                    _ => None,
                };
                img.record_domain_grant(
                    &domain,
                    fields.len(),
                    domain_memory::DomainParameterMode::Profile,
                    available,
                )?;
            }
            let mno = img.security_domains().next().is_none();
            if !mno {
                assigned_ssd_privileges =
                    security_domain::default_ssd_privileges(domain.privileges);
            }
            {
                if let Some(objects) = domain.profile_process_data(mno)? {
                    img.domain_process_data.insert(domain.aid.into(), objects);
                }
            }
            if mno {
                domain.parameter_dap_key()?;
            } else if domain.open_restrictions.is_some() {
                return Err(Error::Conflict);
            }
            if domain.cat_tp_parameters.is_some() && !mno {
                return Err(Error::Conflict);
            }
        } else if pe == 0xa7 {
            let instance = rfm::RfmInstance::parse_profile(fields, &mut interpreter.position)?;
            if packages.iter().any(|package| package.aid == instance.aid) {
                return Err(Error::DuplicateApplication);
            }
            for tar in instance.target_addresses() {
                if !ota_targets.insert(tar.try_into().map_err(|_| Error::Encoding)?) {
                    return Err(Error::Conflict);
                }
            }
            if !img
                .security_domains()
                .any(|sd| instance.security_domain.is_none_or(|aid| aid == sd.aid))
                || instance.adf.is_some_and(|adf| !img.has_aid(adf.aid))
                || !rfm_aids.insert(instance.aid.to_vec())
            {
                return Err(Error::Conflict);
            }
            if img.domain_memory.has_grants() {
                let owner = instance
                    .security_domain
                    .or_else(|| img.security_domains().next().map(|sd| sd.aid))
                    .ok_or(Error::Conflict)?
                    .to_vec();
                img.charge_domain_nvm(&owner, 0, fields.len() as u32)?;
            }
        } else {
            if mandated {
                interpreter.position.offset = 0; // The unsupported tag identifies the whole PE.
                return Err(Error::UnsupportedElement);
            }
            validate_fields(fields, 0)?;
            // TCA test cases 8.2.9.1 and 8.2.9.3 distinguish the v2 and v3
            // responses to an optional NonStandard PE with an unknown issuer.
            if pe != 0xa9 || version != PackageVersion::V2 {
                interpreter.report_status(&Error::UnsupportedElement, None);
            }
            continue;
        }
        for dir in &mut img.directories[previous_directories..] {
            dir.element = element;
            dir.fields_offset = fields_offset;
            if version == PackageVersion::V2 {
                dir.decode_v2_pin_status()?;
            }
            if dir.is_application() && packages.iter().any(|p| p.aid == dir.application) {
                return Err(Error::DuplicateApplication);
            }
        }
        if pe != 0xb0 && !matches!(pe, 0xb3..=0xb6) {
            validate_fields(fields, 0)?;
            // A template ID alone is valid when every File is optional (e.g.
            // PE-OPT-CSIM, §8.3.4.6.2). The template parser checks required Files.
            if encoded_fields.is_empty() {
                return Err(Error::Encoding);
            }
            img.provisioning.push(ProvisioningRecord {
                scope: if matches!(pe, 0xa4 | 0xa5) {
                    img.directory(&app)
                        .filter(|d| !d.application.is_empty())
                        .ok_or(Error::Conflict)?
                        .application
                        .clone()
                } else {
                    scope.clone()
                },
                tag: pe,
                identification,
                element,
                mandated,
                assigned_ssd_privileges,
                assigned_sd_provider: None,
                encoded_fields: encoded_fields.into(),
                fields_offset,
            });
        }
    }
}
