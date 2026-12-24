//! SAIP file personalization for the TS.48 profile family.
#![no_std]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;
// The host may move immutable CAP code between reader threads. A single-threaded
// card uses non-atomic reference counts, including on targets without CAS.
#[cfg(not(feature = "std"))]
use alloc::rc::{Rc as Shared, Weak};
#[cfg(feature = "std")]
use alloc::sync::{Arc as Shared, Weak};
pub mod access;
pub mod apdu;
mod application;
pub mod ara;
pub mod ber_file;
mod cap;
pub mod domain_memory;
mod eap;
pub use eap::{split_eap_type, EapClient};
pub mod geolocation;
pub mod gsm_files;
mod jcvm;
mod parameter_dap;
pub mod record_search;
mod recovery;
pub mod rfm;
pub mod security_domain;
mod templates;
mod toolkit_bip;
mod toolkit_files;
mod toolkit_identifiers;
mod toolkit_menu;
mod tree;

/// Data operation requested through the GlobalPlatform SecureChannel interface.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GpChannelOperation {
    Process {
        header: [u8; 4],
        le: Option<usize>,
        extended: bool,
        transport: ApduTransport,
    },
    Wrap,
    Unwrap,
    Encrypt,
    Decrypt,
    Reset,
    Level,
}

/// Channel-specific adapter for an installed applet's associated Security Domain.
pub trait GpChannelService {
    /// Number of GET DATA response bytes available through further GET RESPONSE calls.
    fn remaining_response(&self, applet: &[u8]) -> usize;

    fn exchange(
        &self,
        domain: Option<&[u8]>,
        applet: &[u8],
        operation: GpChannelOperation,
        input: &[u8],
    ) -> core::result::Result<Vec<u8>, u16>;
}
pub use application::ARA_M_AID;
pub use application::{
    ApduTransport, Applet, AppletResponse, AppletSession, CardClock, FileControl,
    GeographicalLocationListener, PersonalizationTarget, PostedEnvelope, T0ContinuationEvent,
};
pub use cap::{check_import_access, load_file_module_aids};
pub use jcvm::registry::ToolkitEvent;
pub use jcvm::signature::retail_mac_method_1;
pub use jcvm::string::gsm_septets;
pub use recovery::{relink_profile, restore_with_entropy, restore_with_gp_records};
pub use toolkit_bip::{BipChannels, BipMode};
pub use toolkit_menu::{MenuEntry, MenuTitle, DEFAULT_MENU_TEXT_ATTRIBUTE};
pub use tree::{AppletFiles, CreatedFile, Directory, ProfileFiles, WritableFiles};

/// Largest SMS TLV list that leaves room for a BER header in a Java Card short.
pub const MAX_TOOLKIT_SMS_LIST: usize = 32760;

/// A formatted USSD envelope and its four-byte outer BER header fit in a Java Card short.
pub const MAX_TOOLKIT_USSD_LIST: usize = i16::MAX as usize - 4;

/// TS 102 223 §6.5.1 assigns proactive command numbers in the range 01 to FE.
pub fn next_proactive_command_number(previous: u8) -> u8 {
    if previous >= 0xfe {
        1
    } else {
        previous + 1
    }
}

/// TS 23.038 §4: width of one encoded character, or one octet of compressed data.
pub fn sms_coding_unit_bits(dcs: u8) -> usize {
    match dcs >> 4 {
        0..=7 => match (dcs & 0x20, dcs & 0x0c) {
            (_, 0x0c) | (0, 0x00) => 7, // Reserved alphabet uses the default coding.
            (0, 0x08) => 16,
            _ => 8,
        },
        0xe if dcs & 4 == 0 => 16,
        0xf if dcs & 0x0c == 4 => 8,
        _ => 7, // Includes message waiting with default alphabet and reserved codings.
    }
}

/// TS 23.040 §9.2.3.16: TP-UDL counts septets only for uncompressed GSM 7-bit data.
pub fn sms_uses_septets(dcs: u8) -> bool {
    sms_coding_unit_bits(dcs) == 7
}

/// ETSI TS 101 220 application codes for USIMs with IMSI and non-IMSI SUPIs.
pub const IMSI_USIM_PREFIX: &[u8] = &[0xa0, 0, 0, 0, 0x87, 0x10, 0x02];
pub const NON_IMSI_USIM_PREFIX: &[u8] = &[0xa0, 0, 0, 0, 0x87, 0x10, 0x0b];
/// ETSI TS 101 220 application code for ISIM.
pub const ISIM_PREFIX: &[u8] = &[0xa0, 0, 0, 0, 0x87, 0x10, 0x04];
const CSIM_PREFIX: &[u8] = &[0xa0, 0, 0, 3, 0x43, 0x10, 2];

/// TS 31.102 Annex N assigns both AID ranges to USIM applications.
pub fn is_usim_aid(aid: &[u8]) -> bool {
    aid.starts_with(IMSI_USIM_PREFIX) || aid.starts_with(NON_IMSI_USIM_PREFIX)
}

/// ETSI TS 101 220 Annex B gives GSM a seven-byte RID/application code
/// followed by a two-byte country code and a three-byte provider code.
pub fn is_gsm_application(aid: &[u8]) -> bool {
    aid.len() == 12 && aid.starts_with(&[0xa0, 0, 0, 0, 9, 0, 1])
}

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Unsupported,
    Conflict,
    DuplicateApplication,
    Limit,
    ProfileVersion,
    UnsupportedElement,
    InsufficientMemory,
    RequiredRuntime,
    RequiredLibrary,
    RequiredTemplate,
    RequiredService,
    UnsupportedMbms,
    UnsupportedKey,
    DomainNotPersonalized,
}
type Result<T> = core::result::Result<T, Error>;

const PROFILE_FILE_BUDGET: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct InstalledFile {
    entry_state: tree::EntryState,
    pub fid: u16,
    pub descriptor: Vec<u8>,
    pub data: Vec<u8>,
    provisioned_size: usize,
    pub arr: Vec<u8>,
    pub life_cycle: u8,
    /// Update activity from the template or the explicit ETSI TS 102 222 C0 byte.
    pub high_update_activity: bool,
    pub accessible_when_deactivated: bool,
    aid: Vec<u8>,
    content_index: usize,
    pub sfi: Option<u8>,
    modified: bool,
    modified_status: bool,
    resized: bool,
    record_limit: Option<u8>,
    ber: Option<ber_file::BerFile>,
    ber_pending: usize,
}
impl InstalledFile {
    /// Security attribute tag and value as returned by SELECT.
    pub fn security_attributes(&self) -> Option<(u16, &[u8])> {
        if self.arr.is_empty() {
            self.entry_state.inline_attributes()
        } else {
            Some((0x8b, &self.arr))
        }
    }
}
impl Drop for InstalledFile {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.data);
    }
}
/// Add a big-endian unsigned increment to a fixed-width cyclic EF record.
pub fn increased_record(latest: &[u8], increment: &[u8]) -> Option<Vec<u8>> {
    let mut sum = latest.to_vec();
    let mut add = increment.iter().rev();
    let mut carry = 0u16;
    for byte in sum.iter_mut().rev() {
        let n = u16::from(*byte) + u16::from(add.next().copied().unwrap_or(0)) + carry;
        *byte = n as u8;
        carry = n >> 8;
    }
    (carry == 0 && add.all(|b| *b == 0)).then_some(sum)
}

/// Framed personalization retained for services outside the current APDU runtime.
pub struct ProvisioningRecord {
    pub scope: Vec<u8>,
    pub tag: u16,
    pub identification: u16,
    pub mandated: bool,
    pub encoded_fields: Vec<u8>,
    fields_offset: u32,
    assigned_ssd_privileges: Option<[u8; 3]>,
    assigned_sd_provider: Option<Vec<u8>>,
}

impl Drop for ProvisioningRecord {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.encoded_fields);
    }
}

/// Registry metadata for a linked Java Card load file. Version is major, minor.
pub struct LoadFile<'a> {
    /// Application Provider identifier supplied in GP INSTALL [for load].
    pub provider: Option<&'a [u8]>,
    pub security_domain: Option<&'a [u8]>,
    pub aid: &'a [u8],
    /// First executable module AID, empty for a library.
    pub module: &'a [u8],
    /// Executable module AIDs in CAP Applet component order.
    pub modules: &'a [Vec<u8>],
    pub version: &'a [u8; 2],
}

struct DynamicLoad {
    provider: Option<Vec<u8>>,
    size: u32,
    // Outer ASN.1 header and complete 4F AID identify exactly one GP record.
    prefix: Vec<u8>,
}

/// Convert between the Profile Header ICCID and EF.ICCID digit order.
/// Swapping each octet also moves the filler nibble of a 19-digit ICCID.
pub fn swap_iccid_nibbles(iccid: [u8; 10]) -> [u8; 10] {
    iccid.map(|byte| byte.rotate_left(4))
}

pub struct InstalledProfile {
    rfm_changes: alloc::collections::BTreeMap<Vec<u8>, rfm::RegistryChanges>,
    registry_states: alloc::collections::BTreeMap<u16, u8>,
    domain_memory: domain_memory::DomainMemory,
    domain_process_data: alloc::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    domain_objects: alloc::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    additional_open_restrictions: u8,
    domain_restrictions: alloc::collections::BTreeMap<Vec<u8>, u8>,
    implicit_apps: security_domain::ImplicitApplications,
    // Native GP-installed SSDs keyed by PE identifier. The value records SCP11c creation.
    dynamic_domains: alloc::collections::BTreeMap<u16, bool>,
    dynamic_loads: alloc::collections::BTreeMap<Vec<u8>, DynamicLoad>,
    removed_applet_fields: Vec<Vec<u8>>,
    removed_package_fields: Vec<Vec<u8>>,
    removed_gp: Vec<Vec<u8>>,
    reclaimed_load_bytes: u32,
    pending_gp: Vec<Vec<u8>>,
    entropy: Option<EntropySource>,
    packages: Vec<application::LoadPackage>,
    pub applets: Vec<Applet>,
    pub ara: Option<ara::RuleSet>,
    ara_domain: Option<Vec<u8>>,
    ara_provider: Option<Vec<u8>>,
    ara_element: Option<u16>,
    ara_memory: ara::MasterMemory,
    pub provisioning: Vec<ProvisioningRecord>,
    pub iccid: [u8; 10],
    pub files: Vec<InstalledFile>,
    directories: Vec<Directory>,
}
impl InstalledProfile {
    /// Unique PE-CDMAParameter in the selected CSIM's installation scope.
    pub fn cdma_parameter_record(&self, aid: &[u8]) -> Option<&ProvisioningRecord> {
        let mut records = self
            .provisioning
            .iter()
            .filter(|p| p.tag == 0xa5 && p.scope == aid);
        let first = records.next()?;
        records.next().is_none().then_some(first)
    }

    /// Platform randomness for card-level PIN personalization.
    pub fn personalization_entropy(&self) -> Option<EntropySource> {
        self.entropy
    }

    fn applet_memory_charge(&self) -> security_domain::LoadMemory {
        self.applets
            .iter()
            .fold(security_domain::LoadMemory::ZERO, |n, app| {
                n.saturating_add(app.memory_charge())
            })
    }

    /// Instance allocations or unconsumed reservations for enabled memory management.
    pub fn instance_memory_charge(&self) -> security_domain::LoadMemory {
        self.applet_memory_charge()
            .saturating_add(self.ara_master_charge())
    }

    /// Allocated instance memory plus unconsumed domain reservations.
    pub fn profile_memory_charge(&self) -> security_domain::LoadMemory {
        self.instance_memory_charge()
            .saturating_add(self.domain_memory_reservation())
    }

    pub fn pin_scope_for_path(&self, path: &[u8]) -> Option<&[u8]> {
        self.file_tree().pin_scope_for_path(path)
    }
    pub fn directories(&self) -> impl Iterator<Item = &Directory> {
        self.directories.iter().filter(|d| d.is_present())
    }
    pub fn pin_directories(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.directories()
            .filter_map(move |d| Some((self.pin_scope_for_path(&d.path)?, d.references.as_slice())))
    }
    pub fn pin_references(&self, scope: &[u8]) -> &[u8] {
        self.adf(scope)
            .or_else(|| self.directory(scope))
            .map_or(&[], |d| d.references.as_slice())
    }
    pub fn lookup(&self, aid: &[u8], fid: u16) -> Option<&InstalledFile> {
        self.entry(self.adf(aid).map_or(aid, |d| &d.path), fid)
    }
    /// Application Provider identifier of the installed ARA-M.
    pub fn ara_provider(&self) -> Option<&[u8]> {
        self.ara_provider.as_deref()
    }

    pub fn ara_security_domain(&self) -> Option<&[u8]> {
        self.ara_domain.as_deref()
    }

    pub fn load_files(&self) -> impl Iterator<Item = LoadFile<'_>> {
        self.registry_load_files(false)
    }

    /// Executable Load Files retained until their last static reference is removed.
    pub fn logically_deleted_load_files(&self) -> impl Iterator<Item = LoadFile<'_>> {
        self.registry_load_files(true)
    }

    fn registry_load_files(&self, deleted: bool) -> impl Iterator<Item = LoadFile<'_>> {
        self.packages
            .iter()
            .filter(move |p| p.logically_deleted == deleted)
            .map(|package| LoadFile {
                provider: self
                    .dynamic_loads
                    .get(&package.aid)
                    .and_then(|load| load.provider.as_deref()),
                aid: &package.aid,
                module: package.module_aids.first().map_or(&[], Vec::as_slice),
                modules: &package.module_aids,
                version: &package.version,
                security_domain: package.security_domain.as_deref(),
            })
    }
    pub fn application_aids(&self) -> impl Iterator<Item = &[u8]> {
        self.directories()
            .filter(|d| d.is_application())
            .map(|d| d.application.as_slice())
    }
    pub fn has_aid(&self, aid: &[u8]) -> bool {
        self.adf(aid).is_some()
    }

    /// Resolve a network personalization record against the original directory.
    pub fn provisioned_directory(&self, scope: &[u8]) -> Option<&Directory> {
        self.directories
            .iter()
            .find(|d| d.is_provisioned() && d.is_application() && d.application == scope)
            .or_else(|| self.file_tree().provisioned_directory(scope))
    }
}
fn take<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    let mut rest = *input;
    let tag = take_tag(&mut rest)?;
    let value = take_value(&mut rest)?;
    *input = rest;
    Ok((tag, value))
}

fn take_tag(input: &mut &[u8]) -> Result<u16> {
    let (&first, rest) = input.split_first().ok_or(Error::Encoding)?;
    let (tag, rest) = if first & 31 == 31 {
        let (&n, r) = rest.split_first().ok_or(Error::Encoding)?;
        if !(31..128).contains(&n) {
            return Err(Error::Encoding);
        }
        (u16::from_be_bytes([first, n]), r)
    } else {
        (u16::from(first), rest)
    };
    *input = rest;
    Ok(tag)
}

// A future PE or a field whose contents are skipped can use a longer DER
// identifier than any defined PE. Its first octet alone cannot name a known
// PE because its low five bits are the high-tag-number marker.
fn take_extensible<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    if matches!(*input, [first, 0x80..=0xff, ..] if first & 31 == 31) {
        take_unmapped_tag(input)
    } else {
        take(input)
    }
}

// Application-dependent templates allow additional private objects. Only their
// framing matters, so even a private tag wider than u16 needs no allocation.
fn take_file_property<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    if !matches!(input.first(), Some(0xdf | 0xff)) {
        return take(input);
    }
    take_unmapped_tag(input)
}

// The caller dispatches only on single-octet identifiers. Validate a high-tag
// number and its value, returning its first octet even if it exceeds two bytes.
fn take_unmapped_tag<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    let (&first, number) = input.split_first().ok_or(Error::Encoding)?;
    if !matches!(number.first(), Some(0x1f..=0x7f | 0x81..=0xff)) {
        return Err(Error::Encoding);
    }
    let end = number
        .iter()
        .position(|n| n & 0x80 == 0)
        .ok_or(Error::Encoding)?;
    let mut rest = &number[end + 1..];
    let value = take_value(&mut rest)?;
    *input = rest;
    Ok((u16::from(first), value))
}

// Recognize a future automatically tagged component after the ASN.1 fields
// known to this implementation. Invalid identifier or length encodings must
// retain the invalid-request-format status.
fn has_trailing_extension(mut fields: &[u8], last_component: u8) -> Result<bool> {
    let Some(&first) = fields.first() else {
        return Ok(false);
    };
    if first & 0xc0 != 0x80 {
        return Ok(false);
    }
    let short_number = first & 31;
    if short_number == 31 {
        // Known fields have numbers below 128. A multi-octet tag number
        // therefore exceeds every supported schema once its DER is validated.
        let number = *fields.get(1).ok_or(Error::Encoding)?;
        if number < 128 && number <= last_component {
            return Ok(false);
        }
        take_unmapped_tag(&mut fields)?;
    } else {
        if short_number <= last_component {
            return Ok(false);
        }
        take(&mut fields)?;
    }
    Ok(true)
}

fn take_value<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let mut rest = *input;
    let n = take_length(&mut rest)?;
    let (value, tail) = rest.split_at_checked(n).ok_or(Error::Encoding)?;
    *input = tail;
    Ok(value)
}

fn take_length(input: &mut &[u8]) -> Result<usize> {
    let (&l, rest) = input.split_first().ok_or(Error::Encoding)?;
    let (n, r) = if l < 128 {
        (usize::from(l), rest)
    } else {
        let k = usize::from(l & 127);
        if !(1..=3).contains(&k) || rest.len() < k || rest[0] == 0 {
            return Err(Error::Encoding);
        }
        let n = rest[..k]
            .iter()
            .fold(0usize, |v, b| (v << 8) + usize::from(*b));
        if n < 128 {
            return Err(Error::Encoding);
        }
        (n, &rest[k..])
    };
    *input = r;
    Ok(n)
}
struct FileLink<'a> {
    path: &'a [u8],
    inherit_life_cycle: bool,
}

enum FileDefinition<'a> {
    DoNotCreate,
    Skipped(u16),
    Create(InstalledFile, Option<FileLink<'a>>),
}

const EF_ENV_CLASSES: u16 = 0x2f07;

/// SGP.22 §3.4.3 reserves MF/EF.ENV-CLASSES for the eUICC's default file system.
pub fn is_environment_classes(parent: &[u8], fid: u16) -> bool {
    parent.is_empty() && fid == EF_ENV_CLASSES
}

#[cfg(test)]
fn read_file<'a>(
    object: &'a [u8],
    aid: &[u8],
    budget: &mut usize,
    default: Option<&templates::Ef>,
    next_fid: Option<u16>,
) -> Result<FileDefinition<'a>> {
    parse_file_definition(object, aid, budget, (default, next_fid), PackageVersion::V2)
}

fn parse_file_definition<'a>(
    mut object: &'a [u8],
    aid: &[u8],
    budget: &mut usize,
    (default, next_fid): (Option<&templates::Ef>, Option<u16>),
    version: PackageVersion,
) -> Result<FileDefinition<'a>> {
    if object == [0x80, 0] {
        return Ok(FileDefinition::DoNotCreate);
    }
    let (tag, fcp) = if matches!(object.first(), Some(0xa1 | 0x62)) {
        take(&mut object)?
    } else if default.is_some() {
        (0xa1, &[][..])
    } else {
        return Err(Error::Unsupported);
    };
    let source = if tag == 0x62 {
        FileSource::Generic(version)
    } else {
        FileSource::Template(version)
    };
    initialize_file(source, fcp, object, aid, budget, (default, next_fid))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PackageVersion {
    V2,
    V3,
}

impl PackageVersion {
    fn check_link(self, path: &[u8]) -> Result<()> {
        if self == Self::V3 && (!(2..=8).contains(&path.len()) || !path.len().is_multiple_of(2)) {
            return Err(Error::Encoding);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileSource<'a> {
    Iot(&'a [&'a [u8]]),
    Template(PackageVersion),
    Generic(PackageVersion),
    Administrative,
}

fn initialize_file<'a>(
    source: FileSource<'_>,
    mut fcp: &'a [u8],
    mut object: &'a [u8],
    aid: &[u8],
    budget: &mut usize,
    (default, next_fid): (Option<&templates::Ef>, Option<u16>),
) -> Result<FileDefinition<'a>> {
    let version3 = matches!(
        source,
        FileSource::Iot(_)
            | FileSource::Template(PackageVersion::V3)
            | FileSource::Generic(PackageVersion::V3)
    );
    let mut maximum = None;
    let mut der_details = false;
    // An empty linkPath changes this default link into an independent EF.
    let default_arr_link =
        matches!(source, FileSource::Iot(_)) && default.is_some_and(|ef| ef.fid == 0x6f06);
    let mut link = default_arr_link.then_some(&[0x2f, 6][..]);
    let mut fid = None;
    let mut descriptor = &[][..];
    let mut arr = &[][..];

    let mut short_id = None;
    let mut life_cycle = 5;
    let mut high_update_activity = default.is_some_and(|ef| ef.high_update_activity);
    let mut accessible_when_deactivated = false;
    let mut size = None;
    let mut pattern = &[][..];
    let mut repeat = false;
    let mut seen = BTreeSet::new();
    while !fcp.is_empty() {
        let (t, b) = take(&mut fcp)?;
        if !seen.insert(t) {
            return Err(Error::Encoding);
        }
        match t {
            0x82 if (2..=4).contains(&b.len()) => descriptor = b,
            0x82 => return Err(Error::Encoding),
            0x83 => {
                fid = Some(u16::from_be_bytes(
                    b.try_into().map_err(|_| Error::Encoding)?,
                ))
            }
            0xc7 => {
                if version3 && !(default_arr_link && b.is_empty()) {
                    PackageVersion::V3.check_link(b)?;
                }
                link = (!b.is_empty()).then_some(b);
            }
            0x88 => {
                short_id = Some(match b {
                    [] => None,
                    [n] if n & 7 == 0 && (1..=30).contains(&(n >> 3)) => Some(n >> 3),
                    _ => return Err(Error::Encoding),
                })
            }
            0x8a => life_cycle = *b.first().filter(|_| b.len() == 1).ok_or(Error::Encoding)?,
            0x8b if access::valid_reference(b) => arr = b,
            0x8b => return Err(Error::Encoding),
            // SAIP Fcp has only securityAttributesReferenced. An inline rule
            // must never be discarded in favour of a template's default ARR.
            0x8c | 0xab if source != FileSource::Administrative => return Err(Error::Unsupported),
            0x80 => size = Some(usize::from(file_size(b)?)),
            0xa5 => {
                let mut props = b;
                while !props.is_empty() {
                    let (t, v) = take_file_property(&mut props)?;
                    if version3 {
                        match t {
                            0x86 if maximum.is_none() && !matches!(v, [0, _, ..]) => {
                                maximum = Some(file_size(v)?)
                            }
                            0x84 if !der_details && v == [1] => der_details = true,
                            0x84 | 0x86 => return Err(Error::Encoding),
                            _ => (),
                        }
                    }
                    if t == 0xc0 {
                        let [flags] = v else {
                            return Err(Error::Encoding);
                        };
                        high_update_activity = flags & 0x80 != 0;
                        accessible_when_deactivated = flags & 0x40 != 0;
                    }
                    if matches!(t, 0xc1 | 0xc2) {
                        if !pattern.is_empty()
                            || v.is_empty()
                            || (source != FileSource::Administrative && v.len() > 200)
                        {
                            return Err(Error::Encoding);
                        }
                        pattern = v;
                        repeat = t == 0xc2;
                    }
                }
            }
            _ => {}
        }
    }
    let fid = fid.or(default.and(next_fid)).ok_or(Error::Encoding)?;
    if is_environment_classes(aid, fid) {
        return Ok(FileDefinition::Skipped(fid));
    }
    let default_descriptor;
    let default_rule;
    let explicit_pattern = !pattern.is_empty();
    if let Some(d) = default {
        if !descriptor.is_empty() && descriptor[0] & 0x3f != d.kind & 0x3f && link.is_none() {
            return Err(Error::Conflict);
        }
        if descriptor.is_empty() && link.is_none() {
            default_descriptor = [d.kind, 0x21, (d.length >> 8) as u8, d.length as u8];
            descriptor = if matches!(d.kind, 0x41 | 0x79) {
                &default_descriptor[..2]
            } else {
                &default_descriptor
            };
        }
        if arr.is_empty() {
            default_rule = [d.rule];
            arr = &default_rule;
        }
        if pattern.is_empty() {
            pattern = d.fill;
            repeat = d.repeat_pattern;
        }
        if short_id.is_none() {
            short_id = Some((d.sfi != 0).then_some(d.sfi));
        }
    }
    if descriptor.is_empty() && link.is_none() {
        return Err(Error::Encoding);
    }
    // TS 102 221 §11.1.1.4.3. Record addressing leaves FF reserved.
    let record_len = match descriptor {
        [d, _, 0, length @ 1..=255] if matches!(d & 7, 2 | 6) => Some(usize::from(*length)),
        [d, _] if !matches!(d & 7, 2 | 6) => None,
        [] if link.is_some() => None, // register_file inherits the source descriptor.
        _ => return Err(Error::Encoding),
    };
    if size.is_none() && link.is_none() {
        let d = default.ok_or(Error::Encoding)?;
        let unit = record_len.unwrap_or(d.length);
        if d.count == 0 || unit == 0 {
            return Err(Error::Encoding);
        }
        size = Some(unit.checked_mul(d.count).ok_or(Error::Limit)?);
    }
    if link.is_some() && (size.is_some() || !object.is_empty()) {
        return Err(Error::Encoding);
    }
    let dynamic_ber =
        version3 && link.is_none() && descriptor.first().is_some_and(|d| d & 0x3f == 0x39);
    if !dynamic_ber && (maximum.is_some() || der_details) {
        return Err(Error::Encoding);
    }
    let ber = if dynamic_ber {
        let reserved = u16::try_from(size.ok_or(Error::Encoding)?).map_err(|_| Error::Limit)?;
        Some(ber_file::BerFile::new(ber_file::Limits {
            reserved,
            maximum,
        }))
    } else {
        None
    };
    let fill_limit = ber
        .map(|b| b.limits.ceiling())
        .or(size)
        .unwrap_or(usize::from(u16::MAX));
    let mut data = Vec::new();
    if let FileSource::Iot(records) = source {
        // Annex A §9.10.3. Preserve non-pattern defaults in untouched ranges.
        // Personalization can replace the pattern, record geometry or individual bytes.
        if !records.is_empty() && !explicit_pattern && link.is_none() {
            let size = size.ok_or(Error::Encoding)?;
            if size > *budget {
                return Err(Error::InsufficientMemory);
            }
            data.resize(size, 0xff);
            for (dst, src) in data
                .chunks_mut(record_len.unwrap_or(size).max(1))
                .zip(records)
            {
                let n = dst.len().min(src.len());
                dst[..n].copy_from_slice(&src[..n]);
            }
        }
    }
    let mut pos = 0usize;
    while !object.is_empty() {
        let (t, b) = take(&mut object)?;
        match t {
            0x82 if !dynamic_ber => {
                pos = pos
                    .checked_add(usize::from(unsigned(b)?))
                    .ok_or(Error::Limit)?;
                if pos > size.unwrap_or(65535) {
                    return Err(Error::Limit);
                }
            }
            0x83 => {
                let end = pos.checked_add(b.len()).ok_or(Error::Limit)?;
                if end > fill_limit {
                    return Err(Error::Limit);
                }
                if end > *budget {
                    return Err(Error::InsufficientMemory);
                }
                if end > data.len() {
                    extend(&mut data, end, pattern, repeat, record_len);
                }
                data[pos..end].copy_from_slice(b);
                pos = end
            }
            _ => return Err(Error::Unsupported),
        }
    }
    let len = if let Some(ber) = ber {
        if ber_file::used(&data)? != data.len() {
            return Err(Error::Encoding);
        }
        ber.allocation(data.len(), 0)
    } else {
        size.unwrap_or(data.len())
    };
    if link.is_none()
        && record_len
            .is_some_and(|width| !len.is_multiple_of(width) || !(1..=254).contains(&(len / width)))
    {
        return Err(Error::Encoding);
    }
    if len > *budget {
        return Err(Error::InsufficientMemory);
    }
    *budget -= len;
    if !dynamic_ber {
        extend(&mut data, len, pattern, repeat, record_len);
    }
    Ok(FileDefinition::Create(
        InstalledFile {
            entry_state: Default::default(),
            fid,
            descriptor: descriptor.into(),
            life_cycle,
            high_update_activity,
            accessible_when_deactivated,
            arr: expanded_reference(arr, aid.is_empty()),
            provisioned_size: len,
            data,
            aid: aid.into(),
            content_index: 0,
            sfi: short_id.unwrap_or_else(|| {
                let n = fid as u8 & 31;
                (!matches!(source, FileSource::Template(_) | FileSource::Iot(_))
                    && (1..=30).contains(&n))
                .then_some(n)
            }),
            modified: false,
            modified_status: false,
            resized: false,
            record_limit: None,
            ber,
            ber_pending: 0,
        },
        link.map(|path| FileLink {
            path,
            inherit_life_cycle: !matches!(source, FileSource::Template(_) | FileSource::Iot(_))
                && !seen.contains(&0x8a),
        }),
    ))
}
fn expanded_reference(reference: &[u8], uses_mf: bool) -> Vec<u8> {
    if let [record] = reference {
        vec![if uses_mf { 0x2f } else { 0x6f }, 0x06, *record]
    } else {
        reference.to_vec()
    }
}
fn extend(data: &mut Vec<u8>, n: usize, pattern: &[u8], repeat: bool, record_len: Option<usize>) {
    let start = data.len();
    data.resize(n, 0xff);
    fill_pattern(&mut data[start..], start, pattern, repeat, record_len);
}

/// Apply a TS 102 222 filling/repeat pattern. Personalization may start in the
/// middle of an initialized record; RESIZE starts at the new extension.
fn fill_pattern(
    bytes: &mut [u8],
    start: usize,
    pattern: &[u8],
    repeat: bool,
    record_len: Option<usize>,
) {
    if pattern.is_empty() {
        return;
    }
    for (index, byte) in bytes.iter_mut().enumerate() {
        let position = start + index;
        let offset = record_len.map_or(position, |width| position % width);
        *byte = pattern[if repeat {
            offset % pattern.len()
        } else {
            offset.min(pattern.len() - 1)
        }];
    }
}
fn unsigned(input: &[u8]) -> Result<u16> {
    if input.is_empty()
        || input.len() > 3
        || input[0] & 128 != 0
        || (input.len() > 1 && input[0] == 0 && input[1] & 128 == 0)
    {
        return Err(Error::Encoding);
    }
    let value = input.iter().fold(0u32, |n, b| n * 256 + u32::from(*b));
    u16::try_from(value).map_err(|_| Error::Encoding)
}

// FCP sizes are unsigned byte strings (TS 102 221 §11.1.1.4).
fn file_size(input: &[u8]) -> Result<u16> {
    if input.is_empty() {
        return Err(Error::Encoding);
    }
    input.iter().try_fold(0u16, |size, &byte| {
        size.checked_mul(256)
            .map(|size| size + u16::from(byte))
            .ok_or(Error::Limit)
    })
}
fn required<'a>(data: &mut &'a [u8], tag: u16) -> Result<&'a [u8]> {
    let (t, value) = take(data)?;
    if tag != t {
        return Err(Error::Encoding);
    }
    Ok(value)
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
fn template_oid(oid: &[u8], version: PackageVersion) -> Result<(u8, u8)> {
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
/// Borrowed fields of the TCA §8.4.3 CSIM personalization record.
pub struct CdmaParameters<'a> {
    pub authentication_key: &'a [u8; 8],
    pub ssd: Option<&'a [u8]>,
    pub hrpd: Option<&'a [u8]>,
    pub simple_ip: Option<&'a [u8]>,
    pub mobile_ip: Option<&'a [u8]>,
}

/// Explicit network authentication key formats 1 and 2 in SGP.22 §2.4.5.3.
pub fn is_test_network_key(key: &[u8]) -> bool {
    const DEFAULT_USIM_KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    key.split_last_chunk::<4>()
        .is_some_and(|(high, _)| high.iter().all(|&octet| octet == 0))
        || key == DEFAULT_USIM_KEY
}

impl<'a> CdmaParameters<'a> {
    /// SGP.22 §2.4.5.3, Test Profile key form 1 for an eight-octet CSIM A-key.
    pub fn is_test_a_key(key: &[u8; 8]) -> bool {
        is_test_network_key(key)
    }

    pub fn parse(mut fields: &'a [u8]) -> Result<Self> {
        let authentication_key = required(&mut fields, 0x81)?
            .try_into()
            .map_err(|_| Error::Encoding)?;
        let mut optional = |tag: u8, sizes: core::ops::RangeInclusive<usize>| {
            if fields.first() != Some(&tag) {
                return Ok(None);
            }
            let value = required(&mut fields, u16::from(tag))?;
            sizes
                .contains(&value.len())
                .then_some(Some(value))
                .ok_or(Error::Encoding)
        };
        let parameters = Self {
            authentication_key,
            ssd: optional(0x82, 16..=16)?,
            hrpd: optional(0x83, 2..=32)?,
            simple_ip: optional(0x84, 3..=483)?,
            mobile_ip: optional(0x85, 5..=957)?,
        };
        if !fields.is_empty() {
            return Err(Error::Encoding);
        }
        Ok(parameters)
    }
}

/// Check nested TLV boundaries before retaining a provisioning record.
fn validate_fields(mut fields: &[u8], depth: u8) -> Result<()> {
    if depth > 16 {
        return Err(Error::Limit);
    }
    while !fields.is_empty() {
        let constructed = fields[0] & 0x20 != 0;
        let (_, value) = take_extensible(&mut fields)?;
        if constructed {
            validate_fields(value, depth + 1)?
        }
    }
    Ok(())
}

pub fn install(der: &[u8]) -> Result<InstalledProfile> {
    install_with_transport(der, ApduTransport::default())
}

/// A platform entropy source fills the entire output or signals failure.
pub type EntropySource = fn(&mut [u8]) -> core::result::Result<(), EntropyUnavailable>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyUnavailable;

#[derive(Clone, Copy, Debug)]
enum InstallMode {
    AdmitProfile(Option<security_domain::LoadMemory>),
    Live,
    RelinkProfile,
    ReplayRecord,
}

impl InstallMode {
    fn is_live(self) -> bool {
        matches!(self, Self::Live | Self::AdmitProfile(_))
    }

    fn is_profile(self) -> bool {
        matches!(self, Self::AdmitProfile(_) | Self::RelinkProfile)
    }
}

#[derive(Clone, Copy)]
struct Installation<'a> {
    grants: Option<&'a domain_memory::DomainMemory>,
    parameter_dap: parameter_dap::Policy<'a>,
    session: AppletSession<'a>,
    entropy: Option<EntropySource>,
    mode: InstallMode,
}

impl Installation<'_> {
    fn with_files<'a>(&'a self, files: &'a dyn WritableFiles) -> Installation<'a> {
        Installation {
            session: AppletSession {
                files: None,
                writable_files: Some(files),
                ..self.session
            },
            ..*self
        }
    }
}

impl From<ApduTransport> for Installation<'_> {
    fn from(transport: ApduTransport) -> Self {
        Self {
            grants: None,
            parameter_dap: parameter_dap::Policy::ProfilePackage,
            session: transport.into(),
            entropy: None,
            mode: InstallMode::AdmitProfile(None),
        }
    }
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
/// Without a provider, reject the service at the Profile Header.
pub fn interpret_with_eap(
    der: &[u8],
    session: AppletSession<'_>,
    entropy: EntropySource,
    memory: Option<security_domain::LoadMemory>,
    provider: Option<&dyn Fn(EapClient<'_>) -> bool>,
    mut report: impl FnMut(PeStatus),
) -> Result<InstalledProfile> {
    let mut interpreter = Interpreter::new(&mut report);
    interpreter.eap = provider;
    let result = interpret_profile(
        der,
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
struct PePosition {
    start: usize,
    offset: u32,
}

impl PePosition {
    fn finish_sequence(&mut self, tail: &[u8], last_component: u8) -> Result<()> {
        if tail.is_empty() {
            return Ok(());
        }
        self.mark(tail);
        if has_trailing_extension(tail, last_component)? {
            Err(Error::Unsupported)
        } else {
            Err(Error::Encoding)
        }
    }

    fn required<'s>(&mut self, input: &mut &'s [u8], tag: u16) -> Result<&'s [u8]> {
        self.mark(input);
        required(input, tag)
    }

    fn begin(&mut self, input: &[u8]) {
        self.start = input.as_ptr().addr();
        self.offset = 0;
    }

    fn mark(&mut self, field: &[u8]) {
        self.offset = (field.as_ptr().addr() - self.start) as u32;
    }
}

struct Interpreter<'a> {
    eap: Option<&'a dyn Fn(EapClient<'_>) -> bool>,
    identification: Option<u16>,
    position: PePosition,
    report: &'a mut dyn FnMut(PeStatus),
}

impl<'a> Interpreter<'a> {
    fn new(report: &'a mut dyn FnMut(PeStatus)) -> Self {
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

fn load_profile(der: &[u8], installation: Installation<'_>) -> Result<InstalledProfile> {
    interpret_profile(der, installation, &mut Interpreter::new(&mut |_| {}))
}

fn interpret_profile(
    mut der: &[u8],
    installation: Installation<'_>,
    interpreter: &mut Interpreter<'_>,
) -> Result<InstalledProfile> {
    let package_size = der.len();
    log::debug!(
        "SAIP interpreter mode={:?} bytes={package_size}",
        installation.mode
    );
    if der.len() > 8 * 1024 * 1024 {
        return Err(Error::InsufficientMemory);
    }
    interpreter.position.begin(der);
    let (tag, mut header) = take(&mut der)?;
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
        if services[0] & 31 == 31 {
            take_unmapped_tag(&mut services)?;
            return Err(Error::Unsupported);
        }
        let (tag, value) = take(&mut services)?;
        if tag & 0xc0 != 0x80 || tag & 31 > 29 {
            return Err(Error::Unsupported);
        }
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
            0x8a if interpreter.eap.is_some()
                || matches!(installation.mode, InstallMode::RelinkProfile) =>
            {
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
        interpreter.position.begin(der);
        if der.first().is_none_or(|tag| tag & 0xe0 != 0xa0) {
            return Err(Error::Encoding);
        }
        let previous_pe_bytes = package_size - der.len();
        let (pe, mut fields) = take_extensible(&mut der)?;
        if pe == 0xa0 {
            return Err(Error::Conflict);
        }
        interpreter.position.mark(fields);
        let (identification, mandated, header_tail) = element_header(&mut fields)?;
        interpreter.identification = Some(identification);
        log::trace!("SAIP element offset={previous_pe_bytes} tag={pe:04X} id={identification} mandated={mandated} fields={fields:02X?}");
        interpreter.position.finish_sequence(header_tail, 1)?;
        if pe_types.insert(identification, pe).is_some() {
            return Err(Error::Conflict);
        }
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
            if der.is_empty() && has_trailing_extension(fields, 0)? {
                return Err(Error::Unsupported);
            }
            if !der.is_empty() || !fields.is_empty() {
                return Err(Error::Encoding);
            }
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
            if img
                .applets
                .iter()
                .any(|a| img.has_aid(a.aid()) || a.aid() == ARA_M_AID)
            {
                return Err(Error::Conflict);
            }
            let mut domain_states = alloc::collections::BTreeMap::new();
            let mut mno = None;
            for record in img.provisioning.iter().filter(|record| record.tag == 0xa6) {
                interpreter.identification = Some(record.identification);
                interpreter.position.offset = record.fields_offset;
                let sd = security_domain::SecurityDomain::parse(&record.encoded_fields)?;
                // TCA §8.6.2 and §8.7.3 allow an independent, self-extradited SSD.
                match (mno, sd.parent) {
                    (None, Some(_)) => return Err(Error::Conflict),
                    (None, None) => mno = Some(sd.aid),
                    (Some(root), parent) => {
                        let parent = parent.unwrap_or(root);
                        let state = if parent == sd.aid {
                            sd.life_cycle
                        } else {
                            *domain_states.get(parent).ok_or(Error::Conflict)?
                        };
                        if state != 15 {
                            return Err(Error::DomainNotPersonalized);
                        }
                    }
                }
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
                if !img.supports_eap(interpreter.eap.unwrap_or(&|_| true)) {
                    interpreter.identification = None;
                    interpreter.position.offset = offset;
                    return Err(Error::RequiredService);
                }
            }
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
                let matches_naa = match (pe_types.get(&adf.identification), pe) {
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
                let usim = match pe_types.get(&adf.identification) {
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
            application::validate_profile_states(fields, &mut interpreter.position, version)?;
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
                    img.ara_element = Some(identification);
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
        } else if pe == 0xa5 {
            CdmaParameters::parse(fields)?;
            let directory = img.directory(&app).ok_or(Error::Conflict)?;
            let aid = &directory.application;
            let from_csim_template = img.provisioning.iter().any(|record| {
                record.tag == 0xb9 && record.identification == directory.identification
            });
            if !(from_csim_template || aid.starts_with(CSIM_PREFIX))
                || img
                    .provisioning
                    .iter()
                    .any(|record| record.tag == 0xa5 && &record.scope == aid)
            {
                return Err(Error::Conflict);
            }
        } else if pe == 0xa6 {
            let domain = security_domain::SecurityDomain::parse_profile(
                fields,
                Some(&mut interpreter.position),
            )?;
            if packages.iter().any(|package| package.aid == domain.aid) {
                return Err(Error::DuplicateApplication);
            }
            if version == PackageVersion::V2 && domain.provider.is_some() {
                return Err(Error::Unsupported);
            }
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
            if domain.cat_tp_parameters()?.is_some() && !mno {
                return Err(Error::Conflict);
            }
        } else if pe == 0xa7 {
            let instance = rfm::RfmInstance::parse(fields)?;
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
                || !rfm_aids.insert(instance.aid)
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
        } else if !matches!(pe, 0xa2..=0xa5) {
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
        if img.directories[previous_directories..]
            .iter()
            .filter(|dir| dir.is_application())
            .any(|dir| packages.iter().any(|p| p.aid == dir.application))
        {
            return Err(Error::DuplicateApplication);
        }
        if pe != 0xb0 && !matches!(pe, 0xb3..=0xb6) {
            validate_fields(fields, 0)?;
            if fields.is_empty() && pe != 0xbf21 {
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
                mandated,
                assigned_ssd_privileges,
                assigned_sd_provider: None,
                encoded_fields: encoded_fields.into(),
                fields_offset,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_usim_and_csim_templates_require_explicit_file_components() {
        let usim = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.17-v2.der");
        let csim = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.10-v2.der");
        for (package, pe, omit, id) in [
            (usim.as_slice(), 0xb3, 0xa3, 515),
            (csim.as_slice(), 0xb9, 0xb6, 711),
            (csim.as_slice(), 0xb9, 0xbf1f, 711),
        ] {
            let mut source = package;
            let mut output = Vec::new();
            let mut removed = false;
            while !source.is_empty() {
                let original = source;
                let (tag, mut fields) = take(&mut source).unwrap();
                if tag != pe {
                    output.extend_from_slice(&original[..original.len() - source.len()]);
                    continue;
                }
                let mut remaining = Vec::new();
                while !fields.is_empty() {
                    let component = fields;
                    let (tag, _) = take(&mut fields).unwrap();
                    if tag == omit {
                        removed = true;
                    } else {
                        remaining.extend_from_slice(&component[..component.len() - fields.len()]);
                    }
                }
                output.push(pe as u8);
                if remaining.len() < 128 {
                    output.push(remaining.len() as u8);
                } else {
                    assert!(remaining.len() > 255);
                    output.push(0x82);
                    output
                        .extend_from_slice(&u16::try_from(remaining.len()).unwrap().to_be_bytes());
                }
                output.extend(remaining);
            }
            assert!(removed);
            let mut statuses = Vec::new();
            assert_eq!(
                interpret_with_entropy(
                    &output,
                    ApduTransport::T0,
                    |_| panic!("unused"),
                    |s| statuses.push(s)
                )
                .err(),
                Some(Error::Encoding)
            );
            assert_eq!(
                statuses.last().map(|s| (s.status, s.identification)),
                Some((5, Some(id)))
            );
            assert_eq!(
                relink_profile(&output, ApduTransport::T0.into(), |_| panic!("unused")).err(),
                Some(Error::Encoding)
            );
        }
    }

    // Each request creates an empty DF with an explicit FID and PE identifier.
    fn df(tag: &[u8], template_id: u8, sequence: u8) -> Vec<u8> {
        let mut pe = tag.to_vec();
        pe.extend([
            27,
            0xa0,
            6,
            0x80,
            0,
            0x81,
            2,
            0x30,
            sequence,
            0x81,
            6,
            0x67,
            0x81,
            0x0f,
            1,
            2,
            template_id,
            0xa2,
            9,
            0xa1,
            7,
            0x83,
            2,
            0x5f,
            sequence,
            0xc6,
            1,
            1,
        ]);
        pe
    }
    fn append(package: &[u8], extra: &[u8]) -> Vec<u8> {
        let mut rest = package;
        while rest.first() != Some(&0xaa) {
            take(&mut rest).unwrap();
        }
        [&package[..package.len() - rest.len()], extra, rest].concat()
    }

    #[test]
    fn cd_and_telecom_accept_only_one_pe_under_mf() {
        let base = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.17-v3.der");
        for (tag, template_id) in [(0xb1, 2), (0xb2, 3)] {
            let duplicate = append(base, &df(&[tag], template_id, 0x42));
            assert_eq!(install(&duplicate).err(), Some(Error::Conflict));
            assert_eq!(
                relink_profile(&duplicate, ApduTransport::T0.into(), |_| panic!("unused")).err(),
                Some(Error::Conflict)
            );
        }
    }

    #[test]
    fn optional_usim_requires_its_own_adf_and_one_pe_per_instance() {
        let usim = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.17-v3.der");
        let csim = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.10-v3.der");
        // An unused FID distinguishes a template conflict from a file collision.
        let optional = [
            0xb4, 24, 0xa0, 6, 0x80, 0, 0x81, 2, 0x30, 0x42, 0x81, 6, 0x67, 0x81, 0x0f, 1, 2, 5,
            0xa2, 6, 0xa1, 4, 0x83, 2, 0x4f, 0x42,
        ];
        for base in [usim.as_slice(), csim.as_slice()] {
            let package = append(base, &optional);
            assert_eq!(install(&package).err(), Some(Error::Conflict));
            assert_eq!(
                relink_profile(&package, ApduTransport::T0.into(), |_| panic!("unused")).err(),
                Some(Error::Conflict)
            );
        }
    }

    #[test]
    fn optional_usim_revision_three_uses_the_creating_pe() {
        let base = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.17-v3.der");
        let mut rest = base.as_slice();
        let mut package = Vec::new();
        while !rest.is_empty() {
            let encoded = rest;
            let (tag, _) = take(&mut rest).unwrap();
            if tag == 0xb4 {
                // A single optional file with an explicit unused FID.
                package.extend([
                    0xb4, 25, 0xa0, 6, 0x80, 0, 0x81, 2, 0x30, 0x42, 0x81, 7, 0x67, 0x81, 0x0f, 1,
                    2, 5, 3, 0xa2, 6, 0xa1, 4, 0x83, 2, 0x4f, 0x42,
                ]);
            } else {
                package.extend_from_slice(&encoded[..encoded.len() - rest.len()]);
            }
        }
        for offset in 0..=package.len() - IMSI_USIM_PREFIX.len() {
            if package[offset..].starts_with(IMSI_USIM_PREFIX) {
                package[offset] = 0xf1;
            }
        }
        for image in [
            install(&package),
            relink_profile(&package, ApduTransport::T0.into(), |_| panic!("unused")),
        ] {
            assert!(image.unwrap().files.iter().any(|f| f.fid == 0x4f42));
        }
    }

    #[test]
    fn usim_df_templates_are_scoped_to_one_instance_per_usim() {
        let base = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.17-v3.der");
        let csim = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.10-v3.der");
        let mut custom_usim = base.to_vec();
        // Keep all references to the PE-USIM's custom AID consistent.
        for offset in 0..=custom_usim.len() - IMSI_USIM_PREFIX.len() {
            if custom_usim[offset..].starts_with(IMSI_USIM_PREFIX) {
                custom_usim[offset] = 0xf1;
            }
        }
        for (tag, template_id) in [
            (&[0xb7][..], 6),
            (&[0xb8][..], 7),
            (&[0xbc][..], 13),
            (&[0xbd][..], 14),
            (&[0xbe][..], 15),
            (&[0xbf, 0x1f][..], 16),
        ] {
            let first = df(tag, template_id, 0x41);
            let second = df(tag, template_id, 0x42);
            let valid = append(&custom_usim, &first);
            let restore =
                |data: &[u8]| relink_profile(data, ApduTransport::T0.into(), |_| panic!("unused"));
            assert!(install(&valid).is_ok(), "template {template_id}");
            assert!(restore(&valid).is_ok());
            let duplicate = append(&valid, &second);
            let wrong_app = append(csim, &second);
            for data in [&duplicate, &wrong_app] {
                let mut statuses = Vec::new();
                let result = interpret_with_entropy(
                    data,
                    ApduTransport::T0,
                    |_| panic!("unused"),
                    |s| statuses.push(s),
                );
                assert_eq!(result.err(), Some(Error::Conflict));
                assert_eq!(statuses.last().unwrap().identification, Some(0x3042));
                assert_eq!(restore(data).err(), Some(Error::Conflict));
            }
        }
    }

    #[test]
    fn versioned_templates_check_the_entire_oid() {
        for id in 1..=14 {
            for revision in 2..=4 {
                let oid = [0x67, 0x81, 0x0f, 1, 2, id, revision];
                assert_eq!(template_oid(&oid[..6], PackageVersion::V2), Ok((id, 1)));
                let expected = match (id, revision) {
                    (10 | 11, 2) | (13, 2 | 3) => Ok((id, revision)),
                    _ => Err(Error::RequiredTemplate),
                };
                assert_eq!(template_oid(&oid, PackageVersion::V2), expected);
            }
        }
        for (suffix, error) in [
            (&[2, 1][..], Error::RequiredTemplate),
            (&[0x80, 2], Error::Encoding),
        ] {
            let oid = [&[0x67, 0x81, 0x0f, 1, 2, 10][..], suffix].concat();
            assert_eq!(template_oid(&oid, PackageVersion::V2), Err(error));
        }
    }

    #[test]
    fn default_fill_and_repeat_restart_at_each_record() {
        let mut data = Vec::new();
        extend(&mut data, 8, &[1, 2], false, Some(4));
        assert_eq!(data, [1, 2, 2, 2, 1, 2, 2, 2]);
        data.clear();
        extend(&mut data, 8, &[1, 2, 3], true, Some(4));
        assert_eq!(data, [1, 2, 3, 1, 1, 2, 3, 1]);
    }
}
