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

mod residency;
pub use residency::{ProfileImage, ReloadProfile};
pub mod access;
pub mod apdu;
mod application;
pub mod ara;
pub mod ber_file;
mod cap;
mod der;
pub mod domain_memory;
mod eap;
pub mod geolocation;
pub mod gsm_files;
mod jcvm;
#[cfg(feature = "local-replay")]
pub use jcvm::replay;
mod parameter_dap;
pub mod record_search;
mod recovery;
pub mod rfm;
mod saip;
pub mod security_domain;
mod stream;
mod templates;
mod toolkit_bip;
mod toolkit_files;
mod toolkit_identifiers;
mod toolkit_menu;
mod tree;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};

use der::*;
pub use saip::{
    install, install_with_entropy, install_with_transport, interpret_with_clock,
    interpret_with_eap, interpret_with_entropy, interpret_with_session, PeStatus,
};
use saip::{interpret_package, interpret_profile, Interpreter, PePosition};
use tree::{file_size, fill_pattern};
use zeroize::Zeroizing;

pub use application::ARA_M_AID;
pub use application::{
    ApduTransport, Applet, AppletResponse, AppletSession, CardClock, FileControl,
    GeographicalLocationListener, PersonalizationTarget, PostedEnvelope, T0ContinuationEvent,
};
pub use cap::{check_import_access, load_file_module_aids, TS_102_241_VERSION};
pub use eap::{split_eap_type, EapClient};
pub use jcvm::registry::ToolkitEvent;
pub use jcvm::signature::retail_mac_method_1;
pub use jcvm::string::gsm_septets;
pub use recovery::{relink_profile, restore_with_entropy, restore_with_gp_records};
pub use stream::{interpret_stream, relink_profile_stream, ProfileSource, MAX_PACKAGE_BYTES};
pub use toolkit_bip::{BipChannels, BipMode};
pub use toolkit_menu::{MenuEntry, MenuTitle, DEFAULT_MENU_TEXT_ATTRIBUTE};
pub use tree::{
    is_environment_classes, AppletFiles, CreatedFile, Directory, ProfileFiles, WritableFiles,
};

/// Fill the entire buffer with cryptographically secure random bytes or return an error.
pub type EntropySource = fn(&mut [u8]) -> core::result::Result<(), EntropyUnavailable>;

/// The entropy source failed. Discard the contents of the output buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EntropyUnavailable;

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

/// TS 31.102 EF.IMSI is a length-prefixed mobile identity. EF.AD supplies
/// the MNC length even when the third digit of a two-digit MNC would be zero.
pub fn imsi_digits(ef: &[u8], mnc_length: u8) -> Option<Zeroizing<Vec<u8>>> {
    let (&length, body) = ef.split_first()?;
    let body = body.get(..usize::from(length))?;
    let (&first, rest) = body.split_first()?;
    if body.len() > 8 || !matches!(first & 15, 1 | 9) || !matches!(mnc_length, 2 | 3) {
        return None;
    }
    let mut digits = Zeroizing::new(Vec::with_capacity(1 + rest.len() * 2));
    digits.push(first >> 4);
    digits.extend(rest.iter().flat_map(|byte| [byte & 15, byte >> 4]));
    if first & 8 == 0 && digits.pop() != Some(15) {
        return None;
    }
    if digits.len() <= 3 + usize::from(mnc_length) || digits.iter().any(|&d| d > 9) {
        return None;
    }
    Some(digits)
}

/// TS 31.102 Annex N assigns both AID ranges to USIM applications.
pub fn is_usim_aid(aid: &[u8]) -> bool {
    aid.starts_with(IMSI_USIM_PREFIX) || aid.starts_with(NON_IMSI_USIM_PREFIX)
}

/// ETSI TS 101 220 Annex B gives GSM a seven-byte RID/application code
/// followed by a two-byte country code and a three-byte provider code.
pub fn is_gsm_application(aid: &[u8]) -> bool {
    aid.len() == 12 && aid.starts_with(&[0xa0, 0, 0, 0, 9, 0, 1])
}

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

/// EF descriptor bytes from the Profile. A record count is derived from
/// the current content length only when the card builds the SELECT response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileDescriptor {
    /// Temporary during installation, resolved when registering a linked EF.
    Inherited,
    Basic([u8; 2]),
    Record([u8; 4]),
}

impl FileDescriptor {
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inherited => &[],
            Self::Basic(bytes) => bytes,
            Self::Record(bytes) => bytes,
        }
    }
}

impl core::ops::Deref for FileDescriptor {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl core::ops::DerefMut for FileDescriptor {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Inherited => &mut [],
            Self::Basic(bytes) => bytes,
            Self::Record(bytes) => bytes,
        }
    }
}

impl<const N: usize> PartialEq<[u8; N]> for FileDescriptor {
    fn eq(&self, other: &[u8; N]) -> bool {
        self.as_slice() == other
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct InstalledFile {
    entry_state: tree::EntryState,
    pub fid: u16,
    pub descriptor: FileDescriptor,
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
    // Internal identity, independent of the sender's diagnostic label.
    element: u32,
    pub mandated: bool,
    pub encoded_fields: Vec<u8>,
    fields_offset: u32,
    assigned_ssd_privileges: Option<[u8; 3]>,
    assigned_sd_provider: Option<Vec<u8>>,
}

impl ProvisioningRecord {
    /// Start of this PE payload for deferred personalization error reporting.
    pub fn personalization_offset(&self) -> u32 {
        self.fields_offset
    }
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
    registry_states: alloc::collections::BTreeMap<u32, u8>,
    domain_memory: domain_memory::DomainMemory,
    domain_process_data: alloc::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    domain_objects: alloc::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    additional_open_restrictions: u8,
    domain_restrictions: alloc::collections::BTreeMap<Vec<u8>, u8>,
    implicit_apps: security_domain::ImplicitApplications,
    // Native GP-installed SSDs keyed by internal element identity. The value records SCP11c creation.
    dynamic_domains: alloc::collections::BTreeMap<u32, bool>,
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
    ara_element: Option<u32>,
    ara_memory: ara::MasterMemory,
    pub provisioning: Vec<ProvisioningRecord>,
    pub iccid: [u8; 10],
    pub files: Vec<InstalledFile>,
    directories: Vec<Directory>,
}
impl InstalledProfile {
    /// Locate a PIN or AKA failure using the retained PE payload offset (TCA §8.11).
    pub fn locate_personalization(&self, mut status: PeStatus) -> PeStatus {
        if status.offset.is_some() {
            return status;
        }
        status.offset = Some(
            self.provisioning
                .iter()
                .find(|record| Some(record.identification) == status.identification)
                .map(|record| record.fields_offset)
                // A missing PIN may be attributed to PE-MF or PE-USIM, which have
                // directory entries but no retained provisioning record.
                .or_else(|| {
                    self.directories
                        .iter()
                        .find(|dir| Some(dir.identification) == status.identification)
                        .map(|dir| dir.fields_offset)
                })
                .unwrap_or(0),
        );
        status
    }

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

    pub fn parse(fields: &'a [u8]) -> Result<Self> {
        Self::parse_profile(fields, &mut PePosition::default())
    }

    fn parse_profile(mut fields: &'a [u8], position: &mut PePosition) -> Result<Self> {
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
        position.finish_sequence(fields, 5)?;
        Ok(parameters)
    }
}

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

#[cfg(test)]
mod tests;
