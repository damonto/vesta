//! eUICC APDU sessions and shared Profile directory. No transport, OS, or filesystem dependencies.
#![no_std]
extern crate alloc;

#[cfg(all(feature = "rsp-v2", feature = "rsp-v3"))]
compile_error!("select one RSP edition; use --no-default-features --features rsp-v3 for v3.1");
#[cfg(not(any(feature = "rsp-v2", feature = "rsp-v3")))]
compile_error!("select an RSP edition: rsp-v2 or rsp-v3");

mod addresses;
mod ara;
mod backend;
mod cat;
mod cat_tp_session;
mod certification;
mod device_change;
mod dispatch;
mod enterprise;
mod envelope;
mod es10;
mod factory_files;
mod file_admin;
mod file_checkpoint;
mod file_updates;
mod files;
mod lpr;
pub mod lsi;
mod metadata;
mod naa;
mod native_sim;
mod objects;
mod pairing;
mod pin;
mod policy;
mod records;
mod rfm;
mod rpm;
mod rpm_switch;
mod secure_channel;
mod security_domain;
mod suspension;
mod uri;
mod wire;

/// Whether the compiled card protocol is SGP.22 v3.1. The default is v2.1.
pub const RSP_V3: bool = cfg!(feature = "rsp-v3");

pub use addresses::Addresses;
pub use ara::{AraClientRegistry, ARA_M_AID};
pub use backend::{
    CardBackend, CsimBackend, EapSimReauth, EapSimState, MessagingBackend, NetworkBackend,
    RspBackend, SecurityDomainBackend,
};
pub use cat::{
    CatTpEndpoint, DeferredCatTpCommand, DeferredCatTpOta, EcatClient, GeographicalLocationResult,
    PushReceipt, Scp81Checkpoint, Scp81Client, Scp81Connection, Scp81Delivery, Scp81Script,
    TerminalLaunchResult,
};
pub use cat::{
    MmsTransfer, MmsTransferUpdate, SmsAddress, SmsPpDownload, SmsSubmitRoute, TerminalApplication,
    IMS_DUMMY_ADDRESS,
};
pub use cat_tp_session::CatTpConnectionInfo;
pub use device_change::DeviceChangeConfiguration;
pub use enterprise::{EnterpriseConfiguration, EnterpriseRules};
pub use es10::TreInfo;
pub use file_updates::PendingFileUpdate;
pub use files::{ApplicationHistory, InstallerFileControl, PersonalizationFileControl};
pub use lpr::LprConfiguration;
pub use metadata::{
    parse_subscriptions, profile_metadata_text, validate_dp_proprietary_data,
    validate_vendor_services, UpdateMetadataError,
};
pub use naa::suci_service_table;
pub use naa::{CdmaSmsDownload, CsimPacketData, CsimPacketKey};
pub use policy::{OperatorId, ProfilePolicyRules, RulesAuthorisationTable};
pub use rfm::suspension_error_response;
pub use rfm::{
    OtaApplication, OtaOrigin, OtaTarget, PushReplyFormat, ReceiptBearer, RfmCheckpoint, RfmPush,
};
pub use rpm::RpmConfiguration;
pub use rpm_switch::{RpmPackageState, RpmSwitch};
pub use secure_channel::{EstablishedConnection, GbaConnection};
pub use vesta_profile::ara::{CardPolicy as CardAraPolicy, RuleSet as AraRules};
pub use vesta_profile::ApduTransport;
pub use wire::{put_der_uint, skip_der_object, validate_oid};

use alloc::{collections::VecDeque, string::String, vec, vec::Vec};
use backend::Unsupported;
use vesta_profile::{Applet, AppletSession, InstalledProfile};
use wire::{put, tlv, Command};

/// TS 102 221 §11.1.21, tables 11.30–32. Check the APDU case before session lookup.
fn validate_transact_data(c: &Command<'_>, transport: ApduTransport) -> Result<()> {
    let abort = c.p1 & 2 != 0;
    let sends_data = !abort && c.p1 & 4 != 0;
    if c.extended {
        return Err(Sw::LENGTH);
    }
    if c.p1 & 0x38 != 0 || sends_data && c.p1 & 1 != 0 || !sends_data && c.p2 != 0 {
        return Err(Sw::PARAM);
    }
    if abort {
        if !c.data.is_empty() || c.le.is_some() && !c.t0_case_one(transport) {
            return Err(Sw::LENGTH);
        }
    } else if sends_data {
        if c.data.is_empty() || c.le.is_some() {
            return Err(Sw::LENGTH);
        }
        let (tag, value) = wire::single(c.data)?;
        if tag != 0x80 || value.is_empty() {
            return Err(Sw::DATA);
        }
    } else if c.le.is_none() || !c.data.is_empty() {
        return Err(Sw::LENGTH);
    }
    Ok(())
}

/// A packed decimal EID with verified SGP.22 §4.3.1 check digits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eid([u8; 16]);

impl Eid {
    /// First example EID from SGP.22 §4.3.1, for test cards.
    pub const EXAMPLE: Self = Self([
        0x89, 0x00, 0x10, 0x12, 0x01, 0x23, 0x41, 0x23, 0x40, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12,
        0x24,
    ]);

    pub fn into_bytes(self) -> [u8; 16] {
        self.0
    }
}

impl TryFrom<[u8; 16]> for Eid {
    type Error = &'static str;

    fn try_from(bytes: [u8; 16]) -> core::result::Result<Self, Self::Error> {
        let mut remainder = 0u16;
        for byte in bytes {
            let (high, low) = (byte >> 4, byte & 15);
            if high > 9 || low > 9 {
                return Err("expected decimal EID digits");
            }
            remainder = (100 * remainder + u16::from(high) * 10 + u16::from(low)) % 97;
        }
        if remainder != 1 {
            return Err("invalid EID check digits");
        }
        Ok(Self(bytes))
    }
}

pub const ISDR: [u8; 16] = [
    0xa0, 0, 0, 5, 0x59, 0x10, 0x10, 0xff, 0xff, 0xff, 0xff, 0x89, 0, 0, 1, 0,
];
/// First assignable suffix of the ISD-P TAR (SGP.02 Annex H).
pub const FIRST_ISDP_SLOT: u16 = 0x10;
/// Number of distinct ISD-P AIDs available to the card.
pub const ISDP_SLOT_COUNT: u16 = u16::MAX - FIRST_ISDP_SLOT + 1;
/// First assignable ISD-P application AID (SGP.22 Annex D, SGP.02 Annex H).
pub const FIRST_ISDP_AID: [u8; 16] = {
    let mut aid = ISDR;
    [aid[13], aid[14]] = FIRST_ISDP_SLOT.to_be_bytes();
    aid
};
/// Build an ISD-P AID from an assignable TAR suffix.
pub const fn isdp_aid(slot: u16) -> Option<[u8; 16]> {
    if slot < FIRST_ISDP_SLOT {
        return None;
    }
    let mut aid = FIRST_ISDP_AID;
    [aid[13], aid[14]] = slot.to_be_bytes();
    Some(aid)
}

/// Decode the assignable TAR suffix of a Consumer ISD-P (SGP.02 Annex H).
pub fn isdp_aid_slot(aid: &[u8]) -> Option<u16> {
    let aid: &[u8; 16] = aid.try_into().ok()?;
    let slot = u16::from_be_bytes([aid[13], aid[14]]);
    (aid[..13] == FIRST_ISDP_AID[..13] && aid[15] == 0 && slot >= FIRST_ISDP_SLOT).then_some(slot)
}

pub const ECASD: [u8; 16] = [
    0xa0, 0, 0, 5, 0x59, 0x10, 0x10, 0xff, 0xff, 0xff, 0xff, 0x89, 0, 0, 2, 0,
];

fn platform_aid(aid: &[u8]) -> bool {
    aid == ISDR || aid == ECASD
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlatformDomain {
    Isdr,
    Ecasd,
}

// TA1 offers (512,64) for PPS (TS 31.101 §6A.3.2). TB3 selects T=1 BWI=4 and CWI=5 (TS 102 221 §7.2.3.1.2). TA4 allows clock stop at either level for voltage classes B/C,
// matching the MF characteristics. TB4 indicates eUICC functions.
// Historical bytes advertise EF.DIR, file selection, data coding 21, extended APDUs,
// and card-assigned logical channels (more than eight after TERMINAL CAPABILITY).
pub const ATR: &[u8] = &[
    0x3b, 0x97, 0x97, 0x80, 0xa1, 0x45, 0x3f, 0xc6, 0x82, 0x80, 0x31, 0xe0, 0x73, 0xf6, 0x21, 0x57,
    0xbd,
];
const MAX_SEGMENT: usize = 65536;
pub type Result<T> = core::result::Result<T, Sw>;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sw(pub u16);
impl Sw {
    /// SW2 encodes the next short response length, with zero representing 256.
    fn correct_length(length: usize) -> Self {
        Self(0x6c00 | u16::from(length.min(256) as u8))
    }

    pub const LENGTH: Self = Self(0x6700);
    pub const DATA: Self = Self(0x6a80);
    pub const PARAM: Self = Self(0x6a86);
    pub const CONDITIONS: Self = Self(0x6985);
    pub const CLASS: Self = Self(0x6e00);
    pub const NOT_FOUND: Self = Self(0x6a82);
    pub const UNKNOWN: Self = Self(0x6a88);
}
/// Security context owned by a selected access rule application.
pub type AraSession = alloc::boxed::Box<dyn AraManagement>;
/// A selected ARA owns its transient security context until deselection or reset.
pub trait AraManagement: Send {
    /// Identify SCP11c sessions for the one-session-per-Security-Domain rule.
    fn is_scp11c(&self) -> bool {
        false
    }
    /// Enforce certificate authorizations on a decoded management command before execution.
    fn authorize_domain_command(
        &self,
        _profile: &CardProfile,
        _aid: &[u8],
        _header: [u8; 4],
        _clear: &[u8],
        _personalization_target: Option<&[u8]>,
    ) -> Result<()> {
        if self.current_security_level() & 0x40 != 0 {
            return Err(Sw::CONDITIONS);
        }
        Ok(())
    }
    /// Width of the command MAC for this session.
    fn command_mac_len(&self) -> usize {
        8
    }
    /// GlobalPlatform Current Security Level, encoded according to table 10-1.
    fn current_security_level(&self) -> u8;
    /// Unwrap and verify consecutive AES key replacements under this session's static DEK.
    /// The destination length specifies the number of keys. The first three
    /// bytes of the result per key hold its KCV in command order.
    fn unwrap_scp03_keyset(
        &self,
        _version: u8,
        _fields: &[u8],
        _width: usize,
        _keys: &mut [u8],
    ) -> Result<[u8; 9]> {
        Err(Sw(0x6a81))
    }
    /// Change response security and wrap the acknowledgement at the previous level.
    fn response_security_control(
        &mut self,
        _ins: u8,
        _p1: u8,
        _p2: u8,
        _data: &[u8],
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }
    /// Protect the complete response before APDU transport segmentation.
    fn protect_response(&self, data: Vec<u8>, _status: u16) -> Result<Vec<u8>> {
        if self.current_security_level() & 0x10 != 0 {
            return Err(Sw(0x6a81));
        }
        Ok(data)
    }
    /// Verify a protected application command on its dedicated security session.
    fn open_application(
        &mut self,
        header: [u8; 4],
        protected: &[u8],
        _extended: bool,
    ) -> Result<Vec<u8>> {
        self.open(header, protected)
    }
    /// Sensitive data service provided by this Security Domain.
    fn sensitive_data(&self, _data: &[u8], _encrypt: bool) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }
    fn open(&mut self, header: [u8; 4], protected: &[u8]) -> Result<Vec<u8>>;
}

/// Transient CSIM Mobile IP registration sequence owned by one logical channel.
pub trait MobileIpSession: Send {
    fn command(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        option: u8,
        block: u8,
        data: &[u8],
    ) -> Result<Vec<u8>>;
}

/// Result of routing an SMS-PP ENVELOPE after transport reassembly.
pub enum SmsPpOutcome {
    Reply(Vec<u8>),
    SecuredPacket(Vec<u8>),
}

pub type SmsPpReceiver<'a> = &'a mut dyn FnMut(&[u8]) -> Result<()>;

/// One CSIM MS KEY REQUEST. The platform retains the private exponent until
/// KEY GENERATION REQUEST consumes it or the programming session ends.
pub trait CsimKeyAgreement: Send {
    fn ms_result(&self) -> &[u8; 64];
    fn derive_a_key(&self, bs_result: &[u8]) -> Result<zeroize::Zeroizing<[u8; 8]>>;
}

/// A 3G or eHRPD root key exchange (C.S0016-D §§5.3, 5.5, 5.7, 5.9). The private exponent stays
/// in the platform backend until completion, replacement or session teardown.
pub trait CsimRootKeyAgreement: Send {
    fn ms_result(&self) -> &[u8; 128];
    /// Revision-specific 128-bit root material. Revision 3 uses it as the seed for f0.
    fn derive_root_key(&self, bs_result: &[u8]) -> Result<zeroize::Zeroizing<[u8; 16]>>;
}

/// Operator-provisioned f11 family and last confirmed UIM authentication key.
pub struct CsimUak {
    pub family: zeroize::Zeroizing<[u8; 4]>,
    pub key: zeroize::Zeroizing<[u8; 16]>,
}

/// Key identifiers from C.S0016-D Table 4.5.1.22-1 (first KEY_ID octet).
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CsimService {
    Ims = 0x80,
    Bcmcs = 0x40,
    Wlan = 0x20,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProseResponse {
    Accepted,
    /// TS 24.334 §10.3.2.1.6 suspends this USIM's uploads until power cycle or removal.
    InvalidMessageFormat,
}

pub enum ProseUpload {
    BootstrapRequired,
    Ready {
        row: i64,
        client: alloc::boxed::Box<dyn Scp81Client>,
    },
}

/// TS 51.011 §§10.5.13–16. Digit slices contain one unpacked BCD digit
/// per byte, including dialling control characters and any EF.EXT4 suffix.
pub struct GsmDiallingNumber<'a> {
    pub ton_npi: u8,
    pub digits: &'a [u8],
}

/// TS 31.103 §7.1.2.2 output from the selected ISIM's credential provider.
pub struct IsimDigestResponse {
    pub response: Vec<u8>,
    pub session_key: Vec<u8>,
}

impl Drop for IsimDigestResponse {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.session_key.as_mut_slice().zeroize();
    }
}

/// Canonical DER contents of a ServiceDescription named bit list (SGP.22).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceDescription {
    Neither,
    Voice,
    Data,
    VoiceAndData,
}
impl ServiceDescription {
    pub fn from_der_value(value: &[u8]) -> Option<Self> {
        match value {
            [0] => Some(Self::Neither),
            [7, 0x80] => Some(Self::Voice),
            [6, 0x40] => Some(Self::Data),
            [6, 0xc0] => Some(Self::VoiceAndData),
            _ => None,
        }
    }
    pub fn der_value(self) -> &'static [u8] {
        match self {
            Self::Neither => &[0],
            Self::Voice => &[7, 0x80],
            Self::Data => &[6, 0x40],
            Self::VoiceAndData => &[6, 0xc0],
        }
    }
}

#[derive(Default)]
pub struct ProfileDetails {
    /// Logical interface of an enabled Profile. Disabled Profiles have no assignment.
    pub esim_port: u8,
    pub policy: ProfilePolicyRules,
    /// Factory-installed test profile, selected by memory-reset option 3.
    pub preloaded_test: bool,
    pub enterprise: Option<EnterpriseConfiguration>,
    pub enterprise_modified: bool,
    /// Operator edits awaiting persistence at the end of an OTA transaction.
    pub operator_metadata_modified: bool,
    pub device_change: Option<DeviceChangeConfiguration>,
    pub lpr: Option<LprConfiguration>,
    pub rpm_configuration: Option<RpmConfiguration>,
    pub vendor_services: Option<Vec<u8>>,
    /// E2 carrier privilege records from the Android BF76 profile metadata.
    pub android_carrier_rules: Option<Vec<u8>>,
    /// Complete B8 object from ES8+.ConfigureISDP.
    pub dp_proprietary_data: Option<Vec<u8>>,
    pub application_history: ApplicationHistory,
    pub hri_server_address: Option<String>,
    pub service_description: Option<ServiceDescription>,
    pub ara: Option<AraRules>,
    pub ara_client_registry: AraClientRegistry,
    pub owner: Option<Vec<u8>>,
    pub icon_type: Option<u8>,
    pub icon: Option<Vec<u8>>,
    pub subscriptions: Vec<(u8, String)>,
    /// An explicitly supplied empty B6 has no recipients but remains queryable.
    pub empty_notification_configuration: bool,
    pub size: u32,
}

pub struct CardProfile {
    pub details: ProfileDetails,
    pub image: InstalledProfile,
    pub isdp_aid: Vec<u8>,
    pub name: String,
    pub provider: String,
    pub nickname: String,
    pub class: u8,
    pub enabled: bool,
}

/// Storage already charged for the UPP and GP records, and the space available for EF growth.
struct FileQuota {
    instance_bytes: u32,
    base: u32,
    available: u64,
}

impl FileQuota {
    fn new(profile: &CardProfile, charge: i32, free: u32) -> Result<Self> {
        let growth = profile.image.file_tree().file_growth();
        let instance_bytes = profile.image.profile_memory_charge().nonvolatile;
        let base = profile
            .details
            .size
            .checked_sub(growth)
            .and_then(|n| n.checked_sub(instance_bytes))
            .ok_or(Sw::DATA)?;
        Ok(Self {
            instance_bytes,
            base: base.checked_add_signed(charge).ok_or(Sw(0x6a84))?,
            available: u64::from(free.checked_sub_signed(charge).ok_or(Sw(0x6a84))?)
                + u64::from(growth)
                + u64::from(instance_bytes),
        })
    }

    fn limit(&self) -> u32 {
        self.combined_limit().saturating_sub(self.instance_bytes)
    }

    fn combined_limit(&self) -> u32 {
        self.available.min(u64::from(u32::MAX - self.base)) as u32
    }

    fn settle(self, profile: &mut CardProfile, free: &mut u32) {
        // The VM enforces limit() including all tentative resizes in a transaction.
        let growth = profile.image.file_tree().file_growth();
        let growth = growth + profile.image.profile_memory_charge().nonvolatile;
        let reclaimed = profile.image.take_reclaimed_load_bytes();
        profile.details.size = self.base + growth - reclaimed;
        *free = (self.available - u64::from(growth) + u64::from(reclaimed)).min(u64::from(u32::MAX))
            as u32;
    }
}

/// Address of the current elementary file, relative to the MF or a selected application.
#[derive(Default)]
struct Channel {
    file_security: pin::FileSecurity,
    remote_verified_pins: alloc::collections::BTreeSet<usize>,
    challenge: Vec<u8>,
    applet: Option<usize>,
    first_gsm_command: bool,
    ara: Option<ara::AraChannel>,
    mobile_ip: Option<alloc::boxed::Box<dyn MobileIpSession>>,
    auth_blocks: naa::AuthenticationBlocks,
    // EAP key references can overlap native contexts. Never persist or
    // carry these blocks through application or directory selection.
    eap_blocks: naa::AuthenticationBlocks,
    applet_scp: security_domain::applet::Sessions,
    secure_transfer: secure_channel::Transfer,
    gba_connections: secure_channel::Connections,
    csim: naa::CsimSession,
    domain: Option<security_domain::DomainChannel>,
    platform: Option<PlatformDomain>,
    aid: Vec<u8>,
    directory: Vec<u8>,
    fid: Option<u16>,
    /// Most recent offset addressed in the selected transparent EF (TS 102 221 §11.1.22).
    binary_offset: u16,
    record: Option<usize>,
    object: Option<objects::Transfer>,
    pending: VecDeque<u8>,
    pending_status: u16,
    pending_authenticated: bool,
    pending_cla: u8,
    t0_waiting: Option<usize>,
    t0_reissue: Option<u8>,
    t0_empty_status: Option<u16>,
    response_lost: bool,
    segment: Vec<u8>,
    next_block: u8,
}

impl Channel {
    const MAX_CHALLENGE: usize = 256;

    fn reset_store_blocks(&mut self) {
        self.segment.clear();
        self.next_block = 0;
    }

    /// Return one chunk while keeping the unread suffix in the original allocation.
    fn partial_response(&mut self, length: usize) -> (Vec<u8>, u16) {
        let data = self.pending.drain(..length).collect();
        let remaining = self.pending.len().min(256);
        (data, 0x6100 | u16::from(remaining as u8))
    }

    fn gsm_application_selected(&self) -> bool {
        self.applet.is_some() && vesta_profile::is_gsm_application(&self.aid)
    }

    /// CCID may echo the original CLA when fetching the result of a T=0 TPDU.
    fn pending_response_for(&self, c: &Command) -> bool {
        (!self.pending.is_empty() || self.t0_waiting.is_some() || self.t0_empty_status.is_some())
            && c.is_get_response()
            && (c.channel().is_ok() || self.pending_cla == c.cla)
    }
}

/// Volatile APDU and CAT state belonging to one logical SE interface.
#[derive(Default)]
struct PortSession {
    prior_operational_iccid: Option<[u8; 10]>,
    terminated: bool,
    refresh: Option<([u8; 10], bool)>,
    refresh_qualifier: u8,
    pending_rpm: Option<RpmSwitch>,
    reset_requested: bool,
    number: u8,
    clock: Option<vesta_profile::CardClock>,
    channels: rfm::ChannelSlots,
    ara_device_configs: Vec<Vec<u8>>,
    awaiting_first_apdu: bool,
    awaiting_gsm_session: bool,
    gsm_files_invalidated: bool,
    file_updates: Vec<PendingFileUpdate>,
    file_updates_modified: bool,
    envelope: Option<envelope::Envelope>,
    terminal_apps: cat::TerminalRegistry,
    eap: dispatch::eap::Sessions,
    location: Option<cat::LocationSession>,
    usim_pairing_queue: alloc::collections::VecDeque<(Vec<u8>, cat::IdentityKind)>,
    prose_blocked: Vec<Vec<u8>>,
    prose_bootstrap: Vec<Vec<u8>>,
    csim_programming: Vec<naa::ProgrammingSession>,
    event_list: cat::EventList,
    ecat_clients: Vec<EcatClient>,
    push: Option<cat::PendingPush>,
    suspended_ota: Option<rfm::SuspendedScript>,
    cat_tp: Option<alloc::boxed::Box<cat::CatTpBearer>>,
    scp81_restore_pending: bool,
    pending_scp81: alloc::collections::VecDeque<alloc::boxed::Box<cat::CatTpBearer>>,
    polling: cat::Polling,
    menu: cat::MenuState,
    last_available_subscriber: Option<(u8, usize)>,
    system_command: Option<cat::SystemCommand>,
    metadata_alerts: alloc::collections::VecDeque<metadata::MetadataAlert>,
    pairing_identities: Vec<(Vec<u8>, [u8; 9])>,
    terminal_profile: Vec<u8>,
    terminal_capability: Vec<u8>,
    extended_channels: bool,
    lpa_capabilities: u8,
    fetched: bool,
    response_started: Option<i64>,
    response_apdus: u16,
    pairing_fetched: bool,
}

impl PortSession {
    // The encapsulated session holds its endpoint even while a security
    // association is being established or replaced.
    fn busy_ecat_aid<'a>(
        &self,
        endpoint: Option<&'a cat::Endpoint>,
        profile: &CardProfile,
    ) -> Option<&'a [u8]> {
        if self.ecat_clients.is_empty() || !profile.enabled_on(self.number) {
            return None;
        }
        endpoint?.owner(profile)
    }

    fn profile_change_pending(&self) -> bool {
        self.reset_requested || self.refresh.is_some() || self.pending_rpm.is_some()
    }

    fn system_command_pending(&self) -> bool {
        self.system_command.is_some() || !self.usim_pairing_queue.is_empty()
    }

    fn proactive_pending(&self) -> bool {
        self.profile_change_pending() || self.system_command_pending()
    }

    fn clear_session(&mut self) {
        self.channels.reset();
        *self = Self {
            channels: core::mem::take(&mut self.channels),
            number: self.number,
            prior_operational_iccid: self.prior_operational_iccid,
            clock: self.clock,
            file_updates: core::mem::take(&mut self.file_updates),
            file_updates_modified: self.file_updates_modified,
            terminated: self.terminated,
            refresh: self.refresh,
            pending_rpm: self.pending_rpm,
            refresh_qualifier: self.refresh_qualifier,
            ..Default::default()
        };
    }

    fn clear_profile_session(&mut self) {
        self.gsm_files_invalidated = false;
        self.channels.discard_remote();
        self.envelope = None;
        self.ara_device_configs.clear();
        self.terminal_apps = Default::default();
        self.location = None;
        self.eap = Default::default();
        self.usim_pairing_queue.clear();
        self.pairing_fetched = false;
        self.prose_blocked.clear();
        self.prose_bootstrap.clear();
        self.csim_programming.clear();
        self.event_list = Default::default();
        self.ecat_clients.clear();
        self.cat_tp = None;
        self.pending_scp81.clear();
        self.push = None;
        self.suspended_ota = None;
        self.polling = Default::default();
        self.menu = Default::default();
        self.last_available_subscriber = None;
        self.system_command = None;
        self.metadata_alerts.clear();
        self.pairing_identities.clear();
        self.terminal_profile.clear();
    }

    fn profile_switched(&mut self) {
        self.clear_profile_session();
        self.channels[0] = Some(Channel::default());
        for slot in &mut self.channels[1..] {
            let Some(ch) = slot else { continue };
            if !ch.aid.is_empty() || !ch.directory.is_empty() || ch.fid.is_some() {
                *slot = None;
            } else if ch.platform.is_some() {
                ch.file_security = Default::default();
            } else {
                // An MF channel stays open, but any queued FCP belongs to the old profile.
                *ch = Channel::default();
            }
        }
    }
}

/// Committed management state associated with one logical interface.
#[derive(Debug, Clone, Copy)]
pub struct PortState {
    pub number: u8,
    pub terminated: bool,
    pub prior_operational: Option<[u8; 10]>,
    pub pending_rpm: Option<RpmSwitch>,
    pub pending_refresh: Option<([u8; 10], bool)>,
}

pub struct Card {
    content_transactions: security_domain::transaction::Transactions,
    ecat_endpoint: Option<cat::Endpoint>,
    cold_atr_history: core::cell::RefCell<Vec<u8>>,
    uicc_command_array: core::cell::Cell<[u8; 256]>,
    port: PortSession,
    other_ports: Vec<PortSession>,
    mep_limit: Option<u8>,
    mep_mode: lsi::MepMode,
    highest_negotiated_port: u8,
    rpm_events: Vec<([u8; 10], u8)>,
    eid: [u8; 16],
    profiles: Vec<CardProfile>,
    card_ara: Option<CardAraPolicy>,
    pin_sets: Vec<pin::PinSet>,
    /// CSIMs barred from OTA programming until physical power-off (C.S0016-D §3.4).
    barred_csim: Vec<([u8; 10], Vec<u8>)>,
    powered: bool,
    suspension: suspension::State,
    transport: ApduTransport,
    pub addresses: Addresses,
    rat: RulesAuthorisationTable,
    /// Whether the RSP backend can allocate another installation receipt number.
    pub installation_receipt_available: bool,
    pub free_nvm_bytes: u32,
    pub free_ram_bytes: u32,
    uicc_capabilities: [u8; 4],
    env_classes: Option<factory_files::EnvClasses>,
    factory_umpc: Option<[u8; 5]>,
    sas_accreditation_number: String,
    additional_euicc_info: Option<Vec<u8>>,
    tre: Option<TreInfo>,
    certification: certification::CertificationData,
    pub verification_ids: Vec<[u8; 20]>,
    pub signing_ids: Vec<[u8; 20]>,
    /// Active firmware version when the platform provides a signed OS update mechanism.
    pub managed_firmware: Option<[u8; 3]>,
    /// Supports push registration with a provisioned discovery service.
    pub push_registration: bool,
    /// The RSP backend executes signed RPM packages and persists their results.
    pub remote_profile_management: bool,
    /// The RSP backend supports Device Change, including encrypted responses.
    pub encrypted_device_change: bool,
    pub signing_ids_v3: Vec<[u8; 20]>,
}
impl Card {
    pub fn new(eid: Eid) -> Self {
        Self::new_with_tre(eid, None)
    }

    /// Bind the optional tamper-resistant element identity at personalisation.
    pub fn new_with_tre(eid: Eid, tre: Option<TreInfo>) -> Self {
        Self {
            eid: eid.into_bytes(),
            content_transactions: Default::default(),
            ecat_endpoint: None,
            cold_atr_history: Default::default(),
            uicc_command_array: core::cell::Cell::new([0; 256]),
            port: PortSession {
                refresh_qualifier: 4,
                ..Default::default()
            },
            other_ports: Vec::new(),
            mep_limit: None,
            mep_mode: lsi::MepMode::B,
            highest_negotiated_port: 0,
            rpm_events: Vec::new(),
            profiles: Vec::new(),
            card_ara: None,
            pin_sets: Vec::new(),
            barred_csim: Vec::new(),
            powered: false,
            suspension: Default::default(),
            transport: ApduTransport::T0,
            addresses: Default::default(),
            rat: Default::default(),
            installation_receipt_available: true,
            free_nvm_bytes: 0,
            free_ram_bytes: 0,
            uicc_capabilities: [0; 4],
            env_classes: None,
            factory_umpc: None,
            sas_accreditation_number: String::new(),
            additional_euicc_info: None,
            certification: Default::default(),
            tre,
            verification_ids: Vec::new(),
            signing_ids: Vec::new(),
            managed_firmware: None,
            push_registration: false,
            remote_profile_management: false,
            encrypted_device_change: false,
            signing_ids_v3: Vec::new(),
        }
    }
    pub fn clear_modified_files(&mut self) {
        self.content_transactions.modified = false;
        self.rpm_events.clear();
        for port in core::iter::once(&mut self.port).chain(&mut self.other_ports) {
            port.file_updates_modified = false;
            port.channels.checkpoint_modified = false;
        }
        for profile in &mut self.profiles {
            profile.details.enterprise_modified = false;
            profile.details.operator_metadata_modified = false;
            profile.details.application_history.modified = false;
            profile.details.ara_client_registry.clear_changes();
            profile.image.clear_modified();
            profile.image.clear_modified_package_fields();
            for app in &profile.image.applets {
                app.clear_modified();
            }
        }
    }
    pub fn rat(&self) -> &RulesAuthorisationTable {
        &self.rat
    }

    /// Initialise the platform RAT at manufacture or during initial device setup (§2.9.2).
    pub fn set_rat(&mut self, rat: RulesAuthorisationTable) -> Result<()> {
        if self.profiles.iter().any(|profile| profile.class == 2) {
            return Err(Sw::CONDITIONS);
        }
        if !self.other_ports.is_empty() && !rat.permits_mep() {
            return Err(Sw::DATA);
        }
        self.rat = rat;
        Ok(())
    }

    /// Configure logical interfaces before loading the shared profile directory.
    pub fn set_highest_port(&mut self, highest: u8) -> Result<()> {
        self.set_port_layout(highest, lsi::MepMode::B)
    }

    /// Select the physical port layout before loading profiles or powering the card.
    pub fn set_port_layout(&mut self, highest: u8, mode: lsi::MepMode) -> Result<()> {
        if highest > 31 || highest == 0 && mode != lsi::MepMode::B {
            return Err(Sw::PARAM);
        }
        if highest != 0
            && (!self.rat.permits_mep() || self.factory_umpc.is_some_and(|v| v[2] & 2 != 0))
        {
            return Err(Sw::DATA);
        }
        if self.powered || !self.profiles.is_empty() || self.port.number != 0 {
            return Err(Sw::CONDITIONS);
        }
        self.other_ports = (1..=highest)
            .map(|number| PortSession {
                number,
                clock: self.port.clock,
                refresh_qualifier: 4,
                ..Default::default()
            })
            .collect();
        self.mep_mode = mode;
        self.highest_negotiated_port = highest;
        self.mep_limit =
            (highest != 0).then_some(highest + u8::from(!self.mep_mode.dedicated_isdr()));
        Ok(())
    }

    /// Apply the result of MANAGE LSI on the physical interface.
    pub fn apply_lsi_configuration(&mut self, config: Option<lsi::Configuration>) {
        let config = config.filter(|c| c.mode == Some(self.mep_mode));
        self.highest_negotiated_port = config.map_or(0, |c| c.highest_lsi);
        self.mep_limit = config.map(|c| c.max_enabled_profiles);
    }

    /// Choose the execution context without resetting its channels or applets.
    pub fn select_port(&mut self, number: u8) -> Result<()> {
        if number != self.port.number {
            let next = self
                .other_ports
                .iter_mut()
                .find(|p| p.number == number)
                .ok_or(Sw::PARAM)?;
            core::mem::swap(&mut self.port, next);
            log::trace!("select port {} -> {number}", next.number);
        }
        Ok(())
    }

    pub fn port_states(&self) -> impl Iterator<Item = PortState> + '_ {
        core::iter::once(&self.port)
            .chain(&self.other_ports)
            .map(|p| PortState {
                number: p.number,
                terminated: p.terminated,
                prior_operational: p.prior_operational_iccid,
                pending_refresh: p.refresh,
                pending_rpm: p.pending_rpm,
            })
    }

    pub fn current_port(&self) -> u8 {
        self.port.number
    }

    /// Operational Profile displaced by a Test Profile on the selected port.
    pub fn prior_operational_iccid(&self) -> Option<[u8; 10]> {
        self.port.prior_operational_iccid
    }

    pub fn profiles(&self) -> &[CardProfile] {
        &self.profiles
    }

    /// Profile whose applications are reachable on the currently selected port.
    pub fn active_profile(&self) -> Option<&CardProfile> {
        crate::CardProfile::active_on(&self.profiles, self.port.number)
    }

    /// CAT-TP limits personalized by the MNO-SD of the selected port's profile.
    pub fn cat_tp_parameters(&self) -> Option<vesta_profile::security_domain::CatTpParameters> {
        self.active_profile()?.image.cat_tp_parameters()
    }

    /// The target and action acknowledged via 91xx but not yet completed by REFRESH.
    pub fn pending_refresh(&self) -> Option<([u8; 10], bool)> {
        self.port.refresh
    }

    /// Restore committed markers before presenting the card to a terminal.
    pub fn restore_switch_state(
        &mut self,
        prior: Option<[u8; 10]>,
        pending: Option<([u8; 10], bool)>,
    ) -> Result<()> {
        if self.powered {
            return Err(Sw::CONDITIONS);
        }
        if (self.port.pending_rpm.is_some()
            || self.mep_mode.dedicated_isdr() && self.port.number == 0)
            && (prior.is_some() || pending.is_some())
        {
            return Err(Sw::DATA);
        }
        if self.other_ports.iter().any(|port| {
            [prior, pending.map(|(id, _)| id)]
                .into_iter()
                .flatten()
                .any(|id| {
                    port.pending_rpm.is_some_and(|plan| plan.contains(&id))
                        || port.prior_operational_iccid == Some(id)
                        || port.refresh.is_some_and(|(target, _)| id == target)
                })
        }) {
            return Err(Sw::DATA);
        }
        if let Some(id) = prior {
            if !self
                .profiles
                .iter()
                .any(|p| p.class == 0 && p.enabled_on(self.port.number))
                || !self
                    .profiles
                    .iter()
                    .any(|p| p.class == 2 && !p.enabled && p.wire_iccid() == id)
            {
                return Err(Sw::DATA);
            }
        }
        if let Some((id, enable)) = pending {
            let target = self
                .profiles
                .iter()
                .find(|p| p.wire_iccid() == id)
                .ok_or(Sw::DATA)?;
            let test_enabled = self
                .profiles
                .iter()
                .any(|p| p.enabled_on(self.port.number) && p.class == 0);
            if (enable
                && (target.enabled || (test_enabled && target.class != 0 && prior != Some(id))))
                || (!enable && !target.enabled_on(self.port.number))
            {
                return Err(Sw::DATA);
            }
        }
        self.port.prior_operational_iccid = prior;
        self.port.refresh = pending;
        Ok(())
    }
    /// A Profile's selectable objects share their AID namespace with its ISD-P.
    pub fn profile_contains_aid(image: &InstalledProfile, aid: &[u8]) -> bool {
        image.application_aids().any(|app| app == aid)
            || image.security_domains().any(|sd| sd.aid == aid)
            || image.rfm_instances().any(|rfm| rfm.aid == aid)
            || image.applets.iter().any(|app| app.aid() == aid)
            || image
                .ara
                .as_ref()
                .is_some_and(|rules| rules.has_client(aid))
    }

    /// Validate the shared SELECT namespace before committing an installation.
    pub fn validate_profile_aids(image: &InstalledProfile, isdp: &[u8]) -> Result<()> {
        if isdp_aid_slot(isdp).is_none()
            || [isdp, &ISDR, &ECASD]
                .iter()
                .any(|aid| Self::profile_contains_aid(image, aid))
        {
            return Err(Sw::DATA);
        }
        Ok(())
    }

    pub fn add_profile(&mut self, profile: CardProfile) -> Result<()> {
        let pins = pin::PinSet::load(&profile.image).map_err(|_| Sw::DATA)?;
        self.register_profile(profile, pins)
    }

    /// Register a Profile with the PIN state prepared during installation.
    pub fn add_profile_with_pin_state(&mut self, profile: CardProfile, state: &[u8]) -> Result<()> {
        let mut pins = pin::PinSet::validated(&profile.image).map_err(|_| Sw::DATA)?;
        pins.restore(state)?;
        self.register_profile(profile, pins)
    }

    fn register_profile(&mut self, profile: CardProfile, pins: pin::PinSet) -> Result<()> {
        Self::validate_profile_aids(&profile.image, &profile.isdp_aid)?;
        // All installation paths must produce encodable ProfileInfo (§5.7.15),
        // including native callers that do not use ES8+.StoreMetadata.
        if profile.provider.chars().count() > 32
            || profile.name.chars().count() > 64
            || profile.nickname.chars().count() > 64
            || profile.details.icon_type.is_some_and(|kind| kind > 1)
            || profile
                .details
                .icon
                .as_ref()
                .is_some_and(|icon| profile.details.icon_type.is_none() || icon.len() > 1024)
        {
            return Err(Sw::DATA);
        }
        for (_, address) in &profile.details.subscriptions {
            Addresses::validate_name(address)?;
        }
        if let Some(records) = &profile.details.android_carrier_rules {
            vesta_profile::ara::validate_carrier_records(records).map_err(|_| Sw::DATA)?;
        }
        if let Some(raw) = &profile.details.dp_proprietary_data {
            validate_dp_proprietary_data(raw)?;
        }
        if let Some(services) = &profile.details.vendor_services {
            validate_vendor_services(services)?;
        }
        if let Some(owner) = &profile.details.owner {
            if !OperatorId::parse(owner)?.valid_plmn(false) {
                return Err(Sw::DATA);
            }
        }
        if profile.details.ara.as_ref().is_some_and(|rules| {
            rules
                .provider_aids()
                .any(|aid| platform_aid(aid) || aid == profile.isdp_aid)
        }) || self.mep_mode.dedicated_isdr() && profile.enabled_on(0)
            || usize::from(profile.details.esim_port) > self.other_ports.len()
            || profile.class > 2
            || !self.enterprise_fits_directory(&profile)
            || (profile.details.preloaded_test && profile.class != 0)
            || self.profiles.iter().any(|p| {
                p.image.iccid == profile.image.iccid
                    || p.isdp_aid == profile.isdp_aid
                    || (profile.enabled && p.enabled_on(profile.details.esim_port))
            })
        {
            return Err(Sw::DATA);
        }
        let mut ids = Vec::new();
        for app in &profile.image.applets {
            app.append_remote_ids(&mut ids);
        }
        if !ids.is_empty() {
            for app in self.profiles.iter().flat_map(|p| &p.image.applets) {
                app.append_remote_ids(&mut ids);
            }
            ids.sort_unstable();
            if ids.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(Sw::DATA);
            }
        }
        self.pin_sets.push(pins);
        log::debug!(
            "register profile ICCID={:02X?} ISD-P={:02X?} enabled={}",
            profile.wire_iccid(),
            profile.isdp_aid,
            profile.enabled
        );
        self.profiles.push(profile);
        Ok(())
    }
    pub fn power_off(&mut self) {
        log::debug!("power off");
        self.barred_csim.clear();
        for port in core::iter::once(&mut self.port).chain(self.other_ports.iter_mut()) {
            port.clear_session();
        }
        for number in 0..=self.other_ports.len() as u8 {
            self.select_port(number).expect("configured port");
            self.reconcile_ber_transfers();
            self.reclaim_port_files();
        }
        self.select_port(0).expect("basic port");
        for profile in &mut self.profiles {
            if !profile.enabled {
                profile.image.reclaim_deleted_files_on_reset();
            }
            for app in &profile.image.applets {
                app.reset_transient_memory();
            }
        }
        self.pin_sets.iter_mut().for_each(pin::PinSet::reset);
        self.powered = false;
        self.transport = ApduTransport::T0;
    }
    fn proactive_pending(&self) -> bool {
        self.port.proactive_pending()
    }
    fn profile_change_pending(&self) -> bool {
        self.port.profile_change_pending()
    }

    /// Install the platform monotonic source. Each power-on starts a new epoch.
    pub fn set_clock(&mut self, ticks: fn() -> u64) {
        for port in core::iter::once(&mut self.port).chain(self.other_ports.iter_mut()) {
            port.clock = Some(vesta_profile::CardClock::new(ticks));
        }
    }
    pub fn clock(&self) -> Option<vesta_profile::CardClock> {
        self.port.clock
    }

    /// Empty when the factory historical bytes are in effect.
    pub fn cold_atr_history(&self) -> core::cell::Ref<'_, [u8]> {
        core::cell::Ref::map(self.cold_atr_history.borrow(), Vec::as_slice)
    }

    pub fn restore_cold_atr_history(&mut self, history: Vec<u8>) -> Result<()> {
        if self.powered || history.len() > 15 {
            return Err(Sw::DATA);
        }
        self.cold_atr_history.replace(history);
        Ok(())
    }

    pub fn power_on(&mut self) -> Vec<u8> {
        let cold = !self.powered;
        log::debug!("power on cold={cold}");
        self.powered = true;
        for number in 0..=self.other_ports.len() as u8 {
            self.select_port(number).expect("configured port");
            self.reset_port_session();
        }
        self.select_port(0).expect("basic port");
        self.transport = ApduTransport::T0;
        let history = self.cold_atr_history.borrow();
        if cold && !self.port.terminated && !history.is_empty() {
            let start = ATR.len() - 1 - usize::from(ATR[1] & 15);
            let mut atr = ATR[..start].to_vec();
            atr[1] = (atr[1] & 0xf0) | history.len() as u8;
            atr.extend_from_slice(&history);
            atr.push(atr[1..].iter().fold(0, |tck, byte| tck ^ byte));
            return atr;
        }
        self.logical_atr()
    }

    /// Power up the physical interface of a reader implementing MANAGE LSI.
    /// Logical resets return the ATR without the interface's LSI capability.
    pub fn power_on_with_lsi(&mut self) -> Vec<u8> {
        let mut atr = self.power_on();
        atr[8] |= 1; // TB4, the global interface byte following T=15.
        *atr.last_mut().expect("ATR includes TCK") ^= 1;
        atr
    }

    /// A warm reset addressed to the currently selected logical SE.
    pub fn reset_port(&mut self) -> Vec<u8> {
        self.reset_port_session();
        self.logical_atr()
    }

    fn reset_port_session(&mut self) {
        log::debug!("reset session port={}", self.port.number);
        self.suspension.after_reset();
        self.port.clock = self.port.clock.map(vesta_profile::CardClock::restart);
        self.port.reset_requested = false;
        if let Some(plan) = self.port.pending_rpm.take() {
            self.apply_rpm_switch(plan);
        } else if let Some((iccid, enable)) = self.port.refresh.take() {
            if let Some(i) = self.profiles.iter().position(|p| p.wire_iccid() == iccid) {
                self.switch_profile(i, enable);
            }
        } else if self.suspension != suspension::State::AwaitingResume {
            self.end_profile_sessions();
        }
        self.port.clear_session();
        self.port.scp81_restore_pending = true;
        self.reconcile_ber_transfers();
        self.reclaim_port_files();
        for (p, pins) in self.profiles.iter_mut().zip(&mut self.pin_sets) {
            if p.enabled_on(self.port.number) {
                pins.reset();
                for app in &p.image.applets {
                    app.reset_transient_memory();
                }
            }
        }
        self.port.channels[0] = Some(Channel::default());
        self.port.awaiting_first_apdu = !self.port.terminated;
        self.port.awaiting_gsm_session = !self.port.terminated;
    }

    fn logical_atr(&self) -> Vec<u8> {
        if !self.port.terminated {
            return ATR.to_vec();
        }
        let mut atr = ATR[..ATR.len() - 1].to_vec();
        atr[1] += 2;
        // Compact-TLV card status with the one-byte termination LCS.
        atr.extend_from_slice(&[0x81, 0x0c]);
        atr.push(atr[1..].iter().fold(0, |checksum, byte| checksum ^ byte));
        atr
    }

    pub fn is_terminated(&self) -> bool {
        self.port.terminated
    }

    /// Restore the selected logical SE's termination latch from durable storage.
    pub fn restore_termination(&mut self) {
        self.port.channels.discard_remote();
        self.port.terminated = true;
        self.port.pending_rpm = None;
        self.port.refresh = None;
        self.port.reset_requested = false;
    }

    fn finish_card_termination(&mut self) {
        self.restore_termination();
        self.reset_port_session();
    }
    /// Contact protocol selected by the reader for subsequent APDUs.
    pub fn set_transport(&mut self, transport: ApduTransport) {
        for port in core::iter::once(&mut self.port).chain(&mut self.other_ports) {
            port.envelope = None;
            if transport != self.transport {
                for ch in port.channels.iter_mut().flatten() {
                    ch.t0_empty_status = None;
                }
            }
        }
        self.transport = transport;
    }
    pub fn transport(&self) -> ApduTransport {
        self.transport
    }
    fn process_applet(
        &mut self,
        slot: usize,
        channel: usize,
        raw: &[u8],
        channels: &[Option<usize>],
        rsp: &mut impl CardBackend,
    ) -> Result<vesta_profile::AppletResponse> {
        self.with_applet_security(channel, channels, rsp, |apps, session| {
            apps.get(slot)
                .ok_or(Sw::CONDITIONS)?
                .process_with_transport(raw, false, session)
                .map_err(Sw)
        })
    }

    fn with_applets<T>(
        &mut self,
        channels: &[Option<usize>],
        callback: impl FnOnce(&[Applet], AppletSession<'_>) -> Result<T>,
    ) -> Result<T> {
        let index = self
            .profiles
            .iter()
            .position(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::CONDITIONS)?;
        self.with_profile_session(index, channels, None, |image, session| {
            let (apps, storage) = image.applet_files();
            callback(
                apps,
                AppletSession {
                    writable_files: Some(&storage),
                    ..session
                },
            )
        })
    }

    fn with_profile_session<T>(
        &mut self,
        index: usize,
        channels: &[Option<usize>],
        on_success: Option<FileQuota>,
        callback: impl FnOnce(&mut InstalledProfile, AppletSession<'_>) -> Result<T>,
    ) -> Result<T> {
        let factory_fids = self.factory_fids();
        let (before, rest) = self.profiles.split_at_mut(index);
        let (profile, after) = rest.split_first_mut().expect("profile index");
        let other_rmi_ids = || {
            let mut ids = Vec::new();
            for app in before
                .iter()
                .chain(after.iter())
                .flat_map(|p| &p.image.applets)
            {
                app.append_remote_ids(&mut ids);
            }
            ids
        };
        let selections = crate::files::TerminalSelection::capture(
            self.port.channels.file_contexts(),
            profile.image.file_tree(),
        );
        let quota = FileQuota::new(profile, 0, self.free_nvm_bytes)?;
        // A callback may commit file changes even if registry deletion later fails.
        // Only spend space that is available in either outcome.
        let limit = on_success
            .as_ref()
            .map_or(quota.limit(), |q| q.limit().min(quota.limit()));
        let iccid = profile.wire_iccid();
        let control = files::FileControlState {
            factory_fids,
            env_conditions: self.env_classes.as_ref().map_or(0, |env| env.conditions),
            pins: self.pin_sets.iter().find(|set| set.iccid == iccid),
            channels: Some(&self.port.channels),
            busy_ecat_aid: self
                .port
                .busy_ecat_aid(self.ecat_endpoint.as_ref(), profile),
            released_channel: None,
            file_growth_limit: limit,
        };
        let ram_pool = self
            .free_ram_bytes
            .saturating_add(profile.image.profile_memory_charge().volatile);
        let instance_memory = Some(
            vesta_profile::security_domain::LoadMemory {
                nonvolatile: on_success.as_ref().map_or(quota.combined_limit(), |q| {
                    q.combined_limit().min(quota.combined_limit())
                }),
                volatile: ram_pool,
            }
            .checked_sub(profile.image.domain_memory_reservation())
            .and_then(|pool| pool.checked_sub(profile.image.ara_master_charge()))
            .map_err(|_| Sw(0x6a84))?,
        );
        let result = callback(
            &mut profile.image,
            AppletSession {
                gp_channel: None,
                t0_tpdu: false,
                cold_atr_history: Some(&self.cold_atr_history),
                uicc_command_array: Some(&self.uicc_command_array),
                other_profile_rmi_ids: Some(&other_rmi_ids),
                instance_memory,
                file_growth_limit: Some(limit),
                files: None,
                writable_files: None,
                file_control: Some(&control),
                terminal_profile: &self.port.terminal_profile,
                location_pending: self.port.location.is_some(),
                poll_interval: self.port.polling.active_seconds,
                clock: self.port.clock,
                transport: self.transport,
                basic_channel_applet: self.port.channels[0].as_ref().and_then(|ch| ch.applet),
                other_channels: channels,
            },
        );
        crate::files::TerminalSelection::reconcile(
            selections,
            self.port.channels.file_contexts_mut(),
            profile.image.file_tree(),
        );
        profile
            .details
            .application_history
            .retain_existing(&profile.image);
        let settled = if result.is_ok() {
            on_success.unwrap_or(quota)
        } else {
            quota
        };
        self.free_ram_bytes =
            ram_pool.saturating_sub(profile.image.profile_memory_charge().volatile);
        settled.settle(profile, &mut self.free_nvm_bytes);
        // A callback may delete an ADF through FileView, even if a later
        // operation fails. Check the final state after any VM rollback.
        self.reconcile_ecat_endpoint();
        result
    }

    fn other_applet_channels(&self, assigned: usize) -> [Option<usize>; 20] {
        core::array::from_fn(|i| {
            self.port.channels[i]
                .as_ref()
                .filter(|_| i != assigned)
                .and_then(|ch| ch.applet)
        })
    }

    fn deselect_applet(&mut self, index: Option<usize>, origin: usize, assigned: usize) {
        let Some(index) = index else { return };
        let channels = self.other_applet_channels(assigned);
        let _ = self.with_applets(&channels, |apps, session| {
            Applet::deselect_from(apps, index, origin as u8, assigned as u8, session, false);
            Ok(())
        });
    }

    fn manage(&mut self, origin: usize, c: &Command) -> Result<Vec<u8>> {
        if !c.data.is_empty() {
            return Err(Sw::LENGTH);
        }
        match (c.p1, c.p2) {
            (0, _) => self.open_channel(origin, c),
            (0x80, n) => {
                if c.le.is_some() && !c.t0_case_one(self.transport) {
                    return Err(Sw::LENGTH);
                }
                let target = usize::from(n);
                if target == 0 || target >= self.port.channels.len() {
                    return Err(Sw(0x6a81));
                }
                let closed = self.port.channels[target].take().ok_or(Sw(0x6200))?;
                self.deselect_applet(closed.applet, origin, target);
                self.release_application(&closed.aid);
                Ok(Vec::new())
            }
            _ if self.port.channels[origin]
                .as_ref()
                .is_some_and(|source| source.applet.is_some()) =>
            {
                Err(Sw(0x6a81))
            }
            _ => Err(Sw::PARAM),
        }
    }

    fn open_channel(&mut self, origin: usize, c: &Command) -> Result<Vec<u8>> {
        let number = c.p2;
        let source = self.port.channels[origin].as_ref().ok_or(Sw(0x6881))?;
        // TS 102 221 table 11.20 allows only UICC-assigned OPEN. An applet
        // on the origin channel also supports directed OPEN under JCRE 4.6.1.
        if source.applet.is_none() && (number != 0 || c.le != Some(1)) {
            return Err(Sw::PARAM);
        }
        let limit = if self.port.extended_channels { 20 } else { 4 };
        let target = match usize::from(number) {
            0 if c.le != Some(1) => return Err(Sw(0x6c01)),
            0 => (1..limit)
                .find(|&index| self.port.channels[index].is_none())
                .ok_or(Sw(0x6a81))?,
            index if index >= self.port.channels.len() => return Err(Sw(0x6a81)),
            index if index >= limit || self.port.channels[index].is_some() => {
                return Err(Sw::PARAM)
            }
            // A case 1 command carried as a T=0 TPDU has an extra zero P3.
            _ if c.le.is_some() && !c.t0_case_one(self.transport) => {
                return Err(Sw::LENGTH);
            }
            index => index,
        };
        let response = if number == 0 {
            vec![target as u8]
        } else {
            Vec::new()
        };
        let mut channel = Channel::default();
        if origin != 0 {
            // GP §6.4.3.2 selects the same SD with independent channel state.
            if source.domain.is_some() {
                let aid = source.aid.clone();
                self.activate_domain(target, &aid)?;
                return Ok(response);
            }
            if source.ara.is_some() {
                // GP §6.4.3.2 selects the same ARA with a fresh device and
                // management session, including for a registered ARA-C.
                let aid = source.aid.clone();
                self.activate_ara(target, &aid)?;
                return Ok(response);
            }
            if source.platform == Some(PlatformDomain::Ecasd) {
                channel.platform = source.platform;
                self.port.channels[target] = Some(channel);
                return Ok(response);
            }
            if source.platform == Some(PlatformDomain::Isdr) {
                return Err(Sw::CONDITIONS);
            }
            channel.applet = source.applet;
            channel.directory.clone_from(&source.directory);
            channel.aid.clone_from(&source.aid);
        }
        if let Some(profile) = crate::CardProfile::active_on(&self.profiles, self.port.number) {
            // TS 102 221 §8.7 opens the MF from a UICC application on
            // channel zero. A GP application instead uses its GP registry.
            if origin == 0
                && (source.domain.is_some() || source.applet.is_some() || source.ara.is_some())
            {
                match profile.implicit_selection(target as u8)? {
                    Some(security_domain::ImplicitSelection::Ara) => {
                        self.activate_ara(target, ARA_M_AID)?;
                        return Ok(response);
                    }
                    Some(security_domain::ImplicitSelection::Domain(aid)) => {
                        self.activate_domain(target, &aid)?;
                        return Ok(response);
                    }
                    Some(security_domain::ImplicitSelection::Applet(index)) => {
                        channel.applet = Some(index);
                        channel.aid = profile.image.applets[index].aid().into();
                    }
                    None => {}
                }
            }
            if source.platform.is_none()
                && source.ara.is_none()
                && source.domain.is_none()
                && source.applet.is_none()
                && profile
                    .image
                    .directory(&source.directory)
                    .is_some_and(|d| d.descriptor[0] & 0x40 == 0)
            {
                return Err(Sw::CONDITIONS);
            }
            if channel.applet.is_none() {
                files::check_sharing(
                    self.port.channels.file_contexts(),
                    target,
                    &profile.image,
                    &channel.directory,
                    None,
                )?;
            }
        }
        if let Some(index) = channel.applet {
            channel.first_gsm_command = vesta_profile::is_gsm_application(&channel.aid);
            let channels = self.other_applet_channels(target);
            self.with_applets(&channels, |apps, session| {
                let app = apps.get(index).ok_or(Sw::CONDITIONS)?;
                if !app.selectable_on(session) {
                    return Err(Sw::CONDITIONS);
                }
                app.select_on_channel(origin as u8, target as u8, session)
                    .map_err(Sw)
            })?;
        }
        if origin != 0 {
            channel.file_security = pin::FileSecurity::inherit(&mut self.port.channels, origin)?;
        }
        self.port.channels[target] = Some(channel);
        Ok(response)
    }

    fn store(&mut self, i: usize, c: &Command, rsp: &mut impl CardBackend) -> Result<Vec<u8>> {
        let change_pending = self.profile_change_pending();
        let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
        // Allow metadata queries and let mutations that contend for CAT return
        // their function-specific busy result. The tag may span two blocks.
        if change_pending && !es10::allowed_during_refresh(&ch.segment, c.data, c.p1 == 0x90) {
            ch.reset_store_blocks();
            return Err(Sw::CONDITIONS);
        }
        if ch.platform != Some(PlatformDomain::Isdr) {
            return Err(Sw::CONDITIONS);
        }
        // SGP.22 §5.7.2 and GP §11.1.3: STORE DATA requires an Lc and data.
        if c.data.is_empty() {
            ch.reset_store_blocks();
            return Err(Sw::LENGTH);
        }
        if c.p1 == 0x90 && c.p2 == 0 && c.le.is_none() && ch.segment.is_empty() {
            if self.mep_mode.dedicated_isdr() {
                return Err(Sw::CONDITIONS);
            }
            // SEP alternate case 3 command in SGP.22 sections 5.7.16–18.
            let (tag, value) = wire::single(c.data)?;
            if !(0xbf31..=0xbf33).contains(&tag) {
                return Err(Sw::PARAM);
            }
            self.require_lpa(tag)?;
            let reply = self.manage_profile(tag, value)?;
            return match wire::single(&reply)? {
                (0x80, [0]) => Ok(Vec::new()),
                (0x80, [1]) => Err(Sw::NOT_FOUND),
                (0x80, [es10::CAT_BUSY]) => Err(Sw(0x9300)),
                _ => Err(Sw::CONDITIONS),
            };
        }
        if !matches!(c.p1, 0x11 | 0x91) || c.p2 != ch.next_block {
            ch.reset_store_blocks();
            return Err(Sw::PARAM);
        }
        if ch.segment.len() + c.data.len() > MAX_SEGMENT {
            ch.reset_store_blocks();
            return Err(Sw(0x6a84));
        }
        ch.segment.extend_from_slice(c.data);
        log::trace!(
            "STORE DATA channel={i} block={} accumulated_bytes={} final={}",
            c.p2,
            ch.segment.len(),
            c.p1 == 0x91
        );
        if c.p1 == 0x11 {
            ch.next_block = ch.next_block.wrapping_add(1);
            return Ok(Vec::new());
        }
        ch.next_block = 0;
        let segment = core::mem::take(&mut ch.segment);
        self.es10(&segment, rsp)
    }

    fn switch_profile(&mut self, target: usize, enable: bool) {
        log::debug!(
            "switch profile port={} ICCID={:02X?} enable={enable}",
            self.port.number,
            self.profiles[target].wire_iccid()
        );
        self.end_profile_sessions();
        if let Some(previous) = crate::CardProfile::active_on(&self.profiles, self.port.number) {
            for app in &previous.image.applets {
                app.reset_transient_memory();
            }
        }
        for (p, pins) in self.profiles.iter().zip(&mut self.pin_sets) {
            if p.enabled_on(self.port.number)
                || p.wire_iccid() == self.profiles[target].wire_iccid()
            {
                pins.reset();
            }
        }
        if enable {
            if self.profiles[target].class == 0 {
                if let Some(previous) = self
                    .profiles
                    .iter()
                    .find(|p| p.enabled_on(self.port.number) && p.class == 2)
                {
                    self.port.prior_operational_iccid = Some(previous.wire_iccid());
                }
            } else {
                self.port.prior_operational_iccid = None;
            }
            for (i, profile) in self.profiles.iter_mut().enumerate() {
                if i == target {
                    profile.details.esim_port = self.port.number;
                    profile.enabled = true;
                } else if profile.enabled_on(self.port.number) {
                    profile.enabled = false;
                }
            }
        } else {
            self.profiles[target].enabled = false;
            if self.profiles[target].class == 0 {
                if let Some(iccid) = self.port.prior_operational_iccid.take() {
                    if let Some(previous) = self
                        .profiles
                        .iter_mut()
                        .find(|p| p.class == 2 && p.wire_iccid() == iccid)
                    {
                        previous.details.esim_port = self.port.number;
                        previous.enabled = true;
                    }
                }
            }
        }
        self.port.profile_switched();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn select(ch: u8) -> Vec<u8> {
        let mut cmd = vec![ch, 0xa4, 4, 0, 16];
        cmd.extend_from_slice(&ISDR);
        cmd.push(0);
        cmd
    }

    #[test]
    fn activation_and_scoped_channels() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        assert_eq!(card.transmit(&select(0)), [0x69, 0x85]);
        assert_eq!(card.power_on()[1..].iter().fold(0u8, |a, b| a ^ b), 0);
        assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        assert_eq!(card.transmit(&select(1))[0], 0x6f);
        assert_eq!(card.transmit(&select(0)), [0x69, 0x85]);
        assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
        assert_eq!(card.transmit(&select(1)), [0x68, 0x81]);
        assert_eq!(card.transmit(&select(0))[0], 0x6f);
        card.power_on();
        assert_eq!(
            card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x22, 0, 0]),
            [0x69, 0x85]
        );
    }

    #[test]
    fn native_open_requires_uicc_assignment() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.power_on();
        assert_eq!(card.transmit(&[0, 0x70, 0, 1]), [0x6a, 0x86]);
        assert_eq!(card.transmit(&[0, 0x70, 0, 0, 2]), [0x6a, 0x86]);
        assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    }

    #[test]
    fn fetch_can_be_retried_after_wrong_length() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.power_on();
        let mut capability = vec![0x80, 0x10, 0, 0, 34];
        capability.extend_from_slice(&[0; 34]);
        capability[7] = 0x80;
        capability[38] = 0x20;
        assert_eq!(card.transmit(&capability), [0x90, 0]);
        card.port.refresh_qualifier = card.port.terminal_refresh().unwrap();
        card.port.refresh = Some(([0; 10], true));
        assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 1]), [0x6c, 11]);
        let reply = card.transmit(&[0x80, 0x12, 0, 0, 11]);
        assert_eq!(
            reply,
            [0xd0, 9, 0x81, 3, 1, 1, 9, 0x82, 2, 0x81, 0x82, 0x90, 0]
        );
        let unsuccessful = [
            0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 1, 9, 0x82, 2, 0x82, 0x81, 0x83, 1, 0x30,
        ];
        assert_eq!(card.transmit(&unsuccessful), [0x90, 0]);
        assert!(card.port.refresh.is_none());
    }

    #[test]
    fn segmented_get_eid_and_malformed_commands() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.power_on();
        assert_eq!(
            card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
            [0x90, 0]
        );
        card.transmit(&select(0));
        let block = [0x80, 0xe2, 0x11, 0, 3, 0xbf, 0x3e, 3, 0];
        // DER rejects EOC and a high-tag-number identifier for tag 30.
        for data in [&[0x00, 0x00][..], &[0x20, 0x00], &[0xbf, 0x1e, 0]] {
            let mut command = vec![0x80, 0xe2, 0x91, 0, data.len() as u8];
            command.extend_from_slice(data);
            command.push(0);
            assert_eq!(card.transmit(&command), [0x6a, 0x80]);
        }
        // The first block ends inside the command tag. After reassembly the
        // unknown tag is valid only if its value length is complete.
        for (length, expected) in [(0, [0x6a, 0x88]), (0x81, [0x6a, 0x80])] {
            assert_eq!(
                card.transmit(&[0x80, 0xe2, 0x11, 0, 2, 0xbf, 0x81, 0]),
                [0x90, 0]
            );
            assert_eq!(
                card.transmit(&[0x80, 0xe2, 0x91, 1, 2, 1, length, 0]),
                expected
            );
        }
        assert_eq!(card.transmit(&block), [0x90, 0]);
        assert_eq!(
            card.transmit(&[0x80, 0xe2, 0x91, 2, 3, 0x5c, 1, 0x5a, 0]),
            [0x6a, 0x86]
        );
        assert_eq!(card.transmit(&block), [0x90, 0]);
        let r = card.transmit(&[0x80, 0xe2, 0x91, 1, 3, 0x5c, 1, 0x5a, 2]);
        assert_eq!(r, [0xbf, 0x3e, 0x61, 19]);
        let mut tail = vec![18, 0x5a, 16];
        tail.extend_from_slice(&Eid::EXAMPLE.into_bytes());
        tail.extend_from_slice(&[0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 0]), [0x6c, 19]);
        assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 19]), tail);
        assert_eq!(
            card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x2d, 0, 0]),
            [0xbf, 0x2d, 2, 0xa0, 0, 0x90, 0]
        );
        assert_eq!(
            card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x2d, 0x80, 0]),
            [0x6a, 0x80]
        );
        assert_eq!(card.transmit(&[0, 0xa4, 4, 0, 0, 0]), [0x67, 0]);
    }
}
