//! eUICC APDU sessions and shared Profile directory. No transport, OS, or filesystem dependencies.
#![no_std]
extern crate alloc;

#[cfg(all(feature = "rsp-v2", feature = "rsp-v3"))]
compile_error!("select one RSP edition; use --no-default-features --features rsp-v3 for v3.1");
#[cfg(not(any(feature = "rsp-v2", feature = "rsp-v3")))]
compile_error!("select an RSP edition: rsp-v2 or rsp-v3");

mod addresses;
mod applet_session;
mod ara;
pub mod ara_edit;
mod backend;
mod cat;
mod cat_tp_session;
mod certification;
mod channels;
pub mod der;
mod device_change;
mod directory;
pub use directory::Profiles;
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
mod ports;
mod power;
mod profile;
mod records;
mod rfm;
mod rpm;
mod rpm_switch;
mod secure_channel;
mod security_domain;
pub mod sms_pp;
mod suspension;
mod switching;
mod uri;
mod wire;

/// Whether the compiled card protocol is SGP.22 v3.1. The default is v2.5.
pub const RSP_V3: bool = cfg!(feature = "rsp-v3");

/// The v2 interface version, or the v3 compatibility SVN required by Annex M.
pub(crate) const RSP_SVN: [u8; 3] = if RSP_V3 { [2, 1, 0] } else { [2, 5, 0] };

// TCA 3.3.1 UICCCapability, javacard(14) in the second octet.
const JAVACARD_CAPABILITY: u8 = 0x02;

pub use addresses::Addresses;
pub use ara::{AraClientRegistry, ARA_M_AID};
pub use backend::{
    AraManagement, AraSession, CardBackend, CsimBackend, CsimKeyAgreement, CsimRootKeyAgreement,
    CsimService, CsimUak, DownloadTerminal, EapSimReauth, EapSimState, GsmDiallingNumber,
    IsimDigestResponse, MessagingBackend, MobileIpSession, NetworkBackend, ProseResponse,
    ProseUpload, RspBackend, SecurityDomainBackend, SmsPpOutcome, SmsPpReceiver,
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
    validate_vendor_services, Bf76Metadata, UpdateMetadataError,
};
pub use naa::suci_service_table;
pub use naa::{CdmaSmsDownload, CsimPacketData, CsimPacketKey};
pub use policy::{OperatorId, ProfilePolicyRules, RulesAuthorisationTable};
pub use ports::PortState;
pub use profile::{CardProfile, ProfileDetails, ServiceDescription};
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

use alloc::{string::String, vec, vec::Vec};
use backend::Unsupported;
use channels::{Channel, ChannelSlot};
use files::FileQuota;
use ports::PortSession;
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

impl core::str::FromStr for Eid {
    type Err = &'static str;

    fn from_str(digits: &str) -> core::result::Result<Self, Self::Err> {
        if digits.len() != 32 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err("expected 32 decimal EID digits");
        }
        let mut packed = [0; 16];
        for (out, [high, low]) in packed.iter_mut().zip(digits.as_bytes().as_chunks::<2>().0) {
            *out = (high - b'0') << 4 | (low - b'0');
        }
        Self::try_from(packed)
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

const TA4: u8 = 0xc6;

/// The supply voltage class bits from the eUICC's global TA4 (B and C).
pub const VOLTAGE_CLASSES: u8 = TA4 & 0x07;

// TA1 offers (512,64) for PPS (TS 31.101 §6A.3.2). TB3 selects T=1 BWI=4 and CWI=5 (TS 102 221 §7.2.3.1.2). TA4 allows clock stop at either level for voltage classes B/C,
// matching the MF characteristics. TB4 indicates eUICC functions.
// Historical bytes advertise EF.DIR, file selection, data coding 21, extended APDUs,
// and card-assigned logical channels (more than eight after TERMINAL CAPABILITY).
pub const ATR: &[u8] = &[
    0x3b, 0x97, 0x97, 0x80, 0xa1, 0x45, 0x3f, TA4, 0x82, 0x80, 0x31, 0xe0, 0x73, 0xf6, 0x21, 0x57,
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
    profiles: directory::Directory,
    card_ara: Option<CardAraPolicy>,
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
    pp_version: Option<[u8; 3]>,
    additional_euicc_info: Option<Vec<u8>>,
    tre: Option<TreInfo>,
    certification: Option<certification::CertificationData>,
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
            profiles: Default::default(),
            card_ara: None,
            barred_csim: Vec::new(),
            powered: false,
            suspension: Default::default(),
            transport: ApduTransport::T0,
            addresses: Default::default(),
            rat: Default::default(),
            installation_receipt_available: true,
            free_nvm_bytes: 0,
            free_ram_bytes: 0,
            uicc_capabilities: [0, JAVACARD_CAPABILITY, 0, 0],
            env_classes: None,
            factory_umpc: None,
            sas_accreditation_number: String::new(),
            pp_version: None,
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
        self.profiles.acknowledge(|profile| {
            profile.details.enterprise_modified = false;
            profile.details.operator_metadata_modified = false;
            profile.details.application_history.modified = false;
            profile.details.ara_client_registry.clear_changes();
            if !profile.image.is_resident() {
                return;
            }
            profile.image.clear_modified();
            profile.image.clear_modified_package_fields();
            for app in &profile.image.applets {
                app.clear_modified();
            }
        });
    }
    pub fn rat(&self) -> &RulesAuthorisationTable {
        &self.rat
    }

    /// Initialise the platform RAT at manufacture or during initial device setup (§2.9.2).
    pub fn set_rat(&mut self, rat: RulesAuthorisationTable) -> Result<()> {
        if self.profiles.has_operational() {
            return Err(Sw::CONDITIONS);
        }
        if !self.other_ports.is_empty() && !rat.permits_mep() {
            return Err(Sw::DATA);
        }
        self.rat = rat;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
