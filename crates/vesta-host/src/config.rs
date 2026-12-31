//! Factory settings and credentials for opening a host card.
use crate::{Eid, HostError, MepMode, RulesAuthorisationTable, TreInfo};
use std::{num::NonZeroU8, path::PathBuf};

pub use crate::aka::gba::local::Rule as GbaLocalRule;

/// Multi-port configuration. The count includes the management port in MEP-A modes.
#[derive(Clone, Copy, Debug)]
pub struct MepPorts {
    pub mode: MepMode,
    pub total: u8,
}

/// Factory personalisation settings for a new card. Start with [`FactoryConfig::new`].
#[derive(Clone, Debug)]
pub struct FactoryConfig {
    pub eid: Eid,
    /// A removable card requires a root SM-DS address, a single port and a discrete TRE.
    pub removable: bool,
    /// Set a MEP layout for an RSP v3 card. The default is one port.
    pub ports: Option<MepPorts>,
    /// Tamper-resistant element information advertised by the card.
    pub tre: Option<TreInfo>,
    /// Root SM-DS addresses in discovery order.
    pub root_ds: Vec<String>,
    /// Default SM-DP+ address and optional CI key identifier.
    pub default_dp: Option<(String, Option<[u8; 20]>)>,
    /// Factory Rules Authorisation Table, parsed with `RulesAuthorisationTable::parse`.
    pub rat: Option<RulesAuthorisationTable>,
    /// Paths to unprotected factory test Profile packages, in installation order.
    pub factory_test_profiles: Vec<PathBuf>,
    /// Initial contents of EF.UMPC.
    pub factory_umpc: Option<[u8; 5]>,
    /// Initial EF.ENV-CLASSES, such as `TA-HA`.
    pub factory_env_classes: Option<String>,
    /// Local key slots per USIM or ISIM. The factory default is eight.
    pub gba_local_key_slots: Option<NonZeroU8>,
    /// GBA authorization rules for terminal, terminal application and UICC application IDs.
    pub gba_local_rules: Vec<GbaLocalRule>,
    /// DLOA platform label and discovery URL. Required for rsp-v3.
    pub certification_data: Option<(String, String)>,
    /// Up to 32 octets of additional eUICC information.
    pub additional_euicc_info: Option<Vec<u8>>,
    pub sas_accreditation_number: String,
    /// Three-octet eUICC Protection Profile version.
    pub pp_version: Option<[u8; 3]>,
}

impl FactoryConfig {
    /// Validate a 32-digit EID and select single-port factory defaults.
    pub fn new(eid: &str) -> Result<Self, HostError> {
        eid.parse::<Eid>()
            .map(Self::from)
            .map_err(HostError::configuration)
    }

    #[cfg(test)]
    pub(crate) fn for_test(eid: Eid) -> Self {
        Self {
            certification_data: crate::RSP_V3
                .then(|| ("1.3.6.1.4.1.32473/Vesta test".into(), String::new())),
            ..Self::from(eid)
        }
    }
}

impl From<Eid> for FactoryConfig {
    fn from(eid: Eid) -> Self {
        Self {
            eid,
            removable: false,
            ports: None,
            tre: None,
            root_ds: Vec::new(),
            default_dp: None,
            rat: None,
            factory_test_profiles: Vec::new(),
            factory_umpc: None,
            factory_env_classes: None,
            gba_local_key_slots: None,
            gba_local_rules: Vec::new(),
            certification_data: None,
            additional_euicc_info: None,
            sas_accreditation_number: String::new(),
            pp_version: None,
        }
    }
}

/// Trust policy for RSP download servers.
#[derive(Clone, Debug)]
pub enum PeerPolicy {
    /// Load the configured SM-DP+ credentials for this address.
    SmdpAddress(String),
    /// Verify presented server chains with the identity's trust anchors.
    TrustedCi,
}

/// Identity directory and signing configuration used for this open card.
#[derive(Clone, Debug)]
pub struct DownloadIdentity {
    pub directory: PathBuf,
    pub peer: PeerPolicy,
    /// Share a logged-in token signer, or use the identity directory's PEM key with `None`.
    pub token: Option<crate::Pkcs11Signer>,
}

/// Settings applied when recovering a card database.
#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    pub identity: Option<DownloadIdentity>,
}
