//! Installed Profile metadata, registration checks and public lookups.
use super::*;
use directory::Registration;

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
    /// Convert a newly installed image with `installed.into()`. Accessing its
    /// files or applets materializes the image if it was parked during recovery.
    pub image: vesta_profile::ProfileImage,
    pub isdp_aid: Vec<u8>,
    /// Profile name (92). A v2 ES6 deletion removes the object, even if it was empty.
    pub name: Option<String>,
    /// Service provider name (91), including an explicitly stored empty string.
    pub provider: Option<String>,
    pub nickname: String,
    pub class: u8,
    pub enabled: bool,
}

impl CardProfile {
    pub(super) fn prevents_replacement_by(&self, target: &Self) -> bool {
        // SGP.22 §2.4.5.2 permits a provisioning Profile to replace a protected
        // operational Profile. Test Profiles are also exempt (§2.9.3.3.2).
        self.details.policy.mask() & ProfilePolicyRules::PPR1 != 0
            && target.class != 0
            && !(self.class == 2 && target.class == 1)
    }

    pub fn assigned_port(&self) -> Option<u8> {
        self.enabled.then_some(self.details.esim_port)
    }

    pub(super) fn enabled_on(&self, port: u8) -> bool {
        self.assigned_port() == Some(port)
    }

    pub fn wire_iccid(&self) -> [u8; 10] {
        vesta_profile::swap_iccid_nibbles(self.image.iccid())
    }
}

impl Card {
    /// Number of installed Profiles, including disabled entries.
    pub fn profile_count(&self) -> usize {
        self.profiles.len()
    }

    /// View Profiles in installation order. Use `profiles().iter()` to visit
    /// entries or `profile_by_iccid()` to look up one Profile directly.
    pub fn profiles(&self) -> &Profiles {
        &self.profiles
    }

    /// Look up an installed Profile by its on-wire ICCID.
    pub fn profile_by_iccid(&self, id: &[u8; 10]) -> Option<&CardProfile> {
        self.profiles().get(self.profiles.by_iccid(id)?)
    }

    /// Enabled Profile on a logical port, without changing the selected port.
    pub fn profile_on_port(&self, port: u8) -> Option<&CardProfile> {
        self.profiles.active(port)
    }

    /// Profile whose applications are reachable on the currently selected port.
    pub fn active_profile(&self) -> Option<&CardProfile> {
        self.profiles.active(self.port.number)
    }

    /// CAT-TP limits personalized by the MNO-SD of the selected port's profile.
    pub fn cat_tp_parameters(&self) -> Option<vesta_profile::security_domain::CatTpParameters> {
        self.active_profile()?.image.cat_tp_parameters()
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
        self.register_profile(profile, pins, Registration::Installed)
    }

    /// Register a Profile with the PIN state prepared during installation.
    pub fn add_profile_with_pin_state(&mut self, profile: CardProfile, state: &[u8]) -> Result<()> {
        let pins = pin::PinSet::from_snapshot(&profile.image, state)?;
        self.register_profile(profile, pins, Registration::Installed)
    }

    /// Register committed PINs and identity. For a disabled Profile, the host can
    /// supply a loader bound to the same validated package, journal and overlays.
    pub fn restore_profile(
        &mut self,
        profile: CardProfile,
        state: &[u8],
        reload: Option<vesta_profile::ReloadProfile>,
    ) -> Result<()> {
        let pins = pin::PinSet::from_snapshot(&profile.image, state)?;
        self.register_profile(profile, pins, Registration::Restored(reload))
    }

    fn register_profile(
        &mut self,
        profile: CardProfile,
        pins: pin::PinSet,
        source: Registration,
    ) -> Result<()> {
        Self::validate_profile_aids(&profile.image, &profile.isdp_aid)?;
        // All installation paths must produce encodable ProfileInfo (§5.7.15),
        // including native callers that do not use ES8+.StoreMetadata.
        if profile
            .provider
            .as_deref()
            .is_some_and(|s| s.chars().count() > 32)
            || profile
                .name
                .as_deref()
                .is_some_and(|s| s.chars().count() > 64)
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
            || self.profiles.by_iccid(&profile.wire_iccid()).is_some()
            || self.profiles.by_aid(&profile.isdp_aid).is_some()
            || profile.enabled
                && self
                    .profiles
                    .active_index(profile.details.esim_port)
                    .is_some()
        {
            return Err(Sw::DATA);
        }
        let mut ids = Vec::new();
        for app in &profile.image.applets {
            // Profile-local rules can also be provisioned outside SAIP.
            if app.aid() == ARA_M_AID && profile.has_ara_master() {
                return Err(Sw::DATA);
            }
            app.append_remote_ids(&mut ids);
        }
        if !ids.is_empty() {
            for peer in self.profiles.iter() {
                peer.image.append_remote_ids(&mut ids);
            }
            ids.sort_unstable();
            if ids.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(Sw::DATA);
            }
        }
        log::debug!(
            "register profile ICCID={:02X?} ISD-P={:02X?} enabled={}",
            profile.wire_iccid(),
            profile.isdp_aid,
            profile.enabled
        );
        self.profiles.push(profile, pins, source);
        Ok(())
    }
}
