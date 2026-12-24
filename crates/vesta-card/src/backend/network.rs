use crate::{
    CardProfile, EstablishedConnection, GsmDiallingNumber, IsimDigestResponse, Result, Sw,
};
use alloc::vec::Vec;

/// Identities retained from an authenticated RFC 4186 exchange.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EapSimState {
    pub pseudonym: Option<Vec<u8>>,
    pub reauth: Option<EapSimReauth>,
}

/// The master key and last accepted counter for a fast re-authentication identity.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EapSimReauth {
    pub identity: Vec<u8>,
    pub mk: [u8; 20],
    pub counter: u16,
}

impl Drop for EapSimReauth {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.mk.zeroize();
        self.identity.zeroize();
    }
}

/// Network application authentication, identity and issuer dialling policy.
pub trait NetworkBackend {
    /// Compare a destination using the Profile issuer's explicit EF.CMI method.
    /// True bars the destination. Unconfigured methods must report an error.
    fn matches_gsm_bdn(
        &mut self,
        _iccid: &[u8; 10],
        _method: u8,
        _supplementary_service: bool,
        _stored: GsmDiallingNumber<'_>,
        _requested: GsmDiallingNumber<'_>,
    ) -> Result<bool> {
        Err(Sw::CONDITIONS)
    }

    /// TS 31.102 §4.2.46 scopes a USIM comparison method to the issuing application.
    /// True bars the destination. An issuer must implement each configured method.
    fn matches_usim_bdn(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _method: u8,
        _supplementary_service: bool,
        _stored: GsmDiallingNumber<'_>,
        _requested: GsmDiallingNumber<'_>,
    ) -> Result<bool> {
        Err(Sw::CONDITIONS)
    }

    /// Compute a subscription concealed identifier for the selected USIM.
    fn get_identity(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _context: u8,
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Format a registered SUCICalculator's result for the requested identity context.
    fn format_applet_identity(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _context: u8,
        _result: Vec<u8>,
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Same-Profile USIM explicitly provisioned for the native DF.GSM.
    fn classic_sim_aka_aid(&mut self, _iccid: &[u8; 10]) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    /// Return the RFC 4186 permanent identity for a provisioned EAP-SIM
    /// client. Unconfigured clients must return 6A81. This binding authorizes
    /// use of the selected USIM's GSM authentication for this DF and key.
    fn eap_sim_identity(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _df: u16,
        _key_reference: u8,
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Return the saved identities for the currently provisioned permanent identity.
    fn eap_sim_state(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _df: u16,
        _key_reference: u8,
    ) -> Result<EapSimState> {
        Ok(EapSimState::default())
    }

    /// Replace both identities within the current APDU transaction.
    fn save_eap_sim_state(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _df: u16,
        _key_reference: u8,
        _state: &EapSimState,
    ) -> Result<()> {
        Ok(())
    }

    /// Process an ETSI TS 102 310 reassembled packet using the issuer's EAP client.
    /// EF.DIR binds the current DF to the selected AID and canonical method
    /// (see [vesta_profile::split_eap_type]). Data retains the original wire
    /// encoding. The packet length separates optional method parameters.
    /// The client checks method state and identifiers, returning 6200 for an
    /// ignored packet. The default backend has no EAP methods.
    fn authenticate_eap(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _df: u16,
        _method: &[u8],
        _key_reference: u8,
        _data: &[u8],
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Use the key and replay state belonging to the selected application.
    fn authenticate_naa(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _context: u8,
        _data: &[u8],
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Use the issuer's Digest credential for this Profile, ISIM AID and realm.
    /// The caller checks IST service 3 and verifies the application PIN.
    fn authenticate_isim_digest(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _realm: &[u8],
        _nonce: &[u8],
        _cnonce: &[u8],
    ) -> Result<IsimDigestResponse> {
        Err(Sw(0x9864))
    }

    /// GBA bootstrapping and derivation update the selected application's EFs.
    fn authenticate_gba(
        &mut self,
        _profile: &mut CardProfile,
        _aid: &[u8],
        _data: &[u8],
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Apply a complete USIM MBMS key-management request in the current transaction.
    fn authenticate_mbms(
        &mut self,
        _profile: &mut CardProfile,
        _aid: &[u8],
        _request: &[u8],
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Application AIDs with an active GBA key usable for APDU channel setup.
    fn gba_endpoints(&mut self, _profile: &CardProfile) -> Result<Vec<Vec<u8>>> {
        Ok(Vec::new())
    }

    fn gba_begin_connection(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _request: &[u8],
    ) -> Result<EstablishedConnection> {
        Err(Sw(0x6a81))
    }

    fn gba_master_live(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _id: &[u8; 16],
    ) -> Result<bool> {
        Ok(false)
    }

    /// Run a complete MANAGE SECURE CHANNEL procedure for an explicitly selected endpoint.
    fn manage_gba_sa(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _procedure: u8,
        _request: &[u8],
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Execute the completed local key establishment request in the current transaction.
    fn authenticate_gba_local(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _data: &[u8],
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }
}
