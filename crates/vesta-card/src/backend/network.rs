use crate::{
    CardProfile, EstablishedConnection, GsmDiallingNumber, IsimDigestResponse, Result, Sw,
};
use alloc::vec::Vec;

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
