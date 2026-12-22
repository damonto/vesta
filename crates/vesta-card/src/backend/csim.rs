use crate::{
    CardProfile, CsimKeyAgreement, CsimPacketData, CsimRootKeyAgreement, CsimService, CsimUak,
    MobileIpSession, Result, Sw,
};
use alloc::vec::Vec;

/// CSIM authentication, programming and packet data credentials.
pub trait CsimBackend {
    /// Begin a registration sequence with the current credentials for this application.
    fn mobile_ip_session(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
    ) -> Result<alloc::boxed::Box<dyn MobileIpSession>> {
        Err(Sw(0x6a81))
    }

    /// Read a committed OTA replacement. An absent row leaves the SAIP parameters in effect.
    fn csim_packet_update(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _kind: CsimPacketData,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        Ok(None)
    }

    fn store_csim_packet_update(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _kind: CsimPacketData,
        _data: &[u8],
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Read confirmed CAVE shared secret data for a CSIM, if updated since installation.
    fn csim_ssd(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
    ) -> Result<Option<zeroize::Zeroizing<[u8; 16]>>> {
        Ok(None)
    }

    /// Start a revision 2 A-key exchange (C.S0016-D §5.1).
    fn csim_key_agreement(
        &mut self,
        _prime: &[u8; 64],
        _generator: &[u8; 20],
    ) -> Result<alloc::boxed::Box<dyn CsimKeyAgreement>> {
        Err(Sw(0x6a81))
    }

    /// Return the A-key established by OTASP, if one has been committed.
    fn csim_a_key(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
    ) -> Result<Option<zeroize::Zeroizing<[u8; 8]>>> {
        Ok(None)
    }

    /// Commit the new A-key in the same transaction as the SSD and NAM updates.
    fn store_csim_a_key(&mut self, _iccid: &[u8; 10], _aid: &[u8], _key: &[u8; 8]) -> Result<()> {
        Err(Sw(0x6a81))
    }

    fn csim_root_key_agreement(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
    ) -> Result<alloc::boxed::Box<dyn CsimRootKeyAgreement>> {
        Err(Sw(0x6a81))
    }

    /// Start revision 5 using this CSIM's personalized MS_PW.
    fn csim_enhanced_root_key_agreement(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
    ) -> Result<alloc::boxed::Box<dyn CsimRootKeyAgreement>> {
        Err(Sw(0x6a81))
    }

    /// Commit a 3G root key for this CSIM, respecting SAIP AKA key mappings.
    fn store_csim_root_key(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _key: &[u8; 16],
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Start eHRPD key revision 7 or password-authenticated revision 8.
    fn csim_ehrpd_agreement(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _with_password: bool,
    ) -> Result<alloc::boxed::Box<dyn CsimRootKeyAgreement>> {
        Err(Sw(0x6a81))
    }

    /// Whether the backend implements eHRPD MILENAGE parameter provisioning and AKA.
    fn supports_csim_ehrpd_milenage(&self) -> bool {
        false
    }

    /// Operator parameter and its OP/OPc discriminator (C.S0016-D §3.5.8.16).
    fn csim_ehrpd_operator(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
    ) -> Result<Option<zeroize::Zeroizing<[u8; 17]>>> {
        Ok(None)
    }

    /// Apply staged eHRPD credentials in the CSIM programming transaction.
    fn store_csim_ehrpd(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _key: Option<&[u8; 16]>,
        _operator: Option<&[u8; 17]>,
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Current permanent RKp for this CSIM, including its SAIP AKA key mapping.
    fn csim_root_key(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
    ) -> Result<zeroize::Zeroizing<[u8; 16]>> {
        Err(Sw(0x6a81))
    }

    fn csim_service_key(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _service: CsimService,
    ) -> Result<Option<zeroize::Zeroizing<[u8; 16]>>> {
        Ok(None)
    }

    /// Secret identified by the flow, BAK ID and expiry fields of an EF record.
    fn csim_bak(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _fid: u16,
        _metadata: &[u8],
    ) -> Result<Option<zeroize::Zeroizing<[u8; 16]>>> {
        Ok(None)
    }

    /// Store or erase a BAK in the same transaction as its public EF metadata.
    fn set_csim_bak(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _fid: u16,
        _metadata: &[u8],
        _value: Option<&[u8; 16]>,
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    fn store_csim_service_key(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _service: CsimService,
        _key: &[u8; 16],
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Replace the confirmed SSD in the transaction that processes this command.
    fn store_csim_ssd(&mut self, _iccid: &[u8; 10], _aid: &[u8], _ssd: &[u8; 16]) -> Result<()> {
        Err(Sw(0x6a81))
    }

    fn csim_uak(&mut self, _iccid: &[u8; 10], _aid: &[u8]) -> Result<Option<CsimUak>> {
        Ok(None)
    }

    /// Commit in the same transaction as EF.3GCIK.
    fn confirm_csim_uak(&mut self, _iccid: &[u8; 10], _aid: &[u8], _key: &[u8; 16]) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Authenticate a 3G access challenge. The card stages CK/IK pending CONFIRM_KEYS.
    fn csim_access_aka(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _data: &[u8],
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Authenticate a WLAN EAP-AKA challenge using the selected CSIM's WLAN root key.
    fn csim_wlan_aka(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _data: &[u8],
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Compute the CHAP response with the selected CSIM's packet data credentials.
    fn csim_ip_authentication(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _option: u8,
        _data: &[u8],
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }
}
