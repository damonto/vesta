use super::Backend;
use crate::storage::access::credentials::EapSimBinding;
use vesta_card::{CardProfile, GsmDiallingNumber, Result, Sw};

impl vesta_card::NetworkBackend for Backend<'_> {
    fn matches_gsm_bdn(
        &mut self,
        iccid: &[u8; 10],
        method: u8,
        ss: bool,
        stored: GsmDiallingNumber<'_>,
        requested: GsmDiallingNumber<'_>,
    ) -> Result<bool> {
        self.identity
            .ok_or(Sw::CONDITIONS)?
            .bdn
            .matches(iccid, None, method, ss, stored, requested)
    }

    fn matches_usim_bdn(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        method: u8,
        ss: bool,
        stored: GsmDiallingNumber<'_>,
        requested: GsmDiallingNumber<'_>,
    ) -> Result<bool> {
        self.identity.ok_or(Sw::CONDITIONS)?.bdn.matches(
            iccid,
            Some(aid),
            method,
            ss,
            stored,
            requested,
        )
    }

    fn get_identity(&mut self, profile: &CardProfile, aid: &[u8], context: u8) -> Result<Vec<u8>> {
        crate::suci::identity(&profile.image, aid, context)
    }

    fn format_applet_identity(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        context: u8,
        result: Vec<u8>,
    ) -> Result<Vec<u8>> {
        crate::suci::applet_identity(&profile.image, aid, context, result)
    }

    fn classic_sim_aka_aid(&mut self, iccid: &[u8; 10]) -> Result<Option<Vec<u8>>> {
        crate::aka::classic_sim::binding(&self.tx, iccid)
    }

    fn eap_sim_identity(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        df: u16,
        key_reference: u8,
    ) -> Result<Vec<u8>> {
        self.identity.ok_or(Sw(0x6a81))?.eap.sim_identity(
            &profile.wire_iccid(),
            aid,
            df,
            key_reference,
        )
    }

    fn eap_sim_state(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        df: u16,
        key_reference: u8,
    ) -> Result<vesta_card::EapSimState> {
        let permanent = self.eap_sim_identity(profile, aid, df, key_reference)?;
        let binding = EapSimBinding {
            iccid: profile.wire_iccid(),
            aid,
            df,
            key_reference,
            permanent: &permanent,
        };
        self.storage(self.tx.eap_sim_state(binding))
    }

    fn save_eap_sim_state(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        df: u16,
        key_reference: u8,
        state: &vesta_card::EapSimState,
    ) -> Result<()> {
        let permanent = self.eap_sim_identity(profile, aid, df, key_reference)?;
        let binding = EapSimBinding {
            iccid: profile.wire_iccid(),
            aid,
            df,
            key_reference,
            permanent: &permanent,
        };
        self.storage(self.tx.save_eap_sim_state(binding, state))
    }

    fn authenticate_eap(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        df: u16,
        method: &[u8],
        key_reference: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        if method != [4] {
            return Err(Sw(0x6a81));
        }
        self.identity.ok_or(Sw(0x6a81))?.eap.authenticate_md5(
            &profile.wire_iccid(),
            aid,
            df,
            key_reference,
            data,
        )
    }

    fn authenticate_naa(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        context: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        crate::aka::authenticate(&self.tx, profile, aid, context, data)
    }

    fn authenticate_isim_digest(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        realm: &[u8],
        nonce: &[u8],
        cnonce: &[u8],
    ) -> Result<vesta_card::IsimDigestResponse> {
        self.identity.ok_or(Sw(0x9864))?.isim_digest.authenticate(
            &profile.wire_iccid(),
            aid,
            realm,
            nonce,
            cnonce,
        )
    }

    fn authenticate_gba(
        &mut self,
        profile: &mut CardProfile,
        aid: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        crate::aka::gba::authenticate(&self.tx, profile, aid, data)
    }

    fn authenticate_mbms(
        &mut self,
        profile: &mut CardProfile,
        aid: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>> {
        crate::aka::mbms::authenticate(&self.tx, profile, aid, request)
    }

    fn gba_endpoints(&mut self, profile: &CardProfile) -> Result<Vec<Vec<u8>>> {
        crate::aka::gba::local::master::endpoints(&self.tx, profile)
    }

    fn gba_begin_connection(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        request: &[u8],
    ) -> Result<vesta_card::EstablishedConnection> {
        crate::aka::gba::local::connection::begin(&self.tx, profile, aid, request)
    }

    fn gba_master_live(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        id: &[u8; 16],
    ) -> Result<bool> {
        crate::aka::gba::local::connection::live(&self.tx, profile, aid, id)
    }

    fn manage_gba_sa(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        procedure: u8,
        request: &[u8],
    ) -> Result<Vec<u8>> {
        crate::aka::gba::local::master::manage(&self.tx, profile, aid, procedure, request)
    }

    fn authenticate_gba_local(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        crate::aka::gba::local::authenticate(&self.tx, profile, aid, data)
    }
}
