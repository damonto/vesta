use super::{CardProfile, Handler, Result};

impl vesta_card::NetworkBackend for Handler<'_> {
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
        self.storage_result(crate::aka::classic_sim::binding(self.db, iccid))
    }

    fn authenticate_naa(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        context: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        self.storage_result(crate::aka::authenticate(
            self.db, profile, aid, context, data,
        ))
    }

    fn authenticate_gba(
        &mut self,
        profile: &mut CardProfile,
        aid: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        self.storage_result(crate::aka::gba::authenticate(self.db, profile, aid, data))
    }

    fn authenticate_mbms(
        &mut self,
        profile: &mut CardProfile,
        aid: &[u8],
        request: &[u8],
    ) -> Result<Vec<u8>> {
        self.storage_result(crate::aka::mbms::authenticate(
            self.db, profile, aid, request,
        ))
    }

    fn gba_endpoints(&mut self, profile: &CardProfile) -> Result<Vec<Vec<u8>>> {
        self.storage_result(crate::aka::gba::local::master::endpoints(self.db, profile))
    }

    fn gba_begin_connection(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        request: &[u8],
    ) -> Result<vesta_card::EstablishedConnection> {
        self.storage_result(crate::aka::gba::local::connection::begin(
            self.db, profile, aid, request,
        ))
    }

    fn gba_master_live(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        id: &[u8; 16],
    ) -> Result<bool> {
        self.storage_result(crate::aka::gba::local::connection::live(
            self.db, profile, aid, id,
        ))
    }

    fn manage_gba_sa(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        procedure: u8,
        request: &[u8],
    ) -> Result<Vec<u8>> {
        self.storage_result(crate::aka::gba::local::master::manage(
            self.db, profile, aid, procedure, request,
        ))
    }

    fn authenticate_gba_local(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        data: &[u8],
    ) -> Result<Vec<u8>> {
        self.storage_result(crate::aka::gba::local::authenticate(
            self.db, profile, aid, data,
        ))
    }
}
