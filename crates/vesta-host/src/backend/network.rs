use super::{sql, Backend};
use crate::storage::schema::expect_one;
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
        self.storage_result(crate::aka::classic_sim::binding(self.db, iccid))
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
        use rusqlite::{params, OptionalExtension};
        use vesta_card::{EapSimReauth, EapSimState};
        let permanent = self.eap_sim_identity(profile, aid, df, key_reference)?;
        let saved = self
            .db
            .query_row(
                "SELECT pseudonym,reauth_identity,master_key,counter FROM eap_sim_state
             WHERE iccid=? AND aid=? AND df=? AND key_reference=? AND permanent=?",
                params![profile.wire_iccid(), aid, df, key_reference, permanent],
                |r| {
                    Ok(EapSimState {
                        pseudonym: r.get(0)?,
                        reauth: match r.get(1)? {
                            Some(identity) => Some(EapSimReauth {
                                identity,
                                mk: r.get(2)?,
                                counter: r.get(3)?,
                            }),
                            None => None,
                        },
                    })
                },
            )
            .optional();
        self.storage_result(sql(saved))
            .map(Option::unwrap_or_default)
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
        let reauth = state.reauth.as_ref();
        let write = self.db.execute(
            "INSERT INTO eap_sim_state
                (iccid,aid,df,key_reference,permanent,pseudonym,reauth_identity,master_key,counter)
             VALUES (?,?,?,?,?,?,?,?,?)
             ON CONFLICT(iccid,aid,df,key_reference) DO UPDATE SET permanent=excluded.permanent,
                pseudonym=excluded.pseudonym, reauth_identity=excluded.reauth_identity,
                master_key=excluded.master_key, counter=excluded.counter",
            rusqlite::params![
                profile.wire_iccid(),
                aid,
                df,
                key_reference,
                permanent,
                state.pseudonym,
                reauth.map(|v| &v.identity),
                reauth.map(|v| &v.mk),
                reauth.map(|v| v.counter)
            ],
        );
        self.storage_result(sql(write.and_then(expect_one)))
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
        self.storage_result(crate::aka::authenticate(
            self.db, profile, aid, context, data,
        ))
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
