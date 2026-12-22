//! Inner SCP03 for GP Amendment B §3.3.3.2 (HTTP) and TS 102 226 §10.2 (RAM).
//! A TCP connection or a volatile RAM script chain owns the session. Its target
//! and APDU key owner may differ from the SD that authenticated the transport.
use super::{keys, AraSession, CardBackend, CardProfile, Command, Result, SecurityDomain, Sw, Vec};

#[derive(Default)]
pub(crate) struct InnerChannel {
    target: Vec<u8>,
    owner: Vec<u8>,
    session: Option<AraSession>,
}

impl InnerChannel {
    pub(crate) fn bind(&mut self, target: &[u8], owner: &[u8]) {
        if self.target != target || self.owner != owner {
            self.session = None;
            self.target = target.into();
            self.owner = owner.into();
        }
    }

    pub(crate) fn owner(&self) -> &[u8] {
        &self.owner
    }

    pub(crate) fn take_session(&mut self) -> Option<AraSession> {
        self.session.take()
    }

    pub(crate) fn retain(&mut self, session: AraSession) {
        self.session = Some(session);
    }

    pub(crate) fn initialize(
        &mut self,
        owner: &SecurityDomain<'_>,
        profile: &CardProfile,
        cmd: &Command<'_>,
        backend: &mut dyn CardBackend,
    ) -> Result<Vec<u8>> {
        self.session = None;
        if cmd.p2 != 0 {
            return Err(Sw::PARAM);
        }
        let (session, reply) = keys::start(owner, &profile.wire_iccid(), cmd, backend)?;
        self.session = Some(session);
        Ok(reply)
    }
}

impl CardProfile {
    /// Which SD, if any, must authenticate APDUs independently of TLS?
    pub(crate) fn http_key_owner<'a>(
        &'a self,
        target: &SecurityDomain<'a>,
        tls_domain: &[u8],
        backend: &mut dyn CardBackend,
    ) -> Result<Option<&'a [u8]>> {
        if target.aid == tls_domain {
            return Ok(None);
        }
        let iccid = self.wire_iccid();
        let managed = backend.managed_key_versions(&iccid, target.aid)?;
        let has_psk = target
            .key_information()
            .map_err(|_| Sw::DATA)?
            .iter()
            .any(|info| target.scp81_psk(info[1], info[0]).is_some());
        if has_psk
            || target.initial_scp03_keyset(0, &managed).is_some()
            || !backend
                .stored_domain_keysets(&iccid, target.aid)?
                .is_empty()
            || (1..=15).any(|v| !managed.contains(&v) && target.scp80_keyset(v).is_some())
            || backend
                .transport_key_slots(&iccid, target.aid)?
                .iter()
                .any(|(_, _, slots)| slots & 2 != 0)
        {
            return Ok(Some(target.aid));
        }
        let issuer = self.image.security_domains().next().ok_or(Sw::CONDITIONS)?;
        let parent = target.parent.unwrap_or(issuer.aid);
        Ok((parent != tls_domain).then_some(parent))
    }
}
