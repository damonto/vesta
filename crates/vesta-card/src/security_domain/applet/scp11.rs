//! GlobalPlatform Amendment F §4.7 applet protocol commands.
use super::{Adapter, Command, Result, State, Sw};
use alloc::vec::Vec;
use vesta_profile::ApduTransport;

pub(super) fn is_data_object(p1: u8, p2: u8) -> bool {
    matches!(
        u16::from_be_bytes([p1, p2]),
        0x83 | 0xbf21 | 0xff33 | 0xff34
    )
}

impl Adapter<'_> {
    pub(super) fn process_scp11(
        &self,
        state: &mut State,
        associated: Option<&[u8]>,
        applet: &[u8],
        cmd: &Command<'_>,
        scp11c_occupied: bool,
        transport: ApduTransport,
    ) -> Result<Vec<u8>> {
        let mut view = self.files.scp11_domain(associated).ok_or(Sw::CONDITIONS)?;
        view.application = Some(
            self.files
                .applets()
                .iter()
                .find(|app| app.aid() == applet)
                .ok_or(Sw::CONDITIONS)?,
        );
        let mut backend = self.backend.borrow_mut();
        if cmd.ins == 0xca {
            if !is_data_object(cmd.p1, cmd.p2) {
                return Err(Sw::UNKNOWN);
            }
            let implicit_le = transport == ApduTransport::T0
                && !cmd.extended
                && cmd.le.is_none()
                && !cmd.data.is_empty();
            if cmd.le != Some(256) && !implicit_le {
                return Err(Sw::LENGTH);
            }
            let tag = u16::from_be_bytes([cmd.p1, cmd.p2]);
            state.remaining = backend.get_scp11_data(&view, tag, cmd.data)?.into();
            return Ok(state.next_page());
        }
        if cmd.ins == 0x82 {
            state.session = None;
            state.scp11_domain = None;
            state.aborted = false;
        }
        if let Err(sw) = cmd.check_scp11_length(transport) {
            state.certificates = Default::default();
            return Err(sw);
        }
        if cmd.ins == 0x82 {
            let verified = state.certificates.consume()?;
            if (cmd.p1 | cmd.p2) & 0x80 != 0 {
                return Err(Sw::PARAM);
            }
            let (session, bytes) = backend.start_domain_scp11(
                &view,
                [cmd.p1, cmd.p2],
                verified.as_deref(),
                cmd.data,
            )?;
            if session.is_scp11c() && scp11c_occupied {
                return Err(Sw::CONDITIONS);
            }
            state.session = Some(session);
            state.scp11_domain = Some(view.sd.aid.to_vec());
            return Ok(bytes);
        }
        if state.aborted {
            return Err(Sw(0x6982));
        }
        if matches!(cmd.cla, 0x84..=0x87 | 0xe0..=0xef) {
            let session = state.session.as_mut().ok_or(Sw(0x6982))?;
            let header = [cmd.cla, cmd.ins, cmd.p1, cmd.p2];
            let plain = match session.open_application(header, cmd.data, cmd.extended) {
                Ok(bytes) => bytes,
                Err(sw) => {
                    state.session = None;
                    state.aborted = true;
                    return Err(sw);
                }
            };
            let (bytes, sw) = state.certificates.submit(cmd, &plain, &view, *backend)?;
            return session.protect_response(bytes, sw);
        }
        if state
            .session
            .as_ref()
            .is_some_and(|s| s.current_security_level() & 1 != 0)
        {
            state.aborted = true;
            state.session = None;
            return Err(Sw(0x6982));
        }
        state
            .certificates
            .submit(cmd, cmd.data, &view, *backend)
            .map(|(bytes, _)| bytes)
    }
}
