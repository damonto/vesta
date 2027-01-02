//! Recover a modem that keeps denying Remote UIM after a lost proxy session.
use super::{local, wire, Progress, Transport};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

const WDS: u8 = 0x01;
const GET_PACKET_STATUS: u16 = 0x0022;
const DISCONNECTED: u8 = 1;
const DMS: u8 = 0x02;
const GET_MODE: u16 = 0x002d;
const SET_MODE: u16 = 0x002e;
const ONLINE: u8 = 0;
const OFFLINE: u8 = 3;
const RESET: u8 = 4;

#[derive(Default)]
pub(super) struct Recovery {
    armed: bool,
    denials: u8,
    transaction: u16,
}

impl Recovery {
    // An accepted offer alone doesn't establish that we served this modem.
    // A supervisor restarting us after a reset must start disarmed.
    pub(super) fn record(&mut self, progress: Progress) -> bool {
        if progress == Progress::Activated {
            self.armed = true;
        }
        if !self.armed || progress != Progress::OfferDenied {
            self.denials = 0;
            return false;
        }
        self.denials += 1;
        if self.denials < 3 {
            return false;
        }
        self.denials = 0;
        true
    }

    pub(super) fn observe(
        &mut self,
        progress: Progress,
        device: &str,
        server: &local::Server,
        stop: &AtomicBool,
    ) -> io::Result<()> {
        if !self.record(progress) {
            return Ok(());
        }
        let open = |service| Transport::proxy(device, service);
        match self.reset_if_idle(stop, || server.same_device(), open) {
            Ok(true) => {
                return Err(io::Error::other(format!(
                    "Modem reset requested on {device}, rediscover the modem before restarting"
                )))
            }
            Ok(false) => (),
            Err(error) => eprintln!("Remote UIM recovery on {device}: {error}"),
        }
        Ok(())
    }

    pub(super) fn reset_if_idle(
        &mut self,
        stop: &AtomicBool,
        same_device: impl Fn() -> bool,
        open: impl Fn(u8) -> io::Result<Transport>,
    ) -> io::Result<bool> {
        let allowed = || !stop.load(Ordering::Relaxed) && same_device();
        if !allowed() {
            return Ok(false);
        }
        // Require positive replies from both services. Check the operating
        // mode last, on the same DMS client that will issue the reset.
        let disconnected = self.reports(&mut open(WDS)?, GET_PACKET_STATUS, &[DISCONNECTED])?;
        if !disconnected || !allowed() {
            return Ok(false);
        }
        let mut dms = open(DMS)?;
        if !self.reports(&mut dms, GET_MODE, &[ONLINE])? || !allowed() {
            return Ok(false);
        }

        // Never replay a mode change on a lost reply. A rejected offline
        // request did not give us ownership of the modem's offline state.
        self.armed = false;
        eprintln!("Remote UIM offer denied three times (0x0052), resetting modem");
        let reset = match self.set_mode(&mut dms, OFFLINE) {
            Err(error @ wire::ReplyError::Rejected(_)) => return Err(error.into()),
            Err(wire::ReplyError::Io(error)) => Err(error),
            Ok(()) if !allowed() => Err(io::Error::other("modem reset cancelled")),
            Ok(()) => self.set_mode(&mut dms, RESET).map_err(io::Error::from),
        };
        if let Err(error) = reset {
            if let Err(restore) = self.restore_online(dms, same_device, open) {
                eprintln!("Failed to restore modem online mode: {restore}");
            }
            return Err(error);
        }
        Ok(true)
    }

    fn restore_online(
        &mut self,
        mut dms: Transport,
        same_device: impl Fn() -> bool,
        open: impl Fn(u8) -> io::Result<Transport>,
    ) -> io::Result<()> {
        if !same_device() {
            return Ok(());
        }
        // Going offline can invalidate the DMS client. Only the compensating
        // mode check may reconnect. Never replay the reset request.
        let offline = match self.reports(&mut dms, GET_MODE, &[OFFLINE]) {
            Err(_) if same_device() => {
                drop(dms);
                dms = open(DMS)?;
                self.reports(&mut dms, GET_MODE, &[OFFLINE])?
            }
            result => result?,
        };
        if offline && same_device() {
            self.set_mode(&mut dms, ONLINE)?;
        }
        Ok(())
    }

    fn reports(
        &mut self,
        client: &mut Transport,
        message: u16,
        expected: &[u8],
    ) -> io::Result<bool> {
        let reply = client.request(&mut self.transaction, message, &[])?;
        Ok(wire::field(&reply, 1)? == expected)
    }

    fn set_mode(&mut self, dms: &mut Transport, mode: u8) -> Result<(), wire::ReplyError> {
        dms.request(&mut self.transaction, SET_MODE, &[1, 1, 0, mode])?;
        Ok(())
    }
}
