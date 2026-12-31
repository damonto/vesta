//! Single-card RSP session and command dispatch.
mod authentication;
mod delivery;
mod device_change;
mod installation;
mod notifications;
mod rpm;
mod stage;

#[cfg(feature = "fixture-tools")]
pub use notifications::seed_notification;
pub(crate) use notifications::{management_notification, receipt_number_available};
pub(crate) use rpm::save_metadata;

use crate::crypto::{certificate::X509, ec::PrivateKey};
#[cfg(test)]
use crate::identity::Identity;
use crate::{
    backend::{map_storage_error, Backend},
    der::{end, header, take, wrap},
    download::Download,
    identity::{CardSigner, Server},
};
use stage::Package;
use std::sync::Arc;
use vesta_card::{CardProfile, DownloadTerminal, Result, Sw};

struct Authenticated {
    server: Server,
    signer: Arc<CardSigner>,
}

#[cfg(test)]
impl Authenticated {
    fn primary(id: &Identity) -> Self {
        Self {
            server: id.servers.primary(),
            signer: Arc::clone(id.signers.primary()),
        }
    }
}

struct PreparedDownload {
    key: PrivateKey,
    public: Vec<u8>,
    binding: X509,
}

#[derive(Default)]
pub(crate) struct Session {
    port: Option<u8>,
    challenge: Option<[u8; 16]>,
    authenticated: Option<Authenticated>,
    tx: Vec<u8>,
    server_address: Vec<u8>,
    card_sig: Vec<u8>,
    device_change: Option<vesta_rsp::device_change::Prepared<PrivateKey>>,
    ephemeral: Option<PreparedDownload>,
    download: Option<Download<crate::scp::bsp::Bsp, Package>>,
}

impl Session {
    pub(crate) fn is_active(&self) -> bool {
        self.port.is_some()
    }

    fn profile_server(&self) -> Option<&Server> {
        self.server().filter(|peer| !peer.is_discovery())
    }

    fn server(&self) -> Option<&Server> {
        self.authenticated.as_ref().map(|auth| &auth.server)
    }

    fn signer(&self) -> Result<&CardSigner> {
        self.authenticated
            .as_ref()
            .map(|auth| auth.signer.as_ref())
            .ok_or(Sw::CONDITIONS)
    }

    pub(crate) fn reset_port(&mut self, port: u8) {
        if self.port == Some(port) {
            *self = Self::default();
        }
    }
}

impl Backend<'_> {
    fn route(&mut self, raw: &[u8], terminal: DownloadTerminal<'_>) -> Result<Vec<u8>> {
        let (tag, _, _) = header(raw)?;
        log::debug!(
            "RSP command port={} tag={tag:04X} bytes={}",
            self.port,
            raw.len()
        );
        if tag == 0xbf36 {
            return self.start_download(raw, terminal);
        }
        if matches!(tag, 0xa0..=0xa3 | 0x86..=0x88) {
            return self.continue_download(tag, raw, terminal);
        }
        let mut input = raw;
        let body = take(&mut input)?.value;
        end(input)?;
        match tag {
            0xbf28 | 0xbf2b | 0xbf30 => self.notifications(tag, body),
            0xbf2e => {
                end(body)?;
                *self.session = Session::default();
                let mut c = [0; 16];
                vesta_card::CardBackend::random_bytes(self, &mut c)?;
                self.session.challenge = Some(c);
                self.session.port = Some(self.port);
                Ok(wrap(tag, &wrap(0x80, &c)))
            }
            0xbf38 => self.authenticate(self.identity.ok_or(Sw::CONDITIONS)?, body),
            0xbf4d => self.prepare_device_change(body),
            0xbf60 | 0xbf62 => self.verify_dp_response(tag, body),
            0xbf45 => {
                self.identity.ok_or(Sw::CONDITIONS)?;
                self.verify_dp_response(tag, body)
            }
            0xbf21 => {
                self.identity.ok_or(Sw::CONDITIONS)?;
                self.prepare(body)
            }
            0xbf41 => {
                let reply = vesta_rsp::session::cancel(
                    body,
                    &self.session.tx,
                    self.session.server().map(|s| s.oid()),
                    |input| self.session.signer()?.sign(input),
                )?;
                if reply.discard {
                    *self.session = Session::default();
                }
                Ok(reply.reply)
            }
            _ => Err(Sw::UNKNOWN),
        }
    }
}

impl vesta_card::RspBackend for Backend<'_> {
    fn begin_memory_reset(&mut self, mask: u8) -> Result<()> {
        let result = self.stage_memory_reset(mask);
        self.storage_result(result)
    }

    fn discard_session(&mut self) {
        *self.session = Session::default();
    }

    fn persist_metadata(&mut self, profile: &CardProfile) -> Result<()> {
        self.storage_result(map_storage_error(save_metadata(self.db, profile)))
    }

    fn verify_device_change(
        &mut self,
        card: &mut vesta_card::Card,
        value: &[u8],
    ) -> Result<Vec<u8>> {
        if !vesta_card::RSP_V3 {
            return Err(Sw::UNKNOWN);
        }
        if self.session.port.is_some_and(|port| port != self.port) {
            self.discard_session();
            return Err(Sw::CONDITIONS);
        }
        if self.session.download.is_some() {
            return Err(Sw::CONDITIONS);
        }
        let result = self.confirm_device_change(card, value);
        self.storage_result(result)
    }

    fn load_rpm_package(&mut self, card: &mut vesta_card::Card, value: &[u8]) -> Result<Vec<u8>> {
        if !vesta_card::RSP_V3 {
            return Err(Sw::UNKNOWN);
        }
        let result = self.process_rpm(card, value);
        self.storage_result(result)
    }

    fn exchange(&mut self, raw: &[u8]) -> Result<Vec<u8>> {
        self.exchange_download(raw, DownloadTerminal::default(), self.free_nvm_bytes)
    }

    fn exchange_download(
        &mut self,
        raw: &[u8],
        terminal: DownloadTerminal<'_>,
        free_nvm: u32,
    ) -> Result<Vec<u8>> {
        let lpa_capabilities = terminal.lpa_capabilities;
        log::trace!(
            "RSP exchange port={} session_port={:?} transaction={:02X?} challenge_pending={} authenticated={} prepared={} downloading={} free_nvm={free_nvm} lpa_capabilities={lpa_capabilities:02X}",
            self.port,
            self.session.port,
            self.session.tx,
            self.session.challenge.is_some(),
            self.session.authenticated.is_some(),
            self.session.ephemeral.is_some(),
            self.session.download.is_some(),
        );
        use vesta_rsp::session::{step, Step};
        let action = step(
            raw,
            self.session.port,
            self.port,
            self.session.download.is_some(),
        );
        if action == Step::Unsupported {
            log::debug!("RSP command {:02X?} requires rsp-v3", &raw[..2]);
            return Err(Sw::UNKNOWN);
        }
        self.free_nvm_bytes = free_nvm;
        if action == Step::Discard {
            log::debug!(
                "RSP discarded session on port {:?} after command on port {}",
                self.session.port,
                self.port
            );
            self.discard_session();
            return Err(Sw::CONDITIONS);
        }
        if action == Step::Busy {
            log::debug!(
                "RSP rejected authentication command during active BPP delivery on port {}",
                self.port
            );
            return Err(Sw::CONDITIONS);
        }
        let auth_step = action == Step::Authentication;
        let r = self.route(raw, terminal);
        if let Err(sw) = &r {
            log::debug!(
                "RSP command failed port={} sw={:04X} discard_auth_session={auth_step}",
                self.port,
                sw.0
            );
            if auth_step {
                *self.session = Session::default();
            }
        }
        self.storage_result(r)
    }
}

#[cfg(test)]
mod bpp_failures;
