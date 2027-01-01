use super::stage::Package;
use crate::{
    backend::Backend,
    download::{Download, Progress, Reason},
    enterprise::metadata_rejection,
    runtime::personalisation::available_isdp_aid,
};
use vesta_card::{DownloadTerminal, Result, Sw};
use vesta_rsp::provisioning::DeviceCapabilities;

// Bound authenticated StoreMetadata independently of the aggregate card capacity.
const MAX_METADATA_BYTES: usize = 8 * 1024 * 1024;

impl Backend<'_> {
    pub(super) fn start_download(
        &mut self,
        raw: &[u8],
        terminal: DownloadTerminal<'_>,
    ) -> Result<Vec<u8>> {
        log::debug!(
            "BPP start terminal_profile={:02X?} lpa_capabilities={:02X}",
            terminal.profile,
            terminal.lpa_capabilities
        );
        self.identity.ok_or(Sw::CONDITIONS)?;
        let prepared = self.session.ephemeral.take().ok_or(Sw::CONDITIONS)?;
        match Download::start(raw, MAX_METADATA_BYTES, Package::default(), |init| {
            crate::scp::bsp::start(
                init,
                &self.session.tx,
                &prepared.key,
                &prepared.public,
                &prepared.binding,
                &self.eid,
            )
        }) {
            Ok(download) => self.session.download = Some(download),
            Err(reason) => return self.failure(None, 0, reason),
        }
        Ok(vec![])
    }

    pub(super) fn continue_download(
        &mut self,
        tag: u16,
        raw: &[u8],
        terminal: DownloadTerminal<'_>,
    ) -> Result<Vec<u8>> {
        let id = self.identity.ok_or(Sw::CONDITIONS)?;
        let download = self.session.download.as_mut().ok_or(Sw::CONDITIONS)?;
        let command = download.command(tag).ok_or(Sw::CONDITIONS)?;
        match download.push(raw, self.free_nvm_bytes as usize) {
            Err(reason) => {
                let iccid = download.known_iccid();
                self.failure(iccid, command, reason)
            }
            Ok(Progress::Configured) => {
                // §5.5.2. The host holds the card lock and all ports share one RSP
                // session. Dropping an incomplete download releases its ISD-P.
                let Some(aid) = self
                    .tx
                    .card_result(available_isdp_aid(&self.tx, 0, |_| true))?
                else {
                    return self.failure(None, command, Reason::InsufficientMemory);
                };
                download.assign_isdp(aid).map_err(|_| Sw::CONDITIONS)?;
                log::debug!(
                    "BPP ConfigureISDP accepted port={} isdp_aid={aid:02X?}",
                    self.port
                );
                Ok(vec![])
            }
            Ok(Progress::Metadata(data)) => {
                let iccid = data.iccid;
                let capabilities = DeviceCapabilities::from_terminal(terminal.lpa_capabilities);
                match metadata_rejection(&self.tx, data, capabilities)? {
                    Some(reason) => self.failure(Some(iccid), 2, reason),
                    None => {
                        log::debug!(
                            "BPP StoreMetadata accepted port={} iccid={iccid:02X?} class={} provider={:?} name={:?}",
                            self.port,
                            data.class,
                            data.provider,
                            data.name,
                        );
                        Ok(vec![])
                    }
                }
            }
            Ok(Progress::Complete(aid, data, der)) => {
                log::debug!(
                    "BPP LoadProfileElements complete port={} isdp_aid={aid:02X?} iccid={:02X?} profile_bytes={}",
                    self.port,
                    data.iccid,
                    der.len(),
                );
                self.install_staged(id, aid, *data, der, terminal)
            }
            Ok(Progress::More) => Ok(vec![]),
        }
    }
}
