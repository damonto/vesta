//! TS 102 226 §5.2.1.2, suspending scripts until the active proactive session ends.
use super::ReceiptSource;
use super::{expanded, Card, OtaApplication, OtaOrigin, OtaTarget, Result, Sw, Vec};
use crate::{CardBackend, PushReceipt};
use zeroize::Zeroize;

pub(crate) struct SuspendedScript {
    iccid: [u8; 10],
    origin: OtaOrigin,
    domain: Vec<u8>,
    instance: Option<Vec<u8>>,
    script: Vec<u8>,
    budget: usize,
    receipt: Option<(ReceiptSource, PushReceipt)>,
}

impl<'a> OtaTarget<'a> {
    pub(crate) fn rfm_aid(&self) -> Option<&'a [u8]> {
        match &self.application {
            OtaApplication::FileManagement(app) => Some(app.aid),
            OtaApplication::ApplicationManagement => None,
        }
    }
}

impl SuspendedScript {
    pub(crate) fn uses_rfm(&self, aid: &[u8]) -> bool {
        self.instance.as_deref() == Some(aid)
    }
}

impl Drop for SuspendedScript {
    fn drop(&mut self) {
        self.script.zeroize();
    }
}

/// TS 102 226 tables 5.13 and 5.13a, following the script's length encoding.
pub fn suspension_error_response(script: &[u8]) -> &'static [u8] {
    if script.first() == Some(&0xae) {
        &[0xaf, 0x80, 0x81, 1, 1, 0, 0]
    } else {
        &[0xab, 6, 0x80, 1, 1, 0x81, 1, 1]
    }
}

impl Card {
    /// Execute a verified packet that requests no response from the remote application.
    pub fn execute_unacknowledged_ota(
        &mut self,
        origin: impl Into<OtaOrigin>,
        script: &[u8],
        budget: usize,
        backend: &mut dyn CardBackend,
    ) -> Result<()> {
        let origin = origin.into();
        if self.suspend_unacknowledged_script(origin, script, budget)? {
            return Ok(());
        }
        self.execute_ota_script_with(origin, script, budget, backend)
            .map(drop)
    }

    pub(super) fn suspend_unacknowledged_script(
        &mut self,
        origin: OtaOrigin,
        script: &[u8],
        budget: usize,
    ) -> Result<bool> {
        self.suspend_script(origin, script, budget, || None)
    }

    /// Reserve a script and a callback for its delayed SMS-SUBMIT response.
    /// The caller persists a suspension-error receipt before acknowledging the packet.
    pub fn suspend_ota_for_sms_submit(
        &mut self,
        origin: impl Into<OtaOrigin>,
        script: &[u8],
        budget: usize,
        receipt: impl FnOnce() -> PushReceipt,
    ) -> Result<bool> {
        self.suspend_script(origin.into(), script, budget, || {
            Some((ReceiptSource::Sms, receipt()))
        })
    }

    /// Retain a synchronous USSD request until the terminal can receive its later PoR.
    pub fn suspend_ota_for_ussd(
        &mut self,
        origin: OtaOrigin,
        script: &[u8],
        budget: usize,
        aid: &[u8],
        receipt: impl FnOnce() -> PushReceipt,
    ) -> Result<bool> {
        if self.ussd_submit_recipient() != Some(aid) {
            return Ok(false);
        }
        self.suspend_script(origin, script, budget, || {
            Some((ReceiptSource::Ussd(aid.into()), receipt()))
        })
    }

    fn suspend_script(
        &mut self,
        origin: OtaOrigin,
        script: &[u8],
        budget: usize,
        receipt: impl FnOnce() -> Option<(ReceiptSource, PushReceipt)>,
    ) -> Result<bool> {
        let Some((iccid, target)) = self.suspension_owner(origin.tar, script)? else {
            return Ok(false);
        };
        self.port.suspended_ota = Some(SuspendedScript {
            iccid,
            origin,
            domain: target.domain.aid.to_vec(),
            instance: target.rfm_aid().map(Vec::from),
            receipt: receipt(),
            script: script.into(),
            budget,
        });
        Ok(true)
    }

    pub(crate) fn suspension_owner(
        &self,
        tar: [u8; 3],
        script: &[u8],
    ) -> Result<Option<([u8; 10], OtaTarget<'_>)>> {
        if !self.proactive_pending() {
            return Ok(None);
        }
        let Some(request) = expanded::suspension_request(tar, script) else {
            return Ok(None);
        };
        let profile = self.active_profile().ok_or(Sw::NOT_FOUND)?;
        let target = profile.ota_target(tar)?;
        if let expanded::Suspension::AfterChain(kind) = request {
            if !self.port.channels.chain_available(&target, kind) {
                return Ok(None);
            }
        }
        if !self.powered || self.port.terminated {
            return Err(Sw::CONDITIONS);
        }
        if self.remote_script_busy() || script.len() > usize::from(u16::MAX) {
            return Ok(None);
        }
        Ok(Some((profile.wire_iccid(), target)))
    }

    pub(crate) fn remote_script_busy(&self) -> bool {
        self.port.suspended_ota.is_some()
            || self.cat_tp_script_suspended()
            || self.port.channels.awaiting_receipt()
    }

    pub(crate) fn resume_suspended_ota(&mut self, backend: &mut dyn CardBackend) -> Result<()> {
        if self.proactive_pending() {
            return Ok(());
        }
        let Some(mut pending) = self.port.suspended_ota.take() else {
            return Ok(());
        };
        if self.active_profile().is_some_and(|p| {
            p.wire_iccid() == pending.iccid
                && p.ota_target(pending.origin.tar).is_ok_and(|target| {
                    target.domain.aid == pending.domain
                        && target.rfm_aid() == pending.instance.as_deref()
                })
        }) {
            let (source, deliver) = pending.receipt.take().unzip();
            match self.execute_ota(
                pending.origin,
                &pending.script,
                pending.budget,
                backend,
                source,
            ) {
                Ok(data) => {
                    if let Some(deliver) = deliver {
                        deliver(backend, &data)?;
                    }
                }
                Err(sw @ Sw(0x6581)) => return Err(sw),
                // If the owner is no longer available, retain the fallback receipt.
                Err(_) => (),
            }
        }
        Ok(())
    }
}
