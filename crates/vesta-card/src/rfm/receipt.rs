//! TS 102 226 early-response delivery across APDU and proactive transfers.
use super::{Card, Result, Vec};

/// The transfer whose final acknowledgement can release the retained script.
#[derive(PartialEq, Eq)]
pub(crate) enum ReceiptSource {
    Sms,
    Ussd(Vec<u8>),
    CatTp,
}

impl Card {
    /// Bind a waiting OTA continuation to the exact data of the outgoing ENVELOPE response.
    pub fn expect_direct_receipt(&mut self, packet: &[u8]) {
        if let Some(tail) = self.port.channels.receipt_tail() {
            tail.direct = Some(packet.into());
        }
    }

    /// Abandon a direct receipt interrupted by the terminal or its transport.
    pub fn interrupt_direct_receipt(&mut self) {
        if self
            .port
            .channels
            .receipt_tail()
            .is_some_and(|tail| tail.direct.is_some())
        {
            self.cancel_receipt_tail();
        }
    }

    fn cancel_receipt_tail(&mut self) {
        if self.port.channels.file_receipt.is_some() {
            self.finish_file_receipt_interruption();
        } else {
            self.port.channels.discard_remote();
        }
    }

    /// A completed APDU can contain only part of the PoR. Ignore status-only
    /// length negotiation. Release the continuation only for the entire packet.
    pub fn direct_receipt_delivered(&mut self, response: &[u8]) -> bool {
        let Some(remaining) = self
            .port
            .channels
            .receipt_tail()
            .and_then(|tail| tail.direct.as_mut())
        else {
            return false;
        };
        let [data @ .., sw1, _] = response else {
            return false;
        };
        if data.is_empty() && matches!(sw1, 0x61..=0x63 | 0x6c | 0x91 | 0x9f) {
            return false;
        }
        if !data.is_empty() && remaining.starts_with(data) {
            remaining.drain(..data.len());
            if remaining.is_empty() && matches!(sw1, 0x90..=0x91) {
                return true;
            }
            if !remaining.is_empty() && *sw1 == 0x61 {
                return false;
            }
        }
        self.cancel_receipt_tail();
        false
    }

    pub(crate) fn complete_early_receipt(
        &mut self,
        bearer: ReceiptSource,
        iccid: &[u8; 10],
        performed: bool,
        backend: &mut dyn crate::CardBackend,
    ) -> Result<()> {
        if self.port.channels.receipt_tail().is_none_or(|tail| {
            &tail.iccid != iccid || tail.bearer != bearer || tail.direct.is_some()
        }) {
            return Ok(());
        }
        if performed
            && match bearer {
                ReceiptSource::CatTp => false,
                ReceiptSource::Sms => backend.pending_sms_submit(iccid)?.is_some(),
                ReceiptSource::Ussd(aid) => backend.pending_ussd_submit(iccid, &aid)?.is_some(),
            }
        {
            return Ok(()); // Other segments still await delivery.
        }
        self.finish_receipt_tail(
            performed
                && self
                    .active_profile()
                    .is_some_and(|p| p.wire_iccid() == *iccid),
            backend,
        );
        Ok(())
    }

    /// Run the tail in a new card transaction after the transport delivered the
    /// final response. A reset or abandoned transfer drops this volatile script.
    pub fn finish_direct_receipt(&mut self, backend: &mut dyn crate::CardBackend) {
        if self
            .port
            .channels
            .receipt_tail()
            .is_some_and(|tail| tail.direct.as_deref() == Some(&[]))
        {
            self.finish_receipt_tail(true, backend);
        }
    }

    pub(crate) fn waiting_for_cat_tp_receipt(&mut self) -> bool {
        self.port
            .channels
            .receipt_tail()
            .is_some_and(|tail| tail.bearer == ReceiptSource::CatTp)
    }

    pub(crate) fn finish_receipt_tail(
        &mut self,
        performed: bool,
        backend: &mut dyn crate::CardBackend,
    ) {
        if let Some(tail) = self.port.channels.file_receipt.take() {
            self.finish_file_receipt(*tail, performed);
            return;
        }
        self.finish_ram_receipt(performed, backend);
    }

    /// Bind the SMS-DELIVER-REPORT data returned to the terminal.
    pub fn expect_direct_sms_receipt(&mut self, packet: &[u8]) {
        self.expect_direct_receipt(packet);
    }

    /// Cancel an abandoned direct SMS response.
    pub fn interrupt_direct_sms(&mut self) {
        self.interrupt_direct_receipt();
    }

    /// Record delivery of a direct SMS response fragment.
    pub fn direct_sms_delivered(&mut self, response: &[u8]) -> bool {
        self.direct_receipt_delivered(response)
    }

    /// Resume a script after the entire direct SMS response was delivered.
    pub fn finish_direct_sms(&mut self, backend: &mut dyn crate::CardBackend) {
        self.finish_direct_receipt(backend);
    }
}
