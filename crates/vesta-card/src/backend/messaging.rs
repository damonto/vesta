use crate::{
    Card, CardProfile, CdmaSmsDownload, DeferredCatTpCommand, MmsTransfer, MmsTransferUpdate,
    ProseUpload, Result, SmsPpDownload, SmsPpOutcome, SmsPpReceiver, SmsSubmitRoute, Sw,
};
use alloc::vec::Vec;

/// Terminal messaging, OTA delivery and its persistent receipts.
pub trait MessagingBackend {
    /// Resume persisted requests after the terminal supplies its facilities.
    fn resume_scp81(&mut self, _card: &mut Card) -> Result<()> {
        Ok(())
    }

    /// Process a secured download and set its RP acknowledgement status. For a
    /// reassembled packet, group_aid identifies the namespace of the prior segments.
    fn process_sms_packet(
        &mut self,
        _card: &mut Card,
        _iccid: [u8; 10],
        _packet: &[u8],
        _message: SmsPpDownload<'_>,
        _group_aid: Option<&[u8]>,
        _status: &mut u16,
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// TS 31.115 §6: reassemble and authenticate a USSD string starting at
    /// its PFI. The reply is the USSD string for the return-result component.
    fn process_secured_ussd(
        &mut self,
        _card: &mut Card,
        _iccid: [u8; 10],
        _aid: &[u8],
        _data: &[u8],
        _status: &mut u16,
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Handle a complete TS 102 225 packet received by the application that opened the link.
    fn process_secured_cat_tp(
        &mut self,
        _card: &mut Card,
        _iccid: [u8; 10],
        _owner: &[u8],
        _packet: &[u8],
        _response_limit: usize,
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Run a previously accepted CAT-TP packet in the current APDU transaction.
    fn resume_secured_cat_tp(
        &mut self,
        card: &mut Card,
        command: DeferredCatTpCommand,
    ) -> Result<Vec<u8>> {
        command(card)
    }

    /// Atomically replace the interrupted PUSH receipt reserved on this profile.
    fn replace_push_receipt(
        &mut self,
        _iccid: &[u8; 10],
        _route: SmsSubmitRoute<'_>,
        _packet: &[u8],
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Replace the reserved fallback response after a suspended USSD command completes.
    fn replace_ussd_receipt(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _packet: &[u8],
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Retrieve the next SEND USSD segment for the selected network application.
    fn pending_ussd_submit(&mut self, _iccid: &[u8; 10], _aid: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn complete_ussd_submit(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _performed: bool,
    ) -> Result<()> {
        Err(Sw::CONDITIONS)
    }

    /// Retrieve the oldest SEND SHORT MESSAGE command awaiting terminal confirmation.
    fn pending_sms_submit(&mut self, _iccid: &[u8; 10]) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    fn complete_sms_submit(&mut self, _iccid: &[u8; 10], _performed: bool) -> Result<()> {
        Ok(())
    }

    /// C.S0035-B §7.1: pass the complete CATPT TPDU to the receiving CSIM.
    /// Only a point-to-point delivery can return acknowledgement data.
    fn receive_cdma_sms(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _kind: CdmaSmsDownload,
        _tpdu: &[u8],
    ) -> Result<vesta_profile::PostedEnvelope> {
        Err(Sw(0x6a81))
    }

    /// Resolve multipart routing from the first numbered segment, even when
    /// it arrives last. A secured packet goes back through the card's SCP80 receiver.
    fn receive_sms_envelope(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        message: SmsPpDownload<'_>,
        toolkit: Option<SmsPpReceiver<'_>>,
    ) -> Result<SmsPpOutcome> {
        if message.from_record && toolkit.is_none() {
            Ok(SmsPpOutcome::Reply(Vec::new()))
        } else {
            Err(Sw(0x6a81))
        }
    }

    /// Process a TS 31.115 §5 command after assembling all broadcast pages.
    fn process_secured_broadcast(
        &mut self,
        _card: &mut Card,
        _iccid: [u8; 10],
        _aid: &[u8],
        _page: &[u8; 88],
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Stage a multi-page SMS-CB download. Retire its pages after the callback accepts
    /// the complete six-octet header and message body (TS 31.130 §6.2).
    fn receive_cell_broadcast_part(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _page: &[u8; 88],
        _deliver: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Open an authenticated PC3ch exchange for the next stored report.
    fn next_prose_report(
        &mut self,
        _profile: &CardProfile,
        _aid: &[u8],
        _server: &[u8],
    ) -> Result<Option<ProseUpload>> {
        Ok(None)
    }

    /// Called only after a matching CTF response in the authenticated session.
    fn confirm_prose_report(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _server: &[u8],
        _row: i64,
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Durably collect a TS 31.111 ProSe report for its configured CTF.
    fn receive_prose_fragment(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _server: &[u8],
        _fragment: &[u8],
        _last: bool,
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Receive one MM1_notification.REQ fragment. Last Envelope publishes the complete message.
    fn receive_mms_notification(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _fragment: &[u8],
        _last: bool,
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Associate a performed proactive MMS request with its subsequent transfer report.
    fn update_mms_transfer(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _transfer: MmsTransfer<'_>,
        _update: MmsTransferUpdate<'_>,
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Deliver one GSM-format page to the platform's native CAT receiver.
    /// A busy receiver may decline delivery with 9300 so the terminal can retry.
    fn deliver_cell_broadcast(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _page: &[u8; 88],
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }
}
