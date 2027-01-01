use super::Backend;
use crate::storage::access::messaging as message_records;
use crate::storage::fields;
use crate::storage::schema::expect_one;
use vesta_card::{Result, Sw};

impl vesta_card::MessagingBackend for Backend<'_> {
    fn resume_scp81(&mut self, card: &mut vesta_card::Card) -> Result<()> {
        crate::scp::scp81::recovery::restore(&self.tx, card)
    }

    fn process_sms_packet(
        &mut self,
        card: &mut vesta_card::Card,
        iccid: [u8; 10],
        packet: &[u8],
        message: vesta_card::SmsPpDownload<'_>,
        group_aid: Option<&[u8]>,
        status: &mut u16,
    ) -> Result<Vec<u8>> {
        let result = crate::messaging::sms_pp::secured(
            self.tx.store(),
            self,
            card,
            iccid,
            packet,
            message,
            status,
        );
        if let Some(aid) = group_aid.filter(|_| !matches!(result, Err(Sw(0x9300) | Sw(0x6581)))) {
            crate::messaging::sms_pp::finish_group(&self.tx, &iccid, aid, message)?;
        }
        result
    }

    fn process_secured_ussd(
        &mut self,
        card: &mut vesta_card::Card,
        iccid: [u8; 10],
        aid: &[u8],
        data: &[u8],
        status: &mut u16,
    ) -> Result<Vec<u8>> {
        crate::messaging::ussd::receive(self.tx.store(), self, card, iccid, aid, data, status)
    }

    fn process_secured_cat_tp(
        &mut self,
        card: &mut vesta_card::Card,
        iccid: [u8; 10],
        owner: &[u8],
        packet: &[u8],
        response_limit: usize,
    ) -> Result<Vec<u8>> {
        crate::messaging::sms_pp::secured_cat_tp(
            self.tx.store(),
            self,
            card,
            iccid,
            owner,
            packet,
            response_limit,
        )
    }

    fn resume_secured_cat_tp(
        &mut self,
        card: &mut vesta_card::Card,
        command: vesta_card::DeferredCatTpCommand,
    ) -> Result<Vec<u8>> {
        command(card)
    }

    fn replace_push_receipt(
        &mut self,
        iccid: &[u8; 10],
        route: vesta_card::SmsSubmitRoute<'_>,
        packet: &[u8],
    ) -> Result<()> {
        use crate::messaging::sms_pp::submit;
        submit::complete(&self.tx, iccid, false).and_then(|()| {
            submit::queue(
                &self.tx,
                iccid,
                route,
                submit::user_data_limit(route),
                packet,
            )
        })
    }

    fn replace_ussd_receipt(&mut self, iccid: &[u8; 10], aid: &[u8], packet: &[u8]) -> Result<()> {
        crate::messaging::ussd_submit::complete(&self.tx, iccid, aid, false)
            .and_then(|()| crate::messaging::ussd_submit::queue(&self.tx, iccid, aid, packet))
    }

    fn pending_ussd_submit(&mut self, iccid: &[u8; 10], aid: &[u8]) -> Result<Option<Vec<u8>>> {
        crate::messaging::ussd_submit::pending(&self.tx, iccid, aid)
    }

    fn complete_ussd_submit(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        performed: bool,
    ) -> Result<()> {
        crate::messaging::ussd_submit::complete(&self.tx, iccid, aid, performed)
    }

    fn pending_sms_submit(&mut self, iccid: &[u8; 10]) -> Result<Option<Vec<u8>>> {
        crate::messaging::sms_pp::submit::pending(&self.tx, iccid)
    }

    fn complete_sms_submit(&mut self, iccid: &[u8; 10], performed: bool) -> Result<()> {
        crate::messaging::sms_pp::submit::complete(&self.tx, iccid, performed)
    }

    fn receive_cdma_sms(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        kind: vesta_card::CdmaSmsDownload,
        tpdu: &[u8],
    ) -> Result<vesta_profile::PostedEnvelope> {
        let stored = self
            .tx
            .execute(
                message_records::SAVE_CAT_CDMA_SMS,
                fields![iccid, aid, kind as u8, tpdu],
            )
            .and_then(expect_one);
        self.storage(stored)?;
        Ok(vesta_profile::PostedEnvelope {
            success: true,
            data: Vec::new(),
        })
    }

    fn receive_sms_envelope(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        message: vesta_card::SmsPpDownload<'_>,
        toolkit: Option<vesta_card::SmsPpReceiver<'_>>,
    ) -> Result<vesta_card::SmsPpOutcome> {
        let result = crate::messaging::sms_pp::deliver(&self.tx, iccid, aid, message, toolkit);
        result.map(|packet| match packet {
            Some(packet) => vesta_card::SmsPpOutcome::SecuredPacket(packet),
            None => vesta_card::SmsPpOutcome::Reply(Vec::new()),
        })
    }

    fn process_secured_broadcast(
        &mut self,
        card: &mut vesta_card::Card,
        iccid: [u8; 10],
        aid: &[u8],
        page: &[u8; 88],
    ) -> Result<()> {
        crate::messaging::cell_broadcast::secured(self.tx.store(), self, card, iccid, aid, page)
    }

    fn receive_cell_broadcast_part(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        page: &[u8; 88],
        deliver: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        crate::messaging::cell_broadcast::receive(&self.tx, iccid, aid, page, deliver)
    }

    fn update_mms_transfer(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        transfer: vesta_card::MmsTransfer<'_>,
        update: vesta_card::MmsTransferUpdate<'_>,
    ) -> Result<()> {
        crate::messaging::mms::update_transfer(&self.tx, iccid, aid, transfer, update)
    }

    fn next_prose_report(
        &mut self,
        profile: &vesta_card::CardProfile,
        aid: &[u8],
        server: &[u8],
    ) -> Result<Option<vesta_card::ProseUpload>> {
        crate::prose::next(&self.tx, profile, aid, server)
    }

    fn confirm_prose_report(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        server: &[u8],
        row: i64,
    ) -> Result<()> {
        self.effects.report_storage_changed = true;
        crate::prose::confirm(&self.tx, iccid, aid, server, row)
    }

    fn receive_prose_fragment(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        server: &[u8],
        fragment: &[u8],
        last: bool,
    ) -> Result<()> {
        self.effects.report_storage_changed = true;
        crate::prose::receive(
            &self.tx,
            iccid,
            aid,
            server,
            fragment,
            last,
            self.free_nvm_bytes,
        )
    }

    fn receive_mms_notification(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        fragment: &[u8],
        last: bool,
    ) -> Result<()> {
        crate::messaging::mms::receive(&self.tx, iccid, aid, fragment, last)
    }

    fn deliver_cell_broadcast(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        page: &[u8; 88],
    ) -> Result<()> {
        // Bounded native receiver for simulation: retain the latest complete
        // page per USIM. Host::exchange commits delivery before returning 9000.
        let result = self.tx.card_result(self.tx.execute(
            message_records::SAVE_CAT_CELL_BROADCAST,
            fields![iccid.as_slice(), aid, page.as_slice()],
        ));
        result.map(|_| ())
    }
}
