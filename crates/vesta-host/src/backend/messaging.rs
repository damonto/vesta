use super::{sql, Backend};
use crate::storage::schema::expect_one;
use rusqlite::params;
use vesta_card::{Result, Sw};

impl vesta_card::MessagingBackend for Backend<'_> {
    fn resume_scp81(&mut self, card: &mut vesta_card::Card) -> Result<()> {
        let result = crate::scp::scp81::recovery::restore(self.db, card);
        self.storage_result(result)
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
        let result =
            crate::messaging::sms_pp::secured(self.db, self, card, iccid, packet, message, status);
        if let Some(aid) = group_aid.filter(|_| !matches!(result, Err(Sw(0x9300) | Sw(0x6581)))) {
            self.storage_result(crate::messaging::sms_pp::finish_group(
                self.db, &iccid, aid, message,
            ))?;
        }
        self.storage_result(result)
    }

    fn process_secured_ussd(
        &mut self,
        card: &mut vesta_card::Card,
        iccid: [u8; 10],
        aid: &[u8],
        data: &[u8],
        status: &mut u16,
    ) -> Result<Vec<u8>> {
        let result = crate::messaging::ussd::receive(self.db, self, card, iccid, aid, data, status);
        self.storage_result(result)
    }

    fn process_secured_cat_tp(
        &mut self,
        card: &mut vesta_card::Card,
        iccid: [u8; 10],
        owner: &[u8],
        packet: &[u8],
        response_limit: usize,
    ) -> Result<Vec<u8>> {
        let result = crate::messaging::sms_pp::secured_cat_tp(
            self.db,
            self,
            card,
            iccid,
            owner,
            packet,
            response_limit,
        );
        self.storage_result(result)
    }

    fn resume_secured_cat_tp(
        &mut self,
        card: &mut vesta_card::Card,
        command: vesta_card::DeferredCatTpCommand,
    ) -> Result<Vec<u8>> {
        self.storage_result(command(card))
    }

    fn replace_push_receipt(
        &mut self,
        iccid: &[u8; 10],
        route: vesta_card::SmsSubmitRoute<'_>,
        packet: &[u8],
    ) -> Result<()> {
        use crate::messaging::sms_pp::submit;
        let result = submit::complete(self.db, iccid, false).and_then(|()| {
            submit::queue(
                self.db,
                iccid,
                route,
                submit::user_data_limit(route),
                packet,
            )
        });
        self.storage_result(result)
    }

    fn replace_ussd_receipt(&mut self, iccid: &[u8; 10], aid: &[u8], packet: &[u8]) -> Result<()> {
        let result = crate::messaging::ussd_submit::complete(self.db, iccid, aid, false)
            .and_then(|()| crate::messaging::ussd_submit::queue(self.db, iccid, aid, packet));
        self.storage_result(result)
    }

    fn pending_ussd_submit(&mut self, iccid: &[u8; 10], aid: &[u8]) -> Result<Option<Vec<u8>>> {
        let result = crate::messaging::ussd_submit::pending(self.db, iccid, aid);
        self.storage_result(result)
    }

    fn complete_ussd_submit(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        performed: bool,
    ) -> Result<()> {
        let result = crate::messaging::ussd_submit::complete(self.db, iccid, aid, performed);
        self.storage_result(result)
    }

    fn pending_sms_submit(&mut self, iccid: &[u8; 10]) -> Result<Option<Vec<u8>>> {
        let result = crate::messaging::sms_pp::submit::pending(self.db, iccid);
        self.storage_result(result)
    }

    fn complete_sms_submit(&mut self, iccid: &[u8; 10], performed: bool) -> Result<()> {
        let result = crate::messaging::sms_pp::submit::complete(self.db, iccid, performed);
        self.storage_result(result)
    }

    fn receive_cdma_sms(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        kind: vesta_card::CdmaSmsDownload,
        tpdu: &[u8],
    ) -> Result<vesta_profile::PostedEnvelope> {
        let stored = self
            .db
            .execute(
                "INSERT INTO cat_cdma_sms(iccid,aid,envelope,tpdu) VALUES(?1,?2,?3,?4)
             ON CONFLICT(iccid,aid,envelope) DO UPDATE SET tpdu=excluded.tpdu",
                params![iccid, aid, kind as u8, tpdu],
            )
            .and_then(expect_one);
        self.storage_result(sql(stored))?;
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
        let result = crate::messaging::sms_pp::deliver(self.db, iccid, aid, message, toolkit);
        self.storage_result(result).map(|packet| match packet {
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
        let result =
            crate::messaging::cell_broadcast::secured(self.db, self, card, iccid, aid, page);
        self.storage_result(result)
    }

    fn receive_cell_broadcast_part(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        page: &[u8; 88],
        deliver: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let result = crate::messaging::cell_broadcast::receive(self.db, iccid, aid, page, deliver);
        self.storage_result(result)
    }

    fn update_mms_transfer(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        transfer: vesta_card::MmsTransfer<'_>,
        update: vesta_card::MmsTransferUpdate<'_>,
    ) -> Result<()> {
        let result = crate::messaging::mms::update_transfer(self.db, iccid, aid, transfer, update);
        self.storage_result(result)
    }

    fn next_prose_report(
        &mut self,
        profile: &vesta_card::CardProfile,
        aid: &[u8],
        server: &[u8],
    ) -> Result<Option<vesta_card::ProseUpload>> {
        let result = crate::prose::next(self.db, profile, aid, server);
        self.storage_result(result)
    }

    fn confirm_prose_report(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        server: &[u8],
        row: i64,
    ) -> Result<()> {
        self.report_storage_changed = true;
        let result = crate::prose::confirm(self.db, iccid, aid, server, row);
        self.storage_result(result)
    }

    fn receive_prose_fragment(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        server: &[u8],
        fragment: &[u8],
        last: bool,
    ) -> Result<()> {
        self.report_storage_changed = true;
        let result = crate::prose::receive(
            self.db,
            iccid,
            aid,
            server,
            fragment,
            last,
            self.free_nvm_bytes,
        );
        self.storage_result(result)
    }

    fn receive_mms_notification(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        fragment: &[u8],
        last: bool,
    ) -> Result<()> {
        let result = crate::messaging::mms::receive(self.db, iccid, aid, fragment, last);
        self.storage_result(result)
    }

    fn deliver_cell_broadcast(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        page: &[u8; 88],
    ) -> Result<()> {
        // Bounded native receiver for simulation: retain the latest complete
        // page per USIM. Host::exchange commits delivery before returning 9000.
        let result = sql(self.db.execute(
            "INSERT INTO cat_cell_broadcast(iccid,aid,page) VALUES(?1,?2,?3)
             ON CONFLICT(iccid,aid) DO UPDATE SET page=excluded.page",
            params![iccid.as_slice(), aid, page.as_slice()],
        ));
        self.storage_result(result).map(|_| ())
    }
}
