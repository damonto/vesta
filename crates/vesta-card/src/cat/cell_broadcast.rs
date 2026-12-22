//! Native and Toolkit recipients for SMS-CB data downloads.
use super::{application, take, wire, Card, Result, Sw, ToolkitEvent};
use crate::MessagingBackend;
use vesta_profile::is_usim_aid;

impl Card {
    /// Deliver the reassembled, deciphered CBS page after the backend accepts
    /// its SCP80 integrity check, recipient policy and replay counter.
    pub fn deliver_verified_broadcast(&mut self, tar: [u8; 3], message: &[u8]) -> Result<()> {
        let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
        let (app, _) = profile
            .toolkit_tar_target(tar, ToolkitEvent::FormattedSmsCb)?
            .ok_or(Sw::NOT_FOUND)?;
        let recipients = alloc::vec![app.aid().to_vec()];
        let mut fields = alloc::vec![0x82, 2, 0x83, 0x81];
        wire::put(&mut fields, 0x8c, message);
        self.run_toolkit_subscribers(
            ToolkitEvent::FormattedSmsCb,
            Some((0xd2, &fields)),
            recipients,
            true,
        )
        .map(drop)
    }

    pub(super) fn receive_cell_broadcast(
        &mut self,
        payload: &[u8],
        native_sim: bool,
        rsp: &mut impl MessagingBackend,
    ) -> Result<()> {
        let active = self.active_profile().ok_or(Sw::CONDITIONS)?;
        let selected = self.port.channels[0].as_ref().map(|ch| ch.aid.as_slice());
        let image = &active.image;
        let aid = if native_sim {
            &[][..]
        } else {
            let aid = application(image, selected, is_usim_aid).ok_or(Sw::CONDITIONS)?;
            if !crate::naa::has_service(image.application_content(aid, 0x6f38), 29) {
                return Err(Sw::CONDITIONS);
            }
            aid
        };
        let page = parse_page(payload)?;
        let mid = u16::from_be_bytes([page[2], page[3]]);
        let iccid = active.wire_iccid();
        // TS 31.115 §5.2 maps the command packet identifier to the MID.
        if (0x1080..=0x109f).contains(&mid) && image.has_ota_recipient() {
            let aid = aid.to_vec();
            return rsp.process_secured_broadcast(self, iccid, &aid, page);
        }
        // TS 23.041 §9.4.1.2.2 reserves these MIDs for secured downloads.
        if (0x1080..=0x10ff).contains(&mid) {
            return Err(Sw(0x6a81));
        }
        let event = ToolkitEvent::UnformattedSmsCb;
        if !image.applets.iter().any(|app| app.subscribes_to(event)) {
            return rsp.deliver_cell_broadcast(&iccid, aid, page);
        }
        let (number, total) = (page[5] >> 4, page[5] & 15);
        if number == 0 || total == 0 || (number, total) == (1, 1) {
            return self
                .dispatch_toolkit_event(event, Some((0xd2, payload)))
                .map(|_| ());
        }
        if number > total {
            return Err(Sw::DATA);
        }
        let aid = aid.to_vec();
        rsp.receive_cell_broadcast_part(&iccid, &aid, page, &mut |message| {
            let mut fields = alloc::vec![0x82, 2, 0x83, 0x81];
            wire::put(&mut fields, 0x8c, message);
            self.dispatch_toolkit_event(event, Some((0xd2, &fields)))
                .map(|_| ())
        })
    }
}

// TS 31.111 §§7.1.2, 8.5. EF.CBMID filtering and conversion to GSM pages
// take place in the terminal, before this ENVELOPE is sent.
fn parse_page(mut payload: &[u8]) -> Result<&[u8; 88]> {
    let mut devices = false;
    let mut page = None;
    while let Some((tag, required, value)) = take(&mut payload)? {
        match tag {
            2 if devices => (),
            2 if value.starts_with(&[0x83, 0x81]) => devices = true,
            0x0c if page.is_some() => (),
            0x0c => page = Some(value.first_chunk().ok_or(Sw::DATA)?),
            2 => return Err(Sw::DATA),
            _ if !required => (),
            _ => return Err(Sw::DATA),
        }
    }
    if !devices {
        return Err(Sw::DATA);
    }
    page.ok_or(Sw::DATA)
}
