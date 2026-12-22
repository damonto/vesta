//! SMS-PP data download (TS 31.111 §7.1.1 and TS 23.040 §9.2.2.1).
use super::{ims, take, Card, Result, Sw, ToolkitEvent};
use crate::MessagingBackend;
use alloc::vec::Vec;

/// One SMS-DELIVER TPDU together with the original address and device TLVs.
#[derive(Clone, Copy)]
pub struct SmsPpDownload<'a> {
    /// Identifies the UPDATE RECORD transport for concatenation grouping.
    pub from_record: bool,
    pub tpdu: &'a [u8],
    pub originating_address: &'a [u8],
    pub sender_uri: Option<&'a [u8]>,
    pub protocol_identifier: u8,
    pub coding_scheme: u8,
    /// Raw TP-UD, including any user data header.
    pub user_data: &'a [u8],
    /// Number of septets in TP-UDL for uncompressed GSM 7-bit, including the header.
    pub septet_count: Option<u8>,
    pub envelope_body: &'a [u8],
}

/// Address objects used by SEND SHORT MESSAGE (TS 31.111 §6.6.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmsAddress<'a> {
    Digits(&'a [u8]),
    Uri(&'a [u8]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmsSubmitRoute<'a> {
    pub destination: SmsAddress<'a>,
    pub service_center: Option<SmsAddress<'a>>,
}

/// TS 23.003 §3.3: international E.164 address reserved for IMS interworking.
pub const IMS_DUMMY_ADDRESS: &[u8] = &[15, 0x91, 0, 0, 0, 0, 0, 0, 0, 0xf0];

impl<'a> SmsPpDownload<'a> {
    pub fn formatted_event(&self) -> ToolkitEvent {
        if self.from_record {
            ToolkitEvent::FormattedSmsPpUpdate
        } else {
            ToolkitEvent::FormattedSmsPpEnv
        }
    }

    /// TP-RP requests the original service centre. Without it the terminal
    /// chooses its default, including when a truncated centre URI was received.
    pub fn submit_route(&self) -> Result<SmsSubmitRoute<'a>> {
        let reply_path = *self.tpdu.first().ok_or(Sw::DATA)? & 0x80 != 0;
        let mut fields = self.envelope_body;
        let mut service_center = None;
        let mut before_tpdu = true;
        while let Some((tag, _, value)) = take(&mut fields)? {
            match tag {
                0x0b => before_tpdu = false,
                6 if reply_path && !value.is_empty() && service_center.is_none() => {
                    if !(2..=11).contains(&value.len()) || value[0] & 0x80 == 0 {
                        return Err(Sw::DATA);
                    }
                    service_center = Some(SmsAddress::Digits(value));
                }
                0x31 if before_tpdu && reply_path && service_center.is_none() => {
                    service_center = Some(SmsAddress::Uri(value));
                }
                0x73 if reply_path => return Err(Sw::DATA),
                _ => (),
            }
        }
        let destination = if let Some(uri) = self.sender_uri {
            SmsAddress::Uri(uri)
        } else {
            let address = self.originating_address;
            if matches!(service_center, Some(SmsAddress::Uri(_)))
                || address == IMS_DUMMY_ADDRESS
                || !matches!(address, [1..=20, ton, ..] if ton & 0x80 != 0 && ton & 0x70 != 0x50)
            {
                return Err(Sw::DATA);
            }
            SmsAddress::Digits(address)
        };
        Ok(SmsSubmitRoute {
            destination,
            service_center,
        })
    }

    fn single_secured_packet(&self) -> Result<Option<&'a [u8]>> {
        if self.tpdu[0] & 0x40 == 0 {
            return Ok(None);
        }
        let Some(packet) = self.user_data.strip_prefix(&[2, 0x70, 0]) else {
            return Ok(None);
        };
        if self.septet_count.is_some() || !matches!(self.coding_scheme, 0xf6 | 0x16) {
            return Err(Sw::DATA);
        }
        Ok(Some(packet))
    }

    /// Retain the last received message's address, devices and other TLVs while
    /// replacing the first SMS TPDU with the reconstructed short message.
    pub fn envelope_with_tpdu(&self, tpdu: &[u8]) -> Result<Vec<u8>> {
        let mut fields = self.envelope_body;
        loop {
            let start = self.envelope_body.len() - fields.len();
            let (tag, required, _) = take(&mut fields)?.ok_or(Sw::DATA)?;
            if tag == 0x0b {
                let mut envelope = self.envelope_body[..start].to_vec();
                super::wire::put(&mut envelope, if required { 0x8b } else { 0x0b }, tpdu);
                envelope.extend_from_slice(fields);
                return Ok(envelope);
            }
        }
    }
}

impl Card {
    /// Deliver an authenticated, deciphered SMS to the single instance owning its TAR.
    pub fn deliver_verified_sms(
        &mut self,
        tar: [u8; 3],
        message: &SmsPpDownload<'_>,
        list: &[u8],
    ) -> Result<Option<vesta_profile::PostedEnvelope>> {
        if list.len() > vesta_profile::MAX_TOOLKIT_SMS_LIST {
            return Err(Sw::LENGTH);
        }
        let event = message.formatted_event();
        let (app, _) = self
            .active_profile()
            .ok_or(Sw::CONDITIONS)?
            .toolkit_tar_target(tar, event)?
            .ok_or(Sw::NOT_FOUND)?;
        let recipients = alloc::vec![app.aid().to_vec()];
        self.run_toolkit_subscribers(event, Some((0xd1, list)), recipients, true)
    }

    pub(crate) fn sms_record_updated(
        &mut self,
        channel: usize,
        number: u8,
        record: &[u8],
        backend: &mut impl MessagingBackend,
    ) -> Result<()> {
        let event = ToolkitEvent::UnformattedSmsPpUpdate;
        let Some(profile) = self.active_profile() else {
            return Ok(());
        };
        let subscribed = profile.image.applets.iter().any(|a| a.subscribes_to(event));
        if !subscribed && !profile.image.has_ota_recipient() {
            return Ok(());
        }
        let channel = self.port.channels[channel].as_ref().ok_or(Sw::CONDITIONS)?;
        let Some((aid, path)) = profile
            .image
            .file_tree()
            .toolkit_path(&channel.directory, Some(0x6f3c))
        else {
            return Ok(());
        };
        if !matches!(path.as_slice(), [0x3f, 0, 0x7f, 0x10 | 0xff, 0x6f, 0x3c]) {
            return Ok(());
        }
        // Writes to vacant records, outgoing messages and non-DELIVER TPDUs
        // retain their ordinary EF.SMS update semantics.
        let [status, sca_length, rest @ ..] = record else {
            return Ok(());
        };
        if !matches!(status & 7, 1 | 3) {
            return Ok(());
        }
        let Some((sca, data)) = rest.split_at_checked(usize::from(*sca_length)) else {
            return Ok(());
        };
        let Ok(mut message) = decode_tpdu(data, &[], true) else {
            return Ok(());
        };
        let iccid = profile.wire_iccid();
        let packet = match message.single_secured_packet() {
            Ok(packet) => packet,
            Err(_) => return Ok(()),
        };

        // Later parts of a secured message carry only a concatenation
        // header. Stage them even when no applet subscribes to event 5.
        if packet.is_none()
            && !subscribed
            && !(message.tpdu[0] & 0x40 != 0 && matches!(message.coding_scheme, 0xf6 | 0x16))
        {
            return Ok(());
        }
        let mut fields = alloc::vec![0x82, 2, number, *status];
        super::wire::put(&mut fields, 0x86, sca);
        super::wire::put(&mut fields, 0x8b, message.tpdu);
        if !aid.is_empty() {
            super::wire::put(&mut fields, 0xaf, aid);
        }
        message.envelope_body = &fields;
        message.from_record = true;
        if let Some(packet) = packet {
            return record_notification(
                backend
                    .process_sms_packet(self, iccid, packet, message, None, &mut 0x9000)
                    .map(|_| ()),
            );
        }
        let aid = aid.to_vec();
        let mut deliver = |list: &[u8]| {
            if list.len() > vesta_profile::MAX_TOOLKIT_SMS_LIST {
                return Err(Sw::LENGTH);
            }
            self.dispatch_toolkit_event(event, Some((0xd1, list)))
                .map(|_| ())
        };
        let received =
            backend.receive_sms_envelope(&iccid, &aid, message, subscribed.then_some(&mut deliver));
        record_notification(received.and_then(|outcome| {
            match outcome {
                crate::SmsPpOutcome::SecuredPacket(packet) => backend
                    .process_sms_packet(self, iccid, &packet, message, Some(&aid), &mut 0x9000)
                    .map(|_| ()),
                crate::SmsPpOutcome::Reply(_) => Ok(()),
            }
        }))
    }

    pub(super) fn receive_sms_pp(
        &mut self,
        payload: &[u8],
        native_sim: bool,
        backend: &mut impl MessagingBackend,
        status: &mut u16,
    ) -> Result<Vec<u8>> {
        let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
        let (aid, supports_uri) = if native_sim {
            // DF.GSM has no AID, as for SMS delivered through DF.TELECOM.
            (&[][..], false)
        } else {
            let selected = self.port.channels[0].as_ref().map(|ch| ch.aid.as_slice());
            let services = ims::Services::read(&profile.image, selected);
            let aid = services
                .sms_pp_recipient(&profile.image, selected)
                .ok_or(Sw::CONDITIONS)?;
            (aid, services.supports(113, 16))
        };
        let message = parse(payload, supports_uri)?;
        let event = ToolkitEvent::UnformattedSmsPpEnv;
        let iccid = profile.wire_iccid();
        let reply = if let Some(packet) = message.single_secured_packet()? {
            backend.process_sms_packet(self, iccid, packet, message, None, status)?
        } else {
            let subscribed = profile.image.applets.iter().any(|a| a.subscribes_to(event));
            let aid = aid.to_vec();
            let mut data = Vec::new();
            let mut deliver = |list: &[u8]| {
                if list.len() > vesta_profile::MAX_TOOLKIT_SMS_LIST {
                    return Err(Sw::LENGTH);
                }
                if let Some(reply) = self.dispatch_toolkit_event(event, Some((0xd1, list)))? {
                    if reply.data.len() > 128 {
                        return Err(Sw::DATA);
                    }
                    *status = if reply.success { 0x9000 } else { 0x6200 };
                    data = reply.data;
                }
                Ok(())
            };
            match backend.receive_sms_envelope(
                &iccid,
                &aid,
                message,
                subscribed.then_some(&mut deliver),
            )? {
                crate::SmsPpOutcome::Reply(reply) if !subscribed => reply,
                crate::SmsPpOutcome::Reply(_) => data,
                crate::SmsPpOutcome::SecuredPacket(packet) => {
                    backend.process_sms_packet(self, iccid, &packet, message, Some(&aid), status)?
                }
            }
        };
        if reply.len() > 128 {
            return Err(Sw::DATA);
        }
        Ok(reply)
    }
}

// UPDATE RECORD stores the incoming TPDU even if a receiving application
// declines the message. Storage errors abort the encompassing APDU transaction.
fn record_notification(result: Result<()>) -> Result<()> {
    match result {
        Err(sw @ Sw(0x6581)) => Err(sw),
        _ => Ok(()),
    }
}

fn parse(payload: &[u8], supports_uri: bool) -> Result<SmsPpDownload<'_>> {
    let mut fields = payload;
    let mut devices = false;
    let mut tpdu = None;
    let mut has_uri = false;
    let mut truncated = false;
    let mut sender_uri = None;
    while let Some((tag, required, value)) = take(&mut fields)? {
        match tag {
            2 if !devices => {
                if !value.starts_with(&[0x83, 0x81]) {
                    return Err(Sw::DATA);
                }
                devices = true;
            }
            0x0b if tpdu.is_none() => {
                tpdu = Some(decode_deliver(value, payload)?);
            }
            2 | 0x0b => (), // The first occurrence defines the mandatory object.
            6 => {
                let [ton, digits @ ..] = value else {
                    return Err(Sw::DATA);
                };
                if ton & 0x80 == 0 || digits.is_empty() {
                    return Err(Sw::DATA);
                }
            }
            0x31 => {
                if !supports_uri {
                    return Err(Sw::CONDITIONS);
                }
                ims::validate_uri(value)?;
                if tpdu.is_some() {
                    sender_uri.get_or_insert(value);
                } else {
                    has_uri = true;
                }
            }
            0x73 if value.is_empty() => truncated = true,
            _ if !required => (),
            _ => return Err(Sw::DATA),
        }
    }
    if !devices || truncated && !has_uri {
        return Err(Sw::DATA);
    }
    let mut message = tpdu.ok_or(Sw::DATA)?;
    message.sender_uri = sender_uri;
    Ok(message)
}

fn decode_deliver<'a>(tpdu: &'a [u8], envelope_body: &'a [u8]) -> Result<SmsPpDownload<'a>> {
    decode_tpdu(tpdu, envelope_body, false)
}

fn decode_tpdu<'a>(
    tpdu: &'a [u8],
    envelope_body: &'a [u8],
    padded: bool,
) -> Result<SmsPpDownload<'a>> {
    let [flags, address_length, _ton, rest @ ..] = tpdu else {
        return Err(Sw::DATA);
    };
    if flags & 3 != 0 || *address_length > 20 {
        return Err(Sw::DATA);
    }
    let address_octets = usize::from(*address_length).div_ceil(2);
    let Some([pid, dcs, timestamp_and_data @ ..]) = rest.get(address_octets..) else {
        return Err(Sw::DATA);
    };
    let Some((_, remaining)) = timestamp_and_data.split_first_chunk::<7>() else {
        return Err(Sw::DATA);
    };
    let [udl, user_data @ ..] = remaining else {
        return Err(Sw::DATA);
    };
    let septets = vesta_profile::sms_uses_septets(*dcs);
    let units = usize::from(*udl);
    let octets = if septets {
        (units * 7).div_ceil(8)
    } else {
        units
    };
    if (!padded && octets != user_data.len()) || octets > 140 {
        return Err(Sw::DATA);
    }
    let tpdu = tpdu
        .get(..tpdu.len() - user_data.len() + octets)
        .ok_or(Sw::DATA)?;
    let user_data = user_data.get(..octets).ok_or(Sw::DATA)?;
    if flags & 0x40 != 0 {
        let Some((&header_len, body)) = user_data.split_first() else {
            return Err(Sw::DATA);
        };
        if septets && ((usize::from(header_len) + 1) * 8).div_ceil(7) > units {
            return Err(Sw::DATA);
        }
        let mut header = body.get(..usize::from(header_len)).ok_or(Sw::DATA)?;
        while !header.is_empty() {
            let [_, length, tail @ ..] = header else {
                return Err(Sw::DATA);
            };
            header = tail.get(usize::from(*length)..).ok_or(Sw::DATA)?;
        }
    }
    Ok(SmsPpDownload {
        from_record: false,
        tpdu,
        envelope_body,
        originating_address: &tpdu[1..3 + address_octets],
        protocol_identifier: *pid,
        coding_scheme: *dcs,
        septet_count: septets.then_some(*udl),
        user_data,
        sender_uri: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ims_reply_path_never_uses_a_truncated_center_or_dummy_destination() {
        let center = b"sip:sc@example.test";
        let sender = b"tel:+12025550123";
        let envelope = |reply_path, truncated, has_sender, address: &[u8]| {
            let mut fields = alloc::vec![0x82, 2, 0x83, 0x81];
            super::super::wire::put(&mut fields, 0xb1, center);
            if truncated {
                fields.extend([0xf3, 0]);
            }
            let mut tpdu = alloc::vec![if reply_path { 0x80 } else { 0 }];
            tpdu.extend(address);
            tpdu.extend([0; 10]); // PID, DCS, SCTS and UDL
            super::super::wire::put(&mut fields, 0x8b, &tpdu);
            if has_sender {
                super::super::wire::put(&mut fields, 0xb1, sender);
            }
            fields
        };
        let route = |fields| parse(fields, true).and_then(|msg| msg.submit_route());
        let ignored_center = envelope(false, true, true, IMS_DUMMY_ADDRESS);
        assert_eq!(
            route(&ignored_center),
            Ok(SmsSubmitRoute {
                destination: SmsAddress::Uri(sender),
                service_center: None,
            })
        );
        let truncated = envelope(true, true, true, IMS_DUMMY_ADDRESS);
        assert_eq!(route(&truncated), Err(Sw::DATA));
        let missing = envelope(false, false, false, IMS_DUMMY_ADDRESS);
        assert_eq!(route(&missing), Err(Sw::DATA));
        let digits = [2, 0x91, 0x21];
        let numeric = envelope(false, false, false, &digits);
        assert_eq!(
            route(&numeric),
            Ok(SmsSubmitRoute {
                destination: SmsAddress::Digits(&digits),
                service_center: None,
            })
        );
        let center_only = envelope(true, false, false, &digits);
        assert_eq!(route(&center_only), Err(Sw::DATA));
    }

    #[test]
    fn checks_septet_octet_and_header_boundaries() {
        let mut pdu = alloc::vec![0, 2, 0x91, 0x21, 0x7f, 0xf2, 0x62, 0x21, 0x91, 0, 0, 0, 0, 8];
        pdu.extend([0; 7]);
        assert_eq!(decode_deliver(&pdu, &[]).map(|_| ()), Ok(()));
        pdu[5] = 0xf6;
        assert_eq!(decode_deliver(&pdu, &[]).map(|_| ()), Err(Sw::DATA));
        pdu[13] = 7;
        pdu[0] = 0x40;
        pdu[14..18].copy_from_slice(&[3, 0x70, 1, 0]);
        assert_eq!(decode_deliver(&pdu, &[]).map(|_| ()), Ok(()));
        pdu[16] = 2;
        assert_eq!(decode_deliver(&pdu, &[]).map(|_| ()), Err(Sw::DATA));
    }
}
