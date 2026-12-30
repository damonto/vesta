//! Proactive SMS-SUBMIT proof of receipt (TS 31.115 §§4.4–4.5).
use crate::storage::access::messaging as message_records;
use crate::storage::{fields, OptionalRecord, Store};
use crate::{backend::map_storage_error, der::wrap};
use vesta_card::{Result, SmsAddress, SmsSubmitRoute, Sw, IMS_DUMMY_ADDRESS};

// 16-bit concatenation IE (6 octets) plus UDHL. The first message also
// contains the two-octet RPI. The incoming packet includes its three-octet UDH.
pub(crate) use vesta_scp::scp80::SMS_LIMIT as PACKET_LIMIT;

pub(super) fn ensure_slot(db: &Store, iccid: &[u8; 10]) -> Result<()> {
    let pending: bool =
        map_storage_error(
            db.query_row(message_records::HAS_SCP80_SMS_SUBMIT, [iccid], |r| r.get(0)),
        )?;
    if pending {
        Err(Sw(0x9300))
    } else {
        Ok(())
    }
}

pub(crate) fn pending(db: &Store, iccid: &[u8; 10]) -> Result<Option<Vec<u8>>> {
    let select = db.request(message_records::SCP80_SMS_SUBMIT_COMMAND);
    map_storage_error(select.query_row([iccid], |row| row.get(0)).optional())
}

pub(crate) fn complete(db: &Store, iccid: &[u8; 10], performed: bool) -> Result<()> {
    if performed {
        let next: Option<(u8, Vec<u8>)> = map_storage_error(
            db.query_row(message_records::READ_SCP80_SMS_SUBMIT_PARTS, [iccid], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional(),
        )?;
        if let Some((seq, command)) = next {
            map_storage_error(db.execute(
                message_records::SET_SCP80_SMS_SUBMIT_COMMAND,
                fields![command, iccid],
            ))?;
            map_storage_error(db.execute(
                message_records::REMOVE_SCP80_SMS_SUBMIT_PARTS,
                fields![iccid, seq],
            ))?;
            return Ok(());
        }
    }
    map_storage_error(db.execute(message_records::REMOVE_SCP80_SMS_SUBMIT, [iccid]))?;
    Ok(())
}

fn proactive(route: SmsSubmitRoute<'_>, ud: &[u8]) -> Vec<u8> {
    // TS 31.111 §§6.4.10/6.6.9: transparent binary SMS-SUBMIT, TP-MR=0,
    // The ME assigns the message reference before submission.
    let mut tpdu = vec![0x41, 0];
    tpdu.extend_from_slice(match route.destination {
        SmsAddress::Digits(digits) => digits,
        SmsAddress::Uri(_) => IMS_DUMMY_ADDRESS,
    });
    tpdu.extend([0, 4, ud.len() as u8]); // normal PID, binary DCS, TP-UDL
    tpdu.extend(ud);
    let mut fields = vec![0x81, 3, 1, 0x13, 0, 0x82, 2, 0x81, 0x83];
    if let Some(sca) = route.service_center {
        fields.extend(match sca {
            SmsAddress::Digits(digits) => wrap(0x86, digits),
            SmsAddress::Uri(uri) => wrap(0xb1, uri),
        });
    }
    fields.extend(wrap(0x8b, &tpdu));
    if let SmsAddress::Uri(uri) = route.destination {
        fields.extend(wrap(0xb1, uri));
    }
    wrap(0xd0, &fields)
}

/// Limit TP-UD so every encoded command fits a short FETCH (including URI TLVs).
pub(crate) fn user_data_limit(route: SmsSubmitRoute<'_>) -> usize {
    let data = [0; 140];
    let fits = |n: usize| proactive(route, &data[..n]).len() <= 255;
    if fits(140) {
        return 140;
    }
    let (mut low, mut high) = (0, 140);
    while high - low > 1 {
        let mid = (low + high) / 2;
        if fits(mid) {
            low = mid;
        } else {
            high = mid;
        }
    }
    low
}

/// RPL, RHL and the complete response header belong in the first segment.
pub(super) fn packet_limit(ud_limit: usize, response_header_len: usize) -> usize {
    if ud_limit >= 9 + 3 + response_header_len {
        3 + (ud_limit - 7) * 255 - 2
    } else {
        ud_limit
    }
}

pub(crate) fn queue(
    db: &Store,
    iccid: &[u8; 10],
    route: SmsSubmitRoute<'_>,
    ud_limit: usize,
    packet: &[u8],
) -> Result<()> {
    let head = |ud: &[u8]| {
        map_storage_error(db.execute(
            message_records::INSERT_SCP80_SMS_SUBMIT,
            fields![iccid, proactive(route, ud)],
        ))
    };
    if packet.len() <= ud_limit {
        head(packet)?;
    } else {
        let [2, 0x71, 0, data @ ..] = packet else {
            return Err(Sw(0x6581));
        };
        let rhl = usize::from(*data.get(2).ok_or(Sw::DATA)?);
        if packet.len() > packet_limit(ud_limit, rhl) {
            return Err(Sw::LENGTH);
        }
        let payload = ud_limit - 7;
        let reference: u16 =
            map_storage_error(
                db.query_row(message_records::SAVE_SCP80_SMS_REFS, [iccid], |r| r.get(0)),
            )?;
        let [hi, lo] = reference.to_be_bytes();
        let (first, rest) = data.split_at(payload - 2);
        let total = u8::try_from(1 + rest.len().div_ceil(payload)).map_err(|_| Sw(0x6581))?;
        let mut first_ud = vec![8, 8, 4, hi, lo, total, 1, 0x71, 0];
        first_ud.extend_from_slice(first);
        head(&first_ud)?;
        let insert = db.request(message_records::INSERT_SCP80_SMS_SUBMIT_PARTS);
        for (i, part) in rest.chunks(payload).enumerate() {
            let seq = (i + 2) as u8;
            let mut ud = vec![6, 8, 4, hi, lo, total, seq];
            ud.extend_from_slice(part);
            map_storage_error(insert.execute(fields![iccid, seq, proactive(route, &ud)]))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::access::messaging as message_records;

    #[test]
    fn fetch_capacity_tracks_ber_lengths_for_both_uri_objects() {
        let uri = [b"sip:".as_slice(), &[b'a'; 251]].concat();
        let data = [0; 140];
        for center in [None, Some(&uri[..127]), Some(&uri[..128])] {
            for len in 5..=uri.len() {
                let route = SmsSubmitRoute {
                    destination: SmsAddress::Uri(&uri[..len]),
                    service_center: center.map(SmsAddress::Uri),
                };
                let limit = user_data_limit(route);
                if limit > 0 {
                    assert!(proactive(route, &data[..limit]).len() <= 255);
                }
                if limit < data.len() {
                    assert!(proactive(route, &data[..=limit]).len() > 255);
                }
            }
        }
    }

    #[test]
    fn long_ims_route_segments_at_fetch_limit_and_keeps_response_header_together() {
        let recipient = [b"sip:".as_slice(), &[b'a'; 124], b"@example.test"].concat();
        let route = SmsSubmitRoute {
            destination: SmsAddress::Uri(&recipient),
            service_center: Some(SmsAddress::Uri(b"sip:sc@example.test")),
        };
        let n = user_data_limit(route);
        assert!(n < 140 && proactive(route, &vec![0; n]).len() <= 255);
        assert!(proactive(route, &vec![0; n + 1]).len() > 255);
        assert_eq!(packet_limit(29, 18), 29);
        assert_eq!(packet_limit(30, 18), 1 + 23 * 255);
        let db = Store::in_memory().unwrap();

        db.seed_profile(&[1; 10], &[1; 10]);
        let mut packet = vec![0x5a; n + 1];
        packet[..6].copy_from_slice(&[2, 0x71, 0, 0, (n - 4) as u8, 18]);
        queue(&db, &[1; 10], route, n, &packet).unwrap();
        let mut reassembled = vec![2, 0x71, 0];
        for seq in [1, 2] {
            let command = pending(&db, &[1; 10]).unwrap().unwrap();
            assert!(command.len() <= 255);
            let mut fields = crate::der::next(&mut command.as_slice(), 0xd0)
                .unwrap()
                .value;
            for tag in [0x81, 0x82, 0xb1] {
                crate::der::next(&mut fields, tag).unwrap();
            }
            let tpdu = crate::der::next(&mut fields, 0x8b).unwrap().value;
            assert_eq!(
                crate::der::next(&mut fields, 0xb1).unwrap().value,
                recipient
            );
            let ud = &tpdu[5 + IMS_DUMMY_ADDRESS.len()..];
            assert_eq!(&ud[5..7], &[2, seq]);
            reassembled.extend_from_slice(&ud[1 + usize::from(ud[0])..]);
            complete(&db, &[1; 10], true).unwrap();
        }
        assert_eq!(reassembled, packet);
    }

    #[test]
    fn all_255_parts_fit_and_a_failed_part_cancels_only_its_profile() {
        let db = Store::in_memory().unwrap();

        let tx = db.transaction().unwrap();
        let mut packet = vec![0xab; PACKET_LIMIT];
        packet[..3].copy_from_slice(&[2, 0x71, 0]);
        packet[5] = 18;
        for iccid in [[1; 10], [2; 10]] {
            tx.seed_profile(&iccid, &iccid);
            queue(
                &tx,
                &iccid,
                SmsSubmitRoute {
                    destination: SmsAddress::Digits(&[2, 0x91, 0x21]),
                    service_center: None,
                },
                140,
                &packet,
            )
            .unwrap();
            assert_eq!(
                tx.query_row(
                    message_records::COUNT_SCP80_SMS_SUBMIT_PARTS,
                    [iccid],
                    |r| r.get::<_, u16>(0)
                )
                .unwrap(),
                254
            );
        }
        complete(&tx, &[1; 10], true).unwrap();
        complete(&tx, &[1; 10], false).unwrap();
        assert_eq!(ensure_slot(&tx, &[1; 10]), Ok(()));
        assert_eq!(ensure_slot(&tx, &[2; 10]), Err(Sw(0x9300)));
        assert_eq!(
            tx.query_row(
                message_records::COUNT_SCP80_SMS_SUBMIT_PARTS_BY_ALL,
                [],
                |r| r.get::<_, u16>(0)
            )
            .unwrap(),
            254
        );
        assert_eq!(pending(&tx, &[1; 10]).unwrap(), None);
    }
}
