//! Native SMS-PP receiver for unformatted messages and concatenated messages.
mod counter;
mod header;
mod push;
pub(super) mod submit;
use crate::rsp::sql;
use rusqlite::{params, Connection, OptionalExtension};
use std::borrow::Cow;
use vesta_card::{Result, SmsPpDownload, Sw};

pub(super) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS cat_sms_pp(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, envelope BLOB NOT NULL CHECK(length(envelope)<=255),
        PRIMARY KEY(iccid,aid)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS cat_sms_parts(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, sender BLOB NOT NULL, ref INTEGER NOT NULL,
        seq INTEGER NOT NULL, total INTEGER NOT NULL, pid INTEGER NOT NULL, dcs INTEGER NOT NULL,
        data BLOB NOT NULL, received INTEGER NOT NULL, secured INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(iccid,aid,sender,ref,seq)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS cat_sms_assembled(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, sender BLOB NOT NULL, pid INTEGER NOT NULL, dcs INTEGER NOT NULL,
        data BLOB NOT NULL, user_header BLOB NOT NULL DEFAULT X'',
        PRIMARY KEY(iccid,aid)) WITHOUT ROWID;";

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(SCHEMA)?;
    db.execute_batch(submit::SCHEMA)?;
    db.execute_batch(counter::SCHEMA)
}

pub(super) fn secured(
    db: &Connection,
    backend: &mut dyn vesta_card::CardBackend,
    card: &mut vesta_card::Card,
    iccid: [u8; 10],
    packet: &[u8],
    message: SmsPpDownload<'_>,
    acknowledgement: &mut u16,
) -> Result<Vec<u8>> {
    let command = crate::scp80::SecuredCommand::sms(packet)?;
    if message.from_record && command.requires_receipt() && !command.submit_receipt() {
        return Err(Sw(0x6a81));
    }
    let tar = command.tar();
    let profile = card
        .active_profile()
        .filter(|p| p.wire_iccid() == iccid)
        .ok_or(Sw::CONDITIONS)?;
    let toolkit = profile.toolkit_tar_target(tar, message.formatted_event())?;
    let (domain, minimum, ram, verified, deciphered) = if let Some((app, domain)) = toolkit {
        let mut deciphered = zeroize::Zeroizing::new(Vec::new());
        let verified = command.authenticate_with_body(db, &iccid, &domain, |body| {
            deciphered.extend_from_slice(&packet[..packet.len() - body.len()]);
            deciphered.extend_from_slice(body);
        })?;
        (
            domain,
            app.toolkit_minimum_spi(),
            false,
            verified,
            Some(deciphered),
        )
    } else {
        let target = profile.ota_target(tar)?;
        let ram = matches!(
            target.application,
            vesta_card::OtaApplication::ApplicationManagement
        );
        let minimum = target.minimum_security_level;
        let (owner, verified) = command.authenticate_target(db, profile, target, backend)?;
        (owner, minimum, ram, verified, None)
    };
    let verified = std::sync::Arc::new(verified);
    let route = if command.submit_receipt() {
        Some(message.submit_route()?)
    } else if command.requires_receipt() && !message.from_record {
        // A report exceeding the ENVELOPE limit needs a return SMS route.
        message.submit_route().ok()
    } else {
        None
    };
    let route = route.map(|r| (r, submit::user_data_limit(r)));
    let submit_limit = route.map(|(_, n)| submit::packet_limit(n, verified.response_header_len()));
    let limit = if command.submit_receipt() {
        submit_limit.ok_or(Sw::DATA)?
    } else if command.requires_receipt() {
        submit_limit.unwrap_or(0).max(crate::scp80::REPORT_LIMIT)
    } else {
        submit::PACKET_LIMIT
    };
    let max_data = verified.script_budget(limit)?;
    if deciphered.is_none() {
        vesta_card::Card::check_rfm_response_budget(tar, &verified.data, max_data)?;
    }
    if route.is_some() {
        submit::ensure_slot(db, &iccid)?;
    }
    let receipt = |status, data: &[u8]| -> Result<Vec<u8>> {
        let packet = verified.receipt(status, data).map_err(|_| Sw(0x6581))?;
        let submit = command.submit_receipt() || packet.len() > crate::scp80::REPORT_LIMIT;
        let Some((route, ud_limit)) = route.filter(|_| submit && !packet.is_empty()) else {
            return Ok(packet);
        };
        submit::queue(db, &iccid, route, ud_limit, &packet)?;
        if command.submit_receipt() {
            Ok(Vec::new())
        } else {
            verified.receipt(0x0b, &[]).map_err(|_| Sw(0x6581))
        }
    };
    if let Some(deciphered) = deciphered {
        let tpdu = zeroize::Zeroizing::new(assembled_tpdu(&message, &[0x70, 0], &deciphered)?);
        let list = zeroize::Zeroizing::new(message.envelope_with_tpdu(&tpdu)?);
        sql(db.execute_batch("SAVEPOINT toolkit_sms"))?;
        let accepted = accept_command(db, &iccid, domain.aid, minimum, &command, &verified);
        let result = accepted.and_then(|status| {
            if status != 0 {
                return receipt(status, &[]);
            }
            let posted = card.deliver_verified_sms(tar, &message, &list)?;
            if let Some(posted) = posted {
                if !posted.success && !command.submit_receipt() {
                    *acknowledgement = 0x6200;
                }
                return receipt(0, &posted.data);
            }
            receipt(0, &[])
        });
        if matches!(result, Err(Sw(0x9300))) {
            sql(db.execute_batch("ROLLBACK TO toolkit_sms"))?;
        }
        sql(db.execute_batch("RELEASE toolkit_sms"))?;
        return result;
    }
    let status = accept_command(db, &iccid, domain.aid, minimum, &command, &verified)?;
    if status != 0 {
        return receipt(status, &[]);
    }
    let origin = verified.origin;
    if ram && verified.data.first() == Some(&0x81) {
        let reply = crate::scp81::trigger(card, tar, &verified.data)?;
        return receipt(0, &reply);
    }
    let push = match vesta_card::RfmPush::parse(tar, &verified.data) {
        Ok(push) => push,
        Err(sw) => {
            let [hi, lo] = sw.0.to_be_bytes();
            return receipt(0, &[1, hi, lo]);
        }
    };
    if let Some(push) = push {
        let request = push::Request {
            iccid,
            tar,
            operation: push.operation,
            fields: push.fields,
            reply: push.reply,
            route,
            submit_requested: command.submit_receipt(),
        };
        return match request.start(db, card, verified.clone())? {
            Ok(reply) => Ok(reply),
            Err(sw) => {
                let [hi, lo] = sw.0.to_be_bytes();
                receipt(0, &push.reply.encode(&[1, hi, lo], max_data)?)
            }
        };
    }
    if let Some((route, limit)) = route.filter(|(route, _)| {
        command.success_receipt() && (command.submit_receipt() || card.sms_submit_available(*route))
    }) {
        if card.suspend_ota_for_sms_submit(origin, &verified.data, max_data, || {
            push::submit_completion(verified.clone(), iccid, route, |data| Ok(data.to_vec()))
        })? {
            // TS 102 226 tables 5.13/5.13a. A reset drops the script and leaves this
            // fallback queued; completion atomically replaces it with the actual result.
            let error = vesta_card::suspension_error_response(&verified.data);
            let packet = verified.receipt(0, error).map_err(|_| Sw(0x6581))?;
            submit::queue(db, &iccid, route, limit, &packet)?;
            return if command.submit_receipt() {
                Ok(Vec::new())
            } else {
                verified.receipt(8, &[]).map_err(|_| Sw(0x6581))
            };
        }
    }
    if !command.requires_receipt() {
        card.execute_unacknowledged_ota(origin, &verified.data, max_data, backend)?;
        return Ok(Vec::new());
    }
    let result = if command.success_receipt() {
        card.execute_ota_for_sms_receipt(origin, &verified.data, max_data, backend)?
    } else {
        card.execute_ota_script_with(origin, &verified.data, max_data, backend)?
    };
    // Losing the receipt to a local encoding or crypto failure must roll back
    // both file changes and the counter. The sender can retry after reopening.
    let packet = receipt(0, &result)?;
    if command.success_receipt()
        && !command.submit_receipt()
        && result.len() <= verified.max_response_data(crate::scp80::REPORT_LIMIT)
    {
        card.expect_direct_receipt(&packet);
    }
    Ok(packet)
}

/// Check the recipient's security policy and advance its shared incoming counter.
pub(super) fn accept_command(
    db: &Connection,
    iccid: &[u8; 10],
    domain: &[u8],
    minimum: u8,
    command: &crate::scp80::SecuredCommand<'_>,
    verified: &crate::scp80::Verified,
) -> Result<u8> {
    let spi = command.spi1();
    if minimum & 0xe0 != 0 || [3, 4, 24].iter().any(|mask| spi & mask < minimum & mask) {
        return Ok(10);
    }
    let mode = if verified.strict_counter {
        counter::CounterMode::Next
    } else {
        counter::CounterMode::Higher
    };
    counter::accept(
        db,
        iccid,
        domain,
        command.version(),
        verified.initial_counter,
        verified.counter,
        mode,
    )
}

/// For non-multiplexing PUSH only the opening application may receive packets.
pub(crate) fn secured_cat_tp(
    db: &Connection,
    backend: &mut dyn vesta_card::CardBackend,
    card: &mut vesta_card::Card,
    iccid: [u8; 10],
    owner: &[u8],
    packet: &[u8],
    limit: usize,
) -> Result<Vec<u8>> {
    let command = crate::scp80::SecuredCommand::cat_tp(packet)?;
    let profile = card
        .active_profile()
        .filter(|p| p.wire_iccid() == iccid)
        .ok_or(Sw::CONDITIONS)?;
    let target = profile.ota_target(command.tar())?;
    if target.recipient_aid() != owner {
        return Err(Sw::CONDITIONS);
    }
    let minimum = target.minimum_security_level;
    let (domain, verified) = command.authenticate_target(db, profile, target, backend)?;
    let budget = verified.script_budget(limit)?;
    vesta_card::Card::check_rfm_response_budget(command.tar(), &verified.data, budget)?;
    let status = accept_command(db, &iccid, domain.aid, minimum, &command, &verified)?;
    if status == 0 && !command.requires_receipt() {
        card.execute_unacknowledged_ota(verified.origin, &verified.data, budget, backend)?;
        return Ok(Vec::new());
    }
    if status == 0 && command.success_receipt() {
        let tar = command.tar();
        let verified = std::sync::Arc::new(verified);
        let pending = verified.clone();
        let execute = move |card: &mut vesta_card::Card,
                            backend: &mut dyn vesta_card::CardBackend| {
            let result = card.execute_ota_with_receipt(
                pending.origin,
                &pending.data,
                budget,
                backend,
                vesta_card::ReceiptBearer::CatTp,
            )?;
            pending.receipt(0, &result).map_err(|_| Sw(0x6581))
        };
        if card.suspend_cat_tp_ota(tar, &verified.data, execute.clone())? {
            return Ok(Vec::new());
        }
        return execute(card, backend);
    }
    let result = if status == 0 {
        card.execute_ota_script_with(verified.origin, &verified.data, budget, backend)?
    } else {
        Vec::new()
    };
    verified.receipt(status, &result).map_err(|_| Sw(0x6581))
}

type ToolkitReceiver<'a> = &'a mut dyn FnMut(&[u8]) -> Result<()>;

pub(super) fn deliver(
    db: &Connection,
    iccid: &[u8; 10],
    aid: &[u8],
    message: SmsPpDownload<'_>,
    toolkit: Option<ToolkitReceiver<'_>>,
) -> Result<Option<Vec<u8>>> {
    let single = |toolkit: Option<ToolkitReceiver<'_>>| match toolkit {
        Some(deliver) => deliver(message.envelope_body),
        None if message.from_record => Ok(()),
        None => store_single(db, iccid, aid, message.envelope_body),
    };
    if message.tpdu[0] & 0x40 == 0 {
        return single(toolkit).map(|()| None);
    }
    let [length, body @ ..] = message.user_data else {
        return Err(Sw::DATA);
    };
    let (header, part) = body
        .split_at_checked(usize::from(*length))
        .ok_or(Sw::DATA)?;
    let parsed = header::Header::parse(header)?;
    let Some((reference, total, seq)) = parsed.concat else {
        return single(toolkit).map(|()| None);
    };
    let secured_first = parsed.secured;
    if secured_first {
        // CPL, CHL and the entire command header belong to the first SMS.
        if seq != 1
            || total == 0
            || !matches!(message.coding_scheme, 0xf6 | 0x16)
            || part
                .get(2)
                .is_none_or(|&chl| part.len() < 3 + usize::from(chl))
        {
            return Err(Sw::DATA);
        }
    }
    // Record updates and ENVELOPE downloads have independent concatenation references.
    let reference = parsed.group_reference(reference, message.from_record);
    if !(1..=total).contains(&seq) {
        // TS 23.040 §9.2.3.24.1 requires the whole concat IE to be ignored.
        return single(toolkit).map(|()| None);
    }
    let dcs = message.coding_scheme;
    let part = if let Some(count) = message.septet_count {
        let header_units = ((header.len() + 1) * 8).div_ceil(7);
        Cow::Owned(unpack_septets(
            message.user_data,
            header_units,
            usize::from(count),
        )?)
    } else if dcs < 0x80 && dcs & 0x20 == 0 && matches!(dcs & 12, 4 | 8)
        || dcs >> 4 == 0xe
        || dcs & 0xfc == 0xf4
    {
        Cow::Borrowed(part)
    } else {
        return Err(Sw(0x6a81));
    };
    // An IMS sender identity supplements the TP address. TP-OA includes its
    // own length, so its concatenation with the optional URI is unambiguous.
    let sender = [
        message.originating_address,
        message.sender_uri.unwrap_or_default(),
    ]
    .concat();
    let key = params![iccid, aid, sender, reference];
    // Keep a group's older parts while newer parts are still arriving. Only
    // new parts extend its lifetime, so duplicate retries stay idempotent.
    sql(db.execute(
        "DELETE FROM cat_sms_parts
         WHERE iccid=?1 AND aid=?2 AND (sender,ref) IN (
             SELECT sender,ref FROM cat_sms_parts WHERE iccid=?1 AND aid=?2
             GROUP BY sender,ref HAVING max(received) < unixepoch()-86400
         )",
        params![iccid, aid],
    ))?;
    let existing: Option<(u8, u8, u8, usize)> = sql(db
        .query_row(
            "SELECT total,pid,dcs,count(*) FROM cat_sms_parts
             WHERE iccid=?1 AND aid=?2 AND sender=?3 AND ref=?4 GROUP BY total,pid,dcs",
            key,
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional())?;
    let pid = message.protocol_identifier;
    let count = if let Some((stored_total, stored_pid, stored_dcs, count)) = existing {
        if (stored_total, stored_pid, stored_dcs) != (total, pid, dcs) {
            return Err(Sw::DATA);
        }
        count
    } else {
        let count: usize = sql(db.query_row(
            "SELECT count(*) FROM (
            SELECT 1 FROM cat_sms_parts WHERE iccid=? AND aid=? GROUP BY sender,ref)",
            params![iccid, aid],
            |row| row.get(0),
        ))?;
        if count >= 8 {
            return Err(Sw(0x6a84));
        }
        0
    };
    let previous: Option<(Vec<u8>, bool)> = sql(db
        .query_row(
            "SELECT data,secured FROM cat_sms_parts
             WHERE iccid=? AND aid=? AND sender=? AND ref=? AND seq=?",
            params![iccid, aid, sender, reference, seq],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional())?;
    if let Some((previous, marked)) = previous {
        return (previous == part && marked == secured_first)
            .then_some(None)
            .ok_or(Sw::DATA);
    }
    if count + 1 < usize::from(total) {
        sql(crate::schema::execute_one(
            db,
            "INSERT INTO cat_sms_parts(iccid,aid,sender,ref,seq,total,pid,dcs,data,secured,received)
             VALUES(?,?,?,?,?,?,?,?,?,?,unixepoch())",
            params![
                iccid,
                aid,
                sender,
                reference,
                seq,
                total,
                pid,
                dcs,
                part.as_ref(),
                secured_first,
            ],
        ))?;
        return Ok(None);
    }
    // Keep the completing segment out of durable storage until accepted. A
    // busy applet can decline and be retried with precisely the same segment.
    let mut statement = sql(db.prepare(
        "SELECT seq,data,secured FROM cat_sms_parts
         WHERE iccid=?1 AND aid=?2 AND sender=?3 AND ref=?4 ORDER BY seq",
    ))?;
    let mut rows = sql(statement.query(key))?;
    let mut data = Vec::new();
    let mut secured = secured_first;
    for number in 1..=total {
        if number == seq {
            data.extend_from_slice(&part);
        } else {
            let row = sql(rows.next())?.ok_or(Sw::DATA)?;
            if sql(row.get::<_, u8>(0))? != number {
                return Err(Sw::DATA);
            }
            data.extend(sql(row.get::<_, Vec<u8>>(1))?);
            secured |= sql(row.get::<_, bool>(2))?;
        }
    }
    if secured {
        // The receiver retires the group after dispatch, keeping prior segments
        // available when authentication succeeds but the recipient is busy.
        return Ok(Some(data));
    }
    if let Some(deliver) = toolkit {
        let tpdu = assembled_tpdu(&message, &parsed.retained, &data)?;
        deliver(&message.envelope_with_tpdu(&tpdu)?)?;
    } else if !message.from_record {
        sql(crate::schema::execute_one(
            db,
            "INSERT INTO cat_sms_assembled(iccid,aid,sender,pid,dcs,data,user_header) VALUES(?,?,?,?,?,?,?)
             ON CONFLICT(iccid,aid) DO UPDATE SET sender=excluded.sender,pid=excluded.pid,
             dcs=excluded.dcs,data=excluded.data,user_header=excluded.user_header",
            params![iccid, aid, sender, pid, dcs, data, parsed.retained],
        ))?;
    }
    retire_parts(db, key, total)?;
    Ok(None)
}

/// Retire a completed secured group only after the addressed recipient can
/// consume its last segment. Single-packet downloads have no group to retire.
pub(super) fn finish_group(
    db: &Connection,
    iccid: &[u8; 10],
    aid: &[u8],
    message: SmsPpDownload<'_>,
) -> Result<()> {
    let (size, body) = message.user_data.split_first().ok_or(Sw::DATA)?;
    let header = header::Header::parse(body.get(..usize::from(*size)).ok_or(Sw::DATA)?)?;
    let (reference, total, _) = header.concat.ok_or(Sw::DATA)?;
    let reference = header.group_reference(reference, message.from_record);
    let sender = [
        message.originating_address,
        message.sender_uri.unwrap_or_default(),
    ]
    .concat();
    retire_parts(db, params![iccid, aid, sender, reference], total)
}

fn retire_parts(db: &Connection, key: impl rusqlite::Params, total: u8) -> Result<()> {
    // The completing segment is held in memory. All preceding parts must be
    // retired in the same APDU transaction as delivery to the recipient.
    let changed = sql(db.execute(
        "DELETE FROM cat_sms_parts WHERE iccid=?1 AND aid=?2 AND sender=?3 AND ref=?4",
        key,
    ))?;
    if changed + 1 == usize::from(total) {
        Ok(())
    } else {
        Err(Sw(0x6581))
    }
}

fn assembled_tpdu(message: &SmsPpDownload<'_>, header: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let udl = message
        .tpdu
        .len()
        .checked_sub(message.user_data.len() + 1)
        .ok_or(Sw::DATA)?;
    let mut tpdu = message.tpdu[..udl].to_vec();
    let flags = tpdu.first_mut().ok_or(Sw::DATA)?;
    let octets = if header.is_empty() {
        *flags &= !0x40;
        0
    } else {
        header.len() + 1
    };
    let septets = message.septet_count.is_some();
    let header_units = if septets {
        (octets * 8).div_ceil(7)
    } else {
        octets
    };
    // TS 31.130 §6.2 retains the single-octet TP-UDL even for long messages.
    tpdu.push((header_units + data.len()) as u8);
    if octets != 0 {
        tpdu.push(header.len() as u8);
        tpdu.extend_from_slice(header);
    }
    if septets {
        pack_septets(data, header_units * 7 - octets * 8, &mut tpdu);
    } else {
        tpdu.extend_from_slice(data);
    }
    Ok(tpdu)
}

fn store_single(db: &Connection, iccid: &[u8; 10], aid: &[u8], envelope: &[u8]) -> Result<()> {
    sql(crate::schema::execute_one(
        db,
        "INSERT INTO cat_sms_pp(iccid,aid,envelope) VALUES(?1,?2,?3)
         ON CONFLICT(iccid,aid) DO UPDATE SET envelope=excluded.envelope",
        params![iccid, aid, envelope],
    ))
}

fn pack_septets(septets: &[u8], fill: usize, output: &mut Vec<u8>) {
    let start = output.len();
    output.resize(start + (fill + septets.len() * 7).div_ceil(8), 0);
    for (index, &value) in septets.iter().enumerate() {
        let bit = fill + index * 7;
        let offset = start + bit / 8;
        let shift = bit % 8;
        output[offset] |= value << shift;
        if shift > 1 {
            output[offset + 1] |= value >> (8 - shift);
        }
    }
}

// Strip the UDH and its fill bits. Keep GSM alphabet codes as individual
// septets so an extension escape at a segment boundary survives reassembly.
fn unpack_septets(data: &[u8], start: usize, end: usize) -> Result<Vec<u8>> {
    if start > end || end * 7 > data.len() * 8 {
        return Err(Sw::DATA);
    }
    Ok((start..end)
        .map(|index| {
            let bit = index * 7;
            let offset = bit / 8;
            let pair =
                u16::from_le_bytes([data[offset], data.get(offset + 1).copied().unwrap_or(0)]);
            ((pair >> (bit % 8)) & 0x7f) as u8
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send_segment(
        db: &Connection,
        aid: &[u8],
        seq: u8,
        receive: ToolkitReceiver<'_>,
    ) -> Result<Option<Vec<u8>>> {
        // Use different address TLVs and timestamps for each arriving
        // segment. Both must come from the segment triggering dispatch.
        let address = [0x86, 2, 0x91, seq];
        let devices = [0x82, 2, 0x83, 0x81];
        let mut tpdu = vec![0x40, 2, 0x91, 0x21, 0x7f, 4, 0, 0, 0, 0, 0, 0, seq, 140];
        tpdu.extend([5, 0, 3, 23, 2, seq]);
        tpdu.extend([seq; 134]);
        let envelope = [address.as_slice(), &[0x8b, 0x81, 154], &tpdu, &devices].concat();
        let message = SmsPpDownload {
            from_record: false,
            tpdu: &tpdu,
            originating_address: &tpdu[1..4],
            sender_uri: None,
            protocol_identifier: 0x7f,
            coding_scheme: 4,
            user_data: &tpdu[14..],
            septet_count: None,
            envelope_body: &envelope,
        };
        deliver(db, &[0; 10], aid, message, Some(receive))
    }

    #[test]
    fn toolkit_retries_final_segment_with_the_last_arriving_envelope() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE profiles(iccid BLOB PRIMARY KEY)")
            .unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let iccid = [0; 10];
        db.execute("INSERT INTO profiles VALUES(?)", [&iccid])
            .unwrap();
        let send = |seq, receive: ToolkitReceiver<'_>| send_segment(&db, &[1], seq, receive);
        send(2, &mut |_| panic!("incomplete group")).unwrap();
        send(2, &mut |_| panic!("duplicate")).unwrap();
        let mut received = Vec::new();
        let validate = |envelope: &[u8]| {
            assert_eq!(&envelope[..8], &[0x86, 2, 0x91, 1, 0x8b, 0x82, 1, 26]);
            assert_eq!(envelope[8], 0);
            assert_eq!(envelope[20], 1);
            assert_eq!(envelope[21], 12); // 268 octets modulo 256
            assert_eq!(&envelope[22..156], &[1; 134]);
            assert_eq!(&envelope[156..290], &[2; 134]);
            assert_eq!(&envelope[290..], &[0x82, 2, 0x83, 0x81]);
        };
        assert_eq!(
            send(1, &mut |envelope| {
                validate(envelope);
                received.extend_from_slice(envelope);
                Err(Sw(0x9300))
            }),
            Err(Sw(0x9300))
        );
        send(1, &mut |envelope| {
            assert_eq!(envelope, received);
            Ok(())
        })
        .unwrap();
        let count: usize = db
            .query_row("SELECT count(*) FROM cat_sms_parts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn native_sim_groups_resume_after_reopen_with_the_original_port_mode() {
        let path = std::env::temp_dir().join(format!("vesta-native-sms-{}.db", std::process::id()));
        for broadcast in [false, true] {
            let db = Connection::open(&path).unwrap();
            db.execute_batch("CREATE TABLE profiles(iccid BLOB PRIMARY KEY); INSERT INTO profiles VALUES(zeroblob(10));").unwrap();
            db.execute_batch(SCHEMA).unwrap();
            db.execute_batch(crate::cell_broadcast::SCHEMA).unwrap();
            let mut page = [0; 88];
            page[5] = 0x12;
            page[6..].fill(1);
            if broadcast {
                crate::cell_broadcast::receive(&db, &[0; 10], &[], &page, &mut |_| {
                    panic!("incomplete group")
                })
                .unwrap();
            } else {
                send_segment(&db, &[], 1, &mut |_| panic!("incomplete group")).unwrap();
            }
            drop(db);
            let db = Connection::open(&path).unwrap();
            let mut received = Vec::new();
            let mut receive = |data: &[u8]| {
                received.extend_from_slice(data);
                Ok(())
            };
            if broadcast {
                page[5] = 0x22;
                page[6..].fill(2);
                crate::cell_broadcast::receive(&db, &[0; 10], &[], &page, &mut receive).unwrap();
                assert_eq!(&received[6..], [[1; 82], [2; 82]].concat());
            } else {
                send_segment(&db, &[], 2, &mut receive).unwrap();
                assert_eq!(&received[22..290], [[1; 134], [2; 134]].concat());
            }
            drop(db);
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn toolkit_repacking_preserves_septets_across_byte_boundaries() {
        for n in 0..=257 {
            let text: Vec<_> = (0..n).map(|i| (i % 128) as u8).collect();
            let mut packed = vec![0x7f]; // TPDU prefix
            pack_septets(&text, 0, &mut packed);
            assert_eq!(packed[0], 0x7f);
            assert_eq!(unpack_septets(&packed[1..], 0, n), Ok(text));
        }
    }

    #[test]
    fn toolkit_retains_port_header_and_repacks_7bit_text_after_fill_bits() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE profiles(iccid BLOB PRIMARY KEY)")
            .unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let iccid = [0; 10];
        db.execute("INSERT INTO profiles VALUES(?)", [&iccid])
            .unwrap();
        let receive = |user_data: &[u8], toolkit: ToolkitReceiver<'_>| {
            let mut tpdu = vec![0x40, 2, 0x91, 0x21, 0x7f, 0xf2, 0, 0, 0, 0, 0, 0, 0, 13];
            tpdu.extend_from_slice(user_data);
            let envelope = [&[0x8b, tpdu.len() as u8][..], &tpdu].concat();
            let message = SmsPpDownload {
                from_record: false,
                tpdu: &tpdu,
                originating_address: &tpdu[1..4],
                sender_uri: None,
                protocol_identifier: 0x7f,
                coding_scheme: 0xf2,
                user_data,
                septet_count: Some(13),
                envelope_body: &envelope,
            };
            deliver(&db, &iccid, &[1], message, Some(toolkit))
        };
        // Each segment has four fill bits following the port and concatenation
        // IEs. Removing the concatenation IE leaves only two fill bits.
        receive(
            &[9, 0, 3, 1, 2, 2, 4, 2, 0x7e, 0x7f, 0x20, 0x04],
            &mut |_| panic!("incomplete group"),
        )
        .unwrap();
        let mut calls = 0;
        receive(
            &[9, 4, 2, 0x7e, 0x7f, 0, 3, 1, 2, 1, 0x10, 0x04],
            &mut |list| {
                calls += 1;
                assert_eq!(list[2], 0x40);
                assert_eq!(&list[15..], &[8, 4, 4, 2, 0x7e, 0x7f, 0x04, 0x85]);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(calls, 1);
    }

    #[test]
    fn expiry_uses_the_newest_part_in_each_group() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE profiles(iccid BLOB PRIMARY KEY)")
            .unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let iccid = [0; 10];
        db.execute("INSERT INTO profiles VALUES(?)", [&iccid])
            .unwrap();
        let send = |reference, total, sequence, byte| {
            let data = [5, 0, 3, reference, total, sequence, byte];
            deliver(
                &db,
                &iccid,
                &[1],
                SmsPpDownload {
                    from_record: false,
                    tpdu: &[0x40],
                    originating_address: &[2, 0x91, 0x21],
                    sender_uri: None,
                    protocol_identifier: 0,
                    coding_scheme: 4,
                    user_data: &data,
                    septet_count: None,
                    envelope_body: &[],
                },
                None,
            )
            .unwrap();
        };
        send(1, 3, 1, b'A');
        send(2, 2, 1, b'X');
        send(1, 3, 2, b'B');
        db.execute(
            "UPDATE cat_sms_parts SET received=unixepoch()-86401 WHERE seq=1",
            [],
        )
        .unwrap();
        send(1, 3, 3, b'C');
        let data: Vec<u8> = db
            .query_row("SELECT data FROM cat_sms_assembled", [], |row| row.get(0))
            .unwrap();
        assert_eq!(data, b"ABC");
        send(2, 2, 2, b'Y');
        let remaining: Vec<u8> = db
            .query_row("SELECT data FROM cat_sms_parts", [], |row| row.get(0))
            .unwrap();
        assert_eq!(remaining, b"Y");
    }
}
