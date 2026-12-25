//! TS 31.115 §6 and Annex A. Assemble protected USSD application-mode strings.
use crate::backend::sql;
use rusqlite::{params, Connection};
use vesta_card::{Card, Result, Sw};

#[derive(Clone, Copy)]
struct Application<'a> {
    iccid: [u8; 10],
    aid: &'a [u8],
}

pub(crate) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS scp80_ussd_parts(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, ref INTEGER NOT NULL CHECK(ref BETWEEN 0 AND 255),
        total INTEGER NOT NULL CHECK(total BETWEEN 1 AND 255),
        seq INTEGER NOT NULL CHECK(seq BETWEEN 1 AND total),
        data BLOB NOT NULL CHECK(length(data) BETWEEN 1 AND 156),
        received INTEGER NOT NULL, PRIMARY KEY(iccid,aid,ref,seq)) WITHOUT ROWID;";

pub(crate) fn receive(
    db: &Connection,
    backend: &mut dyn vesta_card::CardBackend,
    card: &mut Card,
    iccid: [u8; 10],
    aid: &[u8],
    data: &[u8],
    acknowledgement: &mut u16,
) -> Result<Vec<u8>> {
    let application = Application { iccid, aid };
    let (&pfi, packet) = data.split_first().ok_or(Sw::DATA)?;
    if pfi & 4 == 0 {
        return deliver(
            db,
            backend,
            card,
            application,
            &data[..1],
            packet,
            acknowledgement,
        );
    }
    let (&[reference, total, seq], part) = packet.split_first_chunk().ok_or(Sw::DATA)?;
    if !(1..=total).contains(&seq) {
        // Annex A explicitly discards a message with an invalid CCF sequence.
        return Ok(Vec::new());
    }
    if part.is_empty() {
        return Err(Sw::DATA);
    }
    if seq == 1 {
        // The complete command header must be present in the first UM (§6.2).
        let (tag, start, cpl) = crate::der::header(part)?;
        let (&chl, rest) = part[start..].split_first().ok_or(Sw::DATA)?;
        if tag != 3 || chl >= 128 || rest.len() < usize::from(chl) || part.len() > start + cpl {
            return Err(Sw::DATA);
        }
    }
    let key = params![iccid, aid, reference];
    sql(db.execute(
        "DELETE FROM scp80_ussd_parts WHERE iccid=?1 AND aid=?2 AND ref IN
         (SELECT ref FROM scp80_ussd_parts WHERE iccid=?1 AND aid=?2 GROUP BY ref
          HAVING max(received) < unixepoch()-86400)",
        params![iccid, aid],
    ))?;
    let (stored_total, count, previous): (Option<u8>, u8, Option<Vec<u8>>) = sql(db.query_row(
        "SELECT min(total),count(*),max(CASE WHEN seq=?4 THEN data END) FROM scp80_ussd_parts
         WHERE iccid=?1 AND aid=?2 AND ref=?3",
        params![iccid, aid, reference, seq],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    ))?;
    if stored_total.is_some_and(|n| n != total) {
        return Err(Sw::DATA);
    }
    if let Some(previous) = previous {
        return (part == previous).then(Vec::new).ok_or(Sw::DATA);
    }
    if count < total - 1 {
        if count == 0 {
            let groups: usize = sql(db.query_row(
                "SELECT count(DISTINCT ref) FROM scp80_ussd_parts WHERE iccid=? AND aid=?",
                params![iccid, aid],
                |row| row.get(0),
            ))?;
            if groups >= 8 {
                return Err(Sw(0x6a84));
            }
        }
        let stored = sql(db.execute(
            "INSERT INTO scp80_ussd_parts(iccid,aid,ref,total,seq,data,received)
             VALUES(?,?,?,?,?,?,unixepoch())",
            params![iccid, aid, reference, total, seq, part],
        ))?;
        if stored != 1 {
            return Err(Sw(0x6581));
        }
        return Ok(Vec::new());
    }

    // Leave the final fragment unstaged so a transient failure can retry it.
    let mut select = sql(db.prepare(
        "SELECT data,seq FROM scp80_ussd_parts WHERE iccid=?1 AND aid=?2 AND ref=?3
         UNION ALL SELECT ?4,?5 ORDER BY seq",
    ))?;
    let mut rows = sql(select.query(params![iccid, aid, reference, part, seq]))?;
    let mut bytes = Vec::new();
    while let Some(row) = sql(rows.next())? {
        bytes.extend(sql(row.get::<_, Vec<u8>>(0))?);
    }
    drop(rows);
    let result = deliver(
        db,
        backend,
        card,
        application,
        &data[..4],
        &bytes,
        acknowledgement,
    );
    if result.is_ok()
        || matches!(
            result,
            Err(Sw::DATA | Sw::LENGTH | Sw::NOT_FOUND | Sw(0x6982) | Sw(0x6a81))
        )
    {
        let retired = sql(db.execute(
            "DELETE FROM scp80_ussd_parts WHERE iccid=? AND aid=? AND ref=?",
            key,
        ))?;
        if retired != usize::from(count) {
            return Err(Sw(0x6581));
        }
    }
    result
}

fn deliver(
    db: &Connection,
    backend: &mut dyn vesta_card::CardBackend,
    card: &mut Card,
    application: Application<'_>,
    framing: &[u8],
    packet: &[u8],
    acknowledgement: &mut u16,
) -> Result<Vec<u8>> {
    let Application { iccid, aid } = application;
    let command = crate::scp::scp80::SecuredCommand::ussd(packet)?;
    let tar = command.tar();
    let profile = card
        .active_profile()
        .filter(|p| p.wire_iccid() == iccid)
        .ok_or(Sw::CONDITIONS)?;
    let Some((app, domain)) =
        profile.toolkit_tar_target(tar, vesta_profile::ToolkitEvent::FormattedUssd)?
    else {
        return deliver_native(db, backend, card, application, command);
    };
    let minimum = app.toolkit_minimum_spi();
    let mut string = zeroize::Zeroizing::new(vec![0x96]);
    string.extend_from_slice(framing);
    let verified =
        crate::scp::scp80::authenticate_with_body(&command, db, &iccid, &domain, |body| {
            string.extend_from_slice(&packet[..packet.len() - body.len()]);
            string.extend_from_slice(body);
        })?;
    if command.requires_receipt() {
        crate::messaging::ussd_submit::ensure_slot(db, &iccid, aid)?;
    }
    sql(db.execute_batch("SAVEPOINT toolkit_ussd"))?;
    let accepted = crate::messaging::sms_pp::accept_command(
        db, &iccid, domain.aid, minimum, &command, &verified,
    );
    let result = (|| {
        let status = accepted?;
        let posted = if status == 0 {
            card.deliver_verified_ussd(tar, &string)?
        } else {
            None
        };
        let data = posted
            .as_ref()
            .map_or(&[][..], |reply| reply.data.as_slice());
        let reply = response(db, card, application, &verified, status, data, false)?;
        if posted.is_some_and(|reply| !reply.success) {
            *acknowledgement = 0x6200;
        }
        Ok(reply)
    })();
    if result.is_err() {
        sql(db.execute_batch("ROLLBACK TO toolkit_ussd"))?;
    }
    sql(db.execute_batch("RELEASE toolkit_ussd"))?;
    result
}

/// TS 31.115 §6: the FACILITY return result carries a single USSD string.
/// Larger responses are delivered by SEND USSD after an authenticated 0C notice.
fn deliver_native(
    db: &Connection,
    backend: &mut dyn vesta_card::CardBackend,
    card: &mut vesta_card::Card,
    application: Application<'_>,
    command: crate::scp::scp80::SecuredCommand<'_>,
) -> Result<Vec<u8>> {
    let Application { iccid, aid } = application;
    let tar = command.tar();
    let profile = card
        .active_profile()
        .filter(|p| p.wire_iccid() == iccid)
        .ok_or(Sw::CONDITIONS)?;
    let target = profile.ota_target(tar)?;
    let minimum = target.minimum_security_level;
    let ram = matches!(
        target.application,
        vesta_card::OtaApplication::ApplicationManagement
    );
    let (domain, verified) =
        crate::scp::scp80::authenticate_target(&command, db, profile, target, backend)?;
    let budget = verified.script_budget(crate::messaging::ussd_submit::PACKET_LIMIT)?;
    vesta_card::Card::check_rfm_response_budget(tar, &verified.data, budget)?;
    if command.requires_receipt() {
        crate::messaging::ussd_submit::ensure_slot(db, &iccid, aid)?;
    }
    let status = crate::messaging::sms_pp::accept_command(
        db, &iccid, domain.aid, minimum, &command, &verified,
    )?;
    let origin = verified.origin;
    if status == 0 && ram && verified.data.first() == Some(&0x81) {
        let reply = crate::scp::scp81::trigger(card, tar, &verified.data)?;
        return response(db, card, application, &verified, status, &reply, false);
    }
    let verified = std::sync::Arc::new(verified);
    if status == 0 {
        match vesta_card::RfmPush::parse(tar, &verified.data) {
            Ok(Some(push)) => {
                let format = push.reply;
                let interrupted = format.encode(&[1, 0x64, 0], budget)?;
                let fallback = verified.receipt(0, &interrupted).map_err(|_| Sw(0x6581))?;
                let callback: vesta_card::PushReceipt = if fallback.is_empty() {
                    Box::new(|_, _| Ok(()))
                } else {
                    let verified = verified.clone();
                    let owner = aid.to_vec();
                    Box::new(move |backend, result| {
                        let data = format.encode(result, budget)?;
                        let packet = verified.receipt(0, &data).map_err(|_| Sw(0x6581))?;
                        backend.replace_ussd_receipt(&iccid, &owner, &packet)
                    })
                };
                let mut nonce = [0; 4];
                if push.operation == 2 {
                    openssl::rand::rand_bytes(&mut nonce).map_err(|_| Sw(0x6581))?;
                }
                if let Err(sw) =
                    card.start_ota_push(tar, push.operation, push.fields, nonce, callback)
                {
                    let [hi, lo] = sw.0.to_be_bytes();
                    let data = format.encode(&[1, hi, lo], budget)?;
                    return response(db, card, application, &verified, 0, &data, false);
                }
                if fallback.is_empty() {
                    return Ok(Vec::new());
                }
                crate::messaging::ussd_submit::queue(db, &iccid, aid, &fallback)?;
                return response(db, card, application, &verified, 8, &[], false);
            }
            Err(sw) => {
                let [hi, lo] = sw.0.to_be_bytes();
                return response(db, card, application, &verified, 0, &[1, hi, lo], false);
            }
            Ok(None) => (),
        }
    }
    if status == 0 && !command.requires_receipt() {
        card.execute_unacknowledged_ota(origin, &verified.data, budget, backend)?;
        return Ok(Vec::new());
    }
    let early = status == 0 && command.success_receipt();
    if early
        && card.suspend_ota_for_ussd(origin, &verified.data, budget, aid, || {
            let verified = verified.clone();
            let owner = aid.to_vec();
            Box::new(move |backend, result| {
                let packet = verified.receipt(0, result).map_err(|_| Sw(0x6581))?;
                backend.replace_ussd_receipt(&iccid, &owner, &packet)
            })
        })?
    {
        let error = vesta_card::suspension_error_response(&verified.data);
        let fallback = verified.receipt(0, error).map_err(|_| Sw(0x6581))?;
        crate::messaging::ussd_submit::queue(db, &iccid, aid, &fallback)?;
        return response(db, card, application, &verified, 8, &[], false);
    }
    let result = if early {
        card.execute_ota_with_receipt(
            origin,
            &verified.data,
            budget,
            backend,
            vesta_card::ReceiptBearer::Ussd,
        )?
    } else if status == 0 {
        card.execute_ota_script_with(origin, &verified.data, budget, backend)?
    } else {
        Vec::new()
    };
    response(db, card, application, &verified, status, &result, early)
}

/// A direct return result has one PFI octet and at most 159 packet octets.
/// A longer PoR travels by proactive SEND USSD after the short 0C notice.
fn response(
    db: &Connection,
    card: &mut Card,
    application: Application<'_>,
    verified: &crate::scp::scp80::Verified,
    status: u8,
    data: &[u8],
    early: bool,
) -> Result<Vec<u8>> {
    let mut packet = verified.receipt(status, data).map_err(|_| Sw(0x6581))?;
    if packet.is_empty() {
        return Ok(packet);
    }
    if packet.len() > 159 {
        crate::messaging::ussd_submit::queue(db, &application.iccid, application.aid, &packet)?;
        packet = verified.receipt(0x0c, &[]).map_err(|_| Sw(0x6581))?;
        packet.insert(0, 1);
    } else {
        packet.insert(0, 1);
        if early {
            card.expect_direct_receipt(&packet);
        }
    }
    Ok(packet)
}
