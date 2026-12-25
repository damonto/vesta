//! Durable assembly of GSM Cell Broadcast pages for Toolkit and remote file management.
use crate::backend::sql;
use rusqlite::{params, Connection};
use vesta_card::{Result, Sw};

pub(crate) const SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS cat_cb_parts(
        iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE,
        aid BLOB NOT NULL, header BLOB NOT NULL CHECK(length(header)=5),
        seq INTEGER NOT NULL, total INTEGER NOT NULL, data BLOB NOT NULL CHECK(length(data)=82),
        received INTEGER NOT NULL, PRIMARY KEY(iccid,aid,header,seq)) WITHOUT ROWID;";

/// TS 31.115 §5.2 uses the SMS fixed-width CPL and CHL. The six CBS
/// header octets and unused octets of the final page are outside the packet.
pub(crate) fn secured(
    db: &Connection,
    backend: &mut dyn vesta_card::CardBackend,
    card: &mut vesta_card::Card,
    iccid: [u8; 10],
    aid: &[u8],
    page: &[u8; 88],
) -> Result<()> {
    let mut deliver = |message: &[u8]| {
        let body = message.get(6..).ok_or(Sw::DATA)?;
        let length = usize::from(u16::from_be_bytes(*body.first_chunk().ok_or(Sw::DATA)?)) + 2;
        let packet = body.get(..length).ok_or(Sw::DATA)?;
        if body.len() - length >= 82 {
            return Err(Sw::DATA);
        }
        let command = crate::scp::scp80::SecuredCommand::sms(packet)?;
        // §5.3 defines no broadcast return path.
        if command.requires_receipt() {
            return Err(Sw(0x6a81));
        }
        let profile = card
            .active_profile()
            .filter(|p| p.wire_iccid() == iccid)
            .ok_or(Sw::CONDITIONS)?;
        let tar = command.tar();
        if let Some((app, domain)) =
            profile.toolkit_tar_target(tar, vesta_profile::ToolkitEvent::FormattedSmsCb)?
        {
            let minimum = app.toolkit_minimum_spi();
            let mut deciphered = zeroize::Zeroizing::new(message.to_vec());
            let end = 6 + packet.len();
            let verified =
                crate::scp::scp80::authenticate_with_body(&command, db, &iccid, &domain, |body| {
                    deciphered[end - body.len()..end].copy_from_slice(body);
                })?;
            // A busy receiver asks the terminal to retry the same page. Keep
            // the previous counter and multipart group until delivery succeeds.
            sql(db.execute_batch("SAVEPOINT toolkit_broadcast"))?;
            let delivered = crate::messaging::sms_pp::accept_command(
                db, &iccid, domain.aid, minimum, &command, &verified,
            )
            .and_then(|status| {
                if status == 0 {
                    card.deliver_verified_broadcast(tar, &deciphered)
                } else {
                    Ok(())
                }
            });
            if delivered.is_err() {
                sql(db.execute_batch("ROLLBACK TO toolkit_broadcast"))?;
            }
            sql(db.execute_batch("RELEASE toolkit_broadcast"))?;
            return delivered;
        }
        let target = profile.ota_target(tar)?;
        let minimum = target.minimum_security_level;
        let (domain, verified) =
            crate::scp::scp80::authenticate_target(&command, db, profile, target, backend)?;
        let status = crate::messaging::sms_pp::accept_command(
            db, &iccid, domain.aid, minimum, &command, &verified,
        )?;
        if status == 0 {
            card.execute_unacknowledged_ota(
                verified.origin,
                &verified.data,
                usize::from(u16::MAX),
                backend,
            )?;
        }
        Ok(())
    };
    let (number, total) = (page[5] >> 4, page[5] & 15);
    if number == 0 || total == 0 || (number, total) == (1, 1) {
        return deliver(page);
    }
    if number > total {
        return Err(Sw::DATA);
    }
    let mut rejected = None;
    receive(
        db,
        &iccid,
        aid,
        page,
        &mut |message| match deliver(message) {
            // Retire a permanently invalid group so the sender can retry with
            // corrected pages under the same serial.
            Err(sw @ (Sw::DATA | Sw::LENGTH | Sw::NOT_FOUND | Sw(0x6982) | Sw(0x6a81))) => {
                rejected = Some(sw);
                Ok(())
            }
            result => result,
        },
    )?;
    rejected.map_or(Ok(()), Err)
}

pub(crate) fn receive(
    db: &Connection,
    iccid: &[u8; 10],
    aid: &[u8],
    page: &[u8; 88],
    deliver: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    // SN includes the serial's geographical scope, message code and update number.
    // Together with MID and DCS it distinguishes interleaved broadcasts.
    let header = &page[..5];
    let (seq, total) = (page[5] >> 4, page[5] & 15);
    let key = params![iccid, aid, header];
    sql(db.execute(
        "DELETE FROM cat_cb_parts WHERE iccid=?1 AND aid=?2 AND header IN
         (SELECT header FROM cat_cb_parts WHERE iccid=?1 AND aid=?2 GROUP BY header
          HAVING max(received) < unixepoch()-86400)",
        params![iccid, aid],
    ))?;
    let mut pages = sql(db.prepare(
        "SELECT seq,total,data FROM cat_cb_parts
         WHERE iccid=?1 AND aid=?2 AND header=?3 ORDER BY seq",
    ))?;
    let mut rows = sql(pages.query(key))?;
    // A page number occupies four bits. Keep just the received bodies.
    let mut parts: [Option<Vec<u8>>; 15] = Default::default();
    let mut count = 0;
    while let Some(row) = sql(rows.next())? {
        let (n, t): (u8, u8) = (sql(row.get(0))?, sql(row.get(1))?);
        if t != total || !(1..=t).contains(&n) {
            return Err(Sw::DATA);
        }
        parts[usize::from(n - 1)] = Some(sql(row.get(2))?);
        count += 1;
    }
    let payload = &page[6..];
    let current = &mut parts[usize::from(seq - 1)];
    if let Some(previous) = current {
        if previous != payload {
            return Err(Sw::DATA);
        }
        return Ok(());
    }
    if count + 1 < total {
        if count == 0 {
            let groups: usize = sql(db.query_row(
                "SELECT count(DISTINCT header) FROM cat_cb_parts WHERE iccid=?1 AND aid=?2",
                params![iccid, aid],
                |r| r.get(0),
            ))?;
            if groups >= 8 {
                return Err(Sw(0x6a84));
            }
        }
        sql(db.execute(
            "INSERT INTO cat_cb_parts(iccid,aid,header,seq,total,data,received)
             VALUES(?1,?2,?3,?4,?5,?6,unixepoch())",
            params![iccid, aid, header, seq, total, payload],
        ))?;
        return Ok(());
    }
    // Do not consume the previous parts if the sole subscriber replies busy.
    *current = Some(payload.to_vec());
    let mut message = Vec::with_capacity(6 + 82 * usize::from(total));
    message.extend_from_slice(&page[..6]);
    for part in parts.into_iter().flatten() {
        message.extend(part);
    }
    deliver(&message)?;
    sql(db.execute(
        "DELETE FROM cat_cb_parts WHERE iccid=?1 AND aid=?2 AND header=?3",
        key,
    ))?;
    Ok(())
}
