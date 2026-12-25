//! SGP.22 §§2.10 and 5.7.25. Bind each package to one common-authentication session.
use super::{
    notifications::{
        clear_subscriptions, management_notification, save_subscriptions, store_notification,
    },
    Session,
};
use crate::{
    backend::{sql, Backend},
    der::{end, next, uint, uint64, wrap},
    identity::verify,
    storage::schema::{execute_one, DeleteRows},
};
use rusqlite::{params, Connection};
use vesta_card::{Card, CardProfile, Result, RspBackend, Sw};
use vesta_rsp::provisioning::{parse_int, protocol_error};
use vesta_rsp::rpm::{execute, terminated, Change, MAX_PACKAGE};

// All rows belong to the APDU transaction. The next command in this package
// must see the updated subscriptions and manager permissions immediately.
pub(crate) fn save_metadata(db: &Connection, p: &CardProfile) -> rusqlite::Result<()> {
    let iccid = p.wire_iccid();
    let id = iccid.as_slice();
    let d = &p.details;
    execute_one(
        db,
        "UPDATE profiles SET provider=?,name=?,policy=? WHERE iccid=?",
        params![p.provider, p.name, d.policy.mask(), id],
    )?;
    save_subscriptions(db, id, d.notification_configuration())?;
    DeleteRows::prepare(db, "profile_icons WHERE iccid=?")?.execute(params![id])?;
    if let Some(kind) = d.icon_type {
        execute_one(
            db,
            "INSERT INTO profile_icons VALUES(?,?,?)",
            params![id, kind, d.icon],
        )?;
    }
    DeleteRows::prepare(db, "profile_vendor_services WHERE iccid=?")?.execute(params![id])?;
    if let Some(value) = &d.vendor_services {
        execute_one(
            db,
            "INSERT INTO profile_vendor_services VALUES(?,?)",
            params![id, value],
        )?;
    }
    DeleteRows::prepare(db, "profile_rpm_configuration WHERE iccid=?")?.execute(params![id])?;
    if let Some(value) = &d.rpm_configuration {
        execute_one(
            db,
            "INSERT INTO profile_rpm_configuration VALUES(?,?)",
            params![id, value.as_bytes()],
        )?;
    }
    DeleteRows::prepare(db, "profile_device_change_configuration WHERE iccid=?")?
        .execute(params![id])?;
    if let Some(value) = &d.device_change {
        execute_one(
            db,
            "INSERT INTO profile_device_change_configuration(iccid,configuration) VALUES(?,?)",
            params![id, value.as_bytes()],
        )?;
    }
    DeleteRows::prepare(db, "profile_lpr_configuration WHERE iccid=?")?.execute(params![id])?;
    if let Some(value) = &d.lpr {
        execute_one(
            db,
            "INSERT INTO profile_lpr_configuration VALUES(?,?)",
            params![id, value.as_bytes()],
        )?;
    }
    DeleteRows::prepare(db, "profile_services WHERE iccid=?")?.execute(params![id])?;
    if d.hri_server_address.is_some() || d.service_description.is_some() {
        execute_one(
            db,
            "INSERT INTO profile_services VALUES(?,?,?)",
            params![
                id,
                d.hri_server_address,
                d.service_description.map(|s| s.der_value())
            ],
        )?;
    }
    Ok(())
}

impl Backend<'_> {
    pub(super) fn process_rpm(&mut self, card: &mut Card, mut value: &[u8]) -> Result<Vec<u8>> {
        if self.session.port.is_some_and(|port| port != self.port) {
            self.discard_session();
            return Err(Sw::CONDITIONS);
        }
        if self.session.download.is_some() {
            return Err(Sw::CONDITIONS);
        }
        let session = std::mem::take(self.session);
        let signed = next(&mut value, 0x30)?;
        let mut fields = signed.value;
        let tx = next(&mut fields, 0x80)?.value;
        if !(1..=16).contains(&tx.len()) {
            return Err(Sw::DATA);
        }
        let Some(server) = session
            .profile_server()
            .filter(|_| !session.card_sig.is_empty())
        else {
            return Ok(protocol_error(0xbf44, tx, 4));
        };
        let signature = next(&mut value, 0x5f37)?;
        let target_port = if value.is_empty() {
            None
        } else {
            Some(
                parse_int(next(&mut value, 2)?.value)?
                    .try_into()
                    .map_err(|_| Sw::DATA)?,
            )
        };
        end(value)?;
        let id = self.identity.ok_or(Sw::CONDITIONS)?;
        let result = if verify(
            &server.auth,
            &[signed.raw, &session.card_sig].concat(),
            signature.value,
        )
        .is_err()
        {
            uint(0x81, 2)
        } else if tx != session.tx {
            uint(0x81, 5)
        } else {
            let package = next(&mut fields, 0xa1)?;
            if !fields.is_empty() {
                end(next(&mut fields, 0x82)?.value)?;
            }
            end(fields)?;
            let ci = server
                .root()
                .subject_key_id()
                .ok_or(Sw::CONDITIONS)?
                .as_slice()
                .try_into()
                .map_err(|_| Sw::CONDITIONS)?;
            // Until the directory, all commands and their final result commit, no
            // individual command survives an interruption. The durable RPR therefore
            // contains only rpmProcessingTerminated(interruption).
            if !package.value.is_empty() && package.value.len() <= MAX_PACKAGE {
                self.stage_interruption(&session, signature.raw)?;
            }
            execute(
                card,
                server.oid(),
                ci,
                target_port,
                package.value,
                |change| {
                    let iccid = match change {
                        Change::Updated(p) => return sql(save_metadata(self.db, p)),
                        Change::Deleted(iccid) => iccid,
                    };
                    management_notification(self.db, Some(id), iccid, 2).map_err(|_| Sw(0x6581))?;
                    // Consume subscriptions here so directory synchronization cannot emit a local delete.
                    sql(clear_subscriptions(self.db, iccid))
                },
            )
            // Protocol errors are encoded in the command results. Any internal
            // failure must roll back the entire package and keep the staged RPR.
            .map_err(|_| Sw(0x6581))?
        };
        let seq = self.next_sequence()?;
        let fields = self.store_rpm_result(&session, signature.raw, seq, &result)?;
        Ok(wrap(0xbf44, &wrap(0xa0, &fields)))
    }

    fn stage_interruption(&mut self, session: &Session, signature: &[u8]) -> Result<()> {
        let tx = self.transaction.take().ok_or(Sw(0x6581))?;
        let seq = self.next_sequence()?;
        self.store_rpm_result(session, signature, seq, &wrap(0xa0, &terminated(3)))?;
        sql(tx.commit())?;

        // The exclusive card lock prevents another APDU between these transactions.
        // Removing the provisional notification and returning its reserved sequence
        // number are rolled back together if normal execution cannot commit.
        self.transaction = Some(sql(self.db.unchecked_transaction())?);
        if sql(self
            .db
            .execute("DELETE FROM notifications WHERE seq=? AND event=1", [seq]))?
            != 1
            || sql(self
                .db
                .execute("UPDATE card SET seq=seq-1 WHERE seq=?", [seq]))?
                != 1
        {
            return Err(Sw(0x6581));
        }
        Ok(())
    }

    fn store_rpm_result(
        &self,
        session: &Session,
        signature: &[u8],
        seq: u64,
        result: &[u8],
    ) -> Result<Vec<u8>> {
        let metadata = wrap(
            0xbf2f,
            &[
                uint64(0x80, seq),
                wrap(0x81, &[0, 1]),
                wrap(12, &session.server_address),
            ]
            .concat(),
        );
        let data = wrap(
            0xa0,
            &[
                wrap(0x80, &session.tx),
                metadata.clone(),
                wrap(6, session.profile_server().ok_or(Sw::CONDITIONS)?.oid()),
                wrap(0xa2, result),
            ]
            .concat(),
        );
        let proof = session
            .signer()?
            .sign(&[data.as_slice(), signature].concat())
            .map_err(|_| Sw(0x6581))?;
        let proof = next(&mut proof.as_slice(), 0x5f37).map_err(|_| Sw(0x6581))?;
        let fields = [data, wrap(0x81, proof.value)].concat();
        sql(store_notification(
            self.db,
            seq,
            1,
            &metadata,
            &wrap(0xa1, &fields),
        ))?;
        Ok(fields)
    }
}

#[cfg(all(test, feature = "rsp-v3"))]
mod interruption_test;
