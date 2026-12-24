//! Open a card and resume work that was committed before shutdown.
mod profiles;

use super::{
    available_profile_space, available_ram, configuration, CardLock, Host, IdentityConfig,
};
use crate::{
    aka, identity::Identity, port_state, rfm_chain, rpm_switch, rsp, schema, suspension, Error,
};
use rusqlite::{Connection, OpenFlags};
use std::{fs::OpenOptions, path::Path};
use vesta_card::lsi::{LsiBase, MepMode};

impl Host {
    fn recover_pending_content(&mut self) -> Result<(), Error> {
        let pending = self
            .db
            .prepare("SELECT iccid,aid FROM scp11_pending_content ORDER BY position DESC")?
            .query_map([], |r| {
                Ok((r.get::<_, [u8; 10]>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if !pending.is_empty() {
            let tx = self.db.transaction()?;
            let old: Vec<_> = self
                .card
                .profiles()
                .iter()
                .map(vesta_card::CardProfile::wire_iccid)
                .collect();
            let enabled = Self::enabled_profiles(&self.card);
            for (iccid, aid) in pending {
                self.card
                    .rollback_pending_content(iccid, &aid)
                    .map_err(|_| "could not roll back pending SCP11c content")?;
            }
            Self::sync(&self.card, &tx, &old, &enabled, self.id.as_ref())?;
            schema::DeleteRows::prepare(&tx, "scp11_pending_content")?.execute(&[])?;
            self.card.free_nvm_bytes = available_profile_space(&tx, &self.card)?;
            self.card.free_ram_bytes = available_ram(&self.card)?;
            tx.commit()?;
            self.card.clear_modified_files();
        }
        Ok(())
    }

    pub(crate) fn open(path: &Path, identity: Option<(&Path, &str)>) -> Result<Self, Error> {
        Self::open_configured(
            path,
            identity.map(|(directory, server)| IdentityConfig {
                directory,
                server,
                token: None,
            }),
            true,
        )
    }
    pub(crate) fn open_configured(
        path: &Path,
        identity: Option<IdentityConfig<'_>>,
        allow_multiple_ports: bool,
    ) -> Result<Self, Error> {
        log::debug!("Opening card database {}", path.display());
        let lock = OpenOptions::new().read(true).write(true).open(path)?;
        lock.try_lock()?;
        let lock = CardLock(lock);
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        crate::logging::trace_database(&db);
        schema::check_format(&db)?;
        let (highest_port, mode) = port_state::layout(&db)?;
        if !allow_multiple_ports && highest_port != 0 {
            return Err("serving a multi-port card requires an rsp-v3 build".into());
        }
        db.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA;",
        )?;
        aka::validate_saved_test_keys(&db)?;
        // The SQLite schema allows several rows, but all port and notification state
        // belongs to a single card identity.
        let eid: [u8; 16] = db.query_one("SELECT eid FROM card", [], |r| r.get(0))?;
        let card_eid = vesta_card::Eid::try_from(eid)?;
        let id = identity
            .map(|config| {
                Identity::load(config.directory, config.server.into(), &eid, config.token)
            })
            .transpose()?;
        let mut card = configuration::load(&db, card_eid, highest_port, mode)?;
        if let Some(id) = &id {
            configuration::apply_identity(&mut card, id)?;
        }
        let history = db.query_one("SELECT cold_atr_history FROM card", [], |row| row.get(0))?;
        card.restore_cold_atr_history(history)
            .map_err(|_| "invalid cold ATR historical bytes")?;
        profiles::load(&db, &mut card)?;
        port_state::restore(&db, &mut card, highest_port)?;
        {
            let mut query = db.prepare(
                "SELECT port,channel,iccid,aid,path,tag FROM cat_file_updates ORDER BY port,channel",
            )?;
            let mut rows = query.query([])?;
            while let Some(row) = rows.next()? {
                card.select_port(row.get(0)?)
                    .map_err(|_| "invalid port in pending file update")?;
                card.restore_file_update(vesta_card::PendingFileUpdate {
                    channel: row.get(1)?,
                    iccid: row.get(2)?,
                    aid: row.get(3)?,
                    path: row.get(4)?,
                    tag: row.get(5)?,
                })
                .map_err(|_| "invalid pending file update")?;
            }
        }
        rpm_switch::restore(&db, &mut card)?;
        card.select_port(0).map_err(|_| "missing basic port")?;
        card.installation_receipt_available = rsp::receipt_number_available(&db)?;
        card.free_nvm_bytes = available_profile_space(&db, &card)?;
        card.free_ram_bytes = available_ram(&card)?;
        rfm_chain::restore(&db, &mut card)?;
        suspension::restore_marker(&db, &mut card)?;
        card.select_port(0).map_err(|_| "missing basic port")?;
        let base = if highest_port == 0 {
            None
        } else {
            Some(
                LsiBase::new(
                    highest_port,
                    highest_port + u8::from(mode == MepMode::B),
                    &[mode],
                )
                .map_err(|_| "invalid MEP configuration")?,
            )
        };
        let mut host = Self {
            base,
            card,
            db,
            id,
            eid,
            session: rsp::Session::default(),
            failed: false,
            _lock: lock,
        };
        host.recover_pending_content()?;
        host.recover_memory_reset()?;
        log::debug!(
            "Restored card eid={eid:02X?} profiles={} ports={} free_nvm={} free_ram={}",
            host.card.profiles().len(),
            u16::from(highest_port) + 1,
            host.card.free_nvm_bytes,
            host.card.free_ram_bytes
        );
        Ok(host)
    }
}
