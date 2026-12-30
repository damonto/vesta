//! Open a card and resume work that was committed before shutdown.

use super::{
    available_profile_space, available_ram, configuration, CardLock, Host, IdentityConfig,
};
use crate::{
    aka,
    identity::Identity,
    rsp,
    storage::{ports, profiles, registry, rfm_chain, rpm_switch, schema, suspension},
    Error,
};
use rusqlite::{config::DbConfig, Connection, OpenFlags};
use std::path::Path;
use vesta_card::lsi::{LsiBase, MepMode};

impl Host {
    fn recover_pending_content(&mut self) -> Result<(), Error> {
        let pending = registry::pending_content(&self.db)?;
        if !pending.is_empty() {
            let tx = self.db.transaction()?;

            let enabled = crate::storage::enabled_profiles(&self.card);
            for (iccid, aid) in pending {
                self.card
                    .rollback_pending_content(iccid, &aid)
                    .map_err(|_| "could not roll back pending SCP11c content")?;
            }
            crate::storage::sync(&self.card, &tx, &enabled, self.id.as_ref())?;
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
        let lock = CardLock::acquire(path)?;
        let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
        // Keep the per-Profile recovery queries and common APDU statements
        // resident together, independently of the size of the directory.
        db.set_prepared_statement_cache_capacity(64);
        crate::logging::trace_database(&mut db)?;
        schema::check_format(&db)?;
        let (highest_port, mode) = ports::layout(&db)?;
        if !allow_multiple_ports && highest_port != 0 {
            return Err("serving a multi-port card requires an rsp-v3 build".into());
        }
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
        // Registration marks each entry for insertion. These Profiles already
        // match the database. Start tracking before replaying pending work.
        card.clear_modified_files();
        ports::restore(&db, &mut card, highest_port)?;
        ports::restore_file_updates(&db, &mut card)?;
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
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)?;
        db.execute_batch(
            "PRAGMA foreign_keys=ON; PRAGMA journal_mode=DELETE; PRAGMA synchronous=EXTRA;",
        )?;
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
            host.card.profile_count(),
            u16::from(highest_port) + 1,
            host.card.free_nvm_bytes,
            host.card.free_ram_bytes
        );
        Ok(host)
    }
}
