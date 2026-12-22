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
    pub(crate) fn open(path: &Path, identity: Option<(&Path, &str)>) -> Result<Self, Error> {
        Self::open_configured(
            path,
            identity.map(|(directory, server)| IdentityConfig {
                directory,
                server,
                token: None,
            }),
        )
    }
    pub(crate) fn open_configured(
        path: &Path,
        identity: Option<IdentityConfig<'_>>,
    ) -> Result<Self, Error> {
        let lock = OpenOptions::new().read(true).write(true).open(path)?;
        lock.try_lock()?;
        let lock = CardLock(lock);
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        schema::check_format(&db)?;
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
        let (highest_port, mode) = port_state::layout(&db)?;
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
        host.recover_memory_reset()?;
        Ok(host)
    }
}
