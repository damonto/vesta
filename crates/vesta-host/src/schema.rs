//! Create the current card database and check its format on open.
use crate::{
    aka, ara, cell_broadcast, crl, enterprise, memory_reset, mms, rfm_chain, rpm_switch, scp80,
    sms_pp, ussd, ussd_submit, Error,
};
use rusqlite::{Connection, OptionalExtension};

pub(super) fn expect_one(changed: usize) -> rusqlite::Result<()> {
    match changed {
        1 => Ok(()),
        n => Err(rusqlite::Error::StatementChangedRows(n)),
    }
}

/// Execute a write that must affect exactly one row for the operation to succeed.
pub(super) fn execute_one(
    db: &Connection,
    statement: &str,
    params: impl rusqlite::Params,
) -> rusqlite::Result<()> {
    expect_one(db.execute(statement, params)?)
}

/// A deletion may match an empty range but must clear all matching rows.
/// Both statements run in the caller's write transaction.
pub(super) struct DeleteRows<'db> {
    delete: rusqlite::Statement<'db>,
    remaining: rusqlite::Statement<'db>,
}

impl<'db> DeleteRows<'db> {
    pub(super) fn prepare(db: &'db Connection, from_where: &'static str) -> rusqlite::Result<Self> {
        Ok(Self {
            delete: db.prepare(&format!("DELETE FROM {from_where}"))?,
            remaining: db.prepare(&format!("SELECT EXISTS(SELECT 1 FROM {from_where})"))?,
        })
    }

    pub(super) fn execute(&mut self, key: &[&dyn rusqlite::ToSql]) -> rusqlite::Result<()> {
        self.execute_count(key).map(|_| ())
    }

    pub(super) fn execute_count(
        &mut self,
        key: &[&dyn rusqlite::ToSql],
    ) -> rusqlite::Result<usize> {
        let changed = self.delete.execute(key)?;
        if self.remaining.query_row(key, |row| row.get::<_, bool>(0))? {
            return Err(rusqlite::Error::StatementChangedRows(changed));
        }
        Ok(changed)
    }
}

// Outside the range used by hosts with feature-dependent schema versions.
pub(crate) const VERSION: i32 = 2004;

pub(crate) fn check_format(db: &Connection) -> Result<(), Error> {
    let stored: i32 = db.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if stored != VERSION {
        return Err(
            format!("unsupported card database version {stored}, expected {VERSION}").into(),
        );
    }
    // Enabling foreign_keys on this connection only checks future writes. Rows
    // left by another writer must still belong to an installed Profile or port.
    let orphaned_table: Option<String> = db
        .query_row("PRAGMA foreign_key_check", [], |row| row.get(0))
        .optional()?;
    if let Some(table) = orphaned_table {
        return Err(format!("invalid stored foreign key in {table}").into());
    }
    Ok(())
}

/// Run inside the transaction that publishes the personalised card.
pub(crate) fn create(db: &Connection) -> rusqlite::Result<()> {
    for ddl in [
        include_str!("schema/card.sql"),
        ara::KEY_SCHEMA,
        scp80::keys::SCHEMA,
        rfm_chain::SCHEMA,
        crate::scp81::recovery::SCHEMA,
        rpm_switch::SCHEMA,
        enterprise::SCHEMA,
        crl::CLOCK_SCHEMA,
        crate::csim_packet::SCHEMA,
        cell_broadcast::SCHEMA,
        crate::prose::SCHEMA,
        ussd::SCHEMA,
        crate::suspension::SCHEMA,
        memory_reset::SCHEMA,
        mms::SCHEMA,
        ussd_submit::SCHEMA,
    ] {
        db.execute_batch(ddl)?;
    }
    aka::init(db)?;
    ara::init(db)?;
    sms_pp::init(db)?;
    db.pragma_update(None, "user_version", VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_rejects_unknown_formats_without_rewriting_them() {
        let db = Connection::open_in_memory().unwrap();
        for version in [0, 13, 783, VERSION - 1, VERSION + 1] {
            db.pragma_update(None, "user_version", version).unwrap();
            assert!(check_format(&db).is_err());
            assert!(!db.table_exists(None, "card").unwrap());
            assert_eq!(
                db.pragma_query_value(None, "user_version", |r| r.get::<_, i32>(0))
                    .unwrap(),
                version
            );
        }
    }
}
