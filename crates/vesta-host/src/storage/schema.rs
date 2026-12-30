use super::{Arguments, Operation, Result, Store};
use crate::storage::access::card as card_records;
pub(crate) fn expect_one(changed: usize) -> Result<()> {
    if changed == 1 {
        Ok(())
    } else {
        Err(format!("expected one card record, changed {changed}").into())
    }
}
pub(crate) fn execute_one(store: &Store, operation: Operation, args: impl Arguments) -> Result<()> {
    expect_one(store.execute(operation, args)?)
}
pub(crate) fn create(db: &Store) -> Result<()> {
    execute_one(db, card_records::INSERT_FACTORY_RAT, [])?;
    execute_one(db, card_records::INSERT_RSP_CLOCK, [])?;
    crate::aka::gba::local::init(db)
}
pub(crate) fn check_format(db: &Store) -> Result<()> {
    let invalid = db.query_one(card_records::HAS_PENDING_MEMORY_RESET_BY_ALL, [], |row| {
        row.get::<_, bool>(0)
    })?;
    if invalid {
        return Err("invalid stored memory reset marker".into());
    }
    db.validate_records()
}
