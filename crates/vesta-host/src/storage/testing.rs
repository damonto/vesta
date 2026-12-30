use super::{
    database::{Result, Store, RECORDS},
    fields::Field,
    records::{definition, Record},
};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    path::PathBuf,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Write {
    Insert,
    Update,
    Delete,
}

#[derive(Clone, Debug)]
pub(crate) struct Fault {
    action: Write,
    table: &'static str,
    conditions: Vec<(&'static str, Field)>,
    changed: Option<&'static str>,
    prefix: Option<(&'static str, Vec<u8>)>,
}

impl Fault {
    pub(crate) fn new(action: Write, table: &'static str) -> Self {
        Self {
            action,
            table,
            conditions: Vec::new(),
            changed: None,
            prefix: None,
        }
    }

    pub(crate) fn field(
        mut self,
        name: &'static str,
        value: impl super::fields::EncodeField,
    ) -> Self {
        self.conditions.push((name, value.field().unwrap()));
        self
    }

    pub(crate) fn changed(mut self, name: &'static str) -> Self {
        self.changed = Some(name);
        self
    }

    pub(crate) fn prefix(mut self, name: &'static str, prefix: &[u8]) -> Self {
        self.prefix = Some((name, prefix.into()));
        self
    }

    fn matches(&self, action: Write, record: &Record, previous: Option<&Record>) -> bool {
        self.action == action
            && self.table == record.table.name
            && self
                .conditions
                .iter()
                .all(|(name, value)| record[*name] == *value)
            && self
                .changed
                .is_none_or(|field| previous.is_some_and(|old| old[field] != record[field]))
            && self.prefix.as_ref().is_none_or(|(field, bytes)| {
                record[*field]
                    .as_blob()
                    .is_ok_and(|value| value.starts_with(bytes))
            })
    }
}

thread_local! {
    static REOPEN_FAULTS: RefCell<HashMap<PathBuf, Fault>> = RefCell::default();
}

#[derive(Default)]
pub(super) struct TestState {
    pub(super) path: Option<PathBuf>,
    pub(super) allow_invalid: Cell<bool>,
    pub(super) fail_commit: Cell<bool>,
    pub(super) calls: Cell<usize>,
    fault: RefCell<Option<Fault>>,
}

impl Store {
    pub(crate) fn fail_write(&self, fault: Fault) {
        self.tests.fault.replace(Some(fault));
    }

    pub(crate) fn fail_write_across_reopen(&self, fault: Fault) {
        REOPEN_FAULTS
            .with_borrow_mut(|faults| faults.insert(self.tests.path.clone().unwrap(), fault));
    }

    pub(crate) fn clear_fault(&self) {
        self.tests.fault.take();
        if let Some(path) = &self.tests.path {
            REOPEN_FAULTS.with_borrow_mut(|faults| faults.remove(path));
        }
    }

    pub(crate) fn fail_next_commit(&self) {
        self.tests.fail_commit.set(true);
    }

    pub(super) fn check_write(
        &self,
        action: Write,
        record: &Record,
        previous: Option<&Record>,
    ) -> Result<()> {
        let matches = |fault: &Fault| fault.matches(action, record, previous);
        if self.tests.fault.borrow().as_ref().is_some_and(matches)
            || self.tests.path.as_ref().is_some_and(|path| {
                REOPEN_FAULTS.with_borrow(|faults| faults.get(path).is_some_and(matches))
            })
        {
            return Err(format!("injected {action:?} failure in {}", record.table.name).into());
        }
        Ok(())
    }

    pub(crate) fn allow_invalid_fixture(&self) {
        self.tests.allow_invalid.set(true);
    }

    pub(crate) fn operation_count(&self) -> usize {
        self.tests.calls.get()
    }

    pub(super) fn package_contents(&self, record: &Record) -> Result<Vec<u8>> {
        use vesta_profile::ProfileSource;
        let length = record["package_length"].number()?.try_into()?;
        let iccid = record["iccid"].as_blob()?.try_into()?;
        let mut package = super::packages::StoredPackage::open(self, iccid, length)?;
        let mut bytes = vec![0; length];
        package
            .read_exact_at(0, &mut bytes)
            .map_err(|_| "invalid package chunks")?;
        Ok(bytes)
    }

    pub(crate) fn seed_profile(&self, iccid: &[u8; 10], aid: &[u8]) {
        let tx = self.is_autocommit().then(|| self.transaction().unwrap());
        self.execute(
            super::access::profiles::INSERT_PROFILES,
            super::fields![iccid, aid, "", "", 2, 1, 0],
        )
        .unwrap();
        super::packages::save_bytes(self, iccid, &[0]).unwrap();
        if let Some(tx) = tx {
            tx.commit().unwrap();
        }
    }

    pub(crate) fn clear_records(&self, table: &str) {
        let tx = self.transaction().unwrap();
        for entry in self.matching(definition(table), &[]).unwrap() {
            self.erase_record(&entry).unwrap();
        }
        tx.commit().unwrap();
    }

    pub(crate) fn record_count(&self, table: &str) -> usize {
        self.matching(definition(table), &[]).unwrap().len()
    }

    pub(crate) fn record_snapshot(&self, table: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut prefix = table.as_bytes().to_vec();
        prefix.push(0);
        self.scan(RECORDS, &prefix).unwrap()
    }
}
