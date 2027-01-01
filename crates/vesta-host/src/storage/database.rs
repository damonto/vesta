//! The card owner's transaction and byte storage. Only storage modules see redb.
#[cfg(test)]
mod tests;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    ops::Deref,
    path::Path,
};

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Space {
    Records,
    Indexes,
    Counters,
    Packages,
}
pub(super) use Space::{
    Counters as COUNTERS, Indexes as INDEXES, Packages as PACKAGES, Records as RECORDS,
};
type Bytes = TableDefinition<'static, &'static [u8], &'static [u8]>;
type Entries = Vec<(Vec<u8>, Vec<u8>)>;
impl Space {
    fn table(self) -> Bytes {
        TableDefinition::new(match self {
            Self::Records => "card_records",
            Self::Indexes => "card_indexes",
            Self::Counters => "allocation_counters",
            Self::Packages => "profile_package_chunks",
        })
    }
}
const IDENTITY: TableDefinition<&str, &str> = TableDefinition::new("vesta");
const MIGRATIONS: TableDefinition<&str, ()> = TableDefinition::new("applied_migrations");
const FAMILY: &str = "vesta.card.redb";

pub(crate) type Result<T, E = crate::Error> = std::result::Result<T, E>;
type Undo = BTreeMap<(Space, Vec<u8>), Option<Vec<u8>>>;

struct Pending {
    // The outer Transaction owns this slot until drop, including after a
    // checkpoint consumes the redb writer and fails to replace it.
    writer: Option<WriteTransaction>,
    savepoints: Vec<Undo>,
    // Card commands retain the first host failure across checkpoints.
    // Standalone storage clients handle each operation's result directly.
    services: Option<Result<()>>,
}

impl Pending {
    fn writer(&self) -> Result<&WriteTransaction> {
        self.writer
            .as_ref()
            .ok_or_else(|| "inactive card transaction".into())
    }
}

enum Handle {
    Owner(Database),
    Inspect(redb::ReadOnlyDatabase),
}
impl Handle {
    fn begin_read(&self) -> Result<redb::ReadTransaction> {
        Ok(match self {
            Self::Owner(db) => db.begin_read()?,
            Self::Inspect(db) => db.begin_read()?,
        })
    }

    fn begin_write(&self) -> Result<WriteTransaction> {
        let Self::Owner(db) = self else {
            return Err("write during read-only card inspection".into());
        };
        let mut writer = db.begin_write()?;
        writer.set_quick_repair(true);
        Ok(writer)
    }
}

pub(crate) struct Store {
    pending: RefCell<Option<Pending>>,
    database: Handle,
    #[cfg(feature = "fixture-tools")]
    pub(crate) fixture_fault: Option<super::fixture_tools::WriteFault>,
    #[cfg(test)]
    pub(super) tests: super::testing::TestState,
}

pub(crate) struct Transaction<'store> {
    store: &'store Store,
}

impl Deref for Transaction<'_> {
    type Target = Store;

    fn deref(&self) -> &Store {
        self.store
    }
}

impl<'store> Transaction<'store> {
    /// Nested OTA commands re-enter the same Backend while using this store.
    pub(crate) fn store(&self) -> &'store Store {
        self.store
    }

    pub(crate) fn finish_services(&self) -> Result<()> {
        let mut slot = self.store.pending.borrow_mut();
        let pending = slot.as_mut().ok_or("missing card transaction")?;
        if let Some(Err(error)) = pending.services.take() {
            pending.writer.take();
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn commit(self) -> Result<()> {
        self.finish_services()?;
        self.commit_current()
    }

    /// Publish a durable interruption marker and continue in a fresh transaction.
    /// On failure the caller must abort the command. A failed checkpoint cannot
    /// subsequently be committed as a successful command.
    pub(crate) fn checkpoint(&mut self) -> Result<()> {
        self.commit_current()?;
        let mut slot = self.store.pending.borrow_mut();
        let pending = slot.as_mut().ok_or("missing card transaction")?;
        pending.writer = Some(self.store.database.begin_write()?);
        Ok(())
    }

    fn commit_current(&self) -> Result<()> {
        let mut slot = self.store.pending.borrow_mut();
        let pending = slot.as_mut().ok_or("missing card transaction")?;
        let writer = pending.writer.take().ok_or("inactive card transaction")?;
        if matches!(pending.services, Some(Err(_))) {
            return Err("card service failed before checkpoint".into());
        }
        if !pending.savepoints.is_empty() {
            return Err("unfinished local card operation".into());
        }
        #[cfg(test)]
        if self.store.tests.fail_commit.replace(false) {
            return Err("injected card commit failure".into());
        }
        writer.commit()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn rollback(self) -> Result<()> {
        let pending = self
            .store
            .pending
            .take()
            .ok_or("missing card transaction")?;
        pending.writer.ok_or("inactive card transaction")?.abort()?;
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if self
            .store
            .pending
            .take()
            .is_some_and(|pending| pending.writer.is_some())
        {
            log::trace!("Rolled back card storage transaction");
        }
    }
}

fn builder() -> redb::Builder {
    let mut builder = Database::builder();
    builder.set_cache_size(16 << 20);
    builder
}

fn pending_migrations<'steps>(
    read: &redb::ReadTransaction,
    steps: &'steps [Migration],
) -> Result<&'steps [Migration]> {
    if read
        .open_table(IDENTITY)?
        .get("format")?
        .map(|entry| entry.value() == FAMILY)
        != Some(true)
    {
        return Err("unrecognised Vesta card format".into());
    }
    let migrations = read.open_table(MIGRATIONS)?;
    let mut applied = BTreeSet::new();
    for entry in migrations.iter()? {
        let (id, _) = entry?;
        let id = id.value();
        if id != "create-card" && !steps.iter().any(|step| step.name == id) {
            return Err(format!("unknown Vesta card migration {id}").into());
        }
        applied.insert(id.to_owned());
    }
    if !applied.remove("create-card") {
        return Err("missing Vesta card creation record".into());
    }
    let completed = steps
        .iter()
        .take_while(|step| applied.remove(step.name))
        .count();
    if let Some(name) = applied.first() {
        return Err(format!("missing prerequisite for Vesta card migration {name}").into());
    }
    for table in [RECORDS, INDEXES, COUNTERS, PACKAGES] {
        read.open_table(table.table())?;
    }
    Ok(&steps[completed..])
}

struct Migration {
    name: &'static str,
    apply: fn(&Store) -> Result<()>,
}

const MIGRATION_STEPS: &[Migration] = &[];

impl Store {
    fn new(database: Handle) -> Self {
        Self {
            pending: RefCell::new(None),
            database,
            #[cfg(feature = "fixture-tools")]
            fixture_fault: None,
            #[cfg(test)]
            tests: Default::default(),
        }
    }

    /// Called only for the empty file in init's private staging directory.
    pub(crate) fn create(path: &Path) -> Result<Self> {
        match path.metadata() {
            Ok(metadata) if metadata.len() != 0 => {
                return Err("card creation requires an empty file".into())
            }
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error.into()),
            _ => (),
        }
        let store = Self::new(Handle::Owner(builder().create(path)?));
        store.initialize()?;
        Ok(store)
    }

    fn initialize(&self) -> Result<()> {
        let writer = self.database.begin_write()?;
        writer.open_table(IDENTITY)?.insert("format", FAMILY)?;
        writer.open_table(MIGRATIONS)?.insert("create-card", ())?;
        for table in [RECORDS, INDEXES, COUNTERS, PACKAGES] {
            writer.open_table(table.table())?;
        }
        writer.commit()?;
        self.migrate(MIGRATION_STEPS)
    }

    #[cfg(any(test, feature = "cli-support"))]
    pub(crate) fn inspect_format(path: &Path) -> Result<&'static str> {
        let snapshot = builder().open_read_only(path)?;
        pending_migrations(&snapshot.begin_read()?, MIGRATION_STEPS)?;
        Ok(FAMILY)
    }

    #[cfg(any(test, feature = "fixture-tools"))]
    pub(crate) fn open(path: &Path) -> Result<Self> {
        Self::open_checked(path, |_| Ok(())).map(|(store, ())| store)
    }

    pub(crate) fn open_checked<T>(
        path: &Path,
        check: impl Fn(&Store) -> Result<T>,
    ) -> Result<(Self, T)> {
        Self::open_with_migrations(path, MIGRATION_STEPS, check)
    }

    fn open_with_migrations<T>(
        path: &Path,
        steps: &[Migration],
        check: impl Fn(&Store) -> Result<T>,
    ) -> Result<(Self, T)> {
        match builder().open_read_only(path) {
            Ok(snapshot) => {
                if pending_migrations(&snapshot.begin_read()?, steps)?.is_empty() {
                    check(&Self::new(Handle::Inspect(snapshot)))?;
                }
            }
            Err(redb::DatabaseError::RepairAborted) => {}
            Err(error) => return Err(error.into()),
        }
        let store = Self::new(Handle::Owner(builder().open(path)?));
        #[cfg(test)]
        let store = {
            let mut store = store;
            store.tests.path = Some(path.canonicalize()?);
            store
        };
        store.migrate(steps)?;
        let checked = check(&store)?;
        Ok((store, checked))
    }

    fn migrate(&self, steps: &[Migration]) -> Result<()> {
        let pending = pending_migrations(&self.database.begin_read()?, steps)?;
        for step in pending {
            let tx = self.transaction()?;
            (step.apply)(self)?;
            self.pending
                .borrow()
                .as_ref()
                .ok_or("missing migration transaction")?
                .writer()?
                .open_table(MIGRATIONS)?
                .insert(step.name, ())?;
            tx.commit()?;
        }
        Ok(())
    }

    pub(crate) fn transaction(&self) -> Result<Transaction<'_>> {
        self.begin_transaction(None)
    }

    pub(crate) fn command_transaction(&self) -> Result<Transaction<'_>> {
        self.begin_transaction(Some(Ok(())))
    }

    fn begin_transaction(&self, services: Option<Result<()>>) -> Result<Transaction<'_>> {
        let mut pending = self.pending.borrow_mut();
        if pending.is_some() {
            return Err("card transaction already active".into());
        }
        let writer = self.database.begin_write()?;
        log::trace!("Started card storage transaction");
        *pending = Some(Pending {
            writer: Some(writer),
            savepoints: Vec::new(),
            services,
        });
        Ok(Transaction { store: self })
    }

    pub(crate) fn is_autocommit(&self) -> bool {
        self.pending.borrow().is_none()
    }

    #[track_caller]
    pub(crate) fn card_error(&self, cause: impl Into<crate::Error>) -> vesta_card::Sw {
        let cause = cause.into();
        log::debug!(
            "Card service failed at {}: {cause}",
            std::panic::Location::caller()
        );
        let mut slot = self.pending.borrow_mut();
        if let Some(result @ Ok(())) = slot.as_mut().and_then(|pending| pending.services.as_mut()) {
            *result = Err(cause);
        }
        vesta_card::Sw(0x6581)
    }

    #[track_caller]
    pub(crate) fn card_result<T>(&self, result: Result<T>) -> vesta_card::Result<T> {
        match result {
            Ok(value) => Ok(value),
            Err(error) => Err(self.card_error(error)),
        }
    }

    pub(super) fn get(&self, space: Space, key: &[u8]) -> Result<Option<Vec<u8>>> {
        fn lookup(
            table: &impl ReadableTable<&'static [u8], &'static [u8]>,
            key: &[u8],
        ) -> Result<Option<Vec<u8>>> {
            Ok(table.get(key)?.map(|value| value.value().to_vec()))
        }
        if let Some(pending) = self.pending.borrow().as_ref() {
            lookup(&pending.writer()?.open_table(space.table())?, key)
        } else {
            lookup(&self.database.begin_read()?.open_table(space.table())?, key)
        }
    }

    pub(super) fn scan(&self, space: Space, prefix: &[u8]) -> Result<Entries> {
        fn collect(
            table: &impl ReadableTable<&'static [u8], &'static [u8]>,
            prefix: &[u8],
        ) -> Result<Entries> {
            let mut entries = Vec::new();
            for entry in table.range(prefix..)? {
                let (key, value) = entry?;
                if !key.value().starts_with(prefix) {
                    break;
                }
                entries.push((key.value().to_vec(), value.value().to_vec()));
            }
            Ok(entries)
        }
        if let Some(pending) = self.pending.borrow().as_ref() {
            collect(&pending.writer()?.open_table(space.table())?, prefix)
        } else {
            collect(
                &self.database.begin_read()?.open_table(space.table())?,
                prefix,
            )
        }
    }

    pub(super) fn change(&self, space: Space, key: &[u8], value: Option<&[u8]>) -> Result<()> {
        let mut pending = self.pending.borrow_mut();
        let pending = pending.as_mut().ok_or("card write outside transaction")?;
        change_bytes(
            pending.writer.as_ref().ok_or("inactive card transaction")?,
            space,
            key,
            value,
            pending.savepoints.last_mut(),
        )
    }

    pub(super) fn atomic_write<T>(&self, write: impl FnOnce() -> Result<T>) -> Result<T> {
        if self.is_autocommit() {
            let tx = self.transaction()?;
            let value = write()?;
            tx.commit()?;
            Ok(value)
        } else {
            self.with_savepoint(write, Result::is_ok)?
        }
    }

    pub(crate) fn with_savepoint<T>(
        &self,
        run: impl FnOnce() -> T,
        keep: impl FnOnce(&T) -> bool,
    ) -> Result<T> {
        {
            let mut slot = self.pending.borrow_mut();
            let pending = slot
                .as_mut()
                .ok_or("local operation outside card transaction")?;
            pending.writer()?;
            pending.savepoints.push(Undo::new());
        }
        let result = run();
        let keep = keep(&result);

        let mut pending = self.pending.borrow_mut();
        let pending = pending.as_mut().ok_or("missing card transaction")?;
        if !keep {
            for ((space, key), value) in pending.savepoints.last().ok_or("missing savepoint")? {
                change_bytes(pending.writer()?, *space, key, value.as_deref(), None)?;
            }
        }
        let changes = pending.savepoints.pop().ok_or("missing savepoint")?;
        if keep {
            if let Some(parent) = pending.savepoints.last_mut() {
                for (key, previous) in changes {
                    parent.entry(key).or_insert(previous);
                }
            }
        }
        Ok(result)
    }

    #[cfg(test)]
    pub(crate) fn in_memory() -> Result<Self> {
        let store = Self::new(Handle::Owner(
            builder().create_with_backend(redb::backends::InMemoryBackend::new())?,
        ));
        store.initialize()?;
        Ok(store)
    }
}

fn change_bytes(
    writer: &WriteTransaction,
    space: Space,
    key: &[u8],
    value: Option<&[u8]>,
    undo: Option<&mut Undo>,
) -> Result<()> {
    let mut table = writer.open_table(space.table())?;
    let previous = match value {
        Some(bytes) => table.insert(key, bytes)?,
        None => table.remove(key)?,
    };
    if let Some(undo) = undo {
        undo.entry((space, key.to_vec()))
            .or_insert_with(|| previous.map(|value| value.value().to_vec()));
    }
    Ok(())
}
