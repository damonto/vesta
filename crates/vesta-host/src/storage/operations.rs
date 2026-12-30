use super::{
    database::{Result, Store},
    fields::{Arguments, Field, Missing, Row},
    records::{Definition, Record},
};
use std::{iter::Map, vec::IntoIter};

#[derive(Default)]
pub(crate) struct Outcome {
    pub(super) changed: usize,
    pub(super) rows: Vec<Row>,
}

#[derive(Clone, Copy)]
pub(crate) struct Operation {
    write: bool,
    arity: usize,
    apply: fn(&Store, &[Field]) -> Result<Outcome>,
}

impl Operation {
    pub(super) const fn read(arity: usize, apply: fn(&Store, &[Field]) -> Result<Outcome>) -> Self {
        Self {
            write: false,
            arity,
            apply,
        }
    }
    pub(super) const fn write(
        arity: usize,
        apply: fn(&Store, &[Field]) -> Result<Outcome>,
    ) -> Self {
        Self {
            write: true,
            arity,
            apply,
        }
    }
    #[cfg(test)]
    fn count_call(self, store: &Store) {
        store.tests.calls.set(store.tests.calls.get() + 1);
    }
    fn run(self, store: &Store, arguments: impl Arguments) -> Result<Outcome> {
        #[cfg(test)]
        self.count_call(store);
        let fields = arguments.fields()?;
        if fields.len() != self.arity {
            return Err(format!(
                "expected {} card operation arguments, received {}",
                self.arity,
                fields.len()
            )
            .into());
        }
        let apply = || (self.apply)(store, &fields);
        if self.write {
            store.atomic_write(apply)
        } else {
            apply()
        }
    }
}

pub(crate) struct Request<'store> {
    store: &'store Store,
    operation: Operation,
}

impl Request<'_> {
    pub(crate) fn execute(&self, arguments: impl Arguments) -> Result<usize> {
        Ok(self.operation.run(self.store, arguments)?.changed)
    }
    pub(crate) fn query(&self, arguments: impl Arguments) -> Result<IntoIter<Row>> {
        Ok(self.operation.run(self.store, arguments)?.rows.into_iter())
    }
    pub(crate) fn query_map<T, Read>(
        &self,
        arguments: impl Arguments,
        read: Read,
    ) -> Result<Map<IntoIter<Row>, Read>>
    where
        Read: FnMut(Row) -> Result<T>,
    {
        Ok(self.query(arguments)?.map(read))
    }
    pub(crate) fn query_row<T>(
        &self,
        arguments: impl Arguments,
        read: impl FnOnce(&Row) -> Result<T>,
    ) -> Result<T> {
        let rows = self.operation.run(self.store, arguments)?.rows;
        read(rows.first().ok_or(Missing)?)
    }
    pub(crate) fn query_one<T>(
        &self,
        arguments: impl Arguments,
        read: impl FnOnce(&Row) -> Result<T>,
    ) -> Result<T> {
        let rows = self.operation.run(self.store, arguments)?.rows;
        if rows.len() > 1 {
            return Err("multiple matching card records".into());
        }
        read(rows.first().ok_or(Missing)?)
    }
}

impl Store {
    pub(crate) fn request(&self, operation: Operation) -> Request<'_> {
        Request {
            store: self,
            operation,
        }
    }
    pub(crate) fn execute(&self, operation: Operation, arguments: impl Arguments) -> Result<usize> {
        self.request(operation).execute(arguments)
    }
    pub(crate) fn query_row<T>(
        &self,
        operation: Operation,
        arguments: impl Arguments,
        read: impl FnOnce(&Row) -> Result<T>,
    ) -> Result<T> {
        self.request(operation).query_row(arguments, read)
    }
    pub(crate) fn query_one<T>(
        &self,
        operation: Operation,
        arguments: impl Arguments,
        read: impl FnOnce(&Row) -> Result<T>,
    ) -> Result<T> {
        self.request(operation).query_one(arguments, read)
    }
}

impl Outcome {
    pub(super) fn read(rows: Vec<Row>) -> Self {
        Self { changed: 0, rows }
    }

    pub(super) fn one(fields: Vec<Field>) -> Self {
        Self::read(vec![Row(fields)])
    }

    pub(super) fn changed(count: usize) -> Self {
        Self {
            changed: count,
            rows: Vec::new(),
        }
    }
}

pub(super) fn project(
    store: &Store,
    table: &'static Definition,
    equals: &[(&str, &Field)],
    fields: &[&str],
) -> Result<Outcome> {
    if equals.iter().any(|(_, value)| **value == Field::Absent) {
        return Ok(Outcome::default());
    }
    Ok(Outcome::read(
        store
            .matching(table, equals)?
            .iter()
            .map(|record| record.project(fields))
            .collect(),
    ))
}

pub(super) fn current_time() -> Result<Field> {
    Ok(Field::Integer(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
            .try_into()?,
    ))
}

#[cfg(test)]
pub(super) fn aggregate_sum(values: impl Iterator<Item = Result<Field>>) -> Result<Field> {
    let mut total: Option<i64> = None;
    for value in values {
        let value = value?;
        if value != Field::Absent {
            total = Some(
                total
                    .unwrap_or(0)
                    .checked_add(value.number()?)
                    .ok_or("card allocation sum overflow")?,
            );
        }
    }
    Ok(total.map(Field::Integer).unwrap_or_default())
}

pub(super) fn aggregate_max(values: impl Iterator<Item = Result<Field>>) -> Result<Field> {
    values.try_fold_field(true)
}

pub(super) fn aggregate_min(values: impl Iterator<Item = Result<Field>>) -> Result<Field> {
    values.try_fold_field(false)
}

trait Extrema: Iterator<Item = Result<Field>> + Sized {
    fn try_fold_field(mut self, maximum: bool) -> Result<Field> {
        self.try_fold(Field::Absent, |previous, item| {
            let value = item?;
            Ok(
                if previous == Field::Absent
                    || value != Field::Absent
                        && if maximum {
                            value > previous
                        } else {
                            value < previous
                        }
                {
                    value
                } else {
                    previous
                },
            )
        })
    }
}
impl<T: Iterator<Item = Result<Field>>> Extrema for T {}

pub(super) fn erase(
    store: &Store,
    table: &'static Definition,
    equals: &[(&str, &Field)],
) -> Result<Outcome> {
    erase_records(store, store.matching(table, equals)?)
}

pub(super) fn erase_records(
    store: &Store,
    records: impl IntoIterator<Item = Record>,
) -> Result<Outcome> {
    let mut changed = 0;
    for record in records {
        store.erase_record(&record)?;
        changed += 1;
    }
    Ok(Outcome::changed(changed))
}

#[derive(Clone, Copy)]
pub(super) enum Conflict {
    Reject,
    Ignore,
    #[cfg(test)]
    Replace,
    Update(&'static [&'static str]),
}

pub(super) fn existing(store: &Store, record: &Record, fields: &[&str]) -> Result<Option<Record>> {
    let key = fields
        .iter()
        .map(|&name| (name, &record[name]))
        .collect::<Vec<_>>();
    if key.iter().any(|(_, field)| **field == Field::Absent) {
        return Ok(None);
    }
    Ok(store.matching(record.table, &key)?.pop())
}

pub(super) fn insert(
    store: &Store,
    table: &'static Definition,
    values: &[(&str, &Field)],
    conflict: Conflict,
) -> Result<Outcome> {
    let mut record = table.blank();
    for &(field, value) in values {
        record[field] = value.clone();
    }
    #[cfg(test)]
    store.check_write(super::testing::Write::Insert, &record, None)?;
    let previous = existing(store, &record, table.primary)?;
    if let Some(previous) = previous {
        match conflict {
            Conflict::Reject => return Err(format!("duplicate {} record", table.name).into()),
            Conflict::Ignore => return Ok(Outcome::changed(0)),
            #[cfg(test)]
            Conflict::Replace => store.erase_record(&previous)?,
            Conflict::Update(fields) => {
                let mut updated = previous.clone();
                for &field in fields {
                    updated[field] = record[field].clone();
                }
                store.write_record(updated, Some(&previous))?;
                return Ok(Outcome::changed(1));
            }
        }
    }
    store.write_record(record, None)?;
    Ok(Outcome::changed(1))
}

pub(super) fn update_fields(
    store: &Store,
    table: &'static Definition,
    equals: &[(&str, &Field)],
    changes: &[(&str, &Field)],
) -> Result<Outcome> {
    let records = store.matching(table, equals)?;
    for previous in &records {
        let mut updated = previous.clone();
        for &(name, value) in changes {
            updated[name] = value.clone();
        }
        store.write_record(updated, Some(previous))?;
    }
    Ok(Outcome::changed(records.len()))
}

pub(super) fn ordered(
    store: &Store,
    table: &'static Definition,
    equals: &[(&str, &Field)],
    order: &[(&str, bool)],
    columns: &[&str],
    limit: usize,
) -> Result<Outcome> {
    let mut records = store.matching(table, equals)?;
    records.sort_by(|left, right| {
        order
            .iter()
            .map(|&(name, descending)| {
                let ordering = left[name].cmp(&right[name]);
                if descending {
                    ordering.reverse()
                } else {
                    ordering
                }
            })
            .find(|order| !order.is_eq())
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    Ok(Outcome::read(
        records
            .into_iter()
            .take(limit)
            .map(|record| record.project(columns))
            .collect(),
    ))
}
