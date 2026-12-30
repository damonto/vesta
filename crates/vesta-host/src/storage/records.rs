use super::{
    database::{Result, Store, COUNTERS, INDEXES, RECORDS},
    fields::{DecodeField, Field},
    layout::TABLES,
};
use std::ops::{Index, IndexMut};

pub(super) type Columns = &'static [&'static str];

pub(super) enum FieldKind {
    Integer,
    Text,
    Bytes,
}

pub(super) fn validate_types(record: &Record, kinds: &[(&str, FieldKind, bool)]) -> Result<()> {
    for &(name, ref kind, required) in kinds {
        if !matches!(
            (&record[name], kind),
            (Field::Integer(_), FieldKind::Integer)
                | (Field::Text(_), FieldKind::Text)
                | (Field::Bytes(_), FieldKind::Bytes)
        ) && (required || record[name] != Field::Absent)
        {
            return Err(format!("invalid {} field {name}", record.table.name).into());
        }
    }
    Ok(())
}

pub(super) struct Reference {
    pub owner: &'static str,
    pub fields: Columns,
    pub target: Columns,
    pub cascade: bool,
}

pub(super) struct Definition {
    pub name: &'static str,
    pub fields: Columns,
    pub primary: Columns,
    pub serial: Option<&'static str>,
    pub unique: &'static [Columns],
    pub references: &'static [Reference],
    pub defaults: fn(&mut Record),
    pub validate: fn(&Record) -> Result<()>,
}

impl Definition {
    fn offset(&self, name: &str) -> usize {
        self.fields
            .iter()
            .position(|&field| field == name)
            .expect("card field definition")
    }

    pub fn empty(&'static self) -> Record {
        Record {
            table: self,
            position: Field::Absent,
            values: vec![Field::Absent; self.fields.len()],
        }
    }

    pub fn blank(&'static self) -> Record {
        let mut record = self.empty();
        (self.defaults)(&mut record);
        record
    }

    fn prefix(&self, index: Option<Columns>) -> Vec<u8> {
        let mut prefix = self.name.as_bytes().to_vec();
        prefix.push(0);
        if let Some(columns) = index {
            for column in columns {
                prefix.extend(column.as_bytes());
                prefix.push(0);
            }
            prefix.push(0);
        }
        prefix
    }
}

#[derive(Clone)]
pub(super) struct Record {
    pub table: &'static Definition,
    position: Field,
    values: Vec<Field>,
}

impl Index<&str> for Record {
    type Output = Field;
    fn index(&self, name: &str) -> &Field {
        if name == "rowid" {
            return &self.position;
        }
        &self.values[self.table.offset(name)]
    }
}

impl IndexMut<&str> for Record {
    fn index_mut(&mut self, name: &str) -> &mut Field {
        if name == "rowid" {
            return &mut self.position;
        }
        let offset = self.table.offset(name);
        &mut self.values[offset]
    }
}

impl Record {
    pub(super) fn get<T: DecodeField>(&self, name: &str) -> Result<T> {
        T::decode_field(&self[name])
    }

    pub(super) fn project(&self, columns: &[&str]) -> super::fields::Row {
        super::fields::Row(columns.iter().map(|name| self[*name].clone()).collect())
    }
    fn decode(table: &'static Definition, data: &[u8]) -> Result<Self> {
        let (position, mut rest) = data.split_at_checked(8).ok_or("truncated card record")?;
        let position = Field::Integer(i64::from_be_bytes(position.try_into()?));
        let values = table
            .fields
            .iter()
            .map(|_| Field::decode(&mut rest))
            .collect::<Result<_>>()?;
        if !rest.is_empty() {
            return Err("unexpected card record fields".into());
        }
        Ok(Self {
            table,
            position,
            values,
        })
    }

    fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = self.position.number()?.to_be_bytes().to_vec();
        for field in &self.values {
            field.encode(&mut bytes)?;
        }
        Ok(bytes)
    }

    fn primary_key(&self) -> Vec<u8> {
        let mut key = self.table.prefix(None);
        for &column in self.table.primary {
            self[column].append_key(&mut key);
        }
        key
    }

    fn unique_key(&self, columns: Columns) -> Option<Vec<u8>> {
        if self.table.name == "cat_prose_reports" && self["transaction_id"] != Field::Absent {
            return None;
        }
        let mut key = self.table.prefix(Some(columns));
        for &column in columns {
            if self[column] == Field::Absent {
                return None;
            }
            self[column].append_key(&mut key);
        }
        Some(key)
    }
}

pub(super) fn definition(name: &str) -> &'static Definition {
    TABLES
        .iter()
        .copied()
        .find(|table| table.name == name)
        .expect("card record definition")
}

impl Store {
    pub(super) fn validate_records(&self) -> Result<()> {
        for &table in TABLES {
            for (key, bytes) in self.scan(RECORDS, &table.prefix(None))? {
                let record = Record::decode(table, &bytes)?;
                (table.validate)(&record)?;
                if record.primary_key() != key {
                    return Err(format!("invalid {} key", table.name).into());
                }
                for &columns in table.unique {
                    if let Some(index) = record.unique_key(columns) {
                        if self.get(INDEXES, &index)?.as_ref() != Some(&key) {
                            return Err(format!("invalid {} index", table.name).into());
                        }
                    }
                }
                for reference in table.references {
                    let fields = reference
                        .target
                        .iter()
                        .zip(reference.fields)
                        .map(|(&target, &field)| (target, &record[field]))
                        .collect::<Vec<_>>();
                    if fields.iter().all(|(_, value)| **value != Field::Absent)
                        && self
                            .matching(definition(reference.owner), &fields)?
                            .is_empty()
                    {
                        return Err(format!("invalid stored owner in {}", table.name).into());
                    }
                }
            }
        }
        Ok(())
    }
    fn allocate_position(&self, table: &Definition, specific: Option<i64>) -> Result<i64> {
        let current = self
            .get(COUNTERS, table.name.as_bytes())?
            .map(|bytes| <[u8; 8]>::try_from(bytes.as_slice()).map(i64::from_be_bytes))
            .transpose()?
            .unwrap_or(0);
        let position = match specific {
            Some(position) => position,
            None => current
                .checked_add(1)
                .ok_or("card record sequence exhausted")?,
        };
        if position > current {
            self.change(
                COUNTERS,
                table.name.as_bytes(),
                Some(&position.to_be_bytes()),
            )?;
        }
        Ok(position)
    }

    pub(super) fn matching(
        &self,
        table: &'static Definition,
        equals: &[(&str, &Field)],
    ) -> Result<Vec<Record>> {
        let covered = |columns: Columns| {
            columns
                .iter()
                .take_while(|name| equals.iter().any(|(field, _)| *field == **name))
                .count()
        };
        let mut columns = table.primary;
        let mut count = covered(columns);
        let mut index = None;
        for &candidate in table.unique {
            let length = covered(candidate);
            if length > count
                && table.name != "cat_prose_reports"
                && candidate.iter().all(|name| {
                    equals
                        .iter()
                        .any(|(field, value)| field == name && **value != Field::Absent)
                })
            {
                columns = candidate;
                count = length;
                index = Some(candidate);
            }
        }
        let mut prefix = table.prefix(index);
        for name in &columns[..count] {
            equals
                .iter()
                .find(|(field, _)| field == name)
                .unwrap()
                .1
                .append_key(&mut prefix);
        }
        let space = if index.is_some() { INDEXES } else { RECORDS };
        let materialize = |bytes: Vec<u8>| -> Result<Option<Record>> {
            let record = if index.is_some() {
                let bytes = self.get(RECORDS, &bytes)?.ok_or("dangling card index")?;
                Record::decode(table, &bytes)?
            } else {
                Record::decode(table, &bytes)?
            };
            Ok(equals
                .iter()
                .all(|(field, value)| record[*field] == **value)
                .then_some(record))
        };
        if count == columns.len() {
            return Ok(self
                .get(space, &prefix)?
                .map(materialize)
                .transpose()?
                .flatten()
                .into_iter()
                .collect());
        }
        self.scan(space, &prefix)?
            .into_iter()
            .filter_map(|(_, bytes)| materialize(bytes).transpose())
            .collect()
    }

    pub(super) fn write_record(
        &self,
        mut record: Record,
        previous: Option<&Record>,
    ) -> Result<Record> {
        let table = record.table;
        #[cfg(feature = "fixture-tools")]
        if self
            .fixture_fault
            .is_some_and(|fault| fault.rejects(&record, previous.is_some()))
        {
            return Err("injected fixture write failure".into());
        }
        #[cfg(test)]
        self.check_write(
            if previous.is_some() {
                super::testing::Write::Update
            } else {
                super::testing::Write::Insert
            },
            &record,
            previous,
        )?;
        if let Some(previous) = previous {
            record.position = previous.position.clone();
        } else {
            let specific = table.serial.and_then(|field| match record[field] {
                Field::Integer(value) => Some(value),
                _ => None,
            });
            let position = self.allocate_position(table, specific)?;
            record.position = Field::Integer(position);
            if let Some(column) = table.serial {
                if record[column] == Field::Absent {
                    record[column] = Field::Integer(position);
                }
            }
        }
        if let Some(column) = table.serial {
            if previous.is_some_and(|old| old[column] != record[column]) {
                self.allocate_position(table, Some(record[column].number()?))?;
            }
            record.position = record[column].clone();
        }
        #[cfg(test)]
        let validate = !self.tests.allow_invalid.get();
        #[cfg(not(test))]
        let validate = true;
        if validate {
            (table.validate)(&record)?;
        }
        for reference in table.references {
            let fields: Vec<_> = reference
                .target
                .iter()
                .zip(reference.fields)
                .map(|(&target, &field)| (target, &record[field]))
                .collect();
            if validate
                && fields.iter().all(|(_, value)| **value != Field::Absent)
                && self
                    .matching(definition(reference.owner), &fields)?
                    .is_empty()
            {
                return Err(format!("missing {} owner of {}", reference.owner, table.name).into());
            }
        }
        let key = record.primary_key();
        let old_key = previous.map(Record::primary_key);
        if old_key.as_ref() != Some(&key) && self.get(RECORDS, &key)?.is_some() {
            return Err(format!("duplicate {} key", table.name).into());
        }
        for &columns in table.unique {
            if let Some(index) = record.unique_key(columns) {
                if let Some(owner) = self.get(INDEXES, &index)? {
                    if Some(&owner) != old_key.as_ref() {
                        return Err(format!("duplicate {} index", table.name).into());
                    }
                }
            }
        }
        if let Some(previous) = previous {
            for &columns in table.unique {
                if let Some(index) = previous.unique_key(columns) {
                    if Some(&index) != record.unique_key(columns).as_ref() {
                        self.change(INDEXES, &index, None)?;
                    }
                }
            }
            if old_key.as_ref() != Some(&key) {
                self.change(RECORDS, &previous.primary_key(), None)?;
            }
        }
        self.change(RECORDS, &key, Some(&record.encode()?))?;
        for &columns in table.unique {
            if let Some(index) = record.unique_key(columns) {
                if old_key.as_ref() != Some(&key)
                    || previous.and_then(|old| old.unique_key(columns)).as_ref() != Some(&index)
                {
                    self.change(INDEXES, &index, Some(&key))?;
                }
            }
        }
        Ok(record)
    }

    pub(super) fn erase_record(&self, record: &Record) -> Result<()> {
        #[cfg(test)]
        self.check_write(super::testing::Write::Delete, record, None)?;
        for child in TABLES {
            for reference in child
                .references
                .iter()
                .filter(|reference| reference.owner == record.table.name)
            {
                let fields: Vec<_> = reference
                    .fields
                    .iter()
                    .zip(reference.target)
                    .map(|(&field, &target)| (field, &record[target]))
                    .collect();
                for dependent in self.matching(child, &fields)? {
                    if !reference.cascade {
                        return Err(format!("{} still in use", record.table.name).into());
                    }
                    self.erase_record(&dependent)?;
                }
            }
        }
        if record.table.name == "profiles" {
            super::packages::remove(
                self,
                record["iccid"].as_blob()?.try_into()?,
                record["package_length"].number()?.try_into()?,
            )?;
        }
        for &columns in record.table.unique {
            if let Some(key) = record.unique_key(columns) {
                self.change(INDEXES, &key, None)?;
            }
        }
        self.change(RECORDS, &record.primary_key(), None)
    }
}
