use super::{
    database::{Result, Store},
    fields::{Field, Row},
    layout,
    operations::*,
    records::Record,
};
fn bindings<'a>(names: &[&'static str], values: &'a [Field]) -> Vec<(&'static str, &'a Field)> {
    names.iter().copied().zip(values).collect()
}

macro_rules! projection {
    ($name:ident, $table:ident, $keys:expr, $fields:expr) => {
        pub(crate) const $name: Operation =
            Operation::read(($keys as &[&str]).len(), |store, args| {
                project(store, &layout::$table, &bindings($keys, args), $fields)
            });
    };
}

macro_rules! removal {
    ($name:ident, $table:ident, $keys:expr) => {
        pub(crate) const $name: Operation =
            Operation::write(($keys as &[&str]).len(), |store, args| {
                erase(store, &layout::$table, &bindings($keys, args))
            });
    };
}

macro_rules! insertion {
    ($name:ident, $table:ident, $fields:expr, $conflict:expr) => {
        pub(crate) const $name: Operation =
            Operation::write(($fields as &[&str]).len(), |store, args| {
                insert(store, &layout::$table, &bindings($fields, args), $conflict)
            });
    };
}

pub(crate) mod card;
pub(crate) mod credentials;
#[cfg(test)]
pub(crate) mod fixtures;
pub(crate) mod messaging;
pub(crate) mod profiles;
pub(crate) mod registry;
