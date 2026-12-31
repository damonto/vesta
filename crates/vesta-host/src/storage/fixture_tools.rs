//! Offline card fixtures for the external interoperability tests.
use super::{
    database::{Result, Store},
    fields::Field,
    layout,
    operations::{erase, insert, Conflict},
    packages::StoredPackage,
    records::{Columns, Definition, Record},
};
use std::{collections::BTreeSet, io::Write, path::Path};
use vesta_profile::ProfileSource;

#[derive(Clone, Copy)]
pub enum WriteFault {
    CombinedInstall,
    ReceiptCounter,
    InitialKey,
    RpmReceipt,
}

impl WriteFault {
    pub(super) fn rejects(self, record: &Record, update: bool) -> bool {
        match (self, record.table.name, update) {
            (Self::CombinedInstall, "gp_records", false) => record["fields"]
                .as_blob()
                .is_ok_and(|value| value.starts_with(&[0xa2])),
            (Self::ReceiptCounter, "domain_receipt_counters", true) => true,
            (Self::InitialKey, "gp_records", false) => record["fields"]
                .as_blob()
                .is_ok_and(|value| value == [0x83, 6, 0xf0, 0x56, 0x45, 0x53, 0x54, 0xd7]),
            (Self::RpmReceipt, "notifications", false) => record["event"] == Field::Integer(1),
            _ => false,
        }
    }
}

pub fn set_notification_sequence(path: &Path, sequence: i64) -> Result<()> {
    let store = Store::open(path)?;
    let tx = store.transaction()?;
    for record in tx.matching(&layout::CARD, &[])? {
        let mut updated = record.clone();
        updated["seq"] = Field::Integer(sequence);
        tx.write_record(updated, Some(&record))?;
    }
    tx.commit()
}

pub enum ProfileFixture {
    DeviceChange,
    RpmPolicy {
        configuration: Vec<u8>,
        owner: Vec<u8>,
    },
    RpmSwitch {
        configuration: Vec<u8>,
        first_iccid: Vec<u8>,
    },
    Enterprise {
        configuration: Vec<u8>,
    },
}

impl ProfileFixture {
    pub fn apply(self, path: &Path) -> Result<()> {
        let store = Store::open(path)?;
        let tx = store.transaction()?;
        if matches!(self, Self::Enterprise { .. } | Self::RpmSwitch { .. }) {
            erase(&tx, &layout::FACTORY_TEST_PROFILES, &[])?;
        }
        for profile in tx.matching(&layout::PROFILES, &[])? {
            let iccid = &profile["iccid"];
            let mut updated = profile.clone();
            let add =
                |table, fields: &[(&str, &Field)]| insert(&tx, table, fields, Conflict::Reject);
            let subscribe = |event, address: &str| {
                add(
                    &layout::SUBSCRIPTIONS,
                    &[
                        ("iccid", iccid),
                        ("event", &Field::Integer(event)),
                        ("address", &Field::Text(address.into())),
                    ],
                )
            };
            match &self {
                Self::DeviceChange => {
                    updated["esim_port"] = Field::Integer(0);
                    subscribe(16, "a.dc.test")?;
                    subscribe(16, "b.dc.test")?;
                }
                Self::RpmPolicy {
                    configuration,
                    owner,
                } => {
                    add(
                        &layout::PROFILE_RPM_CONFIGURATION,
                        &[
                            ("iccid", iccid),
                            ("configuration", &Field::Bytes(configuration.clone())),
                        ],
                    )?;
                    add(
                        &layout::PROFILE_OWNER,
                        &[("iccid", iccid), ("owner", &Field::Bytes(owner.clone()))],
                    )?;
                    updated["policy"] = Field::Integer(32);
                    subscribe(2, "rpm.example")?;
                    subscribe(16, "local.example")?;
                }
                Self::RpmSwitch {
                    configuration,
                    first_iccid,
                } => {
                    add(
                        &layout::PROFILE_RPM_CONFIGURATION,
                        &[
                            ("iccid", iccid),
                            ("configuration", &Field::Bytes(configuration.clone())),
                        ],
                    )?;
                    updated["class"] = Field::Integer(2);
                    if iccid.as_blob()? == first_iccid.as_slice() {
                        updated["esim_port"] = Field::Integer(1);
                    }
                    subscribe(126, "operator.example")?;
                }
                Self::Enterprise { configuration } => {
                    updated["class"] = Field::Integer(2);
                    add(
                        &layout::PROFILE_ENTERPRISE_CONFIGURATION,
                        &[
                            ("iccid", iccid),
                            ("configuration", &Field::Bytes(configuration.clone())),
                        ],
                    )?;
                }
            }
            tx.write_record(updated, Some(&profile))?;
        }
        tx.commit()
    }
}

pub fn write_view(path: &Path, view: &str, active: bool, mut output: impl Write) -> Result<()> {
    use layout::*;
    let store = Store::open(path)?;
    let (table, columns): (&Definition, Columns) = match view {
        "profiles" => (&PROFILES, &["iccid", "esim_port", "policy"]),
        "ports" => (&CARD_PORTS, &["port", "pending_iccid", "pending_enable"]),
        "rpm-pending" => (
            &RPM_PENDING,
            &["port", "disable_iccid", "delete_disabled", "enable_iccid"],
        ),
        "notifications" => (&NOTIFICATIONS, &["event", "result"]),
        "subscriptions" => (&SUBSCRIPTIONS, &["iccid"]),
        "profile-services" => (&PROFILE_SERVICES, &["iccid"]),
        "rpm-configuration" => (&PROFILE_RPM_CONFIGURATION, &["configuration"]),
        "notification-sequence" => (&CARD, &["seq"]),
        "scp81-attempts" => (&SCP81_SESSIONS, &["attempts"]),
        "journal" => (&GP_RECORDS, &["fields"]),
        "receipt-counters" => (&DOMAIN_RECEIPT_COUNTERS, &["value"]),
        "domain-allocations" => (&SCP03_DOMAIN_ALLOCATIONS, &["iccid", "bytes"]),
        "scp03-key-domains" => (&SCP03_KEYSETS, &["aid"]),
        "cdma-sms" => (&CAT_CDMA_SMS, &["aid", "envelope", "tpdu"]),
        "prose-reports" => (&CAT_PROSE_REPORTS, &["transaction_id", "data"]),
        "prose-attempts" => (&CAT_PROSE_ATTEMPTS, &["report"]),
        "sms" => (&CAT_SMS_PP, &["aid", "envelope"]),
        "sms-parts" => (&CAT_SMS_PARTS, &["aid", "ref", "seq", "total", "data"]),
        "sms-assembled" => (&CAT_SMS_ASSEMBLED, &["aid", "dcs", "data"]),
        "cell-broadcast" => (&CAT_CELL_BROADCAST, &["aid", "page"]),
        "mms-transfers" => (
            &CAT_MMS_TRANSFERS,
            &[
                "aid",
                "path",
                "identifier",
                "submission",
                "complete",
                "data",
            ],
        ),
        "mms-notifications" => (&CAT_MMS_NOTIFICATIONS, &["aid", "complete", "data"]),
        _ => return Err(format!("unknown card fixture view {view}").into()),
    };
    let mut active_profiles = BTreeSet::new();
    if active {
        if !table.fields.contains(&"iccid") {
            return Err("view has no Profile owner".into());
        }
        for profile in store.matching(&PROFILES, &[])? {
            if profile["esim_port"] != Field::Absent {
                active_profiles.insert(profile["iccid"].clone());
            }
        }
    }
    for record in store.matching(table, &[])? {
        if active && !active_profiles.contains(&record["iccid"]) {
            continue;
        }
        write_row(&mut output, columns.iter().map(|name| &record[*name]))?;
    }
    Ok(())
}

pub fn write_package_digests(path: &Path, mut output: impl Write) -> Result<()> {
    let store = Store::open(path)?;
    for profile in store.matching(&layout::PROFILES, &[])? {
        let mut package = StoredPackage::open(
            &store,
            profile["iccid"].as_blob()?.try_into()?,
            profile["package_length"].number()?.try_into()?,
        )?;
        let mut bytes = zeroize::Zeroizing::new(vec![0; package.package_len()]);
        package
            .read_exact_at(0, &mut bytes)
            .map_err(|_| "invalid fixture package")?;
        let digest = Field::Bytes(crate::crypto::sha256(&bytes).to_vec());
        write_row(&mut output, [&digest, &profile["class"]])?;
    }
    Ok(())
}

fn write_row<'row>(
    output: &mut impl Write,
    fields: impl IntoIterator<Item = &'row Field>,
) -> Result<()> {
    for (index, field) in fields.into_iter().enumerate() {
        if index != 0 {
            write!(output, "\t")?;
        }
        match field {
            Field::Absent => write!(output, "-")?,
            Field::Integer(number) => write!(output, "i{number}")?,
            Field::Bytes(bytes) => {
                write!(output, "x")?;
                for byte in bytes {
                    write!(output, "{byte:02x}")?;
                }
            }
            Field::Text(_) => return Err("unexpected text in card fixture view".into()),
        }
    }
    Ok(writeln!(output)?)
}
