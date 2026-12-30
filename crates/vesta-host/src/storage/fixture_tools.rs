//! Offline card fixtures for the external interoperability tests.
use super::{
    database::{Result, Store},
    fields::Field,
    layout,
    operations::{erase, insert, Conflict},
    packages::StoredPackage,
    records::{Columns, Definition, Record},
};
use crate::cli::parse_hex_octets;
use std::{
    collections::BTreeSet,
    io::{self, Write},
    path::Path,
};
use vesta_profile::ProfileSource;

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum WriteFault {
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

#[derive(clap::Subcommand)]
pub(crate) enum Action {
    Read {
        view: String,
        #[arg(long)]
        active: bool,
    },
    PackageDigests,
    NotificationSequence {
        sequence: i64,
    },
    DeviceChange,
    RpmPolicy {
        configuration: String,
        owner: String,
    },
    RpmSwitch {
        configuration: String,
        first_iccid: String,
    },
    Enterprise {
        configuration: String,
    },
}

impl Action {
    pub(crate) fn run(self, path: &Path) -> Result<()> {
        let store = Store::open(path)?;
        match self {
            Self::Read { view, active } => read_view(&store, &view, active),
            Self::PackageDigests => package_digests(&store),
            Self::NotificationSequence { sequence } => {
                let tx = store.transaction()?;
                for record in store.matching(&layout::CARD, &[])? {
                    let mut updated = record.clone();
                    updated["seq"] = Field::Integer(sequence);
                    store.write_record(updated, Some(&record))?;
                }
                tx.commit()
            }
            action => {
                let tx = store.transaction()?;
                if matches!(action, Self::Enterprise { .. } | Self::RpmSwitch { .. }) {
                    erase(&store, &layout::FACTORY_TEST_PROFILES, &[])?;
                }
                for profile in store.matching(&layout::PROFILES, &[])? {
                    let iccid = &profile["iccid"];
                    let mut updated = profile.clone();
                    let add = |table, fields: &[(&str, &Field)]| {
                        insert(&store, table, fields, Conflict::Reject)
                    };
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
                    match &action {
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
                                    (
                                        "configuration",
                                        &Field::Bytes(parse_hex_octets(configuration)?),
                                    ),
                                ],
                            )?;
                            add(
                                &layout::PROFILE_OWNER,
                                &[
                                    ("iccid", iccid),
                                    ("owner", &Field::Bytes(parse_hex_octets(owner)?)),
                                ],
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
                                    (
                                        "configuration",
                                        &Field::Bytes(parse_hex_octets(configuration)?),
                                    ),
                                ],
                            )?;
                            updated["class"] = Field::Integer(2);
                            if iccid.as_blob()? == parse_hex_octets(first_iccid)? {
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
                                    (
                                        "configuration",
                                        &Field::Bytes(parse_hex_octets(configuration)?),
                                    ),
                                ],
                            )?;
                        }
                        _ => unreachable!(),
                    }
                    store.write_record(updated, Some(&profile))?;
                }
                tx.commit()
            }
        }
    }
}

fn read_view(store: &Store, view: &str, active: bool) -> Result<()> {
    use layout::*;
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
    let mut output = io::BufWriter::new(io::stdout().lock());
    for record in store.matching(table, &[])? {
        if active && !active_profiles.contains(&record["iccid"]) {
            continue;
        }
        write_row(&mut output, columns.iter().map(|name| &record[*name]))?;
    }
    Ok(output.flush()?)
}

fn package_digests(store: &Store) -> Result<()> {
    let mut output = io::stdout().lock();
    for profile in store.matching(&layout::PROFILES, &[])? {
        let mut package = StoredPackage::open(
            store,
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
