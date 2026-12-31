use crate::Error;
use std::{
    io::{self, Write},
    path::Path,
};
use vesta_host::cli_support::{
    fixtures::{self, ProfileFixture, WriteFault},
    parse_hex_octets,
};

#[derive(clap::Subcommand)]
pub(super) enum Action {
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
    pub(super) fn run(self, path: &Path) -> Result<(), Error> {
        match self {
            Self::Read { view, active } => {
                let mut output = io::BufWriter::new(io::stdout().lock());
                fixtures::write_view(path, &view, active, &mut output)?;
                Ok(output.flush()?)
            }
            Self::PackageDigests => fixtures::write_package_digests(path, io::stdout().lock()),
            Self::NotificationSequence { sequence } => {
                fixtures::set_notification_sequence(path, sequence)
            }
            Self::DeviceChange => ProfileFixture::DeviceChange.apply(path),
            Self::RpmPolicy {
                configuration,
                owner,
            } => ProfileFixture::RpmPolicy {
                configuration: parse_hex_octets(&configuration)?,
                owner: parse_hex_octets(&owner)?,
            }
            .apply(path),
            Self::RpmSwitch {
                configuration,
                first_iccid,
            } => ProfileFixture::RpmSwitch {
                configuration: parse_hex_octets(&configuration)?,
                first_iccid: parse_hex_octets(&first_iccid)?,
            }
            .apply(path),
            Self::Enterprise { configuration } => ProfileFixture::Enterprise {
                configuration: parse_hex_octets(&configuration)?,
            }
            .apply(path),
        }
    }
}

pub(super) fn parse_write_fault(name: &str) -> Result<WriteFault, &'static str> {
    match name {
        "combined-install" => Ok(WriteFault::CombinedInstall),
        "receipt-counter" => Ok(WriteFault::ReceiptCounter),
        "initial-key" => Ok(WriteFault::InitialKey),
        "rpm-receipt" => Ok(WriteFault::RpmReceipt),
        _ => Err("expected combined-install, receipt-counter, initial-key or rpm-receipt"),
    }
}
