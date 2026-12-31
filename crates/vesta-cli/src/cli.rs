#[cfg(feature = "fixture-tools")]
mod fixture;
mod init;
mod provision;
mod release_signature;
mod serve;

use crate::Error;
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use std::fmt::Write;
use std::path::PathBuf;
use vesta_host::cli_support::{self, parse_hex_octets};

const VERSION: &str = if vesta_host::RSP_V3 {
    concat!(env!("CARGO_PKG_VERSION"), " (SGP.22 3.1.0)")
} else {
    concat!(env!("CARGO_PKG_VERSION"), " (SGP.22 2.5.0)")
};

#[derive(Parser)]
#[command(name = "vesta", version = VERSION, arg_required_else_help = true)]
struct Cli {
    /// Write detailed protocol, card and storage logs, including raw bytes, to stderr.
    #[arg(long, global = true)]
    debug: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a card database.
    Init(Box<init::Init>),
    /// Serve a card over USB/IP, or on Linux over vpcd or Qualcomm Remote UIM.
    Serve(serve::Serve),
    #[cfg(feature = "fixture-tools")]
    /// Inspect or seed a stopped interoperability fixture.
    CardFixture {
        path: PathBuf,
        #[command(subcommand)]
        action: fixture::Action,
    },
    /// Read the storage format family of an existing card.
    DatabaseFormat { path: PathBuf },
    /// Print the ICCID of an unprotected profile package.
    Inspect {
        #[arg(value_name = "UNPROTECTED_PROFILE.der")]
        path: PathBuf,
    },
    /// Sign or verify Linux simulator release manifests.
    #[command(subcommand)]
    ReleaseSignature(release_signature::Action),
    #[command(flatten)]
    Credentials(provision::Credentials),
    #[command(flatten)]
    Ara(provision::Ara),
}

fn parse_ci_identifier(input: &str) -> Result<[u8; 20], Error> {
    if input.len() != 40 {
        return Err("expected a 40-digit hexadecimal CI key identifier".into());
    }
    parse_hex_octets(input)?
        .try_into()
        .map_err(|_| "invalid CI key identifier".into())
}

// Keep the grouped overview while deriving names and descriptions from the parser.
fn parser() -> clap::Command {
    let command = Cli::command();
    let mut card = String::new();
    let mut credentials = String::new();
    let mut ara = String::new();
    for child in command.get_subcommands() {
        let name = child.get_name();
        let section = if provision::Credentials::has_subcommand(name) {
            &mut credentials
        } else if provision::Ara::has_subcommand(name) {
            &mut ara
        } else {
            &mut card
        };
        writeln!(
            section,
            "  {name:<21} {}",
            child.get_about().expect("command description")
        )
        .unwrap();
    }
    command.override_help(format!(
        "Usage: vesta [--debug] COMMAND [ARGUMENTS]\n\n  --debug  Write detailed logs with raw protocol data to stderr.\n\nCard and profiles\n{card}\nSIM, USIM and CSIM credentials\n{credentials}\nARA access rules\n{ara}\nRun 'vesta --version' for the compiled RSP edition or 'vesta COMMAND --help' for options.\n"
    ))
}

pub(crate) fn run() -> Result<(), Error> {
    let mut matches = parser().get_matches();
    let cli = Cli::from_arg_matches_mut(&mut matches).unwrap_or_else(|error| error.exit());
    crate::logging::init(cli.debug)?;
    match cli.command {
        Command::Init(options) => options.run(),
        Command::Serve(options) => options.run(),
        Command::Credentials(command) => command.run(),
        Command::Ara(command) => command.run(),
        Command::ReleaseSignature(action) => action.run(),
        #[cfg(feature = "fixture-tools")]
        Command::CardFixture { path, action } => action.run(&path),
        Command::DatabaseFormat { path } => {
            println!("{}", cli_support::database_format(&path)?);
            Ok(())
        }
        Command::Inspect { path } => {
            let iccid = cli_support::profile_iccid(&zeroize::Zeroizing::new(std::fs::read(path)?))?;
            let iccid: String = iccid.iter().map(|b| format!("{b:02X}")).collect();
            println!("ICCID {iccid}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn command_definitions_are_consistent() {
        super::parser().debug_assert();
    }
}
