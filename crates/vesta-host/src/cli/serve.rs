use crate::host::{Host, IdentityConfig};
use crate::identity::TokenConfig;
use crate::Error;
use clap::{ArgAction, ArgGroup, Args};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

#[derive(Args)]
#[command(group(ArgGroup::new("peer").requires("identity_dir").args(["smdp_address", "trusted_ci"])))]
pub(super) struct Serve {
    /// SQLite card database to open.
    db: PathBuf,
    /// Bind the USB/IP reader (for example 127.0.0.1:3240).
    #[arg(long, value_name = "LOOPBACK:PORT", help_heading = "Reader")]
    listen_address: String,
    /// Read eUICC credentials and server settings from DIR.
    #[arg(
        long,
        value_name = "DIR",
        requires = "peer",
        help_heading = "Download identity"
    )]
    identity_dir: Option<PathBuf>,
    /// Select the expected SM-DP+ address.
    #[arg(long, value_name = "ADDRESS", value_parser = server_address, help_heading = "Download identity")]
    smdp_address: Option<String>,
    /// Trust servers issued by the configured CIs.
    #[arg(long, help_heading = "Download identity")]
    trusted_ci: bool,
    /// Sign with a token using an absolute module path and hexadecimal key ID.
    #[arg(long, value_names = ["MODULE", "SERIAL", "KEY_ID", "PIN_FILE"], num_args = 4, action = ArgAction::Set, requires = "identity_dir", help_heading = "Download identity")]
    pkcs11: Vec<OsString>,
}

fn server_address(value: &str) -> Result<String, String> {
    if value == "--trusted-ci" {
        return Err("expected an SM-DP+ address".into());
    }
    Ok(value.into())
}

impl Serve {
    pub(super) fn run(&self) -> Result<(), Error> {
        let token = match self.pkcs11.as_slice() {
            [] => None,
            [module, serial, key_id, pin_file] => Some(TokenConfig {
                module: Path::new(module),
                serial: serial.to_str().ok_or("invalid token serial")?,
                key_id: key_id.to_str().ok_or("invalid token key ID")?,
                pin_file: Path::new(pin_file),
            }),
            _ => unreachable!("clap requires four token arguments"),
        };
        let identity = self
            .identity_dir
            .as_deref()
            .map(|directory| IdentityConfig {
                directory,
                server: self.smdp_address.as_deref().unwrap_or("--trusted-ci"),
                token,
            });
        let host = Host::open_configured(&self.db, identity)?;
        Ok(vesta_ccid::serve(&self.listen_address, host)?)
    }
}

#[cfg(test)]
mod tests {
    use super::super::Cli;
    use clap::Parser;

    #[test]
    fn requires_named_listener_and_complete_identity() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                ["vesta", "serve", "card.db"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        assert!(parse(&[]).is_err());
        assert!(parse(&["addr", "dir", "peer"]).is_err());
        let parse_with_listener = |args: &[&str]| {
            Cli::try_parse_from(
                ["vesta", "serve", "card.db", "--listen-address", "addr"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        for args in [
            &[][..],
            &["--identity-dir", "dir", "--smdp-address", "peer"],
            &[
                "--trusted-ci",
                "--identity-dir",
                "dir",
                "--pkcs11",
                "/module",
                "serial",
                "42",
                "/pin",
            ],
        ] {
            assert!(parse_with_listener(args).is_ok(), "{args:?}");
        }
        for args in [
            &["--listen-address", "other"][..],
            &["dir", "peer"],
            &["--identity-dir", "dir"],
            &["--trusted-ci"],
            &["--smdp-address", "peer"],
            &[
                "--identity-dir",
                "dir",
                "--smdp-address",
                "peer",
                "--trusted-ci",
            ],
            &["--identity-dir", "dir", "--smdp-address=--trusted-ci"],
            &["--pkcs11", "/module", "serial", "42", "/pin"],
            &[
                "--identity-dir",
                "dir",
                "--trusted-ci",
                "--pkcs11",
                "/module",
                "serial",
                "42",
            ],
        ] {
            assert!(parse_with_listener(args).is_err(), "{args:?}");
        }
    }
}
