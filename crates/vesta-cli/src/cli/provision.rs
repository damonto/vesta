use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::Error;
use vesta_host::cli_support;

#[derive(Args, Debug)]
pub(super) struct Profile {
    db: PathBuf,
    iccid: String,
}

#[derive(Subcommand, Debug)]
pub(super) enum Credentials {
    /// Bind SIM authentication to a USIM.
    SimBindAka {
        #[command(flatten)]
        profile: Profile,
        usim_aid: String,
    },
    /// Set or remove a USIM voice group key.
    #[command(group(clap::ArgGroup::new("action").required(true).args(["key", "remove"])))]
    UsimGroupCmac {
        #[command(flatten)]
        profile: Profile,
        usim_aid: String,
        #[arg(value_parser = ["vgcs", "vbs"])]
        service: String,
        group_id: String,
        #[arg(value_parser = ["1", "2"])]
        slot: String,
        #[arg(value_name = "KEY.bin")]
        key: Option<PathBuf>,
        #[arg(long)]
        remove: bool,
    },
    /// Bind CSIM service credentials to a USIM or ISIM.
    CsimBindAka {
        #[command(flatten)]
        profile: Profile,
        csim_aid: String,
        #[arg(value_parser = ["ehrpd", "ims"])]
        purpose: String,
        target_aid: String,
    },
    /// Set a CSIM BCMCS root key.
    CsimBcmcsRoot {
        #[command(flatten)]
        profile: Profile,
        csim_aid: String,
        #[arg(value_name = "KEY.bin")]
        key: PathBuf,
    },
    /// Set CSIM 3G Access UAK parameters.
    CsimUak {
        #[command(flatten)]
        profile: Profile,
        csim_aid: String,
        #[arg(value_name = "PARAMS.bin")]
        params: PathBuf,
    },
    /// Set CSIM WLAN Milenage parameters.
    CsimWlanMilenage {
        #[command(flatten)]
        profile: Profile,
        csim_aid: String,
        #[arg(value_name = "PARAMS.bin")]
        params: PathBuf,
    },
    /// Set a CSIM OTASP password.
    CsimOtaspPassword {
        #[command(flatten)]
        profile: Profile,
        csim_aid: String,
        #[arg(value_name = "MS_PW.bin")]
        password: PathBuf,
    },
}

impl Credentials {
    pub(super) fn run(&self) -> Result<(), Error> {
        match self {
            Self::SimBindAka { profile, usim_aid } => {
                cli_support::bind_sim_aka(&profile.db, &profile.iccid, usim_aid)
            }
            Self::UsimGroupCmac {
                profile,
                usim_aid,
                service,
                group_id,
                slot,
                key,
                ..
            } => cli_support::provision_voice_group(
                &profile.db,
                &profile.iccid,
                usim_aid,
                service,
                group_id,
                slot,
                key.as_deref(),
            ),
            Self::CsimBindAka {
                profile,
                csim_aid,
                purpose,
                target_aid,
            } => cli_support::bind_csim_aka(
                &profile.db,
                &profile.iccid,
                csim_aid,
                purpose,
                target_aid,
            ),
            Self::CsimBcmcsRoot {
                profile,
                csim_aid,
                key,
            } => cli_support::provision_bcmcs(&profile.db, &profile.iccid, csim_aid, key),
            Self::CsimUak {
                profile,
                csim_aid,
                params,
            } => cli_support::provision_uak(&profile.db, &profile.iccid, csim_aid, params),
            Self::CsimWlanMilenage {
                profile,
                csim_aid,
                params,
            } => cli_support::provision_wlan(&profile.db, &profile.iccid, csim_aid, params),
            Self::CsimOtaspPassword {
                profile,
                csim_aid,
                password,
            } => cli_support::provision_password(&profile.db, &profile.iccid, csim_aid, password),
        }
    }
}

#[derive(Subcommand, Debug)]
pub(super) enum Ara {
    /// Import or remove card-wide access rules.
    #[command(group(clap::ArgGroup::new("action").required(true).args(["rules", "remove"])))]
    #[command(name = "ara-card-import")]
    CardImport {
        db: PathBuf,
        #[arg(value_name = "RULES.ber")]
        rules: Option<PathBuf>,
        #[arg(long)]
        remove: bool,
    },
    /// Import access rules for a profile.
    #[command(name = "ara-import")]
    Import {
        #[command(flatten)]
        profile: Profile,
        #[arg(value_name = "RULES.ber")]
        rules: PathBuf,
    },
    /// Import access rules for an ARA client.
    #[command(name = "ara-client-import")]
    ClientImport {
        #[command(flatten)]
        profile: Profile,
        aid: String,
        #[arg(value_name = "RULES.ber")]
        rules: PathBuf,
        #[arg(long, value_name = "HEX")]
        security_domain: Option<String>,
    },
    /// Provision an ARA key set.
    #[command(name = "ara-keys")]
    Keys {
        #[command(flatten)]
        profile: Profile,
        #[arg(value_name = "KEYSET.bin")]
        keyset: PathBuf,
        /// Provision the key set for this client AID.
        #[arg(long, value_name = "HEX")]
        client_aid: Option<String>,
    },
}

impl Ara {
    pub(super) fn run(&self) -> Result<(), Error> {
        match self {
            Self::CardImport { db, rules, .. } => cli_support::provision_card(db, rules.as_deref()),
            Self::Import { profile, rules } => {
                cli_support::provision_ara(&profile.db, &profile.iccid, rules)
            }
            Self::ClientImport {
                profile,
                aid,
                rules,
                security_domain,
            } => cli_support::provision_client(
                &profile.db,
                &profile.iccid,
                aid,
                rules,
                security_domain.as_deref(),
            ),
            Self::Keys {
                profile,
                keyset,
                client_aid,
            } => cli_support::provision_keys(
                &profile.db,
                &profile.iccid,
                client_aid.as_deref(),
                keyset,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Command};
    use clap::Parser;
    use std::path::Path;

    #[test]
    fn ara_keys_accepts_a_keyset_with_or_without_client_aid() {
        let base = ["vesta", "ara-keys", "vesta.redb", "iccid"];
        for (opts, expected) in [
            (&[][..], None),
            (&["--client-aid", "aabbcc"], Some("aabbcc")),
        ] {
            let args = base
                .into_iter()
                .chain(["keys.bin"])
                .chain(opts.iter().copied());
            let Command::Ara(Ara::Keys {
                client_aid, keyset, ..
            }) = Cli::try_parse_from(args).unwrap().command
            else {
                panic!("expected ara-keys");
            };
            assert_eq!(keyset, Path::new("keys.bin"));
            assert_eq!(client_aid.as_deref(), expected);
        }
        assert!(Cli::try_parse_from(base.into_iter().chain(["aabbcc", "keys.bin"])).is_err());
    }

    #[test]
    fn removal_is_distinct_from_a_literal_key_path() {
        let args = [
            "vesta",
            "usim-group-cmac",
            "vesta.redb",
            "iccid",
            "aid",
            "vgcs",
            "12",
            "1",
        ];
        for (tail, expected) in [
            (&["--remove"][..], None),
            (&["--", "--remove"], Some(Path::new("--remove"))),
        ] {
            let command = Cli::try_parse_from(args.into_iter().chain(tail.iter().copied()))
                .unwrap()
                .command;
            let Command::Credentials(Credentials::UsimGroupCmac { key, .. }) = command else {
                panic!("expected usim-group-cmac");
            };
            assert_eq!(key.as_deref(), expected);
        }
        assert!(Cli::try_parse_from(args).is_err());
        assert!(Cli::try_parse_from(args.into_iter().chain(["key.bin", "--remove"])).is_err());
    }
}
