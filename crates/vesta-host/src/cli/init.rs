use super::{parse_ci_identifier, parse_eid, parse_hex_octets};
use crate::aka::gba::local::Rule;
use crate::runtime::personalisation::{personalise, Personalisation};
use crate::Error;
use clap::{ArgAction, Args};
use std::{num::NonZeroU8, path::PathBuf};
use vesta_card::{lsi::MepMode, RulesAuthorisationTable, TreInfo};

#[derive(Args, Debug)]
pub(super) struct Init {
    /// Path to the new redb card database.
    db: PathBuf,
    /// 32-digit eUICC identifier.
    #[arg(value_parser = |s: &str| parse_eid(s).map_err(|error| error.to_string()))]
    eid: [u8; 16],

    /// Preinstall an unprotected test profile. Repeat for additional profiles.
    #[arg(
        long,
        value_name = "UNPROTECTED_PROFILE.der",
        help_heading = "Card and profiles"
    )]
    factory_test_profile: Vec<PathBuf>,
    /// Set the five bytes of EF.UMPC.
    #[arg(long, value_name = "HEX", value_parser = parse_umpc, help_heading = "Card and profiles")]
    factory_umpc: Option<[u8; 5]>,
    /// Set EF.ENV-CLASSES (for example TA-HA).
    #[arg(long, value_name = "CLASSES", help_heading = "Card and profiles")]
    factory_env_classes: Option<String>,
    /// Load the Rules Authorisation Table.
    #[arg(
        long,
        value_name = "GET_RAT_RESPONSE.der",
        help_heading = "Card and profiles"
    )]
    rat: Option<PathBuf>,
    /// Create a removable eUICC with a single port and a discrete TRE.
    #[arg(long, requires = "root_ds", help_heading = "Card and profiles")]
    removable: bool,

    #[command(flatten, next_help_heading = "Ports")]
    ports: Ports,
    #[command(flatten, next_help_heading = "Tamper Resistant Element")]
    tre: Tre,

    /// Set the DLOA platform label and discovery URL (required for SGP.22 v3.1).
    #[arg(long, required = vesta_card::RSP_V3, num_args = 2, value_names = ["PLATFORM_LABEL", "DISCOVERY_BASE_URL"], action = ArgAction::Set, help_heading = "Certification")]
    certification_data: Vec<String>,
    /// Set the SAS accreditation number.
    #[arg(long, value_name = "NUMBER", help_heading = "Certification")]
    sas_accreditation_number: Option<String>,
    /// Set the three-byte eUICC Protection Profile version in hex (default FFFFFF, Field-Test).
    #[arg(long, value_name = "HEX", value_parser = parse_pp_version, help_heading = "Certification")]
    pp_version: Option<[u8; 3]>,
    /// Set up to 32 bytes of additional eUICC information.
    #[arg(long, value_name = "HEX", value_parser = parse_additional_info, help_heading = "Certification")]
    additional_euicc_info: Option<Box<[u8]>>,

    /// Set one or more root SM-DS addresses.
    #[arg(long, num_args = 1.., value_name = "FQDN", action = ArgAction::Set, help_heading = "Discovery")]
    root_ds: Vec<String>,
    /// Set the default SM-DP+ address.
    #[arg(long, value_name = "FQDN", help_heading = "Discovery")]
    default_dp: Option<String>,
    /// Set the 20-byte CI identifier for the default SM-DP+.
    #[arg(
        long,
        value_name = "HEX",
        requires = "default_dp",
        value_parser = |s: &str| parse_ci_identifier(s).map_err(|error| error.to_string()),
        help_heading = "Discovery"
    )]
    default_dp_ci: Option<[u8; 20]>,

    /// Set the local key slots per USIM or ISIM (1 to 255, default 8).
    #[arg(long, value_name = "COUNT", help_heading = "GBA local keys")]
    gba_local_key_slots: Option<NonZeroU8>,
    /// Authorize a combination of hexadecimal IDs. Use '-' as a wildcard. Repeat for additional rules.
    #[arg(long, num_args = 3, value_names = ["TERMINAL_ID", "TERMINAL_APP_ID", "UICC_APP_ID"], help_heading = "GBA local keys")]
    gba_local_key_rule: Vec<String>,
}

#[derive(Args, Debug)]
#[group(multiple = false)]
struct Ports {
    /// Set the total number of MEP-B ports (2 to 32).
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u8).range(2..=32))]
    mep_b_ports: Option<u8>,
    /// Set the total number of MEP-A1 ports (2 to 32).
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u8).range(2..=32))]
    mep_a1_ports: Option<u8>,
    /// Set the total number of MEP-A2 ports (2 to 32).
    #[arg(long, value_name = "COUNT", value_parser = clap::value_parser!(u8).range(2..=32))]
    mep_a2_ports: Option<u8>,
}

impl Ports {
    fn configuration(&self) -> Option<(u8, MepMode)> {
        [
            (self.mep_b_ports, MepMode::B),
            (self.mep_a1_ports, MepMode::A1),
            (self.mep_a2_ports, MepMode::A2),
        ]
        .into_iter()
        .find_map(|(count, mode)| count.map(|total| (total - 1, mode)))
    }
}

#[derive(Args, Debug)]
#[group(multiple = false)]
struct Tre {
    /// Use a discrete TRE.
    #[arg(long)]
    discrete_tre: bool,
    /// Use an integrated TRE.
    #[arg(long, value_name = "PLATFORM_LABEL")]
    integrated_tre: Option<String>,
    /// Use an integrated TRE with remote memory.
    #[arg(long, value_name = "PLATFORM_LABEL")]
    integrated_tre_remote_memory: Option<String>,
}

impl Tre {
    fn info(&self) -> Result<Option<TreInfo>, Error> {
        if self.discrete_tre {
            Ok(Some(TreInfo::default()))
        } else {
            self.integrated_tre
                .as_ref()
                .or(self.integrated_tre_remote_memory.as_ref())
                .map(|label| TreInfo::new(Some(label), self.integrated_tre_remote_memory.is_some()))
                .transpose()
                .map_err(|_| "invalid integrated TRE platform label".into())
        }
    }
}

fn parse_umpc(input: &str) -> Result<[u8; 5], String> {
    parse_hex_octets(input)
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|_| "factory EF.UMPC must be five octets".into())
}

fn parse_additional_info(input: &str) -> Result<Box<[u8]>, String> {
    if input.len() > 64 {
        return Err("additional eUICC information exceeds 32 bytes".into());
    }
    parse_hex_octets(input)
        .map(Vec::into_boxed_slice)
        .map_err(|error| error.to_string())
}

fn parse_pp_version(input: &str) -> Result<[u8; 3], String> {
    parse_hex_octets(input)
        .map_err(|error| error.to_string())?
        .try_into()
        .map_err(|_| "protection profile version must be three octets".into())
}

impl Init {
    pub(super) fn run(&self) -> Result<(), Error> {
        if !vesta_card::RSP_V3 && self.ports.configuration().is_some() {
            return Err("multiple eSIM ports require an rsp-v3 build".into());
        }
        let rat = self
            .rat
            .as_ref()
            .map(|path| {
                RulesAuthorisationTable::parse(&std::fs::read(path)?)
                    .map_err(|_| -> Error { "invalid GetRatResponse DER".into() })
            })
            .transpose()?;
        let tre = self.tre.info()?;
        let rules = self
            .gba_local_key_rule
            .as_chunks::<3>()
            .0
            .iter()
            .map(|[terminal, terminal_app, card_app]| Rule::parse(terminal, terminal_app, card_app))
            .collect::<Result<Vec<_>, _>>()?;
        let roots: Vec<_> = self.root_ds.iter().map(String::as_str).collect();
        let profiles: Vec<_> = self
            .factory_test_profile
            .iter()
            .map(PathBuf::as_path)
            .collect();
        let options = Personalisation {
            removable: self.removable,
            roots: &roots,
            rat: rat.as_ref(),
            factory_dp: self
                .default_dp
                .as_deref()
                .map(|name| (name, self.default_dp_ci)),
            factory_tests: &profiles,
            factory_umpc: self.factory_umpc,
            gba_local_key_slots: self.gba_local_key_slots,
            gba_local_rules: &rules,
            factory_env_classes: self.factory_env_classes.as_deref().map(str::as_bytes),
            ports: self.ports.configuration(),
            additional_euicc_info: self.additional_euicc_info.as_deref(),
            certification_data: self
                .certification_data
                .first_chunk()
                .map(|[label, url]| (label.as_str(), url.as_str())),
            tre: tre.as_ref(),
            sas_accreditation_number: self.sas_accreditation_number.as_deref().unwrap_or_default(),
            pp_version: self.pp_version,
        };
        personalise(&self.db, self.eid, options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Command, FromArgMatches};

    fn parse(options: &[&str]) -> Result<Init, clap::Error> {
        let mut matches = Init::augment_args(Command::new("init")).try_get_matches_from(
            ["init", "vesta.redb", "89049032123451234512345678901235"]
                .into_iter()
                .chain(options.iter().copied()),
        )?;
        Init::from_arg_matches_mut(&mut matches)
    }

    #[test]
    fn accepts_repeated_rules_and_multiple_discovery_addresses() {
        let args = parse(&[
            "--gba-local-key-rule",
            "-",
            "01",
            "-",
            "--root-ds",
            "one.example",
            "two.example",
            "--gba-local-key-rule",
            "02",
            "-",
            "03",
            "--certification-data",
            "label",
            "https://example.org",
        ])
        .unwrap();
        assert_eq!(args.gba_local_key_rule, ["-", "01", "-", "02", "-", "03"]);
        assert_eq!(args.root_ds, ["one.example", "two.example"]);
        assert_eq!(args.certification_data, ["label", "https://example.org"]);
    }

    #[test]
    fn certification_arguments_follow_the_rsp_edition() {
        if vesta_card::RSP_V3 {
            assert_eq!(
                parse(&[]).unwrap_err().kind(),
                clap::error::ErrorKind::MissingRequiredArgument
            );
        } else {
            assert!(parse(&[]).unwrap().certification_data.is_empty());
        }
        let label = "1.3.6.1.4.1.32473/CLI test";
        let args = parse(&["--certification-data", label, ""]).unwrap();
        assert_eq!(args.certification_data, [label, ""]);
    }

    #[test]
    fn rejects_conflicting_and_incomplete_options() {
        for options in [
            &["--mep-b-ports", "2", "--mep-a2-ports", "2"][..],
            &["--integrated-tre", "label", "--discrete-tre"],
            &["--additional-euicc-info", "--removable"],
            &["--gba-local-key-rule", "-", "-", "--root-ds", "one.example"],
            &["--root-ds", "one.example", "--root-ds", "two.example"],
            &["--certification-data", "c", "d"],
        ] {
            let mut args = vec!["--certification-data", "a", "b"];
            args.extend_from_slice(options);
            assert!(parse(&args).is_err(), "{options:?}");
        }
    }
}
