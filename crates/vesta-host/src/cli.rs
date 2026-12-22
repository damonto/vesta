use crate::host::{profile_image, Host, IdentityConfig};
use crate::personalisation::{init, personalise, Personalisation};
use crate::{aka, ara, identity, Error};
use std::path::Path;
use vesta_card::lsi::MepMode;
use vesta_card::{RulesAuthorisationTable, TreInfo};

pub(crate) fn parse_iccid(digits: &str) -> Result<[u8; 10], Error> {
    if !(19..=20).contains(&digits.len()) || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err("expected a 19 or 20 digit ICCID".into());
    }
    let mut result = [0xff; 10];
    for (byte, pair) in result.iter_mut().zip(digits.as_bytes().chunks(2)) {
        *byte = (pair[0] - b'0') | pair.get(1).map_or(15, |c| c - b'0') << 4;
    }
    Ok(result)
}

pub(crate) fn parse_eid(s: &str) -> Result<[u8; 16], Error> {
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected 32 decimal EID digits".into());
    }
    let mut eid = [0; 16];
    for (out, chunk) in eid.iter_mut().zip(s.as_bytes().as_chunks::<2>().0) {
        *out = (chunk[0] - b'0') * 16 + (chunk[1] - b'0');
    }
    Ok(vesta_card::Eid::try_from(eid)?.into_bytes())
}

pub(crate) fn parse_hex_octets(input: &str) -> Result<Vec<u8>, Error> {
    if !input.len().is_multiple_of(2) || !input.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected hexadecimal octets".into());
    }
    (0..input.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&input[i..i + 2], 16)?))
        .collect()
}

fn parse_ci_identifier(input: &str) -> Result<[u8; 20], Error> {
    if input.len() != 40 {
        return Err("expected a 40-digit hexadecimal CI key identifier".into());
    }
    parse_hex_octets(input)?
        .try_into()
        .map_err(|_| "invalid CI key identifier".into())
}

pub(crate) fn run() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["init", db, eid] => init(Path::new(db), parse_eid(eid)?),
        ["init", db, eid, opts @ ..] => {
            let mut opts = opts;
            let mut rat = None;
            let mut roots = None;
            let mut removable = false;
            let mut factory_umpc = None;
            let mut gba_local_key_slots = None;
            let mut gba_local_rules = Vec::new();
            let mut factory_env_classes = None;
            let mut default_dp = None;
            let mut ci = None;
            let mut ports = None;
            let mut factory_tests = Vec::new();
            let mut additional_euicc_info = None;
            let mut certification_data = None;
            let mut sas_accreditation_number = None;
            let mut tre = None;
            while !opts.is_empty() {
                match opts {
                    [option @ ("--mep-b-ports" | "--mep-a1-ports" | "--mep-a2-ports"), count, tail @ ..] if ports.is_none() => {
                        let count: u8 = count.parse()?;
                        if !(2..=32).contains(&count) { return Err(format!("{option} requires 2..32 total ports").into()); }
                        let mode = match *option {
                            "--mep-a1-ports" => MepMode::A1,
                            "--mep-a2-ports" => MepMode::A2,
                            _ => MepMode::B,
                        };
                        ports = Some((count - 1, mode));
                        opts = tail;
                    }
                    ["--discrete-tre", tail @ ..] if tre.is_none() => {
                        tre = Some(TreInfo::default());
                        opts = tail;
                    }
                    [option @ ("--integrated-tre" | "--integrated-tre-remote-memory"), label, tail @ ..] if tre.is_none() => {
                        tre = Some(TreInfo::new(Some(label), *option == "--integrated-tre-remote-memory")
                            .map_err(|_| "invalid integrated TRE platform label")?);
                        opts = tail;
                    }
                    ["--certification-data", label, url, tail @ ..] if certification_data.is_none() => {
                        certification_data = Some((*label, *url));
                        opts = tail;
                    }
                    ["--sas-accreditation-number", number, tail @ ..] if sas_accreditation_number.is_none() => {
                        sas_accreditation_number = Some(*number);
                        opts = tail;
                    }
                    ["--additional-euicc-info", hex, tail @ ..] if additional_euicc_info.is_none() => {
                        if hex.len() > 64 {
                            return Err("additional eUICC information exceeds 32 bytes".into());
                        }
                        additional_euicc_info = Some(parse_hex_octets(hex)?);
                        opts = tail;
                    }
                    ["--factory-env-classes", classes, tail @ ..] if factory_env_classes.is_none() => {
                        factory_env_classes = Some(classes.as_bytes());
                        opts = tail;
                    }
                    ["--gba-local-key-rule", terminal, terminal_app, card_app, tail @ ..] => {
                        gba_local_rules.push(aka::gba::local::Rule::parse(terminal, terminal_app, card_app)?);
                        opts = tail;
                    }
                    ["--gba-local-key-slots", count, tail @ ..] if gba_local_key_slots.is_none() => {
                        gba_local_key_slots = Some(count.parse().map_err(|_| "--gba-local-key-slots requires 1..255")?);
                        opts = tail;
                    }
                    ["--factory-umpc", hex, tail @ ..] if factory_umpc.is_none() => {
                        factory_umpc = Some(parse_hex_octets(hex)?.try_into().map_err(|_| "factory EF.UMPC must be five octets")?);
                        opts = tail;
                    }
                    ["--default-dp", name, tail @ ..] if default_dp.is_none() => {
                        default_dp = Some(*name);
                        opts = tail;
                    }
                    ["--default-dp-ci", hex, tail @ ..] if ci.is_none() => {
                        ci = Some(parse_ci_identifier(hex)?);
                        opts = tail;
                    }
                    ["--rat", file, tail @ ..] if rat.is_none() => {
                        rat = Some(RulesAuthorisationTable::parse(&std::fs::read(file)?)
                            .map_err(|_| "invalid GetRatResponse DER")?);
                        opts = tail;
                    }
                    ["--factory-test-profile", file, tail @ ..] => {
                        factory_tests.push(Path::new(*file));
                        opts = tail;
                    }
                    ["--removable", tail @ ..] if !removable => {
                        removable = true;
                        opts = tail;
                    }
                    ["--root-ds", tail @ ..] if roots.is_none() => {
                        let n = tail.iter().take_while(|s| !s.starts_with("--")).count();
                        if n == 0 { return Err("--root-ds requires a domain name".into()); }
                        roots = Some(&tail[..n]);
                        opts = &tail[n..];
                    }
                    _ => return Err("unexpected init option or missing argument".into()),
                }
            }
            if ci.is_some() && default_dp.is_none() {
                return Err("--default-dp-ci requires --default-dp".into());
            }
            let options = Personalisation {
                removable,
                roots: roots.unwrap_or_default(),
                rat: rat.as_ref(),
                factory_dp: default_dp.map(|name| (name, ci)),
                factory_tests: &factory_tests,
                factory_umpc,
                gba_local_key_slots,
                gba_local_rules: &gba_local_rules,
                factory_env_classes,
                ports,
                additional_euicc_info: additional_euicc_info.as_deref(),
                certification_data,
                tre: tre.as_ref(),
                sas_accreditation_number: sas_accreditation_number.unwrap_or_default(),
            };
            personalise(Path::new(db), parse_eid(eid)?, options)
        }
        ["serve", db, address] => {
            let host = Host::open(Path::new(db), None)?;
            Ok(vesta_ccid::serve(address, host)?)
        }
        ["serve", db, address, directory, server] => {
            let host = Host::open(Path::new(db), Some((Path::new(directory), server)))?;
            Ok(vesta_ccid::serve(address, host)?)
        }
        ["serve", db, address, directory, server, "--pkcs11", module, serial, key_id, pin_file] => {
            let token = identity::TokenConfig {
                module: Path::new(module),
                serial,
                key_id,
                pin_file: Path::new(pin_file),
            };
            let host = Host::open_configured(Path::new(db), Some(IdentityConfig {
                directory: Path::new(directory),
                server,
                token: Some(token),
            }))?;
            Ok(vesta_ccid::serve(address, host)?)
        }
        ["usim-group-cmac", db, iccid, aid, service, group, slot, key] => aka::voice_group::provision(Path::new(db), iccid, aid, service, group, slot, key),
        ["csim-bcmcs-root", db, iccid, aid, key] => aka::bcmcs::provision(Path::new(db), iccid, aid, Path::new(key)),
        ["csim-uak", db, iccid, aid, params] => aka::uak::provision(Path::new(db), iccid, aid, Path::new(params)),
        ["csim-wlan-milenage", db, iccid, aid, params] => aka::wlan::provision(Path::new(db), iccid, aid, Path::new(params)),
        ["sim-bind-aka", db, iccid, aid] => aka::classic_sim::bind(Path::new(db), iccid, aid),
        ["csim-bind-aka", db, iccid, source, purpose, target] => aka::service_credentials::bind(Path::new(db), iccid, source, purpose, target),
        ["csim-otasp-password", db, iccid, aid, input] => aka::csim_agreement::provision_password(Path::new(db), iccid, aid, Path::new(input)),
        ["ara-keys", db, iccid, keys] => ara::provision_keys(Path::new(db), iccid, None, Path::new(keys)),
        ["ara-keys", db, iccid, aid, keys] => ara::provision_keys(Path::new(db), iccid, Some(aid), Path::new(keys)),
        ["ara-client-import", db, iccid, aid, rules] => ara::provision_client(Path::new(db), iccid, aid, Path::new(rules), None),
        ["ara-client-import", db, iccid, aid, rules, "--security-domain", sd] => ara::provision_client(Path::new(db), iccid, aid, Path::new(rules), Some(sd)),
        ["ara-card-import", db, "--remove"] => ara::provision_card(Path::new(db), None),
        ["ara-card-import", db, rules] => ara::provision_card(Path::new(db), Some(Path::new(rules))),
        ["ara-import", db, iccid, rules] => ara::provision(Path::new(db), iccid, Path::new(rules)),
        ["inspect", path] => {
            let profile = profile_image(&zeroize::Zeroizing::new(std::fs::read(path)?))?;
            let iccid: String = profile.iccid.iter().map(|b|format!("{b:02X}")).collect();
            println!("ICCID {iccid}");
            Ok(())
        }
        _ => Err("usage: vesta init DB EID [--factory-umpc HEX] [--gba-local-key-slots COUNT] [--gba-local-key-rule TERMINAL_ID TERMINAL_APP_ID UICC_APP_ID]... [--factory-env-classes CLASSES] [--additional-euicc-info HEX] [--certification-data PLATFORM_LABEL DISCOVERY_BASE_URL] [--sas-accreditation-number NUMBER] [--discrete-tre | --integrated-tre PLATFORM_LABEL | --integrated-tre-remote-memory PLATFORM_LABEL] [--mep-b-ports COUNT | --mep-a1-ports COUNT | --mep-a2-ports COUNT] [--rat GET_RAT_RESPONSE.der] [--removable] [--root-ds FQDN ...] [--default-dp FQDN [--default-dp-ci HEX]] [--factory-test-profile UNPROTECTED_PROFILE.der]... | serve DB LOOPBACK:PORT [IDENTITY_DIR (SM_DP_ADDRESS|--trusted-ci) [--pkcs11 MODULE SERIAL KEY_ID PIN_FILE]] | usim-group-cmac DB ICCID USIM_AID vgcs|vbs GROUP_ID 1|2 KEY.bin|--remove | csim-bcmcs-root DB ICCID CSIM_AID KEY.bin | csim-uak DB ICCID CSIM_AID PARAMS.bin | csim-wlan-milenage DB ICCID CSIM_AID PARAMS.bin | sim-bind-aka DB ICCID USIM_AID | csim-bind-aka DB ICCID CSIM_AID ehrpd|ims TARGET_AID | csim-otasp-password DB ICCID CSIM_AID MS_PW.bin | ara-keys DB ICCID [CLIENT_AID] KEYSET.bin | ara-card-import DB (RULES.ber|--remove) | ara-import DB ICCID RULES.ber | ara-client-import DB ICCID AID RULES.ber [--security-domain HEX] | inspect UNPROTECTED_PROFILE.der".into())
    }
}
