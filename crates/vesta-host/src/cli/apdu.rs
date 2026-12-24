use crate::host::{Host, IdentityConfig};
use crate::Error;
use clap::{ArgAction, Args};
use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use vesta_ccid::ReaderCard;

#[derive(Args)]
pub(super) struct Apdu {
    /// SQLite card database to open.
    db: PathBuf,
    /// Read eUICC credentials and server settings from DIR.
    #[arg(long, value_name = "DIR", help_heading = "Download identity")]
    identity_dir: Option<PathBuf>,
    /// Select the expected SM-DP+ address.
    #[arg(long, value_name = "ADDRESS", help_heading = "Download identity")]
    smdp_address: Option<String>,
    /// Trust servers issued by the configured CIs.
    #[arg(long, help_heading = "Download identity")]
    trusted_ci: bool,
    /// Sign with a token using an absolute module path and hexadecimal key ID.
    #[arg(long, value_names = ["MODULE", "SERIAL", "KEY_ID", "PIN_FILE"], num_args = 4, action = ArgAction::Set, requires = "identity_dir", help_heading = "Download identity")]
    pkcs11: Vec<OsString>,
}

fn json_string(line: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{key}\":\"");
    let start = line.find(&pattern)? + pattern.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    crate::cli::parse_hex_octets(input).ok()
}

fn reply(stdout: &mut impl Write, ecode: i32, data: Option<&[u8]>) -> Result<(), Error> {
    match data {
        Some(data) => writeln!(
            stdout,
            "{{\"type\":\"apdu\",\"payload\":{{\"ecode\":{ecode},\"data\":\"{}\"}}}}",
            hex(data)
        )?,
        None => writeln!(
            stdout,
            "{{\"type\":\"apdu\",\"payload\":{{\"ecode\":{ecode}}}}}"
        )?,
    }
    stdout.flush()?;
    Ok(())
}

fn open_channel(host: &mut Host, aid: &[u8]) -> i32 {
    let opened = host.transmit(&[0x00, 0x70, 0x00, 0x00, 0x01]);
    if opened.len() != 3 || (opened[1] & 0xF0) != 0x90 {
        return -1;
    }
    let channel = opened[0];
    let mut select = vec![channel, 0xA4, 0x04, 0x00, aid.len() as u8];
    select.extend_from_slice(aid);
    let selected = host.transmit(&select);
    match selected.get(selected.len().saturating_sub(2)) {
        Some(0x90 | 0x61) => i32::from(channel),
        _ => -1,
    }
}

impl Apdu {
    pub(super) fn run(&self) -> Result<(), Error> {
        let token = match self.pkcs11.as_slice() {
            [] => None,
            [module, serial, key_id, pin_file] => Some(crate::identity::TokenConfig {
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
        let mut host = Host::open_configured(&self.db, identity, vesta_card::RSP_V3)?;
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut stdout = stdout.lock();
        for line in stdin.lock().lines() {
            let line = line?;
            let Some(func) = json_string(&line, "func") else {
                reply(&mut stdout, -1, None)?;
                continue;
            };
            let param = json_string(&line, "param");
            match func.as_str() {
                "connect" => {
                    host.power_on();
                    reply(&mut stdout, 0, None)?;
                }
                "disconnect" => {
                    host.power_off();
                    reply(&mut stdout, 0, None)?;
                }
                "transmit" => {
                    let Some(apdu) = param.as_deref().and_then(decode_hex) else {
                        reply(&mut stdout, -1, None)?;
                        continue;
                    };
                    let response = host.transmit(&apdu);
                    reply(&mut stdout, 0, Some(&response))?;
                }
                "logic_channel_open" => {
                    let Some(aid) = param.as_deref().and_then(decode_hex) else {
                        reply(&mut stdout, -1, None)?;
                        continue;
                    };
                    reply(&mut stdout, open_channel(&mut host, &aid), None)?;
                }
                "logic_channel_close" => {
                    if let Some(channel) = param
                        .as_deref()
                        .and_then(decode_hex)
                        .and_then(|bytes| bytes.first().copied())
                    {
                        let _ = host.transmit(&[0x00, 0x70, 0x80, channel, 0x00]);
                    }
                    reply(&mut stdout, 0, None)?;
                }
                _ => reply(&mut stdout, -1, None)?,
            }
        }
        Ok(())
    }
}
