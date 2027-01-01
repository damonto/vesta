mod ecat;

use crate::Error;
#[cfg(target_os = "linux")]
use clap::builder::{PossibleValuesParser, TypedValueParser};
use clap::{ArgAction, ArgGroup, Args};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};
use vesta_host::{cli_support, Card, DownloadIdentity, OpenOptions, PeerPolicy, Pkcs11Module};

#[derive(Args)]
#[command(group(ArgGroup::new("peer").requires("identity_dir").args(["smdp_address", "trusted_ci"])))]
pub(super) struct Serve {
    /// redb card database to open.
    db: PathBuf,
    #[cfg(feature = "fixture-tools")]
    #[arg(long, value_parser = super::fixture::parse_write_fault, hide = true)]
    fixture_write_fault: Option<cli_support::fixtures::WriteFault>,
    /// Bind the USB/IP reader (for example 127.0.0.1:3240).
    #[arg(long, value_name = "LOOPBACK:PORT", help_heading = "Reader")]
    #[cfg_attr(
        target_os = "linux",
        arg(required_unless_present_any = ["uim_remote", "slot", "uim_remote_unix_socket", "uim_remote_transport", "vpcd", "vpcd_protocol"])
    )]
    #[cfg_attr(not(target_os = "linux"), arg(required = true))]
    listen_address: Option<String>,
    /// Connect the card to a local or remote vpcd reader (for example localhost:35963).
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "HOST:PORT", conflicts_with_all = ["listen_address", "uim_remote", "slot", "uim_remote_unix_socket", "uim_remote_transport", "reader_pin_file"], help_heading = "Reader")]
    vpcd: Option<String>,
    /// Fix the vpcd card protocol and advertise it in the ATR.
    #[cfg(target_os = "linux")]
    #[arg(
        long,
        value_parser = vpcd_protocol(),
        default_value = "t1",
        requires = "vpcd",
        value_name = "PROTOCOL",
        help_heading = "Reader"
    )]
    vpcd_protocol: vesta_host::Protocol,
    /// Offer the card to this Qualcomm QMI device.
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "DEVICE", conflicts_with_all = ["listen_address", "reader_pin_file"], help_heading = "Reader")]
    uim_remote: Option<String>,
    /// Keep the same transport on reconnect. Auto tries qmi-proxy first.
    #[cfg(target_os = "linux")]
    #[arg(
        long,
        value_enum,
        default_value_t,
        value_name = "MODE",
        requires = "uim_remote",
        conflicts_with = "listen_address",
        help_heading = "Reader"
    )]
    uim_remote_transport: crate::uim_remote::TransportMode,
    /// Modem slot for Remote UIM (default 1).
    #[cfg(target_os = "linux")]
    #[arg(long, requires = "uim_remote", conflicts_with = "listen_address", value_parser = clap::value_parser!(u32).range(1..=3), help_heading = "Reader")]
    slot: Option<u32>,
    /// Expose ES10 management on a Unix socket and reserve ISD-R for local clients.
    #[cfg(target_os = "linux")]
    #[arg(
        long,
        requires = "uim_remote",
        conflicts_with = "listen_address",
        help_heading = "Reader"
    )]
    uim_remote_unix_socket: bool,
    /// Bind a protected eCAT endpoint for this run using a private TSV file with a fresh PSK.
    #[arg(long, value_name = "FILE", help_heading = "Reader")]
    ecat_endpoint: Option<PathBuf>,
    /// Supply 4–8 ASCII digits from a private file for simulated UICC PIN verification.
    #[arg(long, value_name = "FILE", help_heading = "Reader")]
    reader_pin_file: Option<PathBuf>,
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

#[cfg(target_os = "linux")]
fn vpcd_protocol() -> impl TypedValueParser<Value = vesta_host::Protocol> {
    PossibleValuesParser::new(["t0", "t1"]).map(|value| match value.as_str() {
        "t0" => vesta_host::Protocol::T0,
        "t1" => vesta_host::Protocol::T1,
        _ => unreachable!(),
    })
}

fn server_address(value: &str) -> Result<String, String> {
    if value == "--trusted-ci" {
        return Err("expected an SM-DP+ address".into());
    }
    Ok(value.into())
}

impl Serve {
    pub(super) fn run(self) -> Result<(), Error> {
        let token = match self.pkcs11.as_slice() {
            [] => None,
            [module, serial, key_id, pin_file] => Some(Pkcs11Module::load(module)?.login(
                serial.to_str().ok_or("invalid token serial")?,
                key_id.to_str().ok_or("invalid token key ID")?,
                std::fs::read(pin_file)?,
            )?),
            _ => unreachable!("clap requires four token arguments"),
        };
        let identity = self.identity_dir.map(|directory| DownloadIdentity {
            directory,
            peer: self
                .smdp_address
                .map_or(PeerPolicy::TrustedCi, PeerPolicy::SmdpAddress),
            token,
        });
        #[cfg(target_os = "linux")]
        let local = self
            .uim_remote_unix_socket
            .then_some(crate::uim_remote::LocalManagement {
                provisioning: identity.is_some(),
            });
        let mut card = Card::open(&self.db, OpenOptions { identity })?;
        #[cfg(feature = "fixture-tools")]
        cli_support::set_write_fault(&mut card, self.fixture_write_fault);
        cli_support::set_managed_firmware(&mut card, managed_firmware()?);
        if let Some(path) = self.ecat_endpoint.as_deref() {
            ecat::bind(&mut card, path)?;
        }
        let reader = cli_support::into_reader(card);
        #[cfg(target_os = "linux")]
        if let Some(address) = &self.vpcd {
            return crate::vpcd::serve(reader, address, self.vpcd_protocol, stop_on_signal()?);
        }
        #[cfg(target_os = "linux")]
        if let Some(device) = &self.uim_remote {
            return crate::uim_remote::serve(
                reader,
                device,
                self.slot.unwrap_or(1),
                local,
                self.uim_remote_transport,
                stop_on_signal()?,
            );
        }
        let address = self
            .listen_address
            .as_deref()
            .ok_or("missing reader address")?;
        let pin = self.reader_pin_file.as_deref().map(read_pin).transpose()?;
        Ok(vesta_cli::serve_usbip(address, reader, pin)?)
    }
}

#[cfg(target_os = "linux")]
fn stop_on_signal() -> std::io::Result<&'static std::sync::atomic::AtomicBool> {
    use std::sync::atomic::{AtomicBool, Ordering};
    static STOP: AtomicBool = AtomicBool::new(false);
    extern "C" fn stop(_: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }
    for signal in [libc::SIGINT, libc::SIGTERM] {
        if unsafe { libc::signal(signal, stop as *const () as libc::sighandler_t) } == libc::SIG_ERR
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(&STOP)
}

// os-update.py pins and verifies the EUM release, then holds the store lock
// across exec. Direct invocations of other Vesta binaries use unmanaged mode.
fn managed_firmware() -> Result<Option<[u8; 3]>, Error> {
    let Some(store) = std::env::var_os("VESTA_OS_STORE") else {
        return Ok(None);
    };
    if Path::new(&store).join("active/vesta").canonicalize()? != std::env::current_exe()? {
        return Err("active release differs from running simulator".into());
    }
    let version = std::fs::read_to_string(Path::new(&store).join("active/firmware.version"))?;
    let mut fields = version.split('.');
    let mut result = [0u8; 3];
    for octet in &mut result {
        *octet = fields
            .next()
            .ok_or("missing firmware version octet")?
            .parse()?;
    }
    if fields.next().is_some() {
        return Err("excess firmware version octets".into());
    }
    Ok(Some(result))
}

fn read_pin(path: &Path) -> Result<vesta_ccid::ReaderPin, Error> {
    let file = cli_support::open_private_file(path)?;
    read_pin_digits(file)
}

fn read_pin_digits(reader: impl std::io::Read) -> Result<vesta_ccid::ReaderPin, Error> {
    use std::io::Read;
    // Eight digits plus CRLF are valid. Read one extra byte to detect trailing data.
    let mut digits = zeroize::Zeroizing::new(Vec::with_capacity(11));
    reader.take(11).read_to_end(&mut digits)?;
    Ok(vesta_ccid::ReaderPin::new(
        digits
            .strip_suffix(b"\r\n")
            .or_else(|| digits.strip_suffix(b"\n"))
            .unwrap_or(&digits),
    )?)
}

#[cfg(test)]
mod tests {
    use super::super::Cli;
    use clap::Parser;

    #[test]
    fn reader_pin_accepts_one_line_with_either_line_ending() {
        for valid in [b"1234".as_slice(), b"12345678\n", b"12345678\r\n"] {
            assert!(super::read_pin_digits(valid).is_ok());
        }
        for invalid in [
            b"1234\r".as_slice(),
            b"1234\n\n",
            b"12345678\r\nx",
            b"123456789",
        ] {
            assert!(super::read_pin_digits(invalid).is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn vpcd_requires_its_own_reader_options() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                ["vesta", "serve", "vesta.redb"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        for (args, protocol) in [
            (vec!["--vpcd", "localhost:35963"], vesta_host::Protocol::T1),
            (
                vec!["--vpcd", "[::1]:35963", "--vpcd-protocol", "t0"],
                vesta_host::Protocol::T0,
            ),
            (
                vec!["--vpcd", "reader.example:35963", "--vpcd-protocol", "t1"],
                vesta_host::Protocol::T1,
            ),
        ] {
            let super::super::Command::Serve(serve) = parse(&args).unwrap().command else {
                unreachable!()
            };
            assert_eq!(serve.vpcd_protocol, protocol);
        }
        for args in [
            &["--listen-address", "addr"][..],
            &["--uim-remote", "dev"],
            &["--slot", "1"],
            &["--uim-remote-unix-socket"],
            &["--uim-remote-transport", "auto"],
            &["--reader-pin-file", "pin"],
            &["--vpcd-protocol", "auto"],
        ] {
            assert!(
                parse(&[&["--vpcd", "localhost:35963"], args].concat()).is_err(),
                "{args:?}"
            );
        }
        let error = parse(&["--vpcd-protocol", "t0"]).err().unwrap().to_string();
        assert!(error.contains("--vpcd <HOST:PORT>"));
        assert!(!error.contains("--listen-address"));
        assert!(parse(&[
            "--vpcd",
            "localhost:35963",
            "--identity-dir",
            "dir",
            "--trusted-ci",
            "--ecat-endpoint",
            "client.tsv"
        ])
        .is_ok());
    }

    #[test]
    fn requires_named_listener_and_complete_identity() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(
                ["vesta", "serve", "vesta.redb"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        assert!(parse(&[]).is_err());
        assert!(parse(&["addr", "dir", "peer"]).is_err());
        #[cfg(target_os = "linux")]
        {
            use crate::uim_remote::TransportMode::{Auto, Direct, Proxy};

            for (args, unix_socket, mode) in [
                (&["--slot", "2"][..], false, Auto),
                (&["--uim-remote-unix-socket"], true, Auto),
                (
                    &[
                        "--uim-remote-unix-socket",
                        "--uim-remote-transport",
                        "proxy",
                    ],
                    true,
                    Proxy,
                ),
                (&["--uim-remote-transport", "auto"], false, Auto),
                (&["--uim-remote-transport", "direct"], false, Direct),
                (&["--uim-remote-transport", "proxy"], false, Proxy),
            ] {
                let args = [&["--uim-remote", "/dev/cdc-wdm0"], args].concat();
                let super::super::Command::Serve(serve) = parse(&args).unwrap().command else {
                    unreachable!()
                };
                assert_eq!(serve.uim_remote_unix_socket, unix_socket);
                assert_eq!(serve.uim_remote_transport, mode);
            }
            for args in [
                &["--slot", "2"][..],
                &["--uim-remote-unix-socket"],
                &["--uim-remote-transport", "proxy"],
            ] {
                let error = parse(args).err().unwrap().to_string();
                assert!(error.contains("--uim-remote <DEVICE>"));
                assert!(!error.contains("--listen-address"));
            }
            for args in [
                &["--slot", "2", "--listen-address", "addr"][..],
                &["--uim-remote-unix-socket", "--listen-address", "addr"],
                &["--uim-remote-transport=proxy", "--listen-address", "addr"],
                &["--uim-remote", "dev", "--uim-remote-transport", "unknown"],
                &["--uim-remote", "dev", "--slot", "0"],
                &["--uim-remote", "dev", "--slot", "4"],
                &["--uim-remote", "dev", "--listen-address", "addr"],
                &["--uim-remote", "dev", "--reader-pin-file", "pin"],
            ] {
                assert!(parse(args).is_err(), "{args:?}");
            }
        }
        let parse_with_listener = |args: &[&str]| {
            Cli::try_parse_from(
                ["vesta", "serve", "vesta.redb", "--listen-address", "addr"]
                    .into_iter()
                    .chain(args.iter().copied()),
            )
        };
        for args in [
            &[][..],
            &["--ecat-endpoint", "client.tsv"],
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
            &["--ecat-endpoint"],
            &["--ecat-endpoint", "a", "--ecat-endpoint", "b"],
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
