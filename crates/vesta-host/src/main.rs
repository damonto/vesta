mod aka;
mod ara;
mod backend;
mod cli;
mod crl;
mod crypto;
mod csim_packet;
mod enterprise;
mod identity;
mod logging;
mod messaging;
mod private_fs;
mod prose;
mod rsp;
mod runtime;
mod scp;
mod storage;
mod suci;
#[cfg(target_os = "linux")]
mod uim_remote;
#[cfg(target_os = "linux")]
mod vpcd;

use vesta_rsp::{der, download};

type Error = Box<dyn std::error::Error>;

fn main() -> std::process::ExitCode {
    if let Err(error) = cli::run() {
        eprintln!("{error}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod restart_tests;

#[cfg(test)]
mod authentication_tests;
