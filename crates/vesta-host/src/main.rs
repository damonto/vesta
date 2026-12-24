mod aka;
mod ara;
mod bsp;
mod cell_broadcast;
mod cli;
mod crl;
mod csim_packet;
mod der;
mod download;
mod enterprise;
mod host;
mod identity;
mod logging;
mod memory_reset;
mod mms;
mod personalisation;
mod port_state;
mod prose;
mod rfm_chain;
mod rpm_switch;
mod rsp;
mod schema;
mod scp03;
mod scp80;
mod scp81;
mod sms_pp;
mod suci;
mod suspension;
mod ussd;
mod ussd_submit;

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
