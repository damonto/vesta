mod cli;
mod logging;
#[cfg(test)]
mod reader_tests;
#[cfg(target_os = "linux")]
mod uim_remote;
#[cfg(target_os = "linux")]
mod vpcd;

type Error = Box<dyn std::error::Error + Send + Sync>;

fn main() -> std::process::ExitCode {
    if let Err(error) = cli::run() {
        eprintln!("{error}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
