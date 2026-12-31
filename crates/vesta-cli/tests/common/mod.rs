use std::process::Command;

pub(super) fn vesta() -> Command {
    Command::new(
        std::env::var_os("CARGO_BIN_EXE_vesta")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_vesta").into()),
    )
}
