use log::{LevelFilter, Log, Metadata, Record};
use std::{
    io::{BufWriter, Write},
    time::SystemTime,
};

struct StderrLogger;

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= log::max_level() && metadata.target().starts_with("vesta")
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            let elapsed = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default();
            // Hex formatting emits many small writes. Buffer them while holding
            // stderr for the record so concurrent transfers stay on separate lines.
            let mut out = BufWriter::new(std::io::stderr().lock());
            let _ = writeln!(
                out,
                "{}.{:03} {} {:?} {} {}",
                elapsed.as_secs(),
                elapsed.subsec_millis(),
                record.level(),
                std::thread::current().id(),
                record.target(),
                record.args()
            );
        }
    }

    fn flush(&self) {
        let _ = std::io::stderr().flush();
    }
}

pub(crate) fn init(debug: bool) -> Result<(), crate::Error> {
    log::set_logger(&StderrLogger).map_err(|e| e.to_string())?;
    log::set_max_level(if debug {
        LevelFilter::Trace
    } else {
        LevelFilter::Info
    });
    Ok(())
}
