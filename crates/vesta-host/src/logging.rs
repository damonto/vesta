use log::{LevelFilter, Log, Metadata, Record};
use rusqlite::trace::{TraceEvent, TraceEventCodes};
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

pub(crate) fn trace_database(db: &mut rusqlite::Connection) -> rusqlite::Result<()> {
    if log::log_enabled!(log::Level::Trace) {
        db.trace_v2(
            TraceEventCodes::SQLITE_TRACE_STMT | TraceEventCodes::SQLITE_TRACE_PROFILE,
            Some(|event: TraceEvent<'_>| match event {
                // SQLite uses SQL comments for trigger invocation and trigger steps.
                TraceEvent::Stmt(_, sql) if sql.starts_with("--") => {
                    log::trace!("SQLite {sql}");
                }
                TraceEvent::Stmt(stmt, sql) => {
                    log::trace!(
                        "SQLite execute {}",
                        stmt.expanded_sql().as_deref().unwrap_or(sql)
                    );
                }
                TraceEvent::Profile(stmt, duration) => {
                    log::trace!(
                        "SQLite finished elapsed_ms={} statement={}",
                        duration.as_millis(),
                        stmt.sql()
                    );
                }
                _ => {}
            }),
        )?;
    }
    Ok(())
}
