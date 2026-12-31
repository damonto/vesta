use super::{exercise_signed_session, Peer};
use std::sync::atomic::{AtomicBool, Ordering};

struct DownloadLog {
    prepared: AtomicBool,
}

impl log::Log for DownloadLog {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.target() == "vesta_host::rsp::authentication"
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            let message = zeroize::Zeroizing::new(record.args().to_string());
            assert!(!message.contains("ephemeral-key.pem") && !message.contains("PRIVATE KEY"));
            if message.starts_with("PrepareDownload accepted port=") {
                self.prepared.store(true, Ordering::Relaxed);
            }
        }
    }

    fn flush(&self) {}
}

#[test]
#[ignore = "requires the SGP.26 NIST and Brainpool public download fixtures"]
fn prepare_download_logs_progress_without_the_private_key() {
    // The embedding application's logger is process-global. Isolate it from the other tests.
    const CHILD: &str = "VESTA_TEST_DOWNLOAD_LOG";
    if std::env::var_os(CHILD).is_none() {
        let output = crate::tests::child_test(
            "authentication_tests::logging::prepare_download_logs_progress_without_the_private_key",
        )
        .env(CHILD, "1")
        .output()
        .unwrap();
        assert!(output.status.success(), "download logging check failed");
        return;
    }

    static LOG: DownloadLog = DownloadLog {
        prepared: AtomicBool::new(false),
    };
    log::set_logger(&LOG).unwrap();
    log::set_max_level(log::LevelFilter::Trace);
    for server in [Peer::Dp, Peer::BrainpoolDp] {
        exercise_signed_session(server, 0, None, None);
        assert!(LOG.prepared.swap(false, Ordering::Relaxed));
    }
}
