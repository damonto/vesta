use super::{exercise_signed_session, Peer};
use crate::crypto::ec::{Curve, PrivateKey};
use zeroize::Zeroizing;

struct TestLogger;

impl log::Log for TestLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::max_level() && metadata.target().starts_with("vesta")
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            eprintln!("{}", record.args());
        }
    }

    fn flush(&self) {}
}

fn logged_octets(record: &str, field: &str) -> Vec<u8> {
    let (_, value) = record.split_once(field).expect("missing replay field");
    let (octets, _) = value.strip_prefix("=[").unwrap().split_once(']').unwrap();
    octets
        .split(", ")
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect()
}

#[test]
#[ignore = "requires the SGP.26 NIST and Brainpool public download fixtures"]
fn debug_log_contains_the_matching_download_key() {
    const LEVEL: &str = "VESTA_TEST_DOWNLOAD_LOG_LEVEL";
    if let Ok(level) = std::env::var(LEVEL) {
        log::set_logger(&TestLogger).unwrap();
        log::set_max_level(if level == "debug" {
            log::LevelFilter::Trace
        } else {
            log::LevelFilter::Info
        });
        for peer in [Peer::Dp, Peer::BrainpoolDp] {
            exercise_signed_session(peer, 0, None, None);
        }
        return;
    }

    for level in ["info", "debug"] {
        let output = crate::tests::child_test(
            "authentication_tests::replay_log::debug_log_contains_the_matching_download_key",
        )
        .arg("--nocapture")
        .env(LEVEL, level)
        .output()
        .unwrap();
        assert!(
            output.status.success(),
            "download fixture failed at {level} level"
        );
        let logs = Zeroizing::new(String::from_utf8(output.stderr).unwrap());
        let mut records = logs
            .lines()
            .filter(|line| line.contains("PrepareDownload replay tx.bin="));
        if level == "debug" {
            for curve in [Curve::P256, Curve::BrainpoolP256r1] {
                let record = records.next().expect("missing download replay log");
                let pem = Zeroizing::new(logged_octets(record, "ephemeral-key.pem"));
                assert!(pem.starts_with(b"-----BEGIN PRIVATE KEY-----\n"));
                let key = PrivateKey::from_pem(&pem).unwrap();
                assert!(key.matches(curve, &logged_octets(record, "ephemeral-otpk.bin")));
            }
        } else {
            assert!(!logs.contains("ephemeral-key.pem="));
        }
        assert!(records.next().is_none());
    }
}
