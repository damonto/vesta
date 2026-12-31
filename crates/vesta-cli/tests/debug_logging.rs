mod common;

use common::vesta;
use std::path::Path;

#[test]
fn inspect_prints_the_same_result_with_debug_on_either_side_of_the_command() {
    let profile = Path::new("../vesta-testkit/fixtures/tca/iot-5gs.der");
    for args in [
        vec!["inspect"],
        vec!["--debug", "inspect"],
        vec!["inspect", "--debug"],
    ] {
        let debug = args.contains(&"--debug");
        let output = vesta().args(args).arg(profile).output().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"ICCID 89019990001234567893\n");
        let logs = String::from_utf8(output.stderr).unwrap();
        assert_eq!(logs.contains("vesta_profile"), debug);
        assert_eq!(logs.contains("ICCID="), debug);
    }
}

#[test]
fn debug_records_storage_rollback_during_failed_init() {
    let dir = std::env::temp_dir().join(format!("vesta-log-rollback-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let db = dir.join("vesta.redb");
    let eid = "89049032123451234512345678901235";
    for debug in [false, true] {
        let mut command = vesta();
        if debug {
            command.arg("--debug");
        }
        let output = command
            .arg("init")
            .arg(&db)
            .arg(eid)
            .args(["--certification-data", "1.3.6.1.4.1.32473/CLI test", ""])
            .arg("--factory-test-profile")
            .arg(dir.join("missing.der"))
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(!db.exists());
        let logs = String::from_utf8(output.stderr).unwrap();
        assert_eq!(logs.contains("Started card storage transaction"), debug);
        assert_eq!(logs.contains("Rolled back card storage transaction"), debug);
    }
    std::fs::remove_dir(dir).unwrap();
}
