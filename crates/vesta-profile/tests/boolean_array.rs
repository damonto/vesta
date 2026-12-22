use std::{path::Path, process::Command};
use vesta_profile::{install, Applet};

fn package() -> Vec<u8> {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let output = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(output.status.success());
    let mut upp = output.stdout;
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/boolean-array.der"
    ));
    upp.extend(end);
    upp
}

fn run(app: &Applet, ins: u8) {
    assert_eq!(app.process(&[0x80, ins, 0, 0], false), Ok(vec![]));
}

fn read(app: &Applet) -> Vec<u8> {
    app.process(&[0x80, 0x43, 0, 0, 7], false).unwrap()
}

#[test]
fn boolean_arrays_keep_identity_and_follow_lifetime_and_transaction_rules() {
    let upp = package();
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    run(app, 0x40);
    run(app, 0x44);
    assert_eq!(read(app), [2, 0, 0, 0, 0, 1, 2]);
    run(app, 0x41);
    assert_eq!(read(app), [2, 0, 0, 1, 1, 1, 2]);
    run(app, 0x42);
    assert_eq!(read(app), [2, 0, 1, 1, 1, 1, 2]);
    let saved = app.modified_fields().unwrap();

    app.deselect(0);
    assert_eq!(read(app), [2, 0, 1, 1, 0, 1, 2]);
    app.reset_transient_memory();
    assert_eq!(read(app), [2, 0, 1, 0, 0, 1, 2]);
    drop(image);

    let reopened = install(&upp).unwrap();
    let app = &reopened.applets[0];
    app.restore_fields(&saved).unwrap();
    run(app, 0x44);
    assert_eq!(read(app), [2, 0, 1, 0, 0, 1, 2]);
}
