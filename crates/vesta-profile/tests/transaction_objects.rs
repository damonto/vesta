use std::{path::Path, process::Command};
use vesta_profile::{install, ApduTransport, AppletSession};

#[test]
fn abort_in_service_clears_all_aliases_of_an_object_created_in_the_transaction() {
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
    upp.extend(include_bytes!("fixtures/transaction-objects.der"));
    upp.extend(end);
    for commit in [false, true] {
        let mut image = install(&upp).unwrap();
        let (peers, files) = image.applet_files();
        let session = AppletSession {
            writable_files: Some(&files),
            ..ApduTransport::T0.into()
        };
        let mut call = vec![0x80, 0x41, 0, u8::from(commit), 7];
        call.extend(peers[1].aid());
        call.push(5);
        let result = peers[0]
            .process_with_transport(&call, false, session)
            .unwrap();
        assert_eq!(result.completion, Ok(()));
        assert_eq!(
            result.data,
            if commit {
                [0, 0, 1, 0, 10]
            } else {
                [1, 1, 1, 1, 15]
            }
        );
        assert_eq!(
            peers[1]
                .process(&[0x80, 0x40, 0, u8::from(commit), 5], false)
                .unwrap(),
            if commit {
                [0, 0, 1, 0, 0]
            } else {
                [1, 1, 1, 1, 0]
            }
        );
    }
}
