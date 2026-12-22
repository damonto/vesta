use std::{path::Path, process::Command};
use vesta_profile::{install, ApduTransport, AppletSession};

fn profile() -> Vec<u8> {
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
    upp.extend(include_bytes!("fixtures/server-objects.der"));
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/counter-client.der"
    ));
    upp.extend(end);
    upp
}

#[test]
fn server_object_allocations_are_available_during_the_clients_transaction() {
    let upp = profile();
    for (client, mode) in [(2, 0), (2, 1), (0, 1), (0, 2)] {
        for commit in [false, true] {
            let mut image = install(&upp).unwrap();
            let (peers, files) = image.applet_files();
            let session = AppletSession {
                writable_files: Some(&files),
                ..ApduTransport::T0.into()
            };
            let mut call = vec![
                0x80,
                if client == 0 { 0x41 } else { 0x40 },
                mode,
                u8::from(commit),
                7,
            ];
            call.extend(peers[1].aid());
            call.push(if client == 0 { 3 } else { 2 });
            let res = peers[client]
                .process_with_transport(&call, false, session)
                .unwrap();
            let server = peers[1].process(&[0x80, 0x42, 0, 0, 4], false);
            assert_eq!(res.completion, Ok(()));
            let retained = if commit && mode != 2 { 23 } else { 0 };
            let shared = if mode == 0 { 0 } else { retained };
            if client == 2 {
                assert_eq!(res.data, [0, 23]);
            } else {
                assert_eq!(res.data, [if mode == 2 { 1 } else { 23 }, shared, shared]);
            }
            assert_eq!(server, Ok(vec![retained, retained, 1, shared]));
        }
    }
}

#[test]
fn installation_rolls_back_allocations_committed_by_a_service() {
    let mut image = install(&profile()).unwrap();
    for fail in [true, false] {
        let mut body = vec![
            0x4f, 5, 0xf0, 0x56, 0x45, 0x53, 0x61, 0x4f, 6, 0xf0, 0x56, 0x45, 0x53, 0x61, 1, 0x4f,
            7, 0xf0, 0x56, 0x45, 0x53, 0x61, 1, 3, 0x82, 1, 0, 0xc9, 8, 0xf0, 0x56, 0x45, 0x53,
            0x61, 1, 2, 1,
        ];
        if fail {
            body.extend([0xea, 12, 0x80, 10, 0x30, 0, 8, 1, 0, 0, 0, 0, 0, 0]);
        }
        let mut record = vec![0xa2, body.len() as u8 + 2, 0x30, body.len() as u8];
        record.extend(body);
        assert_eq!(
            image.apply_gp_record(&record, ApduTransport::T0),
            if fail {
                Err(vesta_profile::Error::Encoding)
            } else {
                Ok(())
            }
        );
        let server = image.applets[1].process(&[0x80, 0x42, 0, 0, 4], false);
        assert_eq!(
            server,
            Ok(if fail {
                vec![0, 0, 0, 0]
            } else {
                vec![23, 23, 1, 23]
            })
        );
    }
}
