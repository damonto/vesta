use std::process::Command;
use vesta_profile::{install_with_entropy, restore_with_gp_records, ApduTransport, Error};

fn base() -> Vec<u8> {
    let archive = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let output = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(output.status.success());
    output.stdout
}

#[test]
fn install_task_checks_the_identity_selected_by_register() {
    let base = base();
    for (pe, default) in [
        (
            include_bytes!("fixtures/registration-identity.der").as_slice(),
            true,
        ),
        (
            include_bytes!("../../vesta-testkit/fixtures/javacard/cold-atr.der").as_slice(),
            false,
        ),
    ] {
        let (load, instance) =
            pe[11..].split_at(4 + usize::from(u16::from_be_bytes([pe[13], pe[14]])));
        let transport = ApduTransport::T0;
        let mut image = install_with_entropy(&base, transport, |_| Ok(())).unwrap();
        image.apply_gp_record(load, transport).unwrap();
        let mut record = instance.to_vec();
        if default {
            assert_eq!(
                image.apply_gp_record(instance, transport),
                Err(Error::Conflict)
            );
            assert!(image.applets.is_empty());
            assert_eq!(image.pending_gp_records().len(), 1);
            let i = record
                .windows(3)
                .position(|s| s == [0x4f, 7, 0xf0])
                .unwrap();
            record.remove(i + 8);
            record[i + 1] -= 1;
            record[1] -= 1;
            record[3] -= 1;
        }
        image.apply_gp_record(&record, transport).unwrap();
        let app = &image.applets[0];
        let expected = if default {
            &[0xf0, 0x56, 0x45, 0x53, 0x54, 1][..]
        } else {
            &[0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1][..]
        };
        assert_eq!(app.aid(), expected);
        let instances = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
        let packages = image
            .modified_package_fields()
            .map(|(aid, bytes)| (aid.to_vec(), bytes))
            .collect();
        let restored = restore_with_gp_records(
            &base,
            transport,
            |_| Ok(()),
            &instances,
            &packages,
            image.pending_gp_records(),
        )
        .unwrap();
        assert_eq!(restored.applets[0].aid(), expected);
    }
}

#[test]
fn toolkit_profile_download_exposes_the_volatile_array_in_the_triggered_context() {
    let mut image = base();
    let end = image.split_off(image.len() - 9);
    image.extend(include_bytes!("fixtures/volatile-callback.der"));
    image.extend(end);
    let profile = vesta_profile::install(&image).unwrap();
    let applet = &profile.applets[0];
    let read = || applet.process(&[0x80, 0x40, 0, 0, 4], false);
    assert_eq!(read(), Ok(vec![0, 0, 1, 0]));
    let session = vesta_profile::AppletSession {
        terminal_profile: &[1],
        ..vesta_profile::ApduTransport::T0.into()
    };
    assert_eq!(applet.profile_download(session), Some(Ok(())));
    assert_eq!(read(), Ok(vec![1, 0, 1, 0]));
}

#[test]
fn siblings_share_one_uicc_volatile_array_within_an_apdu() {
    let mut bytes = base();
    let end = bytes.split_off(bytes.len() - 9);
    bytes.extend(include_bytes!(
        "fixtures/volatile-siblings/volatile-relay.der"
    ));
    bytes.extend(include_bytes!(
        "fixtures/volatile-siblings/volatile-siblings.der"
    ));
    bytes.extend(end);
    let mut profile = vesta_profile::install(&bytes).unwrap();
    let (peers, files) = profile.applet_files();
    let session = vesta_profile::AppletSession {
        writable_files: Some(&files),
        ..vesta_profile::ApduTransport::T0.into()
    };
    for case in [1, 0, 2] {
        let mut command = vec![0x80, 0x40, case, 0, peers[1].aid().len() as u8];
        command.extend(peers[1].aid());
        command.push(1);
        let answer = peers[0]
            .process_with_transport(&command, false, session)
            .unwrap();
        assert_eq!(answer.completion, Ok(()));
        assert_eq!(answer.data, [42]);
    }
}
