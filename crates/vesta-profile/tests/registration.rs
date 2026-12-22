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
