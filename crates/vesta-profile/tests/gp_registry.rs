use std::process::Command;
use vesta_profile::install;

fn profile_with_applets(applets: &[u8]) -> Vec<u8> {
    let fixture = Command::new("unzip")
        .args([
            "-p",
            "../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip",
            "TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der",
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .unwrap();
    assert!(fixture.status.success());
    let mut image = fixture.stdout;
    let end = image.split_off(image.len() - 9);
    image.extend(applets);
    image.extend(end);
    image
}

#[test]
fn registry_entry_is_bound_to_its_application() {
    let image = profile_with_applets(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/gp-registry-entry.der"
    ));
    let mut profile = install(&image).unwrap();
    let app = &profile.applets[0];
    let mut query = vec![0x80, 0x40, 1, 0, 7];
    query.extend(profile.applets[1].aid());
    for (p1, result) in [
        (0, Ok(vec![7, 0, 0, 0, 0])),
        (2, Err(0x6985)),
        (3, Err(0x6201)),
        (4, Ok(vec![7, 0, 0, 0, 0])),
        (5, Ok(vec![7, 0, 0, 0, 0])),
        (6, Ok(vec![7, 0, 0, 0, 0])),
        (7, Err(0x6985)),
    ] {
        assert_eq!(app.process(&[0x80, 0x40, p1, 0, 8], false), result);
    }
    let domain = profile.security_domains().next().unwrap().aid;
    let mut associated = vec![0x80, 0x40, 8, 0, domain.len() as u8];
    associated.extend(domain);
    associated.push(8);
    assert_eq!(app.process(&associated, false), Ok(vec![7, 0, 0, 0, 0]));
    let mut peer = query.clone();
    peer[2] = 9;
    let (apps, storage) = profile.applet_files();
    let result = apps[0]
        .process_with_transport(
            &peer,
            false,
            vesta_profile::AppletSession {
                writable_files: Some(&storage),
                ..vesta_profile::ApduTransport::T0.into()
            },
        )
        .and_then(|r| r.completion.map(|()| r.data));
    assert_eq!(result, Ok(vec![7, 0, 0, 0, 0]));
    let app = &apps[0];
    let snapshot = app.modified_fields().unwrap();
    let reopened = install(&image).unwrap();
    reopened.applets[0].restore_fields(&snapshot).unwrap();
    reopened.applets[0].reset_transient_memory();
    assert_eq!(
        reopened.applets[0].process(&query, false),
        Ok(vec![7, 0, 0, 0, 0])
    );
    assert_eq!(app.process(&query, false), Ok(vec![7, 0, 0, 0, 0]));
}

#[test]
fn gp_exports_link_and_dispatch_without_a_cvm_provider() {
    let image = profile_with_applets(include_bytes!("fixtures/gp-imports.der"));
    let profile = install(&image).unwrap();
    let applet = &profile.applets[0];
    for (ins, expected) in [(1, Ok(vec![])), (2, Err(0x6201)), (3, Err(0x6202))] {
        assert_eq!(applet.process(&[0x80, ins, 0, 0], false), expected);
    }
}
