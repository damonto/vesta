mod common;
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

#[test]
fn stripped_http_report_listener_uses_the_public_short_callback() {
    // GpImports.java calls its own listener via invokeinterface. Remove the
    // optional final Descriptor component and adjust the enclosing DER lengths.
    let mut fixture = include_bytes!("fixtures/gp-imports.der").to_vec();
    let pe = common::tlv(&fixture, 0);
    let load = common::tlv(&fixture, common::tlv(&fixture, pe.0).1);
    let cap = common::tlv(&fixture, common::tlv(&fixture, load.0).1);
    let mut descriptor = cap.0;
    while fixture[descriptor] != 11 {
        let size = u16::from_be_bytes([fixture[descriptor + 1], fixture[descriptor + 2]]);
        descriptor += 3 + usize::from(size);
    }
    let removed = fixture.drain(descriptor..cap.1).count();
    for (start, end) in [pe, load, cap] {
        let len = u16::try_from(end - start - removed).unwrap();
        assert!(len > 255 && fixture[start - 3] == 0x82);
        fixture[start - 2..start].copy_from_slice(&len.to_be_bytes());
    }
    let profile = install(&profile_with_applets(&fixture)).unwrap();
    assert_eq!(
        profile.applets[0].process(&[0x80, 3, 0, 0], false),
        Err(0x6202)
    );

    let mapping = fixture
        .windows(4)
        .position(|w| w == [0x81, 10, 1, 8])
        .unwrap();
    for slot in [7, 9, 0x80] {
        // Applet.process, absent virtual method, package-private token.
        let mut invalid = fixture.clone();
        invalid[mapping + 3] = slot;
        assert!(matches!(
            install(&profile_with_applets(&invalid)),
            Err(vesta_profile::Error::Encoding)
        ));
    }
    // A reference load cannot consume the status word.
    let callback = fixture
        .windows(4)
        .position(|w| w == [2, 0x20, 0x1d, 0xb7])
        .unwrap();
    fixture[callback + 2] = 0x19;
    assert!(matches!(
        install(&profile_with_applets(&fixture)),
        Err(vesta_profile::Error::Encoding)
    ));
}

#[test]
fn global_services_register_resolve_and_survive_reopening() {
    use vesta_profile::{ApduTransport, AppletSession, InstalledProfile};

    fn send(
        profile: &mut InstalledProfile,
        index: usize,
        ins: u8,
        name: u16,
    ) -> Result<Vec<u8>, u16> {
        let [hi, lo] = name.to_be_bytes();
        let mut command = vec![0x80, ins, hi, lo];
        if ins == 5 {
            let aid = profile.applets[0].aid();
            command.push(aid.len() as u8);
            command.extend(aid);
        }
        let (apps, storage) = profile.applet_files();
        apps[index]
            .process_with_transport(
                &command,
                false,
                AppletSession {
                    writable_files: Some(&storage),
                    ..ApduTransport::T0.into()
                },
            )
            .and_then(|r| r.completion.map(|()| r.data))
    }
    let image = profile_with_applets(include_bytes!("fixtures/global-provider.der"));
    let mut profile = install(&image).unwrap();
    assert_eq!(profile.applets[0].privileges(), [0, 1, 0]);
    assert_eq!(send(&mut profile, 1, 4, 0x0211), Err(0x6a88));
    assert_eq!(send(&mut profile, 1, 5, 0x0211), Ok(vec![]));
    assert_eq!(send(&mut profile, 0, 1, 0x0311), Err(0x6985));
    assert_eq!(send(&mut profile, 0, 1, 0x0211), Ok(vec![]));
    assert_eq!(send(&mut profile, 1, 1, 0x0200), Err(0x6985));
    assert_eq!(send(&mut profile, 1, 4, 0x0200), Ok(vec![]));
    assert_eq!(send(&mut profile, 2, 4, 0x0211), Ok(vec![]));
    assert_eq!(send(&mut profile, 0, 3, 0x0211), Ok(vec![]));
    let snapshot = profile.applets[0].modified_fields().unwrap();
    let mut reopened = install(&image).unwrap();
    reopened.applets[0].restore_fields(&snapshot).unwrap();
    assert_eq!(send(&mut reopened, 1, 4, 0x0211), Ok(vec![]));
    assert_eq!(send(&mut reopened, 0, 2, 0x0211), Ok(vec![]));
    assert_eq!(send(&mut reopened, 1, 4, 0x0211), Err(0x6a88));
    assert_eq!(send(&mut reopened, 1, 1, 0x0200), Ok(vec![]));
    assert_eq!(send(&mut reopened, 0, 4, 0x0212), Ok(vec![]));
}
