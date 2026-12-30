mod common;
use std::{path::Path, process::Command};
use vesta_profile::{install, Applet};

fn with_fixture(fixture: &[u8]) -> Vec<u8> {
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
    upp.extend(fixture);
    upp.extend(end);
    upp
}

fn package() -> Vec<u8> {
    with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/static-fields.der"
    ))
}

fn read(app: &Applet) -> Vec<u8> {
    app.process(&[0x80, 0x45, 0, 0, 7], false).unwrap()
}

#[test]
fn scalar_statics_share_package_state_within_one_installed_profile() {
    let upp = package();
    let image = install(&upp).unwrap();
    let [first, second] = image.applets.as_slice() else {
        panic!("expected two instances")
    };
    assert_eq!(read(first), [0x80, 1, 0xff, 0xdb, 1, 2, 1]);
    assert_eq!(read(second), [0x80, 1, 0xff, 0xdb, 1, 2, 2]);

    second.process(&[0x80, 0x46, 0x73, 0xd1], false).unwrap();
    assert_eq!(read(first), [0x73, 0xd1, 0xff, 0xd1, 0, 2, 1]);
    first.process(&[0x80, 0x47, 0x7e, 1], false).unwrap();
    assert_eq!(read(second), [0x73, 0xd1, 0xff, 0xd1, 0, 2, 2]);
    assert_eq!(
        second.process(&[0x80, 0x48, 0x12, 0x34], false),
        Err(0x6984)
    );
    assert_eq!(read(first), [0x73, 0xd1, 0xff, 0xd1, 0, 2, 1]);

    let other_profile = install(&upp).unwrap();
    assert_eq!(
        read(&other_profile.applets[1]),
        [0x80, 1, 0xff, 0xdb, 1, 2, 2]
    );
    assert_eq!(read(second), [0x73, 0xd1, 0xff, 0xd1, 0, 2, 2]);
}

#[test]
fn full_snapshot_restores_all_instances_and_shared_statics() {
    use std::collections::BTreeMap;
    use vesta_profile::{
        install_with_entropy, restore_with_entropy, ApduTransport, EntropySource, Error,
    };

    let upp = package();
    let entropy: EntropySource = |_| panic!("unexpected entropy request");
    let transport = ApduTransport::T0;
    let image = install_with_entropy(&upp, transport, entropy).unwrap();
    image.applets[1]
        .process(&[0x80, 0x46, 0x73, 0xd1], false)
        .unwrap();
    let mut instances: BTreeMap<_, _> = image
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages: BTreeMap<_, _> = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let restored = restore_with_entropy(&upp, transport, entropy, &instances, &packages).unwrap();
    for (i, app) in restored.applets.iter().enumerate() {
        assert_eq!(read(app), [0x73, 0xd1, 0xff, 0xd1, 0, 2, (i + 1) as u8]);
    }
    assert!(matches!(
        restore_with_entropy(&upp, transport, entropy, &instances, &BTreeMap::new()),
        Err(Error::Encoding)
    ));
    instances.remove(image.applets[1].aid());
    assert!(matches!(
        restore_with_entropy(&upp, transport, entropy, &instances, &packages),
        Err(Error::Encoding)
    ));
}

#[test]
fn typed_static_references_share_identity_and_restore_across_instances() {
    use std::collections::BTreeMap;
    use vesta_profile::{restore_with_entropy, ApduTransport, Error};

    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/static-references.der"
    ));
    let image = vesta_profile::install_with_entropy(&upp, ApduTransport::T0, |_| panic!()).unwrap();
    let [first, second] = image.applets.as_slice() else {
        panic!("expected two instances")
    };
    let read = |app: &Applet| app.process(&[0x80, 0x41, 0, 0, 9], false).unwrap();
    let write = |app: &Applet, ins| app.process(&[0x80, ins, 0, 0], false).unwrap();
    let mut expected = vec![1];
    expected.extend(second.aid());
    assert_eq!(read(first), [0]);
    write(second, 0x40);
    assert_eq!(read(first), expected);
    write(first, 0x42);
    assert_eq!(read(second), expected);

    let packages: BTreeMap<_, _> = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let instances = image
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let restored =
        restore_with_entropy(&upp, ApduTransport::T0, |_| panic!(), &instances, &packages).unwrap();
    assert_eq!(read(&restored.applets[0]), expected);
    assert_eq!(read(&restored.applets[1]), expected);
    for offset in [0, 2] {
        let mut invalid = packages[first.package_aid()].clone();
        invalid[offset..offset + 2].copy_from_slice(&3_i16.to_be_bytes());
        assert_eq!(
            restored.restore_package_fields(first.package_aid(), &invalid),
            Err(Error::Encoding)
        );
        assert_eq!(read(&restored.applets[0]), expected);
    }
    write(&restored.applets[0], 0x43);
    assert_eq!(read(&restored.applets[1]), [0]);
}

#[test]
fn instantiable_parent_and_child_share_statics_and_restore_inherited_fields() {
    use std::collections::BTreeMap;
    use vesta_profile::{install_with_entropy, restore_with_entropy, ApduTransport, EntropySource};
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/siblings-inherited.der"
    ));
    let entropy: EntropySource = |_| panic!("no randomness in the fixture");
    let transport = ApduTransport::T1 {
        nad: 0,
        ifsc: 32,
        ifsd: 254,
    };
    let image = install_with_entropy(&upp, transport, entropy).unwrap();
    let run = |a: &Applet, ins, value| a.process(&[0x80, ins, 0, value, 4], false).unwrap();
    let parent = &image.applets[0];
    let child = &image.applets[1];
    assert!(parent.shares_context(child));
    assert_eq!(run(child, 0x40, 7), [1, 1, 0, 7]);
    assert_eq!(run(parent, 0x41, 0), [1, 0, 0, 7]);
    let instances = image
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages: BTreeMap<_, _> = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    assert_eq!(packages.len(), 1);
    let restored = restore_with_entropy(&upp, transport, entropy, &instances, &packages).unwrap();
    assert_eq!(run(&restored.applets[0], 0x41, 0), [1, 0, 0, 7]);
    assert_eq!(run(&restored.applets[1], 0x41, 0), [1, 1, 0, 7]);
}

#[test]
fn allocated_aid_checks_constructor_and_copy_boundaries() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/static-allocated-aid.der"
    ));
    let profile = install(&upp).unwrap();
    let app = &profile.applets[0];
    let construct = |length| {
        let mut command = vec![0x80, 0x44, 0, 0, length];
        command.extend(1..=length);
        app.process(&command, false)
    };
    let copy = |partial, offset| {
        app.process(&[0x80, 0x45, partial, offset, 17], false)
            .unwrap()
    };
    for length in 5..=16 {
        construct(length).unwrap();
        for partial in [0, 1] {
            let offset = 16 - (length - partial);
            let mut expected = vec![0x55; 17];
            expected[0] = 0;
            for (dest, value) in expected[1 + usize::from(offset)..]
                .iter_mut()
                .zip(1 + partial..=length)
            {
                *dest = value;
            }
            assert_eq!(copy(partial, offset), expected);
            let mut unchanged = vec![0x55; 17];
            unchanged[0] = 1;
            assert_eq!(copy(partial, offset + 1), unchanged);
        }
    }
    let previous = copy(0, 0);
    for length in [4, 17] {
        assert_eq!(construct(length), Err(0x6a01)); // SystemException.ILLEGAL_VALUE
        assert_eq!(copy(0, 0), previous);
    }
}

#[test]
fn static_allocated_aid_preserves_reference_identity_across_instances_and_restart() {
    use vesta_profile::{restore_with_entropy, ApduTransport};
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/static-allocated-aid.der"
    ));
    let profile = install(&upp).unwrap();
    let [writer, reader] = profile.applets.as_slice() else {
        panic!("expected two instances")
    };
    let run = |app: &Applet, ins| app.process(&[0x80, ins, 0x12, 0x34, 7], false).unwrap();
    let check = |app: &Applet, identity| {
        assert_eq!(run(app, 0x42), [identity, 1, 0x80, 0x40, 0x12, 0x34, 7])
    };
    run(writer, 0x40);
    run(reader, 0x41);
    check(reader, 1);
    run(writer, 0x40);
    check(reader, 0);
    check(writer, 1);
    let instances = profile
        .applets
        .iter()
        .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
        .collect();
    let packages = profile
        .modified_package_fields()
        .map(|(k, v)| (k.to_vec(), v))
        .collect();
    let reopened =
        restore_with_entropy(&upp, ApduTransport::T0, |_| panic!(), &instances, &packages).unwrap();
    check(&reopened.applets[0], 1);
    check(&reopened.applets[1], 0);
    // One CAP field precedes the 64-bit counter, the name, and the object's ID.
    let aid = writer.package_aid();
    for (offset, byte) in [(1, 0xfe), (9, 0), (11, 4), (12, 9), (27, 1), (35, 3)] {
        let mut corrupt = packages[aid].clone();
        corrupt[offset] = byte;
        assert_eq!(
            reopened.restore_package_fields(aid, &corrupt),
            Err(vesta_profile::Error::Encoding)
        );
        check(&reopened.applets[0], 1);
    }
    run(&reopened.applets[1], 0x43);
    check(&reopened.applets[0], 0);
    check(&reopened.applets[1], 1);
}

#[test]
fn initialized_arrays_share_mutations_through_aliases_and_restore_after_restart() {
    use vesta_profile::{install_with_entropy, restore_with_entropy, ApduTransport, Error};
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/static-arrays.der"
    ));
    let transport = ApduTransport::T0;
    let entropy: vesta_profile::EntropySource = |_| panic!("unexpected randomness");
    let profile = install_with_entropy(&upp, transport, entropy).unwrap();
    let [first, second] = profile.applets.as_slice() else {
        panic!("expected two instances")
    };
    let read = |app: &Applet| app.process(&[0x80, 0x40, 0, 0, 5], false).unwrap();
    assert_eq!(read(first), [0x91, 0x81, 0x23, 0, 1]);
    second.process(&[0x80, 0x41, 0xf1, 0x23], false).unwrap();
    let committed = [0xf1, 0xf1, 0x23, 1, 1];
    assert_eq!(read(first), committed);
    first.process(&[0x80, 0x42, 0x11, 0x22], false).unwrap();
    assert_eq!(read(second), committed);
    assert_eq!(first.process(&[0x80, 0x43, 0x34, 0x56], false), Err(0x6984));
    assert_eq!(read(second), committed);
    let instances = profile
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages = profile
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let reopened = restore_with_entropy(&upp, transport, entropy, &instances, &packages).unwrap();
    for app in &reopened.applets {
        assert_eq!(read(app), committed);
    }
    let aid = first.package_aid();
    let mut corrupt = packages[aid].clone();
    corrupt[1] = 2; // A short[] cannot be restored into a byte[] field.
    assert_eq!(
        reopened.restore_package_fields(aid, &corrupt),
        Err(Error::Encoding)
    );
    assert_eq!(read(&reopened.applets[1]), committed);
}

fn replace(fixture: &mut [u8], before: &[u8], after: &[u8]) {
    assert_eq!(before.len(), after.len());
    let mut matches = fixture
        .windows(before.len())
        .enumerate()
        .filter(|(_, w)| *w == before);
    let (index, _) = matches.next().unwrap();
    assert!(matches.next().is_none());
    fixture[index..index + before.len()].copy_from_slice(after);
}

#[test]
fn default_null_static_array_is_readable_and_survives_restore() {
    use vesta_profile::Error;

    let mut fixture =
        include_bytes!("../../vesta-testkit/fixtures/javacard/static-arrays.der").to_vec();
    // In the converter fixture, move the third array (flags) into the null
    // segment. Pad the byte-array initializer to keep CAP and PE sizes fixed.
    replace(
        &mut fixture,
        &[0, 6, 0, 3, 0, 7, 2, 1, 0],
        &[0, 6, 0, 2, 0, 10, 2, 1, 0],
    );
    replace(
        &mut fixture,
        &[
            0, 6, 0, 3, 0, 3, 3, 0, 3, 0x91, 2, 3, 4, 0, 2, 0x81, 0x23, 2, 0, 2, 0, 1,
        ],
        &[
            0, 6, 0, 3, 0, 2, 3, 0, 8, 0x91, 2, 3, 0, 0, 0, 0, 0, 4, 0, 2, 0x81, 0x23,
        ],
    );
    // Replace the two element tests with flags == null, preserving branch
    // targets and the reference locations of the two getstatic_a instructions.
    for index in [0x03, 0x04] {
        replace(
            &mut fixture,
            &[0x7b, 0, 11, index, 0x25, 0x60, 5],
            &[0x7b, 0, 11, 0, 0, 0x67, 5],
        );
    }
    let image = install(&with_fixture(&fixture)).unwrap();
    let app = &image.applets[0];
    let read = || app.process(&[0x80, 0x40, 0, 0, 5], false).unwrap();
    assert_eq!(read(), [0x91, 0x81, 0x23, 1, 1]);
    let (_, mut snapshot) = image.modified_package_fields().next().unwrap();
    assert_eq!(&snapshot[..6], &[0, 1, 0, 2, 0, 0]);
    image
        .restore_package_fields(app.package_aid(), &snapshot)
        .unwrap();
    snapshot[5] = 1;
    assert_eq!(
        image.restore_package_fields(app.package_aid(), &snapshot),
        Err(Error::Encoding)
    );
    assert_eq!(read(), [0x91, 0x81, 0x23, 1, 1]);
}

#[test]
fn static_array_reassignment_preserves_aliases_across_transactions_and_restart() {
    use vesta_profile::{install_with_entropy, restore_with_entropy, ApduTransport, EntropySource};

    let mut fixture =
        include_bytes!("../../vesta-testkit/fixtures/javacard/static-arrays.der").to_vec();
    // Make bytes a writable private static byte[] in the field descriptor.
    replace(
        &mut fixture,
        &[0xff, 0x1a, 0, 0, 0, 0, 0x24],
        &[0xff, 0x0a, 0, 0, 0, 0, 0x24],
    );
    // Replace the three element writes with bytes = (P1 == 0 ? alias : null).
    // Preserve the converter's four reference locations and branch targets.
    replace(
        &mut fixture,
        &[
            0xad, 0, 3, 0x1a, 5, 0x25, 0x38, 0x7b, 0, 9, 3, 0x1a, 5, 0x8d, 0, 14, 0x39, 0x7b, 0,
            11, 3, 4, 0x38,
        ],
        &[
            0xad, 0, 0x1a, 5, 0x25, 0x60, 12, 0x7b, 0, 1, 0x3b, 0x3b, 1, 0x7b, 0, 1, 0x3b, 0x7f, 0,
            1, 0, 0, 0,
        ],
    );
    // The SQLite replay test uses this same CAP, derived above from converter output.
    assert_eq!(
        fixture,
        include_bytes!("../../vesta-testkit/fixtures/javacard/static-array-reassignment.der")
            .as_slice()
    );
    let upp = with_fixture(&fixture);
    let entropy: EntropySource = |_| panic!("unexpected randomness");
    let image = install_with_entropy(&upp, ApduTransport::T0, entropy).unwrap();
    let [first, second] = image.applets.as_slice() else {
        panic!("expected two instances")
    };
    let read = |app: &Applet| app.process(&[0x80, 0x40, 0, 0, 5], false);
    let write = |app: &Applet, ins, p1| app.process(&[0x80, ins, p1, 0], false).unwrap();
    let initial = vec![0x91, 0x81, 0x23, 0, 1];
    assert_eq!(read(second).unwrap(), initial);
    write(first, 0x41, 1);
    assert_eq!(read(second), Err(0x6984));
    write(second, 0x42, 0);
    assert_eq!(read(first), Err(0x6984));

    let packages: std::collections::BTreeMap<_, _> = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    assert_eq!(&packages[first.package_aid()][..2], &[0, 0]);
    let instances = image
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let reopened =
        restore_with_entropy(&upp, ApduTransport::T0, entropy, &instances, &packages).unwrap();
    let [first, second] = reopened.applets.as_slice() else {
        panic!("expected two instances")
    };
    assert_eq!(read(first), Err(0x6984));
    write(second, 0x41, 0);
    assert_eq!(read(first).unwrap(), initial);
    write(first, 0x42, 1);
    assert_eq!(read(second).unwrap(), initial);
}

#[test]
fn typed_arrays_keep_their_runtime_component_through_aliases_and_restart() {
    use vesta_profile::{install_with_entropy, restore_with_entropy, ApduTransport, EntropySource};

    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/typed-arrays.der"
    ));
    let entropy: EntropySource = |_| panic!("unexpected entropy request");
    let image = install_with_entropy(&upp, ApduTransport::T0, entropy).unwrap();
    let [app] = image.applets.as_slice() else {
        panic!("expected one instance")
    };
    let read = |app: &Applet| app.process(&[0x80, 0x40, 0, 0, 2], false).unwrap();
    assert_eq!(read(app), [1, 0]);
    app.process(&[0x80, 0x41, 0, 0], false).unwrap();
    assert_eq!(app.process(&[0x80, 0x42, 0, 0], false), Err(0x6103));
    assert_eq!(read(app), [1, 1]);
    let item = |app: &Applet| app.process(&[0x80, 0x44, 0, 0, 2], false).unwrap();
    app.process(&[0x80, 0x43, 0, 0], false).unwrap();
    assert_eq!(item(app), [1, 37]);
    let state = app.modified_fields().unwrap();
    // Both arrays have one element. Try to restore the local helper into the AID array.
    let records: Vec<_> = state
        .windows(7)
        .enumerate()
        .filter_map(|(i, record)| (record[0] == 0xc8 && record[3..5] == [0, 1]).then_some(i))
        .collect();
    let [first, second] = records.as_slice() else {
        panic!("expected two typed array records")
    };
    let mut invalid = state.clone();
    invalid.copy_within(second + 5..second + 7, first + 5);
    assert_eq!(
        app.restore_fields(&invalid),
        Err(vesta_profile::Error::Encoding)
    );
    assert_eq!(read(app), [1, 1]);
    assert_eq!(item(app), [1, 37]);
    let instances = [(app.aid().to_vec(), state)].into();
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let reopened =
        restore_with_entropy(&upp, ApduTransport::T0, entropy, &instances, &packages).unwrap();
    assert_eq!(read(&reopened.applets[0]), [1, 1]);
    assert_eq!(item(&reopened.applets[0]), [1, 37]);
    assert_eq!(
        reopened.applets[0].process(&[0x80, 0x42, 0, 0], false),
        Err(0x6103)
    );
}

#[test]
fn typed_reference_arrays_preserve_their_component_and_elements_on_reopen() {
    use vesta_profile::{install_with_entropy, restore_with_entropy, ApduTransport, EntropySource};

    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/typed-array-covariance.der"
    ));
    let entropy: EntropySource = |_| panic!("unexpected entropy request");
    let image = install_with_entropy(&upp, ApduTransport::T0, entropy).unwrap();
    let app = &image.applets[0];
    assert_eq!(app.process(&[0x80, 0x40, 0, 0, 1], false), Ok(vec![42]));
    let state = app.modified_fields().unwrap();
    // The last record is the two-element persistent SmallItem[]. Replace its
    // nonnull element by the valid reference to this applet, a different class.
    let mut bad_state = state.clone();
    let tail = bad_state.last_chunk_mut::<9>().unwrap();
    assert_eq!(
        (tail[0], &tail[3..5], &tail[7..]),
        (0xc8, &[0, 2][..], &[0, 0][..])
    );
    tail[5..7].copy_from_slice(&1_u16.to_be_bytes());
    let bad_instances = [(app.aid().to_vec(), bad_state)].into();
    let instances = [(app.aid().to_vec(), state)].into();
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    assert!(matches!(
        restore_with_entropy(&upp, ApduTransport::T0, entropy, &bad_instances, &packages),
        Err(vesta_profile::Error::Encoding)
    ));
    let reopened =
        restore_with_entropy(&upp, ApduTransport::T0, entropy, &instances, &packages).unwrap();
    assert_eq!(
        reopened.applets[0].process(&[0x80, 0x41, 0, 0, 1], false),
        Ok(vec![42])
    );
}

#[test]
fn throwable_object_retains_its_identity_across_restore() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/throwable.der"
    ));
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    // Before allocation, athrow on the null field raises NullPointerException.
    assert_eq!(app.process(&[0x80, 0x41, 0, 0, 1], false), Ok(vec![0]));
    assert_eq!(app.process(&[0x80, 0x40, 0, 0, 1], false), Ok(vec![1]));
    let instances = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
    let reopened = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!("unexpected entropy request"),
        &instances,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(
        reopened.applets[0].process(&[0x80, 0x41, 0, 0, 1], false),
        Ok(vec![1])
    );
}

#[test]
fn java_lang_exception_objects_preserve_their_class_and_identity() {
    use vesta_profile::{install_with_entropy, restore_with_entropy, ApduTransport, EntropySource};

    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/lang-exception-objects.der"
    ));
    let entropy: EntropySource = |_| panic!("unexpected entropy request");
    let image = install_with_entropy(&upp, ApduTransport::T0, entropy).unwrap();
    let app = &image.applets[0];
    for ins in 0x40..=0x47 {
        assert_eq!(
            app.process(&[0x80, ins, 0, 0], false),
            Err(0x6100 + u16::from(ins - 0x40)),
            "instruction {ins:02x}",
        );
    }
    // The VM-provided bounds exception is a temporary JCRE entry point.
    assert_eq!(app.process(&[0x80, 0x49, 0, 0], false), Err(0x6109));
    let instances = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
    let reopened = restore_with_entropy(
        &upp,
        ApduTransport::T0,
        entropy,
        &instances,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(
        reopened.applets[0].process(&[0x80, 0x48, 0, 0], false),
        Err(0x6107)
    );
}

#[test]
fn remote_and_local_checked_exceptions_join_without_importing_java_io() {
    let profile = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/remote-exception-join.der"
    ));
    let image = install(&profile).unwrap();
    let applet = &image.applets[0];
    for (p1, catch) in [(0, 1), (1, 2)] {
        let response = applet.process(&[0x80, 0x40, p1, 0, 2], false).unwrap();
        assert_eq!(response, [catch, 1]);
    }
}

#[test]
fn io_exception_constructor_preserves_identity_and_checked_type_on_reopen() {
    let profile = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/io-exception.der"
    ));
    let image = install(&profile).unwrap();
    let [app] = image.applets.as_slice() else {
        panic!("expected one IOException applet");
    };
    let execute = |app: &Applet, ins| app.process(&[0x80, ins, 0, 0, 3], false).unwrap();
    // Throwing the initial null field reaches the parent handler as a NullPointerException.
    assert_eq!(execute(app, 0x41), [0, 0, 1]);
    // Both fresh allocations must differ, and both catch clauses see the original object.
    assert_eq!(execute(app, 0x40), [1, 1, 0]);
    assert_eq!(execute(app, 0x40), [1, 1, 0]);
    assert_eq!(execute(app, 0x42), [2, 1, 0]);
    let instances = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
    let restored = vesta_profile::restore_with_entropy(
        &profile,
        vesta_profile::ApduTransport::T0,
        |_| panic!("unexpected entropy request"),
        &instances,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(execute(&restored.applets[0], 0x41), [2, 1, 0]);
}

#[test]
fn ordinary_library_interface_dispatches_to_a_local_object() {
    let library =
        include_bytes!("../../vesta-testkit/fixtures/javacard/ordinary-interface/api.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/ordinary-interface/client.der");
    let upp = with_fixture(&[library.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    for arg in [0, 127, -128i8] {
        let response = image.applets[0]
            .process(&[0x80, 0x40, arg as u8, 0, 2], false)
            .unwrap();
        assert_eq!(response, (i16::from(arg) + 1).to_be_bytes());
    }
}

#[test]
fn library_super_calls_and_virtual_overrides_survive_reopen() {
    use vesta_profile::{restore_with_entropy, ApduTransport};

    let provider = include_bytes!("../../vesta-testkit/fixtures/javacard/inheritance/base.der");
    let client = include_bytes!("../../vesta-testkit/fixtures/javacard/inheritance/client.der");
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    let profile = install(&upp).unwrap();
    let check = |app: &Applet| {
        for x in [5_i8, -128, 127] {
            for (mode, expected) in [
                (0, i16::from(x) + 7),
                (1, i16::from(x) + 5),
                (2, i16::from(x) + 5),
                (3, 0x1234),
            ] {
                assert_eq!(
                    app.process(&[0x80, 0x40, x as u8, mode, 2], false).unwrap(),
                    expected.to_be_bytes()
                );
            }
        }
    };
    let app = &profile.applets[0];
    check(app);
    assert_eq!(app.process(&[0x80, 0x40, 1, 4, 2], false).unwrap(), [0, 8]);
    let instances = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
    let packages = profile
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let restored =
        restore_with_entropy(&upp, ApduTransport::T0, |_| panic!(), &instances, &packages).unwrap();
    check(&restored.applets[0]);
}

#[test]
fn library_overrides_require_an_extensible_class_method_and_matching_descriptor() {
    let provider = include_bytes!("../../vesta-testkit/fixtures/javacard/inheritance/base.der");
    let client = include_bytes!("../../vesta-testkit/fixtures/javacard/inheritance/client.der");
    for (before, after) in [
        // ACC_FINAL on the exported class or its virtual method.
        (
            &[0x0b, 0, 0x2a, 1, 0, 1][..],
            &[0x0b, 0, 0x2a, 1, 0, 0x11][..],
        ),
        (
            &[1, 1, 0, 8, 0, 6, 0, 4][..],
            &[1, 0x11, 0, 8, 0, 6, 0, 4][..],
        ),
        // A byte argument has the same stack width as short.
        (&[1, 0x10, 2, 0x44][..], &[1, 0x10, 2, 0x34][..]),
    ] {
        let mut changed = provider.to_vec();
        replace(&mut changed, before, after);
        assert!(install(&with_fixture(&changed)).is_ok());
        changed.extend(client);
        assert!(install(&with_fixture(&changed)).is_err());
    }
}

#[test]
fn dynamically_allocated_primitive_arrays_share_identity_and_transactions() {
    use vesta_profile::{restore_with_entropy, ApduTransport, Error};
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/dynamic-static-arrays.der"
    ));
    let profile = install(&upp).unwrap();
    let [writer, peer] = profile.applets.as_slice() else {
        panic!("expected two instances")
    };
    let run = |app: &Applet, ins, value| app.process(&[0x80, ins, value, 0, 3], false).unwrap();
    run(writer, 0x46, 0);
    let read_primitives = |app: &Applet| app.process(&[0x80, 0x47, 0, 0, 7], false).unwrap();
    let values = [0x89, 0xab, 0xa1, 0x23, 0x45, 0x67, 1];
    assert_eq!(read_primitives(peer), values);
    run(writer, 0x40, 11);
    let committed = profile.modified_package_fields().next().unwrap().1;
    run(peer, 0x43, 99);
    assert_eq!(
        profile.modified_package_fields().next().unwrap().1,
        committed
    );
    run(peer, 0x41, 0);
    assert_eq!(run(peer, 0x44, 0), [1, 11, 11]);
    run(peer, 0x42, 23);
    assert_eq!(run(writer, 0x44, 0), [1, 23, 23]);
    run(writer, 0x40, 45);
    assert_eq!(run(peer, 0x44, 0), [0, 45, 23]);
    run(peer, 0x45, 33);
    assert_eq!(run(writer, 0x44, 0), [1, 33, 33]);
    let instances = profile
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages: std::collections::BTreeMap<_, _> = profile
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let reopened =
        restore_with_entropy(&upp, ApduTransport::T0, |_| panic!(), &instances, &packages).unwrap();
    let package = writer.package_aid();
    let mut invalid = packages[package].clone();
    invalid.truncate(invalid.len() - 1);
    assert_eq!(
        reopened.restore_package_fields(package, &invalid),
        Err(Error::Encoding)
    );
    assert_eq!(read_primitives(&reopened.applets[1]), values);
    // A restored instance alias must name an existing package object.
    let mut wrong_handle = instances[writer.aid()].clone();
    assert_eq!(&wrong_handle[..4], b"JCH1");
    // Header, one instance field, array count, and primitive-array tag.
    assert_eq!(wrong_handle[8], 0x08);
    wrong_handle[9..11].copy_from_slice(&(-900i16).to_be_bytes());
    assert_eq!(
        reopened.applets[0].restore_fields(&wrong_handle),
        Err(Error::Encoding)
    );
    assert_eq!(run(&reopened.applets[0], 0x44, 0), [1, 33, 33]);
    assert_eq!(run(&reopened.applets[1], 0x44, 0), [0, 33, 23]);
}

#[test]
fn descriptorless_arrays_use_their_initialization_types_across_instances() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/stripped-array-image.der"
    ));
    let image = install(&upp).unwrap();
    let [first, second] = image.applets.as_slice() else {
        panic!("expected two instances");
    };
    assert_eq!(
        first.process(&[0x80, 0x40, 0, 0, 2], false),
        Ok(vec![0x81, 0x23])
    );
    assert_eq!(
        first.process(&[0x80, 0x41, 0, 0, 2], false),
        Ok(vec![0x81, 0x2a])
    );
    assert_eq!(
        second.process(&[0x80, 0x40, 0, 0, 2], false),
        Ok(vec![0x81, 0x2a])
    );
}

#[test]
fn protected_library_statics_require_a_subclass_caller() {
    let base = include_bytes!("../../vesta-testkit/fixtures/javacard/protected-statics/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/protected-statics/client.der");
    let run = |client: &[u8]| install(&with_fixture(&[base.as_slice(), client].concat()));
    let image = run(client).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 0, 2], false),
        Ok(vec![0, 21])
    );
    // Link the applet's static call against Base.twice instead of Base.identity.
    let mut altered = client.to_vec();
    replace(&mut altered, &[0x8d, 0, 12, 0x41], &[0x8d, 0, 1, 0x41]);
    assert!(matches!(run(&altered), Err(vesta_profile::Error::Encoding)));
}

#[test]
fn protected_library_virtuals_check_visibility_and_dispatch_overrides() {
    let base = include_bytes!("../../vesta-testkit/fixtures/javacard/protected-methods/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/protected-methods/client.der");
    let run = |client: &[u8]| install(&with_fixture(&[base.as_slice(), client].concat()));
    let image = run(client).unwrap();
    for (receiver, expected) in [(0, 26), (1, 28)] {
        assert_eq!(
            image.applets[0].process(&[0x80, 0x40, 7, receiver, 2], false),
            Ok(vec![0, expected])
        );
    }
    // Both calls originally name public Base.identity. Redirect one at a time
    // to the same-signature protected Base.value.
    let mut altered = client.to_vec();
    replace(
        &mut altered,
        &[0x19, 0x1e, 0x8b, 0, 12, 0x78],
        &[0x19, 0x1e, 0x8b, 0, 10, 0x78],
    );
    assert!(matches!(run(&altered), Err(vesta_profile::Error::Encoding))); // Child.inspect(Base)
    let mut altered = client.to_vec();
    replace(
        &mut altered,
        &[0x1f, 0x8b, 0, 12, 0x41],
        &[0x1f, 0x8b, 0, 10, 0x41],
    );
    assert!(matches!(run(&altered), Err(vesta_profile::Error::Encoding))); // MethodClient.process
}

#[test]
fn protected_library_fields_require_a_subclass_caller_and_receiver() {
    let base = include_bytes!("../../vesta-testkit/fixtures/javacard/protected-fields/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/protected-fields/client.der");
    let run = |client: &[u8]| install(&with_fixture(&[base.as_slice(), client].concat()));
    let image = run(client).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 0, 2], false),
        Ok(vec![0, 14])
    );
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 3, 0, 2], false),
        Ok(vec![0, 13])
    );

    // Writing the second child's field still reads the first child's value.
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 4, 1, 2], false),
        Ok(vec![0, 14])
    );

    // Child.inspect accepts any FieldBase. That receiver is too general
    // for the protected field, although Child itself may access the field.
    let mut altered = client.to_vec();
    replace(&mut altered, &[0x19, 0x85, 1, 0x78], &[0x19, 0x85, 0, 0x78]);
    assert!(matches!(run(&altered), Err(vesta_profile::Error::Encoding)));

    // The applet itself is unrelated to FieldBase.
    let mut altered = client.to_vec();
    replace(&mut altered, &[0x25, 0x89, 1, 0x1a], &[0x25, 0x89, 0, 0x1a]);
    assert!(matches!(run(&altered), Err(vesta_profile::Error::Encoding)));
}

#[test]
fn library_constructors_initialize_direct_and_subclass_objects() {
    use vesta_profile::{restore_with_entropy, ApduTransport};

    let api = include_bytes!("../../vesta-testkit/fixtures/javacard/library-constructors/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-constructors/client.der");
    let upp = with_fixture(&[api.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    let applet = &image.applets[0];
    let read = |a: &Applet| a.process(&[0x80, 0x40, 0, 0, 4], false);
    assert_eq!(read(applet), Ok(vec![0, 73, 0xff, 0xd6]));
    assert_eq!(
        applet.process(&[0x80, 0x40, 7, 0, 4], false),
        Ok(vec![0, 80, 0xff, 0xd6])
    );
    let instances = [(applet.aid().to_vec(), applet.modified_fields().unwrap())].into();
    let restored = restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |_| panic!(),
        &instances,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(read(&restored.applets[0]), read(applet));
}

#[test]
fn protected_static_field_in_package_private_owner_survives_reopen() {
    let base = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-protected-static-fields/local-owner/base.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-protected-static-fields/local-owner/client.der"
    );
    assert_protected_static_field_reopens(base, client, 0x40, &[0, 1], &[0, 2]);
}

#[test]
fn subclass_updates_protected_static_field_in_library() {
    let base = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-protected-static-fields/base.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-protected-static-fields/client.der"
    );
    assert_protected_static_field_reopens(base, client, 0x40, &[0, 1, 0, 1], &[0, 2, 0, 2]);
}

#[test]
fn protected_static_primitives_keep_their_full_width_on_reopen() {
    let base = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-protected-static-fields/widths/base.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-protected-static-fields/widths/client.der"
    );
    let values = [1, 0xfd, 0x89, 0xab, 0x89, 0xab, 0xcd, 0xef];
    assert_protected_static_field_reopens(base, client, 0x41, &values, &values);
}

fn assert_protected_static_field_reopens(
    base: &[u8],
    client: &[u8],
    reopen_instruction: u8,
    first: &[u8],
    next: &[u8],
) {
    let upp = with_fixture(&[base, client].concat());
    let entropy: vesta_profile::EntropySource = |_| panic!("unexpected entropy");
    let transport = vesta_profile::ApduTransport::T0;
    let image = vesta_profile::install_with_entropy(&upp, transport, entropy).unwrap();
    let write = [0x80, 0x40, 0, 0, first.len() as u8];
    let after_reopen = [0x80, reopen_instruction, 0, 0, next.len() as u8];
    let app = &image.applets[0];
    let instances = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
    assert_eq!(app.process(&write, false), Ok(first.to_vec()));
    let snapshots = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let restored =
        vesta_profile::restore_with_entropy(&upp, transport, entropy, &instances, &snapshots)
            .unwrap();
    assert_eq!(
        restored.applets[0].process(&after_reopen, false),
        Ok(next.to_vec())
    );
}

#[test]
fn protected_library_constructors_initialize_subclasses_after_restore() {
    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-protected-constructors/base.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-protected-constructors/client.der"
    );
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    let image = vesta_profile::install_with_entropy(&upp, vesta_profile::ApduTransport::T0, |_| {
        panic!("unexpected entropy")
    })
    .unwrap();
    let [applet] = image.applets.as_slice() else {
        panic!("expected the subclass client")
    };
    let read = [0x80, 0x40, 0, 0, 4];
    assert_eq!(applet.process(&read, false), Ok(vec![0, 0, 0, 37]));
    assert_eq!(
        applet.process(&[0x80, 0x40, 7, 0, 4], false),
        Ok(vec![0, 0, 0, 44])
    );
    let instances = [(applet.aid().to_vec(), applet.modified_fields().unwrap())].into();
    let restored = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!("unexpected entropy"),
        &instances,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(
        restored.applets[0].process(&read, false),
        Ok(vec![0, 0, 0, 44])
    );
}

#[test]
fn library_constructor_calls_check_the_signature_and_uninitialized_receiver() {
    let api = include_bytes!("../../vesta-testkit/fixtures/javacard/library-constructors/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-constructors/client.der");
    let mut wrong_target = client.to_vec();
    replace(&mut wrong_target, &[6, 0x80, 0, 1], &[6, 0x80, 0, 0]);
    let upp = with_fixture(&[api.as_slice(), &wrong_target].concat());
    assert!(matches!(install(&upp), Err(vesta_profile::Error::Encoding)));

    let mut bad_receiver = api.to_vec();
    // The Object constructor cannot consume an integer in place of local 0.
    replace(
        &mut bad_receiver,
        &[2, 0x10, 0x18, 0x8c, 0, 1],
        &[2, 0x10, 3, 0x8c, 0, 1],
    );
    let upp = with_fixture(&[&bad_receiver, client.as_slice()].concat());
    assert!(matches!(install(&upp), Err(vesta_profile::Error::Encoding)));
}

#[test]
fn library_instance_fields_use_the_declaring_layout_after_reopen() {
    use vesta_profile::{restore_with_entropy, ApduTransport};

    let base = include_bytes!("../../vesta-testkit/fixtures/javacard/library-fields/base.der");
    let client = include_bytes!("../../vesta-testkit/fixtures/javacard/library-fields/client.der");
    let upp = with_fixture(&[base.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    let applet = &image.applets[0];
    let invoke = |app: &Applet, receiver, arg| {
        let result = app.process(&[0x80, 0x40, arg, receiver, 2], false).unwrap();
        i16::from_be_bytes(result.try_into().unwrap())
    };
    assert_eq!(invoke(applet, 0, 0), 0);
    assert_eq!(invoke(applet, 0, 7), 172);
    assert_eq!(invoke(applet, 1, 130), -759);
    let instances = [(applet.aid().to_vec(), applet.modified_fields().unwrap())].into();
    let restored = restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |_| panic!(),
        &instances,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(invoke(&restored.applets[0], 0, 0), 172);
    assert_eq!(invoke(&restored.applets[0], 1, 0), -759);
}

#[test]
fn stripped_client_uses_imported_fields_independently_of_its_local_layout() {
    use vesta_profile::{restore_with_entropy, ApduTransport};

    let base = include_bytes!("../../vesta-testkit/fixtures/javacard/library-fields/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-fields/stripped-client.der");
    let upp = with_fixture(&[base.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    let applet = &image.applets[0];
    let read = |a: &Applet| a.process(&[0x80, 0x40, 0, 0, 5], false).unwrap();
    assert_eq!(read(applet), [1, 0x12, 0x34, 0x56, 0x78]);
    let instances = [(applet.aid().to_vec(), applet.modified_fields().unwrap())].into();
    let restored = restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |_| panic!(),
        &instances,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(read(&restored.applets[0]), [2, 0x12, 0x34, 0x56, 0x78]);
}

#[test]
fn imported_field_tokens_must_name_a_slot_of_the_declared_type() {
    let api = include_bytes!("../../vesta-testkit/fixtures/javacard/library-fields/base.der");
    let client = include_bytes!("../../vesta-testkit/fixtures/javacard/library-fields/client.der");
    // Token 2 denotes boolean, token 3 starts an int and token 4 is its low word.
    for (field, invalid) in [(1, 2), (3, 4)] {
        let mut changed = client.to_vec();
        replace(&mut changed, &[2, 0x80, 0, field], &[2, 0x80, 0, invalid]);
        let upp = with_fixture(&[api.as_slice(), &changed].concat());
        assert!(matches!(install(&upp), Err(vesta_profile::Error::Encoding)));
    }
}

#[test]
fn package_reference_array_aliases_survive_abort_and_reopen() {
    use vesta_profile::{restore_with_entropy, ApduTransport, Error};
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/package-reference-arrays.der"
    ));
    let profile = install(&upp).unwrap();
    let [writer, peer] = profile.applets.as_slice() else {
        panic!("expected two instances")
    };
    let run = |app: &Applet, ins| app.process(&[0x80, ins, 0, 0, 4], false);
    run(writer, 0x40).unwrap();
    run(peer, 0x41).unwrap();
    for app in [writer, peer] {
        assert_eq!(run(app, 0x46).unwrap(), [1, 1, 0, 0]);
    }
    run(peer, 0x42).unwrap();
    run(writer, 0x43).unwrap();
    assert_eq!(run(writer, 0x46).unwrap(), [1, 1, 1, 0]);
    run(peer, 0x45).unwrap();
    for app in [writer, peer] {
        assert_eq!(run(app, 0x46).unwrap(), [1, 0, 1, 0]);
    }
    run(writer, 0x44).unwrap();
    run(peer, 0x41).unwrap();
    assert_eq!(run(writer, 0x46).unwrap(), [0, 0, 1, 1]);
    assert_eq!(run(peer, 0x48).unwrap(), [1, 1, 1]);
    let instances = profile
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages: std::collections::BTreeMap<_, _> = profile
        .modified_package_fields()
        .map(|(aid, bytes)| (aid.to_vec(), bytes))
        .collect();
    let reopened =
        restore_with_entropy(&upp, ApduTransport::T0, |_| panic!(), &instances, &packages).unwrap();
    let aid = writer.package_aid();
    let record = &packages[aid];
    let magic = record.windows(4).position(|s| s == b"JCP1").unwrap();
    assert_eq!(&record[magic + 4..magic + 6], [0, 2]);
    let mut pos = magic + 6;
    for _ in 0..2 {
        let mut invalid = record.clone();
        let owner_end = pos + 4 + usize::from(record[pos + 3]);
        let owner = &record[pos + 4..owner_end];
        assert!(owner == writer.aid() || owner == peer.aid());
        let length = match record[pos + 2] {
            0xc4 => {
                // Only the first byte array in this CAP is an initialized package root.
                invalid[owner_end + 2..owner_end + 4].copy_from_slice(&0x3002u16.to_be_bytes());
                owner_end
            }
            0xcc => {
                // The component must resolve in this package.
                invalid[owner_end..owner_end + 2].fill(0xff);
                owner_end + 2
            }
            tag => panic!("unexpected package array tag {tag:#x}"),
        };
        assert_eq!(
            reopened.restore_package_fields(aid, &invalid),
            Err(Error::Encoding)
        );
        let size = usize::from(u16::from_be_bytes([record[length], record[length + 1]]));
        pos = length + 2 + size * 2;
    }
    assert_eq!(&record[pos..pos + 4], b"JCO1");
    let mut invalid = instances[writer.aid()].clone();
    let tag = invalid.iter().position(|&byte| byte == 0xe0).unwrap();
    // The alias has an id, four bytes of contents and no component descriptor.
    assert_eq!(&invalid[tag + 3..tag + 5], [0, 2]);
    invalid[tag + 5..tag + 7].copy_from_slice(&0x3002u16.to_be_bytes());
    assert_eq!(
        reopened.applets[0].restore_fields(&invalid),
        Err(Error::Encoding)
    );
    assert_eq!(run(&reopened.applets[0], 0x46).unwrap(), [0, 0, 1, 1]);
    assert_eq!(run(&reopened.applets[1], 0x48).unwrap(), [1, 1, 1]);
}

#[test]
fn shared_object_array_preserves_nested_primitive_identity() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/package-reference-arrays.der"
    ));
    for order in [0, 1] {
        let profile = install(&upp).unwrap();
        let [writer, peer] = profile.applets.as_slice() else {
            panic!("two package instances")
        };
        let run = |app: &Applet, ins, p1| app.process(&[0x80, ins, p1, order, 3], false);
        run(writer, 0x49, 11).unwrap();
        run(peer, 0x4a, 22).unwrap();
        run(writer, 0x4b, 33).unwrap();
        for app in [writer, peer] {
            assert_eq!(run(app, 0x4c, 0).unwrap(), [22, 1, 1]);
        }
        let instances = profile
            .applets
            .iter()
            .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
            .collect();
        let packages = profile
            .modified_package_fields()
            .map(|(aid, bytes)| (aid.to_vec(), bytes))
            .collect();
        let reopened = vesta_profile::restore_with_entropy(
            &upp,
            vesta_profile::ApduTransport::T0,
            |_| panic!(),
            &instances,
            &packages,
        )
        .unwrap();
        run(&reopened.applets[1], 0x4a, 44).unwrap();
        assert_eq!(run(&reopened.applets[0], 0x4c, 0).unwrap(), [44, 1, 1]);
    }
}

#[test]
fn applet_package_supports_256_public_static_fields_and_methods_per_class() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/static-members-256.der"
    ));
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    for count in [1, 2] {
        assert_eq!(
            app.process(&[0x80, 0x40, 0, 0, 2], false),
            Ok(vec![0, count])
        );
    }
}

#[test]
fn maximum_array_lengths_and_last_elements_survive_reopen() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/array-limits.der"
    ));
    for (kind, value) in [(0, 1u16), (1, 99), (2, 12345), (3, 1), (4, 1)] {
        let image = install(&upp).unwrap();
        let app = &image.applets[0];
        let run = |app: &Applet, ins, kind| app.process(&[0x80, ins, kind, 0, 4], false);
        let [hi, lo] = value.to_be_bytes();
        let expected = [0x7f, 0xff, hi, lo];
        assert_eq!(run(app, 0x40, kind).unwrap(), expected);
        let instance = app.modified_fields().unwrap();
        let reopened = install(&upp).unwrap();
        for (aid, data) in image.modified_package_fields() {
            reopened.restore_package_fields(aid, &data).unwrap();
        }
        reopened.applets[0].restore_fields(&instance).unwrap();
        assert_eq!(run(&reopened.applets[0], 0x41, kind).unwrap(), expected);
        if kind == 3 {
            assert_eq!(
                reopened.applets[1].process(&[0x80, 0x42, 5, 0, 3], false),
                Ok(vec![1, 1, 1])
            );
            assert_eq!(run(&reopened.applets[1], 0x41, 5).unwrap(), expected);
        } else if kind == 4 {
            assert_eq!(
                reopened.applets[0].process(&[0x80, 0x43, 4, 0, 2], false),
                Ok(vec![1, 1])
            );
        }
    }
}

const UICC_SYSTEM: &[u8] = include_bytes!("../../vesta-testkit/fixtures/javacard/uicc-system.der");

#[test]
fn installer_shares_the_command_array_across_registration_and_sibling_calls() {
    use std::cell::Cell;
    use vesta_profile::{interpret_with_session, ApduTransport, AppletSession};

    let upp = with_fixture(UICC_SYSTEM);
    let command = Cell::new([17; 256]);
    let session = AppletSession {
        uicc_command_array: Some(&command),
        ..ApduTransport::T0.into()
    };
    let image = interpret_with_session(&upp, session, |_| panic!("unused"), |_| {}).unwrap();
    // Both installers increment byte 0 before register() and copy it to byte 1
    // afterwards. The first applet copies byte 1 to byte 2 for its sibling.
    assert_eq!(command.get()[..4], [19, 19, 19, 17]);
    for app in &image.applets {
        assert_eq!(
            app.process(&[0x81, 0x40, 0xa5, 0, 3], false),
            Ok(vec![0xa5, 1, 0])
        );
    }
}

#[test]
fn uninstall_selects_each_target_and_publishes_the_command_array() {
    use std::cell::Cell;
    use vesta_profile::{ApduTransport, AppletSession};

    let mut image = install(&with_fixture(UICC_SYSTEM)).unwrap();
    let command = Cell::new([0; 256]);
    let session = AppletSession {
        uicc_command_array: Some(&command),
        ..ApduTransport::T0.into()
    };
    let package = image.applets[0].package_aid().to_vec();
    image
        .delete_gp_load_and_instances_with_session(&package, 0, session)
        .unwrap();
    assert_eq!(command.get()[3], 2);
}

#[test]
fn standalone_install_shares_one_command_but_ends_the_selection() {
    let image = install(&with_fixture(UICC_SYSTEM)).unwrap();
    let [first, second] = image.applets.as_slice() else {
        panic!("expected two UICC instances")
    };
    // Counter at registration, CLEAR_ON_DESELECT byte, end of install reached.
    let read = [0x80, 0x42, 0, 0, 3];
    assert_eq!(first.process(&read, false), Ok(vec![1, 0, 1]));
    assert_eq!(second.process(&read, false), Ok(vec![2, 0, 1]));
}

#[test]
fn installing_a_sibling_keeps_the_active_packages_deselect_memory() {
    use vesta_profile::{ApduTransport, AppletSession};

    let mut image = install(&with_fixture(&[])).unwrap();
    let pe = UICC_SYSTEM;
    let (body, end) = common::tlv(pe, 0);
    let (_, load_start) = common::tlv(pe, body); // Skip the PE header.
    let (_, instances) = common::tlv(pe, load_start);
    let (first_start, instances_end) = common::tlv(pe, instances);
    assert_eq!(instances_end, end);
    let (_, second_start) = common::tlv(pe, first_start);
    let load = &pe[load_start..instances];
    let first = &pe[first_start..second_start];
    let second = &pe[second_start..end];
    let record = |body: &[u8]| {
        assert!(body.len() < 128);
        [&[0xa2, body.len() as u8][..], body].concat()
    };
    let transport = ApduTransport::T0;
    image.apply_gp_record(load, transport).unwrap();
    image.apply_gp_record(&record(first), transport).unwrap();
    image.applets[0]
        .select_on_channel(1, 1, transport.into())
        .unwrap();
    let session = AppletSession {
        other_channels: &[Some(0)],
        ..transport.into()
    };
    image
        .apply_gp_record_with_session(&record(second), session)
        .unwrap();

    // The second install writes to each instance while the first is selected.
    let read = [0x81, 0x42, 0, 0, 3];
    for app in &image.applets {
        assert_eq!(app.process(&read, false), Ok(vec![1, 1, 1]));
    }
    Applet::deselect_from(&image.applets, 0, 1, 1, transport.into(), false);
    for app in &image.applets {
        assert_eq!(app.process(&read, false), Ok(vec![1, 0, 1]));
    }
}

#[test]
fn rejected_selection_clears_siblings_only_when_the_package_becomes_inactive() {
    use vesta_profile::{ApduTransport, AppletSession};

    let multi = include_bytes!("../../vesta-testkit/fixtures/javacard/multi.der");
    let mut image = install(&with_fixture(multi)).unwrap();
    let (apps, files) = image.applet_files();
    let [target, sibling] = apps else {
        panic!("expected two instances")
    };
    target.process(&[0x80, 0x12, 1, 0], false).unwrap(); // Reject select().
    for open_channel in [false, true] {
        for active in [true, false] {
            sibling.process(&[0x80, 0x11, 0xa5, 0], false).unwrap();
            let session = AppletSession {
                other_channels: if active { &[Some(1)] } else { &[] },
                writable_files: Some(&files),
                ..ApduTransport::T0.into()
            };
            if open_channel {
                assert_eq!(target.select_on_channel(0, 1, session), Err(0x6999));
            } else {
                let select = [0x01, 0xa4, 4, 0x0c, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1];
                assert_eq!(
                    Applet::select_from(apps, None, 0, 1, &select, session).err(),
                    Some(0x6999)
                );
            }
            let state = sibling.process(&[0x80, 0x10, 0, 0, 6], false).unwrap();
            assert_eq!(state[5], if active { 0xa5 } else { 0 });
        }
    }
}

#[test]
fn deselect_from_a_subslice_clears_the_whole_package() {
    let foreign = include_bytes!("../../vesta-testkit/fixtures/javacard/peer-buffer-foreign.der");
    let multi = include_bytes!("../../vesta-testkit/fixtures/javacard/multi.der");
    let image = install(&with_fixture(
        &[foreign.as_slice(), multi.as_slice()].concat(),
    ))
    .unwrap();
    let apps = &image.applets[2..];
    let [_, sibling] = apps else {
        panic!("expected two instances")
    };
    sibling.process(&[0x80, 0x11, 0xa5, 0], false).unwrap();
    Applet::deselect_from(
        apps,
        0,
        0,
        0,
        vesta_profile::ApduTransport::T0.into(),
        false,
    );
    assert_eq!(
        sibling.process(&[0x80, 0x10, 0, 0, 6], false).unwrap()[5],
        0
    );
}

#[test]
fn shareable_getter_cannot_read_the_command_array_from_a_foreign_context() {
    let client = include_bytes!("../../vesta-testkit/fixtures/javacard/peer-buffer-foreign.der");
    let mut image = install(&with_fixture(&[UICC_SYSTEM, client.as_slice()].concat())).unwrap();
    let (peers, storage) = image.applet_files();
    let [server, _, client, ..] = peers else {
        panic!("expected two UICC instances and a foreign caller")
    };
    let session = vesta_profile::AppletSession {
        writable_files: Some(&storage),
        ..vesta_profile::ApduTransport::T0.into()
    };
    // The same getter succeeds without the array. An uncaught SecurityException
    // in the getter returns null to the caller (RE §6.2.7.2).
    for (parameter, expected) in [(0, 1), (1, 0), (2, 0)] {
        let mut command = vec![0x80, 0x40, parameter, 0, 7];
        command.extend(server.aid());
        command.push(1);
        let response = client
            .process_with_transport(&command, false, session)
            .unwrap();
        assert_eq!(response.completion, Ok(()));
        assert_eq!(response.data, [expected]);
    }
}

#[test]
fn shareable_getter_reads_current_apdu_only_in_selected_package() {
    let base = include_bytes!("../../vesta-testkit/fixtures/javacard/peer-buffer.der");
    let foreign = include_bytes!("../../vesta-testkit/fixtures/javacard/peer-buffer-foreign.der");
    let mut image = install(&with_fixture(
        &[base.as_slice(), foreign.as_slice()].concat(),
    ))
    .unwrap();
    let (peers, storage) = image.applet_files();
    let session = vesta_profile::AppletSession {
        writable_files: Some(&storage),
        ..vesta_profile::ApduTransport::T0.into()
    };
    let sibling_class = 1;
    let same_class = 2;
    let foreign_package = 3;
    for (server, parameter, expected) in [
        (same_class, 1, 1),
        (same_class, 2, 0),
        (foreign_package, 1, 0),
        (foreign_package, 2, 1),
        (same_class, 3, 1),
        (same_class, 4, 1),
        (foreign_package, 3, 2),
        (foreign_package, 4, 2),
        (same_class, 5, 1),
        (same_class, 6, 1),
        (sibling_class, 5, 0),
        (sibling_class, 6, 3),
        (sibling_class, 7, 1),
        (sibling_class, 8, 1),
        (foreign_package, 5, 2),
        (foreign_package, 8, 2),
        (same_class, 9, 17),
        (sibling_class, 9, 19),
        (foreign_package, 9, 2),
        (same_class, 10, 0),
        (same_class, 11, 1),
        (sibling_class, 10, 1),
        (sibling_class, 11, 0),
        (foreign_package, 10, 2),
        (foreign_package, 11, 2),
        (same_class, 12, 1),
        (same_class, 13, 0),
        (foreign_package, 12, 2),
        (foreign_package, 13, 2),
        (same_class, 255, 1),
        (same_class, 254, 0),
        (foreign_package, 255, 0),
        (foreign_package, 254, 1),
        (same_class, 253, 1),
        (foreign_package, 253, 0),
        (same_class, 252, 42),
        (foreign_package, 252, 0),
        (same_class, 251, 1),
        (foreign_package, 251, 1),
        (same_class, 250, 1),
        (foreign_package, 250, 1),
    ] {
        let mut command = vec![0x80, 0x40, parameter, 42, 7];
        command.extend(peers[server].aid());
        command.push(1);
        let response = peers[0]
            .process_with_transport(&command, false, session)
            .unwrap();
        assert_eq!(
            response.completion,
            Ok(()),
            "server={server}, P1={parameter}"
        );
        assert_eq!(response.data, [expected], "server={server}, P1={parameter}");
    }
}

#[test]
fn global_array_creation_and_updates_have_distinct_abort_semantics() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/array-limits.der"
    ));
    let image = install(&upp).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x44, 0, 0, 2], false),
        Ok(vec![1, 42])
    );
}

#[test]
fn virtual_tables_support_128_public_and_128_package_method_slots() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/virtual-members-128.der"
    ));
    let image = install(&upp).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 0, 0, 4], false),
        Ok(vec![0, 1, 0, 2])
    );
}

#[test]
fn stripped_marker_interface_supports_a_client_instance_check() {
    let library = include_bytes!("../../vesta-testkit/fixtures/javacard/stripped-marker/base.der");
    let client = include_bytes!("../../vesta-testkit/fixtures/javacard/stripped-marker/client.der");
    let upp = with_fixture(&[library.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    for (p1, expected) in [(0, 1), (1, 0)] {
        assert_eq!(
            image.applets[0].process(&[0x80, 0x40, p1, 0, 1], false),
            Ok(vec![expected])
        );
    }
}

#[test]
fn stripped_array_bindings_preserve_aliases_and_null_across_instances() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/stripped-array-binding.der"
    ));
    let image = install(&upp).unwrap();
    let [first, second] = image.applets.as_slice() else {
        panic!("expected two instances");
    };
    let run = |app: &Applet, ins| app.process(&[0x80, ins, 0, 0, 2], false).unwrap();
    assert_eq!(run(second, 0x40), [0, 12]);
    assert_eq!(run(first, 0x41), [0, 34]);
    assert_eq!(run(second, 0x43), [0, 35]);
    assert_eq!(run(first, 0x40), [0, 35]);
    assert_eq!(run(second, 0x42), [0xff, 0xff]);
    assert_eq!(run(first, 0x40), [0xff, 0xff]);
}

#[test]
fn rmi_reports_the_closest_wire_type_and_reason_for_each_enabled_exception() {
    let upp = with_fixture(include_bytes!("fixtures/rmi-exception-types/applet.der"));
    let profile = install(&upp).unwrap();
    let applet = &profile.applets[0];
    let select = [
        0, 0xa4, 4, 0x10, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1, 0x7f,
    ];
    let descriptor = applet.process(&select, true).unwrap();
    let invoke = |ty| {
        let [hi, lo]: [u8; 2] = descriptor[10..12].try_into().unwrap();
        applet
            .process(&[0x80, 0x38, 2, 2, 5, hi, lo, 0x24, 0x96, ty, 0x7f], false)
            .unwrap()
    };
    for tag in 0..=12 {
        assert_eq!(invoke(tag), [0x82, tag, 0, 0], "type {tag:02x}");
    }
    for tag in [
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x30, 0x40, 0x70, 0x80,
    ] {
        assert_eq!(invoke(tag), [0x82, tag, 0x12, 0x34], "type {tag:02x}");
    }
    // ETSI ToolkitException has no RMI type code. Its nearest encoded
    // ancestor is CardRuntimeException, and its reason is transmitted.
    assert_eq!(invoke(0x81), [0x83, 0x22, 0x12, 0x34]);
}

#[test]
fn rmi_reports_an_imported_user_exception_with_its_platform_ancestor() {
    let base =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-exception-classes/base.der");
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-exception-classes/remote/remote.der"
    );
    let image = install(&with_fixture(
        &[base.as_slice(), client.as_slice()].concat(),
    ))
    .unwrap();
    let applet = &image.applets[0];
    let select = [
        0, 0xa4, 4, 0x10, 7, 0xf0, 0x56, 0x45, 0x53, 0xb8, 1, 1, 0x7f,
    ];
    let descriptor = applet.process(&select, true).unwrap();
    assert_eq!(descriptor.first(), Some(&0x6f));
    let [hi, lo]: [u8; 2] = descriptor[10..12].try_into().unwrap();
    let fail = [0x80, 0x38, 2, 2, 4, hi, lo, 0xd2, 0x16, 0x7f];
    assert_eq!(applet.process(&fail, false), Ok(vec![0x83, 9, 0, 0]));
}

#[test]
fn remote_applet_can_use_all_255_declared_field_cells() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/rmi-fields-255.der"
    ));
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    let select = [
        0, 0xa4, 4, 0x10, 7, 0xf0, 0x56, 0x45, 0x53, 0xbe, 1, 1, 0x7f,
    ];
    let descriptor = app.process(&select, true).unwrap();
    assert_eq!(descriptor.first(), Some(&0x6f));
    let [hi, lo]: [u8; 2] = descriptor[10..12].try_into().unwrap();
    let add = [
        0x80, 0x38, 2, 2, 8, hi, lo, 0xa7, 0xf6, 0xff, 0xfe, 0, 7, 0x7f,
    ];
    assert_eq!(app.process(&add, false), Ok(vec![0x81, 0, 5]));
    let saved = app.modified_fields().unwrap();
    let reopened = install(&upp).unwrap();
    reopened.applets[0].restore_fields(&saved).unwrap();
    assert_eq!(reopened.applets[0].process(&select, true), Ok(descriptor));
    assert_eq!(
        reopened.applets[0].process(&add, false),
        Ok(vec![0x81, 0, 5])
    );
}

#[test]
fn library_exports_255_public_static_fields_and_methods_per_class() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/static-library-255.der"
    ));
    let image = install(&upp).unwrap();
    for count in [1, 2] {
        assert_eq!(
            image.applets[0].process(&[0x80, 0x40, 0, 0, 2], false),
            Ok(vec![0, count])
        );
    }
}

#[test]
fn numeric_opcodes_execute_full_width_through_apdu() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/numeric-opcodes.der"
    ));
    let image = install(&upp).unwrap();
    let run = |ins, arg: i16| {
        let [hi, lo] = arg.to_be_bytes();
        image.applets[0].process(&[0x80, ins, hi, lo, 4], false)
    };
    for arg in [0i16, -7, i16::MIN, i16::MAX] {
        let x = 100001 + i32::from(arg);
        let y = i32::from(arg) - 1300;
        let product = (-x).wrapping_mul(y);
        let expected = ((product / x) ^ (product % y)).wrapping_add((x & y) | (x - y));
        assert_eq!(run(0x40, arg), Ok(expected.to_be_bytes().to_vec()));
    }
    for (ins, arg, expected) in [
        (0x41, 0, -1i32),
        (0x41, 1, 2),
        (0x41, 2, 3),
        (0x41, 3, 4),
        (0x41, 4, 5),
        (0x42, 12345, -0x24680),
        (0x42, 0, 0x45678),
        (0x43, 0, -96),
    ] {
        assert_eq!(run(ins, arg), Ok(expected.to_be_bytes().to_vec()));
    }
}

#[test]
fn wide_field_instructions_resolve_both_bytes_of_pool_indices() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/wide-field-opcodes.der"
    ));
    let image = install(&upp).unwrap();
    for [hi, lo] in [[0x7f, 0xff], [0x80, 1], [0xff, 0xab]] {
        assert_eq!(
            image.applets[0].process(&[0x80, 0x40, hi, lo, 8], false),
            Ok(vec![hi.wrapping_add(1), hi, hi, lo, 0x75, 0x31, hi, lo])
        );
    }
}

#[test]
fn overlapping_int_locals_and_implicit_int_field_preserve_full_width() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/local-opcodes.der"
    ));
    let image = install(&upp).unwrap();
    for input in [i16::MIN, -30000, -1, 0, 2767, 2768, i16::MAX] {
        let [hi, lo] = input.to_be_bytes();
        let expected = (i32::from(input.wrapping_add(30000)) + 1) * 2 - 17000;
        assert_eq!(
            image.applets[0].process(&[0x80, 0x40, hi, lo, 4], false),
            Ok(expected.to_be_bytes().to_vec())
        );
    }
}

#[test]
fn library_array_methods_preserve_all_primitive_array_references() {
    let base =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-array-methods/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-array-methods/client.der");
    let profile = with_fixture(&[base.as_slice(), client.as_slice()].concat());
    let image = install(&profile).unwrap();
    let command = [0x80, 0x40, 0, 0, 8];
    assert_eq!(
        image.applets[0].process(&command, false),
        Ok(vec![1, 0x80, 0x80, 0, 0x80, 0, 0, 0])
    );
    let fields = image.applets[0].modified_fields().unwrap();
    let reopened = install(&profile).unwrap();
    reopened.applets[0].restore_fields(&fields).unwrap();
    assert_eq!(
        reopened.applets[0].process(&command, false),
        Ok(vec![0, 0x81, 0x80, 1, 0x80, 0, 0, 1])
    );
    // Reuse the byte[] overload at the boolean[] call site.
    let mut altered = client.to_vec();
    replace(
        &mut altered,
        &[0xad, 0, 0x8d, 0, 9],
        &[0xad, 0, 0x8d, 0, 10],
    );
    let invalid = with_fixture(&[base.as_slice(), &altered].concat());
    assert!(matches!(
        install(&invalid),
        Err(vesta_profile::Error::Encoding)
    ));
}

#[test]
fn library_constructor_delegation_uses_the_original_receiver() {
    let provider =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-delegation/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-constructors/client.der");
    let profile = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    let installed = install(&profile).unwrap();
    assert_eq!(
        installed.applets[0].process(&[0x80, 0x40, 0, 0, 4], false),
        Ok(vec![0, 107, 0, 71])
    );
    // The caller supplies (short, int); the private overload takes only a short.
    let mut mismatched = provider.to_vec();
    replace(
        &mut mismatched,
        &[0x12, 41, 0x8c, 0, 2],
        &[0x12, 41, 0x8c, 0, 1],
    );
    let profile = with_fixture(&[&mismatched, client.as_slice()].concat());
    assert!(matches!(
        install(&profile),
        Err(vesta_profile::Error::Encoding)
    ));
}

#[test]
fn library_object_signatures_relocate_java_lang_for_calls_and_overrides() {
    let library =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-object-methods/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-object-methods/client.der");
    let upp = with_fixture(&[library.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    let run = |app: &Applet, ins| app.process(&[0x80, ins, 0, 0, 1], false);
    assert_eq!(run(&image.applets[0], 0x40), Ok(vec![1]));
    assert_eq!(run(&image.applets[0], 0x43), Ok(vec![1]));
    assert_eq!(run(&image.applets[0], 0x44), Ok(vec![1]));
    assert_eq!(run(&image.applets[0], 0x45), Ok(vec![1]));
    let saved = image.applets[0].modified_fields().unwrap();
    let reopened = install(&upp).unwrap();
    reopened.applets[0].restore_fields(&saved).unwrap();
    assert_eq!(run(&reopened.applets[0], 0x42), Ok(vec![1]));
    assert_eq!(run(&reopened.applets[0], 0x41), Ok(vec![0]));

    // Substitute ObjectOps (import 0) for Object (import 1) in the client CP
    // signature while keeping the same class token 0 and argument count.
    let mut mismatched = client.to_vec();
    replace(
        &mut mismatched,
        &[0x0f, 0xe8, 0x10, 0x06, 0x81, 0, 0xe8, 0x10, 0],
        &[0x0f, 0xe8, 0x10, 0x06, 0x80, 0, 0xe8, 0x10, 0],
    );
    let invalid = with_fixture(&[library.as_slice(), &mismatched].concat());
    assert!(matches!(
        install(&invalid),
        Err(vesta_profile::Error::Encoding)
    ));
}

#[test]
fn library_fields_retain_visibility_and_final_write_rules() {
    let base =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-field-access/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-field-access/client.der");
    let profile = with_fixture(&[base.as_slice(), client.as_slice()].concat());
    let image = install(&profile).unwrap();
    let command = [0x80, 0x40, 0, 0, 6];
    assert_eq!(
        image.applets[0].process(&command, false),
        Ok(vec![0, 7, 0, 1, 0, 10])
    );
    let fields = image.applets[0].modified_fields().unwrap();
    let reopened = install(&profile).unwrap();
    reopened.applets[0].restore_fields(&fields).unwrap();
    assert_eq!(
        reopened.applets[0].process(&command, false),
        Ok(vec![0, 7, 0, 2, 0, 13])
    );
    // The field references use the same scalar type. Access, independent of
    // the descriptor's type, must forbid package/private fields and final writes.
    for (before, after) in [
        (&[2, 0x81, 0, 1, 2, 0x81][..], &[2, 0x81, 0, 2, 2, 0x81][..]),
        (&[2, 0x81, 0, 1, 2, 0x81], &[2, 0x81, 0, 3, 2, 0x81]),
        (&[0x41, 0x89, 1, 0x1a], &[0x41, 0x89, 2, 0x1a]),
    ] {
        let mut altered = client.to_vec();
        replace(&mut altered, before, after);
        assert!(matches!(
            install(&with_fixture(&[base.as_slice(), &altered].concat())),
            Err(vesta_profile::Error::Encoding)
        ));
    }
}

#[test]
fn stripped_shareable_callback_dispatches_with_the_framework_signature() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/stripped-shareable.der"
    ));
    let image = install(&upp).unwrap();
    for (parameter, expected) in [(7, 1), (6, 0)] {
        assert_eq!(
            image.applets[0].process(&[0x80, 0x40, parameter, 0, 1], false),
            Ok(vec![expected])
        );
    }
}

#[test]
fn library_class_signatures_relocate_receiver_and_parameter_types() {
    let library =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-class-signatures/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-class-signatures/client.der");
    let profile = with_fixture(&[library.as_slice(), client.as_slice()].concat());
    let image = install(&profile).unwrap();
    let command = [0x80, 0x40, 0, 0, 1];
    assert_eq!(image.applets[0].process(&command, false), Ok(vec![1]));
    let saved = image.applets[0].modified_fields().unwrap();
    let reopened = install(&profile).unwrap();
    reopened.applets[0].restore_fields(&saved).unwrap();
    assert_eq!(
        reopened.applets[0].process(&[0x80, 0x41, 0, 0, 1], false),
        Ok(vec![1])
    );

    // Both a different package with the same token (Object) and the wrong
    // class token in the right package (Tag) must fail descriptor matching.
    for reference in [[0x81, 0], [0x80, 1]] {
        let mut wrong = client.to_vec();
        replace(
            &mut wrong,
            &[0x0a, 0x68, 0, 6, 0x80, 0],
            &[0x0a, 0x68, 0, 6, reference[0], reference[1]],
        );
        let invalid = with_fixture(&[library.as_slice(), &wrong].concat());
        assert_eq!(
            install(&invalid).err(),
            Some(vesta_profile::Error::Encoding)
        );
    }
}

#[test]
fn stripped_shareable_getter_rejects_a_primitive_return() {
    let mut fixture =
        include_bytes!("../../vesta-testkit/fixtures/javacard/stripped-shareable.der").to_vec();
    // Both branches feed areturn. Replace the null reference on one path
    // with a primitive, retaining the original opcode and branch offsets.
    let end = fixture
        .windows(5)
        .position(|w| w == [0x18, 0x70, 3, 1, 0x77])
        .unwrap()
        + 3;
    fixture[end] = 0x03; // sconst_0
    assert!(matches!(
        install(&with_fixture(&fixture)),
        Err(vesta_profile::Error::Encoding)
    ));
}

#[test]
fn imported_library_catches_exceptions_in_the_declaring_method() {
    let base =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-exception-handlers/base.der");
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-exception-handlers/client.der"
    );
    let image = install(&with_fixture(
        &[base.as_slice(), client.as_slice()].concat(),
    ))
    .unwrap();
    let [applet] = image.applets.as_slice() else {
        panic!("expected one client");
    };
    for (divisor, quotient) in [(2, 21), (0, 0xf9)] {
        assert_eq!(
            applet.process(&[0x80, 0x40, divisor, 0, 4], false),
            Ok(vec![quotient, 0xfd, 0xfc, 1])
        );
    }
}

#[test]
fn library_class_arrays_relocate_the_component_and_preserve_covariance() {
    let library =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-class-arrays/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-class-arrays/client.der");
    let upp = with_fixture(&[library.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 0, 0, 1], false),
        Ok(vec![1])
    );
    let saved = image.applets[0].modified_fields().unwrap();
    let reopened = install(&upp).unwrap();
    reopened.applets[0].restore_fields(&saved).unwrap();
    assert_eq!(
        reopened.applets[0].process(&[0x80, 0x41, 0, 0, 1], false),
        Ok(vec![1])
    );

    // Replace the (short)Node[] result with either Node or Object[].
    for (tag, package) in [(0x46, 0x80), (0x4e, 0x81)] {
        let mut wrong = client.to_vec();
        replace(&mut wrong, &[6, 0x4e, 0x80, 0], &[6, tag, package, 0]);
        let invalid = with_fixture(&[library.as_slice(), &wrong].concat());
        assert_eq!(
            install(&invalid).err(),
            Some(vesta_profile::Error::Encoding)
        );
    }
}

#[test]
fn library_reference_fields_preserve_client_heap_identity_on_reopen() {
    let lib =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-reference-fields/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-reference-fields/client.der");
    let upp = with_fixture(&[lib.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    let expected = vec![1, 42, 0x12, 0x34];
    assert_eq!(
        image.applets[0]
            .process(&[0x80, 0x40, 0, 0, 4], false)
            .unwrap(),
        expected
    );
    let snapshot = image.applets[0].modified_fields().unwrap();
    let reopened = install(&upp).unwrap();
    reopened.applets[0].restore_fields(&snapshot).unwrap();
    for ins in [0x41, 0x42, 0x43] {
        assert_eq!(
            reopened.applets[0]
                .process(&[0x80, ins, 0, 0, 4], false)
                .unwrap(),
            expected
        );
    }
}

#[test]
fn stripped_client_accesses_provider_declared_reference_fields() {
    let base =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-reference-fields/base.der");
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-reference-fields/stripped-client.der"
    );
    let profile = install(&with_fixture(
        &[base.as_slice(), client.as_slice()].concat(),
    ))
    .unwrap();
    let [app] = profile.applets.as_slice() else {
        panic!("expected the stripped client applet");
    };
    for [hi, lo] in [[0x12, 0x34], [0x80, 0xff]] {
        assert_eq!(
            app.process(&[0x80, 0x40, hi, lo, 4], false),
            Ok(vec![1, hi, lo, 1])
        );
    }
    // The provider declares token 0 as Object. It cannot supply the short[]
    // operand of sastore, even when the client omits its Descriptor.
    let mut wrong_field = client.to_vec();
    replace(&mut wrong_field, &[2, 0x81, 0, 1], &[2, 0x81, 0, 0]);
    let upp = with_fixture(&[base.as_slice(), &wrong_field].concat());
    assert!(matches!(install(&upp), Err(vesta_profile::Error::Encoding)));
}

#[test]
fn imported_reference_fields_require_the_declared_type_and_reference_range() {
    let lib =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-reference-fields/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-reference-fields/client.der");
    // Redirect the client's short[] field reference to the public Object field.
    let mut bad_client = client.to_vec();
    replace(&mut bad_client, &[2, 0x80, 0, 1], &[2, 0x80, 0, 0]);
    assert_eq!(
        install(&with_fixture(&[lib.as_slice(), &bad_client].concat())).err(),
        Some(vesta_profile::Error::Encoding)
    );
    // Preserve the instance size but drop the protected byte[] from Class.reference_count.
    let mut bad_base = lib.to_vec();
    replace(
        &mut bad_base,
        &[0x80, 0, 3, 0, 3, 1, 2, 0, 0],
        &[0x80, 0, 3, 0, 2, 1, 2, 0, 0],
    );
    assert_eq!(
        install(&with_fixture(&[&bad_base, client.as_slice()].concat())).err(),
        Some(vesta_profile::Error::Encoding)
    );
}

#[test]
fn package_object_views_bind_to_the_package_record_on_restore() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/package-object-graph.der"
    ));
    let profile = install(&upp).unwrap();
    let writer = &profile.applets[0];
    writer.process(&[0x80, 0x40, 11, 0, 4], false).unwrap();
    let original = writer.modified_fields().unwrap();
    assert_eq!(&original[..4], b"JCH1");
    assert_eq!(&original[16..18], [0, 1]);
    // The instance initially owns the Node. Replace its inline fields with a package handle.
    let class = &original[18..20];
    assert_eq!(&original[20..26], [0, 0, 0, 1, 0, 11]);
    let mut instance = original.clone();
    instance[12..16].copy_from_slice(&[0, 1, 0, 1]);
    instance.splice(20..26, 7u16.to_be_bytes());

    // Package static points to an Object[] whose component is this Node.
    // Object 7 points to itself and its scalar field holds 33.
    let mut package = Vec::from((-1i16).to_be_bytes());
    package.extend(b"JCP1");
    package.extend([0, 1, 0xff, 0xff, 0xc0, 0, 1, 0x80, 7]);
    package.extend(b"JCO1");
    package.extend([0, 1, 0, 7]);
    package.extend(class);
    package.extend([0, 7, 0, 33]);
    assert_eq!(
        writer.restore_fields(&instance),
        Err(vesta_profile::Error::Encoding)
    );
    profile
        .restore_package_fields(writer.package_aid(), &package)
        .unwrap();
    writer.restore_fields(&instance).unwrap();
    assert_eq!(
        writer.process(&[0x80, 0x47, 0, 0, 4], false),
        Ok(vec![33, 33, 1, 1])
    );
    writer.restore_fields(&original).unwrap();
}

fn check_package_object_graph(populate_before_publication: bool) {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/package-object-graph.der"
    ));
    let image = install(&upp).unwrap();
    let [writer, peer] = image.applets.as_slice() else {
        panic!("expected two instances of the same applet");
    };
    let run = |applet: &Applet, ins, p1| applet.process(&[0x80, ins, p1, 0, 4], false);
    run(writer, 0x40, 11).unwrap();
    run(peer, 0x40, 22).unwrap();
    if populate_before_publication {
        run(writer, 0x41, 0).unwrap();
    } else {
        run(writer, 0x42, 0).unwrap();
        run(writer, 0x43, 0).unwrap();
    }
    run(writer, 0x44, 0).unwrap();
    run(peer, 0x44, 0).unwrap();
    assert_eq!(run(writer, 0x47, 0).unwrap(), [11, 11, 1, 1]);
    assert_eq!(run(peer, 0x47, 0).unwrap(), [22, 11, 0, 1]);
    run(peer, 0x45, 33).unwrap();
    run(peer, 0x46, 44).unwrap();
    assert_eq!(run(writer, 0x47, 0).unwrap(), [33, 33, 1, 1]);
    assert_eq!(run(peer, 0x47, 0).unwrap(), [22, 33, 0, 1]);

    let instances = image
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let checkpoints: Vec<_> = image
        .applets
        .iter()
        .map(|a| (a.aid(), a.suspension_checkpoint().unwrap()))
        .collect();
    let checkpoints: Vec<_> = checkpoints
        .iter()
        .map(|(aid, data)| (*aid, data.as_slice()))
        .collect();
    let mut reopened = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!(),
        &instances,
        &packages,
    )
    .unwrap();
    reopened
        .resume_uicc_session(&checkpoints, &[], u32::MAX)
        .unwrap();
    // Two instance fields reference the same Node. Its only instance record carries
    // a class and package ID. Serialized instance data cannot replace Node's fields.
    let record = &instances[writer.aid()];
    assert_eq!(&record[..4], b"JCH1");
    assert_eq!(&record[16..18], [0, 1]);
    let mut duplicate = record.clone();
    duplicate[16..18].copy_from_slice(&2u16.to_be_bytes());
    duplicate.splice(22..22, record[18..22].iter().copied());
    let mut unknown = record.clone();
    unknown[20..22].copy_from_slice(&2047u16.to_be_bytes());
    let mut wrong_class = record.clone();
    wrong_class[18..20].copy_from_slice(&u16::MAX.to_be_bytes());
    for invalid in [duplicate, unknown, wrong_class] {
        assert_eq!(
            reopened.applets[0].restore_fields(&invalid),
            Err(vesta_profile::Error::Encoding)
        );
    }
    assert_eq!(run(&reopened.applets[1], 0x47, 0).unwrap(), [22, 33, 0, 1]);
    run(&reopened.applets[0], 0x45, 55).unwrap();
    assert_eq!(run(&reopened.applets[1], 0x47, 0).unwrap(), [22, 55, 0, 1]);
    // The peer first published its Node in an aborted transaction. Publish it
    // again and verify its original self-link through both instance views.
    let [writer, peer] = reopened.applets.as_slice() else {
        unreachable!();
    };
    run(peer, 0x43, 0).unwrap();
    run(peer, 0x44, 0).unwrap();
    run(writer, 0x44, 0).unwrap();
    assert_eq!(run(peer, 0x47, 0).unwrap(), [22, 22, 1, 1]);
    assert_eq!(run(writer, 0x47, 0).unwrap(), [55, 22, 0, 1]);
}

#[test]
fn package_object_graph_populated_before_publication() {
    check_package_object_graph(true);
}

#[test]
fn package_object_graph_populated_after_publication() {
    check_package_object_graph(false);
}

#[test]
fn library_interface_signatures_preserve_implementation_and_array_identity() {
    let library = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-interface-signatures/base.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-interface-signatures/client.der"
    );
    let upp = with_fixture(&[library.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 0, 0, 1], false),
        Ok(vec![42])
    );
    let snapshot = image.applets[0].modified_fields().unwrap();
    let reopened = install(&upp).unwrap();
    reopened.applets[0].restore_fields(&snapshot).unwrap();
    assert_eq!(
        reopened.applets[0].process(&[0x80, 0x41, 0, 0, 1], false),
        Ok(vec![42])
    );

    // Ops.create returns Label[], whose package token and class token both
    // differ from those of java.lang.Object[] and the provider's Ops[].
    for (package, token) in [(0x80, 0), (0x81, 1)] {
        let mut wrong = client.to_vec();
        replace(&mut wrong, &[6, 0x4e, 0x81, 0], &[6, 0x4e, package, token]);
        assert_eq!(
            install(&with_fixture(&[library.as_slice(), &wrong].concat())).err(),
            Some(vesta_profile::Error::Encoding)
        );
    }
}

#[test]
fn suspended_package_array_alias_observes_the_peers_last_write_on_reopen() {
    use vesta_profile::{restore_with_entropy, ApduTransport, Error};

    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/dynamic-static-arrays.der"
    ));
    let image = install(&upp).unwrap();
    let [writer, peer] = image.applets.as_slice() else {
        panic!("expected two instances");
    };
    writer.process(&[0x80, 0x40, 11, 0], false).unwrap();
    peer.process(&[0x80, 0x41, 0, 0], false).unwrap();
    writer.process(&[0x80, 0x42, 22, 0], false).unwrap();

    let sessions: Vec<_> = image
        .applets
        .iter()
        .map(|a| (a.aid(), a.suspension_checkpoint().unwrap()))
        .collect();
    let sessions: Vec<_> = sessions.iter().map(|(a, s)| (*a, s.as_slice())).collect();
    let instances = image
        .applets
        .iter()
        .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, bytes)| (aid.to_vec(), bytes))
        .collect();
    let mut reopened =
        restore_with_entropy(&upp, ApduTransport::T0, |_| panic!(), &instances, &packages).unwrap();

    reopened
        .resume_uicc_session(&sessions, &[], u32::MAX)
        .unwrap();
    for app in &reopened.applets {
        assert_eq!(
            app.process(&[0x80, 0x44, 0, 0, 3], false),
            Ok(vec![1, 22, 22])
        );
    }
    // Replacing an instance field with a distinct package array still invalidates the checkpoint.
    reopened.applets[1]
        .process(&[0x80, 0x40, 33, 0], false)
        .unwrap();
    assert_eq!(
        reopened.resume_uicc_session(&sessions, &[], u32::MAX),
        Err(Error::Conflict)
    );
}

#[test]
fn implicit_arithmetic_exception_and_imported_signal_match_their_own_types() {
    let base =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-exception-classes/base.der");
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-exception-classes/match/client.der"
    );
    let image = install(&with_fixture(
        &[base.as_slice(), client.as_slice()].concat(),
    ))
    .unwrap();
    let run = |ins, divisor| image.applets[0].process(&[0x80, ins, divisor, 0, 2], false);
    assert_eq!(run(0x40, 3), Ok(vec![4, 0]));
    // First byte reports instanceof Signal. Second identifies the handler on rethrow.
    assert_eq!(run(0x40, 0), Ok(vec![0, 2]));
    assert_eq!(run(0x41, 0), Ok(vec![1, 1]));
    assert_eq!(run(0x42, 0), Ok(vec![0, 1]));
    assert_eq!(run(0x43, 0), Ok(vec![1, 1]));
}

#[test]
fn library_exception_base_and_client_child_keep_types_on_reopen() {
    let library =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-exception-classes/base.der");
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-exception-classes/client.der"
    );
    let upp = with_fixture(&[library.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    let run = |app: &Applet, ins| app.process(&[0x80, ins, 0, 0, 1], false);
    assert_eq!(run(&image.applets[0], 0x40), Ok(vec![3]));
    let snapshot = image.applets[0].modified_fields().unwrap();
    let reopened = install(&upp).unwrap();
    reopened.applets[0].restore_fields(&snapshot).unwrap();
    assert_eq!(run(&reopened.applets[0], 0x41), Ok(vec![3]));
    // The initializer must invoke the declared java.lang superclass.
    let mut wrong = library.to_vec();
    replace(&mut wrong, &[6, 0x80, 3, 0], &[6, 0x80, 0, 0]);
    assert_eq!(
        install(&with_fixture(&[&wrong[..], client.as_slice()].concat())).err(),
        Some(vesta_profile::Error::Encoding)
    );
}

#[test]
fn library_typed_fields_preserve_class_and_interface_identity() {
    let library =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-typed-fields/base.der");
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-typed-fields/client.der");
    let upp = with_fixture(&[library.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 0, 0, 1], false),
        Ok(vec![42])
    );
    let snapshot = image.applets[0].modified_fields().unwrap();
    let reopened = install(&upp).unwrap();
    reopened.applets[0].restore_fields(&snapshot).unwrap();
    assert_eq!(
        reopened.applets[0].process(&[0x80, 0x41, 0, 0, 1], false),
        Ok(vec![42])
    );
    // The consumer declares Record.tag as Label. Record.next and Record.items
    // have different reference types even though all three slots are one cell.
    for token in [0, 2] {
        let mut wrong = client.to_vec();
        replace(
            &mut wrong,
            &[2, 0x81, 1, 1, 2, 0x81, 1, 2],
            &[2, 0x81, 1, token, 2, 0x81, 1, 2],
        );
        assert_eq!(
            install(&with_fixture(&[library.as_slice(), &wrong].concat())).err(),
            Some(vesta_profile::Error::Encoding)
        );
    }
}

#[test]
fn package_field_commit_buffer_full_preserves_preceding_writes_and_local_identity() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/package-commit-capacity.der"
    ));
    let profile = install(&upp).unwrap();
    let app = &profile.applets[0];
    app.process(&[0x80, 0x40, 0, 0], false).unwrap();
    let snapshot_len = profile.modified_package_fields().next().unwrap().1.len();
    assert_eq!(
        app.process(&[0x80, 0x41, 0, 0, 4], false),
        Ok(vec![3, 3, 1, 3])
    );
    let read = |app: &Applet| app.process(&[0x80, 0x42, 0, 0, 5], false);
    assert_eq!(read(app), Ok(vec![1, 1, 0, 7, 1]));

    let packages: std::collections::BTreeMap<_, _> = profile
        .modified_package_fields()
        .map(|(aid, bytes)| (aid.to_vec(), bytes))
        .collect();
    // The failed reference store must not publish its local Record into the package.
    assert_eq!(packages[app.package_aid()].len(), snapshot_len);
    let instances = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
    let restored = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!(),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(read(&restored.applets[0]), Ok(vec![1, 1, 0, 7, 1]));
}

#[test]
fn stripped_local_object_fields_preserve_array_identity_and_rollback() {
    let profile = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/stripped-local-references.der"
    ));
    let image = install(&profile).unwrap();
    let [applet] = image.applets.as_slice() else {
        panic!("expected the stripped applet")
    };
    let process = |ins, p1| applet.process(&[0x80, ins, p1, 0, 4], false).unwrap();
    assert_eq!(process(0x40, 0), [1, 0, 0, 0]);
    assert_eq!(process(0x41, 0x91), [1, 0x91, 0, 1]);
    assert_eq!(process(0x42, 0), [1, 0x91, 0, 1]);
    assert_eq!(process(0x41, 0xff), [1, 0xff, 0, 2]);

    let instances = [(applet.aid().to_vec(), applet.modified_fields().unwrap())].into();
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let restored = vesta_profile::restore_with_entropy(
        &profile,
        vesta_profile::ApduTransport::T0,
        |_| panic!("unexpected entropy request"),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(
        restored.applets[0]
            .process(&[0x80, 0x40, 0, 0, 4], false)
            .unwrap(),
        [1, 0xff, 0, 2]
    );
}

#[test]
fn transitive_static_call_reads_a_resource_view_and_catches_missing_id() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/resource-view/base.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/bridge.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der").as_slice(),
    ];
    let image = install(&with_fixture(&packages.concat())).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 6, 2], false),
        Ok(vec![3, 0x64])
    );
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 8, 6, 2], false),
        Ok(vec![3, 6])
    );
}

#[test]
fn transitive_static_call_uses_a_local_primitive_array() {
    let packages = [
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-dependencies/local-array/base.der"
        )
        .as_slice(),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-dependencies/bridge.der"
        )
        .as_slice(),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der"
        )
        .as_slice(),
    ];
    let image = install(&with_fixture(&packages.concat())).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 6, 2], false),
        Ok(vec![3, 1])
    );
}

#[test]
fn transitive_static_call_allocates_with_the_providers_component_type() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/provider-binding/base.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/bridge.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der").as_slice(),
    ];
    let image = install(&with_fixture(&packages.concat())).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 6, 2], false),
        Ok(vec![3, 3])
    );
}

#[test]
fn transitive_static_call_reads_the_defining_libraries_resource() {
    let packages = [
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-dependencies/resources/base.der"
        )
        .as_slice(),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-dependencies/bridge.der"
        )
        .as_slice(),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der"
        )
        .as_slice(),
    ];
    let image = install(&with_fixture(&packages.concat())).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 6, 2], false),
        Ok(vec![3, 5])
    );
}

#[test]
fn executable_library_calls_another_library_static_method_after_restore() {
    let packages = [
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-dependencies/base.der"
        )
        .as_slice(),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-dependencies/bridge.der"
        )
        .as_slice(),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der"
        )
        .as_slice(),
    ];
    let upp = with_fixture(&packages.concat());
    let image = install(&upp).unwrap();
    let [client] = image.applets.as_slice() else {
        panic!("expected the offset client")
    };
    assert_eq!(
        client.process(&[0x80, 0x40, 7, 6, 2], false),
        Ok(vec![3, 1])
    );
    let instances = [(client.aid().to_vec(), client.modified_fields().unwrap())].into();
    let restored = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!("unexpected entropy"),
        &instances,
        &Default::default(),
    )
    .unwrap();
    let client = &restored.applets[0];
    assert_eq!(
        client.process(&[0x80, 0x41, 0, 0, 2], false),
        Ok(vec![3, 1])
    );
    assert_eq!(
        client.process(&[0x80, 0x40, 0xfd, 1, 2], false),
        Ok(vec![2, 0xfc])
    );
}

#[test]
fn library_dependencies_relocate_object_and_object_array_signatures() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/object-signatures/base.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/object-signatures/bridge.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/object-signatures/client.der").as_slice(),
    ];
    let upp = with_fixture(&packages.concat());
    let image = install(&upp).unwrap();
    let [client] = image.applets.as_slice() else {
        panic!("expected the object client");
    };
    let write = [0x80, 0x40, 0, 0, 2];
    let read = [0x80, 0x41, 0, 0, 2];
    let nulls = [0x80, 0x42, 0, 0, 2];
    let typed_store = [0x80, 0x43, 0, 0, 2];
    assert_eq!(client.process(&typed_store, false), Ok(vec![1, 1]));
    assert_eq!(client.process(&nulls, false), Ok(vec![1, 1]));
    assert_eq!(client.process(&write, false), Ok(vec![7, 1]));
    let instances = [(client.aid().to_vec(), client.modified_fields().unwrap())].into();
    let restored = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!("unexpected entropy"),
        &instances,
        &Default::default(),
    )
    .unwrap();
    let client = &restored.applets[0];
    assert_eq!(client.process(&read, false), Ok(vec![7, 1]));
    assert_eq!(client.process(&typed_store, false), Ok(vec![1, 1]));
    assert_eq!(client.process(&write, false), Ok(vec![7, 2]));
}

#[test]
fn library_dependency_preserves_primitive_array_identity_after_restore() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/primitive-arrays/arraybase.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/primitive-arrays/arraybridge.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/primitive-arrays/arrayclient.der").as_slice(),
    ];
    let upp = with_fixture(&packages.concat());
    let image = install(&upp).unwrap();
    let [client] = image.applets.as_slice() else {
        panic!("expected the array client");
    };
    let command = [0x80, 0x40, 0, 0, 3];
    assert_eq!(client.process(&command, false), Ok(vec![1, 0, 1]));
    let instances = [(client.aid().to_vec(), client.modified_fields().unwrap())].into();
    let restored = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!("unexpected entropy"),
        &instances,
        &Default::default(),
    )
    .unwrap();
    assert_eq!(
        restored.applets[0].process(&command, false),
        Ok(vec![1, 0, 2])
    );
}

#[test]
fn nested_library_calls_keep_the_defining_packages_transaction_and_snapshot() {
    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../vesta-testkit/fixtures/javacard/library-static-dependencies/stateful-chain/",
                $name,
                ".der"
            ))
            .as_slice()
        };
    }
    let upp = with_fixture(
        &[
            fixture!("counter"),
            fixture!("meter"),
            fixture!("relay"),
            fixture!("counterclient"),
        ]
        .concat(),
    );
    let transport = vesta_profile::ApduTransport::T0;
    let mut image = vesta_profile::install_with_entropy(&upp, transport, |_| panic!()).unwrap();
    let client = &image.applets[0];
    let instances = [(client.aid().to_vec(), client.modified_fields().unwrap())].into();
    client.clear_modified();
    image.clear_modified();
    let client = &image.applets[0];
    assert_eq!(
        client.process(&[0x80, 0x40, 0, 0, 2], false),
        Ok(vec![0, 21])
    );
    let packages: std::collections::BTreeMap<_, _> = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let counter = [0xf0, 0x56, 0x45, 0x53, 0xb8];
    assert_eq!(packages.len(), 1);
    assert!(packages.contains_key(counter.as_slice()));
    // Only the counter package needs a new snapshot.
    assert!(client.modified_fields().is_none());
    let mut restored = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!("unexpected entropy"),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(
        restored.applets[0].process(&[0x80, 0x41, 0, 0, 2], false),
        Ok(vec![0, 21])
    );
    assert_eq!(
        restored.delete_gp_load(&counter),
        Err(vesta_profile::Error::Conflict)
    );
}

#[test]
fn executable_library_translates_third_package_class_and_array_signatures() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-external-types/base.der")
            .as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-external-types/bridge.der")
            .as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-external-types/client.der")
            .as_slice(),
    ];
    let mut image = install(&with_fixture(&packages.concat())).unwrap();
    for (instruction, expected) in [(0x40, [1, 1]), (0x41, [1, 1]), (0x42, [1, 37])] {
        assert_eq!(
            image.applets[0].process(&[0x80, instruction, 0, 0, 2], false),
            Ok(expected.to_vec())
        );
    }
    let client = image.applets[0].package_aid().to_vec();
    let items = [0xf0, 0x56, 0x45, 0x53, 0xb3];
    let bridge = [0xf0, 0x56, 0x45, 0x53, 0xb4];
    image.delete_gp_load_with_instances(&client).unwrap();
    assert_eq!(
        image.delete_gp_load(&items),
        Err(vesta_profile::Error::Conflict)
    );
    image.delete_gp_load(&bridge).unwrap();
    image.delete_gp_load(&items).unwrap();
}

#[test]
fn indirect_library_array_keeps_its_component_after_restore() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-external-types/base.der")
            .as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-indirect-types/bridge.der")
            .as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-indirect-types/client.der")
            .as_slice(),
    ];
    assert_indirect_array_after_restore(&packages);
}

#[test]
fn indirect_library_arrays_keep_class_and_interface_ancestry_after_restore() {
    macro_rules! fixture {
        ($file:literal) => {
            include_bytes!(concat!(
                "../../vesta-testkit/fixtures/javacard/library-indirect-types/",
                $file,
                ".der"
            ))
            .as_slice()
        };
    }
    assert_indirect_array_after_restore(&[
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-exception-classes/base.der"),
        fixture!("variance/bridge"),
        fixture!("variance/client"),
    ]);
    assert_indirect_array_after_restore(&[
        fixture!("ifaces/base"),
        fixture!("ifaces/bridge"),
        fixture!("client"),
    ]);
    assert_indirect_array_after_restore(&[
        fixture!("cross-interfaces/base"),
        fixture!("cross-interfaces/child"),
        fixture!("cross-interfaces/bridge"),
        fixture!("client"),
    ]);
}

#[test]
fn library_method_can_return_a_child_array_as_its_declared_parent_array() {
    assert_indirect_array_after_restore(&[
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-indirect-types/cross-interfaces/base.der"
        ),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-indirect-types/cross-interfaces/child.der"
        ),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-indirect-types/covariant-return/bridge.der"
        ),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-indirect-types/covariant-return/client.der"
        ),
    ]);
}

#[test]
fn library_method_can_return_a_signal_array_as_runtime_exception_array() {
    assert_indirect_array_after_restore(&[
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-exception-classes/base.der"),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-indirect-types/exception-return/bridge.der"
        ),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-indirect-types/exception-return/client.der"
        ),
    ]);
}

#[test]
fn library_method_can_return_a_platform_subclass_array() {
    assert_indirect_array_after_restore(&[
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-indirect-types/platform-return/bridge.der"
        ),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-indirect-types/platform-return/client.der"
        ),
    ]);
}

fn assert_indirect_array_after_restore(packages: &[&[u8]]) {
    assert_library_result_after_restore(packages, [3, 1]);
}

#[test]
fn library_private_constructor_allows_public_array_type() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-private-constructor/tokens.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-private-constructor/privateclient.der"
            ),
        ],
        [1, 2],
    );
}

#[test]
fn client_allocates_array_of_library_class_unused_by_provider() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-private-constructor/consumer-only/tokens.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-private-constructor/consumer-only/privateclient.der"
            ),
        ],
        [1, 2],
    );
}

#[test]
fn client_allocates_array_from_provider_with_no_exported_members() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-private-constructor/type-only/tokens.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-private-constructor/type-only/privateclient.der"
            ),
        ],
        [1, 2],
    );
}

fn assert_library_result_after_restore<const N: usize>(packages: &[&[u8]], expected: [u8; N]) {
    let le = u8::try_from(N).unwrap();
    let upp = with_fixture(&packages.concat());
    let image = vesta_profile::install_with_entropy(&upp, vesta_profile::ApduTransport::T0, |_| {
        panic!("unexpected entropy")
    })
    .unwrap();
    let [app] = image.applets.as_slice() else {
        panic!("expected one library client")
    };
    assert_eq!(
        app.process(&[0x80, 0x40, 0, 0, le], false),
        Ok(expected.to_vec())
    );
    let instances = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
    let packages = image
        .modified_package_fields()
        .map(|(aid, bytes)| (aid.to_vec(), bytes))
        .collect();
    let restored = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!("unexpected entropy"),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(
        restored.applets[0].process(&[0x80, 0x41, 0, 0, le], false),
        Ok(expected.to_vec())
    );
}

#[test]
fn bridge_and_provider_static_fields_keep_independent_package_storage() {
    use vesta_profile::{install_with_entropy, restore_with_entropy, ApduTransport, EntropySource};

    let packages: [&[u8]; 3] = [
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-field-dependencies/base.der"
        ),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-field-dependencies/bridge.der"
        ),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-field-dependencies/client.der"
        ),
    ];
    let upp = with_fixture(&packages.concat());
    let entropy: EntropySource = |_| panic!("unexpected entropy request");
    let image = install_with_entropy(&upp, ApduTransport::T0, entropy).unwrap();
    let app = &image.applets[0];
    let command = |app: &Applet, ins| app.process(&[0x80, ins, 0, 0, 4], false).unwrap();
    assert_eq!(command(app, 0x40), [0, 1, 0, 1]);
    assert_eq!(command(app, 0x42), [0, 1, 0, 1]);
    let instances = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
    let fields: std::collections::BTreeMap<_, _> = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    for last in [1, 2] {
        assert!(fields.contains_key([0xf0, 0x56, 0x45, 0x53, 0xc5, last].as_slice()));
    }
    let mut restored =
        restore_with_entropy(&upp, ApduTransport::T0, entropy, &instances, &fields).unwrap();
    assert_eq!(command(&restored.applets[0], 0x41), [0, 1, 0, 1]);
    assert_eq!(command(&restored.applets[0], 0x40), [0, 2, 0, 2]);
    assert_eq!(
        restored.delete_gp_load(&[0xf0, 0x56, 0x45, 0x53, 0xc5, 1]),
        Err(vesta_profile::Error::Conflict)
    );
}

#[test]
fn bridge_writes_all_primitive_widths_to_the_providers_static_image() {
    use vesta_profile::{install_with_entropy, restore_with_entropy, ApduTransport, EntropySource};

    let packages: [&[u8]; 3] = [
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-field-dependencies/widths/base.der"
        ),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-field-dependencies/widths/bridge.der"
        ),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/library-static-field-dependencies/widths/client.der"
        ),
    ];
    let upp = with_fixture(&packages.concat());
    let entropy: EntropySource = |_| panic!("unexpected entropy request");
    let image = install_with_entropy(&upp, ApduTransport::T0, entropy).unwrap();
    let [client] = image.applets.as_slice() else {
        panic!("expected one client")
    };
    let result = [1, 0xfd, 0x89, 0xab, 0x89, 0xab, 0xcd, 0xef];
    assert_eq!(
        client.process(&[0x80, 0x40, 0, 0, 8], false).unwrap(),
        result
    );
    let instances = [(client.aid().to_vec(), client.modified_fields().unwrap())].into();
    let fields = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let restored =
        restore_with_entropy(&upp, ApduTransport::T0, entropy, &instances, &fields).unwrap();
    assert_eq!(
        restored.applets[0]
            .process(&[0x80, 0x41, 0, 0, 8], false)
            .unwrap(),
        result
    );
}

#[test]
fn bridge_dispatches_on_actual_receiver_after_restore() {
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/client.der"
    );
    let child = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/frame/client.der"
    );
    let null = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/null-client.der"
    );
    let base = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/base.der"
    );
    let bridge = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/bridge.der"
    );
    assert_library_result_after_restore(&[base, bridge, client], [0, 42, 0, 73]);
    assert_library_result_after_restore(&[base, bridge, child], [0, 42, 0, 73]);
    assert_library_result_after_restore(&[base, bridge, null], [0, 99]);
}

#[test]
fn indirect_array_component_does_not_link_unused_virtual_methods() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/base.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/bridge.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/indirect/outer.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/indirect/client.der"
            ),
        ],
        [0, 2],
    );
}

#[test]
fn nested_library_virtual_calls_restore_each_frame_binding() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/nested/reading.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/nested/middle.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/nested/outer.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-virtual-dependencies/nested/client.der"
            ),
        ],
        [0, 44, 0, 75],
    );
}

#[test]
fn object_created_by_an_indirect_library_keeps_its_type_and_fields_after_restore() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/hidden/item.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/hidden/factory.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/hidden/client.der"
            ),
        ],
        [0x12, 0x34],
    );
}

#[test]
fn overloaded_imported_constructors_initialize_separate_objects() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/overloads/item.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/overloads/factory.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/overloads/client.der"
            ),
        ],
        [0, 42, 0, 73],
    );
}

#[test]
fn imported_constructor_retains_a_reference_to_another_indirect_object() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/typed/item.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/typed/factory.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/typed/client.der"
            ),
        ],
        [0x12, 0x34],
    );
}

#[test]
fn imported_constructor_exception_keeps_the_previous_field_reference() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/exception/item.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/exception/factory.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-construction-dependency/exception/client.der"
            ),
        ],
        [0, 1, 0, 42],
    );
}

#[test]
fn library_subclass_overrides_a_method_and_calls_its_library_parent() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-subclass-dependency/base.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-subclass-dependency/derived.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-subclass-dependency/client.der"
            ),
        ],
        [0, 42],
    );
}

#[test]
fn library_subclass_fields_and_inherited_method_survive_restore() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-subclass-dependency/fields/base.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-subclass-dependency/fields/derived.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-subclass-dependency/fields/client.der"
            ),
        ],
        [0x12, 0x3b, 7, 0x12, 0x34],
    );
}

#[test]
fn library_subclass_accesses_protected_members_in_its_library_parent() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-subclass-dependency/protected/base.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-subclass-dependency/protected/derived.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-subclass-dependency/client.der"
            ),
        ],
        [0, 42],
    );
}

#[test]
fn install_can_delegate_applet_creation_to_a_static_factory() {
    let image = install(&with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/install-factory/factory.der"
    )))
    .unwrap();
    let [applet] = image.applets.as_slice() else {
        panic!("expected one applet")
    };
    assert_eq!(applet.process(&[0x80, 0, 0, 0], false), Err(0x6123));
}

#[test]
fn install_can_delegate_applet_creation_to_a_helper_instance() {
    let image = install(&with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/install-factory/instance/factory.der"
    )))
    .unwrap();
    let [applet] = image.applets.as_slice() else {
        panic!("expected one applet")
    };
    assert_eq!(applet.process(&[0x80, 0, 0, 0], false), Err(0x6123));
}

#[test]
fn owner_pin_subclass_retains_retry_count_and_exposes_validation_flag() {
    let upp = with_fixture(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/pin-flags.der"
    ));
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    let run = |ins, p1| app.process(&[0x80, ins, p1, 0, 3], false).unwrap();
    assert_eq!(run(0, 0), [0, 0, 3]);
    assert_eq!(run(1, 1), [1, 1, 3]);
    assert_eq!(run(2, 0), [0, 0, 2]);
    assert_eq!(run(1, 1), [1, 1, 2]);
    assert_eq!(run(3, 0), [0, 0, 3]);
    assert_eq!(run(4, 0), [1, 1, 3]);
    assert_eq!(run(5, 0), [0, 0, 2]);
    assert_eq!(run(1, 1), [1, 1, 2]);
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let instances = [(app.aid().to_vec(), app.modified_fields().unwrap())].into();
    let restored = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!(),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(
        restored.applets[0]
            .process(&[0x80, 0, 0, 0, 3], false)
            .unwrap(),
        [0, 0, 2]
    );
    app.reset_transient_memory();
    assert_eq!(run(0, 0), [0, 0, 2]);
}

#[test]
fn library_local_subclass_dispatches_through_its_interface() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-local-hierarchy/base.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-local-hierarchy/client.der"
            ),
        ],
        [0, 42],
    );
}

#[test]
fn library_subclass_dispatches_through_external_interface() {
    assert_library_result_after_restore(
        &[
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-external-interface/api.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-external-interface/base.der"
            ),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-external-interface/client.der"
            ),
        ],
        [0, 42],
    );
}

#[test]
fn null_library_array_can_be_read_before_and_after_restore() {
    let fixture = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/null-array/base.der"
    )
    .as_slice();
    let final_fixture = include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/null-array/final/base.der").as_slice();
    for (provider, slots) in [(fixture, 1), (final_fixture, 2)] {
        let providers = [
            provider,
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-static-dependencies/bridge.der"
            )
            .as_slice(),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der"
            )
            .as_slice(),
        ];
        let upp = with_fixture(&providers.concat());
        let image = install(&upp).unwrap();
        let client = &image.applets[0];
        assert_eq!(
            client.process(&[0x80, 0x40, 7, 6, 2], false),
            Ok(vec![3, 1])
        );
        let instances = [(client.aid().to_vec(), client.modified_fields().unwrap())].into();
        let mut packages: std::collections::BTreeMap<_, _> = image
            .modified_package_fields()
            .map(|(aid, data)| (aid.to_vec(), data))
            .collect();
        let restore = |packages: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>| {
            vesta_profile::restore_with_entropy(
                &upp,
                vesta_profile::ApduTransport::T0,
                |_| panic!("unexpected entropy"),
                &instances,
                packages,
            )
        };
        let restored = restore(&packages).unwrap();
        assert_eq!(
            restored.applets[0].process(&[0x80, 0x40, 7, 5, 2], false),
            Ok(vec![3, 2])
        );
        let slot = packages
            .get_mut(&[0xf0, 0x56, 0x45, 0x53, 0xea][..])
            .unwrap();
        assert_eq!(slot, &vec![0; 2 * slots]);
        slot[1] = 1;
        assert!(matches!(
            restore(&packages),
            Err(vesta_profile::Error::Encoding)
        ));
    }
}

#[test]
fn library_read_dispatches_through_local_virtual() {
    assert_library_result_after_restore(
        &[
            include_bytes!("../../vesta-testkit/fixtures/javacard/library-local-virtual/base.der"),
            include_bytes!(
                "../../vesta-testkit/fixtures/javacard/library-local-hierarchy/client.der"
            ),
        ],
        [0, 43],
    );
}

#[test]
fn compact23_invokes_the_overrides_named_by_each_declaring_class() {
    let cross_package = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/virtual-token-mapping/base.der")
            .as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/virtual-token-mapping/derived.der")
            .as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/virtual-token-mapping/client.der")
            .as_slice(),
    ];
    let mapped_process = [
        cross_package[0],
        cross_package[1],
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/native-client.der"
        )
        .as_slice(),
    ];
    let local = [
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/local/base.der"
        )
        .as_slice(),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/local/client.der"
        )
        .as_slice(),
    ];
    let inherited = [
        cross_package[0],
        cross_package[1],
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/inherited-client.der"
        )
        .as_slice(),
    ];
    let marker = [
        cross_package[0],
        cross_package[1],
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/marker-client.der"
        )
        .as_slice(),
    ];
    for packages in [
        &cross_package[..],
        &mapped_process[..],
        &inherited[..],
        &local[..],
        &marker[..],
    ] {
        let image = install(&with_fixture(&packages.concat())).unwrap();
        let client = &image.applets[0];
        assert_eq!(
            client.process(&[0x80, 0x40, 0, 0, 2], false),
            Ok(vec![0, 41])
        );
        assert_eq!(
            client.process(&[0x80, 0x41, 0, 0, 2], false),
            Ok(vec![0, 42])
        );
        assert_eq!(
            client.process(&[0x80, 0x42, 0, 0, 2], false),
            Ok(vec![0, 42])
        );
    }
}

#[test]
fn legacy_subclass_does_not_override_a_method_added_to_the_superclass() {
    let base = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/legacy/base.der"
    );
    let client =
        include_bytes!("../../vesta-testkit/fixtures/javacard/virtual-token-mapping/client.der");
    for derived in [
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/legacy/derived.der"
        )
        .as_slice(),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/legacy/derived22.der"
        )
        .as_slice(),
    ] {
        let image = install(&with_fixture(
            &[base.as_slice(), derived, client.as_slice()].concat(),
        ))
        .unwrap();
        let client = &image.applets[0];
        assert_eq!(
            client.process(&[0x80, 0x40, 0, 0, 2], false),
            Ok(vec![0, 41])
        );
        assert_eq!(
            client.process(&[0x80, 0x41, 0, 0, 2], false),
            Ok(vec![0, 42])
        );
    }
}

#[test]
fn library_package_visible_parent_contributes_fields_and_super_method() {
    assert_library_result_after_restore(
        &[
            include_bytes!("../../vesta-testkit/fixtures/javacard/library-hidden-super/base.der"),
            include_bytes!("../../vesta-testkit/fixtures/javacard/library-hidden-super/client.der"),
        ],
        [0, 42],
    );
}

#[test]
fn library_package_visible_override_dispatches_in_defining_package() {
    assert_library_result_after_restore(
        &[
            include_bytes!("../../vesta-testkit/fixtures/javacard/library-hidden-virtual/base.der"),
            include_bytes!("../../vesta-testkit/fixtures/javacard/library-hidden-super/client.der"),
        ],
        [0, 43],
    );
}

#[test]
fn public_subclass_rejects_protected_field_on_its_package_visible_parent() {
    let mut library =
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-hidden-virtual/base.der")
            .to_vec();
    // Base.count is private final short. Change only its access to protected.
    replace(
        &mut library,
        &[0, 0x12, 0, 1, 0, 0x80, 4],
        &[0, 0x14, 0, 1, 0, 0x80, 4],
    );
    assert_eq!(
        install(&with_fixture(&library)).err(),
        Some(vesta_profile::Error::Encoding)
    );
}

#[test]
fn bridge_reads_a_static_array_of_the_providers_class() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/null-array/typed/base.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/null-array/typed/bridge.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der").as_slice(),
    ];
    let direct = [packages[0], include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/null-array/typed/client.der").as_slice()];
    for upp in [
        with_fixture(&packages.concat()),
        with_fixture(&direct.concat()),
    ] {
        let image = install(&upp).unwrap();
        assert_eq!(
            image.applets[0].process(&[0x80, 0x40, 7, 6, 2], false),
            Ok(vec![3, 1])
        );
    }
    // Substitute the reader's own class for the provider's exported component.
    for reader in [packages[1], direct[1]] {
        let mut invalid = reader.to_vec();
        replace(&mut invalid, &[5, 0xe8, 0x10, 0], &[5, 0xe0, 0, 0]);
        let upp = with_fixture(&[packages[0], &invalid].concat());
        assert_eq!(install(&upp).err(), Some(vesta_profile::Error::Encoding));
    }
}

#[test]
fn compact23_multiselectable_callback_uses_the_implementing_class_slot() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/virtual-token-mapping/base.der")
            .as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/virtual-token-mapping/derived.der")
            .as_slice(),
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/multi-client.der"
        )
        .as_slice(),
    ];
    let image = install(&with_fixture(&packages.concat())).unwrap();
    let applet = &image.applets[0];
    let idle = vesta_profile::ApduTransport::T0.into();
    assert_eq!(applet.select_on_channel(0, 0, idle), Ok(()));
    let active = vesta_profile::AppletSession {
        other_channels: &[Some(0)],
        ..idle
    };
    assert_eq!(applet.select_on_channel(0, 1, active), Err(0x6999));
    assert_eq!(
        applet.process(&[0x80, 0x40, 0, 0, 2], false),
        Ok(vec![0, 41])
    );
}

#[test]
fn compact23_new_method_at_zero_does_not_override_object_equals() {
    let inherited = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/object-client.der"
    )
    .as_slice();
    let overridden = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/override-client.der"
    )
    .as_slice();
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/object-library/client.der"
    )
    .as_slice();
    let external = [
        include_bytes!(
            "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/object-library/worker.der"
        )
        .as_slice(),
        client,
    ]
    .concat();
    let external_override = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/virtual-token-mapping/object-library/override.der").as_slice(),
        client,
    ].concat();
    for (package, expected) in [
        (inherited, 1),
        (overridden, 0),
        (external.as_slice(), 1),
        (external_override.as_slice(), 0),
    ] {
        let image = install(&with_fixture(package)).unwrap();
        let client = &image.applets[0];
        assert_eq!(client.process(&[0x80, 0x40, 0, 0, 1], false), Ok(vec![41]));
        assert_eq!(
            client.process(&[0x80, 0x41, 0, 0, 1], false),
            Ok(vec![expected])
        );
    }
}

#[test]
fn compact23_reason_accessor_uses_the_framework_slot() {
    let package = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/reason-client.der"
    );
    let image = install(&with_fixture(package)).unwrap();
    let applet = &image.applets[0];
    assert_eq!(applet.process(&[0x80, 0x40, 0, 0, 1], false), Ok(vec![9]));
    assert_eq!(applet.process(&[0x80, 0x41, 0, 0, 1], false), Ok(vec![41]));
}

#[test]
fn compact23_owner_pin_dispatch_uses_the_framework_slot() {
    let package = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/ownerpin-client.der"
    );
    let image = install(&with_fixture(package)).unwrap();
    let applet = &image.applets[0];
    assert_eq!(applet.process(&[0x80, 0x40, 0, 0, 1], false), Ok(vec![3]));
    assert_eq!(applet.process(&[0x80, 0x41, 0, 0, 1], false), Ok(vec![41]));
}

#[test]
fn compact23_basic_service_dispatch_uses_the_framework_slot() {
    let package = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/service-client.der"
    );
    let image = install(&with_fixture(package)).unwrap();
    let applet = &image.applets[0];
    assert_eq!(applet.process(&[0x80, 0x40, 0, 0, 1], false), Ok(vec![0]));
    assert_eq!(applet.process(&[0x80, 0x41, 0, 0, 1], false), Ok(vec![1]));
}

#[test]
fn mutable_library_array_survives_restore() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/base.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/bridge.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der").as_slice(),
    ];
    let upp = with_fixture(&packages.concat());
    let image = install(&upp).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 6, 2], false),
        Ok(vec![2, 0xfa])
    );
    let applet = &image.applets[0];
    let instances = [(applet.aid().to_vec(), applet.modified_fields().unwrap())].into();
    let packages = image
        .modified_package_fields()
        .map(|(a, b)| (a.to_vec(), b))
        .collect();
    let restored = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!("unexpected entropy"),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(
        restored.applets[0].process(&[0x80, 0x40, 8, 1, 2], false),
        Ok(vec![3, 6])
    );
}

#[test]
fn compact23_inherited_and_remote_process_use_the_mapped_callback() {
    let inherited = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/hierarchy-client.der"
    )
    .as_slice();
    let remote = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/remote-client.der"
    )
    .as_slice();
    for package in [inherited, remote] {
        let image = install(&with_fixture(package)).unwrap();
        assert_eq!(
            image.applets[0].process(&[0x80, 0x40, 0, 0, 1], false),
            Ok(vec![41])
        );
    }
    let missing = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/virtual-token-mapping/hierarchy-missing-slot.der"
    );
    assert!(matches!(
        install(&with_fixture(missing)),
        Err(vesta_profile::Error::Encoding)
    ));
}

#[test]
fn library_array_identity_firewall_and_transaction_abort() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/context/base.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/context/owner.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/context/peer.der").as_slice(),
    ];
    for count in 1..packages.len() {
        assert!(
            install(&with_fixture(&packages[..count].concat())).is_ok(),
            "installing the first {count} packages"
        );
    }
    let image = install(&with_fixture(&packages.concat())).unwrap();
    let [owner, peer] = image.applets.as_slice() else {
        panic!("expected two applets")
    };
    let call = |applet: &Applet, p1, p2| applet.process(&[0x80, 0x40, p1, p2, 2], false);
    assert_eq!(call(owner, 0, 7), Ok(vec![0, 7]));
    assert_eq!(call(peer, 1, 0), Ok(vec![0, 1]));
    assert_eq!(call(peer, 2, 0), Ok(vec![0xff, 0xff]));
    assert_eq!(call(owner, 2, 0), Ok(vec![0, 7]));
    assert_eq!(call(owner, 5, 9), Ok(vec![0, 7]));
    assert_eq!(call(owner, 6, 9), Ok(vec![0, 7]));
}

#[test]
fn library_array_owner_shares_its_heap_and_remains_required_after_restore() {
    use std::collections::BTreeMap;
    use vesta_profile::{restore_with_entropy, ApduTransport, Error};

    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/base.der"
    );
    let bridge = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/bridge.der"
    );
    let mut client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der"
    )
    .to_vec();
    // Install a second instance of the same module in its SAIP Application PE.
    let creator = [0xf0, 0x56, 0x45, 0x53, 0xec, 1, 1];
    let instance_list = client
        .windows(4)
        .position(|b| b == [0xa2, 31, 0x30, 29])
        .unwrap();
    let mut peer = client[instance_list + 2..].to_vec();
    let name = peer
        .windows(creator.len())
        .position(|b| b == creator)
        .unwrap();
    peer[name + creator.len() - 1] = 2;
    client[instance_list + 1] += peer.len() as u8;
    client.extend(peer);
    let content_length = (client.len() - 4) as u16;
    client[2..4].copy_from_slice(&content_length.to_be_bytes());
    let upp = with_fixture(&[provider.as_slice(), bridge.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    assert_eq!(image.applets.len(), 2);
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 6, 2], false),
        Ok(vec![2, 0xfa])
    );
    assert_eq!(
        image.applets[1].process(&[0x80, 0x40, 8, 1, 2], false),
        Ok(vec![3, 6])
    );
    let instances = image
        .applets
        .iter()
        .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
        .collect();
    let packages: BTreeMap<_, _> = image
        .modified_package_fields()
        .map(|(aid, fields)| (aid.to_vec(), fields))
        .collect();
    let restore = |packages: &BTreeMap<Vec<u8>, Vec<u8>>| {
        restore_with_entropy(&upp, ApduTransport::T0, |_| panic!(), &instances, packages)
    };
    let mut reopened = restore(&packages).unwrap();
    assert_eq!(
        reopened.applets[1].process(&[0x80, 0x40, 9, 1, 2], false),
        Ok(vec![3, 7])
    );
    assert_eq!(reopened.delete_gp_instance(&creator), Err(Error::Conflict));
    let peer = reopened.applets[1].aid().to_vec();
    reopened.delete_gp_instance(&peer).unwrap();
    let library = [0xf0, 0x56, 0x45, 0x53, 0xea];
    let good = &packages[library.as_slice()];
    assert_eq!(&good[2..], [&[7][..], &creator].concat());
    let mut unknown_owner = good.clone();
    *unknown_owner.last_mut().unwrap() = 3;
    let mut missing_array = good.clone();
    missing_array[..2].copy_from_slice(&(-2i16).to_be_bytes());
    for bad in [good[..2].to_vec(), unknown_owner, missing_array] {
        let mut corrupted = packages.clone();
        corrupted.insert(library.to_vec(), bad);
        assert!(matches!(restore(&corrupted), Err(Error::Encoding)));
    }
}
#[test]
fn republishing_a_package_array_preserves_its_original_owner() {
    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/provenance/arithmetic.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/provenance/client.der"
    );
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    let image =
        vesta_profile::install_with_entropy(&upp, vesta_profile::ApduTransport::T0, |_| panic!())
            .unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 37, 0, 2], false),
        Ok(vec![0, 0])
    );
    let restart = |image: &vesta_profile::InstalledProfile| {
        let instances = image
            .applets
            .iter()
            .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
            .collect();
        let packages = image
            .modified_package_fields()
            .map(|(a, data)| (a.to_vec(), data))
            .collect();
        vesta_profile::restore_with_entropy(
            &upp,
            vesta_profile::ApduTransport::T0,
            |_| panic!(),
            &instances,
            &packages,
        )
        .unwrap()
    };
    let mut image = restart(&image);
    assert_eq!(
        image.applets[1].process(&[0x80, 0x41, 0, 0, 2], false),
        Ok(vec![0, 37])
    );
    let creator = image.applets[0].aid().to_vec();
    let publisher = image.applets[1].aid().to_vec();
    assert_eq!(
        image.delete_gp_instance(&creator),
        Err(vesta_profile::Error::Conflict)
    );
    image.delete_gp_instance(&publisher).unwrap();
}

#[test]
fn library_static_object_array_keeps_its_nested_array_after_restore() {
    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/object-array/arithmetic.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/object-array/client.der"
    );
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    let command = |applet: &Applet, ins| applet.process(&[0x80, ins, 37, 0, 2], false);
    assert_eq!(command(&image.applets[0], 0x40), Ok(vec![0, 37]));
    assert_eq!(command(&image.applets[1], 0x41), Ok(vec![0, 37]));
    let instances = image
        .applets
        .iter()
        .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let reopened = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!(),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(command(&reopened.applets[1], 0x41), Ok(vec![0, 37]));
}

#[test]
fn private_library_object_array_survives_restore() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/private-object-array/arithmetic.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/bridge.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der").as_slice(),
    ];
    let upp = with_fixture(&packages.concat());
    let image = install(&upp).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 6, 2], false),
        Ok(vec![3, 1])
    );
    let applet = &image.applets[0];
    let instances = [(applet.aid().to_vec(), applet.modified_fields().unwrap())].into();
    let packages = image
        .modified_package_fields()
        .map(|(a, b)| (a.to_vec(), b))
        .collect();
    let restored = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!("unexpected entropy"),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(
        restored.applets[0].process(&[0x80, 0x40, 8, 1, 2], false),
        Ok(vec![3, 8])
    );
}

#[test]
fn library_static_typed_array_relocates_its_component_at_restore() {
    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/typed-array/arithmetic.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/typed-array/client.der"
    );
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    let command = |applet: &Applet, ins| applet.process(&[0x80, ins, 37, 0, 2], false);
    assert_eq!(command(&image.applets[0], 0x40), Ok(vec![0, 37]));
    assert_eq!(command(&image.applets[1], 0x41), Ok(vec![0, 37]));
    let instances = image
        .applets
        .iter()
        .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
        .collect();
    let packages: std::collections::BTreeMap<_, _> = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let reopened = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!(),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(command(&reopened.applets[1], 0x41), Ok(vec![0, 37]));
    // Both arrays are valid roots in this owner's package. Only one has the
    // component type declared by the exporting library.
    let aid = [0xf0, 0x56, 0x45, 0x53, 0xea];
    let client_aid = [0xf0, 0x56, 0x45, 0x53, 0xec];
    let other = &packages[client_aid.as_slice()][..2];
    let mut wrong_component = packages[aid.as_slice()].clone();
    assert_ne!(&wrong_component[..2], other);
    wrong_component[..2].copy_from_slice(other);
    assert_eq!(
        reopened.restore_package_fields(&aid, &wrong_component),
        Err(vesta_profile::Error::Encoding)
    );
    assert_eq!(command(&reopened.applets[1], 0x41), Ok(vec![0, 37]));
}

#[test]
fn library_static_object_survives_abort_and_restore() {
    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/object-slot/arithmetic.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/object-slot/client.der"
    );
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    let command = |applet: &Applet, ins| applet.process(&[0x80, ins, 37, 0, 2], false);
    assert_eq!(command(&image.applets[0], 0x40), Ok(vec![0, 37]));
    assert_eq!(command(&image.applets[0], 0x42), Ok(vec![0, 37]));
    assert_eq!(command(&image.applets[1], 0x41), Ok(vec![0, 37]));
    let instances = image
        .applets
        .iter()
        .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let reopened = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!(),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(command(&reopened.applets[1], 0x41), Ok(vec![0, 37]));
}

#[test]
fn library_static_plain_object_alias_survives_restore() {
    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/object-slot/arithmetic.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/object-slot/bare.der"
    );
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    let call = |app: &Applet, ins| app.process(&[0x80, ins, 0, 0, 1], false);
    assert_eq!(call(&image.applets[0], 0x40), Ok(vec![1]));
    assert_eq!(call(&image.applets[1], 0x43), Ok(vec![1]));
    assert_eq!(call(&image.applets[0], 0x42), Ok(vec![1]));
    let instances = image
        .applets
        .iter()
        .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let library = image.applets[0].package_aid();
    let mut missing_heap = std::collections::BTreeMap::clone(&packages);
    assert!(missing_heap.remove(library).is_some());
    // The library itself may have a null slot while the instances retain aliases.
    let provider_aid: &[u8] = &[0xf0, 0x56, 0x45, 0x53, 0xea];
    missing_heap.insert(provider_aid.to_vec(), vec![0, 0]);
    assert!(matches!(
        vesta_profile::restore_with_entropy(
            &upp,
            vesta_profile::ApduTransport::T0,
            |_| panic!(),
            &instances,
            &missing_heap
        ),
        Err(vesta_profile::Error::Encoding)
    ));
    let mut reopened = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!(),
        &instances,
        &packages,
    )
    .unwrap();
    for app in &reopened.applets {
        assert_eq!(call(app, 0x41), Ok(vec![1]));
    }
    let owner = reopened.applets[0].aid().to_vec();
    assert_eq!(
        reopened.delete_gp_instance(&owner),
        Err(vesta_profile::Error::Conflict)
    );
}

#[test]
fn library_static_typed_object_uses_the_importing_clients_class_token() {
    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/object-slot/",
                $name,
                ".der"
            )).as_slice()
        };
    }
    for (provider, client) in [
        (fixture!("typed/arithmetic"), fixture!("typed/client")),
        (
            fixture!("interface/arithmetic"),
            fixture!("interface/client"),
        ),
    ] {
        let upp = with_fixture(&[provider, client].concat());
        let image = install(&upp).unwrap();
        let command = |applet: &Applet, ins| applet.process(&[0x80, ins, 37, 0, 2], false);
        assert_eq!(command(&image.applets[0], 0x40), Ok(vec![0, 37]));
        assert_eq!(command(&image.applets[0], 0x42), Ok(vec![0, 37]));
        assert_eq!(command(&image.applets[1], 0x41), Ok(vec![0, 37]));
        let instances = image
            .applets
            .iter()
            .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
            .collect();
        let packages = image
            .modified_package_fields()
            .map(|(aid, data)| (aid.to_vec(), data))
            .collect();
        let reopened = vesta_profile::restore_with_entropy(
            &upp,
            vesta_profile::ApduTransport::T0,
            |_| panic!(),
            &instances,
            &packages,
        )
        .unwrap();
        assert_eq!(command(&reopened.applets[1], 0x41), Ok(vec![0, 37]));
    }
}

#[test]
fn library_static_typed_array_preserves_ordinary_elements_at_restore() {
    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/typed-elements/arithmetic.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/typed-elements/client.der"
    );
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    let image = install(&upp).unwrap();
    let command = |applet: &Applet, ins| applet.process(&[0x80, ins, 37, 0, 2], false);
    assert_eq!(command(&image.applets[0], 0x40), Ok(vec![0, 37]));
    assert_eq!(command(&image.applets[1], 0x41), Ok(vec![0, 37]));
    let instances = image
        .applets
        .iter()
        .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
        .collect();
    let packages: std::collections::BTreeMap<_, _> = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let reopened = vesta_profile::restore_with_entropy(
        &upp,
        vesta_profile::ApduTransport::T0,
        |_| panic!(),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(command(&reopened.applets[1], 0x41), Ok(vec![0, 37]));
    // Both arrays are valid roots in this owner's package. Only one has the
    // component type declared by the exporting library.
    let aid = [0xf0, 0x56, 0x45, 0x53, 0xea];
    let client_aid = [0xf0, 0x56, 0x45, 0x53, 0xec];
    let other = &packages[client_aid.as_slice()][..2];
    let mut wrong_component = packages[aid.as_slice()].clone();
    assert_ne!(&wrong_component[..2], other);
    wrong_component[..2].copy_from_slice(other);
    assert_eq!(
        reopened.restore_package_fields(&aid, &wrong_component),
        Err(vesta_profile::Error::Encoding)
    );
    assert_eq!(command(&reopened.applets[1], 0x41), Ok(vec![0, 37]));
}

#[test]
fn imported_final_static_array_keeps_its_declaring_class() {
    let mut provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/transient/arithmetic.der"
    ).to_vec();
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/transient/client.der"
    );
    // Same reference type and export token, with ACC_FINAL added to its descriptor.
    replace(
        &mut provider,
        &[0, 9, 0, 0, 0, 0, 6],
        &[0, 0x19, 0, 0, 0, 0, 6],
    );
    install(&with_fixture(&provider)).unwrap();
    assert!(matches!(
        install(&with_fixture(&[provider.as_slice(), client].concat())),
        Err(vesta_profile::Error::Encoding)
    ));
}

#[test]
fn transient_library_arrays_preserve_identity_and_clear_at_their_event() {
    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/transient/arithmetic.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/transient/client.der"
    );
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    for event in [1, 2] {
        let image = install(&upp).unwrap();
        let call = |app: &Applet, ins, value| app.process(&[0x80, ins, event, value, 2], false);
        let [creator, peer] = image.applets.as_slice() else {
            panic!()
        };
        assert_eq!(call(creator, 0x40, 37), Ok(vec![event, 37]));
        assert_eq!(call(peer, 0x42, 44), Ok(vec![event, 44]));
        assert_eq!(call(creator, 0x41, 0), Ok(vec![event, 44]));
        let instances = image
            .applets
            .iter()
            .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
            .collect();
        let packages = image
            .modified_package_fields()
            .map(|(aid, bytes)| (aid.to_vec(), bytes))
            .collect();
        let mut reopened = vesta_profile::restore_with_entropy(
            &upp,
            vesta_profile::ApduTransport::T0,
            |_| panic!(),
            &instances,
            &packages,
        )
        .unwrap();
        assert_eq!(call(&reopened.applets[1], 0x41, 0), Ok(vec![event, 0]));
        let sessions: Vec<_> = image
            .applets
            .iter()
            .map(|a| a.suspension_checkpoint().unwrap())
            .collect();
        let sessions: Vec<_> = image
            .applets
            .iter()
            .zip(&sessions)
            .map(|(a, s)| (a.aid(), s.as_slice()))
            .collect();
        // The probe above updated the peer's call count, so reopen again to
        // resume the exact persistent state at suspension.
        reopened = vesta_profile::restore_with_entropy(
            &upp,
            vesta_profile::ApduTransport::T0,
            |_| panic!(),
            &instances,
            &packages,
        )
        .unwrap();
        reopened
            .resume_uicc_session(&sessions, &[], u32::MAX)
            .unwrap();
        assert_eq!(call(&reopened.applets[1], 0x41, 0), Ok(vec![event, 44]));
        creator.clear_deselect_memory();
        assert_eq!(
            call(peer, 0x41, 0),
            Ok(vec![event, if event == 1 { 44 } else { 0 }])
        );
        creator.reset_transient_memory();
        assert_eq!(call(peer, 0x41, 0), Ok(vec![event, 0]));
    }
}

#[test]
fn temporary_resource_view_store_throws_security_exception() {
    let packages = [
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/resource-view/static-field/base.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/bridge.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/javacard/library-static-dependencies/client.der").as_slice(),
    ];
    let image = install(&with_fixture(&packages.concat())).unwrap();
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 6, 2], false),
        Ok(vec![3, 6])
    );
    assert_eq!(
        image.applets[0].process(&[0x80, 0x40, 7, 8, 2], false),
        Ok(vec![3, 8])
    );
}

#[test]
fn transient_reference_array_in_library_keeps_element_identity_until_clear() {
    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/transient-ref/arithmetic.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/transient-ref/client.der"
    );
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    for event in [1, 2] {
        let image = install(&upp).unwrap();
        let call = |app: &Applet, ins| app.process(&[0x80, ins, event, 0, 3], false);
        let [creator, peer] = image.applets.as_slice() else {
            panic!()
        };
        assert_eq!(call(creator, 0x40), Ok(vec![event, 37, 1]));
        assert_eq!(call(peer, 0x41), Ok(vec![event, 37, 0]));
        let instances = image
            .applets
            .iter()
            .map(|a| (a.aid().to_vec(), a.modified_fields().unwrap()))
            .collect();
        let packages = image
            .modified_package_fields()
            .map(|(aid, data)| (aid.to_vec(), data))
            .collect();
        let reopen = || {
            vesta_profile::restore_with_entropy(
                &upp,
                vesta_profile::ApduTransport::T0,
                |_| panic!(),
                &instances,
                &packages,
            )
            .unwrap()
        };
        assert_eq!(call(&reopen().applets[1], 0x41), Ok(vec![event, 0xff, 0]));
        let sessions: Vec<_> = image
            .applets
            .iter()
            .map(|a| a.suspension_checkpoint().unwrap())
            .collect();
        let sessions: Vec<_> = image
            .applets
            .iter()
            .zip(&sessions)
            .map(|(a, s)| (a.aid(), s.as_slice()))
            .collect();
        let mut live = reopen();
        let mut invalid = sessions[0].1.to_vec();
        // JCS1, service flags, package root ID, one Object[] element.
        invalid[7..9].copy_from_slice(&i16::MIN.to_be_bytes());
        let malformed = [(sessions[0].0, invalid.as_slice()), sessions[1]];
        assert!(matches!(
            live.resume_uicc_session(&malformed, &[], u32::MAX),
            Err(vesta_profile::Error::Encoding)
        ));
        live.resume_uicc_session(&sessions, &[], u32::MAX).unwrap();
        assert_eq!(call(&live.applets[0], 0x41), Ok(vec![event, 37, 1]));
        creator.clear_deselect_memory();
        assert_eq!(
            call(peer, 0x41),
            Ok(vec![event, if event == 1 { 37 } else { 0xff }, 0])
        );
        assert_eq!(call(peer, 0x42), Ok(vec![event, 37, 1]));
        assert_eq!(call(peer, 0x43), Ok(vec![event, 0xff, 0]));
    }
}

#[test]
fn transient_reference_array_keeps_existing_object_after_abort() {
    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/transient-ref/arithmetic.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/transient-ref/ordinary/client.der"
    );
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    for event in [1, 2] {
        let image = install(&upp).unwrap();
        let call = |app: &Applet, ins| app.process(&[0x80, ins, event, 0, 3], false);
        let [creator, peer] = image.applets.as_slice() else {
            panic!()
        };
        assert_eq!(call(creator, 0x40), Ok(vec![event, 37, 1]));
        assert_eq!(call(peer, 0x41), Ok(vec![event, 37, 0]));
        assert_eq!(call(peer, 0x42), Ok(vec![event, 37, 1]));
        assert_eq!(call(peer, 0x43), Ok(vec![event, 0, 0]));
    }
}
#[test]
fn transient_reference_array_keeps_peer_store_after_abort_or_commit() {
    let provider = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/transient-ref/arithmetic.der"
    );
    let client = include_bytes!(
        "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/transient-ref/peer/client.der"
    );
    let upp = with_fixture(&[provider.as_slice(), client.as_slice()].concat());
    for (event, ins) in [(1, 0x44), (1, 0x45), (2, 0x44), (2, 0x45)] {
        let mut image = install(&upp).unwrap();
        assert_eq!(
            image.applets[0].process(&[0x80, 0x40, event, 0, 3], false),
            Ok(vec![event, 37, 1])
        );
        let instance_changes = |image: &vesta_profile::InstalledProfile| {
            image
                .applets
                .iter()
                .filter_map(|app| Some((app.aid().to_vec(), app.modified_fields()?)))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let package_changes = |image: &vesta_profile::InstalledProfile| {
            image
                .modified_package_fields()
                .map(|(aid, data)| (aid.to_vec(), data))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let mut instances = instance_changes(&image);
        let mut packages = package_changes(&image);
        image.clear_modified_package_fields();
        for app in &image.applets {
            app.clear_modified();
        }
        let (apps, files) = image.applet_files();
        let session = vesta_profile::AppletSession {
            writable_files: Some(&files),
            basic_channel_applet: Some(0),
            ..vesta_profile::ApduTransport::T0.into()
        };
        let call = |app: &Applet, ins| {
            app.process_with_transport(&[0x80, ins, event, 0, 3], false, session)
                .and_then(|r| r.completion.map(|_| r.data))
        };
        let [creator, peer] = apps else { panic!() };
        assert_eq!(call(creator, ins), Ok(vec![event, 37, 0]));
        assert!(peer.modified_fields().is_some());
        let changed = package_changes(&image);
        assert!(changed.contains_key([0xf0, 0x56, 0x45, 0x53, 0xec].as_slice()));
        instances.extend(instance_changes(&image));
        packages.extend(changed);
        let checkpoints: Vec<_> = image
            .applets
            .iter()
            .map(|app| app.suspension_checkpoint().unwrap())
            .collect();
        let sessions: Vec<_> = image
            .applets
            .iter()
            .zip(&checkpoints)
            .map(|(app, checkpoint)| (app.aid(), checkpoint.as_slice()))
            .collect();
        let reopen = || {
            vesta_profile::restore_with_entropy(
                &upp,
                vesta_profile::ApduTransport::T0,
                |_| panic!(),
                &instances,
                &packages,
            )
            .unwrap()
        };
        let read = |image: &vesta_profile::InstalledProfile| {
            image.applets[1].process(&[0x80, 0x41, event, 0, 3], false)
        };
        let cold = reopen();
        assert_eq!(read(&cold), Ok(vec![event, 255, 0]));
        let mut resumed = reopen();
        resumed
            .resume_uicc_session(&sessions, &[], u32::MAX)
            .unwrap();
        assert_eq!(read(&resumed), Ok(vec![event, 37, 1]));
        assert_eq!(read(&image), Ok(vec![event, 37, 1]));
    }
}

#[test]
fn ordinary_interface_call_and_instanceof_check_the_owner_independently() {
    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../vesta-testkit/fixtures/javacard/library-static-dependencies/mutable-array/object-slot/interface/",
                $name, ".der"
            )).as_slice()
        };
    }
    let image = install(&with_fixture(
        &[
            fixture!("arithmetic"),
            fixture!("client"),
            fixture!("observer"),
        ]
        .concat(),
    ))
    .unwrap();
    let [owner, _, observer] = image.applets.as_slice() else {
        panic!("expected two client instances and one observer");
    };
    let command = |app: &Applet, ins| app.process(&[0x80, ins, 37, 0, 2], false);
    assert_eq!(command(observer, 0x42), Ok(vec![0, 0]));
    assert_eq!(command(owner, 0x40), Ok(vec![0, 37]));
    assert_eq!(command(observer, 0x41), Ok(vec![0xff, 0xff]));
    assert_eq!(command(observer, 0x42), Ok(vec![0xff, 0xff]));
    assert_eq!(command(observer, 0x40), Ok(vec![0, 17]));
    assert_eq!(command(observer, 0x41), Ok(vec![0, 17]));
    assert_eq!(command(observer, 0x42), Ok(vec![0, 1]));
}

fn shared_array_package() -> Vec<u8> {
    let pes = [
        include_bytes!("fixtures/shared-globals/globalapi.der").as_slice(),
        include_bytes!("fixtures/shared-globals/globalreceiver.der"),
        include_bytes!("fixtures/shared-globals/globalsender.der"),
    ]
    .concat();
    with_fixture(&pes)
}

fn call_array_service(
    image: &mut vesta_profile::InstalledProfile,
    sibling: bool,
    ins: u8,
    p1: u8,
) -> Vec<u8> {
    use vesta_profile::{ApduTransport, AppletSession};
    let (peers, files) = image.applet_files();
    let [receiver, other_receiver, sender] = peers else {
        panic!("expected two receivers and a sender")
    };
    let caller = if sibling { other_receiver } else { sender };
    let session = AppletSession {
        writable_files: Some(&files),
        ..ApduTransport::T0.into()
    };
    let mut raw = vec![0x80, ins, p1, 0, receiver.aid().len() as u8];
    raw.extend(receiver.aid());
    raw.push(2);
    let result = caller.process_with_transport(&raw, false, session).unwrap();
    assert_eq!(result.completion, Ok(()));
    result.data
}

#[test]
fn shareable_call_exchanges_global_arrays_across_packages() {
    let mut image = install(&shared_array_package()).unwrap();
    assert_eq!(call_array_service(&mut image, false, 0x40, 23), [42, 42]);
    for app in &image.applets {
        app.reset_transient_memory();
    }
    assert_eq!(call_array_service(&mut image, false, 0x40, 23), [42, 42]);
}

#[test]
fn sibling_shareable_mutates_the_callers_private_array() {
    let package = shared_array_package();
    let mut image = vesta_profile::install_with_entropy(
        &package,
        vesta_profile::ApduTransport::T0,
        |_| panic!(),
    )
    .unwrap();
    assert_eq!(call_array_service(&mut image, true, 0x40, 23), [42, 42]);
    assert_eq!(call_array_service(&mut image, true, 0x44, 23), [42, 19]);
    assert_eq!(call_array_service(&mut image, true, 0x45, 0), [1]);
    assert_eq!(call_array_service(&mut image, true, 0x45, 0), [2]);
    assert!(call_array_service(&mut image, true, 0x46, 0).is_empty());
    let instances = image
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, snapshot)| (aid.to_vec(), snapshot))
        .collect();
    let mut reopened = vesta_profile::restore_with_entropy(
        &package,
        vesta_profile::ApduTransport::T0,
        |_| panic!(),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(call_array_service(&mut reopened, true, 0x45, 0), [3]);
}

#[test]
fn shareable_abort_clears_private_references_in_both_frames() {
    assert!(call_array_service(
        &mut install(&shared_array_package()).unwrap(),
        false,
        0x41,
        0
    )
    .is_empty());
}

#[test]
fn shareable_reports_the_lifetime_of_foreign_transient_arrays() {
    let mut image = install(&shared_array_package()).unwrap();
    for event in [1, 2] {
        assert_eq!(call_array_service(&mut image, false, 0x42, event), [event]);
    }
}

#[test]
fn shareable_returning_a_global_array_releases_the_callers_heap() {
    let mut image = install(&shared_array_package()).unwrap();
    assert!(call_array_service(&mut image, false, 0x43, 0).is_empty());
    for app in &image.applets {
        app.suspension_checkpoint().unwrap();
    }
}

#[test]
fn applet_base_methods_use_the_declared_invocation_kind() {
    let upp = with_fixture(include_bytes!("fixtures/applet-calls.der"));
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    assert_eq!(
        app.process(&[0x80, 1, 0, 0, 2], false),
        Ok(vec![0x6a, 0x81])
    );
    assert_eq!(app.process(&[0x80, 2, 0, 0, 1], false), Ok(vec![42]));
    assert_eq!(app.process(&[0x80, 3, 0, 0, 1], false), Ok(vec![3]));
    assert_eq!(app.process(&[0x80, 5, 0, 0, 1], false), Ok(vec![1]));
    assert_eq!(app.process(&[0x80, 6, 0, 0], false), Err(0x6333));
}

fn framework_calls_profile() -> Vec<u8> {
    with_fixture(
        &[
            include_bytes!("fixtures/framework-library/library.der").as_slice(),
            include_bytes!("fixtures/framework-library/bridge.der"),
            include_bytes!("fixtures/framework-library/client.der"),
            include_bytes!("fixtures/applet-calls.der"),
        ]
        .concat(),
    )
}

fn assert_framework_reply(app: &Applet, ins: u8, expected: u16) {
    assert_eq!(
        app.process(&[0x80, ins, 0, 0, 2], false),
        Ok(expected.to_be_bytes().to_vec()),
        "INS {ins}"
    );
}

#[test]
fn library_frames_use_the_callers_apdu_and_exception_context() {
    let image = install(&framework_calls_profile()).unwrap();
    let client = &image.applets[0];
    assert_framework_reply(client, 3, 0x6281); // ISOException.throwIt and getReason
    assert_framework_reply(client, 4, 0x6254); // a library catch reached via a second library
    assert_framework_reply(client, 6, 2); // instanceof on a framework reference array
    assert_framework_reply(client, 10, 0x6234); // a library-private catch type
    assert_framework_reply(client, 12, 0x6301); // applet override of getReason
    assert_framework_reply(client, 15, 23); // ordinary virtual call on Applet
}

#[test]
fn library_transactions_and_private_object_types_survive_restore() {
    let upp = framework_calls_profile();
    let transport = vesta_profile::ApduTransport::T0;
    let image = vesta_profile::install_with_entropy(&upp, transport, |_| panic!()).unwrap();
    let client = &image.applets[0];
    assert_framework_reply(client, 1, 0); // abort
    assert_framework_reply(client, 2, 0x3142); // commit
    assert_framework_reply(client, 8, 0x4567); // construct a package-visible subclass
    assert_framework_reply(client, 11, 0x4567); // cast and dispatch through the public base
    assert_framework_reply(client, 13, 0x4568); // return a covariant array of the private type

    let instances = image
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let restored =
        vesta_profile::restore_with_entropy(&upp, transport, |_| panic!(), &instances, &packages)
            .unwrap();
    let client = &restored.applets[0];
    assert_framework_reply(client, 5, 0x3142);
    assert_framework_reply(client, 9, 0x4567);
    assert_framework_reply(client, 14, 0x4568);
}

#[test]
fn library_shareable_lookup_invokes_the_server_getter() {
    let mut image = install(&framework_calls_profile()).unwrap();
    let (applets, files) = image.applet_files();
    let [client, server] = applets else {
        panic!("expected the framework client and server")
    };
    let mut request = vec![0x80, 7, 0, 0, server.aid().len() as u8];
    request.extend_from_slice(server.aid());
    request.push(2);
    let session = vesta_profile::AppletSession {
        writable_files: Some(&files),
        ..vesta_profile::ApduTransport::T0.into()
    };
    let response = client
        .process_with_transport(&request, false, session)
        .unwrap();
    assert_eq!(response.completion, Ok(()));
    assert_eq!(response.data, [0, 1]);
    assert_eq!(server.process(&[0x80, 4, 0, 0, 1], false), Ok(vec![37]));
}

#[test]
fn stripped_applet_installers_select_separate_receivers_and_share_statics() {
    use vesta_profile::{restore_with_entropy, ApduTransport};

    let mut pe = include_bytes!("../../vesta-testkit/fixtures/javacard/siblings.der").to_vec();
    // This PE uses long-form DER lengths for PE-Application, app-LoadBlock
    // and loadBlockObject. Leave the original CAP Directory intact (§6.3).
    for (offset, tag) in [(0, 0xa8), (11, 0xa1), (22, 0xc4)] {
        assert_eq!(pe[offset..offset + 2], [tag, 0x82]);
    }
    let mut component = 26;
    loop {
        let length = usize::from(u16::from_be_bytes([pe[component + 1], pe[component + 2]])) + 3;
        if pe[component] == 11 {
            pe.drain(component..component + length);
            for offset in [2, 13, 24] {
                let size = u16::from_be_bytes([pe[offset], pe[offset + 1]]) - length as u16;
                pe[offset..offset + 2].copy_from_slice(&size.to_be_bytes());
            }
            break;
        }
        component += length;
    }
    let upp = with_fixture(&pe);
    let image = install(&upp).unwrap();
    let [first, second] = image.applets.as_slice() else {
        panic!("expected both installed siblings")
    };
    assert_eq!(
        first.process(&[0x80, 0x40, 0x12, 0x34, 4], false).unwrap(),
        [1, 1, 0x12, 0x34]
    );
    assert_eq!(
        second.process(&[0x80, 0x42, 0, 0, 5], false).unwrap(),
        [2, 0x12, 1, 0x12, 0x34]
    );
    let instances = image
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let restored = restore_with_entropy(
        &upp,
        ApduTransport::T0,
        |_| panic!("unused entropy"),
        &instances,
        &packages,
    )
    .unwrap();
    assert_eq!(
        restored.applets[1]
            .process(&[0x80, 0x41, 0, 0, 5], false)
            .unwrap(),
        [2, 0x12, 1, 0x12, 0x34]
    );
}

#[test]
fn recovery_releases_each_snapshot_before_reading_the_next() {
    use std::cell::{RefCell, RefMut};
    use vesta_profile::{install_with_entropy, relink_profile, ApduTransport, Error};

    // A single scratch buffer backs every read, including the shared package.
    struct Snapshot<'a>(RefMut<'a, Vec<u8>>);
    impl AsRef<[u8]> for Snapshot<'_> {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    let upp = package();
    let transport = ApduTransport::T0;
    let image = install_with_entropy(&upp, transport, |_| panic!("unexpected entropy")).unwrap();
    image.applets[1]
        .process(&[0x80, 0x46, 0x73, 0xd1], false)
        .unwrap();
    let instances = image
        .applets
        .iter()
        .map(|app| (app.aid().to_vec(), app.modified_fields().unwrap()))
        .collect();
    let packages = image
        .modified_package_fields()
        .map(|(aid, fields)| (aid.to_vec(), fields))
        .collect();
    let scratch = RefCell::new(Vec::new());
    // Fail each read in turn, then verify a fresh relink recovers both instances.
    for limit in 0..=3 {
        let mut requests = 0;
        let result = relink_profile(&upp, transport.into(), |_| panic!("installer repeated"))
            .unwrap()
            .restore_applet_state_from(transport, &instances, &packages, &[], |_, fields| {
                let mut buf = scratch.try_borrow_mut().expect("snapshot still in use");
                requests += 1;
                if requests > limit {
                    return Err(Error::InsufficientMemory);
                }
                buf.clone_from(fields);
                Ok(Snapshot(buf))
            });
        if limit < 3 {
            assert_eq!(result.err(), Some(Error::InsufficientMemory));
            assert_eq!(requests, limit + 1);
        } else {
            assert_eq!(requests, 3);
            for (i, app) in result.unwrap().applets.iter().enumerate() {
                assert_eq!(read(app), [0x73, 0xd1, 0xff, 0xd1, 0, 2, (i + 1) as u8]);
            }
        }
    }
}
