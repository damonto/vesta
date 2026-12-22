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
        "../../vesta-testkit/fixtures/javacard/persistent-array.der"
    ));
    upp.extend(end);
    upp
}

fn read(app: &Applet) -> Vec<u8> {
    app.process(&[0x80, 0x60, 0, 0, 4], false).unwrap()
}

#[test]
fn persistent_array_preserves_aliases_transactions_and_recovery() {
    let upp = package();
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    assert_eq!(read(app), [0x11, 0x22, 0x33, 0x44]);
    assert_eq!(
        app.process(&[0x80, 0x75, 0, 0, 8], false),
        Ok([0x7f, 0xff].repeat(4))
    );
    assert_eq!(read(app), [0x11, 0x22, 0x33, 0x44]);
    // More than 32767 bytes remain even after the command allocates 32767.
    for memory_type in 0..=2 {
        assert_eq!(
            app.process(&[0x80, 0x6f, memory_type, 0, 2], false),
            Ok(vec![0x7f, 0xff])
        );
    }
    assert_eq!(app.process(&[0x80, 0x6f, 3, 0, 2], false), Err(1));
    assert!(app.modified_fields().is_none());
    app.process(&[0x80, 0x61, 0, 0, 4, 0x7f, 0x80, 0xa5, 0xfe], false)
        .unwrap();
    assert_eq!(read(app), [0x7f, 0x80, 0xa5, 0xfe]);
    assert!(app.modified_fields().is_some());
    app.clear_modified();
    app.process(&[0x80, 0x62, 0xee, 0], false).unwrap();
    assert_eq!(read(app), [0x7f, 0x80, 0xa5, 0xfe]);
    assert!(app.modified_fields().is_none());
    app.process(&[0x80, 0x63, 0x19, 0], false).unwrap();
    let snapshot = app.modified_fields().unwrap();
    drop(image);

    let reopened = install(&upp).unwrap();
    let app = &reopened.applets[0];
    app.restore_fields(&snapshot).unwrap();
    assert_eq!(read(app), [0x19, 0x80, 0xa5, 0xfe]);
    assert!(app.modified_fields().is_none());

    // A damaged database record must not partially overwrite the live image.
    app.process(&[0x80, 0x63, 0x33, 0], false).unwrap();
    assert!(app.restore_fields(&snapshot[..snapshot.len() - 1]).is_err());
    assert_eq!(read(app), [0x33, 0x80, 0xa5, 0xfe]);
    assert!(app.modified_fields().is_some());

    // Copy between separate heap arrays and persist both field bindings.
    app.process(&[0x80, 0x64, 0x55, 0], false).unwrap();
    let snapshot = app.modified_fields().unwrap();
    let previous = [0x33, 0x80, 0xa5, 0xfe];
    let replacement = [0x55, 0x80, 0xa5, 0xfe];
    let expected = [previous, replacement].concat();
    let read_both = [0x80, 0x65, 0, 0, 8];
    assert_eq!(app.process(&read_both, false).unwrap(), expected);
    drop(reopened);
    let reopened = install(&upp).unwrap();
    let app = &reopened.applets[0];
    app.restore_fields(&snapshot).unwrap();
    assert_eq!(app.process(&read_both, false).unwrap(), expected);
    assert!(app.modified_fields().is_none());
    for ins in [0x66, 0x67, 0x68, 0x6a, 0x6a, 0x6a] {
        assert_eq!(app.process(&[0x80, ins, 0, 0], false), Ok(vec![]));
    }
    assert_eq!(
        app.process(&[0x80, 0x69, 0xcc, 0, 4], false),
        Ok(vec![0x55, 0xcc, 0xa5, 0xfe])
    );
    let snapshot = app.modified_fields().unwrap();
    let restored = install(&upp).unwrap();
    restored.applets[0].restore_fields(&snapshot).unwrap();
    assert_eq!(
        restored.applets[0].process(&read_both, false).unwrap(),
        [0x33, 0x80, 0xa5, 0xfe, 0x55, 0xcc, 0xa5, 0xfe]
    );
}

#[test]
fn transient_array_references_survive_reset_and_their_contents_follow_clear_events() {
    let upp = package();
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    app.process(&[0x80, 0x6b, 0, 0], false).unwrap();
    let saved = app.modified_fields().unwrap();
    assert!(saved.starts_with(b"JCH1"));
    app.clear_modified();
    app.process(&[0x80, 0x6e, 0, 0], false).unwrap();
    app.process(&[0x80, 0x6d, 0xab, 0xcd], false).unwrap();
    let read = [0x80, 0x6c, 0, 0, 4];
    assert_eq!(app.process(&read, false).unwrap(), [1, 2, 0xab, 0xcd]);
    assert!(app.modified_fields().is_none());
    // A persistent change serializes the heap while both transient arrays are live.
    app.process(&[0x80, 0x63, 0x7e, 0], false).unwrap();
    let snapshot = app.modified_fields().unwrap();
    let reopened = install(&upp).unwrap();
    let restored = &reopened.applets[0];
    restored.restore_fields(&snapshot).unwrap();
    assert_eq!(restored.process(&read, false).unwrap(), [1, 2, 0, 0]);
    app.deselect(0);
    assert_eq!(app.process(&read, false).unwrap(), [1, 2, 0xab, 0]);
    app.reset_transient_memory();
    assert_eq!(app.process(&read, false).unwrap(), [1, 2, 0, 0]);
}

#[test]
fn short_arrays_count_elements_and_restore_atomic_writes() {
    let upp = package();
    let image = install(&upp).unwrap();
    let app = &image.applets[0];
    let read = [0x80, 0x71, 0, 0, 6];
    for ins in [0x70, 0x72, 0x74] {
        app.process(&[0x80, ins, 0, 0], false).unwrap();
    }
    let expected = [0x80, 1, 0, 1, 0xff, 0xf6];
    assert_eq!(app.process(&read, false).unwrap(), expected);
    let snapshot = app.modified_fields().unwrap();
    assert!(snapshot.starts_with(b"JCH1"));
    let reopened = install(&upp).unwrap();
    let restored = &reopened.applets[0];
    restored.restore_fields(&snapshot).unwrap();
    assert_eq!(restored.process(&read, false).unwrap(), expected);
    // The five array reference slots precede the array count in this fixture.
    let mut malformed = snapshot.clone();
    let refs = &snapshot[4..14];
    let mut offset = 16;
    for index in 1u16..=2 {
        let size = u16::from_be_bytes([snapshot[offset + 1], snapshot[offset + 2]]) as usize;
        if snapshot[offset] == 0x80 {
            assert!(refs.as_chunks::<2>().0.contains(&index.to_be_bytes()));
            malformed[offset] = 0; // A short[] field would now refer to a byte[].
            break;
        }
        offset += 3 + size;
    }
    assert_ne!(snapshot, malformed);
    assert!(restored.restore_fields(&malformed).is_err());
    assert_eq!(restored.process(&read, false).unwrap(), expected);
    assert!(restored.modified_fields().is_none());
    restored.process(&[0x80, 0x73, 0, 0], false).unwrap();
    assert_eq!(
        restored.process(&read, false).unwrap(),
        [0x80, 1, 0, 0, 0, 0]
    );
    restored.deselect(0);
    assert_eq!(restored.process(&read, false).unwrap(), [0; 6]);
}
