//! Operator-independent CAP variants with source-defined APDU and recovery oracles.
//! Tests the Profile runtime, not BPP transport or SQLite recovery.
use std::{collections::BTreeMap, path::Path, process::Command};
use vesta_profile::{
    apdu::tlv, install_with_entropy, restore_with_entropy, ApduTransport, Applet, InstalledProfile,
};

const PROGRAMS: &[&str] = &["static-fields", "static-int", "static-arrays", "helper"];
const SELECTORS: &[(&str, &[&str])] = &[
    ("VESTA_CASE_PROGRAM", PROGRAMS),
    ("VESTA_CASE_DESCRIPTOR", &["present", "stripped"]),
    ("VESTA_CASE_TRANSPORT", &["t0", "t1"]),
    ("VESTA_CASE_TRANSACTION", &["commit", "abort"]),
];

fn cases(values: Vec<Option<String>>) -> Vec<Vec<String>> {
    assert_eq!(values.len(), SELECTORS.len());
    if values.iter().all(Option::is_none) {
        let mut rows = vec![Vec::new()];
        for (_, options) in SELECTORS {
            rows = rows
                .iter()
                .flat_map(|row| {
                    options.iter().map(move |value| {
                        let mut next = row.clone();
                        next.push((*value).to_owned());
                        next
                    })
                })
                .collect();
        }
        return rows;
    }
    assert!(
        values.iter().all(Option::is_some),
        "supply all four VESTA_CASE_* selectors or none"
    );
    let row: Vec<_> = values.into_iter().map(Option::unwrap).collect();
    for ((name, options), value) in SELECTORS.iter().zip(&row) {
        assert!(options.contains(&value.as_str()), "invalid {name}={value}");
    }
    vec![row]
}

fn fixture(program: &str) -> &'static [u8] {
    match program {
        "static-fields" => include_bytes!("../fixtures/javacard/static-fields.der"),
        "static-int" => include_bytes!("../fixtures/javacard/static-int.der"),
        "static-arrays" => include_bytes!("../fixtures/javacard/static-arrays.der"),
        "helper" => include_bytes!("../fixtures/javacard/helper.der"),
        _ => panic!("unknown program {program}"),
    }
}

// Limited to the one-byte tags of the known PE-Application fixtures.
fn take<'a>(input: &mut &'a [u8], wanted: u8) -> &'a [u8] {
    assert_eq!(input[0], wanted);
    let first = input[1];
    let (start, len) = if first < 128 {
        (2, usize::from(first))
    } else {
        let words = usize::from(first & 127);
        assert!((1..=std::mem::size_of::<usize>()).contains(&words));
        let len = input[2..2 + words]
            .iter()
            .fold(0usize, |n, byte| (n << 8) | usize::from(*byte));
        (2 + words, len)
    };
    let (value, rest) = input[start..].split_at(len);
    *input = rest;
    value
}

fn components(mut cap: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut result = Vec::new();
    while !cap.is_empty() {
        let tag = cap[0];
        assert!(
            (1..=12).contains(&tag),
            "fixture requires a new CAP decoder"
        );
        let len = usize::from(u16::from_be_bytes([cap[1], cap[2]]));
        let (value, rest) = cap[3..].split_at(len);
        result.push((tag, value.to_vec()));
        cap = rest;
    }
    result
}

fn cap_in(pe: &[u8]) -> &[u8] {
    let mut input = pe;
    let mut app = take(&mut input, 0xa8);
    assert!(input.is_empty());
    take(&mut app, 0xa0);
    let mut load = take(&mut app, 0xa1);
    take(&mut load, 0x4f);
    let cap = take(&mut load, 0xc4);
    assert!(load.is_empty());
    cap
}

fn strip_descriptor(pe: &[u8]) -> Vec<u8> {
    // JCVM compact format sections 6.6 and 6.14: omit Descriptor and zero its
    // Directory size. All bytecode, references and instance parameters remain.
    let mut input = pe;
    let mut app = take(&mut input, 0xa8);
    assert!(input.is_empty());
    let header = take(&mut app, 0xa0);
    let mut load = take(&mut app, 0xa1);
    let aid = take(&mut load, 0x4f);
    let cap = take(&mut load, 0xc4);
    assert!(load.is_empty());
    let parsed = components(cap);
    assert_eq!(parsed.iter().filter(|(tag, _)| *tag == 11).count(), 1);
    assert_eq!(parsed.iter().filter(|(tag, _)| *tag == 2).count(), 1);
    let mut stripped = Vec::new();
    for (tag, mut value) in parsed {
        if tag == 11 {
            continue;
        }
        if tag == 2 {
            value[20..22].fill(0);
        }
        stripped.push(tag);
        stripped.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        stripped.extend(value);
    }
    let mut new_load = tlv(0x4f, aid);
    new_load.extend(tlv(0xc4, &stripped));
    let mut new_app = tlv(0xa0, header);
    new_app.extend(tlv(0xa1, &new_load));
    new_app.extend(app);
    tlv(0xa8, &new_app)
}

fn base_profile() -> Vec<u8> {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let output = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .expect("unzip required for the public TS.48 fixture");
    assert!(output.status.success(), "{:?}", output.stderr);
    output.stdout
}

fn package(base: &[u8], pe: &[u8], descriptor: &str) -> Vec<u8> {
    let mut upp = base.to_vec();
    let end = upp.split_off(upp.len() - 9);
    assert_eq!(end[0], 0xaa, "expected public fixture PE-End");
    match descriptor {
        "present" => upp.extend(pe),
        "stripped" => upp.extend(strip_descriptor(pe)),
        _ => panic!("unknown descriptor {descriptor}"),
    }
    upp.extend(end);
    upp
}

fn send(app: &Applet, transport: ApduTransport, command: &[u8]) -> Vec<u8> {
    let response = app
        .process_with_transport(command, false, transport)
        .unwrap();
    assert_eq!(response.completion, Ok(()), "{command:02x?}");
    response.data
}

fn read(image: &InstalledProfile, program: &str, transport: ApduTransport) -> Vec<Vec<u8>> {
    let (ins, len) = match program {
        "static-fields" => (0x45, 7),
        "static-int" => (0x40, 8),
        "static-arrays" => (0x40, 5),
        "helper" => (0x40, 2),
        _ => unreachable!(),
    };
    image
        .applets
        .iter()
        .map(|app| send(app, transport, &[0x80, ins, 0, 0, len]))
        .collect()
}

fn initial(program: &str, instances: usize) -> Vec<Vec<u8>> {
    (1..=instances)
        .map(|ordinal| match program {
            // Oracles come from the fixture Java sources, not simulator snapshots.
            "static-fields" => vec![0x80, 1, 0xff, 0xdb, 1, 2, ordinal as u8],
            "static-int" => vec![0x80, 1, 0, 2, 0, 0, 0, 0],
            "static-arrays" => vec![0x91, 0x81, 0x23, 0, 1],
            "helper" => vec![0x12, 0x34],
            _ => unreachable!(),
        })
        .collect()
}

fn changed(program: &str, instances: usize, second: bool) -> Vec<Vec<u8>> {
    (1..=instances)
        .map(|ordinal| match (program, second) {
            ("static-fields", false) => vec![0x12, 0x34, 0, 0x34, 0, 2, ordinal as u8],
            ("static-fields", true) => vec![0x56, 0x78, 0, 0x78, 1, 2, ordinal as u8],
            ("static-int", false) => vec![0, 2, 0x80, 1, 0x80, 1, 0, 2],
            ("static-int", true) => vec![0x80, 1, 0, 2, 0, 2, 0x80, 1],
            ("static-arrays", false) => vec![0x12, 0x12, 0x34, 1, 1],
            ("static-arrays", true) => vec![0x56, 0x56, 0x78, 1, 1],
            ("helper", false) => vec![0x23, 0x45],
            ("helper", true) => vec![0x56, 0x78],
            _ => unreachable!(),
        })
        .collect()
}

fn write(
    image: &InstalledProfile,
    program: &str,
    transport: ApduTransport,
    abort: bool,
    second: bool,
) {
    let (p1, p2) = if second { (0x56, 0x78) } else { (0x12, 0x34) };
    let (p1, p2) = if program == "helper" && !second {
        (0x23, 0x45)
    } else {
        (p1, p2)
    };
    let command = match program {
        "static-fields" => [0x80, if abort { 0x47 } else { 0x46 }, p1, p2],
        "static-int" => [0x80, 0x41, u8::from(abort), 0],
        "static-arrays" | "helper" => [0x80, if abort { 0x42 } else { 0x41 }, p1, p2],
        _ => unreachable!(),
    };
    // Write through the last instance and read shared state through every one.
    assert!(send(image.applets.last().unwrap(), transport, &command).is_empty());
}

#[derive(Default)]
struct Snapshots {
    instances: BTreeMap<Vec<u8>, Vec<u8>>,
    packages: BTreeMap<Vec<u8>, Vec<u8>>,
}
impl Snapshots {
    fn capture(&mut self, image: &InstalledProfile) {
        for app in &image.applets {
            if let Some(data) = app.modified_fields() {
                self.instances.insert(app.aid().to_vec(), data);
            }
        }
        self.packages.extend(
            image
                .modified_package_fields()
                .map(|(aid, data)| (aid.to_vec(), data)),
        );
    }
    fn restore(&self, upp: &[u8], transport: ApduTransport) -> InstalledProfile {
        restore_with_entropy(
            upp,
            transport,
            |_| panic!("fixture must not request entropy"),
            &self.instances,
            &self.packages,
        )
        .unwrap()
    }
}

fn run_case(base: &[u8], row: &[String]) {
    let [program, descriptor, wire, transaction] = row else {
        panic!("four selectors required")
    };
    let transport = match wire.as_str() {
        "t0" => ApduTransport::T0,
        "t1" => ApduTransport::T1 {
            nad: 0,
            ifsc: 32,
            ifsd: 254,
        },
        _ => unreachable!(),
    };
    let upp = package(base, fixture(program), descriptor);
    let install = || {
        install_with_entropy(&upp, transport, |_| {
            panic!("fixture must not request entropy")
        })
        .unwrap()
    };
    let image = install();
    let instances = 2;
    assert_eq!(image.applets.len(), instances);
    assert_eq!(image.load_files().count(), 1);
    assert_eq!(
        read(&image, program, transport),
        initial(program, instances)
    );
    let mut snapshots = Snapshots::default();
    snapshots.capture(&image);
    write(&image, program, transport, transaction == "abort", false);
    let expected = if transaction == "abort" {
        initial(program, instances)
    } else {
        changed(program, instances, false)
    };
    assert_eq!(read(&image, program, transport), expected);
    snapshots.capture(&image);
    let first = snapshots.restore(&upp, transport);
    assert_eq!(read(&first, program, transport), expected);
    assert_eq!(first.iccid, image.iccid);
    assert_eq!(first.files.len(), image.files.len());
    for (original, recovered) in image.files.iter().zip(&first.files) {
        assert_eq!(
            (original.fid, &original.data),
            (recovered.fid, &recovered.data)
        );
    }
    // StaticFields' instance count and ordinals also detect installer reruns.
    assert_eq!(
        read(&install(), program, transport),
        initial(program, instances)
    );
    if transaction == "abort" {
        write(&first, program, transport, false, false);
        assert_eq!(
            read(&first, program, transport),
            changed(program, instances, false)
        );
    }
    write(&first, program, transport, false, true);
    assert_eq!(
        read(&first, program, transport),
        changed(program, instances, true)
    );
    snapshots.capture(&first);
    let second = snapshots.restore(&upp, transport);
    assert_eq!(
        read(&second, program, transport),
        changed(program, instances, true)
    );
    write(&second, program, transport, true, false);
    assert_eq!(
        read(&second, program, transport),
        changed(program, instances, true)
    );
}

#[test]
fn generated_profile_lifecycle() {
    let values = SELECTORS
        .iter()
        .map(|(name, _)| match std::env::var(name) {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => panic!("invalid {name}: {error}"),
        })
        .collect();
    let base = base_profile();
    for row in cases(values) {
        eprintln!("CONFORMANCE_CASE {}", row.join("/"));
        run_case(&base, &row);
    }
}

#[test]
fn toolkit_exception_subclass_survives_installation_and_restore_without_descriptor() {
    let base = base_profile();
    let pe = include_bytes!("../fixtures/javacard/toolkit-exception.der");
    let transport = ApduTransport::T1 {
        nad: 0,
        ifsc: 32,
        ifsd: 254,
    };
    for descriptor in ["present", "stripped"] {
        let upp = package(&base, pe, descriptor);
        let image = install_with_entropy(&upp, transport, |_| panic!("unexpected entropy request"))
            .unwrap_or_else(|err| panic!("Descriptor {descriptor}: {err:?}"));
        let [app] = image.applets.as_slice() else {
            panic!("expected one installed ToolkitExceptionApplet");
        };
        let command = |app: &Applet, ins, p1, p2| send(app, transport, &[0x80, ins, p1, p2, 6]);
        assert_eq!(command(app, 0x40, 0, 0), [0x13, 0x57, 0x24, 0x68, 0x7e, 1]);
        assert_eq!(
            command(app, 0x41, 0xfe, 0xdc),
            [0xfe, 0xdc, 0x24, 0x68, 0x7e, 1]
        );
        // The applet catches and rethrows the subclass, then reads its own marker field.
        let expected = [0xfe, 0xdc, 0x80, 0, 0x7e, 1];
        assert_eq!(command(app, 0x42, 0x80, 0), expected);
        assert_eq!(command(app, 0x43, 0xff, 0xff), expected);
        let mut snapshots = Snapshots::default();
        snapshots.capture(&image);
        let restored = snapshots.restore(&upp, transport);
        assert_eq!(command(&restored.applets[0], 0x40, 0, 0), expected);
    }
}

#[test]
fn descriptor_transform_preserves_executable_components() {
    for program in PROGRAMS {
        let original = components(cap_in(fixture(program)));
        let stripped = strip_descriptor(fixture(program));
        let actual = components(cap_in(&stripped));
        let expected: Vec<_> = original
            .into_iter()
            .filter_map(|(tag, mut value)| {
                if tag == 11 {
                    return None;
                }
                if tag == 2 {
                    value[20..22].fill(0);
                }
                Some((tag, value))
            })
            .collect();
        assert_eq!(actual, expected, "{program}");
        let mut before = fixture(program);
        let mut before = take(&mut before, 0xa8);
        take(&mut before, 0xa0);
        take(&mut before, 0xa1);
        let mut after = stripped.as_slice();
        let mut after = take(&mut after, 0xa8);
        take(&mut after, 0xa0);
        take(&mut after, 0xa1);
        assert_eq!(before, after, "instance parameters changed");
    }
}

#[test]
fn matrix_selectors_reject_missing_or_unknown_values() {
    assert_eq!(cases(vec![None; 4]).len(), 32);
    assert_eq!(
        cases(vec![
            Some("helper".into()),
            Some("stripped".into()),
            Some("t0".into()),
            Some("commit".into())
        ])
        .len(),
        1
    );
    assert!(
        std::panic::catch_unwind(|| cases(vec![Some("helper".into()), None, None, None])).is_err()
    );
    assert!(std::panic::catch_unwind(|| cases(vec![
        Some("helper".into()),
        Some("stripped".into()),
        Some("typo".into()),
        Some("abort".into())
    ]))
    .is_err());
}
