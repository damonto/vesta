//! A PE's diagnostic label must not become its internal object identity.
use std::collections::BTreeMap;
use vesta_profile::{
    interpret_with_entropy, restore_with_gp_records, ApduTransport, Error, PeStatus,
};

const ORIGINALS: [&[u8]; 4] = [
    include_bytes!("../../vesta-testkit/fixtures/tca/8.2.4.13-v3.der"),
    include_bytes!("../../vesta-testkit/fixtures/tca/8.2.4.14-v3.der"),
    include_bytes!("../../vesta-testkit/fixtures/tca/8.2.4.15-v3.der"),
    include_bytes!("../../vesta-testkit/fixtures/tca/8.2.4.20-v3.der"),
];

fn entropy(out: &mut [u8]) -> Result<(), vesta_profile::EntropyUnavailable> {
    out.fill(0x42);
    Ok(())
}

fn install(input: &[u8]) -> vesta_profile::InstalledProfile {
    let mut statuses = Vec::new();
    let image =
        interpret_with_entropy(input, ApduTransport::T0, entropy, |s| statuses.push(s)).unwrap();
    assert_eq!(statuses, [PeStatus::OK]);
    image
}

// Locate the existing header's INTEGER without re-encoding any fixture data.
fn tlv(data: &[u8], start: usize) -> (usize, usize) {
    let mut length = start + 1;
    if data[start] & 31 == 31 {
        while data[length] & 0x80 != 0 {
            length += 1;
        }
        length += 1;
    }
    let first = data[length];
    if first < 128 {
        (length + 1, length + 1 + usize::from(first))
    } else {
        let content = length + 1 + usize::from(first & 127);
        let size = data[length + 1..content]
            .iter()
            .fold(0usize, |n, b| n * 256 + usize::from(*b));
        (content, content + size)
    }
}

fn repeated_labels(input: &[u8]) -> Vec<u8> {
    let mut result = input.to_vec();
    let (_, mut start) = tlv(input, 0); // Skip ProfileHeader, which has no PEHeader.
    while start < input.len() {
        let (fields, end) = tlv(input, start);
        assert_eq!(input[fields], 0xa0);
        let (mut field, _) = tlv(input, fields);
        if input[field] == 0x80 {
            field = tlv(input, field).1;
        }
        assert_eq!(input[field], 0x81);
        let (value, stop) = tlv(input, field);
        match &mut result[value..stop] {
            [id] => *id = 1,
            [high, low] => {
                *high = 0;
                *low = 132;
            }
            _ => panic!("unexpected fixture identifier"),
        }
        start = end;
    }
    result
}

#[test]
fn published_csim_packages_install_without_rewriting_duplicate_labels() {
    for original in ORIGINALS {
        let image = install(original);
        assert_eq!(image.rfm_instances().count(), 2);
        assert_eq!(image.security_domains().count(), 2);
        assert!(image
            .provisioning
            .iter()
            .any(|p| p.tag == 0xba && p.identification == 132));
        assert!(image
            .provisioning
            .iter()
            .any(|p| p.tag == 0xa7 && p.identification == 132));
    }
}

#[test]
fn repeated_labels_keep_directory_types_and_registry_locks_independent_after_restore() {
    let original = install(ORIGINALS[0]);
    let input = repeated_labels(ORIGINALS[0]);
    let mut image = install(&input);
    assert_eq!(image.files.len(), original.files.len());
    assert!(image
        .files
        .iter()
        .zip(&original.files)
        .all(|(a, b)| a.data == b.data));
    let rfms: Vec<_> = image.rfm_instances().map(|r| r.aid.to_vec()).collect();
    let domains: Vec<_> = image
        .security_domains()
        .map(|d| (d.aid.to_vec(), d.life_cycle))
        .collect();
    image
        .set_registry_locks([rfms[0].as_slice()], true)
        .unwrap();
    assert_eq!(image.native_application_state(&rfms[0]), Some(0x83));
    assert_eq!(image.native_application_state(&rfms[1]), Some(3));
    assert!(image
        .security_domains()
        .zip(&domains)
        .all(|(d, (_, state))| d.life_cycle == *state));
    let mut restored = restore_with_gp_records(
        &input,
        ApduTransport::T0,
        entropy,
        &BTreeMap::new(),
        &BTreeMap::new(),
        image.pending_gp_records(),
    )
    .unwrap();
    assert_eq!(restored.native_application_state(&rfms[0]), Some(0x83));
    assert_eq!(restored.native_application_state(&rfms[1]), Some(3));
    restored
        .set_registry_locks([rfms[0].as_slice()], false)
        .unwrap();
    restored
        .set_registry_locks([domains[1].0.as_slice()], true)
        .unwrap();
    assert!(restored.rfm_instances().all(|r| r.life_cycle == 3));
    assert_eq!(
        restored.security_domains().nth(1).unwrap().life_cycle,
        domains[1].1 | 0x80
    );
}

#[test]
fn repeated_labels_do_not_hide_real_file_conflicts_or_change_error_labels() {
    let input = ORIGINALS[0];
    let (_, header_end) = tlv(input, 0);
    let (_, mf_end) = tlv(input, header_end);
    let duplicate_mf = [
        &input[..mf_end],
        &input[header_end..mf_end],
        &input[mf_end..],
    ]
    .concat();
    let mut statuses = Vec::new();
    let error = interpret_with_entropy(&duplicate_mf, ApduTransport::T0, entropy, |s| {
        statuses.push(s)
    });
    assert_eq!(error.err(), Some(Error::Conflict));
    assert_ne!(statuses.last(), Some(&PeStatus::OK));
    let mut position = header_end;
    let mut end_start = position;
    while position < input.len() {
        end_start = position;
        position = tlv(input, position).1;
    }
    let unknown = [0xbf, 0x22, 8, 0xa0, 6, 0x80, 0, 0x81, 2, 0, 132];
    let invalid = [&input[..end_start], &unknown, &input[end_start..]].concat();
    statuses.clear();
    assert_eq!(
        interpret_with_entropy(&invalid, ApduTransport::T0, entropy, |s| statuses.push(s)).err(),
        Some(Error::UnsupportedElement)
    );
    assert_eq!(statuses.last().unwrap().identification, Some(132));
    assert_eq!(statuses.last().unwrap().status, 1);
}
