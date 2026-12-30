//! A PE's diagnostic label must not become its internal object identity.
mod common;
use common::tlv;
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

const MANDATORY_AIDS: [&[u8]; 2] = [
    include_bytes!("../../vesta-testkit/fixtures/tca/8.2.2.4-v2.der"),
    include_bytes!("../../vesta-testkit/fixtures/tca/8.2.2.4-v3.der"),
];

// The test additions preserve the width of each enclosing DER length.
// Return the offset of the added field relative to the enclosing PE.
fn append_field(input: &[u8], path: &[u8], suffix: &[u8]) -> (Vec<u8>, u32) {
    let mut package = input.to_vec();
    let (mut start, mut end) = (0, input.len());
    let mut pe = 0;
    for (depth, &tag) in path.iter().enumerate() {
        while start < end && input[start] != tag {
            start = tlv(input, start).1;
        }
        assert!(start < end, "missing tag {tag:x}");
        if depth == 0 {
            pe = start;
        }
        let (body, stop) = tlv(input, start);
        let size = stop - body + suffix.len();
        let width = (body - start - 2).max(1);
        assert_eq!(size < 128, input[start + 1] < 128);
        let length = size.to_be_bytes();
        assert!(length[..length.len() - width].iter().all(|&b| b == 0));
        package[body - width..body].copy_from_slice(&length[length.len() - width..]);
        (start, end) = (body, stop);
    }
    package.splice(end..end, suffix.iter().copied());
    (package, (end - pe) as u32)
}

fn check_rejection(package: &[u8], id: u16, offset: u32, error: Error) {
    let mut statuses = Vec::new();
    let result = interpret_with_entropy(package, ApduTransport::T0, entropy, |s| statuses.push(s));
    let status = match error {
        Error::Encoding => 5,
        Error::Unsupported => 6,
        _ => panic!("unexpected test error"),
    };
    assert_eq!(
        statuses,
        [PeStatus {
            identification: Some(id),
            status,
            offset: Some(offset),
            additional_information: None,
        }]
    );
    assert_eq!(result.err(), Some(error));
}

#[test]
fn trailing_components_report_their_own_pe_and_offset() {
    // TCA §§7.3, 8.11. The same six mandatory PEs are present in both editions.
    for input in MANDATORY_AIDS {
        for (tag, id) in [
            (0xa2, 41),
            (0xa3, 31),
            (0xa4, 91),
            (0xa6, 101),
            (0xa7, 131),
            (0xa8, 121),
        ] {
            for (suffix, error) in [
                (&[0x9e, 0][..], Error::Unsupported),
                (&[0xbf, 0x81, 0, 0], Error::Unsupported),
                (&[0x9e, 1], Error::Encoding),
                (&[0xbe, 2, 0x81, 1], Error::Encoding), // Truncated nested value.
                (&[0x9f, 0x80, 0, 0], Error::Encoding),
                (&[0xa1, 0], Error::Encoding),
            ] {
                let (package, offset) = append_field(input, &[tag], suffix);
                check_rejection(&package, id, offset, error);
            }
        }
    }
}

#[test]
fn application_and_security_domain_enforce_the_same_ordered_instance_tail() {
    for input in MANDATORY_AIDS {
        // Each instance already ends with UICC application parameters (EA).
        for (path, id) in [(&[0xa6, 0xa1][..], 101), (&[0xa8, 0xa2, 0x30], 121)] {
            // processData is a nonempty SEQUENCE OF OCTET STRING.
            let (invalid, offset) = append_field(input, path, &[0x30, 4, 4, 0, 5, 0]);
            check_rejection(&invalid, id, offset + 4, Error::Encoding);
            for (suffix, error) in [
                (&[0x91, 0][..], Error::Unsupported),
                (&[0x84, 0], Error::Unsupported),
                (&[0xea, 0], Error::Encoding),    // Duplicate.
                (&[0xef, 0], Error::Encoding),    // System parameters must precede EA.
                (&[0x83, 1, 7], Error::Encoding), // State belongs before C9.
                (&[0x30, 0], Error::Encoding),    // processData requires at least one block.
            ] {
                let (package, offset) = append_field(input, path, suffix);
                check_rejection(&package, id, offset, error);
            }
        }
    }
}

#[test]
fn provider_template_is_available_only_in_v3() {
    let [v2, v3] = MANDATORY_AIDS;
    for (path, id) in [(&[0xa6, 0xa1][..], 101), (&[0xa8, 0xa2, 0x30], 121)] {
        let template = [0xb0, 4, 0x5f, 0x20, 1, 0x42];
        let (package, offset) = append_field(v2, path, &template);
        check_rejection(&package, id, offset, Error::Unsupported);
        let (package, _) = append_field(v3, path, &template);
        let image = install(&package);
        let provider = if id == 101 {
            image.security_domains().next().unwrap().provider
        } else {
            image.applets[0].provider()
        };
        assert_eq!(provider, Some([0x42].as_slice()));
    }
}

#[test]
fn security_domain_checks_nested_personalization() {
    for input in MANDATORY_AIDS {
        // OPEN uses private D9 followed by a universal OCTET STRING, not [1].
        let (valid, _) = append_field(input, &[0xa6], &[0xa4, 8, 0xd9, 1, 1, 4, 3, 0x80, 1, 0x81]);
        assert_eq!(install(&valid).open_restrictions(), 1);
        for (suffix, nested, error) in [
            (&[0xa4, 2, 0x80, 0][..], 2, Error::Unsupported),
            (&[0xa4, 4, 0x9f, 0x81, 0, 0], 2, Error::Unsupported),
            (&[0xa4, 4, 4, 0, 4, 0], 4, Error::Encoding),
            (&[0xa4, 5, 4, 0, 0xd9, 1, 1], 4, Error::Encoding),
            (
                &[0xa5, 8, 0x80, 1, 1, 0x81, 1, 2, 0x82, 0],
                8,
                Error::Unsupported,
            ),
        ] {
            let (package, offset) = append_field(input, &[0xa6], suffix);
            check_rejection(&package, 101, offset + nested, error);
        }
    }
}
