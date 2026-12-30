//! TCA v3.3.1.2 Profile Header, template and file service admission.
use vesta_profile::{interpret_with_entropy, ApduTransport, Error, PeStatus};

macro_rules! package {
    ($case:literal) => {
        include_bytes!(concat!(
            "../../vesta-testkit/fixtures/tca/8.2.11.",
            $case,
            ".der"
        ))
        .as_slice()
    };
}

#[test]
fn mandatory_services_distinguish_encoding_runtime_and_feature_errors() {
    for input in [
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.2.4-v2.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.2.4-v3.der").as_slice(),
    ] {
        let services = [0xa5, 4, 0x81, 0, 0x8b, 0];
        let start = input
            .windows(services.len())
            .position(|w| w == services)
            .unwrap();
        let offset = start + 4; // Second service, normally Java Card.
        for service in 0x9a..=0x9d {
            let mut package = input.to_vec();
            package[offset] = service;
            interpret_with_entropy(
                &package,
                ApduTransport::T0,
                |bytes| {
                    bytes.fill(0x42);
                    Ok(())
                },
                |_| (),
            )
            .unwrap();
        }
        for (encoded, error, code) in [
            ([0xab, 0].as_slice(), Error::Encoding, 5), // Constructed NULL.
            (&[0x8b, 1, 0], Error::Encoding, 5),        // Nonempty NULL.
            (&[0x81, 0], Error::Encoding, 5),           // Duplicate USIM.
            (&[0xcb, 0], Error::Unsupported, 6),        // Private class.
            (&[0x9e, 0], Error::Unsupported, 6),        // Unknown short tag.
            (&[0xbe, 2, 0x81, 0], Error::Unsupported, 6),
            (&[0xbe, 2, 0x81, 1], Error::Encoding, 5), // Truncated nested value.
            (&[0xbf, 0x81, 0, 2, 0x81, 1], Error::Encoding, 5),
            (&[0x9f, 0x81, 0, 0], Error::Unsupported, 6), // Unknown tag [128].
            (&[0x9f, 0x80, 0, 0], Error::Encoding, 5),    // Nonminimal tag.
            (&[0x9f, 0x1f, 1], Error::Encoding, 5),       // Missing content.
            (&[0x8c, 0], Error::RequiredRuntime, 7),      // MULTOS runtime.
            (&[0x8a, 0], Error::RequiredService, 10),     // UICC EAP client.
        ] {
            let mut package = input.to_vec();
            // The Header and ServicesList in these two fixtures use short-form lengths.
            let extra = u8::try_from(encoded.len() - 2).unwrap();
            package[1] += extra;
            package[start + 1] += extra;
            package.splice(offset..offset + 2, encoded.iter().copied());
            let mut statuses = Vec::new();
            let result = interpret_with_entropy(
                &package,
                ApduTransport::T0,
                |_| panic!("unused entropy"),
                |s| statuses.push(s),
            );
            assert_eq!(result.err(), Some(error));
            let [status] = statuses.as_slice() else {
                panic!("expected one header error")
            };
            assert_eq!(
                (status.status, status.identification, status.offset),
                (code, None, Some(offset as u32))
            );
        }
    }
}

#[test]
fn cd_future_component_reports_invalid_parameter_for_the_requesting_element() {
    // Published Consumer-6 has a mandatory PE-CD with identification 221.
    let base = package!("6-v2");
    let header = [0xb1, 0x79, 0xa0, 6, 0x80, 0, 0x81, 2, 0, 221];
    let start = base
        .windows(header.len())
        .position(|w| w == header)
        .unwrap();
    let end = start + 2 + usize::from(header[1]);
    for (extension, code) in [([0x85, 0], 6), ([0xa5, 0], 6), ([0x85, 1], 5)] {
        let mut package = base.to_vec();
        package[start + 1] += 2;
        package.splice(end..end, extension);
        let mut statuses = Vec::new();
        assert!(interpret_with_entropy(
            &package,
            ApduTransport::T0,
            |_| panic!("unused"),
            |s| statuses.push(s)
        )
        .is_err());
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].status, code);
        assert_eq!(statuses[0].identification, Some(221));
    }
}

#[test]
fn unavailable_template_aborts_at_the_requesting_pe() {
    for (package, error, id, offset) in [
        (package!("12-v2"), Error::RequiredTemplate, 2110, 12),
        (package!("12-v3"), Error::RequiredTemplate, 2110, 12),
        (package!("13-v3"), Error::RequiredTemplate, 2111, 10),
        (package!("14-v2"), Error::RequiredTemplate, 5131, 11),
        (package!("14-v3"), Error::RequiredTemplate, 5131, 11),
    ] {
        let mut statuses = Vec::new();
        let result = interpret_with_entropy(
            package,
            ApduTransport::T0,
            |_| panic!("unused"),
            |s| statuses.push(s),
        );
        let mut expected = PeStatus::for_error(&error, Some(id));
        expected.offset = Some(offset);
        assert_eq!(result.err(), Some(error));
        assert_eq!(statuses, [expected]);
    }
}

#[test]
fn base_iot_template_version_is_required_even_without_the_mandated_flag() {
    let header = include_bytes!("../../vesta-testkit/fixtures/tca/iot-header-1.der");
    let unknown_iot = [
        0xbf, 0x20, 14, 0xa0, 3, 0x81, 1, 17, 0x81, 7, 0x67, 0x81, 0x0f, 1, 2, 17, 99,
    ];
    let mut statuses = Vec::new();
    let result = interpret_with_entropy(
        &[header.as_slice(), &unknown_iot].concat(),
        ApduTransport::T0,
        |_| panic!("unused entropy"),
        |status| statuses.push(status),
    );
    let mut expected = PeStatus::for_error(&Error::RequiredTemplate, Some(17));
    expected.offset = Some(8);
    assert_eq!(result.err(), Some(Error::RequiredTemplate));
    assert_eq!(statuses, [expected]);
}

#[test]
fn optional_files_and_templates_warn_before_a_successful_end() {
    const USIM: [u8; 16] = [
        0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x33, 0xff, 1, 0x89, 0, 0, 1, 0,
    ];
    for (package, error, id) in [
        (package!("15-v2"), Error::RequiredTemplate, 532),
        (package!("15-v3"), Error::RequiredTemplate, 532),
    ] {
        let mut statuses = Vec::new();
        let image = interpret_with_entropy(
            package,
            ApduTransport::T0,
            |_| panic!("unused"),
            |s| statuses.push(s),
        )
        .unwrap();
        assert_eq!(
            statuses,
            [
                PeStatus::for_error(&error, Some(id)),
                PeStatus {
                    status: 0,
                    identification: None,
                    additional_information: None,
                    offset: None
                },
            ]
        );
        let mut path = image.adf(&USIM).unwrap().path.clone();
        path.extend([0x5f, 0x3b]);
        assert!(image.directory(&path).is_none());
    }
}

#[test]
fn optional_and_mandatory_mbms_files_are_installed_with_the_published_contents() {
    const USIM: [u8; 16] = [
        0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x33, 0xff, 1, 0x89, 0, 0, 1, 0,
    ];
    for package in [
        package!("6-v2"),
        package!("6-v3"),
        package!("9-v2"),
        package!("9-v3"),
    ] {
        let mut statuses = Vec::new();
        let image = interpret_with_entropy(
            package,
            ApduTransport::T0,
            |_| panic!("unused"),
            |s| statuses.push(s),
        )
        .unwrap();
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].status, 0);
        assert_eq!(image.application_content(&USIM, 0x6f38).unwrap()[8], 0x18);
        for (fid, size) in [(0x6fd7, 20), (0x6fd8, 64)] {
            assert_eq!(
                image.application_content(&USIM, fid).unwrap(),
                vec![0xff; size]
            );
        }
    }
}

#[test]
fn wide_unknown_pe_uses_its_mandated_flag_and_identification() {
    let base = package!("6-v2");
    assert!(base[1] < 128);
    let (header, following) = base.split_at(2 + usize::from(base[1]));
    // [128] with a valid PEHeader and an extension field [16384].
    let optional = [
        0xbf, 0x81, 0, 10, 0xa0, 3, 0x81, 1, 42, 0x9f, 0x81, 0x80, 0, 0,
    ];
    let required = [0xbf, 0x81, 0, 7, 0xa0, 5, 0x80, 0, 0x81, 1, 42];
    for (element, expected) in [
        (
            optional.as_slice(),
            vec![(1, Some(42), None), (0, None, None)],
        ),
        (required.as_slice(), vec![(1, Some(42), Some(0))]),
        (&[0xbf, 0x80, 0, 0], vec![(5, None, Some(0))]),
        (&[0xbf, 0x81], vec![(5, None, Some(0))]),
    ] {
        let body = if element == [0xbf, 0x81] {
            &[]
        } else {
            following
        };
        let package = [header, element, body].concat();
        let mut statuses = Vec::new();
        let result = interpret_with_entropy(
            &package,
            ApduTransport::T0,
            |_| panic!("unused"),
            |s| {
                statuses.push((s.status, s.identification, s.offset));
            },
        );
        assert_eq!(statuses, expected);
        assert_eq!(result.is_ok(), element == optional);
        if result.is_ok() {
            let pe = PeStatus::for_error(&Error::Conflict, Some(221));
            assert_eq!(pe.locate_personalization(&package).offset, Some(10));
        }
    }
}
