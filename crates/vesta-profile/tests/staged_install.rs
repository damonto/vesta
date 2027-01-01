//! Compare staged reads with the in-memory TCA interpreter and cold relinking.
use vesta_profile::{
    interpret_stream, interpret_with_entropy, relink_profile_stream, ApduTransport,
    EntropyUnavailable, Error, InstalledProfile, PeStatus, ProfileSource,
};

const V2: &[u8] = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.2.4-v2.der");
const V3: &[u8] = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.2.4-v3.der");

struct Stage<'a> {
    package: &'a [u8],
    limit: usize,
    cursor: usize,
}

impl<'a> Stage<'a> {
    fn new(package: &'a [u8], limit: usize) -> Self {
        Self {
            package,
            limit,
            cursor: 0,
        }
    }

    fn install(&mut self, statuses: &mut Vec<PeStatus>) -> Result<InstalledProfile, Error> {
        interpret_stream(self, ApduTransport::T0.into(), entropy, None, None, |s| {
            statuses.push(s)
        })
    }
}

impl ProfileSource for Stage<'_> {
    fn package_len(&self) -> usize {
        self.package.len()
    }

    fn element_limit(&self) -> usize {
        self.limit
    }

    fn read_exact_at(&mut self, offset: usize, out: &mut [u8]) -> Result<(), Error> {
        assert_eq!(offset, self.cursor);
        assert!(out.len() <= self.limit);
        self.cursor += out.len();
        out.copy_from_slice(&self.package[offset..self.cursor]);
        Ok(())
    }
}

fn entropy(bytes: &mut [u8]) -> Result<(), EntropyUnavailable> {
    bytes.fill(0x42);
    Ok(())
}

#[test]
fn replacing_a_parked_loader_preserves_metadata_until_first_access() {
    let relink = || vesta_profile::relink_profile(V3, ApduTransport::T0.into(), entropy).unwrap();
    let mut image = vesta_profile::ProfileImage::from(relink());
    let id = image.iccid();
    let charge = image.profile_memory_charge();
    image.park(Box::new(|| panic!("superseded loader ran")));
    image.park(Box::new(move || Box::new(relink())));
    assert_eq!(image.iccid(), id);
    assert_eq!(image.profile_memory_charge(), charge);
    assert!(image.resident().is_none());
    let loaded = image.materialize();
    assert_eq!(loaded.iccid, id);
    assert!(std::ptr::eq(loaded, image.resident().unwrap()));
}

#[test]
fn one_element_buffer_supports_live_install_and_relink() {
    for package in [V2, V3] {
        let mut expected = Vec::new();
        let image = interpret_with_entropy(package, ApduTransport::T0, entropy, |status| {
            expected.push(status)
        })
        .unwrap();
        // In both fixtures, the largest PE is 621 bytes of the 2319-byte UPP.
        let mut stage = Stage::new(package, 621);
        let mut statuses = Vec::new();
        let streamed = stage.install(&mut statuses).unwrap();
        assert_eq!(stage.cursor, package.len());
        assert_eq!(statuses, expected);
        assert_eq!(streamed.iccid, image.iccid);
        assert_eq!(streamed.applets.len(), image.applets.len());
        assert_eq!(streamed.files.len(), image.files.len());
        for (a, b) in streamed.files.iter().zip(&image.files) {
            assert_eq!((a.fid, &a.data), (b.fid, &b.data));
        }
        for pe in &streamed.provisioning {
            if matches!(pe.tag, 0xa2..=0xa4) {
                let error = PeStatus::for_error(&Error::Conflict, Some(pe.identification));
                assert_eq!(
                    streamed.locate_personalization(error),
                    error.locate_personalization(package)
                );
            }
        }

        stage.cursor = 0;
        let relinked = relink_profile_stream(&mut stage, ApduTransport::T0.into(), |_| {
            panic!("cold relink must not request installation entropy")
        })
        .unwrap();
        assert_eq!(stage.cursor, package.len());
        assert_eq!(relinked.iccid, image.iccid);
    }
}

#[test]
fn capacity_failures_stop_before_reading_the_oversized_payload() {
    for (limit, consumed) in [(0, 0), (80, 2), (620, 81 + 4)] {
        let mut stage = Stage::new(V2, limit);
        let mut statuses = Vec::new();
        assert_eq!(
            stage.install(&mut statuses).err(),
            Some(Error::InsufficientMemory)
        );
        assert_eq!(stage.cursor, consumed);
        assert_eq!(
            statuses,
            [PeStatus {
                offset: Some(0),
                ..PeStatus::for_error(&Error::InsufficientMemory, None)
            }]
        );
    }
}

#[test]
fn wide_tags_warnings_and_truncation_match_slice_statuses() {
    let (header, rest) = V3.split_at(81);
    // Future optional PE [128], identification 42. Its warning precedes any terminal error.
    let optional = [0xbf, 0x81, 0, 5, 0xa0, 3, 0x81, 1, 42];
    for package in [
        [header, &optional, rest].concat(),
        [header, &optional, &rest[..rest.len() - 1]].concat(),
        [header, &[0xbf, 0x80, 0, 0], rest].concat(),
        [header, &[0xbf, 0x81]].concat(),
        [header, &[0xa1, 0x80]].concat(),
        [header, &[0xa1, 0x81, 0x7f]].concat(),
        [header, &[0xa1, 0x83, 0xff, 0xff, 0xff]].concat(),
        [V3, &[0]].concat(),
    ] {
        let mut expected = Vec::new();
        let result =
            interpret_with_entropy(&package, ApduTransport::T0, entropy, |s| expected.push(s));
        let mut statuses = Vec::new();
        let actual = Stage::new(&package, 621).install(&mut statuses);
        assert_eq!(actual.err(), result.err());
        assert_eq!(statuses, expected);
    }
}

#[test]
fn missing_pin_references_can_point_to_a_directory_creating_template() {
    // PE-MF and PE-USIM create directories but have no provisioning record.
    for package in [
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.11.15-v2.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.11.15-v3.der").as_slice(),
    ] {
        let mut statuses = Vec::new();
        let installed = Stage::new(package, 604).install(&mut statuses).unwrap();
        assert_eq!(
            statuses,
            [
                PeStatus::for_error(&Error::RequiredTemplate, Some(532)),
                PeStatus::OK
            ]
        );
        for directory in installed.directories() {
            let status = PeStatus {
                status: 11,
                identification: Some(directory.identification),
                ..PeStatus::OK
            };
            assert_eq!(
                installed.locate_personalization(status),
                status.locate_personalization(package)
            );
        }
    }
}

#[test]
fn invalid_size_and_failed_read_cannot_report_success() {
    struct Interrupted(usize);

    impl ProfileSource for Interrupted {
        fn package_len(&self) -> usize {
            self.0
        }

        fn read_exact_at(&mut self, offset: usize, out: &mut [u8]) -> Result<(), Error> {
            assert_eq!(self.0, V2.len(), "oversized UPP must fail before I/O");
            if offset >= 81 {
                return Err(Error::Encoding);
            }
            out.copy_from_slice(&V2[offset..offset + out.len()]);
            Ok(())
        }
    }

    for (size, expected) in [
        (usize::MAX, Error::InsufficientMemory),
        (V2.len(), Error::Encoding),
    ] {
        let mut statuses = Vec::new();
        let result = interpret_stream(
            &mut Interrupted(size),
            ApduTransport::T0.into(),
            entropy,
            None,
            None,
            |status| statuses.push(status),
        );
        assert_eq!(
            statuses,
            [PeStatus {
                offset: Some(0),
                ..PeStatus::for_error(&expected, None)
            }]
        );
        assert_eq!(result.err(), Some(expected));
    }
}

#[test]
fn load_file_minimum_retains_the_failing_element_and_offset() {
    use vesta_profile::security_domain::LoadMemory;

    let package = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.7.2-v3.der");
    for volatile in [0x000f_fffe, 0x000f_ffff] {
        let mut statuses = Vec::new();
        let result = interpret_stream(
            &mut Stage::new(package, package.len()),
            ApduTransport::T0.into(),
            entropy,
            Some(LoadMemory {
                nonvolatile: u32::MAX,
                volatile,
            }),
            None,
            |status| statuses.push(status),
        );
        if volatile == 0x000f_ffff {
            assert_eq!(result.unwrap().applets.len(), 1);
            assert_eq!(statuses.last(), Some(&PeStatus::OK));
        } else {
            assert_eq!(result.err(), Some(Error::InsufficientMemory));
            assert_eq!(
                statuses.last(),
                Some(&PeStatus {
                    offset: Some(11),
                    ..PeStatus::for_error(&Error::InsufficientMemory, Some(122))
                })
            );
        }
    }
}

#[test]
fn first_three_octet_length_includes_the_complete_der_header_in_the_budget() {
    // An optional PE [128] with a five-byte identification and an opaque field.
    let (header, rest) = V3.split_at(81);
    let mut package = header.to_vec();
    package.extend([0xbf, 0x81, 0, 0x83, 1, 0, 0]);
    package.extend([0xa0, 3, 0x81, 1, 42, 0x80, 0x82, 0xff, 0xf7]);
    let encoded_size = 7 + 65536;
    package.resize(header.len() + encoded_size, 0);
    package.extend(rest);

    let mut statuses = Vec::new();
    Stage::new(&package, encoded_size)
        .install(&mut statuses)
        .unwrap();
    assert_eq!(
        statuses,
        [
            PeStatus::for_error(&Error::UnsupportedElement, Some(42)),
            PeStatus::OK
        ]
    );

    let mut stage = Stage::new(&package, encoded_size - 1);
    assert_eq!(
        stage.install(&mut Vec::new()).err(),
        Some(Error::InsufficientMemory)
    );
    assert_eq!(stage.cursor, header.len() + 7);
}

#[test]
fn staged_and_slice_sources_agree_across_tca_packages() {
    let fixtures = std::path::Path::new("../vesta-testkit/fixtures/tca");
    let mut accepted = 0;
    let mut rejected = 0;
    for entry in fixtures.read_dir().unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "der") {
            continue;
        }
        let package = std::fs::read(&path).unwrap();
        let mut expected = Vec::new();
        let original =
            interpret_with_entropy(&package, ApduTransport::T0, entropy, |s| expected.push(s));
        let mut statuses = Vec::new();
        let mut source = Stage::new(&package, package.len());
        let staged = source.install(&mut statuses);
        assert_eq!(statuses, expected, "{path:?}");
        assert_eq!(staged.as_ref().err(), original.as_ref().err(), "{path:?}");
        if let (Ok(image), Ok(reference)) = (staged, original) {
            accepted += 1;
            assert_eq!(source.cursor, package.len(), "{path:?}");
            assert_eq!(image.iccid, reference.iccid, "{path:?}");
            assert_eq!(image.files.len(), reference.files.len(), "{path:?}");
            for (actual, expected) in image.files.iter().zip(&reference.files) {
                assert_eq!(
                    (actual.fid, &actual.data),
                    (expected.fid, &expected.data),
                    "{path:?}"
                );
            }
            assert!(
                image
                    .applets
                    .iter()
                    .map(|a| a.aid())
                    .eq(reference.applets.iter().map(|a| a.aid())),
                "{path:?}"
            );
        } else {
            rejected += 1;
        }
    }
    assert!(accepted > 0 && rejected > 0);
    eprintln!("TCA packages compared: {accepted} accepted and {rejected} rejected");
}
