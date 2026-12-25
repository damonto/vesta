//! Compatibility corpus for operator-shaped Profile Package variants.
//!
//! These are unprotected SAIP packages, which exercise the profile installer.
//! ES8+/BPP cryptographic compatibility is covered by the host RSP tests.
use std::panic::{catch_unwind, AssertUnwindSafe};

use vesta_profile::{
    install, interpret_stream, relink_profile_stream, swap_iccid_nibbles, ApduTransport,
    EntropyUnavailable, Error, InstalledProfile, PeStatus, ProfileSource,
};

const CORPUS: &[(&str, &[u8])] = &[
    (
        "tca-v2-usim",
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.2.4-v2.der"),
    ),
    (
        "tca-v3-usim",
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.2.4-v3.der"),
    ),
    (
        "tca-v2-csim",
        include_bytes!("../../vesta-testkit/fixtures/tca/csim-v1.der"),
    ),
    (
        "tca-v2-csim-edition2",
        include_bytes!("../../vesta-testkit/fixtures/tca/csim-v2.der"),
    ),
    (
        "tca-v3-iot",
        include_bytes!("../../vesta-testkit/fixtures/tca/iot-5gs.der"),
    ),
];

fn assert_profile_is_self_consistent(profile: &InstalledProfile, name: &str) {
    let iccid = profile
        .files
        .iter()
        .find(|file| file.fid == 0x2f_e2)
        .unwrap_or_else(|| panic!("{name}: accepted package has no EF.ICCID"));
    assert_eq!(
        iccid.data,
        swap_iccid_nibbles(profile.iccid).as_slice(),
        "{name}: profile ICCID and EF.ICCID disagree"
    );
    assert!(
        !profile.files.is_empty(),
        "{name}: accepted package has no files"
    );
}

fn install_without_panic(bytes: &[u8], name: &str) -> Result<InstalledProfile, Error> {
    catch_unwind(AssertUnwindSafe(|| install(bytes)))
        .unwrap_or_else(|_| panic!("{name}: installer panicked"))
}

fn assert_safe_install_result(result: Result<InstalledProfile, Error>, name: &str) {
    if let Ok(profile) = result {
        assert_profile_is_self_consistent(&profile, name);
    }
}

#[test]
fn representative_operator_profiles_install_with_consistent_identity() {
    for &(name, package) in CORPUS {
        let profile = install(package).unwrap_or_else(|error| panic!("{name}: {error:?}"));
        assert_profile_is_self_consistent(&profile, name);
    }
}

#[test]
fn package_corruption_is_rejected_or_remains_self_consistent() {
    for &(name, package) in CORPUS {
        let mut variants = Vec::new();
        variants.push(("truncate-last", package[..package.len() - 1].to_vec()));
        variants.push(("truncate-half", package[..package.len() / 2].to_vec()));
        let mut flipped = package.to_vec();
        flipped[package.len() / 2] ^= 0x01;
        variants.push(("flip-middle-bit", flipped));
        let mut appended = package.to_vec();
        appended.push(0);
        variants.push(("append-byte", appended));

        for (variant, bytes) in variants {
            let case = format!("{name}/{variant}");
            assert_safe_install_result(install_without_panic(&bytes, &case), &case);
        }
    }
}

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
}
impl ProfileSource for Stage<'_> {
    fn package_len(&self) -> usize {
        self.package.len()
    }
    fn element_limit(&self) -> usize {
        self.limit
    }
    fn read_exact_at(&mut self, offset: usize, out: &mut [u8]) -> Result<(), Error> {
        if offset != self.cursor || out.len() > self.limit {
            return Err(Error::Encoding);
        }
        let Some(end) = self.cursor.checked_add(out.len()) else {
            return Err(Error::Encoding);
        };
        if end > self.package.len() {
            return Err(Error::Encoding);
        }
        out.copy_from_slice(&self.package[self.cursor..end]);
        self.cursor = end;
        Ok(())
    }
}
fn entropy(bytes: &mut [u8]) -> Result<(), EntropyUnavailable> {
    bytes.fill(0x42);
    Ok(())
}
fn assert_same_image(actual: &InstalledProfile, expected: &InstalledProfile, name: &str) {
    assert_eq!(actual.iccid, expected.iccid, "{name}: ICCID differs");
    assert_eq!(
        actual.files.len(),
        expected.files.len(),
        "{name}: file count differs"
    );
    for (a, e) in actual.files.iter().zip(&expected.files) {
        assert_eq!((a.fid, &a.data), (e.fid, &e.data), "{name}: file differs");
    }
    assert_eq!(
        actual.applets.iter().map(|a| a.aid()).collect::<Vec<_>>(),
        expected.applets.iter().map(|a| a.aid()).collect::<Vec<_>>(),
        "{name}: applet registry differs"
    );
}

#[test]
fn one_shot_streamed_and_relinked_installations_match() {
    for &(name, package) in CORPUS {
        let expected = install(package).unwrap();
        let mut statuses = Vec::<PeStatus>::new();
        let mut staged = Stage::new(package, package.len());
        let streamed = interpret_stream(
            &mut staged,
            ApduTransport::T0.into(),
            entropy,
            None,
            None,
            |status| statuses.push(status),
        )
        .unwrap_or_else(|error| panic!("{name}: streamed install failed: {error:?}"));
        assert_eq!(
            staged.cursor,
            package.len(),
            "{name}: staged reader did not consume package"
        );
        assert_eq!(
            statuses.last(),
            Some(&PeStatus::OK),
            "{name}: no terminal success status"
        );
        assert_same_image(&streamed, &expected, name);
        let mut relink_stage = Stage::new(package, package.len());
        let relinked = relink_profile_stream(&mut relink_stage, ApduTransport::T0.into(), entropy)
            .unwrap_or_else(|error| panic!("{name}: relink failed: {error:?}"));
        assert_eq!(
            relink_stage.cursor,
            package.len(),
            "{name}: relink did not consume package"
        );
        assert_same_image(&relinked, &expected, name);
    }
}

#[test]
fn mutation_positions_never_panic_or_create_a_mismatched_identity() {
    for &(name, package) in CORPUS {
        let mut offsets = vec![
            0,
            1,
            2,
            package.len() / 4,
            package.len() / 2,
            package.len() - 2,
            package.len() - 1,
        ];
        offsets.sort_unstable();
        offsets.dedup();
        for offset in offsets {
            let mut bytes = package.to_vec();
            bytes[offset] ^= 0x01;
            let case = format!("{name}/offset-{offset}");
            assert_safe_install_result(install_without_panic(&bytes, &case), &case);
        }
    }
}

#[test]
fn der_tlv_length_and_tag_errors_never_panic() {
    for &(name, package) in CORPUS {
        let mut variants = Vec::new();
        for length in [
            0u8,
            1,
            package[1].saturating_sub(1),
            package[1].saturating_add(1),
        ] {
            let mut bytes = package.to_vec();
            bytes[1] = length;
            variants.push((format!("root-length-{length}"), bytes));
        }
        let mut wrong_tag = package.to_vec();
        wrong_tag[0] = 0x30;
        variants.push(("root-tag-sequence".to_string(), wrong_tag));
        let mut trailing = package.to_vec();
        trailing.extend_from_slice(&[0xbf, 0x81, 0x02, 0x01]);
        variants.push(("truncated-wide-tlv".to_string(), trailing));
        for (variant, bytes) in variants {
            let case = format!("{name}/{variant}");
            assert_safe_install_result(install_without_panic(&bytes, &case), &case);
        }
    }
}

#[test]
fn malformed_der_encodings_never_panic() {
    let malformed: &[(&str, &[u8])] = &[
        ("empty", &[]),
        ("missing-length", &[0xbf]),
        ("missing-value", &[0xbf, 0x01]),
        ("indefinite-length", &[0xa0, 0x80, 0x00, 0x00]),
        ("nonminimal-long-length", &[0xa0, 0x81, 0x01, 0x00]),
        ("leading-zero-length", &[0xa0, 0x82, 0x00, 0x01, 0x00]),
        ("truncated-high-tag", &[0xbf, 0x81]),
        ("unterminated-high-tag", &[0xbf, 0xff, 0xff, 0x01, 0x00]),
    ];

    for &(name, bytes) in malformed {
        assert_safe_install_result(install_without_panic(bytes, name), name);
    }
}

#[test]
fn package_length_fields_cannot_hide_tlv_bytes() {
    for &(name, package) in CORPUS {
        let mut variants = Vec::new();
        for (offset, label) in [(1usize, "root"), (3usize, "first-element")] {
            if offset >= package.len() {
                continue;
            }
            for delta in [-1i16, 1i16] {
                let mut bytes = package.to_vec();
                bytes[offset] = bytes[offset].saturating_add_signed(delta as i8);
                variants.push((format!("{label}-length-{delta}"), bytes));
            }
        }
        for (variant, bytes) in variants {
            let case = format!("{name}/{variant}");
            assert_safe_install_result(install_without_panic(&bytes, &case), &case);
        }
    }
}
