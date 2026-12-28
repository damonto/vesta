use super::saip::template_oid;
use super::*;

#[test]
fn new_usim_and_csim_templates_require_explicit_file_components() {
    let usim = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.17-v2.der");
    let csim = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.10-v2.der");
    for (package, pe, omit, id) in [
        (usim.as_slice(), 0xb3, 0xa3, 515),
        (csim.as_slice(), 0xb9, 0xb6, 711),
        (csim.as_slice(), 0xb9, 0xbf1f, 711),
    ] {
        let mut source = package;
        let mut output = Vec::new();
        let mut removed = false;
        while !source.is_empty() {
            let original = source;
            let (tag, mut fields) = take(&mut source).unwrap();
            if tag != pe {
                output.extend_from_slice(&original[..original.len() - source.len()]);
                continue;
            }
            let mut remaining = Vec::new();
            while !fields.is_empty() {
                let component = fields;
                let (tag, _) = take(&mut fields).unwrap();
                if tag == omit {
                    removed = true;
                } else {
                    remaining.extend_from_slice(&component[..component.len() - fields.len()]);
                }
            }
            output.push(pe as u8);
            if remaining.len() < 128 {
                output.push(remaining.len() as u8);
            } else {
                assert!(remaining.len() > 255);
                output.push(0x82);
                output.extend_from_slice(&u16::try_from(remaining.len()).unwrap().to_be_bytes());
            }
            output.extend(remaining);
        }
        assert!(removed);
        let mut statuses = Vec::new();
        assert_eq!(
            interpret_with_entropy(
                &output,
                ApduTransport::T0,
                |_| panic!("unused"),
                |s| statuses.push(s)
            )
            .err(),
            Some(Error::Encoding)
        );
        assert_eq!(
            statuses.last().map(|s| (s.status, s.identification)),
            Some((5, Some(id)))
        );
        assert_eq!(
            relink_profile(&output, ApduTransport::T0.into(), |_| panic!("unused")).err(),
            Some(Error::Encoding)
        );
    }
}

// Each request creates an empty DF with an explicit FID and PE identifier.
fn df(tag: &[u8], template_id: u8, sequence: u8) -> Vec<u8> {
    let mut pe = tag.to_vec();
    pe.extend([
        27,
        0xa0,
        6,
        0x80,
        0,
        0x81,
        2,
        0x30,
        sequence,
        0x81,
        6,
        0x67,
        0x81,
        0x0f,
        1,
        2,
        template_id,
        0xa2,
        9,
        0xa1,
        7,
        0x83,
        2,
        0x5f,
        sequence,
        0xc6,
        1,
        1,
    ]);
    pe
}
fn append(package: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut rest = package;
    while rest.first() != Some(&0xaa) {
        take(&mut rest).unwrap();
    }
    [&package[..package.len() - rest.len()], extra, rest].concat()
}

#[test]
fn cd_and_telecom_accept_only_one_pe_under_mf() {
    let base = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.17-v3.der");
    for (tag, template_id) in [(0xb1, 2), (0xb2, 3)] {
        let duplicate = append(base, &df(&[tag], template_id, 0x42));
        assert_eq!(install(&duplicate).err(), Some(Error::Conflict));
        assert_eq!(
            relink_profile(&duplicate, ApduTransport::T0.into(), |_| panic!("unused")).err(),
            Some(Error::Conflict)
        );
    }
}

#[test]
fn optional_csim_can_omit_all_files() {
    // TCA §8.3.4.6.2 only requires the PE header and template ID.
    for base in [
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.4.13-v2.der").as_slice(),
        include_bytes!("../../vesta-testkit/fixtures/tca/8.2.4.13-v3.der").as_slice(),
    ] {
        let mut rest = base;
        while rest.first() != Some(&0xba) {
            take(&mut rest).unwrap();
        }
        let prefix = &base[..base.len() - rest.len()];
        let fields = required(&mut rest, 0xba).unwrap();
        let mut files = fields;
        required(&mut files, 0xa0).unwrap();
        required(&mut files, 0x81).unwrap();
        let header = &fields[..fields.len() - files.len()];
        let empty = [&[0xba, header.len() as u8], header].concat();
        let package = [prefix, &empty, rest].concat();
        let expected = install(&[prefix, rest].concat()).unwrap();
        for image in [
            install(&package),
            relink_profile(&package, ApduTransport::T0.into(), |_| panic!("unused")),
        ] {
            let image = image.unwrap();
            assert_eq!(image.files.len(), expected.files.len());
            assert!(image.provisioning.iter().any(|r| r.tag == 0xba));
        }
        let duplicate = [prefix, &empty, &empty, rest].concat();
        assert_eq!(install(&duplicate).err(), Some(Error::Conflict));
    }
}

#[test]
fn optional_usim_requires_its_own_adf_and_one_pe_per_instance() {
    let usim = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.17-v3.der");
    let csim = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.10-v3.der");
    // An unused FID distinguishes a template conflict from a file collision.
    let optional = [
        0xb4, 24, 0xa0, 6, 0x80, 0, 0x81, 2, 0x30, 0x42, 0x81, 6, 0x67, 0x81, 0x0f, 1, 2, 5, 0xa2,
        6, 0xa1, 4, 0x83, 2, 0x4f, 0x42,
    ];
    for base in [usim.as_slice(), csim.as_slice()] {
        let package = append(base, &optional);
        assert_eq!(install(&package).err(), Some(Error::Conflict));
        assert_eq!(
            relink_profile(&package, ApduTransport::T0.into(), |_| panic!("unused")).err(),
            Some(Error::Conflict)
        );
    }
}

#[test]
fn optional_usim_revision_three_uses_the_creating_pe() {
    let base = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.17-v3.der");
    let mut rest = base.as_slice();
    let mut package = Vec::new();
    while !rest.is_empty() {
        let encoded = rest;
        let (tag, _) = take(&mut rest).unwrap();
        if tag == 0xb4 {
            // A single optional file with an explicit unused FID.
            package.extend([
                0xb4, 25, 0xa0, 6, 0x80, 0, 0x81, 2, 0x30, 0x42, 0x81, 7, 0x67, 0x81, 0x0f, 1, 2,
                5, 3, 0xa2, 6, 0xa1, 4, 0x83, 2, 0x4f, 0x42,
            ]);
        } else {
            package.extend_from_slice(&encoded[..encoded.len() - rest.len()]);
        }
    }
    for offset in 0..=package.len() - IMSI_USIM_PREFIX.len() {
        if package[offset..].starts_with(IMSI_USIM_PREFIX) {
            package[offset] = 0xf1;
        }
    }
    for image in [
        install(&package),
        relink_profile(&package, ApduTransport::T0.into(), |_| panic!("unused")),
    ] {
        assert!(image.unwrap().files.iter().any(|f| f.fid == 0x4f42));
    }
}

#[test]
fn usim_df_templates_are_scoped_to_one_instance_per_usim() {
    let base = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.17-v3.der");
    let csim = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.10-v3.der");
    let mut custom_usim = base.to_vec();
    // Keep all references to the PE-USIM's custom AID consistent.
    for offset in 0..=custom_usim.len() - IMSI_USIM_PREFIX.len() {
        if custom_usim[offset..].starts_with(IMSI_USIM_PREFIX) {
            custom_usim[offset] = 0xf1;
        }
    }
    for (tag, template_id) in [
        (&[0xb7][..], 6),
        (&[0xb8][..], 7),
        (&[0xbc][..], 13),
        (&[0xbd][..], 14),
        (&[0xbe][..], 15),
        (&[0xbf, 0x1f][..], 16),
    ] {
        let first = df(tag, template_id, 0x41);
        let second = df(tag, template_id, 0x42);
        let valid = append(&custom_usim, &first);
        let restore =
            |data: &[u8]| relink_profile(data, ApduTransport::T0.into(), |_| panic!("unused"));
        assert!(install(&valid).is_ok(), "template {template_id}");
        assert!(restore(&valid).is_ok());
        let duplicate = append(&valid, &second);
        let wrong_app = append(csim, &second);
        for data in [&duplicate, &wrong_app] {
            let mut statuses = Vec::new();
            let result = interpret_with_entropy(
                data,
                ApduTransport::T0,
                |_| panic!("unused"),
                |s| statuses.push(s),
            );
            assert_eq!(result.err(), Some(Error::Conflict));
            assert_eq!(statuses.last().unwrap().identification, Some(0x3042));
            assert_eq!(restore(data).err(), Some(Error::Conflict));
        }
    }
}

#[test]
fn versioned_templates_check_the_entire_oid() {
    for id in 1..=14 {
        for revision in 2..=4 {
            let oid = [0x67, 0x81, 0x0f, 1, 2, id, revision];
            assert_eq!(template_oid(&oid[..6], PackageVersion::V2), Ok((id, 1)));
            let expected = match (id, revision) {
                (10 | 11, 2) | (13, 2 | 3) => Ok((id, revision)),
                _ => Err(Error::RequiredTemplate),
            };
            assert_eq!(template_oid(&oid, PackageVersion::V2), expected);
        }
    }
    for (suffix, error) in [
        (&[2, 1][..], Error::RequiredTemplate),
        (&[0x80, 2], Error::Encoding),
    ] {
        let oid = [&[0x67, 0x81, 0x0f, 1, 2, 10][..], suffix].concat();
        assert_eq!(template_oid(&oid, PackageVersion::V2), Err(error));
    }
}
