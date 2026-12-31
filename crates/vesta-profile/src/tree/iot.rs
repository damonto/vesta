//! TCA SAIP v3.3.1 §9.10. PE-IoT spans MF and ADF.USIM in a single PE.
use super::*;

pub(crate) struct IotHeader {
    iccid: [u8; 10],
    aid: Vec<u8>,
}

impl IotHeader {
    pub(crate) fn new(iccid: &[u8; 10], pix: &[u8]) -> Self {
        Self {
            iccid: swap_iccid_nibbles(*iccid),
            aid: [&[0xa0, 0, 0, 0, 0x87], pix].concat(),
        }
    }

    fn directory_record(&self) -> Vec<u8> {
        let len = self.aid.len() as u8;
        [&[0x61, len + 2, 0x4f, len], self.aid.as_slice()].concat()
    }
}

// Annex A §9.10.3. Record 7 applies to directories and record 8 to EFs.
const ACCESS_RULES: &[&[u8]] = &[
    b"\x80\x01\x01\x90\x00\x80\x01\x02\xa4\x06\x83\x01\x01\x95\x01\x08\x80\x01\x58\xa4\x06\x83\x01\x0a\x95\x01\x08",
    b"\x80\x01\x01\xa4\x06\x83\x01\x01\x95\x01\x08\x80\x01\x5a\xa4\x06\x83\x01\x0a\x95\x01\x08",
    b"\x80\x01\x5b\xa4\x06\x83\x01\x0a\x95\x01\x08",
    b"\x80\x01\x03\xa4\x06\x83\x01\x01\x95\x01\x08\x80\x01\x58\xa4\x06\x83\x01\x0a\x95\x01\x08",
    b"\x80\x01\x01\x90\x00\x80\x01\x5a\xa4\x06\x83\x01\x0a\x95\x01\x08",
    b"\x80\x01\x01\x90\x00\x80\x01\x18\xa4\x06\x83\x01\x0a\x95\x01\x08\x80\x01\x42\x97\x00",
    b"\x80\x01\x5e\xa4\x06\x83\x01\x0a\x95\x01\x08",
    b"\x80\x01\x01\xa4\x06\x83\x01\x01\x95\x01\x08\x80\x01\x02\xa4\x06\x83\x01\x81\x95\x01\x08\x80\x01\x58\xa4\x06\x83\x01\x0a\x95\x01\x08",
];

fn directory_fcp(mut commands: &[u8], ef: &templates::Ef, header: &IotHeader) -> Result<Vec<u8>> {
    let mut fcp = if commands.is_empty() {
        Vec::new()
    } else {
        let fcp = required(&mut commands, 0xa1)?;
        if !commands.is_empty() {
            return Err(Error::Encoding);
        }
        fcp.to_vec()
    };
    let adf = ef.fid == 0x7ff1;
    if attribute(&fcp, 0x84)?.is_some() && !adf {
        return Err(Error::Encoding);
    }
    if let Some(link) = attribute(&fcp, 0xc7)? {
        PackageVersion::V3.check_link(link)?;
    } else if attribute(&fcp, 0xc6)?.is_none() {
        fcp.extend_from_slice(if adf {
            &[0xc6, 3, 1, 0x81, 10]
        } else {
            &[0xc6, 2, 1, 10]
        });
    }
    if adf && attribute(&fcp, 0x84)?.is_none() {
        fcp.extend_from_slice(&[0x84, header.aid.len() as u8]);
        fcp.extend_from_slice(&header.aid);
    }
    if attribute(&fcp, 0x8b)?.is_none() {
        fcp.extend_from_slice(&[0x8b, 1, ef.rule]);
    }
    Ok(fcp)
}

fn elementary_file(
    img: &mut InstalledProfile,
    ef: &templates::Ef,
    mut commands: &[u8],
    dir: &[u8],
    budget: &mut usize,
    header: &IotHeader,
) -> Result<()> {
    let mut default = *ef;
    let dir_record = header.directory_record();
    let records: &[&[u8]] = match ef.fid {
        0x2fe2 => &[&header.iccid],
        0x2f00 => {
            default.length = dir_record.len();
            &[&dir_record]
        }
        0x2f06 => ACCESS_RULES,
        _ => &[],
    };
    let mut next_fid = Some(ef.fid);
    loop {
        let fcp = if commands.first() == Some(&0xa1) {
            required(&mut commands, 0xa1)?
        } else {
            &[]
        };
        check_template_ef_fcp(fcp)?;
        let mut rest = commands;
        while !rest.is_empty() && rest[0] != 0xa1 {
            take(&mut rest)?;
        }
        let block = &commands[..commands.len() - rest.len()];
        match initialize_file(
            FileSource::Iot(records),
            fcp,
            block,
            dir,
            budget,
            (Some(&default), next_fid),
        )? {
            FileDefinition::Create(file, link) => {
                next_fid = file.fid.checked_add(1);
                img.register_file(file, link)?;
            }
            FileDefinition::Skipped(fid) => next_fid = fid.checked_add(1),
            FileDefinition::DoNotCreate => unreachable!(),
        }
        if rest.is_empty() {
            break;
        }
        commands = rest;
    }
    Ok(())
}

pub(crate) fn iot_files(
    img: &mut InstalledProfile,
    header: &IotHeader,
    optional: bool,
    mut fields: &[u8],
    selection: (&mut Vec<u8>, &mut Vec<u8>),
    policy: &mut FilePolicy,
    budget: &mut usize,
) -> Result<()> {
    let (app, scope) = selection;
    let templates = if optional {
        templates::OPT_IOT_FILES
    } else {
        templates::IOT_FILES
    };
    let mut dir = if optional {
        let iot = img
            .provisioning
            .iter()
            .find(|r| r.tag == 0xbf20)
            .ok_or(Error::Conflict)?;
        let path = &img.adf(&iot.scope).ok_or(Error::Conflict)?.path;
        if app != path {
            return Err(Error::Conflict);
        }
        path.clone()
    } else {
        Vec::new()
    };
    let mut first_df = None;
    let mut subdir = None;
    for (index, ef) in templates.iter().enumerate() {
        let number = 2 + index as u8;
        let tag = 0xa0 + number;
        let supplied = fields.first() == Some(&tag);
        let mut commands = if supplied {
            required(&mut fields, u16::from(tag))?
        } else {
            if optional {
                continue;
            }
            if matches!(ef.fid, 0x6f07 | 0x6f78) {
                return Err(Error::Encoding);
            }
            &[]
        };
        if ef.kind == 0x78 {
            if ef.fid == 0x3f00 && commands == [0x80, 0] {
                commands = &[];
            }
            let fcp = directory_fcp(commands, ef, header)?;
            check_template_directory_fcp(&fcp, false)?;
            dir = directory(
                img,
                if optional { app.as_slice() } else { &[] },
                &fcp,
                ef.fid == 0x3f00,
                Some(ef),
                policy.identification,
            )?;
            if ef.fid == 0x7ff1 {
                app.clone_from(&dir);
                *scope = img
                    .directory(&dir)
                    .ok_or(Error::Conflict)?
                    .application
                    .clone();
            }
            if optional {
                first_df.get_or_insert_with(|| dir.clone());
                subdir = Some(ef.fid);
            }
        } else {
            if optional
                && number >= 14
                && subdir != Some(if number == 27 { 0x5fd0 } else { 0x5fc0 })
            {
                return Err(Error::Conflict);
            }
            if commands == [0x80, 0] {
                if optional {
                    return Err(Error::Encoding);
                }
                if !dir.is_empty() {
                    continue;
                }
                commands = &[];
            }
            elementary_file(img, ef, commands, &dir, budget, header)?;
        }
    }
    if !fields.is_empty() {
        // Fields are numbered from [2] in both IoT templates. The loop has
        // already checked the mandatory Files before accepting an extension.
        let last_component = 1 + templates.len() as u8;
        if has_trailing_extension(fields, last_component)? {
            return Err(Error::Unsupported);
        }
        return Err(Error::Encoding);
    }
    if let Some(first_df) = first_df {
        *scope = first_df;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!(
                "../../../vesta-testkit/fixtures/tca/",
                $name,
                ".der"
            ))
            .as_slice()
        };
    }
    const END: &[u8] = &[0xaa, 5, 0xa0, 3, 0x81, 1, 42];
    const AID: &[u8] = &[
        0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x33, 0xff, 1, 0x89, 0, 0, 1, 0,
    ];
    const HEADER: &[u8] = fixture!("iot-header-1");

    fn package(elements: &[&[u8]]) -> Vec<u8> {
        [HEADER, elements.concat().as_slice(), END].concat()
    }

    #[test]
    fn header_scalar_constraints_use_characters_and_unsigned_integer_ranges() {
        // Original IoT Header contains major/minor followed immediately by ICCID.
        assert_eq!(&HEADER[2..9], &[0x80, 1, 3, 0x81, 1, 3, 0x83]);
        fn tagged(tag: u8, bytes: &[u8]) -> Vec<u8> {
            let len = u8::try_from(bytes.len()).unwrap();
            let mut out = vec![tag];
            if len >= 128 {
                out.push(0x81);
            }
            out.push(len);
            out.extend(bytes);
            out
        }
        let check = |major: &[u8], minor: &[u8], name: Option<&[u8]>| {
            let mut fields = tagged(0x80, major);
            fields.extend(tagged(0x81, minor));
            if let Some(name) = name {
                fields.extend(tagged(0x82, name));
            }
            fields.extend(&HEADER[8..]);
            install(&[&tagged(0xa0, &fields)[..], fixture!("iot-1"), END].concat()).err()
        };
        for count in [1, 100, 101] {
            let name = "é".repeat(count);
            assert_eq!(
                check(&[3], &[3], Some(name.as_bytes())),
                (count > 100).then_some(Error::Encoding)
            );
        }
        for invalid in [&[][..], &[0xff]] {
            assert_eq!(check(&[3], &[3], Some(invalid)), Some(Error::Encoding));
        }
        assert_eq!(check(&[0, 255], &[3], None), Some(Error::ProfileVersion));
        assert_eq!(check(&[3], &[0, 255], None), None);
        for invalid in [&[1, 0][..], &[1, 0, 0], &[0xff], &[0, 3]] {
            assert_eq!(check(invalid, &[3], None), Some(Error::Encoding));
            assert_eq!(check(&[3], invalid, None), Some(Error::Encoding));
        }
    }

    #[test]
    fn tca_minimal_profiles_install_declared_files_and_access_rules() {
        let cases = [
            (fixture!("iot-1"), fixture!("opt-iot-1"), 33, 8),
            (fixture!("iot-2"), fixture!("opt-iot-2"), 33, 8),
            (fixture!("iot-3"), fixture!("opt-iot-3"), 37, 16),
            (fixture!("iot-4"), &[][..], 33, 8),
            (fixture!("iot-5"), &[], 37, 9),
            (fixture!("iot-6"), &[], 27, 7),
            (fixture!("iot-7"), &[], 33, 8),
        ];
        for (i, (mandatory, optional, width, count)) in cases.into_iter().enumerate() {
            let image = install(&package(&[mandatory, optional])).unwrap();
            let path = &image.adf(AID).unwrap().path;
            assert_eq!(path, &[0x7f, 0xf1]);
            assert_eq!(
                image.iccid,
                [0x89, 1, 0x99, 0x90, 0, 0x12, 0x34, 0x56, 0x78, 0x93]
            );
            assert_eq!(
                image.content(&[], 0x2f00).unwrap(),
                [&[0x61, 18, 0x4f, 16], AID].concat()
            );
            assert_eq!(
                image.content(path, 0x6f07),
                Some(&[8, 0x29, 0x43, 1, 0x91, 0x34, 0x87, 0x67, 0x65][..])
            );
            let rules = image.content(&[], 0x2f06).unwrap();
            assert_eq!(rules.len(), width * count);
            assert_eq!(
                image.content_id(path, 0x6f06) == image.content_id(&[], 0x2f06),
                i != 6
            );
            if i != 2 {
                for (n, rule) in ACCESS_RULES.iter().take(count).enumerate() {
                    let mut expected = rule.to_vec();
                    if i == 3 && n == 1 {
                        expected[2] = 0x11;
                        expected[13] = 0x4a;
                    }
                    expected.resize(width, 0xff);
                    assert_eq!(
                        &rules[n * width..(n + 1) * width],
                        expected,
                        "case {} record {}",
                        i + 1,
                        n + 1
                    );
                }
            }
            if i == 4 {
                assert_eq!(&rules[width * 8..][..3], &[0x80, 1, 3]);
            }
            if i == 6 {
                assert_eq!(image.content(path, 0x6f06).unwrap().len(), 66);
            }
            assert_eq!(image.content(path, 0x6f46).is_some(), i < 3);
            if i < 3 {
                assert_eq!(
                    &image.content(path, 0x6f46).unwrap()[..4],
                    &[2, 0x54, 0x43, 0x41]
                );
            }
            let subdir = [&path[..], &[0x5f, 0xc0]].concat();
            assert_eq!(image.directory(&subdir).is_some(), i == 1);
            if i == 1 {
                assert_eq!(image.content(&subdir, 0x4f03).unwrap().len(), 124);
            }
        }
    }

    #[test]
    fn iot_file_reference_requires_an_absolute_record() {
        let mut input = fixture!("iot-1");
        let (_, mut fields) = take(&mut input).unwrap();
        let original = fields;
        required(&mut fields, 0xa0).unwrap();
        required(&mut fields, 0x81).unwrap();
        let mut iccid = [0xa4, 7, 0xa1, 5, 0x8b, 3, 0x2f, 6, 0];
        for record in [0, 1, 254, 255] {
            iccid[8] = record;
            let mut pe = vec![
                0xbf,
                0x20,
                u8::try_from(original.len() + iccid.len()).unwrap(),
            ];
            pe.extend(&original[..original.len() - fields.len()]);
            pe.extend(iccid);
            pe.extend(fields);
            assert_eq!(
                install(&package(&[&pe])).err(),
                matches!(record, 0 | 255).then_some(Error::Encoding)
            );
        }
    }

    #[test]
    fn iot_order_can_personalize_a_label_for_3gpp_application_selection() {
        // TCA §9.10.2 provides a default AID. TS 31.101 §13 additionally
        // requires a label. Personalize EF.DIR in the existing IoT template.
        let mut input = fixture!("iot-1");
        let (tag, mut fields) = take(&mut input).unwrap();
        assert_eq!(tag, 0xbf20);
        assert!(input.is_empty());
        let original = fields;
        required(&mut fields, 0xa0).unwrap();
        required(&mut fields, 0x81).unwrap();
        let record = [[0x61, 24, 0x4f, 16].as_slice(), AID, b"\x50\x04USIM"].concat();
        let width = u8::try_from(record.len()).unwrap();
        let fcp = [0xa1, 9, 0x82, 4, 0x42, 0x21, 0, width, 0x80, 1, width];
        let mut directory = vec![0xa5, width + 13];
        directory.extend(fcp);
        directory.extend([0x83, width]);
        directory.extend(&record);
        let mut personalized = vec![
            0xbf,
            0x20,
            u8::try_from(original.len() + directory.len()).unwrap(),
        ];
        personalized.extend(&original[..original.len() - fields.len()]);
        personalized.extend(directory);
        personalized.extend(fields);
        let image = install(&package(&[&personalized])).unwrap();
        assert_eq!(image.content(&[], 0x2f00), Some(record.as_slice()));
        assert!(image.adf(AID).is_some());
    }

    #[test]
    fn iot_header_enforces_first_filesystem_pe_and_unique_templates() {
        let mandatory = fixture!("iot-1");
        let optional = fixture!("opt-iot-1");
        for elements in [
            &[][..],
            &[optional][..],
            &[mandatory, fixture!("iot-2")],
            &[mandatory, optional, fixture!("opt-iot-2")],
        ] {
            assert_eq!(install(&package(elements)).err(), Some(Error::Conflict));
        }
        let mut full_header = HEADER[..24].to_vec();
        full_header[1] = (full_header.len() - 2) as u8;
        assert_eq!(
            install(&[&full_header[..], mandatory, END].concat()).err(),
            Some(Error::Conflict)
        );
        let options = full_header.len();
        assert_eq!(HEADER[options], 0xa9);
        for (in_options, number) in [(true, 1), (false, 10)] {
            for (length, error) in [(0, Error::Unsupported), (1, Error::Encoding)] {
                let mut header = HEADER.to_vec();
                header[1] += 2;
                if in_options {
                    header[options + 1] += 2;
                }
                header.extend([0x80 | number, length]);
                assert_eq!(
                    install(&[&header[..], mandatory, END].concat()).err(),
                    Some(error)
                );
            }
        }
    }

    #[test]
    fn iot_templates_recognize_future_components_after_their_known_fields() {
        let mandatory = fixture!("iot-1");
        for (element, extension) in [(mandatory, 0x98), (fixture!("opt-iot-1"), 0x9c)] {
            for (len, error) in [(0, Error::Unsupported), (1, Error::Encoding)] {
                let mut extended = element.to_vec();
                assert_eq!(usize::from(extended[2]), extended.len() - 3);
                extended[2] += 2;
                extended.extend([extension, len]);
                let input = if element[1] == 0x20 {
                    package(&[&extended])
                } else {
                    package(&[mandatory, &extended])
                };
                assert_eq!(install(&input).err(), Some(error));
            }
        }
    }
}
