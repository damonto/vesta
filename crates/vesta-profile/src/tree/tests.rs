use super::*;

fn image() -> InstalledProfile {
    let mut img = InstalledProfile {
        rfm_changes: Default::default(),
        registry_states: Default::default(),
        additional_open_restrictions: 0,
        domain_restrictions: Default::default(),
        domain_memory: Default::default(),
        domain_process_data: Default::default(),
        domain_objects: Default::default(),
        implicit_apps: Default::default(),
        dynamic_domains: Default::default(),
        dynamic_loads: Default::default(),
        removed_applet_fields: Vec::new(),
        removed_package_fields: Vec::new(),
        removed_gp: Vec::new(),
        reclaimed_load_bytes: 0,
        pending_gp: Vec::new(),
        entropy: None,
        packages: Vec::new(),
        applets: Vec::new(),
        ara: None,
        ara_domain: None,
        ara_provider: None,
        ara_element: None,
        ara_memory: Default::default(),
        iccid: [0; 10],
        provisioning: vec![],
        files: vec![],
        directories: vec![],
    };
    directory(&mut img, &[], &[0xc6, 1, 1], true, None, 1).unwrap();
    img
}

#[test]
fn mf_template_requires_its_asn1_fields_on_admission() {
    let package = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.3.17-v3.der");
    let mut elements = package.as_slice();
    let mut fields = loop {
        let (tag, value) = take(&mut elements).unwrap();
        if tag == 0xb0 {
            break value;
        }
    };
    required(&mut fields, 0xa0).unwrap();
    required(&mut fields, 0x81).unwrap();
    let mut members = Vec::new();
    while !fields.is_empty() {
        let start = fields;
        let (tag, _) = take(&mut fields).unwrap();
        members.push((tag, &start[..start.len() - fields.len()]));
    }
    let parse = |fields: &[u8]| {
        let mut img = image();
        img.directories.clear();
        let mut budget = PROFILE_FILE_BUDGET;
        template_files(
            &mut img,
            templates::FileTemplate {
                pe: 0xb0,
                revision: 1,
            },
            fields,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut FilePolicy::new(1, PackageVersion::V3),
            &mut budget,
        )
    };
    let complete: Vec<_> = members
        .iter()
        .flat_map(|(_, bytes)| *bytes)
        .copied()
        .collect();
    for extension in [&[0xa8, 0][..], &[0x88, 1, 0], &[0x9f, 0x81, 0, 0]] {
        assert_eq!(
            parse(&[&complete, extension].concat()),
            Err(Error::Unsupported)
        );
    }
    assert_eq!(
        parse(&[complete.as_slice(), &[0xa8, 2, 0]].concat()),
        Err(Error::Encoding)
    );
    // EF.PL overrides its ARR. Multi-SE references are unsupported.
    let pl = [0xa3, 10, 0xa1, 8, 0x8b, 6, 0x2f, 6, 0, 1, 1, 2];
    let replace_pl = |replacement: &[u8]| {
        members
            .iter()
            .map(|(tag, bytes)| if *tag == 0xa3 { replacement } else { *bytes })
            .collect::<Vec<_>>()
            .concat()
    };
    let fields = replace_pl(&pl);
    assert_eq!(parse(&fields), Err(Error::Encoding));

    // File.fileDescriptor uses context [1]. APPLICATION 2 belongs to GFM.
    let fields = replace_pl(&[0xa3, 5, 0x62, 3, 0x8b, 1, 1]);
    assert_eq!(parse(&fields), Err(Error::Unsupported));

    for omitted in [0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7] {
        let remaining = members
            .iter()
            .filter(|(tag, _)| *tag != omitted)
            .map(|(_, bytes)| *bytes)
            .collect::<Vec<_>>()
            .concat();
        assert_eq!(parse(&remaining).is_ok(), matches!(omitted, 0xa3 | 0xa7));
    }
}

#[test]
fn isim_template_only_allows_ad_to_be_omitted() {
    // TCA §8.3.4.5.1. Omitting the AD File component creates EF.AD
    // from the template. The other ASN.1 components must be present.
    let mut package =
        include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.4.16-v2.der").as_slice();
    let mut fields = loop {
        let (tag, value) = take(&mut package).unwrap();
        if tag == 0xb5 {
            break value;
        }
    };
    required(&mut fields, 0xa0).unwrap();
    required(&mut fields, 0x81).unwrap();

    let parse = |omit: u16, suffix: &[u8]| -> Result<InstalledProfile> {
        let mut source = fields;
        let mut remaining = Vec::new();
        while !source.is_empty() {
            let start = source;
            let (tag, _) = take(&mut source)?;
            if tag != omit {
                remaining.extend_from_slice(&start[..start.len() - source.len()]);
            }
        }
        remaining.extend_from_slice(suffix);
        let mut img = image();
        // The published ISIM file template links its EF.ARR to MF/2F06.
        img.create_file(
            &[],
            &[
                0x82, 4, 0x42, 0x21, 0, 8, 0x83, 2, 0x2f, 6, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 1, 0x90,
                0, 0x80, 1, 8, 0x88, 0,
            ],
            128,
            |_| false,
            |_, _| true,
        )?;
        let mut budget = PROFILE_FILE_BUDGET;
        template_files(
            &mut img,
            templates::FileTemplate {
                pe: 0xb5,
                revision: 1,
            },
            &remaining,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut FilePolicy::new(1, PackageVersion::V2),
            &mut budget,
        )?;
        Ok(img)
    };
    let no_ad = parse(0xa7, &[]).unwrap();
    let isim = no_ad.application_aids().next().unwrap();
    assert_eq!(
        no_ad.application_content(isim, 0x6fad),
        Some(&[0, 0, 0][..])
    );
    for required in [0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa8] {
        assert_eq!(
            parse(required, &[]).err(),
            Some(Error::Encoding),
            "missing ISIM tag {required:02X}"
        );
    }

    assert_eq!(parse(0xa7, &[0x89, 0]).err(), Some(Error::Unsupported));
    assert_eq!(parse(0xa6, &[0x89, 0]).err(), Some(Error::Encoding));
}

#[test]
fn phonebook_and_eap_mandatory_fields_are_checked_only_on_install() {
    let df = [0xa2, 9, 0xa1, 7, 0x83, 2, 0x6d, 0x35, 0xc6, 1, 1];
    let status = [0xa4, 0]; // present, with template defaults
    let parse = |pe, fields: &[u8]| -> Result<InstalledProfile> {
        let mut img = image();
        let mut app = directory(
            &mut img,
            &[],
            &[
                0x83, 2, 0x7f, 0xf1, 0x84, 7, 0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xc6, 1, 1,
            ],
            false,
            None,
            1,
        )?;
        let mut budget = PROFILE_FILE_BUDGET;
        template_files(
            &mut img,
            templates::FileTemplate { pe, revision: 1 },
            fields,
            &mut app,
            &mut Vec::new(),
            &mut FilePolicy::new(2, PackageVersion::V3),
            &mut budget,
        )?;
        Ok(img)
    };
    for (pe, fields) in [(0xb7, &[][..]), (0xbb, &df[..]), (0xbb, &status[..])] {
        assert_eq!(parse(pe, fields).err(), Some(Error::Encoding));
    }
    for (pe, known_fields, extension) in [
        (0xb1, df.to_vec(), 0xa5),                 // CD ends at ef-icon [4]
        (0xbb, [&df[..], &status].concat(), 0xaa), // EAP ends at ef-realm [9]
    ] {
        let with = |suffix: &[u8]| parse(pe, &[&known_fields[..], suffix].concat());
        assert_eq!(with(&[extension, 0]).err(), Some(Error::Unsupported));
        assert_eq!(
            with(&[extension & !0x20, 0]).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(with(&[extension, 1]).err(), Some(Error::Encoding));
    }

    let current = parse(0xbb, &[&df[..], &status].concat()).unwrap();
    assert_eq!(
        current.content(&[0x7f, 0xf1, 0x6d, 0x35], 0x4f02),
        Some(&[0][..])
    );
}

#[test]
fn template_directory_rejects_forbidden_and_duplicate_attributes_only_on_install() {
    let parse = |extra: &[u8], version| {
        let mut img = image();
        let fcp = [&[0xc6, 1, 1][..], extra].concat();
        let n = u8::try_from(fcp.len()).unwrap();
        let fields = [&[0xa2, n + 2, 0xa1, n][..], &fcp].concat();
        let mut budget = PROFILE_FILE_BUDGET;
        template_files(
            &mut img,
            templates::FileTemplate {
                pe: 0xb1,
                revision: 1,
            },
            &fields,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut FilePolicy::new(2, version),
            &mut budget,
        )?;
        Ok(img)
    };
    for version in [PackageVersion::V2, PackageVersion::V3] {
        for extra in [
            &[0x82, 2, 0x38, 0x21][..],
            &[0x80, 1, 8],
            &[0x88, 1, 8],
            &[0xa5, 0],
            &[0xc6, 1, 2],
            &[0x8a, 1, 2],
            &[0x8b, 3, 0x2f, 6, 0], // Only v2 ADF.USIM and ADF.ISIM accept record zero.
            &[0x8b, 6, 0x2f, 6, 0, 1, 1, 2],
            &[0x83, 2, 0x7f, 0x11, 0x83, 2, 0x7f, 0x20],
        ] {
            assert_eq!(parse(extra, version).err(), Some(Error::Encoding));
        }
        assert_eq!(parse(&[0x81, 0], version).err(), Some(Error::Unsupported));
        let img = parse(&[0x83, 2, 0x7f, 0x20, 0x8a, 1, 4], version).unwrap();
        assert_eq!(img.directory(&[0x7f, 0x20]).unwrap().life_cycle, 4);
    }
}

#[test]
fn template_elementary_file_rejects_directory_attributes() {
    for extra in [&[0x84, 5, 1, 2, 3, 4, 5][..], &[0xc6, 1, 1]] {
        let mut img = image();
        let mut fields = vec![0xa2, 5, 0xa1, 3, 0xc6, 1, 1]; // DF.CD
        let fcp = [&[0x80, 1, 8][..], extra].concat(); // EF.LAUNCHPAD
        fields.extend([0xa3, fcp.len() as u8 + 2, 0xa1, fcp.len() as u8]);
        fields.extend(fcp);
        let mut budget = PROFILE_FILE_BUDGET;
        assert_eq!(
            template_files(
                &mut img,
                templates::FileTemplate {
                    pe: 0xb1,
                    revision: 1
                },
                &fields,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut FilePolicy::new(1, PackageVersion::V3),
                &mut budget,
            ),
            Err(Error::Encoding)
        );
    }
}

#[test]
fn template_special_file_information_uses_annex_defaults_and_explicit_c0() {
    let template = templates::FileTemplate {
        pe: 0xb3,
        revision: 1,
    };
    for (fid, high) in [(0x6f07, false), (0x6f08, true)] {
        let default = template.created().find(|ef| ef.fid == fid).unwrap();
        for flags in [None, Some(0), Some(0x80), Some(0xc0)] {
            let fcp = flags.map(|n| [0xa5, 3, 0xc0, 1, n]);
            let mut budget = PROFILE_FILE_BUDGET;
            let file = initialize_file(
                FileSource::Template(PackageVersion::V3),
                fcp.as_ref().map_or(&[][..], |bytes| bytes.as_slice()),
                &[],
                &[0x7f, 1],
                &mut budget,
                (Some(&default), Some(fid)),
            )
            .unwrap();
            let FileDefinition::Create(file, None) = file else {
                panic!("expected an EF")
            };
            assert_eq!(
                file.high_update_activity,
                flags.map_or(high, |n| n & 0x80 != 0)
            );
            assert_eq!(
                file.accessible_when_deactivated,
                flags.is_some_and(|n| n & 0x40 != 0)
            );
        }
    }
}

#[test]
fn telecom_v1_checks_the_parent_of_each_requested_file() {
    let df = [0xa2, 5, 0xa1, 3, 0xc6, 1, 1];
    let graphics = [0xa9, 5, 0xa1, 3, 0xc6, 1, 1];
    let book = [0xaf, 5, 0xa1, 3, 0xc6, 1, 1];
    let psc = [0xb4, 0]; // EF.PSC with its template defaults.
    let parse = |fields: &[u8]| -> Result<InstalledProfile> {
        let mut img = image();
        template_files(
            &mut img,
            templates::FileTemplate {
                pe: 0xb2,
                revision: 1,
            },
            fields,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut FilePolicy::new(2, PackageVersion::V2),
            &mut 65535,
        )?;
        Ok(img)
    };
    let valid = [&df[..], &book, &psc].concat();
    assert_eq!(
        parse(&valid)
            .unwrap()
            .content(&[0x7f, 0x10, 0x5f, 0x3a], 0x4f22),
        Some(&[0; 4][..])
    );
    let missing = [&df[..], &graphics, &psc].concat();
    assert_eq!(parse(&missing).err(), Some(Error::Conflict));
    assert_eq!(parse(&psc).err(), Some(Error::Encoding));

    // Reject MCS from v2 under a v1 OID, even if the supplied FCP is complete.
    let unknown = [
        0xbf, 40, 14, 0xa1, 12, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 1, 0x80, 2, 0, 1,
    ];
    assert_eq!(
        parse(&[&df[..], &unknown].concat()).err(),
        Some(Error::Encoding)
    );
}

#[test]
fn telecom_v2_mcs_and_v2x_use_separate_directories() {
    let df = [0xa1, 3, 0xc6, 1, 1];
    let mut fields = vec![0xa2, 5];
    fields.extend(df);
    for (dir, table, config) in [(40, 0xab, 0x81), (43, 0xcd, 0x82)] {
        fields.extend([0xbf, dir, 5]);
        fields.extend(df);
        fields.extend([0xbf, dir + 1, 8, 0xa1, 3, 0x80, 1, 1, 0x83, 1, table]);
        fields.extend([
            0xbf,
            dir + 2,
            10,
            0xa1,
            3,
            0x80,
            1,
            16,
            0x83,
            3,
            config,
            1,
            table,
        ]);
    }
    for field in [46, 47] {
        fields.extend([0xbf, field, 8, 0xa1, 3, 0x80, 1, 1, 0x83, 1, field]);
    }
    let parse = |fields: &[u8]| -> Result<InstalledProfile> {
        let mut img = image();
        template_files(
            &mut img,
            templates::FileTemplate {
                pe: 0xb2,
                revision: 2,
            },
            fields,
            &mut Vec::new(),
            &mut Vec::new(),
            &mut FilePolicy::new(2, PackageVersion::V3),
            &mut 65535,
        )?;
        Ok(img)
    };
    let img = parse(&fields).unwrap();
    for (dir, table, config) in [(0x3d, 0xab, 0x81), (0x3e, 0xcd, 0x82)] {
        let path = [0x7f, 0x10, 0x5f, dir];
        assert_eq!(img.content(&path, 0x4f01), Some(&[table][..]));
        let file = img.lookup(&path, 0x4f02).unwrap();
        assert_eq!(file.data, [config, 1, table]);
        assert_eq!(file.descriptor, [0x79, 0x21]);
        assert_eq!(file.sfi, Some(2));
        assert_eq!(file.arr, [0x6f, 6, 2]);
    }
    for (fid, value) in [(0x4f03, 46), (0x4f04, 47)] {
        let file = img.lookup(&[0x7f, 0x10, 0x5f, 0x3e], fid).unwrap();
        assert_eq!(file.data, [value]);
        assert_eq!(file.sfi, None);
    }
    // Omitting DF.V2X must not put its children in the preceding DF.MCS.
    let v2x = fields
        .windows(3)
        .position(|tag| tag == [0xbf, 43, 5])
        .unwrap();
    fields.drain(v2x..v2x + 8);
    assert!(matches!(parse(&fields), Err(Error::Conflict)));
}

const CREATE_DF: &[u8] = &[
    0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x71, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x81, 2, 0, 0, 0xc6,
    9, 0x90, 1, 0x80, 0x95, 1, 8, 0x83, 1, 1,
];
const CREATE_EF: &[u8] = &[
    0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 0x12, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x80, 2, 0, 4,
];
const DF: &[u8] = &[0x7f, 0x71];

fn create(storage: &AppletFiles<'_>, path: &[u8], fcp: &[u8]) -> Result<()> {
    let mut tree = storage.borrow_files();
    StructurePlan::create(storage.view(&tree), path, fcp, None, &[])?
        .apply(storage, &mut tree, &mut None)
}
fn delete(storage: &AppletFiles<'_>, path: &[u8], fid: u16) -> Result<()> {
    let mut tree = storage.borrow_files();
    StructurePlan::delete(storage.view(&tree), path, fid)?.apply(storage, &mut tree, &mut None)
}

#[test]
fn administrative_fids_are_unique_across_adjacent_levels_and_df_links() {
    let mut img = image();
    let source = directory(
        &mut img,
        &[],
        &[0x83, 2, 0x7f, 1, 0xc6, 1, 1],
        false,
        None,
        2,
    )
    .unwrap();
    let parent = directory(
        &mut img,
        &[],
        &[0x83, 2, 0x7f, 2, 0xc6, 1, 1],
        false,
        None,
        2,
    )
    .unwrap();
    let alias = directory(
        &mut img,
        &parent,
        &[0x83, 2, 0x5f, 1, 0xc7, 2, 0x7f, 1],
        false,
        None,
        2,
    )
    .unwrap();
    let separate = directory(
        &mut img,
        &[],
        &[0x83, 2, 0x7f, 3, 0xc6, 1, 1],
        false,
        None,
        2,
    )
    .unwrap();
    let (_, storage) = img.applet_files();
    create(&storage, &parent, CREATE_EF).unwrap();
    for path in [&source, &alias] {
        assert_eq!(create(&storage, path, CREATE_EF), Err(Error::Conflict));
    }
    delete(&storage, &parent, 0x4f12).unwrap();
    create(&storage, &source, CREATE_EF).unwrap();
    assert_eq!(create(&storage, &parent, CREATE_EF), Err(Error::Conflict));
    assert_eq!(create(&storage, &[], CREATE_EF), Err(Error::Conflict));
    create(&storage, &separate, CREATE_EF).unwrap();

    // Parent DF itself, and the other name of the currently selected DF.
    for id in [&parent[..], &alias[2..]] {
        let mut ef = CREATE_EF.to_vec();
        ef[6..8].copy_from_slice(id);
        assert_eq!(create(&storage, &source, &ef), Err(Error::Conflict));
    }
}

#[test]
fn administrative_sfis_include_platform_files_only_in_mf() {
    let mut img = image();
    let platform = &[0x2f07, 0x2f08];
    let mut ef = CREATE_EF.to_vec();
    ef[7] = 0x27; // Implicit SFI 7.
    let (_, storage) = img.applet_files();
    let verify = |path: &[u8], fcp: &[u8], expected| {
        let tree = storage.borrow_files();
        let result = StructurePlan::create(storage.view(&tree), path, fcp, None, platform);
        assert_eq!(result.map(|_| ()), expected);
    };
    verify(&[], &ef, Err(Error::Conflict));
    ef.extend([0x88, 1, 0x40]); // Explicit SFI 8.
    verify(&[], &ef, Err(Error::Conflict));
    create(&storage, &[], CREATE_DF).unwrap();
    verify(DF, &ef, Ok(()));
    // With neither platform file configured, this SFI is available.
    create(&storage, &[], &ef).unwrap();
    let snapshot = img.structure_snapshot().unwrap();
    let mut reopened = image();
    reopened.restore_structure(&snapshot).unwrap();
    assert_eq!(reopened.file_by_sfi(&[], 8).unwrap().fid, 0x4f27);
    ef.pop();
    *ef.last_mut().unwrap() = 0; // Empty SFI object disables SFI addressing.
    ef[7] = 0x28;
    let (_, storage) = reopened.applet_files();
    let tree = storage.borrow_files();
    assert!(StructurePlan::create(storage.view(&tree), &[], &ef, None, platform).is_ok());
}

#[test]
fn restore_rejects_adjacent_fid_collisions() {
    let mut img = image();
    let (_, storage) = img.applet_files();
    create(&storage, &[], CREATE_DF).unwrap();
    create(&storage, &[], CREATE_EF).unwrap();
    let mut snapshot = img.structure_snapshot().unwrap();
    snapshot.extend([3, 2]);
    snapshot.extend(DF);
    snapshot.extend((CREATE_EF.len() as u16).to_be_bytes());
    snapshot.extend(CREATE_EF);
    assert_eq!(image().restore_structure(&snapshot), Err(Error::Conflict));
}

#[test]
fn record_width_limits_apply_to_creation_and_restore() {
    let mut fcp = [
        0x82, 4, 0x46, 0x21, 0, 255, 0x83, 2, 0x4f, 0x12, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x80, 2,
        0, 255,
    ];
    // Validate the record width in the serialized FCP as well as on creation.
    let mut snapshot = b"VFS1".to_vec();
    snapshot.extend_from_slice(&[3, 0, 0, fcp.len() as u8]);
    snapshot.extend_from_slice(&fcp);
    assert_eq!(
        image().restore_structure(&snapshot),
        Err(Error::Unsupported)
    );

    for (descriptor, width, valid) in [
        (0x06, 255, false),
        (0x46, 255, false),
        (0x06, 254, true),
        (0x46, 254, true),
        (0x42, 255, true),
        (0x02, 255, true),
    ] {
        fcp[2] = descriptor;
        fcp[5] = width;
        fcp[21] = width;
        let mut card = image();
        let (_, storage) = card.applet_files();
        let result = create(&storage, &[], &fcp);
        if valid {
            result.unwrap();
            assert_eq!(card.content(&[], 0x4f12).unwrap().len(), usize::from(width));
        } else {
            assert_eq!(result, Err(Error::Unsupported));
            assert!(card.content(&[], 0x4f12).is_none());
        }
    }
}

#[test]
fn resume_checks_existing_file_growth_without_pending_writes() {
    let mut card = image();
    let (_, storage) = card.applet_files();
    create(&storage, &[], CREATE_DF).unwrap();
    create(&storage, DF, CREATE_EF).unwrap();
    let growth = card.file_tree().file_growth();
    assert!(growth > 0);
    assert_eq!(
        card.resume_uicc_session(&[], &[], growth - 1),
        Err(Error::InsufficientMemory)
    );
    card.resume_uicc_session(&[], &[], growth).unwrap();
}

#[test]
fn recreated_tree_restores_final_entries_and_sizes_atomically() {
    let mut card = image();
    let (_, storage) = card.applet_files();
    create(&storage, &[], CREATE_DF).unwrap();
    create(&storage, DF, CREATE_EF).unwrap();
    {
        let mut tree = storage.borrow_files();
        tree[0].data.fill(42);
    }
    delete(&storage, &[], 0x7f71).unwrap();
    create(&storage, &[], CREATE_DF).unwrap();
    create(&storage, DF, CREATE_EF).unwrap();
    let snapshot = card.structure_snapshot().unwrap();
    assert_eq!(card.content(DF, 0x4f12), Some([0xff; 4].as_slice()));
    assert_eq!(card.pin_references(DF), [1]);
    assert_eq!(card.directories().count(), 2);
    let mut fresh = image();
    let sizes = [(DF.to_vec(), 0x4f12, 2)];
    let mut malformed = snapshot.clone();
    malformed.push(3);
    assert!(fresh
        .restore_structure_with_sizes(&malformed, &sizes)
        .is_err());
    assert!(fresh.directory(DF).is_none());
    fresh
        .restore_structure_with_sizes(&snapshot, &sizes)
        .unwrap();
    assert_eq!(fresh.content(DF, 0x4f12), Some([0xff; 2].as_slice()));
    assert_eq!(fresh.file_tree().file_growth(), 2);
    assert!(fresh.structure_snapshot().is_none());
    assert_eq!(
        fresh.directory(DF).unwrap().pin_objects.as_deref(),
        Some([0x95, 1, 8, 0x83, 1, 1].as_slice())
    );
}

#[test]
fn overlay_cannot_attach_upp_children_to_a_recreated_directory() {
    let mut card = image();
    directory(
        &mut card,
        &[],
        &[0x83, 2, 0x7f, 0x71, 0xc6, 1, 1],
        false,
        None,
        2,
    )
    .unwrap();
    let mut encoded = vec![0x62, CREATE_EF.len() as u8];
    encoded.extend_from_slice(CREATE_EF);
    let FileDefinition::Create(file, link) = read_file(&encoded, DF, &mut 4, None, None).unwrap()
    else {
        unreachable!();
    };
    card.register_file(file, link).unwrap();
    let mut snapshot = b"VFS1".to_vec();
    snapshot.extend_from_slice(&[1, 2, 0x7f, 0x71, 0, 0, 2, 0, 0, CREATE_DF.len() as u8]);
    snapshot.extend_from_slice(CREATE_DF);
    assert_eq!(card.restore_structure(&snapshot), Err(Error::Conflict));
    assert_eq!(card.directory(DF).unwrap().identification, 2);
    assert_eq!(card.content(DF, 0x4f12).unwrap(), [0xff; 4]);
}

#[test]
fn restore_charges_final_sizes_when_original_creates_exceed_budget() {
    let mut card = image();
    let mut snapshot = b"VFS1".to_vec();
    let mut sizes = Vec::new();
    for fid in 0x4000u16..0x4081 {
        let mut fcp = CREATE_EF.to_vec();
        fcp[6..8].copy_from_slice(&fid.to_be_bytes());
        fcp[18..20].copy_from_slice(&u16::MAX.to_be_bytes());
        fcp.extend_from_slice(&[0x88, 0]); // Explicitly no SFI.
        snapshot.extend_from_slice(&[3, 0, 0, fcp.len() as u8]);
        snapshot.extend_from_slice(&fcp);
        sizes.push((Vec::new(), fid, 1));
    }
    assert_eq!(
        card.restore_structure(&snapshot),
        Err(Error::InsufficientMemory)
    );
    assert!(card.files.is_empty());
    card.restore_structure_with_sizes(&snapshot, &sizes)
        .unwrap();
    assert_eq!(card.file_tree().file_growth(), 129);
}

#[test]
fn failed_install_restores_pre_structure_writes_and_dirtiness() {
    let mut card = image();
    let (_, storage) = card.applet_files();
    create(&storage, &[], CREATE_EF).unwrap();
    card.clear_modified();
    let (_, storage) = card.applet_files();
    let result = storage.installing(&mut Vec::new(), |storage, _| {
        {
            let mut files = storage.borrow_files();
            storage.before_write(0, &files[0]);
            files[0].data[1] = 42;
            files[0].modified = true;
        }
        delete(storage, &[], 0x4f12)?;
        create(storage, &[], CREATE_DF)?;
        Err::<(), _>(Error::Conflict)
    });
    assert_eq!(result, Err(Error::Conflict));
    assert!(card.structure_snapshot().is_none());
    assert!(card.directory(DF).is_none());
    assert_eq!(card.content(&[], 0x4f12), Some([0xff; 4].as_slice()));
    assert_eq!(card.modified_files().count(), 0);
}

#[test]
fn administrative_creation_and_replay_support_security_environment_references() {
    fn file(arr: &[u8]) -> Result<Vec<u8>> {
        let mut fcp = vec![
            0x62,
            (13 + arr.len()) as u8,
            0x82,
            2,
            0x41,
            0x21,
            0x83,
            2,
            0x4f,
            1,
            0x80,
            1,
            1,
            0x8b,
            arr.len() as u8,
        ];
        fcp.extend_from_slice(arr);
        match read_file(&fcp, &[], &mut 1, None, None)? {
            FileDefinition::Create(ef, _) => Ok(ef.arr.clone()),
            _ => Err(Error::Encoding),
        }
    }
    let reference = [0x2f, 6, 0, 1, 1, 2];
    assert_eq!(file(&reference).unwrap(), reference);
    let mut card = image();
    let (_, storage) = card.applet_files();
    let fcp = [&CREATE_EF[..12], &[6], &reference, &CREATE_EF[16..]].concat();
    create(&storage, &[], &fcp).unwrap();
    assert_eq!(card.entry(&[], 0x4f12).unwrap().arr, reference);
    for invalid in [
        &[0x2f, 6, 0, 1, 0, 2][..],
        &[0x2f, 6, 1, 0][..],
        &[0x2f, 6, 1, 1, 0][..],
    ] {
        assert_eq!(file(invalid), Err(Error::Encoding));
    }
}

#[test]
fn linked_df_sees_future_children_and_preserves_alias_fcp() {
    let mut img = image();
    let source = directory(
        &mut img,
        &[],
        &[0x83, 2, 0x7f, 0x10, 0xc6, 1, 1],
        false,
        None,
        2,
    )
    .unwrap();
    let alias = directory(
        &mut img,
        &[],
        &[0x83, 2, 0x7f, 0x11, 0xc7, 2, 0x7f, 0x10, 0x8b, 1, 9],
        false,
        None,
        2,
    )
    .unwrap();
    assert_eq!(img.directory(&alias).unwrap().arr, [0x2f, 6, 9]);
    let child = directory(
        &mut img,
        &alias,
        &[0x83, 2, 0x5f, 0x11, 0xc6, 1, 1],
        false,
        None,
        2,
    )
    .unwrap();
    let alias_child = [alias.as_slice(), &[0x5f, 0x11]].concat();
    assert_eq!(img.directory(&alias_child).unwrap().path, child);
    let mut budget = 1024;
    let FileDefinition::Create(file, link) = read_file(
        &[
            0x62, 14, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 0x12, 0x8b, 1, 1, 0x80, 1, 4,
        ],
        &alias_child,
        &mut budget,
        None,
        None,
    )
    .unwrap() else {
        panic!("expected EF")
    };
    img.register_file(file, link).unwrap();
    img.contents_mut(&alias_child, 0x4f12).unwrap()[1] = 42;
    assert_eq!(
        img.content(&child, 0x4f12),
        Some([255, 42, 255, 255].as_slice())
    );
    assert_eq!(
        img.restore_content(&alias_child, 0x4f12, vec![0; 4]),
        Err(Error::Conflict)
    );
    assert_eq!(
        img.restore_active(&alias_child, 0x4f12, false),
        Err(Error::Conflict)
    );
    assert_eq!(img.entry(&child, 0x4f12).unwrap().life_cycle, 5);
    img.restore_active(&child, 0x4f12, false).unwrap();
    assert_eq!(img.entry(&alias_child, 0x4f12).unwrap().life_cycle, 4);
    assert_eq!(
        directory(
            &mut img,
            &source,
            &[0x83, 2, 0x5f, 0xaa, 0xc7, 2, 0x7f, 0x10],
            false,
            None,
            3,
        ),
        Err(Error::Conflict)
    );
}

#[test]
fn linked_ef_copies_initial_status_and_shares_only_the_content_overlay() {
    let mut img = image();
    let mut budget = 1;
    let mut create = |attributes: &[u8]| {
        let mut encoded = vec![0x62, attributes.len() as u8];
        encoded.extend_from_slice(attributes);
        let FileDefinition::Create(file, link) =
            read_file(&encoded, &[], &mut budget, None, None).unwrap()
        else {
            panic!("expected EF")
        };
        img.register_file(file, link).unwrap();
    };
    // Transparent source is deactivated. The first link inherits this state,
    // the second points to the first but explicitly starts activated.
    create(&[
        0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 0x41, 0x8a, 1, 4, 0x8b, 1, 1, 0x80, 1, 1,
    ]);
    create(&[
        0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 0x42, 0x8b, 1, 2, 0xc7, 2, 0x2f, 0x41,
    ]);
    create(&[
        0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 0x43, 0x8a, 1, 5, 0x8b, 1, 3, 0xc7, 2, 0x2f, 0x42,
    ]);
    assert_eq!(budget, 0);
    for (fid, status, rule) in [(0x2f41, 4, 1), (0x2f42, 4, 2), (0x2f43, 5, 3)] {
        let file = img.entry(&[], fid).unwrap();
        assert_eq!(file.life_cycle, status);
        assert_eq!(file.arr, [0x2f, 6, rule]);
        assert_eq!(img.content_id(&[], fid), Some(0));
    }
    img.contents_mut(&[], 0x2f43).unwrap()[0] = 0x51;
    img.set_active(&[], 0x2f42, true).unwrap();
    assert_eq!(img.content(&[], 0x2f41), Some(&[0x51][..]));
    assert_eq!(img.entry(&[], 0x2f41).unwrap().life_cycle, 4);
    assert_eq!(
        img.modified_files().collect::<Vec<_>>(),
        [(&[][..], 0x2f41, &[0x51][..])]
    );
    assert_eq!(
        img.modified_statuses().collect::<Vec<_>>(),
        [(&[][..], 0x2f42, true)]
    );
}

#[test]
fn restoring_oversized_file_inventory_leaves_every_file_untouched() {
    let mut img = image();
    let mut sizes = Vec::new();
    for n in 0..129u8 {
        let fcp = [
            0x62, 13, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, n, 0x80, 1, 1, 0x88, 0,
        ];
        let FileDefinition::Create(file, link) = read_file(&fcp, &[], &mut 1, None, None).unwrap()
        else {
            panic!("expected EF")
        };
        sizes.push((vec![], file.fid, usize::from(u16::MAX)));
        img.register_file(file, link).unwrap();
    }
    assert_eq!(
        img.restore_file_sizes(&sizes),
        Err(Error::InsufficientMemory)
    );
    assert!(img.files.iter().all(|file| file.data.len() == 1));
}

#[test]
fn failed_install_restores_resized_content_and_pending_size_overlay() {
    let mut img = image();
    let fcp = [0x62, 11, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 1, 0x80, 1, 2];
    let FileDefinition::Create(file, link) = read_file(&fcp, &[], &mut 2, None, None).unwrap()
    else {
        panic!("expected EF")
    };
    img.register_file(file, link).unwrap();
    let file = &mut img.files[0];
    file.data = vec![1, 2, 3];
    file.mark_resized();
    let (_, files) = img.applet_files();
    let result = files.installing(&mut Vec::new(), |storage, _| {
        let mut files = storage.borrow_files();
        storage.before_write(0, &files[0]);
        files[0].data.truncate(1);
        files[0].mark_resized();
        Err::<(), _>(Error::Conflict)
    });
    assert_eq!(result, Err(Error::Conflict));
    assert_eq!(img.content(&[], 0x4f01), Some([1, 2, 3].as_slice()));
    assert_eq!(
        img.resized_files().collect::<Vec<_>>(),
        [(&[][..], 0x4f01, 3)]
    );
    img.clear_modified();
    assert_eq!(img.resized_files().count(), 0);
}

#[test]
fn record_geometry_must_be_addressable_before_installation() {
    let read = |desc: &[u8], size: u16| {
        let mut fcp = vec![0x62, (desc.len() + 10) as u8, 0x82, desc.len() as u8];
        fcp.extend_from_slice(desc);
        fcp.extend([0x83, 2, 0x4f, 0x01, 0x80, 2]);
        fcp.extend(size.to_be_bytes());
        let mut budget = 65535;
        read_file(&fcp, &[], &mut budget, None, None).map(|_| budget)
    };
    for kind in [0x42, 0x46] {
        let desc = [kind, 0x21, 0, 2];
        assert_eq!(read(&desc, 508), Ok(65535 - 508));
        for size in [0, 1, 3, 510] {
            assert_eq!(read(&desc, size), Err(Error::Encoding));
        }
        assert_eq!(read(&[kind, 0x21], 2), Err(Error::Encoding));
        assert_eq!(read(&[kind, 0x21, 1, 0], 256), Err(Error::Encoding));
    }
}

#[test]
fn usim_template_revisions_install_files_under_the_current_adf() {
    let usim_fields = [
        0xa2, 18, 0xa1, 16, 0x83, 2, 0x7f, 0xd0, 0x84, 7, 0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xc6, 1,
        1, // ADF.USIM
        0xa3, 0, // EF.IMSI
        0xa4, 11, 0xa1, 9, 0x82, 4, 0x42, 0x21, 0, 8, 0x80, 1, 8, // EF.ARR
        0xa8, 0, 0xad, 0, 0xae, 0, 0xb2, 0, 0xb6, 0, // UST, SPN, EST, ACC and ECC
    ];
    let opl = [0xbf, 39, 0]; // EF.OPL, use template record geometry
    for (revision, ust_len, opl_width) in [(1, 14, 18), (2, 17, 8)] {
        let mut img = image();
        let mut app = Vec::new();
        let mut scope = Vec::new();
        let mut budget = PROFILE_FILE_BUDGET;
        let mut install = |pe, fields: &[u8]| {
            template_files(
                &mut img,
                templates::FileTemplate { pe, revision },
                fields,
                &mut app,
                &mut scope,
                &mut FilePolicy::new(1, PackageVersion::V3),
                &mut budget,
            )
        };
        install(0xb3, &usim_fields).unwrap();
        let mut optional = opl.to_vec();
        if revision == 2 {
            optional.extend([
                0xbf, 80, 0, // EF.FromPreferred
                0xbf, 85, 8, 0xa1, 3, 0x80, 1, 1, 0x83, 1, 0x31, // EF.EARFCNLIST
                0xbf, 86, 9, 0xa1, 3, 0x80, 1, 16, 0x83, 2, 0x80, 0, // EF.MUDMIDCONFIGDATA
            ]);
        }
        install(0xb4, &optional).unwrap();
        assert_eq!(app, [0x7f, 0xd0]);
        assert_eq!(img.lookup(&app, 0x6f38).unwrap().data.len(), ust_len);
        let opl = img.lookup(&app, 0x6fc6).unwrap();
        assert_eq!(opl.data.len(), 5 * usize::from(opl_width));
        assert_eq!(opl.descriptor, [0x42, 0x21, 0, opl_width]);
        assert!(img.lookup(&[], 0x6fc6).is_none());
        if revision == 2 {
            assert_eq!(img.content(&app, 0x6ff7), Some([0].as_slice()));
            let earfcn = img.lookup(&app, 0x6ffd).unwrap();
            assert_eq!(earfcn.data, [0x31]);
            assert_eq!(earfcn.arr, [0x6f, 6, 10]);
            let mud = img.lookup(&app, 0x6ffe).unwrap();
            assert_eq!(mud.descriptor, [0x79, 0x21]);
            assert_eq!(mud.data, [0x80, 0]);
            assert_eq!(mud.arr, [0x6f, 6, 2]);
            assert_eq!(mud.sfi, None);
        } else {
            assert!(img.lookup(&app, 0x6ffe).is_none());
        }
    }
}

#[test]
fn saip_does_not_replace_an_inline_rule_with_a_template_default() {
    let default = &templates::created(0xb3)[0];
    for rule in [&[0x8c, 2, 1, 0xff][..], &[0xab, 5, 0x80, 1, 1, 0x97, 0]] {
        for tag in [0xa1, 0x62] {
            let object = [&[tag, rule.len() as u8][..], rule].concat();
            assert!(matches!(
                read_file(&object, &[], &mut 1024, Some(default), Some(default.fid)),
                Err(Error::Unsupported)
            ));
        }
        let fcp = [&[0x83, 2, 0x7f, 0x71, 0xc6, 1, 1][..], rule].concat();
        let mut profile = image();
        assert_eq!(
            directory(&mut profile, &[], &fcp, false, None, 1),
            Err(Error::Unsupported)
        );
        assert!(profile.directory(DF).is_none());
    }
    let fcp = [0x83, 2, 0x7f, 0x71, 0xc6, 1, 1, 0x8b, 1, 4, 0x8b, 1, 7];
    assert_eq!(
        directory(&mut image(), &[], &fcp, false, None, 1),
        Err(Error::Encoding)
    );
}

#[test]
fn template_attributes_and_content_apply_without_an_explicit_fcp() {
    let mut budget = 1024;
    let ad = templates::created(0xb3)
        .iter()
        .find(|f| f.fid == 0x6fad)
        .unwrap();
    let FileDefinition::Create(file, _) = read_file(
        &[0x82, 1, 1, 0x83, 1, 0x42],
        &[],
        &mut budget,
        Some(ad),
        Some(ad.fid),
    )
    .unwrap() else {
        panic!("expected EF")
    };
    assert_eq!(file.fid, 0x6fad);
    assert_eq!(file.sfi, Some(3));
    assert_eq!(file.data, [0, 0x42, 0, 2]);
    assert!(matches!(
        read_file(&[0x80, 0], &[], &mut budget, Some(ad), Some(ad.fid)),
        Ok(FileDefinition::DoNotCreate)
    ));
    let spec = templates::optional(0xb4, 15).unwrap(); // EF.PLMNwAcT
    let FileDefinition::Create(file, _) =
        read_file(&[], &[], &mut budget, Some(spec), Some(spec.fid)).unwrap()
    else {
        panic!("expected EF")
    };
    assert_eq!(file.data, [255, 255, 255, 0, 0].repeat(8));
}
