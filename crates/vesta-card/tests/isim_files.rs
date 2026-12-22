//! TS 31.103 Release 17: ISIM files, service availability and access conditions.
#[path = "common/ber_config.rs"]
mod ber_config;
mod common;
#[path = "common/file_control.rs"]
mod file_control;

use vesta_card::ApduTransport;

fn select_application(aid: &[u8]) -> Vec<u8> {
    let mut select = vec![0, 0xa4, 4, 0x0c, aid.len().try_into().unwrap()];
    select.extend_from_slice(aid);
    select
}

fn lab_order(name: &str) -> vesta_profile::InstalledProfile {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let path = std::path::Path::new(&lab).join("smdpp-data/upp").join(name);
    vesta_profile::install(&std::fs::read(path).unwrap()).unwrap()
}

const VERIFY_PIN: [u8; 13] = [0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255];
const VERIFY_ADM1: &[u8] = &[
    0, 0x20, 0, 10, 8, b'5', b'5', b'5', b'5', b'5', b'5', b'5', b'5',
];

#[test]
fn isim_files_have_the_personalized_structure_and_access_conditions() {
    for transport in [
        ApduTransport::T0,
        ApduTransport::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        },
    ] {
        let mut select_isim = Vec::new();
        let mut card = common::card_with_usim(|image, _| {
            let isim = image
                .application_aids()
                .find(|aid| aid.starts_with(vesta_profile::ISIM_PREFIX))
                .unwrap();
            select_isim = select_application(isim);
        });
        card.set_transport(transport);

        let mut enable = VERIFY_PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&select_isim), [0x90, 0]);
        assert_eq!(card.transmit(&enable), [0x90, 0]);
        for (fid, sfi, structure, min_len) in [
            (0x02, 2, 1, 2), // IMPI
            (0x03, 5, 1, 2), // DOMAIN
            (0x04, 4, 2, 2), // IMPU
            (0xad, 3, 1, 3), // AD
            (0x06, 6, 2, 1), // ARR
            (0x07, 7, 1, 2), // IST, required if the ISIM provides optional services
        ] {
            card.reset_port();
            assert_eq!(card.transmit(&select_isim), [0x90, 0]);
            let response = card.transmit(&[0, 0xa4, 0, 4, 2, 0x6f, fid, 0]);
            let fields = file_control::fields(&response);
            assert_eq!(fields[&0x83], [0x6f, fid]);
            let descriptor = fields[&0x82];
            assert_eq!(descriptor[0] & 0x3f, structure);
            match fields.get(&0x88) {
                Some(value) => assert_eq!(*value, [sfi << 3]),
                None => assert_eq!(sfi, fid & 31),
            }
            let size = usize::from(u16::from_be_bytes(fields[&0x80].try_into().unwrap()));
            assert!(size >= min_len, "EF 6F{fid:02X} length {size}");
            let read = if structure == 2 {
                let len = usize::from(u16::from_be_bytes([descriptor[2], descriptor[3]]));
                assert!(len >= min_len);
                assert_eq!(size, len * usize::from(descriptor[4]));
                [0, 0xb2, 1, 4, u8::try_from(len).unwrap()]
            } else {
                [0, 0xb0, 0, 0, u8::try_from(size).unwrap()]
            };
            let expected = if matches!(fid, 0xad | 0x06) {
                [0x90, 0]
            } else {
                [0x69, 0x82]
            };
            assert_eq!(
                card.transmit(&read).last_chunk(),
                Some(&expected),
                "READ 6F{fid:02X}"
            );
            assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
            let data = card.transmit(&read);
            let content = data.strip_suffix(&[0x90, 0]).unwrap();
            assert_eq!(content.len(), usize::from(read[4]));
            // TS 31.103 §§4.2.2–4.2.4 use tag 80 for all three UTF-8 identities.
            let identity = match fid {
                0x02 => Some("001010123456789@test.3gpp.com"),
                0x03 => Some("test.3gpp.com"),
                0x04 => Some("sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org"),
                _ => None,
            };
            if let Some(value) = identity {
                assert_eq!(content[0], 0x80);
                let length = usize::from(content[1]);
                assert_eq!(&content[2..2 + length], value.as_bytes());
            }
            let mut write_header = read;
            write_header[1] = if structure == 2 { 0xdc } else { 0xd6 };
            let write = [&write_header[..], content].concat();
            assert_eq!(card.transmit(&write), [0x69, 0x82], "UPDATE 6F{fid:02X}");
            assert_eq!(card.transmit(&[0, 4, 0, 0]), [0x69, 0x82]);
            assert_eq!(card.transmit(VERIFY_ADM1), [0x90, 0]);
            assert_eq!(card.transmit(&write), [0x90, 0]);
            assert_eq!(card.transmit(&[0, 4, 0, 0]), [0x90, 0]);
            card.reset_port();
            assert_eq!(card.transmit(&select_isim), [0x90, 0]);
            assert_eq!(
                card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x6f, fid]),
                [0x62, 0x83]
            );
            assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), [0x69, 0x82]);
            assert_eq!(card.transmit(VERIFY_ADM1), [0x90, 0]);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), [0x90, 0]);
        }
    }
}

#[test]
#[ignore = "requires personalized TS.48 orders from prepare-lab.py"]
fn installed_pcscf_records_match_the_advertised_service_and_priority() {
    let ipv6 = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
    for (order, count) in [
        ("VESTA-GBA.der", 1),
        ("VESTA-SUCI.der", 1),
        ("VESTA-MMS.der", 1),
        ("VESTA-MULTIPLE-ISIM.der", 2),
    ] {
        let image = lab_order(order);
        let selections: Vec<_> = image
            .application_aids()
            .filter(|aid| aid.starts_with(vesta_profile::ISIM_PREFIX))
            .map(select_application)
            .collect();
        assert_eq!(selections.len(), count, "{order}");
        let mut card = common::card_with_image(image);
        let mut enable = VERIFY_PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&selections[0]), [0x90, 0]);
        assert_eq!(card.transmit(&enable), [0x90, 0]);
        for select in selections {
            card.reset_port();
            assert_eq!(card.transmit(&select), [0x90, 0]);
            assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
            assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 7]), [0x90, 0]);
            let table = card.transmit(&[0, 0xb0, 0, 0, 1]);
            let ist = table.strip_suffix(&[0x90, 0]).unwrap();
            assert_eq!(ist[0] & 1, 1, "{order}");
            assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 9]), [0x90, 0]);
            for (n, kind, address) in [
                (1, 0, b"pcscf.example.test".as_slice()),
                (2, 1, &[192, 0, 2, 1]),
                (3, 2, ipv6.as_slice()),
            ] {
                let read = card.transmit(&[0, 0xb2, n, 4, 32]);
                let record = read.strip_suffix(&[0x90, 0]).unwrap();
                assert_eq!(record.len(), 32);
                assert_eq!(record[0], 0x80, "{order}, record {n}");
                assert_eq!(usize::from(record[1]), address.len() + 1);
                assert_eq!(record[2], kind);
                assert_eq!(&record[3..3 + address.len()], address);
                assert!(record[3 + address.len()..].iter().all(|&b| b == 0xff));
            }
        }
    }
}

/// TS 31.103 §§4.2.8 and 5.2.7. The record number gives the address priority.
#[test]
fn pcscf_records_preserve_address_types_priority_and_administration() {
    let ipv6 = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9).octets();
    let mut records = [[0xff; 32]; 3];
    for (record, (kind, address)) in records.iter_mut().zip([
        (0, b"pcscf.example".as_slice()),
        (1, &[192, 0, 2, 9]),
        (2, ipv6.as_slice()),
    ]) {
        record[..3].copy_from_slice(&[0x80, u8::try_from(address.len() + 1).unwrap(), kind]);
        record[3..3 + address.len()].copy_from_slice(address);
    }
    for services in [0x01, 0x10, 0x11] {
        let mut select_isim = Vec::new();
        let mut card = common::card_with_usim(|image, _| {
            let aid = image
                .application_aids()
                .find(|aid| aid.starts_with(vesta_profile::ISIM_PREFIX))
                .unwrap();
            select_isim = select_application(aid);
            let path = image.adf(aid).unwrap().path.clone();
            image.contents_mut(&path, 0x6f07).unwrap()[0] = services;
        });

        let mut enable = VERIFY_PIN;
        enable[1] = 0x28;
        let select = [0, 0xa4, 0, 4, 2, 0x6f, 9, 0];
        assert_eq!(card.transmit(&select_isim), [0x90, 0]);
        assert_eq!(card.transmit(&enable), [0x90, 0]);
        card.reset_port();
        assert_eq!(card.transmit(&select_isim), [0x90, 0]);
        let response = card.transmit(&select);
        let fields = file_control::fields(&response);
        assert_eq!(fields[&0x83], [0x6f, 9]);
        assert_eq!(&fields[&0x82][2..], [0, 32, 3]);
        assert_eq!(card.transmit(&[0, 0xb2, 1, 4, 32]), [0x69, 0x82]);
        assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
        for (n, record) in (1..=3).zip(&records) {
            let mut update = vec![0, 0xdc, n, 4, 32];
            update.extend_from_slice(record);
            if n == 1 {
                assert_eq!(card.transmit(&update), [0x69, 0x82]);
                assert_eq!(card.transmit(VERIFY_ADM1), [0x90, 0]);
            }
            assert_eq!(card.transmit(&update), [0x90, 0]);
        }
        card.reset_port();
        assert_eq!(card.transmit(&select_isim), [0x90, 0]);
        assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x6f, 7]), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 1]), [services, 0x90, 0]);
        assert_eq!(card.transmit(&select), response);
        for (n, expected) in (1..=3).zip(&records) {
            let read = card.transmit(&[0, 0xb2, n, 4, 32]);
            assert_eq!(read.strip_suffix(&[0x90, 0]), Some(expected.as_slice()));
        }
    }
}

#[test]
fn gba_dispatch_uses_the_selected_applications_service_table() {
    use vesta_card::{CardProfile, Sw};

    #[derive(Default)]
    struct Recorder(Vec<Vec<u8>>);
    impl vesta_card::RspBackend for Recorder {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, Sw> {
            unreachable!()
        }
    }

    impl vesta_card::SecurityDomainBackend for Recorder {}

    impl vesta_card::MessagingBackend for Recorder {}

    impl vesta_card::CsimBackend for Recorder {}

    impl vesta_card::NetworkBackend for Recorder {
        fn authenticate_gba(
            &mut self,
            _: &mut CardProfile,
            aid: &[u8],
            _: &[u8],
        ) -> Result<Vec<u8>, Sw> {
            self.0.push(aid.into());
            Err(Sw::DATA)
        }
    }

    impl vesta_card::CardBackend for Recorder {}

    for available_on_isim in [false, true] {
        let mut applications = Vec::new();
        let mut card = common::card_with_usim(|image, _| {
            for (prefix, fid, byte, mask, available) in [
                (
                    vesta_profile::IMSI_USIM_PREFIX,
                    0x6f38,
                    8,
                    8,
                    !available_on_isim,
                ),
                (vesta_profile::ISIM_PREFIX, 0x6f07, 0, 2, available_on_isim),
            ] {
                let aid = image
                    .application_aids()
                    .find(|aid| aid.starts_with(prefix))
                    .unwrap()
                    .to_vec();
                let path = image.adf(&aid).unwrap().path.clone();
                let entry = &mut image.contents_mut(&path, fid).unwrap()[byte];
                *entry = if available {
                    *entry | mask
                } else {
                    *entry & !mask
                };
                applications.push((aid, available));
            }
        });
        let mut backend = Recorder::default();
        for (aid, available) in applications {
            let select = select_application(&aid);
            assert_eq!(card.transmit(&select), [0x90, 0]);
            if aid.starts_with(vesta_profile::ISIM_PREFIX) {
                for context in [0x80, 0x82] {
                    let response = card.transmit(&[0, 0x88, 0, context, 1, 0, 0]);
                    assert_eq!(response, [0x98, 0x64]);
                }
            }
            let mut request = vec![0, 0x88, 0, 0x84, 35, 0xdd, 16];
            request.extend([0; 16]);
            request.push(16);
            request.extend([0; 16]);
            request.push(0);
            let result = card.transmit_with(&request, &mut backend);
            if available {
                assert_eq!(result, [0x6a, 0x80]);
                assert_eq!(backend.0.pop(), Some(aid));
            } else {
                assert_eq!(result, [0x6a, 0x81]);
            }
            assert!(backend.0.is_empty());
        }
    }
}

#[test]
#[ignore = "requires the GBA order generated by prepare-lab.py"]
fn naf_key_centre_update_is_administrative_on_both_applications() {
    let image = lab_order("VESTA-GBA.der");
    let aids: Vec<Vec<u8>> = [vesta_profile::IMSI_USIM_PREFIX, vesta_profile::ISIM_PREFIX]
        .iter()
        .map(|prefix| {
            image
                .application_aids()
                .find(|aid| aid.starts_with(prefix))
                .unwrap()
                .to_vec()
        })
        .collect();
    let mut card = common::card_with_image(image);

    let mut enable = VERIFY_PIN;
    enable[1] = 0x28;
    let select_ef = [0, 0xa4, 0, 0x0c, 2, 0x6f, 0xdd];
    for (index, aid) in aids.iter().enumerate() {
        let select = select_application(aid);
        assert_eq!(card.transmit(&select), [0x90, 0]);
        if index == 0 {
            assert_eq!(card.transmit(&enable), [0x90, 0]);
        }
        card.reset_port();
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(card.transmit(&select_ef), [0x90, 0]);
        let read = [0, 0xb2, 1, 4, 32];
        assert_eq!(card.transmit(&read), [0x69, 0x82]);
        assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
        let initial = card.transmit(&read);
        let record = initial.strip_suffix(&[0x90, 0]).unwrap();
        assert_eq!(&record[..13], b"\x80\x0bnaf.example");
        assert!(record[13..].iter().all(|&b| b == 255));
        let mut write = vec![0, 0xdc, 1, 4, 32];
        write.extend_from_slice(record);
        write[7] = b'x';
        assert_eq!(card.transmit(&write), [0x69, 0x82], "UPDATE on {aid:02X?}");
        assert_eq!(card.transmit(&[0, 4, 0, 0]), [0x69, 0x82]);
        assert_eq!(card.transmit(VERIFY_ADM1), [0x90, 0]);
        assert_eq!(card.transmit(&write), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 4, 0, 0]), [0x90, 0]);
        card.reset_port();
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(card.transmit(&select_ef), [0x62, 0x83]);
        assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0x44, 0, 0]), [0x69, 0x82]);
        assert_eq!(card.transmit(VERIFY_ADM1), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0x44, 0, 0]), [0x90, 0]);
        card.reset_port();
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
        assert_eq!(card.transmit(&select_ef), [0x90, 0]);
        let updated = card.transmit(&read);
        assert_eq!(updated.strip_suffix(&[0x90, 0]), Some(&write[5..]));
    }
}

#[test]
#[ignore = "requires the GBA and MBMS orders generated by prepare-lab.py"]
fn usim_service_lists_require_adm_even_after_pin2_verification() {
    // TS 31.102 §§4.2.80, 4.2.81, 4.2.83. Exercise the access rules on
    // the empty records of the personalisation order, before network use.
    for (order, files) in [
        ("VESTA-GBA.der", &[(0xda, 100), (0xd7, 16)][..]),
        ("VESTA-MBMS.der", &[(0xda, 100), (0xd7, 20), (0xd8, 96)][..]),
    ] {
        let image = lab_order(order);
        let aid = image
            .application_aids()
            .find(|a| a.starts_with(vesta_profile::IMSI_USIM_PREFIX))
            .unwrap();
        let select = select_application(aid);
        let mut card = common::card_with_image(image);
        for &(fid, len) in files {
            card.reset_port();
            assert_eq!(card.transmit(&select), [0x90, 0]);
            assert_eq!(card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x6f, fid]), [0x90, 0]);
            let read = card.transmit(&[0, 0xb2, 1, 4, len]);
            let record = read.strip_suffix(&[0x90, 0]).unwrap();
            let mut update = vec![0, 0xdc, 1, 4, len];
            update.extend_from_slice(record);
            assert_eq!(
                card.transmit(&[0, 0x20, 0, 0x81, 8, b'9', b'9', b'9', b'9', 255, 255, 255, 255]),
                [0x90, 0]
            );
            assert_eq!(card.transmit(&update), [0x69, 0x82], "{order} 6F{fid:02X}");
            assert_eq!(card.transmit(VERIFY_ADM1), [0x90, 0]);
            assert_eq!(card.transmit(&update), [0x90, 0], "{order} 6F{fid:02X}");
        }
    }
}

#[path = "isim_files/iari.rs"]
mod iari;

#[path = "isim_files/mcs.rs"]
mod mcs;

#[test]
#[ignore = "requires personalized TS.48 orders from prepare-lab.py"]
fn usim_ims_service_declarations_account_for_the_installed_isim() {
    // TS 31.102 §4.2.8. Inspect the installed ADFs, including derived orders.
    for order in [
        "VESTA-GBA.der",
        "VESTA-PROSE-GBA.der",
        "VESTA-GBA-APPLET.der",
        "VESTA-MBMS.der",
        "VESTA-ISIM-MCS.der",
        "VESTA-ACTIVITY-EVENTS.der",
        "VESTA-CALL-CONTROL.der",
        "VESTA-MMS.der",
        "VESTA-SUCI.der",
        "VESTA-SUCI-NAI.der",
        "VESTA-ISIM-WEBRTC.der",
        "VESTA-ISIM-SMS-7.der",
    ] {
        let image = lab_order(order);
        let isim = image
            .application_aids()
            .find(|aid| aid.starts_with(vesta_profile::ISIM_PREFIX))
            .unwrap();
        assert_ne!(
            image.application_content(isim, 0x6f07).unwrap()[1] & 4,
            0,
            "{order} lacks IST 11"
        );
        let aid = image
            .application_aids()
            .find(|aid| vesta_profile::is_usim_aid(aid))
            .unwrap();
        let table = image.application_content(aid, 0x6f38).unwrap();
        for service in [95, 99, 115] {
            let bit = service - 1;
            assert_eq!(
                table.get(bit / 8).copied().unwrap_or(0) & (1 << (bit % 8)),
                0,
                "{order} declares UST {service} alongside an ISIM"
            );
        }
    }
}

#[test]
#[ignore = "requires the personalized USIM orders from prepare-lab.py"]
fn derived_usims_preserve_mandatory_ust_bits_and_service_dependencies() {
    use std::collections::BTreeSet;
    use std::ffi::OsStr;
    use std::path::PathBuf;

    // TS 31.102 §4.2.8 applies to every USIM in each independently installed order.
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let orders = std::fs::read_dir(lab.join("smdpp-data/upp")).unwrap();
    let mut seen_exceptions = BTreeSet::new();
    let mut checked_mixed = 0;
    for entry in orders {
        let path = entry.unwrap().path();
        let order = path.file_name().unwrap().to_str().unwrap();
        if !order.starts_with("VESTA") || path.extension() != Some(OsStr::new("der")) {
            continue;
        }
        let data = std::fs::read(&path).unwrap();
        // A few fixtures deliberately exercise installation refusal. Only installed
        // applications have a service table. Supply a repeatable test source for
        // the separate fixture that consumes random bytes during applet installation.
        let profile = match vesta_profile::install_with_entropy(&data, Default::default(), |out| {
            out.fill(0x37);
            Ok(())
        }) {
            Ok(profile) => profile,
            Err(_)
                if matches!(
                    order,
                    "VESTA-CARD-LOCK.der"
                        | "VESTA-DUPLICATE-GSM-2.der"
                        | "VESTA-DUPLICATE-GSM-3.der"
                        | "VESTA-GFM-UNKNOWN-2.der"
                        | "VESTA-GFM-UNKNOWN-3.der"
                        | "VESTA-HEADER-TEMPLATE-2.der"
                        | "VESTA-HEADER-TEMPLATE-3.der"
                        | "VESTA-HEADER-VERSION.der"
                        | "VESTA-MISSING-GRAPHICS-2.der"
                        | "VESTA-MISSING-GRAPHICS-3.der"
                        | "VESTA-UNSUPPORTED-LIBRARY.der"
                ) =>
            {
                continue
            }
            Err(err) => panic!("{order}: {err:?}"),
        };
        let has_isim = profile
            .application_aids()
            .any(|aid| aid.starts_with(vesta_profile::ISIM_PREFIX));
        for aid in profile
            .application_aids()
            .filter(|aid| vesta_profile::is_usim_aid(aid))
        {
            let table = profile.application_content(aid, 0x6f38).unwrap();
            let available = |n: usize| {
                let bit = n - 1;
                table
                    .get(bit / 8)
                    .is_some_and(|byte| byte & (1 << (bit % 8)) != 0)
            };
            let link_vector = matches!(order, "VESTA-DF-LINK-2.der" | "VESTA-DF-LINK-3.der");
            let missing_pnn = (available(46) || available(129)) && !available(45);
            // These named files retain the original GSMA/TCA package bytes.
            assert_eq!(available(33), !link_vector, "{order} {aid:02X?}: UST 33");
            assert_eq!(
                missing_pnn,
                order == "VESTA-IOT.der",
                "{order} {aid:02X?}: PNN"
            );
            assert!(
                !(has_isim && (available(95) || available(115))),
                "{order} {aid:02X?}"
            );
            assert_eq!(
                has_isim && available(99),
                order == "VESTA.der",
                "{order} {aid:02X?}: URI"
            );
            if link_vector || missing_pnn || has_isim && available(99) {
                seen_exceptions.insert(order.to_owned());
            }
            if order == "VESTA-MIXED-SUPI.der" {
                checked_mixed += 1;
            }
        }
    }
    assert_eq!(
        seen_exceptions.len(),
        4,
        "missing original conformance inputs"
    );
    assert_eq!(checked_mixed, 2);
}

#[path = "isim_files/webrtc.rs"]
mod webrtc;

#[test]
fn from_preferred_is_personalized_under_the_isim() {
    let mut select_isim = Vec::new();
    let mut card = common::card_with_usim(|image, usim| {
        assert!(image.content(usim, 0x6ff7).is_none());
        image.contents_mut(usim, 0x6f38).unwrap()[12] &= !4;
        let aid = image
            .application_aids()
            .find(|aid| aid.starts_with(vesta_profile::ISIM_PREFIX))
            .unwrap();
        select_isim = select_application(aid);
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f07).unwrap()[2] |= 1;
        let fcp = [
            0x82, 2, 0x41, 0x21, 0x83, 2, 0x6f, 0xf7, 0x8a, 1, 5, 0x8b, 3, 0x6f, 6, 1, 0x80, 1, 1,
            0x88, 0,
        ];
        image
            .create_file(&path, &fcp, 1024, |_| false, |_, _| false)
            .unwrap();
        // TS 24.417 §5.4: default 0, operator may switch to 1.
        image.contents_mut(&path, 0x6ff7).unwrap()[0] = 0;
    });
    let ok = [0x90, 0];
    let denied = [0x69, 0x82];
    let select = [0, 0xa4, 0, 12, 2, 0x6f, 0xf7];
    let read = [0, 0xb0, 0, 0, 1];
    let update = [0, 0xd6, 0, 0, 1, 1];
    assert_eq!(card.transmit(&select_isim), ok);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 7]), ok);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 2, 1]), [1, 0x90, 0]);
    let mut enable = VERIFY_PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), ok);
    card.reset_port();
    assert_eq!(card.transmit(&select_isim), ok);
    assert_eq!(card.transmit(&select), ok);
    assert_eq!(card.transmit(&read), denied);
    assert_eq!(card.transmit(&VERIFY_PIN), ok);
    assert_eq!(card.transmit(&read), [0, 0x90, 0]);
    assert_eq!(card.transmit(&update), denied);
    assert_eq!(card.transmit(VERIFY_ADM1), ok);
    assert_eq!(card.transmit(&update), ok);
    card.reset_port();
    assert_eq!(card.transmit(&select_isim), ok);
    assert_eq!(card.transmit(&select), ok);
    assert_eq!(card.transmit(&VERIFY_PIN), ok);
    assert_eq!(card.transmit(&read), [1, 0x90, 0]);
}

#[path = "isim_files/digest.rs"]
mod digest;

#[test]
fn initial_partial_naa_selection_requires_last_occurrence() {
    for prefix in [
        vesta_profile::IMSI_USIM_PREFIX,
        vesta_profile::ISIM_PREFIX,
        &[0xa0, 0, 0, 3, 0x43, 0x10, 2],
    ] {
        let mut card = common::card_with_usim(|_, _| {});
        let mut select = select_application(prefix);
        assert_eq!(card.transmit(&select), [0x6a, 0x82]);
        select[3] = 0x0d;
        assert_eq!(card.transmit(&select), [0x90, 0]);
        select[3] = 0x0c;
        assert_eq!(card.transmit(&select), [0x90, 0]);
        card.reset_port();
        assert_eq!(card.transmit(&select), [0x6a, 0x82]);
    }
}

#[test]
fn even_authenticate_requires_le_on_t1() {
    for prefix in [vesta_profile::IMSI_USIM_PREFIX, vesta_profile::ISIM_PREFIX] {
        let mut aid = Vec::new();
        let mut card = common::card_with_usim(|image, _| {
            aid = image
                .application_aids()
                .find(|a| a.starts_with(prefix))
                .unwrap()
                .to_vec();
        });
        card.set_transport(ApduTransport::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        });
        assert_eq!(card.transmit(&select_application(&aid)), [0x90, 0]);
        let mut request = vec![0, 0x88, 0, 0x81, 34, 16];
        request.extend([0; 16]);
        request.push(16);
        request.extend([0; 16]);
        assert_eq!(card.transmit(&request), [0x67, 0]);
    }
}
