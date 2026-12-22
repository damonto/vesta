//! TS 31.103 §§4.2.12–15 and 4.4.1. Eight personalized ISIM SMS subscriptions.
#[allow(dead_code)]
mod common;

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];
const PIN: [u8; 13] = [0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255];
const ADM: [u8; 13] = [
    0, 0x20, 0, 10, 8, b'5', b'5', b'5', b'5', b'5', b'5', b'5', b'5',
];

#[test]
#[ignore = "requires the eight TS.48-derived ISIM SMS subscriptions"]
fn sms_files_match_the_isim_subscription_and_pin_policy() {
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    for mask in 0u8..8 {
        let order = lab.join(format!("smdpp-data/upp/VESTA-ISIM-SMS-{mask}.der"));
        let bytes = std::fs::read(order).unwrap();
        let image = vesta_profile::install(&bytes).unwrap();
        let aid = image
            .application_aids()
            .find(|a| a.starts_with(vesta_profile::ISIM_PREFIX))
            .unwrap();
        let mut application = vec![0, 0xa4, 4, 0x0c, aid.len().try_into().unwrap()];
        application.extend(aid);
        let mut card = common::card_with_image(image);
        let mut enable = PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&application), OK);
        assert_eq!(card.transmit(&enable), OK);
        assert_eq!(card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x6f, 7]), OK);
        assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 1]), [1 | mask << 5, 0x90, 0]);
        let over_ip = mask & 4 != 0;
        let storage = mask & 5 == 5;
        let reports = mask & 6 == 6;
        for (fid, exists, size) in [
            (0x3c, storage, 176),
            (0x43, storage, 2),
            (0x47, reports, 30),
            (0x42, over_ip, 38),
            (0xe5, over_ip, 22),
        ] {
            card.reset_port();
            assert_eq!(card.transmit(&application), OK);
            let select = if fid == 0xe5 {
                vec![0, 0xa4, 8, 0x0c, 4, 0x7f, 0x10, 0x6f, fid]
            } else {
                vec![0, 0xa4, 0, 0x0c, 2, 0x6f, fid]
            };
            let selected = card.transmit(&select);
            if !exists {
                assert_eq!(selected, [0x6a, 0x82], "mask {mask} FID 6F{fid:02X}");
                continue;
            }
            assert_eq!(selected, OK, "mask {mask} FID 6F{fid:02X}");
            let mut read = if fid == 0x43 {
                [0, 0xb0, 0, 0, size]
            } else {
                [0, 0xb2, 1, 4, size]
            };
            assert_eq!(card.transmit(&read), DENIED);
            assert_eq!(card.transmit(&PIN), OK);
            let response = card.transmit(&read);
            let mut value = response.strip_suffix(&OK).unwrap().to_vec();
            assert_eq!(value.len(), usize::from(size));
            match fid {
                0x43 => {
                    value[0] = 0x41;
                    value[1] = 0xfe;
                }
                0xe5 => {
                    assert_eq!(&value[..6], &[0x80, 20, b't', b'e', b'l', b':']);
                    value[21] = b'9';
                }
                0x42 => value[0] = b'S',      // optional alpha identifier
                _ => assert_eq!(value[0], 0), // empty SMS or status report
            }
            read[1] = if fid == 0x43 { 0xd6 } else { 0xdc };
            let write = [read.as_slice(), &value].concat();
            assert_eq!(card.transmit(&write), OK, "PIN UPDATE 6F{fid:02X}");
            assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
            assert_eq!(card.transmit(&ADM), OK);
            assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
            card.reset_port();
            assert_eq!(card.transmit(&application), OK);
            assert_eq!(card.transmit(&select), [0x62, 0x83]);
            assert_eq!(card.transmit(&PIN), OK);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), DENIED);
            assert_eq!(card.transmit(&ADM), OK);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
            read[1] = if fid == 0x43 { 0xb0 } else { 0xb2 };
            assert_eq!(
                card.transmit(&read).strip_suffix(&OK),
                Some(value.as_slice())
            );
        }
    }
}

#[test]
#[ignore = "requires generated TS.48 subscription orders"]
fn shared_sms_centre_follows_the_declared_subscription() {
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    for (order, advertised) in [
        ("VESTA-MIXED-SUPI.der", false),
        ("VESTA-NATIVE-SIM.der", false),
        ("VESTA-FILE-EVENT.der", false),
        ("VESTA-SUCI.der", false),
        ("VESTA-ISIM-SMS-4.der", true),
    ] {
        let bytes = std::fs::read(lab.join("smdpp-data/upp").join(order)).unwrap();
        let image = vesta_profile::install(&bytes).unwrap();
        let mut card = common::card_with_image(image);
        let result = card.transmit(&[0, 0xa4, 8, 0x0c, 4, 0x7f, 0x10, 0x6f, 0xe5]);
        assert_eq!(
            result,
            if advertised { OK } else { [0x6a, 0x82] },
            "{order}"
        );
    }
}
