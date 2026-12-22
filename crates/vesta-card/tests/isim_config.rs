//! TS 31.103 §§4.2.18, 4.2.19 and 4.2.21. Configurations are BER-TLV EFs.
mod common;
#[path = "common/file_control.rs"]
mod file_control;

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];
const PIN: [u8; 13] = [0, 0x20, 0, 1, 8, b'0', b'0', b'0', b'0', 255, 255, 255, 255];
const ADM: [u8; 13] = [
    0, 0x20, 0, 10, 8, b'5', b'5', b'5', b'5', b'5', b'5', b'5', b'5',
];

// TS 24.424 §§5.5 and 5.8: one connection policy part for 3GPP access.
// The constructed A0 coding is specified in the detailed table and Annex B.
fn xcap_policy(access_for_xcap: u8) -> Vec<u8> {
    let uri = b"https://xcap.example/";
    let mut part = vec![0x81, 1, 1, 0x84, u8::try_from(uri.len()).unwrap()];
    part.extend_from_slice(uri);
    let mut policy = vec![
        0x81,
        1,
        access_for_xcap,
        0x82,
        1,
        1,
        0xa1,
        u8::try_from(part.len()).unwrap(),
    ];
    policy.extend(part);
    let mut object = vec![0xa0, u8::try_from(policy.len()).unwrap()];
    object.extend(policy);
    object
}

#[test]
fn configuration_services_expose_their_required_objects_with_pin_and_adm_rules() {
    let xml_encoding = [0x80, 1, 0];
    let xcap = xcap_policy(1);
    let xcap_any_access = xcap_policy(0);
    let configurations = [
        (0xf8, xml_encoding.as_slice()),
        (0xfc, xcap.as_slice()),
        (0xfe, xml_encoding.as_slice()),
    ];
    let mut select_isim = Vec::new();
    let mut card = common::card_with_usim(|image, usim| {
        // UST 99 cannot coexist with an ISIM in the personalized subscription.
        image.contents_mut(usim, 0x6f38).unwrap()[12] &= !4;
        let aid = image
            .application_aids()
            .find(|aid| aid.starts_with(vesta_profile::ISIM_PREFIX))
            .unwrap();
        select_isim.extend_from_slice(&[0, 0xa4, 4, 12, aid.len().try_into().unwrap()]);
        select_isim.extend_from_slice(aid);
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f07).unwrap()[2] |= 0x16;
        for (low, object) in configurations {
            let fcp = [
                0x82, 2, 0x79, 0x21, 0x83, 2, 0x6f, low, 0x8a, 1, 5, 0x8b, 3, 0x6f, 6, 1, 0x80, 1,
                0, 0x88, 0, 0xa5, 6, 0x86, 1, 64, 0x84, 1, 1,
            ];
            image
                .create_file(&path, &fcp, 1024, |_| false, |_, _| false)
                .unwrap();
            let id = image
                .content_id(&path, u16::from_be_bytes([0x6f, low]))
                .unwrap();
            image
                .write_ber_objects(id, object.to_vec(), 0, 1024)
                .unwrap();
        }
    });
    assert_eq!(card.transmit(&select_isim), OK);
    let mut enable = PIN;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), OK);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 7]), OK);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 2, 1]), [0x16, 0x90, 0]);

    for (fid, object) in configurations {
        card.reset_port();
        assert_eq!(card.transmit(&select_isim), OK);
        let select = [0, 0xa4, 0, 4, 2, 0x6f, fid, 0];
        let response = card.transmit(&select);
        let fields = file_control::fields(&response);
        assert_eq!(fields[&0x82], [0x79, 0x21]);
        assert_eq!(fields[&0x83], [0x6f, fid]);
        let read = [0x80, 0xcb, 0, 0x80, 1, object[0], 0];
        let expected = [object, &OK].concat();
        assert_eq!(card.transmit(&read), DENIED);
        assert_eq!(card.transmit(&PIN), OK);
        assert_eq!(card.transmit(&read), expected);
        if fid != 0xfc {
            // XML management data is optional even when its encoding is mandatory.
            assert_eq!(
                card.transmit(&[0x80, 0xcb, 0, 0x80, 1, 0x81, 0]),
                [0x6a, 0x88]
            );
        }
        let updated = if fid == 0xfc {
            &xcap_any_access
        } else {
            object
        };
        let mut update = vec![0x80, 0xdb, 0, 0x80, updated.len().try_into().unwrap()];
        update.extend_from_slice(updated);
        assert_eq!(card.transmit(&update), DENIED);
        assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
        assert_eq!(card.transmit(&ADM), OK);
        assert_eq!(card.transmit(&update), OK);
        assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
        card.reset_port();
        assert_eq!(card.transmit(&select_isim), OK);
        assert_eq!(card.transmit(&select).last_chunk(), Some(&[0x62, 0x83]));
        assert_eq!(card.transmit(&[0, 0x44, 0, 0]), DENIED);
        assert_eq!(card.transmit(&ADM), OK);
        assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
        assert_eq!(card.transmit(&PIN), OK);
        assert_eq!(card.transmit(&read), [updated, &OK].concat());
    }
}
