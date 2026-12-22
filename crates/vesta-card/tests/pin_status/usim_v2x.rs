//! TS 31.102 §§4.6.5.2–5. Exercise XML configuration and the two 5GS policy files.
use super::{ber_config, card_with, file_control, lab_image, select_with_fcp};
use vesta_card::{ApduTransport, Card};

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];
const PIN: &[u8; 13] = b"\x00\x20\x00\x01\x080000\xff\xff\xff\xff";
const ADM: &[u8; 13] = b"\x00\x20\x00\x0a\x0855555555";
const XML: &[u8] = include_bytes!("../../../vesta-testkit/fixtures/v2x/config.xml");
const PC5: &[u8] = &[
    0xa0, 14, 0, 0xf4, 0x86, 0x57, 0, 0, 0x80, 6, 0, 4, 0x00, 0xf1, 0x10, 0xc0,
];
const UU: &[u8] = &[
    0xa0, 27, 0, 0xf4, 0x86, 0x57, 0, 0x80, 0x80, 19, 0, 17, 0, 15, 0, 4, 0, 0, 0, 36, 0, 7, 0, 5,
    1, 0, 2, 1, 1,
];

fn select_file(fid: u8) -> [u8; 12] {
    [0, 0xa4, 8, 4, 6, 0x7f, 0x10, 0x5f, 0x3e, 0x4f, fid, 0]
}

fn update_xml(card: &mut Card, object: &[u8]) {
    let mut chunks = object.chunks(250).peekable();
    let mut p2 = 0x82;
    while let Some(block) = chunks.next() {
        let mut cmd = vec![0x80, 0xdb, 0, p2, block.len().try_into().unwrap()];
        cmd.extend(block);
        if p2 == 0x82 {
            assert_eq!(card.transmit(&cmd), DENIED);
            assert_eq!(card.transmit(ADM), OK);
        }
        assert_eq!(
            card.transmit(&cmd),
            if chunks.peek().is_some() {
                [0x63, 0xf1]
            } else {
                OK
            }
        );
        p2 = 0;
    }
}

#[test]
#[ignore = "requires the V2X policy orders from prepare-lab.py"]
fn advertised_v2x_configuration_can_be_read_and_administered() {
    for mask in [1, 2, 4, 6] {
        let image = lab_image(&format!("VESTA-V2X-{mask}.der"));
        let aid = image
            .application_aids()
            .find(|a| a.starts_with(vesta_profile::IMSI_USIM_PREFIX))
            .unwrap()
            .to_vec();
        let mut card = card_with(image);
        select_with_fcp(&mut card, 4, &aid);
        let mut enable = *PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);
        select_with_fcp(&mut card, 0, &[0x6f, 0x38]);
        let ust = card.transmit(&[0, 0xb0, 0, 14, 1]);
        assert_ne!(ust.strip_suffix(&OK).unwrap()[0] & 0x40, 0);
        assert!(card.transmit(&select_file(1)).ends_with(&OK));
        assert_eq!(
            card.transmit(&[0, 0xb0, 0x81, 0, 2]),
            [u8::from(mask != 1), mask, 0x90, 0]
        );
        for (bit, fid, data) in [(1, 2, XML), (2, 3, PC5), (4, 4, UU)] {
            card.reset_port();
            card.set_transport(ApduTransport::T1 {
                ifsc: 32,
                ifsd: 32,
                nad: 0,
            });
            select_with_fcp(&mut card, 4, &aid);
            let select = select_file(fid);
            let response = card.transmit(&select);
            if mask & bit == 0 {
                assert_eq!(response, [0x6a, 0x82]);
                continue;
            }
            let fields = file_control::fields(&response);
            assert_eq!(fields[&0x83], [0x4f, fid]);
            let mut after = data.to_vec();
            let read = if fid == 2 {
                vec![0x80, 0xcb, 0, 0x82, 1, 0x80, 0]
            } else {
                vec![0, 0xb0, 0, 0, data.len().try_into().unwrap()]
            };
            assert_eq!(card.transmit(&read), DENIED);
            assert_eq!(card.transmit(PIN), OK);
            assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
            if fid == 2 {
                assert_eq!(fields[&0x82], [0x79, 0x21]);
                let mut obj = ber_config::retrieve(&mut card, 2, 0x80, data);
                let pos = data.windows(7).position(|w| w == b"Lab V2X").unwrap();
                after[pos..pos + 3].copy_from_slice(b"New");
                let start = obj.len() - after.len();
                obj[start..].copy_from_slice(&after);
                update_xml(&mut card, &obj);
            } else {
                assert_eq!(fields[&0x82], [0x41, 0x21]);
                assert_eq!(card.transmit(&read), [data, &OK].concat());
                after[6] = 1; // Move the policy expiry one second later.
                let update = [0, 0xd6, 0, 6, 1, 1];
                assert_eq!(card.transmit(&update), DENIED);
                assert_eq!(card.transmit(ADM), OK);
                assert_eq!(card.transmit(&update), OK);
            }
            assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
            card.reset_port();
            card.set_transport(ApduTransport::T1 {
                ifsc: 32,
                ifsd: 32,
                nad: 0,
            });
            select_with_fcp(&mut card, 4, &aid);
            assert!(card.transmit(&select).ends_with(&[0x62, 0x83]));
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), DENIED);
            assert_eq!(card.transmit(ADM), OK);
            assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
            assert_eq!(card.transmit(&read), DENIED);
            assert_eq!(card.transmit(PIN), OK);
            if fid == 2 {
                ber_config::retrieve(&mut card, 2, 0x80, &after);
            } else {
                assert_eq!(card.transmit(&read), [after.as_slice(), &OK].concat());
            }
        }
    }
}
