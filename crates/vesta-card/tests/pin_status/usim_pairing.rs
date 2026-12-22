//! TS 31.102 §§4.2.100–102 and 5.4.13.
use super::{card_with, select_with_fcp};
use vesta_card::{Card, CardProfile, Result};

#[derive(Default)]
struct TestIssuer {
    calls: usize,
    checkpoint: Vec<u8>,
}

impl vesta_card::RspBackend for TestIssuer {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>> {
        unreachable!()
    }
}

impl vesta_card::SecurityDomainBackend for TestIssuer {}

impl vesta_card::MessagingBackend for TestIssuer {}

impl vesta_card::CsimBackend for TestIssuer {}

impl vesta_card::NetworkBackend for TestIssuer {
    fn authenticate_naa(&mut self, _: &CardProfile, _: &[u8], _: u8, _: &[u8]) -> Result<Vec<u8>> {
        self.calls += 1;
        Ok(vec![0x5a])
    }
}

impl vesta_card::CardBackend for TestIssuer {
    fn store_suspension(&mut self, context: &[u8], _: u32) -> Result<[u8; 8]> {
        assert!(self.checkpoint.is_empty());
        self.checkpoint = context.to_vec();
        Ok([1; 8])
    }

    fn take_suspension(&mut self, token: &[u8; 8]) -> Result<Vec<u8>> {
        assert_eq!(token, &[1; 8]);
        Ok(std::mem::take(&mut self.checkpoint))
    }
}

fn select_and_verify(card: &mut Card, aid: &[u8]) {
    select_with_fcp(card, 4, aid);
    assert_eq!(card.transmit(b"\x00\x20\x00\x01\x0812345678"), [0x90, 0]);
}

#[test]
fn pairing_controls_authentication_and_records_its_result() {
    let mut image = vesta_profile::install(include_bytes!(
        "../../../vesta-testkit/fixtures/tca/8.2.3.33-v3.der"
    ))
    .unwrap();
    let aid = image
        .application_aids()
        .find(|a| vesta_profile::is_usim_aid(a))
        .unwrap()
        .to_vec();
    let path = image.adf(&aid).unwrap().path.clone();
    let ial = image.contents_mut(&path, 0x6ff0).unwrap();
    ial.fill(0xff);
    // An inclusive IMEI range. The synthetic terminal uses digit 1 in every position.
    ial[..18].copy_from_slice(&[
        0x80, 16, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0xf1, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0xf1,
    ]);
    let mut card = card_with(image);
    card.set_factory_umpc(Some([10, 1, 2, 0, 0])).unwrap();
    let mut auth = vec![0, 0x88, 0, 0x80, 17, 16];
    auth.extend([0; 16]);
    auth.push(0);
    let mut issuer = TestIssuer::default();
    for (digit, status, auth_response) in [
        (1, b"OK", &[0x5a, 0x90, 0][..]),
        (2, b"KO", &[0x69, 0x85][..]),
    ] {
        select_and_verify(&mut card, &aid);
        assert_eq!(card.transmit_with(&auth, &mut issuer), [0x69, 0x85]);
        let reply = card.transmit(&[0x80, 0x10, 0, 0, 4, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(reply, [0x91, 11]);
        let cmd = card.transmit(&[0x80, 0x12, 0, 0, 11]);
        assert_eq!(cmd[..4], [0xd0, 9, 0x81, 3]);
        assert_eq!(cmd[5..], [0x26, 1, 0x82, 2, 0x81, 0x82, 0x90, 0]);
        let mut response = vec![
            0x80,
            0x14,
            0,
            0,
            22,
            0x81,
            3,
            cmd[4],
            0x26,
            1,
            0x82,
            2,
            0x82,
            0x81,
            0x83,
            1,
            0,
            0x94,
            8,
            digit << 4 | 0x0a,
        ];
        response.extend([digit * 0x11; 7]);
        assert_eq!(card.transmit(&response), [0x90, 0]);
        assert_eq!(card.transmit_with(&auth, &mut issuer), auth_response);
        select_with_fcp(&mut card, 0, &[0x6f, 0xf1]);
        let latest = card.transmit(&[0, 0xb2, 1, 4, 4]);
        assert_eq!(&latest[..2], status);
        assert_eq!(latest.last_chunk(), Some(&[0x90, 0]));
        assert!((1..=254).contains(&latest[2]));
        select_with_fcp(&mut card, 0, &[0x6f, 0xf2]);
        let read_device = [0, 0xb2, latest[2], 4, 16];
        assert_eq!(card.transmit(&read_device), [0x69, 0x82]);
        assert_eq!(card.transmit(b"\x00\x20\x00\x0a\x0812345678"), [0x90, 0]);
        let record = card.transmit(&read_device);
        assert_eq!(record.len(), 18);
        assert_eq!(record.last_chunk(), Some(&[0x90, 0]));
        assert_eq!(&record[..2], &[0x80, 8]);
        assert_eq!(&record[2..9], &[digit * 0x11; 7]);
        assert_eq!(record[9] & 0x0f, digit);
        // A completed pairing check retains its outcome over a token-based resume.
        let suspend = [0x80, 0x76, 0, 0, 4, 0, 1, 0, 2, 10];
        let suspended = card.transmit_with(&suspend, &mut issuer);
        assert_eq!(suspended, [0, 2, 1, 1, 1, 1, 1, 1, 1, 1, 0x90, 0]);
        if digit == 1 {
            assert!(issuer.checkpoint.starts_with(b"UCSN"));
        }
        card.reset_port();
        let resume = [0x80, 0x76, 1, 0, 8, 1, 1, 1, 1, 1, 1, 1, 1];
        assert_eq!(card.transmit_with(&resume, &mut issuer), [0x90, 0]);
        assert_eq!(card.transmit_with(&auth, &mut issuer), auth_response);
        card.reset_port();
    }
    // A terminal without PROVIDE LOCAL INFORMATION support reports result 30.
    select_and_verify(&mut card, &aid);
    assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 1, 0]), [0x91, 11]);
    let cmd = card.transmit(&[0x80, 0x12, 0, 0, 11]);
    let mut response = vec![0x80, 0x14, 0, 0, 12];
    response.extend_from_slice(&cmd[2..7]);
    response.extend([0x82, 2, 0x82, 0x81, 0x83, 1, 0x30]);
    assert_eq!(card.transmit(&response), [0x90, 0]);
    assert_eq!(card.transmit_with(&auth, &mut issuer), [0x69, 0x85]);
    select_with_fcp(&mut card, 0, &[0x6f, 0xf1]);
    assert_eq!(
        card.transmit(&[0, 0xb2, 1, 4, 4]),
        [b'K', b'O', 0xff, 0xff, 0x90, 0]
    );
    assert_eq!(issuer.calls, 2);
}

#[test]
#[ignore = "requires the multiple-USIM order from prepare-lab.py"]
fn two_usims_apply_separate_imeisv_ranges_to_one_terminal() {
    let mut image = super::lab_image("VESTA-MULTIPLE-USIM.der");
    let aids: Vec<_> = image
        .application_aids()
        .filter(|aid| vesta_profile::is_usim_aid(aid))
        .map(<[u8]>::to_vec)
        .collect();
    assert_eq!(aids.len(), 2);
    for (i, aid) in aids.iter().enumerate() {
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f38).unwrap()[12] |= 0x20;
        for (low, kind, width, arr) in [
            (0xf0, 0x42, 18, 3),
            (0xf1, 0x46, 4, 10),
            (0xf2, 0x42, 10, 3),
        ] {
            let fid = u16::from_be_bytes([0x6f, low]);
            if image.entry(&path, fid).is_none() {
                let fcp = [
                    0x82, 4, kind, 0x21, 0, width, 0x83, 2, 0x6f, low, 0x8a, 1, 5, 0x8b, 3, 0x6f,
                    6, arr, 0x80, 1, width, 0x88, 0,
                ];
                image
                    .create_file(&path, &fcp, 512, |_| false, |_, _| true)
                    .unwrap();
            }
        }
        let list = image.contents_mut(&path, 0x6ff0).unwrap();
        list.fill(0xff);
        list[..2].copy_from_slice(&[0x81, 16]);
        let digits = if i == 0 { 0x11 } else { 0x22 };
        list[2..18].fill(digits);
    }
    let mut card = card_with(image);
    let mut tp = vec![0x80, 0x10, 0, 0, 18];
    tp.resize(23, 0);
    tp[22] = 0x40;
    assert_eq!(card.transmit(&tp), [0x91, 11]);
    for i in 0..2 {
        let cmd = card.transmit(&[0x80, 0x12, 0, 0, 11]);
        assert_eq!(cmd[5..7], [0x26, 8]);
        let mut response = vec![0x80, 0x14, 0, 0, 23];
        response.extend_from_slice(&cmd[2..7]);
        response.extend([0x82, 2, 0x82, 0x81, 0x83, 1, 0, 0xe2, 9, 0x13]);
        response.extend([0x11; 7]);
        response.push(0xf1);
        assert_eq!(
            card.transmit(&response),
            if i == 0 { [0x91, 11] } else { [0x90, 0] }
        );
    }
    let mut issuer = TestIssuer::default();
    let mut auth = vec![0, 0x88, 0, 0x80, 17, 16];
    auth.extend([0; 17]);
    for (i, aid) in aids.iter().enumerate() {
        select_with_fcp(&mut card, 4, aid);
        let result = card.transmit_with(&auth, &mut issuer);
        let expected: &[u8] = if i == 0 {
            &[0x5a, 0x90, 0]
        } else {
            &[0x69, 0x85]
        };
        assert_eq!(result, expected);
        select_with_fcp(&mut card, 0, &[0x6f, 0xf1]);
        let latest = card.transmit(&[0, 0xb2, 1, 4, 4]);
        assert_eq!(latest.last_chunk(), Some(&[0x90, 0]));
        assert_eq!(&latest[..2], if i == 0 { b"OK" } else { b"KO" });
    }
    assert_eq!(issuer.calls, 1);
}
