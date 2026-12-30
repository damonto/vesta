//! ETSI TS 102 310 §§5.2 and 6.1. Exercise the framework with an issuer stub.
#[allow(dead_code)]
mod common;
use vesta_card::{CardProfile, Result};

#[derive(Default)]
struct Issuer {
    client: usize,
    native: usize,
    external_sim: bool,
    sim_state: vesta_card::EapSimState,
    response_iv: bool,
    aka: Option<(&'static str, Result<Vec<u8>>)>,
}

impl vesta_card::RspBackend for Issuer {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>> {
        unreachable!()
    }
}
impl vesta_card::SecurityDomainBackend for Issuer {}
impl vesta_card::MessagingBackend for Issuer {}
impl vesta_card::CsimBackend for Issuer {}
impl vesta_card::CardBackend for Issuer {
    fn random_bytes(&mut self, out: &mut [u8]) -> Result<()> {
        if self.response_iv {
            out.copy_from_slice(&[
                0xcd, 0xf7, 0xff, 0xa6, 0x5d, 0xe0, 0x4c, 0x02, 0x6b, 0x56, 0xc8, 0x6b, 0x76, 0xb1,
                0x02, 0xea,
            ]);
            return Ok(());
        }
        out.copy_from_slice(&[
            1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32,
            0x10,
        ]);
        Ok(())
    }
}
impl vesta_card::NetworkBackend for Issuer {
    fn eap_sim_identity(&mut self, _: &CardProfile, _: &[u8], df: u16, key: u8) -> Result<Vec<u8>> {
        assert_eq!((df, key), (0x6d35, 0x81));
        if self.external_sim {
            return Err(vesta_card::Sw(0x6a81));
        }
        Ok(b"1244070100000001@eapsim.foo".to_vec())
    }
    fn eap_sim_state(
        &mut self,
        _: &CardProfile,
        _: &[u8],
        _: u16,
        _: u8,
    ) -> Result<vesta_card::EapSimState> {
        Ok(self.sim_state.clone())
    }

    fn save_eap_sim_state(
        &mut self,
        _: &CardProfile,
        _: &[u8],
        _: u16,
        _: u8,
        state: &vesta_card::EapSimState,
    ) -> Result<()> {
        self.sim_state.clone_from(state);
        Ok(())
    }

    fn authenticate_naa(
        &mut self,
        _: &CardProfile,
        aid: &[u8],
        context: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        if context == 0x81 && data.len() == 34 {
            let (request, reply) = self.aka.take().expect("unexpected USIM challenge");
            assert!(vesta_profile::is_usim_aid(aid));
            assert_eq!(data, hex(request));
            self.native += 1;
            return reply;
        }
        if context == 0x80 && data.len() == 17 {
            self.native += 1;
            let n = data[1];
            assert!([0x10, 0x20, 0x30].contains(&n));
            let mut out = vec![4];
            out.extend((1..=4).map(|i| n + 0xc0 + i));
            out.push(8);
            out.extend((0..8).map(|i| n + 0x90 + i));
            return Ok(out);
        }
        self.native += 1;
        Ok(vec![0xdb])
    }

    fn authenticate_eap(
        &mut self,
        _: &CardProfile,
        aid: &[u8],
        df: u16,
        method: &[u8],
        key: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        assert!(vesta_profile::is_usim_aid(aid));
        let expected_method = if self.external_sim { 18 } else { 13 };
        assert_eq!((df, method, key), (0x6d35, &[expected_method][..], 0x81));
        self.client += 1;
        match data {
            [1, 42, 0, 5, 1] => Ok(vec![2, 42, 0, 6, 1, b'E']),
            [1, 43, 0, 6, 13, 32, 0xaf] => Ok(vec![2, 42, 0, 6, 13, 0]), // stale identifier
            [1, 44, 0, 5, 1] => Ok(vec![2, 44, 0, 5, 2]),                // unrelated response type
            [1, 45, 1, 0, 13, payload @ ..] => {
                assert_eq!(payload, [0xac; 251]);
                let mut reply = vec![2, 45, 1, 0, 13];
                reply.resize(256, 0xbc);
                Ok(reply)
            }
            [1, 46, 0, 13, 254, 0, 0, 0, 0, 0, 0, 13, 32] => Ok(vec![2, 46, 0, 6, 13, 0]),
            [1, 47, 0, 6, 13, 32] => Ok(vec![2, 47, 0, 13, 254, 0, 0, 0, 0, 0, 0, 13, 0]),
            [1, 48, 0, 6, 13, 32] => Ok(vec![2, 48, 0, 13, 254, 0, 0, 1, 0, 0, 0, 13, 0]),
            [1, 49, 0, 5, 2] => Ok(vec![2, 49, 0, 6, 3, 13]),
            [4, 42, 0, 4] => Ok(vec![]),
            _ => panic!("unexpected EAP packet"),
        }
    }
}

fn eap_card() -> (vesta_card::Card, Vec<u8>) {
    card_with_method(&[13])
}

fn card_with_method(method: &[u8]) -> (vesta_card::Card, Vec<u8>) {
    let mut select = vec![0, 0xa4, 4, 0x0c];
    let card = common::card_with_usim(|image, path| {
        let aid = image.directory(path).unwrap().application.clone();
        let len = aid.len() as u8;
        select.push(len);
        select.extend(&aid);
        let n = method.len() as u8;
        let mut record = vec![0x61, len + 15 + n, 0x4f, len];
        record.extend(aid);
        record.extend([0x73, 11 + n, 0xa0, 9 + n, 0x80, n]);
        record.extend(method);
        record.extend([0x81, 2, 0x6d, 0x35, 0x82, 1, b'E']);
        let index = image.content_id(&[], 0x2f00).unwrap();
        let dir = &mut image.files[index];
        dir.descriptor[3] = 64;
        record.resize(64, 0xff);
        dir.data = record;
        let df = [
            0x82, 2, 0x78, 0x21, 0x83, 2, 0x6d, 0x35, 0x8a, 1, 5, 0x8b, 3, 0x6f, 6, 14, 0x81, 2, 0,
            0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
        ];
        image
            .create_file(path, &df, 1024, |_| false, |_, _| true)
            .unwrap();
        let eap = [path, &[0x6d, 0x35]].concat();
        let status = [
            0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 2, 0x8a, 1, 5, 0x8b, 3, 0x6f, 6, 2, 0x80, 1, 1,
            0x88, 0,
        ];
        image
            .create_file(&eap, &status, 1024, |_| false, |_, _| true)
            .unwrap();
        image.contents_mut(&eap, 0x4f02).unwrap()[0] = 0;
        if method == [23] {
            image
                .contents_mut(path, 0x6f07)
                .unwrap()
                .copy_from_slice(&hex("082944701000000010"));
            image.contents_mut(path, 0x6fad).unwrap()[3] = 2;
        }
        if matches!(method, [18 | 23]) {
            // Stale personalization must not stand in for a live EAP exchange.
            image.contents_mut(&eap, 0x4f02).unwrap()[0] = 2;
            for (id, size) in [(1, 132), (0x20, 64)] {
                let mut ef = status;
                ef[7] = id;
                ef[18] = size;
                image
                    .create_file(&eap, &ef, 1024, |_| false, |_, _| true)
                    .unwrap();
            }
            image.contents_mut(&eap, 0x4f20).unwrap().fill(0x55);
        }
    });
    (card, select)
}

#[test]
fn current_df_selects_the_client_and_prevents_fallback_to_native_authentication() {
    let (mut card, select) = eap_card();
    let mut issuer = Issuer::default();
    let identity = [0, 0x88, 0, 0x81, 5, 1, 42, 0, 5, 1, 0];
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(
        card.transmit(b"\x00\x28\x00\x01\x080000\xff\xff\xff\xff"),
        [0x90, 0]
    );
    card.reset_port();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x6d, 0x35]), [0x90, 0]);
    assert_eq!(card.transmit_with(&identity, &mut issuer), [0x69, 0x82]);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(
        card.transmit(b"\x00\x20\x00\x01\x080000\xff\xff\xff\xff"),
        [0x90, 0]
    );
    assert_eq!(card.transmit_with(&identity, &mut issuer), [0xdb, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x6d, 0x35]), [0x90, 0]);
    assert_eq!(card.transmit(&identity), [0x6a, 0x81]);
    assert_eq!(
        card.transmit_with(&identity, &mut issuer),
        [2, 42, 0, 6, 1, b'E', 0x90, 0]
    );
    let mut send = |data: &[u8]| {
        let mut command = vec![0, 0x88, 0, 0x81, data.len() as u8];
        command.extend(data);
        command.push(0);
        card.transmit_with(&command, &mut issuer)
    };
    assert_eq!(send(&[1, 43, 0, 6, 13]), [0x62, 0]);
    assert_eq!(send(&[1, 43, 0, 5, 4]), [0x62, 0]);
    assert_eq!(send(&[2, 43, 0, 5, 13]), [0x62, 0]);
    assert_eq!(send(&[1, 43, 0, 6, 13, 32, 0xaf]), [0x6a, 0x80]);
    assert_eq!(send(&[1, 44, 0, 5, 1]), [0x6a, 0x80]);
    assert_eq!(send(&[4, 42, 0, 4]), [0x98, 0x62]);
    assert_eq!((issuer.native, issuer.client), (1, 4));
}

#[test]
fn odd_ins_reassembles_and_retransmits_once_per_selection() {
    let (mut card, select) = eap_card();
    let mut issuer = Issuer::default();
    let df = [0, 0xa4, 0, 0x0c, 2, 0x6d, 0x35];
    let select_client = |card: &mut vesta_card::Card| {
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(card.transmit(&df), [0x90, 0]);
    };
    select_client(&mut card);
    let mut first = vec![0, 0x89, 0x80, 0x81, 255, 0x53, 0x82, 1, 0, 1, 45, 1, 0, 13];
    first.resize(260, 0xac);
    let mut last = [0, 0x89, 0, 0x81, 5, 0xac, 0xac, 0xac, 0xac, 0xac];
    assert_eq!(card.transmit(&[0, 0x89, 0x80, 0x81, 1, 0x73]), [0x6a, 0x80]);
    assert_eq!(card.transmit(&first), [0x63, 0xf1]);
    assert_eq!(card.transmit(&last), [0x62, 0xf3]);
    last[2] = 0x40;
    assert_eq!(card.transmit(&last), [0x62, 0xf3]);
    assert_eq!(card.transmit(&[0, 0x89, 0xa0, 0x82, 0]), [0x69, 0x85]);
    let mut expected = vec![0x53, 0x82, 1, 0, 2, 45, 1, 0, 13];
    expected.resize(256, 0xbc);
    expected.extend([0x62, 0xf1]);
    for p1 in [0xa0, 0x60] {
        assert_eq!(
            card.transmit_with(&[0, 0x89, p1, 0x81, 0], &mut issuer),
            expected
        );
    }
    let tail = [0, 0x89, 0x60, 0x81, 4];
    for p1 in [0x20, 0x60] {
        assert_eq!(
            card.transmit_with(&[0, 0x89, p1, 0x81, 4], &mut issuer),
            [0xbc, 0xbc, 0xbc, 0xbc, 0x90, 0]
        );
    }
    assert_eq!((issuer.native, issuer.client), (0, 1));
    select_client(&mut card);
    assert_eq!(card.transmit(&tail), [0x69, 0x85]);
    assert_eq!(card.transmit(&first), [0x63, 0xf1]);
    card.reset_port();
    select_client(&mut card);
    last[2] = 0;
    assert_eq!(card.transmit(&last), [0x69, 0x85]);
}

#[test]
fn expanded_ietf_type_in_ef_dir_accepts_both_packet_encodings() {
    let (mut card, select) = card_with_method(&[254, 0, 0, 0, 0, 0, 0, 13]);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x6d, 0x35]), [0x90, 0]);
    let mut issuer = Issuer::default();
    let mut send = |data: &[u8]| {
        let mut command = vec![0, 0x88, 0, 0x81, data.len() as u8];
        command.extend(data);
        command.push(0);
        card.transmit_with(&command, &mut issuer)
    };
    // RFC 3748 §5.7. A nonzero vendor ID names a different method.
    assert_eq!(
        send(&[1, 46, 0, 13, 254, 0, 0, 1, 0, 0, 0, 13, 32]),
        [0x62, 0]
    );
    assert_eq!(
        send(&[1, 46, 0, 13, 254, 0, 0, 0, 0, 0, 0, 13, 32]),
        [2, 46, 0, 6, 13, 0, 0x90, 0]
    );
    assert_eq!(
        send(&[1, 47, 0, 6, 13, 32]),
        [2, 47, 0, 13, 254, 0, 0, 0, 0, 0, 0, 13, 0, 0x90, 0]
    );
    assert_eq!(send(&[1, 48, 0, 6, 13, 32]), [0x6a, 0x80]);
    // A Notification cannot be answered with a Nak.
    assert_eq!(send(&[1, 49, 0, 5, 2]), [0x6a, 0x80]);
    assert_eq!((issuer.native, issuer.client), (0, 4));
}

#[test]
fn sim_and_aka_preserve_personalized_keys_before_authentication() {
    for method in [18, 23] {
        let (mut card, select) = card_with_method(&[method]);
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(card.transmit(&hex("00a4000c026d35")), [0x90, 0]);
        assert_eq!(card.transmit(&hex("00a4000c024f01")), [0x90, 0]);
        assert_eq!(card.transmit(b"\x00\x20\x00\x0a\x0855555555"), [0x90, 0]);
        let mut update = hex("00d60000428040");
        update.resize(5 + 66, 0x55);
        assert_eq!(card.transmit(&update), [0x90, 0]);
        assert_eq!(card.transmit(&hex("00b0000102")), [64, 0x55, 0x90, 0]);
        assert_eq!(card.transmit(&hex("00a4000c024f20")), [0x90, 0]);
        assert_eq!(card.transmit(&hex("00b0000102")), [0xff, 0xff, 0x90, 0]);
        assert_eq!(card.transmit(&hex("00a4000c024f02")), [0x90, 0]);
        assert_eq!(card.transmit(&hex("00b0000001")), [0, 0x90, 0]);
    }
}

#[test]
fn issuer_eap_sim_remains_available_without_a_native_binding() {
    let (mut card, select) = card_with_method(&[18]);
    let mut issuer = Issuer {
        external_sim: true,
        ..Default::default()
    };
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 0x0c, 2, 0x6d, 0x35]), [0x90, 0]);
    assert_eq!(
        card.transmit_with(&[0, 0x88, 0, 0x81, 5, 1, 42, 0, 5, 1, 0], &mut issuer),
        [2, 42, 0, 6, 1, b'E', 0x90, 0]
    );
    assert_eq!((issuer.client, issuer.native), (1, 0));
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const SIM_START: &str = "008800811001010010120a00000f0200020001000000";
const SIM_START_REPLY: &str =
    "02010020120a0000070500000123456789abcdeffedcba9876543210100100019000";

#[test]
fn sim_full_and_fast_authentication_rfc4186_appendix_a() {
    let (mut card, select) = card_with_method(&[18]);
    let mut issuer = Issuer::default();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c026d35")), [0x90, 0]);
    assert_eq!(
        card.transmit_with(&hex("0088008105010000050100"), &mut issuer),
        [
            &hex("0200002001")[..],
            b"1244070100000001@eapsim.foo",
            &[0x90, 0]
        ]
        .concat()
    );
    let start = hex(SIM_START);
    let expected = hex(SIM_START_REPLY);
    assert_eq!(card.transmit_with(&start, &mut issuer), expected);
    assert_eq!(card.transmit_with(&start, &mut issuer), expected);
    assert_eq!(
        card.transmit_with(&hex("00880081040301000400"), &mut issuer),
        [0x62, 0]
    );
    let challenge = hex(concat!(
        "01020118120b0000010d0000101112131415161718191a1b1c1d1e1f20212223",
        "2425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f81050000",
        "9e18b0c29a652263c06efb54dd00a895822d000055f2939bbdb1b19ea1b47fc0",
        "b3e0be4cab2cf7372d98e3023c6bb92415723d58bad66ce084e101b60f535835",
        "4bd4218278aea7bf2cbace33106aeddc625b0c1d5aa67a41739ae5b57950973f",
        "c7ff8301073c6f953150fc303ea152d1e10a2d1f4f5226daa1ee9005472252bd",
        "b3b71d6f0c3a3490316c46929871bd45cdfdbca6112f07f8be717990d25f6dd7",
        "f2b7b320bf4d5a992e880331d729945aec75ae5d43c8eda5fe6233fcac494ee6",
        "7a0d504d0b050000fef324ac3962b59f3bd78253ae4dcb6a",
    ));
    for _ in 0..2 {
        let mut first = hex("00898081ff53820118");
        first.extend_from_slice(&challenge[..251]);
        assert_eq!(card.transmit_with(&first, &mut issuer), [0x63, 0xf1]);
        let mut last = hex("008900811d");
        last.extend_from_slice(&challenge[251..]);
        assert_eq!(card.transmit_with(&last, &mut issuer), [0x62, 0xf3]);
        assert_eq!(
            card.transmit_with(&hex("0089a0811e"), &mut issuer),
            hex("531c0202001c120b00000b050000f56d6433e68ed2976ac11937fc3d11549000")
        );
    }
    assert_eq!(issuer.native, 3);
    assert_eq!(card.transmit(&hex("00a4000c024f01")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00b0000002")), [0xff, 0xff, 0x90, 0]);
    assert_eq!(
        card.transmit_with(&hex("00880081040302000400"), &mut issuer),
        [0x90, 0]
    );
    assert_eq!(
        card.transmit(&hex("00b000000a")),
        hex("804039d45aeaf4e306019000")
    );
    assert_eq!(
        card.transmit(&hex("00b000420a")),
        hex("81405949eab0fff69d529000")
    );
    card.reset_port();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c026d35")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c024f01")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00b0000002")), [0xff, 0xff, 0x90, 0]);

    // Appendix A.8–A.10. Re-authenticate after reset using the issued one-time identity.
    let identity =
        b"Y24fNSrz8BP274jOJaF17WfxI8YO7QX00pMXk9XMMVOw7broaNhTczuFq53aEpOkk3L0dm@eapsim.foo";
    assert_eq!(
        card.transmit_with(&hex("0088008105010000050100"), &mut issuer),
        [&hex("0200005601")[..], identity, &[0x90, 0]].concat()
    );
    assert!(issuer.sim_state.reauth.is_none());
    issuer.response_iv = true;
    let request = hex(concat!(
        "00880081a4010100a4120d000081050000d585ac7786b90336657c77b46575b9c4",
        "821d0000686291a9d2abc58caa3294b6e85b44846c44e5dcb2de8b9e80d69d49",
        "858a5db84cdc1c9bc95c01b96b6eca313474aea6d31416e19daa9df70f05008841",
        "ca8014964d3b30a49bcf43e4d3f18e86295a4a2b38d96c9705c2bbb05c4aace9",
        "7d5eaff564046c8bd30bc39be5e17ace2b10a60b050000483a1799b83d7cd3d0a1",
        "e401d9ee477000",
    ));
    let reply = hex(concat!(
        "02010044120d000081050000cdf7ffa65de04c026b56c86b76b102ea",
        "82050000b6edd38279e2a1423c1afc5c455c7d560b050000faf76b71fbe2d255b96a3566c915c6179000",
    ));
    for _ in 0..2 {
        assert_eq!(card.transmit_with(&request, &mut issuer), reply);
    }
    assert_eq!(
        card.transmit_with(&hex("00880081040301000400"), &mut issuer),
        [0x90, 0]
    );
    assert_eq!(issuer.sim_state.reauth.as_ref().unwrap().counter, 1);
    assert_eq!(
        card.transmit(&hex("00b000000a")),
        hex("80406263f614973895e19000")
    );
    assert_eq!(
        card.transmit(&hex("00b000420a")),
        hex("81403d8ff7863a630b2b9000")
    );
    assert_eq!(issuer.native, 3);

    card.reset_port();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c026d35")), [0x90, 0]);
    // A second exchange presenting the previous counter requests full authentication.
    let rotated = issuer.sim_state.reauth.as_ref().unwrap().identity.clone();
    assert_eq!(
        card.transmit_with(&hex("0088008105010000050100"), &mut issuer),
        [&hex("0200005601")[..], &rotated, &[0x90, 0]].concat()
    );
    let stale = card.transmit_with(&request, &mut issuer);
    assert_eq!(
        stale,
        hex(concat!(
            "02010044120d000081050000cdf7ffa65de04c026b56c86b76b102ea",
            "820500005d3c2bc2fbf696aec7f86859b3b43f400b050000f908ded95000c510c46913ba2d2abacf9000",
        ))
    );
    assert_eq!(
        card.transmit_with(&hex("00880081040301000400"), &mut issuer),
        [0x62, 0]
    );
    assert_eq!(card.transmit(&hex("00a4000c024f01")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00b0000002")), [0xff, 0xff, 0x90, 0]);

    let mut fallback = start.clone();
    fallback[6] = 2;
    let mut fallback_reply = expected.clone();
    fallback_reply[1] = 2;
    issuer.response_iv = false;
    assert_eq!(card.transmit_with(&fallback, &mut issuer), fallback_reply);

    card.reset_port();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c026d35")), [0x90, 0]);
    let pseudonym = issuer.sim_state.pseudonym.as_ref().unwrap().clone();
    assert!(pseudonym.ends_with(b"@eapsim.foo"));
    let reply = card.transmit_with(&hex("0088008105010000050100"), &mut issuer);
    assert_eq!(&reply[5..reply.len() - 2], pseudonym);
}

#[test]
fn full_authentication_with_protected_result_indication() {
    let (mut card, select) = card_with_method(&[18]);
    let mut issuer = Issuer::default();
    let start = hex(SIM_START);
    let expected = hex(SIM_START_REPLY);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c026d35")), [0x90, 0]);
    // RFC 4186 §6.2. A negotiated result indication requires a signed Success notification.
    // Packet MACs use the K_aut, NONCE_MT and SRES values from Appendix A.
    assert_eq!(card.transmit_with(&start, &mut issuer), expected);
    assert_eq!(
        card.transmit_with(&hex("008800815401020054120b0000010d0000101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f870100000b0500008c78c2c61c0890ff6ad4109216db1f6900"), &mut issuer),
        hex("02020020120b0000870100000b050000ac20ff4e719cf6784a8ac4cdae9ddc4c9000")
    );
    assert_eq!(
        card.transmit_with(&hex("00880081040302000400"), &mut issuer),
        [0x62, 0]
    );
    assert_eq!(
        card.transmit_with(
            &hex("008800812001030020120c00000c0180000b0500009b27170536e0f568d627cab37592236f00"),
            &mut issuer
        ),
        hex("0203001c120c00000b0500002be6b72d01daf3d4aa9fd05fd776c2ea9000")
    );
    assert_eq!(
        card.transmit_with(&hex("00880081040303000400"), &mut issuer),
        [0x90, 0]
    );
}

#[test]
fn fast_protected_result_checks_the_encrypted_counter() {
    // RFC 4186 §§9.5–9.9 with Appendix A's master key and response IV.
    let key = hex("e576d5ca332e9930018bf1baee2763c795b3c712")
        .try_into()
        .unwrap();
    let fast_request = hex(concat!(
        "008800815801010058120d000081050000d585ac7786b90336657c77b46575b9",
        "c482090000686291a9d2abc58caa3294b6e85b448486559d440040b4088097f8",
        "c849307144870100000b050000e5d15fa2788d0715d6ed4679cb2a626e00",
    ));
    let fast_response = hex(concat!(
        "02010048120d000081050000cdf7ffa65de04c026b56c86b76b102ea82050000",
        "b6edd38279e2a1423c1afc5c455c7d56870100000b05000076b61e7dec32df53",
        "10b03645e608a52d9000",
    ));
    let valid_note = hex(concat!(
        "008800814801020048120c00000c01800081050000d585ac7786b90336657c77",
        "b46575b9c4820500001c5c507be97e6964589e7dfdcbdfce5f0b0500002b507c",
        "fd7f91cd7d27f1fda95ddec4a000",
    ));
    let wrong_counter = hex(concat!(
        "008800814801020048120c00000c01800081050000d585ac7786b90336657c77",
        "b46575b9c48205000092c4e92cc9918f616aac2e04288bd20a0b0500003753f7",
        "6d779a03d5a70cfd8ef4fcc73300",
    ));
    let note_reply = hex(concat!(
        "02020044120c000081050000cdf7ffa65de04c026b56c86b76b102ea82050000",
        "b6edd38279e2a1423c1afc5c455c7d560b0500008b69d0417abb7de0bb486881",
        "1690033c9000",
    ));
    for (note, accepted) in [(&wrong_counter, false), (&valid_note, true)] {
        let (mut card, select) = card_with_method(&[18]);
        let mut issuer = Issuer {
            response_iv: true,
            sim_state: vesta_card::EapSimState {
                reauth: Some(vesta_card::EapSimReauth {
                    identity: b"fast@example.test".to_vec(),
                    mk: key,
                    counter: 0,
                }),
                pseudonym: None,
            },
            ..Default::default()
        };
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(card.transmit(&hex("00a4000c026d35")), [0x90, 0]);
        // AT_ANY_ID_REQ selects the fast identity and omits AT_NONCE_MT and AT_SELECTED_VERSION.
        let start = hex("008800811401000014120a00000f020002000100000d01000000");
        let id_reply = [
            &hex("02000020120a00000e060011")[..],
            b"fast@example.test",
            &[0, 0, 0, 0x90, 0],
        ]
        .concat();
        assert_eq!(card.transmit_with(&start, &mut issuer), id_reply);
        assert_eq!(
            card.transmit_with(&fast_request, &mut issuer),
            fast_response
        );
        assert_eq!(
            card.transmit_with(&hex("00880081040301000400"), &mut issuer),
            [0x62, 0]
        );
        let reply = card.transmit_with(note, &mut issuer);
        if accepted {
            assert_eq!(reply, note_reply);
            assert_eq!(
                card.transmit_with(&hex("00880081040302000400"), &mut issuer),
                [0x90, 0]
            );
        } else {
            assert_eq!(reply, hex("0202000c120e0000160100009000"));
            assert_eq!(
                card.transmit_with(&hex("00880081040302000400"), &mut issuer),
                [0x62, 0]
            );
        }
        assert!(issuer.sim_state.reauth.is_none());
        assert_eq!(issuer.native, 0);
    }
}

// 3GPP TS 35.208 set 1 supplies the USIM response. The RFC 4187 §7
// packets and keys use the independent PRF in check-eap-sim.py with
// SHA1(NAI | IK | CK) and EAP type 23.
const AKA_NAI: &[u8] = b"0244070100000001@wlan.mnc007.mcc244.3gppnetwork.org";
const AKA_REQUEST: &str = "1023553cbe9637a89d218ae64dae47bf351055f328b43577b9b94a9ffac354dfafb3";
const AKA_USIM: &str = concat!(
    "db08a54211d5e3ba50bf10b40ba9a3c58b2a05bbf0d987b21bf8cb",
    "10f769bcd751044604127672711c6d3441",
);
const AKA_IDENTITY: &str = "008800000c0101000c170500000a01000000";
const AKA_CHALLENGE: &str = concat!(
    "008800006001020060170100000105000023553cbe9637a89d218ae64dae47bf35",
    "0205000055f328b43577b9b94a9ffac354dfafb3",
    "860600002e6cde47da7f71487bf5a66f3a710e3661d5f81987010000",
    "0b0500005aa256537af458aaaf6b8119e3a2b55700",
);
const AKA_DIRECT_CHALLENGE: &str = concat!(
    "008800814801030048170100000105000023553cbe9637a89d218ae64dae47bf35",
    "0205000055f328b43577b9b94a9ffac354dfafb386010000",
    "0b0500004b02b19ff39df667d5878d7bba1a5b9700",
);
const AKA_DIRECT_RESPONSE: &str =
    "020300281701000003030040a54211d5e3ba50bf0b050000d608b468f3d660a13a353e6a84a1f2519000";

fn aka_identity_response() -> Vec<u8> {
    [&hex("02010040170500000e0e0033")[..], AKA_NAI, &[0, 0x90, 0]].concat()
}

fn aka_card(request: &'static str, reply: Result<Vec<u8>>) -> (vesta_card::Card, Vec<u8>, Issuer) {
    let (mut card, select) = card_with_method(&[23]);
    let issuer = Issuer {
        aka: Some((request, reply)),
        ..Default::default()
    };
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c026d35")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c024f02")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00b0000001")), [0, 0x90, 0]);
    (card, select, issuer)
}

#[test]
fn aka_full_authentication_checks_the_identity_and_protected_result() {
    let (mut card, select, mut issuer) = aka_card(AKA_REQUEST, Ok(hex(AKA_USIM)));
    assert_eq!(
        card.transmit_with(&hex("0088000005010000050100"), &mut issuer),
        [&hex("0200003801")[..], AKA_NAI, &[0x90, 0]].concat()
    );
    // RFC 4187 §10.13 covers the AKA-Identity round trip exactly once.
    let identity = aka_identity_response();
    for _ in 0..2 {
        assert_eq!(
            card.transmit_with(&hex(AKA_IDENTITY), &mut issuer),
            identity
        );
    }
    let challenge = hex(AKA_CHALLENGE);
    let response = hex(concat!(
        "0202002c1701000003030040a54211d5e3ba50bf87010000",
        "0b050000e310ea391d36851c21b41ce5ce3d09cf9000",
    ));
    for _ in 0..2 {
        assert_eq!(card.transmit_with(&challenge, &mut issuer), response);
    }
    assert_eq!((issuer.native, issuer.client), (1, 0));
    assert_eq!(card.transmit(&hex("00b0000001")), [1, 0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c024f01")), [0x90, 0]);
    // AT_RESULT_IND requires an authenticated notification before Success.
    assert_eq!(
        card.transmit_with(&hex("00880000040302000400"), &mut issuer),
        [0x62, 0]
    );
    assert_eq!(card.transmit(&hex("00b0000002")), [0xff, 0xff, 0x90, 0]);
    assert_eq!(
        card.transmit_with(
            &hex("008800002001030020170c00000c0180000b05000040a1f90c1a830313638766768645435700"),
            &mut issuer,
        ),
        hex("0203001c170c00000b0500008b1dd159eee3f169a86c4628438780389000"),
    );
    assert_eq!(
        card.transmit_with(&hex("00880000040303000400"), &mut issuer),
        [0x90, 0]
    );
    assert_eq!(
        card.transmit(&hex("00b0000084")),
        hex(concat!(
            "80402451434aea14e9addb5d8a4f71d84e46930752f96203872f49d3f150172b38f6",
            "aa0fc7b610dd6f29b0251e14d785035935de1d81b8e6792ef86f112d97611ed1",
            "8140a0f0e470a5623b9cf242158c31fc98cb4c54160bd298bf3e2b1aa0794b2b0919",
            "4d40c34e8abe2d816fa7442aa4ba2b6c14b0b55f653e4565c287c57723858b2a9000",
        ))
    );
    assert_eq!(card.transmit(&hex("00a4000c024f02")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00b0000001")), [2, 0x90, 0]);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c026d35")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c024f01")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00b0000002")), [0xff, 0xff, 0x90, 0]);
}

#[test]
fn aka_rejects_bad_autn_mac_or_checkcode_without_exporting_keys() {
    // RFC 4187 §§6.3.1, 9.5 and 10.13. Requesting any identity instead
    // of the permanent one changes the transcript but leaves AT_MAC valid.
    let any_identity = "008800000c0101000c170500000d01000000";
    let mut bad_mac = hex(AKA_CHALLENGE);
    let last = bad_mac.len() - 2;
    bad_mac[last] ^= 1;
    let error = "0202000c170e0000160100009000";
    for (identity, challenge, usim, expected) in [
        (
            AKA_IDENTITY,
            hex(AKA_CHALLENGE),
            Err(vesta_card::Sw(0x9862)),
            "02020008170200009000",
        ),
        (AKA_IDENTITY, bad_mac, Ok(hex(AKA_USIM)), error),
        (any_identity, hex(AKA_CHALLENGE), Ok(hex(AKA_USIM)), error),
    ] {
        let (mut card, _, mut issuer) = aka_card(AKA_REQUEST, usim);
        assert_eq!(
            card.transmit_with(&hex(identity), &mut issuer),
            aka_identity_response()
        );
        assert_eq!(card.transmit_with(&challenge, &mut issuer), hex(expected));
        assert_eq!((issuer.native, issuer.client), (1, 0));
        assert_eq!(
            card.transmit_with(&hex("00880000040302000400"), &mut issuer),
            [0x62, 0]
        );
        assert_eq!(
            card.transmit_with(&hex("00880000040402000400"), &mut issuer),
            [0x98, 0x62]
        );
        assert_eq!(card.transmit(&hex("00b0000001")), [3, 0x90, 0]);
        assert_eq!(card.transmit(&hex("00a4000c024f01")), [0x90, 0]);
        assert_eq!(card.transmit(&hex("00b0000002")), [0xff, 0xff, 0x90, 0]);
    }
}

#[test]
fn malformed_aka_attributes_do_not_use_the_usim() {
    // Start with a well-framed RAND, AUTN and MAC. Vary only optional
    // attribute framing, which can be checked before advancing USIM state.
    for fields in [
        &[(134, 2)][..],       // invalid AT_CHECKCODE length
        &[(135, 2)],           // invalid AT_RESULT_IND length
        &[(129, 5)],           // AT_IV alone
        &[(130, 5)],           // AT_ENCR_DATA alone
        &[(129, 1), (130, 5)], // short IV
        &[(129, 5), (130, 2)], // short block
    ] {
        let (mut card, _, mut issuer) = aka_card(AKA_REQUEST, Ok(hex(AKA_USIM)));
        let mut request = hex(AKA_DIRECT_CHALLENGE);
        let mut attributes = Vec::new();
        for &(tag, words) in fields {
            let end = attributes.len() + usize::from(words) * 4;
            attributes.extend([tag, words]);
            attributes.resize(end, 0);
        }
        let checkcode = request.len() - 1 - 20 - 4;
        request.splice(checkcode..checkcode + 4, attributes);
        let length = (request.len() - 6) as u8;
        request[4] = length;
        request[8] = length;
        assert_eq!(
            card.transmit_with(&request, &mut issuer),
            hex("0203000c170e0000160100009000")
        );
        assert_eq!((issuer.native, issuer.client), (0, 0));
    }
}

#[test]
fn aka_accepts_a_complete_optional_gsm_key_in_the_usim_response() {
    let mut response = hex(AKA_USIM);
    response.push(8);
    response.extend([0; 8]);
    let truncated = response[..response.len() - 1].to_vec();
    let (mut card, _, mut issuer) = aka_card(AKA_REQUEST, Ok(truncated));
    let challenge = hex(AKA_DIRECT_CHALLENGE);
    assert_eq!(card.transmit_with(&challenge, &mut issuer), [0x6a, 0x80]);
    issuer.aka = Some((AKA_REQUEST, Ok(response)));
    assert_eq!(
        card.transmit_with(&challenge, &mut issuer),
        hex(AKA_DIRECT_RESPONSE)
    );
}

#[test]
fn aka_synchronization_failure_allows_a_fresh_challenge() {
    // RFC 4187 §§9.3, 9.6. Sequence failure precedes AT_MAC verification.
    // Return exactly the 14 AUTS bytes supplied by the USIM.
    let (mut card, _, mut issuer) = aka_card(
        "10000102030405060708090a0b0c0d0e0f10101112131415161718191a1b1c1d1e1f",
        Ok(hex("dc0e0102030405060708090a0b0c0d0e")),
    );
    let stale = hex(concat!(
        "0088008144010200441701000001050000000102030405060708090a0b0c0d0e0f",
        "02050000101112131415161718191a1b1c1d1e1f",
        "0b0500000000000000000000000000000000000000",
    ));
    for _ in 0..2 {
        assert_eq!(
            card.transmit_with(&stale, &mut issuer),
            hex("020200181704000004040102030405060708090a0b0c0d0e9000")
        );
    }
    assert_eq!(
        card.transmit_with(&hex("00880081040302000400"), &mut issuer),
        [0x62, 0]
    );
    issuer.aka = Some((AKA_REQUEST, Ok(hex(AKA_USIM))));
    // No AKA-Identity round took place, so the checkcode is empty.
    assert_eq!(
        card.transmit_with(&hex(AKA_DIRECT_CHALLENGE), &mut issuer),
        hex(AKA_DIRECT_RESPONSE)
    );
    assert_eq!(
        card.transmit_with(&hex("00880081040303000400"), &mut issuer),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&hex("00b0000001")), [2, 0x90, 0]);
    assert_eq!((issuer.native, issuer.client), (2, 0));
}

#[test]
fn restoring_the_previous_realm_does_not_revive_an_aka_session() {
    let (mut card, _, mut issuer) = aka_card(AKA_REQUEST, Ok(hex(AKA_USIM)));
    assert_eq!(
        card.transmit_with(&hex(AKA_DIRECT_CHALLENGE), &mut issuer),
        hex(AKA_DIRECT_RESPONSE)
    );
    assert_eq!(
        card.transmit_with(&hex("00880081040303000400"), &mut issuer),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&hex("00a4080c047fff6fad")), [0x90, 0]);
    assert_eq!(card.transmit(b"\x00\x20\x00\x0a\x0855555555"), [0x90, 0]);
    // Neither command selects the ADF or uses EAP.
    assert_eq!(card.transmit(&hex("00d600030103")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00d600030102")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c026d35")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c024f01")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00b0000002")), [0xff, 0xff, 0x90, 0]);
    assert_eq!(card.transmit(&hex("00a4000c024f02")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00b0000001")), [0, 0x90, 0]);
}

fn select_ad_on_second_channel(card: &mut vesta_card::Card, mut select: Vec<u8>) {
    assert_eq!(card.transmit(&hex("0070000001")), [1, 0x90, 0]);
    select[0] = 1;
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&hex("01a4000c026fad")), [0x90, 0]);
    assert_eq!(card.transmit(b"\x01\x20\x00\x0a\x0855555555"), [0x90, 0]);
    card.clear_modified_files();
}

#[test]
fn changing_the_aka_realm_on_another_channel_discards_requests_and_responses() {
    let (mut card, select, mut issuer) = aka_card(AKA_REQUEST, Ok(hex(AKA_USIM)));
    select_ad_on_second_channel(&mut card, select);
    // A complete request awaits its first response block. It has no client yet.
    let request = hex("008980810753050100000501");
    let first = hex("0089a08102");
    assert_eq!(card.transmit(&request), [0x62, 0xf3]);
    assert_eq!(card.transmit(&hex("01d600030103")), [0x90, 0]);
    card.clear_modified_files();
    assert_eq!(card.transmit_with(&first, &mut issuer), [0x69, 0x85]);

    assert_eq!(card.transmit(&request), [0x62, 0xf3]);
    let header = [0x53, 0x38, 0x62, 0xf1];
    assert_eq!(card.transmit_with(&first, &mut issuer), header);
    // Writing EF.UST does not change the client's method or identity.
    assert_eq!(card.transmit(&hex("01a4000c026f38")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("01d600000100")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("0089608102")), header);
    assert_eq!(card.transmit(&hex("01a4000c026fad")), [0x90, 0]);
    card.clear_modified_files();
    assert_eq!(card.transmit(&hex("01d600030102")), [0x90, 0]);
    card.clear_modified_files();
    for p1 in [0x60, 0x20] {
        assert_eq!(card.transmit(&[0, 0x89, p1, 0x81, 2]), [0x69, 0x85]);
    }
}

#[test]
fn t1_get_response_drops_an_aka_identity_after_a_realm_change() {
    let (mut card, select, mut issuer) = aka_card(AKA_REQUEST, Ok(hex(AKA_USIM)));
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    select_ad_on_second_channel(&mut card, select);
    // Leave the whole identity pending on channel zero. An unrelated
    // command on channel one must not interrupt a T=1 GET RESPONSE.
    assert_eq!(
        card.transmit_with(&hex("0088008105010000050105"), &mut issuer),
        hex("02000038016133")
    );
    assert_eq!(card.transmit(&hex("01b0000301")), [2, 0x90, 0]);
    assert_eq!(card.transmit(&hex("00c0000001")), [b'0', 0x61, 0x32]);
    assert_eq!(card.transmit(&hex("01d600030103")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("01d600030102")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("00c0000001")), [0x69, 0x85]);
}

#[test]
fn aka_session_is_bound_to_the_current_usim_identity() {
    for completed in [false, true] {
        let (mut card, _, mut issuer) = aka_card(AKA_REQUEST, Ok(hex(AKA_USIM)));
        let success = hex("00880081040303000400");
        assert_eq!(
            card.transmit_with(&hex(AKA_DIRECT_CHALLENGE), &mut issuer),
            hex(AKA_DIRECT_RESPONSE)
        );
        if completed {
            assert_eq!(card.transmit_with(&success, &mut issuer), [0x90, 0]);
            assert_eq!(card.transmit(&hex("00a4000c024f01")), [0x90, 0]);
            assert_eq!(card.transmit(&hex("00b0000002")), [0x80, 64, 0x90, 0]);
        }
        // Select EF.AD by path without reactivating the application.
        // Change the MNC length and thus the realm bound to this session.
        assert_eq!(card.transmit(&hex("00a4080c047fff6fad")), [0x90, 0]);
        assert_eq!(card.transmit(b"\x00\x20\x00\x0a\x0855555555"), [0x90, 0]);
        assert_eq!(card.transmit(&hex("00d600030103")), [0x90, 0]);
        assert_eq!(card.transmit(&hex("00a4000c026d35")), [0x90, 0]);
        assert_eq!(card.transmit(&hex("00a4000c024f01")), [0x90, 0]);
        assert_eq!(card.transmit(&hex("00b0000002")), [0xff, 0xff, 0x90, 0]);
        assert_eq!(card.transmit_with(&success, &mut issuer), [0x62, 0]);
        assert_eq!(
            card.transmit_with(&hex("0088008105010000050100"), &mut issuer),
            [
                &hex("0200003801")[..],
                b"0244070100000001@wlan.mnc070.mcc244.3gppnetwork.org",
                &[0x90, 0]
            ]
            .concat()
        );
    }
}
