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
        _: &[u8],
        context: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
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
        if method == [18] {
            let mut keys = status;
            keys[7] = 1;
            keys[18] = 132;
            image
                .create_file(&eap, &keys, 1024, |_| false, |_, _| true)
                .unwrap();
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
