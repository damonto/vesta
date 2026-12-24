//! ETSI TS 102 223 Annex U and TS 102 484 §12. Fixed HMAC, CBC and CMAC
//! answers generated independently with Python hmac and cryptography.
#[allow(dead_code)]
mod common;
use vesta_card::{Card, Result};

#[derive(Default)]
struct Random(u8);
impl vesta_card::RspBackend for Random {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>> {
        unreachable!()
    }
}
impl vesta_card::SecurityDomainBackend for Random {}
impl vesta_card::MessagingBackend for Random {}
impl vesta_card::CsimBackend for Random {}
impl vesta_card::NetworkBackend for Random {}
impl vesta_card::CardBackend for Random {
    fn random_bytes(&mut self, bytes: &mut [u8]) -> Result<()> {
        self.0 += 1;
        bytes.fill(self.0);
        Ok(())
    }
}

fn hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag, value.len() as u8];
    bytes.extend(value);
    bytes
}
fn apdu(ins: u8, data: &[u8]) -> Vec<u8> {
    let mut cmd = vec![0x80, ins, 0, 0, data.len() as u8];
    cmd.extend(data);
    if ins == 0xc2 {
        cmd.push(0);
    }
    cmd
}
fn envelope(tag: u8, body: &str) -> Vec<u8> {
    apdu(0xc2, &tlv(tag, &hex(body)))
}
fn control(qualifier: u8, fields: &[u8]) -> Vec<u8> {
    let mut reply = hex("810301730082028281830100");
    reply[4] = qualifier;
    reply.extend(tlv(0xa3, fields));
    apdu(0x14, &reply)
}
fn fetch(card: &mut Card, qualifier: u8, fields: &[u8]) {
    let mut body = hex("810301730082028131");
    body[4] = qualifier;
    body.extend(tlv(0xa3, fields));
    let mut expected = tlv(0xd0, &body);
    expected.extend([0x90, 0]);
    assert_eq!(card.transmit(&hex("8012000000")), expected);
}

fn test_client() -> (Card, Vec<u8>) {
    let card = common::card_with_usim(|_, _| {});
    let aid = card
        .active_profile()
        .unwrap()
        .image
        .application_aids()
        .next()
        .unwrap()
        .to_vec();
    (card, aid)
}

fn negotiate() -> (Card, Vec<u8>) {
    let (card, aid) = test_client();
    negotiate_with(card, &aid)
}

fn prepare_client(mut card: Card, aid: &[u8], encrypted: bool, name: &str) -> Card {
    let profile = card.active_profile().unwrap();
    let iccid = profile.wire_iccid();
    card.power_off();
    if encrypted {
        card.configure_ecat_encrypted(iccid, aid, b"T", name, [0x42; 32])
    } else {
        card.configure_ecat_integrity(iccid, aid, b"T", name, [0x42; 32])
    }
    .unwrap();
    card.power_on();
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    let mut terminal = [0; 32];
    terminal[4] = 1;
    terminal[30] = 0x80;
    terminal[31] = 0x20;
    assert_eq!(card.transmit(&apdu(0x10, &terminal)), [0x91, 14]);
    assert_eq!(
        card.transmit(&hex("801200000e")),
        hex("d00c81030105008202818299011b9000")
    );
    assert_eq!(
        card.transmit(&hex("801400000c810301050082028281830100")),
        [0x90, 0]
    );
    card
}

fn master_setup(card: Card, aid: &[u8], encrypted: bool) -> (Card, Random) {
    let mut card = prepare_client(card, aid, encrypted, "A");
    let iccid = card.active_profile().unwrap().wire_iccid();
    assert_eq!(
        card.transmit(&envelope(0xd6, "990119820282818d0204418e0101")),
        [0x69, 0x85]
    );
    assert_eq!(
        card.transmit(&envelope(0xd6, "99011b820282818d020442")),
        hex("8f009000")
    );
    assert_eq!(
        card.transmit(&envelope(0xd6, "99011b820282818d020441")),
        [0x8f, 1, 0x31, 0x91, 15 + aid.len() as u8]
    );
    fetch(&mut card, 1, &tlv(0x86, aid));
    let mut rng = Random::default();
    let mut fields = hex("870102830154840141");
    fields.extend(tlv(0x85, &iccid));
    fields.extend(tlv(0x86, aid));
    assert_eq!(
        card.transmit_with(&control(1, &fields), &mut rng),
        [0x91, 34]
    );
    let master = tlv(0x88, &[1; 16]);
    fetch(&mut card, 2, &[hex("870182"), master].concat());
    (card, rng)
}

fn connection(offer: [u8; 2]) -> Vec<u8> {
    [tlv(0x89, &offer), tlv(0x88, &[1; 16]), tlv(0x8a, &[5; 16])].concat()
}

fn negotiate_with(card: Card, aid: &[u8]) -> (Card, Vec<u8>) {
    start_setup(card, aid, false)
}

fn start_setup(card: Card, aid: &[u8], encrypted: bool) -> (Card, Vec<u8>) {
    let (mut card, mut rng) = master_setup(card, aid, encrypted);
    let connection = connection([4, 4]);
    assert_eq!(
        card.transmit_with(&control(2, &connection), &mut rng),
        [0x91, 71]
    );
    let (suite, csa, ssc) = if encrypted {
        (
            "89020404",
            "8f10dae81dd8a15497cec7fd54494b29f381",
            "8d10fab0fe803019556983acbf816dec431f8e00",
        )
    } else {
        (
            "89020004",
            "8f105f7bd51d1e21699962fcc6e74266794b",
            "8d10610e7e41aff93fed05bd1708b1b6dcd68e00",
        )
    };
    let start = [hex(suite), tlv(0x8b, &[2; 16])].concat();
    fetch(
        &mut card,
        3,
        &[start.clone(), tlv(0x8c, &[3; 16]), hex(csa)].concat(),
    );
    let response = control(3, &[start, hex(ssc)].concat());
    (card, response)
}

#[test]
fn encrypted_endpoint_requires_both_algorithms_through_start() {
    for offer in [[0, 4], [4, 0], [2, 4]] {
        let (card, aid) = test_client();
        let (mut card, mut rng) = master_setup(card, &aid, true);
        assert_eq!(
            card.transmit_with(&control(2, &connection(offer)), &mut rng),
            hex("6a80")
        );
        assert_eq!(rng.0, 1);
        assert_eq!(card.transmit(&hex("00a4000c023f00")), hex("9000"));
        assert_eq!(card.transmit(&hex("8012000000")), hex("6985"));
    }
    let (card, aid) = test_client();
    let (mut card, mut start) = start_setup(card, &aid, true);
    // Replace the selected cipher with no encryption at confirmation.
    start[21] = 0;
    assert_eq!(card.transmit(&start), hex("6a80"));
    assert_eq!(card.transmit(&envelope(0xd6, PROFILE)), hex("6985"));
}

fn encrypted_directory() -> Card {
    let (card, aid) = test_client();
    let (mut card, start) = start_setup(card, &aid, true);
    assert_eq!(card.transmit(&start), hex("9000"));
    const PREFIX: &str =
        "99011b82023181a2304aaa16d1df78e52e2e53377c534e70cbd5a43cceab0939e9fedbd4c510b96752";
    let profile = envelope(
        0xd6,
        &format!("{PREFIX}8b63969db6f025e205107012454f1307e0089a3738e95281bcea"),
    );
    let mut corrupted = profile.clone();
    corrupted[18] ^= 1;
    assert_eq!(card.transmit(&corrupted), hex("9862"));
    // A valid CMAC on an incorrectly padded list also leaves counter 1 available.
    let bad_padding = envelope(
        0xd6,
        &format!("{PREFIX}4c153c9fdebcd9bfd09dc6572adc46d7e008f7ff142e18f669f6"),
    );
    assert_eq!(card.transmit(&bad_padding), hex("9862"));
    assert!(card.ecat_clients()[0].profile.is_empty());
    assert_eq!(
        card.transmit(&profile),
        hex("a210689ccc3eaabc8f32fb2079b2adc7050ae008934d8b51598587219000")
    );
    assert!(card.ecat_clients()[0].integrity_protected());
    assert_eq!(card.transmit(&profile), hex("9862"));
    let apps = envelope(0xde, "82023181a220eb39d82f0e137611dff811642331b9ba185e6cb08d079d52c7c366657cf407e9e008da85bb92bdd51d0c");
    assert_eq!(
        card.transmit(&apps),
        hex("a210829f72c2d40d0dedce48515a369402afe00825b43dddcbf9dacb9000")
    );
    assert_eq!(card.transmit(&apps), hex("9862"));
    card
}

#[test]
fn encrypted_launch_splits_send_data_at_the_last_complete_cipher_block() {
    let mut card = encrypted_directory();
    let parameters = (0..207).collect::<Vec<u8>>();
    card.launch_ecat_application(0x31, 0x31, &parameters)
        .unwrap();
    // Fixed CMACs cover the full encrypted TLV, including the BER long length.
    // OPEN CHANNEL, SEND DATA (206 + 1 bytes), CLOSE CHANNEL.
    for (le, mac, reply, status) in [
        (55, "c728a3028dffa5a4",
         "a22084e34913f2505a05ccb35c0144cee4fa955afdf3547694480f3ec0afd59a1992e0087c41c058e9d5e387", "91f9"),
        (249, "fccafaef7ffa38c1",
         "a220eb773deab1f5a1635f943a8f5026065b92c750200adb2f1bbaa2f03cfe6157bee008a7e2dd04658220a2", "9137"),
        (55, "53e202fcd40d9c16",
         "a22031b1cfb2cb4fe77b1ec578dc861033780efc26324098d9a7e97ca8d947895665e0081f34700dd3c54d4f", "9127"),
        (39, "000041a47b081b97",
         "a2200e8cb2c4f278b63eba1f50f8044b36ece9a37e5a1205187c2939a8d34ae8e9d3e0083e56035834b110a3", "9000"),
    ] {
        let command = card.transmit(&[0x80, 0x12, 0, 0, le]);
        assert_eq!(command.len(), usize::from(le) + 2);
        assert!(command.ends_with(&hex(&format!("e008{mac}9000"))));
        let response = hex(&format!("810301720082028281830100{reply}"));
        assert_eq!(card.transmit(&apdu(0x14, &response)), hex(status));
    }
    let result = card.take_ecat_launch_result(0x31).unwrap();
    assert_eq!(result.launch, Ok(vec![0]));
    assert_eq!(result.close, Some(Ok(vec![0])));
}

#[test]
fn encrypted_ecat_authenticates_profile_directory_launch_and_close() {
    let mut card = encrypted_directory();
    card.launch_ecat_application(0x31, 0x31, &[]).unwrap();
    assert_eq!(card.transmit(&hex("8012000036")), hex("6c37"));
    assert_eq!(
        card.transmit(&hex("8012000037")),
        hex(concat!(
            "d035810301720082028131a2201680214744c9c65db2bd1c248ddb7612",
            "c81feddd5c72ae17bf1c76afcfc1f5bee00876d894ba0bd684ec9000"
        ))
    );
    let response = hex(concat!(
        "810301720082028281830100a220f4bf96e3e5874c9bacccbcd19c26f448",
        "63f216ab7da790edccc9d0bf27b61594e008b5436ddf4a89f8ae"
    ));
    assert_eq!(card.transmit(&apdu(0x14, &response)), hex("9000"));
    assert_eq!(
        card.take_ecat_launch_result(0x31).unwrap().launch,
        Ok(vec![0x30])
    );
    let close = envelope(
        0xde,
        "82023181a210a6d8c7060f52ca0b0eb9be40a82c1c55e008695be12e2800af2f",
    );
    assert_eq!(
        card.transmit(&close),
        hex("a2109ac0586853f1ead8c81ef2a2723a2ab7e0088db359b68d93228a9000")
    );
    assert!(!card.ecat_clients()[0].integrity_protected());
    assert!(card.ecat_clients()[0].profile.is_empty());
}

const PROFILE: &str = concat!(
    "99011b82023181a1038000018d0204418e20",
    "00000000000000000000000b2000000008000000000000000000000000040048",
    "e008783417b1adc48843",
);

#[test]
fn authenticated_profile_binds_the_name_across_cat_encodings() {
    // The request used unpacked GSM A. Each Profile has a valid MAC for
    // its own wire encoding, including the one for the wrong name B.
    for (name, signature, accepted) in [
        ("8d03080041", "1b4cb3117e63a6fd", true),
        ("8d020041", "81951e77426b6a76", true),
        ("8d03080042", "58e6cfe8bc799d3f", false),
    ] {
        let (mut card, start) = negotiate();
        assert_eq!(card.transmit(&start), hex("9000"));
        let profile = PROFILE
            .replace("8d020441", name)
            .replace("783417b1adc48843", signature);
        let expected = if accepted {
            "a103c000018f0131120101e00873a904c690f9dcee9000"
        } else {
            "6a80"
        };
        assert_eq!(card.transmit(&envelope(0xd6, &profile)), hex(expected));
        assert_eq!(card.ecat_clients()[0].integrity_protected(), accepted);
    }
}

#[test]
fn secure_ecat_authenticates_both_directions_and_rejects_replay() {
    let (mut card, start) = negotiate();
    assert_eq!(card.transmit(&start), [0x90, 0]);
    let profile = envelope(0xd6, PROFILE);
    let mut damaged = profile.clone();
    damaged[23] ^= 1;
    assert_eq!(card.transmit(&damaged), [0x98, 0x62]);
    assert!(card.ecat_clients()[0].profile.is_empty());
    assert_eq!(
        card.transmit(&profile),
        hex("a103c000018f0131120101e00873a904c690f9dcee9000")
    );
    assert!(card.ecat_clients()[0].integrity_protected());
    assert_eq!(card.transmit(&profile), [0x98, 0x62]);
    let plain = envelope(0xde, "820231819000");
    assert_eq!(card.transmit(&plain), [0x6a, 0x80]);
    assert!(card.end_ecat_session(0x31).is_err());
    let apps = envelope(
        0xde,
        "82023181a1038000029001dc82028281f104003104027000e008108e73c0570fb1f5",
    );
    assert_eq!(
        card.transmit(&apps),
        hex("a103c00002e0081b34b8a94708e6529000")
    );
    assert_eq!(card.transmit(&apps), [0x98, 0x62]);
    card.launch_ecat_application(0x31, 0x31, &[]).unwrap();
    assert_eq!(card.transmit(&hex("8012000000")),hex("d02a810301720082028131a103000001810301400082028182b9020001bc03050031e008e3108e1ec4489eb29000"));
    let response =
        hex("810301720082028281830100a103400001810301400082028281830130e0080cdd580c517b49aa");
    assert_eq!(card.transmit(&apdu(0x14, &response)), [0x90, 0]);
    assert_eq!(
        card.take_ecat_launch_result(0x31).unwrap().launch,
        Ok(vec![0x30])
    );
    let close = envelope(0xde, "82023181a1038000039000e0085eb360a7cb712e53");
    assert_eq!(
        card.transmit(&close),
        hex("a103c00003e0089680e9f55871bd749000")
    );
    assert!(!card.ecat_clients()[0].integrity_protected());
    assert_eq!(card.transmit(&plain), [0x90, 0]);
    assert!(card.ecat_clients().is_empty());
}

#[test]
fn secure_ecat_rejects_bad_proof_and_requires_profile_first() {
    let (mut card, mut broken) = negotiate();
    let position = broken.len() - 3;
    broken[position] ^= 1;
    assert_eq!(card.transmit(&broken), [0x98, 0x62]);
    assert_eq!(card.transmit(&envelope(0xd6, PROFILE)), [0x69, 0x85]);
    // TS 102 484 §12.4. Any other eCAT command from the assigned
    // client before its protected profile terminates the new association.
    for premature in [
        envelope(0xde, "820231819000"),
        envelope(0xd6, "990119820231818d0204418e0101"),
        envelope(0xd6, "99011b820231818d020441"),
    ] {
        let (mut card, start) = negotiate();
        assert_eq!(card.transmit(&start), hex("9000"));
        assert_eq!(card.transmit(&premature), hex("6985"));
        assert_eq!(card.transmit(&envelope(0xd6, PROFILE)), hex("6985"));
        // The encapsulated session survives, so the same identity can retry.
        let aid = card
            .active_profile()
            .unwrap()
            .image
            .application_aids()
            .next()
            .unwrap()
            .to_vec();
        assert_eq!(
            card.transmit(&envelope(0xd6, "99011b820231818d020441")),
            [0x8f, 1, 0x31, 0x91, 15 + aid.len() as u8]
        );
        fetch(&mut card, 1, &tlv(0x86, &aid));
        card.reset_port();
        assert!(card.ecat_clients().is_empty());
    }
    // A request from an unassigned client must not close this channel.
    let (mut card, start) = negotiate();
    assert_eq!(card.transmit(&start), hex("9000"));
    assert_eq!(
        card.transmit(&envelope(0xd6, "990119820282818d0204418e0101")),
        hex("6985")
    );
    assert_eq!(
        card.transmit(&envelope(0xd6, "99011b820282818d020442")),
        hex("8f009000")
    );
    assert_eq!(
        card.transmit(&envelope(0xd6, PROFILE)),
        hex("a103c000018f0131120101e00873a904c690f9dcee9000")
    );
}

fn activity_client(bind_applet: bool) -> (Card, Vec<u8>) {
    let card = common::card_with_usim_elements(
        include_bytes!("../../vesta-testkit/fixtures/javacard/activity-events.der"),
        |_, _| {},
    );
    let aid = if bind_applet {
        hex("f0564553540101")
    } else {
        card.active_profile()
            .unwrap()
            .image
            .application_aids()
            .find(|aid| vesta_profile::is_usim_aid(aid))
            .unwrap()
            .to_vec()
    };
    let (mut card, start) = negotiate_with(card, &aid);
    assert_eq!(card.transmit(&start), hex("9000"));
    assert_eq!(card.transmit(&hex("01a4040c07f0564553540101")), hex("9000"));
    assert_eq!(card.transmit(&hex("81411000")), hex("9000"));
    // Vectors from Python hmac.digest and cryptography CMAC. Client uses
    // comprehension-not-required sequence number and MAC tags.
    let profile = envelope(
        0xd6,
        concat!(
            "99011b8202318121038000018d0204418e20",
            "0000000021000000000000000000000000000000000000000000000000000040",
            "60084591c93d693768a1",
        ),
    );
    (card, profile)
}

#[test]
fn secured_usim_client_does_not_subscribe_to_another_applets_events() {
    let (mut card, profile) = activity_client(false);
    // The applet requested User Activity. Only the USIM owns this session.
    assert_eq!(
        card.transmit(&profile),
        hex("a103c000018f0131120101e00873a904c690f9dcee9000")
    );
    assert_eq!(
        card.transmit(&envelope(
            0xde,
            "8202318121038000029001d6820282819901046008833a1bf54e16536e",
        )),
        hex("6985")
    );
}

#[test]
fn authenticated_user_activity_rearms_once_and_rejects_replayed_terminal_responses() {
    let (mut card, profile) = activity_client(true);
    assert_eq!(
        card.transmit(&profile),
        hex("a103c000018f0131120101e00873a904c690f9dcee9126")
    );
    assert!(card.ecat_clients()[0].integrity_protected());
    let fetch = hex("8012000026");
    assert_eq!(
        card.transmit(&fetch),
        hex("d024810301720082028131a103000001810301050082028182990104e0089b5e1d679f9edbd69000")
    );
    let response = apdu(
        0x14,
        &hex("81030172008202828183010021034000018103010500820282818301006008d071186ec79cc332"),
    );
    assert_eq!(card.transmit(&response), hex("9000"));

    let activity = envelope(
        0xde,
        "8202318121038000029001d6820282819901046008833a1bf54e16536e",
    );
    let mut invalid = activity.clone();
    invalid[28] ^= 1;
    assert_eq!(card.transmit(&invalid), hex("9862"));
    assert_eq!(
        card.transmit(&activity),
        hex("a103c00002e0081b34b8a94708e6529126")
    );
    assert_eq!(card.transmit(&activity), hex("9862"));
    assert_eq!(
        card.transmit(&fetch),
        hex("d024810301720082028131a103000002810301050082028182990104e00801dd5c166786adef9000")
    );
    assert_eq!(card.transmit(&response), hex("9862"));
    // User Activity is one-shot. The stale reply did not rearm this event,
    // even when the next envelope has a valid counter and authentication tag.
    let next = envelope(
        0xde,
        "8202318121038000039001d6820282819901046008444022f986f7d1ff",
    );
    assert_eq!(card.transmit(&next), hex("6985"));
    assert_eq!(card.transmit(&hex("8140000002")), hex("00109000"));
}

#[test]
fn card_close_requires_a_fresh_authenticated_inner_success_and_keeps_the_identity() {
    let (mut card, start) = negotiate();
    assert_eq!(card.transmit(&start), [0x90, 0]);
    assert_eq!(
        card.close_ecat_secure_channel(0x31),
        Err(vesta_card::Sw::CONDITIONS)
    );
    assert_eq!(
        card.transmit(&envelope(0xd6, PROFILE)),
        hex("a103c000018f0131120101e00873a904c690f9dcee9000")
    );
    assert_eq!(
        card.close_ecat_secure_channel(0x32),
        Err(vesta_card::Sw::NOT_FOUND)
    );
    let request = |card: &mut Card, protected: &str| {
        card.close_ecat_secure_channel(0x31).unwrap();
        // A length correction must not reserve a sequence number.
        assert_eq!(card.transmit(&hex("8012000022")), [0x6c, 35]);
        let mut expected = hex("d021810301720082028131");
        expected.extend(hex(protected));
        expected.extend([0x90, 0]);
        assert_eq!(card.transmit(&hex("8012000023")), expected);
    };
    let respond = |card: &mut Card, protected: &str| {
        let mut reply = hex("810301720082028281830100");
        reply.extend(hex(protected));
        card.transmit(&apdu(0x14, &reply))
    };
    // An authenticated rejection leaves the active channel in place.
    request(
        &mut card,
        "a103000001810301730482028131e0083741d7de7639a04a",
    );
    assert_eq!(
        respond(
            &mut card,
            "a103400001810301730482028281830130e008fb7fa291b12b8808"
        ),
        [0x90, 0]
    );
    assert!(card.ecat_clients()[0].integrity_protected());
    // A success from the previous exchange must not close the new request.
    request(
        &mut card,
        "a103000002810301730482028131e0087a3dba7e2caa613c",
    );
    assert_eq!(
        respond(
            &mut card,
            "a103400001810301730482028281830100e008e748ac81b64921e0"
        ),
        [0x98, 0x62]
    );
    assert!(card.ecat_clients()[0].integrity_protected());
    request(
        &mut card,
        "a103000003810301730482028131e00842ceb91f7b6db719",
    );
    assert_eq!(
        respond(
            &mut card,
            "a103400003810301730482028281830100e008a963c0714722f481"
        ),
        [0x90, 0]
    );
    let client = &card.ecat_clients()[0];
    assert_eq!(client.identity, 0x31);
    assert!(client.profile.is_empty());
    assert!(!client.integrity_protected());
    assert_eq!(card.transmit(&envelope(0xd6, PROFILE)), [0x69, 0x85]);
    card.end_ecat_session(0x31).unwrap();
    assert_eq!(
        card.transmit(&hex("801200000b")),
        hex("d0098103017300820281319000")
    );
    assert_eq!(
        card.transmit(&hex("801400000c810301730082028281830100")),
        [0x90, 0]
    );
    assert!(card.ecat_clients().is_empty());
}

#[test]
fn configured_endpoint_never_sends_an_applet_container_to_an_unregistered_client() {
    let card = common::card_with_usim_elements(
        include_bytes!("../../vesta-testkit/fixtures/javacard/proactive.der"),
        |_, _| {},
    );
    let (mut card, start) = negotiate_with(card, &hex("f0564553540101"));
    assert_eq!(card.transmit(&start), [0x90, 0]);
    assert_eq!(
        card.transmit(&envelope(0xd6, PROFILE)),
        hex("a103c000018f0131120101e00873a904c690f9dcee9000")
    );
    // The applet requests DISPLAY TEXT on client 35. Only 31 is registered.
    assert_eq!(card.transmit(&hex("01a4040c07f0564553540101")), [0x90, 0]);
    assert_eq!(card.transmit(&hex("81410100")), [0x90, 0]);
    let mut terminal = [0; 32];
    terminal[4] = 1;
    terminal[30] = 0x80;
    terminal[31] = 0x20;
    assert_eq!(card.transmit(&apdu(0x10, &terminal)), [0x91, 24]);
    assert_eq!(card.transmit(&hex("8012000000")), [0x69, 0x85]);
    assert_eq!(
        card.transmit(&hex("801400000c810301720082028281830100")),
        [0x69, 0x85]
    );
    assert!(card.ecat_clients()[0].integrity_protected());
    card.close_ecat_secure_channel(0x31).unwrap();
}

#[test]
fn secure_ecat_setup_checks_each_endpoint_label_and_requires_fresh_randomness() {
    let (mut card, mut start) = negotiate();
    let last = start.len() - 3;
    start[last] ^= 1;
    assert_eq!(card.transmit(&start), hex("9862"));
    let profile = card.active_profile().unwrap();
    let aid = profile.image.application_aids().next().unwrap().to_vec();
    let mut labels = hex("870102830154840141");
    labels.extend(tlv(0x85, &profile.wire_iccid()));
    labels.extend(tlv(0x86, &aid));

    // A rejected association leaves the encapsulated session available for
    // a new setup with the same assigned client identity (TS 102 484 §12).
    let retry = |card: &mut Card| {
        assert_eq!(
            card.transmit(&envelope(0xd6, "99011b820231818d020441")),
            [0x8f, 1, 0x31, 0x91, 15 + aid.len() as u8]
        );
        fetch(card, 1, &tlv(0x86, &aid));
    };
    let mut rng = Random::default();
    // Wrong PSK mechanism, terminal, terminal app, ICCID or card app.
    for offset in [2, 5, 8, 11, 23] {
        retry(&mut card);
        let mut wrong = labels.clone();
        wrong[offset] ^= 2;
        assert_eq!(
            card.transmit_with(&control(1, &wrong), &mut rng),
            hex("6a80")
        );
        assert_eq!(rng.0, 0);
        assert_eq!(card.transmit(&hex("00a4000c023f00")), hex("9000"));
        assert_eq!(card.transmit(&hex("8012000000")), hex("6985"));
        assert!(!card.ecat_clients()[0].integrity_protected());
    }

    retry(&mut card);
    assert_eq!(card.transmit(&control(1, &labels)), hex("6a81"));
    assert_eq!(card.transmit(&envelope(0xd6, PROFILE)), hex("6985"));

    retry(&mut card);
    // Fresh MSA_ID differs from the first setup. Reject its stale Connection SA.
    rng.0 = 3;
    assert_eq!(
        card.transmit_with(&control(1, &labels), &mut rng),
        [0x91, 34]
    );
    fetch(&mut card, 2, &[hex("870182"), tlv(0x88, &[4; 16])].concat());
    let stale = [hex("89020404"), tlv(0x88, &[1; 16]), tlv(0x8a, &[5; 16])].concat();
    assert_eq!(
        card.transmit_with(&control(2, &stale), &mut rng),
        hex("6a80")
    );
    assert_eq!(rng.0, 4);
    assert_eq!(card.transmit(&hex("8012000000")), hex("6985"));
}

fn create_adf(card: &mut Card) {
    assert_eq!(
        card.transmit(&hex("0020000a083535353535353535")),
        hex("9000")
    );
    let fcp = tlv(
        0x62,
        &hex("8202782183027f408405f0766573748a01058b032f380181020001c606900100830101"),
    );
    let mut cmd = apdu(0xe0, &fcp);
    cmd[0] = 0;
    assert_eq!(card.transmit(&cmd), hex("9000"));
}

fn protected_adf() -> Card {
    let lab = std::env::var_os("VESTA_TEST_LAB").expect("run prepare-lab.py");
    let upp =
        std::fs::read(std::path::Path::new(&lab).join("smdpp-data/upp/VESTA-TERMINATION.der"))
            .unwrap();
    let aid = hex("f076657374");
    let mut card = common::card_with_image(vesta_profile::install(&upp).unwrap());
    card.free_nvm_bytes = 4096;
    create_adf(&mut card);
    let (mut card, start) = negotiate_with(card, &aid);
    assert_eq!(card.transmit(&start), hex("9000"));
    assert_eq!(
        card.transmit(&envelope(0xd6, PROFILE)),
        hex("a103c000018f0131120101e00873a904c690f9dcee9000")
    );
    card
}

#[test]
#[ignore = "requires the generated VESTA-TERMINATION UPP"]
fn terminating_the_bound_adf_closes_ecat_and_refuses_new_associations() {
    for fetched in [false, true] {
        let mut card = protected_adf();
        assert_eq!(
            card.transmit(&hex("0020000a083535353535353535")),
            hex("9000")
        );
        assert_eq!(card.transmit(&hex("00a4040c05f076657374")), hex("9000"));
        card.close_ecat_secure_channel(0x31).unwrap();
        if fetched {
            assert_eq!(
                card.transmit(&hex("8012000023")),
                hex("d021810301720082028131a103000001810301730482028131e0083741d7de7639a04a9000")
            );
        }
        assert_eq!(card.transmit(&hex("00e60000")), hex("9000"));
        assert!(!card.ecat_clients()[0].integrity_protected());
        assert_eq!(
            card.transmit(&envelope(0xd6, "99011b820231818d020441")),
            hex("8f009000")
        );
        assert_eq!(card.transmit(&envelope(0xd6, PROFILE)), hex("6985"));
        assert_eq!(card.transmit(&hex("00a4000c023f00")), hex("9000"));
        assert_eq!(card.transmit(&hex("8012000000")), hex("6985"));
        let late =
            hex("810301720082028281830100a103400001810301730482028281830100e008e748ac81b64921e0");
        assert_eq!(card.transmit(&apdu(0x14, &late)), hex("6985"));
        card.end_ecat_session(0x31).unwrap();
        assert_eq!(
            card.transmit(&hex("801200000b")),
            hex("d0098103017300820281319000")
        );
    }
}

#[test]
#[ignore = "requires the generated VESTA-TERMINATION UPP"]
fn deleting_an_adf_by_apdu_or_file_view_releases_its_ecat_binding_only_on_commit() {
    let acquire = |card: &mut Card| {
        assert_eq!(card.transmit(&hex("01a4040c07f0564553540101")), hex("9000"));
        assert_eq!(card.transmit(&hex("8146000005f076657374")), hex("9000"));
    };
    let requested_event = |card: &mut Card, id| {
        card.reset_port();
        let mut caps = [0; 32];
        caps[4] = 1;
        caps[30] = 0x80;
        caps[31] = 0x20;
        assert_eq!(card.transmit(&apdu(0x10, &caps)), hex("910e"));
        assert_eq!(
            &card.transmit(&hex("801200000e"))[11..],
            &[0x99, 1, id, 0x90, 0]
        );
    };
    for via_applet in [false, true] {
        let mut card = protected_adf();
        assert_eq!(
            card.transmit(&hex("0020000a083535353535353535")),
            hex("9000")
        );
        assert_eq!(card.transmit(&hex("00e40000027f40")), hex("6900"));
        acquire(&mut card);
        assert_eq!(card.transmit(&hex("81430000027fff")), hex("6f03"));
        assert!(card.ecat_clients()[0].integrity_protected());

        card.reset_port();
        if via_applet {
            acquire(&mut card);
            // Abort the FileView deletion, then verify that the key remains bound.
            assert_eq!(card.transmit(&hex("81430001027fff")), hex("9000"));
            requested_event(&mut card, 0x1b);
            card.reset_port();
            acquire(&mut card);
            assert_eq!(card.transmit(&hex("81430000027fff")), hex("9000"));
        } else {
            assert_eq!(
                card.transmit(&hex("0020000a083535353535353535")),
                hex("9000")
            );
            assert_eq!(card.transmit(&hex("00e40000027f40")), hex("9000"));
        }
        assert!(!card
            .active_profile()
            .unwrap()
            .image
            .has_aid(&hex("f076657374")));
        create_adf(&mut card);
        requested_event(&mut card, 0x19);
    }
}

#[test]
fn cat_name_and_utf8_terminal_label_identify_the_same_client() {
    for (name, encoded, wrong) in [
        ("@$^€", "0400021b141b65", "0440245e65"),
        ("@$^€", "0000c186b22903", "0000c186b22907"),
        ("终端", "087ec87aef", "08c87eef7a"),
        ("@", "0400", "0440"),
    ] {
        let (card, aid) = test_client();
        let mut card = prepare_client(card, &aid, false, name);
        let request = |text: &str| {
            let mut body = hex("99011b82028281");
            body.extend(tlv(0x8d, &hex(text)));
            apdu(0xc2, &tlv(0xd6, &body))
        };
        assert_eq!(card.transmit(&request(wrong)), hex("8f009000"));
        assert!(card.ecat_clients().is_empty());
        assert_eq!(
            card.transmit(&request(encoded)),
            [0x8f, 1, 0x31, 0x91, 15 + aid.len() as u8]
        );
        assert_eq!(card.ecat_clients()[0].name, hex(encoded));
        fetch(&mut card, 1, &tlv(0x86, &aid));
        let mut labels = hex("870102830154");
        labels.extend(tlv(0x84, name.as_bytes()));
        labels.extend(tlv(0x85, &card.active_profile().unwrap().wire_iccid()));
        labels.extend(tlv(0x86, &aid));
        assert_eq!(
            card.transmit_with(&control(1, &labels), &mut Random::default()),
            [0x91, 34]
        );
    }
}
