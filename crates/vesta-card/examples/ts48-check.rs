//! Offline APDU acceptance check for the GSMA TS.48 v2.0 DER fixtures.
use vesta_card::{Card, CardProfile, ISDR};
fn send(card: &mut Card, apdu: &[u8]) -> Vec<u8> {
    let r = card.transmit(apdu);
    assert!(r.len() >= 2);
    let status = &r[r.len() - 2..];
    assert_eq!(status, &[0x90, 0], "APDU {:02x?}, reply {:02x?}", apdu, r);
    r[..r.len() - 2].to_vec()
}
fn select(card: &mut Card, channel: u8, p1: u8, data: &[u8]) {
    let mut cmd = vec![channel, 0xa4, p1, 0x0c, data.len() as u8];
    cmd.extend(data);
    send(card, &cmd);
}
fn manage(card: &mut Card, tag: u8, aid: &[u8], refresh: bool) -> Vec<u8> {
    let mut data = vec![0xa0, (aid.len() + 2) as u8, 0x4f, aid.len() as u8];
    data.extend(aid);
    data.extend([0x81, 1, if refresh { 0xff } else { 0 }]);
    let mut req = vec![
        0x81,
        0xe2,
        0x91,
        0,
        (3 + data.len()) as u8,
        0xbf,
        tag,
        data.len() as u8,
    ];
    req.extend(data);
    req.push(0);
    send(card, &req)
}
fn main() {
    let path = std::env::args_os()
        .nth(1)
        .expect("pass one TS.48 v2.0 .rename2der file");
    let data = std::fs::read(path).expect("read TS.48 fixture");
    let img = vesta_profile::install(&data).expect("install offline TS.48 fixture");
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    let aid = vesta_card::FIRST_ISDP_AID;
    let profile = CardProfile {
        details: Default::default(),
        image: img.into(),
        isdp_aid: aid.to_vec(),
        name: Some("Vesta test".into()),
        provider: Some("Vesta".into()),
        nickname: String::new(),
        class: 0,
        enabled: false,
    };
    let wire = [0x98, 0x00, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x14];
    assert_eq!(profile.wire_iccid(), wire);
    card.add_profile(profile).unwrap();
    card.power_on();
    send(&mut card, &[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 1]);
    send(&mut card, &[0, 0x70, 0, 0, 1]);
    select(&mut card, 1, 4, &ISDR);
    assert_eq!(
        manage(&mut card, 0x31, &aid, true),
        [0xbf, 0x31, 3, 0x80, 1, 7]
    );
    assert_eq!(
        manage(&mut card, 0x31, &aid, false),
        [0xbf, 0x31, 3, 0x80, 1, 0]
    );
    select(&mut card, 0, 0, &[0x3f, 0]);
    select(&mut card, 0, 0, &[0x2f, 0xe2]);
    assert_eq!(send(&mut card, &[0, 0xb0, 0, 0, 10]), wire);
    select(&mut card, 0, 0, &[0x2f, 0]);
    let dir = send(&mut card, &[0, 0xb2, 1, 4, 33]);
    assert_eq!(card.transmit(&[0, 0xb2, 0, 4, 33]), [0x6a, 0x83]);
    assert_eq!(send(&mut card, &[0, 0xb2, 0, 2, 33]), dir);
    assert_eq!(card.transmit(&[0, 0xb2, 0, 3, 33]), [0x6a, 0x83]);
    assert_eq!(send(&mut card, &[0, 0xb2, 0, 4, 33]), dir);
    let next = send(&mut card, &[0, 0xb2, 0, 2, 33]);
    assert_eq!(send(&mut card, &[0, 0xb2, 2, 4, 33]), next);
    assert_eq!(send(&mut card, &[0, 0xb2, 0, 3, 33]), dir);
    let usim = &dir[4..4 + usize::from(dir[3])];
    select(&mut card, 0, 4, usim);
    select(&mut card, 0, 0, &[0x6f, 0xad]);
    assert_eq!(send(&mut card, &[0, 0xb0, 0, 0, 4]), [0x80, 0, 0, 2]);
    select(&mut card, 0, 0, &[0x6f, 0x07]); // EF.IMSI requires the application PIN in this fixture.
    assert_eq!(
        send(&mut card, &[0, 0xb0, 0, 0, 9]),
        [8, 9, 16, 16, 16, 50, 84, 6, 54]
    );
    assert_eq!(
        manage(&mut card, 0x32, &aid, true),
        [0xbf, 0x32, 3, 0x80, 1, 0]
    );
    assert!(!card.profiles()[0].enabled);
    println!("TS.48 ICCID, directory record, USIM EF.AD, EF.IMSI access control and profile switches verified");
}
