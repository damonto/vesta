//! Unmodified GSMA TS.48 v7.0 Profiles supplied with the v7.1 specification.
use std::{collections::BTreeMap, path::Path, process::Command};
use vesta_card::{Card, CardProfile};
use vesta_profile::{ApduTransport, InstalledProfile};

const USIM: &[u8] = &[0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89];
const ISIM: &[u8] = &[0xa0, 0, 0, 0, 0x87, 0x10, 4, 0xff, 0x49, 0xff, 5, 0x89];
const CSIM: &[u8] = &[
    0xa0, 0, 0, 3, 0x43, 0x10, 2, 0xf3, 0x10, 0xff, 0xff, 0x89, 2, 0, 0, 0xff,
];
const ICCID: &[u8] = &[0x98, 0, 0x10, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x14];

fn fixture(variant: &str) -> Vec<u8> {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v7.0.zip");
    let result = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg(format!("TS48 V7.0 eSIM_GTP_SAIP2.3_{variant}.rename2der"))
        .output()
        .expect("unzip required for original TS.48 archive");
    assert!(result.status.success(), "{variant}: {:?}", result.stderr);
    result.stdout
}

fn inventory(image: &InstalledProfile, ber: bool, rfm: usize) {
    let mut aids: Vec<_> = image.application_aids().collect();
    aids.sort();
    let mut expected = vec![USIM, ISIM, CSIM];
    expected.sort();
    assert_eq!(aids, expected);
    assert_eq!(image.files.len(), if ber { 241 } else { 237 });
    assert_eq!(image.rfm_instances().count(), rfm);
    assert!(image.applets.is_empty());
    assert_eq!(image.load_files().count(), 0);
    assert_eq!(image.content(&[], 0x2fe2), Some(ICCID));
    let test = image.lookup(&[], 0x2ffb).unwrap();
    assert_eq!(test.descriptor, [0x42, 0x21, 0, 124]);
    assert_eq!(test.data, vec![0xff; 1240]);
    assert_eq!(test.arr, [0x2f, 6, 14]);
    let version = image.content(&[0x7f, 0x26], 0x6fab).unwrap();
    assert_eq!(version.len(), 100);
    assert!(version.windows(5).any(|v| v == [0x81, 3, 7, 0, 0]));
    assert_eq!(
        image.files.iter().any(|f| f.descriptor[0] & 0x3f == 0x39),
        ber
    );
}

fn send(card: &mut Card, command: &[u8]) -> Vec<u8> {
    let response = card.transmit(command);
    assert!(
        response.ends_with(&[0x90, 0]),
        "{command:02x?}: {response:02x?}"
    );
    response[..response.len() - 2].to_vec()
}

fn select(card: &mut Card, p1: u8, data: &[u8]) {
    let mut command = vec![0, 0xa4, p1, 12, data.len() as u8];
    command.extend(data);
    assert!(send(card, &command).is_empty());
}

fn check(variant: &str) {
    let upp = fixture(variant);
    let ber = variant.starts_with("BERTLV");
    let rfm = if variant.ends_with("NoRAMRFM") { 0 } else { 4 };
    let image = vesta_profile::install(&upp).unwrap();
    inventory(&image, ber, rfm);
    let restored = vesta_profile::restore_with_gp_records(
        &upp,
        ApduTransport::T0,
        |_| panic!("these Profiles need no generated applet secrets"),
        &BTreeMap::new(),
        &BTreeMap::new(),
        image.pending_gp_records(),
    )
    .unwrap();
    inventory(&restored, ber, rfm);
    assert_eq!(image.iccid, restored.iccid);
    for (original, recovered) in image.files.iter().zip(&restored.files) {
        assert_eq!(original.fid, recovered.fid);
        assert_eq!(original.descriptor, recovered.descriptor);
        assert_eq!(original.arr, recovered.arr);
        assert_eq!(original.data, recovered.data);
    }
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.add_profile(CardProfile {
        details: Default::default(),
        image: restored,
        isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
        class: 2,
        name: Some("TS.48 v7.0".into()),
        provider: Some(String::new()),
        nickname: String::new(),
        enabled: true,
    })
    .unwrap();
    card.power_on();
    select(&mut card, 0, &[0x2f, 0xe2]);
    assert_eq!(send(&mut card, &[0, 0xb0, 0, 0, 10]), ICCID);
    select(&mut card, 0, &[0x2f, 0]);
    for (record, aid) in [(1, USIM), (2, ISIM), (3, CSIM)] {
        let data = send(&mut card, &[0, 0xb2, record, 4, 33]);
        assert_eq!(data[3] as usize, aid.len());
        assert_eq!(&data[4..4 + aid.len()], aid);
    }
    select(&mut card, 4, USIM);
    select(&mut card, 0, &[0x6f, 0x07]);
    assert_eq!(
        send(&mut card, &[0, 0xb0, 0, 0, 9]),
        [8, 9, 16, 16, 16, 50, 84, 118, 152]
    );
    select(&mut card, 4, ISIM);
    select(&mut card, 0, &[0x6f, 0x07]);
    assert_eq!(
        send(&mut card, &[0, 0xb0, 0, 0, 7]),
        [1, 0, if ber { 16 } else { 0 }, 0, 0, 0, 0]
    );
    select(&mut card, 4, CSIM);
    select(&mut card, 0, &[0x3f, 0]);
    select(&mut card, 0, &[0x2f, 0xfb]);
    // Annex C: READ/UPDATE ALWAYS; no applet is implied by EF-TEST.
    for record in 1..=10 {
        assert_eq!(send(&mut card, &[0, 0xb2, record, 4, 124]), [0xff; 124]);
    }
    assert_eq!(card.transmit(&[0, 0xb2, 11, 4, 124]), [0x6a, 0x83]);
    let mut update = vec![0, 0xdc, 10, 4, 124];
    update.extend(0..124);
    send(&mut card, &update);
    card.power_on();
    select(&mut card, 0, &[0x2f, 0xfb]);
    assert_eq!(
        send(&mut card, &[0, 0xb2, 10, 4, 124]),
        (0..124).collect::<Vec<u8>>()
    );
    assert_eq!(send(&mut card, &[0, 0xb2, 1, 4, 124]), [0xff; 124]);
    // Lifecycle access remains administrative despite open record updates.
    assert_eq!(card.transmit(&[0, 4, 0, 0, 2, 0x2f, 0xfb]), [0x69, 0x82]);
    send(
        &mut card,
        &[
            0, 0x20, 0, 0x0a, 8, b'5', b'5', b'5', b'5', b'5', b'5', b'5', b'5',
        ],
    );
    send(&mut card, &[0, 4, 0, 0, 2, 0x2f, 0xfb]);
    send(&mut card, &[0, 0x44, 0, 0, 2, 0x2f, 0xfb]);
    assert_eq!(
        send(&mut card, &[0, 0xb2, 10, 4, 124]),
        (0..124).collect::<Vec<u8>>()
    );
}

#[test]
fn bertlv_suci() {
    check("BERTLV_SUCI");
}
#[test]
fn bertlv_suci_without_ram_rfm() {
    check("BERTLV_SUCI_NoRAMRFM");
}
#[test]
fn no_bertlv() {
    check("NoBERTLV");
}
#[test]
fn no_bertlv_without_ram_rfm() {
    check("NoBERTLV_NoRAMRFM");
}
