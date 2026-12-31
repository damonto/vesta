//! Shared fixtures for reopening the redb host across card commands and transaction boundaries.
use super::*;
use crate::input::{parse_eid, parse_iccid};
use crate::runtime::personalisation::{init, personalise};
use crate::runtime::{
    free_profile_space, platform_entropy, profile_image, wire_iccid, Host, PROFILE_CAPACITY,
    RAM_CAPACITY,
};
use crate::storage::access::card as card_records;
use crate::storage::access::profiles as profile_records;
use crate::storage::{fields, Store};
use std::path::Path;
use vesta_card::lsi::MepMode;
use vesta_card::{ApduTransport, Card, CardProfile, RulesAuthorisationTable, TreInfo};
use vesta_ccid::ReaderCard;
use vesta_profile::InstalledProfile;

mod cap_linking;
mod card_files;
mod directory;
mod factory_config;
mod java_card;
mod messaging;
mod network_apps;
pub(crate) use network_apps::{eap_package, issuer_directory};
mod profile_lifecycle;
mod profile_templates;
mod remote_management;
mod scale;
mod security_domains;
mod toolkit;
mod ts48_v7;

mod csim_cave;
mod delegated_management;
mod prose;
mod sgp23_apdu;
mod suspension;

const PORT_MODES: [Option<MepMode>; 4] =
    [None, Some(MepMode::B), Some(MepMode::A2), Some(MepMode::A1)];

const OPERATIONAL_PROFILE_1: &[u8] =
    include_bytes!("../../vesta-testkit/fixtures/rsp/sgp23-operational1.der");

fn ota_rfm_database(test: &str) -> std::path::PathBuf {
    ota_rfm_database_with_ports(test, None)
}

fn ota_rfm_database_with_ports(test: &str, ports: Option<(u8, MepMode)>) -> std::path::PathBuf {
    ota_database(test, "VESTA-OTA-RFM.der", ports)
}

pub(super) fn ota_database(
    test: &str,
    package: &str,
    ports: Option<(u8, MepMode)>,
) -> std::path::PathBuf {
    database_with_upp(test, &lab_package(package), ports)
}

fn lab_package(name: &str) -> Vec<u8> {
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    std::fs::read(Path::new(&lab).join("smdpp-data/upp").join(name)).unwrap()
}

pub(crate) fn database_with_upp(
    test: &str,
    package: &[u8],
    ports: Option<(u8, MepMode)>,
) -> std::path::PathBuf {
    // A failed run can leave its database behind, and sandboxed runs can reuse PIDs.
    let mut nonce = [0; 8];
    platform_entropy(&mut nonce).unwrap();
    let path = std::env::temp_dir().join(format!(
        "vesta-ota-{test}-{:016x}.redb",
        u64::from_ne_bytes(nonce)
    ));
    personalise(
        &path,
        &FactoryConfig {
            ports: ports.map(|(highest, mode)| MepPorts {
                total: highest + 1,
                mode,
            }),
            ..FactoryConfig::for_test(Eid::EXAMPLE)
        },
    )
    .unwrap();
    let db = Store::open(&path).unwrap();
    insert_profile(&db, package, 2, true, &vesta_card::FIRST_ISDP_AID);
    if ports.is_some() {
        db.execute(profile_records::ASSIGN_ALL_PROFILES_TO_PORT, [1])
            .unwrap();
    }
    path
}

fn append_optional_packages(upp: &mut Vec<u8>, mut elements: &[u8]) {
    while !elements.is_empty() {
        let mut pe = der::next(&mut elements, 0xa8).unwrap().value;
        let mut header = der::next(&mut pe, 0xa0).unwrap().value;
        assert!(der::next(&mut header, 0x80).unwrap().value.is_empty());
        let optional_header = der::wrap(0xa0, header);
        upp.extend(der::wrap(0xa8, &[optional_header.as_slice(), pe].concat()));
    }
}

fn check_optional_package_replay(fixture: &[u8], name: &str, instances: usize) {
    let base = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.6.5-v3.der");
    let (prefix, end) = base.split_at(base.len() - 10);
    assert_eq!(end[0], 0xaa);
    let mut upp = prefix.to_vec();
    append_optional_packages(&mut upp, fixture);
    upp.extend(end);

    let path = database_with_upp(name, &upp, None);
    let host = Host::open(&path, None).unwrap();
    let image = &host.card.profiles()[0].image;
    assert_eq!(image.applets.len(), instances);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

fn open_ota_terminal(path: &Path, mode: Option<MepMode>) -> Host {
    let mut host = Host::open(path, None).unwrap();
    assert!(!host.power_on().is_empty());
    host.set_protocol(vesta_ccid::Protocol::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    if let Some(mode) = mode {
        let mut configure = hex("807c04000980010190010091010100");
        configure[10] = mode as u8;
        assert_eq!(
            host.transmit(&configure),
            [0x80, 1, 1, 0x90, 2, mode as u8, mode as u8, 0x91, 1, 1, 0x90, 0]
        );
        assert_eq!(host.transmit(&hex("807c0001")), hex("9000"));
    }
    host
}

pub(crate) fn insert_profile(db: &Store, package: &[u8], class: u8, enabled: bool, aid: &[u8]) {
    let image = profile_image(package).unwrap();
    let iccid = wire_iccid(&image);
    let tx = db.is_autocommit().then(|| db.transaction().unwrap());
    crate::storage::packages::save_bytes(db, &iccid, package).unwrap();
    db.execute(
        profile_records::INSERT_PROFILES_BY_ICCID_AID_PROVIDER_NAME_INSERT_PROFILE,
        fields![
            iccid.as_slice(),
            aid,
            class,
            enabled.then_some(0u8),
            package.len()
        ],
    )
    .unwrap();
    let pins = Card::initial_pin_state(&image).unwrap();
    db.execute(
        profile_records::INSERT_PIN_STATE,
        fields![iccid.as_slice(), pins.as_slice()],
    )
    .unwrap();
    if let Some(mut policy) = image.ara.clone() {
        policy.refresh = ara::refresh_tag(Some(policy.refresh)).unwrap();
        ara::insert_policy(db, &iccid, &policy).unwrap();
    }
    crate::storage::save_applet_fields(db, &iccid, &image).unwrap();
    if let Some(tx) = tx {
        tx.commit().unwrap();
    }
}

// Model the signer selected during download for the Profiles seeded by a notification test.
fn bind_download_signers(db: &Store, (dir, server): (&Path, &str)) {
    let eid = db
        .query_one(card_records::CARD_EID, [], |row| row.get(0))
        .unwrap();
    let identity = identity::Identity::load(
        dir,
        crate::PeerPolicy::SmdpAddress(server.into()),
        &eid,
        None,
    )
    .unwrap();
    let signer = identity.signers.primary().id();
    db.execute(
        profile_records::INSERT_PROFILE_SIGNERS_BY_ICCID_CI_V3,
        fields![signer.ci, signer.v3],
    )
    .unwrap();
}

// The TS.48 fixture carries its ICCID in the header and EF.ICCID.
fn with_iccid_suffix(package: &[u8], suffix: u8) -> Vec<u8> {
    let original = profile_image(package).unwrap().iccid;
    let mut replacement = original;
    replacement[9] = suffix;
    with_iccid(package, original, replacement)
}

fn with_iccid(package: &[u8], original: [u8; 10], replacement: [u8; 10]) -> Vec<u8> {
    use vesta_profile::swap_iccid_nibbles;
    let mut test_package = package.to_vec();
    for (identifier, value) in [
        (original, replacement),
        (
            swap_iccid_nibbles(original),
            swap_iccid_nibbles(replacement),
        ),
    ] {
        let positions: Vec<_> = package
            .windows(10)
            .enumerate()
            .filter(|(_, w)| *w == identifier)
            .map(|(p, _)| p)
            .collect();
        assert_eq!(positions.len(), 1);
        let start = positions[0];
        test_package[start..start + identifier.len()].copy_from_slice(&value);
    }
    test_package
}

fn open_isdr(host: &mut Host) {
    assert_eq!(host.power_on(), vesta_card::ATR);
    open_isdr_channel(host);
}

fn open_isdr_channel(host: &mut Host) {
    assert_eq!(host.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let mut select = vec![1, 0xa4, 4, 12, 16];
    select.extend(vesta_card::ISDR);
    assert_eq!(host.transmit(&select), [0x90, 0]);
}

fn field(mut fields: &[u8], tag: u16) -> &[u8] {
    loop {
        let item = der::take(&mut fields).unwrap();
        if item.tag == tag {
            return item.value;
        }
    }
}

fn switch(host: &mut Host, instruction: u16, aid: &[u8], refresh: bool) -> Vec<u8> {
    let mut args = der::wrap(0xa0, &der::wrap(0x4f, aid));
    args.extend(der::wrap(0x81, &[if refresh { 0xff } else { 0 }]));
    let data = der::wrap(instruction, &args);
    let mut apdu = vec![0x81, 0xe2, 0x91, 0, u8::try_from(data.len()).unwrap()];
    apdu.extend(data);
    apdu.push(0);
    host.transmit(&apdu)
}

fn host_with_test_identity(path: &Path) -> Host {
    let directory = Path::new("../../docs/references/gsma/sgp26-test-identity");
    Host::open(path, Some((directory, "localhost:18443"))).unwrap()
}

fn command(host: &mut Host, tag: u16, fields: &[u8]) -> Vec<u8> {
    let data = der::wrap(tag, fields);
    let mut apdu = vec![0x81, 0xe2, 0x91, 0, data.len().try_into().unwrap()];
    apdu.extend(data);
    apdu.push(0);
    host.transmit(&apdu)
}

fn chained_command(host: &mut Host, tag: u16, criteria: &[u8]) -> Vec<u8> {
    let mut block = command(host, tag, criteria);
    let mut reply = Vec::new();
    loop {
        let (data, status) = block.split_at(block.len() - 2);
        assert!(data.len() <= 256, "short response APDU");
        reply.extend_from_slice(data);
        match status {
            [0x61, le] => block = host.transmit(&[1, 0xc0, 0, 0, *le]),
            [0x90, 0] => break,
            other => panic!("query {tag:04x} returned {other:02x?}"),
        }
    }
    reply
}

// A storage failure retires the live card. Open a fresh host for each fault.
fn reject_sms_write(path: &Path, trigger: crate::storage::testing::Fault, apdu: &[u8]) {
    let mut host = Host::open(path, None).unwrap();
    assert_eq!(host.power_on(), vesta_card::ATR);
    host.db.fail_write(trigger);
    assert_eq!(host.transmit(apdu), [0x65, 0x81]);
}

fn hex(input: &str) -> Vec<u8> {
    (0..input.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&input[i..i + 2], 16).unwrap())
        .collect()
}

fn applet_trace(host: &mut Host, trace: &str) {
    for line in trace
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
    {
        let (apdu, expected) = line.split_once(' ').unwrap();
        assert_eq!(host.transmit(&hex(apdu)), hex(expected), "{apdu}");
    }
}

pub(super) fn enable_and_check_file_trace(host: &mut Host, aid: &[u8], trace: &str) {
    open_isdr(host);
    assert_eq!(switch(host, 0xbf31, aid, false), hex("bf31038001009000"));
    applet_trace(host, trace);
}
