extern crate std;

use super::*;
use std::{path::Path, process};

pub(super) fn domain_pe(id: u8, parent: Option<u8>, life_cycle: u8) -> Vec<u8> {
    domain_with_privileges(id, parent, life_cycle, &[0x80])
}

pub(super) fn domain_with_privileges(
    id: u8,
    parent: Option<u8>,
    life_cycle: u8,
    privileges: &[u8],
) -> Vec<u8> {
    domain_with_parameters(id, parent, life_cycle, privileges, &[])
}

pub(super) fn domain_with_parameters(
    id: u8,
    parent: Option<u8>,
    life_cycle: u8,
    privileges: &[u8],
    parameters: &[u8],
) -> Vec<u8> {
    let aid = |suffix| [0xf0, 1, 2, 3, 4, suffix];
    let mut instance = tlv(0x4f, &aid(0xe0));
    wire::put(&mut instance, 0x4f, &aid(0xe1));
    wire::put(&mut instance, 0x4f, &aid(id));
    if let Some(parent) = parent {
        wire::put(&mut instance, 0x4f, &aid(parent));
    }
    wire::put(&mut instance, 0x82, privileges);
    wire::put(&mut instance, 0x83, &[life_cycle]);
    wire::put(&mut instance, 0xc9, parameters);
    let mut pe = tlv(0xa0, &[0x80, 0, 0x81, 1, id]);
    wire::put(&mut pe, 0xa1, &instance);
    tlv(0xa6, &pe)
}

pub(super) fn upp_with(extra: &[u8]) -> Vec<u8> {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let source = process::Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(source.status.success());
    let mut upp = source.stdout;
    let end = upp.split_off(upp.len() - 9);
    upp.extend(extra);
    upp.extend(end);
    upp
}

pub(super) fn domain_package(other: &[u8]) -> Vec<u8> {
    let mut domains = [
        domain_pe(100, None, 15),
        domain_pe(101, Some(100), 15),
        domain_pe(102, Some(101), 15),
        domain_pe(103, None, 15),
    ]
    .concat();
    domains.extend(other);
    upp_with(&domains)
}

pub(super) fn profile_with_domains(other: &[u8]) -> CardProfile {
    card_profile(vesta_profile::install(&domain_package(other)).unwrap())
}

pub(super) fn final_domain(parent: Option<u8>, life_cycle: u8) -> CardProfile {
    // Profile admission forbids Final Application. Exercise the GP registry
    // guard independently by setting the privilege in the in-memory fixture.
    let extra = domain_with_privileges(104, parent, life_cycle, &[0x80, 0, 0]);
    let mut profile = profile_with_domains(&extra);
    let fields = &mut profile
        .image
        .provisioning
        .iter_mut()
        .find(|pe| pe.tag == 0xa6 && pe.identification == 104)
        .unwrap()
        .encoded_fields;
    let at = fields
        .windows(5)
        .position(|w| w == [0x82, 3, 0x80, 0, 0])
        .unwrap();
    fields[at + 3] = 2;
    profile
}

pub(super) fn card_profile(image: vesta_profile::InstalledProfile) -> CardProfile {
    CardProfile {
        image,
        details: Default::default(),
        isdp_aid: crate::FIRST_ISDP_AID.to_vec(),
        enabled: true,
        name: Some(Default::default()),
        provider: Some(Default::default()),
        nickname: Default::default(),
        class: 2,
    }
}

pub(super) fn associated_echo(load_domain: &[u8; 6], instance_domain: &[u8; 6]) -> Vec<u8> {
    let pe = include_bytes!("../../../vesta-testkit/fixtures/javacard/associated-echo.der");
    let encoded = [0xf0, 0x56, 0x45, 0x53, 0x54, 0xd0];
    let mut pe = pe.to_vec();
    let positions: Vec<_> = pe
        .windows(6)
        .enumerate()
        .filter_map(|(i, aid)| (aid == encoded).then_some(i))
        .collect();
    let [load, instance] = positions[..] else {
        panic!("fixture must declare both associations")
    };
    pe[load..load + 6].copy_from_slice(load_domain);
    pe[instance..instance + 6].copy_from_slice(instance_domain);
    pe
}

pub(super) fn profile_record(change: content::RegistryChange) -> Vec<u8> {
    match change {
        content::RegistryChange::ProfileRecord(record) => record,
        _ => panic!("expected a Profile registry record"),
    }
}
