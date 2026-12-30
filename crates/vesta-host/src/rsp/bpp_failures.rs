//! Negative BPP cases using the same public Variant O fixture as the loopback server.
mod annex_k;
#[cfg(feature = "local-replay")]
mod replay;

use super::{Authenticated, PreparedDownload, Session};
use crate::{
    backend::Backend,
    cli::parse_eid,
    der::*,
    download::{Metadata, Reason},
    enterprise::metadata_rejection,
    identity::{ephemeral, verify},
    runtime::{personalisation::init, Host},
};
use openssl::{
    ec::EcKey,
    ecdsa::EcdsaSig,
    pkey::{PKey, Private},
    sha::sha256,
};
use rusqlite::{params, Connection};
use std::{fs, path::PathBuf, sync::Arc};
use vesta_card::{DownloadTerminal, ProfilePolicyRules, Sw};
use vesta_ccid::ReaderCard;
use vesta_rsp::provisioning::*;

const TX: &[u8] = b"test-transaction";
const ADDRESS: &str = "localhost:18443";
const SIGNED_ADDRESS: &[u8] = b"LocalHost:18443";

fn prepared(host: &mut Host, pb_key: &EcKey<Private>, corrupt_signature: bool) -> Vec<u8> {
    let peer = host.id.as_ref().unwrap().servers.primary();
    let cert = peer.binding().unwrap();
    let (key, card_public) = ephemeral(cert).unwrap();
    let (_, dp_public) = ephemeral(cert).unwrap();
    let crt = [wrap(0x80, &[0x88]), wrap(0x81, &[16]), wrap(0x84, &[1])].concat();
    let mut init = [
        wrap(0x82, &[1]),
        wrap(0x80, TX),
        wrap(0xa6, &crt),
        wrap(0x5f49, &dp_public),
    ]
    .concat();
    let digest = sha256(&[init.as_slice(), &wrap(0x5f49, &card_public)].concat());
    let sig = EcdsaSig::sign(&digest, pb_key).unwrap();
    let mut rs = [
        sig.r().to_vec_padded(32).unwrap(),
        sig.s().to_vec_padded(32).unwrap(),
    ]
    .concat();
    if corrupt_signature {
        rs[0] ^= 1;
    }
    init.extend(wrap(0x5f37, &rs));
    let segment = wrap(0xbf23, &init);
    let mut bpp = wrap(0xbf36, &[segment, vec![0; 100]].concat());
    bpp.truncate(bpp.len() - 100);
    host.session.authenticated = Some(Authenticated::primary(host.id.as_ref().unwrap()));
    host.session.port = Some(host.card.current_port());
    host.session.tx = TX.into();
    host.session.server_address = SIGNED_ADDRESS.into();
    host.session.ephemeral = Some(PreparedDownload {
        key,
        public: card_public,
        binding: cert.clone(),
    });
    bpp
}

fn store(host: &mut Host, payload: &[u8]) -> Vec<u8> {
    let mut cmd = vec![0x80, 0xe2, 0x91, 0, payload.len().try_into().unwrap()];
    cmd.extend(payload);
    cmd.push(0);
    host.transmit(&cmd)
}

fn check_failure(host: &Host, seq: u32, reply: &[u8], command: u32, reason: Reason) {
    let (result, sw) = reply.split_at(reply.len() - 2);
    assert_eq!(sw, [0x90, 0]);
    let mut fields = next(&mut &*result, 0xbf37).unwrap().value;
    let pir = next(&mut fields, 0xbf27).unwrap();
    let signature = next(&mut fields, 0x5f37).unwrap();
    end(fields).unwrap();
    let id = host.id.as_ref().unwrap();
    verify(&id.signers.primary().euicc, pir.raw, signature.value).unwrap();
    let mut fields = pir.value;
    assert_eq!(next(&mut fields, 0x80).unwrap().value, TX);
    let meta = next(&mut fields, 0xbf2f).unwrap();
    let expected_meta = [
        uint(0x80, seq),
        wrap(0x81, &[7, 0x80]),
        wrap(12, SIGNED_ADDRESS),
    ]
    .concat();
    assert_eq!(meta.value, expected_meta);
    assert_eq!(
        next(&mut fields, 6).unwrap().value,
        id.servers.primary().oid()
    );
    assert_eq!(
        next(&mut fields, 0xa2).unwrap().value,
        wrap(
            0xa1,
            &[uint(0x80, command), uint(0x81, reason as u32)].concat()
        )
    );
    end(fields).unwrap();
    let stored: Vec<u8> = host
        .db
        .query_row("SELECT result FROM notifications WHERE seq=?", [seq], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(stored, result);
    assert!(
        host.session.tx.is_empty()
            && host.session.ephemeral.is_none()
            && host.session.download.is_none()
    );
    assert!(host.card.profiles().is_empty());
}

#[test]
fn interpreter_result_matches_sgp22_and_saip_encoders() {
    // Independent DER vectors from the SAIP and SGP.22 v3.1 ASN.1 modules.
    let statuses = |entries: &[(u8, Option<u16>, Option<u32>)]| {
        let mut output = Vec::new();
        for &(status, identification, offset) in entries {
            append_pe_status(
                &mut output,
                vesta_profile::PeStatus {
                    additional_information: None,
                    offset,
                    status,
                    identification,
                },
            );
        }
        output
    };
    assert_eq!(
        interpreter_response(&statuses(&[(0, None, None)]), false),
        [0x30, 7, 0xa0, 5, 0x30, 3, 0x80, 1, 0]
    );
    assert_eq!(
        interpreter_failure(
            vesta_profile::Error::RequiredLibrary.pe_status(),
            &statuses(&[(8, None, Some(0))])
        ),
        [
            0xa1, 22, 0x80, 1, 5, 0x81, 1, 12, 0x82, 14, 0x30, 12, 0xa0, 8, 0x30, 6, 0x80, 1, 8,
            0x83, 1, 0, 0x81, 0,
        ]
    );
    assert_eq!(
        interpreter_failure(
            vesta_profile::Error::InsufficientMemory.pe_status(),
            &statuses(&[(4, Some(128), Some(32768))])
        ),
        [
            0xa1, 28, 0x80, 1, 5, 0x81, 1, 10, 0x82, 20, 0x30, 18, 0xa0, 14, 0x30, 12, 0x80, 1, 4,
            0x81, 2, 0, 128, 0x83, 3, 0, 128, 0, 0x81, 0
        ]
    );
}

#[test]
fn interpreter_response_preserves_additional_information_on_warning_and_abort() {
    // TCA §8.11 and the USIM file template: feature-not-supported, MBMS.
    let mut pe =
        vesta_profile::PeStatus::for_error(&vesta_profile::Error::UnsupportedMbms, Some(300));
    pe.offset = Some(40);
    let mut statuses = Vec::new();
    append_pe_status(&mut statuses, pe);
    // Vectors encoded and decoded independently with the pySim SAIP schema.
    assert_eq!(
        interpreter_response(&statuses, true),
        [
            0x30, 0x13, 0xa0, 0x0f, 0x30, 0x0d, 0x80, 0x01, 0x0a, 0x81, 0x02, 0x01, 0x2c, 0x82,
            0x01, 0x02, 0x83, 0x01, 0x28, 0x81, 0x00
        ]
    );
    append_pe_status(
        &mut statuses,
        vesta_profile::PeStatus {
            status: 0,
            identification: None,
            additional_information: None,
            offset: None,
        },
    );
    assert_eq!(
        interpreter_response(&statuses, false),
        [
            0x30, 0x16, 0xa0, 0x14, 0x30, 0x0d, 0x80, 0x01, 0x0a, 0x81, 0x02, 0x01, 0x2c, 0x82,
            0x01, 0x02, 0x83, 0x01, 0x28, 0x30, 0x03, 0x80, 0x01, 0x00
        ]
    );
}

#[test]
#[ignore = "set VESTA_TEST_LAB to the output of prepare-lab.py"]
fn authenticated_bpp_errors_are_signed_and_atomic() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").expect("set VESTA_TEST_LAB"));
    let db_path = std::env::temp_dir().join(format!("vesta-bpp-failure-{}.db", std::process::id()));
    let eid = parse_eid("89049032123451234512345678901235").unwrap();
    init(&db_path, eid).unwrap();
    let dir = lab.join("identity");
    let mut host = Host::open(&db_path, Some((&dir, ADDRESS))).unwrap();
    let pb_pem = fs::read(lab.join("smdpp-data/certs/DPpb/SK_S_SM_DPpb_ECDSA_NIST.pem")).unwrap();
    let key = PKey::private_key_from_pem(&pb_pem)
        .unwrap()
        .ec_key()
        .unwrap();
    host.power_on();
    let mut select = vec![0, 0xa4, 4, 12, 16];
    select.extend(vesta_card::ISDR);
    assert_eq!(host.transmit(&select), [0x90, 0]);
    // The outer BPP length includes the BSP framing and discarded metadata.
    for wire_length in [
        &[0x83, 0x80, 0, 0][..],
        &[0x83, 0x80, 0, 1],
        &[0x84, 1, 0, 0, 0],
    ] {
        let init = prepared(&mut host, &key, false);
        let (_, header_size, _) = header(&init).unwrap();
        let first = [&[0xbf, 0x36], wire_length, &init[header_size..]].concat();
        assert_eq!(store(&mut host, &first), [0x90, 0], "{wire_length:x?}");
        let cancel = wrap(0xbf41, &[wrap(0x80, TX), uint(0x81, 0)].concat());
        let response = store(&mut host, &cancel);
        assert!(response.starts_with(&[0xbf, 0x41]));
        assert!(response.ends_with(&[0x90, 0]));
        assert!(host.session.download.is_none());
        assert!(host.card.profiles().is_empty());
    }
    let bad_signature = prepared(&mut host, &key, true);
    let reply = store(&mut host, &bad_signature);
    check_failure(&host, 1, &reply, 0, Reason::Signature);
    let init = prepared(&mut host, &key, false);
    assert_eq!(store(&mut host, &init), [0x90, 0]);
    // Out-of-order transport commands preserve the context for CancelSession.
    assert_eq!(store(&mut host, &[0xa3, 4]), [0x69, 0x85]);
    for tag in [0xbf21, 0xbf38, 0xbf45] {
        let status = if tag == 0xbf45 && !vesta_card::RSP_V3 {
            [0x6a, 0x88]
        } else {
            [0x69, 0x85]
        };
        assert_eq!(store(&mut host, &wrap(tag, &[])), status);
    }
    let bad_mac = wrap(0xa0, &wrap(0x87, &[0; 24]));
    let reply = store(&mut host, &bad_mac);
    check_failure(&host, 2, &reply, 1, Reason::Security);
    assert_eq!(store(&mut host, &bad_mac), [0x69, 0x85]);
    // If the persistent write fails, the sequence allocation must roll back.
    host.db.execute_batch("CREATE TRIGGER fail_result BEFORE INSERT ON notifications BEGIN SELECT RAISE(ABORT,'test'); END;").unwrap();
    let bad_signature = prepared(&mut host, &key, true);
    assert_eq!(store(&mut host, &bad_signature), [0x65, 0x81]);
    drop(host);
    let db = Connection::open(&db_path).unwrap();
    let counts:(u32,u32,u32)=db.query_row("SELECT seq,(SELECT count(*) FROM notifications),(SELECT count(*) FROM profiles) FROM card",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
    assert_eq!(counts, (2, 2, 0));
    drop(db);
    fs::remove_file(db_path).unwrap();
}

#[test]
#[ignore = "set VESTA_TEST_LAB to the output of prepare-lab.py"]
fn vendor_metadata_and_domain_reservations_share_installation_space() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let upp = fs::read(lab.join("smdpp-data/upp/VESTA-SSD-PRIVATE-QUOTA.der")).unwrap();
    let image = crate::runtime::profile_image(&upp).unwrap();
    let charge = image.profile_memory_charge();
    assert!(charge.nonvolatile > 0);
    let vendor = wrap(
        0xbf22,
        &wrap(0x30, &[0x80, 3, 0x88, 0x37, 16, 0xa1, 2, 5, 0]),
    );
    let transient = wrap(0xbf23, &wrap(0x30, &[0x80, 1, 42, 0xa1, 3, 4, 1, 5]));
    check_installation_space(&lab, &upp, &[vendor, transient].concat(), "vendor");
}

#[test]
#[ignore = "set VESTA_TEST_LAB to the output of prepare-lab.py"]
fn base_version_consumer_profile_fits_its_measured_installation_budget() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.3.17-v2.der");
    check_installation_space(&lab, upp, &[], "base");
}

#[test]
#[ignore = "set VESTA_TEST_LAB to the output of prepare-lab.py"]
fn compact_iot_profile_fits_the_advertised_capacity_boundary() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let header = wrap(
        0xa0,
        &[
            uint(0x80, 3),
            uint(0x81, 3),
            wrap(
                0x83,
                &[0x89, 1, 0x99, 0x90, 0, 0x12, 0x34, 0x56, 0x78, 0x93],
            ),
            wrap(0xa5, &[]),
            wrap(0xa6, &[]),
            wrap(0xa9, &wrap(0x80, &[0x10, 2, 0xff, 0x33, 0, 0, 1])),
        ]
        .concat(),
    );
    let iot = wrap(
        0xbf20,
        &[
            wrap(0xa0, &uint(0x81, 1)),
            wrap(0x81, &[0x67, 0x81, 0x0f, 1, 2, 17]),
            wrap(0xa9, &[]),
            wrap(0xb2, &[]),
        ]
        .concat(),
    );
    let upp = [header, iot, wrap(0xaa, &wrap(0xa0, &uint(0x81, 2)))].concat();
    assert_eq!(upp.len(), 62);
    let image = crate::runtime::profile_image(&upp).unwrap();
    assert_eq!(image.file_tree().file_growth(), 0);
    assert_eq!(image.profile_memory_charge(), Default::default());
    // Both editions retain the legacy admission policy for a Profile without an MNO-SD.
    assert!(image.security_domains().next().is_none());
    check_installation_space(&lab, &upp, &[], "iot");
}

fn check_installation_space(lab: &std::path::Path, upp: &[u8], vendor: &[u8], case: &str) {
    let image = crate::runtime::profile_image(upp).unwrap();
    let charge = image.profile_memory_charge();
    let raw = wrap(
        0xbf25,
        &[
            wrap(0x5a, &crate::runtime::wire_iccid(&image)),
            wrap(0x91, b"Vesta"),
            wrap(0x92, b"Quota"),
            vendor.to_vec(),
        ]
        .concat(),
    );
    let metadata = || Metadata::parse(&raw).unwrap();
    let vendor_size = metadata().vendor_services.as_ref().map_or(0, Vec::len);
    let required =
        (upp.len() + vendor_size) as u32 + image.file_tree().file_growth() + charge.nonvolatile;
    let path =
        std::env::temp_dir().join(format!("vesta-{case}-capacity-{}.db", std::process::id()));
    init(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
    )
    .unwrap();
    Connection::open(&path)
        .unwrap()
        .execute("UPDATE card SET seq=?", [i64::MAX - 2])
        .unwrap();
    let mut host = Host::open(&path, Some((&lab.join("identity"), ADDRESS))).unwrap();
    for free in [required - 1, required] {
        assert!(host.card.installation_receipt_available);
        let id = host.id.as_ref().unwrap();
        host.session.authenticated = Some(Authenticated::primary(id));
        host.session.tx = TX.into();
        host.session.server_address = SIGNED_ADDRESS.into();
        let response = host
            .card_transaction(|_, h| {
                h.free_nvm_bytes = free;
                h.free_ram_bytes = charge.volatile;
                h.finish(
                    h.identity.unwrap(),
                    vesta_card::FIRST_ISDP_AID,
                    metadata(),
                    upp,
                    DownloadTerminal::default(),
                )
            })
            .unwrap()
            .unwrap();
        let mut outer = single(&response, 0xbf37).unwrap();
        let signed = next(&mut outer, 0xbf27).unwrap();
        verify(
            &host.id.as_ref().unwrap().signers.primary().euicc,
            signed.raw,
            next(&mut outer, 0x5f37).unwrap().value,
        )
        .unwrap();
        let mut fields = signed.value;
        for tag in [0x80, 0xbf2f, 6] {
            next(&mut fields, tag).unwrap();
        }
        let outcome = single(fields, 0xa2).unwrap();
        if free < required {
            let mut err = single(outcome, 0xa1).unwrap();
            assert_eq!(next(&mut err, 0x80).unwrap().value, [5]);
            assert_eq!(next(&mut err, 0x81).unwrap().value, [10]);
            assert!(host.card.profiles().is_empty());
        } else {
            assert!(single(outcome, 0xa0).is_ok());
        }
    }
    assert!(!host.card.installation_receipt_available);
    drop(host);
    let host = Host::open(&path, None).unwrap();
    assert!(!host.card.installation_receipt_available);
    assert_eq!(host.card.profiles().len(), 1);
    assert_eq!(
        host.card.profiles()[0].details.vendor_services,
        metadata().vendor_services
    );
    assert_eq!(host.card.profiles()[0].details.size, required);
    assert_eq!(
        host.card.free_nvm_bytes,
        crate::runtime::PROFILE_CAPACITY - required
    );
    assert_eq!(
        host.card.free_ram_bytes,
        crate::runtime::RAM_CAPACITY - charge.volatile
    );
    drop(host);
    fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "set VESTA_TEST_LAB to the output of prepare-lab.py"]
#[cfg(feature = "rsp-v3")]
fn service_metadata_install_query_and_reopen() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let path = std::env::temp_dir().join(format!("vesta-services-{}.db", std::process::id()));
    let eid = parse_eid("89049032123451234512345678901235").unwrap();
    init(&path, eid).unwrap();
    let identity = lab.join("identity");
    let upp = fs::read(lab.join("smdpp-data/upp/VESTA-LIFECYCLE.der")).unwrap();
    let iccid = crate::runtime::wire_iccid(&crate::runtime::profile_image(&upp).unwrap());
    let mut host = Host::open(&path, Some((&identity, ADDRESS))).unwrap();
    let address = wrap(0x9b, b"hri.example/mno-icon");
    let services = wrap(0x9f1f, &[6, 0xc0]);
    let vendor = wrap(
        0xbf22,
        &[
            wrap(0x30, &[0x80, 3, 0x88, 0x37, 16, 0xa1, 4, 0xc1, 2, 3, 4]),
            wrap(0x30, &[0x80, 3, 0x88, 0x37, 17, 0xa1, 4, 2, 2, 2, 2]),
        ]
        .concat(),
    );
    let manager = wrap(
        0x30,
        &[
            wrap(0x80, &[42, 3]),
            wrap(0x81, &[4, 0x10]),
            wrap(0x5c, &[0x92, 0x9f, 0x1f, 0xbf, 0x20, 0xb6]),
        ]
        .concat(),
    );
    let rpm = wrap(
        0xba,
        &[
            wrap(0xa0, &manager),
            wrap(0x81, b"rpm.example"),
            wrap(0x82, &[3; 20]),
            wrap(0x83, &[42, 4]),
        ]
        .concat(),
    );
    let device_change = wrap(
        0xbf20,
        &wrap(
            0xa1,
            &[wrap(0x80, b"1$dp.example$ABC"), wrap(0x81, &[])].concat(),
        ),
    );
    let lpr = wrap(0xbc, &wrap(0x80, b"pcmp.example"));
    let enterprise = wrap(
        0xbd,
        &[wrap(0x80, &[42, 7]), wrap(0x81, b"Company")].concat(),
    );
    let dp = wrap(0xb8, &[0x80, 2, 42, 3, 0xdf, 0x81, 0x22, 1, 7]);
    let carrier = wrap(
        0xbf76,
        &[
            wrap(
                0xe2,
                &[
                    wrap(0xe1, &wrap(0xc1, &[42; 20])),
                    wrap(0xe3, &wrap(0xdb, &[0; 8])),
                ]
                .concat(),
            ),
            wrap(
                0xe2,
                &wrap(
                    0xe1,
                    &[
                        wrap(0xc1, &[7; 32]),
                        wrap(0xca, b"org.example.carrier"),
                        wrap(0xe3, &wrap(0xdb, &1u64.to_be_bytes())),
                    ]
                    .concat(),
                ),
            ),
        ]
        .concat(),
    );
    let mut meta = Metadata::parse(&wrap(
        0xbf25,
        &[
            wrap(0x5a, &iccid),
            wrap(0x91, b"Vesta"),
            wrap(0x92, b"TS.48"),
            wrap(0xb6, &[]),
            vendor.clone(),
            wrap(0xbf23, &wrap(0x30, &[0x80, 1, 42, 0xa1, 3, 4, 1, 5])),
            rpm.clone(),
            address.clone(),
            wrap(
                0xbe,
                &[wrap(0x80, b"zh-Hans"), wrap(0x81, "运营商".as_bytes())].concat(),
            ),
            lpr.clone(),
            enterprise.clone(),
            services.clone(),
            device_change.clone(),
            carrier.clone(),
        ]
        .concat(),
    ))
    .unwrap();
    assert_eq!(
        metadata_rejection(&host.db, &meta, DeviceCapabilities::default()).unwrap(),
        Some(Reason::LprUnsupported)
    );
    assert_eq!(
        metadata_rejection(
            &host.db,
            &meta,
            DeviceCapabilities {
                lpa_proxy: true,
                enterprise: false
            }
        )
        .unwrap(),
        None
    );
    meta.dp_proprietary_data = Some(dp.to_vec());
    let tx = host.db.transaction().unwrap();
    let id = host.id.as_ref().unwrap();
    host.session.authenticated = Some(Authenticated::primary(id));
    host.session.tx = TX.into();
    host.session.server_address = ADDRESS.as_bytes().into();
    let mut handler = Backend {
        file_control: Default::default(),
        port: 0,
        clock: None,
        transport: vesta_card::ApduTransport::T1 {
            ifsc: 32,
            ifsd: 254,
            nad: 0,
        },
        session: &mut host.session,
        identity: Some(id),
        eid,
        info2: host.card.info2(),
        db: &tx,
        installed: None,
        transaction: None,
        storage_failed: false,
        report_storage_changed: false,
        free_nvm_bytes: host.card.free_nvm_bytes,
        free_ram_bytes: host.card.free_ram_bytes,
    };
    handler
        .finish(
            id,
            vesta_card::isdp_aid(0xbafe).unwrap(),
            meta,
            &upp,
            DownloadTerminal {
                lpa_capabilities: 0x80, // LPA proxy
                ..Default::default()
            },
        )
        .unwrap();
    let (profile, pins) = handler.installed.take().unwrap();
    host.card
        .add_profile_with_pin_state(profile, &pins)
        .unwrap();
    drop(handler);
    crate::storage::sync(&host.card, &tx, &[], Some(id)).unwrap();
    tx.commit().unwrap();
    // The same transaction must persist even an instance never selected by a client.
    let installed: usize = host
        .db
        .query_row("SELECT count(*) FROM applet_fields", [], |r| r.get(0))
        .unwrap();
    assert_eq!(installed, host.card.profiles()[0].image.applets.len());
    let expected = wrap(
        0xbf2d,
        &wrap(
            0xa0,
            &wrap(
                0xe3,
                &[
                    wrap(0xb6, &[]),
                    dp,
                    vendor,
                    rpm,
                    address,
                    lpr,
                    enterprise,
                    services,
                    device_change,
                    carrier,
                ]
                .concat(),
            ),
        ),
    );
    for iteration in 0..2 {
        if iteration == 1 {
            drop(host);
            host = Host::open(&path, None).unwrap();
        }
        // The untouched instance retained the protocol observed by its constructor.
        assert_eq!(
            host.card.profiles()[0].isdp_aid,
            vesta_card::isdp_aid(0xbafe).unwrap()
        );
        let app = &host.card.profiles()[0].image.applets[0];
        assert_eq!(app.process(&[0x80, 0x17, 0, 0, 1], false).unwrap(), [1]);
        host.power_on();
        let mut select = vec![0, 0xa4, 4, 12, 16];
        select.extend(vesta_card::ISDR);
        assert_eq!(host.transmit(&select), [0x90, 0]);
        // Reverse tag order in request. ProfileInfo has a fixed ASN.1 order.
        let mut reply = store(
            &mut host,
            &wrap(
                0xbf2d,
                &wrap(
                    0x5c,
                    &[
                        0xbf, 0x20, 0x9f, 0x1f, 0xbe, 0xbd, 0xbc, 0x9b, 0xba, 0xbf, 0x23, 0xbf,
                        0x22, 0xb8, 0xb6, 0xbf, 0x76,
                    ],
                ),
            ),
        );
        while let [.., 0x61, le] = reply.as_slice() {
            let more = host.transmit(&[0, 0xc0, 0, 0, *le]);
            reply.truncate(reply.len() - 2);
            reply.extend(more);
        }
        assert_eq!(reply, [expected.as_slice(), &[0x90, 0]].concat());
        let default = store(&mut host, &wrap(0xbf2d, &[]));
        let mut fields = next(&mut default.as_slice(), 0xbf2d).unwrap().value;
        let mut entries = next(&mut fields, 0xa0).unwrap().value;
        let mut info = next(&mut entries, 0xe3).unwrap().value;
        while !info.is_empty() {
            assert!(!matches!(
                take(&mut info).unwrap().tag,
                0xbf20 | 0x9b | 0x9f1f | 0xbd | 0xbc | 0xb8 | 0xba | 0xbe | 0xbf22 | 0xbf23
            ));
        }
    }
    let requested_dp = wrap(0xa0, &[wrap(0x80, b"dp.example"), wrap(0x83, &[])].concat());
    let replacement = wrap(0xbf20, &requested_dp);
    assert!(host
        .card
        .rpm_update_metadata(&iccid, &[42, 3], &[4; 20], &replacement)
        .is_err());
    let deletion = wrap(0x5c, &[0xbf, 0x20]);
    for (fields, expected) in [
        (replacement.as_slice(), Some(requested_dp.as_slice())),
        (deletion.as_slice(), None),
    ] {
        let updated = host
            .card
            .rpm_update_metadata(&iccid, &[42, 3], &[3; 20], fields)
            .unwrap();
        let tx = host.db.transaction().unwrap();
        super::save_metadata(&tx, updated).unwrap();
        tx.commit().unwrap();
        drop(host);
        host = Host::open(&path, None).unwrap();
        assert_eq!(
            host.card.profiles()[0]
                .details
                .device_change
                .as_ref()
                .map(|cfg| cfg.as_bytes()),
            expected
        );
    }
    // Removing the optional SEQUENCE and recreating it empty have distinct wire results.
    for (fields, present) in [(wrap(0x5c, &[0xb6]), false), (wrap(0xb6, &[]), true)] {
        let updated = host
            .card
            .rpm_update_metadata(&iccid, &[42, 3], &[3; 20], &fields)
            .unwrap();
        if !present {
            host.db.execute_batch(
                "CREATE TEMP TRIGGER keep_empty BEFORE DELETE ON profile_empty_notification_config
                 BEGIN SELECT RAISE(IGNORE); END"
            ).unwrap();
            let tx = host.db.transaction().unwrap();
            assert!(super::save_metadata(&tx, updated).is_err());
            tx.rollback().unwrap();
            host.db.execute_batch("DROP TRIGGER keep_empty").unwrap();
        }
        let tx = host.db.transaction().unwrap();
        super::save_metadata(&tx, updated).unwrap();
        tx.commit().unwrap();
        drop(host);
        host = Host::open(&path, None).unwrap();
        assert_eq!(
            host.card.profiles()[0].details.notification_configuration(),
            present.then_some(&[][..])
        );
        assert_eq!(
            host.db
                .query_row("SELECT count(*) FROM subscriptions", [], |r| r
                    .get::<_, usize>(0))
                .unwrap(),
            0
        );
    }
    assert!(host.db.execute("DELETE FROM applet_fields", []).unwrap() > 0);
    drop(host);
    assert!(
        matches!(Host::open(&path, None), Err(e) if e.to_string().contains("invalid stored applet state"))
    );
    fs::remove_file(path).unwrap();
}

#[test]
fn isdp_namespace_excludes_the_profile_applications_and_security_domains() {
    let upp = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.7.1-v2.der");
    let image = crate::runtime::profile_image(upp).unwrap();
    let isdp = vesta_card::FIRST_ISDP_AID;
    assert_eq!(
        vesta_card::Card::validate_profile_aids(&image, &isdp),
        Ok(())
    );
    assert!(!vesta_card::Card::profile_contains_aid(&image, &isdp));
    for occupied in [
        image.application_aids().next().unwrap(),
        image.security_domains().next().unwrap().aid,
        image.applets[0].aid(),
    ] {
        assert!(vesta_card::Card::profile_contains_aid(&image, occupied));
        assert_eq!(
            vesta_card::Card::validate_profile_aids(&image, occupied),
            Err(Sw::DATA)
        );
    }
    for reserved in [vesta_card::ISDR, vesta_card::ECASD] {
        assert_eq!(
            vesta_card::Card::validate_profile_aids(&image, &reserved),
            Err(Sw::DATA)
        );
    }
}

#[test]
fn valid_isdp_slot_must_be_free_in_the_profile_registry() {
    let upp = include_bytes!("../../../vesta-testkit/fixtures/rsp/sgp23-operational1.der");
    let mut image = crate::runtime::profile_image(upp).unwrap();
    let isdp = vesta_card::FIRST_ISDP_AID;
    let next = vesta_card::isdp_aid(vesta_card::FIRST_ISDP_SLOT + 1).unwrap();
    for occupied in [isdp, vesta_card::ISDR, vesta_card::ECASD] {
        let client = (occupied.as_slice(), &[][..], false);
        image.ara = Some(vesta_card::AraRules::with_clients(&[], [0; 8], [client]).unwrap());
        assert_eq!(
            vesta_card::Card::validate_profile_aids(&image, &isdp),
            Err(Sw::DATA)
        );
        if occupied == isdp {
            assert_eq!(
                vesta_card::Card::validate_profile_aids(&image, &next),
                Ok(())
            );
        }
    }
}

#[test]
fn installation_uses_terminal_capability_table_7() {
    for bits in 0..=255 {
        let capabilities = DeviceCapabilities::from_terminal(bits);
        assert_eq!(capabilities.enterprise, bits & 0x20 != 0);
        assert_eq!(capabilities.lpa_proxy, bits & 0x80 != 0);
    }
}

#[test]
fn installation_rechecks_the_reserved_aid_in_sqlite() {
    let db = Connection::open_in_memory().unwrap();
    crate::storage::schema::create(&db).unwrap();
    let fields = [wrap(0x5a, &[1; 10]), wrap(0x91, b"SP"), wrap(0x92, b"P")].concat();
    let meta = Metadata::parse(&wrap(0xbf25, &fields)).unwrap();
    let aid = vesta_card::FIRST_ISDP_AID;
    let check = |aid| {
        vesta_rsp::policy::installation_rejection(
            &crate::enterprise::Directory(&db),
            &meta,
            DeviceCapabilities::default(),
            &aid,
        )
        .unwrap()
    };
    assert_eq!(check(aid), None);
    db.execute(
        "INSERT INTO profiles(iccid,aid,class,provider,name,upp) VALUES(?,?,2,'','',x'')",
        params![[2u8; 10].as_slice(), aid.as_slice()],
    )
    .unwrap();
    assert_eq!(check(aid), Some(Reason::Profile));
    assert_eq!(
        check(vesta_card::isdp_aid(vesta_card::FIRST_ISDP_SLOT + 1).unwrap()),
        None
    );
}

#[test]
fn store_metadata_checks_owner_and_ppr1_before_accepting_profile_elements() {
    let db = Connection::open_in_memory().unwrap();
    crate::storage::schema::create(&db).unwrap();
    let rat: &[u8] = include_bytes!("../../../vesta-testkit/fixtures/ts48-ppr2-rat.der");
    // This test authorises both PPRs for the same owner.
    let mut both = rat.to_vec();
    both[10] = 0x60;
    db.execute("UPDATE factory_rat SET der=?", [&both]).unwrap();
    let id = [0x98; 10];
    let owner = [
        0x80, 3, 0, 0xf1, 0x10, 0x81, 2, 0xff, 0xff, 0x82, 2, 0xff, 0xff,
    ];
    let check = |owner: Option<&[u8]>, rules: u8| {
        let mut fields = [wrap(0x5a, &id), wrap(0x91, b"SP"), wrap(0x92, b"P")].concat();
        if let Some(value) = owner {
            fields.extend(wrap(0xb7, value));
        }
        if rules != 0 {
            fields.extend(wrap(
                0x99,
                ProfilePolicyRules::from_mask(rules).unwrap().der_value(),
            ));
        }
        let data = Metadata::parse(&wrap(0xbf25, &fields)).unwrap();
        metadata_rejection(&db, &data, DeviceCapabilities::default()).unwrap()
    };
    assert_eq!(check(None, 0), None);
    // A wildcard is valid DER but cannot identify an actual Profile Owner.
    // Without PPR the owner is compared with the USIM at LoadProfileElements.
    let mut wildcard = owner;
    wildcard[2] = 0xee;
    assert_eq!(check(Some(&wildcard), 0), None);
    assert_eq!(check(Some(&wildcard), 0x20), Some(Reason::PolicyNotAllowed));
    assert_eq!(check(Some(&owner), 0xe0), None);
    assert_eq!(check(None, 0x20), Some(Reason::PolicyNotAllowed));
    assert_eq!(
        check(Some(&owner[..5]), 0x20),
        Some(Reason::PolicyNotAllowed)
    );
    db.execute(
        "INSERT INTO profiles(iccid,aid,class,provider,name,upp) VALUES(x'01',x'01',2,'','',x'')",
        [],
    )
    .unwrap();
    assert_eq!(check(Some(&owner), 0x40), Some(Reason::PolicyNotAllowed));
    assert_eq!(check(Some(&owner), 0x20), None);
    db.execute(
        "INSERT INTO profiles(iccid,aid,class,provider,name,upp) VALUES(?,x'02',2,'','',x'')",
        [id.as_slice()],
    )
    .unwrap();
    assert_eq!(check(None, 0x20), Some(Reason::Duplicate));
}

#[test]
#[ignore = "set VESTA_TEST_LAB to the output of prepare-lab.py"]
fn policy_change_after_store_metadata_uses_a_load_profile_elements_error() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let path = std::env::temp_dir().join(format!("vesta-late-policy-{}.db", std::process::id()));
    init(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
    )
    .unwrap();
    let mut host = Host::open(&path, Some((&lab.join("identity"), ADDRESS))).unwrap();
    let fields = [wrap(0x5a, &[1; 10]), wrap(0x91, b"SP"), wrap(0x92, b"P")].concat();
    let meta = Metadata::parse(&wrap(0xbf25, &fields)).unwrap();
    let caps = DeviceCapabilities::default();
    assert_eq!(metadata_rejection(&host.db, &meta, caps).unwrap(), None);
    host.session.authenticated = Some(Authenticated::primary(host.id.as_ref().unwrap()));
    host.session.tx = TX.into();
    host.session.server_address = SIGNED_ADDRESS.into();
    // Install an enterprise reference with an enterprise-only rule after
    // StoreMetadata accepted the ordinary Profile.
    let reference_upp = fs::read(lab.join("smdpp-data/upp/VESTA.der")).unwrap();
    let reference =
        crate::runtime::wire_iccid(&crate::runtime::profile_image(&reference_upp).unwrap());
    host.db
        .execute(
            "INSERT INTO profiles(iccid,aid,upp,provider,name,class) VALUES(?,?,?,'SP','Ref',2)",
            params![
                reference.as_slice(),
                vesta_card::FIRST_ISDP_AID.as_slice(),
                reference_upp
            ],
        )
        .unwrap();
    let config = vesta_card::EnterpriseConfiguration::parse(
        &[
            wrap(0x80, &[42, 5]),
            wrap(0x81, b"Enterprise"),
            wrap(0xa2, &[0x80, 2, 5, 0xa0, 0x81, 1, 0]),
        ]
        .concat(),
    )
    .unwrap();
    crate::enterprise::save(&host.db, &reference, &config).unwrap();
    assert_eq!(
        metadata_rejection(&host.db, &meta, caps).unwrap(),
        Some(Reason::EnterpriseProfilesOnly)
    );
    let result = host
        .card_transaction(|_, h| {
            h.finish(
                h.identity.unwrap(),
                vesta_card::isdp_aid(0x11).unwrap(),
                meta,
                &[],
                DownloadTerminal::default(),
            )
        })
        .unwrap()
        .unwrap();
    let mut signed = single(&result, 0xbf37).unwrap();
    let pir = next(&mut signed, 0xbf27).unwrap();
    let signature = next(&mut signed, 0x5f37).unwrap();
    verify(
        &host.id.as_ref().unwrap().signers.primary().euicc,
        pir.raw,
        signature.value,
    )
    .unwrap();
    let mut fields = pir.value;
    for tag in [0x80, 0xbf2f, 6] {
        next(&mut fields, tag).unwrap();
    }
    assert_eq!(
        single(fields, 0xa2).unwrap(),
        [0xa1, 6, 0x80, 1, 5, 0x81, 1, 127]
    );
    assert!(host.card.profiles().is_empty());
    drop(host);
    fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the generated VESTA-TERMINAL-CAPABILITY UPP"]
fn rel17_staged_install_exposes_the_terminal_capability_to_the_installer() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let path = std::env::temp_dir().join(format!("vesta-rel17-install-{}.db", std::process::id()));
    init(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
    )
    .unwrap();
    let mut host = Host::open(&path, Some((&lab.join("identity"), ADDRESS))).unwrap();
    let upp = fs::read(lab.join("smdpp-data/upp/VESTA-TERMINAL-CAPABILITY.der")).unwrap();
    let iccid = crate::runtime::wire_iccid(&crate::runtime::profile_image(&upp).unwrap());
    let meta = Metadata::parse(&wrap(
        0xbf25,
        &[
            wrap(0x5a, &iccid),
            wrap(0x91, b"Vesta"),
            wrap(0x92, b"TS.48"),
        ]
        .concat(),
    ))
    .unwrap();
    host.session.authenticated = Some(Authenticated::primary(host.id.as_ref().unwrap()));
    host.session.tx = TX.into();
    host.session.server_address = SIGNED_ADDRESS.into();
    let terminal = DownloadTerminal {
        profile: &[1],
        capability: Some(&[0x81, 0, 0x83, 1, 3]),
        lpa_capabilities: 3,
    };
    host.card_transaction(|_, h| {
        h.finish(
            h.identity.unwrap(),
            vesta_card::FIRST_ISDP_AID,
            meta,
            &upp,
            terminal,
        )
    })
    .unwrap()
    .unwrap();
    drop(host);
    // Only the applet's saved byte survives, not the temporary A9 handler.
    let host = Host::open(&path, None).unwrap();
    let app = &host.card.profiles()[0].image.applets[0];
    assert_eq!(app.process(&[0x80, 0x48, 0, 0, 1], false).unwrap(), [3]);
    assert_eq!(app.process(&[0x80, 0x40, 0, 0, 0], false), Err(0x6f01));
    drop(host);
    fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "set VESTA_TEST_LAB to the output of prepare-lab.py"]
fn interpreter_warning_and_fatal_id_survive_signing_and_storage() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let path = std::env::temp_dir().join(format!("vesta-ppi-{}.db", std::process::id()));
    let eid = parse_eid("89049032123451234512345678901235").unwrap();
    init(&path, eid).unwrap();
    let mut host = Host::open(&path, Some((&lab.join("identity"), ADDRESS))).unwrap();
    let mut upp = fs::read(lab.join("smdpp-data/upp/VESTA-LIFECYCLE.der")).unwrap();
    let iccid = crate::runtime::wire_iccid(&crate::runtime::profile_image(&upp).unwrap());
    let end = upp.split_off(upp.len() - 9);
    assert_eq!(end[0], 0xaa);
    upp.extend([0xbe, 6, 0xa0, 4, 0x81, 2, 0, 128]);
    upp.extend([0xbe, 8, 0xa0, 6, 0x80, 0, 0x81, 2, 0x7f, 0xff]);
    upp.extend(end);
    let meta = Metadata::parse(&wrap(
        0xbf25,
        &[
            wrap(0x5a, &iccid),
            wrap(0x91, b"Vesta"),
            wrap(0x92, b"TS.48"),
        ]
        .concat(),
    ))
    .unwrap();
    let id = host.id.as_ref().unwrap();
    host.session.authenticated = Some(Authenticated::primary(id));
    host.session.tx = TX.into();
    host.session.server_address = SIGNED_ADDRESS.into();
    let mut handler = Backend {
        file_control: Default::default(),
        port: 0,
        clock: None,
        transport: Default::default(),
        session: &mut host.session,
        identity: Some(id),
        eid,
        info2: host.card.info2(),
        db: &host.db,
        installed: None,
        transaction: None,
        storage_failed: false,
        report_storage_changed: false,
        free_nvm_bytes: host.card.free_nvm_bytes,
        free_ram_bytes: host.card.free_ram_bytes,
    };
    let result = handler
        .finish(
            id,
            vesta_card::FIRST_ISDP_AID,
            meta,
            &upp,
            DownloadTerminal::default(),
        )
        .unwrap();
    assert!(handler.installed.is_none());
    drop(handler);
    let stored: Vec<u8> = host
        .db
        .query_row("SELECT result FROM notifications WHERE seq=1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(stored, result);
    let profiles: usize = host
        .db
        .query_row("SELECT count(*) FROM profiles", [], |r| r.get(0))
        .unwrap();
    assert_eq!(profiles, 0);
    let mut fields = next(&mut result.as_slice(), 0xbf37).unwrap().value;
    let pir = next(&mut fields, 0xbf27).unwrap();
    let signature = next(&mut fields, 0x5f37).unwrap();
    verify(&id.signers.primary().euicc, pir.raw, signature.value).unwrap();
    let mut fields = pir.value;
    next(&mut fields, 0x80).unwrap();
    next(&mut fields, 0xbf2f).unwrap();
    next(&mut fields, 6).unwrap();
    let mut outcome = next(&mut fields, 0xa2).unwrap().value;
    let mut error = next(&mut outcome, 0xa1).unwrap().value;
    assert_eq!(next(&mut error, 0x80).unwrap().value, [5]);
    assert_eq!(next(&mut error, 0x81).unwrap().value, [12]);
    // Encoded independently with pySim's TCA ASN.1 module.
    assert_eq!(
        next(&mut error, 0x82).unwrap().value,
        [
            0x30, 25, 0xa0, 21, 0x30, 7, 0x80, 1, 1, 0x81, 2, 0, 128, 0x30, 10, 0x80, 1, 1, 0x81,
            2, 0x7f, 0xff, 0x83, 1, 0, 0x81, 0,
        ]
    );
    drop(host);
    fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the SGP.26 multiple-signers fixture"]
fn installed_profile_retains_its_notification_signer_across_reopen() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let dir = lab.join("multiple-signers/identity");
    let path = std::env::temp_dir().join(format!(
        "vesta-notification-signer-{}.db",
        std::process::id()
    ));
    let eid = parse_eid("89049032123451234512345678901235").unwrap();
    init(&path, eid).unwrap();
    let mut host = Host::open(&path, Some((&dir, ADDRESS))).unwrap();
    let id = host.id.as_ref().unwrap();
    let legacy = id.signers.iter().find(|s| !s.id().v3).unwrap().clone();
    host.session = Session {
        port: Some(0),
        tx: TX.into(),
        server_address: ADDRESS.as_bytes().into(),
        authenticated: Some(Authenticated {
            server: id.servers.primary(),
            signer: Arc::clone(&legacy),
        }),
        ..Default::default()
    };
    let upp = fs::read(lab.join("smdpp-data/upp/VESTA.der")).unwrap();
    let iccid = crate::runtime::wire_iccid(&crate::runtime::profile_image(&upp).unwrap());
    let raw = wrap(
        0xbf25,
        &[
            wrap(0x5a, &iccid),
            wrap(0x91, b"Vesta"),
            wrap(0x92, b"TS.48"),
        ]
        .concat(),
    );
    let metadata = || {
        let mut metadata = Metadata::parse(&raw).unwrap();
        metadata.subscriptions = Some(vec![(0xf0, "notify.example".into())]);
        metadata
    };
    host.db
        .execute_batch(
            "CREATE TEMP TRIGGER skip_signer BEFORE INSERT ON profile_signers
         BEGIN SELECT RAISE(IGNORE); END",
        )
        .unwrap();
    assert!(host
        .card_transaction(|_, h| {
            let result = h.finish(
                h.identity.unwrap(),
                vesta_card::FIRST_ISDP_AID,
                metadata(),
                &upp,
                DownloadTerminal::default(),
            );
            assert_eq!(result, Err(Sw(0x6581)));
            h.storage_result(result)
        })
        .is_err());
    for table in ["profiles", "notifications", "profile_signers"] {
        assert_eq!(
            host.db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                    .get::<_, usize>(0))
                .unwrap(),
            0
        );
    }
    host.db.execute_batch("DROP TRIGGER skip_signer").unwrap();
    let response = host
        .card_transaction(|_, h| {
            h.finish(
                h.identity.unwrap(),
                vesta_card::FIRST_ISDP_AID,
                metadata(),
                &upp,
                DownloadTerminal::default(),
            )
        })
        .unwrap()
        .unwrap();
    let mut fields = single(&response, 0xbf37).unwrap();
    let signed = next(&mut fields, 0xbf27).unwrap();
    verify(
        &legacy.euicc,
        signed.raw,
        next(&mut fields, 0x5f37).unwrap().value,
    )
    .unwrap();
    end(fields).unwrap();
    let notification = |host: &Host, event: u8| {
        let raw: Vec<u8> = host
            .db
            .query_row(
                "SELECT result FROM notifications WHERE event=? AND substr(result,1,1)=x'30'",
                [event],
                |r| r.get(0),
            )
            .unwrap();
        let mut parts = single(&raw, 0x30).unwrap();
        let meta = next(&mut parts, 0xbf2f).unwrap();
        verify(
            &legacy.euicc,
            meta.raw,
            next(&mut parts, 0x5f37).unwrap().value,
        )
        .unwrap();
        assert_eq!(
            next(&mut parts, 0x30).unwrap().raw,
            legacy.euicc.to_der().unwrap()
        );
        assert_eq!(parts, legacy.issuers.encoded(0xa1).unwrap());
    };
    notification(&host, 128);
    drop(host);
    let switch = |host: &mut Host| {
        host.power_on();
        host.set_protocol(vesta_ccid::Protocol::T1 {
            ifsc: 32,
            ifsd: 254,
            nad: 0,
        });
        let select = [&[0, 0xa4, 4, 12, 16][..], &vesta_card::ISDR].concat();
        assert_eq!(host.transmit(&select), [0x90, 0]);
        store(
            host,
            &wrap(
                0xbf31,
                &[wrap(0xa0, &wrap(0x5a, &iccid)), wrap(0x81, &[0])].concat(),
            ),
        )
    };
    // A different available credential cannot authorize a substituted notification.
    let mut missing =
        Host::open(&path, Some((&lab.join("variant-c-card/identity"), ADDRESS))).unwrap();
    assert_eq!(switch(&mut missing), [0x65, 0x81]);
    assert_eq!(
        missing
            .db
            .query_row("SELECT esim_port IS NOT NULL FROM profiles", [], |r| r
                .get::<_, u8>(0))
            .unwrap(),
        0
    );
    drop(missing);
    // The same credential can now be primary. Selection survives directory ordering.
    let mut restored = Host::open(&path, Some((&lab.join("identity"), ADDRESS))).unwrap();
    assert_eq!(switch(&mut restored), [0xbf, 0x31, 3, 0x80, 1, 0, 0x90, 0]);
    notification(&restored, 64);
    drop(restored);
    fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the SGP.26 identity and VESTA.der from prepare-lab.py"]
fn mandatory_eap_checks_the_installed_subscription_and_signs_the_header_offset() {
    use crate::restart_tests::{eap_package, enable_and_check_file_trace, issuer_directory};
    let dir = issuer_directory();
    let path = dir.join("card.db");
    let file = dir.join("eap-md5.tsv");
    // An executable SIM client sets the capability but cannot satisfy the MD5 Profile.
    fs::write(
        dir.join("eap-sim.tsv"),
        "89000123456789012341\ta0000000871002ff49ff0589\t6d34\t00\t1244070100000001@eapsim.foo\n",
    )
    .unwrap();
    let identity = Some((dir.as_path(), "localhost"));
    let mandatory = |method| {
        let mut upp = eap_package(method);
        // Insert service [10] in order immediately before usim-test-algorithm.
        assert_eq!(&upp[..3], &[0xa0, 0x81, 0x87]);
        assert_eq!(&upp[54..64], &[0xa5, 8, 0x81, 0, 0x82, 0, 0x83, 0, 0x91, 0]);
        upp[2] += 2;
        upp[55] += 2;
        upp.splice(62..62, [0x8a, 0]);
        upp
    };
    {
        let host = Host::open(&path, identity).unwrap();
        let credentials = &host.id.as_ref().unwrap().eap;
        vesta_profile::interpret_with_eap(
            &mandatory(18),
            vesta_profile::ApduTransport::default().into(),
            crate::runtime::platform_entropy,
            None,
            Some(&|client| credentials.supports(client)),
            |_| {},
        )
        .unwrap();
    }
    let upp = mandatory(4);
    let iccid = crate::cli::parse_iccid("89000123456789012341").unwrap();
    let raw = wrap(
        0xbf25,
        &[wrap(0x5a, &iccid), wrap(0x91, b"Vesta"), wrap(0x92, b"EAP")].concat(),
    );
    let aid = vesta_card::FIRST_ISDP_AID;
    let credential =
        "89000123456789012341\ta0000000871002ff49ff0589\t6d34\t00\tlab@example.org\t736563726574\n";
    for (entry, accepted) in [
        (String::new(), false),
        (credential.replace("2341\t", "2342\t"), false),
        (credential.replace("6d34", "6d35"), false),
        (credential.to_owned(), true),
    ] {
        fs::write(&file, &entry).unwrap();
        let mut host = Host::open(&path, identity).unwrap();
        assert_ne!(host.card.uicc_capabilities()[1] & 4, 0);
        assert!(host.card.profiles().is_empty());
        host.session.authenticated = Some(Authenticated::primary(host.id.as_ref().unwrap()));
        host.session.tx = TX.into();
        host.session.server_address = SIGNED_ADDRESS.into();
        let response = host
            .card_transaction(|_, h| {
                h.finish(
                    h.identity.unwrap(),
                    aid,
                    Metadata::parse(&raw).unwrap(),
                    &upp,
                    DownloadTerminal::default(),
                )
            })
            .unwrap()
            .unwrap();
        let mut outer = single(&response, 0xbf37).unwrap();
        let signed = next(&mut outer, 0xbf27).unwrap();
        verify(
            &host.id.as_ref().unwrap().signers.primary().euicc,
            signed.raw,
            next(&mut outer, 0x5f37).unwrap().value,
        )
        .unwrap();
        end(outer).unwrap();
        let mut fields = signed.value;
        for tag in [0x80, 0xbf2f, 6] {
            next(&mut fields, tag).unwrap();
        }
        let outcome = single(fields, 0xa2).unwrap();
        if accepted {
            let mut result = single(outcome, 0xa0).unwrap();
            assert_eq!(next(&mut result, 0x4f).unwrap().value, aid);
            assert_eq!(
                single(result, 4).unwrap(),
                &[0x30, 7, 0xa0, 5, 0x30, 3, 0x80, 1, 0]
            );
        } else {
            assert_eq!(
                outcome,
                crate::cli::parse_hex_octets("a11680010581010c820e300ca008300680010a83013e8100")
                    .unwrap()
            );
        }
    }
    let mut host = Host::open(&path, identity).unwrap();
    enable_and_check_file_trace(&mut host, &aid, "00a4040c0ca0000000871002ff49ff0589 9000\n00a4000c026d34 9000\n0088000005012a00050100 022a0014016c6162406578616d706c652e6f72679000");
    drop(host);
    // Reopening does not replay admission or persist issuer secrets.
    fs::remove_file(file).unwrap();
    let mut host = Host::open(&path, identity).unwrap();
    host.power_on();
    assert_ne!(host.card.uicc_capabilities()[1] & 4, 0);
    for apdu in ["00a4040c0ca0000000871002ff49ff0589", "00a4000c026d34"] {
        assert_eq!(
            host.transmit(&crate::cli::parse_hex_octets(apdu).unwrap()),
            [0x90, 0]
        );
    }
    assert_eq!(
        host.transmit(&crate::cli::parse_hex_octets("0088000005012a00050100").unwrap()),
        [0x6a, 0x81]
    );
    drop(host);
    fs::remove_dir_all(dir).unwrap();
}
