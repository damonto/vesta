//! Common authentication with SGP.26 credentials and a version 3 ServerSigned1.
mod multiple_servers;
use super::*;
use crate::cli::parse_eid;
use crate::identity::Identity;
use crate::runtime::personalisation::init;
use crate::runtime::Host;
use rusqlite::Connection;
use vesta_card::Card;
use vesta_ccid::ReaderCard;

use crate::der::{end, next, wrap};
use openssl::{ecdsa::EcdsaSig, pkey::PKey, sha::sha256};
use vesta_card::RspBackend;

#[test]
#[ignore = "prepare the SGP.26 laboratory with prepare-lab.py and set VESTA_TEST_LAB"]
fn signed_v3_context_and_replay() {
    exercise_signed_session(Peer::Dp, 0, None, None);
}

#[test]
#[ignore = "prepare the SGP.26 laboratory with prepare-lab.py and set VESTA_TEST_LAB"]
fn smds_response_role_signature_transaction_and_replay() {
    for error in [0, 2, 5] {
        exercise_signed_session(Peer::Ds, error, None, None);
    }
}

#[test]
#[ignore = "prepare the SGP.26 laboratory with prepare-lab.py and set VESTA_TEST_LAB"]
fn malformed_reauthentication_ends_the_authenticated_session() {
    for invalid in [
        &[0xbf, 0x38, 0x81][..],   // truncated envelope
        &[0xbf, 0x38, 2, 0x30, 0], // no server signature
    ] {
        exercise_signed_session(Peer::Dp, 0, Some(invalid), None);
    }
}

#[test]
#[ignore = "prepare the SGP.26 laboratory with prepare-lab.py and set VESTA_TEST_LAB"]
fn authenticate_with_stapled_crls() {
    const GOOD: &[u8] = include_bytes!("../../vesta-testkit/fixtures/crl/good.crl");
    const REVOKED: &[u8] = include_bytes!("../../vesta-testkit/fixtures/crl/revoked.crl");
    exercise_signed_session(Peer::Dp, 0, None, Some((true, Some(GOOD), 0)));
    exercise_signed_session(Peer::Ds, 0, None, Some((true, Some(GOOD), 0)));
    exercise_signed_session(Peer::Dp, 0, None, Some((true, Some(REVOKED), 11)));
    exercise_signed_session(Peer::Dp, 0, None, Some((true, None, 9)));
    exercise_signed_session(Peer::Dp, 0, None, Some((false, Some(GOOD), 13)));
}

#[test]
#[ignore = "requires the SGP.26 NIST card and Brainpool server fixtures"]
fn authenticate_and_prepare_with_distinct_signing_and_verification_roots() {
    exercise_signed_session(Peer::BrainpoolDp, 0, None, None);
}

#[test]
#[ignore = "requires the SGP.26 Ov3 card and Variant O server fixtures"]
fn ov3_authenticate_and_prepare_with_signed_key_selection() {
    exercise_signed_session(Peer::Ov3Dp, 0, None, None);
}

#[test]
#[ignore = "requires the SGP.26 NIST card and Brainpool server fixtures"]
fn configured_data_and_info_report_the_verification_and_signing_roots() {
    check_configured_roots("brainpool-server", "localhost", false, &["server-ci.der"]);
}

#[test]
#[ignore = "requires the SGP.26 Ov3 card and Variant O server fixtures"]
fn ov3_info_advertises_the_card_root_only_in_the_v3_signing_list() {
    check_configured_roots("ov3-card", "localhost", true, &["server-ci.der"]);
}

#[test]
#[ignore = "requires independent SM-DP+ and SM-DS CI fixtures"]
fn independent_discovery_root_is_advertised_and_used_for_ds_crls() {
    const GOOD: &[u8] = include_bytes!("../../vesta-testkit/fixtures/crl/good.crl");
    check_configured_roots(
        "independent-ds",
        "localhost",
        true,
        &["server-ci.der", "ds-ci.der"],
    );
    exercise_signed_session(Peer::IndependentDs, 0, None, Some((true, Some(GOOD), 0)));
    exercise_signed_session(Peer::IndependentDp, 0, None, None);
}

fn check_configured_roots(scenario: &str, primary: &str, v3: bool, verification_certs: &[&str]) {
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let dir = lab.join(scenario).join("identity");
    let key_id = |name: &str| {
        openssl::x509::X509::from_der(&std::fs::read(dir.join(name)).unwrap())
            .unwrap()
            .subject_key_id()
            .unwrap()
            .as_slice()
            .to_vec()
    };
    let signing = key_id("ci.der");
    let verification: Vec<_> = verification_certs.iter().map(|name| key_id(name)).collect();
    assert_eq!(
        verification.contains(&signing),
        verification_certs.contains(&"ci.der")
    );
    let db = std::env::temp_dir().join(format!("vesta-{scenario}-roots-{}.db", std::process::id()));
    init(&db, parse_eid("89049032123451234512345678901235").unwrap()).unwrap();
    let mut host = Host::open(&db, Some((&dir, primary))).unwrap();
    host.power_on();
    host.set_protocol(vesta_ccid::Protocol::T1 {
        ifsc: 32,
        ifsd: 254,
        nad: 0,
    });
    let select = [&[0, 0xa4, 4, 12, 16][..], &vesta_card::ISDR].concat();
    assert_eq!(host.transmit(&select), [0x90, 0]);
    let mut expected = vec![(
        0xa9,
        verification.iter().flat_map(|id| wrap(4, id)).collect(),
    )];
    if v3 {
        expected.extend([(0xaa, Vec::new()), (0xb1, wrap(4, &signing))]);
    } else {
        expected.push((0xaa, wrap(4, &signing)));
    }
    for tag in [0x20, 0x22] {
        let info = host.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, tag, 0, 0]);
        if v3 && !vesta_card::RSP_V3 {
            assert_eq!(info, [0x69, 0x85]);
            continue;
        }
        let mut response = info.as_slice();
        let mut fields = next(&mut response, 0xbf00 | u16::from(tag)).unwrap().value;
        assert_eq!(response, [0x90, 0]);
        let mut roots = Vec::new();
        while !fields.is_empty() {
            let item = der::take(&mut fields).unwrap();
            if matches!(item.tag, 0xa9 | 0xaa | 0xb1) {
                roots.push((item.tag, item.value.to_vec()));
            }
        }
        assert_eq!(roots, expected);
    }
    let configured = host.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x3c, 0, 0]);
    let mut response = configured.as_slice();
    let mut fields = next(&mut response, 0xbf3c).unwrap().value;
    assert_eq!(response, [0x90, 0]);
    next(&mut fields, 0x81).unwrap();
    if vesta_card::RSP_V3 {
        let mut authorities = next(&mut fields, 0xa4).unwrap().value;
        end(fields).unwrap();
        for id in &verification {
            let mut entry = next(&mut authorities, 0x30).unwrap().value;
            assert_eq!(next(&mut entry, 0x80).unwrap().value, id);
            assert!(!next(&mut entry, 0x81).unwrap().value.is_empty());
            end(entry).unwrap();
        }
        end(authorities).unwrap();
    } else {
        end(fields).unwrap();
    }
    drop(host);
    std::fs::remove_file(db).unwrap();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Peer {
    Dp,
    Ds,
    BrainpoolDp,
    Ov3Dp,
    IndependentDp,
    IndependentDs,
}

fn exercise_signed_session(
    peer: Peer,
    expected: u8,
    malformed: Option<&[u8]>,
    stapling: Option<(bool, Option<&[u8]>, u8)>,
) {
    let discovery = matches!(peer, Peer::Ds | Peer::IndependentDs);
    let separate_roots = !matches!(peer, Peer::Dp | Peer::Ds);
    let mut lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    match peer {
        Peer::Ov3Dp => lab.push("ov3-card"),
        Peer::BrainpoolDp => lab.push("brainpool-server"),
        Peer::IndependentDp | Peer::IndependentDs => lab.push("independent-ds"),
        _ => (),
    }
    let dir = lab.join("identity");
    let eid = parse_eid("89049032123451234512345678901235").unwrap();
    let id = Identity::load(&dir, "localhost".into(), &eid, None).unwrap();
    let (address, certificate, key_path) = if discovery {
        ("ds.test.example", "dsauth.der", "ds-test-key.pem")
    } else {
        (
            "localhost",
            "dpauth.der",
            "smdpp-data/certs/DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem",
        )
    };
    let key = std::fs::read(lab.join(if separate_roots && !discovery {
        "dp-auth-key.pem"
    } else {
        key_path
    }))
    .unwrap();
    let dp = PKey::private_key_from_pem(&key).unwrap().ec_key().unwrap();

    let db = Connection::open_in_memory().unwrap();
    db.execute_batch(crl::CLOCK_SCHEMA).unwrap();
    // Fix the production lower bound independently of the build host.
    db.execute("UPDATE rsp_clock SET lower_time=1735689600", [])
        .unwrap();
    let (used, list, crl_error) = stapling.unwrap_or_default();
    let mut session = rsp::Session::default();
    let mut backend = crate::backend::Backend {
        file_control: Default::default(),
        port: 0,
        clock: None,
        transport: Default::default(),
        session: &mut session,
        identity: Some(&id),
        eid,
        info2: {
            let mut card = Card::new(vesta_card::Eid::try_from(eid).unwrap());
            card.set_certification_data("1.3.6.1.4.1.32473/Lab eUICC", "")
                .unwrap();
            let signer = id.signers.primary().id();
            if signer.v3 {
                card.signing_ids_v3.push(signer.ci);
            } else {
                card.signing_ids.push(signer.ci);
            }
            card.info2()
        },
        db: &db,
        installed: None,
        transaction: None,
        storage_failed: false,
        report_storage_changed: false,
        free_nvm_bytes: 0,
        free_ram_bytes: 0,
    };
    let tx = wrap(0x80, &[1, 2, 3]);
    // Preserve known and future DeviceInfo fields at both nesting levels.
    let capabilities = wrap(
        0xa1,
        &[
            wrap(0x86, &[9, 0, 0]), // TS.26 release reported by the NFC device
            wrap(0x8b, &[3, 1, 0]), // LPA SVN
            wrap(0x8c, &[0]),       // no optional CAT letter classes
            wrap(0x8d, &[0]),       // removable eUICC in the simulated device
            wrap(0x9f20, &[0x42]),
        ]
        .concat(),
    );
    let device_info = wrap(
        0xa1,
        &[
            wrap(0x80, &[1, 2, 3, 4]),
            capabilities,
            wrap(0xa3, &wrap(0x0c, b"zh")),
            wrap(0x84, &[]),
            wrap(0x9f21, &[0xaa]),
        ]
        .concat(),
    );
    let extension = wrap(
        0x30,
        &[wrap(0x80, &[0x2a, 3]), wrap(0xa1, &wrap(2, &[7]))].concat(),
    );
    let v3_request = vesta_card::RSP_V3
        || stapling.is_some()
        || id.signers.primary().id().v3
        || (peer == Peer::Dp && malformed.is_none());
    let cancel_reason = if vesta_card::RSP_V3 { 25 } else { 0 };
    let device = if !v3_request {
        wrap(
            0xa0,
            &wrap(
                0xa1,
                &[
                    wrap(0x80, &[1, 2, 3, 4]),
                    wrap(0xa1, &wrap(0x86, &[9, 0, 0])),
                    wrap(0x82, &[1; 8]),
                ]
                .concat(),
            ),
        )
    } else {
        wrap(
            0xa0,
            &[
                device_info,
                wrap(0x82, &[6, 0x40]),       // operationType: RPM
                wrap(0xa3, &wrap(0x81, &[])), // matchingIdSource: activation code
                wrap(0xa4, &extension),
            ]
            .concat(),
        )
    };
    let request_with_keys =
        |backend: &mut crate::backend::Backend<'_>, legacy: Option<&[u8]>, v3: Option<&[u8]>| {
            let response = backend.exchange(&wrap(0xbf2e, &[])).unwrap();
            let mut challenge = next(&mut response.as_slice(), 0xbf2e).unwrap().value;
            let challenge = next(&mut challenge, 0x80).unwrap().value;
            let signed = wrap(
                0x30,
                &[
                    tx.clone(),
                    wrap(0x81, challenge),
                    wrap(0x83, address.as_bytes()),
                    wrap(0x84, &[1; 16]),
                    if v3_request {
                        [
                            wrap(
                                0xa5,
                                &[
                                    wrap(0x80, &[3, 1, 0]),
                                    wrap(0x81, &[if used { 0xff } else { 0 }]),
                                    v3.map(|kid| wrap(0x82, kid)).unwrap_or_default(),
                                ]
                                .concat(),
                            ),
                            wrap(0x86, &[3, 0x18]),
                        ]
                        .concat()
                    } else {
                        Vec::new()
                    },
                ]
                .concat(),
            );
            let signature = EcdsaSig::sign(&sha256(&signed), &dp).unwrap();
            let signature = [
                signature.r().to_vec_padded(32).unwrap(),
                signature.s().to_vec_padded(32).unwrap(),
            ]
            .concat();
            wrap(
                0xbf38,
                &[
                    signed,
                    wrap(0x5f37, &signature),
                    legacy.map(|kid| wrap(4, kid)).unwrap_or_default(),
                    std::fs::read(dir.join(certificate)).unwrap(),
                    device.clone(),
                    list.map(|crls| wrap(0xa2, crls)).unwrap_or_default(),
                ]
                .concat(),
            )
        };
    let signing_id = id
        .signers
        .primary()
        .root
        .subject_key_id()
        .unwrap()
        .as_slice();
    let primary = id.servers.primary();
    let binding = primary.binding().unwrap();
    let verification_id = primary.root().subject_key_id().unwrap().as_slice();
    if v3_request && !vesta_card::RSP_V3 {
        let req = request_with_keys(&mut backend, Some(signing_id), None);
        assert_eq!(backend.exchange(&req), Err(vesta_card::Sw::DATA));
        return;
    }
    let request = if matches!(
        peer,
        Peer::Ov3Dp | Peer::IndependentDp | Peer::IndependentDs
    ) {
        assert_eq!(id.signers.primary().variant, identity::SigningChain::Ov3);
        for (legacy, v3) in [
            (Some(signing_id), None),
            (Some(signing_id), Some(signing_id)),
            (None, Some(verification_id)),
            (None, None),
        ] {
            let bad = request_with_keys(&mut backend, legacy, v3);
            assert_eq!(
                backend.exchange(&bad).unwrap(),
                wrap(0xbf38, &wrap(0xa1, &[tx.clone(), wrap(2, &[7])].concat()))
            );
        }
        // An LPA without certChainV3Support forwards an empty legacy field.
        let empty = request_with_keys(&mut backend, Some(&[]), Some(signing_id));
        let response = backend.exchange(&empty).unwrap();
        if !vesta_card::RSP_V3 {
            assert_eq!(
                response,
                wrap(0xbf38, &wrap(0xa1, &[tx, wrap(2, &[7])].concat()))
            );
            return;
        }
        let mut choice = next(&mut response.as_slice(), 0xbf38).unwrap().value;
        next(&mut choice, 0xa0).unwrap();
        end(choice).unwrap();
        request_with_keys(&mut backend, None, Some(signing_id))
    } else {
        if peer == Peer::BrainpoolDp && vesta_card::RSP_V3 {
            let wrong_group = request_with_keys(&mut backend, None, Some(signing_id));
            assert_eq!(
                backend.exchange(&wrong_group).unwrap(),
                wrap(0xbf38, &wrap(0xa1, &[tx.clone(), wrap(2, &[7])].concat()))
            );
        }
        request_with_keys(&mut backend, Some(signing_id), None)
    };
    let ok = backend.exchange(&request).unwrap();
    if crl_error != 0 {
        assert_eq!(
            ok,
            wrap(
                0xbf38,
                &wrap(0xa1, &[tx.clone(), wrap(2, &[crl_error])].concat())
            )
        );
        assert_eq!(
            backend.exchange(&request).unwrap(),
            wrap(0xbf38, &wrap(0xa1, &[tx, wrap(2, &[4])].concat()))
        );
        return;
    }
    let mut response = next(&mut ok.as_slice(), 0xbf38).unwrap().value;
    let mut fields = next(&mut response, 0xa0).unwrap().value;
    let signed = next(&mut fields, 0x30).unwrap();
    let sig = next(&mut fields, 0x5f37).unwrap();
    let mut signed_fields = signed.value;
    for tag in [0x80, 0x83, 0x84, 0xbf22] {
        next(&mut signed_fields, tag).unwrap();
    }
    assert_eq!(signed_fields, device);

    identity::verify(&id.signers.primary().euicc, signed.raw, sig.value).unwrap();
    assert_eq!(
        next(&mut fields, 0x30).unwrap().raw,
        id.signers.primary().euicc.to_der().unwrap()
    );
    assert_eq!(
        next(&mut fields, 0x30).unwrap().raw,
        id.signers.primary().issuers.immediate().to_der().unwrap()
    );
    end(fields).unwrap();
    if let Some(invalid) = malformed {
        assert_eq!(backend.exchange(invalid), Err(vesta_card::Sw::DATA));
        let cancel = wrap(
            0xbf41,
            &[tx.as_slice(), &wrap(0x81, &[cancel_reason])].concat(),
        );
        assert_eq!(
            backend.exchange(&cancel).unwrap(),
            wrap(0xbf41, &wrap(0x81, &[5]))
        );
        assert_eq!(
            backend.exchange(&request).unwrap(),
            wrap(0xbf38, &wrap(0xa1, &[tx, wrap(2, &[4])].concat()))
        );
        return;
    }
    if discovery {
        let tx2 = if expected == 5 {
            wrap(0x80, &[4])
        } else {
            tx.clone()
        };
        let signed2 = wrap(0x30, &[tx2, wrap(0xa0, &wrap(0xa1, &[]))].concat());
        let proof = EcdsaSig::sign(&sha256(&[signed2.as_slice(), sig.raw].concat()), &dp).unwrap();
        let mut raw = [
            proof.r().to_vec_padded(32).unwrap(),
            proof.s().to_vec_padded(32).unwrap(),
        ]
        .concat();
        if expected == 2 {
            raw[0] ^= 1;
        }
        let verify = wrap(0xbf45, &[signed2, wrap(0x5f37, &raw)].concat());
        if !vesta_card::RSP_V3 {
            assert_eq!(backend.exchange(&verify), Err(vesta_card::Sw::UNKNOWN));
            return;
        }
        let result = if expected == 0 {
            wrap(0x80, &[])
        } else {
            wrap(0x81, &[expected])
        };
        assert_eq!(backend.exchange(&verify).unwrap(), wrap(0xbf45, &result));
        assert_eq!(
            backend.exchange(&verify).unwrap(),
            wrap(0xbf45, &wrap(0x81, &[4]))
        );
    }
    if !discovery {
        let signed2 = wrap(
            0x30,
            &[
                tx.clone(),
                wrap(1, &[0xff]),
                if vesta_card::RSP_V3 {
                    wrap(5, &[])
                } else {
                    Vec::new()
                },
            ]
            .concat(),
        );
        let key = std::fs::read(lab.join(if separate_roots {
            "dp-pb-key.pem"
        } else {
            "smdpp-data/certs/DPpb/SK_S_SM_DPpb_ECDSA_NIST.pem"
        }))
        .unwrap();
        let binding_key = PKey::private_key_from_pem(&key).unwrap().ec_key().unwrap();
        let proof = EcdsaSig::sign(
            &sha256(&[signed2.as_slice(), sig.raw].concat()),
            &binding_key,
        )
        .unwrap();
        let signature2 = wrap(
            0x5f37,
            &[
                proof.r().to_vec_padded(32).unwrap(),
                proof.s().to_vec_padded(32).unwrap(),
            ]
            .concat(),
        );
        let hash_cc = wrap(4, &[0x42; 32]);
        let prepare = wrap(
            0xbf21,
            &[
                signed2,
                signature2.clone(),
                hash_cc.clone(),
                binding.to_der().unwrap(),
            ]
            .concat(),
        );
        let response = backend.exchange(&prepare).unwrap();
        let mut envelope = next(&mut response.as_slice(), 0xbf21).unwrap().value;
        let mut ok = next(&mut envelope, 0xa0).unwrap().value;
        let euicc_signed2 = next(&mut ok, 0x30).unwrap();
        let mut contents = euicc_signed2.value;
        assert_eq!(next(&mut contents, 0x80).unwrap().raw, tx);
        assert_eq!(next(&mut contents, 0x5f49).unwrap().value.len(), 65);
        assert_eq!(contents, hash_cc);
        identity::verify(
            &id.signers.primary().euicc,
            &[euicc_signed2.raw, &signature2].concat(),
            next(&mut ok, 0x5f37).unwrap().value,
        )
        .unwrap();
        end(ok).unwrap();
        end(envelope).unwrap();
        let cancel = wrap(
            0xbf41,
            &[tx.as_slice(), &wrap(0x81, &[cancel_reason])].concat(),
        );
        let result = backend.exchange(&cancel).unwrap();
        let mut choice = next(&mut result.as_slice(), 0xbf41).unwrap().value;
        let mut fields = next(&mut choice, 0xa0).unwrap().value;
        let signed = next(&mut fields, 0x30).unwrap();
        let signature = next(&mut fields, 0x5f37).unwrap();
        identity::verify(&id.signers.primary().euicc, signed.raw, signature.value).unwrap();
        assert_eq!(
            signed.value,
            [
                tx.as_slice(),
                &wrap(0x81, primary.oid()),
                &wrap(0x82, &[cancel_reason])
            ]
            .concat()
        );
        end(fields).unwrap();
        end(choice).unwrap();
        assert_eq!(
            backend.exchange(&cancel).unwrap(),
            wrap(0xbf41, &wrap(0x81, &[5]))
        );
    }
    // Echo the transaction ID in noSession before validating later signed fields.
    let no_challenge = |transaction: &[u8]| {
        wrap(
            0xbf38,
            &[
                wrap(0x30, transaction),
                wrap(0x5f37, &[]),
                wrap(0x30, &[]),
                wrap(0xa0, &[]),
            ]
            .concat(),
        )
    };
    assert_eq!(
        backend.exchange(&no_challenge(&tx)).unwrap(),
        wrap(0xbf38, &wrap(0xa1, &[tx.clone(), wrap(2, &[4])].concat()))
    );
    for invalid in [vec![], wrap(0x80, &[]), wrap(0x80, &[1; 17])] {
        if !vesta_card::RSP_V3 {
            assert_eq!(
                backend.exchange(&no_challenge(&invalid)),
                Err(vesta_card::Sw::DATA)
            );
            continue;
        }
        assert_eq!(
            backend.exchange(&no_challenge(&invalid)).unwrap(),
            wrap(
                0xbf38,
                &wrap(0xa1, &[wrap(0x80, &[]), wrap(2, &[8])].concat())
            )
        );
    }
    // Certificate checks precede signature and challenge verification.
    for (certificate, reason) in [(binding, 5), (&id.signers.primary().euicc, 7)] {
        backend.exchange(&wrap(0xbf2e, &[])).unwrap();
        let mut original = next(&mut request.as_slice(), 0xbf38).unwrap().value;
        let mut body = Vec::new();
        for tag in [0x30, 0x5f37] {
            body.extend_from_slice(next(&mut original, tag).unwrap().raw);
        }
        if original.first() == Some(&4) {
            body.extend_from_slice(next(&mut original, 4).unwrap().raw);
        }
        next(&mut original, 0x30).unwrap();
        body.extend(certificate.to_der().unwrap());
        body.extend_from_slice(original);
        assert_eq!(
            backend.exchange(&wrap(0xbf38, &body)).unwrap(),
            wrap(
                0xbf38,
                &wrap(0xa1, &[tx.clone(), wrap(2, &[reason])].concat())
            )
        );
    }
    let replay = backend.exchange(&request).unwrap();
    assert_eq!(
        replay,
        wrap(0xbf38, &wrap(0xa1, &[tx, wrap(2, &[4])].concat()))
    );
}
