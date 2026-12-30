//! Switch peers on a single powered card. SGP.26 O and C have different keys
//! and registered IDs for each role, so a response from the wrong peer is observable.
use super::*;
use crate::identity::CardSigner;
use std::path::{Path, PathBuf};
use std::{fs, sync::Arc};

const PRIMARY: &str = "primary.dp.test";
const TX: &[u8] = b"one-card";

#[test]
#[ignore = "requires the SGP.26 Variant O laboratory"]
fn legacy_server_receives_the_same_info2_as_the_lpa() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let identity = lab.join("identity");
    let path =
        std::env::temp_dir().join(format!("vesta-legacy-download-{}.db", std::process::id()));
    init(
        &path,
        parse_eid("89049032123451234512345678901235").unwrap(),
    )
    .unwrap();
    let mut host = Host::open(&path, Some((&identity, PRIMARY))).unwrap();
    host.power_on();
    host.set_protocol(vesta_ccid::Protocol::T1 {
        ifsc: 32,
        ifsd: 254,
        nad: 0,
    });
    let select = [&[0, 0xa4, 4, 12, 16][..], &vesta_card::ISDR].concat();
    assert_eq!(host.transmit(&select), [0x90, 0]);
    let response = host.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x22, 0, 0]);
    let info2 = response.strip_suffix(&[0x90, 0]).unwrap();
    let mut fields = der::single(info2, 0xbf22).unwrap();
    for tag in [0x81, 0x82, 0x83, 0x84, 0x85] {
        next(&mut fields, tag).unwrap();
    }
    assert_eq!(next(&mut fields, 0x86).unwrap().value, [17, 0, 0]);
    for tag in [0x87, 0x88, 0xa9, 0xaa] {
        next(&mut fields, tag).unwrap();
    }
    if !vesta_card::RSP_V3 {
        if fields.first() == Some(&0x99) {
            next(&mut fields, 0x99).unwrap();
        }
        next(&mut fields, 4).unwrap();
        next(&mut fields, 0x0c).unwrap();
        assert_eq!(next(&mut fields, 0xaf).unwrap().value, [4, 3, 3, 3, 1]);
        end(fields).unwrap();
    }
    let signer = Arc::clone(host.id.as_ref().unwrap().signers.primary());
    let challenge = exchange(&mut host, 0xbf2e, &[]);
    let signed = wrap(
        0x30,
        &[
            wrap(0x80, TX),
            wrap(0x81, der::single(&challenge, 0x80).unwrap()),
            wrap(0x83, PRIMARY.as_bytes()),
            wrap(0x84, &[0x5a; 16]),
        ]
        .concat(),
    );
    let body = [
        signed.clone(),
        signature(
            &lab.join("smdpp-data/certs/DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem"),
            &signed,
        ),
        wrap(4, &signer.id().ci),
        fs::read(identity.join("dpauth.der")).unwrap(),
        wrap(
            0xa0,
            &wrap(0xa1, &[wrap(0x80, &[1, 2, 3, 4]), wrap(0xa1, &[])].concat()),
        ),
    ]
    .concat();
    let auth = exchange(&mut host, 0xbf38, &body);
    let mut ok = der::single(&auth, 0xa0).unwrap();
    let signed = next(&mut ok, 0x30).unwrap();
    identity::verify(
        &signer.euicc,
        signed.raw,
        next(&mut ok, 0x5f37).unwrap().value,
    )
    .unwrap();
    let mut fields = signed.value;
    for tag in [0x80, 0x83, 0x84] {
        next(&mut fields, tag).unwrap();
    }
    assert_eq!(next(&mut fields, 0xbf22).unwrap().raw, info2);
    drop(host);
    fs::remove_file(path).unwrap();
}

fn exchange(host: &mut Host, tag: u16, body: &[u8]) -> Vec<u8> {
    let response = host
        .card_transaction(|_, handler| handler.exchange(&wrap(tag, body)))
        .unwrap()
        .unwrap();
    der::single(&response, tag).unwrap().to_vec()
}

fn signature(key: &Path, input: &[u8]) -> Vec<u8> {
    let key = PKey::private_key_from_pem(&fs::read(key).unwrap()).unwrap();
    let proof = EcdsaSig::sign(&sha256(input), &key.ec_key().unwrap()).unwrap();
    wrap(
        0x5f37,
        &[
            proof.r().to_vec_padded(32).unwrap(),
            proof.s().to_vec_padded(32).unwrap(),
        ]
        .concat(),
    )
}

struct Peer<'a> {
    address: &'a str,
    identity: &'a Path,
    auth_key: PathBuf,
    role: &'a str,
    oid: &'a [u8],
}

impl Peer<'_> {
    fn authentication_response(
        &self,
        host: &mut Host,
        legacy: Option<&[u8]>,
        v3: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut context = [wrap(0x80, &[3, 1, 0]), wrap(0x81, &[0])].concat();
        if let Some(ci) = v3 {
            context.extend(wrap(0x82, ci));
        }
        let response = exchange(host, 0xbf2e, &[]);
        let challenge = der::single(&response, 0x80).unwrap();
        let signed = wrap(
            0x30,
            &[
                wrap(0x80, TX),
                wrap(0x81, challenge),
                wrap(0x83, self.address.as_bytes()),
                wrap(0x84, &[0x5a; 16]),
                if vesta_card::RSP_V3 {
                    wrap(0xa5, &context)
                } else {
                    Vec::new()
                },
            ]
            .concat(),
        );
        let mut body = signed.clone();
        body.extend(signature(&self.auth_key, &signed));
        if let Some(ci) = legacy {
            body.extend(wrap(4, ci));
        }
        body.extend(fs::read(self.identity.join(format!("{}auth.der", self.role))).unwrap());
        body.extend(wrap(
            0xa0,
            &wrap(0xa1, &[wrap(0x80, &[1, 2, 3, 4]), wrap(0xa1, &[])].concat()),
        ));
        let mut issuers = Vec::new();
        for suffix in ["-subca.der", "-ci-subca.der"] {
            let path = self.identity.join(format!("{}{suffix}", self.role));
            if path.exists() {
                issuers.extend(fs::read(path).unwrap());
            }
        }
        if !issuers.is_empty() {
            body.extend(wrap(0xa1, &issuers));
        }
        exchange(host, 0xbf38, &body)
    }

    fn authenticate_as(&self, host: &mut Host, signer: &CardSigner) -> Vec<u8> {
        let id = signer.id();
        let result =
            self.authentication_response(host, (!id.v3).then_some(&id.ci), id.v3.then_some(&id.ci));
        let mut fields = der::single(&result, 0xa0).unwrap();
        let signed = next(&mut fields, 0x30).unwrap();
        let proof = next(&mut fields, 0x5f37).unwrap();
        identity::verify(&signer.euicc, signed.raw, proof.value).unwrap();
        assert_eq!(
            next(&mut fields, 0x30).unwrap().raw,
            signer.euicc.to_der().unwrap()
        );
        assert_eq!(fields, signer.issuers.encoded(0xa0).unwrap());
        proof.raw.to_vec()
    }

    fn authenticate(&self, host: &mut Host) -> Vec<u8> {
        let signer = Arc::clone(host.id.as_ref().unwrap().signers.primary());
        self.authenticate_as(host, &signer)
    }

    fn cancel(&self, host: &mut Host, signer: &CardSigner) {
        let reason = if vesta_card::RSP_V3 { 25 } else { 0 };
        let response = exchange(
            host,
            0xbf41,
            &[wrap(0x80, TX), wrap(0x81, &[reason])].concat(),
        );
        let mut fields = der::single(&response, 0xa0).unwrap();
        let signed = next(&mut fields, 0x30).unwrap();
        assert_eq!(
            signed.value,
            [wrap(0x80, TX), wrap(0x81, self.oid), wrap(0x82, &[reason])].concat()
        );
        identity::verify(
            &signer.euicc,
            signed.raw,
            next(&mut fields, 0x5f37).unwrap().value,
        )
        .unwrap();
        end(fields).unwrap();
    }
}

#[test]
#[ignore = "requires the SGP.26 multiple-servers fixture"]
fn peer_switch_binds_download_and_discovery_to_the_authenticated_server() {
    check_configured_roots(
        "multiple-servers",
        PRIMARY,
        false,
        &["server-ci.der", "ci.der"],
    );
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let dir = lab.join("multiple-servers/identity");
    let original = lab.join("identity");
    let primary_keys = lab.join("variant-c-card");
    let original_keys = lab.join("smdpp-data/certs");
    let additional = fs::read_dir(dir.join("smdp"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .file_name()
        .into_string()
        .unwrap();
    let dp1 = Peer {
        address: "PRIMARY.DP.TEST.",
        identity: &dir,
        auth_key: primary_keys.join("dp-auth-key.pem"),
        role: "dp",
        oid: &[0x88, 0x37, 0x81, 0x67],
    };
    let ds1 = Peer {
        address: "primary.ds.test",
        identity: &dir,
        auth_key: primary_keys.join("ds-test-key.pem"),
        role: "ds",
        oid: &[0x88, 0x37, 0x82, 0x4b],
    };
    let dp2 = Peer {
        address: &additional,
        identity: &original,
        auth_key: original_keys.join("DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem"),
        role: "dp",
        oid: &[0x88, 0x37, 10],
    };
    let ds2 = Peer {
        address: "DS.TEST.EXAMPLE.",
        identity: &original,
        auth_key: lab.join("ds-test-key.pem"),
        role: "ds",
        oid: &[0x88, 0x37, 15],
    };
    let eid = parse_eid("89049032123451234512345678901235").unwrap();
    // A duplicate primary address would otherwise make one DP unreachable.
    assert!(Identity::load(&dir, additional.clone(), &eid, None)
        .err()
        .unwrap()
        .to_string()
        .contains("duplicate RSP server"));
    let path = std::env::temp_dir().join(format!("vesta-peers-{}.db", std::process::id()));
    init(&path, eid).unwrap();
    let mut host = Host::open(&path, Some((&dir, PRIMARY))).unwrap();
    host.power_on();
    let signer = Arc::clone(host.id.as_ref().unwrap().signers.primary());
    for p in [&dp1, &ds2, &dp2, &ds1] {
        if !vesta_card::RSP_V3 && p.identity == dir {
            continue;
        }
        p.authenticate(&mut host);
        p.cancel(&mut host, &signer);
    }
    let signed = wrap(0x30, &[wrap(0x80, TX), wrap(1, &[0])].concat());
    for (binding_peer, key, bound) in [
        (&dp1, primary_keys.join("dp-pb-key.pem"), false),
        (
            &dp2,
            original_keys.join("DPpb/SK_S_SM_DPpb_ECDSA_NIST.pem"),
            true,
        ),
    ] {
        let auth = dp2.authenticate(&mut host);
        let proof = signature(&key, &[signed.as_slice(), &auth].concat());
        let cert = fs::read(binding_peer.identity.join("dppb.der")).unwrap();
        let prepared = exchange(&mut host, 0xbf21, &[signed.clone(), proof, cert].concat());
        if bound {
            assert!(der::single(&prepared, 0xa0).is_ok());
            dp2.cancel(&mut host, &signer);
        } else {
            assert_eq!(
                prepared,
                wrap(0xa1, &[wrap(0x80, TX), wrap(2, &[1])].concat())
            );
        }
    }
    let signed = wrap(
        0x30,
        &[wrap(0x80, TX), wrap(0xa0, &wrap(0xa1, &[]))].concat(),
    );
    for (signer, expected) in [(&ds1, wrap(0x81, &[2])), (&ds2, wrap(0x80, &[]))] {
        if !vesta_card::RSP_V3 {
            assert_eq!(
                host.card_transaction(|_, handler| handler.exchange(&wrap(0xbf45, &[])))
                    .unwrap(),
                Err(vesta_card::Sw::UNKNOWN)
            );
            break;
        }
        let auth = ds2.authenticate(&mut host);
        let proof = signature(&signer.auth_key, &[signed.as_slice(), &auth].concat());
        assert_eq!(
            exchange(&mut host, 0xbf45, &[signed.clone(), proof].concat()),
            expected
        );
    }
    drop(host);
    fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the SGP.26 multiple-signers fixture"]
fn signing_key_selection_checks_the_list_and_keeps_the_key_for_the_session() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let dir = lab.join("multiple-signers/identity");
    let eid = parse_eid("89049032123451234512345678901235").unwrap();
    let path =
        std::env::temp_dir().join(format!("vesta-signing-selection-{}.db", std::process::id()));
    init(&path, eid).unwrap();
    let mut host = Host::open(&path, Some((&dir, PRIMARY))).unwrap();
    host.power_on();
    let dp = Peer {
        address: PRIMARY,
        identity: &dir,
        auth_key: lab.join("smdpp-data/certs/DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem"),
        role: "dp",
        oid: &[0x88, 0x37, 10],
    };
    let keys: Vec<_> = host.id.as_ref().unwrap().signers.iter().cloned().collect();
    let [current, original] = keys.as_slice() else {
        panic!("expected v3 and legacy signing credentials");
    };
    let legacy = original.id();
    let v3 = current.id();
    assert!(v3.v3 && !legacy.v3);
    assert_eq!(host.card.signing_ids, [legacy.ci]);
    assert_eq!(host.card.signing_ids_v3, [v3.ci]);
    for (a, b) in [
        (Some(v3.ci.as_slice()), None),
        (None, Some(legacy.ci.as_slice())),
        (Some(&legacy.ci), Some(&v3.ci)),
        (Some(&[]), None),
    ] {
        if !vesta_card::RSP_V3 && b.is_some() {
            continue;
        }
        assert_eq!(
            dp.authentication_response(&mut host, a, b),
            wrap(0xa1, &[wrap(0x80, TX), wrap(2, &[7])].concat())
        );
    }
    for signer in [original, current, original] {
        if !vesta_card::RSP_V3 && signer.id().v3 {
            continue;
        }
        let auth = dp.authenticate_as(&mut host, signer);
        let signed = wrap(0x30, &[wrap(0x80, TX), wrap(1, &[0])].concat());
        let proof = signature(
            &lab.join("smdpp-data/certs/DPpb/SK_S_SM_DPpb_ECDSA_NIST.pem"),
            &[signed.as_slice(), &auth].concat(),
        );
        let request = [
            signed,
            proof.clone(),
            fs::read(dir.join("dppb.der")).unwrap(),
        ]
        .concat();
        let response = exchange(&mut host, 0xbf21, &request);
        let mut fields = der::single(&response, 0xa0).unwrap();
        let signed = next(&mut fields, 0x30).unwrap();
        identity::verify(
            &signer.euicc,
            &[signed.raw, &proof].concat(),
            next(&mut fields, 0x5f37).unwrap().value,
        )
        .unwrap();
        end(fields).unwrap();
        dp.cancel(&mut host, signer);
    }
    drop(host);
    fs::remove_file(path).unwrap();
}
