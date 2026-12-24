//! Installation-stage regression for Annex K v2 and v3 packages and controls.
use super::*;

const CASES: &str = include_str!("../../../../../docs/design/annex-k-installation.tsv");
const FILE_TRACES: &str = include_str!("../../../../vesta-testkit/fixtures/tca/file-traces.tsv");

#[test]
#[ignore = "set VESTA_TEST_LAB to the output of prepare-lab.py"]
fn operational_installation_receipts_match_annex_k_cases() {
    check_installations(CASES, 2, 104);
}

#[test]
#[ignore = "set VESTA_TEST_LAB to the output of prepare-lab.py"]
fn v3_installation_receipts_and_csim_controls() {
    check_installations(
        include_str!("../../../../../docs/design/annex-k-v3.tsv"),
        3,
        127,
    );
    check_installations(
        include_str!("../../../../../docs/design/annex-k-csim-controls.tsv"),
        3,
        4,
    );
}

fn check_installations(manifest: &str, version: usize, count: usize) {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let eid = parse_eid("89049032123451234512345678901235").unwrap();
    // All packages in this matrix use the same subscription identity.
    let iccid = crate::cli::parse_iccid("89019990001234567893").unwrap();
    let raw = wrap(
        0xbf25,
        &[
            wrap(0x5a, &iccid),
            wrap(0x91, b"TCA"),
            wrap(0x92, b"Annex K"),
        ]
        .concat(),
    );

    let trace_tool =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../vesta-testkit/tools/tca_file_traces.py");
    let mut file_cases = std::collections::BTreeSet::new();
    for row in FILE_TRACES.lines().skip(1) {
        let mut fields = row.split('\t');
        let case = fields.next().unwrap();
        let trace = fields.nth(version - 2).unwrap();
        if trace != "-" {
            assert!(file_cases.insert(case));
        }
    }
    let mut cases = std::collections::BTreeSet::new();
    let mut rows = manifest.lines();
    let header = rows.next().unwrap();
    let has_procedure = header.ends_with("\tprocedure_installation");
    assert_eq!(has_procedure, version == 3 && count == 127);
    for line in rows {
        let columns: Vec<_> = line.split('\t').collect();
        let [case, file, digest, expected, outcome_hex, _statuses, procedure @ ..] =
            columns.as_slice()
        else {
            panic!("invalid Annex K row: {line}");
        };
        assert_eq!(procedure.len(), usize::from(has_procedure), "{case}");
        if let [required] = procedure {
            assert!(matches!(*required, "accept" | "reject"), "{case}");
            // Four published CSIM inputs repeat PE identifier 132. Keep the
            // incorrect originals and the separate unique-ID controls distinct.
            let duplicate = matches!(*case, "8.2.4.13" | "8.2.4.14" | "8.2.4.15" | "8.2.4.20");
            assert_eq!(required != expected, duplicate, "{case}");
        }
        assert!(cases.insert(*case), "duplicate Annex K case {case}");
        let upp = fs::read(lab.join("smdpp-data/upp").join(file)).unwrap();
        assert_eq!(
            sha256(&upp).as_slice(),
            crate::cli::parse_hex_octets(digest).unwrap(),
            "{case}"
        );
        let installed = match *expected {
            "accept" => true,
            "reject" => false,
            _ => panic!("invalid expected result for {case}"),
        };
        let db_path = std::env::temp_dir().join(format!(
            "vesta-annex-k-v{version}-{}-{case}.db",
            std::process::id()
        ));
        init(&db_path, eid).unwrap();
        let mut host = Host::open(&db_path, Some((&lab.join("identity"), ADDRESS))).unwrap();
        host.session.authenticated = Some(Authenticated::primary(host.id.as_ref().unwrap()));
        host.session.tx = TX.into();
        host.session.server_address = SIGNED_ADDRESS.into();
        let metadata = Metadata::parse(&raw).unwrap();
        assert_eq!(metadata.class, 2);
        let response = host
            .card_transaction(|_, h| {
                h.finish(
                    h.identity.unwrap(),
                    vesta_card::FIRST_ISDP_AID,
                    metadata,
                    &upp,
                    &[],
                    DeviceCapabilities::default(),
                )
            })
            .unwrap()
            .unwrap();
        let mut outer = single(&response, 0xbf37).unwrap();
        let signed = next(&mut outer, 0xbf27).unwrap();
        let signature = next(&mut outer, 0x5f37).unwrap();
        end(outer).unwrap();
        verify(
            &host.id.as_ref().unwrap().signers.primary().euicc,
            signed.raw,
            signature.value,
        )
        .unwrap();
        let mut fields = signed.value;
        assert_eq!(next(&mut fields, 0x80).unwrap().value, TX, "{case}");
        next(&mut fields, 0xbf2f).unwrap();
        next(&mut fields, 6).unwrap();
        assert_eq!(
            single(fields, 0xa2).unwrap(),
            crate::cli::parse_hex_octets(outcome_hex).unwrap(),
            "{case}"
        );
        drop(host);

        let reopened = Host::open(&db_path, None).unwrap();
        assert_eq!(
            reopened.card.profiles().len(),
            usize::from(installed),
            "{case}"
        );
        let queued: Vec<u8> = reopened
            .db
            .prepare("SELECT result FROM notifications")
            .unwrap()
            .query_one([], |row| row.get(0))
            .unwrap();
        assert_eq!(queued, response, "{case}");
        if installed {
            let (class, stored): (u8, Vec<u8>) = reopened
                .db
                .prepare("SELECT class,upp FROM profiles")
                .unwrap()
                .query_one([], |row| Ok((row.get(0)?, row.get(1)?)))
                .unwrap();
            assert_eq!(class, 2, "{case}");
            assert_eq!(stored, upp, "{case}");
        }
        drop(reopened);
        if file_cases.contains(case) {
            let output = std::process::Command::new("python3")
                .arg(&trace_tool)
                .arg(format!("{case}-v{version}"))
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{case}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let trace = String::from_utf8(output.stdout).unwrap();
            assert!(!trace.is_empty(), "{case}");
            let mut host = Host::open(&db_path, Some((&lab.join("identity"), ADDRESS))).unwrap();
            crate::restart_tests::enable_and_check_file_trace(
                &mut host,
                &vesta_card::FIRST_ISDP_AID,
                &trace,
            );
            eprintln!(
                "Annex K {case}: {} file APDUs passed",
                trace.lines().count()
            );
        }
        fs::remove_file(db_path).unwrap();
    }
    assert_eq!(cases.len(), count);
}
