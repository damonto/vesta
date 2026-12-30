use super::*;
use crate::cli::parse_eid;
use crate::rsp::Authenticated;
use crate::runtime::personalisation::personalise;
use crate::runtime::Host;
use openssl::{ecdsa::EcdsaSig, pkey::PKey, sha::sha256};
use std::{fs, path::PathBuf, process};
use vesta_ccid::ReaderCard;

const TX: &[u8] = b"rpm-interrupt";
const SERVER: &str = "localhost";
const CHILD_DB: &str = "VESTA_TEST_RPM_POWER_LOSS_DB";

// Use the production handler inside its normal APDU transaction. Exit after
// it produces a complete RPR and modifies the second command's SQLite row,
// but before the outer transaction can commit or run Rust destructors.
#[test]
#[ignore = "requires a prepared SGP.26 lab in VESTA_TEST_LAB"]
fn power_loss_exposes_only_the_signed_interruption() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let dir = lab.join("identity");
    let eid = parse_eid("89049032123451234512345678901235").unwrap();
    let card_sig = wrap(0x5f37, &[0x42; 64]);
    if let Some(path) = std::env::var_os(CHILD_DB) {
        let path = PathBuf::from(path);
        let mut host = Host::open(&path, Some((&dir, SERVER))).unwrap();
        let input = fs::read(path.with_extension("request")).unwrap();
        host.session = Session {
            port: Some(0),
            tx: TX.into(),
            server_address: SERVER.as_bytes().into(),
            card_sig,
            authenticated: Some(Authenticated::primary(host.id.as_ref().unwrap())),
            ..Default::default()
        };
        let mut handler = Backend {
            file_control: Default::default(),
            port: 0,
            db: &host.db,
            transaction: Some(host.db.unchecked_transaction().unwrap()),
            eid,
            info2: host.card.info2(),
            transport: Default::default(),
            clock: None,
            session: &mut host.session,
            identity: host.id.as_ref(),
            installed: None,
            storage_failed: false,
            report_storage_changed: false,
            free_nvm_bytes: host.card.free_nvm_bytes,
            free_ram_bytes: host.card.free_ram_bytes,
        };
        handler.load_rpm_package(&mut host.card, &input).unwrap();
        assert_eq!(host.card.profiles()[0].name.as_deref(), Some("second"));
        assert_eq!(
            host.db
                .query_row("SELECT name FROM profiles", [], |r| r.get::<_, String>(0))
                .unwrap(),
            "second"
        );
        process::exit(73);
    }

    let path = std::env::temp_dir().join(format!("vesta-rpm-loss-{}.db", process::id()));
    let profile = lab.join("smdpp-data/upp/VESTA.der");
    personalise(
        &path,
        eid,
        crate::runtime::personalisation::Personalisation {
            factory_tests: &[&profile],
            ..crate::runtime::personalisation::Personalisation::for_test()
        },
    )
    .unwrap();
    let host = Host::open(&path, Some((&dir, SERVER))).unwrap();
    let id = host.id.as_ref().unwrap();
    let p = &host.card.profiles()[0];
    let original = p.name.clone();
    let iccid = p.wire_iccid();
    let manager = wrap(
        0x30,
        &[wrap(0x80, id.servers.primary().oid()), wrap(0x5c, &[0x92])].concat(),
    );
    let config = [wrap(0xa0, &manager), wrap(0x83, &[42, 1])].concat();
    host.db
        .execute(
            "INSERT INTO profile_rpm_configuration VALUES(?,?)",
            params![iccid, config],
        )
        .unwrap();
    let update = |name| {
        wrap(
            0x30,
            &wrap(
                0xa5,
                &[wrap(0x5a, &iccid), wrap(0xbf2a, &wrap(0x92, name))].concat(),
            ),
        )
    };
    let package = [update(b"first"), update(b"second")].concat();
    let signed = wrap(0x30, &[wrap(0x80, TX), wrap(0xa1, &package)].concat());
    let key = fs::read(lab.join("smdpp-data/certs/DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem")).unwrap();
    let dp = PKey::private_key_from_pem(&key).unwrap().ec_key().unwrap();
    let proof = EcdsaSig::sign(&sha256(&[signed.as_slice(), &card_sig].concat()), &dp).unwrap();
    let proof = wrap(
        0x5f37,
        &[
            proof.r().to_vec_padded(32).unwrap(),
            proof.s().to_vec_padded(32).unwrap(),
        ]
        .concat(),
    );
    fs::write(
        path.with_extension("request"),
        [signed.as_slice(), &proof].concat(),
    )
    .unwrap();
    let cert = id.signers.primary().euicc.clone();
    drop(host);

    let status = crate::tests::child_test(
        "rsp::rpm::interruption_test::power_loss_exposes_only_the_signed_interruption",
    )
    .env(CHILD_DB, &path)
    .status()
    .unwrap();
    assert_eq!(status.code(), Some(73));
    // No identity directory is needed to recover or retrieve the signed result.
    let mut host = Host::open(&path, None).unwrap();
    assert_eq!(host.card.profiles()[0].name, original);
    host.power_on();
    let mut select = vec![0, 0xa4, 4, 0x0c, 16];
    select.extend(vesta_card::ISDR);
    assert_eq!(host.transmit(&select), [0x90, 0]);
    let response = host.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x2b, 0, 0]);
    let (mut raw, status) = response.split_at(response.len() - 2);
    assert_eq!(status, [0x90, 0]);
    let mut list = next(&mut raw, 0xbf2b).unwrap().value;
    end(raw).unwrap();
    let mut entries = next(&mut list, 0xa0).unwrap().value;
    let mut rpr = next(&mut entries, 0xa1).unwrap().value;
    end(entries).unwrap();
    let data = next(&mut rpr, 0xa0).unwrap();
    let signature = next(&mut rpr, 0x81).unwrap().value;
    verify(&cert, &[data.raw, &proof].concat(), signature).unwrap();
    let mut fields = data.value;
    assert_eq!(next(&mut fields, 0x80).unwrap().value, TX);
    let meta = next(&mut fields, 0xbf2f).unwrap();
    assert_eq!(
        meta.value,
        [
            uint(0x80, 1),
            wrap(0x81, &[0, 1]),
            wrap(12, SERVER.as_bytes())
        ]
        .concat()
    );
    next(&mut fields, 6).unwrap();
    assert_eq!(
        next(&mut fields, 0xa2).unwrap().value,
        wrap(0xa0, &terminated(3))
    );
    end(fields).unwrap();
    drop(host);
    fs::remove_file(path.with_extension("request")).unwrap();
    fs::remove_file(path).unwrap();
}
