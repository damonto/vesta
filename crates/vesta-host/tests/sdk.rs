use std::path::{Path, PathBuf};
use vesta_host::{
    create_card, ApduResponse, Card, DownloadIdentity, FactoryConfig, HostError, MepMode, MepPorts,
    OpenOptions, PeerPolicy, Pkcs11Module, Protocol, Session, RSP_V3,
};

const EID: &str = "89049032123451234512345678901235";
const OPEN_CHANNEL: &[u8] = &[0, 0x70, 0, 0, 1];

fn factory() -> FactoryConfig {
    let mut config = FactoryConfig::new(EID).unwrap();
    config.certification_data = Some(("1.3.6.1.4.1.32473/SDK test".into(), String::new()));
    config
}

fn select_isdr(session: &mut Session<'_>) {
    assert_eq!(
        session.transmit(OPEN_CHANNEL).unwrap().as_bytes(),
        [1, 0x90, 0]
    );
    let mut select = vec![1, 0xa4, 4, 12, 16];
    select.extend(vesta_card::ISDR);
    assert_eq!(session.transmit(&select).unwrap().as_bytes(), [0x90, 0]);
}

fn store_data(session: &mut Session<'_>, data: &[u8]) -> ApduResponse {
    let mut command = vec![0x81, 0xe2, 0x91, 0, data.len().try_into().unwrap()];
    command.extend_from_slice(data);
    command.push(0);
    session.transmit(&command).unwrap()
}

#[test]
fn activation_reset_and_exclusive_database_ownership() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("card.redb");
    create_card(&path, &factory()).unwrap();
    assert!(create_card(&path, &factory()).is_err());
    let mut card = Card::open(&path, OpenOptions::default()).unwrap();
    assert!(Card::open(&path, OpenOptions::default()).is_err());
    for protocol in [Protocol::T0, Protocol::T1] {
        let mut session = card.power_on(protocol).unwrap();
        assert_eq!(session.atr(), vesta_card::ATR);
        for channel in [1, 2] {
            let reply = session.transmit(OPEN_CHANNEL).unwrap();
            assert_eq!(reply.data(), [channel]);
            assert_eq!(reply.status_word(), 0x9000);
        }
        let missing = session.transmit(&[0, 0xa4, 0, 12, 2, 0x2f, 0xee]).unwrap();
        assert_eq!(missing.into_bytes(), [0x6a, 0x82]);
        session.reset().unwrap();
        assert_eq!(
            session.transmit(OPEN_CHANNEL).unwrap().as_bytes(),
            [1, 0x90, 0]
        );
        // Drop powers off before the next protocol is activated.
    }
    drop(card);
    Card::open(path, OpenOptions::default()).unwrap();
}

#[test]
fn nickname_written_with_t0_is_read_after_reopen_with_t1() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("card.redb");
    let mut config = factory();
    config.factory_test_profiles.push(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../vesta-testkit/fixtures/tca/8.2.4.12-v2.der"),
    );
    create_card(&path, &config).unwrap();
    {
        let mut card = Card::open(&path, OpenOptions::default()).unwrap();
        let mut session = card.power_on(Protocol::T0).unwrap();
        select_isdr(&mut session);
        let reply = store_data(
            &mut session,
            &[
                0xbf, 0x29, 17, 0x5a, 10, 0x98, 0x10, 0x99, 0x09, 0, 0x21, 0x43, 0x65, 0x87, 0x39,
                0x90, 3, b'S', b'D', b'K',
            ],
        );
        assert_eq!(reply.as_bytes(), [0xbf, 0x29, 3, 0x80, 1, 0, 0x90, 0]);
    }
    let mut card = Card::open(path, OpenOptions::default()).unwrap();
    let mut session = card.power_on(Protocol::T1).unwrap();
    select_isdr(&mut session);
    let reply = store_data(&mut session, &[0xbf, 0x2d, 3, 0x5c, 1, 0x90]);
    assert_eq!(
        reply.as_bytes(),
        [0xbf, 0x2d, 9, 0xa0, 7, 0xe3, 5, 0x90, 3, b'S', b'D', b'K', 0x90, 0]
    );
}

#[test]
fn factory_validation_and_physical_port_routing_follow_the_edition() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("card.redb");
    assert!(FactoryConfig::new("89049032123451234512345678901234").is_err());
    if RSP_V3 {
        assert!(create_card(&path, &FactoryConfig::new(EID).unwrap()).is_err());
    }
    let mut config = factory();
    config.ports = Some(MepPorts {
        mode: MepMode::B,
        total: 33,
    });
    assert!(create_card(&path, &config).is_err());
    config.ports.as_mut().unwrap().total = 2;
    if !RSP_V3 {
        assert!(create_card(&path, &config).is_err());
        assert!(!path.exists());
        return;
    }
    create_card(&path, &config).unwrap();
    let mut card = Card::open(path, OpenOptions::default()).unwrap();
    for protocol in [Protocol::T0, Protocol::T1] {
        let mut session = card.power_on(protocol).unwrap();
        let configure = [0x80, 0x7c, 4, 0, 9, 0x80, 1, 1, 0x90, 1, 3, 0x91, 1, 2, 0];
        assert_eq!(
            session.transmit(&configure).unwrap().as_bytes(),
            [0x80, 1, 1, 0x90, 2, 3, 3, 0x91, 1, 2, 0x90, 0]
        );
        for port in [0, 1] {
            assert_eq!(
                session.transmit(&[0x80, 0x7c, 0, port]).unwrap().as_bytes(),
                [0x90, 0]
            );
            assert_eq!(session.transmit(OPEN_CHANNEL).unwrap().data(), [1]);
        }
    }
}

#[test]
fn pkcs11_requires_an_absolute_module_path() {
    assert!(matches!(
        Pkcs11Module::load("relative-module"),
        Err(HostError::Configuration(_))
    ));
}

#[test]
#[ignore = "requires the public signing identity from prepare-lab.py"]
fn two_cards_share_a_download_identity_across_reopen(
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dir = tempfile::tempdir()?;
    let first_path = dir.path().join("first.redb");
    let second_path = dir.path().join("second.redb");
    let config = factory();
    create_card(&first_path, &config)?;
    create_card(&second_path, &config)?;
    let token = if let Some(module) = std::env::var_os("VESTA_TEST_PKCS11_MODULE") {
        let pin_file =
            std::env::var_os("VESTA_TEST_PKCS11_PIN_FILE").ok_or("missing token PIN file")?;
        Some(Pkcs11Module::load(module)?.login(
            &std::env::var("VESTA_TEST_PKCS11_SERIAL")?,
            &std::env::var("VESTA_TEST_PKCS11_KEY_ID")?,
            std::fs::read(pin_file)?,
        )?)
    } else {
        None
    };
    let options = OpenOptions {
        identity: Some(DownloadIdentity {
            directory: PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap()).join("identity"),
            peer: PeerPolicy::SmdpAddress("localhost:18443".into()),
            token,
        }),
    };
    let first = Card::open(&first_path, options.clone())?;
    let mut second = Card::open(second_path, options.clone())?;
    drop(first);
    // With a token, reopening proves the shared key still matches the eUICC certificate.
    drop(Card::open(first_path, options)?);
    let mut session = second.power_on(Protocol::T1)?;
    select_isdr(&mut session);
    let reply = store_data(&mut session, &[0xbf, 0x20, 0]);
    assert!(reply.data().starts_with(&[0xbf, 0x20]));
    assert_eq!(reply.status_word(), 0x9000);
    Ok(())
}
