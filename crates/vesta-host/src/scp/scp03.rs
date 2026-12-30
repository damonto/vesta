//! GlobalPlatform Amendment D, SCP03 S8 and S16 with random challenges and AES.
use vesta_card::{Result, Sw};
pub(crate) use vesta_scp::scp03::{cmac, unwrap_aes_component, DataEncryptionKey, Session};
pub fn begin(version: u8, keys: [&[u8]; 3], host: &[u8], option: u8) -> Result<(Session, Vec<u8>)> {
    if !matches!(host.len(), 8 | 16) {
        return Err(Sw::LENGTH);
    }
    let mut card = vec![0; host.len()];
    crate::identity::crypto(openssl::rand::rand_bytes(&mut card))?;
    Session::with_option_and_challenge(version, keys, host, &card, option)
}
#[cfg(test)]
use openssl::symm::Cipher;
#[cfg(test)]
pub(crate) fn cbc(len: usize) -> Result<Cipher> {
    match len {
        16 => Ok(Cipher::aes_128_cbc()),
        24 => Ok(Cipher::aes_192_cbc()),
        32 => Ok(Cipher::aes_256_cbc()),
        _ => Err(Sw::DATA),
    }
}

#[cfg(test)]
fn derive(key: &[u8], label: u8, output: &mut [u8], context: &[u8]) -> Result<()> {
    let mut input = vec![0; 16];
    input[11] = label;
    input[13..15].copy_from_slice(&((output.len() * 8) as u16).to_be_bytes());
    input.extend(context);
    for (index, chunk) in output.chunks_mut(16).enumerate() {
        input[15] = (index + 1) as u8;
        chunk.copy_from_slice(&cmac(key, &input)?[..chunk.len()]);
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn bytes(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }
    use crate::scp::bsp::crypt;
    use openssl::symm::Mode;
    #[test]
    #[ignore = "requires the controlled security domain in VESTA_TEST_LAB"]
    fn replace_whole_keyset_survives_commit_failure_and_restart() {
        use crate::runtime::Host;
        use vesta_ccid::{Protocol, ReaderCard};

        struct Sender {
            version: u8,
            mac: Vec<u8>,
            chain: [u8; 16],
        }
        fn protected(sender: &mut Sender, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
            let mut command = vec![0x84, ins, p1, p2, (data.len() + 8) as u8];
            command.extend(data);
            sender.chain = cmac(&sender.mac, &[&sender.chain[..], &command].concat()).unwrap();
            command.extend(&sender.chain[..8]);
            if ins != 0x82 {
                command.push(0);
            }
            command
        }

        fn authenticate(host: &mut Host, version: u8, keys: &[Vec<u8>; 3]) -> Sender {
            host.power_on();
            host.set_protocol(Protocol::T1 {
                ifsc: 32,
                ifsd: 32,
                nad: 0,
            });
            assert_eq!(host.transmit(&bytes("00a4040c06f056455354d0")), [0x90, 0]);
            let challenge = [0x43; 8];
            let init = [&[0x80, 0x50, version, 0, 8][..], &challenge, &[0]].concat();
            let reply = host.transmit(&init);
            assert_eq!(reply.len(), 31);

            // Independently construct the terminal side of the S8 exchange.
            let context = [challenge.as_slice(), &reply[13..21]].concat();
            let mut mac = vec![0; keys[1].len()];
            derive(&keys[1], 6, &mut mac, &context).unwrap();
            let mut proof = [0; 8];
            derive(&mac, 0, &mut proof, &context).unwrap();
            assert_eq!(&reply[..10], &[0; 10]);
            assert_eq!(&reply[11..13], &[3, 0]);
            assert_eq!(&reply[21..29], proof);
            derive(&mac, 1, &mut proof, &context).unwrap();
            let mut sender = Sender {
                version: reply[10],
                mac,
                chain: [0; 16],
            };
            assert_eq!(
                host.transmit(&protected(&mut sender, 0x82, 1, 0, &proof)),
                [0x90, 0]
            );
            sender
        }

        fn key_fields(version: u8, dek: &[u8], new_keys: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
            let mut fields = vec![version];
            let mut expected = vec![version];
            for key in new_keys {
                let width = key.len();
                let mut padded = key.clone();
                padded.resize(width.next_multiple_of(16), 0x5a);
                let encrypted = crypt(
                    cbc(dek.len()).unwrap(),
                    Mode::Encrypt,
                    dek,
                    Some(&[0; 16]),
                    &padded,
                )
                .unwrap();
                let kcv = crypt(
                    cbc(width).unwrap(),
                    Mode::Encrypt,
                    key,
                    Some(&[0; 16]),
                    &[1; 16],
                )
                .unwrap();
                fields.extend([0x88, 1 + encrypted.len() as u8, width as u8]);
                fields.extend(encrypted);
                fields.push(3);
                fields.extend(&kcv[..3]);
                expected.extend(&kcv[..3]);
            }
            expected.extend([0x90, 0]);
            (fields, expected)
        }

        fn provision_extra_mac(db: &rusqlite::Connection) {
            use crate::der::{next, wrap};
            let fixture = include_bytes!("../../../vesta-testkit/fixtures/security-domain.der");
            let mut sd = next(&mut fixture.as_slice(), 0xa6).unwrap().value;
            let header = next(&mut sd, 0xa0).unwrap().raw;
            let config = next(&mut sd, 0xa1).unwrap().raw;
            let mut list = next(&mut sd, 0xa2).unwrap().value;
            let mut records = list.to_vec();
            next(&mut list, 0x30).unwrap();
            let mut mac = next(&mut list, 0x30).unwrap().value.to_vec();
            let offset = mac.windows(3).position(|b| b == [0x83, 1, 0x30]).unwrap();
            mac[offset + 2] = 0x3d;
            records.extend(wrap(0x30, &mac));
            let updated = wrap(0xa6, &[header, config, &wrap(0xa2, &records)].concat());
            let mut upp: Vec<u8> = db
                .query_row("SELECT upp FROM profiles", [], |r| r.get(0))
                .unwrap();
            let at = upp
                .windows(fixture.len())
                .position(|pe| pe == fixture)
                .unwrap();
            upp.splice(at..at + fixture.len(), updated);
            db.execute("UPDATE profiles SET upp=?", [upp]).unwrap();
        }

        for (width, version, fixture) in [
            (16usize, 0x30, "VESTA-DOMAIN.der"),
            (24, 0x31, "VESTA-DOMAIN-192.der"),
            (32, 0x32, "VESTA-DOMAIN-256.der"),
        ] {
            let path = crate::restart_tests::ota_database("rotate-keys", fixture, None);
            let db = rusqlite::Connection::open(&path).unwrap();
            if width == 16 {
                provision_extra_mac(&db);
            }
            drop(db);
            let original = [0, 16, 32].map(|base| {
                (0..width)
                    .map(|i| base + (i % 16) as u8)
                    .collect::<Vec<_>>()
            });
            let replacement = original
                .each_ref()
                .map(|v| v.iter().map(|b| b ^ 0xa5).collect::<Vec<_>>());
            let (fields, expected) = key_fields(version, &original[2], &replacement);
            let mut host = Host::open(&path, None).unwrap();
            let mut sender = authenticate(&mut host, version, &original);
            let mut bad = fields.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, version, 0x81, &bad)),
                [0x69, 0x82]
            );
            host.db
                .execute_batch(
                    "CREATE TEMP TRIGGER reject_keys BEFORE INSERT ON scp03_keysets
                               BEGIN SELECT RAISE(ABORT,'injected'); END",
                )
                .unwrap();
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, version, 0x81, &fields)),
                [0x65, 0x81]
            );
            drop(host);
            let mut host = Host::open(&path, None).unwrap();
            let mut sender = authenticate(&mut host, version, &original);
            let command = protected(&mut sender, 0xd8, version, 0x81, &fields);
            let body = &command[5..command.len() - 1];
            let split = body.len() - 2;
            let first = [
                &[0x84, 0xd8, version | 0x80, 0x81, split as u8][..],
                &body[..split],
            ]
            .concat();
            let last = [&[0x84, 0xd8, version, 0x81, 2][..], &body[split..], &[0]].concat();
            assert_eq!(host.transmit(&first), [0x90, 0]);
            assert_eq!(host.transmit(&last), expected);
            drop(host);
            let mut host = Host::open(&path, None).unwrap();
            let mut sender = authenticate(&mut host, version, &replacement);
            let (enc, enc_reply) = key_fields(version, &replacement[2], &original[..1]);
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, version, 1, &enc)),
                enc_reply
            );
            let mut mixed = replacement.clone();
            mixed[0].clone_from(&original[0]);
            let mut sender = authenticate(&mut host, version, &mixed);
            let (pair, pair_reply) = key_fields(version, &mixed[2], &original[1..]);
            // The single-key indication cannot carry two keys.
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, version, 2, &pair)),
                [0x6a, 0x80]
            );
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, version, 0x82, &pair)),
                pair_reply
            );
            drop(host);
            let mut host = Host::open(&path, None).unwrap();
            let mut sender = authenticate(&mut host, version, &original);
            let added =
                [0x36, 0x58, 0x72].map(|byte| vec![byte; if width == 32 { 24 } else { 32 }]);
            let (fields, expected) = key_fields(0x3f, &original[2], &added);
            let initial_free = host.card.free_nvm_bytes;
            let initial_size = host.card.active_profile().unwrap().details.size;
            let charge = (added[0].len() * 3) as u32;
            host.card.free_nvm_bytes = charge - 1;
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, 0, 0x81, &fields)),
                [0x6a, 0x84]
            );
            host.card.free_nvm_bytes = initial_free;
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, 0, 0x81, &fields)),
                expected
            );
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, 0, 0x81, &fields)),
                [0x6a, 0x80]
            );
            assert_eq!(host.card.free_nvm_bytes, initial_free - charge);
            assert_eq!(
                host.card.active_profile().unwrap().details.size,
                initial_size + charge
            );
            let (occupied, _) = key_fields(version, &original[2], &added);
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, 0, 0x81, &occupied)),
                [0x6a, 0x80]
            );
            drop(host);
            let mut host = Host::open(&path, None).unwrap();
            authenticate(&mut host, version, &original);
            let mut sender = authenticate(&mut host, 0, &added);
            assert_eq!(sender.version, 0x3f);
            let directory = host.transmit(&protected(&mut sender, 0xca, 0, 0xe0, &[]));
            for id in 1..=3 {
                assert!(directory
                    .windows(6)
                    .any(|r| r == [0xc0, 4, id, 0x3f, 0x88, added[0].len() as u8]));
            }
            let (single, expected) = key_fields(0x3f, &added[2], &added[1..2]);
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, 0x3f, 2, &single)),
                expected
            );
            // Individual additions remain visible by identifier, but cannot authenticate
            // until all three slots have been installed in the same version.
            let (dek, expected) = key_fields(0x3e, &added[2], &original[2..]);
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, 0, 3, &dek)),
                expected
            );
            let (overlap, _) = key_fields(0x3e, &added[2], &original[1..]);
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, 0, 0x82, &overlap)),
                [0x6a, 0x80]
            );
            let (wrong_width, _) = key_fields(0x3e, &added[2], &added[..1]);
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, 0, 1, &wrong_width)),
                [0x6a, 0x80]
            );
            drop(host);
            let mut host = Host::open(&path, None).unwrap();
            assert_eq!(
                host.card.free_nvm_bytes,
                initial_free - charge - width as u32
            );
            assert_eq!(
                host.card.active_profile().unwrap().details.size,
                initial_size + charge + width as u32
            );
            let mut sender = authenticate(&mut host, 0x3f, &added);
            let directory = host.transmit(&protected(&mut sender, 0xca, 0, 0xe0, &[]));
            let slots: Vec<_> = directory
                .windows(6)
                .filter(|r| r[..2] == [0xc0, 4] && r[3..] == [0x3e, 0x88, width as u8])
                .map(|r| r[2])
                .collect();
            assert_eq!(slots, [3]);
            assert_eq!(
                host.transmit(&bytes("80503e0008000000000000000000")),
                [0x6a, 0x88]
            );
            let mut sender = authenticate(&mut host, 0x3f, &added);
            let (pair, expected) = key_fields(0x3e, &added[2], &original[..2]);
            host.db
                .execute_batch(
                    "CREATE TEMP TRIGGER reject_promotion BEFORE DELETE ON scp03_incomplete
                 BEGIN SELECT RAISE(ABORT,'injected'); END",
                )
                .unwrap();
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, 0, 0x81, &pair)),
                [0x65, 0x81]
            );
            drop(host);
            let mut host = Host::open(&path, None).unwrap();
            let mut sender = authenticate(&mut host, 0x3f, &added);
            assert_eq!(
                host.transmit(&protected(&mut sender, 0xd8, 0, 0x81, &pair)),
                expected
            );
            drop(host);
            let mut host = Host::open(&path, None).unwrap();
            let mut sender = authenticate(&mut host, 0x3e, &original);
            if width == 16 {
                let (enc, expected) = key_fields(0x3d, &original[2], &original[..1]);
                assert_eq!(
                    host.transmit(&protected(&mut sender, 0xd8, 0, 1, &enc)),
                    expected
                );
                // P1=0 cannot overwrite the Profile's MAC.
                let (mac, _) = key_fields(0x3d, &original[2], &original[1..2]);
                assert_eq!(
                    host.transmit(&protected(&mut sender, 0xd8, 0, 2, &mac)),
                    [0x6a, 0x80]
                );
                let directory = host.transmit(&protected(&mut sender, 0xca, 0, 0xe0, &[]));
                let mut slots = directory
                    .windows(6)
                    .filter(|r| r[..2] == [0xc0, 4] && r[3..] == [0x3d, 0x88, 16])
                    .map(|r| r[2])
                    .collect::<Vec<_>>();
                slots.sort_unstable();
                assert_eq!(slots, [1, 2]);
                drop(host);
                host = Host::open(&path, None).unwrap();
                sender = authenticate(&mut host, 0x3e, &original);
                let (dek, expected) = key_fields(0x3d, &original[2], &original[2..]);
                assert_eq!(
                    host.transmit(&protected(&mut sender, 0xd8, 0, 3, &dek)),
                    expected
                );
                drop(host);
                host = Host::open(&path, None).unwrap();
                authenticate(&mut host, 0x3d, &original);
            }
            drop(host);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn saip_domain_uses_its_own_keys_and_channel_for_get_status() {
        use vesta_card::{Card, CardProfile, ProfileDetails};
        struct Fixed;
        impl vesta_card::RspBackend for Fixed {
            fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>> {
                Err(Sw::UNKNOWN)
            }
        }

        impl vesta_card::SecurityDomainBackend for Fixed {
            fn start_ara(
                &mut self,
                _: &[u8; 10],
                challenge: &[u8],
            ) -> Result<(vesta_card::AraSession, Vec<u8>)> {
                let keys = [0, 16, 32].map(|base| (base..base + 16).collect::<Vec<_>>());
                self.start_domain_scp03(
                    None,
                    0x30,
                    keys.each_ref().map(Vec::as_slice),
                    challenge,
                    0,
                )
            }
            fn start_domain_scp03(
                &mut self,
                _: Option<(&[u8; 10], &[u8])>,
                version: u8,
                keys: [&[u8]; 3],
                challenge: &[u8],
                option: u8,
            ) -> Result<(vesta_card::AraSession, Vec<u8>)> {
                let (session, reply) = Session::with_option_and_challenge(
                    version,
                    keys,
                    challenge,
                    &[0x30, 0x76, 0x0c, 0xd2, 0xc4, 0x7c, 0x1d, 0xd3],
                    option,
                )?;
                Ok((Box::new(session), reply))
            }
        }

        impl vesta_card::MessagingBackend for Fixed {}

        impl vesta_card::CsimBackend for Fixed {}

        impl vesta_card::NetworkBackend for Fixed {}

        impl vesta_card::CardBackend for Fixed {}
        let archive = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip",
        );
        let base = std::process::Command::new("unzip")
            .arg("-p")
            .arg(archive)
            .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
            .output()
            .unwrap();
        assert!(base.status.success());
        let mut upp = base.stdout;
        let end = upp.split_off(upp.len() - 9);
        upp.extend(include_bytes!(
            "../../../vesta-testkit/fixtures/security-domain.der"
        ));
        upp.extend(end);
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        card.add_profile(CardProfile {
            image: vesta_profile::install(&upp).unwrap(),
            details: ProfileDetails {
                ara: Some(vesta_card::AraRules::parse(&[], [0; 8]).unwrap()),
                ..ProfileDetails::default()
            },
            isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
            name: Some(String::new()),
            provider: Some(String::new()),
            class: 2,
            enabled: true,
            nickname: String::new(),
        })
        .unwrap();
        card.power_on();
        card.set_transport(vesta_profile::ApduTransport::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        });
        let mut channel = |apdu: &str| card.transmit_with(&bytes(apdu), &mut Fixed);
        // Published TS.48 MNO-SD allows SCP80 only.
        assert_eq!(channel("00a4040c08a000000151000000"), bytes("9000"));
        assert_eq!(channel("80503000088e1552d0513c60f300"), bytes("6a88"));
        assert_eq!(channel("00a4040c06f056455354d0"), bytes("9000"));
        assert_eq!(channel("0070000001"), bytes("019000"));
        assert_eq!(channel("01a4040c06f056455354d0"), bytes("9000"));
        assert_eq!(channel("80f24002024f0000"), bytes("6982"));
        // GP D-4 requires Le=00 on a complete INITIALIZE UPDATE APDU.
        for init in ["80503000088e1552d0513c60f3", "80503000088e1552d0513c60f301"] {
            assert_eq!(channel(init), bytes("6700"));
        }
        // Independent pySim SCP03 C-MAC and C-ENC test vectors.
        for (auth, query) in [
            (
                "8482010010fd4721a14d9b07007930c53a1fe6b2fb",
                "84f240020a4f0007f04f653d59ce3c00",
            ),
            (
                "8482030010fd4721a14d9b07003c451d2f8ae6bb21",
                "84f24002189b9e72965591c792c76891c2de262313a825f8fe04a6851400",
            ),
        ] {
            assert_eq!(
                channel("80503000088e1552d0513c60f300"),
                bytes("0000000000000000000030030030760cd2c47c1dd395065fe5ead8a9d79000")
            );
            assert_eq!(channel(&auth.replacen("84", "85", 1)), bytes("6982"));
            assert_eq!(channel(&format!("{auth}00")), bytes("6700"));
            assert_eq!(channel("80503000088e1552d0513c60f300").len(), 31);
            assert_eq!(channel(auth), bytes("9000"));
            assert_eq!(channel(&query.replacen("84", "85", 1)), bytes("6982"));
            assert_eq!(
                channel(query),
                bytes("e3154f06f056455354d09f70010fc503808000ea0280009000")
            );
            assert_eq!(channel(query), bytes("6982"));
            // A security error ends protected traffic until a fresh initiation or selection.
            assert_eq!(channel("80ca006600"), bytes("6982"));
        }
        // Same public pySim key set and challenges above, P1=00 checked with OpenSSL CMAC.
        let auth = "8482000010fd4721a14d9b0700aae81761c444fe2f";
        for (select, read, public_response) in [
            ("00a4040c06f056455354d0", "00ca00d300", "809000"),
            ("00a4040c09a00000015141434c00", "80caff4000", "ff40009000"),
        ] {
            assert_eq!(channel(select), bytes("9000"));
            assert_eq!(channel("80503000088e1552d0513c60f300").len(), 31);
            assert_eq!(channel(auth), bytes("9000"));
            assert_eq!(channel(read), bytes(public_response));
            assert_eq!(channel(read), bytes(public_response));
            if read == "00ca00d300" {
                assert_eq!(channel("80ca008500"), bytes("6982"));
            }
            assert_eq!(channel("80e2900002f100"), bytes("6982"));
            assert_eq!(channel(read), bytes(public_response));
        }
        assert_eq!(channel("80503000088e1552d0513c60f300").len(), 31);
        assert_eq!(
            channel("8482010010fd4721a14d9b07007930c53a1fe6b2fb"),
            bytes("9000")
        );
        assert_eq!(channel("80caff4000"), bytes("6982"));
        assert_eq!(channel("80caff4000"), bytes("6982"));
        assert_eq!(channel("00a4040c09a00000015141434c00"), bytes("9000"));
        assert_eq!(channel("80caff4000"), bytes("ff40009000"));
    }
}

#[cfg(test)]
mod applet_tests;
