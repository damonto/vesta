//! TS 31.103 §§5.2.10 and 7.1.2.2. The issuer supplies the ISIM credential.
use super::{common, lab_order, select_application, VERIFY_PIN};
use vesta_card::{CardProfile, IsimDigestResponse, Sw};

const REALM: &[u8] = b"ims.example";
const NONCE: &[u8] = b"server-challenge";
const CNONCE: &[u8] = b"client-challenge";
const RESPONSE: &[u8] = b"0123456789abcdef0123456789abcdef";
const SESSION_KEY: &[u8] = &[0x5a; 16];

struct Issuer {
    isim: Vec<u8>,
    digest_calls: usize,
    usim_calls: usize,
    oversized_key: bool,
}

impl vesta_card::RspBackend for Issuer {
    fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, Sw> {
        unreachable!()
    }
}

impl vesta_card::SecurityDomainBackend for Issuer {}

impl vesta_card::MessagingBackend for Issuer {}

impl vesta_card::CsimBackend for Issuer {}

impl vesta_card::NetworkBackend for Issuer {
    fn authenticate_isim_digest(
        &mut self,
        _: &CardProfile,
        aid: &[u8],
        realm: &[u8],
        nonce: &[u8],
        cnonce: &[u8],
    ) -> Result<IsimDigestResponse, Sw> {
        assert_eq!(aid, self.isim);
        assert_eq!((realm, nonce, cnonce), (REALM, NONCE, CNONCE));
        self.digest_calls += 1;
        Ok(IsimDigestResponse {
            response: RESPONSE.into(),
            session_key: if self.oversized_key {
                vec![0; 256]
            } else {
                SESSION_KEY.into()
            },
        })
    }

    fn authenticate_naa(
        &mut self,
        _: &CardProfile,
        aid: &[u8],
        context: u8,
        _: &[u8],
    ) -> Result<Vec<u8>, Sw> {
        assert!(vesta_profile::is_usim_aid(aid));
        assert_eq!(context, 0x82);
        self.usim_calls += 1;
        Err(Sw::DATA)
    }
}

impl vesta_card::CardBackend for Issuer {}

fn command(data: &[u8]) -> Vec<u8> {
    let mut apdu = vec![0, 0x88, 0, 0x82, data.len().try_into().unwrap()];
    apdu.extend_from_slice(data);
    apdu.push(0);
    apdu
}

fn challenge() -> Vec<u8> {
    let mut data = Vec::new();
    for field in [REALM, NONCE, CNONCE] {
        data.push(field.len().try_into().unwrap());
        data.extend_from_slice(field);
    }
    data
}

fn success_response() -> Vec<u8> {
    let mut expected = vec![0xdb, RESPONSE.len() as u8];
    expected.extend_from_slice(RESPONSE);
    expected.push(SESSION_KEY.len() as u8);
    expected.extend_from_slice(SESSION_KEY);
    expected.extend([0x90, 0]);
    expected
}

#[test]
fn digest_uses_the_selected_isim_subscription_and_short_length_fields() {
    let data = challenge();
    let request = command(&data);
    for enabled in [false, true] {
        let mut isim = Vec::new();
        let mut usim = Vec::new();
        let mut card = common::card_with_usim(|image, path| {
            usim = image.directory(path).unwrap().application.clone();
            isim = image
                .application_aids()
                .find(|aid| aid.starts_with(vesta_profile::ISIM_PREFIX))
                .unwrap()
                .to_vec();
            let path = image.adf(&isim).unwrap().path.clone();
            let table = image.contents_mut(&path, 0x6f07).unwrap();
            table[0] = (table[0] & !4) | (u8::from(enabled) << 2);
        });
        let select_isim = select_application(&isim);
        let mut issuer = Issuer {
            isim,
            digest_calls: 0,
            usim_calls: 0,
            oversized_key: false,
        };
        assert_eq!(card.transmit(&select_isim), [0x90, 0]);
        let mut enable_pin = VERIFY_PIN;
        enable_pin[1] = 0x28;
        assert_eq!(card.transmit(&enable_pin), [0x90, 0]);
        card.reset_port();
        assert_eq!(card.transmit(&select_isim), [0x90, 0]);
        let status = if enabled { [0x69, 0x82] } else { [0x98, 0x64] };
        assert_eq!(card.transmit_with(&request, &mut issuer), status);
        assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
        if enabled {
            let mut trailing = data.clone();
            trailing.push(0);
            for bad in [&data[..1], &data[..data.len() - 1], &trailing] {
                assert_eq!(card.transmit_with(&command(bad), &mut issuer), [0x67, 0]);
            }
            assert_eq!(card.transmit(&request), [0x98, 0x64]); // no credential provider
            assert_eq!(issuer.digest_calls, 0);
            assert_eq!(
                card.transmit_with(&request, &mut issuer),
                success_response()
            );
            issuer.oversized_key = true;
            assert_eq!(card.transmit_with(&request, &mut issuer), [0x67, 0]);
            assert_eq!(issuer.digest_calls, 2);
        } else {
            assert_eq!(card.transmit_with(&request, &mut issuer), [0x98, 0x64]);
            assert_eq!(issuer.digest_calls, 0);
        }
        assert_eq!(issuer.usim_calls, 0);
        assert_eq!(card.transmit(&select_application(&usim)), [0x90, 0]);
        assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
        assert_eq!(card.transmit_with(&request, &mut issuer), [0x6a, 0x80]);
        assert_eq!(issuer.usim_calls, 1);
    }
}

#[test]
#[ignore = "requires TS.48 orders from prepare-lab.py"]
fn installed_digest_subscription_dispatches_only_when_advertised() {
    let request = command(&challenge());
    for (order, enabled) in [("VESTA.der", false), ("VESTA-ISIM-DIGEST.der", true)] {
        let image = lab_order(order);
        let isim = image
            .application_aids()
            .find(|aid| aid.starts_with(vesta_profile::ISIM_PREFIX))
            .unwrap()
            .to_vec();
        let select = select_application(&isim);
        let mut card = common::card_with_image(image);
        let mut issuer = Issuer {
            isim,
            digest_calls: 0,
            usim_calls: 0,
            oversized_key: false,
        };
        assert_eq!(card.transmit(&select), [0x90, 0]);
        let mut enable_pin = VERIFY_PIN;
        enable_pin[1] = 0x28;
        assert_eq!(card.transmit(&enable_pin), [0x90, 0]);
        card.reset_port();
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(card.transmit(&VERIFY_PIN), [0x90, 0]);
        let ist = card.transmit(&[0, 0xb0, 0x87, 0, 1]);
        let bits = ist.strip_suffix(&[0x90, 0]).unwrap();
        assert_eq!(bits.len(), 1);
        assert_eq!(bits[0] & 4 != 0, enabled, "{order}");
        let response = card.transmit_with(&request, &mut issuer);
        if enabled {
            assert_eq!(response, success_response());
        } else {
            assert_eq!(response, [0x98, 0x64]);
        }
        assert_eq!(issuer.digest_calls, usize::from(enabled));
    }
}
