//! SCP80 command and proof of receipt for SMS (TS 31.115) and CAT-TP (TS 102 225 §6).
//! Header access is for routing only. Only Verified exposes the command data.
pub(crate) mod keys;
use openssl::symm::{Cipher, Mode};
use vesta_card::{Result, Sw};
use vesta_profile::security_domain::SecurityDomain;
pub(crate) use vesta_scp::scp80::{SecuredCommand, Verified, REPORT_LIMIT};
fn tdes(key: &[u8], encrypt: bool, data: &[u8]) -> Result<Vec<u8>> {
    crate::scp::bsp::crypt(
        Cipher::des_ede3_cbc(),
        if encrypt {
            Mode::Encrypt
        } else {
            Mode::Decrypt
        },
        key,
        Some(&[0; 8]),
        data,
    )
}
pub fn authenticate_target<'d>(
    command: &SecuredCommand<'_>,
    db: &rusqlite::Connection,
    profile: &'d vesta_card::CardProfile,
    target: vesta_card::OtaTarget<'d>,
    backend: &mut dyn vesta_card::CardBackend,
) -> Result<(SecurityDomain<'d>, Verified)> {
    command.authenticate_target(
        |domain| authenticate_with_body(command, db, &profile.wire_iccid(), domain, |_| ()),
        profile,
        target,
        backend,
    )
}
pub fn authenticate_with_body(
    command: &SecuredCommand<'_>,
    db: &rusqlite::Connection,
    iccid: &[u8; 10],
    domain: &SecurityDomain<'_>,
    verified_body: impl FnOnce(&[u8]),
) -> Result<Verified> {
    let version = command.version();
    let stored = keys::TransportKeys::load(db, iccid, domain.aid, version)?;
    let keys = stored.transport(domain, version).map_err(|err| {
        if err == Sw::UNKNOWN {
            Sw(0x6982)
        } else {
            err
        }
    })?;
    command.open_with(keys, tdes, verified_body)
}
#[cfg(test)]
mod tests {
    use super::*;
    use vesta_profile::security_domain::{Scp80Key, Scp80Keyset};
    enum Bearer {
        Sms,
        CatTp,
    }
    trait Open {
        fn open(&self, keys: Scp80Keyset<'_>) -> Result<Verified>;
    }
    impl Open for SecuredCommand<'_> {
        fn open(&self, keys: Scp80Keyset<'_>) -> Result<Verified> {
            self.open_with(keys, tdes, |_| ())
        }
    }

    #[test]
    fn receipt_modes_follow_the_authenticated_request_and_bearer() {
        // pySim OtaDialectSms and OtaDialectCatTp, TS 102 225 §§5.1.1, 5.2.
        let enc: Vec<_> = (0..16).collect();
        let mac: Vec<_> = (16..32).collect();
        for (bearer, command, submit, status, receipt) in [
            (Bearer::Sms, "0028151e211212b000116a5ebb2e08d7126a65b2adc0394969e47d8516fc8b590ba95009e7170fae3960", true, 0,
             "02710000100ab0001101020304050000019000aabb"),
            (Bearer::Sms, "001b1512e11212b00011010203040500dbdb6af1989da62300b0000002", true, 0,
             "02710000100ab0001101020304050000019000aabb"),
            (Bearer::CatTp, "0128151e311212b0001133d46374fce97d9c553c07770793072d28cd1b869a7f9342fc29b0ef68d56028", false, 0,
             "02140ab00011ace8ee9023fcf8aa65338970d63d746e"),
            (Bearer::Sms, "0028151e201212b000116a1b04b1315c4faa3d3ca6b18a56184c2fe9a161d7a01834782ef51b1cb0c56f", false, 2, ""),
            (Bearer::CatTp, "0128151e021212b00011ca91ebff5fca3e53c88a3d9c8f9a1b83fc70dd388027d8564585647b6193d606", false, 2,
             "020b0ab0001101020304050002"),
        ] {
            let packet = crate::cli::parse_hex_octets(command).unwrap();
            let command = match bearer {
                Bearer::Sms => SecuredCommand::sms(&packet),
                Bearer::CatTp => SecuredCommand::cat_tp(&packet),
            }.unwrap();
            assert_eq!(command.submit_receipt(), submit);
            let verified = command.open(Scp80Keyset {
                cipher: Some(Scp80Key { bytes: &enc, aes: true, mac_len: 8 }),
                integrity: Scp80Key { bytes: &mac, aes: true, mac_len: 8 },
                initial_counter: 0,
            }).unwrap();
            assert_eq!(verified.response_header_len(), 10);
            let data: &[u8] = if status == 0 { &[1, 0x90, 0, 0xaa, 0xbb] } else { &[] };
            let response = verified.receipt(status, data).unwrap();
            assert_eq!(response, crate::cli::parse_hex_octets(receipt).unwrap());
            if status != 0 {
                assert!(verified.receipt(0, &[]).unwrap().is_empty());
            }
        }
    }

    #[test]
    fn three_key_tdes_and_aes_192_256_with_four_byte_cc() {
        // Independent PyCryptodome CBC/CMAC vectors for strict CNTR without PoR.
        for (width, aes, vector) in [
            (24, false, "0020151e001919b00011527f2cf5f1875e61003b34090943bf9454926004e13dc29f"),
            (24, true, "0028111e001212b00011de088f933c619dfcbf658af7d48bf0024f8d6ef5b4b603065c0feb7a0094a0cf"),
            (32, true, "0028111e001212b00011e23a376c033427288f63eb390e419a9c8676cf18c58d5c591944d14380f5168f"),
        ] {
            let enc: Vec<_> = (0..width).collect();
            let mac: Vec<_> = (32..32 + width).collect();
            let packet = crate::cli::parse_hex_octets(vector).unwrap();
            let command = SecuredCommand::sms(&packet).unwrap().open(Scp80Keyset {
                cipher: Some(Scp80Key { bytes: &enc, aes, mac_len: 8 }),
                integrity: Scp80Key { bytes: &mac, aes, mac_len: if aes { 4 } else { 8 } },
                initial_counter: 0,
            }).unwrap();
            assert!(command.strict_counter);
            assert_eq!(command.counter, 0x0a00000001);
            assert_eq!(&*command.data, &[0, 0xa4, 0, 12, 2, 0x3f, 0]);
            assert!(command.receipt(0, &[]).unwrap().is_empty());
        }
    }

    // pySim OtaDialectSms.encode_cmd and decode_resp, normal READ BINARY.
    // Unciphered command vectors include the TS 31.115 CPL on the wire.
    #[test]
    fn pysim_command_and_delivery_report_vectors() {
        let enc: Vec<_> = (0..16).collect();
        let mac: Vec<_> = (16..32).collect();
        for (aes, command, receipt) in [
            (false, "001b1512091515b0001101020304050005c36cba652ed76f00b0000002",
             "027100001812b00011010203040500001d5c31209d1798b0019000aabb"),
            (false, "00201516191515b00011e9151aa85e2feb7e9b4a9fa9b6219482368021d59c75ba18",
             "027100001c12b00011ef040c572fe8181d70c2c20e035f06430a3d260f9e8c27e0"),
            (true, "001b1512091212b00011010203040500cb66568cf9da3ab100b0000002",
             "027100001812b0001101020304050000449c1ee2b65951d4019000aabb"),
            (true, "00281516191212b00011ec871034edaf4606ff36e4863d23e16a07a0798eefbe672d01851e61b8aeebf8",
             "027100002412b00011f76036c6f90c4a145fc5e3305e78fa73ed60619c00f91e64d5ed7d381e9fab9d"),
        ] {
            let keys = || Scp80Keyset {
                cipher: Some(Scp80Key { bytes: &enc, aes, mac_len: 8 }),
                integrity: Scp80Key { bytes: &mac, aes, mac_len: 8 },
                initial_counter: 17,
            };
            let mut input = crate::cli::parse_hex_octets(command).unwrap();
            let frame = SecuredCommand::sms(&input).unwrap();
            assert_eq!(frame.tar(), [0xb0, 0, 0x11]);
            assert_eq!(frame.version(), 1);
            let checked = frame.open(keys()).unwrap();
            assert_eq!(checked.counter, 0x0102030405);
            assert_eq!(checked.initial_counter, 17);
            assert!(!checked.strict_counter);
            assert_eq!(&*checked.data, &[0, 0xb0, 0, 0, 2]);
            assert_eq!(
                checked.receipt(0, &[1, 0x90, 0, 0xaa, 0xbb]).unwrap(),
                crate::cli::parse_hex_octets(receipt).unwrap(),
            );
            let max = checked.max_response_data(REPORT_LIMIT);
            assert!(checked.receipt(0, &vec![0; max]).unwrap().len() <= REPORT_LIMIT);
            assert!(checked.receipt(0, &vec![0; max + 1]).unwrap().len() > REPORT_LIMIT);
            input[9] ^= 1;
            assert!(SecuredCommand::sms(&input).unwrap().open(keys()).is_err());
        }
    }
}
