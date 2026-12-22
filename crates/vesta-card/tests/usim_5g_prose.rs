//! TS 31.102 §4.4.13. The derived orders advertise all five 5G ProSe policies.
#[allow(dead_code)]
mod common;
#[path = "common/file_control.rs"]
mod file_control;

const OK: [u8; 2] = [0x90, 0];
const DENIED: [u8; 2] = [0x69, 0x82];
const PIN: [u8; 13] = *b"\x00\x20\x00\x01\x080000\xff\xff\xff\xff";
const ADM: &[u8; 13] = b"\x00\x20\x00\x0a\x0855555555";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
#[ignore = "requires the generated SNPN-PROSE and USIM33 orders"]
fn five_policies_survive_reset_and_require_pin_for_read_and_adm_for_update() {
    let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let trace = include_str!("../../vesta-testkit/fixtures/5g-prose-policy.apdus");
    for order in ["SNPN-PROSE", "USIM33"] {
        let package = std::fs::read(lab.join(format!("smdpp-data/upp/VESTA-{order}.der"))).unwrap();
        let image = vesta_profile::install(&package).unwrap();
        let aid = image
            .application_aids()
            .find(|a| a.starts_with(vesta_profile::IMSI_USIM_PREFIX))
            .unwrap();
        let mut select = vec![0, 0xa4, 4, 12, aid.len().try_into().unwrap()];
        select.extend(aid);
        let mut card = common::card_with_image(image);
        assert_eq!(card.transmit(&select), OK);
        let mut enable = PIN;
        enable[1] = 0x28;
        assert_eq!(card.transmit(&enable), OK);
        for _ in 0..2 {
            card.reset_port();
            assert_eq!(card.transmit(&select), OK);
            assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x5f, 0xf0]), OK);
            for sfi in 1..=6 {
                assert_eq!(card.transmit(&[0, 0xb0, 0x80 + sfi, 0, 1]), DENIED);
            }
            assert_eq!(card.transmit(&PIN), OK);
            assert_eq!(card.transmit(&select), OK);
            assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x38]), OK);
            assert_eq!(card.transmit(&[0, 0xb0, 0, 17, 1])[0] & 4, 4);
            assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x5f, 0xf0]), OK);
            assert_eq!(card.transmit(&[0, 0xb0, 0x81, 0, 1]), [0x1f, 0x90, 0]);
            assert_eq!(card.transmit(&[0, 0xd6, 0x81, 0, 1, 0x1f]), DENIED);
            for line in trace.lines().filter(|line| !line.starts_with('#')) {
                let (cmd, expected) = line.split_once(' ').unwrap();
                let cmd = hex(cmd);
                let sfi = cmd[2] & 31;
                let fcp = card.transmit(&[0, 0xa4, 0, 4, 2, 0x4f, sfi, 0]);
                let fields = file_control::fields(&fcp);
                assert_eq!(fields[&0x82], [0x41, 0x21]);
                assert_eq!(fields[&0x80], [0, cmd[4]]);
                assert_eq!(fields[&0x88], [sfi << 3]);
                assert_eq!(card.transmit(&cmd), hex(expected));
                assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0xa0]), DENIED);
                assert_eq!(card.transmit(&[0, 4, 0, 0]), DENIED);
            }
            assert_eq!(card.transmit(ADM), OK);
            for sfi in 2..=6 {
                assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x4f, sfi]), OK);
                assert_eq!(card.transmit(&[0, 4, 0, 0]), OK);
                assert_eq!(card.transmit(&[0, 0x44, 0, 0]), OK);
                assert_eq!(card.transmit(&[0, 0xd6, 0x80 + sfi, 0, 1, 0xa0]), OK);
            }
        }
    }
}
