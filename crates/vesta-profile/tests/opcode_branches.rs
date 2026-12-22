use std::{path::Path, process::Command};
use vesta_profile::install;

#[test]
fn installed_cap_compares_signed_values_and_references_and_returns_from_shared_subroutine() {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let output = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(output.status.success());
    let mut upp = output.stdout;
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../vesta-testkit/fixtures/javacard/branch-opcodes.der"
    ));
    upp.extend(end);
    let image = install(&upp).unwrap();
    let [app] = image.applets.as_slice() else {
        panic!("expected one branch opcode applet")
    };

    assert_eq!(app.process(&[0, 0xa4, 4, 0], true), Ok(Vec::new()));

    for x in [i8::MIN, -1, 0, 1, i8::MAX] {
        for y in [i8::MIN, -1, 0, 1, i8::MAX] {
            let response = app
                .process(&[0x80, 0x51, x as u8, y as u8, 19], false)
                .unwrap();
            let compared = [
                x == 0,
                x != 0,
                x < 0,
                x >= 0,
                x > 0,
                x <= 0,
                x == y,
                x != y,
                x < y,
                x >= y,
                x > y,
                x <= y,
                x > y, // short branch offset
                x == 0,
                x != 0,
                x != 0,
                x == 0, // null and buffer identity
            ];
            let mut expected = compared.map(u8::from).to_vec();
            expected.push(5 - 2); // swap_x followed by pop2
            expected.push((1 + 1) * 2 + 1); // both jsr sites incremented
            assert_eq!(response, expected, "signed inputs ({x}, {y})");
        }
    }
}
