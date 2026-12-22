//! TS 51.017 §6.6.4.1.4, TPR_SIM_CMD_SC_SW.
use super::{card_with, native_lab_image, CLASSIC_VERIFY_CHV1};

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn status_words_in_command_sequence() {
    let mut card = card_with(native_lab_image());
    let mut enable = CLASSIC_VERIFY_CHV1;
    enable[1] = 0x28;
    let ok = [0x90, 0];
    assert_eq!(card.transmit(&enable), ok);
    card.reset_port();
    assert_eq!(card.transmit(&CLASSIC_VERIFY_CHV1), ok);
    let select = |hi, lo| [0xa0, 0xa4, 0, 0, 2, hi, lo];
    assert_eq!(card.transmit(&select(0x7f, 0x20)), [0x9f, 22]);
    let fci = card.transmit(&[0xa0, 0xc0, 0, 0, 22]);
    assert_eq!(fci.len(), 24);
    assert_eq!(fci.last_chunk(), Some(&ok));
    let read = [0xa0, 0xb0, 0, 0, 1];
    assert_eq!(card.transmit(&read), [0x94, 0]);
    assert_eq!(card.transmit(&select(0x7f, 0x10)), [0x9f, 22]);
    assert_eq!(card.transmit(&select(0x6f, 0x3a)), [0x9f, 15]);
    let update = |mode, byte| {
        let mut command = vec![0xa0, 0xdc, 0, mode, 28];
        command.extend([byte; 28]);
        command
    };
    assert_eq!(card.transmit(&update(3, 0xe1)), ok);
    assert_eq!(card.transmit(&update(2, 0xe2)), [0x94, 2]);
    assert_eq!(card.transmit(&read), [0x94, 8]);
    let mut wrong = CLASSIC_VERIFY_CHV1;
    wrong[5] = b'1';
    assert_eq!(card.transmit(&wrong), [0x98, 4]);
    assert_eq!(card.transmit(&enable), [0x98, 8]);
    assert_eq!(card.transmit(&wrong), [0x98, 4]);
    assert_eq!(card.transmit(&wrong), [0x98, 0x40]);
    let short = card.transmit(&[0xa0, 0xdc, 1, 4, 1, 0xe3]);
    assert!(
        matches!(short.as_slice(), [0x67, _] | [0x98, 4]),
        "{short:02X?}"
    );
    let mode = card.transmit(&update(0x44, 0xe4));
    assert!(
        matches!(mode.as_slice(), [0x6b, 0] | [0x98, 4]),
        "{mode:02X?}"
    );
    assert_eq!(card.transmit(&[0xa0, 0x1e, 0, 0, 0]), [0x6d, 0]);
    let empty = card.transmit(&[0xa0, 0xc0, 0, 0, 0]);
    assert!(matches!(empty.as_slice(), [0x6f, _]), "{empty:02X?}");
}
