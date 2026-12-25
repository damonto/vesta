use super::*;

fn select(ch: u8) -> Vec<u8> {
    let mut cmd = vec![ch, 0xa4, 4, 0, 16];
    cmd.extend_from_slice(&ISDR);
    cmd.push(0);
    cmd
}

#[test]
fn activation_and_scoped_channels() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    assert_eq!(card.transmit(&select(0)), [0x69, 0x85]);
    assert_eq!(card.power_on()[1..].iter().fold(0u8, |a, b| a ^ b), 0);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&select(1))[0], 0x6f);
    assert_eq!(card.transmit(&select(0)), [0x69, 0x85]);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    assert_eq!(card.transmit(&select(1)), [0x68, 0x81]);
    assert_eq!(card.transmit(&select(0))[0], 0x6f);
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x22, 0, 0]),
        [0x69, 0x85]
    );
}

#[test]
fn native_open_requires_uicc_assignment() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.power_on();
    assert_eq!(card.transmit(&[0, 0x70, 0, 1]), [0x6a, 0x86]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 2]), [0x6a, 0x86]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
}

#[test]
fn fetch_can_be_retried_after_wrong_length() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.power_on();
    let mut capability = vec![0x80, 0x10, 0, 0, 34];
    capability.extend_from_slice(&[0; 34]);
    capability[7] = 0x80;
    capability[38] = 0x20;
    assert_eq!(card.transmit(&capability), [0x90, 0]);
    card.port.refresh_qualifier = card.port.terminal_refresh().unwrap();
    card.port.refresh = Some(([0; 10], true));
    assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 1]), [0x6c, 11]);
    let reply = card.transmit(&[0x80, 0x12, 0, 0, 11]);
    assert_eq!(
        reply,
        [0xd0, 9, 0x81, 3, 1, 1, 9, 0x82, 2, 0x81, 0x82, 0x90, 0]
    );
    let unsuccessful = [
        0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 1, 9, 0x82, 2, 0x82, 0x81, 0x83, 1, 0x30,
    ];
    assert_eq!(card.transmit(&unsuccessful), [0x90, 0]);
    assert!(card.port.refresh.is_none());
}

#[test]
fn segmented_get_eid_and_malformed_commands() {
    let mut card = Card::new(crate::Eid::EXAMPLE);
    card.power_on();
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    card.transmit(&select(0));
    let block = [0x80, 0xe2, 0x11, 0, 3, 0xbf, 0x3e, 3, 0];
    // DER rejects EOC and a high-tag-number identifier for tag 30.
    for data in [&[0x00, 0x00][..], &[0x20, 0x00], &[0xbf, 0x1e, 0]] {
        let mut command = vec![0x80, 0xe2, 0x91, 0, data.len() as u8];
        command.extend_from_slice(data);
        command.push(0);
        assert_eq!(card.transmit(&command), [0x6a, 0x80]);
    }
    // The first block ends inside the command tag. After reassembly the
    // unknown tag is valid only if its value length is complete.
    for (length, expected) in [(0, [0x6a, 0x88]), (0x81, [0x6a, 0x80])] {
        assert_eq!(
            card.transmit(&[0x80, 0xe2, 0x11, 0, 2, 0xbf, 0x81, 0]),
            [0x90, 0]
        );
        assert_eq!(
            card.transmit(&[0x80, 0xe2, 0x91, 1, 2, 1, length, 0]),
            expected
        );
    }
    assert_eq!(card.transmit(&block), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0xe2, 0x91, 2, 3, 0x5c, 1, 0x5a, 0]),
        [0x6a, 0x86]
    );
    assert_eq!(card.transmit(&block), [0x90, 0]);
    let r = card.transmit(&[0x80, 0xe2, 0x91, 1, 3, 0x5c, 1, 0x5a, 2]);
    assert_eq!(r, [0xbf, 0x3e, 0x61, 19]);
    let mut tail = vec![18, 0x5a, 16];
    tail.extend_from_slice(&Eid::EXAMPLE.into_bytes());
    tail.extend_from_slice(&[0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 0]), [0x6c, 19]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 19]), tail);
    assert_eq!(
        card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x2d, 0, 0]),
        [0xbf, 0x2d, 2, 0xa0, 0, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0x80, 0xe2, 0x91, 0, 3, 0xbf, 0x2d, 0x80, 0]),
        [0x6a, 0x80]
    );
    assert_eq!(card.transmit(&[0, 0xa4, 4, 0, 0, 0]), [0x67, 0]);
}
