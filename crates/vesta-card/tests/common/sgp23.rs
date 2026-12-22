//! SGP.23-1 Annex C single-port initialization and case-4 STORE DATA.
use vesta_card::{Card, ISDR};

pub fn initialize_isdr(card: &mut Card) -> u8 {
    assert!(!card.power_on().is_empty());
    let fcp = card.transmit(&[0, 0xa4, 0, 4, 2, 0x3f, 0, 0]);
    assert!(matches!(fcp.as_slice(), [0x62, .., 0x90, 0]));
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 7, 0xa9, 5, 0x81, 0, 0x83, 1, 7]),
        [0x90, 0]
    );
    let profile = [
        0x80, 0x10, 0, 0, 32, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x9d, 0, 0xdf, 0xbf, 0, 0, 0x1f, 0xe2,
        0, 0, 0, 0xc7, 0xeb, 0, 0, 0, 1, 0x68, 0, 0x50, 0, 0, 0, 0, 0, 2, 0,
    ];
    assert_eq!(card.transmit(&profile), [0x90, 0]);
    let opened = card.transmit(&[0, 0x70, 0, 0, 1]);
    let &[channel @ 1..=3, 0x90, 0] = opened.as_slice() else {
        panic!("unexpected first supplementary channel response: {opened:02x?}");
    };
    let mut select = vec![channel, 0xa4, 4, 0, ISDR.len() as u8];
    select.extend(ISDR);
    select.push(0);
    assert!(card.transmit(&select).ends_with(&[0x90, 0]));
    channel
}

pub fn store_data(card: &mut Card, channel: u8, request: &[u8]) -> Vec<u8> {
    let mut command = vec![
        0x80 | channel,
        0xe2,
        0x91,
        0,
        request.len().try_into().unwrap(),
    ];
    command.extend_from_slice(request);
    command.push(0);
    card.transmit(&command)
}
