pub fn retrieve(card: &mut vesta_card::Card, sfi: u8, tag: u8, xml: &[u8]) -> Vec<u8> {
    let mut response = card.transmit(&[0x80, 0xcb, 0, 0x80 | sfi, 1, tag, 0]);
    let mut object = Vec::new();
    loop {
        let (block, status) = response.split_last_chunk::<2>().unwrap();
        object.extend_from_slice(block);
        if *status == [0x90, 0] {
            break;
        }
        assert_eq!(status, &[0x62, 0xf1]);
        assert_eq!(block.len(), 256);
        assert!(object.len() < xml.len() + 4);
        response = card.transmit(&[0x80, 0xcb, 0, 0, 0]);
    }
    assert_eq!(object[0], tag);
    assert_eq!(
        vesta_profile::ber_file::object_size(&object, 1),
        Ok(object.len())
    );
    let header = if object[1] < 128 {
        2
    } else {
        2 + usize::from(object[1] & 127)
    };
    assert_eq!(&object[header..], xml);
    object
}
