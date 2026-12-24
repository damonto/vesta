use vesta_profile::split_eap_type;

#[test]
fn expanded_type_aliases_preserve_payload_and_vendor_namespace() {
    let mut data = [254, 0, 0, 0, 0, 0, 0, 4, 16, 17];
    for len in 0..8 {
        assert_eq!(split_eap_type(&data[..len]), None);
    }
    for kind in [1, 2, 4, 13, 255] {
        data[7] = kind;
        assert_eq!(split_eap_type(&data), split_eap_type(&data[7..]));
    }
    // The expanded Nak format differs from a legacy Nak (§5.3.2).
    data[7] = 3;
    assert_eq!(split_eap_type(&data), Some(data.split_at(8)));
    data[7] = 4;
    for index in 1..7 {
        data[index] = 1;
        assert_eq!(split_eap_type(&data), Some(data.split_at(8)));
        data[index] = 0;
    }
}
