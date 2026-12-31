use vesta_ccid::VoltageSupport;

#[test]
fn voltage_support_round_trips_only_nonempty_ccid_class_masks() {
    for bits in 0..=u8::MAX {
        let expected = (1..=7).contains(&bits).then_some(bits);
        assert_eq!(
            VoltageSupport::from_bits(bits).map(VoltageSupport::bits),
            expected
        );
    }
}
