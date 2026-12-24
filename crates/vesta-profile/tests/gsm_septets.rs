use vesta_profile::gsm_septets;

#[test]
fn unpacked_gsm_counts_escape_codes_and_rejects_unrepresentable_text() {
    assert_eq!(gsm_septets("@$^€").unwrap(), [0, 2, 0x1b, 0x14, 0x1b, 0x65]);
    assert_eq!(gsm_septets("终端"), None);
    let mut text = "^".repeat(16383);
    text.push('A');
    assert_eq!(gsm_septets(&text).unwrap().len(), 32767);
    text.push('A');
    assert_eq!(gsm_septets(&text), None);
}
