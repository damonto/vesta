use super::*;

#[test]
fn outgoing_enforces_order_range_and_completion() {
    let mut response = Outgoing::default();
    assert_eq!(response.length(1, 256), Err(ApduError::IllegalUse));
    response.start().unwrap();
    assert_eq!(response.start(), Err(ApduError::IllegalUse));
    assert_eq!(response.length(257, 256), Err(ApduError::BadLength));
    response.length(256, 256).unwrap();
    let buffer = core::array::from_fn::<_, 256, _>(|i| i as u8);
    assert_eq!(response.send(&buffer, 255, 2), Err(ApduError::BufferBounds));
    response.send(&buffer, 0, 255).unwrap();
    assert_eq!(response.send(&buffer, 0, 2), Err(ApduError::IllegalUse));
    response.send(&buffer, 255, 1).unwrap();
    assert_eq!(response.send(&buffer, 0, 1), Err(ApduError::IllegalUse));
    assert_eq!(response.finish(false), buffer);
}

#[test]
fn combined_send_disallows_even_zero_length_additional_sends() {
    let mut response = Outgoing::default();
    response.send_all(&[1], 0, 1, 256).unwrap();
    assert_eq!(response.send(&[1], 0, 0), Err(ApduError::IllegalUse));
    assert_eq!(response.finish(false), vec![1]);
}

#[test]
fn empty_send_advances_the_applet_visible_outgoing_state() {
    let pool = [
        [3, 0x80, 10, 7],  // setOutgoing
        [3, 0x80, 10, 9],  // setOutgoingLength
        [3, 0x80, 10, 4],  // sendBytes
        [3, 0x80, 10, 5],  // sendBytesLong
        [3, 0x80, 10, 11], // getCurrentState
        [6, 0x80, 10, 5],  // getCurrentAPDUBuffer
        [6, 0x80, 7, 1],   // ISOException.throwIt
    ];
    for (send, declared, expected_state) in [
        (None, 2, 4),
        (Some(2), 2, 5),
        (Some(3), 2, 5),
        (Some(2), 0, 6),
        (Some(3), 0, 6),
    ] {
        let mut method = vec![4, 0x20, 0x19, 0x8b, 0, 0, 0x3b];
        method.extend([0x19, 0x03 + declared, 0x8b, 0, 1]);
        if let Some(token) = send {
            method.push(0x19);
            if token == 3 {
                method.extend([0x8d, 0, 5]);
            }
            method.extend([0x03, 0x03, 0x8b, 0, token]);
        }
        // Report the observable state through ISOException.throwIt.
        method.extend([0x19, 0x8b, 0, 4, 0x8d, 0, 6]);
        let program = Program::link(Entry::Process, &method, &pool, 0x80, 0, 0).unwrap();
        assert_eq!(
            program.run(&[0x80, 0x10, 0, 0, 2], false, &[], &false.into()),
            Err(expected_state)
        );
    }
}

#[test]
fn early_exit_preserves_written_bytes_and_pads_only_constrained_output() {
    let mut response = Outgoing::default();
    response.start().unwrap();
    response.length(2, 256).unwrap();
    response.send(&[9], 0, 1).unwrap();
    assert_eq!(response.finish(false), [9]);
    let mut constrained = Outgoing::default();
    constrained.start().unwrap();
    constrained.length(2, 256).unwrap();
    constrained.send(&[9], 0, 1).unwrap();
    assert_eq!(constrained.finish(true), [9, 0]);
}
