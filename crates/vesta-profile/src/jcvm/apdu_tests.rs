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

#[test]
fn interrupted_transfer_reports_the_method_specific_apdu_reason() {
    for (token, shorts, returns_short, expected) in [
        (3, 1, true, ApduError::IoError),     // receiveBytes
        (4, 2, false, ApduError::IllegalUse), // sendBytes
        (5, 2, false, ApduError::IllegalUse), // sendBytesLong
        (6, 0, true, ApduError::IoError),     // setIncomingAndReceive
        (7, 0, true, ApduError::IoError),     // setOutgoing
        (8, 2, false, ApduError::IoError),    // setOutgoingAndSend
        (9, 1, false, ApduError::IoError),    // setOutgoingLength
        (10, 0, true, ApduError::IoError),    // setOutgoingNoChaining
    ] {
        let pool = [[3, 0x80, 10, token], [3, 0x80, 10, 1]];
        let mut method = vec![4, 0x20, 0x19]; // aload_1 (APDU)
        if token == 5 {
            method.extend([0x19, 0x8b, 0, 1]); // APDU.getBuffer()
        }
        method.extend(core::iter::repeat_n(0x03, shorts)); // sconst_0
        method.extend([0x8b, 0, 0]);
        if returns_short {
            method.push(0x3b); // pop
        }
        method.push(0x7a);
        let program = Program::link(Entry::Process, &method, &pool, 0x80, 0, 0).unwrap();
        let dirty = false.into();
        let fields = InstanceFields {
            slots: &[],
            arrays: &mut Vec::new(),
            engines: &mut Vec::new(),
            objects: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let mut buffer = [0; 261];
        let mut cx = program.instance_execution(fields, &dirty, Default::default(), &mut buffer, 0);
        for state in [-1, -4] {
            cx.output = Outgoing::Interrupted(state);
            cx.invoke(&program, &[Value::This, Value::Apdu]).unwrap();
            assert_eq!(cx.raised.take(), Some(ExceptionClass::ApduError));
            assert_eq!(
                cx.reasons[ExceptionClass::ApduError as usize],
                expected as u16,
                "APDU method token {token}, error state {state}"
            );
        }
    }
}
