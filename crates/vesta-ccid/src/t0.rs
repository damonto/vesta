//! T=0 transport for the reader's APDU exchange level (CCID 1.1 §7.3).
use super::{descriptors, ReaderCard};

/// Stateful APDU-to-T=0 conversion, including ENVELOPE and GET RESPONSE.
///
/// Replace with `Default::default()` after reset, power loss or disconnection.
/// Response delivery remains the caller's responsibility.
#[derive(Clone, Copy)]
pub struct T0Transport {
    response: u8,
    envelope: u8,
    pending_warning: Option<(u8, [u8; 2])>,
}

impl Default for T0Transport {
    fn default() -> Self {
        Self {
            pending_warning: None,
            response: descriptors::GET_RESPONSE_CLASS,
            envelope: descriptors::ENVELOPE_CLASS,
        }
    }
}

impl T0Transport {
    pub(super) fn clear_pending_warning(&mut self) {
        self.pending_warning = None;
    }

    pub(super) fn set(&mut self, changes: u8, response: u8, envelope: u8) {
        self.response = if changes & 1 != 0 {
            response
        } else {
            descriptors::GET_RESPONSE_CLASS
        };
        self.envelope = if changes & 2 != 0 {
            envelope
        } else {
            descriptors::ENVELOPE_CLASS
        };
    }

    fn class(setting: u8, original: u8) -> u8 {
        if setting == 0xff {
            original
        } else {
            setting
        }
    }

    fn channel(cla: u8) -> u8 {
        if cla & 0x40 == 0 {
            cla & 3
        } else {
            4 + (cla & 0x0f)
        }
    }

    /// Exchange one complete command APDU using the card's T=0 transport.
    pub fn transmit(&mut self, card: &mut impl ReaderCard, command: &[u8]) -> Vec<u8> {
        let Ok(response) = self.try_transmit(command, |raw| {
            Ok::<_, core::convert::Infallible>(card.transmit(raw))
        });
        response
    }

    /// Exchange a complete APDU, propagating a failed TPDU without sending further commands.
    pub fn try_transmit<E>(
        &mut self,
        command: &[u8],
        mut send: impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
    ) -> Result<Vec<u8>, E> {
        // TS 102 221 §12.1.1: even a command on a different logical
        // channel or LSI interrupts the GET RESPONSE sequence.
        let warning = self.pending_warning.take();
        let mut response = self.exchange(&mut send, command)?;
        if let (Some((channel, status)), [cla, 0xc0, 0, 0, ..]) = (warning, command) {
            if Self::channel(*cla) == channel {
                match response.as_mut_slice() {
                    [.., 0x61 | 0x6c, _] => self.pending_warning = warning,
                    [.., sw1 @ 0x90, sw2 @ 0] => [*sw1, *sw2] = status,
                    _ => (),
                }
            }
        }
        Ok(response)
    }

    fn exchange<E>(
        &mut self,
        send: &mut impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
        command: &[u8],
    ) -> Result<Vec<u8>, E> {
        let [cla, ins, p1, p2, 0, hi, lo, tail @ ..] = command else {
            return match command {
                [cla, ins, p1, p2] => {
                    let reply = send(&[*cla, *ins, *p1, *p2, 0])?;
                    collect(send, *cla, reply, 0)
                }
                [cla, ins, _, _, lc, body @ .., le]
                    if *lc != 0 && usize::from(*lc) == body.len() =>
                {
                    let expected = short_le(*le);
                    let reply = send(&command[..command.len() - 1])?;
                    self.finish_case_four(send, *cla, *ins, body, reply, expected)
                }
                [cla, ins, p1, p2, le] => {
                    self.read_case_two(send, [*cla, *ins, *p1, *p2], short_le(*le))
                }
                _ => send(command),
            };
        };
        let length = usize::from(u16::from_be_bytes([*hi, *lo]));
        let le = |n| if n == 0 { 65536 } else { n };
        if tail.is_empty() {
            return self.read_case_two(send, [*cla, *ins, *p1, *p2], le(length));
        }
        let expected = match (length, tail.get(length..)) {
            (0, _) => return Ok(vec![0x67, 0]),
            (_, Some([])) => 0,
            (_, Some([a, b])) => le(u16::from_be_bytes([*a, *b]).into()),
            _ => return Ok(vec![0x67, 0]),
        };
        // ISO/IEC 7816-3 §§12.2.7–8: cases 3E.1 and 4E.1 fit in a
        // single command TPDU, even when Le needs two bytes in the APDU.
        let reply = if length <= 255 {
            let mut tpdu = Vec::with_capacity(5 + length);
            tpdu.extend([*cla, *ins, *p1, *p2, length as u8]);
            tpdu.extend_from_slice(&tail[..length]);
            send(&tpdu)?
        } else {
            let envelope_cla = Self::class(self.envelope, *cla);
            let mut remaining = command;
            loop {
                // Keep the two Le bytes with at least one data byte in the
                // last TPDU, so the ICC cannot dispatch a case 4E prefix as 3E.
                let size = match (remaining.len(), expected) {
                    (256 | 257, 1..) => remaining.len() - 3,
                    (n, _) => n.min(255),
                };
                let (part, rest) = remaining.split_at(size);
                let mut frame = vec![envelope_cla, 0xc2, 0, 0, size as u8];
                frame.extend_from_slice(part);
                let reply = send(&frame)?;
                if rest.is_empty() {
                    break reply;
                }
                if reply != [0x90, 0] {
                    return Ok(reply);
                }
                remaining = rest;
            }
        };
        if expected == 0 {
            Ok(reply)
        } else {
            self.finish_case_four(send, *cla, *ins, &tail[..length], reply, expected)
        }
    }

    fn read_case_two<E>(
        &self,
        send: &mut impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
        header: [u8; 4],
        expected: usize,
    ) -> Result<Vec<u8>, E> {
        let (reply, le) = read_short(send, header, expected)?;
        match (header[0], reply.as_slice()) {
            (0xa0, [0x9f, available]) => self.gsm_response(send, *available, le),
            (cla, _) => collect(send, Self::class(self.response, cla), reply, le),
        }
    }

    fn gsm_response<E>(
        &self,
        send: &mut impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
        available: u8,
        expected: usize,
    ) -> Result<Vec<u8>, E> {
        let cla = Self::class(self.response, 0xa0);
        let le = short_le(available).min(expected);
        let (reply, limit) = read_short(send, [cla, 0xc0, 0, 0], le)?;
        collect(send, cla, reply, limit)
    }

    fn finish_case_four<E>(
        &mut self,
        send: &mut impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
        cla: u8,
        ins: u8,
        body: &[u8],
        reply: Vec<u8>,
        expected: usize,
    ) -> Result<Vec<u8>, E> {
        if cla == 0xa0 {
            match reply.as_slice() {
                [0x9f, available] => return self.gsm_response(send, *available, expected),
                [0x9e, available] if ins == 0xc2 && body.first() == Some(&0xd1) => {
                    let mut data = self.gsm_response(send, *available, expected)?;
                    // Preserve the SMS download error for the APDU client.
                    if let [.., sw1 @ (0x90 | 0x91), sw2] = data.as_mut_slice() {
                        [*sw1, *sw2] = [0x9e, *available];
                    }
                    return Ok(data);
                }
                // A GSM proactive notice requests FETCH. An ISO warning or
                // procedure byte from a proprietary applet follows the CCID path below.
                [0x90..=0x9f, _] => return Ok(reply),
                _ => (),
            }
        }
        let cla = Self::class(self.response, cla);
        // TS 102 221 §7.3.1.1.4 and Annex C.1.7. The warning belongs to
        // the original command. GET RESPONSE supplies its optional data.
        if let [sw1 @ (0x62 | 0x63 | 0x90..=0x9f), sw2] = reply.as_slice() {
            if (*sw1, *sw2) != (0x90, 0) && (ins, *sw1, *sw2) != (0xa2, 0x62, 0x82) {
                // The initial warning fetch always uses Le=00 (§7.3.1.1.4,
                // step 4b). The application's Le bounds the returned data.
                let (data, _) = read_short(send, [cla, 0xc0, 0, 0], 256)?;
                let mut result = collect(send, cla, data, expected)?;
                // Annex C.1.7 restores the original SW after normal completion.
                // A failure to retrieve the response must reach the caller.
                if result.ends_with(&[0x90, 0]) {
                    let status = result.len() - 2;
                    result[status..].copy_from_slice(&reply);
                } else if matches!(result.as_slice(), [.., 0x61, _]) {
                    // The APDU reached Le before all data was retrieved. Carry the
                    // original warning to the host's final GET RESPONSE on this channel.
                    self.pending_warning = Some((Self::channel(cla), [*sw1, *sw2]));
                }
                return Ok(result);
            }
        }
        collect(send, cla, reply, expected)
    }
}

// TS 102 221 §7.3.1.1.5. A case 2 read can require a corrected Le
// followed by one or more GET RESPONSE commands.
fn read_short<E>(
    send: &mut impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
    [cla, ins, p1, p2]: [u8; 4],
    expected: usize,
) -> Result<(Vec<u8>, usize), E> {
    let mut command = [cla, ins, p1, p2, expected.min(256) as u8];
    let reply = send(&command)?;
    if let [0x6c, le] = reply.as_slice() {
        command[4] = *le;
        return Ok((send(&command)?, expected.min(short_le(*le))));
    }
    Ok((reply, expected))
}

fn short_le(le: u8) -> usize {
    if le == 0 {
        256
    } else {
        usize::from(le)
    }
}

fn collect<E>(
    send: &mut impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
    cla: u8,
    mut reply: Vec<u8>,
    expected: usize,
) -> Result<Vec<u8>, E> {
    let mut result = Vec::new();
    let mut previous_fetch = None;
    loop {
        let [data @ .., sw1, sw2] = reply.as_slice() else {
            // Leave an incomplete status for the CCID transport to report.
            return Ok(reply);
        };
        let remaining = expected.saturating_sub(result.len());
        result.extend_from_slice(&data[..remaining.min(data.len())]);
        if *sw1 != 0x61 || result.len() == expected {
            result.extend_from_slice(&[*sw1, *sw2]);
            return Ok(result);
        }
        let available = if *sw2 == 0 { 256 } else { usize::from(*sw2) };
        let next = available.min(expected - result.len());
        // A case 2 GET RESPONSE can return just 61xx when the card's
        // buffer is smaller (TS 102 221 §7.3.1.1.5.1). Without data, only
        // a smaller read makes progress toward completing this response.
        if data.is_empty() && previous_fetch.is_some_and(|limit| next >= limit) {
            return Ok(vec![0x6f, 0]);
        }
        let (response, effective_le) = read_short(send, [cla, 0xc0, 0, 0], next)?;
        reply = response;
        previous_fetch = Some(next.min(effective_le));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn fallible_exchange_stops_at_the_failed_envelope_or_get_response() {
        let mut extended = vec![0x80, 0xe2, 0x91, 0, 0, 2, 0];
        extended.resize(519, 0);
        for (command, expected_ins) in [
            (extended.as_slice(), [0xc2, 0xc2]),
            (&[0, 0xca, 0, 0, 4][..], [0xca, 0xc0]),
        ] {
            let mut sent = Vec::new();
            let reply = T0Transport::default().try_transmit(command, |tpdu| {
                sent.push(tpdu[1]);
                match sent.len() {
                    1 if tpdu[1] == 0xc2 => Ok(vec![0x90, 0]),
                    1 => Ok(vec![0x61, 4]),
                    2 => Err("failed transaction"),
                    _ => panic!("extra TPDU after failure"),
                }
            });
            assert_eq!(reply, Err("failed transaction"));
            assert_eq!(sent, expected_ins);
        }
    }

    #[derive(Default)]
    struct Trace {
        sent: Vec<Vec<u8>>,
        replies: VecDeque<Vec<u8>>,
    }

    impl ReaderCard for Trace {
        fn power_on(&mut self) -> Vec<u8> {
            vec![0x3b, 0]
        }
        fn power_off(&mut self) {}
        fn transmit(&mut self, command: &[u8]) -> Vec<u8> {
            self.sent.push(command.into());
            self.replies.pop_front().expect("unexpected TPDU")
        }
    }

    #[test]
    fn case_one_adds_p3_and_ends_at_the_first_status_word() {
        for status in [[0x90, 0], [0x61, 4], [0x6c, 2]] {
            let mut card = Trace::default();
            card.replies.push_back(status.into());
            let command = [0x81, 0x04, 0, 0];
            assert_eq!(T0Transport::default().transmit(&mut card, &command), status);
            assert_eq!(card.sent, [[0x81, 0x04, 0, 0, 0]]);
        }
    }

    #[test]
    fn gsm_case_two_fetches_the_available_data_for_both_le_encodings() {
        for command in [&[0xa0, 0xf2, 0, 0, 2][..], &[0xa0, 0xf2, 0, 0, 0, 0, 2]] {
            let mut card = Trace::default();
            card.replies.extend([vec![0x9f, 3], vec![1, 2, 0x90, 0]]);
            assert_eq!(
                T0Transport::default().transmit(&mut card, command),
                [1, 2, 0x90, 0]
            );
            assert_eq!(card.sent, [[0xa0, 0xf2, 0, 0, 2], [0xa0, 0xc0, 0, 0, 2]]);
        }
    }

    #[test]
    fn gsm_get_response_retries_the_length_on_the_configured_class() {
        let mut classes = T0Transport::default();
        classes.set(1, 0x80, 0);
        let mut card = Trace::default();
        card.replies
            .extend([vec![0x9f, 3], vec![0x6c, 3], vec![1, 2, 3, 0x90, 0]]);
        assert_eq!(
            classes.transmit(&mut card, &[0xa0, 0xf2, 0, 0, 2]),
            [1, 2, 0x90, 0]
        );
        assert_eq!(
            card.sent[1..],
            [[0x80, 0xc0, 0, 0, 2], [0x80, 0xc0, 0, 0, 3]]
        );
    }

    #[test]
    fn gsm_sms_download_preserves_the_error_after_fetching_its_payload() {
        let mut card = Trace::default();
        let command = [0xa0, 0xc2, 0, 0, 2, 0xd1, 0, 1];
        for (response, expected) in [
            (vec![0xee, 0x90, 0], vec![0xee, 0x9e, 2]),
            (vec![0x67, 0], vec![0x67, 0]),
        ] {
            card.replies.extend([vec![0x9e, 2], response]);
            assert_eq!(
                T0Transport::default().transmit(&mut card, &command),
                expected
            );
            assert_eq!(card.sent.last().unwrap(), &[0xa0, 0xc0, 0, 0, 1]);
        }
    }

    #[test]
    fn short_case_four_fetches_up_to_le_and_case_three_leaves_data_pending() {
        let command = [0x83, 0x30, 0, 0, 1, 0xab];
        let mut card = Trace::default();
        let mut classes = T0Transport::default();
        classes.set(1, 0xff, 0);
        card.replies
            .extend([vec![0x61, 4], vec![0x61, 4], vec![1, 2, 0x61, 2]]);
        assert_eq!(classes.transmit(&mut card, &command), [0x61, 4]);
        let with_le = [&command[..], &[2]].concat();
        assert_eq!(classes.transmit(&mut card, &with_le), [1, 2, 0x61, 2]);
        assert_eq!(
            card.sent,
            [
                command.to_vec(),
                command.to_vec(),
                vec![0x83, 0xc0, 0, 0, 2]
            ]
        );
        card.replies.extend([vec![0x61, 0], vec![7, 0x62, 0x81]]);
        assert_eq!(
            classes.transmit(&mut card, &[&command[..], &[0]].concat()),
            [7, 0x62, 0x81]
        );
        assert_eq!(card.sent.last().unwrap(), &[0x83, 0xc0, 0, 0, 0]);
    }

    #[test]
    fn short_case_two_collects_the_corrected_length_on_the_original_channel() {
        let mut card = Trace::default();
        card.replies.extend([
            vec![0x6c, 4],
            vec![0x61, 2],
            vec![0xaa, 0xbb, 0x61, 5],
            vec![0xcc, 0xdd, 0x61, 3],
        ]);
        let mut classes = T0Transport::default();
        assert_eq!(
            classes.transmit(&mut card, &[0x82, 0xf2, 0, 0, 8]),
            [0xaa, 0xbb, 0xcc, 0xdd, 0x61, 3]
        );
        assert_eq!(
            card.sent,
            [
                [0x82, 0xf2, 0, 0, 8],
                [0x82, 0xf2, 0, 0, 4],
                [0x82, 0xc0, 0, 0, 2],
                [0x82, 0xc0, 0, 0, 2],
            ]
        );
    }

    #[test]
    fn generated_get_response_honours_override_and_restores_descriptor_default() {
        let mut card = Trace::default();
        let mut classes = T0Transport::default();
        for (changes, forced, expected) in [(0, 0, 0x81), (1, 3, 3), (2, 4, 0x81)] {
            classes.set(changes, forced, 0);
            card.replies.extend([vec![0x61, 1], vec![5, 0x90, 0]]);
            assert_eq!(
                classes.transmit(&mut card, &[0x81, 0x36, 0, 0, 1, 0xab, 1]),
                [5, 0x90, 0]
            );
            assert_eq!(card.sent.last().unwrap(), &[expected, 0xc0, 0, 0, 1]);
        }
    }

    #[test]
    fn case_four_keeps_original_warning_after_corrected_get_response() {
        let mut card = Trace::default();
        let mut classes = T0Transport::default();
        for status in [[0x62, 0x83], [0x63, 0xf1], [0x91, 0x10]] {
            card.replies
                .extend([status.to_vec(), vec![0x6c, 1], vec![7, 0x90, 0]]);
            assert_eq!(
                classes.transmit(&mut card, &[1, 0xa4, 0, 4, 1, 7, 0]),
                [7, status[0], status[1]]
            );
            assert_eq!(&card.sent[1..], [[1, 0xc0, 0, 0, 0], [1, 0xc0, 0, 0, 1]]);
            card.sent.clear();
        }
        card.replies.push_back(vec![0x62, 0x82]);
        assert_eq!(
            classes.transmit(&mut card, &[0, 0xa2, 1, 4, 1, 7, 0]),
            [0x62, 0x82]
        );
        assert_eq!(card.sent.len(), 1);
    }

    #[test]
    fn warm_reset_discards_the_previous_activations_warning() {
        use crate::Reader;

        let mut card = Trace::default();
        card.replies
            .extend([vec![0x63, 0x10], vec![1, 0x61, 1], vec![2, 0x90, 0]]);
        let mut reader = Reader::new(card);
        let power_on = [0x62, 0, 0, 0, 0, 0, 0, 1, 0, 0];
        assert_eq!(reader.exchange(&power_on).unwrap()[7], 0);
        let command = [0x6f, 7, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xf2, 0, 0, 1, 7, 1];
        assert_eq!(reader.exchange(&command).unwrap()[10..], [1, 0x61, 1]);

        assert_eq!(reader.exchange(&power_on).unwrap()[7], 0);
        let get_response = [0x6f, 5, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0xc0, 0, 0, 1];
        assert_eq!(reader.exchange(&get_response).unwrap()[10..], [2, 0x90, 0]);
    }

    #[test]
    fn warning_survives_short_le_and_only_completes_its_own_channel() {
        let mut classes = T0Transport::default();
        let mut card = Trace::default();
        card.replies.extend([
            vec![0x63, 0x10],
            vec![1, 2, 0x61, 2],
            vec![3, 0x61, 1],
            vec![4, 0x90, 0],
            vec![5, 0x90, 0],
        ]);
        assert_eq!(
            classes.transmit(&mut card, &[0x85, 0xf2, 0x40, 2, 1, 7, 2]),
            [1, 2, 0x61, 2]
        );
        assert_eq!(card.sent[1], [0x85, 0xc0, 0, 0, 0]);
        assert_eq!(
            classes.transmit(&mut card, &[1, 0xc0, 0, 0, 1]),
            [3, 0x61, 1]
        );
        assert_eq!(
            classes.transmit(&mut card, &[1, 0xc0, 0, 0, 1]),
            [4, 0x63, 0x10]
        );
        assert_eq!(
            classes.transmit(&mut card, &[1, 0xc0, 0, 0, 1]),
            [5, 0x90, 0]
        );
    }

    #[test]
    fn intervening_channel_or_lsi_command_retires_a_case_four_warning() {
        for interrupt in [&[2, 0xc0, 0, 0, 1][..], &[0x80, 0x7c, 0, 1]] {
            let mut classes = T0Transport::default();
            let mut card = Trace::default();
            card.replies.extend([
                vec![0x63, 0x10],
                vec![1, 0x61, 1],
                vec![0x90, 0],
                vec![7, 0x90, 0],
            ]);
            assert_eq!(
                classes.transmit(&mut card, &[1, 0xf2, 0x40, 2, 1, 7, 1]),
                [1, 0x61, 1]
            );
            assert_eq!(classes.transmit(&mut card, interrupt), [0x90, 0]);
            assert_eq!(
                classes.transmit(&mut card, &[1, 0xc0, 0, 0, 1]),
                [7, 0x90, 0]
            );
        }
    }

    #[test]
    fn case_four_reports_get_response_errors_after_a_warning() {
        let mut classes = T0Transport::default();
        let mut card = Trace::default();
        let command = [1, 0xa4, 0, 4, 1, 7, 0];
        card.replies.extend([vec![0x62, 0x83], vec![0x69, 0x85]]);
        assert_eq!(classes.transmit(&mut card, &command), [0x69, 0x85]);

        card.replies.extend([
            vec![0x91, 0x10],
            vec![1, 2, 0x61, 1],
            vec![0x6c, 3],
            vec![0x65, 0x81],
        ]);
        assert_eq!(classes.transmit(&mut card, &command), [1, 2, 0x65, 0x81]);

        card.replies.extend([vec![0x63, 0xf1], vec![]]);
        assert!(classes.transmit(&mut card, &command).is_empty());
    }

    #[test]
    fn case_four_boundary_keeps_le_with_the_body_and_preserves_warning() {
        let mut command = vec![0x83, 0x30, 0, 0, 0, 1, 247];
        command.extend([0xab; 503]);
        command.extend([0, 3]);
        let mut card = Trace::default();
        card.replies.extend([
            vec![0x90, 0],
            vec![0x90, 0],
            vec![0x61, 3],
            vec![1, 2, 3, 0x62, 0x81],
        ]);
        let mut classes = T0Transport::default();
        classes.set(3, 0xff, 3);
        assert_eq!(classes.transmit(&mut card, &command), [1, 2, 3, 0x62, 0x81]);
        assert_eq!(card.sent[0][..5], [3, 0xc2, 0, 0, 255]);
        assert_eq!(card.sent[0][5..], command[..255]);
        assert_eq!(card.sent[1][..5], [3, 0xc2, 0, 0, 254]);
        assert_eq!(card.sent[1][5..], command[255..509]);
        assert_eq!(card.sent[2], [3, 0xc2, 0, 0, 3, 0xab, 0, 3]);
        assert_eq!(card.sent[3], [0x83, 0xc0, 0, 0, 3]);
    }

    #[test]
    fn extended_apdus_with_short_bodies_use_the_original_cla_and_ins() {
        let mut card = Trace::default();
        let mut classes = T0Transport::default();
        for size in [1, 255] {
            let mut command = vec![0x83, 0x30, 0, 0, 0, 0, size];
            command.resize(7 + usize::from(size), 0xab);
            let mut tpdu = vec![0x83, 0x30, 0, 0, size];
            tpdu.extend_from_slice(&command[7..]);
            card.replies.push_back(vec![0x61, 1]);
            assert_eq!(classes.transmit(&mut card, &command), [0x61, 1]);
            command.extend([1, 1]);
            card.replies.extend([vec![0x61, 1], vec![42, 0x90, 0]]);
            assert_eq!(classes.transmit(&mut card, &command), [42, 0x90, 0]);
            assert_eq!(card.sent, [&tpdu[..], &tpdu[..], &[0x83, 0xc0, 0, 0, 1]]);
            card.sent.clear();
        }
    }

    #[test]
    fn case_two_extended_uses_the_corrected_length_across_response_fragments() {
        for le in [[0, 8], [1, 1]] {
            let command = [0x82, 0xf2, 0, 0, 0, le[0], le[1]];
            let mut card = Trace::default();
            card.replies.extend([
                vec![0x6c, 3],
                vec![0x61, 1],
                vec![1, 0x61, 2],
                vec![2, 3, 0x90, 0],
            ]);
            assert_eq!(
                T0Transport::default().transmit(&mut card, &command),
                [1, 2, 3, 0x90, 0]
            );
            assert_eq!(
                card.sent[2..],
                [[0x82, 0xc0, 0, 0, 1], [0x82, 0xc0, 0, 0, 2]]
            );
        }
    }

    #[test]
    fn corrected_read_respects_the_callers_response_buffer() {
        for command in [vec![0, 0xb0, 0, 0, 1], vec![0, 0xb0, 0, 0, 0, 0, 1]] {
            let mut card = Trace::default();
            card.replies.extend([vec![0x6c, 3], vec![1, 2, 3, 0x90, 0]]);
            assert_eq!(
                T0Transport::default().transmit(&mut card, &command),
                [1, 0x90, 0]
            );
            assert_eq!(card.sent.last().unwrap(), &[0, 0xb0, 0, 0, 3]);
        }
    }

    #[test]
    fn get_response_can_request_a_smaller_buffer_before_returning_data() {
        let mut card = Trace::default();
        card.replies.extend([
            vec![0x61, 4],
            vec![0x61, 2],
            vec![1, 2, 0x61, 2],
            vec![3, 4, 0x90, 0],
        ]);
        let command = [0x81, 0xf2, 0, 0, 4];
        assert_eq!(
            T0Transport::default().transmit(&mut card, &command),
            [1, 2, 3, 4, 0x90, 0]
        );
        assert_eq!(
            card.sent,
            [
                command,
                [0x81, 0xc0, 0, 0, 4],
                [0x81, 0xc0, 0, 0, 2],
                [0x81, 0xc0, 0, 0, 2]
            ]
        );
    }

    #[test]
    fn intermediate_envelope_error_stops_transport_and_empty_fetch_terminates() {
        let mut card = Trace::default();
        let mut command = vec![0x80, 0x30, 0, 0, 0, 1, 0];
        command.extend([0; 256]);
        card.replies.push_back(vec![0x69, 0x85]);
        let mut classes = T0Transport::default();
        assert_eq!(classes.transmit(&mut card, &command), [0x69, 0x85]);
        assert_eq!(card.sent.len(), 1);
        card.replies.extend([vec![0x61, 0], vec![0x61, 0]]);
        assert_eq!(
            classes.transmit(&mut card, &[0x80, 1, 0, 0, 0, 0, 0]),
            [0x6f, 0]
        );
        assert_eq!(card.sent[1], [0x80, 1, 0, 0, 0]);
        assert_eq!(card.sent[2], [0x80, 0xc0, 0, 0, 0]);
    }
}
