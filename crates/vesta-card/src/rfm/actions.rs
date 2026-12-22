//! TS 102 226 §5.2.1.2–3. Actions share one proactive session with the terminal.
use super::{wire, Card, Command, FileScope, Result, Sw, Vec};
use crate::cat::{self, SystemCommand};
use alloc::collections::VecDeque;

pub(super) struct Actions {
    busy: bool,
    commands: VecDeque<Vec<u8>>,
    on_error: Option<Vec<u8>>,
}

impl Actions {
    pub(super) fn new(busy: bool) -> Self {
        Self {
            busy,
            commands: VecDeque::new(),
            on_error: None,
        }
    }

    pub(super) fn accept<'a>(
        &mut self,
        card: &Card,
        tag: u8,
        value: &'a [u8],
        read_record: impl FnOnce(u8) -> Result<&'a [u8]>,
    ) -> Result<()> {
        let immediate = tag == 0x81;
        let fields = match value {
            [] if !immediate => {
                self.on_error = None;
                return Ok(());
            }
            [] => return Err(Sw::DATA),
            [1..=0x7f] | [_, _, ..] if self.busy => return Ok(()),
            [record @ 1..=0x7f] => read_record(*record)?,
            [_] => return Err(Sw::DATA),
            _ => value,
        };
        let supported = supports_action(fields, immediate, &card.port.terminal_profile)?;
        let command = supported.then(|| wire::tlv(0xd0, fields));
        if immediate {
            self.commands.extend(command);
        } else {
            self.on_error = command;
        }
        Ok(())
    }

    pub(super) fn on_error(&mut self) {
        self.commands.extend(self.on_error.take());
    }

    pub(super) fn offer(&mut self, card: &mut Card) {
        // A direct early receipt can be delivered before FETCH consumes the
        // actions preceding the marker. Append the tail in execution order.
        if let Some(SystemCommand::RemoteManagementActions { following, .. }) =
            &mut card.port.system_command
        {
            following.append(&mut self.commands);
        } else if card.proactive_pending() {
            self.commands.clear();
        } else if let Some(command) = self.commands.pop_front() {
            card.port.system_command = Some(SystemCommand::RemoteManagementActions {
                command,
                following: core::mem::take(&mut self.commands),
            });
        }
    }
}

pub(super) const TELECOM: &[u8] = &[0x7f, 0x10];

// TS 102 222 §7.2. The BER length excludes the record's optional trailing padding.
pub(super) fn record_fields<'a>(
    card: &'a Card,
    index: usize,
    scope: FileScope<'_>,
    record: u8,
) -> Result<&'a [u8]> {
    let telecom = TELECOM;
    let fid = 0x6f53;
    let apdu = [0, 0xb2, record, 4, 0];
    let read = Command::parse(&apdu)?;
    scope.authorize(card, index, telecom, Some(fid), &read, 1)?;
    let image = &card.profiles[index].image;
    let ef = image.entry(telecom, fid).ok_or(Sw::NOT_FOUND)?;
    let [kind, _, hi, lo] = ef.descriptor.as_slice() else {
        return Err(Sw::DATA);
    };
    let size = usize::from(u16::from_be_bytes([*hi, *lo]));
    if kind & 7 != 2 || size == 0 {
        return Err(Sw::DATA);
    }
    let data = image.content(telecom, fid).ok_or(Sw::DATA)?;
    let end = usize::from(record) * size;
    let mut field = data.get(end - size..end).ok_or(Sw::DATA)?;
    wire::take_value(&mut field)
}

fn supports_action(fields: &[u8], immediate: bool, profile: &[u8]) -> Result<bool> {
    // FETCH uses short Le and must return the whole D0 template.
    if fields.len() > 253 {
        return Err(Sw::LENGTH);
    }
    let mut rest = fields;
    let Some((1, _, [_, kind, qualifier])) = cat::take(&mut rest)? else {
        return Err(Sw::DATA);
    };
    let application_update = *kind == 1 && *qualifier == 0x0a;
    let (octet, capability, destination) = match *kind {
        0x21 => (2, 1, 2),
        0x20 => (2, 0x10, 3),
        1 if immediate && *qualifier <= 6 => (2, 0x80, 0x82),
        1 if immediate && *qualifier == 7 => (29, 0x08, 0x82),
        1 if immediate && *qualifier == 8 => (29, 0x80, 0x82),
        1 if immediate && application_update => (34, 8, 0x82),
        _ => return Err(Sw::DATA),
    };
    let Some((2, _, [0x81, dest])) = cat::take(&mut rest)? else {
        return Err(Sw::DATA);
    };
    if *dest != destination {
        return Err(Sw::DATA);
    }
    // TS 31.111 §6.6.13 requires a PLMNwAcT list for cellular steering
    // and a PLMN list for I-WLAN. Each entry is five or three octets.
    let steering_list = match (*kind, *qualifier) {
        (1, 7) => Some((0x72, 5)),
        (1, 8) => Some((0x79, 3)),
        _ => None,
    };
    let mut has_steering_list = false;
    let mut has_cmci = false;
    let mut text = false;
    let mut files = false;
    let mut aid = None;
    while !rest.is_empty() {
        let (tag, _, data) = cat::take(&mut rest)?.ok_or(Sw::DATA)?;
        match tag {
            1 | 2 => return Err(Sw::DATA),
            0x0d => text = !data.is_empty(),
            0x72 | 0x79 if steering_list.is_some() => {
                if has_steering_list
                    || !steering_list.is_some_and(|(expected, width)| {
                        tag == expected && !data.is_empty() && data.len().is_multiple_of(width)
                    })
                {
                    return Err(Sw::DATA);
                }
                has_steering_list = true;
            }
            0x12 if application_update || steering_list.is_some() => return Err(Sw::DATA),
            0x73 if *kind == 1 => {
                if *qualifier != 7 || has_cmci {
                    return Err(Sw::DATA);
                }
                check_cmci_rules(data)?;
                has_cmci = true;
            }
            0x2f if application_update => {
                if !(5..=16).contains(&data.len()) || aid.replace(data).is_some() {
                    return Err(Sw::DATA);
                }
            }
            0x3b if *kind == 1 && !application_update => return Err(Sw::DATA),
            0x12 if *kind == 1 => {
                if files || !valid_file_list(data) {
                    return Err(Sw::DATA);
                }
                files = true;
            }
            _ => (),
        }
    }
    if *kind == 0x21 && !text || *kind == 1 && matches!(qualifier, 1 | 2 | 6) && !files {
        return Err(Sw::DATA);
    }
    if application_update && aid.is_none() || steering_list.is_some() && !has_steering_list {
        return Err(Sw::DATA);
    }
    // TS 31.111 §5.2: byte 36 bit 5 advertises the extra parameter.
    // Keep the remote application's command and its comprehension flags intact.
    let has = |octet, mask| profile.get(octet).is_some_and(|b: &u8| b & mask != 0);
    Ok(has(octet, capability) && (!has_cmci || has(35, 0x10)))
}

// TS 31.111 §8.146 omits the outer NAS length. Each rule still has its
// two-byte length, timer, criterion type and any criterion-specific bytes.
// An empty parameter clears the rules. The terminal interprets their values.
fn check_cmci_rules(mut rules: &[u8]) -> Result<()> {
    while !rules.is_empty() {
        let (length, body) = rules.split_first_chunk::<2>().ok_or(Sw::DATA)?;
        let size = usize::from(u16::from_be_bytes(*length));
        if size < 2 {
            return Err(Sw::DATA);
        }
        rules = body.get(size..).ok_or(Sw::DATA)?;
    }
    Ok(())
}

// TS 102 223 §8.18: an MF identifier (3Fxx) starts each absolute path.
// Each path must contain at least one further FID, including the last path.
fn valid_file_list(data: &[u8]) -> bool {
    let Some((&count, paths)) = data.split_first() else {
        return false;
    };
    let (fids, tail) = paths.as_chunks::<2>();
    if count == 0 || !tail.is_empty() || !matches!(fids.first(), Some([0x3f, _])) {
        return false;
    }
    let mut paths = fids[1..].split(|fid| fid[0] == 0x3f);
    for _ in 0..count {
        if paths.next().is_none_or(<[_]>::is_empty) {
            return false;
        }
    }
    paths.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_change_refresh_requires_the_declared_absolute_paths() {
        let valid = [2, 0x3f, 0, 0x2f, 0xe2, 0x3f, 0, 0x7f, 0xff, 0x6f, 7];
        for mode in [1, 2, 6] {
            let mut fields = alloc::vec![0x81, 3, 1, 1, mode, 0x82, 2, 0x81, 0x82];
            let profile = [0, 0, 0x80];
            assert_eq!(supports_action(&fields, true, &profile), Err(Sw::DATA));
            fields.extend([0x92, valid.len() as u8]);
            fields.extend(valid);
            assert_eq!(supports_action(&fields, true, &profile), Ok(true));
            fields[11] = 1;
            assert_eq!(supports_action(&fields, true, &profile), Err(Sw::DATA));
        }
        for invalid in [
            &[0][..],
            &[1, 0x3f, 0, 0x2f],
            &[1, 0x7f, 0xff, 0x6f, 7],
            &[2, 0x3f, 0, 0x3f, 0, 0x6f, 7],
            &[2, 0x3f, 0, 0x2f, 0xe2, 0x3f, 0],
        ] {
            assert!(!valid_file_list(invalid));
        }
    }

    #[test]
    fn steering_refresh_requires_the_list_for_the_negotiated_mode() {
        for (mode, tag, width, capability) in [(7, 0xf2, 5, 8), (8, 0xf9, 3, 128)] {
            let mut fields = alloc::vec![0x81, 3, 1, 1, mode, 0x82, 2, 0x81, 0x82];
            let mut profile = [0; 30];
            profile[29] = capability;
            assert_eq!(supports_action(&fields, true, &profile), Err(Sw::DATA));
            fields.extend([tag, width]);
            fields.resize(fields.len() + usize::from(width), 0);
            assert_eq!(supports_action(&fields, true, &profile), Ok(true));
            assert_eq!(supports_action(&fields, false, &profile), Err(Sw::DATA));
            fields[10] -= 1;
            fields.pop();
            assert_eq!(supports_action(&fields, true, &profile), Err(Sw::DATA));
        }
    }

    #[test]
    fn cellular_steering_negotiates_cmci_and_preserves_rule_boundaries() {
        let mut fields = alloc::vec![
            0x81, 3, 1, 1, 7, 0x82, 2, 0x81, 0x82, 0xf2, 5, 0, 0xf1, 0x10, 0x40, 0, 0xf3, 0
        ];
        let mut profile = [0; 36];
        profile[35] = 0x10;
        assert_eq!(supports_action(&fields, true, &profile), Ok(false));
        profile[29] = 8;
        assert_eq!(supports_action(&fields, true, &profile[..35]), Ok(false));
        assert_eq!(supports_action(&fields, true, &profile), Ok(true));
        fields[17] = 9;
        fields.extend([0, 3, 1, 2, 1, 0, 2, 1, 0xff]);
        assert_eq!(supports_action(&fields, true, &profile), Ok(true));
        fields.extend([0x73, 0]);
        assert_eq!(supports_action(&fields, true, &profile), Err(Sw::DATA));
        for invalid in [&[0][..], &[0, 1, 1], &[0, 3, 1, 2]] {
            assert_eq!(check_cmci_rules(invalid), Err(Sw::DATA));
        }
        let iwlan = [
            0x81, 3, 1, 1, 8, 0x82, 2, 0x81, 0x82, 0xf9, 3, 0, 0xf1, 0x10, 0x73, 0,
        ];
        assert_eq!(supports_action(&iwlan, true, &profile), Err(Sw::DATA));
    }
}
