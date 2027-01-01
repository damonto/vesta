//! ETSI TS 102 226 §§5.2–5.3. Inner command TLVs always use definite lengths.
use super::{check_instruction, wire, Card, Command, Result, Session, Sw, Vec};

/// Largest value of a single-octet-tag BER TLV that fits, including its length field.
fn tlv_capacity(budget: usize) -> Option<usize> {
    let mut value = budget.checked_sub(2)?;
    while value >= 128 && budget - value < 2 + (value.ilog2() as usize / 8 + 1) {
        value -= 1;
    }
    Some(value)
}

struct Response {
    indefinite: bool,
    body_capacity: usize,
    items: Vec<u8>,
    count: usize,
}

impl Response {
    fn new(indefinite: bool, budget: usize) -> Result<Self> {
        let body_capacity = if indefinite {
            budget.checked_sub(4) // AF 80 ... 00 00
        } else {
            tlv_capacity(budget)
        }
        .ok_or(Sw::LENGTH)?;
        let response = Self {
            indefinite,
            body_capacity,
            items: Vec::new(),
            count: 0,
        };
        if response.remaining(1) < 4 {
            return Err(Sw::LENGTH);
        }
        Ok(response)
    }

    fn remaining(&self, count: usize) -> usize {
        let count_tlv = if self.indefinite {
            0
        } else {
            2 + count_length(count)
        };
        self.body_capacity
            .saturating_sub(self.items.len() + count_tlv)
    }

    fn append_apdu(&mut self, mut status: u16, mut data: Vec<u8>) -> Result<u16> {
        let room = tlv_capacity(self.remaining(self.count))
            .and_then(|n| n.checked_sub(2))
            .ok_or(Sw::LENGTH)?;
        if data.len() > room {
            data.truncate(room);
            status = 0x62f1;
        }
        data.extend(status.to_be_bytes());
        wire::put(&mut self.items, 0x23, &data);
        Ok(status)
    }

    fn suspension_error(&mut self) {
        // Table 5.13 fixes this count at one, including after a chaining TLV.
        self.count = 1;
        wire::put(&mut self.items, 0x81, &[1]);
    }

    fn finish(self) -> Vec<u8> {
        if self.indefinite {
            let mut out = alloc::vec![0xaf, 0x80];
            out.extend(self.items);
            out.extend([0, 0]);
            out
        } else {
            let mut body = Vec::new();
            let bytes = self.count.to_be_bytes();
            wire::put(
                &mut body,
                0x80,
                &bytes[bytes.len() - count_length(self.count)..],
            );
            body.extend(self.items);
            wire::tlv(0xab, &body)
        }
    }
}

// A nonnegative BER INTEGER needs a leading zero when its top data bit is set.
// Every counted command consumes at least one input byte, so the sign byte fits.
fn count_length(count: usize) -> usize {
    ((usize::BITS - count.leading_zeros()) as usize + 1).div_ceil(8)
}

fn next_item<'a>(input: &mut &'a [u8]) -> core::result::Result<(u8, &'a [u8]), u8> {
    let (&tag, rest) = input.split_first().ok_or(2u8)?;
    *input = rest;
    // A missing length field and a present but invalid length use different errors.
    let Some(&first) = input.first() else {
        return Err(3);
    };
    if (0x81..=0x83).contains(&first) && input.len() <= usize::from(first & 0x7f) {
        return Err(3);
    }
    let len = wire::take_length(input).map_err(|_| 2u8)?;
    let (value, rest) = input.split_at_checked(len).ok_or(2u8)?;
    *input = rest;
    Ok((tag, value))
}

fn command_list(script: &[u8], indefinite: bool) -> Option<&[u8]> {
    if indefinite {
        script.strip_prefix(&[0xae, 0x80])?.strip_suffix(&[0, 0])
    } else {
        wire::single(script).ok().map(|(_, value)| value)
    }
}

pub(super) enum Suspension {
    Standalone,
    AfterChain(u8),
}

/// TS 102 226 §5.2.1.2 permits a leading chain control before the indicator.
pub(super) fn suspension_request(tar: [u8; 3], script: &[u8]) -> Option<Suspension> {
    if !is_expanded(tar, script) {
        return None;
    }
    let mut items = command_list(script, script.first() == Some(&0xae))?;
    let (prefix, action) = match next_item(&mut items).ok()? {
        (0x83, [kind]) => (Suspension::AfterChain(*kind), next_item(&mut items).ok()?),
        first => (Suspension::Standalone, first),
    };
    (matches!(action, (0x81, [0x81])) && !items.is_empty()).then_some(prefix)
}

/// A single TS 102 226 §9 PUSH command with its original response framing.
pub struct RfmPush<'a> {
    pub operation: u8,
    pub fields: &'a [u8],
    pub reply: PushReplyFormat,
}

#[derive(Clone, Copy)]
pub enum PushReplyFormat {
    Compact,
    Expanded { indefinite: bool, expected: usize },
}

impl<'a> RfmPush<'a> {
    /// Recognize a standalone PUSH after authentication. Other scripts, including
    /// malformed expanded templates, are handled by the regular RFM interpreter.
    pub fn parse(tar: [u8; 3], script: &'a [u8]) -> Result<Option<Self>> {
        if !is_expanded(tar, script) {
            let [0x80, 0xec, 1, operation @ (1 | 2), len, fields @ ..] = script else {
                return Ok(None);
            };
            if fields.len() != usize::from(*len) {
                return Err(Sw::LENGTH);
            }
            return Ok(Some(Self {
                operation: *operation,
                fields,
                reply: PushReplyFormat::Compact,
            }));
        }
        let indefinite = script.first() == Some(&0xae);
        let single = command_list(script, indefinite).and_then(|mut list| {
            let (tag, value) = next_item(&mut list).ok()?;
            (list.is_empty() && matches!(tag, 0x22 | 0xa2)).then_some(value)
        });
        let Some(cmd) = single.and_then(|value| Command::parse(value).ok()) else {
            return Ok(None);
        };
        if (cmd.cla, cmd.ins, cmd.p1) != (0x80, 0xec, 1) || !matches!(cmd.p2, 1 | 2) {
            return Ok(None);
        }
        let expected = match (cmd.extended, cmd.le) {
            (false, Some(256)) | (true, Some(65536)) => usize::MAX,
            (_, le) => le.unwrap_or(0),
        };
        Ok(Some(Self {
            operation: cmd.p2,
            fields: cmd.data,
            reply: PushReplyFormat::Expanded {
                indefinite,
                expected,
            },
        }))
    }
}

pub(super) fn is_expanded(tar: [u8; 3], script: &[u8]) -> bool {
    // TS 101 220 Annex D reserves these RFM TARs for compact scripts.
    let compact_only =
        tar == [0; 3] || tar[0] == 0xb0 && (tar[1] == 0 || tar[1] == 1 && tar[2] < 0x20);
    !compact_only && matches!(script.first(), Some(0xaa | 0xae))
}

// TCA §8.2.6.15: restrict an initial registry query to the addressed SSD.
// Validate the entire script before letting either interpreter execute it.
pub(super) fn initial_registry_query(tar: [u8; 3], script: &[u8], aid: &[u8]) -> bool {
    let apdu = if is_expanded(tar, script) {
        let Some(list) = command_list(script, script.first() == Some(&0xae)) else {
            return false;
        };
        let Ok((0x22 | 0xa2, apdu)) = wire::single(list) else {
            return false;
        };
        apdu
    } else {
        let Some(&lc) = script.get(4) else {
            return false;
        };
        let Some((apdu, [] | [0, 0xc0, 0, 0, _])) = script.split_at_checked(5 + usize::from(lc))
        else {
            return false;
        };
        apdu
    };
    Command::parse(apdu).is_ok_and(|cmd| {
        let mut criteria = cmd.data;
        matches!(
            (cmd.cla, cmd.ins, cmd.p1, cmd.p2),
            (0x80, 0xf2, 0x40, 0 | 2)
        ) && wire::take(&mut criteria) == Ok((0x4f, aid))
    })
}

impl PushReplyFormat {
    /// Encode one result from the compact PUSH completion interface in the
    /// authenticated sender's format, applying Le and the transport budget.
    pub fn encode(self, compact: &[u8], budget: usize) -> Result<Vec<u8>> {
        let [1, hi, lo, data @ ..] = compact else {
            return Err(Sw::DATA);
        };
        match self {
            Self::Compact => {
                if budget < 3 {
                    return Err(Sw::LENGTH);
                }
                let mut out = compact[..compact.len().min(budget)].to_vec();
                if out.len() != compact.len() {
                    out[1..3].copy_from_slice(&[0x62, 0xf1]);
                }
                Ok(out)
            }
            Self::Expanded {
                indefinite,
                expected,
            } => {
                let mut response = Response::new(indefinite, budget)?;
                response.count = 1;
                let status = if expected > 0 && data.len() > expected {
                    0x62f1
                } else {
                    u16::from_be_bytes([*hi, *lo])
                };
                response.append_apdu(status, data[..data.len().min(expected)].to_vec())?;
                Ok(response.finish())
            }
        }
    }
}

pub(super) fn check_budget(indefinite: bool, budget: usize) -> Result<()> {
    Response::new(indefinite, budget).map(|_| ())
}

/// Expanded RAM scripts use the same R-APDU framing as RFM.
pub(super) fn ram_script(
    script: &[u8],
    budget: usize,
    session: &mut super::ram::Script<'_>,
    receipt: Option<super::ReceiptSource>,
) -> Result<Vec<u8>> {
    let indefinite = script.first() == Some(&0xae);
    let mut response = Response::new(indefinite, budget)?;
    let Some(mut commands) = command_list(script, indefinite).filter(|c| !c.is_empty()) else {
        wire::put(&mut response.items, 0x90, &[2]);
        return Ok(response.finish());
    };
    let mut actions = super::actions::Actions::new(session.card.proactive_pending());
    let mut chained = false;
    while !commands.is_empty() && response.remaining(response.count + 1) >= 4 {
        response.count += 1;
        let (tag, value) = match next_item(&mut commands) {
            Ok(item) => item,
            Err(reason) => {
                wire::put(&mut response.items, 0x90, &[reason]);
                break;
            }
        };
        match (tag, value) {
            (0x83, [kind @ (1..=3)]) if response.count == 1 => {
                if let Err(reason) = session.chain(*kind) {
                    wire::put(&mut response.items, 0x83, &[reason]);
                    break;
                }
                chained = true;
                continue;
            }
            (0x81, [0x81]) if response.count == 1 + usize::from(chained) => {
                if session.card.proactive_pending() {
                    response.suspension_error();
                    break;
                }
                continue;
            }
            (0x81, [0x82]) if (commands.is_empty() || receipt.is_some()) && session.active() => {
                if !commands.is_empty() && !session.card.port.channels.can_retain() {
                    wire::put(&mut response.items, 0x90, &[2]);
                    break;
                }
                actions.offer(session.card);
                if let Some(bearer) = receipt.filter(|_| !commands.is_empty()) {
                    session.wait_for_receipt(bearer, commands, actions);
                }
                return Ok(response.finish());
            }
            (0x81 | 0x82, _) => {
                if !session.active()
                    || actions
                        .accept(session.card, tag, value, |record| {
                            session.action_record(record)
                        })
                        .is_err()
                {
                    wire::put(&mut response.items, 0x90, &[2]);
                    break;
                }
                continue;
            }
            (0x22 | 0xa2, _) => (),
            _ => {
                let reason = if matches!(tag, 0x81..=0x83) { 2 } else { 1 };
                wire::put(&mut response.items, 0x90, &[reason]);
                break;
            }
        }
        let Ok(cmd) = session.parse_apdu(value) else {
            wire::put(&mut response.items, 0x90, &[2]);
            break;
        };
        let (data, status, failed) = match session.command(&cmd) {
            Ok((data, sw)) => (data, sw, false),
            Err(sw) => (Vec::new(), sw.0, true),
        };
        if !indefinite
            && cmd.le.is_none()
            && !failed
            && status != 0x62f1
            && !commands.is_empty()
            && response.remaining(response.count + 1) >= 4
        {
            continue;
        }
        if failed {
            actions.on_error();
        }
        if response.append_apdu(status, data)? == 0x62f1 || failed {
            break;
        }
    }
    if session.active() {
        actions.offer(session.card);
    }
    Ok(response.finish())
}

/// The sending entity has its only response. Execute the remaining TLVs in
/// the same GP context, including the error action most recently selected.
pub(super) fn ram_after_receipt(
    mut commands: &[u8],
    session: &mut super::ram::Script<'_>,
    actions: &mut super::actions::Actions,
) {
    while !commands.is_empty() && session.active() {
        let Ok((tag, value)) = next_item(&mut commands) else {
            break;
        };
        match (tag, value) {
            (0x81, [0x82]) => (),
            (0x81 | 0x82, _) => {
                if actions
                    .accept(session.card, tag, value, |record| {
                        session.action_record(record)
                    })
                    .is_err()
                {
                    break;
                }
            }
            (0x22 | 0xa2, _) => {
                let Ok(cmd) = session.parse_apdu(value) else {
                    break;
                };
                match session.command(&cmd) {
                    Ok((_, 0x62f1)) => break,
                    Ok(_) => (),
                    Err(_) => {
                        actions.on_error();
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    if session.active() {
        actions.offer(session.card);
    }
}

pub(super) fn execute(
    card: &mut Card,
    index: usize,
    session: &mut Session,
    tar: [u8; 3],
    script: &[u8],
    budget: usize,
    receipt: Option<super::ReceiptSource>,
) -> Result<Vec<u8>> {
    let indefinite = script.first() == Some(&0xae);
    let mut response = Response::new(indefinite, budget)?;
    let mut previous = card.port.channels.take_remote(&session.instance);
    let commands = command_list(script, indefinite);
    let mut actions = super::actions::Actions::new(card.proactive_pending());
    let mut keep = false;
    let mut persistent = false;
    let mut chained = false;
    let Some(mut commands) = commands.filter(|c| !c.is_empty()) else {
        card.reconcile_ber_transfers();
        wire::put(&mut response.items, 0x90, &[2]);
        return Ok(response.finish());
    };
    while !commands.is_empty() && response.remaining(response.count + 1) >= 4 {
        response.count += 1;
        let (tag, value) = match next_item(&mut commands) {
            Ok(item) => item,
            Err(reason) => {
                wire::put(&mut response.items, 0x90, &[reason]);
                break;
            }
        };
        if response.count == 1 {
            if tag == 0x83 && matches!(value, [2 | 3]) {
                let Some((channel, durable)) = previous.take() else {
                    wire::put(&mut response.items, 0x83, &[1]);
                    break;
                };
                session.channel = channel;
                persistent = durable;
            } else if previous.take().is_some() {
                card.reconcile_ber_transfers();
            }
        }
        match (tag, value) {
            (0x83, [kind @ (1 | 0x11 | 2 | 3)]) if response.count == 1 => {
                if !card.port.channels.can_retain() {
                    wire::put(&mut response.items, 0x83, &[3]);
                    break;
                }
                persistent |= *kind == 0x11;
                chained = true;
                keep = *kind != 3;
                continue;
            }
            (0x81, [0x81]) if response.count == 1 + usize::from(chained) => {
                if card.proactive_pending() {
                    response.suspension_error();
                    break;
                }
                continue;
            }
            (0x81, [0x82]) if commands.is_empty() => break,
            (0x81, [0x82]) => {
                let Some(bearer) = receipt else {
                    wire::put(&mut response.items, 0x90, &[2]);
                    break;
                };
                if !card.port.channels.can_retain() {
                    wire::put(&mut response.items, 0x90, &[2]);
                    break;
                }
                actions.offer(card);
                card.port.channels.retain_remote(
                    &session.instance,
                    core::mem::take(&mut session.channel),
                    keep && persistent,
                );
                card.port.channels.file_receipt =
                    Some(alloc::boxed::Box::new(super::chain::AfterReceipt {
                        iccid: card.profiles[index].wire_iccid(),
                        bearer,
                        direct: None,
                        origin: tar.into(),
                        commands: commands.into(),
                        actions,
                        keep_chain: keep,
                    }));
                return Ok(response.finish());
            }
            (0x81 | 0x82, _) => {
                if actions
                    .accept(card, tag, value, |record| {
                        super::actions::record_fields(
                            card,
                            index,
                            session.scope(super::actions::TELECOM, 0xb2),
                            record,
                        )
                    })
                    .is_err()
                {
                    wire::put(&mut response.items, 0x90, &[2]);
                    break;
                }
                continue;
            }
            (0x22 | 0xa2, _) => (),
            _ => {
                let reason = if matches!(tag, 0x81..=0x83) { 2 } else { 1 };
                wire::put(&mut response.items, 0x90, &[reason]);
                break;
            }
        }
        let Ok((cmd, has_le)) = file_apdu(value) else {
            wire::put(&mut response.items, 0x90, &[2]);
            break;
        };
        let (sw, data, failed) = match execute_apdu(card, index, session, &cmd, has_le) {
            Ok((sw, data)) => (sw, data, false),
            Err(sw) => (sw.0, Vec::new(), true),
        };
        if !response.indefinite
            && !has_le
            && !failed
            && !commands.is_empty()
            && response.remaining(response.count + 1) >= 4
        {
            continue;
        }
        let sw = response.append_apdu(sw, data)?;
        if failed {
            actions.on_error();
        }
        if failed || sw == 0x62f1 {
            break;
        }
    }
    actions.offer(card);
    if keep {
        card.port.channels.retain_remote(
            &session.instance,
            core::mem::take(&mut session.channel),
            persistent,
        );
    } else if previous.is_some() {
        card.reconcile_ber_transfers();
    }
    Ok(response.finish())
}

fn file_apdu(value: &[u8]) -> Result<(Command<'_>, bool)> {
    let mut cmd = Command::parse(value)?;
    let has_le = cmd.le.is_some();
    if matches!(
        (cmd.extended, cmd.le),
        (false, Some(256)) | (true, Some(65536))
    ) {
        cmd.le = None;
    }
    Ok((cmd, has_le))
}

pub(super) fn file_after_receipt(
    card: &mut Card,
    index: usize,
    session: &mut Session,
    mut commands: &[u8],
    actions: &mut super::actions::Actions,
) {
    while !commands.is_empty() {
        match next_item(&mut commands) {
            Ok((0x81, [0x82])) => (),
            Ok((tag @ (0x81 | 0x82), value)) => {
                if actions
                    .accept(card, tag, value, |record| {
                        super::actions::record_fields(
                            card,
                            index,
                            session.scope(super::actions::TELECOM, 0xb2),
                            record,
                        )
                    })
                    .is_err()
                {
                    break;
                }
            }
            Ok((0x22 | 0xa2, value)) => {
                let Ok((cmd, has_le)) = file_apdu(value) else {
                    break;
                };
                match execute_apdu(card, index, session, &cmd, has_le) {
                    Ok((0x62f1, _)) => break,
                    Ok(_) => (),
                    Err(_) => {
                        actions.on_error();
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    actions.offer(card);
}

fn execute_apdu(
    card: &mut Card,
    index: usize,
    session: &mut Session,
    cmd: &Command,
    has_le: bool,
) -> Result<(u16, Vec<u8>)> {
    if matches!(cmd.ins, 0xcb | 0xdb) {
        if cmd.cla != 0x80 {
            return Err(Sw::CLASS);
        }
        if (cmd.ins == 0xcb) != has_le {
            return Err(Sw::LENGTH);
        }
        return session.object_command(card, index, cmd);
    }
    check_instruction(cmd.cla, cmd.ins)?;
    match cmd.ins {
        0xc0 => return Err(Sw(0x6d00)),
        0xb0 | 0xb2 if !has_le || !cmd.data.is_empty() => return Err(Sw::LENGTH),
        ins if has_le
            && (super::pin::is_instruction(ins)
                || matches!(ins, 0xd4 | 0xd6 | 0xdc | 0x04 | 0x44 | 0xe0 | 0xe4)) =>
        {
            return Err(Sw::LENGTH)
        }
        _ => (),
    }
    let (sw, data) = session.command(card, index, cmd)?;
    if !matches!(cmd.ins, 0xa4 | 0xa2 | 0x32) {
        return Ok((sw, data));
    }
    // Expanded case-4 commands return their data directly.
    let Some((status, mut data)) = session.pending.take() else {
        return Ok((sw, data));
    };
    if !has_le {
        data.clear();
    } else if let Some(le) = cmd.le {
        if data.len() > le {
            data.truncate(le);
            return Ok((0x62f1, data));
        }
    }
    Ok((status, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_registry_query_is_scoped_to_the_recipient() {
        let tar = [0x6c, 0x75, 0x65];
        let aid = [0xf0, 0, 0, 0, 1];
        let mut query = alloc::vec![0x80, 0xf2, 0x40, 2, 7, 0x4f, 5];
        query.extend(aid);
        assert!(initial_registry_query(tar, &query, &aid));
        assert!(!initial_registry_query(tar, &query, &[0xf0, 0, 0, 0, 2]));

        let apdu = [&query[..], &[0]].concat();
        let item = wire::tlv(0x22, &apdu);
        let definite = wire::tlv(0xaa, &item);
        let indefinite = [&[0xae, 0x80][..], &item, &[0, 0]].concat();
        for script in [&definite, &indefinite] {
            assert!(initial_registry_query(tar, script, &aid));
            assert!(!initial_registry_query(tar, script, b"other"));
            assert!(!initial_registry_query([0; 3], script, &aid));
        }
        let extra = wire::tlv(0xaa, &[&item[..], &item].concat());
        assert!(!initial_registry_query(tar, &extra, &aid));

        query.extend([0, 0xc0, 0, 0, 0]);
        assert!(initial_registry_query(tar, &query, &aid));
        query[4] = 6;
        assert!(!initial_registry_query(tar, &query, &aid));
        query[4] = 7;
        query.extend([0x80, 0xca, 0, 0x66, 0]);
        assert!(!initial_registry_query(tar, &query, &aid));
    }

    #[test]
    fn standalone_push_keeps_tar_restrictions_and_apdu_length_semantics() {
        let mut script = [0xaa, 10, 0x22, 8, 0x80, 0xec, 1, 2, 2, 0x36, 0, 0];
        assert!(RfmPush::parse([0xb0, 1, 0x1f], &script).unwrap().is_none());
        let tar = [0xb0, 1, 0x20];
        let result = [1, 0x6f, 0, 0x83, 2, 0x3a, 1];
        let push = RfmPush::parse(tar, &script).unwrap().unwrap();
        assert_eq!(push.fields, &[0x36, 0]);
        assert_eq!(
            push.reply.encode(&result, 12).unwrap(),
            [0xab, 10, 0x80, 1, 1, 0x23, 5, 0x83, 2, 0x3a, 0x62, 0xf1]
        );
        assert_eq!(push.reply.encode(&result, 8), Err(Sw::LENGTH));
        script[11] = 2;
        let push = RfmPush::parse(tar, &script).unwrap().unwrap();
        assert_eq!(
            push.reply.encode(&result, 100).unwrap(),
            [0xab, 9, 0x80, 1, 1, 0x23, 4, 0x83, 2, 0x62, 0xf1]
        );
        script[1] -= 1;
        script[3] -= 1;
        let push = RfmPush::parse(tar, &script[..11]).unwrap().unwrap();
        assert_eq!(
            push.reply.encode(&result, 100).unwrap(),
            [0xab, 7, 0x80, 1, 1, 0x23, 2, 0x6f, 0]
        );
        // A trailing byte invalidates the outer length, leaving normal script error handling in charge.
        assert!(RfmPush::parse(tar, &script).unwrap().is_none());
    }
}
