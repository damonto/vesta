//! ETSI TS 102 241 §§6.5-6.6 and Annex A: proactive command and response handlers.
use super::{
    element, find, transfer, Call, Execution, Failure, Method, Result, Transfer, Value, View,
    BOUNDS, OVERFLOW, UNAVAILABLE,
};
use alloc::{vec, vec::Vec};
use core::cell::Cell;

// In short FETCH the BER tag and the two-byte length share the 256-byte limit.
pub(super) const CAPACITY: usize = 253;
const COMMAND_NOT_ALLOWED: u16 = 15;

pub(in crate::jcvm) struct Proactive {
    pub(in crate::jcvm) geo_listener: Option<crate::jcvm::geo::Listener>,
    pub(in crate::jcvm) available: bool,
    pub(in crate::jcvm) command: Option<Vec<u8>>,
    pub(super) list: Vec<u8>,
    pub(super) selected: Cell<i16>,
    pub(super) reply: Option<Vec<u8>>,
    pub(super) reply_selected: Cell<i16>,
    number: u8,
}

impl Default for Proactive {
    fn default() -> Self {
        Self {
            geo_listener: None,
            available: false,
            command: None,
            list: Vec::new(),
            selected: Cell::new(-1),
            reply: None,
            reply_selected: Cell::new(-1),
            number: 0,
        }
    }
}

impl Proactive {
    pub(in crate::jcvm) fn receive(&mut self, response: &[u8]) {
        self.reply = Some(response.into());
        self.reply_selected.set(-1);
    }

    pub(in crate::jcvm) fn send_geo(
        &mut self,
        fields: &[u8],
        listener: crate::jcvm::geo::Listener,
    ) -> core::result::Result<(), u16> {
        self.init(0x16, 0, 0x82, fields)
            .and_then(|_| self.send(0, None, None))
            .map_err(|error| match error {
                Failure::Toolkit(reason) => reason,
                Failure::Java(_) => super::BAD_PARAMETER,
            })?;
        self.geo_listener = Some(listener);
        Ok(())
    }
    fn init(&mut self, kind: u8, qualifier: u8, device: u8, extra: &[u8]) -> Result<()> {
        self.begin_command(kind, qualifier, device, extra.len())?
            .extend_from_slice(extra);
        Ok(())
    }

    fn begin_command(
        &mut self,
        kind: u8,
        qualifier: u8,
        device: u8,
        extra_len: usize,
    ) -> Result<&mut Vec<u8>> {
        if extra_len > CAPACITY - 9 {
            return Err(Failure::Toolkit(OVERFLOW));
        }
        self.number = crate::next_proactive_command_number(self.number);
        self.list.clear();
        self.list.reserve(9 + extra_len);
        self.list
            .extend([0x81, 3, self.number, kind, qualifier, 0x82, 2, 0x81, device]);
        self.selected.set(-1);
        Ok(&mut self.list)
    }

    fn send(
        &mut self,
        timer_mask: u8,
        bip: Option<&crate::BipChannels>,
        services: Option<&crate::toolkit_identifiers::Services>,
    ) -> Result<()> {
        let denied = || Failure::Toolkit(COMMAND_NOT_ALLOWED);
        let mut pos = 0;
        let mut command = None;
        let mut timer = None;
        let mut service = None;
        let mut duplicate_service = false;
        let mut declaration = None;
        let mut devices: Option<&[u8]> = None;
        let mut duplicate_devices = false;
        while pos < self.list.len() {
            let first = pos == 0;
            let item = element(&self.list, pos).ok_or_else(denied)?;
            pos = item.value.end;
            let data = &self.list[item.value];
            match item.tag.map(|tag| tag & 0x7f) {
                Some(1) => {
                    let [_, kind, qualifier] = data else {
                        return Err(denied());
                    };
                    if command.replace((*kind, *qualifier)).is_some() {
                        return Err(denied());
                    }
                    if matches!(kind, 0x72 | 0x73) {
                        if !first || !plain_ecat(*kind, *qualifier, &self.list[pos..], timer_mask) {
                            return Err(denied());
                        }
                        // Inner resource identifiers belong to the addressed client.
                        break;
                    }
                }
                Some(2) => duplicate_devices |= devices.replace(data).is_some(),
                Some(0x41) => duplicate_service |= service.replace(data).is_some(),
                Some(0x24) if timer.replace(data).is_some() => return Err(denied()),
                _ => (),
            }
        }
        let (kind, qualifier) = command.ok_or_else(denied)?;
        match kind {
            // CAT system commands and DECLARE SERVICE require system resources.
            3..=5 | 0x25 => return Err(denied()),
            0x47 => {
                let Some([0..=4, id @ 0..=7, record @ ..]) = service else {
                    return Err(denied());
                };
                if duplicate_service
                    || duplicate_devices
                    || devices != Some(&[0x81, 0x82])
                    || !services.is_some_and(|s| s.ids.mask() & (1 << id) != 0)
                    || !matches!((qualifier, record), (0, [_, ..]) | (1, [0]))
                {
                    return Err(denied());
                }
                declaration = Some((*id, qualifier == 0));
            }
            0x40 if !bip.is_some_and(crate::BipChannels::can_open) => return Err(denied()),
            0x41..=0x43 => match devices {
                Some([0x81, id @ 0x21..=0x27])
                    if !duplicate_devices && bip.is_some_and(|owned| owned.contains(id & 7)) => {}
                _ => return Err(denied()),
            },
            0x27 => match timer {
                Some([id @ 1..=8]) if timer_mask & (1 << (id - 1)) != 0 => (),
                _ => return Err(denied()),
            },
            _ => (),
        }
        let mut bytes = vec![0xd0];
        append_length(&mut bytes, self.list.len());
        bytes.extend_from_slice(&self.list);
        self.command = Some(bytes);
        if let Some(services) = services {
            services.start(declaration);
        }
        Ok(())
    }
}

// TS 102 223 §§6.6.42–43. Class u permits only a plain command or a session
// end. Security association setup and protected containers require class x.
fn plain_ecat(kind: u8, qualifier: u8, mut fields: &[u8], timer_mask: u8) -> bool {
    fn take<'a>(fields: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
        let item = element(fields, 0)?;
        if item.tag.map(|t| t & 0x7f) != Some(tag) {
            return None;
        }
        let value = &fields[item.value.clone()];
        *fields = &fields[item.value.end..];
        Some(value)
    }

    if qualifier != 0 || !matches!(take(&mut fields, 2), Some([0x81, 0x31..=0x3f])) {
        return false;
    }
    if kind == 0x73 {
        return fields.is_empty();
    }
    let Some([_, inner, _]) = take(&mut fields, 1) else {
        return false;
    };
    if matches!(inner, 0x72 | 0x73) || !matches!(take(&mut fields, 2), Some([0x81, _])) {
        return false;
    }
    let timer_mask = (*inner == 0x27).then_some(timer_mask);
    let mut pos = 0;
    let mut timer = None;
    while pos < fields.len() {
        let Some(item) = element(fields, pos) else {
            return false;
        };
        if matches!(item.tag.map(|tag| tag & 0x7f), Some(1 | 2 | 0x60)) {
            return false;
        }
        if timer_mask.is_some() && item.tag.map(|tag| tag & 0x7f) == Some(0x24) {
            let [id @ 1..=8] = fields[item.value.clone()] else {
                return false;
            };
            if timer.replace(id).is_some() {
                return false;
            }
        }
        pos = item.value.end;
    }
    timer_mask.is_none_or(|mask| timer.is_some_and(|id| mask & (1 << (id - 1)) != 0))
}

fn append_length(bytes: &mut Vec<u8>, length: usize) {
    if length >= 128 {
        bytes.push(0x81);
    }
    bytes.push(length as u8);
}

impl Call {
    pub(super) fn command(self, cx: &mut Execution<'_>, args: &[Value]) -> Result<Option<Value>> {
        use Method::*;
        use Value::Short as S;
        match (self.method, args) {
            (Init, [S(kind), S(qualifier), S(device)]) => {
                cx.proactive
                    .init(*kind as u8, *qualifier as u8, *device as u8, &[])?
            }
            (MoreTime, []) => cx.proactive.init(2, 0, 0x82, &[])?,
            (CloseChannel, [S(id)]) => cx.proactive.init(0x41, 0, 0x20 | (*id as u8 & 7), &[])?,
            (
                DisplayText | GetInkey | GetInput,
                [S(qualifier), S(dcs), buffer, S(offset), S(n), lengths @ ..],
            ) => {
                let source = super::util::read(*buffer, cx.buffer, cx.arrays)?;
                let text = &source[super::util::range(*offset, *n, source.len())?];
                let (kind, device, response_length): (u8, u8, &[u8]) = match (self.method, lengths)
                {
                    (DisplayText, []) => (0x21, 2, &[]),
                    (GetInkey, []) => (0x22, 0x82, &[]),
                    (GetInput, [S(min), S(max)]) => {
                        (0x23, 0x82, &[0x91, 2, *min as u8, *max as u8])
                    }
                    _ => return Err(super::util::UtilError::InvalidArguments.into()),
                };
                let value_len = 1 + text.len(); // DCS followed by the prompt.
                let extra_len =
                    2 + usize::from(value_len >= 128) + value_len + response_length.len();
                let fields =
                    cx.proactive
                        .begin_command(kind, *qualifier as u8, device, extra_len)?;
                fields.push(0x8d);
                append_length(fields, value_len);
                fields.push(*dcs as u8);
                fields.extend_from_slice(text);
                fields.extend_from_slice(response_length);
            }
            (Send, []) => {
                if cx.transaction.is_some() {
                    cx.abort_transaction()
                        .map_err(|_| super::util::UtilError::InvalidArguments)?;
                }
                cx.proactive.send(
                    cx.environment.timers.map_or(0, |timers| timers.mask()),
                    cx.environment.bip,
                    cx.environment.services,
                )?;
                cx.response.available = false;
                // The interpreter pushes the general result when the callback resumes.
                return Ok(None);
            }
            _ => return Err(super::util::UtilError::InvalidArguments.into()),
        }
        Ok(None)
    }

    pub(super) fn response_value(
        self,
        cx: &mut Execution<'_>,
        view: View<'_>,
        args: &[Value],
    ) -> Result<i16> {
        use Method::*;
        use Value::Short as S;
        let tag = match self.method {
            GeneralResult | AdditionalLength | CopyAdditional => 3,
            TextLength | TextCodingScheme | CopyText => 0x0d,
            CopyChannel => 0x36,
            _ => return Err(super::util::UtilError::InvalidArguments.into()),
        };
        view.select(cx, -1);
        let (offset, tlv) = find(view.list(cx), tag, 1)?.ok_or(Failure::Toolkit(UNAVAILABLE))?;
        view.select(cx, offset as i16);
        let range = tlv.value;
        let length = range.len().saturating_sub(1) as i16;
        match (self.method, args) {
            (GeneralResult | TextCodingScheme, []) => view.list(cx)[range]
                .first()
                .map(|b| i16::from(*b as i8))
                .ok_or(Failure::Toolkit(BOUNDS)),
            (TextLength | AdditionalLength, []) => Ok(length),
            (CopyText | CopyAdditional | CopyChannel, [buffer, S(at), rest @ ..]) => {
                let n = match rest {
                    [] => length,
                    [S(n)] => *n,
                    _ => return Err(super::util::UtilError::InvalidArguments.into()),
                };
                let offset = i16::from(self.method != CopyChannel && !range.is_empty());
                transfer(
                    cx,
                    view,
                    range,
                    Transfer {
                        offset,
                        buffer: *buffer,
                        at: *at,
                        length: n,
                        compare: false,
                    },
                )
            }
            _ => Err(super::util::UtilError::InvalidArguments.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn more_time_cycles_through_all_assignable_command_numbers() {
        let mut handler = Proactive::default();
        for number in (1..=0xfe).chain([1, 2]) {
            assert!(handler.init(2, 0, 0x82, &[]).is_ok());
            assert!(handler.send(0, None, None).is_ok());
            assert_eq!(handler.command.take().unwrap()[4], number);
        }
    }

    #[test]
    fn command_container_delivers_the_embedded_command_to_the_addressed_client() {
        let mut handler = Proactive::default();
        let display = [0x81, 3, 7, 0x21, 0, 0x82, 2, 0x81, 2, 0x8d, 2, 4, b'X'];
        assert!(handler.init(0x72, 0, 0x35, &display).is_ok());
        assert!(handler.send(0, None, None).is_ok());
        let fetch = handler.command.take().unwrap();
        assert_eq!(
            &fetch[..11],
            &[0xd0, 22, 0x81, 3, 1, 0x72, 0, 0x82, 2, 0x81, 0x35]
        );
        assert_eq!(&fetch[11..], &display);

        for (kind, destination, inner) in [
            (0x21, 0x35, &display[..]),
            (0x72, 0x82, &display[..]),
            (0x72, 0x35, &display[..5]),
            (0x72, 0x35, &[0x81, 3, 7, 0x72, 0, 0x82, 2, 0x81, 0x35]),
            (
                0x72,
                0x35,
                &[0x81, 3, 7, 0x21, 0, 0x82, 2, 0x81, 2, 0x81, 3, 8, 2, 0],
            ),
        ] {
            assert!(handler.init(kind, 0, destination, inner).is_ok());
            assert!(matches!(
                handler.send(0, None, None),
                Err(Failure::Toolkit(COMMAND_NOT_ALLOWED))
            ));
        }
    }

    #[test]
    fn ecat_security_objects_require_a_negotiated_channel() {
        let mut handler = Proactive::default();
        let display = [0x81, 3, 7, 0x21, 0, 0x82, 2, 0x81, 2, 0x8d, 2, 4, b'X'];
        let sequence = [0x21, 3, 0, 0, 1];
        let mac = [0x60, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        let template = [0xa3, 3, 0x86, 1, 0x80];
        let protected = [sequence.as_slice(), &display, &mac].concat();
        let encrypted = [&[0xa2, 16][..], &[0; 16], &mac].concat();
        for (kind, qualifier, destination, data) in [
            (0x72, 0, 0x31, &[][..]),
            (0x72, 0, 0x31, protected.as_slice()),
            (0x72, 0, 0x31, &protected[sequence.len()..]),
            (0x72, 0, 0x31, encrypted.as_slice()),
            (0x73, 0, 0x82, &[]),
            (0x73, 0, 0x31, &template),
            (0x73, 1, 0x31, &template),
            (0x73, 2, 0x31, &template),
            (0x73, 3, 0x31, &template),
            (0x73, 4, 0x31, &[]),
        ] {
            assert!(handler.init(kind, qualifier, destination, data).is_ok());
            assert!(matches!(
                handler.send(0, None, None),
                Err(Failure::Toolkit(COMMAND_NOT_ALLOWED))
            ));
            assert!(handler.command.is_none());
        }
        assert!(handler.init(0x73, 0, 0x31, &[]).is_ok());
        assert!(handler.send(0, None, None).is_ok());
        assert_eq!(
            &handler.command.unwrap()[5..],
            &[0x73, 0, 0x82, 2, 0x81, 0x31]
        );
    }

    #[test]
    fn send_preserves_the_command_and_keeps_the_reply_separate() {
        let mut handler = Proactive::default();
        assert!(handler.init(0x21, 0, 2, &[0x8d, 2, 4, b'X']).is_ok());
        assert!(handler.send(0, None, None).is_ok());
        assert_eq!(
            handler.command.take().unwrap(),
            [0xd0, 13, 0x81, 3, 1, 0x21, 0, 0x82, 2, 0x81, 2, 0x8d, 2, 4, b'X']
        );
        let original = handler.list.clone();
        handler.receive(&[0x83, 1, 0x20]);
        assert_eq!(handler.reply.as_deref(), Some(&[0x83, 1, 0x20][..]));
        assert_eq!(handler.list, original);
        assert_eq!(handler.reply_selected.get(), -1);
        assert!(handler.init(2, 0, 0x82, &[]).is_ok());
        assert_eq!(handler.list[2], 2);
    }

    #[test]
    fn declare_service_validates_the_record_and_its_owner_before_fetch() {
        let services = crate::toolkit_identifiers::Services::new(None, 2);
        assert_eq!(services.ids.allocate(), Some(0));
        let mut handler = Proactive::default();
        for (qualifier, device, record, allowed) in [
            (0, 0x82, &[0xc1, 3, 1, 0, 0x55][..], true),
            (1, 0x82, &[0xc1, 3, 1, 0, 0], true),
            (1, 0x82, &[0xc1, 3, 1, 0, 0x55], false),
            (2, 0x82, &[0xc1, 3, 1, 0, 0], false),
            (0, 0x82, &[0xc1, 3, 1, 8, 0], false),
            (0, 0x82, &[0xc1, 3, 1, 1, 0], false),
            (0, 0x82, &[0xc1, 2, 1, 0], false),
            (0, 0x82, &[0xc1, 3, 1, 0, 0, 0x41, 3, 1, 0, 0], false),
            (0, 2, &[0xc1, 3, 1, 0, 0], false),
        ] {
            assert!(handler.init(0x47, qualifier, device, record).is_ok());
            assert_eq!(handler.send(0, None, Some(&services)).is_ok(), allowed);
        }
        // An interleaved APDU may release and reacquire the same identifier
        // while the original command awaits a terminal response.
        assert!(handler.init(0x47, 0, 0x82, &[0xc1, 3, 1, 0, 0]).is_ok());
        assert!(handler.send(0, None, Some(&services)).is_ok());
        assert!(services.release(0));
        assert_eq!(services.ids.allocate(), Some(0));
        services.finish(true);
        assert_eq!(services.session().declared, 0);
    }

    #[test]
    fn timer_management_needs_the_owners_identifier_and_rejects_ambiguous_commands() {
        let mut handler = Proactive::default();
        for (details, granted) in [
            (&[0xa4, 1, 8][..], true),
            (&[0xa4, 1, 7][..], false),
            (&[0xa4, 1, 0][..], false),
            (&[0xa4, 1, 8, 0x24, 1, 7][..], false),
            (&[0xa4, 1, 8, 0x81, 3, 3, 5, 0][..], false),
            (&[][..], false),
        ] {
            assert!(handler.init(0x27, 1, 0x82, details).is_ok());
            assert_eq!(handler.send(0x80, None, None).is_ok(), granted);
        }
        for command in [3, 4, 5, 0x25, 0x40, 0x41, 0x42, 0x43, 0x47] {
            assert!(handler.init(command, 0, 0x82, &[]).is_ok());
            assert!(matches!(
                handler.send(0xff, None, None),
                Err(Failure::Toolkit(COMMAND_NOT_ALLOWED))
            ));
        }
    }
}
