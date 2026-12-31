//! Applet-owned and system comprehension TLV handlers from ETSI TS 102 241 Annex A.
use super::{
    util, ArrayKind, Error, ExceptionClass, Execution, HeapArray, HeapObject, Lifetime, MethodType,
    Value,
};
use alloc::vec::Vec;
use core::{cell::Cell, ops::Range};

mod proactive;
pub(super) use proactive::Proactive;

const OVERFLOW: u16 = 1;
const UNAVAILABLE: u16 = 3;
const BOUNDS: u16 = 8;
const BAD_PARAMETER: u16 = 14;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    Envelope,
    TerminalCapability,
    UsatEnvelope,
    TpUdlOffset,
    UserDataLength,
    SecuredDataOffset,
    SecuredDataLength,
    MessageOffset,
    MessageLength,
    Response,
    Proactive,
    ProactiveResponse,
    Init,
    Send,
    DisplayText,
    GetInkey,
    GetInput,
    CloseChannel,
    MoreTime,
    GeneralResult,
    AdditionalLength,
    CopyAdditional,
    TextLength,
    TextCodingScheme,
    CopyText,
    CopyChannel,
    Post,
    PostBer,
    ItemId,
    ChannelId,
    ChannelStatus,
    Build,
    BuildFrom,
    Length,
    Capacity,
    Copy,
    Find,
    ValueLength,
    Byte,
    Short,
    CopyValue,
    Compare,
    FindCopy,
    FindCopyRange,
    FindCompare,
    FindCompareRange,
    Clear,
    AppendArray,
    AppendSlice,
    AppendByte,
    AppendShort,
    AppendBytes,
    AppendByteShort,
    AppendShorts,
    AppendByteSlice,
    AppendSlices,
    Tag,
    Size,
    SetTag,
}

#[derive(Clone, Copy)]
pub(super) struct Call {
    pub(super) owner: u16,
    pub(super) method: Method,
}

enum Failure {
    Toolkit(u16),
    Java(util::UtilError),
}

impl From<util::UtilError> for Failure {
    fn from(e: util::UtilError) -> Self {
        Self::Java(e)
    }
}
type Result<T> = core::result::Result<T, Failure>;

pub(super) fn is_native(class: Option<u16>, package: Option<u8>) -> bool {
    matches!(class.map(u16::to_be_bytes), Some([p, 2 | 10]) if Some(p) == package)
}

/// The handler's list excludes the optional outer BER tag and unused capacity.
pub(super) fn contents<'a>(
    value: Value,
    environment: &super::AppletEnvironment<'a>,
    objects: &[HeapObject],
    arrays: &'a [HeapArray],
    envelope: Option<&Envelope<'a>>,
    response: &'a Response,
    proactive: &'a Proactive,
) -> core::result::Result<&'a [u8], util::UtilError> {
    let index = match value {
        Value::TerminalCapabilityHandler => {
            return environment
                .terminal_capability
                .ok_or(util::UtilError::InvalidArguments)
        }
        Value::EnvelopeHandler | Value::UsatEnvelopeHandler => {
            return envelope
                .map(|e| e.list)
                .ok_or(util::UtilError::InvalidArguments);
        }
        Value::EnvelopeResponseHandler if response.available => return Ok(&response.list),
        Value::ProactiveHandler if proactive.available => return Ok(&proactive.list),
        Value::ProactiveResponseHandler if proactive.available => {
            return Ok(proactive.reply.as_deref().unwrap_or_default());
        }
        Value::Object(index) => index,
        Value::Null => return Err(util::UtilError::Raised(ExceptionClass::NullPointer)),
        _ => return Err(util::UtilError::InvalidArguments),
    };
    let object = objects
        .get(index)
        .filter(|o| {
            is_native(
                o.class,
                environment.interfaces.and_then(|i| i.toolkit_package),
            )
        })
        .ok_or(util::UtilError::InvalidArguments)?;
    let [array, length, _, _] = object.fields.as_slice() else {
        return Err(util::UtilError::InvalidArguments);
    };
    usize::try_from(array.get())
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|index| arrays.get(index))
        .and_then(|array| array.bytes.get(..length.get() as usize))
        .ok_or(util::UtilError::InvalidArguments)
}

/// Temporary JCRE entry point. Its cursor belongs to one callback.
pub(super) struct Envelope<'a> {
    pub(super) formatted: bool,
    pub(super) tag: u8,
    pub(super) list: &'a [u8],
    pub(super) selected: Cell<i16>,
    pub(super) usat_selected: Cell<i16>,
}
impl<'a> Envelope<'a> {
    pub(super) fn poll_duration_tenths(&self) -> Option<u32> {
        let (_, duration) = find(self.list, 4, 1).ok()??;
        crate::apdu::poll_duration_tenths(&self.list[duration.value])
    }

    pub(super) fn new(tag: u8, list: &'a [u8], formatted: bool) -> Self {
        Self {
            formatted,
            tag,
            list,
            selected: Cell::new(-1),
            usat_selected: Cell::new(-1),
        }
    }
}

/// Short ENVELOPE responses can be retrieved in one GET RESPONSE, up to 256 bytes.
const RESPONSE_CAPACITY: usize = 256;

#[derive(Default)]
pub(super) struct Response {
    pub(super) available: bool,
    capacity: usize,
    list: Vec<u8>,
    selected: Cell<i16>,
    pub(super) posted: Option<crate::PostedEnvelope>,
}

impl Response {
    pub(super) fn begin(&mut self, event: crate::ToolkitEvent) {
        self.capacity = match event {
            // TS 31.111 §7.1.1.2 limits the complete SMS-PP acknowledgement.
            crate::ToolkitEvent::UnformattedSmsPpEnv => 128,
            crate::ToolkitEvent::UnformattedUssd => 182,
            _ => RESPONSE_CAPACITY,
        };
        self.available = true;
        self.selected.set(-1);
    }

    fn post(
        &mut self,
        success: bool,
        tag: Option<u8>,
    ) -> core::result::Result<(), super::ApduError> {
        let len = self.list.len();
        let data = if let Some(tag) = tag {
            let header_len = if len < 128 { 2 } else { 3 };
            if header_len + len > self.capacity {
                return Err(super::ApduError::BadLength);
            }
            let mut data = Vec::with_capacity(header_len + len);
            data.push(tag);
            if len >= 128 {
                data.push(0x81);
            }
            data.push(len as u8);
            data.append(&mut self.list);
            data
        } else {
            core::mem::take(&mut self.list)
        };
        self.available = false;
        self.posted = Some(crate::PostedEnvelope { success, data });
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum View<'e> {
    TerminalCapability,
    Applet { object: usize, array: usize },
    Envelope(&'e Envelope<'e>, &'e Cell<i16>),
    Response,
    Proactive,
    ProactiveResponse,
}

impl<'e> View<'e> {
    fn list<'a>(self, cx: &'a Execution<'_>) -> &'a [u8]
    where
        'e: 'a,
    {
        match self {
            Self::Applet { object, array } => {
                &cx.arrays[array].bytes[..cx.objects[object].fields[1].get() as usize]
            }
            Self::TerminalCapability => cx.environment.terminal_capability.unwrap_or_default(),
            Self::Envelope(envelope, _) => envelope.list,
            Self::Response => &cx.response.list,
            Self::Proactive => &cx.proactive.list,
            Self::ProactiveResponse => cx.proactive.reply.as_deref().unwrap_or_default(),
        }
    }

    fn cursor<'a>(self, cx: &'a Execution<'_>) -> &'a Cell<i16>
    where
        'e: 'a,
    {
        match self {
            Self::Applet { object, .. } => &cx.objects[object].fields[2],
            Self::TerminalCapability => &cx.capability_cursor,
            Self::Envelope(_, cursor) => cursor,
            Self::Response => &cx.response.selected,
            Self::Proactive => &cx.proactive.selected,
            Self::ProactiveResponse => &cx.proactive.reply_selected,
        }
    }

    fn select(self, cx: &Execution<'_>, offset: i16) {
        self.cursor(cx).set(offset);
        if matches!(self, Self::Applet { .. }) {
            cx.dirty.set(true);
        }
    }

    fn find(self, list: &[u8], tag: i16, occurrence: i16) -> Result<Option<(usize, Element)>> {
        if matches!(self, Self::TerminalCapability) {
            find_element(list, tag, occurrence, capability_element)
        } else {
            find(list, tag, occurrence)
        }
    }
}

struct Element {
    tag: Option<u8>,
    value: Range<usize>,
}

// Extended comprehension tags cannot match a one-byte tag, but must be skipped
// as a unit when searching for a later element.
fn element(list: &[u8], at: usize) -> Option<Element> {
    let width = if *list.get(at)? == 0x7f { 3 } else { 1 };
    tagged_element(list, at, width)
}

// TS 102 221 §11.1.19.2.0. A9 contains BER tags. Skip private tags of
// arbitrary width without interpreting their continuation bytes as lengths.
fn capability_element(list: &[u8], at: usize) -> Option<Element> {
    let width = if *list.get(at)? & 0x1f == 0x1f {
        2 + list[at + 1..].iter().position(|b| b & 0x80 == 0)?
    } else {
        1
    };
    tagged_element(list, at, width)
}

fn tagged_element(list: &[u8], at: usize, width: usize) -> Option<Element> {
    let mut pos = at + width;
    let length = *list.get(pos)?;
    pos += 1;
    let length = match length {
        0..=127 => usize::from(length),
        0x81..=0x83 => {
            let end = pos + usize::from(length & 0x7f);
            let result = list
                .get(pos..end)?
                .iter()
                .fold(0usize, |n, b| n * 256 + usize::from(*b));
            pos = end;
            result
        }
        _ => return None,
    };
    let end = pos.checked_add(length)?;
    (end <= list.len()).then_some(Element {
        tag: (width == 1).then_some(list[at]),
        value: pos..end,
    })
}

pub(super) fn validate(
    object: &HeapObject,
    arrays: &[HeapArray],
) -> core::result::Result<(), Error> {
    let [array, length, selected, tag] = object.fields.as_slice() else {
        return Err(Error::Encoding);
    };
    let index = usize::try_from(array.get())
        .ok()
        .and_then(|n| n.checked_sub(1))
        .ok_or(Error::Encoding)?;
    let storage = arrays.get(index).ok_or(Error::Encoding)?;
    if storage.kind != ArrayKind::Byte
        || storage.lifetime != Lifetime::Persistent
        || storage.read_only
        || storage.global
        || storage.bytes.len() > i16::MAX as usize
        || i8::try_from(tag.get()).is_err()
    {
        return Err(Error::Encoding);
    }
    let list = storage
        .bytes
        .get(..length.get() as usize)
        .ok_or(Error::Encoding)?;
    if selected.get() != -1 {
        let expected = usize::try_from(selected.get()).map_err(|_| Error::Encoding)?;
        let mut pos = 0;
        loop {
            let tlv = element(list, pos).ok_or(Error::Encoding)?;
            if pos == expected {
                break;
            }
            pos = tlv.value.end;
            if pos > expected {
                return Err(Error::Encoding);
            }
        }
    }
    Ok(())
}

pub(crate) fn interface_arguments(
    package: u8,
    class: u8,
    token: u8,
) -> core::result::Result<&'static [MethodType], Error> {
    Ok(Call::interface(package, class, token)?.args())
}

// TS 43.019 Annex B. getTheHandler returns its concrete declaring class.
pub(crate) fn sim_factory_class(package: u8, class: u8, token: u8) -> Option<u16> {
    Call::sim_factory(package, class, token).map(|call| call.owner)
}

impl Call {
    pub(super) fn sim_factory(package: u8, class: u8, token: u8) -> Option<Self> {
        let method = match (class, token) {
            (5, 0) => Method::ProactiveResponse,
            (6, 0) => Method::Response,
            (8, 0) => Method::Envelope,
            (10, 0) => Method::Proactive,
            _ => return None,
        };
        Some(Self {
            owner: u16::from_be_bytes([package, class]),
            method,
        })
    }

    pub(super) fn builder(package: u8, token: u8) -> Self {
        Self {
            owner: u16::from_be_bytes([package, 0]),
            method: if token == 0 {
                Method::Build
            } else {
                Method::BuildFrom
            },
        }
    }
    pub(super) fn interface(
        package: u8,
        class: u8,
        token: u8,
    ) -> core::result::Result<Self, Error> {
        use Method::*;
        let method = match (class, token) {
            (_, 0) => Length,
            (_, 1) => Copy,
            (_, 2) => Find,
            (_, 3) => ValueLength,
            (_, 4) => Byte,
            (_, 5) => Short,
            (_, 6) => CopyValue,
            (_, 7) => Compare,
            (_, 8) => FindCopy,
            (_, 9) => FindCopyRange,
            (_, 10) => FindCompare,
            (_, 11) => FindCompareRange,
            (_, 12) => Capacity,
            (2 | 4 | 5 | 10, 13) => Clear,
            (2 | 4 | 5 | 10, 14) => AppendArray,
            (2 | 4 | 5 | 10, 15) => AppendSlice,
            (2 | 4 | 5 | 10, 16) => AppendByte,
            (2 | 4 | 5 | 10, 17) => AppendShort,
            (2 | 4 | 5 | 10, 18) => AppendBytes,
            (2 | 4 | 5 | 10, 19) => AppendByteShort,
            (2 | 4 | 5 | 10, 20) => AppendShorts,
            (2 | 4 | 5 | 10, 21) => AppendByteSlice,
            (2 | 4 | 5 | 10, 22) => AppendSlices,
            (1 | 3, 13) | (10, 23) => Tag,
            (1 | 3, 14) | (10, 24) => Size,
            (4, 23) => Post,
            (4, 24) => PostBer,
            (3, 15) => ItemId,
            (3, 16) => ChannelId,
            (3, 17) => ChannelStatus,
            (10, 25) => SetTag,
            (5, 23) => Init,
            (5, 24) => Send,
            (5, 25) => DisplayText,
            (5, 26) => GetInkey,
            (5, 27) => GetInput,
            (5, 28) => CloseChannel,
            (5, 29) => MoreTime,
            (6, 13) => GeneralResult,
            (6, 14) => AdditionalLength,
            (6, 15) => CopyAdditional,
            (6, 16) => ItemId,
            (6, 17) => TextLength,
            (6, 18) => TextCodingScheme,
            (6, 19) => CopyText,
            (6, 20) => ChannelId,
            (6, 21) => ChannelStatus,
            (6, 22) => CopyChannel,
            _ => return Err(Error::Unsupported),
        };
        Ok(Self {
            owner: u16::from_be_bytes([package, class]),
            method,
        })
    }
    /// Virtual methods of the SIM API classes in TS 43.019 Annex B. Classes
    /// inherit the same method tokens from ViewHandler and EditHandler.
    pub(super) fn sim_virtual(
        package: u8,
        class: u8,
        token: u8,
    ) -> core::result::Result<Self, Error> {
        use Method::*;
        let method = match (class, token) {
            (2 | 4..=6 | 8 | 10, 1..=11) => match token {
                1 => Find,
                2 => CopyValue,
                3 => Compare,
                4 => Byte,
                5 => FindCopy,
                6 => FindCopyRange,
                7 => FindCompare,
                8 => FindCompareRange,
                9 => Copy,
                10 => Length,
                _ => ValueLength,
            },
            (4 | 6 | 10, 12) => AppendSlice,
            (4 | 6 | 10, 13) => AppendByte,
            (4 | 6 | 10, 14) => AppendBytes,
            (4 | 6 | 10, 15) => AppendByteSlice,
            (4 | 6 | 10, 16) => AppendArray,
            (4 | 6 | 10, 17) => Clear,
            (5 | 8, 12) => ItemId,
            (5, 13) => AdditionalLength,
            (5, 14) => TextLength,
            (5, 15) => CopyText,
            (5, 16) => CopyAdditional,
            (5, 17) => TextCodingScheme,
            (5, 18) => GeneralResult,
            (5, 19) | (8, 17) => ChannelId,
            (5, 20) => CopyChannel,
            (5, 21) | (6, 20) | (8, 18) | (10, 24) => Capacity,
            (6, 18) => Post,
            (6, 19) => PostBer,
            (8, 13) => SecuredDataOffset,
            (8, 14) => SecuredDataLength,
            (8, 15) => TpUdlOffset,
            (8, 16) => Tag,
            (8, 19) => UserDataLength,
            (10, 18) => GetInput,
            (10, 19) => DisplayText,
            (10, 20) => GetInkey,
            (10, 21) => Init,
            (10, 22) => Send,
            (10, 23) => CloseChannel,
            _ => return Err(Error::Unsupported),
        };
        Ok(Self {
            owner: u16::from_be_bytes([package, class]),
            method,
        })
    }

    pub(super) fn usat_interface(package: u8, token: u8) -> core::result::Result<Self, Error> {
        let method = match token {
            0..=17 => Self::interface(package, 3, token)?.method,
            18 => Method::TpUdlOffset,
            19 => Method::SecuredDataOffset,
            20 => Method::SecuredDataLength,
            21 => Method::UserDataLength,
            22 => Method::MessageOffset,
            23 => Method::MessageLength,
            _ => return Err(Error::Unsupported),
        };
        Ok(Self {
            owner: u16::from_be_bytes([package, 1]),
            method,
        })
    }

    pub(super) fn factory(self) -> bool {
        matches!(
            self.method,
            Method::Envelope
                | Method::TerminalCapability
                | Method::UsatEnvelope
                | Method::Response
                | Method::Proactive
                | Method::ProactiveResponse
                | Method::Build
                | Method::BuildFrom
        )
    }

    pub(super) fn args(self) -> &'static [MethodType] {
        use Method::*;
        use MethodType::{Buffer as B, Short as S};
        match self.method {
            PostBer | Build | Find | AppendByte | AppendShort => &[S, S],
            BuildFrom | AppendByteSlice => &[S, S, B, S, S],
            Copy | AppendArray | CopyAdditional | CopyChannel => &[B, S, S],
            Post | Byte | Short | SetTag | ChannelStatus | CloseChannel => &[S],
            CopyValue | Compare | AppendSlice => &[S, B, S, S],
            FindCopy | FindCompare => &[S, B, S],
            FindCopyRange | FindCompareRange => &[S, S, S, B, S, S],
            AppendBytes | AppendByteShort | AppendShorts | Init => &[S, S, S],
            DisplayText | GetInkey => &[S, S, B, S, S],
            GetInput => &[S, S, B, S, S, S, S],
            CopyText => &[B, S],
            AppendSlices => &[S, B, S, S, B, S, S],
            Envelope | UsatEnvelope | TerminalCapability | Response | Proactive
            | ProactiveResponse | Send | MoreTime | GeneralResult | AdditionalLength
            | TextLength | TextCodingScheme | ItemId | ChannelId | Length | Capacity
            | ValueLength | Clear | Tag | Size | TpUdlOffset | UserDataLength
            | SecuredDataOffset | SecuredDataLength | MessageOffset | MessageLength => &[],
        }
    }
    pub(super) fn result(self) -> Option<MethodType> {
        use Method::*;
        match self.method {
            Envelope | UsatEnvelope | TerminalCapability | Response | Proactive
            | ProactiveResponse | Build | BuildFrom => Some(MethodType::Interface(self.owner)),
            Post | PostBer | Clear | AppendArray | AppendSlice | AppendByte | AppendShort
            | AppendBytes | AppendByteShort | AppendShorts | AppendByteSlice | AppendSlices
            | SetTag | Init | DisplayText | GetInkey | GetInput | CloseChannel | MoreTime => None,
            _ => Some(MethodType::Short),
        }
    }
    pub(super) fn invoke(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> core::result::Result<Option<Value>, util::UtilError> {
        match self.run(cx, args) {
            Ok(result) => Ok(result),
            Err(Failure::Toolkit(reason)) => {
                cx.raise_with_reason(ExceptionClass::Toolkit, reason);
                Ok(None)
            }
            Err(Failure::Java(e)) => Err(e),
        }
    }
    fn run(self, cx: &mut Execution<'_>, args: &[Value]) -> Result<Option<Value>> {
        use Method::*;
        use Value::Short as S;
        if matches!(self.method, Proactive | ProactiveResponse) {
            if !cx.proactive.available {
                return Err(Failure::Toolkit(2));
            }
            let handler = if self.method == Proactive {
                Value::ProactiveHandler
            } else {
                Value::ProactiveResponseHandler
            };
            return Ok(Some(handler));
        }
        if self.method == TerminalCapability {
            if cx.environment.terminal_capability.is_none() {
                cx.raise_with_reason(ExceptionClass::UiccSystem, 1); // TERMINAL_CAPABILITY_NOT_AVAILABLE
                return Ok(None);
            }
            return Ok(Some(Value::TerminalCapabilityHandler));
        }
        if matches!(self.method, Envelope | UsatEnvelope) {
            return cx
                .envelope
                .as_ref()
                .map(|_| {
                    Some(if self.method == Envelope {
                        Value::EnvelopeHandler
                    } else {
                        Value::UsatEnvelopeHandler
                    })
                })
                .ok_or(Failure::Toolkit(2)); // HANDLER_NOT_AVAILABLE
        }
        if self.method == Response {
            return cx
                .response
                .available
                .then_some(Some(Value::EnvelopeResponseHandler))
                .ok_or(Failure::Toolkit(2));
        }
        if self.factory() {
            return self.build(cx, args);
        }
        let Some((&receiver, args)) = args.split_first() else {
            return Err(util::UtilError::InvalidArguments.into());
        };
        if !cx.accepts(MethodType::Interface(self.owner), receiver) {
            return Err(util::UtilError::InvalidArguments.into());
        }
        let (view, capacity, tag) = match receiver {
            Value::TerminalCapabilityHandler => {
                (View::TerminalCapability, 255, i16::from(0xa9u8 as i8))
            }
            Value::EnvelopeHandler | Value::UsatEnvelopeHandler => {
                let envelope = cx.envelope.ok_or(Failure::Toolkit(2))?;
                (
                    View::Envelope(
                        envelope,
                        if receiver == Value::UsatEnvelopeHandler {
                            &envelope.usat_selected
                        } else {
                            &envelope.selected
                        },
                    ),
                    envelope.list.len().max(usize::from(u8::MAX)),
                    i16::from(envelope.tag as i8),
                )
            }
            Value::ProactiveHandler if cx.proactive.available => {
                (View::Proactive, proactive::CAPACITY, 0)
            }
            Value::ProactiveResponseHandler if cx.proactive.available => {
                (View::ProactiveResponse, 255, 0)
            }
            Value::EnvelopeResponseHandler => {
                if !cx.response.available {
                    return Err(Failure::Toolkit(2));
                }
                (View::Response, cx.response.capacity, 0)
            }
            Value::Object(object)
                if is_native(cx.objects[object].class, Some(self.owner.to_be_bytes()[0])) =>
            {
                let fields = &cx.objects[object].fields;
                let array = fields[0].get() as usize - 1;
                (
                    View::Applet { object, array },
                    cx.arrays[array].bytes.len(),
                    fields[3].get(),
                )
            }
            _ => return Err(util::UtilError::InvalidArguments.into()),
        };
        let list = view.list(cx);
        let len = list.len();
        match (self.method, args) {
            (
                TpUdlOffset | UserDataLength | SecuredDataOffset | SecuredDataLength
                | MessageOffset | MessageLength,
                [],
            ) => {
                let (object, result) = match tag as u8 {
                    0xd9 if receiver == Value::UsatEnvelopeHandler
                        && matches!(self.method, SecuredDataOffset | SecuredDataLength)
                        && cx.envelope.is_some_and(|e| e.formatted) =>
                    {
                        let (at, tlv) =
                            find(list, 0x0a, 1)?.ok_or(Failure::Toolkit(UNAVAILABLE))?;
                        let (offset, length) = ussd_secured_range(&list[tlv.value])
                            .ok_or(Failure::Toolkit(UNAVAILABLE))?;
                        (
                            at,
                            if self.method == SecuredDataOffset {
                                offset
                            } else {
                                length
                            },
                        )
                    }
                    0xd2 if matches!(self.method, SecuredDataOffset | SecuredDataLength)
                        && cx.envelope.is_some_and(|e| e.formatted) =>
                    {
                        let (at, tlv) =
                            find(list, 0x0c, 1)?.ok_or(Failure::Toolkit(UNAVAILABLE))?;
                        let page = &list[tlv.value];
                        let (offset, length) =
                            secured_range(page, 6).ok_or(Failure::Toolkit(UNAVAILABLE))?;
                        (
                            at,
                            if self.method == SecuredDataOffset {
                                offset
                            } else {
                                length
                            },
                        )
                    }
                    0xd2 if matches!(self.method, MessageOffset | MessageLength) => {
                        let (at, tlv) =
                            find(list, 0x0c, 1)?.ok_or(Failure::Toolkit(UNAVAILABLE))?;
                        let page = &list[tlv.value];
                        let (offset, length) = broadcast_message_range(page)?;
                        (
                            at,
                            if self.method == MessageOffset {
                                offset
                            } else {
                                length
                            },
                        )
                    }
                    0xd1 if matches!(self.method, SecuredDataOffset | SecuredDataLength)
                        && cx.envelope.is_some_and(|e| e.formatted) =>
                    {
                        let (at, tlv) =
                            find(list, 0x0b, 1)?.ok_or(Failure::Toolkit(UNAVAILABLE))?;
                        let tpdu = &list[tlv.value];
                        let (offset, length) = sms_field(MessageOffset, tpdu)
                            .and_then(|start| secured_range(tpdu, start as usize))
                            .ok_or(Failure::Toolkit(UNAVAILABLE))?;
                        (
                            at,
                            if self.method == SecuredDataOffset {
                                offset
                            } else {
                                length
                            },
                        )
                    }
                    0xd1 => {
                        let (at, tlv) =
                            find(list, 0x0b, 1)?.ok_or(Failure::Toolkit(UNAVAILABLE))?;
                        (
                            at,
                            sms_field(self.method, &list[tlv.value])
                                .ok_or(Failure::Toolkit(UNAVAILABLE))?,
                        )
                    }
                    _ => return Err(Failure::Toolkit(UNAVAILABLE)),
                };
                view.select(cx, object as i16);
                return Ok(Some(S(result)));
            }
            (Length, []) => return Ok(Some(S(len as i16))),
            (Capacity, []) => return Ok(Some(S(capacity as i16))),
            (Tag, []) => return Ok(Some(S(tag))),
            (Size, []) => {
                let header = if len < 128 {
                    2
                } else if len <= 255 {
                    3
                } else {
                    4
                };
                return Ok(Some(S((len + header) as i16)));
            }
            (Find, [S(tag), S(occurrence)]) => {
                view.select(cx, -1);
                let Some((offset, tlv)) = view.find(list, *tag, *occurrence)? else {
                    return Ok(Some(S(0)));
                };
                view.select(cx, offset as i16);
                return Ok(Some(S(if tlv.tag.unwrap_or(0) & 0x80 != 0 {
                    1
                } else {
                    2
                })));
            }
            (Copy, [dst, S(off), S(n)]) => {
                return transfer(
                    cx,
                    view,
                    0..len,
                    Transfer {
                        offset: 0,
                        buffer: *dst,
                        at: *off,
                        length: *n,
                        compare: false,
                    },
                )
                .map(|n| Some(S(n)));
            }
            (
                ValueLength | Byte | Short | CopyValue | Compare | FindCopy | FindCompare
                | FindCopyRange | FindCompareRange,
                _,
            ) => return self.read_value(cx, view, args).map(|n| Some(S(n))),
            (Init | DisplayText | GetInkey | GetInput | CloseChannel | MoreTime | Send, _) => {
                return self.command(cx, args);
            }
            (
                GeneralResult | AdditionalLength | TextLength | TextCodingScheme | CopyText
                | CopyAdditional | CopyChannel,
                _,
            ) => return self.response_value(cx, view, args).map(|n| Some(S(n))),
            (ItemId | ChannelId | ChannelStatus, _) => {
                return self.envelope_value(cx, view, args).map(|n| Some(S(n)));
            }
            _ => (),
        }
        match (self.method, args) {
            (Post | PostBer, [S(success), ..]) if matches!(view, View::Response) => {
                let tag = match args {
                    [_, S(tag)] => Some(*tag as u8),
                    [_] => None,
                    _ => return Err(util::UtilError::InvalidArguments.into()),
                };
                let sim = cx
                    .environment
                    .interfaces
                    .is_some_and(|i| i.sim_toolkit_package == Some(self.owner.to_be_bytes()[0]));
                let acknowledged = if sim {
                    match *success as u8 {
                        0x9f => true,
                        0x9e => false,
                        _ => return Err(Failure::Toolkit(BAD_PARAMETER)),
                    }
                } else {
                    *success != 0
                };
                if let Err(reason) = cx.response.post(acknowledged, tag) {
                    cx.apdu_error(reason);
                }
            }
            (SetTag, [S(tag)]) => {
                let View::Applet { object, .. } = view else {
                    return Err(util::UtilError::InvalidArguments.into());
                };
                cx.objects[object].fields[3].set(*tag as i8 as i16);
                cx.dirty.set(true);
            }
            (Clear, []) => {
                match view {
                    View::Response => cx.response.list.clear(),
                    View::Proactive => cx.proactive.list.clear(),
                    View::Applet { object, .. } => cx.objects[object].fields[1].set(0),
                    View::TerminalCapability | View::Envelope(..) | View::ProactiveResponse => {
                        return Err(util::UtilError::InvalidArguments.into());
                    }
                }
                view.select(cx, -1);
            }
            (
                AppendArray | AppendByte | AppendShort | AppendSlice | AppendBytes
                | AppendByteShort | AppendShorts | AppendByteSlice | AppendSlices,
                _,
            ) => {
                let data = self.append_bytes(cx, args, capacity - len)?;
                match view {
                    View::Response => cx.response.list.extend_from_slice(&data),
                    View::Proactive => cx.proactive.list.extend_from_slice(&data),
                    View::Applet { object, array } => {
                        let end = len + data.len();
                        cx.arrays[array].bytes[len..end].copy_from_slice(&data);
                        cx.objects[object].fields[1].set(end as i16);
                        cx.dirty.set(true);
                    }
                    View::TerminalCapability | View::Envelope(..) | View::ProactiveResponse => {
                        return Err(util::UtilError::InvalidArguments.into());
                    }
                }
            }
            _ => return Err(util::UtilError::InvalidArguments.into()),
        }
        Ok(None)
    }

    fn envelope_value(self, cx: &Execution<'_>, view: View<'_>, args: &[Value]) -> Result<i16> {
        let list = view.list(cx);
        let tag = if self.method == Method::ItemId {
            0x10
        } else {
            0x38
        };
        view.select(cx, -1);
        let mut pos = 0;
        while let Some(tlv) = element(list, pos) {
            let offset = pos;
            pos = tlv.value.end;
            if tlv.tag.map(|t| t & 0x7f) != Some(tag) {
                continue;
            }
            let value = &list[tlv.value];
            if let (Method::ChannelStatus, [Value::Short(id)]) = (self.method, args) {
                if !value
                    .first()
                    .is_some_and(|first| i16::from(first & 7) == *id)
                {
                    continue;
                }
            }
            // A matching TLV remains selected even if reading its value fails.
            view.select(cx, offset as i16);
            let first = *value.first().ok_or(Failure::Toolkit(BOUNDS))?;
            return match (self.method, args) {
                (Method::ItemId, []) => Ok(i16::from(first as i8)),
                (Method::ChannelId, []) => Ok(i16::from(first & 7)),
                (Method::ChannelStatus, [Value::Short(_)]) => Ok(i16::from_be_bytes(
                    *value.first_chunk().ok_or(Failure::Toolkit(BOUNDS))?,
                )),
                _ => Err(util::UtilError::InvalidArguments.into()),
            };
        }
        Err(Failure::Toolkit(UNAVAILABLE))
    }

    fn read_value(self, cx: &mut Execution<'_>, view: View<'_>, args: &[Value]) -> Result<i16> {
        use Method::*;
        use Value::Short as S;
        let list = view.list(cx);
        let search = matches!(
            self.method,
            FindCopy | FindCompare | FindCopyRange | FindCompareRange
        );
        let (offset, range, args) = if search {
            view.select(cx, -1);
            let (tag, occurrence, args) = match args {
                [S(tag), rest @ ..] if rest.len() == 2 => (*tag, 1, rest),
                [S(tag), S(occurrence), rest @ ..] if rest.len() == 4 => (*tag, *occurrence, rest),
                _ => return Err(util::UtilError::InvalidArguments.into()),
            };
            let (offset, tlv) = view
                .find(list, tag, occurrence)?
                .ok_or(Failure::Toolkit(UNAVAILABLE))?;
            (offset, tlv.value, args)
        } else {
            let offset = view.cursor(cx).get() as usize;
            (
                offset,
                element(list, offset)
                    .ok_or(Failure::Toolkit(UNAVAILABLE))?
                    .value,
                args,
            )
        };
        let result = match (self.method, args) {
            (ValueLength, []) => range.len() as i16,
            (Byte | Short, [S(at)]) => {
                let value = list[range]
                    .get(*at as usize..)
                    .ok_or(Failure::Toolkit(BOUNDS))?;
                match (self.method, value) {
                    (Byte, [b, ..]) => *b as i8 as i16,
                    (Short, [a, b, ..]) => i16::from_be_bytes([*a, *b]),
                    _ => return Err(Failure::Toolkit(BOUNDS)),
                }
            }
            (_, params) => {
                let (start, buffer, at, n) = match params {
                    [buffer, S(at)] => (0, *buffer, *at, range.len() as i16),
                    [S(start), buffer, S(at), S(n)] => (*start, *buffer, *at, *n),
                    _ => return Err(util::UtilError::InvalidArguments.into()),
                };
                transfer(
                    cx,
                    view,
                    range,
                    Transfer {
                        offset: start,
                        buffer,
                        at,
                        length: n,
                        compare: matches!(self.method, Compare | FindCompare | FindCompareRange),
                    },
                )?
            }
        };
        if search {
            view.select(cx, offset as i16);
        }
        Ok(result)
    }
    fn build(self, cx: &mut Execution<'_>, args: &[Value]) -> Result<Option<Value>> {
        let [Value::Short(kind), Value::Short(cap), rest @ ..] = args else {
            return Err(util::UtilError::InvalidArguments.into());
        };
        if !matches!(kind, 1 | 2) || *cap < 0 {
            cx.raise_with_reason(ExceptionClass::System, 1);
            return Ok(None);
        }
        let source = match rest {
            [] => None,
            [buffer, Value::Short(at), Value::Short(n)] => {
                let bytes = util::read(*buffer, cx.buffer, cx.arrays)?;
                let range = util::range(*at, *n, bytes.len())?;
                if n > cap {
                    return Err(Failure::Toolkit(BAD_PARAMETER));
                }
                Some((*buffer, range))
            }
            _ => return Err(util::UtilError::InvalidArguments.into()),
        };
        let length = source.as_ref().map_or(0, |(_, range)| range.len());
        let class =
            u16::from_be_bytes([self.owner.to_be_bytes()[0], if *kind == 1 { 2 } else { 10 }]);
        let Some(Value::Object(id)) = cx.new_byte_object_with_fields(
            class,
            *cap,
            Lifetime::Persistent,
            &[length as i16, -1, 0],
        ) else {
            return Ok(None);
        };
        if let Some(source) = source {
            let array = cx.objects[id].fields[0].get() as usize - 1;
            util::copy_ranges(
                source,
                (Value::Array(array, ArrayKind::Byte), 0..length),
                cx.buffer,
                cx.arrays,
            )?;
        }
        Ok(Some(Value::Object(id)))
    }

    fn append_bytes(self, cx: &Execution<'_>, args: &[Value], available: usize) -> Result<Vec<u8>> {
        use Method::*;
        use Value::Short as S;
        if let (AppendArray, [b, S(at), S(n)]) = (self.method, args) {
            let data = slice(cx, *b, *at, *n)?;
            if data.len() > available {
                return Err(Failure::Toolkit(OVERFLOW));
            }
            return Ok(data.to_vec());
        }
        let Some((&S(tag), payload)) = args.split_first() else {
            return Err(util::UtilError::InvalidArguments.into());
        };
        let (first, second): (&[u8], &[u8]) = match (self.method, payload) {
            (AppendByte, [S(v)]) => (&[*v as u8], &[]),
            (AppendShort, [S(v)]) => (&v.to_be_bytes(), &[]),
            (AppendBytes, [S(a), S(b)]) => (&[*a as u8, *b as u8], &[]),
            (AppendByteShort, [S(a), S(b)]) => (&[*a as u8], &b.to_be_bytes()),
            (AppendShorts, [S(a), S(b)]) => (&a.to_be_bytes(), &b.to_be_bytes()),
            (AppendSlice, [b, S(at), S(n)]) => (slice(cx, *b, *at, *n)?, &[]),
            (AppendByteSlice, [S(v), b, S(at), S(n)]) => (&[*v as u8], slice(cx, *b, *at, *n)?),
            (AppendSlices, [a, S(i), S(n), b, S(j), S(m)]) => {
                (slice(cx, *a, *i, *n)?, slice(cx, *b, *j, *m)?)
            }
            _ => return Err(util::UtilError::InvalidArguments.into()),
        };
        let n = u8::try_from(first.len() + second.len())
            .map_err(|_| Failure::Toolkit(BAD_PARAMETER))?;
        let len = usize::from(n) + if n < 128 { 2 } else { 3 };
        if len > available {
            return Err(Failure::Toolkit(OVERFLOW));
        }
        let mut out = Vec::with_capacity(len);
        out.push(tag as u8);
        if n >= 128 {
            out.push(0x81)
        }
        out.push(n);
        out.extend_from_slice(first);
        out.extend_from_slice(second);
        Ok(out)
    }
}

fn slice<'a>(cx: &'a Execution<'_>, buffer: Value, at: i16, n: i16) -> Result<&'a [u8]> {
    let data = util::read(buffer, cx.buffer, cx.arrays)?;
    Ok(&data[util::range(at, n, data.len())?])
}

// The callback contains an already validated SMS-DELIVER. A reassembled
// message can exceed the on-wire TP-UDL, so use the complete TLV span.
fn sms_field(method: Method, tpdu: &[u8]) -> Option<i16> {
    let [flags, digits, ..] = tpdu else {
        return None;
    };
    let udl = 12 + usize::from(*digits).div_ceil(2);
    let data = tpdu.get(udl + 1..)?;
    let header = if flags & 0x40 != 0 {
        usize::from(*data.first()?) + 1
    } else {
        0
    };
    let message = data.get(header..)?;
    let field = match method {
        Method::TpUdlOffset => udl,
        Method::UserDataLength => {
            let dcs = tpdu[udl - 8];
            let residual = tpdu[udl];
            if crate::sms_uses_septets(dcs) {
                // Seven packed octets can represent seven or eight septets.
                // The low TP-UDL octet disambiguates even after reassembly.
                let maximum = data.len() * 8 / 7;
                (maximum.saturating_sub(1)..=maximum).find(|&units| {
                    units as u8 == residual && (units * 7).div_ceil(8) == data.len()
                })?
            } else {
                if data.len() as u8 != residual {
                    return None;
                }
                data.len()
            }
        }
        Method::MessageOffset => udl + 1 + header,
        Method::MessageLength => message.len(),
        _ => return None,
    };
    field.try_into().ok()
}

// TS 31.115 §§4–5 use a two-byte CPL for SMS-PP and SMS-CB. The prefix
// ends after the SMS user data header or the six-byte CBS page header.
fn secured_range(message: &[u8], prefix: usize) -> Option<(i16, i16)> {
    let body = message.get(prefix..)?;
    let end = 2 + usize::from(u16::from_be_bytes(*body.first_chunk()?));
    body.get(..end)?;
    secured_payload_range(message, prefix + 2, prefix + end)
}

// TS 31.115 §6 uses a BER length after CPI instead of a two-byte CPL.
fn ussd_secured_range(string: &[u8]) -> Option<(i16, i16)> {
    let pfi = *string.get(1)?;
    let prefix = if pfi & 4 != 0 { 5 } else { 2 };
    let packet = element(string, prefix)?;
    if packet.tag != Some(3) || packet.value.end != string.len() {
        return None;
    }
    secured_payload_range(string, packet.value.start, packet.value.end)
}

fn secured_payload_range(message: &[u8], chl: usize, end: usize) -> Option<(i16, i16)> {
    let start = chl + 1 + usize::from(*message.get(chl)?);
    let unpadded = end.checked_sub(usize::from(*message.get(chl + 13)?))?;
    let length = unpadded.checked_sub(start)?;
    // TS 31.130 Annex A places the zero-length cursor after the whole
    // command packet, including its cipher padding.
    let offset = if length == 0 { end } else { start };
    Some((offset.try_into().ok()?, length.try_into().ok()?))
}

// TS 23.038 §5: CBS coding group 1001 carries a user data header.
fn broadcast_message_range(page: &[u8]) -> Result<(i16, i16)> {
    let (&[_, _, _, _, dcs, parameter], data) = page
        .split_first_chunk::<6>()
        .ok_or(Failure::Toolkit(UNAVAILABLE))?;
    let number = parameter >> 4;
    let total = parameter & 0x0f;
    // TS 23.041 §9.4.1.2.4 treats either zero nibble as a single page.
    let pages = if number == 0 || total == 0 { 1 } else { total };
    // Keep extension octets visible in the raw TLV, outside the CBS message.
    let body = data
        .get(..usize::from(pages) * 82)
        .ok_or(Failure::Toolkit(UNAVAILABLE))?;
    let header_size = if dcs >> 4 == 9 {
        1 + usize::from(body[0])
    } else {
        0
    };
    if header_size > 82 {
        return Err(Failure::Toolkit(UNAVAILABLE));
    }
    Ok(((6 + header_size) as i16, (body.len() - header_size) as i16))
}

fn find(list: &[u8], tag: i16, occurrence: i16) -> Result<Option<(usize, Element)>> {
    find_element(list, tag, occurrence, element)
}

fn find_element(
    list: &[u8],
    tag: i16,
    occurrence: i16,
    parse: impl Fn(&[u8], usize) -> Option<Element>,
) -> Result<Option<(usize, Element)>> {
    if occurrence <= 0 {
        return Err(Failure::Toolkit(BAD_PARAMETER));
    }
    let mut remaining = occurrence;
    let mut pos = 0;
    while let Some(tlv) = parse(list, pos) {
        if tlv.tag.is_some_and(|b| b & 0x7f == tag as u8 & 0x7f) {
            remaining -= 1;
            if remaining == 0 {
                return Ok(Some((pos, tlv)));
            }
        }
        pos = tlv.value.end;
    }
    Ok(None)
}

struct Transfer {
    offset: i16,
    buffer: Value,
    at: i16,
    length: i16,
    compare: bool,
}

fn transfer(cx: &mut Execution<'_>, view: View<'_>, src: Range<usize>, t: Transfer) -> Result<i16> {
    let external = util::read(t.buffer, cx.buffer, cx.arrays)?;
    let range = util::range(t.at, t.length, external.len())?;
    let from = usize::try_from(t.offset).map_err(|_| Failure::Toolkit(BOUNDS))?;
    let content = view.list(cx)[src]
        .get(from..from + range.len())
        .ok_or(Failure::Toolkit(BOUNDS))?;
    if t.compare {
        return Ok(content.cmp(&external[range]) as i16);
    }
    let data = content.to_vec();
    util::write(t.buffer, cx.buffer, cx.arrays)?[range.clone()].copy_from_slice(&data);
    let end = range.end as i16;
    cx.record_mutation(util::mutation(t.buffer, range, false));
    Ok(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sms_udl_counts_septets_across_ambiguous_lengths_and_wraparound() {
        // SMS-DELIVER, two address digits, uncompressed default alphabet.
        let mut tpdu = alloc::vec![0, 2, 0x91, 0x21, 0x7f, 0xf2, 0, 0, 0, 0, 0, 0, 0, 0];
        for units in [0_usize, 1, 7, 8, 255, 256, 263, 264] {
            tpdu[13] = units as u8;
            let octets = (units * 7).div_ceil(8);
            tpdu.resize(14 + octets, 0);
            assert_eq!(sms_field(Method::UserDataLength, &tpdu), Some(units as i16));
            assert_eq!(sms_field(Method::MessageLength, &tpdu), Some(octets as i16));
        }
        tpdu[13] = 1;
        assert_eq!(sms_field(Method::UserDataLength, &tpdu), None);
        tpdu[5] = 0xf6;
        tpdu[13] = 0;
        tpdu.resize(14 + 256, 0);
        assert_eq!(sms_field(Method::UserDataLength, &tpdu), Some(256));
    }

    #[test]
    fn sms_acknowledgement_limit_includes_the_ber_header() {
        let mut response = Response::default();
        response.begin(crate::ToolkitEvent::UnformattedSmsPpEnv);
        assert_eq!(response.capacity, 128);
        response.list.resize(127, 0x55);
        assert_eq!(
            response.post(true, Some(0xe2)),
            Err(super::super::ApduError::BadLength)
        );
        assert!(response.available);
        response.list.truncate(126);
        response.post(true, Some(0xe2)).unwrap();
        assert_eq!(response.posted.unwrap().data.len(), 128);
    }

    #[test]
    fn posted_ber_response_uses_minimal_length_and_includes_its_header_in_the_limit() {
        for (len, prefix) in [
            (0, &[0xe2, 0][..]),
            (127, &[0xe2, 127]),
            (128, &[0xe2, 0x81, 128]),
            (253, &[0xe2, 0x81, 253]),
        ] {
            let mut response = Response::default();
            response.begin(crate::ToolkitEvent::UnrecognizedEnvelope);
            response.list.resize(len, 0xab);
            response.post(false, Some(0xe2)).unwrap();
            let posted = response.posted.unwrap();
            assert!(!response.available);
            assert!(!posted.success);
            assert_eq!(&posted.data[..prefix.len()], prefix);
            assert_eq!(posted.data[prefix.len()..], alloc::vec![0xab; len]);
        }
    }

    #[test]
    fn oversized_wrapping_leaves_the_handler_available_for_a_raw_response() {
        let mut response = Response::default();
        response.begin(crate::ToolkitEvent::UnrecognizedEnvelope);
        response.list.resize(256, 0x55);
        assert_eq!(
            response.post(true, Some(0xe2)),
            Err(super::super::ApduError::BadLength)
        );
        assert!(response.available);
        assert!(response.posted.is_none());
        response.post(true, None).unwrap();
        assert_eq!(response.posted.unwrap().data, alloc::vec![0x55; 256]);
        assert!(!response.available);
    }
}
