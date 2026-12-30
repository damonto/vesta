//! ETSI TS 102 241 §§6.2, 6.3, 6.7. Per-instance CAT event registry.
mod file_events;
use super::{
    util, ArrayKind, Error, ExceptionClass, Execution, HeapObject, MethodType, Value, MAX_OBJECTS,
};
use alloc::vec;
use core::cell::Cell;

/// Events currently delivered by the CAT Runtime Environment (TS 102 241 §6.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(i16)]
pub enum ToolkitEvent {
    UnrecognizedEnvelope = -1,
    ProfileDownload = 1,
    FormattedSmsPpEnv = 2,
    FormattedSmsPpUpdate = 3,
    UnformattedSmsPpEnv = 4,
    UnformattedSmsPpUpdate = 5,
    UnformattedSmsCb = 6,
    FormattedSmsCb = 24,
    MenuSelection = 7,
    MenuSelectionHelp = 8,
    CallControl = 9,
    MoSmsControl = 10,
    TimerExpiration = 11,
    MtCall = 12,
    CallConnected = 13,
    CallDisconnected = 14,
    LocationStatus = 15,
    UserActivity = 16,
    IdleScreenAvailable = 17,
    CardReaderStatus = 18,
    StatusCommand = 19,
    LanguageSelection = 20,
    BrowserTermination = 21,
    DataAvailable = 22,
    ChannelStatus = 23,
    AccessTechnologyChange = 25,
    DisplayParametersChanged = 26,
    LocalConnection = 27,
    NetworkSearchModeChange = 28,
    BrowsingStatus = 29,
    WlanAccessStatus = 30,
    NetworkRejection = 31,
    HciConnectivity = 32,
    CsgCellSelection = 33,
    FramesInformationChanged = 34,
    ContactlessStateRequest = 35,
    PollIntervalNegotiation = 36,
    DataConnectionStatus = 37,
    CagCellSelection = 118,
    ImsRegistration = 119,
    IncomingImsData = 120,
    FormattedUssd = 121,
    UnformattedUssd = 122,
    ProactiveHandlerAvailable = 123,
    ExternalFileUpdate = 124,
    RemoteFileUpdate = 125,
    ApplicationDeselect = 126,
    /// SIM Toolkit uses the same callback value (127) after GSM application selection.
    FirstCommandAfterGsmSelect = -2,
    FirstCommandAfterAtr = 127,
    MultipleAccessTechnologyChange = 128,
    TerminalApplications = 130,
    TerminalCapability = 131,
}

impl ToolkitEvent {
    pub(crate) fn requires_tar(self) -> bool {
        matches!(
            self,
            Self::FormattedSmsCb
                | Self::FormattedSmsPpEnv
                | Self::FormattedSmsPpUpdate
                | Self::FormattedUssd
        )
    }

    pub(crate) fn mask(self) -> u64 {
        // These bit assignments are part of the persistent registry format.
        1 << match self {
            Self::ProfileDownload => 0,
            Self::FirstCommandAfterAtr | Self::FirstCommandAfterGsmSelect => 1,
            Self::UserActivity => 2,
            Self::IdleScreenAvailable => 3,
            Self::LanguageSelection => 4,
            Self::BrowserTermination => 5,
            Self::AccessTechnologyChange => 6,
            Self::CardReaderStatus => 7,
            Self::DisplayParametersChanged => 8,
            Self::NetworkSearchModeChange => 9,
            Self::MtCall => 10,
            Self::CallConnected => 11,
            Self::CallDisconnected => 12,
            Self::BrowsingStatus => 13,
            Self::MultipleAccessTechnologyChange => 14,
            Self::LocationStatus => 15,
            Self::HciConnectivity => 16,
            Self::FramesInformationChanged => 17,
            Self::ApplicationDeselect => 18,
            Self::UnrecognizedEnvelope => 19,
            Self::ContactlessStateRequest => 20,
            Self::ProactiveHandlerAvailable => 21,
            Self::DataAvailable => 22,
            Self::ChannelStatus => 23,
            Self::CallControl => 24,
            Self::WlanAccessStatus => 25,
            Self::CsgCellSelection => 26,
            Self::UnformattedSmsCb => 27,
            Self::MoSmsControl => 28,
            Self::ImsRegistration => 29,
            Self::IncomingImsData => 30,
            Self::NetworkRejection => 31,
            Self::UnformattedSmsPpEnv => 32,
            Self::UnformattedSmsPpUpdate => 33,
            Self::CagCellSelection => 34,
            Self::DataConnectionStatus => 35,
            Self::UnformattedUssd => 36,
            Self::FormattedSmsCb => 37,
            Self::FormattedSmsPpEnv => 38,
            Self::FormattedSmsPpUpdate => 39,
            Self::FormattedUssd => 40,
            Self::PollIntervalNegotiation => 41,
            Self::TerminalApplications => 42,
            Self::TerminalCapability => 43,
            Self::ExternalFileUpdate
            | Self::RemoteFileUpdate
            | Self::MenuSelection
            | Self::MenuSelectionHelp
            | Self::LocalConnection
            | Self::TimerExpiration
            | Self::StatusCommand => return 0, // registered by dedicated methods
        }
    }

    fn from_number(number: i16) -> Option<Self> {
        match number {
            -1 => Some(Self::UnrecognizedEnvelope),
            1 => Some(Self::ProfileDownload),
            2 => Some(Self::FormattedSmsPpEnv),
            3 => Some(Self::FormattedSmsPpUpdate),
            4 => Some(Self::UnformattedSmsPpEnv),
            5 => Some(Self::UnformattedSmsPpUpdate),
            6 => Some(Self::UnformattedSmsCb),
            24 => Some(Self::FormattedSmsCb),
            9 => Some(Self::CallControl),
            10 => Some(Self::MoSmsControl),
            12 => Some(Self::MtCall),
            13 => Some(Self::CallConnected),
            14 => Some(Self::CallDisconnected),
            15 => Some(Self::LocationStatus),
            16 => Some(Self::UserActivity),
            17 => Some(Self::IdleScreenAvailable),
            18 => Some(Self::CardReaderStatus),
            20 => Some(Self::LanguageSelection),
            21 => Some(Self::BrowserTermination),
            22 => Some(Self::DataAvailable),
            23 => Some(Self::ChannelStatus),
            25 => Some(Self::AccessTechnologyChange),
            26 => Some(Self::DisplayParametersChanged),
            28 => Some(Self::NetworkSearchModeChange),
            29 => Some(Self::BrowsingStatus),
            30 => Some(Self::WlanAccessStatus),
            31 => Some(Self::NetworkRejection),
            32 => Some(Self::HciConnectivity),
            33 => Some(Self::CsgCellSelection),
            34 => Some(Self::FramesInformationChanged),
            35 => Some(Self::ContactlessStateRequest),
            36 => Some(Self::PollIntervalNegotiation),
            37 => Some(Self::DataConnectionStatus),
            118 => Some(Self::CagCellSelection),
            119 => Some(Self::ImsRegistration),
            120 => Some(Self::IncomingImsData),
            121 => Some(Self::FormattedUssd),
            122 => Some(Self::UnformattedUssd),
            123 => Some(Self::ProactiveHandlerAvailable),
            126 => Some(Self::ApplicationDeselect),
            127 => Some(Self::FirstCommandAfterAtr),
            128 => Some(Self::MultipleAccessTechnologyChange),
            130 => Some(Self::TerminalApplications),
            131 => Some(Self::TerminalCapability),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    Entry,
    Set,
    SetList,
    SetByteList,
    Clear,
    IsSet,
    DisableMenu,
    EnableMenu,
    InitMenu,
    ChangeMenu,
    MenuAttribute,
    RegisterFiles,
    DeregisterFiles,
    RegisterView,
    DeregisterView,
    AllocateTimer,
    ReleaseTimer,
    AllocateService,
    ReleaseService,
    RequestPoll,
    GetPoll,
}

pub(super) fn validate(entry: &HeapObject) -> super::Result<()> {
    // Every bit through TerminalCapability has an assigned event.
    let supported = (ToolkitEvent::TerminalCapability.mask() << 1) - 1;
    match entry.fields.as_slice() {
        [_, cached, _, _, _]
            if super::unpack_object(cached.get()).is_some()
                && subscriptions(entry) & !supported == 0 =>
        {
            Ok(())
        }
        _ => Err(Error::Encoding),
    }
}

// The applet pays for the base event mask and cached receiver. The runtime
// owns the additional subscription words.
pub(crate) const BASE_FIELDS: usize = 2;
pub(crate) const FIELDS: usize = 5;
const MASK_SLOTS: [usize; 4] = [0, 2, 3, 4];

pub(crate) fn subscriptions(entry: &HeapObject) -> u64 {
    MASK_SLOTS.into_iter().rev().fold(0, |mask, index| {
        (mask << 16) | u64::from(entry.fields[index].get() as u16)
    })
}

pub(crate) fn set_subscriptions(entry: &HeapObject, mut mask: u64) {
    for index in MASK_SLOTS {
        entry.fields[index].set(mask as i16);
        mask >>= 16;
    }
}

/// Fixed positions in the shared allocation pool. One instance may own both.
pub(crate) fn exclusive_event_slots(mask: u64) -> u8 {
    let calls = mask & ToolkitEvent::CallControl.mask() != 0;
    let sms = mask & ToolkitEvent::MoSmsControl.mask() != 0;
    u8::from(calls) | (u8::from(sms) << 1)
}

fn register(current: u64, number: i16, has_tar: bool) -> Result<u64, u16> {
    if let Some(event) = ToolkitEvent::from_number(number) {
        if event.requires_tar() && !has_tar {
            return Err(18);
        } // TAR_NOT_DEFINED
        return Ok(current | event.mask());
    }
    match number {
        7 | 8 | 11 | 19 | 27 | 124 | 125 => Err(13), // EVENT_NOT_ALLOWED
        _ => Err(6),                                 // EVENT_NOT_SUPPORTED
    }
}

// TS 43.019 Annex B uses byte-sized event numbers.
fn sim_event(number: i16) -> bool {
    matches!(number, -1 | 1..=24 | 127)
}

fn register_sim(current: u64, number: i16, has_tar: bool) -> Result<u64, u16> {
    if !sim_event(number) {
        return Err(6);
    }
    register(current, number, has_tar).map_err(|reason| if reason == 18 { 16 } else { reason })
}

/// Vesta uses a 30-second system duration when the applet delegates the choice.
pub(crate) fn poll_seconds(request: i16) -> Option<u16> {
    match request {
        -1 => Some(30),
        1..=15300 => Some(request as u16),
        _ => None,
    }
}

fn menu_update_fits(
    cx: &Execution<'_>,
    entries: &[crate::MenuEntry],
    updated: &crate::MenuEntry,
) -> bool {
    let mut size = crate::toolkit_menu::MenuCapacity::default();
    for (owner, app) in cx.environment.peer_applets.iter().enumerate() {
        if owner != cx.environment.current {
            size.extend(app.menu_entries().iter());
        }
    }
    size.extend(entries.iter().filter(|entry| entry.id != updated.id));
    size.extend([updated]);
    let storage = cx.environment.writable_files;
    let files = storage.map(|storage| storage.borrow_files());
    let tree = storage
        .zip(files.as_ref())
        .map(|(storage, files)| storage.view(files))
        .or(cx.environment.files);
    let title = crate::MenuTitle::read(
        tree.and_then(|tree| tree.content(&[0x7f, 0x10], 0x6f54))
            .unwrap_or_default(),
    );
    size.fits(&title)
}

impl Method {
    pub(super) fn interface(token: u8) -> super::Result<Self> {
        Ok(match token {
            0 => Self::Set,
            1 => Self::SetList,
            2 => Self::Clear,
            3 => Self::IsSet,
            4 => Self::DisableMenu,
            5 => Self::EnableMenu,
            6 => Self::InitMenu,
            7 => Self::ChangeMenu,
            14 => Self::RegisterFiles,
            15 => Self::DeregisterFiles,
            16 => Self::RegisterView,
            17 => Self::DeregisterView,
            18 => Self::MenuAttribute,
            8 => Self::AllocateTimer,
            9 => Self::ReleaseTimer,
            10 => Self::RequestPoll,
            11 => Self::GetPoll,
            12 => Self::AllocateService,
            13 => Self::ReleaseService,
            _ => return Err(Error::Unsupported),
        })
    }
    pub(super) fn args(self) -> &'static [MethodType] {
        use MethodType::{Short, ShortArray};
        match self {
            Self::Entry | Self::GetPoll | Self::AllocateTimer | Self::AllocateService => &[],
            Self::RegisterFiles | Self::DeregisterFiles => &[
                Short,
                MethodType::Buffer,
                Short,
                Short,
                MethodType::Buffer,
                Short,
                Short,
            ],
            Self::RegisterView | Self::DeregisterView => &[Short, MethodType::Object],
            Self::SetList => &[ShortArray, Short, Short],
            Self::SetByteList => &[MethodType::Buffer, Short, Short],
            Self::InitMenu => &[MethodType::Buffer, Short, Short, Short, Short, Short, Short],
            Self::ChangeMenu => &[
                Short,
                MethodType::Buffer,
                Short,
                Short,
                Short,
                Short,
                Short,
                Short,
            ],
            Self::MenuAttribute => &[Short, MethodType::Buffer, Short, Short],
            _ => &[Short],
        }
    }

    fn menu(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<Value>, util::UtilError> {
        use Value::Short as S;
        let menu = cx
            .environment
            .menu
            .ok_or(util::UtilError::InvalidArguments)?;
        let mut entries = menu.entries.borrow_mut();
        let (index, rest) = if self == Self::InitMenu {
            let index = entries.len();
            if !cx.installing || index >= menu.reservations.len() {
                cx.raise_with_reason(ExceptionClass::Toolkit, 5); // REGISTRY_ERROR
                return Ok(None);
            }
            (index, args)
        } else {
            let [S(id), rest @ ..] = args else {
                return Err(util::UtilError::InvalidArguments);
            };
            let Some(index) = entries.iter().position(|entry| entry.id == *id as u8) else {
                cx.raise_with_reason(ExceptionClass::Toolkit, 4); // MENU_ENTRY_NOT_FOUND
                return Ok(None);
            };
            (index, rest)
        };
        let [position, id] = menu.reservations[index];
        let updated = match (self, rest) {
            (Self::DisableMenu | Self::EnableMenu, []) => {
                let mut entry = entries[index].clone();
                entry.enabled = self == Self::EnableMenu;
                entry
            }
            (_, [buffer, S(offset), S(length), params @ ..]) => {
                let bytes = util::read(*buffer, cx.buffer, cx.arrays)?;
                let data = &bytes[util::range(*offset, *length, bytes.len())?];
                if self == Self::MenuAttribute {
                    let Ok(attribute) = data.try_into() else {
                        cx.raise_with_reason(ExceptionClass::Toolkit, 14); // BAD_INPUT_PARAMETER
                        return Ok(None);
                    };
                    let mut entry = entries[index].clone();
                    entry.text_attribute = attribute;
                    entry
                } else {
                    let [S(next), S(help), S(qualifier), S(icon)] = params else {
                        return Err(util::UtilError::InvalidArguments);
                    };
                    if data.len() > usize::from(menu.max_text) {
                        cx.raise_with_reason(ExceptionClass::Toolkit, 10); // ALLOWED_LENGTH_EXCEEDED
                        return Ok(None);
                    }
                    crate::MenuEntry {
                        position,
                        id,
                        text: data.to_vec(),
                        next_action: *next as u8,
                        help: *help != 0,
                        icon_qualifier: *qualifier as u8,
                        icon: *icon as u8,
                        enabled: true,
                        text_attribute: entries
                            .get(index)
                            .map_or(crate::DEFAULT_MENU_TEXT_ATTRIBUTE, |old| old.text_attribute),
                    }
                }
            }
            _ => return Err(util::UtilError::InvalidArguments),
        };
        let previous = entries.get(index);
        if previous != Some(&updated) {
            if updated.enabled && !menu_update_fits(cx, &entries, &updated) {
                cx.raise_with_reason(ExceptionClass::Toolkit, 5); // REGISTRY_ERROR
                return Ok(None);
            }
            if let Some(tx) = &mut cx.transaction {
                if !tx.menu.iter().any(|(saved, _)| *saved == index) {
                    let cost = size_of::<(usize, Option<crate::MenuEntry>)>()
                        + previous.map_or(0, |entry| entry.text.len());
                    if cost > tx.unused_capacity as usize {
                        cx.raise_with_reason(ExceptionClass::Transaction, 3); // BUFFER_FULL
                        return Ok(None);
                    }
                    tx.unused_capacity -= cost as i16;
                    tx.menu.push((index, previous.cloned()));
                }
            }
            if self == Self::InitMenu {
                entries.push(updated);
            } else {
                entries[index] = updated;
            }
            cx.dirty.set(true);
        }
        Ok((self == Self::InitMenu).then_some(S(i16::from(id as i8))))
    }

    pub(super) fn invoke(
        self,
        class: u16,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<Value>, util::UtilError> {
        use Value::Short as S;
        if self == Self::Entry {
            if cx.pending_instance_aid.is_some()
                || cx.environment.interfaces.and_then(|t| t.registry_class) != Some(class)
            {
                return Ok(Some(Value::Null));
            }
            if let Some(index) = cx.objects.iter().position(|obj| obj.class == Some(class)) {
                return Ok(Some(Value::Object(index)));
            }
            if cx.objects.len() >= MAX_OBJECTS
                || cx.remaining_heap_bytes() < BASE_FIELDS * size_of::<i16>()
            {
                cx.raise_with_reason(ExceptionClass::System, 5);
                return Ok(None);
            }
            let index = cx.objects.len();
            cx.objects.push(HeapObject {
                class: Some(class),
                fields: vec![Cell::new(0); FIELDS],
                ..Default::default()
            });
            cx.dirty.set(true);
            return Ok(Some(Value::Object(index)));
        }
        let Some((&Value::Object(index), args)) = args.split_first() else {
            return Err(util::UtilError::InvalidArguments);
        };
        let entry = cx
            .objects
            .get(index)
            .filter(|o| o.class == Some(class))
            .ok_or(util::UtilError::InvalidArguments)?;
        let sim = cx
            .environment
            .interfaces
            .is_some_and(|t| t.toolkit_package.is_none());
        if sim {
            match (self, args) {
                (Self::IsSet, [S(n)]) if !sim_event(*n) => return Ok(Some(S(0))),
                (Self::Clear, [S(n)]) if !sim_event(*n) => return Ok(None),
                _ => (),
            }
        }
        match (self, args) {
            (
                Self::InitMenu
                | Self::ChangeMenu
                | Self::MenuAttribute
                | Self::EnableMenu
                | Self::DisableMenu,
                _,
            ) => {
                return self.menu(cx, args);
            }
            (
                Self::RegisterFiles
                | Self::DeregisterFiles
                | Self::RegisterView
                | Self::DeregisterView,
                _,
            )
            | (Self::Clear, [S(124 | 125)]) => {
                self.file_event(cx, args)?;
                return Ok(None);
            }
            (Self::IsSet, [S(event @ (124 | 125))]) => {
                return Ok(Some(S(i16::from(cx.environment.watches.is_some_and(
                    |w| w.borrow().iter().any(|watch| watch.event as i16 == *event),
                )))));
            }
            (Self::IsSet, [S(event @ (7 | 8))]) => {
                return Ok(Some(S(i16::from(
                    cx.environment
                        .menu
                        .is_some_and(|m| m.registered(*event == 8)),
                ))));
            }
            (Self::AllocateService, []) => {
                if let Some(id) = cx.environment.services.and_then(|s| s.ids.allocate()) {
                    cx.dirty.set(true);
                    return Ok(Some(S(id)));
                }
                cx.raise_with_reason(ExceptionClass::Toolkit, 16); // NO_SERVICE_ID_AVAILABLE
                return Ok(None);
            }
            (Self::ReleaseService, [S(id)]) => {
                if cx.environment.services.is_some_and(|s| s.release(*id)) {
                    cx.dirty.set(true);
                } else {
                    cx.raise_with_reason(ExceptionClass::Toolkit, 17); // INVALID_SERVICE_ID
                }
                return Ok(None);
            }
            (Self::IsSet, [S(27)]) => {
                return Ok(Some(S(i16::from(
                    cx.environment.services.is_some_and(|s| s.ids.mask() != 0),
                ))));
            }
            (Self::AllocateTimer, []) => {
                if let Some(id) = cx.environment.timers.and_then(|timers| timers.allocate()) {
                    cx.dirty.set(true);
                    return Ok(Some(S(id)));
                }
                cx.raise_with_reason(ExceptionClass::Toolkit, 11); // NO_TIMER_AVAILABLE
                return Ok(None);
            }
            (Self::ReleaseTimer, [S(id)]) => {
                if cx
                    .environment
                    .timers
                    .is_some_and(|timers| timers.release(*id))
                {
                    cx.dirty.set(true);
                } else {
                    cx.raise_with_reason(ExceptionClass::Toolkit, 12); // INVALID_TIMER_ID
                }
                return Ok(None);
            }
            (Self::IsSet, [S(11)]) => {
                let registered = cx
                    .environment
                    .timers
                    .is_some_and(|timers| timers.mask() != 0);
                return Ok(Some(S(i16::from(registered))));
            }
            (Self::RequestPoll, [S(duration)]) => {
                let request = cx
                    .environment
                    .poll_request
                    .ok_or(util::UtilError::InvalidArguments)?;
                if !(-1..=15300).contains(duration) {
                    cx.raise_with_reason(ExceptionClass::Toolkit, 5); // REGISTRY_ERROR
                } else if !poll_seconds(*duration)
                    .zip(cx.environment.poll_limit)
                    .is_some_and(|(seconds, limit)| seconds > limit)
                    && request.replace(*duration) != *duration
                {
                    cx.dirty.set(true);
                }
                return Ok(None);
            }
            (Self::IsSet, [S(19)]) | (Self::GetPoll, []) => {
                let request = cx.environment.poll_request.map_or(0, Cell::get);
                let value = if self == Self::IsSet {
                    i16::from(request != 0)
                } else {
                    poll_seconds(request).map_or(0, |seconds| {
                        cx.environment.poll_interval.unwrap_or(seconds) as i16
                    })
                };
                return Ok(Some(S(value)));
            }
            _ => (),
        }
        let current = subscriptions(entry);
        let update = match (self, args) {
            (Self::IsSet, [S(number)]) => {
                let enabled = ToolkitEvent::from_number(*number)
                    .is_some_and(|event| current & event.mask() != 0);
                return Ok(Some(S(i16::from(enabled))));
            }
            (Self::Set, [S(number)]) if sim => {
                register_sim(current, *number, cx.environment.toolkit_has_tar)
            }
            (Self::SetByteList, [buffer, S(offset), S(length)]) => {
                let bytes = util::read(*buffer, cx.buffer, cx.arrays)?;
                let range = util::range(*offset, *length, bytes.len())?;
                bytes[range].iter().try_fold(current, |mask, number| {
                    register_sim(
                        mask,
                        i16::from(*number as i8),
                        cx.environment.toolkit_has_tar,
                    )
                })
            }
            (Self::Set, [S(number)]) => register(current, *number, cx.environment.toolkit_has_tar),
            (Self::Clear, [S(7 | 8 | 11 | 19 | 27)]) => Err(13),
            (Self::Clear, [S(number)]) => {
                Ok(ToolkitEvent::from_number(*number)
                    .map_or(current, |event| current & !event.mask()))
            }
            (Self::SetList, [Value::Null, ..]) => {
                return Err(util::UtilError::Raised(ExceptionClass::NullPointer));
            }
            (Self::SetList, [Value::Array(id, ArrayKind::Short), S(offset), S(length)]) => {
                let words = cx.arrays[*id].bytes.as_chunks::<2>().0;
                let range = util::range(*offset, *length, words.len())?;
                words[range].iter().try_fold(current, |mask, word| {
                    register(
                        mask,
                        i16::from_be_bytes(*word),
                        cx.environment.toolkit_has_tar,
                    )
                })
            }
            _ => return Err(util::UtilError::InvalidArguments),
        };
        match update {
            Ok(mask) if mask != current => {
                let owned = exclusive_event_slots(mask);
                if owned != exclusive_event_slots(current) {
                    let slot = cx
                        .environment
                        .exclusive_events
                        .ok_or(util::UtilError::InvalidArguments)?;
                    if !slot.restore(owned) {
                        cx.raise_with_reason(ExceptionClass::Toolkit, 7); // EVENT_ALREADY_REGISTERED
                        return Ok(None);
                    }
                }
                set_subscriptions(entry, mask);
                cx.dirty.set(true);
            }
            Ok(_) => {}
            Err(reason) => cx.raise_with_reason(ExceptionClass::Toolkit, reason),
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_assignable_event_survives_registry_restore() {
        let entry = HeapObject {
            fields: (0..FIELDS).map(|_| Cell::new(0)).collect(),
            ..Default::default()
        };
        let mut assigned = 0;
        for number in -1..=131 {
            if let Ok(mask) = register(0, number, true) {
                assert!(mask.is_power_of_two(), "event {number}");
                assert_eq!(assigned & mask, 0, "event {number}");
                assigned |= mask;
            }
        }
        set_subscriptions(&entry, assigned);
        assert_eq!(subscriptions(&entry), assigned);
        validate(&entry).unwrap();
        for bit in 0..64 {
            if assigned & (1 << bit) == 0 {
                set_subscriptions(&entry, 1 << bit);
                assert!(validate(&entry).is_err(), "reserved registry bit {bit}");
            }
        }
    }
}
