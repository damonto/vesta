//! BIP channel ownership for one CAT applet (ETSI TS 102 241 §6.2).
use core::cell::Cell;

/// OPEN CHANNEL properties that still matter after the terminal allocates an ID.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BipMode {
    Foreground,
    UiccServer,
    Background { dynamic_local_address: bool },
}

pub struct BipChannels {
    limit: u8,
    channels: [Cell<Option<BipMode>>; 7],
}

impl BipChannels {
    pub(crate) fn new(limit: u8) -> Self {
        Self {
            limit,
            channels: Default::default(),
        }
    }

    fn slot(&self, id: u8) -> Option<&Cell<Option<BipMode>>> {
        self.channels.get(usize::from(id.checked_sub(1)?))
    }

    pub(crate) fn can_open(&self) -> bool {
        self.channels.iter().filter(|c| c.get().is_some()).count() < usize::from(self.limit)
    }

    pub fn is_empty(&self) -> bool {
        self.channels.iter().all(|c| c.get().is_none())
    }

    pub fn mode(&self, id: u8) -> Option<BipMode> {
        self.slot(id)?.get()
    }

    pub fn contains(&self, id: u8) -> bool {
        self.mode(id).is_some()
    }

    /// Record a terminal-assigned channel after checking for conflicting owners.
    pub fn open(&self, id: u8, server: bool) -> bool {
        self.open_with_mode(
            id,
            if server {
                BipMode::UiccServer
            } else {
                BipMode::Foreground
            },
        )
    }

    pub fn open_with_mode(&self, id: u8, mode: BipMode) -> bool {
        let Some(slot) = self.slot(id) else {
            return false;
        };
        if slot.get().is_some() || !self.can_open() {
            return false;
        }
        slot.set(Some(mode));
        true
    }

    pub fn close(&self, id: u8, back_to_listen: bool) -> bool {
        let Some(slot) = self.slot(id) else {
            return false;
        };
        let Some(mode) = slot.get() else { return false };
        if !back_to_listen || mode != BipMode::UiccServer {
            slot.set(None);
        }
        true
    }

    pub(crate) fn clear(&self) {
        for slot in &self.channels {
            slot.set(None);
        }
    }
}
