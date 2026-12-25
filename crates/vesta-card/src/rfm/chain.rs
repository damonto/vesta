//! Script chaining (TS 102 226 §§5.2, 7). One retained context per port.
use super::{Channel, Vec};
use crate::security_domain::DomainChannel;
use alloc::boxed::Box;
use core::ops::{Deref, DerefMut};

const TERMINAL_CHANNELS: usize = 20;

/// APDU routing can only index the twenty terminal channels. File sharing,
/// object reservations and selection reconciliation also see the remote slot.
#[derive(Default)]
pub(crate) struct ChannelSlots {
    slots: [crate::ChannelSlot; TERMINAL_CHANNELS + 1],
    remote_instance: Vec<u8>,
    ram: Option<RamContext>,
    pub(super) file_receipt: Option<Box<AfterReceipt>>,
    persistent: bool,
    pub(crate) checkpoint_modified: bool,
}

pub(super) struct AfterReceipt {
    pub(super) iccid: [u8; 10],
    pub(super) bearer: super::ReceiptSource,
    // Remaining bytes in a direct ENVELOPE response, including GET RESPONSE pieces.
    pub(super) direct: Option<Vec<u8>>,
    pub(super) origin: super::OtaOrigin,
    pub(super) commands: Vec<u8>,
    pub(super) keep_chain: bool,
    pub(super) actions: super::actions::Actions,
}

impl Drop for AfterReceipt {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self.commands.as_mut_slice());
    }
}

/// RAM does not own a terminal channel or a file selection.
pub(super) enum RamContext {
    Compact(DomainChannel),
    Chained(
        DomainChannel,
        Option<Box<crate::security_domain::http::InnerChannel>>,
    ),
    AwaitingReceipt(DomainChannel, Box<AfterReceipt>),
}

impl Deref for ChannelSlots {
    type Target = [crate::ChannelSlot];
    fn deref(&self) -> &Self::Target {
        &self.slots[..TERMINAL_CHANNELS]
    }
}
impl DerefMut for ChannelSlots {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.slots[..TERMINAL_CHANNELS]
    }
}

impl ChannelSlots {
    /// Reuse the open channel allocation when SELECT replaces its state.
    pub(crate) fn set(&mut self, index: usize, channel: Channel) {
        match &mut self[index] {
            Some(current) => **current = channel,
            slot @ None => *slot = Some(Box::new(channel)),
        }
    }

    pub(crate) fn has_remote_exchange(&self) -> bool {
        self.remote_context().is_some() || self.ram.is_some() || self.file_receipt.is_some()
    }

    pub(crate) fn selected_applets(&self) -> [Option<usize>; TERMINAL_CHANNELS] {
        core::array::from_fn(|index| self[index].as_ref().and_then(|ch| ch.applet))
    }
    pub(crate) fn file_contexts(&self) -> &[crate::ChannelSlot] {
        &self.slots
    }
    pub(crate) fn file_contexts_mut(&mut self) -> &mut [crate::ChannelSlot] {
        self.checkpoint_modified |= self.persistent;
        &mut self.slots
    }

    pub(crate) fn invalidate_remote_pin(&mut self, index: usize) {
        if let Some(channel) = &mut self.slots[TERMINAL_CHANNELS] {
            self.checkpoint_modified |=
                channel.remote_verified_pins.remove(&index) && self.persistent;
        }
    }

    pub(crate) fn uses_rfm(&self, aid: &[u8]) -> bool {
        self.remote_instance == aid && self.remote_context().is_some()
    }

    pub(crate) fn remote_context(&self) -> Option<&Channel> {
        self.slots[TERMINAL_CHANNELS].as_deref()
    }

    pub(crate) fn remote_context_mut(&mut self) -> Option<&mut Channel> {
        self.slots[TERMINAL_CHANNELS].as_deref_mut()
    }

    pub(crate) fn reset(&mut self) {
        self.slots[..TERMINAL_CHANNELS].fill_with(|| None);
        self.file_receipt = None;
        if !self.persistent {
            self.discard_remote();
        }
    }

    pub(super) fn persistent(&self) -> Option<(&[u8], &Channel)> {
        if !self.persistent {
            return None;
        }
        Some((&self.remote_instance, self.remote_context()?))
    }

    pub(crate) fn discard_remote(&mut self) {
        self.checkpoint_modified |= self.persistent;
        self.persistent = false;
        self.remote_instance.clear();
        self.ram = None;
        self.file_receipt = None;
        self.slots[TERMINAL_CHANNELS] = None;
    }
    pub(crate) fn discard_locked(&mut self, profile: &super::CardProfile) {
        if self.remote_instance.is_empty() {
            return;
        }
        if self.ram.is_some() {
            if profile.remote_owner(Some(&self.remote_instance)).is_err() {
                self.discard_remote();
            } else {
                self.update_ram_domain(|sd| {
                    if profile.ara_target_locked(&sd.ara_recipient) {
                        sd.interrupt_ara();
                    }
                });
            }
            return;
        }
        let available = profile
            .image
            .rfm_instances()
            .find(|instance| instance.aid == self.remote_instance)
            .is_some_and(|instance| profile.rfm_owner(instance).is_ok());
        if !available {
            self.discard_remote();
        }
    }
    pub(super) fn take_remote(&mut self, instance: &[u8]) -> Option<(Channel, bool)> {
        if self.file_receipt.is_some() || self.ram.is_some() || instance != self.remote_instance {
            return None;
        }
        self.remote_instance.clear();
        self.checkpoint_modified |= self.persistent;
        self.slots[TERMINAL_CHANNELS]
            .take()
            .map(|channel| (*channel, core::mem::take(&mut self.persistent)))
    }
    /// A chain command precedes the suspension indicator. Leave an invalid
    /// prefix to the interpreter so the sender receives its original error.
    pub(super) fn chain_available(&self, target: &super::OtaTarget<'_>, kind: u8) -> bool {
        let same_owner = match &target.application {
            super::OtaApplication::ApplicationManagement => {
                if kind == 0x11 {
                    return false; // Only RFM supports a nonvolatile chain.
                }
                if matches!(kind, 2 | 3) && !matches!(self.ram, Some(RamContext::Chained(..))) {
                    return false;
                }
                self.remote_instance == target.domain.aid && self.ram.is_some()
            }
            super::OtaApplication::FileManagement(rfm) => self.uses_rfm(rfm.aid),
        };
        match kind {
            1 | 0x11 => same_owner || self.can_retain(),
            2 | 3 => same_owner,
            _ => false,
        }
    }

    pub(super) fn can_retain(&self) -> bool {
        self.ram.is_none() && self.slots[TERMINAL_CHANNELS].is_none()
    }
    /// Reclaim the shared slot when a terminal command invalidates the last
    /// compact continuation. Explicit script chains survive until their end.
    pub(crate) fn update_ram_domain(&mut self, update: impl FnOnce(&mut DomainChannel)) {
        match &mut self.ram {
            Some(RamContext::Compact(sd)) => {
                update(sd);
                if !sd.retained_by_ram() {
                    self.discard_remote();
                }
            }
            Some(RamContext::Chained(sd, _) | RamContext::AwaitingReceipt(sd, _)) => update(sd),
            None => (),
        }
    }

    pub(crate) fn end_ram_personalization(&mut self, owner: &[u8]) {
        if owner == self.remote_instance {
            self.update_ram_domain(|sd| sd.personalization = None);
        }
    }

    pub(crate) fn awaiting_receipt(&self) -> bool {
        self.file_receipt.is_some() || matches!(self.ram, Some(RamContext::AwaitingReceipt(..)))
    }

    pub(super) fn receipt_tail(&mut self) -> Option<&mut AfterReceipt> {
        match &mut self.ram {
            Some(RamContext::AwaitingReceipt(_, tail)) => Some(tail),
            _ => self.file_receipt.as_deref_mut(),
        }
    }

    pub(super) fn take_receipt_continuation(
        &mut self,
    ) -> Option<(Vec<u8>, DomainChannel, Box<AfterReceipt>)> {
        match self.ram.take() {
            Some(RamContext::AwaitingReceipt(state, tail)) => {
                Some((core::mem::take(&mut self.remote_instance), state, tail))
            }
            other => {
                self.ram = other;
                None
            }
        }
    }

    pub(super) fn take_ram(&mut self, owner: &[u8]) -> Option<RamContext> {
        if self.remote_instance != owner {
            return None;
        }
        let state = self.ram.take()?;
        self.remote_instance.clear();
        Some(state)
    }

    pub(super) fn retain_ram(&mut self, owner: Vec<u8>, state: RamContext) {
        debug_assert!(self.can_retain());
        self.remote_instance = owner;
        self.ram = Some(state);
    }

    pub(super) fn retain_remote(&mut self, instance: &[u8], channel: Channel, persistent: bool) {
        debug_assert!(self.can_retain());
        self.remote_instance = instance.into();
        self.persistent = persistent;
        self.checkpoint_modified |= persistent;
        self.slots[TERMINAL_CHANNELS] = Some(Box::new(channel));
    }
}
