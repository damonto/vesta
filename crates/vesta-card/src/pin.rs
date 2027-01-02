//! TCA PINCodes/PUKCodes and ETSI TS 102 221 §11.1.9–13.
use super::*;
use subtle::ConstantTimeEq;
use vesta_profile::{Error as ProfileError, PeStatus, ProvisioningRecord};

type Personalization<T> = core::result::Result<T, ProfileError>;

pub(super) fn is_instruction(ins: u8) -> bool {
    matches!(ins, 0x20 | 0x24 | 0x26 | 0x28 | 0x2c)
}

struct Code {
    reference: u8,
    value: [u8; 8],
    maximum: u8,
    remaining: u8,
}

impl Drop for Code {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.value);
    }
}

struct Pin {
    code: Code,
    scope: Vec<u8>,
    attributes: u8,
    puk: Option<u8>,
    identification: u16,
    fields_offset: u32,
    verified: bool,
}

impl Pin {
    fn invalidates_other_contexts(&self, ins: u8, verified: bool) -> bool {
        self.code.remaining == 0 || verified && matches!(ins, 0x24 | 0x28 | 0x2c)
    }
}

pub(crate) struct PinSet {
    pub iccid: [u8; 10],
    pins: Vec<Pin>,
    puks: Vec<Code>,
    // Shared directories point to the defining scope, including its retry counters.
    shared: Vec<(Vec<u8>, Vec<u8>)>,
}

/// TS 102 221 §9.3.2. Independently opened channels retain their selected
/// security environment when a PIN status command is sent on another channel.
#[derive(Clone, Copy, Default)]
pub(super) struct FileSecurity {
    // None follows the current global PIN states. Freeze those states on an
    // unrelated channel just before a change would alter its selected SE.
    disabled_snapshot: Option<u8>,
    inheritance_group: Option<u8>,
}

fn application_pin_bit(reference: u8) -> Option<u8> {
    (1..=8).contains(&reference).then(|| 1 << (reference - 1))
}

impl FileSecurity {
    pub(super) fn checkpoint(self) -> [u8; 3] {
        [
            u8::from(self.disabled_snapshot.is_some()),
            self.disabled_snapshot.unwrap_or_default(),
            self.inheritance_group.unwrap_or(0xff),
        ]
    }

    pub(super) fn from_checkpoint(bytes: &[u8]) -> Result<Self> {
        let (disabled_snapshot, group) = match *bytes {
            [0, 0, group] => (None, group),
            [1, mask, group] => (Some(mask), group),
            _ => return Err(Sw::DATA),
        };
        let inheritance_group = match group {
            0xff => None,
            n @ 0..20 => Some(n),
            _ => return Err(Sw::DATA),
        };
        Ok(Self {
            disabled_snapshot,
            inheritance_group,
        })
    }

    fn application_pins(image: &InstalledProfile, aid: &[u8]) -> Option<u8> {
        if aid.is_empty() {
            Some(u8::MAX)
        } else {
            image
                .adf(aid)?
                .references
                .iter()
                .copied()
                .find_map(application_pin_bit)
        }
    }

    pub(super) fn se(self, image: &InstalledProfile, aid: &[u8], pins: &PinSet) -> Option<u8> {
        // SAIP PINCodes (§8.5.1) excludes the Universal PIN. In table 9.1
        // its status is therefore NE: any disabled applicable PIN selects SE00.
        let applicable = Self::application_pins(image, aid)?;
        let disabled = self
            .disabled_snapshot
            .unwrap_or_else(|| pins.disabled_applications());
        Some(u8::from(applicable & disabled == 0))
    }

    fn shares_group(self, other: Self) -> bool {
        self.inheritance_group.is_some() && self.inheritance_group == other.inheritance_group
    }

    /// TS 102 221 §§8.5.4, 9.3.2: resetting the active application evaluates
    /// its SE again and preserves security inherited in the same session.
    pub(super) fn reactivate(mut self, channels: &mut [crate::ChannelSlot]) -> Self {
        for channel in channels.iter_mut().flatten() {
            if self.shares_group(channel.file_security) {
                channel.file_security.disabled_snapshot = None;
            }
        }
        self.disabled_snapshot = None;
        self
    }

    pub(super) fn inherit(channels: &mut [crate::ChannelSlot], origin: usize) -> Result<Self> {
        // At most 20 live channels. Using a free group number lets the
        // originating channel close and reopen while its descendants remain.
        let used = channels
            .iter()
            .flatten()
            .filter_map(|ch| ch.file_security.inheritance_group)
            .fold(0u32, |mask, group| mask | (1 << group));
        let source = &mut channels[origin]
            .as_mut()
            .ok_or(Sw::CONDITIONS)?
            .file_security;
        source
            .inheritance_group
            .get_or_insert(used.trailing_ones() as u8);
        Ok(*source)
    }
}

fn field<'a>(input: &mut &'a [u8], tag: u16) -> Personalization<&'a [u8]> {
    let (actual, value) = wire::take(input).map_err(|_| ProfileError::Encoding)?;
    if actual != tag {
        return Err(ProfileError::Encoding);
    }
    Ok(value)
}
fn number(input: &mut &[u8], tag: u16) -> Personalization<u8> {
    match field(input, tag)? {
        [v @ 0..=127] | [0, v @ 128..=255] => Ok(*v),
        _ => Err(ProfileError::Encoding),
    }
}
fn optional(input: &mut &[u8], tag: u8) -> Personalization<Option<u8>> {
    if input.first() == Some(&tag) {
        Ok(Some(number(input, tag.into())?))
    } else {
        Ok(None)
    }
}
fn digits(value: &[u8]) -> bool {
    let n = value.iter().take_while(|b| b.is_ascii_digit()).count();
    (4..=8).contains(&n) && value[n..].iter().all(|b| *b == 0xff)
}
fn administrative(reference: u8) -> bool {
    matches!(reference, 10..=14 | 138..=142)
}
impl Code {
    fn permanently_blocked(&self) -> bool {
        self.maximum == 0
    }

    fn check(&mut self, value: &[u8]) -> Result<()> {
        if self.remaining == 0 {
            return Err(Sw(0x6983));
        }
        if !bool::from(value.ct_eq(&self.value)) {
            self.remaining -= 1;
            return Err(Sw(0x63c0 | u16::from(self.remaining)));
        }
        self.remaining = self.maximum;
        Ok(())
    }
}
impl PinSet {
    pub(super) fn load(image: &InstalledProfile) -> core::result::Result<Self, PeStatus> {
        let (mut set, implicit_adm) = Self::validated(image)?;
        // Generate the missing IoT ADM1 only after validation, never on recovery.
        if let Some(index) = implicit_adm {
            let pin = &mut set.pins[index];
            let failure = || PeStatus {
                offset: Some(pin.fields_offset),
                ..PeStatus::for_error(&ProfileError::Unsupported, Some(pin.identification))
            };
            image.personalization_entropy().ok_or_else(failure)?(&mut pin.code.value)
                .map_err(|_| failure())?;
        }
        Ok(set)
    }

    pub(super) fn from_snapshot(image: &InstalledProfile, state: &[u8]) -> Result<Self> {
        let (mut pins, _) = Self::validated(image).map_err(|_| Sw::DATA)?;
        pins.restore(state)?;
        Ok(pins)
    }

    fn validated(
        image: &InstalledProfile,
    ) -> core::result::Result<(Self, Option<usize>), PeStatus> {
        let (set, implicit_adm) = Self::decode(image.file_tree())?;
        if let Some(pin) = set.pins.iter().find(|p| {
            p.puk
                .is_some_and(|r| !set.puks.iter().any(|k| k.reference == r))
        }) {
            return Err(PeStatus {
                offset: Some(pin.fields_offset),
                additional_information: None,
                status: 3,
                identification: Some(pin.identification),
            });
        }
        for directory in image.directories() {
            let scope = image.pin_scope_for_path(&directory.path);
            if let Some(&key) = directory
                .references
                .iter()
                .find(|&&key| scope.and_then(|scope| set.index(scope, key)).is_none())
            {
                // TCA §7: a missing local definition belongs to its PINCodes
                // PE when present in this context, otherwise to the creating PE.
                let own_scope = if directory.is_application() {
                    &directory.application
                } else {
                    &directory.path
                };
                let source = if key & 0x80 != 0 {
                    image
                        .provisioning
                        .iter()
                        .find(|pe| pe.tag == 0xa2 && pe.scope == *own_scope)
                } else {
                    None
                };
                return Err(PeStatus {
                    offset: Some(source.map_or_else(
                        || directory.personalization_offset(),
                        ProvisioningRecord::personalization_offset,
                    )),
                    additional_information: None,
                    status: 11,
                    identification: Some(
                        source.map_or(directory.identification, |pe| pe.identification),
                    ),
                });
            }
        }
        Ok((set, implicit_adm))
    }

    pub(super) fn from_records(
        image: vesta_profile::ProfileFiles<'_>,
    ) -> core::result::Result<Self, PeStatus> {
        // Installer FCPs need only the status of each code.
        Self::decode(image).map(|(set, _)| set)
    }

    fn decode(
        image: vesta_profile::ProfileFiles<'_>,
    ) -> core::result::Result<(Self, Option<usize>), PeStatus> {
        let mut set = Self {
            iccid: vesta_profile::swap_iccid_nibbles(image.iccid),
            pins: vec![],
            puks: vec![],
            shared: vec![],
        };
        let mut contexts = alloc::collections::BTreeSet::new();
        for record in image.provisioning() {
            if !matches!(record.tag, 0xa2 | 0xa3) {
                continue;
            }
            let failure = |error| PeStatus {
                offset: Some(record.personalization_offset()),
                ..PeStatus::for_error(&error, Some(record.identification))
            };
            if !contexts.insert((record.tag, record.scope.as_slice())) {
                return Err(failure(ProfileError::Conflict));
            }
            set.load_record(image, record).map_err(failure)?;
        }
        let mut implicit_adm = None;
        if let Some(iot) = image
            .provisioning()
            .iter()
            .find(|record| record.tag == 0xbf20)
        {
            // TCA §8.5.1. Explicit codes take precedence individually. The
            // local application PIN belongs to ADF.USIM, even with other NAAs.
            for (reference, scope, attributes) in [
                (1, &[][..], 6),
                (0x81, iot.scope.as_slice(), 7),
                (10, &[], 1),
            ] {
                if set.index(scope, reference).is_some() {
                    continue;
                }
                let code = if reference == 10 {
                    implicit_adm = Some(set.pins.len());
                    Code {
                        reference,
                        value: [0; 8],
                        maximum: 0,
                        remaining: 0,
                    }
                } else {
                    Code {
                        reference,
                        value: *b"1111\xff\xff\xff\xff",
                        maximum: 3,
                        remaining: 3,
                    }
                };
                set.pins.push(Pin {
                    code,
                    scope: scope.to_vec(),
                    attributes,
                    puk: None,
                    identification: iot.identification,
                    fields_offset: iot.personalization_offset(),
                    verified: false,
                });
            }
        }
        Ok((set, implicit_adm))
    }

    fn load_record(
        &mut self,
        image: vesta_profile::ProfileFiles<'_>,
        record: &ProvisioningRecord,
    ) -> Personalization<()> {
        let pin = record.tag == 0xa2;
        let (tag, mut list) =
            wire::single(&record.encoded_fields).map_err(|_| ProfileError::Encoding)?;
        if tag != 0xa1 {
            return Err(ProfileError::Unsupported);
        }
        if pin {
            let (choice, entries) = wire::single(list).map_err(|_| ProfileError::Encoding)?;
            if choice == 0x81 {
                if entries.len() > 8 || !entries.len().is_multiple_of(2) {
                    return Err(ProfileError::Conflict);
                }
                let target = image
                    .provisioned_pin_scope_for_path(entries)
                    .ok_or(ProfileError::Conflict)?;
                let owner = self.defining_scope(target);
                // The default IoT local PIN can be shared before defaults are
                // materialized, after all explicit PIN codes have been read.
                let iot_owner = image
                    .provisioning()
                    .iter()
                    .any(|pe| pe.tag == 0xbf20 && pe.scope == owner);
                if !iot_owner && !self.pins.iter().any(|p| p.scope == owner) {
                    return Err(ProfileError::Conflict);
                }
                self.shared.push((record.scope.clone(), owner.to_vec()));
                return Ok(());
            }
            if choice != 0xa0 {
                return Err(ProfileError::Unsupported);
            }
            list = entries;
        }
        if list.is_empty() {
            return Err(ProfileError::Conflict);
        }
        while !list.is_empty() {
            let mut fields = field(&mut list, 0x30)?;
            let reference = number(&mut fields, 0x80)?;
            let administrative = pin && administrative(reference);
            if !administrative && !matches!(reference,1..=8 | 129..=136) {
                return Err(ProfileError::Conflict);
            }
            if pin && record.scope.is_empty() != (reference & 128 == 0) {
                return Err(ProfileError::Conflict);
            }
            if !pin && !record.scope.is_empty() {
                return Err(ProfileError::Conflict);
            }
            let value: [u8; 8] = field(&mut fields, 0x81)?
                .try_into()
                .map_err(|_| ProfileError::Conflict)?;
            if !administrative
                && ((pin && !digits(&value)) || (!pin && !value.iter().all(u8::is_ascii_digit)))
            {
                return Err(ProfileError::Conflict);
            }
            let puk = if pin {
                optional(&mut fields, 0x82)?
            } else {
                None
            };
            let attributes = if pin {
                optional(&mut fields, 0x83)?.unwrap_or(7)
            } else {
                0
            };
            let counters = if pin {
                optional(&mut fields, 0x84)?.unwrap_or(0x33)
            } else {
                optional(&mut fields, 0x82)?.unwrap_or(0xaa)
            };
            let code = Code {
                reference,
                value,
                maximum: counters >> 4,
                remaining: counters & 15,
            };
            if !fields.is_empty() {
                return Err(ProfileError::Unsupported);
            }
            // TCA §8.5, RQ8.1.5.17: both nibbles can be zero (already blocked).
            if attributes & !7 != 0 || code.remaining > code.maximum {
                return Err(ProfileError::Conflict);
            }
            if pin {
                let scope = if reference & 128 == 0 {
                    Vec::new()
                } else {
                    record.scope.clone()
                };
                if self
                    .pins
                    .iter()
                    .any(|p| p.code.reference == reference && p.scope == scope)
                {
                    return Err(ProfileError::Conflict);
                }
                self.pins.push(Pin {
                    code,
                    scope,
                    attributes,
                    puk,
                    identification: record.identification,
                    fields_offset: record.personalization_offset(),
                    verified: false,
                });
            } else {
                if self.puks.iter().any(|p| p.reference == reference) {
                    return Err(ProfileError::Conflict);
                }
                self.puks.push(code);
            }
        }
        Ok(())
    }
    pub fn reset(&mut self) {
        for pin in &mut self.pins {
            pin.verified = false;
        }
    }
    pub(super) fn verified_checkpoint(&self) -> Vec<u8> {
        self.pins.iter().map(|pin| u8::from(pin.verified)).collect()
    }

    pub(super) fn accepts_checkpoint(&self, flags: &[u8]) -> bool {
        self.pins.len() == flags.len()
            && self
                .pins
                .iter()
                .zip(flags)
                .all(|(pin, &flag)| flag == 0 || flag == 1 && pin.code.remaining != 0)
    }

    pub(super) fn restore_verifications(&mut self, flags: &[u8]) {
        for (pin, &flag) in self.pins.iter_mut().zip(flags) {
            pin.verified = flag == 1;
        }
    }
    fn defining_scope<'a>(&'a self, scope: &'a [u8]) -> &'a [u8] {
        self.shared
            .iter()
            .find(|(id, _)| id == scope)
            .map_or(scope, |(_, target)| target.as_slice())
    }
    fn index(&self, scope: &[u8], key: u8) -> Option<usize> {
        let scope = self.defining_scope(scope);
        self.pins
            .iter()
            .position(|p| p.code.reference == key && (key & 128 == 0 || p.scope == scope))
    }
    /// TS 51.011 §9.2.1 directory status, using the same retry counters as VERIFY.
    pub(super) fn sim_status(&self, scope: &[u8]) -> (u8, [u8; 4]) {
        let mut codes = [0; 4];
        let status = |code: &Code| 0x80 | code.remaining.min(15);
        for (slot, reference) in [(0, 1), (2, 0x81)] {
            if let Some(pin) = self.index(scope, reference).map(|i| &self.pins[i]) {
                codes[slot] = status(&pin.code);
                if let Some(puk) = self.puks.iter().find(|p| Some(p.reference) == pin.puk) {
                    codes[slot + 1] = status(puk);
                }
            }
        }
        let adm = self
            .pins
            .iter()
            .filter(|p| {
                administrative(p.code.reference)
                    && (p.code.reference & 128 == 0 || p.scope == self.defining_scope(scope))
            })
            .count();
        let count = codes.iter().filter(|v| **v != 0).count() + adm;
        (u8::try_from(count).unwrap_or(255), codes)
    }
    pub fn enabled(&self, scope: &[u8], reference: u8) -> Option<bool> {
        self.index(scope, reference)
            .map(|i| self.pins[i].attributes & 1 != 0)
    }
    fn disabled_applications(&self) -> u8 {
        self.pins
            .iter()
            .filter(|pin| pin.attributes & 1 == 0)
            .filter_map(|pin| application_pin_bit(pin.code.reference))
            .fold(0, |mask, bit| mask | bit)
    }
    pub fn permits(&self, scope: &[u8], key: u8) -> bool {
        self.security_status(scope, key, true).unwrap_or(false)
    }
    pub(super) fn security_status(
        &self,
        scope: &[u8],
        key: u8,
        allow_disabled: bool,
    ) -> Option<bool> {
        self.index(scope, key).map(|i| {
            let p = &self.pins[i];
            p.verified || allow_disabled && p.attributes & 1 == 0
        })
    }
    fn command(
        &mut self,
        scope: &[u8],
        c: &Command,
        transport: ApduTransport,
        set_verified: impl FnOnce(usize, &mut Pin, bool),
    ) -> Result<()> {
        if c.p1 != 0 || c.p2 & 0x60 != 0 || c.p2 == 0 {
            return Err(Sw::PARAM);
        }
        if c.le.is_some() && !c.t0_case_one(transport) {
            return Err(Sw::LENGTH);
        }
        let i = self.index(scope, c.p2).ok_or(Sw::UNKNOWN)?;
        let pin = &mut self.pins[i];
        let unblock = c.ins == 0x2c;
        let cannot_unblock = unblock && pin.code.permanently_blocked();
        let code = if unblock {
            self.puks
                .iter_mut()
                .find(|p| Some(p.reference) == pin.puk)
                .ok_or(Sw::UNKNOWN)?
        } else {
            &mut pin.code
        };
        if c.data.is_empty() && matches!(c.ins, 0x20 | 0x2c) {
            return Err(Sw(0x63c0 | u16::from(code.remaining)));
        }
        let replacing = matches!(c.ins, 0x24 | 0x2c);
        if c.data.len() != if replacing { 16 } else { 8 } {
            return Err(Sw::LENGTH);
        }
        if replacing && !administrative(c.p2) && !digits(&c.data[8..]) {
            return Err(Sw::DATA);
        }
        // UNBLOCK must not verify a PIN that cannot regain retries.
        if code.remaining == 0 || cannot_unblock {
            return Err(Sw(0x6983));
        }
        let enabled = pin.attributes & 1 != 0;
        let wrong_state = match c.ins {
            0x28 => enabled,
            0x2c => false,
            _ => !enabled,
        };
        if wrong_state
            || (c.ins == 0x24 && pin.attributes & 2 == 0)
            || (matches!(c.ins, 0x26 | 0x28) && pin.attributes & 4 == 0)
        {
            return Err(Sw::CONDITIONS);
        }
        if let Err(sw) = code.check(&c.data[..8]) {
            // TS 51.011 §7.3 keeps a satisfied CHV valid in the GSM session
            // until the code is blocked. Failed attempts still consume retries.
            if !unblock && (c.cla != 0xa0 || code.remaining == 0) {
                set_verified(i, pin, false);
            }
            return Err(sw);
        }
        if replacing {
            pin.code.value.copy_from_slice(&c.data[8..]);
            pin.code.remaining = pin.code.maximum;
        }
        match c.ins {
            0x26 => pin.attributes &= !1,
            0x28 | 0x2c => pin.attributes |= 1,
            _ => (),
        }
        set_verified(i, pin, true);
        Ok(())
    }
    pub(super) fn valid_remote_verification(&self, index: usize) -> bool {
        self.pins
            .get(index)
            .is_some_and(|pin| pin.code.remaining != 0)
    }

    pub(super) fn remote_command(
        &mut self,
        scope: &[u8],
        c: &Command,
        channel: &mut Channel,
        channels: &mut rfm::ChannelSlots,
    ) -> Result<()> {
        let before = self.disabled_applications();
        self.command(scope, c, ApduTransport::T0, |i, pin, verified| {
            if verified {
                channel.remote_verified_pins.insert(i);
            } else {
                channel.remote_verified_pins.remove(&i);
            }
            // A block, replacement or newly enabled PIN invalidates a prior
            // terminal verification. Remote success never verifies the terminal.
            if pin.invalidates_other_contexts(c.ins, verified) {
                pin.verified = false;
                channels.invalidate_remote_pin(i);
            }
        })?;
        if before != self.disabled_applications() {
            // No terminal channel inherits its SE from an RFM script.
            for terminal in channels.iter_mut().flatten() {
                terminal
                    .file_security
                    .disabled_snapshot
                    .get_or_insert(before);
            }
        }
        Ok(())
    }

    fn state(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(1 + 10 * self.pins.len() + self.puks.len());
        bytes.push(1);
        for p in &self.pins {
            bytes.extend([p.code.remaining, p.attributes & 1]);
            bytes.extend(p.code.value);
        }
        bytes.extend(self.puks.iter().map(|p| p.remaining));
        bytes
    }
    pub(super) fn restore(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.first() != Some(&1) || bytes.len() != 1 + self.pins.len() * 10 + self.puks.len() {
            return Err(Sw::DATA);
        }
        let (pins, puks) = bytes[1..].split_at(self.pins.len() * 10);
        if self
            .pins
            .iter()
            .zip(pins.as_chunks::<10>().0)
            .any(|(p, v)| {
                v[0] > p.code.maximum
                    || v[1] > 1
                    || (p.code.permanently_blocked() && v[1] != (p.attributes & 1))
                    || (!administrative(p.code.reference) && !digits(&v[2..]))
            })
            || self.puks.iter().zip(puks).any(|(p, v)| *v > p.maximum)
        {
            return Err(Sw::DATA);
        }
        for (p, v) in self.pins.iter_mut().zip(pins.as_chunks::<10>().0) {
            p.code.remaining = v[0];
            p.attributes = (p.attributes & !1) | v[1];
            p.code.value.copy_from_slice(&v[2..]);
            p.verified = false;
        }
        for (p, v) in self.puks.iter_mut().zip(puks) {
            p.remaining = *v;
        }
        Ok(())
    }
}
impl Card {
    /// Validate PIN/PUK personalization before committing a Profile installation result.
    pub fn validate_pin_codes(image: &InstalledProfile) -> Result<()> {
        Self::validate_pin_personalization(image).map_err(|_| Sw::DATA)
    }

    /// Return the SAIP status and source PE for an installation receipt.
    pub fn validate_pin_personalization(
        image: &InstalledProfile,
    ) -> core::result::Result<(), PeStatus> {
        PinSet::validated(image).map(|_| ())
    }

    /// Prepare the durable PIN state for a newly installed Profile.
    pub fn initial_pin_state(
        image: &InstalledProfile,
    ) -> core::result::Result<zeroize::Zeroizing<Vec<u8>>, PeStatus> {
        Ok(zeroize::Zeroizing::new(PinSet::load(image)?.state()))
    }

    /// Check a durable PIN snapshot without generating a new ADM code.
    pub fn validate_pin_state(image: &InstalledProfile, bytes: &[u8]) -> Result<()> {
        PinSet::from_snapshot(image, bytes).map(|_| ())
    }

    pub fn pin_state(&self, iccid: [u8; 10]) -> Option<Vec<u8>> {
        Some(self.profiles.pins(self.profiles.by_iccid(&iccid)?).state())
    }

    pub fn restore_pin_state(&mut self, iccid: [u8; 10], bytes: &[u8]) -> Result<()> {
        if self.powered {
            return Err(Sw::CONDITIONS);
        }
        let index = self.profiles.by_iccid(&iccid).ok_or(Sw::NOT_FOUND)?;
        self.profiles.pins_mut(index).restore(bytes)
    }
    pub(super) fn pin_command(&mut self, i: usize, c: &Command) -> Result<Vec<u8>> {
        let ch = self.port.channels[i].as_ref().ok_or(Sw::CONDITIONS)?;
        if ch.platform.is_some() {
            return Err(Sw::CONDITIONS);
        }
        let index = self
            .profiles
            .active_index(self.port.number)
            .ok_or(Sw::UNKNOWN)?;
        let (profile, pins) = self.profiles.for_pin_command(index);
        let scope = profile
            .image
            .pin_scope_for_path(&ch.directory)
            .ok_or(Sw::DATA)?;
        let applicable = FileSecurity::application_pins(&profile.image, &ch.aid);

        let before = pins.disabled_applications();
        let source = ch.file_security;
        pins.command(scope, c, self.transport, |index, pin, verified| {
            pin.verified = verified;
            if pin.invalidates_other_contexts(c.ins, verified) {
                self.port.channels.invalidate_remote_pin(index);
            }
        })?;
        let changed = before ^ pins.disabled_applications();
        if changed != 0 {
            let relevant = applicable.is_some_and(|mask| mask & changed != 0);
            for (index, slot) in self.port.channels.iter_mut().enumerate() {
                let Some(channel) = slot else { continue };
                let security = &mut channel.file_security;
                if relevant && (index == i || source.shares_group(*security)) {
                    security.disabled_snapshot = None;
                } else {
                    security.disabled_snapshot.get_or_insert(before);
                }
            }
        }
        Ok(Vec::new())
    }
}
