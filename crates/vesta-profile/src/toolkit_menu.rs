//! TS 102 241 §6.7.1.1. Item identifiers are reserved when the instance is installed.
use crate::{Applet, Error, InstalledProfile, Result};
use alloc::vec::Vec;
use core::cell::RefCell;

pub const DEFAULT_MENU_TEXT_ATTRIBUTE: [u8; 4] = [0, 0, 3, 0x90];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuEntry {
    pub position: u8,
    pub id: u8,
    pub text: Vec<u8>,
    pub next_action: u8,
    pub help: bool,
    pub icon_qualifier: u8,
    pub icon: u8,
    pub text_attribute: [u8; 4],
    pub enabled: bool,
}

impl InstalledProfile {
    pub(crate) fn menu_fits_title(&self, title: &MenuTitle<'_>) -> bool {
        title.fits_owners(&self.applets)
    }

    /// Items in runtime menu order, including disabled items and locked owners
    /// (TS 102 241 §6.7.1.1 and TS 102 226 §8.2.1.6.1).
    pub fn ordered_menu_entries(&self) -> Vec<(&Applet, MenuEntry)> {
        let mut ordered = Vec::new();
        for app in &self.applets {
            for entry in app.menu_entries().iter() {
                let pos = usize::from(entry.position)
                    .checked_sub(1)
                    .unwrap_or(ordered.len());
                ordered.insert(pos.min(ordered.len()), (app, entry.clone()));
            }
        }
        ordered
    }
}

/// Objects from EF.SUME used by SET UP MENU (TS 102 241 §6.7.1.1).
#[derive(Default)]
pub struct MenuTitle<'a> {
    pub alpha: &'a [u8],
    pub icon: Option<&'a [u8]>,
    pub attribute: Option<&'a [u8]>,
}

impl<'a> MenuTitle<'a> {
    fn fits_owners(&self, owners: &[Applet]) -> bool {
        let mut capacity = MenuCapacity::default();
        for app in owners {
            capacity.extend(app.menu_entries().iter());
        }
        capacity.all.count == 0 || capacity.fits(self)
    }

    /// Validate a partial update to EF.SUME or a linked EF before committing it.
    pub fn update_fits(
        files: crate::ProfileFiles<'_>,
        path: &[u8],
        fid: u16,
        range: core::ops::Range<usize>,
        update: &[u8],
        owners: &[Applet],
    ) -> bool {
        let Some(sume) = files.content_id(&[0x7f, 0x10], 0x6f54) else {
            return true;
        };
        if files.content_id(path, fid) != Some(sume) {
            return true;
        }
        let mut data = files.content(path, fid).unwrap_or_default().to_vec();
        let Some(target) = data
            .get_mut(range)
            .filter(|part| part.len() == update.len())
        else {
            return false;
        };
        target.copy_from_slice(update);
        MenuTitle::read(&data).fits_owners(owners)
    }

    pub fn read(mut bytes: &'a [u8]) -> Self {
        let mut title = Self::default();
        while let Some((&tag, rest)) = bytes.split_first() {
            // SUME stores comprehension TLVs. Ignore padding or incomplete fields.
            bytes = match (tag, rest) {
                (0 | 0x80 | 0xff, _) => break,
                (0x7f, [hi, lo, tail @ ..]) if u16::from_be_bytes([*hi, *lo]) & 0x7fff >= 0x7f => {
                    tail
                }
                (0x7f, _) => break,
                _ => rest,
            };
            let Ok(value) = crate::take_value(&mut bytes) else {
                break;
            };
            match tag & 0x7f {
                5 => title.alpha = value,
                0x1e if value.len() == 2 => title.icon = Some(value),
                0x50 if value.len().is_multiple_of(4) => title.attribute = Some(value),
                _ => (),
            }
        }
        title
    }

    /// Check the complete BER-wrapped proactive command, including the removal form.
    pub fn command_fits<'e>(&self, items: impl IntoIterator<Item = &'e MenuEntry>) -> bool {
        self.command_len(items) <= 256
    }

    /// Encoded size including the outer BER tag and length.
    pub fn command_len<'e>(&self, items: impl IntoIterator<Item = &'e MenuEntry>) -> usize {
        let mut size = MenuSize::default();
        size.extend(items);
        size.command_len(self)
    }
}

#[derive(Default)]
struct MenuSize {
    count: usize,
    item_bytes: usize,
    icons: usize,
    next_actions: bool,
    attributes: bool,
}

fn tlv_size(value: usize) -> usize {
    value
        + if value < 128 {
            2
        } else if value <= 255 {
            3
        } else {
            4
        }
}

impl MenuSize {
    fn extend<'e>(&mut self, entries: impl IntoIterator<Item = &'e MenuEntry>) {
        for entry in entries {
            self.add(entry);
        }
    }

    fn add(&mut self, entry: &MenuEntry) {
        self.count += 1;
        self.item_bytes += tlv_size(1 + entry.text.len());
        self.next_actions |= entry.next_action != 0;
        self.icons += usize::from(entry.icon != 0);
        self.attributes |= entry.text_attribute != DEFAULT_MENU_TEXT_ATTRIBUTE;
    }

    fn command_len(&self, title: &MenuTitle<'_>) -> usize {
        let mut bytes = 9 + tlv_size(title.alpha.len()) + self.item_bytes;
        if self.count == 0 {
            bytes += tlv_size(0);
        }
        if self.next_actions {
            bytes += tlv_size(self.count);
        }
        if self.count > 0 && self.icons == self.count {
            bytes += tlv_size(1 + self.count);
        }
        if self.attributes {
            bytes += tlv_size(4 * self.count);
        }
        for value in [title.icon, title.attribute].into_iter().flatten() {
            bytes += tlv_size(value.len());
        }
        tlv_size(bytes)
    }
}

/// Locking an owner can make an icon list appear: Annex A only includes it
/// when every visible item has an icon. Check both possible maxima so a GP
/// lock or unlock always leaves a menu that can be fetched by the terminal.
#[derive(Default)]
pub(crate) struct MenuCapacity {
    all: MenuSize,
    with_icons: MenuSize,
}
impl MenuCapacity {
    pub(crate) fn extend<'e>(&mut self, entries: impl IntoIterator<Item = &'e MenuEntry>) {
        for entry in entries.into_iter().filter(|entry| entry.enabled) {
            self.all.add(entry);
            if entry.icon != 0 {
                self.with_icons.add(entry);
            }
        }
    }
    pub(crate) fn fits(&self, title: &MenuTitle<'_>) -> bool {
        self.all.command_len(title) <= 256
            && (self.with_icons.count == 0 || self.with_icons.command_len(title) <= 256)
    }
}

pub(crate) struct Menu {
    pub(crate) reservations: Vec<[u8; 2]>,
    pub(crate) max_text: u8,
    pub(crate) entries: RefCell<Vec<MenuEntry>>,
}

impl Menu {
    pub(crate) fn reserve<'a>(
        peers: impl Iterator<Item = &'a Self>,
        requested: &[[u8; 2]],
        max_text: u8,
    ) -> Result<Self> {
        let mut taken = [false; 256];
        for peer in peers {
            for &[_, id] in &peer.reservations {
                taken[usize::from(id)] = true;
            }
        }
        let mut reservations = Vec::with_capacity(requested.len());
        for &[position, requested_id] in requested {
            let id = match requested_id {
                0 => (128..=255)
                    .find(|&id| !taken[usize::from(id)])
                    .ok_or(Error::Limit)?,
                1..=127 if !taken[usize::from(requested_id)] => requested_id,
                _ => return Err(Error::Encoding),
            };
            taken[usize::from(id)] = true;
            reservations.push([position, id]);
        }
        Ok(Self {
            reservations,
            max_text,
            entries: RefCell::default(),
        })
    }

    pub(crate) fn complete(&self) -> bool {
        self.entries.borrow().len() == self.reservations.len()
    }

    pub(crate) fn registered(&self, help: bool) -> bool {
        self.entries
            .borrow()
            .iter()
            .any(|entry| !help || entry.help)
    }

    pub(crate) fn encode(&self, record: &mut Vec<u8>) {
        let entries = self.entries.borrow();
        // A toolkit applet may leave some reserved entries uninitialized.
        // Retain the unused identifiers, including automatically assigned ones.
        if let Some(unused) = self
            .reservations
            .get(entries.len()..)
            .filter(|r| !r.is_empty())
        {
            record.extend(b"MU");
            record.push(unused.len() as u8);
            record.extend(unused.iter().map(|slot| slot[1]));
        }
        if entries.is_empty() {
            return;
        }
        record.extend(b"MN");
        record.push(entries.len() as u8);
        for entry in entries.iter() {
            record.extend([
                entry.id,
                u8::from(entry.enabled) | (u8::from(entry.help) << 1),
                entry.next_action,
                entry.icon_qualifier,
                entry.icon,
            ]);
            record.extend(entry.text_attribute);
            record.push(entry.text.len() as u8);
            record.extend(&entry.text);
        }
    }

    pub(crate) fn decode<'a>(
        &self,
        tail: &mut &'a [u8],
        restore_allocations: bool,
    ) -> Result<(Vec<MenuEntry>, &'a [u8])> {
        let mut active = self.reservations.as_slice();
        let mut unused: &[u8] = &[];
        let valid_id = |stored, reserved| {
            stored == reserved || (restore_allocations && stored >= 128 && reserved >= 128)
        };
        if let [b'M', b'U', n @ 1..=255, rest @ ..] = *tail {
            (unused, *tail) = rest
                .split_at_checked(usize::from(*n))
                .ok_or(Error::Encoding)?;
            let n = active
                .len()
                .checked_sub(unused.len())
                .ok_or(Error::Encoding)?;
            let (initialized, remaining) = active.split_at(n);
            if !remaining
                .iter()
                .zip(unused)
                .all(|(slot, &stored)| valid_id(stored, slot[1]))
            {
                return Err(Error::Encoding);
            }
            active = initialized;
        }
        if active.is_empty() {
            return Ok((Vec::new(), unused));
        }
        let [b'M', b'N', count, rest @ ..] = *tail else {
            return Err(Error::Encoding);
        };
        let mut data = rest;
        if usize::from(*count) != active.len() {
            return Err(Error::Encoding);
        }
        let mut entries = Vec::with_capacity(active.len());
        for &[position, id] in active {
            let (header, rest) = data.split_at_checked(10).ok_or(Error::Encoding)?;
            if !valid_id(header[0], id) || header[1] > 3 || header[9] > self.max_text {
                return Err(Error::Encoding);
            }
            let (text, remaining) = rest
                .split_at_checked(usize::from(header[9]))
                .ok_or(Error::Encoding)?;
            entries.push(MenuEntry {
                id: header[0],
                position,
                text: text.to_vec(),
                enabled: header[1] & 1 != 0,
                help: header[1] & 2 != 0,
                next_action: header[2],
                icon_qualifier: header[3],
                icon: header[4],
                text_attribute: header[5..9].try_into().map_err(|_| Error::Encoding)?,
            });
            data = remaining;
        }
        *tail = data;
        Ok((entries, unused))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserves_issuer_and_first_free_runtime_identifiers_across_instances() {
        let first = Menu::reserve(core::iter::empty(), &[[1, 3], [0, 0]], 4).unwrap();
        let second = Menu::reserve([&first].into_iter(), &[[1, 0], [3, 7], [5, 0]], 8).unwrap();
        assert_eq!(first.reservations, [[1, 3], [0, 128]]);
        assert_eq!(second.reservations, [[1, 129], [3, 7], [5, 130]]);
        for invalid in [&[[1, 3]][..], &[[0, 128]], &[[0, 255]], &[[1, 7], [2, 7]]] {
            assert!(matches!(
                Menu::reserve([&first].into_iter(), invalid, 1),
                Err(Error::Encoding)
            ));
        }
        let all = Menu::reserve(core::iter::empty(), &[[0, 0]; 128], 1).unwrap();
        assert!(matches!(
            Menu::reserve([&all].into_iter(), &[[0, 0]], 1),
            Err(Error::Limit)
        ));
    }

    #[test]
    fn capacity_counts_long_lengths_and_option_lists_including_a_lock_transition() {
        let mut entry = MenuEntry {
            id: 1,
            position: 0,
            text: alloc::vec![0x41; 238],
            next_action: 0,
            help: false,
            icon_qualifier: 0,
            icon: 0,
            text_attribute: DEFAULT_MENU_TEXT_ATTRIBUTE,
            enabled: true,
        };
        // 9 fixed bytes + 2 title + 242 item + 3 outer BER = 256.
        let title = MenuTitle::default();
        assert!(title.command_fits([&entry]));
        entry.text.push(0x42);
        assert!(!title.command_fits([&entry]));
        entry.text.clear();
        entry.icon = 1;
        let icons = alloc::vec![entry.clone(); 60];
        entry.icon = 0;
        let parsed = MenuTitle::read(&[
            0x85, 1, b'T', 0x7f, 0x81, 0x01, 0, 0x9e, 2, 1, 5, 0xd0, 4, 0, 1, 0x10, 0x90, 0xff,
        ]);
        assert_eq!(parsed.alpha, b"T");
        assert_eq!(parsed.icon, Some(&[1, 5][..]));
        assert_eq!(parsed.attribute, Some(&[0, 1, 0x10, 0x90][..]));
        // All 61 items fit, because the iconless item suppresses the icon list.
        assert!(parsed.command_fits(icons.iter().chain([&entry])));
        // Locking the iconless owner would now overflow the command.
        assert!(!parsed.command_fits(&icons));
        let mut budget = MenuCapacity::default();
        budget.extend(icons.iter().chain([&entry]));
        assert!(!budget.fits(&parsed));
    }

    #[test]
    fn unused_menu_identifiers_survive_deletion_and_require_an_explicit_snapshot() {
        let menu = Menu::reserve(core::iter::empty(), &[[1, 0], [2, 3]], 3).unwrap();
        let mut record = Vec::new();
        menu.encode(&mut record);
        assert_eq!(record, [b'M', b'U', 2, 128, 3]);
        assert_eq!(
            menu.decode(&mut &record[..], false),
            Ok((Vec::new(), &[128, 3][..]))
        );
        assert_eq!(menu.decode(&mut &[][..], false), Err(Error::Encoding));
        record[3] = 129;
        assert_eq!(menu.decode(&mut &record[..], false), Err(Error::Encoding));
        assert_eq!(
            menu.decode(&mut &record[..], true),
            Ok((Vec::new(), &[129, 3][..]))
        );
        record[4] = 1;
        assert_eq!(menu.decode(&mut &record[..], true), Err(Error::Encoding));
    }

    #[test]
    fn restored_items_must_match_all_the_allocations_and_limits() {
        let menu = Menu::reserve(core::iter::empty(), &[[4, 0]], 3).unwrap();
        let entry = MenuEntry {
            id: 128,
            position: 4,
            text: b"SIM".to_vec(),
            help: true,
            enabled: false,
            next_action: 0x10,
            icon_qualifier: 1,
            icon: 3,
            text_attribute: [1, 1, 0x13, 0x90],
        };
        menu.entries.borrow_mut().push(entry.clone());
        let mut data = Vec::new();
        menu.encode(&mut data);
        data.extend(b"PI");
        let mut tail = data.as_slice();
        assert_eq!(
            menu.decode(&mut tail, false),
            Ok((alloc::vec![entry], &[][..]))
        );
        assert_eq!(tail, b"PI");
        for (offset, value) in [(2, 0), (2, 2), (3, 129), (4, 4), (12, 4)] {
            let mut changed = data.clone();
            changed[offset] = value;
            assert_eq!(
                menu.decode(&mut changed.as_slice(), false),
                Err(Error::Encoding)
            );
        }
        for end in 0..data.len() - 2 {
            assert_eq!(menu.decode(&mut &data[..end], false), Err(Error::Encoding));
        }
    }
}
