//! System menu and item selection (TS 102 241 §6.7.1.1, TS 102 223 §§6.6.7, 7.2).
use super::{take, wire, Card, Result, Sw, ToolkitEvent};
use alloc::{vec, vec::Vec};
use vesta_profile::{InstalledProfile, MenuTitle, DEFAULT_MENU_TEXT_ATTRIBUTE};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SetupMenu {
    pub(super) command: Vec<u8>,
    pub(super) qualifier: u8,
    pub(super) client: Option<u8>,
    items: Vec<(u8, Vec<u8>, bool)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct MenuState {
    requested: Option<SetupMenu>,
    pub(super) active: Option<SetupMenu>,
}

impl SetupMenu {
    fn from_checkpoint(mut record: &[u8], client: Option<u8>) -> Result<Self> {
        let command = wire::field(&mut record, 0x80)?;
        let (tag, mut body) = wire::single(command)?;
        if tag != 0xd0 || command.len() > 256 {
            return Err(Sw::DATA);
        }
        if let Some(id) = client {
            body = body
                .strip_prefix(&super::ecat::container_header(id))
                .ok_or(Sw::DATA)?;
        }
        let &[1, 0x25, qualifier @ (0 | 0x80)] = wire::field(&mut body, 0x81)? else {
            return Err(Sw::DATA);
        };
        if wire::field(&mut body, 0x82)? != [0x81, 0x82] {
            return Err(Sw::DATA);
        }
        wire::field(&mut body, 0x85)?;
        let mut items = Vec::new();
        let mut seen = [false; 256];
        while let Some((tag, _, value)) = take(&mut body)? {
            if tag != 0x0f {
                continue;
            }
            let id = value.first().copied().unwrap_or(0);
            if core::mem::replace(&mut seen[usize::from(id)], true) {
                return Err(Sw::DATA);
            }
            if value.is_empty() {
                continue; // the terminal menu was removed
            }
            let (&help, aid) = wire::field(&mut record, 0x81)?
                .split_first()
                .ok_or(Sw::DATA)?;
            if id == 0 || help > 1 || !(5..=16).contains(&aid.len()) {
                return Err(Sw::DATA);
            }
            items.push((id, aid.into(), help != 0));
        }
        if !record.is_empty()
            || seen[0] != items.is_empty()
            || (qualifier != 0) != items.iter().any(|(_, _, help)| *help)
        {
            return Err(Sw::DATA);
        }
        Ok(Self {
            command: command.into(),
            qualifier,
            client,
            items,
        })
    }

    fn from_profile(
        profile: &InstalledProfile,
        client: Option<u8>,
        owner: Option<&[u8]>,
        max_fetch: usize,
    ) -> Option<Self> {
        let mut ordered = profile.ordered_menu_entries();
        ordered.retain(|(app, item)| {
            app.menu_selectable() && item.enabled && owner.is_none_or(|aid| app.aid() == aid)
        });
        let entries = || ordered.iter().map(|(_, item)| item);
        let mut title = MenuTitle::read(profile.content(&[0x7f, 0x10], 0x6f54).unwrap_or_default());
        // Images saved before EF.SUME writes were checked can contain a
        // title too large for FETCH. Keep the registered items reachable.
        // At the FETCH limit the container adds nine bytes to the BER value.
        let limit = if client.is_some() {
            max_fetch - 9
        } else {
            max_fetch
        };
        if title.command_len(entries()) > limit {
            title = MenuTitle::default();
        }
        let qualifier = if ordered.iter().any(|(_, item)| item.help) {
            0x80
        } else {
            0
        };
        let mut body = Vec::new();
        if let Some(id) = client {
            body.extend_from_slice(&super::ecat::container_header(id));
        }
        body.extend_from_slice(&[0x81, 3, 1, 0x25, qualifier, 0x82, 2, 0x81, 0x82]);
        wire::put(&mut body, 0x85, title.alpha);
        for (_, item) in &ordered {
            let mut data = vec![item.id];
            data.extend(&item.text);
            wire::put(&mut body, 0x8f, &data);
        }
        if ordered.is_empty() {
            wire::put(&mut body, 0x8f, &[]);
        }
        if entries().any(|item| item.next_action != 0) {
            wire::put(
                &mut body,
                0x18,
                &entries().map(|item| item.next_action).collect::<Vec<_>>(),
            );
        }
        if let Some(icon) = title.icon {
            wire::put(&mut body, 0x1e, icon);
        }
        // The item icon list supplies one EF.IMG record number for every visible item.
        if !ordered.is_empty() && entries().all(|item| item.icon != 0) {
            let mut icons = vec![u8::from(entries().any(|item| item.icon_qualifier == 1))];
            icons.extend(entries().map(|item| item.icon));
            wire::put(&mut body, 0x1f, &icons);
        }
        if let Some(attribute) = title.attribute {
            wire::put(&mut body, 0x50, attribute);
        }
        if entries().any(|item| item.text_attribute != DEFAULT_MENU_TEXT_ATTRIBUTE) {
            let attributes = entries()
                .flat_map(|item| item.text_attribute)
                .collect::<Vec<_>>();
            wire::put(&mut body, 0x51, &attributes);
        }
        let command = wire::tlv(0xd0, &body);
        if command.len() > max_fetch {
            return None;
        }
        Some(Self {
            command,
            qualifier,
            client,
            items: ordered
                .into_iter()
                .map(|(app, item)| (item.id, app.aid().into(), item.help))
                .collect(),
        })
    }
}

pub(super) fn supports_menu(caps: &[u8]) -> bool {
    caps.first().is_some_and(|b| b & 8 != 0) && caps.get(3).is_some_and(|b| b & 0x20 != 0)
}

impl MenuState {
    /// Keep the requested and accepted menus separately. They may differ
    /// after the terminal rejected a replacement.
    pub(crate) fn checkpoint(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (tag, menu) in [(0xa0, &self.requested), (0xa1, &self.active)] {
            if let Some(menu) = menu {
                let mut record = wire::tlv(0x80, &menu.command);
                for (_, aid, help) in &menu.items {
                    let mut owner = vec![u8::from(*help)];
                    owner.extend(aid);
                    wire::put(&mut record, 0x81, &owner);
                }
                wire::put(&mut bytes, tag, &record);
            }
        }
        bytes
    }

    pub(crate) fn from_checkpoint(mut bytes: &[u8], client: Option<u8>) -> Result<Self> {
        let requested = Some(SetupMenu::from_checkpoint(
            wire::field(&mut bytes, 0xa0)?,
            client,
        )?);
        let active = if bytes.is_empty() {
            None
        } else {
            Some(SetupMenu::from_checkpoint(
                wire::field(&mut bytes, 0xa1)?,
                client,
            )?)
        };
        if !bytes.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(Self { requested, active })
    }

    fn next(
        &mut self,
        profile: &InstalledProfile,
        caps: &[u8],
        client: Option<u8>,
        owner: Option<&[u8]>,
        max_fetch: usize,
    ) -> Option<SetupMenu> {
        if !supports_menu(caps)
            || self.requested.is_none()
                && !profile
                    .applets
                    .iter()
                    .filter(|a| owner.is_none_or(|aid| a.aid() == aid))
                    .any(|a| a.menu_selectable() && a.menu_entries().iter().any(|e| e.enabled))
        {
            return None;
        }
        let menu = SetupMenu::from_profile(profile, client, owner, max_fetch)?;
        if self.requested.as_ref() == Some(&menu) {
            return None;
        }
        self.requested = Some(menu.clone());
        Some(menu)
    }
}

impl Card {
    pub(super) fn next_menu(&mut self) -> Option<SetupMenu> {
        let active = crate::CardProfile::active_on(&self.profiles, self.port.number)?;
        let profile = &active.image;
        let owner = self.ecat_endpoint.as_ref().and_then(|e| e.owner(active));
        self.port
            .menu
            .next(profile, &self.port.terminal_profile, None, None, 256)
            .or_else(|| {
                self.port.ecat_clients.iter_mut().find_map(|c| {
                    c.menu.next(
                        profile,
                        &c.profile,
                        Some(c.identity),
                        owner,
                        c.command_limit(256),
                    )
                })
            })
    }

    pub(super) fn menu_response(&mut self, menu: SetupMenu, response: &[u8]) -> Result<()> {
        if let Some(id) = menu.client {
            let (_, inner) = super::proactive::terminal_results(&menu.command, response)
                .map_err(|_| Sw::DATA)?;
            // 04 reports that the menu was installed but its icon was unavailable.
            if matches!(inner, Some(0..=2 | 4)) {
                if let Some(client) = self
                    .port
                    .ecat_clients
                    .iter_mut()
                    .find(|c| c.identity == id && supports_menu(&c.profile))
                {
                    client.menu.active = Some(menu);
                }
            }
        } else if super::command_performed(response, 0x25, menu.qualifier)? {
            self.port.menu.active = Some(menu);
        }
        Ok(())
    }

    pub(super) fn select_menu_item(
        &mut self,
        payload: &[u8],
        client: Option<usize>,
    ) -> Result<Vec<u8>> {
        let mut tlvs = payload;
        let mut devices = false;
        let mut id = None;
        let mut help = false;
        while let Some((tag, required, value)) = take(&mut tlvs)? {
            match tag {
                2 if devices => (),
                2 if value.starts_with(&[1, 0x81]) => devices = true,
                0x10 if id.is_some() => (),
                0x10 => id = Some(*value.first().filter(|&&n| n != 0).ok_or(Sw::DATA)?),
                0x15 if value.is_empty() => help = true,
                2 => return Err(Sw::DATA),
                _ if !required => (),
                _ => return Err(Sw::DATA),
            }
        }
        let id = id.filter(|_| devices).ok_or(Sw::DATA)?;
        let menu = client.map_or(&self.port.menu, |i| &self.port.ecat_clients[i].menu);
        let (_, aid, _) = menu
            .active
            .as_ref()
            .and_then(|m| {
                m.items
                    .iter()
                    .find(|(n, _, has_help)| *n == id && (!help || *has_help))
            })
            .ok_or(Sw::CONDITIONS)?;
        let aid = aid.clone();
        let app = self
            .active_profile()
            .and_then(|p| {
                p.image
                    .applets
                    .iter()
                    .find(|a| a.aid() == aid && a.menu_selectable())
            })
            .ok_or(Sw::CONDITIONS)?;
        if !app
            .menu_entries()
            .iter()
            .any(|e| e.id == id && e.enabled && (!help || e.help))
        {
            return Err(Sw::CONDITIONS);
        }
        let event = if help {
            ToolkitEvent::MenuSelectionHelp
        } else {
            ToolkitEvent::MenuSelection
        };
        self.run_toolkit_subscribers(event, Some((0xd3, payload)), vec![aid], true)?;
        Ok(Vec::new())
    }
}
