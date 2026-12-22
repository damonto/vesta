//! TS 102 241 §6.2 external file updates. Only the identity of an incomplete
//! SET DATA survives power loss, so the next session can notify the applets.
use super::{Card, Result, Sw};
use alloc::{vec, vec::Vec};
use vesta_profile::ToolkitEvent;

#[derive(Clone)]
pub struct PendingFileUpdate {
    pub channel: u8,
    pub iccid: [u8; 10],
    pub aid: Vec<u8>,
    /// One absolute path from MF with the ADF represented by 7FFF.
    pub path: Vec<u8>,
    pub tag: Vec<u8>,
}

impl super::PortSession {
    pub(super) fn remove_file_updates(&mut self, deleted: impl Fn([u8; 10]) -> bool) {
        let before = self.file_updates.len();
        self.file_updates.retain(|m| !deleted(m.iccid));
        self.file_updates_modified |= self.file_updates.len() != before;
    }
}

impl Card {
    fn update_target(&self, channel: usize) -> Option<([u8; 10], Vec<u8>, Vec<u8>)> {
        let profile = self.active_profile()?;
        let ch = self.port.channels[channel].as_ref()?;
        let (aid, path) = profile
            .image
            .file_tree()
            .toolkit_path(&ch.directory, Some(ch.fid?))?;
        Some((profile.wire_iccid(), aid.to_vec(), path))
    }

    pub(super) fn external_file_range_update(
        &mut self,
        channel: usize,
        position: u16,
        length: u16,
    ) {
        let [p1, p2] = position.to_be_bytes();
        let [l1, l2] = length.to_be_bytes();
        self.external_file_update(channel, &[&[p1, p2, l1, l2]]);
    }

    fn external_file_update(&mut self, channel: usize, info: &[&[u8]]) {
        if !self.active_profile().is_some_and(|p| {
            p.image
                .applets
                .iter()
                .any(|app| app.subscribes_to(ToolkitEvent::ExternalFileUpdate))
        }) {
            return;
        }
        if let Some((iccid, aid, path)) = self.update_target(channel) {
            self.deliver_file_update(iccid, &aid, &path, info);
        }
    }

    fn deliver_file_update(&mut self, iccid: [u8; 10], aid: &[u8], path: &[u8], info: &[&[u8]]) {
        let event = ToolkitEvent::ExternalFileUpdate;
        let Some(profile) = self
            .profiles
            .iter()
            .find(|p| p.enabled_on(self.port.number) && p.wire_iccid() == iccid)
        else {
            return;
        };
        let mut apps: Vec<_> = profile
            .image
            .applets
            .iter()
            .rev()
            .filter(|app| app.subscribes_to(event) && app.watches_file(aid, path))
            .collect();
        if apps.is_empty() {
            return;
        }
        apps.sort_by_key(|app| app.toolkit_priority());
        let recipients = apps.into_iter().map(|app| app.aid().to_vec()).collect();
        let mut envelope = vec![0x82, 2, 0x82, 0x81];
        super::put(&mut envelope, 0x92, &[&[1], path].concat());
        if !aid.is_empty() {
            super::put(&mut envelope, 0xaf, aid);
        }
        for field in info {
            super::put(&mut envelope, 0xbb, field);
        }
        let _ = self.run_toolkit_subscribers(event, Some((0xd8, &envelope)), recipients, true);
    }

    /// A replacement and an interrupted transfer in the same EF share one
    /// envelope. Restarting a transfer of the same object supersedes its marker.
    pub(super) fn object_write_event(
        &mut self,
        channel: usize,
        first: bool,
        tag: &[u8],
        completed: bool,
        length: Option<&[u8]>,
    ) {
        let pending = self.port.channels[channel]
            .as_ref()
            .and_then(|ch| ch.object.as_ref()?.pending_tag())
            .is_some();
        if pending && !first {
            return;
        }
        let Some((iccid, aid, path)) = self.update_target(channel) else {
            return;
        };
        let previous = self
            .port
            .file_updates
            .iter()
            .position(|p| usize::from(p.channel) == channel)
            .map(|index| self.port.file_updates.remove(index));
        self.port.file_updates_modified |= previous.is_some() || pending;
        if pending {
            self.port.file_updates.push(PendingFileUpdate {
                channel: channel as u8,
                iccid,
                aid: aid.clone(),
                path: path.clone(),
                tag: tag.to_vec(),
            });
        }
        let mut info = Vec::new();
        if completed {
            info.push(tag);
            info.extend(length);
        }
        if let Some(old) = &previous {
            if first {
                if old.iccid == iccid && old.aid == aid && old.path == path {
                    if old.tag != tag {
                        info.push(&old.tag);
                    }
                } else {
                    self.deliver_file_update(old.iccid, &old.aid, &old.path, &[&old.tag]);
                }
            }
        }
        if !info.is_empty() {
            self.deliver_file_update(iccid, &aid, &path, &info);
        }
    }

    pub(super) fn report_aborted_file_updates(&mut self) {
        // The durable markers still belong to the suspended channels. Decide
        // whether their SET DATA was interrupted after resume or invalidation.
        if self.suspension == super::suspension::State::AwaitingResume {
            return;
        }
        let mut i = 0;
        while i < self.port.file_updates.len() {
            let marker = &self.port.file_updates[i];
            if self.port.channels[usize::from(marker.channel)]
                .as_ref()
                .and_then(|ch| ch.object.as_ref()?.pending_tag())
                == Some(&marker.tag)
            {
                i += 1;
                continue;
            }
            let marker = self.port.file_updates.remove(i);
            self.port.file_updates_modified = true;
            self.deliver_file_update(marker.iccid, &marker.aid, &marker.path, &[&marker.tag]);
        }
    }

    /// Ports whose SET DATA markers must be replaced in the APDU transaction.
    pub fn modified_file_updates(&self) -> impl Iterator<Item = (u8, &[PendingFileUpdate])> {
        core::iter::once(&self.port)
            .chain(&self.other_ports)
            .filter(|p| p.file_updates_modified)
            .map(|p| (p.number, p.file_updates.as_slice()))
    }

    pub fn restore_file_update(&mut self, marker: PendingFileUpdate) -> Result<()> {
        if marker.channel >= 20
            || !self.profiles.iter().any(|p| p.wire_iccid() == marker.iccid)
            || !(4..=12).contains(&marker.path.len())
            || !marker.path.starts_with(&[0x3f, 0])
            || !marker.path.len().is_multiple_of(2)
            // CREATE FILE accepts a DF name of one to sixteen bytes.
            || marker.aid.len() > 16
            || marker.aid.is_empty() == marker.path[2..].starts_with(&[0x7f, 0xff])
            || vesta_profile::ber_file::tag_length(&marker.tag) != Ok(marker.tag.len())
            || self
                .port
                .file_updates
                .iter()
                .any(|p| p.channel == marker.channel)
        {
            return Err(Sw::DATA);
        }
        self.port.file_updates.push(marker);
        Ok(())
    }
}
