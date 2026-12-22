//! Persistent RFM chaining (TS 102 226 §7). Store the file context and remote
//! PIN status, then resolve all file and application references on restoration.
use super::{pin, wire, Card, CardProfile, Channel, FileQuota, Result, Sw, Vec};
use crate::wire::field;

/// A persistent RFM context scoped to the enabled Profile on its logical port.
pub struct RfmCheckpoint {
    pub iccid: [u8; 10],
    pub context: Vec<u8>,
}

fn encode(instance: &[u8], ch: &Channel) -> Vec<u8> {
    let mut out = wire::tlv(0x80, instance);
    wire::put(&mut out, 0x81, &ch.directory);
    wire::put(&mut out, 0x82, &ch.aid);
    ch.encode_file_cursor(&mut out);
    out
}

fn decode<'a>(
    profile: &CardProfile,
    pins: &pin::PinSet,
    mut data: &'a [u8],
) -> Result<(&'a [u8], Channel)> {
    let aid = field(&mut data, 0x80)?;
    let instance = profile
        .image
        .rfm_instances()
        .find(|r| r.aid == aid)
        .ok_or(Sw::DATA)?;
    profile.rfm_owner(instance)?;
    let directory = field(&mut data, 0x81)?;
    let application = field(&mut data, 0x82)?;
    let tree = profile.image.file_tree();
    let binding = instance.adf.map(|a| a.aid).unwrap_or_default();
    if !application.is_empty() && application != binding {
        return Err(Sw::DATA);
    }
    let root = tree
        .adf(binding)
        .filter(|d| directory.starts_with(&d.path))
        .map_or(&[][..], |d| d.path.as_slice());
    if !tree.contains_scoped_directory(root, directory) {
        return Err(Sw::DATA);
    }
    let mut ch = Channel {
        directory: directory.into(),
        aid: application.into(),
        ..Default::default()
    };
    ch.decode_file_cursor(&mut data, Some(tree), Some(pins), |fid| {
        tree.scoped_entry(root, directory, fid).is_some()
    })?;
    if !data.is_empty() {
        return Err(Sw::DATA);
    }
    Ok((aid, ch))
}

impl Card {
    /// Replace or delete the indicated checkpoints in the same transaction as file and PIN changes.
    pub fn modified_rfm_chains(&self) -> impl Iterator<Item = (u8, Option<RfmCheckpoint>)> + '_ {
        core::iter::once(&self.port)
            .chain(&self.other_ports)
            .filter(|p| p.channels.checkpoint_modified)
            .map(|p| {
                let saved = p.channels.persistent().and_then(|(aid, channel)| {
                    let profile = self
                        .profiles
                        .iter()
                        .find(|profile| profile.enabled_on(p.number))?;
                    Some(RfmCheckpoint {
                        iccid: profile.wire_iccid(),
                        context: encode(aid, channel),
                    })
                });
                (p.number, saved)
            })
    }

    /// Restore once before power-on, after restoring the Profile's file layout and PINs.
    pub fn restore_rfm_chain(&mut self, iccid: [u8; 10], context: &[u8]) -> Result<()> {
        if self.powered || self.port.terminated || !self.port.channels.can_retain() {
            return Err(Sw::CONDITIONS);
        }
        let profile = self
            .profiles
            .iter_mut()
            .find(|p| p.enabled_on(self.port.number) && p.wire_iccid() == iccid)
            .ok_or(Sw::DATA)?;
        let pins = self
            .pin_sets
            .iter()
            .find(|p| p.iccid == iccid)
            .ok_or(Sw::DATA)?;
        let (aid, channel) = decode(profile, pins, context)?;
        if let Some(transfer) = &channel.object {
            let pending = transfer.reservation();
            if pending != 0 {
                let fid = channel.fid.ok_or(Sw::DATA)?;
                let file = profile
                    .image
                    .content_id(&channel.directory, fid)
                    .ok_or(Sw::DATA)?;
                let quota = FileQuota::new(profile, 0, self.free_nvm_bytes)?;
                profile
                    .image
                    .restore_ber_reservation(file, pending, quota.limit())
                    .map_err(|_| Sw::DATA)?;
                quota.settle(profile, &mut self.free_nvm_bytes);
            }
        }
        self.port.channels.retain_remote(aid, channel, true);
        self.port.channels.checkpoint_modified = false;
        Ok(())
    }
}
