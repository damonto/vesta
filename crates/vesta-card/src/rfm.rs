//! ETSI TS 102 226 §5 remote file management scripts, with a private per-script file context.
use super::{
    files, pin, wire, ApduTransport, Card, CardProfile, Channel, Command, FileQuota,
    InstalledProfile, Result, Sw, Vec,
};
use crate::{factory_files::EF_UMPC, file_admin};
use vesta_profile::{
    access::FileAccessDomain, rfm::RfmInstance, security_domain::SecurityDomain, FileControl,
    ToolkitEvent,
};

mod actions;
mod administration;
mod chain;
mod checkpoint;
pub use checkpoint::RfmCheckpoint;
mod expanded;
mod ram;
mod receipt;
pub(crate) use receipt::ReceiptSource;
mod suspension;
pub(super) use chain::ChannelSlots;
pub use expanded::{PushReplyFormat, RfmPush};
pub use suspension::suspension_error_response;
pub(crate) use suspension::SuspendedScript;

/// Transport responsible for acknowledging a protected remote-management response.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReceiptBearer {
    Sms,
    Ussd,
    CatTp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protection {
    None,
    Scp80(u8),
    InitialRegistry,
    ConfidentialRam,
    Scp81,
}

/// TAR and protection context of a remote command.
/// A bare TAR cannot authorize RAM key management.
#[derive(Clone, Copy)]
pub struct OtaOrigin {
    tar: [u8; 3],
    protection: Protection,
}

impl OtaOrigin {
    pub fn tar(self) -> [u8; 3] {
        self.tar
    }

    /// Supply the version only after checking the packet, counter and minimum security level.
    pub fn authenticated(tar: [u8; 3], version: u8) -> Result<Self> {
        if !(1..=15).contains(&version) {
            return Err(Sw(0x6982));
        }
        Ok(Self {
            tar,
            protection: Protection::Scp80(version),
        })
    }
}

impl From<[u8; 3]> for OtaOrigin {
    fn from(tar: [u8; 3]) -> Self {
        Self {
            tar,
            protection: Protection::None,
        }
    }
}

struct Session {
    instance: Vec<u8>,
    channel: Channel,
    adf: Vec<u8>,
    mf_rights: [FileAccessDomain; 2],
    adf_rights: [FileAccessDomain; 2],
    updates: Vec<FileUpdate>,
}

/// The application and policy selected by a secured packet's target address.
pub struct OtaTarget<'a> {
    pub domain: SecurityDomain<'a>,
    pub minimum_security_level: u8,
    pub application: OtaApplication<'a>,
}

impl<'a> OtaTarget<'a> {
    /// Recipient of a non-multiplexed PUSH link. An RFM instance may share
    /// its credentials with other applications, but its link is private.
    pub fn recipient_aid(&self) -> &'a [u8] {
        self.rfm_aid().unwrap_or(self.domain.aid)
    }

    /// Address an expanded RAM script authenticated with an OTA ancestor's credentials.
    pub fn confidential_ram_origin(&self, tar: [u8; 3], script: &[u8]) -> Option<OtaOrigin> {
        (matches!(self.application, OtaApplication::ApplicationManagement)
            && expanded::is_expanded(tar, script)
            && matches!(RfmPush::parse(tar, script), Ok(None)))
        .then_some(OtaOrigin {
            tar,
            protection: Protection::ConfidentialRam,
        })
    }

    /// An empty SSD can read its own registry entry with an authenticated ancestor credential.
    pub fn initial_registry_origin(&self, tar: [u8; 3], script: &[u8]) -> Option<OtaOrigin> {
        (matches!(self.application, OtaApplication::ApplicationManagement)
            && expanded::initial_registry_query(tar, script, self.domain.aid))
        .then_some(OtaOrigin {
            tar,
            protection: Protection::InitialRegistry,
        })
    }
}

pub enum OtaApplication<'a> {
    FileManagement(RfmInstance<'a>),
    ApplicationManagement,
}

impl CardProfile {
    /// Resolve an applet TAR separately from native RFM/RAM targets. A locked
    /// applet or security domain cannot receive a secured message.
    pub fn toolkit_tar_target(
        &self,
        tar: [u8; 3],
        event: ToolkitEvent,
    ) -> Result<Option<(&vesta_profile::Applet, SecurityDomain<'_>)>> {
        let Some(app) = self
            .image
            .applets
            .iter()
            .find(|a| a.toolkit_addresses().contains(&tar))
        else {
            return Ok(None);
        };
        if !app.subscribes_to(event) {
            return Err(Sw::CONDITIONS);
        }
        Ok(Some((app, self.remote_owner(app.security_domain())?)))
    }

    /// Resolve once across both namespaces. Even a locked duplicate makes
    /// the address ambiguous and may not be used as a fallback recipient.
    pub fn ota_target(&self, tar: [u8; 3]) -> Result<OtaTarget<'_>> {
        if self
            .image
            .applets
            .iter()
            .any(|a| a.toolkit_addresses().contains(&tar))
        {
            return Err(Sw::NOT_FOUND);
        }
        let mut files = self
            .image
            .rfm_instances()
            .filter(|r| r.target_addresses().any(|t| t == tar));
        let file = files.next();
        if files.next().is_some() {
            return Err(Sw::CONDITIONS);
        }
        let mut ram = None;
        for domain in self.image.security_domains() {
            if let Some(minimum) = domain.ram_minimum(tar).map_err(|_| Sw::CONDITIONS)? {
                if file.is_some() || ram.replace((minimum, domain.aid)).is_some() {
                    return Err(Sw::CONDITIONS);
                }
            }
        }
        if let Some((minimum_security_level, aid)) = ram {
            return Ok(OtaTarget {
                domain: self.remote_owner(Some(aid))?,
                minimum_security_level,
                application: OtaApplication::ApplicationManagement,
            });
        }
        let instance = file.ok_or(Sw::NOT_FOUND)?;
        Ok(OtaTarget {
            domain: self.rfm_owner(instance)?,
            minimum_security_level: instance.minimum_security_level,
            application: OtaApplication::FileManagement(instance),
        })
    }

    /// Non-multiplexed file-management bearers remain bound to an RFM instance.
    pub fn rfm_target(&self, tar: [u8; 3]) -> Result<(RfmInstance<'_>, SecurityDomain<'_>)> {
        let target = self.ota_target(tar)?;
        match target.application {
            OtaApplication::FileManagement(instance) => Ok((instance, target.domain)),
            OtaApplication::ApplicationManagement => Err(Sw::NOT_FOUND),
        }
    }

    fn rfm_owner(&self, instance: RfmInstance<'_>) -> Result<SecurityDomain<'_>> {
        if !matches!(instance.life_cycle, 3 | 7 | 15) {
            return Err(Sw::CONDITIONS);
        }
        self.remote_owner(instance.security_domain)
    }

    fn remote_owner(&self, owner_aid: Option<&[u8]>) -> Result<SecurityDomain<'_>> {
        let issuer = self
            .image
            .security_domains()
            .next()
            .ok_or(Sw::CONDITIONS)?
            .aid;
        let mut expected = owner_aid.unwrap_or(issuer);
        let mut owner = None;
        // SAIP provisions a parent before its children, so one reverse pass
        // reaches the root even when unrelated SDs intervene. A self-extradited
        // SD forms an independent root (TCA §8.6.2).
        for domain in self.image.security_domains().rev() {
            if domain.aid != expected {
                continue;
            }
            if !matches!(domain.life_cycle, 7 | 15) {
                return Err(Sw::CONDITIONS);
            }
            if domain.aid == issuer || domain.parent == Some(domain.aid) {
                return Ok(owner.unwrap_or(domain));
            }
            expected = domain.parent.unwrap_or(issuer);
            owner.get_or_insert(domain);
        }
        Err(Sw::CONDITIONS)
    }
}

struct FileScope<'a> {
    root: &'a [u8],
    domain: FileAccessDomain,
}

impl FileScope<'_> {
    fn check_target(
        &self,
        image: &InstalledProfile,
        channels: &[Option<Channel>],
        path: &[u8],
        fid: Option<u16>,
        ins: u8,
    ) -> Result<FileAccessDomain> {
        let tree = image.file_tree();
        if !tree.contains_scoped_directory(self.root, path)
            || fid.is_some_and(|id| tree.scoped_entry(self.root, path, id).is_none())
        {
            return Err(Sw::NOT_FOUND);
        }
        let domain = self.domain;
        if matches!(
            domain,
            FileAccessDomain::NoAccess | FileAccessDomain::Absent
        ) {
            return Err(Sw(0x6982));
        }
        if tree.is_directory_terminated(path)
            && (!matches!(ins, 0xa4 | 0xe4)
                || fid.is_some()
                || tree.directory_in_terminated_subtree(path))
        {
            return Err(Sw(0x6900));
        }
        if let Some(fid) = fid {
            let file = tree.entry(path, fid).ok_or(Sw::NOT_FOUND)?;
            let backing = tree.backing_entry(path, fid).ok_or(Sw::NOT_FOUND)?;
            if (!matches!(ins, 0xa4 | 0xe4) && (file.is_terminated() || backing.is_terminated()))
                || tree.file_in_terminated_subtree(path, file)
            {
                return Err(Sw(0x6900));
            }
            for entry in [file, backing] {
                if !matches!(ins, 0xa4 | 0x44 | 0xe4)
                    && !(matches!(entry.life_cycle, 5 | 7)
                        || matches!(entry.life_cycle, 4 | 6) && entry.accessible_when_deactivated)
                {
                    return Err(Sw(0x6984));
                }
            }
        }
        files::check_tree_sharing(channels, None, tree, path, fid)?;
        if !image.rfm_view_available(path, fid) {
            return Err(Sw::CONDITIONS);
        }
        Ok(domain)
    }

    fn authorize(
        &self,
        card: &Card,
        index: usize,
        path: &[u8],
        fid: Option<u16>,
        cmd: &Command,
        op: u8,
    ) -> Result<()> {
        let image = &card.profiles[index].image;
        let rights = self.check_target(
            image,
            card.port.channels.file_contexts(),
            path,
            fid,
            cmd.ins,
        )?;
        let tree = image.file_tree();
        // Content operations affect all links. Lifecycle operations act on entries.
        if let (Some(id), Some(umpc)) = (fid, tree.entry_index(&[], EF_UMPC)) {
            let target = tree.entry_index(path, id);
            let storage = tree.content_id(&[], EF_UMPC);
            let changes_umpc = match cmd.ins {
                0x04 | 0x44 | 0xe4 => target == Some(umpc) || target == storage,
                0x32 | 0xd4 | 0xd6 | 0xdb | 0xdc => tree.content_id(path, id) == storage,
                _ => false,
            };
            if changes_umpc {
                return Err(Sw(0x6982));
            }
        }
        let rule = match fid {
            Some(id) => tree.file_command_rule(
                path,
                tree.entry(path, id).ok_or(Sw::NOT_FOUND)?,
                Some(1),
                cmd.ins,
            ),
            None => tree.directory_rule(path, Some(1)),
        }
        .ok_or(Sw(0x6982))?;
        rights
            .permits(
                op,
                rule,
                [cmd.cla, cmd.ins, cmd.p1, cmd.p2],
                !self.root.is_empty(),
            )
            .then_some(())
            .ok_or(Sw(0x6982))
    }
}

impl Session {
    fn open(profile: &CardProfile, tar: [u8; 3]) -> Result<Self> {
        let (instance, _) = profile.rfm_target(tar)?;
        let image = &profile.image;
        let (aid, adf, adf_rights) = match instance.adf {
            Some(binding) => {
                let d = image.adf(binding.aid).ok_or(Sw::NOT_FOUND)?;
                (
                    binding.aid.to_vec(),
                    d.path.clone(),
                    [binding.access, binding.admin_access],
                )
            }
            None => (Vec::new(), Vec::new(), [FileAccessDomain::NoAccess; 2]),
        };
        Ok(Self {
            instance: instance.aid.into(),
            channel: Channel {
                aid,
                directory: adf.clone(),
                ..Channel::default()
            },
            adf,
            adf_rights,
            updates: Vec::new(),
            mf_rights: [instance.mf_access, instance.mf_admin_access],
        })
    }

    fn scope(&self, path: &[u8], ins: u8) -> FileScope<'_> {
        let administrative = usize::from(matches!(ins, 0xd4 | 0xe0 | 0xe4));
        if !self.adf.is_empty() && path.starts_with(&self.adf) {
            FileScope {
                root: &self.adf,
                domain: self.adf_rights[administrative],
            }
        } else {
            FileScope {
                root: &[],
                domain: self.mf_rights[administrative],
            }
        }
    }

    fn check_target(
        &self,
        image: &InstalledProfile,
        channels: &[Option<Channel>],
        path: &[u8],
        fid: Option<u16>,
        ins: u8,
    ) -> Result<FileAccessDomain> {
        self.scope(path, ins)
            .check_target(image, channels, path, fid, ins)
    }

    fn authorize(
        &self,
        card: &Card,
        index: usize,
        path: &[u8],
        fid: Option<u16>,
        cmd: &Command,
        op: u8,
    ) -> Result<()> {
        self.scope(path, cmd.ins)
            .authorize(card, index, path, fid, cmd, op)
    }
    fn select(&mut self, card: &Card, index: usize, cmd: &Command) -> Result<(u16, Vec<u8>)> {
        if !matches!(cmd.p2, 0 | 4 | 12) {
            return Err(Sw::PARAM);
        }
        let image = &card.profiles[index].image;
        let (path, fid) = if files::selects_mf(cmd) {
            (Vec::new(), None)
        } else {
            files::resolve(image, &self.channel, cmd.p1, cmd.data)?
        };
        self.check_target(
            image,
            card.port.channels.file_contexts(),
            &path,
            fid,
            cmd.ins,
        )?;
        let life_cycle = match fid {
            Some(fid) => image.entry(&path, fid).map(|f| f.life_cycle),
            None => image.directory(&path).map(|d| d.life_cycle),
        };
        self.channel.pending_status = match life_cycle {
            Some(4 | 6) => 0x6283,
            Some(0x0c..=0x0f) => 0x6285,
            _ => 0x9000,
        };
        self.channel.pending = if cmd.p2 != 12 {
            card.fcp(image.file_tree(), &path, fid)
                .ok_or(Sw::DATA)?
                .into()
        } else {
            Default::default()
        };
        self.channel.object = None;
        self.channel.directory = path;
        self.channel.fid = fid;
        self.channel.record = None;
        Ok(self.pending_reply())
    }

    // A compact case-4 command leaves data for the following GET RESPONSE.
    fn pending_reply(&self) -> (u16, Vec<u8>) {
        let len = self.channel.pending.len();
        (
            if len == 0 {
                self.channel.pending_status
            } else {
                0x6100 | u16::from(len.min(256) as u8)
            },
            Vec::new(),
        )
    }

    fn resize(&mut self, card: &mut Card, index: usize, cmd: &Command) -> Result<()> {
        let (fid, fcp) = file_admin::resize_parameters(cmd)?;
        let path = &self.channel.directory;
        let image = &card.profiles[index].image;
        let tree = image.file_tree();
        let Some(ef) = tree.entry(path, fid) else {
            let target = file_admin::resize_directory(tree, &self.channel, fid, cmd.p1)?;
            self.check_target(
                image,
                card.port.channels.file_contexts(),
                &target,
                None,
                cmd.ins,
            )?;
            return Err(Sw::CONDITIONS);
        };
        self.authorize(card, index, path, Some(fid), cmd, 0)?;
        let mode = file_admin::resize_mode(cmd.p1, ef)?;
        let profile = &mut card.profiles[index];
        let quota = FileQuota::new(profile, 0, card.free_nvm_bytes)?;
        profile
            .image
            .resize_file(path, fcp, quota.limit(), mode)
            .map_err(file_admin::resize_error)?;
        quota.settle(profile, &mut card.free_nvm_bytes);
        if self.channel.fid != Some(fid) {
            self.channel.object = None;
            self.channel.record = None;
        }
        self.channel.fid = Some(fid);
        card.port
            .channels
            .reconcile_record_limits(&mut profile.image, Some(&mut self.channel));
        Ok(())
    }

    fn record_update(
        &mut self,
        image: &InstalledProfile,
        fid: u16,
        position: usize,
        length: usize,
    ) {
        if let Some((aid, path)) = image
            .file_tree()
            .toolkit_path(&self.channel.directory, Some(fid))
        {
            self.updates.push(FileUpdate {
                aid: aid.to_vec(),
                path,
                position: position as u16,
                length: length as u16,
            });
        }
    }

    fn record_operation(
        &mut self,
        card: &mut Card,
        index: usize,
        cmd: &Command,
    ) -> Result<(u16, Vec<u8>)> {
        let image = &card.profiles[index].image;
        let sfi = files::command_sfi(cmd)?;
        let fid = files::selected_fid(Some(image), &self.channel, sfi)?;
        self.authorize(
            card,
            index,
            &self.channel.directory,
            Some(fid),
            cmd,
            u8::from(cmd.ins == 0xa2),
        )?;
        let image = &mut card.profiles[index].image;
        let (data, updated) = super::records::apply(image, &mut self.channel, fid, sfi, cmd, 256)?;
        if let Some(length) = updated {
            self.record_update(image, fid, 1, usize::from(length));
        }
        self.channel.pending = data.into();
        self.channel.pending_status = 0x9000;
        Ok(self.pending_reply())
    }

    fn object_command(
        &mut self,
        card: &mut Card,
        index: usize,
        cmd: &Command,
    ) -> Result<(u16, Vec<u8>)> {
        use super::objects;

        objects::check_command(cmd)?;
        let fid = files::selected_fid(
            Some(&card.profiles[index].image),
            &self.channel,
            cmd.p2 & 31,
        )?;
        let write = cmd.ins == 0xdb;
        self.authorize(
            card,
            index,
            &self.channel.directory,
            Some(fid),
            cmd,
            if write { 2 } else { 1 },
        )?;
        let profile = &mut card.profiles[index];
        let file = profile
            .image
            .entry(&self.channel.directory, fid)
            .ok_or(Sw::NOT_FOUND)?;
        if file.descriptor.first().map(|d| d & 0x3f) != Some(0x39) {
            return Err(Sw(0x6981));
        }
        let id = profile
            .image
            .content_id(&self.channel.directory, fid)
            .ok_or(Sw::DATA)?;
        let quota = write
            .then(|| FileQuota::new(profile, 0, card.free_nvm_bytes))
            .transpose()?;
        let (transfer, data, sw) = objects::transfer_object(
            &mut profile.image,
            &self.channel,
            id,
            cmd,
            objects::transfers(card.port.channels.file_contexts(), None, id),
            quota.as_ref().map(FileQuota::limit),
            cmd.le.unwrap_or(usize::MAX),
        )?;
        if let Some(quota) = quota {
            quota.settle(profile, &mut card.free_nvm_bytes);
        }
        self.channel.fid = Some(fid);
        self.channel.record = None;
        let previous = self.channel.object.replace(transfer);
        if !write && previous.is_some_and(|t| t.reservation() != 0) {
            card.reconcile_active_ber_transfers(Some(&mut self.channel));
        }
        Ok((sw, data))
    }

    fn command(&mut self, card: &mut Card, index: usize, cmd: &Command) -> Result<(u16, Vec<u8>)> {
        let had_object = self.channel.object.is_some();
        let result = self.file_command(card, index, cmd);
        if result.is_ok() && (cmd.ins == 0xd4 || had_object && self.channel.object.is_none()) {
            card.reconcile_active_ber_transfers(Some(&mut self.channel));
        }
        // TS 102 226 §4: warning status words do not stop the command list.
        match result {
            Err(Sw(status @ 0x6200..=0x63ff)) => Ok((status, Vec::new())),
            other => other,
        }
    }

    fn file_command(
        &mut self,
        card: &mut Card,
        index: usize,
        cmd: &Command,
    ) -> Result<(u16, Vec<u8>)> {
        if cmd.ins == 0xc0 {
            if cmd.p1 != 0 || cmd.p2 != 0 {
                return Err(Sw::PARAM);
            }
            let mut pending = Vec::from(core::mem::take(&mut self.channel.pending));
            if pending.is_empty() {
                return Err(Sw::CONDITIONS);
            }
            if let Some(le) = cmd.le {
                if le > pending.len() {
                    return Err(Sw::correct_length(pending.len()));
                }
                if le < pending.len() {
                    pending.truncate(le);
                    return Ok((0x62f1, pending));
                }
            }
            return Ok((self.channel.pending_status, pending));
        }
        self.channel.pending.clear();
        if matches!(cmd.ins, 0xcb | 0xdb) {
            let (sw, data) = self.object_command(card, index, cmd)?;
            if cmd.ins == 0xcb && cmd.p2 & 0x80 != 0 {
                // The compact T=0 first block is case 4. GET RESPONSE collects the object.
                self.channel.pending = data.into();
                self.channel.pending_status = sw;
                return Ok(self.pending_reply());
            }
            return Ok((sw, data));
        }
        if cmd.ins == 0xa4 {
            return self.select(card, index, cmd);
        }
        if pin::is_instruction(cmd.ins) {
            let profile = &card.profiles[index];
            let path = &self.channel.directory;
            self.check_target(
                &profile.image,
                card.port.channels.file_contexts(),
                path,
                None,
                cmd.ins,
            )?;
            let scope = profile.image.pin_scope_for_path(path).ok_or(Sw::DATA)?;
            let pins = card
                .pin_sets
                .iter_mut()
                .find(|p| p.iccid == profile.wire_iccid())
                .ok_or(Sw::UNKNOWN)?;
            pins.remote_command(scope, cmd, &mut self.channel, &mut card.port.channels)?;
            return Ok((0x9000, Vec::new()));
        }
        if matches!(cmd.ins, 0xa2 | 0x32) {
            return self.record_operation(card, index, cmd);
        }
        if matches!(cmd.ins, 0x44 | 0x04) {
            if !matches!(cmd.p1, 0 | 8 | 9) || cmd.p2 != 0 {
                return Err(Sw::PARAM);
            }
            let (path, fid) = if cmd.p1 == 0 && cmd.data.is_empty() {
                (self.channel.directory.clone(), self.channel.fid)
            } else {
                files::resolve(&card.profiles[index].image, &self.channel, cmd.p1, cmd.data)?
            };
            let fid = fid.ok_or(Sw(0x6986))?;
            let activate = cmd.ins == 0x44;
            self.authorize(
                card,
                index,
                &path,
                Some(fid),
                cmd,
                if activate { 0x10 } else { 8 },
            )?;
            card.profiles[index]
                .image
                .set_active(&path, fid, activate)
                .map_err(|_| Sw::CONDITIONS)?;
            self.channel.object = None;
            self.channel.directory = path;
            self.channel.fid = Some(fid);
            self.channel.record = None;
            return Ok((0x9000, Vec::new()));
        }
        if matches!(cmd.ins, 0xe0 | 0xe4) {
            self.administer(card, index, cmd)?;
            return Ok((0x9000, Vec::new()));
        }
        if cmd.ins == 0xd4 {
            self.resize(card, index, cmd)?;
            return Ok((0x9000, Vec::new()));
        }
        let write = matches!(cmd.ins, 0xd6 | 0xdc);
        if write && cmd.data.is_empty() {
            return Err(Sw::LENGTH);
        }
        let fid = files::selected_fid(
            Some(&card.profiles[index].image),
            &self.channel,
            files::command_sfi(cmd)?,
        )?;
        self.authorize(
            card,
            index,
            &self.channel.directory,
            Some(fid),
            cmd,
            if write { 2 } else { 1 },
        )?;
        let (mut out, start, record) = files::transfer_file(
            &mut card.profiles[index].image,
            &self.channel,
            fid,
            cmd,
            ApduTransport::T0,
        )?;
        if self.channel.fid != Some(fid) {
            self.channel.object = None;
        }
        self.channel.fid = Some(fid);
        self.channel.record = record;
        if write {
            let position = if cmd.ins == 0xd6 {
                start
            } else {
                start / cmd.data.len() + 1
            };
            self.record_update(&card.profiles[index].image, fid, position, cmd.data.len());
        }
        if let Some(le) = cmd.le {
            if out.len() > le {
                out.truncate(le);
                return Ok((0x62f1, out));
            }
        }
        Ok((0x9000, out))
    }
}

struct FileUpdate {
    aid: Vec<u8>,
    path: Vec<u8>,
    position: u16,
    length: u16,
}

impl FileUpdate {
    /// Resolve the CAT File List name recorded by `toolkit_path`. An ADF is
    /// represented by 7FFF on the wire and by its assigned FID in the tree.
    fn is_present(&self, image: &InstalledProfile) -> bool {
        let Some(path) = image
            .file_tree()
            .resolve_toolkit_path(&self.aid, &self.path)
        else {
            return false;
        };
        let Some((parent, fid)) = path.split_last_chunk::<2>() else {
            return false;
        };
        image.entry(parent, u16::from_be_bytes(*fid)).is_some()
    }
}

// TS 102 241 §6.2 allows truncation to the system EnvelopeHandler capacity.
// A path is included only if its corresponding update TLV fits as well.
fn update_envelope<'a>(updates: impl Iterator<Item = &'a FileUpdate>) -> Option<Vec<u8>> {
    let mut list = alloc::vec![0];
    let mut info = Vec::new();
    let mut app_aid: &[u8] = &[];
    for update in updates {
        let aid = if update.aid.is_empty() {
            app_aid
        } else {
            &update.aid
        };
        let size = list.len() + update.path.len();
        let list_header = if size < 128 { 2 } else { 3 };
        let aid_tlv = if aid.is_empty() { 0 } else { 2 + aid.len() };
        if 4 + aid_tlv + list_header + size + info.len() + 6 > usize::from(u8::MAX) {
            break;
        }
        app_aid = aid;
        list[0] += 1;
        list.extend(&update.path);
        let [p1, p2] = update.position.to_be_bytes();
        let [l1, l2] = update.length.to_be_bytes();
        wire::put(&mut info, 0xbb, &[p1, p2, l1, l2]);
    }
    if list[0] == 0 {
        return None;
    }
    let mut out = alloc::vec![0x82, 2, 0x83, 0x81];
    if !app_aid.is_empty() {
        wire::put(&mut out, 0xaf, app_aid);
    }
    wire::put(&mut out, 0x92, &list);
    out.extend(info);
    Some(out)
}

fn check_instruction(cla: u8, ins: u8) -> Result<()> {
    if !matches!(cla, 0 | 0x80) {
        return Err(Sw::CLASS);
    }
    if !pin::is_instruction(ins)
        && !matches!(
            ins,
            0xb0 | 0xb2
                | 0xc0
                | 0xcb
                | 0xdb
                | 0xa2
                | 0x32
                | 0xa4
                | 0xe0
                | 0xe4
                | 0xd6
                | 0xdc
                | 0xd4
                | 0x44
                | 0x04
        )
    {
        return Err(Sw(0x6d00));
    }
    if matches!(ins, 0x32 | 0xcb | 0xdb | 0xd4) != (cla == 0x80) {
        return Err(Sw::CLASS);
    }
    Ok(())
}

fn next_command<'a>(script: &mut &'a [u8]) -> Result<Command<'a>> {
    let ([cla, ins, p1, p2, p3], tail) = script.split_first_chunk::<5>().ok_or(Sw::LENGTH)?;
    check_instruction(*cla, *ins)?;
    let read = matches!(ins, 0xb0 | 0xb2 | 0xc0) || *ins == 0xcb && *p2 & 0x80 == 0;
    if read && !tail.is_empty() {
        return Err(Sw::LENGTH);
    }
    let (data, rest) = tail
        .split_at_checked(if read { 0 } else { usize::from(*p3) })
        .ok_or(Sw::LENGTH)?;
    *script = rest;
    Ok(Command {
        cla: *cla,
        ins: *ins,
        p1: *p1,
        p2: *p2,
        data,
        le: (read && *p3 != 0).then_some(usize::from(*p3)),
        extended: false,
    })
}

impl Card {
    /// Check that at least a single R-APDU fits before committing an incoming
    /// replay counter for a message which must receive a proof of receipt.
    pub fn check_rfm_response_budget(tar: [u8; 3], script: &[u8], budget: usize) -> Result<()> {
        if expanded::is_expanded(tar, script) {
            expanded::check_budget(script.first() == Some(&0xae), budget)
        } else if budget >= 3 {
            Ok(())
        } else {
            Err(Sw::LENGTH)
        }
    }

    /// Execute an authenticated RFM message. The budget includes the entire
    /// application response (framing, count, status words and response data).
    pub fn execute_rfm_script(
        &mut self,
        tar: [u8; 3],
        script: &[u8],
        budget: usize,
    ) -> Result<Vec<u8>> {
        self.execute_rfm_with_receipt(tar, script, budget, None)
    }

    /// Run an authenticated RFM command on a bearer with no return packet.
    pub fn execute_unacknowledged_rfm(
        &mut self,
        tar: [u8; 3],
        script: &[u8],
        budget: usize,
    ) -> Result<()> {
        self.active_profile()
            .ok_or(Sw::NOT_FOUND)?
            .rfm_target(tar)?;
        if self.suspend_unacknowledged_script(tar.into(), script, budget)? {
            return Ok(());
        }
        self.execute_rfm_script(tar, script, budget).map(drop)
    }

    /// Run a PUSH owner's script whose successful response is acknowledged by the CAT-TP peer.
    pub fn execute_rfm_for_cat_tp_receipt(
        &mut self,
        tar: [u8; 3],
        script: &[u8],
        budget: usize,
    ) -> Result<Vec<u8>> {
        self.execute_rfm_with_receipt(tar, script, budget, Some(ReceiptSource::CatTp))
    }

    fn execute_rfm_with_receipt(
        &mut self,
        tar: [u8; 3],
        script: &[u8],
        budget: usize,
        receipt: Option<ReceiptSource>,
    ) -> Result<Vec<u8>> {
        if !expanded::is_expanded(tar, script) {
            return self.execute_rfm_compact(tar, script, budget.checked_sub(3).ok_or(Sw::LENGTH)?);
        }
        let (index, mut session) = self.open_rfm(tar)?;
        let response = expanded::execute(self, index, &mut session, tar, script, budget, receipt);
        self.finish_rfm(index, session);
        response
    }

    /// Run a compact RFM script after the host verifies the packet, the target MSL and replay counter.
    /// Returns the command count, last status word and up to `max_response_data` data bytes.
    pub fn execute_rfm_compact(
        &mut self,
        tar: [u8; 3],
        mut script: &[u8],
        max_response_data: usize,
    ) -> Result<Vec<u8>> {
        let (index, mut session) = self.open_rfm(tar)?;
        self.interrupt_rfm_chain(&session.instance);
        let mut count = 0u8;
        let (mut sw, mut data) = loop {
            if script.is_empty() || count == u8::MAX {
                break (Sw::LENGTH.0, Vec::new());
            }
            count += 1;
            match next_command(&mut script).and_then(|cmd| session.command(self, index, &cmd)) {
                Ok(result) if script.is_empty() => break result,
                Ok(_) => (),
                Err(sw) => break (sw.0, Vec::new()),
            }
        };
        self.finish_rfm(index, session);
        if data.len() > max_response_data {
            data.truncate(max_response_data);
            sw = 0x62f1;
        }
        Ok([&[count][..], &sw.to_be_bytes(), &data].concat())
    }

    pub(crate) fn interrupt_rfm_chain(&mut self, instance: &[u8]) {
        if self.port.channels.take_remote(instance).is_some() {
            self.reconcile_ber_transfers();
        }
    }

    fn open_rfm(&self, tar: [u8; 3]) -> Result<(usize, Session)> {
        if self.remote_script_busy() {
            return Err(Sw(0x9300));
        }
        if !self.powered || self.port.terminated {
            return Err(Sw::CONDITIONS);
        }
        let index = self
            .profiles
            .iter()
            .position(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::NOT_FOUND)?;
        Ok((index, Session::open(&self.profiles[index], tar)?))
    }

    fn finish_file_receipt_interruption(&mut self) {
        if let Some(tail) = self.port.channels.file_receipt.take() {
            self.finish_file_receipt(*tail, false);
        }
    }

    fn finish_file_receipt(&mut self, mut tail: chain::AfterReceipt, delivered: bool) {
        let Ok((index, mut session)) = self.open_rfm(tail.origin.tar) else {
            self.port.channels.discard_remote();
            self.reconcile_ber_transfers();
            return;
        };
        let Some((channel, persistent)) = self.port.channels.take_remote(&session.instance) else {
            return;
        };
        session.channel = channel;
        if delivered {
            expanded::file_after_receipt(
                self,
                index,
                &mut session,
                &tail.commands,
                &mut tail.actions,
            );
        }
        if tail.keep_chain && (delivered || persistent) {
            self.port.channels.retain_remote(
                &session.instance,
                core::mem::take(&mut session.channel),
                persistent,
            );
        }
        self.finish_rfm(index, session);
    }

    fn finish_rfm(&mut self, index: usize, session: Session) {
        if session.channel.object.is_some() {
            self.reconcile_ber_transfers();
        }
        if !session.updates.is_empty() {
            let event = ToolkitEvent::RemoteFileUpdate;
            let mut apps: Vec<_> = self.profiles[index]
                .image
                .applets
                .iter()
                .rev()
                .filter(|app| app.subscribes_to(event))
                .collect();
            apps.sort_by_key(|app| app.toolkit_priority());
            let deliveries = apps
                .into_iter()
                .filter_map(|app| {
                    let updates = session
                        .updates
                        .iter()
                        .filter(|u| app.watches_file_event(event, &u.aid, &u.path));
                    Some((app.aid().to_vec(), update_envelope(updates)?))
                })
                .collect();
            self.notify_remote_file_updates(deliveries);
        }
    }
}
