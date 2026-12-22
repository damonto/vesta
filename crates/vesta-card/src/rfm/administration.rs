//! TS 102 226 §7. A file management session can administer children of its
//! authorized file system. Creating an ADF or deleting a file system root is
//! outside that grant.
use super::{files, Card, Command, FileQuota, Result, Session, Sw};
use crate::file_admin;
use vesta_profile::{CreatedFile, Error};

impl Session {
    pub(super) fn administer(
        &mut self,
        card: &mut Card,
        index: usize,
        cmd: &Command,
    ) -> Result<()> {
        if cmd.p1 != 0 || cmd.p2 != 0 {
            return Err(Sw(0x6b00));
        }
        if cmd.data.is_empty() || cmd.le.is_some() {
            return Err(Sw::LENGTH);
        }
        let quota = FileQuota::new(&card.profiles[index], 0, card.free_nvm_bytes)?;
        if cmd.ins == 0xe0 {
            self.create(card, index, cmd, quota.limit())?;
        } else {
            self.delete(card, index, cmd)?;
        }
        self.channel.object = None;
        quota.settle(&mut card.profiles[index], &mut card.free_nvm_bytes);
        Ok(())
    }

    fn create(&mut self, card: &mut Card, index: usize, cmd: &Command, limit: u32) -> Result<()> {
        let path = &self.channel.directory;
        let (fcp, mask, fid) = file_admin::create_parameters(cmd.data)?;
        let tree = card.profiles[index].image.file_tree();
        let storage = tree
            .administrative_parent(path)
            .map_err(|_| Sw::NOT_FOUND)?;
        self.authorize(card, index, path, None, cmd, mask)?;
        if storage != path {
            self.authorize(card, index, storage, None, cmd, mask)?;
        }
        if path.is_empty() && matches!(fid, super::EF_UMPC | crate::factory_files::EF_ENV_CLASSES) {
            return Err(Sw(0x6982));
        }
        let factory_fids = card.factory_fids();
        let profile = &mut card.profiles[index];
        let pins = card
            .pin_sets
            .iter()
            .find(|p| p.iccid == profile.wire_iccid());
        let created = profile
            .image
            .create_file_with_platform(
                path,
                fcp,
                limit,
                factory_fids,
                |_| true,
                |tree, refs| file_admin::supports_child_pins(pins, tree, path, refs),
            )
            .map_err(|err| match err {
                // New ADFs are outside the RFM instance's assigned file system.
                Error::DuplicateApplication => Sw::CONDITIONS,
                err => file_admin::create_error(err),
            })?;
        match created {
            CreatedFile::Directory(path) => {
                self.channel.directory = path;
                self.channel.fid = None;
                self.channel.record = None;
            }
            CreatedFile::Elementary { fid, record } => {
                self.channel.fid = Some(fid);
                self.channel.record = record;
            }
        }
        Ok(())
    }

    fn delete(&mut self, card: &mut Card, index: usize, cmd: &Command) -> Result<()> {
        let image = &card.profiles[index].image;
        let tree = image.file_tree();
        // TS 102 222 §6.4.2.1 uses SELECT by FID, including the current DF,
        // its parent and eligible sibling DFs. RFM cannot delete an ADF.
        let (target, ef) = files::resolve(image, &self.channel, 0, cmd.data)?;
        let (base, fid) = if let Some(fid) = ef {
            (target.as_slice(), fid)
        } else {
            if tree
                .directory(&target)
                .is_some_and(|dir| dir.is_application())
            {
                return Err(Sw::NOT_FOUND);
            }
            let (base, id) = target.split_last_chunk::<2>().ok_or(Sw::NOT_FOUND)?;
            (base, u16::from_be_bytes(*id))
        };
        if tree.is_directory_terminated(base)
            || tree.is_directory_terminated(&self.channel.directory)
                && (ef.is_some() || target != self.channel.directory)
        {
            return Err(Sw(0x6900));
        }
        self.authorize(card, index, &target, ef, cmd, 0x40)?;
        let entry_path = file_admin::delete_entry_path(tree, &target, ef)?;
        if entry_path != target {
            self.authorize(card, index, entry_path, ef, cmd, 0x40)?;
        }
        let before = files::TerminalSelection::capture(card.port.channels.file_contexts(), tree);
        let profile = &mut card.profiles[index];
        profile
            .image
            .delete_file(base, fid)
            .map_err(|_| Sw::CONDITIONS)?;
        files::TerminalSelection::reconcile(
            before,
            card.port.channels.file_contexts_mut(),
            profile.image.file_tree(),
        );
        // All aliased names of a removed child disappear together. Drop
        // their notifications before a later command can reuse its FID.
        self.updates
            .retain(|update| update.is_present(&profile.image));
        self.channel.directory.truncate(base.len());
        self.channel.fid = None;
        self.channel.record = None;
        Ok(())
    }
}
