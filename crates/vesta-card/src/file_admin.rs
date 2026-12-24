//! Terminal file administration (ETSI TS 102 222 §6).
use super::{
    files, platform_aid, wire, Card, Channel, Command, FileQuota, Result, Sw, Vec, ARA_M_AID,
};
use vesta_profile::{ber_file::ResizeMode, CreatedFile, Error, InstalledFile, ProfileFiles};

pub(super) fn create_parameters(data: &[u8]) -> Result<(&[u8], u8, u16)> {
    let (0x62, fcp) = wire::single(data)? else {
        return Err(Sw::DATA);
    };
    let mut fields = fcp;
    let (0x82, descriptor) = wire::take(&mut fields)? else {
        return Err(Sw::DATA);
    };
    let mask = if matches!(descriptor, [0x38 | 0x78, 0x21]) {
        4
    } else {
        2
    };
    let (0x83, [hi, lo]) = wire::take(&mut fields)? else {
        return Err(Sw::DATA);
    };
    Ok((fcp, mask, u16::from_be_bytes([*hi, *lo])))
}

/// Physical path of the entry addressed by DELETE. Removing a link removes
/// the link entry, whereas removing a child through it changes the backing DF.
pub(super) fn delete_entry_path<'a>(
    tree: ProfileFiles<'a>,
    target: &[u8],
    fid: Option<u16>,
) -> Result<&'a [u8]> {
    if fid.is_some() {
        tree.administrative_parent(target)
            .map_err(|_| Sw::NOT_FOUND)
    } else {
        let (parent, _) = target.split_last_chunk::<2>().ok_or(Sw::NOT_FOUND)?;
        tree.administrative_parent(parent)
            .map_err(|_| Sw::NOT_FOUND)?;
        tree.directory(target)
            .map(|dir| dir.path.as_slice())
            .ok_or(Sw::NOT_FOUND)
    }
}

pub(super) fn supports_child_pins(
    pins: Option<&super::pin::PinSet>,
    tree: ProfileFiles<'_>,
    path: &[u8],
    refs: &[u8],
) -> bool {
    let scope = tree
        .administrative_parent(path)
        .ok()
        .and_then(|parent| tree.pin_scope_for_path(parent));
    pins.zip(scope)
        .is_some_and(|(pins, scope)| refs.iter().all(|&key| pins.enabled(scope, key).is_some()))
}

pub(super) fn create_error(err: Error) -> Sw {
    match err {
        Error::Limit | Error::InsufficientMemory => Sw(0x6a84),
        Error::Conflict => Sw(0x6a89),
        Error::DuplicateApplication => Sw(0x6a8a),
        _ => Sw::DATA,
    }
}

pub(super) fn resize_parameters<'a>(command: &Command<'a>) -> Result<(u16, &'a [u8])> {
    if command.p1 > 1 || command.p2 != 0 {
        return Err(Sw(0x6b00));
    }
    if command.data.is_empty() || command.le.is_some() {
        return Err(Sw::LENGTH);
    }
    let (0x62, fcp) = wire::single(command.data)? else {
        return Err(Sw::DATA);
    };
    let mut fields = fcp;
    let (0x83, [hi, lo]) = wire::take(&mut fields)? else {
        return Err(Sw::DATA);
    };
    Ok((u16::from_be_bytes([*hi, *lo]), fcp))
}

/// TS 102 222 §6.10 addresses the active ADF by 7FFF, including from the MF.
pub(super) fn resize_directory(
    tree: ProfileFiles<'_>,
    channel: &Channel,
    fid: u16,
    p1: u8,
) -> Result<Vec<u8>> {
    let path = match fid {
        0x3f00 => Ok(Vec::new()),
        0x7fff => tree
            .adf(&channel.aid)
            .map(|dir| dir.path.clone())
            .ok_or(Sw::NOT_FOUND),
        _ => {
            let target = [channel.directory.as_slice(), &fid.to_be_bytes()].concat();
            tree.directory(&target)
                .filter(|dir| !dir.is_application())
                .map(|_| target)
                .ok_or(Sw::NOT_FOUND)
        }
    }?;
    if p1 != 0 {
        return Err(Sw(0x6b00));
    }
    Ok(path)
}

pub(super) fn resize_mode(p1: u8, file: &InstalledFile) -> Result<ResizeMode> {
    match p1 {
        0 => Ok(ResizeMode::ClearIfTooSmall),
        1 if file.descriptor[0] & 0x3f == 0x39 => Ok(ResizeMode::RejectIfTooSmall),
        _ => Err(Sw(0x6b00)),
    }
}

pub(super) fn resize_error(error: Error) -> Sw {
    match error {
        Error::Limit | Error::InsufficientMemory => Sw(0x6a84),
        Error::Unsupported => Sw(0x6981),
        Error::Conflict => Sw::CONDITIONS,
        _ => Sw::DATA,
    }
}

impl Card {
    pub(super) fn terminate_file_or_card(
        &mut self,
        i: usize,
        command: &Command<'_>,
    ) -> Result<Vec<u8>> {
        if command.p1 != 0 || command.p2 != 0 {
            return Err(Sw(0x6b00));
        }
        if !command.data.is_empty() || command.le.is_some() && !command.t0_case_one(self.transport)
        {
            return Err(Sw::LENGTH);
        }
        let ch = self.port.channels[i].as_ref().ok_or(Sw::CONDITIONS)?;
        if ch.platform.is_some() || ch.ara.is_some() || ch.domain.is_some() {
            return Err(Sw(0x6900));
        }
        if command.ins == 0xe8 && self.current_factory_file(ch, 0).is_some() {
            return Err(Sw(0x6982));
        }
        let profile = self
            .profiles
            .iter_mut()
            .find(|p| p.enabled_on(self.port.number))
            .ok_or(Sw(0x6982))?;
        let tree = profile.image.file_tree();
        let pins = self
            .pin_sets
            .iter()
            .find(|pins| pins.iccid == profile.wire_iccid());
        let path = match command.ins {
            0xfe => &[][..],
            0xe6 if ch.directory.is_empty() => return Err(Sw(0x6900)),
            _ => ch.directory.as_slice(),
        };
        let se = pins.and_then(|pins| {
            let aid = if command.ins == 0xfe {
                &[]
            } else {
                ch.aid.as_slice()
            };
            ch.file_security.se(&profile.image, aid, pins)
        });
        let (fid, rule) = if command.ins == 0xe8 {
            let fid = ch.fid.ok_or(Sw(0x6986))?;
            let file = tree.entry(path, fid).ok_or(Sw(0x6986))?;
            if file.is_terminated() || tree.file_in_terminated_subtree(path, file) {
                return Err(Sw(0x6900));
            }
            (Some(fid), tree.access_rule_for_se(path, file, se))
        } else {
            (None, tree.directory_rule(path, se))
        };
        files::check_access_rule(tree, path, rule, pins, command, 0x20)?;
        if command.ins == 0xfe {
            self.finish_card_termination();
            return Ok(Vec::new());
        }
        files::check_sharing(
            self.port.channels.file_contexts(),
            i,
            &profile.image,
            path,
            fid,
        )?;
        profile
            .image
            .terminate_entry(path, fid)
            .map_err(|err| match err {
                Error::Unsupported => Sw(0x6900),
                _ => Sw::CONDITIONS,
            })?;

        let tree = profile.image.file_tree();
        for ch in self.port.channels.file_contexts_mut().iter_mut().flatten() {
            let selected_file = ch.fid.and_then(|fid| tree.entry(&ch.directory, fid));
            if tree.is_directory_terminated(&ch.directory)
                || selected_file.is_some_and(|file| {
                    file.is_terminated() || tree.file_in_terminated_subtree(&ch.directory, file)
                })
            {
                ch.object = None;
                ch.pending.clear();
            }
        }
        if command.ins == 0xe6 {
            self.reconcile_ecat_endpoint();
        }
        Ok(Vec::new())
    }

    pub(super) fn administer_file(&mut self, i: usize, command: &Command<'_>) -> Result<Vec<u8>> {
        if command.p2 != 0 || (command.p1 != 0 && (command.ins != 0xd4 || command.p1 != 1)) {
            return Err(Sw(0x6b00));
        }
        if command.data.is_empty() || command.le.is_some() {
            return Err(Sw::LENGTH);
        }
        let channel = self.port.channels[i].as_ref().ok_or(Sw::CONDITIONS)?;
        if channel.platform.is_some() || channel.ara.is_some() {
            return Err(Sw(0x6986));
        }
        let profile_index = self
            .profiles
            .iter()
            .position(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::NOT_FOUND)?;
        let factory_fids = self.factory_fids();
        let (other_before, selected_and_after) = self.profiles.split_at_mut(profile_index);
        let (profile, other_after) = selected_and_after.split_first_mut().ok_or(Sw::NOT_FOUND)?;
        let path = &channel.directory;
        let protects_factory_file = |parent: &[u8], fid| {
            if parent.is_empty() && factory_fids.contains(&fid) {
                Err(Sw(0x6982))
            } else {
                Ok(())
            }
        };
        let tree = profile.image.file_tree();
        let parent = tree.directory(path).ok_or(Sw::NOT_FOUND)?;
        let terminated_parent = tree.is_directory_terminated(path);
        if terminated_parent && command.ins != 0xe4 {
            return Err(Sw(0x6900));
        }
        let pins = self
            .pin_sets
            .iter()
            .find(|pins| pins.iccid == profile.wire_iccid());
        let se = pins.and_then(|pins| channel.file_security.se(&profile.image, &channel.aid, pins));
        let quota = FileQuota::new(profile, 0, self.free_nvm_bytes)?;
        let (directory, fid, record) = if command.ins == 0xe0 {
            let (fcp, mask, fid) = create_parameters(command.data)?;
            protects_factory_file(path, fid)?;
            let storage = tree.administrative_parent(path).map_err(|_| Sw(0x6982))?;
            for parent in
                core::iter::once(path.as_slice()).chain((storage != path).then_some(storage))
            {
                files::check_access_rule(
                    tree,
                    parent,
                    tree.directory_rule(parent, se),
                    pins,
                    command,
                    mask,
                )?;
            }
            let isdp = &profile.isdp_aid;
            let ara = profile.details.ara.as_ref();
            let created = profile
                .image
                .create_file_with_platform(
                    path,
                    fcp,
                    quota.limit(),
                    factory_fids,
                    |name| {
                        platform_aid(name)
                            || name == ARA_M_AID
                            || ara.is_some_and(|rules| rules.has_client(name))
                            || name == isdp
                            || other_before
                                .iter()
                                .chain(other_after.iter())
                                .any(|p| p.isdp_aid == name)
                    },
                    |tree, refs| supports_child_pins(pins, tree, path, refs),
                )
                .map_err(create_error)?;
            match created {
                CreatedFile::Directory(path) => (Some(path), None, None),
                CreatedFile::Elementary { fid, record } => (None, Some(fid), record),
            }
        } else if command.ins == 0xd4 {
            let (fid, fcp) = resize_parameters(command)?;
            protects_factory_file(path, fid)?;
            let Some(ef) = tree.entry(path, fid) else {
                let target = resize_directory(tree, channel, fid, command.p1)?;
                if tree.is_directory_terminated(&target) {
                    return Err(Sw(0x6900));
                }
                return Err(Sw::CONDITIONS);
            };
            let mode = resize_mode(command.p1, ef)?;
            channel.check_file_access(&profile.image, path, ef, pins, command, 0)?;
            files::check_sharing(
                self.port.channels.file_contexts(),
                i,
                &profile.image,
                path,
                Some(fid),
            )?;
            profile
                .image
                .resize_file(path, fcp, quota.limit(), mode)
                .map_err(resize_error)?;
            (
                None,
                Some(fid),
                channel.record.filter(|_| channel.fid == Some(fid)),
            )
        } else {
            let requested = u16::from_be_bytes(command.data.try_into().map_err(|_| Sw::LENGTH)?);
            protects_factory_file(path, requested)?;
            // TS 102 222 §6.4.2.1 uses SELECT by FID. Administrative deletion
            // can also name an ADF by its assigned FID under the MF.
            let child = [path.as_slice(), &requested.to_be_bytes()].concat();
            let (target, file) =
                if parent.is_application() && path.ends_with(&requested.to_be_bytes()) {
                    (path.clone(), None)
                } else if tree
                    .directory(&child)
                    .is_some_and(|dir| dir.is_application())
                {
                    (child, None)
                } else {
                    files::resolve(&profile.image, channel, 0, command.data)?
                };
            let (base, fid) = if let Some(fid) = file {
                (target.as_slice(), fid)
            } else {
                let (base, id) = target.split_last_chunk::<2>().ok_or(Sw(0x6900))?;
                (base, u16::from_be_bytes(*id))
            };
            if tree.is_directory_terminated(base)
                || (terminated_parent && (file.is_some() || &target != path))
            {
                return Err(Sw(0x6900));
            }
            let entry_path = delete_entry_path(tree, &target, file)?;
            for path in core::iter::once(target.as_slice())
                .chain((entry_path != target).then_some(entry_path))
            {
                let rule = if let Some(fid) = file {
                    tree.file_command_rule(
                        path,
                        tree.entry(path, fid).ok_or(Sw::NOT_FOUND)?,
                        se,
                        command.ins,
                    )
                } else {
                    tree.directory_rule(path, se)
                };
                files::check_access_rule(tree, path, rule, pins, command, 0x40)?;
            }
            let adf = tree
                .directory(&target)
                .filter(|dir| file.is_none() && dir.is_application());
            if adf.is_some_and(|dir| {
                !files::adf_released(
                    self.port.channels.file_contexts(),
                    Some(i),
                    self.port
                        .busy_ecat_aid(self.ecat_endpoint.as_ref(), profile),
                    dir,
                )
            }) {
                return Err(Sw(0x6900));
            }
            files::check_sharing(
                self.port.channels.file_contexts(),
                i,
                &profile.image,
                &target,
                file,
            )?;
            let removed = adf.map(|dir| dir.application.clone());
            let parent_after_delete = file.is_none().then(|| base.to_vec());
            let selections =
                files::TerminalSelection::capture(self.port.channels.file_contexts(), tree);
            profile
                .image
                .delete_file(base, fid)
                .map_err(|_| Sw::CONDITIONS)?;
            files::TerminalSelection::reconcile(
                selections,
                self.port.channels.file_contexts_mut(),
                profile.image.file_tree(),
            );
            if let Some(aid) = removed {
                profile.details.application_history.forget(&aid);
            }
            (parent_after_delete, None, None)
        };
        quota.settle(profile, &mut self.free_nvm_bytes);
        if command.ins == 0xe4 && directory.is_some() {
            self.reconcile_ecat_endpoint();
        }
        let channel = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
        if let Some(path) = directory {
            channel.directory = path;
        }
        if command.ins != 0xd4 || channel.fid != fid {
            channel.object = None;
            channel.binary_offset = 0;
        }
        channel.fid = fid;
        channel.record = record;
        Ok(Vec::new())
    }
}
