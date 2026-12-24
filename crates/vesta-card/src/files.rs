use super::*;
use vesta_profile::{FileControl, ProfileFiles};

/// Application activation order for TS 102 221 §8.5.1.2, oldest first.
#[derive(Default)]
pub struct ApplicationHistory {
    aids: Vec<Vec<u8>>,
    pub(super) modified: bool,
}
impl ApplicationHistory {
    pub fn restore(image: &InstalledProfile, aids: Vec<Vec<u8>>) -> Result<Self> {
        for (index, aid) in aids.iter().enumerate() {
            if image.adf(aid).is_none() || aids[..index].contains(aid) {
                return Err(Sw::DATA);
            }
        }
        Ok(Self {
            aids,
            modified: false,
        })
    }
    pub fn modified(&self) -> Option<&[Vec<u8>]> {
        self.modified.then_some(&self.aids)
    }
    fn activate(&mut self, aid: &[u8]) {
        if self.aids.last().is_some_and(|last| last == aid) {
            return;
        }
        self.aids.retain(|previous| previous != aid);
        self.aids.push(aid.into());
        self.modified = true;
    }
    pub(super) fn forget(&mut self, aid: &[u8]) {
        let previous_len = self.aids.len();
        self.aids.retain(|previous| previous != aid);
        self.modified |= self.aids.len() != previous_len;
    }
    pub(super) fn retain_existing(&mut self, image: &InstalledProfile) {
        let previous_len = self.aids.len();
        self.aids.retain(|aid| image.adf(aid).is_some());
        self.modified |= self.aids.len() != previous_len;
    }
    fn select<'a>(
        &self,
        image: &'a InstalledProfile,
        prefix: &[u8],
        occurrence: u8,
        current: &[u8],
    ) -> Result<&'a [u8]> {
        if occurrence == 0
            && (vesta_profile::is_usim_aid(prefix)
                || prefix.starts_with(naa::ISIM_PREFIX)
                || prefix.starts_with(naa::CSIM))
        {
            if let Some(adf) = image.adf(prefix) {
                return Ok(&adf.application);
            }
        }
        let mut matches = image.application_aids().filter(|a| a.starts_with(prefix));
        match occurrence {
            // TS 31.102/103 §5.1.1.1 and C.S0065-C §7.1.1.1:
            // first occurrence by partial NAA name needs a current application.
            0 => matches.next().filter(|candidate| {
                !current.is_empty()
                    || !(vesta_profile::is_usim_aid(candidate)
                        || candidate.starts_with(naa::ISIM_PREFIX)
                        || candidate.starts_with(naa::CSIM))
            }),
            1 => self
                .aids
                .iter()
                .rev()
                .find(|a| a.starts_with(prefix))
                .and_then(|aid| image.adf(aid))
                .map(|d| d.application.as_slice())
                .or_else(|| matches.next()),
            2 => matches.skip_while(|a| *a != current).nth(1),
            3 => {
                let mut previous = None;
                for aid in matches {
                    if aid == current {
                        return previous.ok_or(Sw::NOT_FOUND);
                    }
                    previous = Some(aid);
                }
                None
            }
            _ => None,
        }
        .ok_or(Sw::NOT_FOUND)
    }
}

impl rfm::ChannelSlots {
    /// TS 102 222 §6.10.1 applies to every selection of the resized EF,
    /// including a running RFM script whose channel is outside the slots.
    pub(super) fn reconcile_record_limits(
        &mut self,
        image: &mut InstalledProfile,
        mut remote: Option<&mut Channel>,
    ) {
        let limits: Vec<_> = image.take_record_limits().collect();
        for (file, limit) in limits {
            for ch in self
                .file_contexts_mut()
                .iter_mut()
                .flatten()
                .chain(remote.as_deref_mut())
            {
                if ch.record.is_some_and(|index| index >= usize::from(limit))
                    && ch.fid.and_then(|fid| image.content_id(&ch.directory, fid)) == Some(file)
                {
                    ch.record = None;
                }
            }
        }
    }
}

/// A callback may remove and recreate the same FID before returning to the terminal.
pub(super) struct TerminalSelection {
    directories: Vec<usize>,
    ef: Option<usize>,
    adf: Option<usize>,
}

impl TerminalSelection {
    fn active_adf(tree: ProfileFiles<'_>, ch: &Channel) -> Option<usize> {
        tree.adf(&ch.aid)
            .and_then(|d| tree.directory_entry_index(&d.path))
    }

    pub(super) fn capture(
        channels: &[Option<Channel>],
        tree: ProfileFiles<'_>,
    ) -> Vec<(usize, Self)> {
        channels
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| {
                let ch = slot.as_ref()?;
                if ch.applet.is_some()
                    || ch.platform.is_some()
                    || ch.ara.is_some()
                    || ch.domain.is_some()
                    || (ch.directory.is_empty() && ch.fid.is_none() && ch.aid.is_empty())
                {
                    return None;
                }
                let directories = (1..=ch.directory.len() / 2)
                    .map(|n| tree.directory_entry_index(&ch.directory[..2 * n]))
                    .collect::<Option<Vec<_>>>()?;
                let ef = ch.fid.and_then(|fid| tree.entry_index(&ch.directory, fid));
                Some((
                    index,
                    Self {
                        directories,
                        ef,
                        adf: Self::active_adf(tree, ch),
                    },
                ))
            })
            .collect()
    }

    pub(super) fn reconcile(
        before: Vec<(usize, Self)>,
        channels: &mut [Option<Channel>],
        tree: ProfileFiles<'_>,
    ) {
        for (index, selection) in before {
            let Some(ch) = channels[index].as_mut() else {
                continue;
            };
            let depth = selection
                .directories
                .iter()
                .enumerate()
                .take_while(|(i, id)| {
                    tree.directory_entry_index(&ch.directory[..2 * (i + 1)]) == Some(**id)
                })
                .count();
            let removed_directory = depth != selection.directories.len();
            let removed_adf = selection.adf != Self::active_adf(tree, ch);
            if removed_directory
                || removed_adf
                || selection.ef != ch.fid.and_then(|fid| tree.entry_index(&ch.directory, fid))
            {
                ch.eap_blocks = Default::default();
                ch.directory.truncate(2 * depth);
                ch.fid = None;
                ch.binary_offset = 0;
                ch.record = None;
                ch.object = None;
                ch.pending.clear();
                if removed_adf {
                    ch.aid.clear();
                    ch.mobile_ip = None;
                    ch.auth_blocks = Default::default();
                    ch.secure_transfer = Default::default();
                    ch.gba_connections = Default::default();
                    ch.csim = Default::default();
                    ch.file_security = Default::default();
                    ch.challenge.clear();
                    ch.segment.clear();
                    ch.next_block = 0;
                }
            }
        }
    }
}

/// FCP encoding only borrows the PIN states and active BER-TLV transfers.
/// The GP installer can therefore edit the application registry independently.
pub(super) struct FileControlState<'a> {
    pub(super) factory_fids: &'static [u16],
    pub(super) env_conditions: u8,
    pub(super) pins: Option<&'a pin::PinSet>,
    pub(super) channels: Option<&'a rfm::ChannelSlots>,
    pub(super) busy_ecat_aid: Option<&'a [u8]>,
    pub(super) released_channel: Option<usize>,
    /// Includes the current Profile's existing growth charge.
    pub(super) file_growth_limit: u32,
}

impl FileControlState<'_> {
    pub(super) fn classic_template(
        &self,
        tree: ProfileFiles<'_>,
        path: &[u8],
        fid: Option<u16>,
        se: Option<u8>,
    ) -> Result<Vec<u8>> {
        let Some(fid) = fid else {
            let (dfs, efs) = tree.classic_child_counts(path).ok_or(Sw::NOT_FOUND)?;
            let mut out = vec![0; 22];
            let id = path.last_chunk::<2>().unwrap_or(&[0x3f, 0]);
            out[2..4].copy_from_slice(
                &u16::try_from(self.file_growth_limit.saturating_sub(tree.file_growth()))
                    .unwrap_or(u16::MAX)
                    .to_be_bytes(),
            );
            out[4..6].copy_from_slice(id);
            out[6] = if path.is_empty() { 1 } else { 2 };
            out[12] = 9;
            // TS 51.011 §9.2.1, byte 14: 1.8 V technology (also supports
            // 3 V), clock stop at either level, consistent with ATR TA4.
            out[13] = 0x31;
            out[14] = dfs;
            let factory_count = if path.is_empty() {
                self.factory_fids
                    .iter()
                    .filter(|&&fid| tree.entry(path, fid).is_none())
                    .count()
            } else {
                0
            };
            out[15] = efs.saturating_add(factory_count as u8);
            if let Some((pins, scope)) = self.pins.zip(tree.pin_scope_for_path(path)) {
                let (count, codes) = pins.sim_status(scope);
                if pins.enabled(scope, 1) == Some(false) {
                    out[13] |= 0x80;
                }
                out[16] = count;
                out[18..22].copy_from_slice(&codes);
            }
            return Ok(out);
        };
        let file = tree.entry(path, fid).ok_or(Sw::NOT_FOUND)?;
        let size = tree.content(path, fid).ok_or(Sw::DATA)?.len();
        let (structure, record) = match file.descriptor.as_slice() {
            [d, _] if d & 0x3f != 0x39 && d & 7 == 1 => (0, 0),
            [d, _, 0, n] if d & 7 == 2 => (1, *n),
            [d, _, 0, n] if d & 7 == 6 => (3, *n),
            _ => return Err(Sw(0x9408)),
        };
        let mut out = vec![0; 15];
        out[2..4].copy_from_slice(&u16::try_from(size).map_err(|_| Sw::LENGTH)?.to_be_bytes());
        out[4..6].copy_from_slice(&fid.to_be_bytes());
        out[6] = 4;
        let rule = tree.access_rule_for_se(path, file, se).unwrap_or_default();
        let access = |ins, mask| vesta_profile::access::classic_condition(rule, mask, ins);
        let (read, write) = if structure == 0 {
            (0xb0, 0xd6)
        } else {
            (0xb2, 0xdc)
        };
        let increase = access(0x32, 0);
        out[7] = if structure == 3 && increase != 15 {
            0x40
        } else {
            0
        };
        out[8] = access(read, 1) << 4 | access(write, 2);
        out[9] = increase << 4;
        out[10] = access(0x44, 16) << 4 | access(0x04, 8);
        out[11] = u8::from(matches!(file.life_cycle, 5 | 7))
            | u8::from(file.accessible_when_deactivated) << 2;
        out[12..].copy_from_slice(&[2, structure, record]);
        Ok(out)
    }

    fn file_contexts(&self) -> &[Option<Channel>] {
        self.channels.map_or(&[], rfm::ChannelSlots::file_contexts)
    }

    fn template(
        &self,
        files: Option<ProfileFiles<'_>>,
        path: &[u8],
        fid: Option<u16>,
    ) -> Result<Vec<u8>> {
        let data = match fid {
            None => self.directory_fcp(files, path, None)?,
            Some(fid) => self.elementary_fcp(files.ok_or(Sw::NOT_FOUND)?, path, fid)?,
        };
        Ok(tlv(0x62, &data))
    }

    fn directory_fcp(
        &self,
        files: Option<ProfileFiles<'_>>,
        path: &[u8],
        life_cycle: Option<u8>,
    ) -> Result<Vec<u8>> {
        let dir = files.and_then(|tree| tree.directory(path));
        let mut params = tlv(0x82, &dir.map_or([0x78, 0x21], |d| d.descriptor));
        if let Some(dir) = dir.filter(|d| d.is_application()) {
            put(&mut params, 0x84, &dir.application);
        } else {
            put(
                &mut params,
                0x83,
                path.last_chunk::<2>().unwrap_or(&[0x3f, 0]),
            );
        }
        if path.is_empty() {
            let mut props = tlv(0x80, &[0x61]);
            put(&mut props, 0x87, &[1]);
            if self.env_conditions != 0 {
                put(&mut props, 0x88, &[self.env_conditions]);
            }
            put(&mut params, 0xa5, &props);
        }
        put(
            &mut params,
            0x8a,
            &[life_cycle.unwrap_or_else(|| dir.map_or(5, |d| d.life_cycle))],
        );
        if let Some((tag, value)) = dir.and_then(|d| d.security_attributes()) {
            put(&mut params, tag, value);
        } else if files.is_none() && path.is_empty() {
            // TS 102 221 table 11.3 requires a security attribute. The
            // platform MF has no EF.ARR and allows no DF management operation.
            put(&mut params, 0xab, &[0x80, 1, 0x7f, 0x97, 0]);
        }
        if let Some((files, dir)) = files.zip(dir).filter(|(_, d)| !d.references.is_empty()) {
            self.append_pin_status(&mut params, files, dir)?;
        } else {
            // Table 11.3 requires C6 even when no key references are configured.
            put(&mut params, 0xc6, &[0x90, 0]);
        }
        Ok(params)
    }
    fn elementary_fcp(&self, image: ProfileFiles<'_>, path: &[u8], fid: u16) -> Result<Vec<u8>> {
        let file = image.entry(path, fid).ok_or(Sw::NOT_FOUND)?;
        let mut descriptor = file.descriptor.clone();
        let bytes = image.content(path, fid).ok_or(Sw::DATA)?;
        let mut size = bytes.len();
        if descriptor.len() == 4 && matches!(descriptor[0] & 7, 2 | 6) {
            let n = usize::from(u16::from_be_bytes([descriptor[2], descriptor[3]]));
            if n == 0 || !size.is_multiple_of(n) {
                return Err(Sw::DATA);
            }
            descriptor.push(u8::try_from(size / n).map_err(|_| Sw::DATA)?);
        }
        let mut out = tlv(0x82, &descriptor);
        put(&mut out, 0x83, &fid.to_be_bytes());
        if descriptor.first().is_some_and(|d| d & 0x3f == 0x39) {
            let id = image.content_id(path, fid).ok_or(Sw::DATA)?;
            let (used, available, limits) = objects::object_sizes(
                self.file_contexts(),
                self.released_channel,
                image,
                id,
                bytes,
                self.file_growth_limit.saturating_sub(image.file_growth()),
            )?;
            let mut props = tlv(
                0x83,
                &u16::try_from(available)
                    .map_err(|_| Sw::DATA)?
                    .to_be_bytes(),
            );
            put(&mut props, 0x84, &[1]);
            put(&mut props, 0x85, &limits.reserved.to_be_bytes());
            if let Some(maximum) = limits.maximum {
                put(&mut props, 0x86, &maximum.to_be_bytes());
            }
            put(&mut out, 0xa5, &props);
            size = used;
        }
        put(&mut out, 0x8a, &[file.life_cycle]);
        if let Some((tag, value)) = file.security_attributes() {
            put(&mut out, tag, value);
        }
        put(
            &mut out,
            0x80,
            &u16::try_from(size).map_err(|_| Sw::DATA)?.to_be_bytes(),
        );
        if let Some(id) = file.sfi {
            put(&mut out, 0x88, &[id << 3]);
        } else {
            put(&mut out, 0x88, &[]);
        }
        Ok(out)
    }
    // ETSI TS 102 221 §11.1.1.4.10: PS_DO bits follow key reference order.
    fn append_pin_status(
        &self,
        out: &mut Vec<u8>,
        files: ProfileFiles<'_>,
        directory: &vesta_profile::Directory,
    ) -> Result<()> {
        let refs = &directory.references;
        let pins = self.pins.ok_or(Sw::DATA)?;
        let scope = files.pin_scope_for_path(&directory.path).ok_or(Sw::DATA)?;
        let mut bitmap = vec![0; refs.len().div_ceil(8)];
        for (index, &reference) in refs.iter().enumerate() {
            if pins.enabled(scope, reference).ok_or(Sw::DATA)? {
                bitmap[index / 8] |= 0x80 >> (index % 8);
            }
        }
        let mut object = tlv(0x90, &bitmap);
        if let Some(objects) = &directory.pin_objects {
            object.extend_from_slice(objects);
        } else {
            for &reference in refs {
                put(&mut object, 0x83, &[reference]);
            }
        }
        put(out, 0xc6, &object);
        Ok(())
    }
}

impl FileControl for FileControlState<'_> {
    fn platform_mf_files(&self) -> &[u16] {
        self.factory_fids
    }

    fn supports_directory_pins(&self, files: ProfileFiles<'_>, path: &[u8], refs: &[u8]) -> bool {
        let Some((pins, scope)) = self.pins.zip(files.pin_scope_for_path(path)) else {
            return false;
        };
        refs.iter().all(|r| pins.enabled(scope, *r).is_some())
    }

    fn allows_adf_deletion(&self, adf: &vesta_profile::Directory) -> bool {
        adf_released(self.file_contexts(), None, self.busy_ecat_aid, adf)
    }

    fn allows_view_selection(
        &self,
        files: ProfileFiles<'_>,
        path: &[u8],
        fid: Option<u16>,
    ) -> bool {
        self.channels
            .and_then(rfm::ChannelSlots::remote_context)
            .is_none_or(|ch| files.selections_can_share(path, fid, &ch.directory, ch.fid))
    }

    fn allows_directory_change(&self, files: ProfileFiles<'_>, path: &[u8], channel: u8) -> bool {
        check_tree_sharing(
            self.file_contexts(),
            Some(usize::from(channel)),
            files,
            path,
            None,
        )
        .is_ok()
    }

    fn allows_resize(&self, files: ProfileFiles<'_>, path: &[u8], fid: u16, channel: u8) -> bool {
        // Callers have already checked shareability. A channel selecting the
        // parent DF alone does not hold the EF that will be changed.
        files.content_id(path, fid).is_some_and(|target| {
            other_file_channels(self.file_contexts(), Some(usize::from(channel)))
                .all(|ch| ch.fid.and_then(|id| files.content_id(&ch.directory, id)) != Some(target))
        })
    }

    fn gsm_fci(&self, files: ProfileFiles<'_>, path: &[u8], fid: Option<u16>) -> Option<Vec<u8>> {
        self.classic_template(files, path, fid, Some(1)).ok()
    }

    fn fcp(&self, files: ProfileFiles<'_>, path: &[u8], fid: Option<u16>) -> Option<Vec<u8>> {
        self.template(Some(files), path, fid).ok()
    }
}

/// FCP for a PE-Application installer in a Profile being personalized.
/// Only PIN records which precede this PE are visible to its applets.
pub struct PersonalizationFileControl;

impl FileControl for PersonalizationFileControl {
    fn supports_directory_pins(&self, files: ProfileFiles<'_>, path: &[u8], refs: &[u8]) -> bool {
        InstallerFileControl::default().supports_directory_pins(files, path, refs)
    }

    fn gsm_fci(&self, files: ProfileFiles<'_>, path: &[u8], fid: Option<u16>) -> Option<Vec<u8>> {
        InstallerFileControl::default().gsm_fci(files, path, fid)
    }

    fn fcp(&self, files: ProfileFiles<'_>, path: &[u8], fid: Option<u16>) -> Option<Vec<u8>> {
        InstallerFileControl::default().fcp(files, path, fid)
    }
}

/// The platform state visible to an isolated PE-Application installer.
#[derive(Clone, Copy, Default)]
pub struct InstallerFileControl {
    factory_fids: &'static [u16],
    env_conditions: u8,
    file_growth_limit: u32,
}

impl InstallerFileControl {
    /// Set the budget remaining after reserving storage for the Profile Package.
    pub fn with_growth_limit(mut self, bytes: u32) -> Self {
        self.file_growth_limit = bytes;
        self
    }

    fn state(self, pins: Option<&pin::PinSet>) -> FileControlState<'_> {
        FileControlState {
            factory_fids: self.factory_fids,
            env_conditions: self.env_conditions,
            pins,
            channels: None,
            busy_ecat_aid: None,
            released_channel: None,
            file_growth_limit: self.file_growth_limit,
        }
    }
}

impl FileControl for InstallerFileControl {
    fn platform_mf_files(&self) -> &[u16] {
        self.factory_fids
    }

    fn supports_directory_pins(&self, files: ProfileFiles<'_>, path: &[u8], refs: &[u8]) -> bool {
        let pins = pin::PinSet::from_records(files).ok();
        self.state(pins.as_ref())
            .supports_directory_pins(files, path, refs)
    }

    fn gsm_fci(&self, files: ProfileFiles<'_>, path: &[u8], fid: Option<u16>) -> Option<Vec<u8>> {
        let pins = if fid.is_none() {
            pin::PinSet::from_records(files).ok()
        } else {
            None
        };
        self.state(pins.as_ref()).gsm_fci(files, path, fid)
    }

    fn fcp(&self, files: ProfileFiles<'_>, path: &[u8], fid: Option<u16>) -> Option<Vec<u8>> {
        let pins = if fid.is_none() && !files.directory(path)?.references.is_empty() {
            Some(pin::PinSet::from_records(files).ok()?)
        } else {
            None
        };
        self.state(pins.as_ref()).fcp(files, path, fid)
    }
}

impl FileControl for Card {
    fn platform_mf_files(&self) -> &[u16] {
        self.factory_fids()
    }

    fn supports_directory_pins(&self, files: ProfileFiles<'_>, path: &[u8], refs: &[u8]) -> bool {
        self.file_control_state(Some(files), None)
            .supports_directory_pins(files, path, refs)
    }

    fn allows_adf_deletion(&self, adf: &vesta_profile::Directory) -> bool {
        self.file_control_state(None, None).allows_adf_deletion(adf)
    }

    fn allows_view_selection(
        &self,
        files: ProfileFiles<'_>,
        path: &[u8],
        fid: Option<u16>,
    ) -> bool {
        self.file_control_state(Some(files), None)
            .allows_view_selection(files, path, fid)
    }

    fn allows_directory_change(&self, files: ProfileFiles<'_>, path: &[u8], channel: u8) -> bool {
        self.file_control_state(Some(files), None)
            .allows_directory_change(files, path, channel)
    }

    fn allows_resize(&self, files: ProfileFiles<'_>, path: &[u8], fid: u16, channel: u8) -> bool {
        self.file_control_state(Some(files), None)
            .allows_resize(files, path, fid, channel)
    }

    fn gsm_fci(&self, files: ProfileFiles<'_>, path: &[u8], fid: Option<u16>) -> Option<Vec<u8>> {
        self.file_control_state(Some(files), None)
            .gsm_fci(files, path, fid)
    }

    fn fcp(&self, files: ProfileFiles<'_>, path: &[u8], fid: Option<u16>) -> Option<Vec<u8>> {
        self.file_control_state(Some(files), None)
            .fcp(files, path, fid)
    }
}

impl Card {
    /// Capture the factory environment for applets running before Profile activation.
    pub fn personalization_file_control(&self) -> InstallerFileControl {
        InstallerFileControl {
            factory_fids: self.factory_fids(),
            file_growth_limit: self.free_nvm_bytes,
            env_conditions: self.env_classes.as_ref().map_or(0, |env| env.conditions),
        }
    }

    pub(super) fn file_control_state(
        &self,
        tree: Option<ProfileFiles<'_>>,
        released_channel: Option<usize>,
    ) -> FileControlState<'_> {
        FileControlState {
            factory_fids: self.factory_fids(),
            env_conditions: self.env_classes.as_ref().map_or(0, |env| env.conditions),
            pins: tree.and_then(|tree| {
                let iccid = vesta_profile::swap_iccid_nibbles(tree.iccid);
                self.pin_sets.iter().find(|set| set.iccid == iccid)
            }),
            channels: Some(&self.port.channels),
            busy_ecat_aid: self
                .active_profile()
                .and_then(|p| self.port.busy_ecat_aid(self.ecat_endpoint.as_ref(), p)),
            released_channel,
            file_growth_limit: self
                .free_nvm_bytes
                .saturating_add(tree.map_or(0, ProfileFiles::file_growth)),
        }
    }

    // ETSI TS 102 221 §11.1.2. STATUS retains the selected EF and record pointer.
    pub(crate) fn status(&self, i: usize, c: &Command) -> Result<Vec<u8>> {
        if !c.data.is_empty() {
            return Err(Sw::LENGTH);
        }
        if c.p1 > 2 {
            return Err(Sw::PARAM);
        }
        let channel = self.port.channels[i].as_ref().ok_or(Sw::CONDITIONS)?;
        if channel.platform.is_some() {
            return Err(Sw(0x6d00));
        }
        let data = match c.p2 {
            0 => {
                let tree = crate::CardProfile::active_on(&self.profiles, self.port.number)
                    .map(|p| p.image.file_tree());
                let life_cycle = self.port.terminated.then_some(0x0c);
                let fields = self.file_control_state(tree, None).directory_fcp(
                    tree,
                    &channel.directory,
                    life_cycle,
                )?;
                tlv(0x62, &fields)
            }
            1 if !channel.aid.is_empty() => tlv(0x84, &channel.aid),
            1 => return Err(Sw::NOT_FOUND),
            0x0c => return Ok(Vec::new()),
            _ => return Err(Sw::PARAM),
        };
        // TS 102 221 §7.3.1.1.5.1: a T=0 case 2 TPDU must correct an oversized Le.
        if self.transport == ApduTransport::T0 && c.le.is_some_and(|le| le > data.len()) {
            return Err(Sw::correct_length(data.len()));
        }
        Ok(data)
    }

    pub(super) fn isdr_selected_elsewhere(&self, channel: usize) -> bool {
        self.port.channels.iter().enumerate().any(|(j, c)| {
            j != channel
                && c.as_ref()
                    .is_some_and(|ch| ch.platform == Some(PlatformDomain::Isdr))
        }) || self.other_ports.iter().any(|port| {
            port.channels
                .iter()
                .flatten()
                .any(|ch| ch.platform == Some(PlatformDomain::Isdr))
        })
    }

    pub(super) fn select(&mut self, i: usize, c: &Command) -> Result<(Vec<u8>, u16)> {
        let domain_selection = c.p1 == 4 && self.domain(c.data).is_some();
        let ara_selection = c.p1 == 4 && self.ara_aid(c.data);
        let naa_selection =
            c.p1 == 4 && !platform_aid(c.data) && !ara_selection && !domain_selection;
        let terminate = naa_selection && c.p2 & 0x40 != 0;
        let response_option = if naa_selection { c.p2 & !0x43 } else { c.p2 };
        if !matches!(response_option, 0x00 | 0x04 | 0x0c) {
            return Err(Sw::PARAM);
        }
        let mut params = Vec::new();
        if domain_selection {
            return self.select_domain(i, c).map(|reply| (reply, 0x9000));
        }
        if ara_selection {
            return self.select_ara(i, c).map(|reply| (reply, 0x9000));
        }
        if c.p1 == 4 && c.data == ECASD {
            self.port.channels[i] = Some(Channel {
                platform: Some(PlatformDomain::Ecasd),
                ..Default::default()
            });
            if c.p2 == 0x0c {
                return Ok((Vec::new(), 0x9000));
            }
            put(&mut params, 0x84, &ECASD);
            put(&mut params, 0xa5, &[0x9f, 0x65, 1, 255]);
            return Ok((tlv(0x6f, &params), 0x9000));
        }
        if c.p1 == 4 && c.data == ISDR {
            if self.mep_mode.dedicated_isdr() && self.port.number != 0 {
                log::debug!(
                    "SELECT ISD-R denied on port={} (dedicated to port 0)",
                    self.port.number
                );
                return Err(Sw::NOT_FOUND);
            }
            if self.isdr_selected_elsewhere(i) {
                log::debug!("SELECT ISD-R denied on channel={i}: already selected elsewhere");
                return Err(Sw::CONDITIONS);
            }
            self.port.channels[i] = Some(Channel {
                platform: Some(PlatformDomain::Isdr),
                ..Channel::default()
            });
            if c.p2 == 0x0c {
                return Ok((Vec::new(), 0x9000));
            }
            put(&mut params, 0x84, &ISDR);
            put(&mut params, 0xa5, &[0x9f, 0x65, 1, 255]);
            let mut app = tlv(0x82, &[2, 1, 0]);
            // SGP.22 §5.7.1: the untagged BIT STRING reports enabled Profiles on any port.
            if crate::RSP_V3 {
                let enabled = self.profiles.iter().any(|p| p.enabled);
                put(&mut app, 3, if enabled { &[5, 0x20] } else { &[0] });
            }
            put(&mut params, 0xe0, &app);
            return Ok((tlv(0x6f, &params), 0x9000));
        }
        let ch = self.port.channels[i].as_ref().ok_or(Sw::CONDITIONS)?;
        let profile = crate::CardProfile::active_on(&self.profiles, self.port.number);
        let mut aid = if ch.ara.is_some() || ch.domain.is_some() || ch.applet.is_some() {
            Vec::new()
        } else {
            ch.aid.clone()
        };
        let factory_file = if self.port.terminated
            || ch.platform.is_some()
            || ch.domain.is_some()
            || ch.ara.is_some()
        {
            None
        } else {
            self.addressed_factory_file(ch, c)
        };
        let missing_profile = || {
            log::debug!(
                "SELECT requires an enabled profile on port={} selector={:02X?}",
                self.port.number,
                c.data
            );
            Sw::NOT_FOUND
        };
        let (path, fid) = match (c.p1, c.data) {
            _ if let Some(file) = &factory_file => (Vec::new(), Some(file.fid())),
            _ if selects_mf(c) => (vec![], None),
            (4, name) if !name.is_empty() => {
                let profile = profile.ok_or_else(missing_profile)?;
                let image = &profile.image;
                let occurrence = c.p2 & 3;
                let name = profile.details.application_history
                    .select(image, name, occurrence, &aid)
                    .inspect_err(|_| {
                        log::debug!("SELECT AID={name:02X?} found no matching occurrence={occurrence} current_aid={aid:02X?}");
                    })?;
                if terminate && name != aid {
                    log::debug!(
                        "SELECT terminate target={name:02X?} differs from active AID={aid:02X?}"
                    );
                    return Err(Sw::CONDITIONS);
                }
                let d = image.adf(name).ok_or(Sw::NOT_FOUND)?;
                aid = d.application.clone();
                (d.path.clone(), None)
            }
            _ if ch.platform.is_some() || ch.ara.is_some() || ch.domain.is_some() => {
                log::debug!("SELECT file unavailable in the selected application on channel={i}");
                return Err(Sw::NOT_FOUND);
            }
            _ => resolve(
                &profile.ok_or_else(missing_profile)?.image,
                ch,
                c.p1,
                c.data,
            )?,
        };
        log::trace!("SELECT resolved channel={i} directory={path:02X?} fid={fid:04X?} aid={aid:02X?} factory={} terminate={terminate}", factory_file.is_some());
        let mut selection_status = 0x9000;
        if let Some(profile) = profile.filter(|_| factory_file.is_none()) {
            let tree = profile.image.file_tree();
            let life_cycle = if let Some(fid) = fid {
                let file = tree.entry(&path, fid).ok_or(Sw::NOT_FOUND)?;
                if tree.file_in_terminated_subtree(&path, file) {
                    log::debug!(
                        "SELECT EF={fid:04X} denied: terminated subtree directory={path:02X?}"
                    );
                    return Err(Sw(0x6900));
                }
                Some(file.life_cycle)
            } else {
                if tree.directory_in_terminated_subtree(&path) {
                    log::debug!("SELECT DF denied: terminated subtree directory={path:02X?}");
                    return Err(Sw(0x6900));
                }
                tree.directory(&path).map(|dir| dir.life_cycle)
            };
            selection_status = match life_cycle {
                Some(4 | 6) => 0x6283,
                Some(0x0c..=0x0f) => 0x6285,
                _ => 0x9000,
            };
            check_sharing(
                self.port.channels.file_contexts(),
                i,
                &profile.image,
                &path,
                fid,
            )?;
        }
        let tree = profile.map(|p| p.image.file_tree());
        let record = if c.cla == 0xa0 && factory_file.is_none() {
            fid.and_then(|fid| tree?.sim_record_on_select(&path, fid))
        } else {
            None
        };
        let response = if let Some(file) = factory_file {
            file.fcp()
        } else {
            self.file_control_state(tree, Some(i))
                .template(tree, &path, fid)?
        };
        let preserve_naa_session = !naa_selection && ch.aid == aid;
        let mut file_security = ch.file_security;
        if ch.platform.is_some() || ch.aid != aid {
            file_security = Default::default();
        } else if naa_selection && !terminate {
            file_security = file_security.reactivate(&mut self.port.channels);
        }
        if naa_selection && !terminate {
            let profile = self
                .profiles
                .iter_mut()
                .find(|p| p.enabled_on(self.port.number))
                .ok_or(Sw::NOT_FOUND)?;
            if selection_status == 0x9000
                && aid.starts_with(crate::naa::CSIM)
                && profile
                    .image
                    .directory(&path)
                    .is_some_and(|adf| adf.is_provisioned())
            {
                profile.initialize_csim(&path);
            }
            self.port.eap.reset(&aid);
            for channel in self
                .port
                .channels
                .iter_mut()
                .flatten()
                .filter(|c| c.aid == aid)
            {
                channel.eap_blocks = Default::default();
            }
            profile.details.application_history.activate(&aid);
        }
        // TS 102 221 §8.5.3 restores the post-ATR file selection on this
        // channel. The other logical channels may still be using the ADF.
        let (mobile_ip, csim, auth_blocks, secure_transfer, gba_connections) = self.port.channels
            [i]
            .as_mut()
            .filter(|_| preserve_naa_session)
            .map(|ch| {
                (
                    ch.mobile_ip.take(),
                    core::mem::take(&mut ch.csim),
                    core::mem::take(&mut ch.auth_blocks),
                    core::mem::take(&mut ch.secure_transfer),
                    core::mem::take(&mut ch.gba_connections),
                )
            })
            .unwrap_or_default();
        self.port.channels[i] = Some(if terminate {
            Channel::default()
        } else {
            Channel {
                directory: path,
                aid,
                fid,
                record,
                file_security,
                mobile_ip,
                csim,
                auth_blocks,
                secure_transfer,
                gba_connections,
                ..Channel::default()
            }
        });
        let reply = if response_option == 0x0c {
            Vec::new()
        } else {
            response
        };
        Ok((reply, selection_status))
    }

    pub(crate) fn activate_file(&mut self, i: usize, c: &Command) -> Result<Vec<u8>> {
        if c.p2 != 0 || !matches!(c.p1, 0 | 8 | 9) {
            return Err(Sw::PARAM);
        }
        if c.le.is_some() && !(c.p1 == 0 && c.t0_case_one(self.transport)) {
            return Err(Sw::LENGTH);
        }
        let ch = self.port.channels[i].as_ref().ok_or(Sw::CONDITIONS)?;
        if ch.platform.is_some() || ch.ara.is_some() || ch.domain.is_some() {
            return Err(Sw(0x6986));
        }
        if self.addressed_factory_file(ch, c).is_some()
            || c.p1 == 0 && c.data.is_empty() && self.current_factory_file(ch, 0).is_some()
        {
            return Err(Sw(0x6982));
        }
        let profile = self
            .profiles
            .iter_mut()
            .find(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::NOT_FOUND)?;
        let pins = self
            .pin_sets
            .iter()
            .find(|p| p.iccid == profile.wire_iccid());
        let image = &mut profile.image;
        let (path, fid) = if c.p1 == 0 && c.data.is_empty() {
            (ch.directory.clone(), ch.fid)
        } else {
            resolve(image, ch, c.p1, c.data)?
        };
        if image.file_tree().is_directory_terminated(&path) {
            return Err(Sw(0x6900));
        }
        let fid = fid.ok_or(Sw(0x6986))?;
        let file = image.entry(&path, fid).ok_or(Sw::NOT_FOUND)?;
        check_sharing(
            self.port.channels.file_contexts(),
            i,
            image,
            &path,
            Some(fid),
        )?;
        let activate = c.ins == 0x44;
        if activate
            && (c.cla == 0xa0 || self.port.gsm_files_invalidated)
            && !image
                .file_tree()
                .allows_gsm_rehabilitation(&path, fid, &self.port.terminal_profile)
        {
            return Err(if c.cla == 0xa0 {
                Sw(0x9804)
            } else {
                Sw(0x6982)
            });
        }
        ch.check_file_access(image, &path, file, pins, c, if activate { 0x10 } else { 8 })?;
        image
            .set_active(&path, fid, activate)
            .map_err(|_| Sw::CONDITIONS)?;
        let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
        ch.eap_blocks = Default::default();
        ch.directory = path;
        ch.fid = Some(fid);
        ch.binary_offset = 0;
        ch.record = None;
        ch.object = None;
        Ok(vec![])
    }
    pub(crate) fn file_command(
        &mut self,
        i: usize,
        c: &Command,
        rsp: &mut impl CardBackend,
    ) -> Result<Vec<u8>> {
        let write = matches!(c.ins, 0xd6 | 0xdc);
        let count = if write {
            if c.data.is_empty() || c.le.is_some() {
                return Err(Sw::LENGTH);
            }
            c.data.len()
        } else {
            if !c.data.is_empty() {
                return Err(Sw::LENGTH);
            }
            c.le.ok_or(Sw::LENGTH)?
        };
        let binary = matches!(c.ins, 0xb0 | 0xd6);
        let ch = self.port.channels[i].as_ref().ok_or(Sw::CONDITIONS)?;
        if ch.platform.is_some() {
            return Err(Sw(0x6986));
        }
        let sfi = command_sfi(c)?;
        if let Some(file) = self.current_factory_file(ch, sfi) {
            if write {
                log::debug!("Write denied to read-only factory EF={:04X}", file.fid());
                return Err(Sw(0x6982));
            }
            if !binary {
                return Err(Sw(0x6981));
            }
            let fid = file.fid();
            let data = super::factory_files::read(file.value(), c, sfi, count, self.transport)?;
            let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
            ch.fid = Some(fid);
            ch.binary_offset = binary_offset(c, sfi);
            ch.object = None;
            ch.record = None;
            return Ok(data);
        }
        let (profile, fid) = selected_profile_file(&mut self.profiles, self.port.number, ch, sfi)?;
        let iccid = profile.wire_iccid();
        let pins = self.pin_sets.iter().find(|p| p.iccid == iccid);
        let image = &mut profile.image;
        let file = image.entry(&ch.directory, fid).ok_or(Sw::NOT_FOUND)?;
        check_sharing(
            self.port.channels.file_contexts(),
            i,
            image,
            &ch.directory,
            Some(fid),
        )?;
        ch.check_file_access(
            image,
            &ch.directory,
            file,
            pins,
            c,
            if write { 2 } else { 1 },
        )?;
        let nam_lock = naa::terminal_nam_lock_update(image, ch, fid, c);
        let transfer = Command {
            data: nam_lock.as_ref().map_or(c.data, |lock| &lock.data),
            ..*c
        };
        let (mut out, start, record) = transfer_file(image, ch, fid, &transfer, self.transport)?;
        // EAP authentication state is volatile. Apply normal EF access and
        // range checks before exposing the current client state to the terminal.
        if c.ins == 0xb0 && matches!(fid, 0x4f01 | 0x4f02 | 0x4f20) {
            self.port.eap.read(image, ch, fid, start, &mut out);
        }
        // TS 102 221 §11.1.22: an LSE-capable card never advertises suspension.
        // Apply the rule even to a profile-owned EF.UMPC addressed by its SFI or alias.
        if binary
            && !write
            && !self.other_ports.is_empty()
            && start <= 2
            && image.content_id(&ch.directory, fid) == image.content_id(&[], factory_files::EF_UMPC)
        {
            if let Some(flags) = out.get_mut(2 - start) {
                *flags &= !2;
            }
        }
        // The user's OTAPA opt-out takes effect through any link to EF.OTAPASPC.
        // Re-enabling it later requires a fresh network session.
        if c.ins == 0xd6 && start == 0 && c.data.first().is_some_and(|byte| byte & 1 != 0) {
            if let Some(id) = image.content_id(&ch.directory, fid) {
                self.port.revoke_otapa_consent(id);
            }
        }
        if let Some(lock) = nam_lock {
            let session = lock.session.filter(|session| {
                !self
                    .barred_csim
                    .iter()
                    .any(|(owner, aid)| *owner == iccid && *aid == session.aid)
            });
            self.port
                .replace_csim_programming(image, lock.file_id, session);
        }
        let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
        if ch.fid != Some(fid) {
            ch.object = None;
        }
        ch.fid = Some(fid);
        ch.binary_offset = if binary { binary_offset(c, sfi) } else { 0 };
        ch.record = record;
        if write {
            let position = if binary { start } else { start / count + 1 };
            if c.ins == 0xdc && fid == 0x6f3c {
                self.sms_record_updated(i, position as u8, c.data, rsp)?;
            }
            self.external_file_range_update(i, position as u16, count as u16);
        }
        Ok(out)
    }
}

pub(super) fn command_sfi(c: &Command) -> Result<u8> {
    match c.ins {
        0xb0 | 0xd6 if c.p1 & 0x80 == 0 => Ok(0),
        0xb0 | 0xd6 if (0x81..=0x9e).contains(&c.p1) => Ok(c.p1 & 31),
        0x32 if c.p2 == 0 && (c.p1 == 0 || (0x81..=0x9e).contains(&c.p1)) => Ok(c.p1 & 31),
        0xb2 | 0xdc | 0xa2 if c.p2 >> 3 != 31 => Ok(c.p2 >> 3),
        _ => Err(Sw::PARAM),
    }
}

pub(super) fn binary_offset(command: &Command, sfi: u8) -> u16 {
    u16::from_be_bytes([if sfi == 0 { command.p1 } else { 0 }, command.p2])
}

/// Transfer data for an already authorized EF. Compact T=0 scripts use absent Le to read to EOF.
pub(super) fn transfer_file(
    image: &mut InstalledProfile,
    ch: &Channel,
    fid: u16,
    c: &Command,
    transport: ApduTransport,
) -> Result<(Vec<u8>, usize, Option<usize>)> {
    let binary = matches!(c.ins, 0xb0 | 0xd6);
    let write = matches!(c.ins, 0xd6 | 0xdc);
    let count = if write { Some(c.data.len()) } else { c.le };
    let sfi = command_sfi(c)?;
    let descriptor = &image
        .entry(&ch.directory, fid)
        .ok_or(Sw::NOT_FOUND)?
        .descriptor;
    let bytes = image.content(&ch.directory, fid).ok_or(Sw::DATA)?;
    let structure = descriptor.first().ok_or(Sw::DATA)? & 7;
    let mut record = if sfi == 0 { ch.record } else { None };
    let mut rotate = false;
    let range = if binary {
        if structure != 1 || descriptor[0] & 0x3f == 0x39 {
            return Err(Sw(0x6981));
        }
        let start = usize::from(binary_offset(c, sfi));
        if start >= bytes.len() {
            return Err(Sw(0x6b00));
        }
        let end = start + count.unwrap_or(bytes.len() - start);
        if end > bytes.len() {
            if write {
                return Err(Sw::LENGTH);
            }
            if transport == ApduTransport::T0 && !c.sim_length_query() {
                return Err(Sw::correct_length(bytes.len() - start));
            }
        }
        start..end.min(bytes.len())
    } else {
        if !matches!(structure, 2 | 6) {
            return Err(Sw(0x6981));
        }
        let field = descriptor.get(2..4).ok_or(Sw::DATA)?;
        let size = usize::from(u16::from_be_bytes([field[0], field[1]]));
        if size == 0 || !bytes.len().is_multiple_of(size) {
            return Err(Sw::DATA);
        }
        let count = count.unwrap_or(size);
        if write && count != size {
            return Err(Sw::LENGTH);
        }
        if !write {
            let wrong_length = match transport {
                // TS 51.017 §6.6.2.5 requires a complete SIM record.
                // P3=00 can query the length (TS 51.011 §9.1 case 2b).
                ApduTransport::T0 if c.cla == 0xa0 => count != size && !c.sim_length_query(),
                ApduTransport::T0 => count > size,
                ApduTransport::T1 { .. } => {
                    let maximum = if c.extended { 65_536 } else { 256 };
                    count != size && count != maximum
                }
            };
            if wrong_length {
                return Err(Sw(0x6c00 | (size & 255) as u16));
            }
        }
        let total = bytes.len() / size;
        if total > 254 {
            return Err(Sw::DATA);
        }
        let mode = c.p2 & 7;
        rotate = write && structure == 6;
        if rotate && mode != 3 {
            // TS 51.017 §6.6.2.6: an unsupported cyclic update mode is a P2 error.
            return Err(if c.cla == 0xa0 { Sw::PARAM } else { Sw(0x6981) });
        }
        // TS 51.017 §§6.6.2.5–6: P1 is insignificant for a relative SIM access.
        let number = if c.cla == 0xa0 && matches!(mode, 2 | 3) {
            0
        } else {
            c.p1
        };
        let index = match (mode, number) {
            (4, 0) => record.ok_or(Sw(0x6a83))?,
            (4, n) => usize::from(n) - 1,
            (2, 0) => match record {
                Some(n) if n + 1 == total && structure == 6 => 0,
                Some(n) => n + 1,
                None => 0,
            },
            (3, 0) if rotate => 0,
            (3, 0) => match record {
                Some(0) if structure == 2 => return Err(Sw(0x6a83)),
                Some(n) if n > 0 => n - 1,
                _ => total.checked_sub(1).ok_or(Sw(0x6a83))?,
            },
            _ => return Err(Sw::PARAM),
        };
        if index >= total {
            return Err(Sw(0x6a83));
        }
        if mode != 4 {
            record = Some(index);
        }
        index * size..(index + 1) * size
    };
    let start = range.start;
    let out = if write {
        if binary
            && !vesta_profile::MenuTitle::update_fits(
                image.file_tree(),
                &ch.directory,
                fid,
                range.clone(),
                c.data,
                &image.applets,
            )
        {
            return Err(Sw(0x6a84));
        }
        let target = image.contents_mut(&ch.directory, fid).ok_or(Sw::DATA)?;
        if rotate {
            target.rotate_right(c.data.len());
        }
        target[range].copy_from_slice(c.data);
        vec![]
    } else {
        bytes[range].to_vec()
    };
    Ok((out, start, record))
}

// TS 102 221 §8.8. A linked file has the same physical identity as its source.
pub(super) fn check_sharing(
    channels: &[Option<Channel>],
    origin: usize,
    image: &InstalledProfile,
    path: &[u8],
    fid: Option<u16>,
) -> Result<()> {
    check_tree_sharing(channels, Some(origin), image.file_tree(), path, fid)
}

pub(super) fn adf_released(
    channels: &[Option<Channel>],
    origin: Option<usize>,
    busy_ecat_aid: Option<&[u8]>,
    adf: &vesta_profile::Directory,
) -> bool {
    busy_ecat_aid != Some(adf.application.as_slice())
        && other_file_channels(channels, origin)
            .all(|ch| ch.aid != adf.application && !ch.directory.starts_with(&adf.path))
}

fn other_file_channels(
    channels: &[Option<Channel>],
    origin: Option<usize>,
) -> impl Iterator<Item = &Channel> {
    channels.iter().enumerate().filter_map(move |(i, channel)| {
        channel.as_ref().filter(|ch| {
            Some(i) != origin
                && ch.platform.is_none()
                && ch.ara.is_none()
                && ch.domain.is_none()
                && ch.applet.is_none()
        })
    })
}

pub(super) fn check_tree_sharing(
    channels: &[Option<Channel>],
    origin: Option<usize>,
    image: ProfileFiles<'_>,
    path: &[u8],
    fid: Option<u16>,
) -> Result<()> {
    if let Some(other) = other_file_channels(channels, origin)
        .find(|ch| !image.selections_can_share(path, fid, &ch.directory, ch.fid))
    {
        log::debug!("File sharing denied channel={origin:?} directory={path:02X?} fid={fid:04X?} conflicting_directory={:02X?} conflicting_fid={:04X?}", other.directory, other.fid);
        return Err(Sw::CONDITIONS);
    }
    Ok(())
}

/// Resolve the address before requiring a Profile. The platform MF remains
/// selectable even when no Profile is enabled (SGP.22 §3.4.3).
pub(super) fn selected_profile_file<'a>(
    profiles: &'a mut [CardProfile],
    port: u8,
    ch: &Channel,
    sfi: u8,
) -> Result<(&'a mut CardProfile, u16)> {
    let profile = profiles.iter_mut().find(|p| p.enabled_on(port));
    let fid = selected_fid(profile.as_ref().map(|p| &p.image), ch, sfi)?;
    Ok((profile.ok_or(Sw::NOT_FOUND)?, fid))
}

pub(super) fn selected_fid(image: Option<&InstalledProfile>, ch: &Channel, sfi: u8) -> Result<u16> {
    match sfi {
        0 => ch.fid.ok_or_else(|| {
            log::debug!(
                "File addressing failed: no current EF in directory={:02X?}",
                ch.directory
            );
            Sw(0x6986)
        }),
        1..=30 => image
            .and_then(|image| image.file_by_sfi(&ch.directory, sfi))
            .map(|f| f.fid)
            .ok_or_else(|| {
                log::debug!(
                    "SFI={sfi} unresolved directory={:02X?} active_profile={}",
                    ch.directory,
                    image.is_some()
                );
                Sw::NOT_FOUND
            }),
        _ => Err(Sw::PARAM),
    }
}

impl Channel {
    pub(super) fn check_file_access(
        &self,
        image: &InstalledProfile,
        directory: &[u8],
        file: &vesta_profile::InstalledFile,
        pins: Option<&pin::PinSet>,
        c: &Command,
        mask: u8,
    ) -> Result<()> {
        let tree = image.file_tree();
        log::trace!("EF access directory={directory:02X?} fid={:04X} life_cycle={:02X} ins={:02X} mask={mask:02X}", file.fid, file.life_cycle, c.ins);
        if file.is_terminated() || tree.file_in_terminated_subtree(directory, file) {
            log::debug!("EF access denied: file or ancestor terminated");
            return Err(Sw(0x6900));
        }
        let active = matches!(file.life_cycle, 5 | 7);
        let readable =
            active || matches!(file.life_cycle, 4 | 6) && file.accessible_when_deactivated;
        if !readable && c.ins != 0x44 {
            log::debug!(
                "EF access denied by life cycle: accessible_when_deactivated={}",
                file.accessible_when_deactivated
            );
            return Err(Sw(0x6984));
        }
        let se = pins.and_then(|pins| self.file_security.se(image, &self.aid, pins));
        log::trace!(
            "EF access rule reference={:02X?} security_environment={se:02X?}",
            file.arr
        );
        check_access_rule(
            tree,
            directory,
            tree.file_command_rule(directory, file, se, c.ins),
            pins,
            c,
            mask,
        )
    }
}

pub(super) fn check_access_rule(
    tree: ProfileFiles<'_>,
    path: &[u8],
    rule: Option<&[u8]>,
    pins: Option<&pin::PinSet>,
    command: &Command<'_>,
    mask: u8,
) -> Result<()> {
    let scope = tree.pin_scope_for_path(path);
    let Some((scope, rule)) = scope.zip(rule) else {
        log::debug!(
            "Access rule unavailable directory={path:02X?} pin_scope={scope:02X?} rule={rule:02X?}"
        );
        return Err(Sw(0x6982));
    };
    let header = [command.cla, command.ins, command.p1, command.p2];
    let allowed = vesta_profile::access::permits_command(rule, mask, header, |key| {
        // TS 51.011 §7.3 accepts a disabled CHV1. CHV2 requires a correct
        // presentation or unblock in the current GSM session.
        let allow_disabled = command.cla != 0xa0 || key != 0x81;
        let status = pins.and_then(|p| p.security_status(scope, key, allow_disabled));
        log::trace!("Access rule PIN key={key:02X} scope={scope:02X?} allow_disabled={allow_disabled} satisfied={status:?}");
        status
    });
    log::trace!("Access rule decision allowed={allowed} header={header:02X?} mask={mask:02X} directory={path:02X?} rule={rule:02X?}");
    allowed.then_some(()).ok_or(Sw(0x6982))
}

/// TS 102 221 §11.1.1.2 permits omitting the MF identifier with no response data.
pub(super) fn selects_mf(cmd: &Command<'_>) -> bool {
    matches!(
        (cmd.p1, cmd.p2, cmd.data),
        (0, _, [0x3f, 0]) | (0, 0x0c, [])
    )
}

pub(super) fn resolve(
    image: &InstalledProfile,
    ch: &Channel,
    mode: u8,
    selector: &[u8],
) -> Result<(Vec<u8>, Option<u16>)> {
    let tree = image.file_tree();
    let current = ch.directory.as_slice();
    let parent = || current.get(..current.len().checked_sub(2)?);
    let active = || {
        image
            .adf(&ch.aid)
            .map(|d| (d.path.clone(), None))
            .ok_or(Sw::NOT_FOUND)
    };
    let child = |base: &[u8], id: [u8; 2], df_only: bool| {
        let path = [base, &id].concat();
        if image.directory(&path).is_some_and(|d| !d.is_application()) {
            return Some((path, None));
        }
        let fid = u16::from_be_bytes(id);
        if !df_only && image.entry(base, fid).is_some() {
            return Some((base.to_vec(), Some(fid)));
        }
        log::trace!(
            "File path component missing parent={base:02X?} fid={fid:04X} df_only={df_only}"
        );
        None
    };
    match (mode, selector) {
        (3, []) => Ok((parent().ok_or(Sw::NOT_FOUND)?.to_vec(), None)),
        (0, [0x7f, 0xff]) => active(),
        (0 | 1, [hi, lo]) => {
            let id = [*hi, *lo];
            let blocked = tree.is_directory_terminated(current);
            if !blocked {
                if let Some(found) = child(current, id, mode == 1) {
                    return Ok(found);
                }
            }
            let missing = if blocked { Sw(0x6900) } else { Sw::NOT_FOUND };
            if mode == 0 {
                let base = parent().ok_or(missing)?;
                if tree.is_directory_terminated(base) {
                    return Err(Sw(0x6900));
                }
                if base.ends_with(&id) && image.directory(base).is_some_and(|d| !d.is_application())
                {
                    return Ok((base.to_vec(), None));
                }
                return child(base, id, true).ok_or(missing);
            }
            Err(missing)
        }
        (8 | 9, path) if !path.is_empty() && path.len().is_multiple_of(2) => {
            let mut base = if mode == 8 { vec![] } else { current.to_vec() };
            let mut ids = path.as_chunks::<2>().0.iter().peekable();
            while let Some(raw) = ids.next() {
                if tree.is_directory_terminated(&base) {
                    return Err(Sw(0x6900));
                }
                let id = *raw;
                if id == [0x3f, 0] {
                    return Err(Sw::NOT_FOUND);
                }
                let (dir, fid) = if id == [0x7f, 0xff] {
                    if mode != 8 || !base.is_empty() {
                        return Err(Sw::NOT_FOUND);
                    }
                    active()?
                } else {
                    child(&base, id, ids.peek().is_some()).ok_or(Sw::NOT_FOUND)?
                };
                if ids.peek().is_none() {
                    return Ok((dir, fid));
                }
                base = dir;
            }
            Err(Sw::NOT_FOUND)
        }
        (0 | 1 | 3 | 8 | 9, _) => Err(Sw::LENGTH),
        _ => Err(Sw::PARAM),
    }
}
