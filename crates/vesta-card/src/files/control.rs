//! File control templates for terminal, applet and installer sessions.
use super::*;

/// FCP encoding only borrows the PIN states and active BER-TLV transfers.
/// The GP installer can therefore edit the application registry independently.
pub(crate) struct FileControlState<'a> {
    pub(crate) factory_fids: &'static [u16],
    pub(crate) env_conditions: u8,
    pub(crate) pins: Option<&'a pin::PinSet>,
    pub(crate) channels: Option<&'a rfm::ChannelSlots>,
    pub(crate) busy_ecat_aid: Option<&'a [u8]>,
    pub(crate) released_channel: Option<usize>,
    /// Includes the current Profile's existing growth charge.
    pub(crate) file_growth_limit: u32,
}

impl FileControlState<'_> {
    pub(crate) fn classic_template(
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

    fn file_contexts(&self) -> &[crate::ChannelSlot] {
        self.channels.map_or(&[], rfm::ChannelSlots::file_contexts)
    }

    pub(super) fn template(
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

    pub(super) fn directory_fcp(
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
        let descriptor = file.descriptor;
        let bytes = image.content(path, fid).ok_or(Sw::DATA)?;
        let mut size = bytes.len();
        let mut out =
            if let vesta_profile::FileDescriptor::Record([kind, coding, hi, lo]) = descriptor {
                let n = usize::from(u16::from_be_bytes([hi, lo]));
                if n == 0 || !size.is_multiple_of(n) {
                    return Err(Sw::DATA);
                }
                let count = u8::try_from(size / n).map_err(|_| Sw::DATA)?;
                tlv(0x82, &[kind, coding, hi, lo, count])
            } else {
                tlv(0x82, &descriptor)
            };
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
    pub(super) factory_fids: &'static [u16],
    pub(super) env_conditions: u8,
    pub(super) file_growth_limit: u32,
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
