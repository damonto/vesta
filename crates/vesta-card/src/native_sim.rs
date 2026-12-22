//! GSM file and CHV commands on a Profile that provides a native DF.GSM (TS 51.011 §9).
use super::*;

impl Card {
    pub(super) fn apply_gsm_dialling_restrictions(&mut self) -> Result<()> {
        if !self.port.gsm_files_invalidated {
            if let Some(profile) = self
                .profiles
                .iter_mut()
                .find(|p| p.enabled_on(self.port.number))
            {
                self.port.gsm_files_invalidated = profile
                    .image
                    .invalidate_gsm_identity()
                    .map_err(|_| Sw::DATA)?;
            }
        }
        Ok(())
    }

    /// TS 51.011 §11.6.15 applies SST service 29 to the classic interface.
    pub(super) fn can_offer_proactive(&self, cla: u8) -> bool {
        // SGP.22 §5.7.19 requires the reset notification after deletion.
        if self.port.terminal_profile.is_empty() && !self.port.reset_requested {
            return false;
        }
        if cla != 0xa0 || !self.gsm_selected() {
            return true;
        }
        self.active_profile().is_none_or(|p| {
            let tree = p.image.file_tree();
            !tree.has_gsm_directory() || tree.gsm_service(29)
        })
    }

    pub(super) fn gsm_selected(&self) -> bool {
        self.port.channels[0]
            .as_ref()
            .is_some_and(Channel::gsm_application_selected)
            || self.has_native_sim()
    }

    pub(super) fn has_native_sim(&self) -> bool {
        self.port.channels[0].as_ref().is_some_and(|ch| {
            ch.aid.is_empty()
                && ch.platform.is_none()
                && ch.applet.is_none()
                && ch.ara.is_none()
                && ch.domain.is_none()
        }) && self
            .active_profile()
            .is_some_and(|p| p.image.file_tree().has_gsm_directory())
    }

    /// Status for a failed host transaction during an APDU exchange.
    pub fn storage_failure_status(&self, command: &[u8]) -> Sw {
        match command {
            [0xa0, ins, ..] if self.has_native_sim() => match ins {
                // TS 51.011 table 11 has no memory status for SLEEP.
                0xfa => Sw(0x6f00),
                _ => Sw(0x9240),
            },
            _ => Sw(0x6581),
        }
    }

    pub(super) fn native_sim_command(
        &mut self,
        c: &Command,
        rsp: &mut impl CardBackend,
    ) -> Result<Vec<u8>> {
        if c.extended {
            return Err(Sw::LENGTH);
        }
        let image = &self.active_profile().ok_or(Sw::CONDITIONS)?.image;
        let ch = self.port.channels[0].as_ref().ok_or(Sw::CONDITIONS)?;
        // Another logical channel can terminate the DF while this SIM selection is live.
        // SELECT can leave that directory. Phase-1 SLEEP never accesses it (§9.2.17).
        if !matches!(c.ins, 0xa4 | 0xfa) && image.file_tree().is_directory_terminated(&ch.directory)
        {
            return Err(Sw(0x6900));
        }
        match c.ins {
            0xa4 => {
                params(c.p1 == 0 && c.p2 == 0)?;
                length(c.data.len() == 2)?;
                let (path, fid) = if let Some(file) = self.addressed_factory_file(ch, c) {
                    (Vec::new(), Some(file.fid()))
                } else if c.data == [0x3f, 0] {
                    (Vec::new(), None)
                } else {
                    files::resolve(image, ch, 0, c.data)?
                };
                // Check representability before committing the selection.
                let response = self.sim_file_status(&path, fid)?;
                self.select(0, &Command { p2: 0x0c, ..*c })?;
                Ok(response)
            }
            0xf2 => {
                params(c.p1 == 0 && c.p2 == 0)?;
                length(c.data.is_empty() && c.le.is_some())?;
                self.sim_file_status(&ch.directory, None)
            }
            0xb0 | 0xd6 | 0xb2 | 0xdc => {
                params(if matches!(c.ins, 0xb0 | 0xd6) {
                    c.p1 & 0x80 == 0
                } else {
                    matches!(c.p2, 2..=4)
                })?;
                self.file_command(0, c, rsp)
            }
            0x20 | 0x24 | 0x26 | 0x28 | 0x2c => {
                params(c.p1 == 0)?;
                let reference = match (c.ins, c.p2) {
                    (0x2c, 0) => 1,
                    (0x20 | 0x24 | 0x26 | 0x28, 1) => 1,
                    (0x20 | 0x24 | 0x2c, 2) => 0x81,
                    _ => return Err(Sw::PARAM),
                };
                length(
                    c.le.is_none()
                        && c.data.len() == if matches!(c.ins, 0x24 | 0x2c) { 16 } else { 8 },
                )?;
                // TS 51.011 §11.3.3 requires service 1 only for disabling CHV1.
                if c.ins == 0x26 && !image.file_tree().gsm_service(1) {
                    return Err(Sw(0x9804));
                }
                self.pin_command(
                    0,
                    &Command {
                        p2: reference,
                        ..*c
                    },
                )
                .map_err(|sw| if sw == Sw::DATA { Sw(0x6f00) } else { sw })
            }
            0x04 | 0x44 => {
                params(c.p1 == 0 && c.p2 == 0)?;
                self.activate_file(0, c)
            }
            0xa2 => self.record_operation(0, c),
            0x32 => {
                params(c.p1 == 0 && c.p2 == 0)?;
                length(c.data.len() == 3)?;
                self.record_operation(0, c)
            }
            0x88 => self.run_gsm_algorithm(c, rsp),
            0xfa => {
                params(c.p1 == 0 && c.p2 == 0)?;
                length(c.data.is_empty() && (c.le.is_none() || c.t0_case_one(self.transport)))?;
                Ok(Vec::new())
            }
            _ => Err(Sw(0x6d00)),
        }
    }

    fn run_gsm_algorithm(&self, c: &Command, rsp: &mut impl CardBackend) -> Result<Vec<u8>> {
        params(c.p1 == 0 && c.p2 == 0)?;
        length(c.data.len() == 16 && (self.transport == ApduTransport::T0 || c.le.is_some()))?;
        let ch = self.port.channels[0].as_ref().ok_or(Sw::CONDITIONS)?;
        let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
        let tree = profile.image.file_tree();
        if ch.directory != vesta_profile::gsm_files::DF_GSM {
            return Err(Sw(0x9408));
        }
        let denied = Sw(0x9804);
        let df = tree.directory(&ch.directory).ok_or(denied)?;
        let scope = tree.pin_scope_for_path(&ch.directory).ok_or(denied)?;
        let iccid = profile.wire_iccid();
        if !df.is_provisioned()
            || !matches!(df.life_cycle, 5 | 7)
            || !self
                .pin_sets
                .iter()
                .any(|pins| pins.iccid == iccid && pins.permits(scope, 1))
        {
            return Err(denied);
        }
        let aid = rsp.classic_sim_aka_aid(&iccid)?.ok_or(denied)?;
        let adf = tree
            .adf(&aid)
            .filter(|adf| {
                aid.starts_with(vesta_profile::IMSI_USIM_PREFIX)
                    && adf.is_provisioned()
                    && matches!(adf.life_cycle, 5 | 7)
                    && !tree.is_directory_terminated(&adf.path)
            })
            .ok_or(denied)?;
        if !crate::pairing::permits(&profile.image, &aid, &self.port.pairing_identities) {
            return Err(denied);
        }
        naa::verify_application_pin(profile, adf, &self.pin_sets)?;
        files::check_sharing(
            self.port.channels.file_contexts(),
            0,
            &profile.image,
            &adf.path,
            None,
        )?;
        let mut request = [16; 17];
        request[1..].copy_from_slice(c.data);
        let response = rsp
            .authenticate_naa(profile, &aid, 0x80, &request)
            .map_err(|sw| match sw.0 {
                0x6a81 | 0x9864 | 0x6985 => denied,
                _ => sw,
            })?;
        let response = zeroize::Zeroizing::new(response);
        let (sres, rest) = response
            .strip_prefix(&[4])
            .and_then(|b| b.split_first_chunk::<4>())
            .ok_or(Sw::DATA)?;
        let kc = rest
            .strip_prefix(&[8])
            .and_then(|b| <&[u8; 8]>::try_from(b).ok())
            .ok_or(Sw::DATA)?;
        Ok([sres.as_slice(), kc.as_slice()].concat())
    }

    pub(super) fn sim_file_status(&self, path: &[u8], fid: Option<u16>) -> Result<Vec<u8>> {
        let p = self.active_profile().ok_or(Sw::NOT_FOUND)?;
        let tree = p.image.file_tree();
        let pins = self.pin_sets.iter().find(|s| s.iccid == p.wire_iccid());
        if let Some(file) = fid
            .filter(|_| path.is_empty())
            .and_then(|id| self.factory_file(id))
        {
            let mut out = vec![0; 15];
            out[2..4].copy_from_slice(&(file.value().len() as u16).to_be_bytes());
            out[4..6].copy_from_slice(&file.fid().to_be_bytes());
            out[6] = 4;
            // The platform permits reading. Its file contents and lifecycle are immutable.
            out[8..13].copy_from_slice(&[0x0f, 0xf0, 0xff, 1, 2]);
            return Ok(out);
        }
        let se = self.port.channels[0]
            .as_ref()
            .and_then(|ch| pins.and_then(|pins| ch.file_security.se(&p.image, &ch.aid, pins)));
        self.file_control_state(Some(tree), None)
            .classic_template(tree, path, fid, se)
    }
}

fn params(valid: bool) -> Result<()> {
    valid.then_some(()).ok_or(Sw::PARAM)
}
fn length(valid: bool) -> Result<()> {
    valid.then_some(()).ok_or(Sw::LENGTH)
}

/// TS 51.011 §9.4, table 11. The classic Toolkit interface has no
/// specific status for unavailable services or invalid envelope contents.
pub(super) fn toolkit_status(sw: Sw) -> Sw {
    match sw {
        Sw::PARAM => Sw(0x6b00),
        Sw::DATA | Sw::CONDITIONS | Sw(0x6a81) => Sw(0x6f00),
        other => other,
    }
}

pub(super) fn status(sw: Sw) -> Sw {
    Sw(match sw.0 {
        0x6a82 => 0x9404,
        0x6986 => 0x9400,
        0x6981 => 0x9408,
        // TS 51.011 §9.4.6 note 2 reserves 9402 for an out-of-range record.
        // A transparent EF offset outside the file remains 6B00 (TS 51.017 §6.6.2.3).
        0x6a83 => 0x9402,
        0x6a86 => 0x6b00,
        0x6984 | 0x6900 => 0x9810,
        0x6982 | 0x63c1..=0x63cf => 0x9804,
        0x6983 | 0x63c0 => 0x9840,
        0x6a88 => 0x9802,
        0x6985 => 0x9808,
        0x6c00..=0x6cff => 0x6700,
        status => status,
    })
}
