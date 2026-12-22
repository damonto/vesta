//! Classic SIM service table and file lifecycle (TS 51.011 §§10.3.7, 11.2.1).
use crate::{InstalledProfile, ProfileFiles, Result};

pub const DF_GSM: &[u8] = &[0x7f, 0x20];
pub const DF_TELECOM: &[u8] = &[0x7f, 0x10];

impl ProfileFiles<'_> {
    /// Whether this Profile exposes a live classic DF.GSM.
    pub fn has_gsm_directory(self) -> bool {
        self.directory(DF_GSM)
            .is_some_and(|df| !df.is_application())
            && !self.is_directory_terminated(DF_GSM)
    }

    fn active_gsm_file(self, path: &[u8], fid: u16) -> bool {
        self.entry(path, fid).is_some_and(|f| {
            matches!(f.life_cycle, 5 | 7) && !self.file_in_terminated_subtree(path, f)
        })
    }

    /// Each service requires both its allocation and activation bits.
    pub fn gsm_service(self, number: u8) -> bool {
        let Some(index) = number.checked_sub(1).map(usize::from) else {
            return false;
        };
        let mask = 3 << (2 * (index % 4));
        self.has_gsm_directory()
            && self.active_gsm_file(DF_GSM, 0x6f38)
            && self
                .content(DF_GSM, 0x6f38)
                .and_then(|sst| sst.get(index / 4))
                .is_some_and(|b| b & mask == mask)
    }

    pub fn gsm_bdn_enabled(self) -> bool {
        self.gsm_service(31) && self.active_gsm_file(DF_TELECOM, 0x6f4d)
    }

    /// A BDN-enabled SIM requires the terminal's Call Control capability
    /// before rehabilitating EF.IMSI or EF.LOCI.
    pub fn allows_gsm_rehabilitation(self, path: &[u8], fid: u16, terminal: &[u8]) -> bool {
        !matches!(fid, 0x6f07 | 0x6f7e)
            || terminal.get(1).is_some_and(|b| b & 2 != 0)
            || self.directory_id(path) != self.directory_id(DF_GSM)
            || !self.gsm_bdn_enabled()
    }
}

impl InstalledProfile {
    /// Returns true once the FDN/BDN procedure has run for this GSM session.
    pub fn invalidate_gsm_identity(&mut self) -> Result<bool> {
        let files = self.file_tree();
        let fdn = files.gsm_service(3)
            && (!files.gsm_service(2) || !files.active_gsm_file(DF_TELECOM, 0x6f3a));
        if !fdn && !files.gsm_bdn_enabled() {
            return Ok(false);
        }
        for fid in [0x6f07, 0x6f7e] {
            if self.file_tree().active_gsm_file(DF_GSM, fid) {
                self.set_active(DF_GSM, fid, false)?;
            }
        }
        Ok(true)
    }
}
