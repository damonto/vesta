//! Network access application session checks and CSIM equipment identification.
use super::{files, pin::PinSet, ApduTransport, Card, CardProfile, Channel, Command, Result, Sw};
use alloc::{vec, vec::Vec};
use vesta_profile::Directory;

mod authentication;
mod bcmcs;
pub(super) use authentication::AuthenticationBlocks;
mod cave;
pub(super) use cave::CsimSession;
mod cdma_sms;
pub use cdma_sms::CdmaSmsDownload;
mod fields;
mod ip_profile;
mod packet_data;
pub use packet_data::{CsimPacketData, CsimPacketKey};
mod programming;

pub(super) use vesta_profile::ISIM_PREFIX;
pub(super) const CSIM: &[u8] = &[0xa0, 0, 0, 3, 0x43, 0x10, 2];

/// TS 31.102 §7.5 gates both the native calculator and the TS 31.130 callback.
pub fn suci_service_table<'a>(
    image: &'a vesta_profile::InstalledProfile,
    aid: &[u8],
    context: u8,
) -> Result<&'a [u8]> {
    let table = image
        .application_content(aid, 0x6f38)
        .ok_or(Sw::CONDITIONS)?;
    let available = |service| has_service(Some(table), service);
    if !available(124)
        || !available(125)
        || context == 2 && !available(142)
        || aid.starts_with(vesta_profile::NON_IMSI_USIM_PREFIX) && !available(130)
    {
        return Err(Sw::CONDITIONS);
    }
    // TS 33.501 §S.3.2 step 3 permits both IMSI and NAI subscriptions for NSWO.
    if !matches!(context, 1 | 2) {
        return Err(Sw(0x6a81));
    }
    Ok(table)
}

pub(super) fn verified_adf<'a>(
    profile: &'a CardProfile,
    channel: &Channel,
    pin_sets: &[PinSet],
) -> Result<&'a Directory> {
    let aid = &channel.aid;
    let adf = profile
        .image
        .adf(aid)
        .filter(|adf| adf.is_provisioned() && channel.directory.starts_with(&adf.path))
        .ok_or(Sw::CONDITIONS)?;
    verify_application_pin(profile, adf, pin_sets)?;
    Ok(adf)
}

pub(super) fn verify_application_pin(
    profile: &CardProfile,
    adf: &Directory,
    pin_sets: &[PinSet],
) -> Result<()> {
    let reference = adf
        .references
        .iter()
        .copied()
        .find(|k| (1..=8).contains(k))
        .ok_or(Sw(0x6982))?;
    if !pin_sets
        .iter()
        .find(|p| p.iccid == profile.wire_iccid())
        .is_some_and(|pins| pins.permits(&adf.application, reference))
    {
        return Err(Sw(0x6982));
    }
    Ok(())
}

pub(super) fn has_service(table: Option<&[u8]>, service: usize) -> bool {
    let Some(bit) = service.checked_sub(1) else {
        return false;
    };
    table
        .and_then(|t| t.get(bit / 8))
        .is_some_and(|b| b & (1 << (bit % 8)) != 0)
}

pub(super) fn require_csim_service(
    profile: &CardProfile,
    aid: &[u8],
    service: usize,
) -> Result<()> {
    if has_service(profile.image.application_content(aid, 0x6f32), service) {
        Ok(())
    } else {
        Err(Sw(0x6a81))
    }
}

struct StagedKey<const N: usize> {
    revision: u8,
    value: zeroize::Zeroizing<[u8; N]>,
}

/// Volatile programming state for a single CSIM (C.S0016-D §3.2).
pub(super) struct ProgrammingSession {
    pub(super) aid: Vec<u8>,
    network: Option<programming::NetworkSession>,
    spc: programming::ServiceProgrammingCode,
    staged: Vec<programming::Change>,
    radio: Option<programming::RadioNam>,
    roaming: Option<programming::SegmentedDownload>,
    system_tag: Option<programming::SegmentedDownload>,
    zones: programming::ZoneUpdates,
    zone_pages: programming::ZonePages,
    mms: programming::MmsUpdates,
    mmss_lists: Vec<programming::ListDownload>,
    agreement: Option<programming::Agreement>,
    staged_a_key: Option<StagedKey<8>>,
    staged_root_key: Option<StagedKey<16>>,
    staged_ehrpd_key: Option<StagedKey<16>>,
    ehrpd_operator: Option<(programming::KeySource, zeroize::Zeroizing<[u8; 17]>)>,
    service_keys: programming::ServiceKeys,
    packet_updates: Vec<programming::PacketUpdate>,
    secure_mode: Option<programming::SecureMode>,
    pending_ssd: Option<cave::Candidate>,
    staged_ssd: Option<zeroize::Zeroizing<[u8; 16]>>,
}

pub(super) struct NamLockUpdate {
    pub(super) data: Vec<u8>,
    pub(super) session: Option<ProgrammingSession>,
    pub(super) file_id: usize,
}

impl ProgrammingSession {
    fn new(
        aid: Vec<u8>,
        image: &vesta_profile::InstalledProfile,
        path: &[u8],
        network: Option<programming::NetworkSession>,
    ) -> Self {
        Self {
            aid,
            network,
            staged: Vec::new(),
            radio: None,
            roaming: None,
            system_tag: None,
            zones: programming::ZoneUpdates::default(),
            zone_pages: programming::ZonePages::default(),
            mms: programming::MmsUpdates::default(),
            mmss_lists: Vec::new(),
            agreement: None,
            staged_a_key: None,
            staged_root_key: None,
            staged_ehrpd_key: None,
            ehrpd_operator: None,
            service_keys: programming::ServiceKeys::default(),
            packet_updates: Vec::new(),
            secure_mode: None,
            pending_ssd: None,
            staged_ssd: None,
            spc: programming::ServiceProgrammingCode::new(image, path),
        }
    }

    pub(super) fn retain_query_channels(&mut self, channels: &[Option<Channel>]) {
        self.zone_pages.retain_selected(channels, &self.aid);
        if let Some(mode) = &mut self.secure_mode {
            mode.retain_selected(channels, &self.aid);
        }
    }
}

impl super::PortSession {
    pub(super) fn revoke_otapa_consent(&mut self, file: usize) {
        self.csim_programming.retain(|s| {
            !s.network
                .as_ref()
                .is_some_and(|network| network.consent_file == file)
        });
    }

    pub(super) fn replace_csim_programming(
        &mut self,
        image: &vesta_profile::InstalledProfile,
        lock_file: usize,
        session: Option<ProgrammingSession>,
    ) {
        // All ADFs sharing EF.NAMLOCK observe the same OTA mode transition.
        self.csim_programming.retain(|s| {
            image
                .adf(&s.aid)
                .and_then(|d| image.content_id(&d.path, programming::EF_NAMLOCK))
                .is_some_and(|id| id != lock_file)
        });
        self.csim_programming.extend(session);
    }
}

/// C.S0065-C §5.2.21. Terminal UPDATE BINARY supplies OTA_MODE and the
/// upper bits. The CSIM owns the permanent and current NAM lock bits.
pub(super) fn terminal_nam_lock_update(
    image: &vesta_profile::InstalledProfile,
    ch: &Channel,
    fid: u16,
    command: &Command,
) -> Option<NamLockUpdate> {
    if command.ins != 0xd6 || command.p2 != 0 || (command.p1 != 0 && command.p1 & 0x80 == 0) {
        return None;
    }
    let first = *command.data.first()?;
    let file_id = image.content_id(&ch.directory, fid)?;
    // A GFM link can address this EF under another directory or FID.
    let mut owners = image
        .directories()
        .filter(|adf| {
            adf.is_application()
                && adf.is_provisioned()
                && adf.application.starts_with(CSIM)
                && image.content_id(&adf.path, programming::EF_NAMLOCK) == Some(file_id)
        })
        .peekable();
    owners.peek()?;
    let old = *image.content(&ch.directory, fid)?.first()?;
    // User-initiated programming clears the current lock while retaining
    // the permanent setting. A network-initiated update preserves both.
    let user = first & 4 == 0;
    let mut data = command.data.to_vec();
    data[0] = (first & !3) | (old & if user { 2 } else { 3 });
    // Only the selected CSIM can acquire the session through a shared EF.
    let session = owners
        .find(|adf| user && adf.application == ch.aid)
        .map(|adf| ProgrammingSession::new(ch.aid.clone(), image, &adf.path, None));
    Some(NamLockUpdate {
        data,
        session,
        file_id,
    })
}

impl CardProfile {
    /// C.S0065-C §§5.2.39 and 7.1.1.2. Terminal IP capabilities belong to
    /// the current CSIM initialization and are supplied again by the ME.
    pub(super) fn initialize_csim(&mut self, path: &[u8]) {
        const ME_3GPD_OPC: u16 = 0x6f48;
        let tree = self.image.file_tree();
        let Some(file) = tree.entry(path, ME_3GPD_OPC) else {
            return;
        };
        if !matches!(file.life_cycle, 5 | 7)
            || !matches!(file.descriptor.as_slice(), [d, _] if d & 0x3f == 1)
            || tree.file_in_terminated_subtree(path, file)
            || !matches!(tree.content(path, ME_3GPD_OPC), Some([caps]) if *caps != 0)
        {
            return;
        }
        if let Some([caps]) = self.image.contents_mut(path, ME_3GPD_OPC) {
            *caps = 0;
        }
    }
}

impl Card {
    /// C.S0065-C §§9.4.1.4 and 9.4.7; C.S0023-C §§4.11–4.12.
    pub(super) fn csim_aka_command(
        &mut self,
        i: usize,
        c: &Command,
        rsp: &mut impl super::CardBackend,
    ) -> Result<Vec<u8>> {
        const KEYS: u16 = 0x6f6b;
        if c.p1 != 0 || !matches!((c.ins, c.p2), (0x88, 0x81 | 0x82) | (0x5c | 0x5e, 0)) {
            return Err(Sw::PARAM);
        }
        if c.ins == 0x5c {
            if !c.data.is_empty() || c.le.is_some() && !c.t0_case_one(self.transport) {
                return Err(Sw::LENGTH);
            }
        } else if (c.le.is_none() && self.transport != ApduTransport::T0)
            || (c.ins == 0x5e && c.data.len() != 4)
        {
            return Err(Sw::LENGTH);
        }
        let ch = self.port.channels[i].as_ref().ok_or(Sw::CONDITIONS)?;
        let profile = self
            .profiles
            .iter_mut()
            .find(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::CONDITIONS)?;
        let adf = verified_adf(profile, ch, &self.pin_sets)?;
        require_csim_service(profile, &ch.aid, 16)?;
        if c.p2 == 0x82 {
            // EF.3GCIK and CONFIRM_KEYS belong to 3G Access AKA (§5.2.70).
            return rsp.csim_wlan_aka(profile, &adf.application, c.data);
        }
        if c.ins == 0x5e {
            let mac_i = c.data.try_into().map_err(|_| Sw::LENGTH)?;
            let Some(config) = rsp.csim_uak(&profile.wire_iccid(), &adf.application)? else {
                return Ok(vec![0]);
            };
            let mac = programming::derivation::umac(&config.key, mac_i);
            return Ok([&[1][..], &mac].concat());
        }

        let image = &profile.image;
        let path = &adf.path;
        let file = image.entry(path, KEYS).ok_or(Sw::CONDITIONS)?;
        if image.file_tree().file_in_terminated_subtree(path, file)
            || !matches!(file.life_cycle, 5 | 7)
            || !matches!(file.descriptor.as_slice(), [d, _] if d & 0x3f == 1)
            || image
                .content(path, KEYS)
                .is_none_or(|value| value.len() != 32)
        {
            return Err(Sw::CONDITIONS);
        }
        files::check_sharing(
            self.port.channels.file_contexts(),
            i,
            image,
            path,
            Some(KEYS),
        )?;
        if c.ins == 0x5c {
            let keys = ch.csim.access_keys.as_ref().ok_or(Sw::CONDITIONS)?;
            if let Some(uak) = &keys.uak {
                rsp.confirm_csim_uak(&profile.wire_iccid(), &adf.application, uak)?;
            }
            let path = path.clone();
            profile
                .image
                .contents_mut(&path, KEYS)
                .ok_or(Sw::CONDITIONS)?
                .copy_from_slice(&keys.ck_ik[..]);
            self.port.channels[i]
                .as_mut()
                .ok_or(Sw::CONDITIONS)?
                .csim
                .access_keys = None;
            return Ok(Vec::new());
        }

        // A new 3G Access AKA supersedes any previous unconfirmed keys for this CSIM.
        for ch in self.port.channels.iter_mut().flatten() {
            if ch.aid == adf.application {
                ch.csim.access_keys = None;
            }
        }
        let reply = rsp.csim_access_aka(profile, &adf.application, c.data)?;
        if let [0, data @ ..] = reply.as_slice() {
            let (pair, res) = data.split_first_chunk::<32>().ok_or(Sw::DATA)?;
            if !matches!(res, [n, value @ ..] if *n > 0 && usize::from(*n) == value.len()) {
                return Err(Sw::DATA);
            }
            let uak = match rsp.csim_uak(&profile.wire_iccid(), &adf.application)? {
                Some(config) => {
                    let rand = c.data.first_chunk().ok_or(Sw::LENGTH)?;
                    let root = rsp.csim_root_key(profile, &adf.application)?;
                    Some(programming::derivation::f11(&root, &config.family, rand))
                }
                None => None,
            };
            let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
            ch.csim.access_keys = Some(cave::AccessKeys {
                ck_ik: zeroize::Zeroizing::new(*pair),
                uak,
            });
        }
        Ok(reply)
    }

    /// 3GPP2 C.S0065-C §§5.2.24, 5.2.33 and 9.4.3.1.
    pub(super) fn store_equipment_id(&mut self, i: usize, c: &Command) -> Result<Vec<u8>> {
        const ESN_MEID_ME: u16 = 0x6f38;
        const USGIND: u16 = 0x6f42;
        let ch = self.port.channels[i].as_ref().ok_or(Sw::CONDITIONS)?;
        if !ch.aid.starts_with(CSIM) {
            return Err(Sw(0x6d00));
        }
        if c.p1 > 1 || c.p2 != 0 {
            return Err(Sw::PARAM);
        }
        let mut id: [u8; 8] = c.data.try_into().map_err(|_| Sw::LENGTH)?;
        if c.le.is_none() && self.transport != ApduTransport::T0 {
            return Err(Sw::LENGTH);
        }
        let length = if c.p1 == 0 { 4 } else { 7 };
        if id[0] & 15 != length {
            return Err(Sw::DATA);
        }
        // The command reserves the high nibble and the unused ESN octets.
        // EF.ESN_MEID_ME stores only the length and the actual identifier.
        id[0] = length;
        let end = 1 + usize::from(length);
        id[end..].fill(0);
        let profile = self
            .profiles
            .iter_mut()
            .find(|p| p.enabled_on(self.port.number))
            .ok_or(Sw::CONDITIONS)?;
        let adf = verified_adf(profile, ch, &self.pin_sets)?;
        if !matches!(adf.life_cycle, 5 | 7) {
            return Err(Sw::CONDITIONS);
        }
        let path = adf.path.clone();
        let tree = profile.image.file_tree();
        for fid in [ESN_MEID_ME, USGIND] {
            let file = tree.entry(&path, fid).ok_or(Sw::NOT_FOUND)?;
            if file.is_terminated() || tree.file_in_terminated_subtree(&path, file) {
                return Err(Sw(0x6900));
            }
            if !matches!(file.life_cycle, 5 | 7) {
                return Err(Sw(0x6984));
            }
            if !matches!(file.descriptor.first(), Some(d) if d & 0x3f == 1) {
                return Err(Sw(0x6981));
            }
            files::check_sharing(
                self.port.channels.file_contexts(),
                i,
                &profile.image,
                &path,
                Some(fid),
            )?;
        }
        let [usage] = tree.content(&path, USGIND).ok_or(Sw::DATA)? else {
            return Err(Sw::DATA);
        };
        let flags = (usage & if c.p1 == 0 { 1 } else { 3 }) << 4;
        let previous: &[u8; 8] = tree
            .content(&path, ESN_MEID_ME)
            .and_then(|v| v.try_into().ok())
            .ok_or(Sw::DATA)?;
        let changed = previous[..end] != id[..end];
        if previous != &id {
            profile
                .image
                .contents_mut(&path, ESN_MEID_ME)
                .ok_or(Sw::DATA)?
                .copy_from_slice(&id);
        }
        Ok(vec![flags | u8::from(changed)])
    }
}

#[cfg(test)]
mod service_table_tests {
    use super::has_service;

    #[test]
    fn service_numbers_are_one_based_and_limited_by_the_supplied_table() {
        let table = Some([0x80, 0x01].as_slice());
        assert!(!has_service(table, 0));
        assert!(!has_service(table, 1));
        assert!(has_service(table, 8));
        assert!(has_service(table, 9));
        assert!(!has_service(table, 17));
        assert!(!has_service(None, 9));
    }
}
