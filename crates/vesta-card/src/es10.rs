//! Assemble STORE DATA blocks and route ES10 requests.
use super::*;
use wire::{put as write_tlv, single as only};
const DATA: Sw = Sw::DATA;
pub(super) const CAT_BUSY: u8 = 5;

mod info;
mod list;
mod management;
pub(crate) use info::extended_resources;
pub use info::TreInfo;

pub(super) fn allowed_during_refresh(segment: &[u8], block: &[u8], case3: bool) -> bool {
    let mut tag = segment.iter().chain(block);
    match (tag.next(), tag.next()) {
        (Some(0xbf), Some(0x31 | 0x32)) => true,
        (Some(0xbf), Some(0x2d | 0x34) | None) => !case3,
        _ => false,
    }
}

impl Card {
    // Device-side LPA functions are negotiated per card session (SGP.22 §3.4.2).
    pub(super) fn require_lpa(&self, tag: u16) -> Result<()> {
        let required = match tag {
            0xbf3c | 0xbf3f | 0xbf45 => 4, // ES10a, LDSd
            0xbf20..=0xbf22
            | 0xbf28
            | 0xbf2b
            | 0xbf2e
            | 0xbf30
            | 0xbf36
            | 0xbf38
            | 0xbf41
            | 0xbf43
            | 0xbf44
            | 0xbf4b
            | 0xbf4d
            | 0xbf60
            | 0xbf62 => 2, // ES10b, LPDd
            0xbf29 | 0xbf2d | 0xbf31..=0xbf34 | 0xbf3e => 1, // ES10c, LUId
            _ => return Ok(()),
        };
        if self.port.lpa_capabilities & required == 0 {
            return Err(Sw::CONDITIONS);
        }
        Ok(())
    }

    pub(super) fn es10(&mut self, segment: &[u8], rsp: &mut impl RspBackend) -> Result<Vec<u8>> {
        if matches!(
            segment,
            [0xbf, 0x36, ..] | [0xa0..=0xa3, ..] | [0x86..=0x88, ..]
        ) {
            log::trace!("ES10 download segment bytes={}", segment.len());
            self.require_lpa(0xbf36)?;
            return rsp.exchange_download(
                segment,
                DownloadTerminal {
                    profile: &self.port.terminal_profile,
                    capability: self.port.capability_value(),
                    lpa_capabilities: self.port.lpa_capabilities,
                },
                self.free_nvm_bytes,
            );
        }
        let mut remaining = segment;
        let tag = wire::read_der_tag(&mut remaining)?;
        let value = wire::take_value(&mut remaining)?;
        if !remaining.is_empty() {
            return Err(DATA);
        }
        // SGP.22 §5.7.2 assigns 6A88 to an unrecognised command tag.
        let tag = tag.ok_or(Sw::UNKNOWN)?;
        log::trace!("ES10 command tag={tag:04X} value_bytes={}", value.len());
        if !RSP_V3 && matches!(tag, 0xbf44 | 0xbf45 | 0xbf4b | 0xbf4d | 0xbf60 | 0xbf62) {
            return Err(Sw::UNKNOWN);
        }
        self.require_lpa(tag)?;
        let data = match tag {
            0xbf3e if value == [0x5c, 1, 0x5a] => tlv(0x5a, &self.eid),
            0xbf20 | 0xbf22 if value.is_empty() => self.info(tag == 0xbf22)?,
            0xbf3c if value.is_empty() => self.addresses.encode(&self.verification_ids),
            0xbf3f => self.addresses.set_default(value, &self.verification_ids)?,
            // SGP.22 §5.7.1 requires one set bit. X.680 §22.6 permits unnamed
            // bits, and DER omits trailing zero bits for a named BIT STRING.
            0xbf42 => match only(value)? {
                (0x80, [unused, prefix @ .., last])
                    if last.is_power_of_two()
                        && last.trailing_zeros() == u32::from(*unused)
                        && prefix.iter().all(|&octet| octet == 0) =>
                {
                    tlv(0x80, &[1]) // notSupported
                }
                _ => return Err(DATA),
            },
            0xbf43 if value.is_empty() => return Ok(self.rat.as_der().to_vec()),
            0xbf43 | 0xbf3c | 0xbf3e | 0xbf20 | 0xbf22 => return Err(DATA),
            0xbf2d => self.profile_list(value, None)?,
            0xbf4b => return rsp.verify_device_change(self, value),
            0xbf44 => return rsp.load_rpm_package(self, value),
            0xbf31..=0xbf33 => self.manage_profile(tag, value)?,
            0xbf34 => {
                let response = self.memory_reset(value, rsp)?;
                if response <= 1 {
                    rsp.discard_session();
                }
                tlv(0x80, &[response])
            }
            0xbf29 => self.nickname(value)?,
            _ => return rsp.exchange(segment),
        };
        Ok(tlv(tag, &data))
    }

    fn profile_index(&self, tag: u16, id: &[u8]) -> Option<usize> {
        match tag {
            0x5a => self.profiles.by_iccid(id),
            0x4f => self.profiles.by_aid(id),
            _ => None,
        }
    }

    pub(super) fn store(
        &mut self,
        i: usize,
        c: &Command,
        rsp: &mut impl CardBackend,
    ) -> Result<Vec<u8>> {
        let change_pending = self.profile_change_pending();
        let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
        // Allow metadata queries and let mutations that contend for CAT return
        // their function-specific busy result. The tag may span two blocks.
        if change_pending && !es10::allowed_during_refresh(&ch.segment, c.data, c.p1 == 0x90) {
            ch.reset_store_blocks();
            return Err(Sw::CONDITIONS);
        }
        if ch.platform != Some(PlatformDomain::Isdr) {
            return Err(Sw::CONDITIONS);
        }
        // SGP.22 §5.7.2 and GP §11.1.3: STORE DATA requires an Lc and data.
        if c.data.is_empty() {
            ch.reset_store_blocks();
            return Err(Sw::LENGTH);
        }
        if c.p1 == 0x90 && c.p2 == 0 && c.le.is_none() && ch.segment.is_empty() {
            if self.mep_mode.dedicated_isdr() {
                return Err(Sw::CONDITIONS);
            }
            // SEP alternate case 3 command in SGP.22 sections 5.7.16–18.
            let (tag, value) = wire::single(c.data)?;
            if !(0xbf31..=0xbf33).contains(&tag) {
                return Err(Sw::PARAM);
            }
            self.require_lpa(tag)?;
            let reply = self.manage_profile(tag, value)?;
            return match wire::single(&reply)? {
                (0x80, [0]) => Ok(Vec::new()),
                (0x80, [1]) => Err(Sw::NOT_FOUND),
                (0x80, [es10::CAT_BUSY]) => Err(Sw(0x9300)),
                _ => Err(Sw::CONDITIONS),
            };
        }
        if !matches!(c.p1, 0x11 | 0x91) || c.p2 != ch.next_block {
            ch.reset_store_blocks();
            return Err(Sw::PARAM);
        }
        if ch.segment.len() + c.data.len() > MAX_SEGMENT {
            ch.reset_store_blocks();
            return Err(Sw(0x6a84));
        }
        ch.segment.extend_from_slice(c.data);
        log::trace!(
            "STORE DATA channel={i} block={} accumulated_bytes={} final={}",
            c.p2,
            ch.segment.len(),
            c.p1 == 0x91
        );
        if c.p1 == 0x11 {
            ch.next_block = ch.next_block.wrapping_add(1);
            return Ok(Vec::new());
        }
        ch.next_block = 0;
        let segment = core::mem::take(&mut ch.segment);
        self.es10(&segment, rsp)
    }
}

#[cfg(test)]
mod directory_tests;
