//! Unprotected SEAC device-interface state across UICC suspension.
use super::*;
use sha2::{Digest, Sha256};

pub(crate) fn resume_device_configs(mut saved: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut configs = Vec::new();
    while !saved.is_empty() {
        let before = saved;
        wire::field(&mut saved, 0xe4)?;
        let config = &before[..before.len() - saved.len()];
        device_version(config)?;
        if configs.len() == 5 || configs.iter().any(|entry: &Vec<u8>| entry == config) {
            return Err(Sw::DATA);
        }
        configs.push(config.into());
    }
    Ok(configs)
}

impl AraChannel {
    pub(crate) fn checkpoint(&self) -> Result<Vec<u8>> {
        if self.aborted
            || self.secure.is_some()
            || !matches!(self.blocks, Blocks::Idle)
            || !self.management.segment.is_empty()
            || self.management.next_block != 0
            || self.management.pages.stale
            || !self.management.pages.response.is_empty()
        {
            return Err(Sw::CONDITIONS);
        }
        let pages = &self.device;
        let flags = u8::from(self.fresh)
            | (u8::from(self.reports_stale_rules) << 1)
            | (u8::from(pages.stale) << 2)
            | (u8::from(self.card_wide) << 3);
        let mut out = vec![flags];
        if !pages.response.is_empty() {
            let offset = u32::try_from(pages.offset).map_err(|_| Sw::DATA)?;
            wire::put(&mut out, 0x80, &offset.to_be_bytes());
            wire::put(&mut out, 0x81, &pages.query.refresh);
            wire::put(&mut out, 0x82, &Sha256::digest(&pages.response));
            if let Some(reference) = &pages.query.reference {
                wire::put(&mut out, 0x83, reference);
            }
        }
        Ok(out)
    }

    pub(crate) fn from_checkpoint(
        saved: &[u8],
        card_policy: Option<&CardAraPolicy>,
        profile: Option<&CardProfile>,
        aid: &[u8],
    ) -> Result<Self> {
        let (&flags, mut saved) = saved.split_first().ok_or(Sw::DATA)?;
        let card_wide = flags & 8 != 0;
        if card_wide != card_policy.is_some() {
            return Err(Sw::CONDITIONS);
        }
        if !card_wide {
            profile.ok_or(Sw::CONDITIONS)?.require_selectable_ara(aid)?;
        }
        let flags = flags & !8;
        if !matches!(flags, 0 | 1 | 2 | 4 | 6)
            || aid != ARA_M_AID && (flags > 1 || !saved.is_empty())
        {
            return Err(Sw::DATA);
        }
        let mut channel = Self {
            card_wide,
            fresh: flags & 1 != 0,
            reports_stale_rules: flags & 2 != 0,
            ..Default::default()
        };
        channel.device.stale = flags & 4 != 0;
        if saved.is_empty() {
            return Ok(channel);
        }
        if channel.fresh || channel.device.stale {
            return Err(Sw::DATA);
        }
        let offset = u32::from_be_bytes(
            wire::field(&mut saved, 0x80)?
                .try_into()
                .map_err(|_| Sw::DATA)?,
        ) as usize;
        let refresh: &[u8; 8] = wire::field(&mut saved, 0x81)?
            .try_into()
            .map_err(|_| Sw::DATA)?;
        let digest: &[u8; 32] = wire::field(&mut saved, 0x82)?
            .try_into()
            .map_err(|_| Sw::DATA)?;
        let reference = if saved.is_empty() {
            None
        } else {
            Some(wire::field(&mut saved, 0x83)?)
        };
        // FF40 contains at most 65535 rule bytes and a five-byte TLV header.
        if !saved.is_empty() || !(1..65540).contains(&offset) {
            return Err(Sw::DATA);
        }
        let policy = DevicePolicy::selected(card_policy, profile)?;
        let mut pages = policy.pages(reference)?;
        // Operator imports and lifecycle changes can occur while the reader is off.
        // Deliver SEAC's usual stale-page status after a change in visible rules.
        if refresh != &policy.refresh() || digest[..] != Sha256::digest(&pages.response)[..] {
            channel.device.stale = true;
        } else {
            if offset >= pages.response.len() {
                return Err(Sw::DATA);
            }
            pages.offset = offset;
            channel.device = pages;
        }
        Ok(channel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_device_configurations_keep_extensions_and_registration_limits() {
        let legacy = [0xe4, 5, 0xe6, 3, 1, 0, 0];
        let extended = [0xe4, 8, 0xe6, 3, 1, 1, 0, 0x84, 1, 9];
        let both = [legacy.as_slice(), &extended].concat();
        assert_eq!(
            resume_device_configs(&both).unwrap(),
            [legacy.to_vec(), extended.to_vec()]
        );
        assert!(resume_device_configs(&[both.as_slice(), &legacy].concat()).is_err());
        let six: Vec<_> = (0..6).flat_map(|i| [0xe4, 5, 0xe6, 3, 1, 0, i]).collect();
        assert!(resume_device_configs(&six).is_err());
        assert!(resume_device_configs(&[0xe4, 4, 0xe6, 2, 1, 0]).is_err());
    }
}
