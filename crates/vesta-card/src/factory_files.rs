//! Platform-owned files visible under the MF (SGP.22 §3.4.3).
use super::{put, tlv, ApduTransport, Card, Channel, Command, Result, Sw, Vec};

pub(super) const EF_UMPC: u16 = 0x2f08;
pub(super) const EF_ENV_CLASSES: u16 = 0x2f07;

pub(super) struct EnvClasses {
    data: Vec<u8>,
    pub(super) conditions: u8,
}

impl EnvClasses {
    // TS 102 671 §5: one two-character level per property, in any order.
    fn parse(data: &[u8]) -> Result<Self> {
        let mut seen = 0u32;
        let mut conditions = 0;
        for property in data.split(|&c| c == b'-') {
            let (letter, flags) = match property {
                [b'T', b'S'] => (b'T', 0),
                [b'T', level @ b'A'..=b'C'] => (b'T', level - b'A' + 1),
                [b'H', b'A'] => (b'H', 8),
                [letter @ (b'M' | b'V' | b'S'), b'A']
                | [letter @ b'C', b'A'..=b'D']
                | [letter @ (b'R' | b'U'), b'A'..=b'C'] => (*letter, 0),
                _ => return Err(Sw::DATA),
            };
            let bit = 1 << (letter - b'A');
            if seen & bit != 0 {
                return Err(Sw::DATA);
            }
            seen |= bit;
            conditions |= flags;
        }
        Ok(Self {
            data: data.into(),
            conditions,
        })
    }
}

pub(super) enum FactoryFile<'a> {
    Umpc([u8; 5]),
    EnvClasses(&'a [u8]),
}

impl FactoryFile<'_> {
    pub(super) fn fid(&self) -> u16 {
        match self {
            Self::Umpc(_) => EF_UMPC,
            Self::EnvClasses(_) => EF_ENV_CLASSES,
        }
    }

    pub(super) fn value(&self) -> &[u8] {
        match self {
            Self::Umpc(value) => value,
            Self::EnvClasses(value) => value,
        }
    }

    pub(super) fn fcp(&self) -> Vec<u8> {
        let fid = self.fid();
        let mut fields = tlv(0x82, &[0x41, 0x21]);
        put(&mut fields, 0x83, &fid.to_be_bytes());
        put(&mut fields, 0x8a, &[5]);
        let mut access = tlv(0x80, &[1]);
        put(&mut access, 0x90, &[]);
        // TS 102 221 table 13.8 and TS 102 671 table 5.1a reserve
        // UPDATE, DEACTIVATE and ACTIVATE for the platform administrator.
        put(&mut access, 0x80, &[0x1a]);
        put(&mut access, 0xa4, &[0x83, 1, 0x0a, 0x95, 1, 8]);
        put(&mut fields, 0xab, &access);
        put(
            &mut fields,
            0x80,
            &(self.value().len() as u16).to_be_bytes(),
        );
        put(&mut fields, 0x88, &[(fid as u8) << 3]);
        tlv(0x62, &fields)
    }
}

impl Card {
    pub(super) fn factory_fids(&self) -> &'static [u16] {
        match (self.env_classes.is_some(), self.factory_umpc.is_some()) {
            (true, true) => &[EF_ENV_CLASSES, EF_UMPC],
            (true, false) => &[EF_ENV_CLASSES],
            (false, true) => &[EF_UMPC],
            (false, false) => &[],
        }
    }

    /// TS 102 221 §13.6. Only single-port cards may advertise UICC suspension.
    pub fn set_factory_umpc(&mut self, value: Option<[u8; 5]>) -> Result<()> {
        if let Some([current, timeout, flags, rfu4, rfu5]) = value {
            if !(10..=60).contains(&current)
                || timeout == 0
                || [rfu4, rfu5] != [0, 0]
                || flags & !3 != 0
                || flags & 2 != 0 && !self.other_ports.is_empty()
            {
                return Err(Sw::DATA);
            }
        }
        self.factory_umpc = value;
        Ok(())
    }

    /// Personalize EF.ENV-CLASSES with the environmental properties in TS 102 671 §5.
    pub fn set_factory_env_classes(&mut self, value: Option<&[u8]>) -> Result<()> {
        self.env_classes = value.map(EnvClasses::parse).transpose()?;
        Ok(())
    }

    pub(super) fn addressed_factory_file(
        &self,
        ch: &Channel,
        c: &Command,
    ) -> Option<FactoryFile<'_>> {
        if c.p1 != 8 && !(matches!(c.p1, 0 | 9) && ch.directory.is_empty()) {
            return None;
        }
        self.factory_file(u16::from_be_bytes(c.data.try_into().ok()?))
    }

    pub(super) fn current_factory_file(&self, ch: &Channel, sfi: u8) -> Option<FactoryFile<'_>> {
        if !ch.directory.is_empty() {
            return None;
        }
        self.factory_file(match sfi {
            0 => ch.fid?,
            7 => EF_ENV_CLASSES,
            8 => EF_UMPC,
            _ => return None,
        })
    }

    pub(super) fn factory_file(&self, fid: u16) -> Option<FactoryFile<'_>> {
        match fid {
            EF_ENV_CLASSES => Some(FactoryFile::EnvClasses(&self.env_classes.as_ref()?.data)),
            EF_UMPC => {
                let mut value = self.factory_umpc?;
                if let Some(timeout) = self
                    .active_profile()
                    .and_then(|p| p.image.content(&[], EF_UMPC))
                    .and_then(|p| p.get(1))
                {
                    value[1] = value[1].max(*timeout);
                }
                Some(FactoryFile::Umpc(value))
            }
            _ => None,
        }
    }
}

pub(super) fn read(
    value: &[u8],
    c: &Command,
    sfi: u8,
    count: usize,
    transport: ApduTransport,
) -> Result<Vec<u8>> {
    let offset = super::files::binary_offset(c, sfi);
    let remaining = value
        .get(usize::from(offset)..)
        .filter(|r| !r.is_empty())
        .ok_or(Sw(0x6b00))?;
    if count > remaining.len() && transport == ApduTransport::T0 && !c.sim_length_query() {
        return Err(Sw::correct_length(remaining.len()));
    }
    Ok(remaining[..count.min(remaining.len())].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_mf_reports_its_own_management_rule_without_a_profile() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.power_on();
        let selected = card.transmit(&[0, 0xa4, 0, 4, 2, 0x3f, 0, 0]);
        let rule = [0xab, 5, 0x80, 1, 0x7f, 0x97, 0];
        assert!(selected.ends_with(&[0x90, 0]));
        assert!(selected.windows(rule.len()).any(|field| field == rule));
        let len = u8::try_from(selected.len() - 2).unwrap();
        assert_eq!(card.transmit(&[0x80, 0xf2, 0, 0, 0]), [0x6c, len]);
        assert_eq!(card.transmit(&[0x80, 0xf2, 0, 0, len]), selected);
        assert_eq!(card.transmit(&[0x80, 0xf2, 0, 0x0c, 0]), [0x90, 0]);
        assert_eq!(card.transmit(&[0x80, 0xf2, 0, 0, 1]), [0x62, 0x61, len - 1]);
        assert_eq!(card.transmit(&[0x80, 0xc0, 0, 0, len - 1]), selected[1..]);
        assert_eq!(card.transmit(&[0, 0xfe, 0, 0]), [0x69, 0x82]);
        card.set_transport(ApduTransport::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        });
        assert_eq!(card.transmit(&[0x80, 0xf2, 0, 0, 0]), selected);
    }

    #[test]
    fn empty_platform_mf_distinguishes_no_current_file_from_unknown_sfi() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.set_factory_env_classes(Some(b"TC")).unwrap();
        card.power_on();
        for (current, missing) in [
            (&[0, 0xb0, 0, 0, 1][..], &[0, 0xb0, 0x81, 0, 1][..]),
            (&[0, 0xb2, 1, 4, 1], &[0, 0xb2, 1, 12, 1]),
            (&[0, 0xa2, 1, 4, 1, 1], &[0, 0xa2, 1, 12, 1, 1]),
            (
                &[0x80, 0xcb, 0, 0x80, 1, 0x5c],
                &[0x80, 0xcb, 0, 0x81, 1, 0x5c],
            ),
        ] {
            assert_eq!(card.transmit(current), [0x69, 0x86]);
            assert_eq!(card.transmit(missing), [0x6a, 0x82]);
        }
        assert_eq!(card.transmit(&[0, 0xb2, 1, 0xfc, 1]), [0x6a, 0x86]);
        assert_eq!(card.transmit(&[0, 0xb0, 0x87, 0, 2]), b"TC\x90\0");
        assert_eq!(card.transmit(&[0, 0xb0, 0, 1, 1]), b"C\x90\0");
    }

    #[test]
    fn environmental_classes_validate_levels_and_preserve_order() {
        let classes = b"HA-TC-CD-VA-SA-RC-UC-MA";
        let env = EnvClasses::parse(classes).unwrap();
        assert_eq!(env.data, classes);
        assert_eq!(env.conditions, 11);
        for invalid in [
            &b""[..],
            b"HA-",
            b"-TA",
            b"TS-TB",
            b"HA-HB",
            b"ha",
            b"TE",
            b"RE",
            b"HD",
            b"F1",
        ] {
            assert!(matches!(EnvClasses::parse(invalid), Err(Sw::DATA)));
        }
    }

    #[test]
    fn environmental_classes_are_addressable_on_an_empty_card() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.set_factory_env_classes(Some(b"TA-HA")).unwrap();
        card.power_on();
        let mf = card.transmit(&[0, 0xa4, 0, 4, 2, 0x3f, 0, 0]);
        assert!(mf.windows(3).any(|w| w == [0x88, 1, 9]));
        let ef = card.transmit(&[0, 0xa4, 8, 4, 2, 0x2f, 7, 0]);
        assert!(ef.windows(4).any(|w| w == [0x80, 2, 0, 5]));
        assert!(ef.windows(3).any(|w| w == [0x88, 1, 0x38]));
        let len = u8::try_from(mf.len() - 2).unwrap();
        assert_eq!(card.transmit(&[0x80, 0xf2, 0, 0, len]), mf);
        assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 5]), b"TA-HA\x90\0");
        assert_eq!(card.transmit(&[0, 0xb0, 0x87, 3, 2]), b"HA\x90\0");
        assert_eq!(card.transmit(&[0, 0xd6, 0x87, 0, 1, 0]), [0x69, 0x82]);
    }

    #[test]
    fn both_factory_files_publish_the_platform_access_rules() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.set_factory_env_classes(Some(b"TS")).unwrap();
        card.set_factory_umpc(Some([30, 10, 0, 0, 0])).unwrap();
        card.power_on();
        let rules = [
            0xab, 16, 0x80, 1, 1, 0x90, 0, 0x80, 1, 0x1a, 0xa4, 6, 0x83, 1, 0x0a, 0x95, 1, 8,
        ];
        for fid in [7, 8] {
            let fcp = card.transmit(&[0, 0xa4, 0, 4, 2, 0x2f, fid, 0]);
            assert!(fcp.windows(rules.len()).any(|w| w == rules));
        }
    }
}
