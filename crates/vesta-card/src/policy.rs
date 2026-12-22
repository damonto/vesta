//! SGP.22 §§2.4a.1.1, 2.9 and 5.7.22. Profile policy and factory authorisation rules.
use crate::{
    wire::{self, field},
    Result, Sw,
};
use alloc::boxed::Box;
mod operator;
pub(crate) use operator::public_profile_owner;
pub use operator::OperatorId;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProfilePolicyRules(u8);

impl ProfilePolicyRules {
    pub const PPR1: u8 = 0x40;
    pub const PPR2: u8 = 0x20;
    const BOTH: u8 = Self::PPR1 | Self::PPR2;

    pub fn from_mask(mask: u8) -> Option<Self> {
        (mask & !0xe0 == 0).then_some(Self(mask))
    }

    pub fn mask(self) -> u8 {
        self.0
    }

    pub fn from_der_value(value: &[u8]) -> Option<Self> {
        match value {
            [0] => Some(Self(0)),
            [unused, mask] if *mask != 0 && u32::from(*unused) == mask.trailing_zeros() => {
                Self::from_mask(*mask)
            }
            _ => None,
        }
    }

    pub fn der_value(self) -> &'static [u8] {
        match self.0 {
            0 => &[0],
            0x20 => &[5, 0x20],
            0x40 => &[6, 0x40],
            0x60 => &[5, 0x60],
            0x80 => &[7, 0x80],
            0xa0 => &[5, 0xa0],
            0xc0 => &[6, 0xc0],
            0xe0 => &[5, 0xe0],
            _ => unreachable!(), // construction validates the named bits
        }
    }
}

// The table is immutable after personalisation. Its original DER preserves
// PPAR order and consent flags for the LPA. Matching borrows the GIDs in place.
#[derive(Clone, Debug)]
pub struct RulesAuthorisationTable {
    der: Box<[u8]>,
    forbidden: u8,
}

impl Default for RulesAuthorisationTable {
    fn default() -> Self {
        Self {
            der: Box::new([0xbf, 0x43, 2, 0xa0, 0]),
            forbidden: ProfilePolicyRules::BOTH,
        }
    }
}

impl RulesAuthorisationTable {
    /// Parse the complete GetRatResponse, including its BF43 tag.
    pub fn parse(der: &[u8]) -> Result<Self> {
        let related = rule_mask(der, None)?;
        Ok(Self {
            der: der.into(),
            forbidden: ProfilePolicyRules::BOTH & !related,
        })
    }

    pub fn as_der(&self) -> &[u8] {
        &self.der
    }

    /// The caller adds PPR1 when an Operational Profile is installed (§4.3).
    pub fn forbidden_mask(&self) -> u8 {
        self.forbidden
    }

    pub(crate) fn permits_mep(&self) -> bool {
        self.forbidden_mask() & ProfilePolicyRules::PPR1 != 0
    }

    /// Check the PPRs against the contents of StoreMetadata.profileOwner (B7).
    /// Consent is collected by the LPA. pprUpdateControl does not grant a PPR.
    pub fn allows(&self, policy: ProfilePolicyRules, owner: &[u8]) -> bool {
        let Ok(owner) = OperatorId::parse(owner) else {
            return false;
        };
        self.allows_operator(policy, &owner)
    }

    /// Authorise a parsed Profile Owner. Wildcard PLMN digits apply only to the RAT.
    pub fn allows_operator(&self, policy: ProfilePolicyRules, owner: &OperatorId<'_>) -> bool {
        if !owner.valid_plmn(false) {
            return false;
        }
        let required = policy.mask() & ProfilePolicyRules::BOTH;
        rule_mask(&self.der, Some(owner)).is_ok_and(|allowed| required & !allowed == 0)
    }
}

// With no owner, collect every rule with a related PPAR, including PPARs
// with an empty operator list. With an owner, collect matching PPRs only.
fn rule_mask(der: &[u8], owner: Option<&OperatorId<'_>>) -> Result<u8> {
    let (0xbf43, response) = wire::single(der)? else {
        return Err(Sw::DATA);
    };
    let (0xa0, mut list) = wire::single(response)? else {
        return Err(Sw::DATA);
    };
    let mut mask = 0;
    while !list.is_empty() {
        let mut entry = field(&mut list, 0x30)?;
        let policy = ProfilePolicyRules::from_der_value(field(&mut entry, 0x80)?)
            .ok_or(Sw::DATA)?
            .mask()
            & ProfilePolicyRules::BOTH;
        if policy == 0 {
            return Err(Sw::DATA);
        }
        let mut operators = field(&mut entry, 0xa1)?;
        let mut matched = owner.is_none();
        while !operators.is_empty() {
            let pattern = OperatorId::parse(field(&mut operators, 0x30)?)?;
            if !pattern.valid_plmn(true) {
                return Err(Sw::DATA);
            }
            matched |= owner.is_some_and(|o| pattern.matches_operator(o));
        }
        if !matches!(field(&mut entry, 0x82)?, [0] | [7, 0x80]) || !entry.is_empty() {
            return Err(Sw::DATA);
        }
        if matched {
            mask |= policy;
        }
    }
    Ok(mask)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tlv;
    use alloc::vec::Vec;

    // SGP.23-1 R_DEFAULT_RAT, encoded using the SGP.22 v3 ASN.1 definitions.
    const ALL: &[u8] = &[
        0xbf, 0x43, 0x19, 0xa0, 0x17, 0x30, 0x15, 0x80, 2, 5, 0x60, 0xa1, 11, 0x30, 9, 0x80, 3,
        0xee, 0xee, 0xee, 0x81, 0, 0x82, 0, 0x82, 2, 7, 0x80,
    ];

    fn owner(plmn: [u8; 3], gid1: Option<&[u8]>, gid2: Option<&[u8]>) -> Vec<u8> {
        let mut fields = tlv(0x80, &plmn);
        for (tag, group) in [(0x81, gid1), (0x82, gid2)] {
            if let Some(value) = group {
                wire::put(&mut fields, tag, value);
            }
        }
        fields
    }

    fn entry(mask: u8, operator: &[u8], flags: &[u8]) -> Vec<u8> {
        let mut data = tlv(
            0x80,
            ProfilePolicyRules::from_mask(mask).unwrap().der_value(),
        );
        wire::put(&mut data, 0xa1, &tlv(0x30, operator));
        wire::put(&mut data, 0x82, flags);
        tlv(0x30, &data)
    }

    #[test]
    fn wildcard_rules_match_two_and_three_digit_mnc_with_or_without_gids() {
        let rat = RulesAuthorisationTable::parse(ALL).unwrap();
        assert_eq!(rat.as_der(), ALL);
        assert_eq!(rat.forbidden_mask(), 0);
        for plmn in [[0x42, 0xf6, 0x18], [0x42, 0x16, 0x18]] {
            for groups in [(None, None), (Some(&[1][..]), Some(&[2][..]))] {
                let id = owner(plmn, groups.0, groups.1);
                let both = ProfilePolicyRules::from_mask(0xe0).unwrap();
                assert!(rat.allows(both, &id));
                assert!(!RulesAuthorisationTable::default().allows(both, &id));
            }
        }
        let empty = RulesAuthorisationTable::default();
        assert_eq!(empty.forbidden_mask(), 0x60);
        assert_eq!(empty.as_der(), &[0xbf, 0x43, 2, 0xa0, 0]);
    }

    #[test]
    fn rules_can_match_different_entries_and_omit_gids() {
        // An absent GID must be absent from the owner. A zero-length pattern
        // accepts either an absent or present GID. A nonempty GID is exact.
        let gid = &[0x12, 0x34][..];
        let no_gid1 = owner([0xe2, 0xf6, 0xe8], None, Some(&[]));
        let exact_gid2 = owner([0x42, 0xee, 0x18], Some(&[]), Some(gid));
        let ppr1 = entry(0x40, &no_gid1, &[7, 128]);
        let ppr2 = entry(0xa0, &exact_gid2, &[0]);
        let der = tlv(0xbf43, &tlv(0xa0, &[ppr2, ppr1].concat()));
        let rat = RulesAuthorisationTable::parse(&der).unwrap();
        assert_eq!(rat.as_der(), der);
        let plmn = [0x42, 0xf6, 0x18];
        for (operator, expected) in [
            (owner(plmn, None, Some(gid)), 0x60),
            (owner(plmn, Some(&[1]), Some(gid)), 0x20),
            (owner(plmn, None, Some(&[0x12])), 0x40),
            (owner([0x32, 0xf6, 0x18], None, Some(gid)), 0x40),
            (owner([0x42, 0x16, 0x18], None, Some(gid)), 0x20),
            (owner([0xe2, 0xf6, 0x18], None, Some(gid)), 0),
        ] {
            for mask in [0x20, 0x40, 0x60] {
                assert_eq!(
                    rat.allows(ProfilePolicyRules(mask), &operator),
                    expected & mask == mask
                );
            }
        }
    }

    #[test]
    fn rejects_invalid_ppar_and_noncanonical_named_bits() {
        for mask in 0..=255 {
            if mask & 0x1f == 0 {
                let ppr = ProfilePolicyRules::from_mask(mask).unwrap();
                assert_eq!(
                    ProfilePolicyRules::from_der_value(ppr.der_value()),
                    Some(ppr)
                );
            } else {
                assert!(ProfilePolicyRules::from_mask(mask).is_none());
            }
        }
        for invalid in [&[][..], &[8, 0], &[0, 0x60], &[0, 1], &[5, 0x60, 0]] {
            assert!(ProfilePolicyRules::from_der_value(invalid).is_none());
        }
        for (offset, value) in [
            (1, 0x42),
            (3, 0xa1),
            (5, 0x31),
            (9, 0),
            (10, 0x80),
            (13, 0x31),
            (17, 0xab),
            (19, 0xfe),
            (22, 0x81),
            (27, 0x40),
        ] {
            let mut invalid = ALL.to_vec();
            invalid[offset] = value;
            assert!(
                RulesAuthorisationTable::parse(&invalid).is_err(),
                "offset {offset}"
            );
        }
        let rule = entry(0x80, &owner([0xee; 3], None, None), &[0]);
        assert!(RulesAuthorisationTable::parse(&tlv(0xbf43, &tlv(0xa0, &rule))).is_err());
    }
}
