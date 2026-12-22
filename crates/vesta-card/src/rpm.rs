//! Profile RPM metadata (SGP.22 §2.4a.1.3).
use crate::{addresses::Addresses, wire, Result, Sw};
use alloc::{boxed::Box, vec::Vec};

/// Validated contents of tag BA, in the order received from the Profile provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpmConfiguration(Box<[u8]>);

impl RpmConfiguration {
    pub fn parse(value: &[u8]) -> Result<Self> {
        Self::decode(value, None, None)?;
        Ok(Self(value.into()))
    }

    // Return the owner, optional trusted CI, and this manager's operation mask.
    fn decode<'a>(
        value: &'a [u8],
        manager_oid: Option<&[u8]>,
        mut allowed_tags: Option<&mut Vec<u16>>,
    ) -> Result<Permissions<'a>> {
        let mut fields = value;
        let mut operations = 0;
        let mut managers = field(&mut fields, 0xa0)?;
        while !managers.is_empty() {
            let mut manager = field(&mut managers, 0x30)?;
            let oid = field(&mut manager, 0x80)?;
            wire::validate_oid(oid)?;
            if manager.first() == Some(&0x81) {
                match field(&mut manager, 0x81)? {
                    [0] => (),
                    [unused, bits]
                        if bits & 7 == 0
                            && *unused < 8
                            && *unused == bits.trailing_zeros() as u8 =>
                    {
                        if manager_oid == Some(oid) {
                            operations |= bits;
                        }
                    }
                    _ => return Err(Sw::DATA),
                }
            }
            if manager.first() == Some(&0x5c) {
                let mut tags = field(&mut manager, 0x5c)?;
                while !tags.is_empty() {
                    let tag = wire::read_tag(&mut tags)?;
                    if manager_oid == Some(oid) {
                        if let (Some(allowed), Some(tag)) = (allowed_tags.as_deref_mut(), tag) {
                            allowed.push(tag);
                        }
                    }
                }
            }
            if !manager.is_empty() {
                return Err(Sw::DATA);
            }
        }
        if fields.first() == Some(&0x81) {
            let address = core::str::from_utf8(field(&mut fields, 0x81)?).map_err(|_| Sw::DATA)?;
            Addresses::validate_name(address)?;
        }
        let allowed_ci = if fields.first() == Some(&0x82) {
            Some(field(&mut fields, 0x82)?.try_into().map_err(|_| Sw::DATA)?)
        } else {
            None
        };
        let owner = field(&mut fields, 0x83)?;
        wire::validate_oid(owner)?;
        if !fields.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(Permissions {
            owner,
            allowed_ci,
            operations,
        })
    }

    pub(super) fn allows(
        &self,
        operation: RpmOperation,
        manager: &[u8],
        ci: &[u8; 20],
        owner: Option<&[u8]>,
    ) -> bool {
        Self::decode(&self.0, Some(manager), None).is_ok_and(|p| {
            p.operations & operation as u8 != 0
                && owner.is_none_or(|oid| oid == p.owner)
                && p.allowed_ci.is_none_or(|id| id == ci)
        })
    }

    pub(super) fn metadata_permissions(
        &self,
        manager: &[u8],
        ci: &[u8; 20],
    ) -> Option<(Vec<u16>, &[u8])> {
        let mut tags = Vec::new();
        let p = Self::decode(&self.0, Some(manager), Some(&mut tags)).ok()?;
        (!tags.is_empty() && p.allowed_ci.is_none_or(|id| id == ci)).then_some((tags, p.owner))
    }

    pub(super) fn owner(&self) -> Result<&[u8]> {
        Ok(Self::decode(&self.0, None, None)?.owner)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[derive(Clone, Copy)]
pub(super) enum RpmOperation {
    Enable = 0x80,
    Disable = 0x40,
    ContactPcmp = 0x08,
    Delete = 0x20,
    ListProfileInfo = 0x10,
}

struct Permissions<'a> {
    owner: &'a [u8],
    allowed_ci: Option<&'a [u8; 20]>,
    operations: u8,
}

fn field<'a>(fields: &mut &'a [u8], tag: u16) -> Result<&'a [u8]> {
    let (actual, value) = wire::take(fields)?;
    if actual != tag {
        return Err(Sw::DATA);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tlv;

    #[test]
    fn permissions_are_bound_to_operation_manager_ci_and_search_owner() {
        let first = [42, 1];
        let second = [42, 2];
        let owner = [42, 3];
        let ci = [7; 20];
        let manager = |oid: &[u8], op: u8| {
            tlv(
                0x30,
                &[tlv(0x80, oid), tlv(0x81, &[op.trailing_zeros() as u8, op])].concat(),
            )
        };
        let config = RpmConfiguration::parse(
            &[
                tlv(
                    0xa0,
                    &[manager(&first, 0x10), manager(&second, 0x20)].concat(),
                ),
                tlv(0x82, &ci),
                tlv(0x83, &owner),
            ]
            .concat(),
        )
        .unwrap();
        use RpmOperation::{Delete, ListProfileInfo};
        assert!(config.allows(ListProfileInfo, &first, &ci, Some(&owner)));
        assert!(config.allows(Delete, &second, &ci, None));
        assert!(!config.allows(Delete, &first, &ci, None));
        assert!(!config.allows(ListProfileInfo, &second, &ci, None));
        assert!(!config.allows(ListProfileInfo, &first, &ci, Some(&first)));
        assert!(!config.allows(ListProfileInfo, &first, &[8; 20], None));
        assert!(!config.allows(ListProfileInfo, &owner, &ci, None));
    }

    #[test]
    fn validates_optional_fields_and_retains_each_managers_tag_list() {
        let oid = tlv(0x80, &[42, 1]);
        let owner = tlv(0x83, &[42, 2]);
        let manager = |fields: &[u8]| tlv(0x30, &[oid.as_slice(), fields].concat());
        let config = |entries: &[u8], fields: &[u8]| {
            [tlv(0xa0, entries), fields.into(), owner.clone()].concat()
        };
        let managers = [
            manager(&tlv(0x5c, &[0x92, 0x9f, 0x1f])),
            manager(&tlv(0x81, &[3, 0xf8])),
        ]
        .concat();
        let raw = config(&managers, &[]);
        assert_eq!(RpmConfiguration::parse(&raw).unwrap().as_bytes(), raw);
        for bad in [
            config(&manager(&tlv(0x5c, &[0x9f])), &[]),
            config(&manager(&tlv(0x81, &[7, 0x81])), &[]),
            config(&tlv(0x30, &tlv(0x80, &[0x80])), &[]),
            config(&[], &tlv(0x81, b"bad..name")),
            config(&[], &tlv(0x82, &[0; 19])),
            config(&[], &owner),
            tlv(0xa0, &managers),
        ] {
            assert_eq!(RpmConfiguration::parse(&bad), Err(Sw::DATA));
        }
    }
}
