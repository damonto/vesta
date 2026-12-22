//! SGP.22 §2.4a.1.7. Only the designated reference rule constrains the card.
use super::{wire, Card, CardProfile, Result, Sw};
use alloc::{boxed::Box, vec::Vec};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnterpriseConfiguration {
    oid: Box<[u8]>,
    name: Box<str>,
    rules: Option<EnterpriseRules>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnterpriseRules {
    bits: u8,
    // INTEGER has no ASN.1 upper bound. Preserve its exact DER for GetProfilesInfo.
    limit: Box<[u8]>,
}

fn field<'a>(input: &mut &'a [u8], expected: u16) -> Result<&'a [u8]> {
    let (tag, data) = wire::take(input)?;
    if tag != expected {
        return Err(Sw::DATA);
    }
    Ok(data)
}

impl EnterpriseRules {
    pub fn is_reference(&self) -> bool {
        self.bits & 0x80 != 0
    }
    pub fn priority(&self) -> bool {
        self.bits & 0x40 != 0
    }
    pub fn enterprise_only(&self) -> bool {
        self.bits & 0x20 != 0
    }
    pub fn non_enterprise_limit(&self) -> usize {
        self.limit.iter().fold(0usize, |n, b| {
            n.saturating_mul(256).saturating_add(usize::from(*b))
        })
    }

    fn parse(mut fields: &[u8]) -> Result<Self> {
        let bits = match field(&mut fields, 0x80)? {
            [0] => 0,
            [unused, mask]
                if mask & 31 == 0 && *mask != 0 && *unused == mask.trailing_zeros() as u8 =>
            {
                *mask
            }
            _ => return Err(Sw::DATA),
        };
        let limit = field(&mut fields, 0x81)?;
        if limit.is_empty()
            || limit[0] & 128 != 0
            || matches!(limit, [0, next, ..] if next & 128 == 0)
            || !fields.is_empty()
        {
            return Err(Sw::DATA);
        }
        Ok(Self {
            bits,
            limit: limit.into(),
        })
    }
}

impl EnterpriseConfiguration {
    pub fn parse(mut fields: &[u8]) -> Result<Self> {
        let oid = field(&mut fields, 0x80)?;
        wire::validate_oid(oid)?;
        let name = core::str::from_utf8(field(&mut fields, 0x81)?).map_err(|_| Sw::DATA)?;
        if name.chars().count() > 64 {
            return Err(Sw::DATA);
        }
        let rules = if fields.is_empty() {
            None
        } else {
            Some(EnterpriseRules::parse(field(&mut fields, 0xa2)?)?)
        };
        if !fields.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(Self {
            oid: oid.into(),
            name: name.into(),
            rules,
        })
    }
    pub fn oid(&self) -> &[u8] {
        &self.oid
    }
    pub fn rules(&self) -> Option<&EnterpriseRules> {
        self.rules.as_ref()
    }
    pub fn as_bytes(&self) -> Vec<u8> {
        let mut fields = wire::tlv(0x80, &self.oid);
        wire::put(&mut fields, 0x81, self.name.as_bytes());
        if let Some(rules) = &self.rules {
            let flags = [rules.bits.trailing_zeros() as u8, rules.bits];
            let mut nested = wire::tlv(0x80, if rules.bits == 0 { &[0] } else { &flags });
            wire::put(&mut nested, 0x81, &rules.limit);
            wire::put(&mut fields, 0xa2, &nested);
        }
        fields
    }

    pub(super) fn demote(&mut self) -> bool {
        if let Some(rules) = self.rules.as_mut().filter(|r| r.is_reference()) {
            rules.bits &= !0x80;
            true
        } else {
            false
        }
    }
}

impl Card {
    pub(super) fn enterprise_fits_directory(&self, profile: &CardProfile) -> bool {
        let Some(next) = &profile.details.enterprise else {
            return true;
        };
        let reference = next.rules().is_some_and(EnterpriseRules::is_reference);
        profile.class == 2
            && self
                .profiles
                .iter()
                .filter_map(|p| p.details.enterprise.as_ref())
                .all(|old| {
                    old.oid() == next.oid()
                        && !(reference && old.rules().is_some_and(EnterpriseRules::is_reference))
                })
    }

    // Count a port once even if both its active and reserved Profiles qualify.
    fn enterprise_port_count(
        &self,
        except: Option<u8>,
        applies: impl Fn(&CardProfile) -> bool,
    ) -> usize {
        self.port_states()
            .filter(|port| Some(port.number) != except)
            .filter(|port| {
                let reserved = port.pending_rpm.and_then(|plan| plan.enable).or_else(|| {
                    port.pending_refresh
                        .and_then(|(id, enable)| enable.then_some(id))
                });
                self.profiles.iter().any(|p| {
                    applies(p) && (p.enabled_on(port.number) || reserved == Some(p.wire_iccid()))
                })
            })
            .count()
    }

    pub(super) fn enterprise_permits_switch(
        &self,
        target: &CardProfile,
        port: u8,
        enable: bool,
    ) -> bool {
        if target.class == 0 {
            return true;
        }
        let Some((reference, rule)) = self.profiles.iter().find_map(|p| {
            p.details
                .enterprise
                .as_ref()?
                .rules()
                .filter(|r| r.is_reference())
                .map(|r| (p, r))
        }) else {
            return true;
        };
        if !enable {
            return reference.wire_iccid() != target.wire_iccid()
                || !rule.priority()
                || self.enterprise_port_count(Some(port), |_| true) == 0;
        }
        if rule.priority() && !reference.enabled && reference.wire_iccid() != target.wire_iccid() {
            return false;
        }
        target.details.enterprise.is_some()
            || self.enterprise_port_count(Some(port), |p| {
                p.class != 0 && p.details.enterprise.is_none()
            }) < rule.non_enterprise_limit()
    }

    pub(super) fn valid_enterprise_update(
        &self,
        index: usize,
        next: &EnterpriseConfiguration,
    ) -> bool {
        let target = &self.profiles[index];
        let Some(old) = &target.details.enterprise else {
            return false;
        };
        if next.oid() != old.oid() || (old.rules().is_none() && next.rules().is_some()) {
            return false;
        }
        next.rules()
            .filter(|r| r.is_reference())
            .is_none_or(|rule| {
                (!rule.priority() || target.enabled)
                    && (!rule.enterprise_only() || rule.non_enterprise_limit() == 0)
                    && self.enterprise_port_count(None, |p| {
                        p.class != 0 && p.details.enterprise.is_none()
                    }) <= rule.non_enterprise_limit()
            })
    }
}
