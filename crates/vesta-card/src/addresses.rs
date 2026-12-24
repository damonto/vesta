//! SGP.22 §§5.7.3–4. Mutable discovery configuration survives a card reset.
use super::{wire, Result, Sw};
use alloc::{string::String, vec::Vec};

#[derive(Clone, PartialEq, Eq)]
struct DefaultDp {
    name: String,
    allowed_ci: Option<[u8; 20]>,
}

#[derive(Default)]
pub struct Addresses {
    default_dp: Option<DefaultDp>,
    factory_dp: Option<DefaultDp>,
    root_ds: Vec<String>,
    pub verification_authorities: Vec<([u8; 20], String)>,
}

impl Addresses {
    pub fn default_dp(&self) -> Option<&str> {
        self.default_dp.as_ref().map(|dp| dp.name.as_str())
    }

    pub fn allowed_ci(&self) -> Option<&[u8; 20]> {
        self.default_dp.as_ref()?.allowed_ci.as_ref()
    }

    pub fn restore(&mut self, name: &str, ci: Option<[u8; 20]>) -> Result<()> {
        if name.is_empty() {
            self.default_dp = None;
            return Ok(());
        }
        Self::validate_name(name)?;
        self.default_dp = Some(DefaultDp {
            name: name.into(),
            allowed_ci: ci,
        });
        Ok(())
    }

    /// Configure the value restored by eUICCMemoryReset bit 2 (§5.7.19).
    pub fn set_factory_dp(&mut self, name: &str, ci: Option<[u8; 20]>) -> Result<()> {
        Self::validate_name(name)?;
        self.factory_dp = Some(DefaultDp {
            name: name.into(),
            allowed_ci: ci,
        });
        Ok(())
    }

    pub(super) fn reset_default_dp(&mut self) -> bool {
        let changed = self.default_dp != self.factory_dp;
        self.default_dp.clone_from(&self.factory_dp);
        changed
    }

    /// Validate a configured RSP server FQDN (SGP.22 §5.7.3).
    pub fn validate_name(name: &str) -> Result<()> {
        let host = name.strip_suffix('.').unwrap_or(name);
        if host.len() > 253
            || !host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(Sw::DATA);
        }
        Ok(())
    }

    pub fn add_root_ds(&mut self, name: &str) -> Result<()> {
        Self::validate_name(name)?;
        if self.root_ds.iter().any(|root| {
            root.trim_end_matches('.')
                .eq_ignore_ascii_case(name.trim_end_matches('.'))
        }) {
            return Err(Sw::DATA);
        }
        self.root_ds.push(name.into());
        Ok(())
    }

    pub(super) fn encode(&self, supported: &[[u8; 20]]) -> Vec<u8> {
        let mut fields = Vec::new();
        if let Some(dp) = self.default_dp() {
            wire::put(&mut fields, 0x80, dp.as_bytes());
        }
        let mut roots = self.root_ds.iter();
        wire::put(
            &mut fields,
            0x81,
            roots.next().map_or(&[], |s| s.as_bytes()),
        );
        if !crate::RSP_V3 {
            return fields;
        }
        let mut additional = Vec::new();
        for root in roots {
            wire::put(&mut additional, 0x0c, root.as_bytes());
        }
        if !additional.is_empty() {
            wire::put(&mut fields, 0xa2, &additional);
        }
        if let Some(id) = self.allowed_ci() {
            wire::put(&mut fields, 0x83, id);
        }
        let mut authorities = Vec::new();
        for (kid, name) in &self.verification_authorities {
            if !supported.contains(kid) {
                continue;
            }
            let mut entry = wire::tlv(0x80, kid);
            wire::put(&mut entry, 0x81, name.as_bytes());
            wire::put(&mut authorities, 0x30, &entry);
        }
        if !authorities.is_empty() {
            wire::put(&mut fields, 0xa4, &authorities);
        }
        fields
    }

    pub(super) fn set_default(
        &mut self,
        mut input: &[u8],
        supported: &[[u8; 20]],
    ) -> Result<Vec<u8>> {
        let (tag, raw) = wire::take(&mut input)?;
        if tag != 0x80 {
            return Err(Sw::DATA);
        }
        let address = core::str::from_utf8(raw).map_err(|_| Sw::DATA)?;
        let ci = if input.is_empty() {
            None
        } else {
            let (tag, value) = wire::single(input)?;
            if !crate::RSP_V3 || tag != 0x81 {
                return Err(Sw::DATA);
            }
            Some(value.try_into().map_err(|_| Sw::DATA)?)
        };
        if !address.is_empty() && ci.is_some_and(|id| !supported.contains(&id)) {
            return Ok(wire::tlv(0x80, &[8]));
        }
        self.restore(address, ci)?;
        Ok(wire::tlv(0x80, &[0]))
    }
}
