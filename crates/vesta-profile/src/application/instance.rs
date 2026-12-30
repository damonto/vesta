//! SAIP §8.7.3 uses the same ApplicationInstance for applets and Security Domains.
use super::ContentState;
use crate::{required, Error, InstallMode, PackageVersion, PePosition, Result};

pub(crate) struct ProfileInstance<'a> {
    pub(crate) package: &'a [u8],
    pub(crate) class: &'a [u8],
    pub(crate) aid: &'a [u8],
    pub(crate) parent: Option<&'a [u8]>,
    pub(crate) privileges: &'a [u8],
    pub(crate) life_cycle: u8,
    pub(crate) parameters: &'a [u8],
    pub(crate) options: &'a [u8],
    pub(crate) provider: Option<&'a [u8]>,
}

impl<'a> ProfileInstance<'a> {
    pub(crate) fn parse(
        mut fields: &'a [u8],
        position: &mut PePosition,
        valid_state: impl FnOnce(u8) -> bool,
    ) -> Result<Self> {
        let mut aid_field = |fields: &mut &'a [u8]| {
            position.mark(fields);
            crate::required_aid(fields, 0x4f)
        };
        let package = aid_field(&mut fields)?;
        let class = aid_field(&mut fields)?;
        let aid = aid_field(&mut fields)?;
        let parent = (fields.first() == Some(&0x4f))
            .then(|| aid_field(&mut fields))
            .transpose()?;
        let privileges = position.required(&mut fields, 0x82)?;
        let life_cycle = if fields.first() == Some(&0x83) {
            let [state] = position.required(&mut fields, 0x83)? else {
                return Err(Error::Encoding);
            };
            // GP Tables 11-4 and 11-5 assign different life cycle codes.
            if !valid_state(*state) {
                position.mark(core::slice::from_ref(state));
                return Err(Error::Conflict);
            }
            *state
        } else {
            7
        };
        let parameters = position.required(&mut fields, 0xc9)?;
        let start = fields;
        for tag in [0xef, 0xea] {
            if fields.first() == Some(&tag) {
                position.required(&mut fields, tag.into())?;
            }
        }
        // Check every processData block before invoking any callbacks.
        if fields.first() == Some(&0x30) {
            let mut blocks = position.required(&mut fields, 0x30)?;
            if blocks.is_empty() {
                return Err(Error::Encoding);
            }
            while !blocks.is_empty() {
                position.required(&mut blocks, 4)?;
            }
        }
        let options = &start[..start.len() - fields.len()];
        let provider = if fields.first() == Some(&0xb0) {
            position.mark(fields);
            Some(take_provider(&mut fields)?)
        } else {
            None
        };
        // Only privileges, life cycle and CRT use context-specific tags.
        position.finish_tagged_sequence(fields, |n| matches!(n, 2 | 3 | 16))?;
        Ok(Self {
            package,
            class,
            aid,
            parent,
            privileges,
            life_cycle,
            parameters,
            options,
            provider,
        })
    }
}

/// Validate even optional instances before loading code or skipping a PE.
pub(crate) fn validate_profile_instances(
    mut fields: &[u8],
    position: &mut PePosition,
    version: PackageVersion,
) -> Result<()> {
    if fields.first() == Some(&0xa1) {
        position.required(&mut fields, 0xa1)?;
    }
    if fields.first() == Some(&0xa2) {
        let mut instances = position.required(&mut fields, 0xa2)?;
        if instances.is_empty() {
            return Err(Error::Encoding);
        }
        while !instances.is_empty() {
            let instance = position.required(&mut instances, 0x30)?;
            let parsed =
                ProfileInstance::parse(instance, position, |s| ContentState::parse(s).is_some())?;
            if parsed.provider.is_some() && version == PackageVersion::V2 {
                return Err(Error::Unsupported);
            }
        }
    }
    position.finish_sequence(fields, 2)
}

// The online GP record format never carries the SAIP provider template.
pub(super) fn finish_install(mut fields: &[u8], mode: InstallMode) -> Result<Option<&[u8]>> {
    if fields.is_empty() {
        return Ok(None);
    }
    if !mode.is_profile() || fields.first() != Some(&0xb0) {
        return Err(Error::Unsupported);
    }
    let provider = take_provider(&mut fields)?;
    if !fields.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(Some(provider))
}

fn take_provider<'a>(fields: &mut &'a [u8]) -> Result<&'a [u8]> {
    let mut template = required(fields, 0xb0)?;
    let provider = required(&mut template, 0x5f20)?;
    if provider.is_empty() || !template.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(provider)
}
