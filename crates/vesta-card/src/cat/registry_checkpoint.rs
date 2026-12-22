//! Keep the published terminal directory separate from its unfinished replacement.
use super::{
    launch::LaunchState, ApplicationDirectory, RegistryFragments, TerminalApplication,
    TerminalRegistry,
};
use crate::{wire, Result, Sw};
use alloc::vec::Vec;
use vesta_profile::{is_usim_aid, InstalledProfile};

#[derive(Clone, Copy)]
pub(crate) enum RegistryOwner<'a> {
    Terminal(Option<&'a InstalledProfile>),
    Ecat,
}

impl RegistryOwner<'_> {
    fn accepts(self, aid: &[u8]) -> bool {
        match self {
            Self::Terminal(profile) => {
                is_usim_aid(aid) && profile.is_some_and(|p| p.file_tree().adf(aid).is_some())
            }
            Self::Ecat => aid.is_empty(),
        }
    }
}

// A0 stores published entries in normalized extended format. A1 and A2 retain
// the original basic/extended format, including for a pending empty fragment.
fn write_directory(out: &mut Vec<u8>, tag: u16, aid: &[u8], entries: &[TerminalApplication]) {
    let mut fields = wire::tlv(0x4f, aid);
    let mut value = Vec::new();
    for entry in entries {
        value.clear();
        if tag != 0xa1 {
            value.push(entry.transport);
        }
        value.extend(entry.port.to_be_bytes());
        value.extend([entry.data_coding_scheme, entry.application_type]);
        value.extend_from_slice(&entry.name);
        wire::put(&mut fields, 0x80, &value);
    }
    wire::put(out, tag, &fields);
}

fn read_directory(
    mut fields: &[u8],
    extended: bool,
    owner: RegistryOwner<'_>,
) -> Result<RegistryFragments> {
    let aid = wire::field(&mut fields, 0x4f)?;
    if !owner.accepts(aid) {
        return Err(Sw::DATA);
    }
    let mut entries = Vec::new();
    while !fields.is_empty() {
        let value = wire::field(&mut fields, 0x80)?;
        if value.len() > usize::from(u8::MAX)
            || entries.len() == ApplicationDirectory::MAX_APPLICATIONS
        {
            return Err(Sw::DATA);
        }
        let entry = TerminalApplication::parse(value, extended).ok_or(Sw::DATA)?;
        if matches!(owner, RegistryOwner::Ecat) && entry.transport != 5 {
            return Err(Sw::DATA);
        }
        entries.push(entry);
    }
    Ok(RegistryFragments {
        aid: aid.into(),
        extended,
        entries,
    })
}

impl TerminalRegistry {
    pub(crate) fn checkpoint(&self, owner: RegistryOwner<'_>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let directory = &self.applications;
        if !directory.published_aid.is_empty() || !directory.published.is_empty() {
            if !owner.accepts(&directory.published_aid) {
                return Err(Sw::CONDITIONS);
            }
            write_directory(
                &mut out,
                0xa0,
                &directory.published_aid,
                &directory.published,
            );
        }
        if let Some(part) = &directory.pending {
            if !owner.accepts(&part.aid) {
                return Err(Sw::CONDITIONS);
            }
            write_directory(
                &mut out,
                if part.extended { 0xa2 } else { 0xa1 },
                &part.aid,
                &part.entries,
            );
        }
        self.launch.write_checkpoint(&mut out)?;
        Ok(out)
    }

    pub(crate) fn from_checkpoint(mut fields: &[u8], owner: RegistryOwner<'_>) -> Result<Self> {
        if fields.is_empty() {
            return Err(Sw::DATA);
        }
        let mut registry = Self::default();
        if fields.first() == Some(&0xa0) {
            let published = read_directory(wire::field(&mut fields, 0xa0)?, true, owner)?;
            registry.applications.published = published.entries;
            registry.applications.published_aid = published.aid;
        }
        if let Some(&tag @ (0xa1 | 0xa2)) = fields.first() {
            if tag == 0xa2 && matches!(owner, RegistryOwner::Ecat) {
                return Err(Sw::DATA);
            }
            registry.applications.pending = Some(read_directory(
                wire::field(&mut fields, tag.into())?,
                tag == 0xa2,
                owner,
            )?);
        }
        if fields.first() == Some(&0xa3)
            && (matches!(owner, RegistryOwner::Ecat)
                || !registry.applications.published_aid.is_empty())
        {
            registry.launch = LaunchState::from_checkpoint(wire::field(&mut fields, 0xa3)?)?;
        }
        if !fields.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(registry)
    }
}
