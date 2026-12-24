//! GlobalPlatform Amendment F Annex B. These checks supplement the SD's own privilege checks.
use crate::der;
use std::collections::BTreeSet;
use vesta_card::{CardProfile, Result, Sw};

#[derive(Default)]
pub(super) struct Rules<'a> {
    installable: Vec<&'a [u8]>,
    deletable: Vec<&'a [u8]>,
    privileges: Option<&'a [u8]>,
    dgids: BTreeSet<u16>,
    tags: BTreeSet<u16>,
    ram: Option<u32>,
    nvm: Option<u32>,
}

fn ensure(allowed: bool) -> Result<()> {
    allowed.then_some(()).ok_or(Sw::CONDITIONS)
}

fn number(data: &[u8]) -> Result<u32> {
    match data {
        [a, b] => Ok(u16::from_be_bytes([*a, *b]).into()),
        [a, b, c, d] => Ok(u32::from_be_bytes([*a, *b, *c, *d])),
        _ => Err(Sw::DATA),
    }
}
fn tag(data: &mut &[u8]) -> Result<u16> {
    let (&a, rest) = data.split_first().ok_or(Sw::DATA)?;
    *data = rest;
    if a & 31 != 31 {
        return Ok(a.into());
    }
    let (&b, rest) = data.split_first().ok_or(Sw::DATA)?;
    if b == 0 || b >= 128 {
        return Err(Sw::DATA);
    }
    *data = rest;
    Ok(u16::from_be_bytes([a, b]))
}

impl<'a> Rules<'a> {
    pub(super) fn parse(mut fields: &'a [u8]) -> Result<Self> {
        let mut rules = Self::default();
        let mut seen = BTreeSet::new();
        while !fields.is_empty() {
            let group = der::take(&mut fields)?;
            if !matches!(group.tag, 0xe3 | 0xef) || !seen.insert((group.tag, 0u16)) {
                return Err(Sw::DATA);
            }
            let mut parts = group.value;
            while !parts.is_empty() {
                let item = der::take(&mut parts)?;
                let value = item.value;
                match (group.tag, item.tag) {
                    (0xe3, 0x8a) | (0xef, 0x8e | 0x8f) => {
                        if !(5..=16).contains(&value.len()) {
                            return Err(Sw::DATA);
                        }
                        if item.tag == 0x8a {
                            rules.installable.push(value);
                        } else if item.tag == 0x8e {
                            rules.deletable.push(value);
                        }
                    }
                    (0xe3, 0xc5) | (0xef, 0x82 | 0x83 | 0x8b | 0x8c) => {
                        if !seen.insert((group.tag, item.tag)) {
                            return Err(Sw::DATA);
                        }
                        match item.tag {
                            0xc5 if value.len() == 3 => rules.privileges = Some(value),
                            0x82 => rules.ram = Some(number(value)?),
                            0x83 => rules.nvm = Some(number(value)?),
                            0x8b if value.len().is_multiple_of(2) => {
                                rules.dgids.extend(
                                    value
                                        .as_chunks::<2>()
                                        .0
                                        .iter()
                                        .copied()
                                        .map(u16::from_be_bytes),
                                );
                            }
                            0x8c => {
                                let mut tags = value;
                                while !tags.is_empty() {
                                    rules.tags.insert(tag(&mut tags)?);
                                }
                            }
                            _ => return Err(Sw::DATA),
                        }
                    }
                    _ => (), // Unknown fields within E3/EF are reserved for extensions.
                }
            }
        }
        Ok(rules)
    }

    fn store(&self, p1: u8, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            match p1 & 0x18 {
                0x08 => {
                    let (id, size) = vesta_profile::security_domain::dgi_header(&mut data)
                        .map_err(|_| Sw::DATA)?;
                    ensure(self.dgids.contains(&id))?;
                    data = data.get(size..).ok_or(Sw::DATA)?;
                }
                0x10 => ensure(self.tags.contains(&der::take(&mut data)?.tag))?,
                _ => return Err(Sw::CONDITIONS),
            }
        }
        Ok(())
    }

    fn install(
        &self,
        profile: &CardProfile,
        aid: &[u8],
        p1: u8,
        p2: u8,
        mut data: &[u8],
    ) -> Result<()> {
        // INSTALL [for load] has four LVs and a token. The remaining variants use five.
        let load = matches!((p1, p2), (2, 0) | (0x0e, 1));
        let mut args = [&[][..]; 5];
        let count = if load { 4 } else { 5 };
        for value in &mut args[..count] {
            *value = lv(&mut data)?;
        }
        let _token = lv(&mut data)?;
        der::end(data)?;
        let [elf, _, app, requested, parameters] = args;
        let matches = |prefixes: &[&[u8]], id: &[u8]| prefixes.iter().any(|p| id.starts_with(p));
        if load {
            return ensure(matches(&self.installable, elf));
        }
        ensure(matches(&self.installable, app))?;
        // The final combined INSTALL may omit the ELF AID already authorized
        // on its matching INSTALL [for load] and retained by the load cursor.
        if matches!(p1, 4 | 12 | 14) && !(p1 == 14 && p2 == 3 && elf.is_empty()) {
            ensure(matches(&self.installable, elf))?;
        }
        if matches!(p1, 4 | 8 | 12 | 14) || p1 == 0x40 && !requested.is_empty() {
            let privileges = self.privileges.ok_or(Sw::CONDITIONS)?;
            let expanded = vesta_profile::security_domain::default_ssd_privileges(requested)
                .filter(|_| requested.first().is_some_and(|b| b & 0x80 != 0));
            let bits = expanded.as_ref().map_or(requested, |p| p.as_slice());
            ensure(bits.len() <= 3 && bits.iter().zip(privileges).all(|(a, b)| a & !b == 0))?;
        }
        if (self.ram.is_some() || self.nvm.is_some())
            && (requested.first().is_some_and(|b| b & 0x80 != 0) || p1 == 0x40)
        {
            let mut allocated = [None; 2];
            let mut params = parameters;
            while !params.is_empty() {
                let field = der::take(&mut params)?;
                if field.tag == 0xef {
                    let mut system = field.value;
                    while !system.is_empty() {
                        let f = der::take(&mut system)?;
                        if matches!(f.tag, 0x82 | 0x83) {
                            allocated[usize::from(f.tag - 0x82)] = Some(number(f.value)?);
                        }
                    }
                }
            }
            for (i, limit) in [self.ram, self.nvm].into_iter().enumerate() {
                if let Some(limit) = limit {
                    if let Some(size) = allocated[i] {
                        ensure(size <= limit)?;
                    } else if p1 != 0x40 {
                        let chain = profile
                            .image
                            .domain_ancestry(aid)
                            .map_err(|_| Sw::CONDITIONS)?;
                        ensure(
                            chain
                                .iter()
                                .filter_map(|a| profile.image.domain_grant(a))
                                .any(|g| {
                                    if i == 0 {
                                        g.volatile.is_some()
                                    } else {
                                        g.nonvolatile.is_some()
                                    }
                                }),
                        )?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn lv<'a>(data: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (&first, rest) = data.split_first().ok_or(Sw::DATA)?;
    let (len, tail) = match first {
        0..=128 => (usize::from(first), rest),
        0x81..=0x83 => {
            let (digits, tail) = rest
                .split_at_checked(usize::from(first & 0x7f))
                .ok_or(Sw::DATA)?;
            let len = digits.iter().fold(0usize, |n, &b| n * 256 + usize::from(b));
            (len, tail)
        }
        _ => return Err(Sw::DATA),
    };
    let (value, tail) = tail.split_at_checked(len).ok_or(Sw::DATA)?;
    *data = tail;
    Ok(value)
}

/// Apply to a non-provider (ANY_AUTHENTICATED) session after secure messaging has been verified.
pub(crate) fn authorize(
    raw: Option<&[u8]>,
    profile: &CardProfile,
    aid: &[u8],
    [_, ins, p1, p2]: [u8; 4],
    data: &[u8],
    recipient: Option<&[u8]>,
) -> Result<()> {
    let domain = profile
        .image
        .security_domains()
        .find(|d| d.aid == aid)
        .ok_or(Sw::CONDITIONS)?;
    // Annex B.6 requires the cumulative DELETE prefix even for an SD
    // that holds Global Delete without Authorized Management.
    let cumulative_delete = (ins, p2) == (0xe4, 0x40);
    if !cumulative_delete
        && !domain
            .privileges
            .get(1)
            .is_some_and(|flags| flags & 0x40 != 0)
    {
        // The regular handler checks the SD's privileges and mandatory tokens.
        return Ok(());
    }
    let rules = Rules::parse(raw.unwrap_or_default())?;
    match ins {
        0x12 | 0xca | 0xf2 | 0xf0 | 0xd8 | 0xe8 | 0x2a | 0x82 | 0x78 | 0x7a => Ok(()),
        0xe4 if data.first() != Some(&0x4f) => Ok(()), // DELETE [key(s)]; command handler checks validity.
        0xe4 => {
            let mut tail = data;
            let target = der::next(&mut tail, 0x4f)?.value;
            ensure(
                rules
                    .deletable
                    .iter()
                    .any(|prefix| target.starts_with(prefix)),
            )
        }
        0xe6 => rules.install(profile, aid, p1 & 0x7f, p2, data),
        0xe2 if recipient.is_some() => Ok(()),
        0xe2 if p1 & 0x80 == 0 => Ok(()), // Domain STORE DATA publishes only the reassembled final block.
        0xe2 => rules.store(p1, data),
        _ => Err(Sw::CONDITIONS),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn install_delete_and_memory_rules_apply_to_the_effective_arguments() {
        use crate::der::wrap;
        const APP: &[u8] = &[0xf0, 1, 2, 3, 4];
        const ELF: &[u8] = &[0xf0, 5, 6, 7, 8];
        let upp = include_bytes!("../../../../vesta-testkit/fixtures/tca/8.2.6.15-v2.der");
        let path = crate::restart_tests::database_with_upp("scp11-bf20", upp, None);
        let host = crate::host::Host::open(&path, None).unwrap();
        let profile = &host.card.profiles()[0];
        let actor = profile.image.security_domains().next().unwrap().aid;
        let registry = wrap(
            0xe3,
            &[
                wrap(0x8a, APP),
                wrap(0x8a, ELF),
                wrap(0xc5, &[0x80, 0x80, 0]),
            ]
            .concat(),
        );
        let limits = wrap(0xef, &[wrap(0x82, &[0, 32]), wrap(0x8e, APP)].concat());
        let encoded = [registry, limits].concat();
        let check = |ins, p1, p2, data: &[u8]| {
            authorize(
                Some(&encoded),
                profile,
                actor,
                [0x84, ins, p1, p2],
                data,
                None,
            )
        };
        let install = |elf: &[u8], app: &[u8], privileges: &[u8], ram: u8| {
            let params = wrap(0xef, &wrap(0x82, &[0, ram]));
            let mut data = Vec::new();
            for field in [elf, &[], app, privileges, params.as_slice(), &[]] {
                data.push(field.len() as u8);
                data.extend_from_slice(field);
            }
            data
        };
        let app = [APP, &[1]].concat();
        assert_eq!(check(0xe4, 0, 0, &wrap(0x4f, &app)), Ok(()));
        assert_eq!(check(0xe4, 0, 0, &wrap(0x4f, ELF)), Err(Sw::CONDITIONS));
        assert_eq!(check(0xe6, 12, 0, &install(ELF, &app, &[0x80], 32)), Ok(()));
        for invalid in [
            install(&[0xf1; 5], &app, &[0x80], 32),
            install(ELF, &[0xf1; 5], &[0x80], 32),
            install(ELF, &app, &[0x80], 33),
            install(ELF, &app, &[0x80, 0xc0, 0], 32),
        ] {
            assert_eq!(check(0xe6, 12, 0, &invalid), Err(Sw::CONDITIONS));
        }
        drop(host);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn store_uses_exact_tag_or_dgi_and_checks_every_object() {
        let rules = Rules::parse(&[0xef, 9, 0x8b, 2, 0, 0x70, 0x8c, 3, 0x42, 0x5f, 0x50]).unwrap();
        assert!(rules.store(0x90, &[0x42, 1, 1, 0x5f, 0x50, 1, 2]).is_ok());
        assert_eq!(
            rules.store(0x90, &[0x42, 1, 1, 0x45, 1, 2]),
            Err(Sw::CONDITIONS)
        );
        assert!(rules.store(0x88, &[0, 0x70, 2, 0x45, 0]).is_ok());
        assert_eq!(rules.store(0x88, &[0, 0x71, 0]), Err(Sw::CONDITIONS));
        assert!(Rules::parse(&[0xef, 3, 0x8c, 1, 0x5f]).is_err());
        assert!(Rules::parse(&[0xe3, 4, 0xc5, 2, 0, 0]).is_err());
        assert!(Rules::parse(&[0xef, 6, 0xbb, 1, 0, 0x8c, 1, 0x42]).is_ok());
    }
}
