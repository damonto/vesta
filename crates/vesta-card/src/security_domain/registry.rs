//! GlobalPlatform registry visibility, GET STATUS encoding and pagination.
use super::*;

pub(super) struct RegistryEntry<'a> {
    pub(super) aid: &'a [u8],
    pub(super) state: u8,
    pub(super) provider: Option<&'a [u8]>,
    pub(super) object: RegistryObject<'a>,
    pub(super) parent: &'a [u8],
}

pub(super) enum RegistryObject<'a> {
    Application {
        privileges: &'a [u8],
        package: Option<&'a [u8]>,
    },
    LoadFile {
        version: &'a [u8; 2],
        modules: &'a [Vec<u8>],
    },
}

impl RegistryEntry<'_> {
    fn legacy(&self, include_modules: bool) -> Result<Vec<u8>> {
        let mut entry = Vec::new();
        let append_aid = |bytes: &mut Vec<u8>, aid: &[u8]| -> Result<()> {
            bytes.push(u8::try_from(aid.len()).map_err(|_| Sw::DATA)?);
            bytes.extend_from_slice(aid);
            Ok(())
        };
        append_aid(&mut entry, self.aid)?;
        entry.push(self.state);
        match self.object {
            RegistryObject::Application { privileges, .. } => {
                entry.push(privileges.first().copied().unwrap_or(0));
            }
            RegistryObject::LoadFile { modules, .. } => {
                entry.push(0);
                if include_modules {
                    entry.push(u8::try_from(modules.len()).map_err(|_| Sw::DATA)?);
                    for aid in modules {
                        append_aid(&mut entry, aid)?;
                    }
                }
            }
        }
        Ok(entry)
    }

    fn encode(&self, tags: &[u16], menu: &[u8], profile: &CardProfile) -> Result<Vec<u8>> {
        let mut entry = Vec::new();
        for &tag in tags {
            let memory;
            let menu_template;
            let privilege_bytes;
            let value = match (tag, &self.object) {
                (0x8f..=0x92, _) => {
                    let grant = match tag {
                        0x8f | 0x90 => profile.image.domain_grant(self.aid),
                        _ => profile.image.remaining_domain_grant(self.aid),
                    };
                    let Some(grant) = grant else {
                        continue;
                    };
                    let Some(amount) = (if matches!(tag, 0x8f | 0x91) {
                        grant.nonvolatile
                    } else {
                        grant.volatile
                    }) else {
                        continue;
                    };
                    memory = amount.to_be_bytes();
                    if amount <= u16::MAX.into() {
                        &memory[2..]
                    } else {
                        &memory
                    }
                }
                (0x4f, _) => self.aid,
                (0x9f70, _) => core::slice::from_ref(&self.state),
                (0xc5, RegistryObject::Application { privileges, .. }) => {
                    // GP Table 11-36 includes all three bytes of assigned privileges.
                    privilege_bytes = match *privileges {
                        [first] => [*first, 0, 0],
                        [first, second, third] => [*first, *second, *third],
                        _ => return Err(Sw::DATA),
                    };
                    &privilege_bytes
                }
                (
                    0xc4,
                    RegistryObject::Application {
                        package: Some(aid), ..
                    },
                ) => *aid,
                (0x5f20, _) => match self.provider {
                    Some(id) => id,
                    None => continue,
                },
                (0xcf, RegistryObject::Application { .. }) => {
                    for value in profile.image.implicit_selection_parameters(self.aid) {
                        wire::put(&mut entry, tag, &[value]);
                    }
                    continue;
                }
                (0xce, RegistryObject::LoadFile { version, .. }) => version.as_slice(),
                (0x84, RegistryObject::LoadFile { modules, .. }) => {
                    for module in *modules {
                        wire::put(&mut entry, tag, module);
                    }
                    continue;
                }
                (0xea, RegistryObject::Application { .. }) => {
                    menu_template = tlv(0x80, menu);
                    &menu_template
                }
                (0xcc, _) => self.parent,
                (0xcf | 0xc4 | 0xc5 | 0xce | 0x84 | 0xea, _) => continue,
                _ => return Err(Sw::UNKNOWN),
            };
            wire::put(&mut entry, tag, value);
        }
        Ok(tlv(0xe3, &entry))
    }
}

pub(super) fn visible_entries<'a>(
    profile: &'a CardProfile,
    selected: Option<&'a [u8]>,
    subset: u8,
) -> Vec<RegistryEntry<'a>> {
    if subset == 8 {
        return profile
            .image
            .logically_deleted_load_files()
            .map(|f| RegistryEntry {
                aid: f.aid,
                state: 0,
                parent: &[],
                provider: None,
                object: RegistryObject::LoadFile {
                    version: f.version,
                    modules: &[],
                },
            })
            .collect();
    }
    // TCA §8.6.2 defines the first installed SD as the MNO-SD.
    let mut domains = profile.image.security_domains().peekable();
    let Some(mno) = domains.peek().map(|d| d.aid) else {
        return Vec::new();
    };
    let domains: Vec<_> = domains
        .map(|domain| {
            // The MNO-SD is associated with itself (TCA §8.7.3).
            let parent = domain.parent.unwrap_or(mno);
            RegistryEntry {
                aid: domain.aid,
                provider: domain.provider,
                state: domain.life_cycle,
                object: RegistryObject::Application {
                    privileges: domain.privileges,
                    package: Some(domain.package),
                },
                parent,
            }
        })
        .collect();
    if subset == 0x80 {
        // TCA §8.6.2 maps the UICC Issuer Security Domain to the MNO-SD.
        return domains.into_iter().take(1).collect();
    }
    let subtree = selected.map(|aid| descendants(&domains, aid));
    let visible = |aid: &[u8]| subtree.as_ref().is_none_or(|entries| entries.contains(aid));
    // TS 102 226 §8.2.1.6 permits combining b5 through b8. Requesting
    // load files with and without modules still returns each file only once.
    let files = profile
        .image
        .load_files()
        .filter(|file| visible(file.security_domain.unwrap_or(mno)))
        .map(|file| RegistryEntry {
            aid: file.aid,
            provider: file.provider,
            state: 1,
            parent: file.security_domain.unwrap_or(mno),
            object: RegistryObject::LoadFile {
                version: file.version,
                modules: if subset & 0x10 != 0 {
                    file.modules
                } else {
                    &[]
                },
            },
        });
    if subset & 0x40 == 0 {
        let issuer_count = usize::from(subset & 0x80 != 0);
        return domains
            .into_iter()
            .take(issuer_count)
            .chain(files)
            .collect();
    }
    let domains = domains.into_iter().filter(|d| visible(d.aid));
    let apps = profile
        .image
        .applets
        .iter()
        .filter(|app| visible(app.security_domain().unwrap_or(mno)))
        .map(move |app| RegistryEntry {
            aid: app.aid(),
            provider: app.provider(),
            state: app.life_cycle(),
            object: RegistryObject::Application {
                privileges: app.privileges(),
                package: Some(app.package_aid()),
            },
            parent: app.security_domain().unwrap_or(mno),
        });
    let ara_parent = profile.image.ara_security_domain().unwrap_or(mno);
    let ara = (profile.has_ara_master() && visible(ara_parent)).then_some(RegistryEntry {
        aid: crate::ARA_M_AID,
        provider: profile.image.ara_provider(),
        state: profile
            .image
            .native_application_state(crate::ARA_M_AID)
            .unwrap_or(7),
        object: RegistryObject::Application {
            privileges: &[0],
            package: Some(&crate::ARA_M_AID[..8]),
        },
        parent: ara_parent,
    });
    let rfm = profile.image.rfm_instances().filter_map(|instance| {
        let parent = instance.security_domain.unwrap_or(mno);
        visible(parent).then_some(RegistryEntry {
            aid: instance.aid,
            provider: None,
            state: instance.life_cycle,
            object: RegistryObject::Application {
                privileges: &[0],
                package: None,
            },
            parent,
        })
    });
    let registry = &profile.details.ara_client_registry;
    let clients = profile
        .details
        .ara
        .iter()
        .flat_map(|rules| rules.provider_aids())
        .filter_map(|aid| {
            let parent = registry.owner(aid).unwrap_or(mno);
            visible(parent).then_some(RegistryEntry {
                aid,
                provider: None,
                parent,
                state: if registry.is_locked(aid) { 0x87 } else { 7 },
                object: RegistryObject::Application {
                    privileges: &[0],
                    package: None,
                },
            })
        });
    let mut entries: Vec<_> = domains
        .chain(apps)
        .chain(ara)
        .chain(rfm)
        .chain(clients)
        .collect();
    if subset & 0x30 != 0 {
        entries.extend(files);
    }
    entries
}

// GP §11.4.2.3 includes indirect associations. Build the adjacency list
// once, so enumeration also terminates for cyclic personalization data.
fn descendants<'a>(entries: &[RegistryEntry<'a>], selected: &'a [u8]) -> BTreeSet<&'a [u8]> {
    let mut children = BTreeMap::<&[u8], Vec<&[u8]>>::new();
    for entry in entries {
        children.entry(entry.parent).or_default().push(entry.aid);
    }
    let mut visible = BTreeSet::new();
    let mut stack = alloc::vec![selected];
    while let Some(aid) = stack.pop() {
        if visible.insert(aid) {
            if let Some(nested) = children.get(aid) {
                stack.extend(nested);
            }
        }
    }
    visible
}

pub(super) fn has_global_registry(domain: &SecurityDomain<'_>) -> bool {
    domain
        .privileges
        .get(1)
        .is_some_and(|bits| bits & 0x04 != 0)
}

pub(crate) fn get_status(
    state: &mut DomainChannel,
    domain: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command,
    query: &[u8],
) -> Result<(Vec<u8>, u16)> {
    registry_status(state, domain, profile, c, query, RegistryScope::Visible)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegistryScope {
    Visible,
    RecipientOnly,
}

pub(crate) fn registry_status(
    state: &mut DomainChannel,
    domain: &SecurityDomain<'_>,
    profile: &CardProfile,
    c: &Command,
    query: &[u8],
    scope: RegistryScope,
) -> Result<(Vec<u8>, u16)> {
    let previous = state.next.take();
    // Amendment C Table 11-9 assigns b4 and b3. The two low bits remain RFU.
    let subset = c.p1 & 0xfc;
    if subset == 0 || subset != 8 && subset & 0x0c != 0 {
        return Err(Sw::PARAM);
    }
    let mut data = query;
    let (tag, prefix) = wire::take(&mut data)?;
    if tag != 0x4f || prefix.len() > 16 {
        return Err(Sw::DATA);
    }
    let tagged = c.p2 & 2 != 0;
    let continuation = c.p2 & 1 != 0;
    // Inapplicable default tags are omitted by each object's encoder.
    let mut tags: &[u8] = &[0x4f, 0x9f, 0x70, 0xc5, 0xea, 0x84];
    let mut life_cycle = None;
    let mut provider = None;
    let mut owner = None;
    let mut load_file = None;
    let mut version = None;
    while !data.is_empty() {
        let tag = wire::read_tag(&mut data)?;
        let value = wire::take_value(&mut data)?;
        match (tag, value) {
            (Some(0x5c), list) if tagged && !list.is_empty() && data.is_empty() => tags = list,
            (Some(0x9f70), [state]) if life_cycle.is_none() => life_cycle = Some(*state),
            (Some(0x5f20), id) if subset != 0x80 => {
                if id.is_empty() || provider.replace(id).is_some() {
                    return Err(Sw::DATA);
                }
            }
            (Some(0xcc), aid) if subset != 0x80 => {
                if !(5..=16).contains(&aid.len()) || owner.replace(aid).is_some() {
                    return Err(Sw::DATA);
                }
            }
            (Some(0xc4), aid) if subset != 0x80 => {
                if !(5..=16).contains(&aid.len()) || load_file.replace(aid).is_some() {
                    return Err(Sw::DATA);
                }
            }
            (Some(0xce), bytes) if subset != 0x80 => {
                let value: &[u8; 2] = bytes.try_into().map_err(|_| Sw::DATA)?;
                if version.replace(value).is_some() {
                    return Err(Sw::DATA);
                }
            }
            (Some(0x4f | 0x5c | 0x9f70), _) => return Err(Sw::DATA),
            _ => (), // GP §11.4.2.3 ignores unsupported additional search criteria.
        }
    }
    let start = if continuation {
        previous
            .filter(|cursor| {
                cursor.subset == subset && cursor.tagged == tagged && cursor.query == query
            })
            .ok_or(Sw::UNKNOWN)?
            .position
    } else {
        0
    };
    let limit = c.le.unwrap_or(256).min(256);
    // Global Registry grants read access within this Profile only (GP §11.4.2.3).
    let global = has_global_registry(domain);
    if subset == 8 && !global && !domain.privileges.get(1).is_some_and(|b| b & 0x10 != 0) {
        return Err(Sw(0x6982));
    }
    let issuer = profile
        .image
        .security_domains()
        .next()
        .ok_or(Sw::UNKNOWN)?
        .aid;
    let include_issuer = subset & 0x80 != 0;
    if include_issuer && !global && issuer != domain.aid {
        return Err(Sw(0x6982));
    }
    let entries = visible_entries(profile, (!global).then_some(domain.aid), subset)
        .into_iter()
        .filter(|e| {
            // GP §11.4.2.1 reserves the issuer for b8. Bit 7 selects
            // applications and supplementary security domains only.
            if scope == RegistryScope::RecipientOnly && e.aid != domain.aid {
                return false;
            }
            if e.aid == issuer {
                return include_issuer;
            }
            e.aid.starts_with(prefix)
                && life_cycle.is_none_or(|state| e.state == state)
                && provider.is_none_or(|wanted| e.provider == Some(wanted))
                && owner.is_none_or(|aid| e.parent == aid)
                && load_file.is_none_or(|aid| {
                    matches!(e.object, RegistryObject::Application { package: Some(p), .. } if p == aid)
                })
                && version.is_none_or(|v| {
                    matches!(e.object, RegistryObject::LoadFile { version, .. } if version == v)
                })
        });
    let mut requested = Vec::new();
    if !tagged {
        tags = &[];
    }
    while !tags.is_empty() {
        let tag = wire::read_tag(&mut tags)?.ok_or(Sw::UNKNOWN)?;
        if !requested.contains(&tag) {
            requested.push(tag);
        }
    }
    // TS 102 226 §8.2.1.6.1 uses positions in the card's entire menu,
    // including items outside the selected domain and disabled or locked items.
    let mut menus = BTreeMap::<&[u8], Vec<u8>>::new();
    if subset & 0x40 != 0 && requested.contains(&0xea) {
        for (index, (owner, item)) in profile.image.ordered_menu_entries().into_iter().enumerate() {
            let position = u8::try_from(index + 1).map_err(|_| Sw::DATA)?;
            menus.entry(owner.aid()).or_default().extend([
                position,
                item.id,
                u8::from(item.enabled),
            ]);
        }
    }
    let cursor = |position| RegistryCursor {
        subset,
        tagged,
        query: query.into(),
        position,
    };
    let mut page = Vec::new();
    for (index, entry) in entries.enumerate().skip(start) {
        let menu = menus.get(entry.aid).map_or(&[][..], Vec::as_slice);
        let record = if tagged {
            entry.encode(&requested, menu, profile)?
        } else {
            entry.legacy(subset & 0x10 != 0)?
        };
        if record.len() > limit && page.is_empty() && limit < 256 {
            if continuation {
                state.next = Some(cursor(start));
            }
            return Err(Sw::correct_length(record.len()));
        }
        // Keep each occurrence intact. The card's GET RESPONSE handling
        // transports a single oversized E3 across short APDU responses.
        if !page.is_empty() && page.len() + record.len() > limit {
            state.next = Some(cursor(index));
            return Ok((page, 0x6310));
        }
        page.extend(record);
    }
    if page.is_empty() {
        return Err(Sw::UNKNOWN);
    }
    Ok((page, 0x9000))
}
