//! Security Domain STORE DATA objects (GP §11.11 and TS 102 226 §8.2.1.8).
use super::{ManagementData, ParameterSet, SecurityDomain};
use crate::{required, take, validate_fields, Error, InstalledProfile, Result};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};

const RECORD: u8 = 0x88;

/// Read a DGI header without requiring the entire value in this block.
pub fn dgi_header(input: &mut &[u8]) -> Result<(u16, usize)> {
    let [hi, lo, size, rest @ ..] = *input else {
        return Err(Error::Encoding);
    };
    let (size, data) = if *size == 0xff {
        let (size, data) = rest.split_first_chunk::<2>().ok_or(Error::Encoding)?;
        (usize::from(u16::from_be_bytes(*size)), data)
    } else {
        (usize::from(*size), rest)
    };
    *input = data;
    Ok((u16::from_be_bytes([*hi, *lo]), size))
}

pub(super) fn take_dgi<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    let (id, size) = dgi_header(input)?;
    let (value, rest) = input.split_at_checked(size).ok_or(Error::Encoding)?;
    *input = rest;
    Ok((id, value))
}

/// GP §11.11.2.3 permits splitting an object's value, but its header must fit in one block.
fn block_remainder(mut block: &[u8], mut remaining: usize, dgi: bool) -> Result<usize> {
    loop {
        let Some(rest) = block.get(remaining..) else {
            return Ok(remaining - block.len());
        };
        if rest.is_empty() {
            return Ok(0);
        }
        block = rest;
        remaining = if dgi {
            let (id, size) = dgi_header(&mut block)?;
            if id != 0x0070 {
                return Err(Error::Unsupported);
            }
            size
        } else {
            crate::take_tag(&mut block)?;
            crate::take_length(&mut block)?
        };
    }
}

fn collect_public_objects(
    mut fields: &[u8],
    issuer: bool,
    domain: &SecurityDomain<'_>,
    dgi: bool,
    objects: &mut BTreeMap<(u16, Vec<u8>), Vec<u8>>,
) -> Result<()> {
    if fields.is_empty() {
        return Err(Error::Encoding);
    }
    while !fields.is_empty() {
        let original = fields;
        let (tag, value) = take(&mut fields)?;
        let mut kind = tag;
        let key = match tag {
            0x42 | 0x45 | 0x66 | 0x67 | 0x5f50 => {
                check_object(tag, value, issuer)?;
                Vec::new()
            }
            0xa6 if !dgi => {
                let payload = fields;
                let (object, reference) = domain.scp11_object(value, &mut fields)?;
                if object == 0x70 && payload.first() == Some(&0x92) {
                    return Err(Error::Encoding);
                }
                kind = object;
                reference.to_vec()
            }
            _ => return Err(Error::Unsupported),
        };
        objects.insert(
            (kind, key),
            original[..original.len() - fields.len()].to_vec(),
        );
    }
    Ok(())
}

/// SAIP §8.7.3 passes each octet string intact to the installed domain.
pub(super) fn process_data_objects(
    mut commands: &[u8],
    issuer: bool,
    domain: &SecurityDomain<'_>,
) -> Result<Vec<u8>> {
    let mut objects = BTreeMap::new();
    let mut assembled = Vec::new();
    let mut remaining = 0;
    let mut next = 0u8;
    let mut format = 0;
    if commands.is_empty() {
        return Err(Error::Encoding);
    }
    while !commands.is_empty() {
        let command = required(&mut commands, 4)?;
        let [0x80, 0xe2, p1, p2, body @ ..] = command else {
            return Err(Error::Unsupported);
        };
        if next == 0 {
            format = p1 & 0x7f;
            if !matches!(format, 0x08 | 0x10) {
                return Err(Error::Unsupported);
            }
        }
        let apdu = crate::apdu::CommandBody::parse(body).ok_or(Error::Encoding)?;
        if *p2 != next || p1 & 0x7f != format || apdu.le.is_some() || apdu.data.is_empty() {
            return Err(Error::Encoding);
        }
        if assembled.len() + apdu.data.len() > 65536 {
            return Err(Error::Limit);
        }
        let dgi = format == 0x08;
        remaining = block_remainder(apdu.data, remaining, dgi)?;
        assembled.extend_from_slice(apdu.data);
        if p1 & 0x80 == 0 {
            next = next.checked_add(1).ok_or(Error::Encoding)?;
            continue;
        }
        if remaining != 0 {
            return Err(Error::Encoding);
        }
        if dgi {
            let mut input = assembled.as_slice();
            while !input.is_empty() {
                collect_public_objects(
                    take_dgi(&mut input)?.1,
                    issuer,
                    domain,
                    true,
                    &mut objects,
                )?;
            }
        } else {
            collect_public_objects(&assembled, issuer, domain, false, &mut objects)?;
        }
        next = 0;
        assembled.clear();
    }
    if next != 0 {
        return Err(Error::Encoding);
    }
    Ok(objects.into_values().flatten().collect())
}

impl InstalledProfile {
    /// Make one atomic replacement for this SD's overrides. The journal prefix is
    /// independent of value lengths so a later update replaces the same record.
    /// Apply SCP11c counter rules to authenticated allowlist updates.
    pub fn management_record(
        &self,
        aid: &[u8],
        input: &[u8],
        dgi: bool,
        scp11c: bool,
    ) -> Result<Vec<u8>> {
        let issuer = self.is_issuer_domain(aid)?;
        let domain = self
            .security_domains()
            .find(|sd| sd.aid == aid)
            .ok_or(Error::Conflict)?;
        let current = self.management_data(&domain)?;
        let mut objects: BTreeMap<(u16, Vec<u8>), Vec<u8>> = BTreeMap::new();
        // Forbidden lists are keyed by third-party SD, ordinary objects by tag alone.
        let mut merge = |mut values: &[u8], stored: bool| -> Result<()> {
            if values.is_empty() {
                return Err(Error::Encoding);
            }
            while !values.is_empty() {
                let original = values;
                let (tag, value) = take(&mut values)?;
                if let Some(set) = ParameterSet::from_tag(tag) {
                    if !stored && dgi {
                        return Err(Error::Encoding);
                    }
                    let full = u16::from(set.tag());
                    if tag != full {
                        let key = (full, Vec::new());
                        let base = if let Some(prior) = objects.get(&key) {
                            required(&mut prior.as_slice(), full)?
                        } else {
                            match set {
                                ParameterSet::Administration => current.administration_session,
                                ParameterSet::Dns => current.dns_resolution,
                            }
                            .unwrap_or_default()
                        };
                        objects.insert(key, set.patch(base, value)?);
                        continue;
                    }
                }
                let key = if tag == 0xbe {
                    if value.len() > usize::from(u8::MAX) || dgi && !stored {
                        return Err(Error::Encoding);
                    }
                    let mut files = value;
                    let target = super::aid(&mut files)?;
                    if !stored {
                        self.validate_forbidden_files(aid, target, files)?;
                    }
                    let key = (tag, target.to_vec());
                    if files.is_empty() {
                        objects.remove(&key);
                        continue;
                    }
                    key
                } else if tag == 0xa6 {
                    if !stored && dgi {
                        return Err(Error::Encoding);
                    }
                    let mut payload = values;
                    let (kind, reference) = domain.scp11_object(value, &mut values)?;
                    let key = (kind, reference.to_vec());
                    if !stored && kind == 0x70 {
                        // §7.9 defines one allowlist for one CA per command.
                        if original.len() != input.len() || !values.is_empty() {
                            return Err(Error::Encoding);
                        }
                        let header = &original[..original.len() - payload.len()];
                        let (counter, _) = super::ca_kloc::allowlist(&mut payload)?;
                        if scp11c != counter.is_some() {
                            return Err(Error::Encoding);
                        }
                        let view = self.scp11_domain(aid).ok_or(Error::Conflict)?;
                        if let Some(old) = view.allowlist_counter(reference)? {
                            if counter.is_some_and(|new| new <= old) {
                                return Err(Error::Encoding);
                            }
                            if counter.is_none() {
                                let mut encoded = header.to_vec();
                                encoded.extend_from_slice(&[0x92, 2]);
                                encoded.extend_from_slice(&old.to_be_bytes());
                                encoded.extend_from_slice(&original[header.len()..]);
                                objects.insert(key, encoded);
                                continue;
                            }
                        }
                    }
                    key
                } else {
                    check_object(tag, value, issuer)?;
                    (tag, Vec::new())
                };
                objects.insert(key, original[..original.len() - values.len()].to_vec());
            }
            Ok(())
        };
        if let Some(previous) = self.domain_objects.get(aid) {
            merge(previous, true)?;
        }
        if dgi {
            let mut input = input;
            if input.is_empty() {
                return Err(Error::Encoding);
            }
            while !input.is_empty() {
                let (id, data) = take_dgi(&mut input)?;
                if id != 0x0070 {
                    return Err(Error::Unsupported);
                }
                merge(data, false)?;
            }
        } else {
            merge(input, false)?;
        }
        let mut record = vec![
            RECORD,
            u8::try_from(aid.len()).map_err(|_| Error::Encoding)?,
        ];
        record.extend_from_slice(aid);
        for encoded in objects.into_values() {
            record.extend(encoded);
        }
        Ok(record)
    }

    fn is_issuer_domain(&self, aid: &[u8]) -> Result<bool> {
        self.security_domains()
            .position(|sd| sd.aid == aid)
            .map(|index| index == 0)
            .ok_or(Error::Conflict)
    }

    pub(crate) fn domain_record(record: &[u8]) -> Result<Option<(&[u8], &[u8])>> {
        if record.first() != Some(&RECORD) {
            return Ok(None);
        }
        let mut fields = record;
        let aid = required(&mut fields, u16::from(RECORD))?;
        if !(5..=16).contains(&aid.len()) {
            return Err(Error::Encoding);
        }
        Ok(Some((aid, fields)))
    }

    pub(crate) fn restore_domain_objects(&mut self, aid: &[u8], fields: &[u8]) -> Result<()> {
        let issuer = self.is_issuer_domain(aid)?;
        let mut body = fields;
        let mut previous = None;
        while !body.is_empty() {
            let (tag, value) = take(&mut body)?;
            let key = if tag == 0xbe {
                let mut files = value;
                let target = super::aid(&mut files)?;
                if value.len() > usize::from(u8::MAX)
                    || target == aid
                    || files.is_empty()
                    || !self.security_domains().any(|sd| sd.aid == target)
                {
                    return Err(Error::Encoding);
                }
                while !files.is_empty() {
                    super::aid(&mut files)?;
                }
                (tag, target)
            } else if tag == 0xa6 {
                let domain = self
                    .security_domains()
                    .find(|sd| sd.aid == aid)
                    .ok_or(Error::Conflict)?;
                {
                    let (kind, reference) = domain.scp11_object(value, &mut body)?;
                    (kind, &reference[..])
                }
            } else {
                check_object(tag, value, issuer)?;
                (tag, &[][..])
            };
            if previous.is_some_and(|prior| key <= prior) {
                return Err(Error::Encoding);
            }
            previous = Some(key);
        }
        let size = |bytes: &[u8]| -> Result<u32> {
            if bytes.is_empty() {
                return Ok(0);
            }
            u32::try_from(2 + aid.len() + bytes.len()).map_err(|_| Error::Limit)
        };
        let old = self
            .domain_objects
            .get(aid)
            .map(|v| size(v))
            .transpose()?
            .unwrap_or(0);
        self.resize_private_nvm(aid, old, size(fields)?)?;
        if fields.is_empty() {
            self.domain_objects.remove(aid);
        } else {
            self.domain_objects.insert(aid.into(), fields.into());
        }
        Ok(())
    }

    fn owns_load_file(&self, owner: &[u8], issuer: &[u8], aid: &[u8]) -> bool {
        self.load_files()
            .any(|f| f.aid == aid && f.security_domain.unwrap_or(issuer) == owner)
    }

    fn validate_forbidden_files(
        &self,
        owner: &[u8],
        target: &[u8],
        mut files: &[u8],
    ) -> Result<()> {
        if !self.security_domains().any(|sd| sd.aid == target) || owner == target {
            return Err(Error::Conflict);
        }
        let issuer = self.security_domains().next().ok_or(Error::Conflict)?.aid;
        while !files.is_empty() {
            let aid = super::aid(&mut files)?;
            if !self.owns_load_file(owner, issuer, aid) {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }

    /// TS 102 226 §8.2.1.8 applies only to new LOAD operations. A policy
    /// issued by an SD covers files currently associated with that SD.
    pub fn check_load_access(&self, target: &[u8], cap: &[u8]) -> Result<()> {
        let mut forbidden = BTreeSet::new();
        let issuer = self.security_domains().next().ok_or(Error::Conflict)?.aid;
        for (owner, objects) in &self.domain_objects {
            let mut body = objects.as_slice();
            while !body.is_empty() {
                let (tag, mut files) = take(&mut body)?;
                if tag == 0xbe && super::aid(&mut files)? == target {
                    while !files.is_empty() {
                        let aid = super::aid(&mut files)?;
                        if self.owns_load_file(owner, issuer, aid) {
                            forbidden.insert(aid);
                        }
                    }
                }
            }
        }
        if !forbidden.is_empty() {
            crate::cap::check_import_access(cap, &forbidden)?;
        }
        Ok(())
    }

    pub fn has_forbidden_load_files(&self) -> bool {
        self.domain_objects.values().any(|objects| {
            let mut body = objects.as_slice();
            while let Ok((tag, _)) = take(&mut body) {
                if tag == 0xbe {
                    return true;
                }
            }
            false
        })
    }

    /// Read the personalized values with SAIP defaults for every untouched tag.
    pub fn management_data<'a>(
        &'a self,
        domain: &SecurityDomain<'a>,
    ) -> Result<ManagementData<'a>> {
        let mut objects = domain.management_data;
        if let Some(defaults) = self.domain_process_data.get(domain.aid) {
            objects.read_objects(defaults)?;
        }
        if let Some(overrides) = self.domain_objects.get(domain.aid) {
            objects.read_objects(overrides)?;
        }
        Ok(objects)
    }
}

fn check_object(tag: u16, value: &[u8], issuer: bool) -> Result<()> {
    match tag {
        0x42 | 0x45 | 0x5f50 if !value.is_empty() => Ok(()),
        0x66 => {
            validate_fields(value, 0)?;
            let mut body = value;
            while !body.is_empty() {
                let (tag, mut recognition) = take(&mut body)?;
                if tag == 0x73 {
                    let authority = required(&mut recognition, 6)?;
                    return (authority == [0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b, 1])
                        .then_some(())
                        .ok_or(Error::Encoding);
                }
            }
            Err(Error::Encoding)
        }
        0x67 if issuer => validate_fields(value, 0),
        0x85 => ParameterSet::Administration.validate(value),
        0xf4 => ParameterSet::Dns.validate(value),
        _ => Err(Error::Encoding),
    }
}
