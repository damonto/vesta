//! Security Domain recognition templates and GET DATA responses.
use super::*;

// GP Annex H, format 1. Each supported SCP option has its own tag 64.
pub(super) fn recognition_data(domain: &SecurityDomain<'_>) -> Result<Vec<u8>> {
    const GP: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xfc, 0x6b]; // 1.2.840.114283
    let mut fields = tlv(6, &[GP, &[1]].concat());
    let mut protocols = BTreeSet::new();
    domain
        .for_each_supported_protocol(|scp, option| {
            protocols.insert((scp, option));
        })
        .map_err(|_| Sw::DATA)?;
    for (scp, option) in protocols {
        let mut oid = GP.to_vec();
        oid.push(4);
        if scp >= 0x80 {
            oid.push(0x81);
        }
        oid.extend([scp & 0x7f, option]);
        wire::put(&mut fields, 0x64, &tlv(6, &oid));
    }
    Ok(tlv(0x73, &fields))
}

// GP Amendment B §3.8 and §3.11. Each selector requests a single
// top-level sub-TLV, including its tag and length in the response.
fn administration_parameter(selector: u16, list: &[u8], object: Option<&[u8]>) -> Result<Vec<u8>> {
    let (0x5c, [requested]) = wire::single(list)? else {
        return Err(Sw::DATA);
    };
    let set = vesta_profile::security_domain::ParameterSet::from_tag(selector).ok_or(Sw::DATA)?;
    if !set.allows(u16::from(*requested)) {
        return Err(Sw::DATA);
    }
    let mut fields = object.ok_or(Sw::UNKNOWN)?;
    while !fields.is_empty() {
        let (tag, value) = wire::take(&mut fields)?;
        if tag == u16::from(*requested) {
            return Ok(tlv(tag, value));
        }
    }
    Err(Sw::UNKNOWN)
}

pub(crate) fn domain_data(
    profile: &CardProfile,
    domain: &SecurityDomain<'_>,
    c: &Command<'_>,
    data: &[u8],
    authenticated_level: Option<u8>,
    memory: (u32, u32),
    backend: &mut dyn CardBackend,
) -> Result<(Vec<u8>, u16)> {
    if c.le != Some(256) {
        return Err(Sw::LENGTH);
    }
    let tag = u16::from_be_bytes([c.p1, c.p2]);
    if tag == 0x2f00 {
        if c.ins != if c.cla & 0x80 != 0 { 0xca } else { 0xcb } {
            return Err(Sw::PARAM);
        }
        if data != [0x5c, 0] {
            return Err(Sw::DATA);
        }
        let global = has_global_registry(domain);
        let mut result = Vec::new();
        for entry in visible_entries(profile, (!global).then_some(domain.aid), 0x40) {
            if global || entry.parent == domain.aid {
                wire::put(&mut result, 0x61, &tlv(0x4f, entry.aid));
            }
        }
        if global {
            for aid in profile.image.application_aids() {
                wire::put(&mut result, 0x61, &tlv(0x4f, aid));
            }
        }
        return Ok((result, 0x9000));
    }
    if c.ins != 0xca {
        return Err(Sw::PARAM);
    }
    if matches!(tag, 0xbf21 | 0xff33 | 0xff34) || tag == 0x83 && c.cla & 0x80 != 0 {
        return Ok((
            backend.get_scp11_data(
                &profile.image.scp11_domain(domain.aid).ok_or(Sw::UNKNOWN)?,
                tag,
                data,
            )?,
            0x9000,
        ));
    }
    if !data.is_empty() && !matches!(tag, 0xa5 | 0xf5) {
        return Err(Sw::LENGTH);
    }
    let objects = profile
        .image
        .management_data(domain)
        .map_err(|_| Sw::DATA)?;
    let value = match tag {
        0x42 => objects.provider_id.ok_or(Sw::UNKNOWN)?.to_vec(),
        0xc2 if domain
            .privileges
            .get(2)
            .is_some_and(|bits| bits & 0x80 != 0) =>
        {
            backend
                .receipt_counter(&profile.wire_iccid(), domain.aid)?
                .to_be_bytes()
                .to_vec()
        }
        0x45 => objects.image_number.ok_or(Sw::UNKNOWN)?.to_vec(),
        0x5f50 => objects.manager_url.ok_or(Sw::UNKNOWN)?.to_vec(),
        0x66 => match objects.recognition {
            Some(data) => data.to_vec(),
            None => recognition_data(domain)?,
        },
        0x67 if profile
            .image
            .security_domains()
            .next()
            .is_some_and(|issuer| issuer.aid == domain.aid) =>
        {
            objects.capabilities.ok_or(Sw::UNKNOWN)?.to_vec()
        }
        // The parameters can include network access credentials. Read them only
        // through this domain's secure channel or its authenticated RAM TAR.
        0x85 | 0xa5 | 0xf4 | 0xf5 if authenticated_level.is_none() => return Err(Sw(0x6982)),
        0x85 => objects.administration_session.ok_or(Sw::UNKNOWN)?.to_vec(),
        0xf4 => objects.dns_resolution.ok_or(Sw::UNKNOWN)?.to_vec(),
        0xa5 => administration_parameter(tag, data, objects.administration_session)?,
        0xf5 => administration_parameter(tag, data, objects.dns_resolution)?,
        0xd3 => alloc::vec![authenticated_level.unwrap_or(0)],
        0xff21 => {
            // Each enabled Profile presents its own UICC application registry.
            let count = profile.image.security_domains().count()
                + profile.image.rfm_instances().count()
                + profile.image.application_aids().count()
                + profile
                    .details
                    .ara
                    .iter()
                    .flat_map(|rules| rules.provider_aids())
                    .count()
                + profile.image.applets.len()
                + usize::from(profile.has_ara_master());
            let count = u32::try_from(count).map_err(|_| Sw::DATA)?.to_be_bytes();
            let first = count
                .iter()
                .position(|&b| b != 0)
                .unwrap_or(count.len() - 1);
            crate::es10::extended_resources(&count[first..], memory.0, memory.1)
        }
        0xe0 => {
            let mut info = Vec::new();
            let mut records = domain.key_information().map_err(|_| Sw::DATA)?;
            let iccid = profile.wire_iccid();
            let complete = backend.stored_domain_keysets(&iccid, domain.aid)?;
            let partial = backend.incomplete_domain_keysets(&iccid, domain.aid)?;
            let managed = backend.managed_key_versions(&iccid, domain.aid)?;
            records.retain(|record| !managed.contains(&record[1]));
            let transport = backend.transport_key_slots(&iccid, domain.aid)?;
            for (version, width, mask) in complete
                .into_iter()
                .map(|(v, w)| (v, w, 7))
                .chain(partial)
                .chain(transport)
            {
                for slot in 0..3 {
                    let id = slot + 1;
                    if mask & (1 << slot) != 0
                        && !records.iter().any(|entry| entry[..2] == [id, version])
                    {
                        records.push(alloc::vec![id, version, 0x88, width]);
                    }
                }
            }
            for record in records {
                wire::put(&mut info, 0xc0, &record);
            }
            info
        }
        _ => return Err(Sw::UNKNOWN),
    };
    Ok((
        if c.cla & 0x80 == 0 {
            value
        } else {
            tlv(tag, &value)
        },
        0x9000,
    ))
}
