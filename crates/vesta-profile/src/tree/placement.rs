//! Place template and generic files in the current application directory.
use super::*;

pub(super) fn attribute(mut fcp: &[u8], wanted: u16) -> Result<Option<&[u8]>> {
    while !fcp.is_empty() {
        let (tag, value) = take(&mut fcp)?;
        if tag == wanted {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

// SAIP §8.3.3 encodes a single absolute EF.ARR record, optionally preceded by its FID.
fn valid_profile_arr(value: &[u8]) -> bool {
    matches!(value, [1..=254] | [_, _, 1..=254])
}

pub(super) fn check_template_ef_fcp(mut fcp: &[u8]) -> Result<()> {
    while !fcp.is_empty() {
        let (tag, value) = take_generic_field(&mut fcp)?;
        match tag {
            0x8b if !valid_profile_arr(value) => return Err(Error::Encoding),
            0x84 | 0xc6 => return Err(Error::Encoding),
            0x80 | 0x82 | 0x83 | 0x88 | 0x8a | 0x8b | 0xa5 | 0xc7 => (),
            _ => return Err(Error::Unsupported),
        }
    }
    Ok(())
}

// TS 102 221 table 11.7b. A nonzero high nibble denotes a proprietary value.
pub(super) fn reserved_life_cycle(value: u8) -> bool {
    matches!(value, 2 | 8..=11)
}

// TCA §8.3.3 fixes the descriptor of a template directory and reserves
// size, SFI and proprietaryEFInfo for elementary files.
pub(super) fn check_template_directory_fcp(mut fcp: &[u8], allow_zero_mf_arr: bool) -> Result<()> {
    let mut seen = BTreeSet::new();
    while !fcp.is_empty() {
        let (tag, value) = take(&mut fcp)?;
        match tag {
            0x83 if value.len() != 2 => return Err(Error::Encoding),
            0x8a if !matches!(value, [n] if !reserved_life_cycle(*n)) => {
                return Err(Error::Encoding)
            }
            // Some v2 USIM and ISIM templates explicitly reference MF EF.ARR
            // record zero. Preserve it so rule_record denies access without
            // substituting the template default.
            0x8b if allow_zero_mf_arr && value == [0x2f, 0x06, 0] => (),
            0x8b if !valid_profile_arr(value) => return Err(Error::Encoding),
            0x83 | 0x84 | 0x8a | 0x8b | 0xc6 | 0xc7 => (),
            0x80 | 0x82 | 0x88 | 0xa5 => return Err(Error::Encoding),
            _ => return Err(Error::Unsupported),
        }
        if !seen.insert(tag) {
            return Err(Error::Encoding);
        }
    }
    Ok(())
}

pub(super) fn directory(
    img: &mut InstalledProfile,
    parent: &[u8],
    fcp: &[u8],
    mf: bool,
    default: Option<&templates::Ef>,
    identification: u16,
) -> Result<Vec<u8>> {
    let fid = if mf {
        0x3f00
    } else {
        match attribute(fcp, 0x83)? {
            Some(raw) => u16::from_be_bytes(raw.try_into().map_err(|_| Error::Encoding)?),
            None => default.ok_or(Error::Encoding)?.fid,
        }
    };
    let name = attribute(fcp, 0x84)?;
    if name.is_some()
        && (mf
            || fid == 0xffff
            || !parent.is_empty()
            || name.is_some_and(|v| !(5..=16).contains(&v.len()) || img.has_aid(v)))
    {
        return Err(Error::Conflict);
    }
    let parent = if mf {
        &[][..]
    } else {
        &img.children(parent).ok_or(Error::Conflict)?.path
    };
    let path = if mf {
        vec![]
    } else {
        if parent.len() >= 8 || img.entry(parent, fid).is_some() || img.directory(parent).is_none()
        {
            return Err(Error::Conflict);
        }
        [parent, &fid.to_be_bytes()].concat()
    };
    if img.directory(&path).is_some() {
        return Err(Error::Conflict);
    }
    let app = name
        .map(Vec::from)
        .or_else(|| img.directory(parent).map(|d| d.application.clone()))
        .unwrap_or_default();
    let link = attribute(fcp, 0xc7)?.filter(|p| !p.is_empty());
    let (children, references) = if let Some(link) = link {
        if name.is_some() || mf || attribute(fcp, 0xc6)?.is_some() {
            return Err(Error::Encoding);
        }
        let source = img.directory(link).ok_or(Error::Conflict)?;
        let target = &img.directories[source.children];
        if target.path.is_empty() || target.is_application() || parent.starts_with(&target.path) {
            return Err(Error::Conflict);
        }
        (source.children, source.references.clone())
    } else {
        (
            img.directories.len(),
            attribute(fcp, 0xc6)?.ok_or(Error::Encoding)?.to_vec(),
        )
    };
    let life_cycle = match attribute(fcp, 0x8a)? {
        None => {
            if link.is_some() {
                img.directories[children].life_cycle
            } else {
                5
            }
        }
        Some([n]) => *n,
        _ => return Err(Error::Encoding),
    };
    let linked_descriptor = link.map(|_| img.directories[children].descriptor);
    let descriptor = match attribute(fcp, 0x82)? {
        Some([kind @ (0x38 | 0x78), coding]) => [*kind, *coding],
        Some(_) => return Err(Error::Encoding),
        None => linked_descriptor.unwrap_or([default.map_or(0x78, |d| d.kind), 0x21]),
    };
    if linked_descriptor.is_some_and(|source| descriptor != source) {
        return Err(Error::Conflict);
    }
    // This constructor consumes SAIP Fcp. Its ASN.1 permits referenced
    // attributes only, even when the template supplies a default ARR.
    let mut attributes = fcp;
    let mut reference = None;
    while !attributes.is_empty() {
        match take(&mut attributes)? {
            (0x8c | 0xab, _) => return Err(Error::Unsupported),
            (0x8b, value) if reference.is_none() && access::valid_reference(value) => {
                reference = Some(value);
            }
            (0x8b, _) => return Err(Error::Encoding),
            _ => (),
        }
    }
    let arr = expanded_reference(reference.unwrap_or(&[14]), path.len() <= 2);
    img.directories.push(Directory {
        modified_status: false,
        entry_state: Default::default(),
        path: path.clone(),
        application: app,
        descriptor,
        children,
        references,
        pin_objects: link.and_then(|_| img.directories[children].pin_objects.clone()),
        identification,
        element: 0,
        fields_offset: 0,
        arr,
        life_cycle,
    });
    Ok(path)
}

// Current NAA is updated only when an ADF is created. Some subsequent templates
// create DFs beneath that ADF, and OPT templates continue at its root.
/// TCA template context for the current Profile Element.
pub(crate) struct FilePolicy {
    version: PackageVersion,
    pub(crate) identification: u16,
}

impl FilePolicy {
    pub fn new(identification: u16, version: PackageVersion) -> Self {
        Self {
            identification,
            version,
        }
    }
}

pub(crate) fn template_files(
    img: &mut InstalledProfile,
    template: templates::FileTemplate,
    mut fields: &[u8],
    app: &mut Vec<u8>,
    scope: &mut Vec<u8>,
    policy: &mut FilePolicy,
    budget: &mut usize,
) -> Result<()> {
    let pe = template.pe;
    let usim_33 = template.uses_33_usim_fields();
    let check_df_fields =
        (template.is_usim_df() || matches!(pe, 0xb1 | 0xb2 | 0xbb)) || (usim_33 && pe != 0xb4);
    if check_df_fields && fields.first() != Some(&0xa2) {
        return Err(Error::Encoding);
    }
    let root = if matches!(pe, 0xb0..=0xb3 | 0xb5 | 0xb9) {
        vec![]
    } else {
        app.clone()
    };
    if !matches!(pe, 0xb0..=0xb3 | 0xb5 | 0xb9) && root.is_empty() {
        return Err(Error::Conflict);
    }
    let mut dir = root.clone();
    let mut first_dir = None;
    // ASN.1 component numbers (TCA §8.3.4). For extension detection use
    // the last field known across supported schema revisions. The selected
    // template still controls which of those known files can be installed.
    let (last_component, required): (u8, &[usize]) = match pe {
        0xb0 => (7, &[2, 4, 5, 6]),
        0xb1 => (4, &[2]),
        0xb2 => (47, &[2]),
        0xb3 => (25, &[2, 3, 4, 8, 13, 14, 18, 22]),
        0xb4 => (87, &[]),
        0xb5 => (8, &[2, 3, 4, 5, 6, 8]),
        0xb6 => (15, &[]),
        0xb7 => (19, &[2]),
        0xb8 => (6, &[2]),
        0xb9 => (36, &[]),
        0xba => (68, &[]),
        0xbb => (9, &[2, 4]),
        0xbc => (21, &[2]),
        0xbd | 0xbe => (3, &[2]),
        0xbf1f => (8, &[2]),
        _ => return Err(Error::RequiredTemplate),
    };
    let complete = |supplied: &BTreeSet<usize>| {
        if pe == 0xb9 {
            // Every File in PE-CSIM is mandatory.
            (2..=36).all(|n| supplied.contains(&n))
        } else {
            required.iter().all(|n| supplied.contains(n))
        }
    };
    let mut previous = 0;
    let mut supplied = BTreeSet::new();
    while !fields.is_empty() {
        // EXTENSIBILITY IMPLIED permits unknown trailing components. Distinguish
        // their PE status from a malformed length or a missing mandatory File.
        if has_trailing_extension(fields, last_component)? {
            if complete(&supplied) {
                return Err(Error::Unsupported);
            }
            return Err(Error::Encoding);
        }
        if fields[0] & 0xe0 != 0xa0 {
            return Err(Error::Encoding);
        }
        let (tag, object) = take(&mut fields)?;
        if tag < 0xa2 || tag <= previous {
            return Err(Error::Encoding);
        }
        previous = tag;
        validate_fields(object, 0)?;
        let number = templates::number(tag);
        if (usim_33 || (check_df_fields && number != 2)) && template.optional(number).is_none() {
            return Err(Error::Encoding);
        }
        let telecom_directory = template.telecom_directory_field(number);
        // A child file requires its containing template directory.
        if telecom_directory.is_some_and(|group| group != number && !supplied.contains(&group)) {
            return Err(Error::Conflict);
        }
        supplied.insert(number);
        let primary = tag == 0xa2 && !matches!(pe, 0xb4 | 0xb6 | 0xba);
        // Explicit DF FCP or the template's mandatory directory.
        let subdir = telecom_directory == Some(number) && !primary;
        if primary || subdir {
            let mut commands = object;
            let (cmd, fcp) = take(&mut commands)?;
            if cmd != 0xa1 || !commands.is_empty() {
                return Err(Error::Unsupported);
            }
            let parent: &[u8] = if subdir {
                first_dir.as_deref().ok_or(Error::Conflict)?
            } else {
                &root
            };
            let allow_zero_mf_arr =
                primary && policy.version == PackageVersion::V2 && matches!(pe, 0xb3 | 0xb5);
            check_template_directory_fcp(fcp, allow_zero_mf_arr)?;
            let adf = matches!(pe, 0xb3 | 0xb5 | 0xb9);
            if attribute(fcp, 0x84)?.is_some() != adf {
                return Err(Error::Encoding);
            }
            if let Some(link) = attribute(fcp, 0xc7)? {
                policy.version.check_link(link)?;
            }
            dir = directory(
                img,
                parent,
                fcp,
                pe == 0xb0 && primary,
                template.optional(number).as_ref(),
                policy.identification,
            )?;
            if primary {
                first_dir = Some(dir.clone());
            }
            if primary && matches!(pe, 0xb0 | 0xb3 | 0xb5 | 0xb9) {
                *app = dir.clone();
            }
            continue;
        }
        let default = number
            .checked_sub(3)
            .and_then(|idx| template.created().nth(idx))
            .or_else(|| template.optional(number));
        // TCA §8.3.2: doNotCreate has no effect on MF files.
        let mut remaining = if pe == 0xb0 && object == [0x80, 0] {
            &[][..]
        } else {
            object
        };
        let mut next_fid = default.map(|d| d.fid);
        loop {
            let mut cursor = remaining;
            if !cursor.is_empty() {
                let (tag, value) = take(&mut cursor)?;
                match tag {
                    0xa1 => check_template_ef_fcp(value)?,
                    0x62 => return Err(Error::Unsupported),
                    _ => (),
                }
            }
            while !cursor.is_empty() && cursor[0] != 0xa1 {
                take(&mut cursor)?;
            }
            let block = &remaining[..remaining.len() - cursor.len()];
            if block == [0x80, 0] && template.created().len() == 0 {
                return Err(Error::Encoding);
            }
            let version = policy.version;
            match parse_file_definition(block, &dir, budget, (default.as_ref(), next_fid), version)?
            {
                FileDefinition::DoNotCreate => (),
                FileDefinition::Skipped(fid) => next_fid = fid.checked_add(1),
                FileDefinition::Create(file, link) => {
                    next_fid = file.fid.checked_add(1);
                    img.register_file(file, link)?;
                }
            }
            if cursor.is_empty() {
                break;
            }
            remaining = cursor;
        }
    }
    // TCA §8.3.4: an omitted mandatory File is distinct from an empty
    // File that requests template defaults.
    if !complete(&supplied) {
        return Err(Error::Encoding);
    }
    for (i, default) in template.created().enumerate() {
        if !supplied.contains(&(i + 3)) {
            let dir = first_dir.as_deref().ok_or(Error::Encoding)?;
            if let FileDefinition::Create(file, link) = parse_file_definition(
                &[],
                dir,
                budget,
                (Some(&default), Some(default.fid)),
                policy.version,
            )? {
                img.register_file(file, link)?;
            }
        }
    }
    if let Some(path) = first_dir {
        let d = img.directory(&path).ok_or(Error::Conflict)?;
        *scope = if !d.application.is_empty() && path.len() == 2 {
            d.application.clone()
        } else {
            path
        };
    }
    Ok(())
}

// TS 102 221 table 11.5 and TS 102 222 §6.3.2.2. Bit 7 controls sharing;
// bit 4 distinguishes working and internal EFs for the ordinary structures.
pub(super) fn valid_ef_descriptor(value: &[u8]) -> bool {
    match value {
        [0x39 | 0x79, 0x21] => true,
        [kind, 0x21] => kind & !0x48 == 1,
        [kind, 0x21, 0, 1..=255] if kind & !0x48 == 2 => true,
        [kind, 0x21, 0, 1..=254] if kind & !0x48 == 6 => true,
        _ => false,
    }
}

// The known Generic File Management commands and FCP fields have short tags.
fn take_generic_field<'a>(input: &mut &'a [u8]) -> Result<(u16, &'a [u8])> {
    if input.first().is_some_and(|tag| tag & 31 == 31) {
        take_unmapped_tag(input)
    } else {
        take(input)
    }
}

// TCA §8.3.5 defines a different FCP field set for ordinary and linked
// files. Validate it at admission, before resolving a link to its backing EF.
fn check_generic_fcp(
    mut fcp: &[u8],
    position: &mut PePosition,
    version: PackageVersion,
) -> Result<bool> {
    let mut linked_details = false;
    let mut fields = Vec::new();
    let mut directory = None;
    while !fcp.is_empty() {
        position.mark(fcp);
        let (tag, value) = take_generic_field(&mut fcp)?;
        let expected = match tag & !0x20 {
            0x85 => 0xa5, // proprietaryEFInfo is constructed.
            known @ (0x80 | 0x82 | 0x83 | 0x84 | 0x88 | 0x8a | 0x8b | 0xc6 | 0xc7) => known,
            _ => return Err(Error::Unsupported),
        };
        if tag != expected || fields.iter().any(|&(seen, _)| seen == tag) {
            return Err(Error::Encoding);
        }
        match tag {
            0x82 => {
                directory = Some(match value {
                    [0x38 | 0x78, 0x21] => true,
                    ef if valid_ef_descriptor(ef) => false,
                    _ => return Err(Error::Encoding),
                });
            }
            // SAIP §8.3.2 requires minimal efFileSize. Legacy v2 encoders also
            // emit fixed-width u16 values. file_size still checks overflow.
            0x80 if version == PackageVersion::V2 && matches!(value, [0, _]) => (),
            0x80 if matches!(value, [] | [0, _, ..]) => return Err(Error::Encoding),
            0x8a if !matches!(value, [n] if !reserved_life_cycle(*n)) => {
                return Err(Error::Encoding)
            }
            0x8b if !valid_profile_arr(value) => return Err(Error::Encoding),
            // Legacy v2 encoders put an empty placeholder or file details
            // before linkPath. In either case the backing EF supplies the flags.
            0xa5 => {
                linked_details = version == PackageVersion::V2
                    && !fields.iter().any(|&(seen, _)| seen == 0xc7)
                    && (value.is_empty() || matches!(value, [0xc0, 1, flags] if flags & 0x3f == 0));
            }
            0xc7 if value.is_empty() => return Err(Error::Encoding),
            _ => (),
        }
        fields.push((tag, position.offset));
    }

    let directory = directory.ok_or(Error::Encoding)?;
    let linked = fields.iter().any(|&(tag, _)| tag == 0xc7);
    for (tag, offset) in fields {
        let allowed = match tag {
            0x84 | 0xc6 => directory && !linked,
            0x88 => !directory,
            0xa5 => !directory && (!linked || linked_details),
            0x80 => !directory && !linked,
            _ => true,
        };
        if !allowed {
            position.offset = offset;
            return Err(Error::Encoding);
        }
    }
    Ok(directory)
}

pub(crate) fn generic_files(
    img: &mut InstalledProfile,
    mut fields: &[u8],
    (app, scope): (&mut Vec<u8>, &mut Vec<u8>),
    policy: &mut FilePolicy,
    budget: &mut usize,
    position: &mut PePosition,
) -> Result<()> {
    let mut lists = position.required(&mut fields, 0xa1)?;
    if lists.is_empty() {
        return Err(Error::Encoding);
    }
    let mut first_dir = None;
    let mut dir = Vec::new();
    enum Selection {
        None,
        Ignored,
        File(usize),
    }
    let mut filled_ber = BTreeSet::new();
    let mut selected = Selection::None;
    let mut offset = 0usize;
    while !lists.is_empty() {
        position.mark(lists);
        let mut ops = required(&mut lists, 0x30)?;
        if ops.is_empty() {
            return Err(Error::Encoding);
        }
        while !ops.is_empty() {
            position.mark(ops);
            let start = ops;
            let (tag, v) = take_generic_field(&mut ops)?;
            match tag {
                0x80 => {
                    if v.len() > 8 || !v.len().is_multiple_of(2) || img.directory(v).is_none() {
                        return Err(Error::Conflict);
                    }
                    dir = v.to_vec();
                    selected = Selection::None;
                    offset = 0;
                }
                0x62 => {
                    let is_directory = {
                        let directory = check_generic_fcp(v, position, policy.version)?;
                        position.mark(start);
                        directory
                    };
                    if is_directory {
                        if attribute(v, 0x8b)?.is_none() {
                            return Err(Error::Encoding);
                        }
                        let is_adf = attribute(v, 0x84)?.is_some();
                        let mf = img.directories.is_empty()
                            && !is_adf
                            && attribute(v, 0x83)? == Some(&[0x3f, 0]);
                        if let Some(link) = attribute(v, 0xc7)? {
                            policy.version.check_link(link)?;
                        }
                        dir = directory(
                            img,
                            if is_adf { &[] } else { &dir },
                            v,
                            mf,
                            None,
                            policy.identification,
                        )?;
                        if is_adf {
                            *app = dir.clone();
                        }
                        if first_dir.is_none() {
                            first_dir = Some(dir.clone());
                        }
                        selected = Selection::None;
                    } else {
                        if attribute(v, 0x8b)?.is_none() {
                            return Err(Error::Encoding);
                        }
                        let definition = &start[..start.len() - ops.len()];
                        selected = match parse_file_definition(
                            definition,
                            &dir,
                            budget,
                            (None, None),
                            policy.version,
                        )? {
                            FileDefinition::Skipped(_) => Selection::Ignored,
                            FileDefinition::DoNotCreate => return Err(Error::Encoding),
                            FileDefinition::Create(file, link) => {
                                Selection::File(img.register_file(file, link)?)
                            }
                        };
                    }
                    offset = 0;
                }
                2 => {
                    if matches!(selected, Selection::None)
                        || matches!(selected, Selection::File(i) if img.files[i].ber.is_some())
                    {
                        return Err(Error::Encoding);
                    }
                    offset = offset
                        .checked_add(usize::from(unsigned(v)?))
                        .ok_or(Error::Limit)?;
                }
                0x81 => {
                    let index = match selected {
                        Selection::None => return Err(Error::Encoding),
                        Selection::Ignored => continue,
                        Selection::File(index) => index,
                    };
                    let file = &mut img.files[index];
                    let end = offset.checked_add(v.len()).ok_or(Error::Limit)?;
                    if let Some(ber) = file.ber {
                        if end > ber.limits.ceiling() {
                            return Err(Error::Limit);
                        }
                        let allocation = ber.allocation(end.max(file.data.len()), 0);
                        let growth = allocation.saturating_sub(file.provisioned_size);
                        *budget = budget
                            .checked_sub(growth)
                            .ok_or(Error::InsufficientMemory)?;
                        file.provisioned_size += growth;
                        if end > file.data.len() {
                            file.data.resize(end, 0);
                        }
                        filled_ber.insert(index);
                    }
                    let data = &mut file.data;
                    data.get_mut(offset..end)
                        .ok_or(Error::Limit)?
                        .copy_from_slice(v);
                    offset = end;
                }
                // Correct class and number, but the wrong DER construction bit.
                0xa0 | 0x42 | 0x22 | 0xa1 => return Err(Error::Encoding),
                _ => return Err(Error::Unsupported),
            }
        }
    }
    // The command list is the last defined component of this extensible PE.
    position.finish_sequence(fields, 1)?;
    for index in filled_ber {
        let data = &img.files[index].data;
        if ber_file::used(data)? != data.len() {
            return Err(Error::Encoding);
        }
    }
    if let Some(path) = first_dir {
        let dir = img.directory(&path).ok_or(Error::Conflict)?;
        *scope = if dir.is_application() {
            dir.application.clone()
        } else {
            path
        };
    }
    Ok(())
}
