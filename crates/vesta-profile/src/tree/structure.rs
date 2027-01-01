//! TS 102 222 structural changes. Physical slots retain their identity while a card is powered.
use super::*;
use crate::ber_file;
mod create_fcp;
use zeroize::Zeroize;

impl Directory {
    // Some SAIP v2 producers supply the TS 102 221 C6 value instead of
    // the key list. Preserve the qualifiers, never the supplied status bits.
    pub(crate) fn decode_v2_pin_status(&mut self) -> Result<()> {
        if self.references.first() == Some(&0x90) {
            let template = create_fcp::directory_fields(self.descriptor[0], &self.references)?;
            self.pin_objects = Some(template.pin_objects.to_vec());
            self.references = template.references;
        }
        Ok(())
    }
}

#[derive(Default, Clone, PartialEq, Eq)]
pub(crate) struct EntryState {
    pub(crate) deleted: bool,
    pub(super) dirty: bool,
    // Original CREATE parameters for a runtime entry. UPP entries have no such record.
    created: Option<alloc::boxed::Box<CreatedEntry>>,
}

#[derive(Clone, PartialEq, Eq)]
struct CreatedEntry {
    parameters: Vec<u8>,
    compact_rule: Option<Vec<u8>>,
}

impl EntryState {
    fn created(parameters: &[u8], compact_rule: Option<Vec<u8>>) -> Self {
        Self {
            deleted: false,
            dirty: true,
            created: Some(alloc::boxed::Box::new(CreatedEntry {
                parameters: parameters.to_vec(),
                compact_rule,
            })),
        }
    }

    pub(crate) fn inline_attributes(&self) -> Option<(u16, &[u8])> {
        let entry = self.created.as_ref()?;
        let tag = if entry.compact_rule.is_some() {
            0x8c
        } else {
            0xab
        };
        Some((tag, attribute(&entry.parameters, tag).ok()??))
    }

    pub(crate) fn inline_rule(&self) -> Option<&[u8]> {
        let entry = self.created.as_ref()?;
        entry
            .compact_rule
            .as_deref()
            .or_else(|| self.inline_attributes().map(|(_, bytes)| bytes))
    }

    pub(crate) fn is_created(&self) -> bool {
        self.created.is_some()
    }
}

pub(crate) enum StructurePlan {
    File(InstalledFile),
    Directory(Directory),
    Delete { files: Vec<usize>, dirs: Vec<usize> },
}

enum CreateMode<'a> {
    Command {
        growth_limit: Option<u32>,
        platform_mf_files: &'a [u16],
    },
    Restore(Option<RestoredFile>),
}

enum RestoredFile {
    Size(usize),
    Ber(ber_file::Limits, Vec<u8>),
}

/// Selection left by a successful terminal CREATE FILE command.
pub enum CreatedFile {
    Directory(Vec<u8>),
    Elementary { fid: u16, record: Option<usize> },
}

type RemovedFile = (usize, bool, zeroize::Zeroizing<Vec<u8>>);

#[derive(Clone)]
pub(crate) enum StructureUndo {
    NewFile,
    NewDirectory,
    Delete {
        files: Vec<RemovedFile>,
        dirs: Vec<(usize, bool)>,
    },
}

impl StructureUndo {
    pub(crate) fn restore(self, tree: &mut MutableFiles<'_>) {
        match self {
            Self::NewFile => {
                tree.files.pop();
            }
            Self::NewDirectory => {
                tree.directories.pop();
            }
            Self::Delete { files, dirs } => {
                for (index, dirty, mut data) in files {
                    let file = &mut tree.files[index];
                    file.entry_state.deleted = false;
                    file.entry_state.dirty = dirty;
                    file.data = core::mem::take(&mut *data);
                }
                for (index, dirty) in dirs {
                    let state = &mut tree.directories[index].entry_state;
                    state.deleted = false;
                    state.dirty = dirty;
                }
            }
        }
    }
}

fn field(fcp: &[u8], tag: u16) -> Result<&[u8]> {
    attribute(fcp, tag)?.ok_or(Error::Encoding)
}

/// TS 102 221 §8.3 also forbids collisions between adjacent directory levels.
/// A DF link exposes its target's children at each location of the link.
fn adjacent_fid_exists(tree: ProfileFiles<'_>, current: &Directory, fid: u16) -> bool {
    use alloc::collections::BTreeSet;

    let mut parents = BTreeSet::new();
    let mut children = BTreeSet::new();
    let live = || tree.directories.iter().filter(|d| d.is_present());
    for dir in live() {
        let Some((parent, _)) = dir.path.split_last_chunk::<2>() else {
            continue; // MF has no parent.
        };
        if dir.children == current.children {
            parents.insert(parent);
        }
        if parent == current.path {
            children.insert(tree.directories[dir.children].path.as_slice());
        }
    }
    let adjacent = |path: &[u8]| parents.contains(path) || children.contains(path);
    let id = fid.to_be_bytes();
    live().any(|dir| {
        dir.path.strip_suffix(id.as_slice()).is_some_and(|parent| {
            adjacent(parent) || parents.contains(tree.directories[dir.children].path.as_slice())
        })
    }) || tree
        .files
        .iter()
        .any(|file| !file.entry_state.deleted && file.fid == fid && adjacent(&file.aid))
}

impl<'a> ProfileFiles<'a> {
    /// Storage directory for an administrative operation. Following a DF link
    /// must keep the entire addressed path inside the same MF or ADF.
    pub fn administrative_parent(self, path: &[u8]) -> Result<&'a [u8]> {
        let storage = self.children(path).ok_or(Error::Conflict)?;
        if storage.path != path {
            let root = path
                .get(..2)
                .and_then(|component| self.directory(component))
                .filter(|dir| dir.is_application())
                .map_or(&[][..], |dir| dir.path.as_slice());
            if !self.contains_scoped_directory(root, path)
                || !self.contains_scoped_directory(root, &storage.path)
            {
                return Err(Error::Unsupported);
            }
        }
        Ok(&storage.path)
    }
}

impl StructurePlan {
    pub(crate) fn create(
        tree: ProfileFiles<'_>,
        path: &[u8],
        fcp: &[u8],
        growth_limit: Option<u32>,
        platform_mf_files: &[u16],
    ) -> Result<Self> {
        Self::prepare_create(
            tree,
            path,
            fcp,
            CreateMode::Command {
                growth_limit,
                platform_mf_files,
            },
        )
    }

    fn prepare_create(
        tree: ProfileFiles<'_>,
        path: &[u8],
        fcp: &[u8],
        mode: CreateMode<'_>,
    ) -> Result<Self> {
        let parent = tree.children(path).ok_or(Error::Conflict)?;
        let path = parent.path.as_slice();
        if fcp.len() > 1024 || tree.directories.len() + tree.files.len() >= 16_384 {
            return Err(Error::Limit);
        }
        let (growth_limit, platform_mf_files, restore) = match mode {
            CreateMode::Command {
                growth_limit,
                platform_mf_files,
            } => (growth_limit, platform_mf_files, None),
            CreateMode::Restore(file) => (None, &[][..], file),
        };
        let parameters = create_fcp::parse(fcp)?;
        let fid = parameters.fid;
        if tree.conflicts_with_mf_file(path, fid, platform_mf_files) {
            return Err(Error::Conflict);
        }
        if reserved_create_fid(fid) || is_environment_classes(path, fid) {
            return Err(Error::Unsupported);
        }
        let child = [path, &fid.to_be_bytes()].concat();
        if tree.directory(&child).is_some()
            || tree.entry(path, fid).is_some()
            || adjacent_fid_exists(tree, parent, fid)
        {
            return Err(Error::Conflict);
        }
        let state = EntryState::created(fcp, parameters.compact_rule);
        if let Some(directory) = parameters.directory {
            if restore.is_some() {
                return Err(Error::Conflict);
            }
            if let Some(name) = directory.name {
                if !path.is_empty() {
                    return Err(Error::Encoding);
                }
                if tree.adf(name).is_some() {
                    return Err(Error::DuplicateApplication);
                }
            }
            if child.len() > 8 {
                return Err(Error::Limit);
            }
            return Ok(Self::Directory(Directory {
                entry_state: state,
                modified_status: false,
                path: child,
                application: directory.name.unwrap_or(&parent.application).to_vec(),
                references: directory.references,
                pin_objects: Some(directory.pin_objects.to_vec()),
                identification: parent.identification,
                element: parent.element,
                fields_offset: parent.fields_offset,
                arr: parameters.arr.to_vec(),
                life_cycle: parameters.life_cycle,
                descriptor: [directory.kind, 0x21],
                children: tree.directories.len(),
            }));
        }
        let mut remaining = PROFILE_FILE_BUDGET.saturating_sub(tree.allocated_file_bytes());
        if let Some(limit) = growth_limit {
            remaining = remaining.min(limit.saturating_sub(tree.file_growth()) as usize);
        }
        // A newly created file can have been shrunk later. Only its final size
        // counts on recovery; its original initialization uses at most 65535 bytes.
        let mut create_budget = if restore.is_some() || parameters.ber.is_some() {
            usize::from(u16::MAX)
        } else {
            remaining
        };
        let FileDefinition::Create(mut file, None) = initialize_file(
            FileSource::Administrative,
            fcp,
            &[],
            path,
            &mut create_budget,
            (None, None),
        )?
        else {
            return Err(Error::Unsupported);
        };
        match (restore, parameters.ber) {
            (Some(RestoredFile::Size(size)), None) => {
                file.check_resize_len(size)?;
                file.data.resize(size, 0xff);
                file.data.shrink_to_fit();
            }
            (Some(RestoredFile::Ber(limits, data)), Some(_)) => {
                file.restore_ber_file(limits, data)?
            }
            (None, Some(limits)) => file.restore_ber_file(limits, Vec::new())?,
            (None, None) => (),
            _ => return Err(Error::Conflict),
        }
        if file.allocated_bytes() > remaining {
            return Err(Error::InsufficientMemory);
        }
        if file.sfi.is_some_and(|sfi| {
            // Platform EFs use their five low FID bits for SFI (TS 102 221 §8.3).
            path.is_empty() && platform_mf_files.iter().any(|id| (*id as u8 & 31) == sfi)
                || tree
                    .files
                    .iter()
                    .any(|f| !f.entry_state.deleted && f.aid == path && f.sfi == Some(sfi))
        }) {
            return Err(Error::Conflict);
        }
        file.provisioned_size = 0;
        file.content_index = tree.files.len();
        file.entry_state = state;
        file.modified = true;
        file.resized = file.ber.is_some();
        Ok(Self::File(file))
    }

    pub(crate) fn delete(tree: ProfileFiles<'_>, path: &[u8], fid: u16) -> Result<Self> {
        let base = &tree.children(path).ok_or(Error::Conflict)?.path;
        if is_environment_classes(base, fid) {
            return Err(Error::Unsupported);
        }
        let (files, dirs): (Vec<_>, Vec<_>) = if let Some(index) = tree.entry_index(base, fid) {
            (vec![index], Vec::new())
        } else {
            let child = [base.as_slice(), &fid.to_be_bytes()].concat();
            tree.directory(&child).ok_or(Error::Conflict)?;
            (
                tree.files
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| !f.entry_state.deleted && f.aid.starts_with(&child))
                    .map(|(i, _)| i)
                    .collect(),
                tree.directories
                    .iter()
                    .enumerate()
                    .filter(|(_, d)| !d.entry_state.deleted && d.path.starts_with(&child))
                    .map(|(i, _)| i)
                    .collect(),
            )
        };
        // A surviving link must never reference erased or subsequently reused backing storage.
        if tree.files.iter().enumerate().any(|(i, f)| {
            !f.entry_state.deleted
                && files.binary_search(&i).is_err()
                && files.binary_search(&f.content_index).is_ok()
        }) || tree.directories.iter().enumerate().any(|(i, d)| {
            !d.entry_state.deleted
                && dirs.binary_search(&i).is_err()
                && dirs.binary_search(&d.children).is_ok()
        }) {
            return Err(Error::Unsupported);
        }
        Ok(Self::Delete { files, dirs })
    }

    pub(crate) fn apply(
        self,
        storage: &dyn WritableFiles,
        tree: &mut MutableFiles<'_>,
        tx: &mut Option<crate::jcvm::Transaction>,
    ) -> Result<()> {
        let cost = core::mem::size_of::<StructureUndo>()
            + match &self {
                Self::Delete { files, dirs } => {
                    files
                        .iter()
                        .map(|&i| core::mem::size_of::<RemovedFile>() + tree.files[i].data.len())
                        .sum::<usize>()
                        + dirs.len() * core::mem::size_of::<(usize, bool)>()
                }
                _ => 0,
            };
        if tx
            .as_ref()
            .is_some_and(|tx| cost > tx.unused_capacity as usize)
        {
            return Err(Error::Limit);
        }
        storage.before_structure(tree);
        let undo = match self {
            Self::File(file) => {
                tree.files.push(file);
                StructureUndo::NewFile
            }
            Self::Directory(dir) => {
                tree.directories.push(dir);
                StructureUndo::NewDirectory
            }
            Self::Delete { files, dirs } => {
                let mut saved = Vec::new();
                for index in files {
                    let file = &mut tree.files[index];
                    let data = zeroize::Zeroizing::new(core::mem::take(&mut file.data));
                    if tx.is_some() {
                        saved.push((index, file.entry_state.dirty, data));
                    }
                    file.entry_state.deleted = true;
                    file.entry_state.dirty = true;
                }
                let dirs = dirs
                    .into_iter()
                    .map(|index| {
                        let state = &mut tree.directories[index].entry_state;
                        let dirty = state.dirty;
                        state.deleted = true;
                        state.dirty = true;
                        (index, dirty)
                    })
                    .collect();
                StructureUndo::Delete { files: saved, dirs }
            }
        };
        if let Some(tx) = tx {
            tx.unused_capacity -= cost as i16;
            tx.files
                .push(crate::jcvm::file_view::FileUndo::Structure(undo));
        }
        Ok(())
    }
}

impl InstalledProfile {
    /// Create a child after authorizing CREATE FILE at the selected and backing directories.
    pub fn create_file(
        &mut self,
        path: &[u8],
        fcp: &[u8],
        growth_limit: u32,
        reserved_name: impl FnOnce(&[u8]) -> bool,
        supports_pins: impl FnOnce(ProfileFiles<'_>, &[u8]) -> bool,
    ) -> Result<CreatedFile> {
        self.create_file_with_platform(path, fcp, growth_limit, &[], reserved_name, supports_pins)
    }

    /// Create a child while reserving the FIDs and SFIs of platform-owned MF files.
    pub fn create_file_with_platform(
        &mut self,
        path: &[u8],
        fcp: &[u8],
        growth_limit: u32,
        platform_mf_files: &[u16],
        reserved_name: impl FnOnce(&[u8]) -> bool,
        supports_pins: impl FnOnce(ProfileFiles<'_>, &[u8]) -> bool,
    ) -> Result<CreatedFile> {
        let tree = self.file_tree();
        tree.administrative_parent(path)?;
        let plan = StructurePlan::create(tree, path, fcp, Some(growth_limit), platform_mf_files)?;
        let created = match &plan {
            StructurePlan::Directory(dir) => {
                let name = &dir.application;
                if dir.is_application()
                    && (reserved_name(name)
                        || self.applets.iter().any(|app| app.aid() == name)
                        || self.load_files().any(|load| load.aid == name)
                        || self.rfm_instances().any(|rfm| rfm.aid == name)
                        || self.security_domains().any(|domain| domain.aid == name))
                {
                    return Err(Error::DuplicateApplication);
                }
                if !dir.references.is_empty() && !supports_pins(tree, &dir.references) {
                    return Err(Error::Encoding);
                }
                if path.len() >= 8 {
                    return Err(Error::Limit);
                }
                let fid = dir.path.last_chunk::<2>().ok_or(Error::Encoding)?;
                CreatedFile::Directory([path, fid].concat())
            }
            StructurePlan::File(file) => {
                let record = (file.descriptor[0] & 7 == 6)
                    .then(|| file.data.len() / usize::from(file.descriptor[3]) - 1);
                CreatedFile::Elementary {
                    fid: file.fid,
                    record,
                }
            }
            _ => return Err(Error::Encoding),
        };
        self.apply_terminal_structure(plan)?;
        Ok(created)
    }

    /// Remove an authorized target and invalidate applet selections into its subtree.
    pub fn delete_file(&mut self, path: &[u8], fid: u16) -> Result<()> {
        let tree = self.file_tree();
        tree.administrative_parent(path)?;
        let plan = StructurePlan::delete(tree, path, fid)?;
        let StructurePlan::Delete { files, dirs } = &plan else {
            return Err(Error::Conflict);
        };
        let child = [path, &fid.to_be_bytes()].concat();
        let ef = tree.entry(path, fid).map(|entry| {
            let backing = &self.files[entry.content_index];
            (
                entry.content_index,
                entry.descriptor[0] & backing.descriptor[0] & 0x40 != 0,
            )
        });
        let exclusive_dir = tree
            .directory(&child)
            .is_some_and(|dir| dir.descriptor[0] & 0x40 == 0);
        // Collect first so an unavailable view cannot leave a partial update.
        let mut views = Vec::new();
        for (index, app) in self.applets.iter().enumerate() {
            let busy = match ef {
                Some((id, shared)) => !shared && app.holds_file_view(tree, id),
                None => exclusive_dir && app.holds_directory_view(tree, &child),
            };
            if busy {
                return Err(Error::Unsupported);
            }
            app.deleted_views(tree, files, dirs, |update| views.push((index, update)))
                .ok_or(Error::Conflict)?;
        }
        self.apply_terminal_structure(plan)?;
        for (index, update) in views {
            self.applets[index].replace_view(update);
        }
        Ok(())
    }

    fn apply_terminal_structure(&mut self, plan: StructurePlan) -> Result<()> {
        let (_, storage) = self.applet_files();
        let mut files = storage.borrow_files();
        plan.apply(&storage, &mut files, &mut None)
    }

    /// Paths whose old content, dimensions or lifecycle overlays must be discarded before saving.
    pub fn structural_invalidations(&self) -> impl Iterator<Item = (&[u8], u16)> {
        self.files
            .iter()
            .filter(|f| f.entry_state.dirty)
            .map(|f| (f.aid.as_slice(), f.fid))
    }

    /// Discard lifecycle overlays for removed directories and their replacements.
    pub fn structural_directory_invalidations(&self) -> impl Iterator<Item = &[u8]> {
        self.directories
            .iter()
            .filter(|d| d.entry_state.dirty)
            .map(|d| d.path.as_slice())
    }

    /// Canonical structural delta against the original UPP. Runtime slot indices are never persisted.
    pub fn structure_snapshot(&self) -> Option<Vec<u8>> {
        if !self.files.iter().any(|f| f.entry_state.dirty)
            && !self.directories.iter().any(|d| d.entry_state.dirty)
        {
            return None;
        }
        let mut out = b"VFS1".to_vec();
        let mut push = |kind: u8, path: &[u8], value: &[u8]| {
            out.push(kind);
            out.push(path.len() as u8);
            out.extend(path);
            out.extend((value.len() as u16).to_be_bytes());
            out.extend(value);
        };
        for f in &self.files {
            if f.entry_state.deleted && f.entry_state.created.is_none() {
                push(0, &f.aid, &f.fid.to_be_bytes());
            }
        }
        for d in self.directories.iter().rev() {
            if d.entry_state.deleted && d.entry_state.created.is_none() {
                push(1, &d.path, &[]);
            }
        }
        for d in &self.directories {
            if let Some(fcp) = d
                .entry_state
                .created
                .as_ref()
                .filter(|_| !d.entry_state.deleted)
            {
                push(2, &d.path[..d.path.len() - 2], &fcp.parameters);
            }
        }
        for f in &self.files {
            if let Some(fcp) = f
                .entry_state
                .created
                .as_ref()
                .filter(|_| !f.entry_state.deleted)
            {
                push(3, &f.aid, &fcp.parameters);
            }
        }
        Some(out)
    }

    pub fn restore_structure(&mut self, snapshot: &[u8]) -> Result<()> {
        self.restore_structure_with_sizes(snapshot, &[])
    }

    /// Restore an atomic structure/size overlay before applying byte content and status rows.
    pub fn restore_structure_with_sizes(
        &mut self,
        snapshot: &[u8],
        sizes: &[(Vec<u8>, u16, usize)],
    ) -> Result<()> {
        self.restore_file_layout(Some(snapshot), sizes, Vec::new())
    }

    /// Rebuild structural entries and both kinds of size overlay before publishing the tree.
    pub fn restore_file_layout(
        &mut self,
        snapshot: Option<&[u8]>,
        sizes: &[(Vec<u8>, u16, usize)],
        ber: Vec<ber_file::StoredFile>,
    ) -> Result<()> {
        if snapshot.is_none() && ber.is_empty() {
            return self.restore_file_sizes(sizes);
        }
        let mut pending = alloc::collections::BTreeMap::new();
        for (path, fid, size) in sizes {
            if pending
                .insert((path.clone(), *fid), RestoredFile::Size(*size))
                .is_some()
            {
                return Err(Error::Conflict);
            }
        }
        for file in ber {
            if pending
                .insert(
                    (file.parent, file.fid),
                    RestoredFile::Ber(file.limits, file.data),
                )
                .is_some()
            {
                return Err(Error::Conflict);
            }
        }
        let mut input = snapshot
            .unwrap_or(b"VFS1")
            .strip_prefix(b"VFS1")
            .ok_or(Error::Encoding)?;
        // Construct privately: callers can safely retry after a malformed overlay.
        let mut files = self.files.clone();
        let mut directories = self.directories.clone();
        let storage =
            AppletFiles::new(&mut files, &mut directories, &self.provisioning, self.iccid);
        let mut tree = storage.borrow_files();
        let mut previous = 0;
        let mut originals_checked = false;
        loop {
            // Validate before inserting anything: a recreated parent must never
            // mask an orphan or an invalidated GFM target in the saved UPP.
            if !originals_checked && input.first().is_none_or(|kind| *kind >= 2) {
                let view = storage.view(&tree);
                let mut size_changes = alloc::collections::BTreeMap::new();
                let mut ber_changes = Vec::new();
                for (index, f) in tree
                    .files
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| !f.entry_state.deleted)
                {
                    if view.directory(&f.aid).is_none()
                        || tree.files[f.content_index].entry_state.deleted
                    {
                        return Err(Error::Conflict);
                    }
                    if let Some(overlay) = pending.remove(&(f.aid.clone(), f.fid)) {
                        if index != f.content_index {
                            return Err(Error::Conflict);
                        }
                        match overlay {
                            RestoredFile::Size(size) => {
                                size_changes.insert(index, size);
                            }
                            RestoredFile::Ber(limits, data) => {
                                ber_changes.push((index, limits, data))
                            }
                        }
                    }
                }
                for d in tree.directories.iter().filter(|d| !d.entry_state.deleted) {
                    if view.directory(&d.path).is_none()
                        || tree.directories[d.children].entry_state.deleted
                    {
                        return Err(Error::Conflict);
                    }
                }
                for (index, limits, data) in ber_changes {
                    tree.files[index].restore_ber_file(limits, data)?;
                }
                apply_file_sizes(&mut tree.files, size_changes)?;
                originals_checked = true;
            }
            if input.is_empty() {
                break;
            }
            let (&kind, rest) = input.split_first().ok_or(Error::Encoding)?;
            let (&n, rest) = rest.split_first().ok_or(Error::Encoding)?;
            let (path, rest) = rest.split_at_checked(n.into()).ok_or(Error::Encoding)?;
            let (size, rest) = rest.split_first_chunk::<2>().ok_or(Error::Encoding)?;
            let (value, rest) = rest
                .split_at_checked(u16::from_be_bytes(*size).into())
                .ok_or(Error::Encoding)?;
            if path.len() > 8 || !path.len().is_multiple_of(2) || kind < previous {
                return Err(Error::Encoding);
            }
            let view = storage.view(&tree);
            match kind {
                0 => {
                    let fid = u16::from_be_bytes(value.try_into().map_err(|_| Error::Encoding)?);
                    let index = view.entry_index(path, fid).ok_or(Error::Conflict)?;
                    let file = &mut tree.files[index];
                    if file.aid != path
                        || file.entry_state.created.is_some()
                        || is_environment_classes(path, fid)
                    {
                        return Err(Error::Conflict);
                    }
                    file.data.zeroize();
                    file.data = Vec::new();
                    file.entry_state.deleted = true;
                }
                1 if !path.is_empty() && value.is_empty() => {
                    let index = tree
                        .directories
                        .iter()
                        .position(|d| !d.entry_state.deleted && d.path == path)
                        .ok_or(Error::Conflict)?;
                    let dir = &mut tree.directories[index];
                    if dir.entry_state.is_created() {
                        return Err(Error::Conflict);
                    }
                    dir.entry_state.deleted = true;
                }
                2 | 3 => {
                    if view.children(path).is_none_or(|d| d.path != path) {
                        return Err(Error::Conflict);
                    }
                    let fid = u16::from_be_bytes(
                        field(value, 0x83)?
                            .try_into()
                            .map_err(|_| Error::Encoding)?,
                    );
                    let restore = if kind == 3 {
                        pending.remove(&(path.to_vec(), fid))
                    } else {
                        None
                    };
                    let plan = StructurePlan::prepare_create(
                        view,
                        path,
                        value,
                        CreateMode::Restore(restore),
                    )?;
                    if (kind == 2) != matches!(plan, StructurePlan::Directory(_)) {
                        return Err(Error::Encoding);
                    }
                    plan.apply(&storage, &mut tree, &mut None)?;
                }
                _ => return Err(Error::Encoding),
            }
            previous = kind;
            input = rest;
        }
        if !pending.is_empty() {
            return Err(Error::Conflict);
        }
        drop(tree);
        for file in &mut files {
            file.entry_state.dirty = false;
            file.modified = false;
            file.resized = false;
        }
        for dir in &mut directories {
            dir.entry_state.dirty = false;
        }
        self.files = files;
        self.directories = directories;
        Ok(())
    }
}

impl EntryState {
    fn reclaimable(&self) -> bool {
        self.deleted && !self.dirty && self.created.is_some()
    }
}

/// Compact each index space independently. Links and their backing entries share that space.
fn compact_entries<T>(
    entries: &mut Vec<T>,
    state: impl Fn(&T) -> &EntryState,
    backing: impl Fn(&mut T) -> &mut usize,
) {
    if !entries.iter().any(|entry| state(entry).reclaimable()) {
        return;
    }
    let mut next = 0;
    let remap: Vec<_> = entries
        .iter()
        .map(|entry| {
            let index = next;
            next += usize::from(!state(entry).reclaimable());
            index
        })
        .collect();
    entries.retain_mut(|entry| {
        if state(entry).reclaimable() {
            return false;
        }
        let target = backing(entry);
        *target = remap[*target];
        true
    });
}

impl InstalledProfile {
    /// Persistent FileViews store paths. Callers must rebind retained file indices after compaction.
    /// Keep deleted UPP entries for snapshot generation and dirty entries for the next commit.
    pub fn reclaim_deleted_files_on_reset(&mut self) {
        compact_entries(
            &mut self.files,
            |f| &f.entry_state,
            |f| &mut f.content_index,
        );
        compact_entries(
            &mut self.directories,
            |d| &d.entry_state,
            |d| &mut d.children,
        );
    }
}
