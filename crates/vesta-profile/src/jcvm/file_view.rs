//! ETSI TS 102 241 §5. MF and named ADF FileView contexts with instance-specific access domains.
use super::shareable::PeerUndo;
use super::{
    util, ArrayKind, Error, ExceptionClass, Execution, HeapArray, HeapObject, Lifetime, MethodType,
    Value,
};
use crate::access::FileAccessDomain;
use crate::record_search::{gsm_seek, RecordSearch, SearchError, SearchResult};
use crate::{InstalledFile, ProfileFiles};
use zeroize::Zeroize;
mod resize;
mod structure;
pub(crate) use structure::removed_view;
pub(crate) type Selection = [u8; CONTEXT_SIZE];

#[derive(Clone, Copy)]
pub(crate) enum ViewUpdate {
    Selection(usize, Selection),
    AdfRoot(usize, i16),
}

impl ViewUpdate {
    pub(crate) fn replace(self, objects: &[HeapObject], arrays: &mut [HeapArray]) -> (Self, bool) {
        match self {
            Self::Selection(index, next) => {
                let array = &mut arrays[index];
                let previous = array
                    .bytes
                    .as_slice()
                    .try_into()
                    .expect("validated FileView selection");
                array.bytes.copy_from_slice(&next);
                (
                    Self::Selection(index, previous),
                    array.lifetime == Lifetime::Persistent,
                )
            }
            Self::AdfRoot(index, next) => {
                let previous = objects[index].fields[1].replace(next);
                (Self::AdfRoot(index, previous), true)
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct PeerViewUndo {
    pub(crate) peer: usize,
    pub(crate) previous: ViewUpdate,
    pub(crate) dirty: bool,
}

impl PeerViewUndo {
    pub(crate) fn restore(self, peers: &[crate::Applet]) {
        peers[self.peer].restore_view(self.previous, self.dirty);
    }
}

/// Journal every affected view together with the operation that changes the file.
fn apply_with_views(
    transaction: &mut Option<super::Transaction>,
    local: &[ViewUpdate],
    peer_count: usize,
    apply_file: impl FnOnce(&mut Option<super::Transaction>) -> Result<(), (ExceptionClass, u16)>,
) -> Result<(), (ExceptionClass, u16)> {
    let Some(tx) = transaction else {
        return apply_file(transaction);
    };
    // Persistent arrays already have a snapshot from beginTransaction.
    let transient = local
        .iter()
        .filter(|update| match update {
            ViewUpdate::Selection(i, _) => matches!(tx.arrays.get(*i), Some(None)),
            ViewUpdate::AdfRoot(..) => false,
        })
        .count();
    let cost = transient * CONTEXT_SIZE + peer_count * size_of::<PeerUndo>();
    if cost > tx.unused_capacity as usize {
        return Err((ExceptionClass::Transaction, 3));
    }
    tx.unused_capacity -= cost as i16;
    if let Err(err) = apply_file(transaction) {
        if let Some(tx) = transaction {
            tx.unused_capacity += cost as i16;
        }
        return Err(err);
    }
    Ok(())
}

fn update_views(
    cx: &mut Execution<'_>,
    storage: &dyn crate::WritableFiles,
    local: alloc::vec::Vec<ViewUpdate>,
    peers: alloc::vec::Vec<(usize, ViewUpdate)>,
) {
    for (peer, update) in peers {
        let undo = cx.environment.peer_applets[peer].replace_view(update);
        storage.before_peer_view(undo);
        if let Some(tx) = &mut cx.transaction {
            tx.peer_changes.push(PeerUndo::View(undo));
        }
    }
    for update in local {
        let ViewUpdate::Selection(array, next) = update else {
            update.replace(cx.objects, cx.arrays);
            cx.dirty.set(true);
            continue;
        };
        if let Some(old) = cx
            .transaction
            .as_mut()
            .and_then(|tx| tx.arrays.get_mut(array))
        {
            old.get_or_insert_with(|| cx.arrays[array].bytes.clone());
        }
        cx.arrays[array].bytes.copy_from_slice(&next);
        cx.record_mutation(Some((array, 0..CONTEXT_SIZE, false)));
    }
}

// Bytes 0..9 contain the DF path, byte 9 the record pointer and bytes 10..12
// the EF FID. Retain the old values 0 (no EF) and 1 (EF without a pointer).
// A set pointer encodes one plus the one-based record number (TS 102 221 §8.2).
const CONTEXT_SIZE: usize = 12;
const NOT_FOUND: u16 = 4;
const COMMAND_NOT_ALLOWED: u16 = 11;
const CONDITIONS_OF_USE_NOT_SATISFIED: u16 = 14;
const DELETED_ADF: i16 = -1;

#[derive(Clone)]
pub(crate) enum FileUndo {
    Structure(crate::tree::StructureUndo),
    Status {
        index: usize,
        life_cycle: u8,
        modified: bool,
    },
    Write {
        index: usize,
        start: usize,
        rotate: usize,
        bytes: zeroize::Zeroizing<alloc::vec::Vec<u8>>,
        modified: bool,
    },
    Resize {
        index: usize,
        old_size: usize,
        removed: zeroize::Zeroizing<alloc::vec::Vec<u8>>,
        modified: bool,
        resized: bool,
        record_limit: Option<u8>,
        ber: Option<crate::ber_file::BerFile>,
        ber_pending: usize,
    },
}

impl FileUndo {
    pub(super) fn restore(self, files: &mut crate::tree::MutableFiles<'_>) {
        match self {
            Self::Status {
                index,
                life_cycle,
                modified,
            } => {
                files[index].life_cycle = life_cycle;
                files[index].modified_status = modified;
            }
            Self::Structure(undo) => undo.restore(files),
            Self::Write {
                index,
                start,
                rotate,
                bytes,
                modified,
            } => {
                let file = &mut files[index];
                file.data.rotate_left(rotate);
                file.data[start..start + bytes.len()].copy_from_slice(&bytes);
                file.modified = modified;
            }
            Self::Resize {
                index,
                old_size,
                removed,
                modified,
                resized,
                record_limit,
                ber,
                ber_pending,
            } => {
                let file = &mut files[index];
                if let Some(discarded) = file.data.get_mut(old_size..) {
                    discarded.zeroize();
                }
                file.data.truncate(old_size);
                file.data.extend_from_slice(&removed);
                file.modified = modified;
                file.resized = resized;
                file.record_limit = record_limit;
                file.ber = ber;
                file.ber_pending = ber_pending;
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    SimFactory,
    SimIncrease,
    SimSeek,
    Factory,
    AdfAid,
    AdfBytes,
    Activate,
    Deactivate,
    SelectFcp,
    SelectFid,
    Status,
    SelectSfi,
    ReadBinary,
    UpdateBinary,
    ReadRecord,
    UpdateRecord,
    SearchRecord,
    Increase,
    Resize,
    Create,
    Delete,
}

// The UICC access export has class tokens 0..=3. This private concrete class
// records the physical ADF root independently of transient selection memory.
pub(crate) fn adf_class(interface: u16) -> u16 {
    interface | 0xff
}

/// Private SIMView selection while processToolkit is active or suspended.
pub(crate) fn toolkit_context_class(interface: u16) -> u16 {
    interface | 0xfe
}

fn sim_singleton(cx: &mut Execution<'_>, class: u16, lifetime: Lifetime) -> Option<Value> {
    match cx.objects.iter().position(|o| o.class == Some(class)) {
        Some(id) => Some(Value::Object(id)),
        None => cx.new_byte_object(class, CONTEXT_SIZE as i16, lifetime),
    }
}

pub(super) fn clear_toolkit_context(cx: &mut Execution<'_>) {
    let Some(class) = cx.environment.interfaces.and_then(|i| i.sim_view_class) else {
        return;
    };
    if let Some(obj) = cx
        .objects
        .iter()
        .find(|obj| obj.class == Some(toolkit_context_class(class)))
    {
        cx.arrays[(obj.fields[0].get() - 1) as usize].bytes.fill(0);
    }
}

pub(super) fn is_native(class: u16, interface: Option<u16>) -> bool {
    interface.is_some_and(|id| class == id || class == adf_class(id))
}

pub(super) fn validate(obj: &HeapObject, arrays: &[HeapArray]) -> crate::Result<()> {
    let Some(state) = obj.fields.first() else {
        return Err(Error::Encoding);
    };
    let array = usize::try_from(state.get())
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|id| arrays.get(id))
        .ok_or(Error::Encoding)?;
    if array.kind != ArrayKind::Byte
        || array.global
        || array.read_only
        || array.bytes.len() != CONTEXT_SIZE
        || array.bytes[0] > 8
        || !array.bytes[0].is_multiple_of(2)
    {
        return Err(Error::Encoding);
    }
    Ok(())
}

/// A FileView selection resolved to its physical EF, including named ADFs and GFM links.
pub(crate) struct ViewSelection {
    pub array: usize,
    pub file: usize,
    pub record: u8,
}

impl ViewSelection {
    pub(crate) fn after_truncation(
        self,
        file: usize,
        records: usize,
        arrays: &[HeapArray],
    ) -> Option<(usize, Selection)> {
        if self.file != file || usize::from(self.record) <= records {
            return None;
        }
        let mut next: Selection = arrays[self.array].bytes.as_slice().try_into().ok()?;
        next[9] = 1;
        Some((self.array, next))
    }
}

struct StoredView<'a> {
    array: usize,
    path: &'a [u8],
    adf_root: Option<[u8; 2]>,
    file: Option<(u16, u8)>,
}

impl<'a> StoredView<'a> {
    fn resolve(
        object: &HeapObject,
        arrays: &'a [HeapArray],
        interfaces: &super::InterfaceTable,
    ) -> Option<Self> {
        if !interfaces.is_file_view(object.class?) {
            return None;
        }
        let array = usize::try_from(object.fields.first()?.get())
            .ok()?
            .checked_sub(1)?;
        let state: &Selection = arrays.get(array)?.bytes.as_slice().try_into().ok()?;
        let len = usize::from(state[0]);
        if len > 8 || !len.is_multiple_of(2) {
            return None;
        }
        let path = &state[1..1 + len];
        let root = object.fields.get(1).map(core::cell::Cell::get);
        if root == Some(DELETED_ADF) {
            return None;
        }
        let adf_root = root.map(i16::to_be_bytes);
        let file = state[9]
            .checked_sub(1)
            .map(|record| (u16::from_be_bytes([state[10], state[11]]), record));
        Some(Self {
            array,
            path,
            adf_root,
            file,
        })
    }

    fn directory(&self) -> &[u8] {
        match &self.adf_root {
            Some(root) if self.path.is_empty() => root,
            _ => self.path,
        }
    }
}

pub(super) fn watched_file(
    object: &HeapObject,
    arrays: &[HeapArray],
    interfaces: &super::InterfaceTable,
    tree: ProfileFiles<'_>,
) -> Option<crate::toolkit_files::Watch> {
    let view = StoredView::resolve(object, arrays, interfaces)?;
    crate::toolkit_files::Watch::from_selection(
        tree,
        view.directory(),
        view.file.map(|(fid, _)| fid),
    )
}

pub(crate) fn can_share_view(
    object: &HeapObject,
    arrays: &[HeapArray],
    interfaces: &super::InterfaceTable,
    tree: ProfileFiles<'_>,
    path: &[u8],
    fid: Option<u16>,
) -> bool {
    StoredView::resolve(object, arrays, interfaces).is_none_or(|view| {
        tree.selections_can_share(path, fid, view.directory(), view.file.map(|(id, _)| id))
    })
}

pub(crate) fn view_directory(
    object: &HeapObject,
    arrays: &[HeapArray],
    interfaces: &super::InterfaceTable,
    tree: ProfileFiles<'_>,
) -> Option<usize> {
    let view = StoredView::resolve(object, arrays, interfaces)?;
    tree.directory_id(view.directory())
}

pub(crate) fn view_selection(
    object: &HeapObject,
    arrays: &[HeapArray],
    interfaces: &super::InterfaceTable,
    tree: ProfileFiles<'_>,
) -> Option<ViewSelection> {
    let view = StoredView::resolve(object, arrays, interfaces)?;
    let (fid, record) = view.file?;
    Some(ViewSelection {
        array: view.array,
        file: tree.content_id(view.directory(), fid)?,
        record,
    })
}

#[derive(Clone, Copy)]
struct ScopedFiles<'a> {
    tree: ProfileFiles<'a>,
    root: &'a [u8],
    domain: FileAccessDomain,
    sim: bool,
    mf_link_metadata: bool,
}

impl<'a> ScopedFiles<'a> {
    fn can_select(self, cx: &Execution<'_>, path: &[u8], fid: Option<u16>) -> bool {
        let env = &cx.environment;
        if env
            .file_control
            .is_some_and(|card| !card.allows_view_selection(self.tree, path, fid))
        {
            return false;
        }
        // GFM links retain the backing file's descriptor. A shareable DF and EF
        // need no ownership check, even when another callback has its heap borrowed.
        if self.tree.selections_can_share(path, fid, path, fid) {
            return true;
        }
        env.peer_applets.iter().enumerate().all(|(index, applet)| {
            index == env.current || applet.can_share_file_views(self.tree, path, fid)
        })
    }

    fn contains_directory(self, path: &[u8]) -> bool {
        self.tree.contains_scoped_directory(self.root, path)
    }

    fn entry(self, dir: &[u8], fid: u16) -> Option<&'a InstalledFile> {
        self.tree.scoped_entry(self.root, dir, fid)
    }

    // SELECT returns the addressed EF's FCP. An ordinary ADF FileView with
    // full grants on both domains may inspect a link to MF storage. Data
    // operations still resolve through entry(), as do all administrative views.
    fn selection_entry(self, dir: &[u8], fid: u16) -> Option<&'a InstalledFile> {
        self.entry(dir, fid).or_else(|| {
            if !self.mf_link_metadata || !self.contains_directory(dir) {
                return None;
            }
            let backing = self.tree.backing_entry(dir, fid)?;
            self.tree
                .contains_scoped_directory(&[], &backing.aid)
                .then(|| self.tree.entry(dir, fid))?
        })
    }

    fn select(self, dir: &[u8], fid: u16) -> Option<(alloc::vec::Vec<u8>, Option<u16>)> {
        if fid == 0x3f00 || fid == 0x7fff {
            let root_fid = if self.root.is_empty() { 0x3f00 } else { 0x7fff };
            return (fid == root_fid).then(|| (self.root.to_vec(), None));
        }
        let id = fid.to_be_bytes();
        let child = |base: &[u8]| {
            let path = [base, &id].concat();
            self.contains_directory(&path).then_some((path, None))
        };
        child(dir)
            .or_else(|| {
                self.selection_entry(dir, fid)
                    .map(|_| (dir.to_vec(), Some(fid)))
            })
            .or_else(|| {
                let parent = dir.get(..dir.len().checked_sub(2)?)?;
                if !parent.starts_with(self.root) {
                    None
                } else if parent.ends_with(&id) {
                    Some((parent.to_vec(), None))
                } else {
                    child(parent)
                }
            })
    }

    fn accessible(
        self,
        operation: u8,
        dir: &[u8],
        fid: u16,
        header: [u8; 4],
    ) -> Result<&'a InstalledFile, u16> {
        let file = self.entry(dir, fid).ok_or(NOT_FOUND)?;
        if file.is_terminated() || self.tree.file_in_terminated_subtree(dir, file) {
            return Err(COMMAND_NOT_ALLOWED);
        }
        if !(matches!(file.life_cycle, 5 | 7)
            || matches!(file.life_cycle, 4 | 6) && file.accessible_when_deactivated)
        {
            return Err(6);
        }
        self.authorize(operation, dir, file, header)?;
        // The selected entry owns its access rules and lifecycle. Data uses the backing EF.
        self.tree.files.get(file.content_index).ok_or(5)
    }

    fn authorize(
        self,
        operation: u8,
        dir: &[u8],
        file: &InstalledFile,
        mut header: [u8; 4],
    ) -> Result<(), u16> {
        if self.sim {
            header[0] = 0xa0;
        }
        let rule = self
            .tree
            .file_command_rule(dir, file, Some(1), header[1])
            .ok_or(3u16)?;
        if !self
            .domain
            .permits(operation, rule, header, !self.root.is_empty())
        {
            return Err(3);
        }
        Ok(())
    }

    fn binary(
        self,
        dir: &[u8],
        fid: u16,
        offset: i16,
        length: usize,
        write: bool,
    ) -> Result<FileSpan<'a>, u16> {
        let [hi, lo] = offset.to_be_bytes();
        let (op, ins) = if write { (2, 0xd6) } else { (1, 0xb0) };
        let file = self.accessible(op, dir, fid, [0, ins, hi, lo])?;
        if file.descriptor.first().is_none_or(|b| b & 0x3f != 1) {
            return Err(2);
        }
        let start = usize::try_from(offset).map_err(|_| 7u16)?;
        let range = start..start + length;
        file.data.get(range.clone()).ok_or(7u16)?;
        Ok(FileSpan {
            file,
            range,
            rotate: 0,
            pointer: None,
        })
    }
}

fn record_layout(file: &InstalledFile) -> Result<(usize, bool), u16> {
    let [descriptor, _, hi, lo] = file.descriptor.as_slice() else {
        return Err(2);
    };
    let cyclic = descriptor & 0x3f == 6;
    if !cyclic && descriptor & 0x3f != 2 {
        return Err(2);
    }
    let size = usize::from(u16::from_be_bytes([*hi, *lo]));
    if size == 0 || !file.data.len().is_multiple_of(size) {
        return Err(5);
    }
    let count = file.data.len() / size;
    if count > 254 {
        return Err(5);
    }
    Ok((size, cyclic))
}

struct FileSpan<'a> {
    file: &'a InstalledFile,
    range: core::ops::Range<usize>,
    rotate: usize,
    pointer: Option<u8>,
}

/// Reserve undo space before mutating either the record order or its contents.
fn write_span(
    storage: &dyn crate::WritableFiles,
    file: &mut InstalledFile,
    range: core::ops::Range<usize>,
    rotate: usize,
    source: &[u8],
    transaction: &mut Option<super::Transaction>,
) -> bool {
    if rotate == 0 && file.data[range.clone()] == *source {
        return true;
    }
    if let Some(tx) = transaction {
        let cost = source.len() + core::mem::size_of::<FileUndo>();
        if cost > tx.unused_capacity as usize {
            return false;
        }
        tx.unused_capacity -= cost as i16;
        tx.files.push(FileUndo::Write {
            index: file.content_index,
            start: range.start,
            rotate,
            bytes: zeroize::Zeroizing::new(file.data[range.clone()].to_vec()),
            modified: file.modified,
        });
    }
    storage.before_write(file.content_index, file);
    file.data[range].copy_from_slice(source);
    file.data.rotate_right(rotate);
    file.modified = true;
    true
}

struct RecordAccess {
    number: i16,
    mode: i16,
    offset: i16,
    length: usize,
}

impl RecordAccess {
    fn execute<'a>(
        &self,
        files: ScopedFiles<'a>,
        path: &[u8],
        fid: u16,
        pointer: u8,
        write: bool,
    ) -> Result<FileSpan<'a>, u16> {
        let mode = u8::try_from(self.mode).map_err(|_| 10u16)?;
        let p1 = match mode {
            4 => u8::try_from(self.number).map_err(|_| 9u16)?,
            2 | 3 => 0,
            _ => return Err(10),
        };
        let (op, ins) = if write { (2, 0xdc) } else { (1, 0xb2) };
        let file = files.accessible(op, path, fid, [0, ins, p1, mode])?;
        let (size, cyclic) = record_layout(file)?;
        let count = file.data.len() / size;
        let rotate = write && cyclic;
        if rotate && mode != 3 {
            return Err(2);
        }
        let number = match mode {
            3 if rotate => count,
            4 if p1 == 0 => usize::from(pointer),
            4 => usize::from(p1),
            2 if cyclic && usize::from(pointer) == count => 1,
            2 => usize::from(pointer) + 1,
            3 if pointer == 0 || pointer == 1 && cyclic => count,
            3 => usize::from(pointer - 1),
            _ => return Err(10),
        };
        if !(1..=count).contains(&number) {
            return Err(9);
        }
        let start = (number - 1) * size;
        let record = &file.data[start..start + size];
        let offset = usize::try_from(self.offset).map_err(|_| 8u16)?;
        record.get(offset..offset + self.length).ok_or(8u16)?;
        let first = start + offset;
        Ok(FileSpan {
            file,
            range: first..first + self.length,
            rotate: if rotate { size } else { 0 },
            pointer: (mode != 4).then_some(if rotate { 1 } else { number as u8 }),
        })
    }
}

struct SearchRequest<'a> {
    mode: i16,
    number: i16,
    indication: i16,
    pattern: &'a [u8],
    limit: usize,
}

impl SearchRequest<'_> {
    fn execute(
        self,
        files: ScopedFiles<'_>,
        path: &[u8],
        fid: u16,
        pointer: Option<u8>,
    ) -> Result<SearchResult, u16> {
        let mode = u8::try_from(self.mode).map_err(|_| 10u16)?;
        let number = u8::try_from(self.number).map_err(|_| 9u16)?;
        let file = files.accessible(1, path, fid, [0, 0xa2, number, mode])?;
        let (size, cyclic) = record_layout(file)?;
        if self.pattern.len() > size {
            return Err(8);
        }
        let search =
            RecordSearch::new(mode, number, self.indication.to_be_bytes()).map_err(|_| 10u16)?;
        search
            .find(&file.data, size, pointer, cyclic, self.pattern, self.limit)
            .map_err(|err| match err {
                SearchError::InvalidMode => 10,
                SearchError::RecordNotFound => 9,
                SearchError::InvalidLayout => 5,
            })
    }
}

pub(crate) fn interface_arguments(token: u8) -> crate::Result<&'static [MethodType]> {
    Ok(Method::interface(token)?.args())
}

impl Method {
    pub(super) fn factory(self) -> bool {
        matches!(
            self,
            Self::Factory | Self::SimFactory | Self::AdfAid | Self::AdfBytes
        )
    }
    pub(super) fn sim_interface(token: u8) -> crate::Result<Self> {
        // TS 43.019 Annex B, sim.access 2.2 SIMView method tokens.
        match token {
            0 => Ok(Self::Status),
            1 => Ok(Self::SimIncrease),
            2 => Ok(Self::Deactivate),
            3 => Ok(Self::Activate),
            4 => Ok(Self::ReadRecord),
            5 => Ok(Self::UpdateRecord),
            6 => Ok(Self::SelectFcp),
            7 => Ok(Self::SelectFid),
            8 => Ok(Self::SimSeek),
            9 => Ok(Self::ReadBinary),
            10 => Ok(Self::UpdateBinary),
            _ => Err(Error::Unsupported),
        }
    }
    pub(super) fn interface(token: u8) -> crate::Result<Self> {
        match token {
            0 => Ok(Self::SelectFcp),
            1 => Ok(Self::SelectFid),
            2 => Ok(Self::SelectSfi),
            3 => Ok(Self::Status),
            4 => Ok(Self::ReadBinary),
            5 => Ok(Self::UpdateBinary),
            6 => Ok(Self::ReadRecord),
            7 => Ok(Self::UpdateRecord),
            8 => Ok(Self::SearchRecord),
            9 => Ok(Self::Increase),
            10 => Ok(Self::Deactivate),
            11 => Ok(Self::Activate),
            _ => Err(Error::Unsupported),
        }
    }
    pub(super) fn args(self) -> &'static [MethodType] {
        use MethodType::{Buffer, Short};
        match self {
            Self::SimFactory | Self::Activate | Self::Deactivate => &[],
            Self::SimIncrease => &[Buffer, Short, Buffer, Short],
            Self::SimSeek => &[Short, Buffer, Short, Short],
            Self::Resize | Self::Create => &[MethodType::Object],
            Self::AdfAid => &[MethodType::Aid, Short],
            Self::AdfBytes => &[Buffer, Short, Short, Short],
            Self::Increase => &[Buffer, Short, Short, Buffer, Short],
            Self::Status => &[Buffer, Short, Short],
            Self::UpdateBinary | Self::ReadBinary | Self::SelectFcp => {
                &[Short, Buffer, Short, Short]
            }
            Self::UpdateRecord | Self::ReadRecord => &[Short, Short, Short, Buffer, Short, Short],
            Self::SearchRecord => &[
                Short,
                Short,
                Short,
                Buffer,
                Short,
                Short,
                MethodType::ShortArray,
                Short,
                Short,
            ],
            _ => &[Short],
        }
    }
    fn create(
        self,
        tree: Option<ProfileFiles<'_>>,
        class: u16,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<Value>, util::UtilError> {
        use Value::Short as S;
        if self == Self::SimFactory {
            // Each applet owns one view. Every activation begins at the MF.
            return Ok(sim_singleton(cx, class, Lifetime::Deselect));
        }
        let Some((S(event), name)) = args.split_last() else {
            return Err(util::UtilError::InvalidArguments);
        };
        let object_name;
        let name = match (self, name) {
            (Self::Factory, []) => None,
            (Self::AdfAid, [value]) => {
                object_name = super::aid::Name::resolve(cx, *value)?;
                Some(object_name.as_slice())
            }
            (Self::AdfBytes, [array, S(offset), S(length)]) => {
                let bytes = util::read(*array, cx.buffer, cx.arrays)?;
                let span = util::range(*offset, *length, bytes.len())?;
                if !(5..=16).contains(&span.len()) {
                    cx.raise_with_reason(ExceptionClass::System, 1);
                    return Ok(None);
                }
                Some(&bytes[span])
            }
            _ => return Err(util::UtilError::InvalidArguments),
        };
        let Some(lifetime) = u8::try_from(*event).ok().and_then(Lifetime::from_tag) else {
            cx.raise_with_reason(ExceptionClass::System, 1);
            return Ok(None);
        };
        if lifetime == Lifetime::Deselect && !cx.environment.file_view_selected_context {
            cx.raise_with_reason(ExceptionClass::System, 3);
            return Ok(None);
        }
        let Some(tree) = tree.filter(|_| cx.pending_instance_aid.is_none()) else {
            return Ok(Some(Value::Null));
        };
        let admin = cx
            .environment
            .interfaces
            .is_some_and(|table| table.admin_file_view_class == Some(class));
        if let Some(name) = name {
            let Some(adf) = tree
                .adf(name)
                .filter(|_| cx.environment.file_domain(name, admin) != FileAccessDomain::Absent)
            else {
                return Ok(Some(Value::Null));
            };
            let root = i16::from_be_bytes([adf.path[0], adf.path[1]]);
            return Ok(cx.new_byte_object_with_fields(
                adf_class(class),
                CONTEXT_SIZE as i16,
                lifetime,
                &[root],
            ));
        }
        Ok(
            if cx.environment.file_domain(&[], admin) == FileAccessDomain::Absent {
                Some(Value::Null)
            } else {
                cx.new_byte_object(class, CONTEXT_SIZE as i16, lifetime)
            },
        )
    }
    pub(super) fn invoke(
        self,
        class: u16,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<Value>, util::UtilError> {
        use Value::Short as S;
        let storage = cx.environment.writable_files;
        let mut writable = storage.map(|s| s.borrow_files());
        let tree = match (storage, writable.as_ref()) {
            (Some(storage), Some(files)) => Some(storage.view(files)),
            _ => cx.environment.files,
        };
        if cx.environment.available_memory.is_some() {
            cx.environment.file_growth = tree.map_or(0, |t| t.file_growth());
        }
        if self.factory() {
            return self.create(tree, class, cx, args);
        }
        let Some((&Value::Object(index), args)) = args.split_first() else {
            return Err(util::UtilError::InvalidArguments);
        };
        let interfaces = cx
            .environment
            .interfaces
            .ok_or(util::UtilError::InvalidArguments)?;
        let sim = interfaces.sim_view_class == Some(class);
        let concrete = cx
            .objects
            .get(index)
            .and_then(|o| o.class)
            .ok_or(util::UtilError::InvalidArguments)?;
        // Upcasting to FileView preserves management access grants.
        let admin = is_native(concrete, interfaces.admin_file_view_class);
        if !(is_native(concrete, Some(class)) || admin && Some(class) == interfaces.file_view_class)
        {
            return Err(util::UtilError::InvalidArguments);
        }
        let index = if sim && cx.processing_toolkit {
            let Some(Value::Object(private)) =
                sim_singleton(cx, toolkit_context_class(class), Lifetime::Reset)
            else {
                return Ok(None);
            };
            private
        } else {
            index
        };
        let object = &cx.objects[index];
        let id = usize::try_from(object.fields[0].get() - 1)
            .map_err(|_| util::UtilError::InvalidArguments)?;
        let state = &cx.arrays[id].bytes;
        let path = state
            .get(1..1 + usize::from(state[0]))
            .filter(|path| path.len() <= 8 && path.len().is_multiple_of(2))
            .ok_or(util::UtilError::InvalidArguments)?;
        let exception = if sim {
            ExceptionClass::SimView
        } else {
            ExceptionClass::UiccAccess
        };
        let scope = tree.and_then(|tree| {
            let (root, domain) = if let Some(fid) = object.fields.get(1) {
                if fid.get() == DELETED_ADF {
                    return None;
                }
                let dir = tree.directory(&fid.get().to_be_bytes())?;
                if dir.application.is_empty() {
                    return None;
                }
                (
                    dir.path.as_slice(),
                    cx.environment.file_domain(&dir.application, admin),
                )
            } else {
                (
                    &[][..],
                    if sim {
                        cx.environment
                            .file_access
                            .map_or(FileAccessDomain::Absent, |access| access.sim)
                    } else {
                        cx.environment.file_domain(&[], admin)
                    },
                )
            };
            (!matches!(
                domain,
                FileAccessDomain::Absent | FileAccessDomain::NoAccess
            ))
            .then_some(ScopedFiles {
                tree,
                root,
                domain,
                sim,
                mf_link_metadata: !admin
                    && !sim
                    && !root.is_empty()
                    && domain == FileAccessDomain::Full
                    && cx.environment.file_domain(&[], false) == FileAccessDomain::Full,
            })
        });
        let Some(files) = scope else {
            cx.raise_with_reason(exception, 3);
            return Ok(None);
        };
        let path = if path.is_empty() { files.root } else { path };
        if !files.contains_directory(path) {
            cx.raise_with_reason(exception, 3);
            return Ok(None);
        }
        if matches!(args, [Value::EnvelopeResponseHandler]) && !cx.response.available {
            cx.raise_with_reason(ExceptionClass::Toolkit, 2); // HANDLER_NOT_AVAILABLE
            return Ok(None);
        }
        let delete_selected_adf = matches!((self, args), (Self::Delete, [S(0x7fff)]))
            && path == files.root
            && !path.is_empty();
        if !matches!(self, Self::SelectFid | Self::SelectFcp | Self::SelectSfi)
            && !delete_selected_adf
            && files.tree.is_directory_terminated(path)
        {
            cx.raise_with_reason(exception, COMMAND_NOT_ALLOWED);
            return Ok(None);
        }
        match (self, args) {
            (Self::Create, [arg]) | (Self::Delete, [arg]) => {
                let change = if self == Self::Create {
                    let fcp = super::handler::contents(
                        *arg,
                        interfaces.toolkit_package,
                        cx.objects,
                        cx.arrays,
                        cx.envelope,
                        &cx.response,
                        &cx.proactive,
                    )?;
                    structure::create(files, path, fcp, cx)
                } else if let S(fid) = arg {
                    structure::delete(files, path, *fid as u16, cx)
                } else {
                    return Err(util::UtilError::InvalidArguments);
                };
                let pending = change.and_then(|change| {
                    let updates = change.local_updates(files.tree, id, cx, interfaces);
                    let peers = change.peer_updates(files.tree, cx)?;
                    Ok((change.plan, updates, peers))
                });
                let result = pending.and_then(|(plan, updates, peers)| {
                    let (storage, tree) = storage
                        .zip(writable.as_mut())
                        .ok_or((ExceptionClass::UiccAccess, 5))?;
                    apply_with_views(&mut cx.transaction, &updates, peers.len(), |tx| {
                        plan.apply(storage, tree, tx)
                            .map_err(|_| (ExceptionClass::Transaction, 3))
                    })?;
                    update_views(cx, storage, updates, peers);
                    Ok(())
                });
                if let Err((class, reason)) = result {
                    cx.raise_with_reason(class, reason);
                }
                Ok(None)
            }
            (Self::Resize, [handler]) => {
                let raw = super::handler::contents(
                    *handler,
                    interfaces.toolkit_package,
                    cx.objects,
                    cx.arrays,
                    cx.envelope,
                    &cx.response,
                    &cx.proactive,
                )?;
                let plan = resize::Request::parse(raw).and_then(|request| {
                    let (index, resize) = request.target(files, path, cx)?;
                    Ok((request, index, resize))
                });
                let (request, index, resize) = match plan {
                    Ok(plan) => plan,
                    Err((class, reason)) => {
                        cx.raise_with_reason(class, reason);
                        return Ok(None);
                    }
                };
                let mut local = alloc::vec::Vec::new();
                let mut peers = alloc::vec::Vec::new();
                if let Some(width) = resize
                    .width
                    .filter(|_| resize.size < files.tree.files[index].data.len())
                {
                    let records = resize.size / width;
                    for object in cx.objects.iter() {
                        if let Some((array, next)) =
                            view_selection(object, cx.arrays, interfaces, files.tree)
                                .filter(|view| view.array != id)
                                .and_then(|view| view.after_truncation(index, records, cx.arrays))
                        {
                            local.push(ViewUpdate::Selection(array, next));
                        }
                    }
                    for (peer, applet) in cx.environment.peer_applets.iter().enumerate() {
                        if peer != cx.environment.current
                            && applet
                                .truncated_record_views(
                                    files.tree,
                                    index,
                                    records,
                                    |array, next| {
                                        peers.push((peer, ViewUpdate::Selection(array, next)));
                                    },
                                )
                                .is_none()
                        {
                            cx.raise_with_reason(ExceptionClass::UiccAdmin, 3);
                            return Ok(None);
                        }
                    }
                }
                let fid = request.fid.to_be_bytes();
                let mut next: Selection = state
                    .as_slice()
                    .try_into()
                    .map_err(|_| util::UtilError::InvalidArguments)?;
                if next[10..] != fid
                    || !resize.width.is_some_and(|width| {
                        next[9] > 1 && usize::from(next[9] - 1) <= resize.size / width
                    })
                {
                    next[9] = 1;
                }
                next[10..].copy_from_slice(&fid);
                if next != state.as_slice() {
                    local.push(ViewUpdate::Selection(id, next));
                }
                let Some((storage, files)) = storage.zip(writable.as_mut()) else {
                    cx.raise_with_reason(exception, 5);
                    return Ok(None);
                };
                if let Err((class, reason)) =
                    apply_with_views(&mut cx.transaction, &local, peers.len(), |tx| {
                        request.apply(storage, &mut files[index], resize, tx)
                    })
                {
                    cx.raise_with_reason(class, reason);
                } else {
                    update_views(cx, storage, local, peers);
                }
                Ok(None)
            }
            (Self::SimSeek, [S(mode), source, S(from), S(length)]) => {
                let bytes = util::read(*source, cx.buffer, cx.arrays)?;
                let pattern = &bytes[util::range(*from, *length, bytes.len())?];
                let result = (|| {
                    if state[9] == 0 {
                        return Err(1);
                    }
                    let fid = u16::from_be_bytes([state[10], state[11]]);
                    let file = files.accessible(1, path, fid, [0xa0, 0xb2, 0, 4])?;
                    let (width, cyclic) = record_layout(file)?;
                    if cyclic {
                        return Err(2);
                    }
                    if pattern.len() > width {
                        return Err(8);
                    }
                    if pattern.is_empty() {
                        return Err(11);
                    }
                    let mode = u8::try_from(*mode).ok().filter(|&m| m <= 3).ok_or(10u16)?;
                    let current = state[9].checked_sub(2).map(usize::from);
                    gsm_seek(&file.data, width, mode, current, pattern)
                        .and_then(|i| u8::try_from(i + 1).ok())
                        .filter(|&n| n < 255)
                        .ok_or(11)
                })();
                match result {
                    Ok(n) => {
                        cx.arrays[id].bytes[9] = n + 1;
                        cx.record_mutation(Some((id, 9..10, false)));
                        Ok(Some(S(i16::from(n))))
                    }
                    Err(reason) => {
                        cx.raise_with_reason(exception, reason);
                        Ok(None)
                    }
                }
            }
            (Self::SimIncrease | Self::Increase, _) => {
                let (source, from, length, target, to) = match args {
                    [source, S(from), target, S(to)] => (source, from, 3, target, to),
                    [source, S(from), S(length), target, S(to)] => {
                        (source, from, *length, target, to)
                    }
                    _ => return Err(util::UtilError::InvalidArguments),
                };
                let input = util::read(*source, cx.buffer, cx.arrays)?;
                let input = &input[util::range(*from, length, input.len())?];
                let capacity = util::read(*target, cx.buffer, cx.arrays)?.len();
                let offset = util::range(*to, 0, capacity)?.start;
                if state[9] == 0 {
                    cx.raise_with_reason(exception, 1);
                    return Ok(None);
                }
                let fid = u16::from_be_bytes([state[10], state[11]]);
                let result = files
                    .accessible(0, path, fid, [0x80, 0x32, 0, 0])
                    .and_then(|file| {
                        let (size, cyclic) = record_layout(file)?;
                        if !cyclic || size > 127 || input.len() > 127 {
                            return Err(2);
                        }
                        let latest = file.data.get(..size).ok_or(9u16)?;
                        let sum = crate::increased_record(latest, input).ok_or(12u16)?;
                        Ok((file.content_index, sum))
                    });
                let (index, sum) = match result {
                    Ok(result) => result,
                    Err(reason) => {
                        cx.raise_with_reason(exception, reason);
                        return Ok(None);
                    }
                };
                let destination = offset..offset + sum.len();
                if destination.end > capacity {
                    return Err(util::UtilError::Raised(ExceptionClass::ArrayBounds));
                }
                let out = util::write(*target, cx.buffer, cx.arrays)?;
                let (Some(files), Some(storage)) = (writable.as_mut(), storage) else {
                    cx.raise_with_reason(exception, 5);
                    return Ok(None);
                };
                let file = &mut files[index];
                let oldest = file.data.len() - sum.len()..file.data.len();
                if !write_span(storage, file, oldest, sum.len(), &sum, &mut cx.transaction) {
                    cx.raise_with_reason(ExceptionClass::Transaction, 3);
                    return Ok(None);
                }
                out[destination.clone()].copy_from_slice(&sum);
                cx.record_mutation(util::mutation(*target, destination, false));
                cx.arrays[id].bytes[9] = 2;
                cx.record_mutation(Some((id, 9..10, false)));
                Ok(Some(S(sum.len() as i16)))
            }
            (Self::Activate | Self::Deactivate, []) => {
                if state[9] == 0 {
                    cx.raise_with_reason(exception, 1);
                    return Ok(None);
                }
                let fid = u16::from_be_bytes([state[10], state[11]]);
                let Some(file) = files.entry(path, fid) else {
                    cx.raise_with_reason(exception, NOT_FOUND);
                    return Ok(None);
                };
                if file.is_terminated() || files.tree.file_in_terminated_subtree(path, file) {
                    cx.raise_with_reason(exception, COMMAND_NOT_ALLOWED);
                    return Ok(None);
                }
                let activate = self == Self::Activate;
                if sim
                    && activate
                    && !files.tree.allows_gsm_rehabilitation(
                        path,
                        fid,
                        cx.environment.terminal_profile,
                    )
                {
                    cx.raise_with_reason(exception, 3); // AC_NOT_FULFILLED
                    return Ok(None);
                }
                let Ok(next) = file.operational_transition(activate) else {
                    cx.raise_with_reason(exception, 5);
                    return Ok(None);
                };
                let (operation, ins) = if activate { (0x10, 0x44) } else { (8, 4) };
                if let Err(reason) = files.authorize(operation, path, file, [0, ins, 0, 0]) {
                    cx.raise_with_reason(exception, reason);
                    return Ok(None);
                }
                if file.life_cycle == next {
                    return Ok(None);
                }
                let index = files
                    .tree
                    .entry_index(path, fid)
                    .ok_or(util::UtilError::InvalidArguments)?;
                let (Some(files), Some(storage)) = (writable.as_mut(), storage) else {
                    cx.raise_with_reason(exception, 5);
                    return Ok(None);
                };
                let file = &mut files[index];
                if let Some(tx) = &mut cx.transaction {
                    let cost = core::mem::size_of::<(usize, u8, bool)>() as i16;
                    if tx.unused_capacity < cost {
                        cx.raise_with_reason(ExceptionClass::Transaction, 3);
                        return Ok(None);
                    }
                    tx.unused_capacity -= cost;
                    tx.files.push(FileUndo::Status {
                        index,
                        life_cycle: file.life_cycle,
                        modified: file.modified_status,
                    });
                }
                storage.before_write(index, file);
                file.set_active(activate)
                    .map_err(|_| util::UtilError::InvalidArguments)?;
                Ok(None)
            }
            (Self::SelectFid | Self::SelectSfi | Self::SelectFcp | Self::Status, _) => {
                let output = |target, offset, length| {
                    let capacity = util::read(target, cx.buffer, cx.arrays)?.len();
                    Ok::<_, util::UtilError>((target, util::range(offset, length, capacity)?))
                };
                let (next, output) = match (self, args) {
                    (Self::SelectFid, [S(fid)]) => (files.select(path, *fid as u16), None),
                    (Self::SelectSfi, [S(sfi)]) => {
                        let file = u8::try_from(*sfi)
                            .ok()
                            .filter(|sfi| (1..=30).contains(sfi))
                            .and_then(|sfi| files.tree.file_by_sfi(path, sfi))
                            .and_then(|f| files.selection_entry(path, f.fid));
                        (file.map(|f| (path.to_vec(), Some(f.fid))), None)
                    }
                    (Self::SelectFcp, [S(fid), target, S(offset), S(length)]) => (
                        files.select(path, *fid as u16),
                        Some(output(*target, *offset, *length)?),
                    ),
                    (Self::Status, [target, S(offset), S(length)]) => (
                        Some((path.to_vec(), None)),
                        Some(output(*target, *offset, *length)?),
                    ),
                    _ => return Err(util::UtilError::InvalidArguments),
                };
                let Some((df, ef)) = next else {
                    let reason = if files.tree.is_directory_terminated(path) {
                        COMMAND_NOT_ALLOWED
                    } else {
                        NOT_FOUND
                    };
                    cx.raise_with_reason(exception, reason);
                    return Ok(None);
                };
                let in_terminated_subtree = match ef {
                    Some(fid) => files
                        .selection_entry(&df, fid)
                        .is_some_and(|file| files.tree.file_in_terminated_subtree(&df, file)),
                    None => files.tree.directory_in_terminated_subtree(&df),
                };
                if in_terminated_subtree {
                    cx.raise_with_reason(exception, COMMAND_NOT_ALLOWED);
                    return Ok(None);
                }
                if self != Self::Status && !files.can_select(cx, &df, ef) {
                    cx.raise_with_reason(exception, CONDITIONS_OF_USE_NOT_SATISFIED);
                    return Ok(None);
                }
                let result = if let Some((target, range)) = output {
                    let response = match cx.environment.file_control {
                        Some(card) if sim => card.gsm_fci(files.tree, &df, ef),
                        Some(card) => card.fcp(files.tree, &df, ef),
                        // Ordinary UICC EFs need only the profile tree. Directory
                        // PIN state, BER-TLV capacity and GSM FCI require a card.
                        None if !sim => ef.and_then(|fid| {
                            let entry = files.selection_entry(&df, fid)?;
                            let size = files.tree.content(&df, fid)?.len();
                            Some(crate::apdu::tlv(0x62, &entry.fcp_parameters(size, None)?))
                        }),
                        None => None,
                    };
                    let Some(response) = response else {
                        cx.raise_with_reason(exception, 5);
                        return Ok(None);
                    };
                    let written = response.len().min(range.len());
                    if written > 0 {
                        let span = range.start..range.start + written;
                        util::write(target, cx.buffer, cx.arrays)?[span.clone()]
                            .copy_from_slice(&response[..written]);
                        cx.record_mutation(util::mutation(target, span, false));
                    }
                    Some(S(written as i16))
                } else {
                    None
                };
                if self == Self::Status {
                    return Ok(result);
                }
                let state = &mut cx.arrays[id].bytes;
                state.fill(0);
                state[0] = df.len() as u8;
                state[1..1 + df.len()].copy_from_slice(&df);
                if let Some(fid) = ef {
                    let cyclic = sim && files.tree.sim_record_on_select(&df, fid).is_some();
                    state[9] = 1 + u8::from(cyclic);
                    state[10..].copy_from_slice(&fid.to_be_bytes());
                }
                cx.record_mutation(Some((id, 0..CONTEXT_SIZE, false)));
                Ok(result)
            }
            (
                Self::SearchRecord,
                [S(mode), S(number), S(indication), source, S(from), S(length), target, S(to), S(cap)],
            ) => {
                let bytes = util::read(*source, cx.buffer, cx.arrays)?;
                let pattern = &bytes[util::range(*from, *length, bytes.len())?];
                let target_id = match *target {
                    Value::Array(id, ArrayKind::Short) => id,
                    Value::Null => {
                        return Err(util::UtilError::Raised(ExceptionClass::NullPointer));
                    }
                    _ => return Err(util::UtilError::InvalidArguments),
                };
                let dest = util::range(*to, *cap, cx.arrays[target_id].bytes.len() / 2)?;
                if state[9] == 0 {
                    cx.raise_with_reason(exception, 1);
                    return Ok(None);
                }
                let pointer = (state[9] > 1).then(|| state[9] - 1);
                let fid = u16::from_be_bytes([state[10], state[11]]);
                let request = SearchRequest {
                    mode: *mode,
                    number: *number,
                    indication: *indication,
                    pattern,
                    limit: dest.len(),
                };
                let SearchResult { first, records } =
                    match request.execute(files, path, fid, pointer) {
                        Ok(found) => found,
                        Err(reason) => {
                            cx.raise_with_reason(exception, reason);
                            return Ok(None);
                        }
                    };
                if !records.is_empty() {
                    let range = dest.start * 2..(dest.start + records.len()) * 2;
                    let out = cx.arrays[target_id]
                        .writable()
                        .map_err(util::UtilError::Raised)?;
                    for (slot, n) in out[range.clone()]
                        .as_chunks_mut::<2>()
                        .0
                        .iter_mut()
                        .zip(&records)
                    {
                        *slot = [0, *n];
                    }
                    cx.record_mutation(Some((target_id, range, false)));
                }
                if let Some(n) = first.filter(|n| Some(*n) != pointer) {
                    cx.arrays[id].bytes[9] = n + 1;
                    cx.record_mutation(Some((id, 9..10, false)));
                }
                Ok(Some(S(records.len() as i16)))
            }
            (Self::ReadBinary | Self::UpdateBinary, [_, array, S(from), S(length)])
            | (Self::ReadRecord | Self::UpdateRecord, [_, _, _, array, S(from), S(length)]) => {
                let bytes = util::read(*array, cx.buffer, cx.arrays)?;
                let span = util::range(*from, *length, bytes.len())?;
                if state[9] == 0 {
                    cx.raise_with_reason(exception, 1);
                    return Ok(None);
                }
                let write = matches!(self, Self::UpdateBinary | Self::UpdateRecord);
                let fid = u16::from_be_bytes([state[10], state[11]]);
                let current = state[9] - 1;
                let access = match args {
                    [S(offset), _, _, _] => files.binary(path, fid, *offset, span.len(), write),
                    [S(number), S(mode), S(offset), _, _, _] => RecordAccess {
                        number: *number,
                        mode: *mode,
                        offset: *offset,
                        length: span.len(),
                    }
                    .execute(files, path, fid, current, write),
                    _ => return Err(util::UtilError::InvalidArguments),
                };
                let FileSpan {
                    file,
                    range,
                    rotate,
                    pointer,
                } = match access {
                    Ok(access) => access,
                    Err(reason) => {
                        cx.raise_with_reason(exception, reason);
                        return Ok(None);
                    }
                };
                let result = if write {
                    let index = file.content_index;
                    let source = &bytes[span];
                    if self == Self::UpdateBinary
                        && !crate::MenuTitle::update_fits(
                            files.tree,
                            path,
                            fid,
                            range.clone(),
                            source,
                            cx.environment.peer_applets,
                        )
                    {
                        cx.raise_with_reason(exception, 17);
                        return Ok(None);
                    }
                    let (Some(files), Some(storage)) = (writable.as_mut(), storage) else {
                        cx.raise_with_reason(exception, 5);
                        return Ok(None);
                    };
                    let file = &mut files[index];
                    if !write_span(storage, file, range, rotate, source, &mut cx.transaction) {
                        cx.raise_with_reason(ExceptionClass::Transaction, 3);
                        return Ok(None);
                    }
                    None
                } else {
                    let end = span.end as i16;
                    util::write(*array, cx.buffer, cx.arrays)?[span.clone()]
                        .copy_from_slice(&file.data[range]);
                    cx.record_mutation(util::mutation(*array, span, false));
                    Some(S(end))
                };
                if let Some(next) = pointer.filter(|n| *n != current) {
                    cx.arrays[id].bytes[9] = next + 1;
                    cx.record_mutation(Some((id, 9..10, false)));
                }
                Ok(result)
            }
            _ => Err(util::UtilError::InvalidArguments),
        }
    }
}

#[test]
fn selecting_an_adf_link_for_metadata_does_not_expose_mf_contents() {
    let mut image = crate::install(include_bytes!(
        "../../../vesta-testkit/fixtures/tca/8.2.3.17-v3.der"
    ))
    .unwrap();
    let adf = image
        .directories
        .iter()
        .find(|dir| !dir.application.is_empty() && dir.path.len() == 2)
        .unwrap()
        .path
        .clone();
    let backing = image.files.iter().position(|f| f.aid.is_empty()).unwrap();
    let link = image.files.iter_mut().find(|f| f.aid == adf).unwrap();
    link.content_index = backing;
    let fid = link.fid;
    let files = ScopedFiles {
        tree: image.file_tree(),
        root: &adf,
        domain: FileAccessDomain::Full,
        sim: false,
        mf_link_metadata: true,
    };
    assert_eq!(files.select(&adf, fid), Some((adf.clone(), Some(fid))));
    assert!(files
        .selection_entry(&[], image.files[backing].fid)
        .is_none());
    assert!(files.entry(&adf, fid).is_none());
    assert_eq!(
        files.accessible(1, &adf, fid, [0, 0xb0, 0, 0]).err(),
        Some(NOT_FOUND)
    );
    let denied = ScopedFiles {
        mf_link_metadata: false,
        ..files
    };
    assert_eq!(denied.select(&adf, fid), None);
}
