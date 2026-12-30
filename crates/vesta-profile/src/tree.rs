//! Directory placement and Generic File Management (TCA §8.3.5).
mod definition;
mod iot;
mod placement;
mod structure;
mod termination;

use super::*;
use crate::jcvm::file_view::{PeerViewUndo, Selection, ViewUpdate};
use alloc::collections::BTreeMap;
pub use definition::is_environment_classes;
use definition::*;
pub(crate) use definition::{file_size, fill_pattern};
pub(crate) use iot::{iot_files, IotHeader};
use placement::*;
pub(crate) use placement::{generic_files, template_files, FilePolicy};
pub use structure::CreatedFile;
pub(crate) use structure::{EntryState, StructurePlan, StructureUndo};
use zeroize::Zeroize;

/// Identifiers unavailable to a new EF or DF in the live file tree.
pub(crate) fn reserved_create_fid(fid: u16) -> bool {
    matches!(fid, 0x3f00 | 0x3fff | 0x7fff | 0xffff)
}

#[derive(Clone)]
pub struct Directory {
    pub(super) entry_state: EntryState,
    /// Path from MF. ADF components use temporary FIDs during installation.
    pub path: Vec<u8>,
    pub application: Vec<u8>,
    pub references: Vec<u8>,
    /// Encoded usage qualifier and key reference objects supplied in a full PIN status template.
    pub pin_objects: Option<Vec<u8>>,
    /// Identification of the Profile Element that created this directory.
    pub identification: u16,
    pub(super) element: u32,
    /// Start of this PE's payload for deferred PIN error reporting.
    pub(super) fields_offset: u32,
    pub arr: Vec<u8>,
    pub life_cycle: u8,
    pub descriptor: [u8; 2],
    modified_status: bool,
    children: usize,
}

impl Directory {
    /// Start of the creating PE payload for deferred personalization errors.
    pub fn personalization_offset(&self) -> u32 {
        self.fields_offset
    }

    /// Security attribute tag and value as returned by SELECT.
    pub fn security_attributes(&self) -> Option<(u16, &[u8])> {
        if self.arr.is_empty() {
            self.entry_state.inline_attributes()
        } else {
            Some((0x8b, &self.arr))
        }
    }

    pub(crate) fn is_present(&self) -> bool {
        !self.entry_state.deleted
    }

    pub fn is_application(&self) -> bool {
        self.path.len() == 2 && !self.application.is_empty()
    }

    pub fn is_provisioned(&self) -> bool {
        !self.entry_state.is_created()
    }
}

/// Borrowed file tree of one installed Profile, as visible during an applet callback.
#[derive(Clone, Copy)]
pub struct ProfileFiles<'a> {
    pub iccid: [u8; 10],
    pub(crate) provisioning: &'a [ProvisioningRecord],
    pub(crate) files: &'a [InstalledFile],
    pub(crate) directories: &'a [Directory],
}

/// A single borrow of both directory entries and EF storage for an applet operation.
pub struct MutableFiles<'a> {
    files: core::cell::RefMut<'a, Vec<InstalledFile>>,
    directories: core::cell::RefMut<'a, Vec<Directory>>,
}
pub(crate) struct FileCheckpoint {
    files: Vec<(usize, InstalledFile)>,
    directories: Vec<(usize, Directory)>,
}

impl MutableFiles<'_> {
    // A suspended transaction retains only the entries its journal will undo.
    // CREATE appends a physical slot even when a later operation deletes it.
    pub(crate) fn checkpoint(
        &self,
        journal: &[crate::jcvm::file_view::FileUndo],
    ) -> FileCheckpoint {
        use crate::jcvm::file_view::FileUndo;
        use alloc::collections::BTreeSet;
        let mut files = BTreeSet::new();
        let mut directories = BTreeSet::new();
        let mut file_tail = self.files.len();
        let mut directory_tail = self.directories.len();
        for undo in journal {
            match undo {
                FileUndo::Status { index, .. }
                | FileUndo::Resize { index, .. }
                | FileUndo::Write { index, .. } => {
                    files.insert(*index);
                }
                FileUndo::Structure(StructureUndo::NewFile) => file_tail -= 1,
                FileUndo::Structure(StructureUndo::NewDirectory) => directory_tail -= 1,
                FileUndo::Structure(StructureUndo::Delete {
                    files: removed,
                    dirs,
                }) => {
                    files.extend(removed.iter().map(|(i, _, _)| *i));
                    directories.extend(dirs.iter().map(|(i, _)| *i));
                }
            }
        }
        files.extend(file_tail..self.files.len());
        directories.extend(directory_tail..self.directories.len());
        FileCheckpoint {
            files: files
                .into_iter()
                .map(|i| (i, self.files[i].clone()))
                .collect(),
            directories: directories
                .into_iter()
                .map(|i| (i, self.directories[i].clone()))
                .collect(),
        }
    }

    pub(crate) fn restore_checkpoint(&mut self, checkpoint: FileCheckpoint) {
        fn restore<T>(entries: &mut Vec<T>, changed: Vec<(usize, T)>) {
            for (i, value) in changed {
                if i == entries.len() {
                    entries.push(value);
                } else {
                    entries[i] = value;
                }
            }
        }
        restore(&mut self.files, checkpoint.files);
        restore(&mut self.directories, checkpoint.directories);
    }
}

impl core::ops::Deref for MutableFiles<'_> {
    type Target = [InstalledFile];
    fn deref(&self) -> &Self::Target {
        &self.files
    }
}
impl core::ops::DerefMut for MutableFiles<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.files
    }
}

/// Exclusive file storage shared by the nested calls of an applet entry point.
pub struct AppletFiles<'a> {
    applets: &'a [Applet],
    library_fields: core::cell::RefCell<crate::jcvm::library_fields::Journal>,
    install_statics: core::cell::RefCell<BTreeMap<usize, StaticUndo>>,
    install_peers: core::cell::RefCell<BTreeMap<usize, InstallPeerState>>,
    before_install: Option<core::cell::RefCell<InstallUndo>>,
    files: core::cell::RefCell<&'a mut Vec<InstalledFile>>,
    directories: core::cell::RefCell<&'a mut Vec<Directory>>,
    install_structure: core::cell::RefCell<Option<(Vec<InstalledFile>, Vec<Directory>)>>,
    provisioning: &'a [ProvisioningRecord],
    domain_states: Option<&'a BTreeMap<u32, u8>>,
    domain_records: Option<[&'a BTreeMap<Vec<u8>, Vec<u8>>; 2]>,
    iccid: [u8; 10],
}

#[derive(Default)]
struct StaticUndo {
    object_words: BTreeMap<(u16, usize), i16>,
    bytes: BTreeMap<(i16, usize), u8>,
    words: BTreeMap<usize, i16>,
    dirty: bool,
}

type InstallUndo = BTreeMap<usize, InstallFileState>;

#[derive(Default)]
struct InstallPeerState {
    object_count: Option<usize>,
    array_graphs: Vec<crate::jcvm::package_arrays::ArrayPromotion>,
    object_promotions: Vec<crate::jcvm::package_graph::Promotion>,
    promotions: Vec<(usize, crate::Weak<i16>)>,
    service_names: BTreeMap<u16, bool>,
    content_state: Option<u8>,
    arrays: BTreeMap<(usize, usize), crate::jcvm::package_arrays::ElementUndo>,
    fields: BTreeMap<(Option<usize>, usize), i16>,
    suci: BTreeMap<usize, Option<[i16; 10]>>,
    dirty: bool,
    selections: BTreeMap<usize, Selection>,
    roots: BTreeMap<usize, i16>,
}

struct InstallFileState {
    data: zeroize::Zeroizing<Vec<u8>>,
    modified: bool,
    life_cycle: u8,
    modified_status: bool,
    resized: bool,
    record_limit: Option<u8>,
    ber: Option<crate::ber_file::BerFile>,
    ber_pending: usize,
}

impl InstalledFile {
    /// TS 102 221 §11.1.1.4 EF parameters inside the 62 template. The caller
    /// supplies the backing content size and, for BER-TLV files, the A5 value
    /// reflecting the card's live reservations and available space.
    pub fn fcp_parameters(&self, size: usize, properties: Option<&[u8]>) -> Option<Vec<u8>> {
        use crate::apdu::{put, tlv};
        if self.is_ber() != properties.is_some() {
            return None;
        }
        let mut out = if let FileDescriptor::Record([kind, coding, hi, lo]) = self.descriptor {
            let n = usize::from(u16::from_be_bytes([hi, lo]));
            if n == 0 || !size.is_multiple_of(n) {
                return None;
            }
            let count = u8::try_from(size / n).ok()?;
            tlv(0x82, &[kind, coding, hi, lo, count])
        } else {
            tlv(0x82, &self.descriptor)
        };
        put(&mut out, 0x83, &self.fid.to_be_bytes());
        if let Some(props) = properties {
            put(&mut out, 0xa5, props);
        }
        put(&mut out, 0x8a, &[self.life_cycle]);
        if let Some((tag, value)) = self.security_attributes() {
            put(&mut out, tag, value);
        }
        put(&mut out, 0x80, &u16::try_from(size).ok()?.to_be_bytes());
        put(&mut out, 0x88, self.sfi.map(|id| id << 3).as_slice());
        Some(out)
    }

    fn check_resize_len(&self, len: usize) -> Result<()> {
        if len > usize::from(u16::MAX) {
            return Err(Error::Limit);
        }
        match self.descriptor.as_slice() {
            [d, _] if d & 0x3f == 1 => Ok(()),
            [d, _, 0, width @ 1..=255] if d & 0x3f == 2 => {
                let width = usize::from(*width);
                if len.is_multiple_of(width) && (1..=254).contains(&(len / width)) {
                    Ok(())
                } else {
                    Err(Error::Encoding)
                }
            }
            _ => Err(Error::Unsupported),
        }
    }

    pub(crate) fn mark_resized(&mut self) {
        self.modified = true;
        self.resized = true;
    }

    pub(crate) fn operational_transition(&self, activate: bool) -> Result<u8> {
        match self.life_cycle {
            3 if activate => Ok(5), // TS 102 222 §6.6: leave initialization.
            state @ 4..=7 => Ok((state & !1) | u8::from(activate)),
            _ => Err(Error::Unsupported),
        }
    }

    pub(crate) fn set_active(&mut self, activate: bool) -> Result<()> {
        let next = self.operational_transition(activate)?;
        if self.life_cycle != next {
            self.life_cycle = next;
            self.modified_status = true;
        }
        Ok(())
    }
}

fn apply_file_sizes(
    files: &mut [InstalledFile],
    changes: alloc::collections::BTreeMap<usize, usize>,
) -> Result<()> {
    let mut total: usize = files.iter().map(InstalledFile::allocated_bytes).sum();
    for (&index, &size) in &changes {
        let file = &files[index];
        file.check_resize_len(size)?;
        total = (total - file.allocated_bytes())
            .checked_add(size)
            .ok_or(Error::Limit)?;
    }
    if total > PROFILE_FILE_BUDGET {
        return Err(Error::InsufficientMemory);
    }
    for (&index, &size) in &changes {
        let bytes = &mut files[index].data;
        if let Some(discarded) = bytes.get_mut(size..).filter(|tail| !tail.is_empty()) {
            discarded.zeroize();
            bytes.truncate(size);
            bytes.shrink_to_fit();
        }
    }
    for (index, size) in changes {
        files[index].data.resize(size, 0xff);
    }
    Ok(())
}

/// Physical EF bytes allocated beyond the sizes already included in the UPP.
fn file_growth(files: &[InstalledFile]) -> u32 {
    files
        .iter()
        .map(|file| file.allocated_bytes().saturating_sub(file.provisioned_size) as u32)
        .sum()
}

impl<'a> AppletFiles<'a> {
    pub(crate) fn new(
        files: &'a mut Vec<InstalledFile>,
        directories: &'a mut Vec<Directory>,
        provisioning: &'a [ProvisioningRecord],
        iccid: [u8; 10],
    ) -> Self {
        Self {
            files: core::cell::RefCell::new(files),
            directories: core::cell::RefCell::new(directories),
            install_structure: Default::default(),
            install_peers: Default::default(),
            library_fields: Default::default(),
            install_statics: Default::default(),
            provisioning,
            iccid,
            domain_states: None,
            domain_records: None,
            before_install: None,
            applets: &[],
        }
    }

    pub(crate) fn installing<T>(
        mut self,
        peers: &mut Vec<Applet>,
        run: impl FnOnce(&Self, &mut Vec<Applet>) -> Result<T>,
    ) -> Result<T> {
        let initial_files = self.files.get_mut().len();
        self.before_install = Some(Default::default());
        let result = run(&self, peers);
        if let (Err(_), Some(journal)) = (&result, self.before_install.take()) {
            self.library_fields.take().restore();
            for (peer, state) in self.install_statics.take() {
                peers[peer].restore_peer_statics(
                    state.words,
                    state.bytes,
                    state.object_words,
                    state.dirty,
                );
            }
            for (peer, state) in self.install_peers.take() {
                if !state.service_names.is_empty() {
                    let app = &peers[peer];
                    let entry = app
                        .global_services()
                        .expect("journaled Global Service owner");
                    for (name, present) in state.service_names {
                        entry.restore_name(name, present);
                    }
                    app.dirty.set(state.dirty);
                }
                if let Some(value) = state.content_state {
                    peers[peer]
                        .content_state
                        .set(crate::application::ContentState(value));
                    peers[peer].dirty.set(state.dirty);
                }
                for promotion in state.array_graphs.into_iter().rev() {
                    peers[peer].undo_install_array_graph(promotion);
                    peers[peer].dirty.set(state.dirty);
                }
                for promotion in state.object_promotions.into_iter().rev() {
                    peers[peer].undo_install_object_promotion(promotion);
                    peers[peer].dirty.set(state.dirty);
                }
                for (slot, id) in state.promotions.into_iter().rev() {
                    peers[peer].undo_install_promotion(slot, &id);
                    peers[peer].dirty.set(state.dirty);
                }
                for (slot, previous) in state.suci.into_iter().rev() {
                    peers[peer].restore_suci_record(slot, previous, state.dirty);
                }
                for ((id, offset), old) in state.arrays {
                    peers[peer].restore_peer_array(id, offset, old, state.dirty);
                }
                for ((object, slot), value) in state.fields {
                    peers[peer].restore_peer_field(object, slot, value, state.dirty);
                }
                for (array, selection) in state.selections {
                    peers[peer].restore_view(ViewUpdate::Selection(array, selection), state.dirty);
                }
                for (object, root) in state.roots {
                    peers[peer].restore_view(ViewUpdate::AdfRoot(object, root), state.dirty);
                }
                if let Some(count) = state.object_count {
                    peers[peer].truncate_install_objects(count);
                    peers[peer].dirty.set(state.dirty);
                }
            }
            let mut files = self.borrow_files();
            if let Some((old_files, old_dirs)) = self.install_structure.take() {
                *files.files = old_files;
                *files.directories = old_dirs;
            }
            for (index, mut state) in journal
                .into_inner()
                .into_iter()
                .filter(|(i, _)| *i < initial_files)
            {
                let file = &mut files[index];
                core::mem::swap(&mut file.data, &mut state.data);
                file.resized = state.resized;
                file.record_limit = state.record_limit;
                file.ber = state.ber;
                file.ber_pending = state.ber_pending;
                file.modified = state.modified;
                file.life_cycle = state.life_cycle;
                file.modified_status = state.modified_status;
            }
        }
        result
    }
}

mod sealed {
    pub trait Sealed {
        fn before_peer_object_allocation(&self, owner: usize, count: usize, dirty: bool);
        fn before_library_field(
            &self,
            image: &crate::Shared<crate::jcvm::LibraryFields>,
            index: usize,
            old: crate::jcvm::library_fields::Stored,
            dirty: bool,
        );
        fn before_peer_array_graph(
            &self,
            owner: usize,
            promotion: crate::jcvm::package_arrays::ArrayPromotion,
            dirty: bool,
        );
        fn original_peer_array_words(
            &self,
            owner: usize,
            local: usize,
        ) -> alloc::vec::Vec<(usize, i16)>;
        fn before_peer_object_promotion(
            &self,
            owner: usize,
            promotion: crate::jcvm::package_graph::Promotion,
            dirty: bool,
        );
        fn original_peer_fields(
            &self,
            owner: usize,
            object: usize,
        ) -> alloc::vec::Vec<(usize, i16)>;
        fn before_peer_promotion(
            &self,
            owner: usize,
            slot: usize,
            id: crate::Weak<i16>,
            dirty: bool,
        );
        fn before_peer_service_name(&self, owner: usize, name: u16, present: bool, dirty: bool);
        fn before_peer_content_state(&self, owner: usize, state: u8, dirty: bool);
        fn before_peer_suci(
            &self,
            peer: usize,
            slot: usize,
            previous: Option<[i16; 10]>,
            dirty: bool,
        );
        fn before_peer_view(&self, undo: super::PeerViewUndo);
        fn before_peer_object_word(
            &self,
            peer: usize,
            id: u16,
            slot: usize,
            word: i16,
            dirty: bool,
        );
        fn before_peer_package_byte(
            &self,
            peer: usize,
            id: i16,
            offset: usize,
            byte: u8,
            dirty: bool,
        );
        fn before_peer_static(&self, peer: usize, slot: usize, word: i16, dirty: bool);
        fn before_peer_array(
            &self,
            owner: usize,
            id: usize,
            offset: usize,
            old: crate::jcvm::package_arrays::ElementUndo,
            dirty: bool,
        );
        fn before_peer_field(
            &self,
            owner: usize,
            object: Option<usize>,
            slot: usize,
            previous: i16,
            dirty: bool,
        );
    }
}

pub trait WritableFiles: sealed::Sealed {
    fn applets(&self) -> &[Applet];
    fn associated_domain(
        &self,
        aid: Option<&[u8]>,
    ) -> Option<crate::security_domain::SecurityDomain<'_>>;
    fn scp11_domain(&self, aid: Option<&[u8]>) -> Option<crate::security_domain::Scp11Domain<'_>>;
    fn file_growth(&self) -> Option<u32>;
    fn before_write(&self, index: usize, file: &InstalledFile);
    fn borrow_files(&self) -> MutableFiles<'_>;
    #[doc(hidden)]
    fn before_structure(&self, files: &MutableFiles<'_>);
    fn view<'a>(&'a self, files: &'a MutableFiles<'_>) -> ProfileFiles<'a>;
}

impl sealed::Sealed for AppletFiles<'_> {
    fn before_peer_object_allocation(&self, owner: usize, count: usize, dirty: bool) {
        if self.before_install.is_some() {
            self.install_peers
                .borrow_mut()
                .entry(owner)
                .or_insert_with(|| InstallPeerState {
                    dirty,
                    ..Default::default()
                })
                .object_count
                .get_or_insert(count);
        }
    }

    fn before_library_field(
        &self,
        image: &crate::Shared<crate::jcvm::LibraryFields>,
        index: usize,
        old: crate::jcvm::library_fields::Stored,
        dirty: bool,
    ) {
        if self.before_install.is_some() {
            self.library_fields
                .borrow_mut()
                .record(image, index, old, dirty);
        }
    }
    fn original_peer_array_words(&self, owner: usize, local: usize) -> Vec<(usize, i16)> {
        self.install_peers
            .borrow()
            .get(&owner)
            .into_iter()
            .flat_map(|p| {
                p.arrays
                    .range((local, 0)..=(local, usize::MAX))
                    .map(|(&(_, off), bytes)| {
                        (
                            off / 2,
                            i16::from_be_bytes([bytes.bytes[0], bytes.bytes[1]]),
                        )
                    })
            })
            .collect()
    }
    fn before_peer_array_graph(
        &self,
        owner: usize,
        promotion: crate::jcvm::package_arrays::ArrayPromotion,
        dirty: bool,
    ) {
        if self.before_install.is_some() {
            self.install_peers
                .borrow_mut()
                .entry(owner)
                .or_insert_with(|| InstallPeerState {
                    dirty,
                    ..Default::default()
                })
                .array_graphs
                .push(promotion);
        }
    }
    fn original_peer_fields(&self, owner: usize, object: usize) -> Vec<(usize, i16)> {
        let peers = self.install_peers.borrow();
        peers
            .get(&owner)
            .into_iter()
            .flat_map(|peer| {
                peer.fields
                    .range((Some(object), 0)..=(Some(object), usize::MAX))
                    .map(|(&(_, slot), &word)| (slot, word))
            })
            .collect()
    }
    fn before_peer_object_promotion(
        &self,
        owner: usize,
        promotion: crate::jcvm::package_graph::Promotion,
        dirty: bool,
    ) {
        if self.before_install.is_some() {
            self.install_peers
                .borrow_mut()
                .entry(owner)
                .or_insert_with(|| InstallPeerState {
                    dirty,
                    ..Default::default()
                })
                .object_promotions
                .push(promotion);
        }
    }
    fn before_peer_promotion(&self, owner: usize, slot: usize, id: crate::Weak<i16>, dirty: bool) {
        if self.before_install.is_some() {
            let mut peers = self.install_peers.borrow_mut();
            let state = peers.entry(owner).or_insert_with(|| InstallPeerState {
                dirty,
                ..Default::default()
            });
            state.promotions.push((slot, id));
        }
    }

    fn before_peer_service_name(&self, owner: usize, name: u16, present: bool, dirty: bool) {
        if self.before_install.is_some() {
            self.install_peers
                .borrow_mut()
                .entry(owner)
                .or_insert_with(|| InstallPeerState {
                    dirty,
                    ..Default::default()
                })
                .service_names
                .entry(name)
                .or_insert(present);
        }
    }

    fn before_peer_content_state(&self, owner: usize, state: u8, dirty: bool) {
        if self.before_install.is_some() {
            self.install_peers
                .borrow_mut()
                .entry(owner)
                .or_insert_with(|| InstallPeerState {
                    dirty,
                    ..Default::default()
                })
                .content_state
                .get_or_insert(state);
        }
    }

    fn before_peer_object_word(&self, peer: usize, id: u16, slot: usize, word: i16, dirty: bool) {
        if self.before_install.is_some() {
            self.install_statics
                .borrow_mut()
                .entry(peer)
                .or_insert_with(|| StaticUndo {
                    dirty,
                    ..Default::default()
                })
                .object_words
                .entry((id, slot))
                .or_insert(word);
        }
    }
    fn before_peer_package_byte(&self, peer: usize, id: i16, offset: usize, byte: u8, dirty: bool) {
        if self.before_install.is_some() {
            self.install_statics
                .borrow_mut()
                .entry(peer)
                .or_insert_with(|| StaticUndo {
                    dirty,
                    ..Default::default()
                })
                .bytes
                .entry((id, offset))
                .or_insert(byte);
        }
    }
    fn before_peer_static(&self, peer: usize, slot: usize, word: i16, dirty: bool) {
        if self.before_install.is_some() {
            self.install_statics
                .borrow_mut()
                .entry(peer)
                .or_insert_with(|| StaticUndo {
                    dirty,
                    ..Default::default()
                })
                .words
                .entry(slot)
                .or_insert(word);
        }
    }

    fn before_peer_array(
        &self,
        owner: usize,
        id: usize,
        offset: usize,
        old: crate::jcvm::package_arrays::ElementUndo,
        dirty: bool,
    ) {
        if self.before_install.is_some() {
            self.install_peers
                .borrow_mut()
                .entry(owner)
                .or_insert_with(|| InstallPeerState {
                    dirty,
                    ..Default::default()
                })
                .arrays
                .entry((id, offset))
                .or_insert(old);
        }
    }

    fn before_peer_field(
        &self,
        owner: usize,
        object: Option<usize>,
        slot: usize,
        previous: i16,
        dirty: bool,
    ) {
        if self.before_install.is_some() {
            self.install_peers
                .borrow_mut()
                .entry(owner)
                .or_insert_with(|| InstallPeerState {
                    dirty,
                    ..Default::default()
                })
                .fields
                .entry((object, slot))
                .or_insert(previous);
        }
    }

    fn before_peer_suci(&self, peer: usize, slot: usize, previous: Option<[i16; 10]>, dirty: bool) {
        if self.before_install.is_some() {
            self.install_peers
                .borrow_mut()
                .entry(peer)
                .or_insert_with(|| InstallPeerState {
                    dirty,
                    ..Default::default()
                })
                .suci
                .entry(slot)
                .or_insert(previous);
        }
    }

    fn before_peer_view(&self, undo: PeerViewUndo) {
        if self.before_install.is_some() {
            // Keep the pre-install image even if constructors abort an inner transaction.
            let mut views = self.install_peers.borrow_mut();
            let peer = views.entry(undo.peer).or_insert_with(|| InstallPeerState {
                dirty: undo.dirty,
                ..Default::default()
            });
            match undo.previous {
                ViewUpdate::Selection(array, bytes) => {
                    peer.selections.entry(array).or_insert(bytes);
                }
                ViewUpdate::AdfRoot(object, fid) => {
                    peer.roots.entry(object).or_insert(fid);
                }
            }
        }
    }
}

impl WritableFiles for AppletFiles<'_> {
    fn associated_domain(
        &self,
        aid: Option<&[u8]>,
    ) -> Option<crate::security_domain::SecurityDomain<'_>> {
        crate::security_domain::registry(self.provisioning, self.domain_states?)
            .find(|sd| aid.is_none_or(|name| name == sd.aid))
    }
    fn scp11_domain(&self, aid: Option<&[u8]>) -> Option<crate::security_domain::Scp11Domain<'_>> {
        let sd = self.associated_domain(aid)?;
        let records = self
            .domain_records?
            .map(|objects| objects.get(sd.aid).map_or(&[][..], Vec::as_slice));
        Some(crate::security_domain::Scp11Domain {
            sd,
            application: None,
            iccid: crate::swap_iccid_nibbles(self.iccid),
            records,
        })
    }
    fn file_growth(&self) -> Option<u32> {
        self.files
            .try_borrow()
            .ok()
            .map(|files| file_growth(&files))
    }

    fn applets(&self) -> &[Applet] {
        self.applets
    }

    fn before_write(&self, index: usize, file: &InstalledFile) {
        if self.install_structure.borrow().is_some() {
            return;
        }
        if let Some(journal) = &self.before_install {
            journal
                .borrow_mut()
                .entry(index)
                .or_insert_with(|| InstallFileState {
                    data: zeroize::Zeroizing::new(file.data.clone()),
                    modified: file.modified,
                    life_cycle: file.life_cycle,
                    modified_status: file.modified_status,
                    resized: file.resized,
                    record_limit: file.record_limit,
                    ber: file.ber,
                    ber_pending: file.ber_pending,
                });
        }
    }

    fn borrow_files(&self) -> MutableFiles<'_> {
        MutableFiles {
            files: core::cell::RefMut::map(self.files.borrow_mut(), |v| &mut **v),
            directories: core::cell::RefMut::map(self.directories.borrow_mut(), |v| &mut **v),
        }
    }
    fn before_structure(&self, files: &MutableFiles<'_>) {
        if self.before_install.is_some() {
            self.install_structure
                .borrow_mut()
                .get_or_insert_with(|| (files.files.clone(), files.directories.clone()));
        }
    }
    fn view<'a>(&'a self, files: &'a MutableFiles<'_>) -> ProfileFiles<'a> {
        ProfileFiles {
            files: &files.files,
            directories: &files.directories,
            provisioning: self.provisioning,
            iccid: self.iccid,
        }
    }
}

impl<'a> ProfileFiles<'a> {
    /// Whether every directory component and its linked storage belong to one MF/ADF.
    pub fn contains_scoped_directory(self, root: &[u8], path: &[u8]) -> bool {
        let Some(root) = self.directory(root) else {
            return false;
        };
        path.starts_with(&root.path)
            && path.len().is_multiple_of(2)
            && path.as_chunks::<2>().0.iter().enumerate().all(|(n, _)| {
                let prefix = &path[..2 * (n + 1)];
                self.directory(prefix)
                    .is_some_and(|d| d.application == root.application)
                    && self
                        .children(prefix)
                        .is_some_and(|d| d.application == root.application)
            })
    }

    /// A platform EF under MF also reserves its FID in every immediate child DF
    /// (TS 102 221 §8.3), including a directory linked directly from MF.
    pub fn conflicts_with_mf_file(self, path: &[u8], fid: u16, mf_files: &[u16]) -> bool {
        mf_files.contains(&fid)
            && (path.len() <= 2
                || self.children(path).is_some_and(|current| {
                    self.directories.iter().any(|dir| {
                        dir.is_present() && dir.path.len() == 2 && dir.children == current.children
                    })
                }))
    }

    /// Resolve an EF only when its selected path and its backing EF are in the same domain.
    pub fn scoped_entry(self, root: &[u8], dir: &[u8], fid: u16) -> Option<&'a InstalledFile> {
        let entry = self.entry(dir, fid)?;
        let backing = self.files.get(entry.content_index)?;
        (self.contains_scoped_directory(root, dir)
            && self.contains_scoped_directory(root, &backing.aid))
        .then_some(entry)
    }

    pub fn backing_entry(self, dir: &[u8], fid: u16) -> Option<&'a InstalledFile> {
        self.files.get(self.content_id(dir, fid)?)
    }

    /// Two logical selections may share a physical object only when both addressed
    /// entries and the backing object permit sharing (TS 102 221 §8.8).
    pub fn selections_can_share(
        self,
        path: &[u8],
        fid: Option<u16>,
        other: &[u8],
        other_fid: Option<u16>,
    ) -> bool {
        if let Some((a, b)) = self.directory(path).zip(self.directory(other)) {
            if a.children == b.children
                && a.descriptor[0]
                    & b.descriptor[0]
                    & self.directories[a.children].descriptor[0]
                    & 0x40
                    == 0
            {
                return false;
            }
        }
        let entries = fid
            .and_then(|id| self.entry(path, id))
            .zip(other_fid.and_then(|id| self.entry(other, id)));
        entries.is_none_or(|(a, b)| {
            a.content_index != b.content_index
                || a.descriptor[0]
                    & b.descriptor[0]
                    & self.files[a.content_index].descriptor[0]
                    & 0x40
                    != 0
        })
    }

    /// Physical directory identity after following GFM links.
    pub fn directory_id(self, path: &[u8]) -> Option<usize> {
        Some(self.directory(path)?.children)
    }

    /// Extra EF storage beyond the original file sizes included in the UPP charge.
    pub fn file_growth(self) -> u32 {
        file_growth(self.files)
    }

    pub(crate) fn allocated_file_bytes(self) -> usize {
        self.files.iter().map(InstalledFile::allocated_bytes).sum()
    }

    /// Links share backing data, so each allocation contributes to the budget once.
    pub(crate) fn check_resize(
        self,
        file: &InstalledFile,
        new_size: usize,
        growth_limit: Option<u32>,
    ) -> Result<()> {
        file.check_resize_len(new_size)?;
        self.check_file_allocation(file, new_size, growth_limit)
    }

    pub(crate) fn check_file_allocation(
        self,
        file: &InstalledFile,
        new_size: usize,
        growth_limit: Option<u32>,
    ) -> Result<()> {
        let before = file.allocated_bytes();
        let exceeds_quota = growth_limit.is_some_and(|limit| {
            let before = before.saturating_sub(file.provisioned_size);
            let after = new_size.saturating_sub(file.provisioned_size);
            self.file_growth() as usize - before + after > limit as usize
        });
        if exceeds_quota || self.allocated_file_bytes() - before + new_size > PROFILE_FILE_BUDGET {
            return Err(Error::InsufficientMemory);
        }
        Ok(())
    }

    pub fn provisioning(self) -> &'a [ProvisioningRecord] {
        self.provisioning
    }

    pub fn content_id(self, path: &[u8], fid: u16) -> Option<usize> {
        self.entry(path, fid).map(|file| file.content_index)
    }

    pub fn pin_scope_for_path(self, path: &[u8]) -> Option<&'a [u8]> {
        self.resolve_pin_scope(path, Directory::is_present)
    }

    /// Resolve SAIP PINCodes filePath references against the original personalization.
    pub fn provisioned_pin_scope_for_path(self, path: &[u8]) -> Option<&'a [u8]> {
        self.resolve_pin_scope(path, Directory::is_provisioned)
    }

    fn resolve_pin_scope(
        self,
        path: &[u8],
        matches: impl Fn(&Directory) -> bool,
    ) -> Option<&'a [u8]> {
        let mut current = path;
        let lookup = |path| {
            self.directory_entry_matching(path, &matches)
                .and_then(|index| self.directories.get(index))
        };
        let mut d = lookup(path)?;
        while !current.is_empty() {
            let scope = if d.is_application() {
                d.application.as_slice()
            } else {
                d.path.as_slice()
            };
            if d.is_provisioned()
                && self
                    .provisioning
                    .iter()
                    .any(|p| matches!(p.tag, 0xa2 | 0xbf20) && p.scope == scope)
            {
                return Some(scope);
            }
            let source = self.directories.get(d.children)?;
            if source.path != d.path {
                current = &source.path;
            } else {
                current = &current[..current.len() - 2];
            }
            d = lookup(current)?;
        }
        Some(&[])
    }
    pub fn adf(&self, aid: &[u8]) -> Option<&'a Directory> {
        self.directories
            .iter()
            .find(|d| d.is_present() && d.is_application() && d.application == aid)
    }

    pub fn directory(&self, path: &[u8]) -> Option<&'a Directory> {
        self.directories.get(self.directory_entry_index(path)?)
    }

    pub(super) fn provisioned_directory(&self, path: &[u8]) -> Option<&'a Directory> {
        self.directories
            .get(self.directory_entry_matching(path, Directory::is_provisioned)?)
    }

    /// Identity of the selected entry itself, including when it is a DF link.
    pub fn directory_entry_index(&self, path: &[u8]) -> Option<usize> {
        self.directory_entry_matching(path, Directory::is_present)
    }

    fn directory_entry_matching(
        &self,
        path: &[u8],
        matches: impl Fn(&Directory) -> bool,
    ) -> Option<usize> {
        if path.len() > 8 || !path.len().is_multiple_of(2) {
            return None;
        }
        let mut index = 0;
        self.directories.first()?;
        for component in path.as_chunks::<2>().0 {
            let base = &self.directories[self.directories[index].children].path;
            index = self.directories.iter().position(|d| {
                matches(d)
                    && d.path.len() == base.len() + 2
                    && d.path.starts_with(base)
                    && d.path.ends_with(component)
            })?;
        }
        Some(index)
    }
    pub(super) fn children(&self, path: &[u8]) -> Option<&'a Directory> {
        self.directories.get(self.directory(path)?.children)
    }
    /// Direct children addressable by file identifier, including children of linked DFs.
    pub fn classic_child_counts(self, path: &[u8]) -> Option<(u8, u8)> {
        let base = &self.children(path)?.path;
        let dfs = self
            .directories
            .iter()
            .filter(|d| {
                d.is_present()
                    && !d.is_application()
                    && d.path.len() == base.len() + 2
                    && d.path.starts_with(base)
            })
            .count();
        let efs = self
            .files
            .iter()
            .filter(|f| !f.entry_state.deleted && &f.aid == base)
            .count();
        Some((
            u8::try_from(dfs).unwrap_or(255),
            u8::try_from(efs).unwrap_or(255),
        ))
    }
    pub fn entry(&self, path: &[u8], fid: u16) -> Option<&'a InstalledFile> {
        self.files.get(self.entry_index(path, fid)?)
    }

    /// TS 51.011 §6.4.2.1 starts a selected cyclic EF at its newest record.
    pub fn sim_record_on_select(&self, dir: &[u8], fid: u16) -> Option<usize> {
        let file = self.entry(dir, fid)?;
        let backing = self.files.get(file.content_index)?;
        (file.descriptor.first()? & 7 == 6 && !backing.data.is_empty()).then_some(0)
    }

    /// Stable directory-entry index, distinct from the backing storage of a linked EF.
    pub fn entry_index(&self, path: &[u8], fid: u16) -> Option<usize> {
        let base = &self.children(path)?.path;
        self.files
            .iter()
            .position(|f| !f.entry_state.deleted && &f.aid == base && f.fid == fid)
    }
    pub fn content(&self, dir: &[u8], fid: u16) -> Option<&'a [u8]> {
        Some(&self.files.get(self.entry(dir, fid)?.content_index)?.data)
    }
    pub fn file_by_sfi(&self, dir: &[u8], sfi: u8) -> Option<&'a InstalledFile> {
        let dir = &self.children(dir)?.path;
        let mut matches = self
            .files
            .iter()
            .filter(|f| !f.entry_state.deleted && &f.aid == dir && f.sfi == Some(sfi));
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }
    /// Resolve referenced EF.ARR within the selected application (TS 102 221 §9.2).
    pub fn access_rule(self, path: &[u8], file: &'a InstalledFile) -> Option<&'a [u8]> {
        self.access_rule_for_se(path, file, None)
    }

    /// For SE-dependent references, only use the record assigned to the requested SE.
    pub fn access_rule_for_se(
        self,
        path: &[u8],
        file: &'a InstalledFile,
        se: Option<u8>,
    ) -> Option<&'a [u8]> {
        self.file_rule(path, file, se, None)
    }

    /// ACTIVATE and DELETE may consult the target's own access conditions even
    /// when the target is an unavailable, self-referencing EF.ARR.
    pub fn file_command_rule(
        self,
        path: &[u8],
        file: &'a InstalledFile,
        se: Option<u8>,
        ins: u8,
    ) -> Option<&'a [u8]> {
        let maintenance_target = matches!(ins, 0x44 | 0xe4).then_some(file);
        self.file_rule(path, file, se, maintenance_target)
    }

    fn file_rule(
        self,
        path: &[u8],
        file: &'a InstalledFile,
        se: Option<u8>,
        maintenance_target: Option<&InstalledFile>,
    ) -> Option<&'a [u8]> {
        file.entry_state
            .inline_rule()
            .or_else(|| self.resolve_arr(path, &file.arr, se, maintenance_target))
    }

    /// TS 102 221 §9.2.7 starts the ARR search in the parent DF, or in MF for an ADF.
    pub fn directory_rule(self, path: &[u8], se: Option<u8>) -> Option<&'a [u8]> {
        let dir = self.directory(path)?;
        dir.entry_state
            .inline_rule()
            .or_else(|| self.resolve_arr(&path[..path.len().saturating_sub(2)], &dir.arr, se, None))
    }

    fn resolve_arr(
        self,
        mut path: &[u8],
        reference: &[u8],
        se: Option<u8>,
        maintenance_target: Option<&InstalledFile>,
    ) -> Option<&'a [u8]> {
        let (fid, index) = match reference {
            [hi, lo, index] => (u16::from_be_bytes([*hi, *lo]), *index),
            [index] => (if path.is_empty() { 0x2f06 } else { 0x6f06 }, *index),
            [hi, lo, entries @ ..] if crate::access::valid_reference(reference) => {
                let se = se?;
                let index = entries
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .find(|pair| pair[0] == se)?[1];
                (u16::from_be_bytes([*hi, *lo]), index)
            }
            _ => return None,
        };
        loop {
            if let Some(arr) = self.entry(path, fid) {
                // TS 31.102 §4.2.55: an unavailable ARR grants no access.
                // A matching entry ends the search even when it is unavailable.
                if self.file_in_terminated_subtree(path, arr) {
                    return None;
                }
                let deactivated = matches!(arr.life_cycle, 4 | 6);
                if (arr.is_terminated() || deactivated && !arr.accessible_when_deactivated)
                    && !maintenance_target.is_some_and(|target| core::ptr::eq(target, arr))
                {
                    return None;
                }
                return crate::access::rule_record(
                    &arr.descriptor,
                    self.content(path, fid)?,
                    index,
                );
            }
            if path.len() == 2 && !self.directory(path)?.application.is_empty() {
                return None;
            }
            path = path.get(..path.len().checked_sub(2)?)?;
        }
    }
}

impl InstalledProfile {
    /// Borrow the registry and the actual file storage for an applet callback.
    pub fn applet_files(&mut self) -> (&[Applet], AppletFiles<'_>) {
        let mut files = AppletFiles::new(
            &mut self.files,
            &mut self.directories,
            &self.provisioning,
            self.iccid,
        );
        files.domain_states = Some(&self.registry_states);
        files.domain_records = Some([&self.domain_process_data, &self.domain_objects]);
        files.applets = &self.applets;
        (&self.applets, files)
    }

    pub fn file_tree(&self) -> ProfileFiles<'_> {
        ProfileFiles {
            files: &self.files,
            directories: &self.directories,
            iccid: self.iccid,
            provisioning: &self.provisioning,
        }
    }
    pub fn directory(&self, path: &[u8]) -> Option<&Directory> {
        self.file_tree().directory(path)
    }
    pub(super) fn children(&self, path: &[u8]) -> Option<&Directory> {
        self.file_tree().children(path)
    }
    /// Physical directory identity, including aliases created by GFM.
    pub fn directory_id(&self, path: &[u8]) -> Option<usize> {
        self.file_tree().directory_id(path)
    }
    pub fn adf(&self, aid: &[u8]) -> Option<&Directory> {
        self.file_tree().adf(aid)
    }
    pub fn entry(&self, path: &[u8], fid: u16) -> Option<&InstalledFile> {
        self.file_tree().entry(path, fid)
    }
    pub fn content(&self, dir: &[u8], fid: u16) -> Option<&[u8]> {
        self.file_tree().content(dir, fid)
    }
    pub fn application_content(&self, aid: &[u8], fid: u16) -> Option<&[u8]> {
        self.content(&self.adf(aid)?.path, fid)
    }
    pub fn content_id(&self, dir: &[u8], fid: u16) -> Option<usize> {
        self.file_tree().content_id(dir, fid)
    }
    /// Restore administrative size changes before applying EF content overlays.
    /// A card can shrink one file to free space for another in the same transaction.
    pub fn restore_file_sizes(&mut self, sizes: &[(Vec<u8>, u16, usize)]) -> Result<()> {
        let mut changes = alloc::collections::BTreeMap::new();
        for (parent, fid, size) in sizes {
            let index = self.content_id(parent, *fid).ok_or(Error::Conflict)?;
            let file = &self.files[index];
            if file.aid != *parent || file.fid != *fid || changes.insert(index, *size).is_some() {
                return Err(Error::Conflict);
            }
        }
        apply_file_sizes(&mut self.files, changes)
    }

    pub fn restore_content(&mut self, dir: &[u8], fid: u16, data: Vec<u8>) -> Result<()> {
        let index = self.content_id(dir, fid).ok_or(Error::Conflict)?;
        let target = self.files.get_mut(index).ok_or(Error::Conflict)?;
        if target.aid != dir || target.fid != fid || target.data.len() != data.len() {
            return Err(Error::Conflict);
        }
        target.data = data;
        Ok(())
    }
    pub fn contents_mut(&mut self, dir: &[u8], fid: u16) -> Option<&mut [u8]> {
        let index = self.entry(dir, fid)?.content_index;
        let f = self.files.get_mut(index)?;
        f.modified = true;
        Some(&mut f.data)
    }
    pub fn set_active(&mut self, path: &[u8], fid: u16, activate: bool) -> Result<()> {
        let base = self.children(path).ok_or(Error::Conflict)?.path.clone();
        let file = self
            .files
            .iter_mut()
            .find(|f| !f.entry_state.deleted && f.aid == base && f.fid == fid)
            .ok_or(Error::Conflict)?;
        file.set_active(activate)
    }

    /// Replay the final operational state from a committed status overlay.
    pub fn restore_active(&mut self, path: &[u8], fid: u16, active: bool) -> Result<()> {
        let index = self
            .file_tree()
            .entry_index(path, fid)
            .ok_or(Error::Conflict)?;
        let file = &mut self.files[index];
        if file.aid != path {
            return Err(Error::Conflict);
        }
        // The overlay can represent activation followed by later deactivation.
        if !active && file.life_cycle == 3 {
            file.set_active(true)?;
        }
        file.set_active(active)
    }
    pub fn modified_statuses(&self) -> impl Iterator<Item = (&[u8], u16, bool)> {
        self.files
            .iter()
            .filter(|f| !f.entry_state.deleted && f.modified_status && !f.is_terminated())
            .map(|f| (f.aid.as_slice(), f.fid, f.life_cycle & 1 != 0))
    }
    /// Smallest committed record count since terminal selections were synchronized.
    pub fn take_record_limits(&mut self) -> impl Iterator<Item = (usize, u8)> + '_ {
        self.files
            .iter_mut()
            .enumerate()
            .filter_map(|(index, file)| file.record_limit.take().map(|limit| (index, limit)))
    }

    pub fn resized_files(&self) -> impl Iterator<Item = (&[u8], u16, usize)> {
        self.files
            .iter()
            .filter(|f| !f.entry_state.deleted && f.resized && f.ber.is_none())
            .map(|f| (f.aid.as_slice(), f.fid, f.data.len()))
    }

    /// Whether file contents, structure or life cycle have changed since
    /// the last [Self::clear_modified], including changes through a link.
    pub fn has_file_changes(&self) -> bool {
        self.files
            .iter()
            .any(|f| f.modified || f.modified_status || f.entry_state.dirty)
            || self
                .directories
                .iter()
                .any(|d| d.modified_status || d.entry_state.dirty)
    }
    pub fn modified_files(&self) -> impl Iterator<Item = (&[u8], u16, &[u8])> {
        self.files
            .iter()
            .filter(|f| !f.entry_state.deleted && f.modified)
            .map(|f| (f.aid.as_slice(), f.fid, f.data.as_slice()))
    }
    pub fn clear_modified(&mut self) {
        self.clear_domain_key_changes();
        for dir in &mut self.directories {
            dir.entry_state.dirty = false;
            dir.modified_status = false;
        }
        self.pending_gp.clear();
        self.removed_gp.clear();
        self.removed_applet_fields.clear();
        self.removed_package_fields.clear();
        for file in &mut self.files {
            file.entry_state.dirty = false;
            file.modified = false;
            file.modified_status = false;
            file.resized = false;
        }
    }
    pub fn file_by_sfi(&self, dir: &[u8], sfi: u8) -> Option<&InstalledFile> {
        self.file_tree().file_by_sfi(dir, sfi)
    }
    fn register_file(
        &mut self,
        mut file: InstalledFile,
        link: Option<FileLink<'_>>,
    ) -> Result<usize> {
        file.aid = self
            .children(&file.aid)
            .ok_or(Error::Conflict)?
            .path
            .clone();
        if self.entry(&file.aid, file.fid).is_some()
            || file
                .sfi
                .is_some_and(|sfi| self.file_by_sfi(&file.aid, sfi).is_some())
        {
            return Err(Error::Conflict);
        }
        let path = [file.aid.as_slice(), &file.fid.to_be_bytes()].concat();
        if self.directory(&path).is_some() {
            return Err(Error::Conflict);
        }
        let index = if let Some(link) = link {
            let path = link.path;
            if !(2..=10).contains(&path.len()) || !path.len().is_multiple_of(2) {
                return Err(Error::Encoding);
            }
            let (base, id) = path.split_at(path.len() - 2);
            let source = self
                .entry(base, u16::from_be_bytes([id[0], id[1]]))
                .ok_or(Error::Conflict)?;
            if file.descriptor.is_empty() {
                file.descriptor = source.descriptor;
            }
            if link.inherit_life_cycle {
                file.life_cycle = source.life_cycle;
            }
            file.high_update_activity = source.high_update_activity;
            file.accessible_when_deactivated = source.accessible_when_deactivated;
            if source.descriptor != file.descriptor {
                return Err(Error::Conflict);
            }
            source.content_index
        } else {
            self.files.len()
        };
        // Template and IoT EFs may receive their descriptor from a linked EF.
        if !valid_ef_descriptor(&file.descriptor) || reserved_life_cycle(file.life_cycle) {
            return Err(Error::Encoding);
        }
        file.content_index = index;
        self.files.push(file);
        Ok(index)
    }
}

#[cfg(test)]
mod tests;
