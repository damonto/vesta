//! Directory placement and Generic File Management (TCA §8.3.5).
use super::*;
mod iot;
use crate::jcvm::file_view::{PeerViewUndo, Selection, ViewUpdate};
use alloc::collections::BTreeMap;
pub(crate) use iot::{iot_files, IotHeader};
use zeroize::Zeroize;

#[derive(Clone)]
pub struct Directory {
    pub(super) entry_state: EntryState,
    /// Path from MF. ADF components use temporary FIDs during installation.
    pub path: Vec<u8>,
    pub application: Vec<u8>,
    pub references: Vec<u8>,
    /// Encoded usage qualifier and key reference objects from an administrative CREATE.
    pub pin_objects: Option<Vec<u8>>,
    /// Identification of the Profile Element that created this directory.
    pub identification: u16,
    pub arr: Vec<u8>,
    pub life_cycle: u8,
    pub descriptor: [u8; 2],
    modified_status: bool,
    children: usize,
}

impl Directory {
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

mod structure;
mod termination;
pub use structure::CreatedFile;
pub(crate) use structure::{EntryState, StructurePlan, StructureUndo};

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
    domain_states: Option<&'a BTreeMap<u16, u8>>,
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
                file.descriptor = source.descriptor.clone();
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

fn attribute(mut fcp: &[u8], wanted: u16) -> Result<Option<&[u8]>> {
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

fn check_template_ef_fcp(mut fcp: &[u8]) -> Result<()> {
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
fn reserved_life_cycle(value: u8) -> bool {
    matches!(value, 2 | 8..=11)
}

// TCA §8.3.3 fixes the descriptor of a template directory and reserves
// size, SFI and proprietaryEFInfo for elementary files.
fn check_template_directory_fcp(mut fcp: &[u8]) -> Result<()> {
    let mut seen = BTreeSet::new();
    while !fcp.is_empty() {
        let (tag, value) = take(&mut fcp)?;
        match tag {
            0x83 if value.len() != 2 => return Err(Error::Encoding),
            0x8a if !matches!(value, [n] if !reserved_life_cycle(*n)) => {
                return Err(Error::Encoding)
            }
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

fn directory(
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
        arr,
        life_cycle,
    });
    Ok(path)
}

// Current NAA is updated only when an ADF is created. Some subsequent templates
// create DFs beneath that ADF, and OPT templates continue at its root.
/// TCA template context for the current Profile Element.
pub(super) struct FilePolicy {
    version: PackageVersion,
    identification: u16,
}

impl FilePolicy {
    pub fn new(identification: u16, version: PackageVersion) -> Self {
        Self {
            identification,
            version,
        }
    }
}

pub(super) fn template_files(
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
            check_template_directory_fcp(fcp)?;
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
fn valid_ef_descriptor(value: &[u8]) -> bool {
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
fn check_generic_fcp(mut fcp: &[u8], position: &mut PePosition) -> Result<bool> {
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
            0x80 if matches!(value, [] | [0, _, ..]) => return Err(Error::Encoding),
            0x8a if !matches!(value, [n] if !reserved_life_cycle(*n)) => {
                return Err(Error::Encoding)
            }
            0x8b if !valid_profile_arr(value) => return Err(Error::Encoding),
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
            0xa5 | 0x80 => !directory && !linked,
            _ => true,
        };
        if !allowed {
            position.offset = offset;
            return Err(Error::Encoding);
        }
    }
    Ok(directory)
}

pub(super) fn generic_files(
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
                        let directory = check_generic_fcp(v, position)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> InstalledProfile {
        let mut img = InstalledProfile {
            rfm_changes: Default::default(),
            registry_states: Default::default(),
            additional_open_restrictions: 0,
            domain_restrictions: Default::default(),
            domain_memory: Default::default(),
            domain_process_data: Default::default(),
            domain_objects: Default::default(),
            implicit_apps: Default::default(),
            dynamic_domains: Default::default(),
            dynamic_loads: Default::default(),
            removed_applet_fields: Vec::new(),
            removed_package_fields: Vec::new(),
            removed_gp: Vec::new(),
            reclaimed_load_bytes: 0,
            pending_gp: Vec::new(),
            entropy: None,
            packages: Vec::new(),
            applets: Vec::new(),
            ara: None,
            ara_domain: None,
            ara_provider: None,
            ara_element: None,
            ara_memory: Default::default(),
            iccid: [0; 10],
            provisioning: vec![],
            files: vec![],
            directories: vec![],
        };
        directory(&mut img, &[], &[0xc6, 1, 1], true, None, 1).unwrap();
        img
    }

    #[test]
    fn mf_template_requires_its_asn1_fields_on_admission() {
        let package = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.3.17-v3.der");
        let mut elements = package.as_slice();
        let mut fields = loop {
            let (tag, value) = take(&mut elements).unwrap();
            if tag == 0xb0 {
                break value;
            }
        };
        required(&mut fields, 0xa0).unwrap();
        required(&mut fields, 0x81).unwrap();
        let mut members = Vec::new();
        while !fields.is_empty() {
            let start = fields;
            let (tag, _) = take(&mut fields).unwrap();
            members.push((tag, &start[..start.len() - fields.len()]));
        }
        let parse = |fields: &[u8]| {
            let mut img = image();
            img.directories.clear();
            let mut budget = PROFILE_FILE_BUDGET;
            template_files(
                &mut img,
                templates::FileTemplate {
                    pe: 0xb0,
                    revision: 1,
                },
                fields,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut FilePolicy::new(1, PackageVersion::V3),
                &mut budget,
            )
        };
        let complete: Vec<_> = members
            .iter()
            .flat_map(|(_, bytes)| *bytes)
            .copied()
            .collect();
        for extension in [&[0xa8, 0][..], &[0x88, 1, 0], &[0x9f, 0x81, 0, 0]] {
            assert_eq!(
                parse(&[&complete, extension].concat()),
                Err(Error::Unsupported)
            );
        }
        assert_eq!(
            parse(&[complete.as_slice(), &[0xa8, 2, 0]].concat()),
            Err(Error::Encoding)
        );
        // EF.PL overrides its ARR. Multi-SE references are unsupported.
        let pl = [0xa3, 10, 0xa1, 8, 0x8b, 6, 0x2f, 6, 0, 1, 1, 2];
        let replace_pl = |replacement: &[u8]| {
            members
                .iter()
                .map(|(tag, bytes)| if *tag == 0xa3 { replacement } else { *bytes })
                .collect::<Vec<_>>()
                .concat()
        };
        let fields = replace_pl(&pl);
        assert_eq!(parse(&fields), Err(Error::Encoding));

        // File.fileDescriptor uses context [1]. APPLICATION 2 belongs to GFM.
        let fields = replace_pl(&[0xa3, 5, 0x62, 3, 0x8b, 1, 1]);
        assert_eq!(parse(&fields), Err(Error::Unsupported));

        for omitted in [0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7] {
            let remaining = members
                .iter()
                .filter(|(tag, _)| *tag != omitted)
                .map(|(_, bytes)| *bytes)
                .collect::<Vec<_>>()
                .concat();
            assert_eq!(parse(&remaining).is_ok(), matches!(omitted, 0xa3 | 0xa7));
        }
    }

    #[test]
    fn isim_template_only_allows_ad_to_be_omitted() {
        // TCA §8.3.4.5.1. Omitting the AD File component creates EF.AD
        // from the template. The other ASN.1 components must be present.
        let mut package =
            include_bytes!("../../vesta-testkit/fixtures/tca/8.2.4.16-v2.der").as_slice();
        let mut fields = loop {
            let (tag, value) = take(&mut package).unwrap();
            if tag == 0xb5 {
                break value;
            }
        };
        required(&mut fields, 0xa0).unwrap();
        required(&mut fields, 0x81).unwrap();

        let parse = |omit: u16, suffix: &[u8]| -> Result<InstalledProfile> {
            let mut source = fields;
            let mut remaining = Vec::new();
            while !source.is_empty() {
                let start = source;
                let (tag, _) = take(&mut source)?;
                if tag != omit {
                    remaining.extend_from_slice(&start[..start.len() - source.len()]);
                }
            }
            remaining.extend_from_slice(suffix);
            let mut img = image();
            // The published ISIM file template links its EF.ARR to MF/2F06.
            img.create_file(
                &[],
                &[
                    0x82, 4, 0x42, 0x21, 0, 8, 0x83, 2, 0x2f, 6, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 1,
                    0x90, 0, 0x80, 1, 8, 0x88, 0,
                ],
                128,
                |_| false,
                |_, _| true,
            )?;
            let mut budget = PROFILE_FILE_BUDGET;
            template_files(
                &mut img,
                templates::FileTemplate {
                    pe: 0xb5,
                    revision: 1,
                },
                &remaining,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut FilePolicy::new(1, PackageVersion::V2),
                &mut budget,
            )?;
            Ok(img)
        };
        let no_ad = parse(0xa7, &[]).unwrap();
        let isim = no_ad.application_aids().next().unwrap();
        assert_eq!(
            no_ad.application_content(isim, 0x6fad),
            Some(&[0, 0, 0][..])
        );
        for required in [0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa8] {
            assert_eq!(
                parse(required, &[]).err(),
                Some(Error::Encoding),
                "missing ISIM tag {required:02X}"
            );
        }

        assert_eq!(parse(0xa7, &[0x89, 0]).err(), Some(Error::Unsupported));
        assert_eq!(parse(0xa6, &[0x89, 0]).err(), Some(Error::Encoding));
    }

    #[test]
    fn phonebook_and_eap_mandatory_fields_are_checked_only_on_install() {
        let df = [0xa2, 9, 0xa1, 7, 0x83, 2, 0x6d, 0x35, 0xc6, 1, 1];
        let status = [0xa4, 0]; // present, with template defaults
        let parse = |pe, fields: &[u8]| -> Result<InstalledProfile> {
            let mut img = image();
            let mut app = directory(
                &mut img,
                &[],
                &[
                    0x83, 2, 0x7f, 0xf1, 0x84, 7, 0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xc6, 1, 1,
                ],
                false,
                None,
                1,
            )?;
            let mut budget = PROFILE_FILE_BUDGET;
            template_files(
                &mut img,
                templates::FileTemplate { pe, revision: 1 },
                fields,
                &mut app,
                &mut Vec::new(),
                &mut FilePolicy::new(2, PackageVersion::V3),
                &mut budget,
            )?;
            Ok(img)
        };
        for (pe, fields) in [(0xb7, &[][..]), (0xbb, &df[..]), (0xbb, &status[..])] {
            assert_eq!(parse(pe, fields).err(), Some(Error::Encoding));
        }
        for (pe, known_fields, extension) in [
            (0xb1, df.to_vec(), 0xa5),                 // CD ends at ef-icon [4]
            (0xbb, [&df[..], &status].concat(), 0xaa), // EAP ends at ef-realm [9]
        ] {
            let with = |suffix: &[u8]| parse(pe, &[&known_fields[..], suffix].concat());
            assert_eq!(with(&[extension, 0]).err(), Some(Error::Unsupported));
            assert_eq!(
                with(&[extension & !0x20, 0]).err(),
                Some(Error::Unsupported)
            );
            assert_eq!(with(&[extension, 1]).err(), Some(Error::Encoding));
        }

        let current = parse(0xbb, &[&df[..], &status].concat()).unwrap();
        assert_eq!(
            current.content(&[0x7f, 0xf1, 0x6d, 0x35], 0x4f02),
            Some(&[0][..])
        );
    }

    #[test]
    fn template_directory_rejects_forbidden_and_duplicate_attributes_only_on_install() {
        let parse = |extra: &[u8], version| {
            let mut img = image();
            let fcp = [&[0xc6, 1, 1][..], extra].concat();
            let n = u8::try_from(fcp.len()).unwrap();
            let fields = [&[0xa2, n + 2, 0xa1, n][..], &fcp].concat();
            let mut budget = PROFILE_FILE_BUDGET;
            template_files(
                &mut img,
                templates::FileTemplate {
                    pe: 0xb1,
                    revision: 1,
                },
                &fields,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut FilePolicy::new(2, version),
                &mut budget,
            )?;
            Ok(img)
        };
        for version in [PackageVersion::V2, PackageVersion::V3] {
            for extra in [
                &[0x82, 2, 0x38, 0x21][..],
                &[0x80, 1, 8],
                &[0x88, 1, 8],
                &[0xa5, 0],
                &[0xc6, 1, 2],
                &[0x8a, 1, 2],
                &[0x8b, 6, 0x2f, 6, 0, 1, 1, 2],
                &[0x83, 2, 0x7f, 0x11, 0x83, 2, 0x7f, 0x20],
            ] {
                assert_eq!(parse(extra, version).err(), Some(Error::Encoding));
            }
            assert_eq!(parse(&[0x81, 0], version).err(), Some(Error::Unsupported));
            let img = parse(&[0x83, 2, 0x7f, 0x20, 0x8a, 1, 4], version).unwrap();
            assert_eq!(img.directory(&[0x7f, 0x20]).unwrap().life_cycle, 4);
        }
    }

    #[test]
    fn template_elementary_file_rejects_directory_attributes() {
        for extra in [&[0x84, 5, 1, 2, 3, 4, 5][..], &[0xc6, 1, 1]] {
            let mut img = image();
            let mut fields = vec![0xa2, 5, 0xa1, 3, 0xc6, 1, 1]; // DF.CD
            let fcp = [&[0x80, 1, 8][..], extra].concat(); // EF.LAUNCHPAD
            fields.extend([0xa3, fcp.len() as u8 + 2, 0xa1, fcp.len() as u8]);
            fields.extend(fcp);
            let mut budget = PROFILE_FILE_BUDGET;
            assert_eq!(
                template_files(
                    &mut img,
                    templates::FileTemplate {
                        pe: 0xb1,
                        revision: 1
                    },
                    &fields,
                    &mut Vec::new(),
                    &mut Vec::new(),
                    &mut FilePolicy::new(1, PackageVersion::V3),
                    &mut budget,
                ),
                Err(Error::Encoding)
            );
        }
    }

    #[test]
    fn template_special_file_information_uses_annex_defaults_and_explicit_c0() {
        let template = templates::FileTemplate {
            pe: 0xb3,
            revision: 1,
        };
        for (fid, high) in [(0x6f07, false), (0x6f08, true)] {
            let default = template.created().find(|ef| ef.fid == fid).unwrap();
            for flags in [None, Some(0), Some(0x80), Some(0xc0)] {
                let fcp = flags.map(|n| [0xa5, 3, 0xc0, 1, n]);
                let mut budget = PROFILE_FILE_BUDGET;
                let file = initialize_file(
                    FileSource::Template(PackageVersion::V3),
                    fcp.as_ref().map_or(&[][..], |bytes| bytes.as_slice()),
                    &[],
                    &[0x7f, 1],
                    &mut budget,
                    (Some(&default), Some(fid)),
                )
                .unwrap();
                let FileDefinition::Create(file, None) = file else {
                    panic!("expected an EF")
                };
                assert_eq!(
                    file.high_update_activity,
                    flags.map_or(high, |n| n & 0x80 != 0)
                );
                assert_eq!(
                    file.accessible_when_deactivated,
                    flags.is_some_and(|n| n & 0x40 != 0)
                );
            }
        }
    }

    #[test]
    fn telecom_v1_checks_the_parent_of_each_requested_file() {
        let df = [0xa2, 5, 0xa1, 3, 0xc6, 1, 1];
        let graphics = [0xa9, 5, 0xa1, 3, 0xc6, 1, 1];
        let book = [0xaf, 5, 0xa1, 3, 0xc6, 1, 1];
        let psc = [0xb4, 0]; // EF.PSC with its template defaults.
        let parse = |fields: &[u8]| -> Result<InstalledProfile> {
            let mut img = image();
            template_files(
                &mut img,
                templates::FileTemplate {
                    pe: 0xb2,
                    revision: 1,
                },
                fields,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut FilePolicy::new(2, PackageVersion::V2),
                &mut 65535,
            )?;
            Ok(img)
        };
        let valid = [&df[..], &book, &psc].concat();
        assert_eq!(
            parse(&valid)
                .unwrap()
                .content(&[0x7f, 0x10, 0x5f, 0x3a], 0x4f22),
            Some(&[0; 4][..])
        );
        let missing = [&df[..], &graphics, &psc].concat();
        assert_eq!(parse(&missing).err(), Some(Error::Conflict));
        assert_eq!(parse(&psc).err(), Some(Error::Encoding));

        // Reject MCS from v2 under a v1 OID, even if the supplied FCP is complete.
        let unknown = [
            0xbf, 40, 14, 0xa1, 12, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 1, 0x80, 2, 0, 1,
        ];
        assert_eq!(
            parse(&[&df[..], &unknown].concat()).err(),
            Some(Error::Encoding)
        );
    }

    #[test]
    fn telecom_v2_mcs_and_v2x_use_separate_directories() {
        let df = [0xa1, 3, 0xc6, 1, 1];
        let mut fields = vec![0xa2, 5];
        fields.extend(df);
        for (dir, table, config) in [(40, 0xab, 0x81), (43, 0xcd, 0x82)] {
            fields.extend([0xbf, dir, 5]);
            fields.extend(df);
            fields.extend([0xbf, dir + 1, 8, 0xa1, 3, 0x80, 1, 1, 0x83, 1, table]);
            fields.extend([
                0xbf,
                dir + 2,
                10,
                0xa1,
                3,
                0x80,
                1,
                16,
                0x83,
                3,
                config,
                1,
                table,
            ]);
        }
        for field in [46, 47] {
            fields.extend([0xbf, field, 8, 0xa1, 3, 0x80, 1, 1, 0x83, 1, field]);
        }
        let parse = |fields: &[u8]| -> Result<InstalledProfile> {
            let mut img = image();
            template_files(
                &mut img,
                templates::FileTemplate {
                    pe: 0xb2,
                    revision: 2,
                },
                fields,
                &mut Vec::new(),
                &mut Vec::new(),
                &mut FilePolicy::new(2, PackageVersion::V3),
                &mut 65535,
            )?;
            Ok(img)
        };
        let img = parse(&fields).unwrap();
        for (dir, table, config) in [(0x3d, 0xab, 0x81), (0x3e, 0xcd, 0x82)] {
            let path = [0x7f, 0x10, 0x5f, dir];
            assert_eq!(img.content(&path, 0x4f01), Some(&[table][..]));
            let file = img.lookup(&path, 0x4f02).unwrap();
            assert_eq!(file.data, [config, 1, table]);
            assert_eq!(file.descriptor, [0x79, 0x21]);
            assert_eq!(file.sfi, Some(2));
            assert_eq!(file.arr, [0x6f, 6, 2]);
        }
        for (fid, value) in [(0x4f03, 46), (0x4f04, 47)] {
            let file = img.lookup(&[0x7f, 0x10, 0x5f, 0x3e], fid).unwrap();
            assert_eq!(file.data, [value]);
            assert_eq!(file.sfi, None);
        }
        // Omitting DF.V2X must not put its children in the preceding DF.MCS.
        let v2x = fields
            .windows(3)
            .position(|tag| tag == [0xbf, 43, 5])
            .unwrap();
        fields.drain(v2x..v2x + 8);
        assert!(matches!(parse(&fields), Err(Error::Conflict)));
    }

    const CREATE_DF: &[u8] = &[
        0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x71, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x81, 2, 0, 0,
        0xc6, 9, 0x90, 1, 0x80, 0x95, 1, 8, 0x83, 1, 1,
    ];
    const CREATE_EF: &[u8] = &[
        0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 0x12, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1, 0x80, 2, 0, 4,
    ];
    const DF: &[u8] = &[0x7f, 0x71];

    fn create(storage: &AppletFiles<'_>, path: &[u8], fcp: &[u8]) -> Result<()> {
        let mut tree = storage.borrow_files();
        StructurePlan::create(storage.view(&tree), path, fcp, None, &[])?
            .apply(storage, &mut tree, &mut None)
    }
    fn delete(storage: &AppletFiles<'_>, path: &[u8], fid: u16) -> Result<()> {
        let mut tree = storage.borrow_files();
        StructurePlan::delete(storage.view(&tree), path, fid)?.apply(storage, &mut tree, &mut None)
    }

    #[test]
    fn administrative_fids_are_unique_across_adjacent_levels_and_df_links() {
        let mut img = image();
        let source = directory(
            &mut img,
            &[],
            &[0x83, 2, 0x7f, 1, 0xc6, 1, 1],
            false,
            None,
            2,
        )
        .unwrap();
        let parent = directory(
            &mut img,
            &[],
            &[0x83, 2, 0x7f, 2, 0xc6, 1, 1],
            false,
            None,
            2,
        )
        .unwrap();
        let alias = directory(
            &mut img,
            &parent,
            &[0x83, 2, 0x5f, 1, 0xc7, 2, 0x7f, 1],
            false,
            None,
            2,
        )
        .unwrap();
        let separate = directory(
            &mut img,
            &[],
            &[0x83, 2, 0x7f, 3, 0xc6, 1, 1],
            false,
            None,
            2,
        )
        .unwrap();
        let (_, storage) = img.applet_files();
        create(&storage, &parent, CREATE_EF).unwrap();
        for path in [&source, &alias] {
            assert_eq!(create(&storage, path, CREATE_EF), Err(Error::Conflict));
        }
        delete(&storage, &parent, 0x4f12).unwrap();
        create(&storage, &source, CREATE_EF).unwrap();
        assert_eq!(create(&storage, &parent, CREATE_EF), Err(Error::Conflict));
        assert_eq!(create(&storage, &[], CREATE_EF), Err(Error::Conflict));
        create(&storage, &separate, CREATE_EF).unwrap();

        // Parent DF itself, and the other name of the currently selected DF.
        for id in [&parent[..], &alias[2..]] {
            let mut ef = CREATE_EF.to_vec();
            ef[6..8].copy_from_slice(id);
            assert_eq!(create(&storage, &source, &ef), Err(Error::Conflict));
        }
    }

    #[test]
    fn administrative_sfis_include_platform_files_only_in_mf() {
        let mut img = image();
        let platform = &[0x2f07, 0x2f08];
        let mut ef = CREATE_EF.to_vec();
        ef[7] = 0x27; // Implicit SFI 7.
        let (_, storage) = img.applet_files();
        let verify = |path: &[u8], fcp: &[u8], expected| {
            let tree = storage.borrow_files();
            let result = StructurePlan::create(storage.view(&tree), path, fcp, None, platform);
            assert_eq!(result.map(|_| ()), expected);
        };
        verify(&[], &ef, Err(Error::Conflict));
        ef.extend([0x88, 1, 0x40]); // Explicit SFI 8.
        verify(&[], &ef, Err(Error::Conflict));
        create(&storage, &[], CREATE_DF).unwrap();
        verify(DF, &ef, Ok(()));
        // With neither platform file configured, this SFI is available.
        create(&storage, &[], &ef).unwrap();
        let snapshot = img.structure_snapshot().unwrap();
        let mut reopened = image();
        reopened.restore_structure(&snapshot).unwrap();
        assert_eq!(reopened.file_by_sfi(&[], 8).unwrap().fid, 0x4f27);
        ef.pop();
        *ef.last_mut().unwrap() = 0; // Empty SFI object disables SFI addressing.
        ef[7] = 0x28;
        let (_, storage) = reopened.applet_files();
        let tree = storage.borrow_files();
        assert!(StructurePlan::create(storage.view(&tree), &[], &ef, None, platform).is_ok());
    }

    #[test]
    fn restore_rejects_adjacent_fid_collisions() {
        let mut img = image();
        let (_, storage) = img.applet_files();
        create(&storage, &[], CREATE_DF).unwrap();
        create(&storage, &[], CREATE_EF).unwrap();
        let mut snapshot = img.structure_snapshot().unwrap();
        snapshot.extend([3, 2]);
        snapshot.extend(DF);
        snapshot.extend((CREATE_EF.len() as u16).to_be_bytes());
        snapshot.extend(CREATE_EF);
        assert_eq!(image().restore_structure(&snapshot), Err(Error::Conflict));
    }

    #[test]
    fn record_width_limits_apply_to_creation_and_restore() {
        let mut fcp = [
            0x82, 4, 0x46, 0x21, 0, 255, 0x83, 2, 0x4f, 0x12, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1,
            0x80, 2, 0, 255,
        ];
        // Validate the record width in the serialized FCP as well as on creation.
        let mut snapshot = b"VFS1".to_vec();
        snapshot.extend_from_slice(&[3, 0, 0, fcp.len() as u8]);
        snapshot.extend_from_slice(&fcp);
        assert_eq!(
            image().restore_structure(&snapshot),
            Err(Error::Unsupported)
        );

        for (descriptor, width, valid) in [
            (0x06, 255, false),
            (0x46, 255, false),
            (0x06, 254, true),
            (0x46, 254, true),
            (0x42, 255, true),
            (0x02, 255, true),
        ] {
            fcp[2] = descriptor;
            fcp[5] = width;
            fcp[21] = width;
            let mut card = image();
            let (_, storage) = card.applet_files();
            let result = create(&storage, &[], &fcp);
            if valid {
                result.unwrap();
                assert_eq!(card.content(&[], 0x4f12).unwrap().len(), usize::from(width));
            } else {
                assert_eq!(result, Err(Error::Unsupported));
                assert!(card.content(&[], 0x4f12).is_none());
            }
        }
    }

    #[test]
    fn resume_checks_existing_file_growth_without_pending_writes() {
        let mut card = image();
        let (_, storage) = card.applet_files();
        create(&storage, &[], CREATE_DF).unwrap();
        create(&storage, DF, CREATE_EF).unwrap();
        let growth = card.file_tree().file_growth();
        assert!(growth > 0);
        assert_eq!(
            card.resume_uicc_session(&[], &[], growth - 1),
            Err(Error::InsufficientMemory)
        );
        card.resume_uicc_session(&[], &[], growth).unwrap();
    }

    #[test]
    fn recreated_tree_restores_final_entries_and_sizes_atomically() {
        let mut card = image();
        let (_, storage) = card.applet_files();
        create(&storage, &[], CREATE_DF).unwrap();
        create(&storage, DF, CREATE_EF).unwrap();
        {
            let mut tree = storage.borrow_files();
            tree[0].data.fill(42);
        }
        delete(&storage, &[], 0x7f71).unwrap();
        create(&storage, &[], CREATE_DF).unwrap();
        create(&storage, DF, CREATE_EF).unwrap();
        let snapshot = card.structure_snapshot().unwrap();
        assert_eq!(card.content(DF, 0x4f12), Some([0xff; 4].as_slice()));
        assert_eq!(card.pin_references(DF), [1]);
        assert_eq!(card.directories().count(), 2);
        let mut fresh = image();
        let sizes = [(DF.to_vec(), 0x4f12, 2)];
        let mut malformed = snapshot.clone();
        malformed.push(3);
        assert!(fresh
            .restore_structure_with_sizes(&malformed, &sizes)
            .is_err());
        assert!(fresh.directory(DF).is_none());
        fresh
            .restore_structure_with_sizes(&snapshot, &sizes)
            .unwrap();
        assert_eq!(fresh.content(DF, 0x4f12), Some([0xff; 2].as_slice()));
        assert_eq!(fresh.file_tree().file_growth(), 2);
        assert!(fresh.structure_snapshot().is_none());
        assert_eq!(
            fresh.directory(DF).unwrap().pin_objects.as_deref(),
            Some([0x95, 1, 8, 0x83, 1, 1].as_slice())
        );
    }

    #[test]
    fn overlay_cannot_attach_upp_children_to_a_recreated_directory() {
        let mut card = image();
        directory(
            &mut card,
            &[],
            &[0x83, 2, 0x7f, 0x71, 0xc6, 1, 1],
            false,
            None,
            2,
        )
        .unwrap();
        let mut encoded = vec![0x62, CREATE_EF.len() as u8];
        encoded.extend_from_slice(CREATE_EF);
        let FileDefinition::Create(file, link) =
            read_file(&encoded, DF, &mut 4, None, None).unwrap()
        else {
            unreachable!();
        };
        card.register_file(file, link).unwrap();
        let mut snapshot = b"VFS1".to_vec();
        snapshot.extend_from_slice(&[1, 2, 0x7f, 0x71, 0, 0, 2, 0, 0, CREATE_DF.len() as u8]);
        snapshot.extend_from_slice(CREATE_DF);
        assert_eq!(card.restore_structure(&snapshot), Err(Error::Conflict));
        assert_eq!(card.directory(DF).unwrap().identification, 2);
        assert_eq!(card.content(DF, 0x4f12).unwrap(), [0xff; 4]);
    }

    #[test]
    fn restore_charges_final_sizes_when_original_creates_exceed_budget() {
        let mut card = image();
        let mut snapshot = b"VFS1".to_vec();
        let mut sizes = Vec::new();
        for fid in 0x4000u16..0x4081 {
            let mut fcp = CREATE_EF.to_vec();
            fcp[6..8].copy_from_slice(&fid.to_be_bytes());
            fcp[18..20].copy_from_slice(&u16::MAX.to_be_bytes());
            fcp.extend_from_slice(&[0x88, 0]); // Explicitly no SFI.
            snapshot.extend_from_slice(&[3, 0, 0, fcp.len() as u8]);
            snapshot.extend_from_slice(&fcp);
            sizes.push((Vec::new(), fid, 1));
        }
        assert_eq!(
            card.restore_structure(&snapshot),
            Err(Error::InsufficientMemory)
        );
        assert!(card.files.is_empty());
        card.restore_structure_with_sizes(&snapshot, &sizes)
            .unwrap();
        assert_eq!(card.file_tree().file_growth(), 129);
    }

    #[test]
    fn failed_install_restores_pre_structure_writes_and_dirtiness() {
        let mut card = image();
        let (_, storage) = card.applet_files();
        create(&storage, &[], CREATE_EF).unwrap();
        card.clear_modified();
        let (_, storage) = card.applet_files();
        let result = storage.installing(&mut Vec::new(), |storage, _| {
            {
                let mut files = storage.borrow_files();
                storage.before_write(0, &files[0]);
                files[0].data[1] = 42;
                files[0].modified = true;
            }
            delete(storage, &[], 0x4f12)?;
            create(storage, &[], CREATE_DF)?;
            Err::<(), _>(Error::Conflict)
        });
        assert_eq!(result, Err(Error::Conflict));
        assert!(card.structure_snapshot().is_none());
        assert!(card.directory(DF).is_none());
        assert_eq!(card.content(&[], 0x4f12), Some([0xff; 4].as_slice()));
        assert_eq!(card.modified_files().count(), 0);
    }

    #[test]
    fn administrative_creation_and_replay_support_security_environment_references() {
        fn file(arr: &[u8]) -> Result<Vec<u8>> {
            let mut fcp = vec![
                0x62,
                (13 + arr.len()) as u8,
                0x82,
                2,
                0x41,
                0x21,
                0x83,
                2,
                0x4f,
                1,
                0x80,
                1,
                1,
                0x8b,
                arr.len() as u8,
            ];
            fcp.extend_from_slice(arr);
            match read_file(&fcp, &[], &mut 1, None, None)? {
                FileDefinition::Create(ef, _) => Ok(ef.arr.clone()),
                _ => Err(Error::Encoding),
            }
        }
        let reference = [0x2f, 6, 0, 1, 1, 2];
        assert_eq!(file(&reference).unwrap(), reference);
        let mut card = image();
        let (_, storage) = card.applet_files();
        let fcp = [&CREATE_EF[..12], &[6], &reference, &CREATE_EF[16..]].concat();
        create(&storage, &[], &fcp).unwrap();
        assert_eq!(card.entry(&[], 0x4f12).unwrap().arr, reference);
        for invalid in [
            &[0x2f, 6, 0, 1, 0, 2][..],
            &[0x2f, 6, 1, 0][..],
            &[0x2f, 6, 1, 1, 0][..],
        ] {
            assert_eq!(file(invalid), Err(Error::Encoding));
        }
    }

    #[test]
    fn linked_df_sees_future_children_and_preserves_alias_fcp() {
        let mut img = image();
        let source = directory(
            &mut img,
            &[],
            &[0x83, 2, 0x7f, 0x10, 0xc6, 1, 1],
            false,
            None,
            2,
        )
        .unwrap();
        let alias = directory(
            &mut img,
            &[],
            &[0x83, 2, 0x7f, 0x11, 0xc7, 2, 0x7f, 0x10, 0x8b, 1, 9],
            false,
            None,
            2,
        )
        .unwrap();
        assert_eq!(img.directory(&alias).unwrap().arr, [0x2f, 6, 9]);
        let child = directory(
            &mut img,
            &alias,
            &[0x83, 2, 0x5f, 0x11, 0xc6, 1, 1],
            false,
            None,
            2,
        )
        .unwrap();
        let alias_child = [alias.as_slice(), &[0x5f, 0x11]].concat();
        assert_eq!(img.directory(&alias_child).unwrap().path, child);
        let mut budget = 1024;
        let FileDefinition::Create(file, link) = read_file(
            &[
                0x62, 14, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 0x12, 0x8b, 1, 1, 0x80, 1, 4,
            ],
            &alias_child,
            &mut budget,
            None,
            None,
        )
        .unwrap() else {
            panic!("expected EF")
        };
        img.register_file(file, link).unwrap();
        img.contents_mut(&alias_child, 0x4f12).unwrap()[1] = 42;
        assert_eq!(
            img.content(&child, 0x4f12),
            Some([255, 42, 255, 255].as_slice())
        );
        assert_eq!(
            img.restore_content(&alias_child, 0x4f12, vec![0; 4]),
            Err(Error::Conflict)
        );
        assert_eq!(
            img.restore_active(&alias_child, 0x4f12, false),
            Err(Error::Conflict)
        );
        assert_eq!(img.entry(&child, 0x4f12).unwrap().life_cycle, 5);
        img.restore_active(&child, 0x4f12, false).unwrap();
        assert_eq!(img.entry(&alias_child, 0x4f12).unwrap().life_cycle, 4);
        assert_eq!(
            directory(
                &mut img,
                &source,
                &[0x83, 2, 0x5f, 0xaa, 0xc7, 2, 0x7f, 0x10],
                false,
                None,
                3,
            ),
            Err(Error::Conflict)
        );
    }

    #[test]
    fn linked_ef_copies_initial_status_and_shares_only_the_content_overlay() {
        let mut img = image();
        let mut budget = 1;
        let mut create = |attributes: &[u8]| {
            let mut encoded = vec![0x62, attributes.len() as u8];
            encoded.extend_from_slice(attributes);
            let FileDefinition::Create(file, link) =
                read_file(&encoded, &[], &mut budget, None, None).unwrap()
            else {
                panic!("expected EF")
            };
            img.register_file(file, link).unwrap();
        };
        // Transparent source is deactivated. The first link inherits this state,
        // the second points to the first but explicitly starts activated.
        create(&[
            0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 0x41, 0x8a, 1, 4, 0x8b, 1, 1, 0x80, 1, 1,
        ]);
        create(&[
            0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 0x42, 0x8b, 1, 2, 0xc7, 2, 0x2f, 0x41,
        ]);
        create(&[
            0x82, 2, 0x41, 0x21, 0x83, 2, 0x2f, 0x43, 0x8a, 1, 5, 0x8b, 1, 3, 0xc7, 2, 0x2f, 0x42,
        ]);
        assert_eq!(budget, 0);
        for (fid, status, rule) in [(0x2f41, 4, 1), (0x2f42, 4, 2), (0x2f43, 5, 3)] {
            let file = img.entry(&[], fid).unwrap();
            assert_eq!(file.life_cycle, status);
            assert_eq!(file.arr, [0x2f, 6, rule]);
            assert_eq!(img.content_id(&[], fid), Some(0));
        }
        img.contents_mut(&[], 0x2f43).unwrap()[0] = 0x51;
        img.set_active(&[], 0x2f42, true).unwrap();
        assert_eq!(img.content(&[], 0x2f41), Some(&[0x51][..]));
        assert_eq!(img.entry(&[], 0x2f41).unwrap().life_cycle, 4);
        assert_eq!(
            img.modified_files().collect::<Vec<_>>(),
            [(&[][..], 0x2f41, &[0x51][..])]
        );
        assert_eq!(
            img.modified_statuses().collect::<Vec<_>>(),
            [(&[][..], 0x2f42, true)]
        );
    }

    #[test]
    fn restoring_oversized_file_inventory_leaves_every_file_untouched() {
        let mut img = image();
        let mut sizes = Vec::new();
        for n in 0..129u8 {
            let fcp = [
                0x62, 13, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, n, 0x80, 1, 1, 0x88, 0,
            ];
            let FileDefinition::Create(file, link) =
                read_file(&fcp, &[], &mut 1, None, None).unwrap()
            else {
                panic!("expected EF")
            };
            sizes.push((vec![], file.fid, usize::from(u16::MAX)));
            img.register_file(file, link).unwrap();
        }
        assert_eq!(
            img.restore_file_sizes(&sizes),
            Err(Error::InsufficientMemory)
        );
        assert!(img.files.iter().all(|file| file.data.len() == 1));
    }

    #[test]
    fn failed_install_restores_resized_content_and_pending_size_overlay() {
        let mut img = image();
        let fcp = [0x62, 11, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 1, 0x80, 1, 2];
        let FileDefinition::Create(file, link) = read_file(&fcp, &[], &mut 2, None, None).unwrap()
        else {
            panic!("expected EF")
        };
        img.register_file(file, link).unwrap();
        let file = &mut img.files[0];
        file.data = vec![1, 2, 3];
        file.mark_resized();
        let (_, files) = img.applet_files();
        let result = files.installing(&mut Vec::new(), |storage, _| {
            let mut files = storage.borrow_files();
            storage.before_write(0, &files[0]);
            files[0].data.truncate(1);
            files[0].mark_resized();
            Err::<(), _>(Error::Conflict)
        });
        assert_eq!(result, Err(Error::Conflict));
        assert_eq!(img.content(&[], 0x4f01), Some([1, 2, 3].as_slice()));
        assert_eq!(
            img.resized_files().collect::<Vec<_>>(),
            [(&[][..], 0x4f01, 3)]
        );
        img.clear_modified();
        assert_eq!(img.resized_files().count(), 0);
    }

    #[test]
    fn record_geometry_must_be_addressable_before_installation() {
        let read = |desc: &[u8], size: u16| {
            let mut fcp = vec![0x62, (desc.len() + 10) as u8, 0x82, desc.len() as u8];
            fcp.extend_from_slice(desc);
            fcp.extend([0x83, 2, 0x4f, 0x01, 0x80, 2]);
            fcp.extend(size.to_be_bytes());
            let mut budget = 65535;
            read_file(&fcp, &[], &mut budget, None, None).map(|_| budget)
        };
        for kind in [0x42, 0x46] {
            let desc = [kind, 0x21, 0, 2];
            assert_eq!(read(&desc, 508), Ok(65535 - 508));
            for size in [0, 1, 3, 510] {
                assert_eq!(read(&desc, size), Err(Error::Encoding));
            }
            assert_eq!(read(&[kind, 0x21], 2), Err(Error::Encoding));
            assert_eq!(read(&[kind, 0x21, 1, 0], 256), Err(Error::Encoding));
        }
    }

    #[test]
    fn usim_template_revisions_install_files_under_the_current_adf() {
        let usim_fields = [
            0xa2, 18, 0xa1, 16, 0x83, 2, 0x7f, 0xd0, 0x84, 7, 0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xc6,
            1, 1, // ADF.USIM
            0xa3, 0, // EF.IMSI
            0xa4, 11, 0xa1, 9, 0x82, 4, 0x42, 0x21, 0, 8, 0x80, 1, 8, // EF.ARR
            0xa8, 0, 0xad, 0, 0xae, 0, 0xb2, 0, 0xb6, 0, // UST, SPN, EST, ACC and ECC
        ];
        let opl = [0xbf, 39, 0]; // EF.OPL, use template record geometry
        for (revision, ust_len, opl_width) in [(1, 14, 18), (2, 17, 8)] {
            let mut img = image();
            let mut app = Vec::new();
            let mut scope = Vec::new();
            let mut budget = PROFILE_FILE_BUDGET;
            let mut install = |pe, fields: &[u8]| {
                template_files(
                    &mut img,
                    templates::FileTemplate { pe, revision },
                    fields,
                    &mut app,
                    &mut scope,
                    &mut FilePolicy::new(1, PackageVersion::V3),
                    &mut budget,
                )
            };
            install(0xb3, &usim_fields).unwrap();
            let mut optional = opl.to_vec();
            if revision == 2 {
                optional.extend([
                    0xbf, 80, 0, // EF.FromPreferred
                    0xbf, 85, 8, 0xa1, 3, 0x80, 1, 1, 0x83, 1, 0x31, // EF.EARFCNLIST
                    0xbf, 86, 9, 0xa1, 3, 0x80, 1, 16, 0x83, 2, 0x80,
                    0, // EF.MUDMIDCONFIGDATA
                ]);
            }
            install(0xb4, &optional).unwrap();
            assert_eq!(app, [0x7f, 0xd0]);
            assert_eq!(img.lookup(&app, 0x6f38).unwrap().data.len(), ust_len);
            let opl = img.lookup(&app, 0x6fc6).unwrap();
            assert_eq!(opl.data.len(), 5 * usize::from(opl_width));
            assert_eq!(opl.descriptor, [0x42, 0x21, 0, opl_width]);
            assert!(img.lookup(&[], 0x6fc6).is_none());
            if revision == 2 {
                assert_eq!(img.content(&app, 0x6ff7), Some([0].as_slice()));
                let earfcn = img.lookup(&app, 0x6ffd).unwrap();
                assert_eq!(earfcn.data, [0x31]);
                assert_eq!(earfcn.arr, [0x6f, 6, 10]);
                let mud = img.lookup(&app, 0x6ffe).unwrap();
                assert_eq!(mud.descriptor, [0x79, 0x21]);
                assert_eq!(mud.data, [0x80, 0]);
                assert_eq!(mud.arr, [0x6f, 6, 2]);
                assert_eq!(mud.sfi, None);
            } else {
                assert!(img.lookup(&app, 0x6ffe).is_none());
            }
        }
    }

    #[test]
    fn saip_does_not_replace_an_inline_rule_with_a_template_default() {
        let default = &templates::created(0xb3)[0];
        for rule in [&[0x8c, 2, 1, 0xff][..], &[0xab, 5, 0x80, 1, 1, 0x97, 0]] {
            for tag in [0xa1, 0x62] {
                let object = [&[tag, rule.len() as u8][..], rule].concat();
                assert!(matches!(
                    read_file(&object, &[], &mut 1024, Some(default), Some(default.fid)),
                    Err(Error::Unsupported)
                ));
            }
            let fcp = [&[0x83, 2, 0x7f, 0x71, 0xc6, 1, 1][..], rule].concat();
            let mut profile = image();
            assert_eq!(
                directory(&mut profile, &[], &fcp, false, None, 1),
                Err(Error::Unsupported)
            );
            assert!(profile.directory(DF).is_none());
        }
        let fcp = [0x83, 2, 0x7f, 0x71, 0xc6, 1, 1, 0x8b, 1, 4, 0x8b, 1, 7];
        assert_eq!(
            directory(&mut image(), &[], &fcp, false, None, 1),
            Err(Error::Encoding)
        );
    }

    #[test]
    fn template_attributes_and_content_apply_without_an_explicit_fcp() {
        let mut budget = 1024;
        let ad = templates::created(0xb3)
            .iter()
            .find(|f| f.fid == 0x6fad)
            .unwrap();
        let FileDefinition::Create(file, _) = read_file(
            &[0x82, 1, 1, 0x83, 1, 0x42],
            &[],
            &mut budget,
            Some(ad),
            Some(ad.fid),
        )
        .unwrap() else {
            panic!("expected EF")
        };
        assert_eq!(file.fid, 0x6fad);
        assert_eq!(file.sfi, Some(3));
        assert_eq!(file.data, [0, 0x42, 0, 2]);
        assert!(matches!(
            read_file(&[0x80, 0], &[], &mut budget, Some(ad), Some(ad.fid)),
            Ok(FileDefinition::DoNotCreate)
        ));
        let spec = templates::optional(0xb4, 15).unwrap(); // EF.PLMNwAcT
        let FileDefinition::Create(file, _) =
            read_file(&[], &[], &mut budget, Some(spec), Some(spec.fid)).unwrap()
        else {
            panic!("expected EF")
        };
        assert_eq!(file.data, [255, 255, 255, 0, 0].repeat(8));
    }
}
