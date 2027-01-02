//! Install native ARA-M or link a Java Card package and instantiate its applets.
mod callbacks;
mod content;
mod deletion;
mod heap;
mod installation;
mod instance;
mod lifecycle;
mod snapshot;

use super::jcvm::{
    effective_field,
    file_view::{PeerViewUndo, Selection, ViewUpdate},
    pack_object,
    pin::OwnerPin,
    security::Engine,
    ArrayKind, HeapArray, HeapObject, InstanceFields, Lifetime,
};
use super::{
    cap::{FieldType, Package, PackageCode},
    jcvm::{AppletEnvironment, ShareableServers},
};
use crate::access::FileAccessDomain;
use crate::domain_memory::{DomainGrant, JavaGrant};
use crate::parameter_dap::Policy as DapPolicy;
use crate::security_domain::LoadMemory;
use crate::{
    ara::RuleSet, required, validate_fields, Error, InstallMode, InstalledProfile, Result,
};
use crate::{BipChannels, Shared, ToolkitEvent};
use alloc::{boxed::Box, vec::Vec};
use core::cell::{Cell, RefCell};
use deletion::InstanceRecords;
pub(crate) use deletion::DELETE_ARA_MASTER;
use heap::{Heap, HeapMap};
pub(crate) use installation::install;
pub(super) use instance::{validate_profile_instances, ProfileInstance};

/// A response posted by a Toolkit applet during one ENVELOPE command.
#[derive(Debug, PartialEq, Eq)]
pub struct PostedEnvelope {
    pub data: Vec<u8>,
    pub success: bool,
}

/// Active contact interface as observed by Java Card applets.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub enum ApduTransport {
    #[default]
    T0,
    T1 {
        ifsc: u8,
        ifsd: u8,
        nad: u8,
    },
}

impl ApduTransport {
    pub(crate) fn in_block_size(self) -> i16 {
        match self {
            Self::T0 => 1,
            Self::T1 { ifsc, .. } => ifsc.into(),
        }
    }

    pub(crate) fn out_block_size(self) -> i16 {
        match self {
            Self::T0 => 258,
            Self::T1 { ifsd, .. } => ifsd.into(),
        }
    }
}

/// Elapsed microseconds since the card's last reset, excluding time suspended.
#[must_use]
#[derive(Clone, Copy)]
pub struct CardClock {
    ticks: fn() -> u64,
    origin: u64,
    offset: u64,
}

impl CardClock {
    /// Start at zero using a monotonic source measured in microseconds.
    pub fn new(ticks: fn() -> u64) -> Self {
        Self {
            ticks,
            origin: ticks(),
            offset: 0,
        }
    }

    /// Return a fresh clock using the same time source.
    pub fn restart(self) -> Self {
        Self::new(self.ticks)
    }

    /// Continue from the saved microsecond count using a fresh time origin.
    pub fn resume(self, elapsed: u64) -> Self {
        Self {
            offset: elapsed,
            ..self.restart()
        }
    }

    /// Return elapsed microseconds, saturating at [`i64::MAX`].
    pub fn elapsed(self) -> i64 {
        let since_origin = (self.ticks)().saturating_sub(self.origin);
        i64::try_from(self.offset.saturating_add(since_origin)).unwrap_or(i64::MAX)
    }
}

/// Obtain the complete TS 102 221 FCP template for a physical DF or EF.
pub trait FileControl {
    /// Platform-owned EFs visible under MF in addition to the Profile file tree.
    fn platform_mf_files(&self) -> &[u16] {
        &[]
    }

    /// Isolated personalization has no concurrent terminal selections.
    fn allows_resize(
        &self,
        _files: crate::ProfileFiles<'_>,
        _path: &[u8],
        _fid: u16,
        _channel: u8,
    ) -> bool {
        true
    }

    /// Resolve the PIN references a new DF would inherit from its parent.
    fn supports_directory_pins(
        &self,
        _tree: crate::ProfileFiles<'_>,
        _parent: &[u8],
        _refs: &[u8],
    ) -> bool {
        false
    }

    /// A retained RFM selection of a non-shareable file also excludes applet views.
    fn allows_view_selection(
        &self,
        _files: crate::ProfileFiles<'_>,
        _path: &[u8],
        _fid: Option<u16>,
    ) -> bool {
        true
    }

    fn allows_directory_change(
        &self,
        _files: crate::ProfileFiles<'_>,
        _path: &[u8],
        _channel: u8,
    ) -> bool {
        true
    }

    /// ADF deletion requires other terminal channels to release the application.
    fn allows_adf_deletion(&self, _adf: &crate::Directory) -> bool {
        true
    }

    /// Legacy TS 51.011 file control information for SIMView.
    fn gsm_fci(
        &self,
        _files: crate::ProfileFiles<'_>,
        _path: &[u8],
        _fid: Option<u16>,
    ) -> Option<Vec<u8>> {
        None
    }

    fn fcp(&self, files: crate::ProfileFiles<'_>, path: &[u8], fid: Option<u16>)
        -> Option<Vec<u8>>;
}

/// Card state visible when entering an applet. Other channels may have
/// active applets from the same installed Profile.
#[derive(Clone, Copy)]
pub struct AppletSession<'a> {
    /// Services of a GlobalPlatform Security Domain on the originating logical channel.
    pub gp_channel: Option<&'a dyn crate::GpChannelService>,
    /// Raw T=0 command whose next TPDU is supplied by the reader.
    pub t0_tpdu: bool,
    /// UICC volatile global array shared by Java entries within the current APDU.
    pub uicc_command_array: Option<&'a Cell<[u8; 256]>>,
    /// Historical bytes configured for the physical contact interface on cold reset.
    pub cold_atr_history: Option<&'a RefCell<Vec<u8>>>,
    /// IDs already assigned to remote objects in other installed Profiles.
    pub other_profile_rmi_ids: Option<&'a dyn Fn() -> Vec<u16>>,
    /// Total extra file bytes permitted for the active Profile.
    pub file_growth_limit: Option<u32>,
    /// Profile budget for instance allocations and EF growth, including bytes already charged.
    pub instance_memory: Option<crate::security_domain::LoadMemory>,
    pub files: Option<crate::ProfileFiles<'a>>,
    pub writable_files: Option<&'a dyn crate::WritableFiles>,
    pub file_control: Option<&'a dyn FileControl>,
    pub terminal_profile: &'a [u8],
    /// Value of the last accepted TERMINAL CAPABILITY A9 TLV on this port.
    pub terminal_capability: Option<&'a [u8]>,
    pub location_pending: bool,
    /// Poll interval accepted by the terminal in this power session, in seconds.
    pub poll_interval: Option<u16>,
    pub clock: Option<CardClock>,
    pub transport: ApduTransport,
    /// Registered applet on the basic channel, which hosts Toolkit callbacks.
    pub basic_channel_applet: Option<usize>,
    /// Registered applet index selected on each other channel of this Profile.
    pub other_channels: &'a [Option<usize>],
}

fn context_member(members: u64, id: usize) -> bool {
    id < u64::BITS as usize && members & (1_u64 << id) != 0
}

impl AppletSession<'_> {
    fn context_active(&self, members: u64) -> bool {
        self.other_channels
            .iter()
            .flatten()
            .any(|&id| context_member(members, id))
    }
}

impl From<ApduTransport> for AppletSession<'_> {
    fn from(transport: ApduTransport) -> Self {
        Self {
            gp_channel: None,
            t0_tpdu: false,
            cold_atr_history: None,
            uicc_command_array: None,
            other_profile_rmi_ids: None,
            file_growth_limit: None,
            instance_memory: None,
            files: None,
            writable_files: None,
            file_control: None,
            transport,
            basic_channel_applet: None,
            other_channels: &[],
            terminal_profile: &[],
            terminal_capability: None,
            location_pending: false,
            poll_interval: None,
            clock: None,
        }
    }
}

// Serializing complete entries prevents one instance's transaction rollback
// from undoing writes by another instance of the same package.
#[derive(Clone)]
pub(super) struct SharedStatics {
    #[cfg(feature = "std")]
    inner: Shared<std::sync::Mutex<StaticFields>>,
    #[cfg(not(feature = "std"))]
    inner: Shared<StaticFields>,
}

#[cfg(feature = "std")]
pub(super) type StaticGuard<'a> = std::sync::MutexGuard<'a, StaticFields>;
#[cfg(not(feature = "std"))]
pub(super) type StaticGuard<'a> = &'a StaticFields;

pub(super) struct StaticFields {
    pub(super) t0_owner: RefCell<crate::Weak<()>>,
    pub(crate) arrays: RefCell<crate::jcvm::package_arrays::PackageArrays>,
    pub(crate) library_roots:
        RefCell<alloc::collections::BTreeMap<usize, crate::jcvm::library_fields::ReferenceRoot>>,
    pub(crate) library_reserved: Cell<bool>,
    pub(super) values: Vec<Cell<i16>>,
    pub(super) dirty: Cell<bool>,
}

/// One VM entry holds the package lock while its ordinary array operations
/// run against this instance's heap. Publish even on exceptional return,
/// after the VM has resolved any open transaction.
struct ArrayView<'a> {
    arrays: core::cell::RefMut<'a, Vec<HeapArray>>,
    layout: &'a [crate::jcvm::StaticArray],
    statics: &'a StaticFields,
}

impl<'a> ArrayView<'a> {
    fn new(
        mut arrays: core::cell::RefMut<'a, Vec<HeapArray>>,
        package: &'a Package,
        statics: &'a StaticFields,
    ) -> Self {
        let layout = &package.interfaces.static_arrays;
        statics.arrays.borrow().load_views(&mut arrays);
        for (root, array) in layout.iter().zip(arrays.iter_mut()) {
            root.load(array, &statics.values);
        }
        Self {
            arrays,
            layout,
            statics,
        }
    }
}

impl Drop for ArrayView<'_> {
    fn drop(&mut self) {
        for view in self.arrays.iter().skip(self.layout.len()) {
            if self.statics.arrays.borrow_mut().save(view) {
                self.statics.dirty.set(true);
            }
        }
        for (root, array) in self.layout.iter().zip(self.arrays.iter()) {
            if root.save(array, &self.statics.values) {
                self.statics.dirty.set(true);
            }
        }
    }
}

impl SharedStatics {
    pub(super) fn new(values: &[i16]) -> Self {
        let state = StaticFields {
            t0_owner: Default::default(),
            arrays: Default::default(),
            library_roots: Default::default(),
            library_reserved: Cell::new(false),
            values: values.iter().copied().map(Cell::new).collect(),
            dirty: Cell::new(!values.is_empty()),
        };
        Self {
            #[cfg(feature = "std")]
            inner: Shared::new(std::sync::Mutex::new(state)),
            #[cfg(not(feature = "std"))]
            inner: Shared::new(state),
        }
    }

    fn shares_context(&self, other: &Self) -> bool {
        Shared::ptr_eq(&self.inner, &other.inner)
    }

    fn context_members(&self, applets: &[Applet]) -> u64 {
        applets
            .iter()
            .filter(|peer| self.shares_context(&peer.statics))
            .fold(0, |members, peer| members | (1_u64 << peer.current))
    }

    // RE §§5.1, 6.1.5. A call through a shareable interface can modify any
    // sibling's transient objects. Use the caller's existing package lock.
    fn clear_deselect_context(&self, statics: &StaticFields, applets: &[Applet]) {
        statics
            .arrays
            .borrow_mut()
            .clear_transients(|lifetime| lifetime == Lifetime::Deselect);
        for peer in applets.iter().filter(|p| self.shares_context(&p.statics)) {
            peer.clear_deselect_instance();
        }
    }

    pub(super) fn access(&self) -> impl core::ops::Deref<Target = StaticFields> + '_ {
        #[cfg(feature = "std")]
        {
            self.inner.lock().expect("interrupted applet execution")
        }
        #[cfg(not(feature = "std"))]
        {
            self.inner.as_ref()
        }
    }
}

impl SharedStatics {
    pub(super) fn modified_static_fields(&self) -> Option<Vec<u8>> {
        let statics = self.access();
        statics.dirty.get().then(|| {
            let mut bytes: Vec<_> = statics
                .values
                .iter()
                .flat_map(|word| word.get().to_be_bytes())
                .collect();
            statics.arrays.borrow().encode(&mut bytes);
            bytes
        })
    }

    fn restore_static_fields(
        &self,
        data: &[u8],
        package: &Package,
        applets: &[Applet],
        external_reference_types: &[FieldType],
    ) -> Result<()> {
        let statics = self.access();
        let (image, extension) = data
            .split_at_checked(statics.values.len() * 2)
            .ok_or(Error::Encoding)?;
        let mut dynamic = crate::jcvm::package_arrays::PackageArrays::decode(
            extension,
            &package.helper_fields,
            &package.static_fields,
            external_reference_types,
            &package.interfaces,
        )?;
        dynamic.preserve_live_identities(&statics.arrays.borrow())?;
        let (words, tail) = image.as_chunks::<2>();
        if !tail.is_empty()
            || words.len() != statics.values.len()
            || (words.is_empty() && !dynamic.has_roots())
        {
            return Err(Error::Encoding);
        }
        package.interfaces.static_aids.validate_image(
            words,
            package.interfaces.aid_class,
            applets
                .iter()
                .filter(|app| app.package.aid == package.aid)
                .map(|app| app.objects.borrow()),
        )?;
        for root in &package.interfaces.static_arrays {
            if root.len % 2 != 0 && words[root.start + root.len / 2][1] != 0 {
                return Err(Error::Encoding);
            }
        }
        for (index, ((_, ty), word)) in package.static_fields.iter().zip(words).enumerate() {
            let value = i16::from_be_bytes(*word);
            if (ty.byte() && i8::try_from(value).is_err())
                || (ty
                    .array_kind()
                    .is_some_and(|_| !dynamic.accepts(value, *ty, &package.interfaces))
                    && !package.interfaces.valid_static_array(*ty, value))
                || (*ty == FieldType::Aid
                    && !(value == -1 && package.interfaces.static_aids.contains(index))
                    && usize::try_from(value).map_or(true, |v| v > applets.len()))
                || (matches!(ty, FieldType::Helper(_) | FieldType::Interface(_))
                    && !dynamic.valid_object_root(value, *ty, &package.interfaces))
                || (package.interfaces.native_static_roots.contains_key(&index) && value != 0)
                || (*ty == FieldType::Resources && !matches!(value, 0 | 1))
            {
                return Err(Error::Encoding);
            }
        }
        // An ID can occur at most once in its owner's heap. Reject orphaned
        // package records before changing any of the applets' live bindings.
        let mut native = 0;
        let instances = applets.iter().filter(|a| a.package.aid == package.aid);
        for app in instances.clone() {
            dynamic.validate_views(&app.arrays.borrow())?;
            native += dynamic.validate_object_views(
                &app.objects.borrow(),
                app.aid(),
                &package.interfaces,
            )?;
        }
        if native != dynamic.native_owners(&package.interfaces).count() {
            return Err(Error::Encoding);
        }
        for app in instances {
            dynamic.bind_views(&mut app.arrays.borrow_mut())?;
            dynamic.bind_object_views(&mut app.objects.borrow_mut());
        }
        statics.arrays.replace(dynamic);
        for (slot, value) in statics.values.iter().zip(words) {
            slot.set(i16::from_be_bytes(*value));
        }
        statics.dirty.set(false);
        Ok(())
    }
}

pub(super) struct LoadPackage {
    pub aid: Vec<u8>,
    pub version: [u8; 2],
    pub security_domain: Option<Vec<u8>>,
    pub module_aids: Vec<Vec<u8>>,
    pub(super) logically_deleted: bool,
    extraditions: Vec<Vec<u8>>,
    code: PackageCode,
    statics: core::cell::OnceCell<SharedStatics>,
}

impl LoadPackage {
    pub(super) fn has_static_image(&self) -> bool {
        self.exports().scalar_fields.is_some()
            || self.statics.get().is_some_and(|statics| {
                self.code.modules().first().is_some_and(|m| {
                    !m.static_fields.is_empty() || statics.access().arrays.borrow().has_roots()
                })
            })
    }

    pub(super) fn exports(&self) -> &crate::jcvm::InterfaceTable {
        self.code.exports()
    }
}

impl Package {
    fn library_field_type(&self, aid: &[u8], ty: FieldType) -> Option<FieldType> {
        let relocate = |class| {
            self.interfaces
                .library_field_components
                .get(aid)?
                .get(&class)
                .copied()
        };
        match ty {
            FieldType::TypedArray(class) => relocate(class).map(FieldType::TypedArray),
            FieldType::Helper(class) => relocate(class).map(FieldType::Helper),
            FieldType::Interface(class) => relocate(class).map(FieldType::Interface),
            _ => Some(ty),
        }
    }

    fn environment<'a>(
        &'a self,
        session: AppletSession<'a>,
        aids: &'a [Vec<u8>],
        current: usize,
        statics: &'a StaticFields,
        entropy: Option<crate::EntropySource>,
    ) -> AppletEnvironment<'a> {
        AppletEnvironment {
            t0: None,
            t0_owner: Some(&statics.t0_owner),
            gp_channel: session.gp_channel,
            cold_atr_history: session.cold_atr_history,
            uicc_command_array: session.uicc_command_array,
            card_reset_privilege: false,
            service_directory: &[],
            toolkit_has_tar: false,
            suci_owner: None,
            gp_domain: None,
            quota: Default::default(),
            grant: None,
            instance_memory_pool: session.instance_memory,
            available_memory: None,
            file_growth: 0,
            toolkit_priority: u8::MAX,
            file_growth_limit: session.file_growth_limit,
            other_profile_rmi_ids: session.other_profile_rmi_ids,
            peer_applets: session.writable_files.map_or(&[], |files| files.applets()),
            files: session.files,
            writable_files: session.writable_files,
            file_control: session.file_control,
            file_access: None,
            outside_selected_context: false,
            terminal_profile: session.terminal_profile,
            terminal_capability: session.terminal_capability,
            location_pending: session.location_pending,
            poll_interval: session.poll_interval,
            poll_limit: None,
            poll_request: None,
            watches: None,
            exclusive_events: None,
            timers: None,
            services: None,
            bip: None,
            menu: None,
            clock: session.clock,
            entropy,
            interfaces: Some(&self.interfaces),
            resources: Some(&self.resources),
            // Element mutations are journaled through the array heap. Only the
            // CAP fields and AID records need a separate static-word journal.
            object_schemas: Some(&self.helper_fields),
            pending_package_arrays: &[],
            package_arrays: Some(&statics.arrays),
            statics: self.interfaces.static_array_prefix(&statics.values),
            static_dirty: Some(&statics.dirty),
            aids,
            shareable_servers: ShareableServers::default(),
            shareable_getter: self.shareable_getter,
            current,
            extended_length: self.extended_length,
            selected_applet: None,
            volatile_array_contexts: 0,
            installing_package: None,
            transport: session.transport,
            other_channels: session.other_channels,
            multi_callbacks: self.multi_callbacks,
            context_active: false,
            reselecting: false,
            content_state: None,
            select: self.selector.as_ref(),
            deselect: self.deselector.as_ref(),
        }
    }
}

/// The next terminal decision for a T=0 send awaiting a response TPDU.
#[derive(Clone, Copy)]
pub enum T0ContinuationEvent {
    GetResponse(usize),
    MissingGetResponse,
    MissingReissue,
}

/// Data already sent by the applet, its completion status, and the selected transfer mode.
pub struct AppletResponse {
    /// Bytes outstanding when the VM is waiting for a T=0 GET RESPONSE.
    pub t0_remaining: Option<usize>,
    pub data: Vec<u8>,
    pub completion: core::result::Result<(), u16>,
    pub no_chaining: bool,
}

impl AppletResponse {
    pub(crate) fn into_data(self) -> core::result::Result<Vec<u8>, u16> {
        self.completion.map(|()| self.data)
    }
}

/// Life cycle coding for ordinary applications (GP Card Specification, table 11-4).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ContentState(pub(super) u8);

impl ContentState {
    fn parse(value: u8) -> Option<Self> {
        (value == 3 || value & 0x87 == 7 || value & 0x83 == 0x83).then_some(Self(value))
    }

    pub(super) fn transition(self, requested: u8) -> Option<Self> {
        if !self.selectable() {
            return None;
        }
        match requested {
            0x80..=0xff => Some(Self(self.0 | 0x80)), // GPSystem uses only b8 of a lock request
            value if value != self.0 && Self(value).selectable() => Some(Self(value)),
            _ => None,
        }
    }

    fn selectable(self) -> bool {
        self.0 & 0x87 == 7
    }
}

// Immutable receiver metadata for checking the types of stored inter-instance references.
struct ShareableAppletClass {
    package: Vec<u8>,
    interfaces: Shared<crate::jcvm::InterfaceTable>,
}

impl ShareableAppletClass {
    fn of(package: &Package) -> Option<Self> {
        let table = &package.interfaces;
        (package.shareable_getter.is_some()
            && table.implementations.contains_key(&(None, table.shareable)))
        .then(|| Self {
            package: package.aid.clone(),
            interfaces: table.clone(),
        })
    }
}

#[derive(Clone)]
pub struct GeographicalLocationListener {
    receiver: crate::jcvm::LocationReceiver,
    heap: Shared<()>,
}

impl GeographicalLocationListener {
    pub(crate) fn new(receiver: crate::jcvm::LocationReceiver, owner: &Applet) -> Self {
        Self {
            receiver,
            heap: owner.pin_heap(),
        }
    }

    pub fn belongs_to(&self, app: &Applet) -> bool {
        Shared::ptr_eq(&self.heap, &app.heap_pin)
    }
}

pub(super) struct AppletGrant {
    account: JavaGrant,
    charged: Cell<LoadMemory>,
}

impl AppletGrant {
    fn new(account: JavaGrant) -> Self {
        Self {
            account,
            charged: Cell::new(LoadMemory::ZERO),
        }
    }

    pub(super) fn limit(&self) -> DomainGrant {
        self.account.limit(self.charged.get())
    }

    pub(super) fn settle(&self, charge: LoadMemory) -> Result<()> {
        self.account.replace(self.charged.get(), charge)?;
        self.charged.set(charge);
        Ok(())
    }
}

impl Drop for AppletGrant {
    fn drop(&mut self) {
        self.account
            .replace(self.charged.get(), LoadMemory::ZERO)
            .expect("return applet allocation");
    }
}

/// One slot per applet AID in the Profile. Only Global Service providers own an entry.
pub(crate) type ServiceDirectory = [Option<Shared<GlobalServices>>];

#[derive(Default)]
pub(crate) struct GlobalServices {
    pub(crate) declared: Vec<u16>,
    #[cfg(feature = "std")]
    unique: std::sync::Mutex<Vec<u16>>,
    #[cfg(not(feature = "std"))]
    unique: RefCell<Vec<u16>>,
}

impl GlobalServices {
    pub(crate) fn registered(&self) -> impl core::ops::DerefMut<Target = Vec<u16>> + '_ {
        #[cfg(feature = "std")]
        {
            self.unique
                .lock()
                .expect("interrupted Global Service registration")
        }
        #[cfg(not(feature = "std"))]
        {
            self.unique.borrow_mut()
        }
    }

    pub(crate) fn matches(left: u16, right: u16) -> bool {
        left == right || (left >> 8 == right >> 8 && (left as u8 == 0 || right as u8 == 0))
    }

    // Registered names are sorted. A family wildcard can only occur as
    // its first entry; other exact names in that family are mutually exclusive with it.
    pub(crate) fn provides(&self, name: u16) -> bool {
        let registered = self.registered();
        let family = name & 0xff00;
        let first = registered.partition_point(|&n| n < family);
        registered
            .get(first)
            .is_some_and(|&n| Self::matches(n, name))
            || registered[first..].binary_search(&name).is_ok()
    }

    pub(crate) fn restore_name(&self, name: u16, present: bool) {
        let mut names = self.registered();
        match (names.binary_search(&name), present) {
            (Ok(i), false) => {
                names.remove(i);
            }
            (Err(i), true) => names.insert(i, name),
            _ => {}
        }
    }

    pub(crate) fn permits(&self, name: u16) -> bool {
        !matches!(name >> 8, 0x80 | 0xff)
            && (self.declared.is_empty()
                || self
                    .declared
                    .iter()
                    .any(|&d| d == name || (d as u8 == 0 && d >> 8 == name >> 8)))
    }
}

pub struct Applet {
    pub(crate) service_directory: Shared<ServiceDirectory>,
    pub(super) grant: AppletGrant,
    pub(crate) quota: crate::security_domain::MemoryQuota,
    gp_records: InstanceRecords,
    heap_pin: Shared<()>,
    pub(super) peer_collection_pending: Cell<bool>,
    peer_classes: Shared<[Option<ShareableAppletClass>]>,
    t0: RefCell<Option<Box<crate::jcvm::T0Continuation>>>,
    suspended: RefCell<Option<Box<crate::jcvm::ToolkitContinuation>>>,
    file_access: FileAccess,
    toolkit_priority: u8,
    toolkit_routing: ToolkitRouting,
    watches: crate::toolkit_files::Watches,
    exclusive_events: crate::toolkit_identifiers::ExclusiveEvents,
    timers: crate::toolkit_identifiers::Timers,
    services: crate::toolkit_identifiers::Services,
    bip: BipChannels,
    menu: crate::toolkit_menu::Menu,
    poll_request: Cell<i16>,
    security_domain: Option<Vec<u8>>,
    default_security_domain: Option<Vec<u8>>,
    card_reset: bool,
    provider: Option<Vec<u8>>,
    entropy: Option<crate::EntropySource>,
    aids: Shared<[Vec<u8>]>,
    current: usize,
    context_members: u64,
    shareable_servers: ShareableServers,
    initial_state: ContentState,
    pub(super) content_state: Cell<ContentState>,
    package: Shared<Package>,
    statics: SharedStatics,
    fields: Vec<Cell<i16>>,
    arrays: RefCell<Vec<HeapArray>>,
    engines: RefCell<Vec<Engine>>,
    objects: RefCell<Vec<HeapObject>>,
    pins: RefCell<Vec<OwnerPin>>,
    pub(super) dirty: Cell<bool>,
}
// One bit per installed instance in a package context.
const MAX_APPLETS: usize = u64::BITS as usize;
// A Classic package may reference 128 other packages (JCVM §2.2.4.1.1).
const MAX_PROFILE_PACKAGES: usize = 129;

impl Applet {
    pub(super) fn has_package_views(&self) -> bool {
        self.objects.borrow().iter().any(|o| o.package_id.is_some())
            || self.arrays.borrow().iter().any(|a| a.package_id.is_some())
    }

    pub(super) fn memory_charge(&self) -> crate::security_domain::LoadMemory {
        if self.quota.specified() {
            return self.allocated_or_reserved_memory();
        }
        let limits = self.grant.limit();
        if limits == DomainGrant::default() {
            return LoadMemory::ZERO;
        }
        let used = self.allocated_or_reserved_memory();
        LoadMemory {
            nonvolatile: limits.nonvolatile.map_or(0, |_| used.nonvolatile),
            volatile: limits.volatile.map_or(0, |_| used.volatile),
        }
    }

    pub(super) fn allocated_or_reserved_memory(&self) -> crate::security_domain::LoadMemory {
        let arrays = self.arrays.borrow();
        let objects = self.objects.borrow();
        let heap = crate::jcvm::instance_payload(
            &objects,
            &arrays,
            self.package.interfaces.registry_class,
            None,
        );
        let used = crate::jcvm::instance_usage(
            heap,
            self.fields.len(),
            self.engines.borrow().len(),
            &self.pins.borrow(),
            Some(&self.package.interfaces),
        );
        self.quota.charge(used)
    }

    pub fn append_remote_ids(&self, ids: &mut Vec<u16>) {
        let table = &self.package.interfaces;
        if !table.remote_classes.is_empty() {
            ids.extend(crate::jcvm::rmi::assigned_ids(
                self.fields.last().map(Cell::get),
                &self.objects.borrow(),
                table,
            ));
        }
    }

    pub(crate) fn truncated_record_views(
        &self,
        tree: crate::ProfileFiles<'_>,
        file: usize,
        count: usize,
        mut save: impl FnMut(usize, Selection),
    ) -> Option<()> {
        let objects = self.objects.try_borrow().ok()?;
        let arrays = self.arrays.try_borrow().ok()?;
        for object in objects.iter() {
            if let Some((array, next)) = crate::jcvm::file_view::view_selection(
                object,
                &arrays,
                &self.package.interfaces,
                tree,
            )
            .and_then(|view| view.after_truncation(file, count, &arrays))
            {
                save(array, next);
            }
        }
        Some(())
    }

    pub(crate) fn deleted_views(
        &self,
        tree: crate::ProfileFiles<'_>,
        files: &[usize],
        dirs: &[usize],
        mut save: impl FnMut(ViewUpdate),
    ) -> Option<()> {
        let objects = self.objects.try_borrow().ok()?;
        let arrays = self.arrays.try_borrow().ok()?;
        for (index, object) in objects.iter().enumerate() {
            if let Some(update) = crate::jcvm::file_view::removed_view(
                (index, object),
                &arrays,
                &self.package.interfaces,
                tree,
                files,
                dirs,
            ) {
                save(update);
            }
        }
        Some(())
    }

    pub(crate) fn replace_view(&self, update: ViewUpdate) -> PeerViewUndo {
        let dirty = self.dirty.get();
        let (previous, persistent) =
            update.replace(&self.objects.borrow(), &mut self.arrays.borrow_mut());
        if persistent {
            self.dirty.set(true);
        }
        PeerViewUndo {
            peer: self.current,
            previous,
            dirty,
        }
    }

    pub(crate) fn truncate_install_objects(&self, count: usize) {
        self.objects.borrow_mut().truncate(count);
    }

    pub(crate) fn restore_suci_record(
        &self,
        slot: usize,
        previous: Option<[i16; 10]>,
        dirty: bool,
    ) {
        let mut objects = self.objects.borrow_mut();
        match previous {
            None => objects.truncate(slot),
            Some(words) => {
                for (field, word) in objects[slot].fields.iter().zip(words) {
                    field.set(word);
                }
            }
        }
        drop(objects);
        if self.grant.limit() != DomainGrant::default() {
            self.grant
                .settle(self.allocated_or_reserved_memory())
                .expect("restore previous allocation");
        }
        self.dirty.set(dirty);
    }

    pub(crate) fn undo_array_graph(
        &self,
        promotion: crate::jcvm::package_arrays::ArrayPromotion,
        heap: &mut crate::jcvm::package_arrays::PackageArrays,
        backup: &crate::jcvm::BackupReferences,
    ) {
        promotion.undo(&mut self.arrays.borrow_mut(), heap, backup);
    }
    pub(crate) fn undo_install_array_graph(
        &self,
        promotion: crate::jcvm::package_arrays::ArrayPromotion,
    ) {
        let guard = self.statics.access();
        self.undo_array_graph(
            promotion,
            &mut guard.arrays.borrow_mut(),
            &Default::default(),
        );
    }
    pub(crate) fn undo_object_promotion(
        &self,
        promotion: crate::jcvm::package_graph::Promotion,
        heap: &mut crate::jcvm::package_arrays::PackageArrays,
        backup: &crate::jcvm::BackupReferences,
    ) {
        promotion.undo(
            &mut self.objects.borrow_mut(),
            heap,
            &self.package.helper_fields,
            backup,
        );
    }
    pub(crate) fn undo_install_object_promotion(
        &self,
        promotion: crate::jcvm::package_graph::Promotion,
    ) {
        let statics = self.statics.access();
        self.undo_object_promotion(
            promotion,
            &mut statics.arrays.borrow_mut(),
            &Default::default(),
        );
    }
    pub(crate) fn undo_array_promotion(
        &self,
        slot: usize,
        identity: &crate::Weak<i16>,
        heap: &mut crate::jcvm::package_arrays::PackageArrays,
        backup: &crate::jcvm::BackupReferences,
    ) {
        let mut arrays = self.arrays.borrow_mut();
        let Some(array) = arrays.get_mut(slot) else {
            return;
        };
        let Some(id) = array.package_id.as_ref() else {
            return;
        };
        if !crate::Weak::ptr_eq(&Shared::downgrade(id), identity) {
            return;
        }
        // Other live views can still be held by Java locals or transient arrays.
        // Keep their common identity until those aliases become unreachable.
        if backup.live(id) <= 2 {
            heap.discard_view(array);
            array.package_id = None;
        }
    }

    pub(crate) fn undo_install_promotion(&self, slot: usize, identity: &crate::Weak<i16>) {
        let statics = self.statics.access();
        self.undo_array_promotion(
            slot,
            identity,
            &mut statics.arrays.borrow_mut(),
            &Default::default(),
        );
    }

    pub(crate) fn restore_peer_array(
        &self,
        id: usize,
        offset: usize,
        old: crate::jcvm::package_arrays::ElementUndo,
        dirty: bool,
    ) {
        let mut heap = self.arrays.borrow_mut();
        let array = &mut heap[id];
        let width = array.kind.width();
        if !old.private_reference || array.package_id.is_none() {
            array.bytes[offset..offset + width].copy_from_slice(&old.bytes[..width]);
        }
        self.dirty.set(dirty);
    }

    pub(crate) fn restore_peer_field(
        &self,
        object: Option<usize>,
        slot: usize,
        value: i16,
        dirty: bool,
    ) {
        if let Some(object) = object {
            let objects = self.objects.borrow();
            if objects[object].package_id.is_none() {
                objects[object].fields[slot].set(value);
            }
        } else {
            self.fields[slot].set(value);
        }
        self.dirty.set(dirty);
    }

    pub(crate) fn restore_view(&self, previous: ViewUpdate, dirty: bool) {
        previous.replace(&self.objects.borrow(), &mut self.arrays.borrow_mut());
        self.dirty.set(dirty);
    }

    pub(super) fn can_share_file_views(
        &self,
        tree: crate::ProfileFiles<'_>,
        path: &[u8],
        fid: Option<u16>,
    ) -> bool {
        let (Ok(objects), Ok(arrays)) = (self.objects.try_borrow(), self.arrays.try_borrow())
        else {
            return false;
        };
        objects.iter().all(|obj| {
            crate::jcvm::file_view::can_share_view(
                obj,
                &arrays,
                &self.package.interfaces,
                tree,
                path,
                fid,
            )
        })
    }

    /// Inspect another instance's views without taking its package statics lock.
    pub(super) fn holds_file_view(&self, tree: crate::ProfileFiles<'_>, file: usize) -> bool {
        let (Ok(objects), Ok(arrays)) = (self.objects.try_borrow(), self.arrays.try_borrow())
        else {
            // A suspended callback can still own a selection.
            return true;
        };
        objects.iter().any(|object| {
            crate::jcvm::file_view::view_selection(object, &arrays, &self.package.interfaces, tree)
                .is_some_and(|selection| selection.file == file)
        })
    }

    pub(super) fn holds_directory_view(&self, tree: crate::ProfileFiles<'_>, path: &[u8]) -> bool {
        let (Ok(objects), Ok(arrays)) = (self.objects.try_borrow(), self.arrays.try_borrow())
        else {
            return true;
        };
        let directory = tree.directory_id(path);
        objects.iter().any(|object| {
            crate::jcvm::file_view::view_directory(object, &arrays, &self.package.interfaces, tree)
                .is_some_and(|id| Some(id) == directory)
        })
    }

    /// File permissions granted to this instance through SIMView (EF/CA).
    pub fn sim_access_domain(&self) -> FileAccessDomain {
        self.file_access.sim
    }

    /// TARs assigned at installation under TS 102 226 §8.2.1.3.2.7.
    pub fn toolkit_addresses(&self) -> &[[u8; 3]] {
        &self.toolkit_routing.addresses
    }

    pub fn toolkit_minimum_spi(&self) -> u8 {
        self.toolkit_routing.minimum.unwrap_or_default()
    }

    /// ETSI TS 102 226 Toolkit invocation priority (1 is highest).
    pub fn toolkit_priority(&self) -> u8 {
        self.toolkit_priority
    }

    pub(super) fn finish_registry(applets: &mut [Self]) {
        if let Some(last) = applets.last() {
            let complete = Shared::clone(&last.aids);
            let services = last.service_directory.clone();
            let classes = last.peer_classes.clone();
            let servers = last.shareable_servers;
            for i in 0..applets.len() {
                let members = applets[i].statics.context_members(applets);
                applets[i].peer_classes = classes.clone();
                applets[i].context_members = members;
                applets[i].shareable_servers = servers;
                applets[i].service_directory = services.clone();
                applets[i].aids = Shared::clone(&complete);
            }
        }
    }

    fn valid_shared_owner(&self, index: usize, interface: Option<u16>) -> bool {
        if index == self.current {
            return false;
        }
        let Some(Some(server)) = self.peer_classes.get(index) else {
            return false;
        };
        interface.is_none_or(|id| {
            self.package
                .interfaces
                .shareable_destination(id, &self.package.aid, &server.interfaces, &server.package)
                .is_some_and(|id| server.interfaces.implementations.contains_key(&(None, id)))
        })
    }

    fn execution_arrays<'a>(&'a self, statics: &'a StaticFields) -> ArrayView<'a> {
        ArrayView::new(self.arrays.borrow_mut(), &self.package, statics)
    }

    fn heap_map(&self, follow_transient: bool) -> HeapMap {
        Heap {
            arrays: &self.arrays.borrow(),
            engines: &self.engines.borrow(),
            pins: &self.pins.borrow(),
            aid_count: self.aids.len(),
            shared_owner: &|index, iface| self.valid_shared_owner(index, iface),
            objects: &self.objects.borrow(),
            classes: &self.package.helper_fields,
            interfaces: &self.package.interfaces,
        }
        .trace(
            self.package
                .field_types
                .iter()
                .flatten()
                .copied()
                .zip(self.fields.iter().map(Cell::get)),
            follow_transient,
        )
        .expect("live instance references were checked during execution or restoration")
    }

    pub(super) fn transaction_heap<T>(
        &self,
        visit: impl FnOnce(
            &[Cell<i16>],
            &mut Vec<HeapArray>,
            &mut Vec<HeapObject>,
            &mut Vec<OwnerPin>,
            &Cell<bool>,
        ) -> T,
    ) -> Option<T> {
        Some(visit(
            &self.fields,
            &mut *self.arrays.try_borrow_mut().ok()?,
            &mut *self.objects.try_borrow_mut().ok()?,
            &mut *self.pins.try_borrow_mut().ok()?,
            &self.dirty,
        ))
    }

    pub(super) fn peer_method<T>(
        &self,
        invoke: impl FnOnce(&Package, InstanceFields<'_>, &Cell<bool>, usize) -> T,
    ) -> Option<T> {
        Some(invoke(
            &self.package,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut *self.arrays.try_borrow_mut().ok()?,
                engines: &mut *self.engines.try_borrow_mut().ok()?,
                objects: &mut *self.objects.try_borrow_mut().ok()?,
                pins: &mut *self.pins.try_borrow_mut().ok()?,
            },
            &self.dirty,
            self.package.shareable_getter?,
        ))
    }

    /// A peer entry already holds its caller's package lock. Never wait for
    /// another package while executing a Shareable method.
    pub(super) fn peer_statics(&self) -> Option<StaticGuard<'_>> {
        #[cfg(feature = "std")]
        {
            self.statics.inner.try_lock().ok()
        }
        #[cfg(not(feature = "std"))]
        {
            Some(self.statics.inner.as_ref())
        }
    }

    pub(super) fn restore_peer_statics(
        &self,
        words: alloc::collections::BTreeMap<usize, i16>,
        bytes: alloc::collections::BTreeMap<(i16, usize), u8>,
        object_words: alloc::collections::BTreeMap<(u16, usize), i16>,
        dirty: bool,
    ) {
        let statics = self.statics.access();
        for ((id, slot), word) in object_words {
            statics
                .arrays
                .borrow_mut()
                .restore_object_word(id, slot, word);
        }
        for ((id, offset), byte) in bytes {
            statics.arrays.borrow_mut().restore_byte(id, offset, byte);
        }
        for (slot, word) in words {
            statics.values[slot].set(word);
        }
        statics.dirty.set(dirty);
    }

    pub(super) fn linked_package(&self) -> &Package {
        &self.package
    }

    /// An outstanding pin keeps object indices stable for a suspended peer.
    pub(super) fn pin_heap(&self) -> Shared<()> {
        self.heap_pin.clone()
    }

    fn collect_after_entry(&self, session: AppletSession<'_>) {
        self.collect_objects();
        let Some(storage) = session.writable_files else {
            return;
        };
        let peers = storage.applets();
        // A suspended transaction can still name peer slots in its undo records.
        if peers
            .iter()
            .any(|app| app.t0.borrow().is_some() || app.suspended.borrow().is_some())
        {
            return;
        }
        for app in peers.iter().filter(|app| app.peer_collection_pending.get()) {
            app.collect_objects();
        }
    }

    fn collect_objects(&self) {
        self.collect_unreachable_objects();
        if self.grant.limit() != DomainGrant::default() {
            self.grant
                .settle(self.allocated_or_reserved_memory())
                .expect("VM allocation within the domain grant");
        }
    }

    fn collect_unreachable_objects(&self) {
        // Suspended Java locals and operand stacks address the live heap by index.
        // Snapshots independently trace only persistent references.
        if self.t0.borrow().is_some()
            || self.suspended.borrow().is_some()
            || Shared::strong_count(&self.heap_pin) > 1
        {
            return;
        }
        self.peer_collection_pending.set(false);
        let map = self.heap_map(true);
        let mut arrays = self.arrays.borrow_mut();
        map.arrays.compact(&mut arrays);
        for array in arrays.iter_mut().filter(|a| a.kind == ArrayKind::Reference) {
            for slot in array.bytes.as_chunks_mut::<2>().0 {
                if array.package_id.is_some() && i16::from_be_bytes(*slot) < 0 {
                    continue;
                }
                *slot = map
                    .rewrite(FieldType::Object, i16::from_be_bytes(*slot))
                    .to_be_bytes();
            }
        }
        let mut objects = self.objects.borrow_mut();
        map.objects.compact(&mut objects);
        for object in objects.iter() {
            if let Some(class) = object.class {
                for (&ty, slot) in self.package.helper_fields[&class]
                    .iter()
                    .zip(&object.fields)
                {
                    slot.set(map.rewrite(ty, slot.get()));
                }
            }
        }
        map.engines.compact(&mut self.engines.borrow_mut());
        map.pins.compact(&mut self.pins.borrow_mut());
        for (&ty, field) in self.package.field_types.iter().flatten().zip(&self.fields) {
            field.set(map.rewrite(ty, field.get()));
        }
    }

    pub fn security_domain(&self) -> Option<&[u8]> {
        self.security_domain.as_deref()
    }

    pub(super) fn associated_security_domain(&self) -> Option<&[u8]> {
        self.security_domain()
            .or(self.default_security_domain.as_deref())
    }

    pub(crate) fn global_services(&self) -> Option<&GlobalServices> {
        self.service_directory[self.current].as_deref()
    }

    /// Effective GlobalPlatform registry privileges in their wire encoding.
    pub fn privileges(&self) -> &'static [u8] {
        match (self.card_reset, self.global_services().is_some()) {
            (false, false) => &[0],
            (true, false) => &[4],
            (false, true) => &[0, 1, 0],
            (true, true) => &[4, 1, 0],
        }
    }

    /// Whether this instance currently holds the GP Card Reset privilege.
    pub fn has_card_reset(&self) -> bool {
        self.card_reset
    }

    pub fn provider(&self) -> Option<&[u8]> {
        self.provider.as_deref()
    }

    pub fn package_aid(&self) -> &[u8] {
        &self.package.aid
    }

    pub fn clear_modified(&self) {
        self.dirty.set(false);
    }

    pub fn reset_transient_memory(&self) {
        self.t0.take();
        self.cancel_toolkit_event();
        self.bip.clear();
        self.services.set_session(Default::default());
        for obj in self.objects.borrow_mut().iter_mut() {
            obj.mac = None;
        }
        self.engines.borrow_mut().iter_mut().for_each(Engine::reset);
        self.pins
            .borrow_mut()
            .iter_mut()
            .for_each(OwnerPin::clear_validation);
        let clear = |lifetime| lifetime != Lifetime::Persistent;
        let statics = self.statics.access();
        statics.arrays.borrow_mut().clear_transients(clear);
        self.clear_transient_arrays(clear);
    }

    pub fn clear_deselect_memory(&self) {
        self.statics
            .clear_deselect_context(&self.statics.access(), core::slice::from_ref(self));
    }

    fn clear_deselect_instance(&self) {
        crate::jcvm::signature::clear_deselect(
            &mut self.objects.borrow_mut(),
            &self.arrays.borrow(),
        );
        self.clear_transient_arrays(|lifetime| lifetime == Lifetime::Deselect);
    }

    fn clear_transient_arrays(&self, clear: impl Fn(Lifetime) -> bool) {
        let mut removed_edges = false;
        for array in self.arrays.borrow_mut().iter_mut() {
            if clear(array.lifetime) {
                removed_edges |=
                    array.kind == ArrayKind::Reference && array.bytes.iter().any(|b| *b != 0);
                array.bytes.fill(0);
                array.global_elements.clear();
            }
        }
        if removed_edges {
            self.collect_objects();
        }
    }

    pub fn shares_context(&self, other: &Self) -> bool {
        self.statics.shares_context(&other.statics)
    }

    pub fn context_active(&self, session: AppletSession<'_>) -> bool {
        session.context_active(self.context_members)
    }

    pub fn life_cycle(&self) -> u8 {
        self.content_state.get().0
    }

    /// GP INSTALL [for make selectable] promotes an installed ordinary applet.
    pub fn make_selectable(&self) -> bool {
        if self.life_cycle() != 3 {
            return false;
        }
        self.content_state.set(ContentState(7));
        self.dirty.set(true);
        true
    }

    pub fn is_locked(&self) -> bool {
        self.content_state.get().0 & 0x80 != 0
    }

    /// Apply the GP lock bit while preserving the state to restore on unlock.
    pub fn set_locked(&self, locked: bool) -> bool {
        if self.is_locked() == locked {
            return false;
        }
        let previous = self.life_cycle() & 0x7f;
        self.content_state
            .set(ContentState(previous | if locked { 0x80 } else { 0 }));
        self.dirty.set(true);
        true
    }

    pub fn menu_entries(&self) -> core::cell::Ref<'_, [crate::MenuEntry]> {
        core::cell::Ref::map(self.menu.entries.borrow(), Vec::as_slice)
    }
    pub fn menu_selectable(&self) -> bool {
        self.content_state.get().selectable()
    }

    pub fn selectable_on(&self, session: AppletSession<'_>) -> bool {
        self.content_state.get().selectable()
            && (self.package.multi_callbacks.is_some() || !self.context_active(session))
    }

    fn environment<'a>(
        &'a self,
        session: AppletSession<'a>,
        statics: &'a StaticFields,
    ) -> AppletEnvironment<'a> {
        let mut environment =
            self.package
                .environment(session, &self.aids, self.current, statics, self.entropy);
        environment.suci_owner = self.security_domain();
        environment.gp_domain = self.associated_security_domain();
        environment.card_reset_privilege = self.has_card_reset();
        environment.service_directory = &self.service_directory;
        environment.grant = Some(&self.grant);
        environment.set_instance_memory(self.quota, session.instance_memory);
        environment.shareable_servers = self.shareable_servers;
        environment.toolkit_priority = self.toolkit_priority;
        environment.toolkit_has_tar = !self.toolkit_addresses().is_empty();
        environment.menu = Some(&self.menu);
        environment.watches = Some(&self.watches);
        environment.exclusive_events = Some(&self.exclusive_events);
        environment.timers = Some(&self.timers);
        environment.services = Some(&self.services);
        environment.bip = Some(&self.bip);
        environment.poll_request = Some(&self.poll_request);
        environment.file_access = Some(&self.file_access);
        environment.selected_applet = Some(self.current);
        environment.volatile_array_contexts = self.context_members;
        environment.context_active = self.context_active(session);
        environment.content_state = Some(&self.content_state);
        environment
    }

    pub fn supports_extended_length(&self) -> bool {
        self.package.extended_length
    }

    pub fn aid(&self) -> &[u8] {
        &self.aids[self.current]
    }
}

/// Transient GP binding. Reinstalling an AID creates a distinct recipient.
#[derive(Clone)]
pub struct PersonalizationTarget(crate::Weak<()>);

impl PersonalizationTarget {
    pub fn matches(&self, app: &Applet) -> bool {
        self.0.ptr_eq(&Shared::downgrade(&app.heap_pin))
    }
}

impl InstalledProfile {
    fn package_static_images(&self) -> impl Iterator<Item = (&Package, &SharedStatics)> {
        self.packages.iter().filter_map(|p| {
            let module = p.code.modules().first()?;
            if !p.has_static_image() {
                return None;
            }
            Some((module.as_ref(), p.statics.get()?))
        })
    }

    pub fn modified_package_fields(&self) -> impl Iterator<Item = (&[u8], Vec<u8>)> {
        self.package_static_images()
            .filter_map(|(p, fields)| Some((p.aid.as_slice(), fields.modified_static_fields()?)))
            .chain(self.packages.iter().filter_map(|p| {
                let image = p.exports().scalar_fields.as_ref()?;
                Some((p.aid.as_slice(), image.modified_fields()?))
            }))
    }

    pub fn restore_package_fields(&self, aid: &[u8], data: &[u8]) -> Result<()> {
        let package = self
            .packages
            .iter()
            .find(|p| p.aid == aid)
            .ok_or(Error::Encoding)?;
        if let Some(image) = &package.exports().scalar_fields {
            return image.restore(data, |owner, id, ty| {
                let applet = self
                    .applets
                    .iter()
                    .find(|a| a.aid() == owner)
                    .ok_or(Error::Encoding)?;
                let statics = applet.statics.access();
                let arrays = statics.arrays.borrow();
                let ty = applet
                    .package
                    .library_field_type(aid, ty)
                    .ok_or(Error::Encoding)?;
                arrays.root_identity(owner, id, ty, &applet.package.interfaces)
            });
        }
        let module = package.code.modules().first().ok_or(Error::Encoding)?;
        let fields = package.statics.get().ok_or(Error::Encoding)?;
        fields.restore_static_fields(
            data,
            module,
            &self.applets,
            &self.external_reference_types(package, module),
        )
    }

    fn external_reference_types(&self, package: &LoadPackage, module: &Package) -> Vec<FieldType> {
        // Sibling SIO calls can publish an array graph independently of any static field.
        if package
            .code
            .modules()
            .iter()
            .any(|m| m.shareable_getter.is_some())
        {
            return alloc::vec![FieldType::Object];
        }
        // A client can reach a private library field through an intermediate
        // library. Object[] and primitive arrays need no class token relocation.
        let mut types = Vec::new();
        let mut pending: Vec<_> = module.interfaces.static_dependencies.iter().collect();
        let mut seen = alloc::collections::BTreeSet::new();
        while let Some(aid) = pending.pop() {
            if !seen.insert(aid.as_ref()) {
                continue;
            }
            let Some(package) = self.packages.iter().find(|p| p.aid == aid.as_ref()) else {
                continue;
            };
            let exports = package.exports();
            pending.extend(&exports.static_dependencies);
            if let Some(fields) = &exports.scalar_fields {
                for &(_, ty) in &fields.fields {
                    if let Some(ty) = module.library_field_type(aid, ty) {
                        if (ty.ordinary_object() || ty.array_kind().is_some())
                            && !types.contains(&ty)
                        {
                            types.push(ty);
                        }
                    }
                }
            }
        }
        types
    }

    pub(super) fn restore_dormant_package(&self, aid: &[u8]) -> Result<()> {
        let p = self
            .packages
            .iter()
            .find(|p| p.aid == aid)
            .ok_or(Error::Encoding)?;
        if p.exports().scalar_fields.is_some() {
            return Ok(());
        }
        let module = p.code.modules().first().ok_or(Error::Encoding)?;
        if module.static_fields.is_empty() && self.external_reference_types(p, module).is_empty() {
            return Err(Error::Encoding);
        }
        p.statics
            .get_or_init(|| SharedStatics::new(&module.initial_statics));
        Ok(())
    }

    fn package_statics(&self) -> impl Iterator<Item = &SharedStatics> {
        self.package_static_images()
            .map(|(_, fields)| fields)
            .chain(
                self.packages
                    .iter()
                    .filter_map(|p| Some(&p.exports().scalar_fields.as_ref()?.statics)),
            )
    }

    /// Check instance and package dirty flags without encoding any snapshots.
    pub fn has_modified_vm_state(&self) -> bool {
        self.applets.iter().any(|a| a.dirty.get())
            || self
                .package_statics()
                .any(|fields| fields.access().dirty.get())
    }

    pub fn clear_modified_package_fields(&self) {
        for fields in self.package_statics() {
            fields.access().dirty.set(false);
        }
    }
}

pub const ARA_M_AID: &[u8] = &[0xa0, 0, 0, 1, 0x51, 0x41, 0x43, 0x4c, 0];

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct FileAccess {
    pub(super) sim: FileAccessDomain,
    ordinary: AccessDomains,
    administrative: Option<AccessDomains>,
}

impl FileAccess {
    pub(super) fn domain(&self, aid: &[u8]) -> FileAccessDomain {
        self.ordinary.domain(aid)
    }

    pub(super) fn admin_domain(&self, aid: &[u8]) -> FileAccessDomain {
        self.administrative
            .as_ref()
            .map(|domains| domains.domain(aid))
            .unwrap_or_default()
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct AccessDomains {
    mf: FileAccessDomain,
    adfs: alloc::collections::BTreeMap<Vec<u8>, FileAccessDomain>,
}

pub(super) fn provisioned_mf_access(grants: &[u8], aid: &[u8]) -> Result<FileAccessDomain> {
    Ok(AccessDomains::parse(grants, aid, DapPolicy::ProfilePackage)?.mf)
}

impl AccessDomains {
    fn domain(&self, aid: &[u8]) -> FileAccessDomain {
        if aid.is_empty() {
            self.mf
        } else {
            self.adfs.get(aid).copied().unwrap_or_default()
        }
    }

    fn parse(mut grants: &[u8], instance: &[u8], dap: DapPolicy) -> Result<Self> {
        fn field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
            let (&size, tail) = input.split_first().ok_or(Error::Encoding)?;
            let (value, rest) = tail.split_at_checked(size.into()).ok_or(Error::Encoding)?;
            *input = rest;
            Ok(value)
        }
        let mut access = Self::default();
        while !grants.is_empty() {
            let aid = field(&mut grants)?;
            let raw_domain = field(&mut grants)?;
            let domain = FileAccessDomain::parse(raw_domain)?;
            dap.verify(&[instance, aid, raw_domain], field(&mut grants)?)?;
            if aid.is_empty() && access.mf == FileAccessDomain::Absent && access.adfs.is_empty() {
                access.mf = domain;
            } else if (5..=16).contains(&aid.len()) {
                if access.adfs.insert(aid.to_vec(), domain).is_some() {
                    return Err(Error::Encoding);
                }
            } else {
                return Err(Error::Encoding);
            }
        }
        Ok(access)
    }
}

// ETSI TS 102 226 §8.2.1.3.2.2.1. EA/80 carries the UICC Toolkit parameters.
fn uicc_parameters(
    mut params: &[u8],
    instance: &[u8],
    dap: DapPolicy,
    accept_routing: bool,
) -> Result<(Option<ToolkitParameters>, FileAccess)> {
    if params.is_empty() {
        return Ok((None, FileAccess::default()));
    }
    if params.first() != Some(&0xea) {
        return Err(Error::Unsupported);
    }
    let mut uicc = required(&mut params, 0xea)?;
    let config = if uicc.first() == Some(&0x80) {
        let toolkit = required(&mut uicc, 0x80)?;
        let config = toolkit_parameters(toolkit, ToolkitFormat::Uicc, accept_routing)?;
        let signature = if uicc.first() == Some(&0xc3) {
            let value = required(&mut uicc, 0xc3)?;
            if value.is_empty() {
                return Err(Error::Encoding);
            }
            value
        } else {
            &[]
        };
        dap.verify(&[instance, toolkit], signature)?;
        if matches!(dap, DapPolicy::Online(_)) && config.priority == 0 {
            return Err(Error::Encoding);
        }
        Some(config)
    } else {
        None
    };
    let ordinary = if uicc.first() == Some(&0x81) {
        AccessDomains::parse(required(&mut uicc, 0x81)?, instance, dap)?
    } else {
        AccessDomains::default()
    };
    let administrative = if uicc.first() == Some(&0x82) {
        Some(AccessDomains::parse(
            required(&mut uicc, 0x82)?,
            instance,
            dap,
        )?)
    } else {
        None
    };
    if !params.is_empty() || !uicc.is_empty() {
        return Err(Error::Unsupported);
    }
    Ok((
        config,
        FileAccess {
            sim: FileAccessDomain::Absent,
            ordinary,
            administrative,
        },
    ))
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ToolkitParameters {
    routing: ToolkitRouting,
    max_text: u8,
    menus: Vec<[u8; 2]>,
    priority: u8,
    timers: u8,
    services: u8,
    channels: u8,
}

#[derive(Clone, Default, Debug, Eq, PartialEq)]
struct ToolkitRouting {
    minimum: Option<u8>,
    addresses: Vec<[u8; 3]>,
}

impl ToolkitRouting {
    fn parse(minimum: &[u8], addresses: &[u8]) -> Result<Self> {
        let minimum = match minimum {
            [] => None,
            [1, spi] if spi & 0xe0 == 0 => Some(*spi),
            [1, ..] => return Err(Error::Encoding),
            _ => return Err(Error::Unsupported),
        };
        let (targets, remainder) = addresses.as_chunks::<3>();
        if !remainder.is_empty()
            || targets
                .iter()
                .enumerate()
                .any(|(i, tar)| targets[..i].contains(tar))
        {
            return Err(Error::Encoding);
        }
        Ok(Self {
            minimum,
            addresses: targets.into(),
        })
    }

    // TS 102 226 §8.2.1.3.2.7 and SIMalliance Stepping Stones R7:
    // with no explicit TAR, bytes 13–15 identify the Toolkit instance.
    // Byte 16 is provider data. TS 101 220 §6 reserves zero and Bxxxxx.
    fn apply_instance_aid(&mut self, aid: &[u8]) {
        let Some(&[a, b, c]) = aid.get(12..15) else {
            return;
        };
        if self.addresses.is_empty() && [a, b, c] != [0; 3] && a & 0xf0 != 0xb0 {
            self.addresses.push([a, b, c]);
        }
    }

    fn validate_targets<'a>(
        &self,
        applets: &[Applet],
        files: Option<&dyn crate::WritableFiles>,
        domains: impl Iterator<Item = crate::security_domain::SecurityDomain<'a>>,
    ) -> Result<()> {
        if self.addresses.is_empty() {
            return Ok(());
        }
        let conflicts = |a: &[u8; 3]| self.addresses.contains(a);
        if applets
            .iter()
            .flat_map(Applet::toolkit_addresses)
            .any(conflicts)
        {
            return Err(Error::Encoding);
        }
        for domain in domains {
            if domain.ram_parameters()?.1.iter().any(conflicts) {
                return Err(Error::Encoding);
            }
        }
        if let Some(storage) = files {
            let files = storage.borrow_files();
            if storage
                .view(&files)
                .provisioning
                .iter()
                .filter_map(|p| p.rfm_instance())
                .any(|rfm| {
                    rfm.target_addresses()
                        .any(|a| self.addresses.iter().any(|t| t == a))
                })
            {
                return Err(Error::Encoding);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum ToolkitFormat {
    Sim,
    Uicc,
}

fn toolkit_parameters(
    toolkit: &[u8],
    format: ToolkitFormat,
    accept_routing: bool,
) -> Result<ToolkitParameters> {
    let &[priority, timers, max_text, menus, ref rest @ ..] = toolkit else {
        return Err(Error::Encoding);
    };
    let (items, rest) = rest
        .split_at_checked(2 * usize::from(menus))
        .ok_or(Error::Encoding)?;
    let (&channels, rest) = rest.split_first().ok_or(Error::Encoding)?;
    let (&msl_len, rest) = rest.split_first().ok_or(Error::Encoding)?;
    let (minimum, rest) = rest
        .split_at_checked(msl_len.into())
        .ok_or(Error::Encoding)?;
    let (&tar_len, rest) = rest.split_first().ok_or(Error::Encoding)?;
    let (addresses, rest) = rest
        .split_at_checked(tar_len.into())
        .ok_or(Error::Encoding)?;
    let services = match format {
        ToolkitFormat::Uicc => *rest.first().ok_or(Error::Encoding)?,
        ToolkitFormat::Sim if rest.is_empty() => 0,
        ToolkitFormat::Sim => return Err(Error::Encoding),
    };
    if (matches!(format, ToolkitFormat::Sim) && priority == 0)
        || timers > 8
        || channels > 7
        || services > 8
        || tar_len % 3 != 0
    {
        return Err(Error::Encoding);
    }
    if !accept_routing && (!minimum.is_empty() || !addresses.is_empty()) {
        return Err(Error::Unsupported);
    }
    let routing = ToolkitRouting::parse(minimum, addresses)?;
    let menus = items.as_chunks::<2>().0.to_vec();
    Ok(ToolkitParameters {
        routing,
        priority,
        timers,
        services,
        channels,
        max_text,
        menus,
    })
}

fn take_reset_grant(fields: &mut &[u8]) -> Result<bool> {
    if fields.first() != Some(&0xc5) {
        return Ok(false);
    }
    if required(fields, 0xc5)? != [4] {
        return Err(Error::Encoding);
    }
    Ok(true)
}

/// One GP INSTALL record holds a single package, class and instance AID triple.
fn gp_instance_aid(mut body: &[u8]) -> Result<&[u8]> {
    let mut instance = required(&mut body, 0x30)?;
    if !body.is_empty() {
        return Err(Error::Encoding);
    }
    required(&mut instance, 0x4f)?;
    required(&mut instance, 0x4f)?;
    required(&mut instance, 0x4f)
}

fn association<'a, 'sd>(
    fields: &mut &'a [u8],
    mut domains: impl Iterator<Item = crate::security_domain::SecurityDomain<'sd>>,
    instance: bool,
) -> Result<Option<&'a [u8]>> {
    if fields.first() != Some(&0x4f) {
        return Ok(None);
    }
    let aid = required(fields, 0x4f)?;
    let domain = domains
        .find(|domain| domain.aid == aid)
        .ok_or(Error::Conflict)?;
    if instance && domain.life_cycle != 15 {
        return Err(Error::DomainNotPersonalized);
    }
    Ok(Some(aid))
}

pub(super) struct InstalledAra {
    pub provider: Option<Vec<u8>>,
    pub quota: crate::security_domain::MemoryQuota,
    pub rules: RuleSet,
    pub domain: Option<Vec<u8>>,
}

// TS 102 226 §8.2.1.3.2.1. CA rights apply exclusively to SIMView.
fn sim_parameters(params: &[u8], sim_access: bool) -> Result<(ToolkitParameters, FileAccess)> {
    let (&length, rest) = params.split_first().ok_or(Error::Encoding)?;
    let (domain, toolkit) = rest
        .split_at_checked(length.into())
        .ok_or(Error::Encoding)?;
    let access = FileAccess {
        sim: match domain {
            [1, hi, lo] if sim_access => FileAccessDomain::Sim(u16::from_be_bytes([*hi, *lo])),
            _ => FileAccessDomain::parse(domain)?,
        },
        ..Default::default()
    };
    Ok((
        toolkit_parameters(toolkit, ToolkitFormat::Sim, true)?,
        access,
    ))
}

#[cfg(test)]
mod tests;
