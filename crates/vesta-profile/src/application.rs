//! Install native ARA-M or link a Java Card package and instantiate its applets.
mod deletion;
use deletion::InstanceRecords;
pub(crate) use deletion::DELETE_ARA_MASTER;
mod heap;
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
use heap::{Heap, HeapMap};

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

/// Monotonic platform ticks in microseconds, relative to one card's reset.
#[derive(Clone, Copy)]
pub struct CardClock {
    ticks: fn() -> u64,
    origin: u64,
    offset: u64,
}

impl CardClock {
    pub fn new(ticks: fn() -> u64) -> Self {
        Self {
            ticks,
            origin: ticks(),
            offset: 0,
        }
    }
    pub fn restart(self) -> Self {
        Self::new(self.ticks)
    }
    /// Resume the suspended epoch using a fresh monotonic origin on this host.
    pub fn resume(self, elapsed: u64) -> Self {
        Self {
            offset: elapsed,
            ..self.restart()
        }
    }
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
                || (*ty == FieldType::Resources && !matches!(value, 0 | 1))
            {
                return Err(Error::Encoding);
            }
        }
        for app in applets.iter().filter(|a| a.package.aid == package.aid) {
            dynamic.validate_views(&app.arrays.borrow())?;
            dynamic.validate_object_views(&app.objects.borrow())?;
        }
        for app in applets.iter().filter(|a| a.package.aid == package.aid) {
            dynamic.bind_views(&mut app.arrays.borrow_mut())?;
            dynamic.bind_object_views(&mut app.objects.borrow_mut())?;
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
            file_view_selected_context: false,
            outside_selected_context: false,
            terminal_profile: session.terminal_profile,
            location_pending: session.location_pending,
            poll_interval: session.poll_interval,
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
                let members = applets
                    .iter()
                    .filter(|peer| peer.shares_context(&applets[i]))
                    .fold(0, |mask, peer| mask | (1_u64 << peer.current));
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
        self.clear_transient_arrays(&self.statics.access(), |lifetime| {
            lifetime != Lifetime::Persistent
        });
    }

    pub fn clear_deselect_memory(&self) {
        self.clear_deselect_with_statics(&self.statics.access());
    }

    fn clear_deselect_with_statics(&self, statics: &StaticFields) {
        crate::jcvm::signature::clear_deselect(
            &mut self.objects.borrow_mut(),
            &self.arrays.borrow(),
        );
        self.clear_transient_arrays(statics, |lifetime| lifetime == Lifetime::Deselect);
    }

    fn clear_transient_arrays(&self, statics: &StaticFields, clear: impl Fn(Lifetime) -> bool) {
        statics.arrays.borrow_mut().clear_transients(&clear);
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
        Shared::ptr_eq(&self.statics.inner, &other.statics.inner)
    }
    fn context_member(&self, id: usize) -> bool {
        id < u64::BITS as usize && self.context_members & (1_u64 << id) != 0
    }

    pub fn context_active(&self, session: AppletSession<'_>) -> bool {
        session
            .other_channels
            .iter()
            .flatten()
            .any(|&id| self.context_member(id))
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
        environment.file_view_selected_context = true;
        environment.selected_applet = Some(self.current);
        environment.volatile_array_contexts = self.context_members;
        environment.context_active = self.context_active(session);
        environment.content_state = Some(&self.content_state);
        environment
    }

    /// Selection by MANAGE CHANNEL calls the selection callback without process().
    pub fn select_on_channel(
        &self,
        origin: u8,
        assigned: u8,
        session: AppletSession<'_>,
    ) -> core::result::Result<(), u16> {
        let statics = self.statics.access();
        if !self.selectable_on(session) {
            return Err(0x6985);
        }
        let environment = self.environment(session, &statics);
        let result = self.package.program.select_on_channel(
            origin,
            assigned,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        if result.is_err() && !self.context_active(session) {
            self.clear_deselect_with_statics(&statics);
        }
        result
    }

    /// Trigger the subscribed ETSI PROFILE DOWNLOAD event in the applet context.
    pub fn profile_download(
        &self,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<(), u16>> {
        self.toolkit_event(ToolkitEvent::ProfileDownload, session)
    }

    fn toolkit_registry_index(&self, event: ToolkitEvent) -> Option<usize> {
        self.package.toolkit_getter?;
        let class = self.package.interfaces.registry_class?;
        let sim = self.package.interfaces.sim_toolkit_package.is_some();
        if matches!(event, ToolkitEvent::FirstCommandAfterGsmSelect) && !sim
            || matches!(event, ToolkitEvent::FirstCommandAfterAtr) && sim
        {
            return None;
        }
        if !self.content_state.get().selectable()
            || (matches!(
                event,
                ToolkitEvent::DataAvailable | ToolkitEvent::ChannelStatus
            ) && self.bip.is_empty())
        {
            return None;
        }
        self.objects.borrow().iter().position(|obj| {
            obj.class == Some(class)
                && (crate::jcvm::registry::subscriptions(obj) & event.mask() != 0
                    || event == ToolkitEvent::MenuSelection && self.menu.registered(false)
                    || event == ToolkitEvent::MenuSelectionHelp && self.menu.registered(true)
                    || event == ToolkitEvent::LocalConnection
                        && self.services.session().declared != 0
                    || matches!(
                        event,
                        ToolkitEvent::ExternalFileUpdate | ToolkitEvent::RemoteFileUpdate
                    ) && self
                        .watches
                        .borrow()
                        .iter()
                        .any(|watch| watch.event == event)
                    || event == ToolkitEvent::TimerExpiration && self.timers.mask() != 0
                    || event == ToolkitEvent::StatusCommand && self.poll_request.get() != 0)
        })
    }

    /// Requested proactive polling interval of a selectable instance.
    pub fn requested_poll_seconds(&self) -> Option<u16> {
        if !self.content_state.get().selectable() {
            return None;
        }
        crate::jcvm::registry::poll_seconds(self.poll_request.get())
    }

    /// A successful DECLARE SERVICE enables local connections for this card session.
    pub fn service_declared(&self, id: u8) -> bool {
        id < 8 && self.services.session().declared & (1 << id) != 0
    }

    /// TS 102 241 §6.2 routes a timer expiration only to its allocating instance.
    pub fn owns_timer(&self, id: u8) -> bool {
        (1..=8).contains(&id) && self.timers.mask() & (1 << (id - 1)) != 0
    }

    /// BIP channels allocated to this instance during the current card session.
    pub fn bip_channels(&self) -> &BipChannels {
        &self.bip
    }

    pub fn watches_file(&self, aid: &[u8], path: &[u8]) -> bool {
        self.watches_file_event(ToolkitEvent::ExternalFileUpdate, aid, path)
    }

    pub fn watches_file_event(&self, event: ToolkitEvent, aid: &[u8], path: &[u8]) -> bool {
        self.watches
            .borrow()
            .iter()
            .any(|watch| watch.event == event && watch.matches(aid, path))
    }

    // The registry query observes registration even if dispatch is inhibited.
    pub(crate) fn registered_for_available_handler(&self) -> bool {
        self.package.interfaces.registry_class.is_some_and(|class| {
            self.objects.borrow().iter().any(|entry| {
                entry.class == Some(class)
                    && crate::jcvm::registry::subscriptions(entry)
                        & ToolkitEvent::ProactiveHandlerAvailable.mask()
                        != 0
            })
        })
    }

    pub fn subscribes_to(&self, event: ToolkitEvent) -> bool {
        self.toolkit_registry_index(event).is_some()
    }

    /// Deliver a CAT event when the applet is selectable and subscribed to it.
    pub fn toolkit_event(
        &self,
        event: ToolkitEvent,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<(), u16>> {
        self.toolkit_event_with_envelope(event, None, session)
    }

    /// Provide the event-specific comprehension-TLV list for this callback.
    pub fn toolkit_event_with_envelope(
        &self,
        event: ToolkitEvent,
        envelope: Option<&[u8]>,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<(), u16>> {
        let tag = match event {
            ToolkitEvent::MenuSelection | ToolkitEvent::MenuSelectionHelp => 0xd3,
            ToolkitEvent::FormattedSmsPpEnv
            | ToolkitEvent::FormattedSmsPpUpdate
            | ToolkitEvent::UnformattedSmsPpEnv
            | ToolkitEvent::UnformattedSmsPpUpdate => 0xd1,
            ToolkitEvent::FormattedSmsCb | ToolkitEvent::UnformattedSmsCb => 0xd2,
            ToolkitEvent::UnformattedUssd | ToolkitEvent::FormattedUssd => 0xd9,
            ToolkitEvent::CallControl => 0xd4,
            ToolkitEvent::MoSmsControl => 0xd5,
            ToolkitEvent::ApplicationDeselect
            | ToolkitEvent::ExternalFileUpdate
            | ToolkitEvent::RemoteFileUpdate => 0xd8, // intra-UICC event
            ToolkitEvent::TimerExpiration => 0xd7,
            _ => 0xd6,
        };
        self.deliver_toolkit_event(event, envelope.map(|list| (tag, list)), None, session)
    }

    /// Deliver the terminal's outer tag and share the posted response among subscribers.
    pub fn toolkit_envelope_event(
        &self,
        event: ToolkitEvent,
        tag: u8,
        payload: &[u8],
        response: Option<&mut Option<PostedEnvelope>>,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<(), u16>> {
        self.deliver_toolkit_event(event, Some((tag, payload)), response, session)
    }

    fn deliver_toolkit_event(
        &self,
        event: ToolkitEvent,
        envelope: Option<(u8, &[u8])>,
        response: Option<&mut Option<PostedEnvelope>>,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<(), u16>> {
        self.start_toolkit_event(event, envelope, response, false, session)
            .map(|result| result.map(|_| ()))
    }

    fn toolkit_session_matches(&self, session: AppletSession<'_>) -> bool {
        session.writable_files.is_none_or(|files| {
            files
                .applets()
                .get(self.current)
                .is_some_and(|app| core::ptr::eq(app, self))
        })
    }

    fn toolkit_environment<'a>(
        &'a self,
        session: AppletSession<'a>,
        statics: &'a StaticFields,
    ) -> AppletEnvironment<'a> {
        let mut environment = self.environment(session, statics);
        environment.selected_applet = session.basic_channel_applet;
        if let Some(selected) = session
            .basic_channel_applet
            .and_then(|index| environment.peer_applets.get(index))
        {
            environment.volatile_array_contexts |= selected.context_members;
        }
        let selected_here = session
            .basic_channel_applet
            .is_some_and(|id| self.context_member(id));
        environment.outside_selected_context = !selected_here;
        environment.file_view_selected_context = environment.context_active || selected_here;
        environment
    }

    /// Begin a callback. A returned command waits for a TERMINAL RESPONSE.
    pub fn start_toolkit_event(
        &self,
        event: ToolkitEvent,
        envelope: Option<(u8, &[u8])>,
        response: Option<&mut Option<PostedEnvelope>>,
        proactive_available: bool,
        session: AppletSession<'_>,
    ) -> Option<core::result::Result<Option<Vec<u8>>, u16>> {
        if self.suspended.borrow().is_some() {
            return Some(Err(0x9300));
        }
        if !self.toolkit_session_matches(session) {
            return Some(Err(0x6985));
        }
        let getter = self.package.toolkit_getter?;
        let index = self.toolkit_registry_index(event)?;
        if event == ToolkitEvent::ProactiveHandlerAvailable {
            if !proactive_available || session.terminal_profile.is_empty() {
                return None;
            }
            let objects = self.objects.borrow();
            let entry = &objects[index];
            let remaining = crate::jcvm::registry::subscriptions(entry) & !event.mask();
            crate::jcvm::registry::set_subscriptions(entry, remaining);
            self.dirty.set(true);
        }
        let statics = self.statics.access();
        let result = self.package.program.toolkit_event(
            crate::jcvm::ToolkitCallback {
                event,
                proactive_available,
                envelope,
                response,
            },
            getter,
            index,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            self.toolkit_environment(session, &statics),
        );
        Some(self.finish_toolkit_step(result, session))
    }

    pub fn toolkit_callback_suspended(&self) -> bool {
        self.suspended.borrow().is_some()
    }

    pub(super) fn validate_suci_owners(
        &self,
        owners: &mut alloc::collections::BTreeSet<[i16; 9]>,
    ) -> Result<()> {
        if let Some(package) = self.package.interfaces.suci_package {
            if !crate::jcvm::suci::identities(&self.objects.borrow(), package)
                .all(|id| owners.insert(id))
            {
                return Err(Error::Conflict);
            }
        }
        Ok(())
    }

    pub fn has_suci_calculator(&self, aid: &[u8]) -> core::result::Result<bool, u16> {
        let Some(package) = self.package.interfaces.suci_package else {
            return Ok(false);
        };
        let objects = self.objects.try_borrow().map_err(|_| 0x6985u16)?;
        Ok(crate::jcvm::suci::record(&objects, package, aid).is_some())
    }

    pub fn calculate_suci(
        &self,
        aid: &[u8],
        channel: u8,
        session: AppletSession<'_>,
    ) -> core::result::Result<Vec<u8>, u16> {
        if !self.content_state.get().selectable() || self.suspended.borrow().is_some() {
            return Err(0x6985);
        }
        let statics = self.statics.access();
        let mut environment = self.environment(session, &statics);
        // The USIM remains selected throughout GET IDENTITY on this channel.
        environment.selected_applet = None;
        environment.volatile_array_contexts = 0;
        environment.outside_selected_context = true;
        environment.file_view_selected_context = environment.context_active;
        let result = self.package.program.suci_callback(
            aid,
            channel,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        result
    }

    /// Pin the exact object registered by this instance until the report arrives.
    pub fn pending_location_listener(&self) -> Option<GeographicalLocationListener> {
        self.suspended.borrow().as_ref()?.location_listener(self)
    }

    pub fn deliver_location_report(
        &self,
        listener: GeographicalLocationListener,
        report: crate::geolocation::LocationReport<'_>,
        proactive_available: bool,
        session: AppletSession<'_>,
    ) -> core::result::Result<Option<Vec<u8>>, u16> {
        if !self.content_state.get().selectable()
            || !listener.belongs_to(self)
            || !self.toolkit_session_matches(session)
            || self.suspended.borrow().is_some()
        {
            return Err(0x6985);
        }
        let statics = self.statics.access();
        let result = self.package.program.location_callback(
            listener.receiver,
            report,
            proactive_available,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            self.toolkit_environment(session, &statics),
        );
        drop(listener.heap);
        self.finish_toolkit_step(result, session)
    }

    /// Continue immediately after send, with its result or a ToolkitException reason.
    pub fn resume_toolkit_event(
        &self,
        response: &[u8],
        general_result: core::result::Result<u8, u16>,
        session: AppletSession<'_>,
    ) -> core::result::Result<Option<Vec<u8>>, u16> {
        if !self.toolkit_session_matches(session) {
            return Err(0x6985);
        }
        let saved = self
            .suspended
            .borrow_mut()
            .take_if(|saved| !saved.has_pinned_peers() || session.writable_files.is_some())
            .ok_or(0x6985u16)?;
        let statics = self.statics.access();
        let result = self.package.program.resume_toolkit(
            *saved,
            (response, general_result),
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            self.toolkit_environment(session, &statics),
        );
        self.finish_toolkit_step(result, session)
    }

    fn finish_toolkit_step(
        &self,
        result: core::result::Result<crate::jcvm::ToolkitOutcome, u16>,
        session: AppletSession<'_>,
    ) -> core::result::Result<Option<Vec<u8>>, u16> {
        let result = result.map(|pending| {
            pending.map(|(command, continuation)| {
                self.suspended.replace(Some(Box::new(continuation)));
                command
            })
        });
        self.collect_after_entry(session);
        result
    }

    /// Reset or ending a CAT session abandons a callback awaiting the terminal.
    pub fn cancel_toolkit_event(&self) {
        if self.suspended.take().is_some() {
            self.collect_objects();
        }
    }

    pub fn supports_extended_length(&self) -> bool {
        self.package.extended_length
    }

    pub fn aid(&self) -> &[u8] {
        &self.aids[self.current]
    }

    fn uninstall(&self, channel: u8, session: AppletSession<'_>) -> Result<()> {
        let table = &self.package.interfaces;
        let Some(&method) = table
            .applet_event
            .and_then(|id| table.implementations.get(&(None, id))?.first())
        else {
            return Ok(());
        };
        let statics = self.statics.access();
        let mut environment = self.environment(session, &statics);
        environment.volatile_array_contexts = 0;
        let result = self.package.program.uninstall(
            method,
            channel,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        result.map_err(|_| Error::Conflict)
    }
    pub fn deselect(&self, channel: u8) {
        self.deselect_on_channel(channel, channel);
    }
    /// MANAGE CHANNEL may close an applet on a different channel from its caller.
    pub fn deselect_on_channel(&self, origin: u8, assigned: u8) {
        self.deselect_on_channel_with_transport(origin, assigned, ApduTransport::default());
    }
    pub fn deselect_on_channel_with_transport<'a>(
        &self,
        origin: u8,
        assigned: u8,
        transport: impl Into<AppletSession<'a>>,
    ) {
        self.deselect_callback(origin, assigned, transport.into(), false);
    }
    fn deselect_callback(
        &self,
        origin: u8,
        assigned: u8,
        session: AppletSession<'_>,
        reselecting: bool,
    ) {
        let statics = self.statics.access();
        let mut environment = self.environment(session, &statics);
        environment.reselecting = reselecting;
        self.package.program.deselect(
            origin,
            assigned,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        if !self.context_active(session) {
            self.clear_deselect_with_statics(&statics);
        }
    }
    /// Bind a GP personalization session to this exact installed instance.
    pub fn personalization_target(&self) -> Option<PersonalizationTarget> {
        self.package
            .process_data
            .map(|_| PersonalizationTarget(Shared::downgrade(&self.heap_pin)))
    }

    fn personalization_environment<'a>(
        &'a self,
        session: AppletSession<'a>,
        statics: &'a StaticFields,
    ) -> AppletEnvironment<'a> {
        let mut environment = self.environment(session, statics);
        environment.selected_applet = None;
        environment.volatile_array_contexts = 0;
        environment.outside_selected_context = true;
        environment.file_view_selected_context = environment.context_active;
        environment
    }

    /// Execute processData with the receiving Security Domain still selected.
    pub fn personalize(
        &self,
        raw: &[u8],
        channel: u8,
        session: AppletSession<'_>,
    ) -> core::result::Result<Vec<u8>, u16> {
        if self.is_locked()
            || self.suspended.borrow().is_some()
            || self.package.multi_callbacks.is_none() && self.context_active(session)
        {
            return Err(0x6985);
        }
        let callback = self.package.process_data.ok_or(0x6985u16)?;
        let statics = self.statics.access();
        let environment = self.personalization_environment(session, &statics);
        let result = self.package.program.personalize(
            callback,
            raw,
            channel,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        result
    }

    pub fn process(&self, raw: &[u8], selecting: bool) -> core::result::Result<Vec<u8>, u16> {
        self.process_with_transport(raw, selecting, ApduTransport::default())?
            .into_data()
    }
    pub fn process_with_transport<'a>(
        &self,
        raw: &[u8],
        selecting: bool,
        transport: impl Into<AppletSession<'a>>,
    ) -> core::result::Result<AppletResponse, u16> {
        self.process_command(raw, selecting, transport.into(), false)
    }
    /// Continue the suspended send, or inject NO_T0_GETRESPONSE on interruption.
    pub fn resume_t0(
        &self,
        event: T0ContinuationEvent,
        session: AppletSession<'_>,
    ) -> core::result::Result<AppletResponse, u16> {
        let saved = self.t0.take().ok_or(0x6f00u16)?;
        let statics = self.statics.access();
        let mut environment = self.environment(session, &statics);
        environment.t0 = Some(&self.t0);
        let result = self.package.program.resume_t0(
            *saved,
            event,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        result
    }

    fn process_command(
        &self,
        raw: &[u8],
        selecting: bool,
        session: AppletSession<'_>,
        reselecting: bool,
    ) -> core::result::Result<AppletResponse, u16> {
        let statics = self.statics.access();
        if selecting && !self.content_state.get().selectable() {
            return Err(0x6985);
        }
        let mut environment = self.environment(session, &statics);
        environment.reselecting = reselecting;
        environment.t0 = session.t0_tpdu.then_some(&self.t0);
        let result = self.package.program.run_with_select(
            raw,
            selecting,
            InstanceFields {
                slots: &self.fields,
                arrays: &mut self.execution_arrays(&statics).arrays,
                engines: &mut self.engines.borrow_mut(),
                objects: &mut self.objects.borrow_mut(),
                pins: &mut self.pins.borrow_mut(),
            },
            &self.dirty,
            environment,
        );
        self.collect_after_entry(session);
        if selecting && !self.context_active(session) && result.is_err() {
            self.clear_deselect_with_statics(&statics);
        }
        result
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

impl Applet {
    pub fn deselect_from(
        applets: &[Self],
        index: usize,
        origin: u8,
        assigned: u8,
        session: AppletSession<'_>,
        reselecting: bool,
    ) {
        if let Some(app) = applets.get(index) {
            app.deselect_callback(origin, assigned, session, reselecting);
            if !app.context_active(session) {
                for peer in applets {
                    if !core::ptr::eq(peer, app) && peer.shares_context(app) {
                        peer.clear_deselect_memory();
                    }
                }
            }
        }
    }

    pub fn select_from(
        applets: &[Self],
        previous: Option<usize>,
        target: usize,
        channel: u8,
        raw: &[u8],
        session: AppletSession<'_>,
    ) -> core::result::Result<AppletResponse, u16> {
        let app = applets.get(target).ok_or(0x6a82u16)?;
        let reselecting = previous == Some(target);
        if let Some(index) = previous {
            Self::deselect_from(applets, index, channel, channel, session, reselecting);
        }
        // Profile-only callers can select an instance without mounting writable
        // files. Its siblings still participate in the remote ID namespace.
        let other_ids = || {
            let mut ids = session
                .other_profile_rmi_ids
                .map_or_else(Vec::new, |ids| ids());
            for peer in applets {
                if !core::ptr::eq(peer, app) {
                    peer.append_remote_ids(&mut ids);
                }
            }
            ids
        };
        let session = AppletSession {
            other_profile_rmi_ids: if session.writable_files.is_none() {
                Some(&other_ids)
            } else {
                session.other_profile_rmi_ids
            },
            ..session
        };
        app.process_command(raw, true, session, reselecting)
    }
}

impl InstalledProfile {
    /// Run the outgoing applet's callback before closing its channel or selecting
    /// a replacement. All instances of an inactive package lose deselect memory.
    pub fn deselect_applet(
        &self,
        index: usize,
        origin: u8,
        assigned: u8,
        session: AppletSession<'_>,
        reselecting: bool,
    ) {
        Applet::deselect_from(&self.applets, index, origin, assigned, session, reselecting);
    }

    /// Replace the addressed channel's selection and deliver SELECT to the target.
    pub fn select_applet(
        &self,
        previous: Option<usize>,
        target: usize,
        channel: u8,
        raw: &[u8],
        session: AppletSession<'_>,
    ) -> core::result::Result<AppletResponse, u16> {
        Applet::select_from(&self.applets, previous, target, channel, raw, session)
    }

    /// Canonical load/instance records in commit order since the last host sync.
    pub fn pending_gp_records(&self) -> &[Vec<u8>] {
        &self.pending_gp
    }

    /// Canonical load-record prefixes to remove before committing new records.
    pub fn removed_gp_records(&self) -> &[Vec<u8>] {
        &self.removed_gp
    }

    pub fn dynamic_load_size(&self, aid: &[u8]) -> Option<u32> {
        self.dynamic_loads.get(aid).map(|record| record.size)
    }

    pub(super) fn remove_gp_record(&mut self, prefix: Vec<u8>) {
        if let Some(index) = self.pending_gp.iter().rposition(|r| r.starts_with(&prefix)) {
            self.pending_gp.remove(index);
        } else {
            self.removed_gp.push(prefix);
        }
    }

    // Each SD owns at most one D9 marker. All markers use short, definite lengths.
    fn restriction_marker(fields: &[u8]) -> Result<Option<(&[u8], u8)>> {
        if fields.first() != Some(&crate::security_domain::RESTRICT_DOMAIN_RECORD) {
            return Ok(None);
        }
        let [_, length, body @ ..] = fields else {
            return Err(Error::Encoding);
        };
        let (&bits, aid) = body.split_last().ok_or(Error::Encoding)?;
        if usize::from(*length) != body.len() || !(5..=16).contains(&aid.len()) || bits & 0x80 != 0
        {
            return Err(Error::Encoding);
        }
        Ok(Some((aid, bits)))
    }

    /// Net NVM charge when committing an online GP registry record.
    pub fn gp_record_size_change(&self, fields: &[u8]) -> Result<i32> {
        let length = i32::try_from(fields.len()).map_err(|_| Error::Limit)?;
        if let Some((aid, objects)) = Self::domain_record(fields)? {
            let previous = self
                .domain_objects
                .get(aid)
                .map_or(0, |v| 2 + aid.len() + v.len());
            let next = if objects.is_empty() { 0 } else { length };
            return Ok(next - i32::try_from(previous).map_err(|_| Error::Limit)?);
        }
        Ok(match Self::restriction_marker(fields)? {
            Some((aid, next)) => {
                length * (i32::from(next != 0) - i32::from(self.domain_restrictions(aid) != 0))
            }
            None => length,
        })
    }

    pub fn apply_gp_record(&mut self, fields: &[u8], transport: ApduTransport) -> Result<()> {
        self.apply_gp_record_with_clock(fields, transport, None)
    }

    /// Commit the two ordinary journal entries together. A failed constructor
    /// restores its own effects, leaving only the uncommitted load to discard.
    pub fn apply_gp_load_install(
        &mut self,
        load: &[u8],
        instance: &[u8],
        session: AppletSession<'_>,
    ) -> Result<()> {
        let mut load_fields = load;
        let mut load_body = required(&mut load_fields, 0xa1)?;
        let package = required(&mut load_body, 0x4f)?;
        let mut instance_fields = instance;
        let mut apps = required(&mut instance_fields, 0xa2)?;
        let mut fields = required(&mut apps, 0x30)?;
        if !apps.is_empty() || required(&mut fields, 0x4f)? != package {
            return Err(Error::Conflict);
        }
        self.apply_gp_record_with_session(load, session)?;
        if let Err(error) = self.apply_gp_record_with_session(instance, session) {
            self.packages.pop();
            self.dynamic_loads.remove(package);
            self.pending_gp.pop();
            return Err(error);
        }
        Ok(())
    }

    pub fn apply_gp_record_with_clock(
        &mut self,
        fields: &[u8],
        transport: ApduTransport,
        clock: Option<CardClock>,
    ) -> Result<()> {
        self.apply_gp_record_with_session(
            fields,
            AppletSession {
                clock,
                ..transport.into()
            },
        )
    }

    pub fn apply_gp_record_with_session(
        &mut self,
        fields: &[u8],
        session: AppletSession<'_>,
    ) -> Result<()> {
        if let Some((aid, objects)) = Self::domain_record(fields)? {
            let replace = self.domain_objects.contains_key(aid);
            self.restore_domain_objects(aid, objects)?;
            if replace {
                self.remove_gp_record(fields[..2 + aid.len()].into());
            }
            if !objects.is_empty() {
                self.pending_gp.push(fields.into());
            }
            return Ok(());
        }
        let marker = Self::restriction_marker(fields)?
            .map(|(aid, next)| (self.domain_restrictions(aid), next));
        self.manage_content(
            fields,
            crate::Installation {
                grants: None,
                parameter_dap: DapPolicy::ProfilePackage,
                session,
                entropy: self.entropy,
                mode: InstallMode::Live,
            },
        )?;
        if let Some((old, next)) = marker {
            if old != 0 {
                self.remove_gp_record(fields[..fields.len() - 1].to_vec());
            }
            if next == 0 {
                return Ok(());
            }
        }
        self.pending_gp.push(fields.into());
        Ok(())
    }

    pub(super) fn install_registry_metadata<'a>(
        &self,
        mut data: &'a [u8],
    ) -> Result<(Option<&'a [u8]>, Option<u8>)> {
        let provider = if data.first() == Some(&0x5f) {
            let id = required(&mut data, 0x5f20)?;
            if id.is_empty() {
                return Err(Error::Encoding);
            }
            Some(id)
        } else {
            None
        };
        let channel = if data.is_empty() {
            None
        } else {
            let [parameter @ 0x41..=0x53] = required(&mut data, 0xcf)? else {
                return Err(Error::Encoding);
            };
            let channel = parameter & 0x1f;
            if !self.implicit_channel_available(channel) {
                return Err(Error::Conflict);
            }
            Some(channel)
        };
        if !data.is_empty() {
            return Err(Error::Encoding);
        }
        Ok((provider, channel))
    }

    fn restore_extradition(
        &mut self,
        kind: u16,
        record: &[u8],
        mut fields: &[u8],
        source: Option<&[u8]>,
    ) -> Result<()> {
        let id = required(&mut fields, 0x4f)?;
        let destination = required(&mut fields, 0x4f)?;
        let channel = if kind == u16::from(crate::security_domain::EXTRADITE_CHANNEL_RECORD) {
            let (None, Some(channel)) = self.install_registry_metadata(fields)? else {
                return Err(Error::Encoding);
            };
            Some(channel)
        } else if fields.is_empty() {
            None
        } else {
            return Err(Error::Encoding);
        };
        let file = kind == u16::from(crate::security_domain::EXTRADITE_LOAD_RECORD);
        let index = {
            let mut domains = self.security_domains();
            let issuer = domains.next().ok_or(Error::Conflict)?.aid;
            let target = domains
                .find(|domain| domain.aid == destination)
                .ok_or(Error::Conflict)?;
            let expected_owner = source.unwrap_or_else(|| target.parent.unwrap_or(issuer));
            if expected_owner == destination {
                return Err(Error::Conflict);
            }
            if file {
                if target.privileges[0] & 0x40 != 0 {
                    return Err(Error::Conflict);
                }
                self.packages.iter().position(|p| {
                    p.aid == id && p.security_domain.as_deref().unwrap_or(issuer) == expected_owner
                })
            } else {
                self.applets.iter().position(|app| {
                    app.aid() == id && app.security_domain().unwrap_or(issuer) == expected_owner
                })
            }
            .ok_or(Error::Conflict)?
        };
        if file {
            let package = &mut self.packages[index];
            package.security_domain = Some(destination.into());
            package.extraditions.push(record.into());
        } else {
            let account = self.domain_memory.java_grant(
                Some(destination),
                crate::security_domain::registry(&self.provisioning, &self.registry_states),
            )?;
            let next = AppletGrant::new(account);
            let app = &mut self.applets[index];
            let previous = app.grant.charged.get();
            app.grant.settle(LoadMemory::ZERO)?;
            if let Err(err) = next.settle(app.allocated_or_reserved_memory()) {
                app.grant.settle(previous)?;
                return Err(err);
            }
            app.grant = next;
            app.security_domain = Some(destination.into());
            self.record_instance_change(id, record, channel);
        }
        Ok(())
    }

    fn install_native_domain(
        &mut self,
        fields: &[u8],
        provider: Option<&[u8]>,
        pool: Option<crate::security_domain::LoadMemory>,
        created_in_scp11c: bool,
    ) -> Result<()> {
        let domain = crate::security_domain::SecurityDomain::parse(fields)?;
        let issuer = self.security_domains().next().ok_or(Error::Conflict)?;
        // The issuer owns the native implementation. A new domain starts without keys.
        if domain.package != issuer.package
            || domain.module != issuer.module
            || domain.parent != Some(issuer.aid)
            || !matches!(domain.life_cycle, 3 | 7)
            || !matches!(
                domain.privileges,
                [0x80 | 0x84] | [0x80 | 0x84, 0 | 0x80, 0]
            )
        {
            return Err(Error::Unsupported);
        }
        if domain.has_card_reset_privilege()
            && (domain.life_cycle != 7 || !self.can_grant_card_reset())
        {
            return Err(Error::Conflict);
        }
        let implicit_reset =
            domain.has_card_reset_privilege() && domain.implicit_parameter()?.is_none();
        if domain.aid == ARA_M_AID
            || self.has_aid(domain.aid)
            || self
                .security_domains()
                .any(|s| [s.aid, s.package].contains(&domain.aid))
            || self.rfm_instances().any(|r| r.aid == domain.aid)
            || self.applets.iter().any(|a| a.aid() == domain.aid)
            || self.load_files().any(|f| f.aid == domain.aid)
        {
            return Err(Error::Conflict);
        }
        let mut pe = fields;
        required(&mut pe, 0xa1)?;
        if !pe.is_empty() {
            return Err(Error::Encoding);
        }
        domain.for_each_supported_protocol(|_, _| ())?;
        let mut options = domain.instance_options;
        if options.first() == Some(&0xef) {
            required(&mut options, 0xef)?;
        }
        uicc_parameters(
            options,
            domain.aid,
            DapPolicy::Online(issuer.parameter_dap_key()?),
            true,
        )?;
        for tar in domain.ram_parameters()?.1 {
            for existing in self.security_domains() {
                if existing.ram_minimum(*tar)?.is_some() {
                    return Err(Error::Conflict);
                }
            }
            if self
                .rfm_instances()
                .any(|r| r.target_addresses().any(|t| t == *tar))
                || self
                    .applets
                    .iter()
                    .any(|a| a.toolkit_addresses().contains(tar))
            {
                return Err(Error::Conflict);
            }
        }
        // Runtime native objects share the PE registry and its lifecycle overrides.
        // Allocate from the high end, checking sparse provisioned identifiers too.
        let used: alloc::collections::BTreeSet<_> =
            self.provisioning.iter().map(|p| p.identification).collect();
        let identification = (0..=u16::MAX)
            .rev()
            .find(|id| !used.contains(id) && self.ara_element != Some(*id))
            .ok_or(Error::Limit)?;
        self.record_domain_grant(
            &domain,
            fields.len(),
            crate::domain_memory::DomainParameterMode::Install,
            pool,
        )?;
        self.dynamic_domains
            .insert(identification, created_in_scp11c);
        self.provisioning.push(crate::ProvisioningRecord {
            scope: Vec::new(),
            tag: 0xa6,
            identification,
            mandated: true,
            encoded_fields: fields.into(),
            fields_offset: 0,
            assigned_ssd_privileges: None,
            assigned_sd_provider: provider.map(Vec::from),
        });
        if domain.has_card_reset_privilege() {
            self.transfer_reset_from_issuer(domain.aid, implicit_reset);
        }
        Ok(())
    }

    pub(super) fn manage_content(
        &mut self,
        fields: &[u8],
        installation: crate::Installation<'_>,
    ) -> Result<()> {
        // Accept exactly one registry mutation. Validate the shape before running
        // an installer, so a trailing instance cannot invalidate a committed one.
        let mut tail = fields;
        let (kind, mut body) = crate::take(&mut tail)?;
        let mutation = &fields[..fields.len() - tail.len()];
        // GP records may carry registry metadata after the SAIP mutation.
        let domain_reset = kind == u16::from(crate::security_domain::SELECT_DOMAIN_RECORD)
            && take_reset_grant(&mut tail)?;
        if domain_reset && !self.can_grant_card_reset() {
            return Err(Error::Conflict);
        }
        let (provider, channel) = self.install_registry_metadata(tail)?;
        let created_in_scp11c =
            kind == u16::from(crate::security_domain::SCP11C_INSTALL_DOMAIN_RECORD);
        let install_domain =
            created_in_scp11c || kind == u16::from(crate::security_domain::INSTALL_DOMAIN_RECORD);
        let sd_with_provider =
            install_domain || kind == u16::from(crate::security_domain::SELECT_DOMAIN_RECORD);
        if provider.is_some() && !matches!(kind, 0xa1 | 0xa2) && !sd_with_provider
            || channel.is_some() && kind != 0xa2
        {
            return Err(Error::Encoding);
        }
        if install_domain || kind == u16::from(crate::security_domain::RESIZE_DOMAIN_GRANT_RECORD) {
            let available = installation
                .session
                .instance_memory
                .map(|n| {
                    n.saturating_add(self.domain_memory_reservation())
                        .checked_sub(self.applet_memory_charge())?
                        .checked_sub(crate::security_domain::LoadMemory {
                            nonvolatile: self.file_tree().file_growth(),
                            volatile: 0,
                        })
                })
                .transpose()?;
            return if install_domain {
                self.install_native_domain(body, provider, available, created_in_scp11c)
            } else {
                self.resize_domain_grant(body, available)
            };
        }
        if kind == u16::from(crate::security_domain::CUMULATIVE_DOMAIN_RECORD) {
            return self.remove_hierarchy_domain(body);
        }
        if kind == u16::from(crate::security_domain::CUMULATIVE_LOAD_RECORD) {
            return self.retire_hierarchy_load(body, false);
        }
        if kind == u16::from(crate::security_domain::ROLLBACK_DOMAIN_RECORD) {
            return self.remove_pending_domain(body);
        }
        if kind == u16::from(crate::security_domain::DELETE_DOMAIN_RECORD) {
            return self.remove_native_domain(body);
        }
        if kind == u16::from(crate::security_domain::SELECT_DOMAIN_RECORD) {
            let index = self
                .provisioning
                .iter()
                .position(|record| {
                    record.tag == 0xa6
                        && crate::security_domain::SecurityDomain::parse(&record.encoded_fields)
                            .is_ok_and(|sd| sd.aid == body)
                })
                .ok_or(Error::Conflict)?;
            let existing = &self.provisioning[index];
            let inherited =
                crate::security_domain::SecurityDomain::parse(&existing.encoded_fields)?.provider;
            if provider
                .zip(existing.assigned_sd_provider.as_deref().or(inherited))
                .is_some_and(|(new, old)| new != old)
            {
                return Err(Error::Conflict);
            }
            self.update_domain_state(body, crate::security_domain::SELECT_DOMAIN_RECORD)?;
            if domain_reset {
                self.set_domain_reset(body, true);
                self.transfer_reset_from_issuer(body, true);
            }
            if let Some(provider) = provider {
                self.provisioning[index].assigned_sd_provider = Some(provider.into());
            }
            return Ok(());
        }
        if kind == u16::from(crate::security_domain::IMPLICIT_CHANNEL_RECORD) {
            let (&channel, aid) = body.split_first().ok_or(Error::Encoding)?;
            if aid.is_empty() && !installation.mode.is_live() {
                if !(1..=19).contains(&channel) || !self.implicit_channel_available(channel) {
                    return Err(Error::Conflict);
                }
                let issuer = self
                    .security_domains()
                    .next()
                    .ok_or(Error::Conflict)?
                    .aid
                    .to_vec();
                self.implicit_apps.channels.insert(channel, issuer);
                return Ok(());
            }
            if !(1..=19).contains(&channel) || !(5..=16).contains(&aid.len()) {
                return Err(Error::Encoding);
            }
            if !self.implicit_channel_available(channel)
                || !(self.applets.iter().any(|app| app.aid() == aid)
                    || self.security_domains().any(|domain| domain.aid == aid)
                    || self.native_application_state(aid).is_some())
            {
                return Err(Error::Conflict);
            }
            if self.rfm_instances().any(|rfm| rfm.aid == aid) {
                return self.record_rfm_change(aid, fields, Some(channel), None);
            }
            self.record_instance_change(aid, fields, Some(channel));
            return Ok(());
        }
        if kind == u16::from(crate::security_domain::EXTRADITE_RFM_RECORD) {
            return self.restore_rfm_transfer(body, fields);
        }
        if kind == u16::from(crate::security_domain::RESTRICT_OPEN_RECORD) {
            let [bits] = body else {
                return Err(Error::Encoding);
            };
            if *bits == 0 || bits & 0x80 != 0 || bits & self.open_restrictions() != 0 {
                return Err(Error::Conflict);
            }
            self.additional_open_restrictions |= bits;
            return Ok(());
        }
        if let Some((aid, bits)) = Self::restriction_marker(fields)? {
            if self.domain_restrictions(aid) == bits
                || !self.security_domains().any(|d| d.aid == aid)
            {
                return Err(Error::Conflict);
            }
            if bits == 0 {
                self.domain_restrictions.remove(aid);
            } else {
                self.domain_restrictions.insert(aid.into(), bits);
            }
            return Ok(());
        }
        let from_record = kind == u16::from(crate::security_domain::EXTRADITE_FROM_RECORD);
        let (operation, transfer, source) = if from_record {
            let source = required(&mut body, 0x4f)?;
            let (nested, transfer) = crate::take(&mut body)?;
            if !body.is_empty() {
                return Err(Error::Encoding);
            }
            (nested, transfer, Some(source))
        } else {
            (kind, body, None)
        };
        if matches!(
            u8::try_from(operation),
            Ok(crate::security_domain::EXTRADITE_APPLET_RECORD
                | crate::security_domain::EXTRADITE_LOAD_RECORD
                | crate::security_domain::EXTRADITE_CHANNEL_RECORD)
        ) {
            self.restore_extradition(operation, fields, transfer, source)?;
            return Ok(());
        }
        if from_record {
            return Err(Error::Encoding);
        }
        if kind == u16::from(crate::security_domain::MAKE_SELECTABLE_RECORD) {
            let aid = required(&mut body, 0x4f)?;
            let reset = take_reset_grant(&mut body)?;
            if reset && !self.can_grant_card_reset() {
                return Err(Error::Conflict);
            }
            let (provider, channel) = self.install_registry_metadata(body)?;
            if !reset && provider.is_none() && channel.is_none() {
                return Err(Error::Encoding);
            }
            let app = self
                .applets
                .iter_mut()
                .find(|app| app.aid() == aid)
                .ok_or(Error::Conflict)?;
            // The snapshot restored after replay holds the latest lifecycle.
            if installation.mode.is_live() && !app.make_selectable() {
                return Err(Error::Conflict);
            }
            if let Some(provider) = provider {
                app.provider = Some(provider.into());
            }
            if reset {
                app.card_reset = true;
                self.transfer_reset_from_issuer(aid, channel.is_none());
            }
            self.record_instance_change(aid, fields, channel);
            return Ok(());
        }
        if let Ok(
            operation @ (crate::security_domain::PERSONALIZE_RECORD
            | crate::security_domain::LOCK_RECORD),
        ) = u8::try_from(kind)
        {
            return self.update_domain_state(body, operation);
        }
        let aid = match kind {
            0xa1 => required(&mut body, 0x4f)?,
            0xa2 => gp_instance_aid(body)?,
            _ => return Err(Error::Unsupported),
        };
        if aid == ARA_M_AID
            || self.has_aid(aid)
            || self.rfm_instances().any(|instance| instance.aid == aid)
            || self.security_domains().any(|sd| sd.aid == aid)
            || self.packages.iter().any(|package| package.aid == aid)
            || self.applets.iter().any(|app| app.aid() == aid)
        {
            return Err(Error::Conflict);
        }
        let load_record = if kind == 0xa1 {
            Some(crate::DynamicLoad {
                size: u32::try_from(fields.len()).map_err(|_| Error::Limit)?,
                prefix: mutation[..mutation.len() - body.len()].into(),
                provider: provider.map(Vec::from),
            })
        } else {
            None
        };
        // Only live GP INSTALL commands require parameter verification. Restoring
        // a committed record never enters its constructor or grants new rights.
        let parameter_dap = if kind == 0xa2 && installation.mode.is_live() {
            let mno = self.provisioning.iter().find(|p| p.tag == 0xa6);
            let key = mno
                .map(|p| {
                    crate::security_domain::SecurityDomain::parse(&p.encoded_fields)?
                        .parameter_dap_key()
                })
                .transpose()?
                .flatten();
            DapPolicy::Online(key)
        } else {
            DapPolicy::ProfilePackage
        };
        let installation = crate::Installation {
            parameter_dap,
            grants: Some(&self.domain_memory),
            ..installation
        };
        let storage = crate::AppletFiles::new(
            &mut self.files,
            &mut self.directories,
            &self.provisioning,
            self.iccid,
        );
        let previous_history = installation
            .session
            .cold_atr_history
            .map(|history| (history, history.borrow().clone()));
        storage
            .installing(&mut self.applets, |files, peers| {
                install(
                    mutation,
                    true,
                    installation.with_files(files),
                    crate::security_domain::registry(&self.provisioning, &self.registry_states),
                    &mut self.packages,
                    peers,
                    None,
                )
            })
            .inspect_err(|_| {
                if let Some((history, previous)) = previous_history {
                    history.replace(previous);
                }
            })?;
        if let Some(record) = load_record {
            self.dynamic_loads.insert(aid.into(), record);
        } else {
            Applet::finish_registry(&mut self.applets);
            let applet = self.applets.last_mut().ok_or(Error::Encoding)?;
            applet.provider = provider.map(Vec::from);
            if installation.mode.is_live() {
                applet.dirty.set(true);
            }
            if applet.card_reset {
                self.transfer_reset_from_issuer(aid, channel.is_none());
            }
            self.record_instance_change(aid, fields, channel);
        }
        Ok(())
    }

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

    pub fn clear_modified_package_fields(&self) {
        for p in &self.packages {
            if let Some(image) = &p.exports().scalar_fields {
                image.statics.access().dirty.set(false);
            }
        }
        for (_, statics) in self.package_static_images() {
            statics.access().dirty.set(false);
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

/// TCA §8.7.3 places the optional control reference template last.
pub(super) fn split_profile_provider(fields: &[u8]) -> Result<(&[u8], Option<&[u8]>)> {
    let mut rest = fields;
    while !rest.is_empty() {
        let prefix = fields.len() - rest.len();
        let (tag, mut value) = crate::take(&mut rest)?;
        if tag == 0xb0 {
            let provider = required(&mut value, 0x5f20)?;
            if provider.is_empty() || !value.is_empty() || !rest.is_empty() {
                return Err(Error::Encoding);
            }
            return Ok((&fields[..prefix], Some(provider)));
        }
    }
    Ok((fields, None))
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

/// Check every declared state before linking code or skipping optional instances.
/// TCA §8.7.3 applies GP table 11-4 to PE-Application.
pub(super) fn validate_profile_states(
    mut fields: &[u8],
    position: &mut crate::PePosition,
    version: crate::PackageVersion,
) -> Result<()> {
    if fields.first() == Some(&0xa1) {
        required(&mut fields, 0xa1)?;
    }
    if fields.first() == Some(&0xa2) {
        let mut instances = required(&mut fields, 0xa2)?;
        while !instances.is_empty() {
            let mut instance = required(&mut instances, 0x30)?;
            while !instance.is_empty() {
                let (tag, value) = crate::take(&mut instance)?;
                if tag == 0xb0 && version == crate::PackageVersion::V2 {
                    position.mark(value);
                    return Err(Error::Unsupported);
                }
                if tag == 0x83 {
                    let [state] = value else {
                        return Err(Error::Encoding);
                    };
                    if ContentState::parse(*state).is_none() {
                        position.mark(value);
                        return Err(Error::Conflict);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Identify every non-native class named by a processData field before running
/// the first instance's constructor. A missing callback discards the entire PE.
pub(super) fn has_personalization(
    mut fields: &[u8],
    matches_class: impl Fn(&[u8], &[u8]) -> bool,
) -> Result<bool> {
    if fields.first() == Some(&0xa1) {
        required(&mut fields, 0xa1)?;
    }
    if !fields.is_empty() {
        let mut instances = required(&mut fields, 0xa2)?;
        while !instances.is_empty() {
            let mut instance = required(&mut instances, 0x30)?;
            let package = required(&mut instance, 0x4f)?;
            let class = required(&mut instance, 0x4f)?;
            let aid = required(&mut instance, 0x4f)?;
            if package == &ARA_M_AID[..8] && class == ARA_M_AID && aid == ARA_M_AID {
                continue;
            }
            while !instance.is_empty() {
                if crate::take(&mut instance)?.0 == 0x30 && matches_class(package, class) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

pub(super) fn install<'sd>(
    mut fields: &[u8],
    mandated: bool,
    installation: crate::Installation<'_>,
    domains: impl Iterator<Item = crate::security_domain::SecurityDomain<'sd>> + Clone,
    packages: &mut Vec<LoadPackage>,
    applets: &mut Vec<Applet>,
    mut implicit_apps: Option<&mut crate::security_domain::ImplicitApplications>,
) -> Result<Option<InstalledAra>> {
    validate_fields(fields, 0)?;
    let original_fields = fields;
    let original_packages = packages.len();
    if fields.first() == Some(&0xa1) {
        let mut block = required(&mut fields, 0xa1)?;
        let expected = required(&mut block, 0x4f)?;
        let owner = association(&mut block, domains.clone(), false)?;
        // TCA §8.7.2 orders the three optional load limits.
        let limits = block;
        for tag in [0xc6, 0xc7, 0xc8] {
            if block.first() == Some(&tag) {
                required(&mut block, tag.into())?;
            }
        }
        if installation.mode.is_profile() {
            let memory = match installation.mode {
                InstallMode::AdmitProfile(Some(memory)) => memory,
                _ => crate::security_domain::LoadMemory {
                    nonvolatile: u32::MAX,
                    volatile: u32::MAX,
                },
            };
            memory.check(&limits[..limits.len() - block.len()])?;
        }
        let hash = (block.first() == Some(&0xc1))
            .then(|| required(&mut block, 0xc1))
            .transpose()?;
        if !block.is_empty() && block.first() != Some(&0xc4) {
            return Err(Error::Unsupported);
        }
        let raw = required(&mut block, 0xc4)?;
        if !block.is_empty() {
            return Err(Error::Encoding);
        }
        if installation.mode.is_profile()
            && hash.is_some_and(|digest| !crate::security_domain::load_hash_matches(digest, raw))
        {
            return Err(Error::Conflict);
        }
        let retired = packages
            .iter()
            .filter(|p| p.logically_deleted)
            .map(|p| p.aid.as_slice())
            .collect::<alloc::collections::BTreeSet<_>>();
        if !retired.is_empty() {
            crate::cap::check_import_access(raw, &retired)?;
        }
        match PackageCode::link(raw, packages) {
            Ok((aid, version, code)) => {
                if aid != expected || packages.iter().any(|p| p.aid == expected) {
                    return Err(Error::Conflict);
                }
                // GP §6.5.1.1 also reserves the AIDs of native Profile applications.
                if installation.mode.is_profile()
                    && (aid == ARA_M_AID
                        || domains.clone().any(|sd| sd.aid == aid)
                        || installation.session.writable_files.is_some_and(|files| {
                            let storage = files.borrow_files();
                            let tree = files.view(&storage);
                            tree.adf(&aid).is_some()
                                || tree.provisioning().iter().any(|record| {
                                    record.rfm_instance().is_some_and(|rfm| rfm.aid == aid)
                                })
                        }))
                {
                    return Err(Error::DuplicateApplication);
                }
                // JCVM §4.2.2 assigns distinct AIDs to packages and applets.
                if applets.iter().any(|app| app.aid() == aid)
                    || packages.iter().any(|p| {
                        p.module_aids.contains(&aid)
                            || code
                                .modules()
                                .iter()
                                .any(|m| p.aid == m.class || p.module_aids.contains(&m.class))
                    })
                {
                    return Err(Error::Conflict);
                }
                if packages.len() >= MAX_PROFILE_PACKAGES {
                    return Err(Error::Limit);
                }
                packages.push(LoadPackage {
                    aid,
                    version,
                    security_domain: owner.map(Vec::from),
                    logically_deleted: false,
                    extraditions: Vec::new(),
                    module_aids: code.modules().iter().map(|m| m.class.clone()).collect(),
                    code,
                    statics: Default::default(),
                });
            }
            Err(Error::Unsupported) if !mandated => (),
            Err(e) => return Err(e),
        }
        if fields.is_empty() {
            return Ok(None);
        }
    }
    if has_personalization(original_fields, |package, class| {
        !packages.iter().any(|p| {
            p.aid == package
                && p.code
                    .modules()
                    .iter()
                    .any(|m| m.class == class && m.process_data.is_some())
        })
    })? {
        packages.truncate(original_packages);
        return Err(Error::RequiredRuntime);
    }
    let mut instances = required(&mut fields, 0xa2)?;
    if !fields.is_empty() || instances.is_empty() {
        return Err(Error::Encoding);
    }
    let mut result = None;
    while !instances.is_empty() {
        let mut instance = required(&mut instances, 0x30)?;
        let package = required(&mut instance, 0x4f)?;
        let class = required(&mut instance, 0x4f)?;
        let aid = required(&mut instance, 0x4f)?;
        if installation.mode.is_profile()
            && instance.first() != Some(&0x4f)
            && domains.clone().next().is_some_and(|sd| sd.life_cycle != 15)
        {
            return Err(Error::DomainNotPersonalized);
        }
        let (mut instance, provider) = if installation.mode.is_profile() {
            split_profile_provider(instance)?
        } else {
            (instance, None)
        };
        if package != &ARA_M_AID[..8] || class != ARA_M_AID || aid != ARA_M_AID {
            if let Some((linked, statics)) = packages
                .iter()
                .find(|p| !p.logically_deleted && p.aid == package)
                .and_then(|p| {
                    Some((
                        p.code.modules().iter().find(|m| m.class == class)?,
                        &p.statics,
                    ))
                })
            {
                if !(5..=16).contains(&aid.len())
                    || applets.iter().any(|a| a.aid() == aid)
                    || packages.iter().any(|p| p.aid == aid)
                {
                    return Err(Error::Conflict);
                }
                let owner = association(&mut instance, domains.clone(), true)?;
                let privileges = if instance.first() == Some(&0x82) {
                    required(&mut instance, 0x82)?
                } else {
                    &[]
                };
                let reset = implicit_apps.is_none() && matches!(privileges, [4] | [4, 0 | 1, 0]);
                let global = matches!(privileges, [0 | 4, 1, 0]);
                let plain_instance = matches!(privileges, [0] | [0, 0 | 1, 0]) || reset;
                let state = if instance.first() == Some(&0x83) {
                    let [state] = required(&mut instance, 0x83)? else {
                        return Err(Error::Encoding);
                    };
                    *state
                } else {
                    7
                };
                if reset
                    && (state != 7
                        || !domains
                            .clone()
                            .next()
                            .is_some_and(|sd| sd.has_card_reset_privilege()))
                {
                    return Err(Error::Conflict);
                }
                if let Some(content_state) = ContentState::parse(state)
                    .filter(|_| plain_instance && instance.first() == Some(&0xc9))
                {
                    let params = required(&mut instance, 0xc9)?;
                    if params.len() > 127 {
                        if mandated {
                            return Err(Error::Unsupported);
                        }
                        continue;
                    }
                    let policy = installation.parameter_dap;
                    let dynamic = matches!(installation.parameter_dap, DapPolicy::Online(_))
                        || matches!(installation.mode, InstallMode::ReplayRecord);
                    let system = if implicit_apps.is_some() || dynamic {
                        match crate::security_domain::ApplicationSystemParameters::take(
                            &mut instance,
                        ) {
                            Err(Error::Unsupported) if !mandated => continue,
                            result => result?,
                        }
                    } else {
                        None
                    };
                    let declared = system.as_ref().and_then(|s| s.global_services);
                    if declared.is_some() && !global {
                        return Err(Error::Conflict);
                    }
                    let service_directory: Shared<ServiceDirectory> = applets
                        .iter()
                        .map(|app| app.service_directory[app.current].clone())
                        .chain(core::iter::once(global.then(|| {
                            Shared::new(GlobalServices {
                                declared: declared
                                    .unwrap_or_default()
                                    .iter()
                                    .copied()
                                    .map(u16::from_be_bytes)
                                    .collect(),
                                unique: Default::default(),
                            })
                        })))
                        .collect();
                    let quota = system.as_ref().map(|s| s.quota).unwrap_or_default();
                    let channel = system
                        .as_ref()
                        .and_then(|s| s.implicit)
                        .map(crate::security_domain::contact_implicit_channel)
                        .transpose();
                    let channel = match channel {
                        Err(Error::Unsupported) if !mandated => continue,
                        result => result?.flatten(),
                    };
                    let sim = system.as_ref().and_then(|s| s.sim);
                    let mut uicc = instance;
                    let mut process_data = None;
                    {
                        if instance.first() == Some(&0xea) {
                            required(&mut instance, 0xea)?;
                        }
                        uicc = &uicc[..uicc.len() - instance.len()];
                        if instance.first() == Some(&0x30) {
                            let data = required(&mut instance, 0x30)?;
                            if data.is_empty() {
                                return Err(Error::Encoding);
                            }
                            process_data = Some(data);
                        }
                        if !instance.is_empty() {
                            if mandated {
                                return Err(Error::Unsupported);
                            }
                            continue;
                        }
                    }
                    let parameters = match sim {
                        Some(_)
                            if !uicc.is_empty() || matches!(policy, DapPolicy::Online(Some(_))) =>
                        {
                            Err(Error::Encoding)
                        }
                        Some(params) => sim_parameters(params, true)
                            .map(|(toolkit, access)| (Some(toolkit), access)),
                        None => uicc_parameters(uicc, aid, policy, true),
                    };
                    let (mut toolkit, file_access) = match parameters {
                        Err(Error::Unsupported) if !mandated => continue,
                        result => result?,
                    };
                    if let Some(config) = toolkit.as_mut().filter(|config| config.priority == 0) {
                        if !installation.mode.is_profile() {
                            return Err(Error::Encoding);
                        }
                        // ETSI TS 102 226 §8.2.1.3.2.6 reserves 00. For SAIP
                        // compatibility Vesta schedules it at 01 (highest), both
                        // on installation and on relink. Only the effective
                        // priority changes; EA/80 retains its original bytes.
                        config.priority = 1;
                    }
                    if linked.interfaces.sim_view_class.is_some() && sim.is_none() {
                        return Err(Error::Encoding);
                    }
                    if let Some(config) = &toolkit {
                        config.routing.validate_targets(
                            applets,
                            installation.session.writable_files,
                            domains.clone(),
                        )?;
                    }
                    // TS 102 226 §8.2.1.3.2 requires the parameters of the
                    // Toolkit API used by the instance (SIM CA or UICC EA/80).
                    if (linked.toolkit_getter.is_some()
                        || linked
                            .interfaces
                            .toolkit_interface
                            .is_some_and(|interface| {
                                linked
                                    .interfaces
                                    .implementations
                                    .contains_key(&(None, interface))
                            }))
                        && (toolkit.is_none()
                            || sim.is_some() != linked.interfaces.toolkit_package.is_none())
                    {
                        return Err(Error::Encoding);
                    }
                    if applets.len() >= MAX_APPLETS {
                        return Err(Error::Limit);
                    }
                    let exclusive_events = crate::toolkit_identifiers::ExclusiveEvents::new(
                        applets.first().map(|app| &app.exclusive_events),
                        2,
                    );
                    let timers = crate::toolkit_identifiers::Timers::new(
                        applets.first().map(|app| &app.timers),
                        toolkit.as_ref().map_or(0, |p| p.timers),
                    );
                    let services = crate::toolkit_identifiers::Services::new(
                        applets.first().map(|app| &app.services),
                        toolkit.as_ref().map_or(0, |p| p.services),
                    );
                    let menu = crate::toolkit_menu::Menu::reserve(
                        applets.iter().map(|app| &app.menu),
                        toolkit.as_ref().map_or(&[][..], |p| p.menus.as_slice()),
                        toolkit.as_ref().map_or(0, |p| p.max_text),
                    )?;
                    let bip = BipChannels::new(toolkit.as_ref().map_or(0, |p| p.channels));
                    let watches = Default::default();
                    let poll_request = Cell::new(0);
                    let account = installation
                        .grants
                        .map(|ledger| ledger.java_grant(owner, domains.clone()))
                        .transpose()?
                        .unwrap_or_default();
                    let grant = AppletGrant::new(account);
                    let field_bytes = u32::from(linked.storage_cells) * 2;
                    grant.settle(quota.charge(LoadMemory {
                        nonvolatile: field_bytes,
                        volatile: 0,
                    }))?;
                    if quota.nonvolatile.is_some_and(|n| n < field_bytes) {
                        return Err(Error::InsufficientMemory);
                    }
                    let fields = alloc::vec![Cell::new(0);linked.storage_cells.into()];
                    let arrays = RefCell::new(
                        linked
                            .interfaces
                            .static_arrays
                            .iter()
                            .map(crate::jcvm::StaticArray::heap_view)
                            .collect(),
                    );
                    let mut engines = Vec::new();
                    let mut objects = Vec::new();
                    let mut pins = Vec::new();
                    let current = applets.len();
                    let mut shareable_servers = applets
                        .last()
                        .map(|a| a.shareable_servers)
                        .unwrap_or_default();
                    shareable_servers.register(
                        current,
                        linked.shareable_getter.is_some(),
                        linked.multi_callbacks.is_some(),
                    );
                    let aids: Shared<[Vec<u8>]> = applets
                        .iter()
                        .map(|a| a.aid().into())
                        .chain(core::iter::once(aid.into()))
                        .collect();
                    let shared = statics
                        .get()
                        .cloned()
                        .unwrap_or_else(|| SharedStatics::new(&linked.initial_statics));
                    let life_cycle = Cell::new(content_state);
                    if installation.mode.is_live() {
                        if linked.multi_callbacks.is_none()
                            && installation
                                .session
                                .other_channels
                                .iter()
                                .flatten()
                                .any(|&id| {
                                    applets
                                        .get(id)
                                        .is_some_and(|app| app.package_aid() == package)
                                })
                        {
                            return Err(Error::Conflict);
                        }
                        let statics = shared.access();
                        // A failed constructor may already have written package statics
                        // outside a Java Card transaction. Keep these writes private
                        // until installation succeeds.
                        let saved: Vec<_> = statics.values.iter().map(Cell::get).collect();
                        let dirty = statics.dirty.get();
                        let saved_arrays = statics.arrays.borrow().clone();
                        let mut environment = AppletEnvironment {
                            service_directory: &service_directory,
                            card_reset_privilege: reset,
                            content_state: global.then_some(&life_cycle),
                            toolkit_priority: toolkit.as_ref().map_or(u8::MAX, |p| p.priority),
                            grant: Some(&grant),
                            toolkit_has_tar: toolkit
                                .as_ref()
                                .is_some_and(|t| !t.routing.addresses.is_empty()),
                            watches: Some(&watches),
                            exclusive_events: Some(&exclusive_events),
                            timers: Some(&timers),
                            services: Some(&services),
                            bip: Some(&bip),
                            menu: Some(&menu),
                            poll_request: Some(&poll_request),
                            peer_applets: applets,
                            quota,
                            suci_owner: owner,
                            gp_domain: owner.or_else(|| domains.clone().next().map(|sd| sd.aid)),
                            installing_package: Some((current, linked)),
                            shareable_servers,
                            file_access: Some(&file_access),
                            ..linked.environment(
                                installation.session,
                                &aids,
                                current,
                                &statics,
                                installation.entropy,
                            )
                        };
                        environment
                            .set_instance_memory(quota, installation.session.instance_memory);
                        if let Some(available) =
                            environment.available_memory.filter(|_| quota.specified())
                        {
                            let domain = grant.limit();
                            let available = LoadMemory {
                                nonvolatile: domain.nonvolatile.unwrap_or_else(|| {
                                    available
                                        .nonvolatile
                                        .saturating_sub(environment.file_growth)
                                }),
                                volatile: domain.volatile.unwrap_or(available.volatile),
                            };
                            available.checked_sub(quota.charge(
                                crate::security_domain::LoadMemory {
                                    nonvolatile: field_bytes,
                                    volatile: 0,
                                },
                            ))?;
                        }
                        let installed = linked.installer.install(
                            linked.constructor.as_ref(),
                            environment,
                            &linked.program,
                            InstanceFields {
                                slots: &fields,
                                arrays: &mut ArrayView::new(arrays.borrow_mut(), linked, &statics)
                                    .arrays,
                                engines: &mut engines,
                                objects: &mut objects,
                                pins: &mut pins,
                            },
                            crate::jcvm::InstallParameters {
                                aid,
                                privileges,
                                application: params,
                            },
                        );
                        // A live GP INSTALL enforces the applet's TS 102 241 obligation
                        // to initialize all loaded entries. The TCA SAIP installer also
                        // accepts applets with unused slots (PE-Application-6).
                        let installed = installed.and_then(|registered| {
                            if registered != aid {
                                return Err(Error::Conflict);
                            }
                            if matches!(installation.parameter_dap, DapPolicy::Online(_))
                                && !menu.complete()
                            {
                                Err(Error::Encoding)
                            } else {
                                Ok(())
                            }
                        });
                        if let Err(error) = installed {
                            for (slot, value) in statics.values.iter().zip(saved) {
                                slot.set(value);
                            }
                            statics.arrays.replace(saved_arrays);
                            statics.dirty.set(dirty);
                            return Err(error);
                        }
                    }
                    let peer_classes = applets
                        .iter()
                        .map(|a| ShareableAppletClass::of(&a.package))
                        .chain(core::iter::once(ShareableAppletClass::of(linked)))
                        .collect();
                    let applet = Applet {
                        card_reset: reset,
                        service_directory,
                        grant,
                        quota,
                        gp_records: InstanceRecords::default(),
                        heap_pin: Shared::new(()),
                        peer_collection_pending: Cell::new(false),
                        peer_classes,
                        t0: RefCell::default(),
                        suspended: RefCell::default(),
                        poll_request,
                        menu,
                        file_access,
                        watches,
                        exclusive_events,
                        timers,
                        services,
                        bip,
                        toolkit_priority: toolkit.as_ref().map_or(u8::MAX, |p| p.priority),
                        toolkit_routing: toolkit.map(|t| t.routing).unwrap_or_default(),
                        security_domain: owner.map(Vec::from),
                        default_security_domain: if owner.is_none() {
                            domains.clone().next().map(|sd| sd.aid.to_vec())
                        } else {
                            None
                        },
                        provider: provider.map(Vec::from),
                        entropy: installation.entropy,
                        statics: shared,
                        aids,
                        current,
                        context_members: 0,
                        shareable_servers,
                        initial_state: content_state,
                        content_state: life_cycle,
                        package: linked.clone(),
                        fields,
                        arrays,
                        engines: RefCell::new(engines),
                        objects: RefCell::new(objects),
                        pins: RefCell::new(pins),
                        dirty: Cell::new(
                            installation.entropy.is_some() && installation.mode.is_live(),
                        ),
                    };
                    if let Some(mut blocks) = process_data {
                        let callback = linked.process_data.ok_or(Error::RequiredRuntime)?;
                        while !blocks.is_empty() {
                            let block = required(&mut blocks, 4)?;
                            if installation.mode.is_live() {
                                let statics = applet.statics.access();
                                let mut environment = applet
                                    .personalization_environment(installation.session, &statics);
                                environment.peer_applets = applets;
                                environment.set_instance_memory(
                                    quota,
                                    installation.session.instance_memory,
                                );
                                environment.installing_package = Some((current, linked));
                                linked
                                    .program
                                    .personalize(
                                        callback,
                                        block,
                                        0,
                                        InstanceFields {
                                            slots: &applet.fields,
                                            arrays: &mut applet.execution_arrays(&statics).arrays,
                                            engines: &mut applet.engines.borrow_mut(),
                                            objects: &mut applet.objects.borrow_mut(),
                                            pins: &mut applet.pins.borrow_mut(),
                                        },
                                        &applet.dirty,
                                        environment,
                                    )
                                    .map_err(|_| Error::Encoding)?;
                            }
                        }
                    }
                    if applet.grant.limit() != DomainGrant::default() {
                        applet.grant.settle(applet.allocated_or_reserved_memory())?;
                    }
                    applet.collect_objects();
                    applet.clear_deselect_memory();
                    if let Some(registry) =
                        implicit_apps.as_deref_mut().filter(|_| system.is_some())
                    {
                        registry.record_profile_parameter(
                            aid,
                            channel,
                            domains.clone().next().map(|sd| sd.aid),
                        )?;
                    }
                    statics.get_or_init(|| applet.statics.clone());
                    applets.push(applet);
                    continue;
                }
            }
            if mandated {
                return Err(Error::Unsupported);
            }
            continue;
        }
        if result.is_some() {
            return Err(Error::Conflict);
        }
        let owner = association(&mut instance, domains.clone(), true)?;
        if instance.first() != Some(&0x82) {
            return Err(Error::Unsupported);
        }
        let privileges = required(&mut instance, 0x82)?;
        if !matches!(privileges, [0] | [0, 0, 0]) {
            return Err(Error::Unsupported);
        }
        if instance.first() == Some(&0x83) && required(&mut instance, 0x83)? != [7] {
            return Err(Error::Unsupported);
        }
        if !matches!(required(&mut instance, 0xc9)?, [] | [0]) {
            return Err(Error::Unsupported);
        }
        let system = if implicit_apps.is_some() {
            crate::security_domain::ApplicationSystemParameters::take(&mut instance)?
        } else {
            None
        };
        let quota = system.as_ref().map(|s| s.quota).unwrap_or_default();
        if system
            .as_ref()
            .is_some_and(|s| s.sim.is_some() || s.global_services.is_some())
        {
            return Err(Error::Unsupported);
        }
        let rules = if instance.is_empty() {
            RuleSet::default()
        } else {
            crate::ara::personalisation(required(&mut instance, 0x30)?)?
        };
        if !instance.is_empty() {
            return Err(Error::Unsupported);
        }
        if let (Some(system), Some(registry)) = (system, implicit_apps.as_deref_mut()) {
            registry.record_profile_parameter(
                aid,
                system
                    .implicit
                    .map(crate::security_domain::contact_implicit_channel)
                    .transpose()?
                    .flatten(),
                domains.clone().next().map(|sd| sd.aid),
            )?;
        }
        result = Some(InstalledAra {
            provider: provider.map(Vec::from),
            quota,
            rules,
            domain: owner.map(Vec::from),
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
