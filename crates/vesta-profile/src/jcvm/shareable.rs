//! A Shareable returned by another instance is resolved only in its owner's heap.
use super::{
    big_number, counter, duration, AppletEnvironment, ExceptionClass, Exec, Execution, Native, Op,
    Value, FAULT,
};
use crate::application::StaticGuard;
use alloc::{collections::BTreeMap, vec::Vec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Reference {
    pub owner: u8,
    object: Option<core::num::NonZeroU16>,
    class: Option<u16>,
}

impl Reference {
    pub(super) fn applet(owner: u8) -> Self {
        Self {
            owner,
            object: None,
            class: None,
        }
    }

    pub(super) fn local_value(self) -> Value {
        self.object
            .map_or(Value::This, |id| Value::Object(usize::from(id.get() - 1)))
    }

    pub(super) fn helper_owner(self) -> Option<u8> {
        self.object.map(|_| self.owner)
    }

    pub(super) fn applet_owner(self) -> Option<usize> {
        self.object.is_none().then_some(usize::from(self.owner))
    }
}

impl super::InterfaceTable {
    fn is_shareable_interface(&self, interface: u16) -> bool {
        interface == self.shareable
            || self
                .parents
                .get(&interface)
                .is_some_and(|parents| parents.contains(&self.shareable))
    }

    pub(crate) fn shareable_destination(
        &self,
        interface: u16,
        client_aid: &[u8],
        server: &Self,
        server_aid: &[u8],
    ) -> Option<u16> {
        // Sibling instances use the same CAP type identifiers. The caller
        // separately verifies that the receiver implements this interface.
        if client_aid == server_aid {
            return Some(interface);
        }
        if self.ordinary_interfaces.contains(&interface) {
            return None;
        }
        if interface == self.shareable {
            return Some(server.shareable);
        }
        if self
            .gp_registry_class
            .is_some_and(|id| interface >> 8 == id >> 8 && interface as u8 == 5)
        {
            return server.gp_registry_class.map(|id| (id & 0xff00) | 5);
        }
        if self
            .suci_package
            .is_some_and(|p| interface == u16::from_be_bytes([p, 0]))
        {
            return server.suci_package.map(|p| u16::from_be_bytes([p, 0]));
        }
        if self
            .geo_package
            .is_some_and(|p| interface == u16::from_be_bytes([p, 1]))
        {
            return server.geo_package.map(|p| u16::from_be_bytes([p, 1]));
        }
        // CAP import tokens are local to each package. Match the declaration
        // both sides linked, even when neither package defines the interface.
        let (declaration, offset) = match self.imported.get(&interface) {
            Some((aid, offset)) => (aid.as_ref(), *offset),
            None if self.exported.values().any(|&id| id == interface) => (client_aid, interface),
            None => return None,
        };
        if server_aid == declaration {
            Some(offset)
        } else {
            server.imported.iter().find_map(|(&id, (aid, target))| {
                (aid.as_ref() == declaration && *target == offset).then_some(id)
            })
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum TransactionAction {
    Begin,
    Commit,
    Abort,
}

struct PeerContinuation {
    caller_arrays: Vec<(usize, usize)>,
    library_references: Vec<super::library_fields::ReferenceRoot>,
    frames: Vec<super::SuspendedFrame>,
    reasons: [u16; ExceptionClass::REASON_SLOTS],
    sensitive: Option<(super::sensitive::Kind, Value)>,
    action: Option<TransactionAction>,
    interrupt: Option<u16>,
    _pins: Vec<crate::Shared<()>>,
}

pub(super) struct SuspendedSend {
    owner: usize,
    method: Method,
    args: Vec<Value>,
    caller_depth: u8,
    saved: PeerContinuation,
}

#[derive(Clone, Copy)]
pub(super) enum Method {
    Getter(i8),
    Interface(Reference, u16, u8),
    Equals(Reference),
}

#[derive(Clone)]
pub(super) struct FieldUndo {
    owner: usize,
    object: Option<usize>,
    slot: usize,
    previous: i16,
    low: Option<i16>,
    dirty: bool,
}

impl FieldUndo {
    pub(super) fn restore(self, peers: &[crate::Applet]) -> Option<()> {
        peers.get(self.owner)?.peer_method(|_, heap, dirty, _| {
            if self
                .object
                .is_some_and(|id| heap.objects[id].package_id.is_some())
            {
                // The canonical journal already restored this pre-publication write.
                return Some(());
            }
            let slots = match self.object {
                None => heap.slots,
                Some(id) => &heap.objects.get(id)?.fields,
            };
            if let Some(low) = self.low {
                slots.get(self.slot + 1)?.set(low);
            }
            slots.get(self.slot)?.set(self.previous);
            dirty.set(self.dirty);
            Some(())
        })?
    }
}

// Field writes and file operations can both change a peer's dirty flag.
#[derive(Clone)]
pub(super) enum PeerUndo {
    NewPeerObject {
        owner: usize,
        slot: usize,
        publication: Option<(Option<usize>, u16)>,
    },
    Field(FieldUndo),
    ArrayGraph {
        owner: usize,
        package: Option<usize>,
        promotion: super::package_arrays::ArrayPromotion,
    },
    ObjectPromotion {
        owner: usize,
        package: Option<usize>,
        promotion: super::package_graph::Promotion,
    },
    ServiceName {
        owner: usize,
        name: u16,
        present: bool,
        dirty: bool,
    },
    ContentState {
        owner: usize,
        state: super::ContentState,
        dirty: bool,
    },
    Array {
        owner: usize,
        id: usize,
        offset: usize,
        old: super::package_arrays::ElementUndo,
        dirty: bool,
    },
    Promotion {
        owner: usize,
        slot: usize,
        package: Option<usize>,
        identity: crate::Weak<i16>,
    },
    Suci(super::suci::Undo),
    View(super::file_view::PeerViewUndo),
}

impl PeerUndo {
    pub(super) fn new_publication(&self) -> Option<(Option<usize>, u16)> {
        match self {
            Self::NewPeerObject { publication, .. } => *publication,
            _ => None,
        }
    }

    pub(super) fn owner(&self) -> usize {
        match self {
            Self::NewPeerObject { owner, .. } => *owner,
            Self::Field(f) => f.owner,
            Self::ArrayGraph { owner, .. } | Self::ObjectPromotion { owner, .. } => *owner,
            Self::ServiceName { owner, .. }
            | Self::ContentState { owner, .. }
            | Self::Array { owner, .. }
            | Self::Promotion { owner, .. } => *owner,
            Self::Suci(s) => s.peer,
            Self::View(v) => v.peer,
        }
    }

    pub(super) fn restore(self, peers: &[crate::Applet]) -> Option<()> {
        match self {
            Self::Field(field) => field.restore(peers),
            Self::NewPeerObject { owner, slot, .. } => {
                let app = peers.get(owner)?;
                app.transaction_heap(|_, arrays, objects, _, _| {
                    // Private transient elements survive rollback. The caller restores
                    // canonical package arrays as part of its own transaction.
                    for array in arrays.iter_mut().filter(|a| {
                        a.package_id.is_none()
                            && a.kind == super::ArrayKind::Reference
                            && a.lifetime != super::Lifetime::Persistent
                    }) {
                        for word in array.bytes.as_chunks_mut::<2>().0 {
                            if Value::unpack_reference(i16::from_be_bytes(*word))
                                == Some(Value::Object(slot))
                            {
                                *word = [0; 2];
                            }
                        }
                    }
                    *objects.get_mut(slot)? = super::HeapObject::default();
                    app.peer_collection_pending.set(true);
                    Some(())
                })?
            }
            Self::ServiceName {
                owner,
                name,
                present,
                dirty,
            } => {
                let app = peers.get(owner)?;
                let entry = app.global_services()?;
                entry.restore_name(name, present);
                app.dirty.set(dirty);
                Some(())
            }
            Self::ContentState {
                owner,
                state,
                dirty,
            } => {
                let app = peers.get(owner)?;
                app.content_state.set(state);
                app.dirty.set(dirty);
                Some(())
            }
            Self::Array {
                owner,
                id,
                offset,
                old,
                dirty,
            } => {
                peers.get(owner)?.restore_peer_array(id, offset, old, dirty);
                Some(())
            }
            Self::Promotion { .. } | Self::ObjectPromotion { .. } | Self::ArrayGraph { .. } => None, // Requires the transaction-owned package guard.
            Self::Suci(undo) => {
                undo.restore(peers);
                Some(())
            }
            Self::View(view) => {
                view.restore(peers);
                Some(())
            }
        }
    }
}

// Keep the package locked until transaction completion, including between
// calls to different instances of the same service package.
pub(super) struct TransactionStatics<'a> {
    pub(super) image: StaticGuard<'a>,
    pub(super) words: BTreeMap<usize, i16>,
    pub(super) dirty: bool,
}

impl TransactionStatics<'_> {
    pub(super) fn restore(self) {
        for (slot, word) in self.words {
            self.image.values[slot].set(word);
        }
        self.image.dirty.set(self.dirty);
    }
}

// None addresses the caller's package; foreign package guards use their
// existing representative instance index. Only overwritten bytes consume space.
pub(super) type PackageBytes = BTreeMap<(Option<usize>, i16, usize), u8>;

pub(super) type ObjectWords = BTreeMap<(Option<usize>, u16, usize), i16>;

pub(super) struct CallState<'a> {
    new_package_objects: alloc::collections::BTreeSet<u16>,
    pub(super) foreign_package: Option<usize>,
    pub(super) object_words: ObjectWords,
    pub(super) package_bytes: PackageBytes,
    touched_elements: alloc::collections::BTreeSet<(usize, usize)>,
    static_words: Option<&'a mut BTreeMap<usize, i16>>,
    pub(super) install_storage: Option<&'a dyn crate::WritableFiles>,
    pub(super) library_fields: super::library_fields::Pending,
    pub(super) global_array_owner: usize,
    pub previous: Option<usize>,
    selected_context: bool,
    pub budget: Option<i16>,
    changes: Vec<PeerUndo>,
}

impl CallState<'_> {
    pub(super) fn record_allocation(&mut self, owner: usize, slot: usize, dirty: bool) {
        if let Some(storage) = self.install_storage {
            storage.before_peer_object_allocation(owner, slot, dirty);
        }
        if self.budget.is_some() {
            self.changes.push(PeerUndo::NewPeerObject {
                owner,
                slot,
                publication: None,
            });
        }
    }

    pub(super) fn record_new_publication(&mut self, owner: usize, slot: usize, id: u16) {
        if let Some(PeerUndo::NewPeerObject { publication, .. }) = self.changes.iter_mut().find(|u|
            matches!(u, PeerUndo::NewPeerObject {owner: peer, slot: index, ..} if (*peer,*index) == (owner,slot))) {
            *publication = Some((self.foreign_package, id));
            self.new_package_objects.insert(id);
        }
    }

    pub(super) fn record_import(&mut self, owner: usize, slot: usize, id: u16) {
        if self.new_package_objects.contains(&id) {
            self.changes.push(PeerUndo::NewPeerObject {
                owner,
                slot,
                publication: None,
            });
        }
    }

    pub(super) fn original_object_fields(
        &self,
        owner: usize,
        local: usize,
    ) -> Vec<(usize, i16, bool)> {
        let mut old = Vec::new();
        for change in &self.changes {
            if let PeerUndo::Field(f) = change {
                if f.owner == owner && f.object == Some(local) {
                    old.push((f.slot, f.previous, false));
                    if let Some(low) = f.low {
                        old.push((f.slot + 1, low, false));
                    }
                }
            }
        }
        old
    }
    pub(super) fn reference_array_originals(
        &self,
        owner: usize,
        local: usize,
    ) -> Vec<(usize, i16, bool)> {
        let mut old = Vec::new();
        for change in &self.changes {
            if let PeerUndo::Array {
                owner: o,
                id,
                offset,
                old: bytes,
                ..
            } = change
            {
                if *o == owner && *id == local {
                    old.push((
                        *offset / 2,
                        i16::from_be_bytes([bytes.bytes[0], bytes.bytes[1]]),
                        false,
                    ));
                }
            }
        }
        if let Some(store) = self.install_storage {
            old.extend(
                store
                    .original_peer_array_words(owner, local)
                    .into_iter()
                    .map(|(i, w)| (i, w, true)),
            );
        }
        old
    }
    pub(super) fn record_array_graph(
        &mut self,
        owner: usize,
        promotion: super::package_arrays::ArrayPromotion,
        dirty: bool,
    ) {
        if let Some(store) = self.install_storage {
            store.before_peer_array_graph(owner, promotion.clone(), dirty);
        }
        if self.budget.is_some() {
            self.changes.push(PeerUndo::ArrayGraph {
                owner,
                package: self.foreign_package,
                promotion,
            });
        }
    }
    pub(super) fn record_object_promotion(
        &mut self,
        owner: usize,
        promotion: super::package_graph::Promotion,
        dirty: bool,
    ) {
        if let Some(store) = self.install_storage {
            store.before_peer_object_promotion(owner, promotion.clone(), dirty);
        }
        if self.budget.is_some() {
            self.changes.push(PeerUndo::ObjectPromotion {
                owner,
                package: self.foreign_package,
                promotion,
            });
        }
    }

    pub(super) fn static_undo_cost(&self, slot: usize) -> i16 {
        if self.foreign_package.is_some()
            && self
                .static_words
                .as_ref()
                .is_some_and(|undo| !undo.contains_key(&slot))
        {
            size_of::<(usize, i16)>() as i16
        } else {
            0
        }
    }

    pub(super) fn record_statics(&mut self, words: &[(usize, i16)], dirty: bool) -> bool {
        let Some(owner) = self.foreign_package else {
            return true; // The caller already snapshotted this package.
        };
        let cost: i16 = words
            .iter()
            .map(|&(slot, _)| self.static_undo_cost(slot))
            .sum();
        if let (Some(budget), Some(undo)) = (&mut self.budget, &mut self.static_words) {
            if cost > *budget {
                return false;
            }
            *budget -= cost;
            for &(slot, word) in words {
                undo.entry(slot).or_insert(word);
            }
        }
        if let Some(storage) = self.install_storage {
            for &(slot, word) in words {
                storage.before_peer_static(owner, slot, word, dirty);
            }
        }
        true
    }

    pub(super) fn record(
        &mut self,
        owner: usize,
        receiver: Value,
        slot: usize,
        previous: i16,
        low: Option<i16>,
        dirty: bool,
    ) -> Exec<bool> {
        let object = match receiver {
            Value::This => None,
            Value::Object(id) => Some(id),
            _ => return Err(FAULT),
        };
        if let Some(storage) = self.install_storage {
            storage.before_peer_field(owner, object, slot, previous, dirty);
            if let Some(word) = low {
                storage.before_peer_field(owner, object, slot + 1, word, dirty);
            }
        }
        let Some(budget) = &mut self.budget else {
            return Ok(true);
        };
        // Only the image before the first write is needed to undo this slot.
        if self
            .changes
            .iter()
            .any(|entry| matches!(entry, PeerUndo::Field(field) if field.owner == owner && field.object == object && field.slot == slot))
        {
            return Ok(true);
        }
        let cost = size_of::<PeerUndo>() as i16;
        if *budget < cost {
            return Ok(false);
        }
        *budget -= cost;
        self.changes.push(PeerUndo::Field(FieldUndo {
            owner,
            object,
            slot,
            previous,
            low,
            dirty,
        }));
        Ok(true)
    }
}

// A peer frame shares the card's instruction and transaction budgets. Its local
// heap may be read, and scalar field writes are journaled in the caller's transaction.
// Reject methods needing additional facilities before executing their first instruction.
pub(super) fn peer_instruction(op: &Op) -> bool {
    matches!(
        op,
        Op::NewObject
            | Op::NewHelper { .. }
            | Op::ConstructObject
            | Op::ConstructEmptyHelper(_)
            | Op::Null
            | Op::Push(_)
            | Op::Load(..)
            | Op::Store(..)
            | Op::Stack(_)
            | Op::TypeCheck { .. }
            | Op::Native(Native::Resource(_))
            | Op::ArrayLength
            | Op::Native(Native::ArrayLogic(
                super::array_logic::Method::Compare | super::array_logic::Method::Find
            ))
            | Op::Native(Native::CurrentApdu)
            | Op::Native(Native::Apdu(1..=17)) // APDU instance methods
            | Op::Native(Native::UiccVolatileArray)
            | Op::Native(Native::CurrentBuffer)
            | Op::ByteLoad
            | Op::ByteStore
            | Op::ArrayWord { .. }
            | Op::Native(Native::Intx(
                super::integer::Intx::FromBytes
                    | super::integer::Intx::FromShorts
                    | super::integer::Intx::Get
            ))
            | Op::Integer(_)
            | Op::Binary(_)
            | Op::InvokeInternal(..)
            | Op::LibraryField { .. }
            | Op::Native(Native::AppletInstall)
            | Op::Native(Native::AppletShareable { .. })
            | Op::InvokeHelperVirtual(..)
            | Op::Increment(..)
            | Op::Narrow
            | Op::Negate
            | Op::Switch(_)
            | Op::Jsr(_)
            | Op::Ret(_)
            | Op::Jump(_)
            | Op::Test(..)
            | Op::Native(Native::AssertResult(_))
            | Op::Native(Native::GpSecureChannel(_))
            | Op::Native(Native::GpSecure(..))
            | Op::Native(Native::LookupGpEntry(_))
            | Op::Native(Native::GpRegistry(..))
            | Op::Native(Native::LookupCvm(_))
            | Op::Native(Native::LookupGlobalService(_))
            | Op::Native(Native::SetAtrHistBytes)
            | Op::Native(Native::UnavailableSharedDomainKey(_))
            | Op::Native(Native::UnavailableCryptoFactory { .. })
            | Op::Native(Native::Cipher(_))
            | Op::Native(Native::Signature(..))
            | Op::Native(Native::Raise(_))
            | Op::Return(_)
            | Op::Native(Native::Protocol)
            | Op::Native(Native::WaitExtension)
            | Op::Native(Native::InBlockSize)
            | Op::Native(Native::OutBlockSize)
            | Op::Native(Native::BigNumber(
                _,
                big_number::Method::CompareObject
                    | big_number::Method::CompareBytes
                    | big_number::Method::Length,
            ))
            | Op::Native(Native::Counter(
                _,
                counter::Method::Memory
                    | counter::Method::Size
                    | counter::Method::Maximum
                    | counter::Method::CompareBytes
                    | counter::Method::CompareObject,
            ))
            | Op::Native(Native::Duration(
                _,
                duration::Method::Memory
                    | duration::Method::Negative
                    | duration::Method::Compare
                    | duration::Method::CompareAmount
                    | duration::Method::Length,
            ))
            | Op::Native(Native::BerTag(
                super::ber_tag::Method::Size
                    | super::ber_tag::Method::Number
                    | super::ber_tag::Method::Constructed
                    | super::ber_tag::Method::Class
                    | super::ber_tag::Method::Verify
                    | super::ber_tag::Method::VerifyTlv
                    | super::ber_tag::Method::ValueLength
                    | super::ber_tag::Method::Value(
                        super::ber_tag::value::Method::ValueOffset
                            | super::ber_tag::value::Method::Find
                            | super::ber_tag::value::Method::FindNext,
                    ),
            ))
            | Op::Native(Native::String(
                super::string::Method::Count
                    | super::string::Method::Offset
                    | super::string::Method::StartsWith
                    | super::string::Method::EndsWith
                    | super::string::Method::Compare
                    | super::string::Method::IndexOf
                    | super::string::Method::ParseBoolean
                    | super::string::Method::Check
                    | super::string::Method::ParseShort,
            ))
            | Op::Native(Native::Math(super::MathMethod::IsBcd | super::MathMethod::Maximum))
            | Op::Native(Native::Pin(
                super::PinMethod::Limit | super::PinMethod::Remaining | super::PinMethod::Validated,
                _
            ))
            | Op::Native(Native::InspectCla(_))
            | Op::Native(Native::FrameworkReason { write: false, .. })
            | Op::Native(Native::ClaChannel)
            | Op::Native(Native::SensitiveArrays(1 | 2)) // SensitiveArrays property and platform capability queries
            | Op::Native(Native::System(0..=3 | 5..=11 | 16 | 17 | 19..=22 | 24 | 25)) | Op::Native(Native::Aid(1..=5)) | Op::Native(Native::Util(0 | 4 | 5))
            | Op::Equals {
                dispatch: super::EqualsDispatch::Super,
                ..
            }
            | Op::Equals {
                owner: super::MethodType::Aid | super::MethodType::This | super::MethodType::Applet,
                ..
            }
            | Op::StaticInt { .. }
            | Op::Field { write: false, .. }
            | Op::Field { ty: super::FieldType::Helper(_) | super::FieldType::Object, .. }
    ) || matches!(op, Op::InvokeLibrary(method) | Op::InvokeLibraryVirtual(method, ..) if method.programs[method.entry].peer_callable)
        || matches!(op, Op::Native(Native::Security(method, _, _)) if method.peer_callable())
        || matches!(op, Op::Native(Native::TagObject(call)) if call.reads_object())
        || matches!(op, Op::StaticField { ty, write: false, .. } if ty.array_kind().is_some())
        || matches!(op, Op::Field { ty, .. } | Op::StaticField { ty, .. } if !ty.reference())
}

impl super::Program {
    /// Check every possible target before a peer method can run its first instruction.
    pub(crate) fn link_peer_calls(
        methods: &mut [Self],
        interfaces: &super::InterfaceTable,
        shareable_getter: Option<usize>,
    ) -> crate::Result<()> {
        // A slot represents dispatch through its declared class or any subclass.
        // Link slots up the class tree instead of expanding every call site to
        // every override. Abstract classes contribute slots but cannot be receivers.
        let mut slots: BTreeMap<_, _> = interfaces
            .helper_virtuals
            .keys()
            .copied()
            .zip(methods.len()..)
            .collect();
        // Imported and native bodies have no local method index. An override
        // still contributes a possible target at each inherited call site.
        for &(class, token) in interfaces.helper_virtuals.keys() {
            let (mut child, mut token) = (class, token);
            while let Some(&parent) = interfaces.helper_parents.get(&child) {
                if let Some(map) = interfaces.tokens(child) {
                    let Some(inherited) = map.parent_token(token) else {
                        break;
                    };
                    token = inherited;
                }
                let next = methods.len() + slots.len();
                let alloc::collections::btree_map::Entry::Vacant(slot) =
                    slots.entry((parent, token))
                else {
                    break;
                };
                slot.insert(next);
                child = parent;
            }
        }
        let mut callers = alloc::vec![Vec::new(); methods.len() + slots.len()];
        for (&(class, token), &target) in &interfaces.helper_virtuals {
            let slot = slots[&(class, token)];
            if !interfaces.abstract_helpers.contains(&class) {
                callers[..methods.len()]
                    .get_mut(target)
                    .ok_or(crate::Error::Encoding)?
                    .push(slot);
            }
        }
        for (&(class, token), &slot) in &slots {
            if let Some(parent) = interfaces.helper_parents.get(&class).and_then(|parent| {
                let token = match interfaces.tokens(class) {
                    Some(map) => map.parent_token(token)?,
                    None => token,
                };
                slots.get(&(*parent, token))
            }) {
                callers[slot].push(*parent);
            }
        }
        // Calls through a native exception superclass can reach a local override.
        let reason_slots: Vec<_> = slots
            .iter()
            .filter_map(|(&(class, token), &slot)| {
                if class < 0x8000 || token != 1 {
                    return None;
                }
                Some((
                    interfaces.platform_exception_class(class)?.method_type(),
                    slot,
                ))
            })
            .collect();
        let mut unsupported = Vec::new();
        for (i, method) in methods.iter().enumerate() {
            if !method.peer_callable {
                unsupported.push(i);
                continue;
            }
            for op in &method.ops {
                let target = match op {
                    Op::InvokeInternal(target, _) => *target,
                    Op::Native(Native::AppletShareable {
                        virtual_call: true, ..
                    }) => {
                        let Some(target) = shareable_getter else {
                            continue;
                        };
                        target
                    }
                    Op::Native(Native::FrameworkReason {
                        owner,
                        write: false,
                        virtual_call: true,
                    }) => {
                        use super::MethodType;
                        let MethodType::Helper(class) = owner else {
                            for &(ty, slot) in &reason_slots {
                                if ty.exception_ancestors().any(|ancestor| ancestor == *owner) {
                                    callers[slot].push(i);
                                }
                            }
                            continue;
                        };
                        let Some(&slot) = interfaces
                            .platform_dispatch_slot(*class, 1)
                            .and_then(|key| slots.get(&key))
                        else {
                            continue;
                        };
                        slot
                    }
                    Op::Equals {
                        owner: super::MethodType::This | super::MethodType::Applet,
                        dispatch:
                            super::EqualsDispatch::Virtual {
                                applet: Some(target),
                            },
                    } => *target,
                    Op::InvokeLibraryVirtual(_, _, Some((class, token))) => {
                        let Some(&slot) = slots.get(&(*class, *token)) else {
                            continue; // All receivers use the verified scalar library body.
                        };
                        slot
                    }
                    Op::InvokeHelperVirtual(token, sig) => {
                        let Some(super::MethodType::Helper(class)) = sig.arguments.first() else {
                            return Err(crate::Error::Encoding);
                        };
                        *slots.get(&(*class, *token)).ok_or(crate::Error::Encoding)?
                    }
                    _ => continue,
                };
                callers
                    .get_mut(target)
                    .ok_or(crate::Error::Encoding)?
                    .push(i);
            }
        }
        let mut visited = alloc::vec![false; callers.len()];
        while let Some(target) = unsupported.pop() {
            if !core::mem::replace(&mut visited[target], true) {
                if let Some(method) = methods.get_mut(target) {
                    method.peer_callable = false;
                }
                unsupported.extend_from_slice(&callers[target]);
            }
        }
        Ok(())
    }
}

impl ExceptionClass {
    /// Only framework exceptions carry reason codes. Plain Java exceptions
    /// cross a Shareable call by class and leave existing reason codes alone.
    fn copy_peer_reason(
        self,
        source: &[u16; Self::REASON_SLOTS],
        destination: &mut [u16; Self::REASON_SLOTS],
    ) {
        if let Some(&reason) = source.get(self as usize) {
            destination[self as usize] = reason;
        }
    }
}

impl AppletEnvironment<'_> {
    pub(super) fn in_opener_context(&self, opener: u8) -> bool {
        let opener = usize::from(opener);
        opener == self.current
            || self
                .package_at(opener)
                .zip(self.package_at(self.current))
                .is_some_and(|(a, b)| a.aid == b.aid)
    }

    fn package_at(&self, index: usize) -> Option<&crate::cap::Package> {
        self.peer_applets
            .get(index)
            .map(crate::Applet::linked_package)
            .or_else(|| {
                self.installing_package
                    .filter(|(id, _)| *id == index)
                    .map(|(_, package)| package)
            })
    }
}

impl Execution<'_> {
    pub(super) fn outside_selected_context(&self) -> bool {
        self.delegated
            .as_ref()
            .map_or(self.environment.outside_selected_context, |state| {
                !state.selected_context
            })
    }

    /// RE §6.1.5 restricts access to CLEAR_ON_DESELECT storage even when the
    /// callback owns the array. Merely carrying its reference is allowed.
    pub(super) fn array_access_denied(&self, op: &Op, stack: &[Value]) -> bool {
        let arity = match op {
            Op::ArrayLength | Op::TypeCheck { .. } | Op::Throw => 1,
            Op::ByteLoad | Op::ArrayWord { write: false, .. } | Op::Equals { .. } => 2,
            Op::ByteStore | Op::ArrayWord { write: true, .. } => 3,
            Op::Native(Native::GpSecure(method, _)) => 1 + method.args().len(),
            Op::Native(Native::GpRegistry(_, method)) => 1 + method.args().len(),
            Op::Native(Native::ArrayLogic(method)) => method.arguments().len(),
            Op::Native(Native::Intx(method)) => method.arguments().len(),
            Op::Native(Native::ConstructAid(_))
            | Op::Native(Native::Applet(2))
            | Op::Native(Native::Apdu(5)) => 4,
            Op::Native(Native::Aid(3)) | Op::Native(Native::System(22)) => 3,
            Op::Native(Native::Aid(5)) => 5,
            Op::Native(Native::TagObject(call)) => {
                call.arguments().len() + usize::from(!call.is_factory())
            }
            Op::Native(Native::TlvObject(owner, method, _)) => {
                method.arguments(*owner).len()
                    + usize::from(*method != super::ber_tag::primitive::Method::Factory)
            }
            Op::Native(Native::FileView(_, method)) => {
                method.args().len() + usize::from(!method.factory())
            }
            Op::Native(Native::Handler(call)) => call.args().len() + usize::from(!call.factory()),
            Op::Native(Native::TerminalProfile(method)) => method.arguments().len(),
            Op::Native(Native::SuspendUtil(method)) => method.arguments().len(),
            Op::Native(Native::Registry(_, method)) => {
                method.args().len() + usize::from(*method != super::registry::Method::Entry)
            }
            Op::Native(Native::Geo(call)) => call.arity() + usize::from(!call.factory()),
            Op::Native(Native::Cipher(call)) => call.arity() + usize::from(!call.factory()),
            Op::Native(Native::Signature(owner, method, _)) => method.arguments(*owner).len(),
            Op::Native(Native::SecretKey(_, method, _)) => {
                method.args().len() + usize::from(!method.builds())
            }
            Op::Native(Native::Security(method, _, _)) => method.arguments().len(),
            Op::Native(Native::Pin(method, _)) => method.arguments().len() + 1,
            Op::Native(Native::BerTag(method)) => method.arguments().len(),
            Op::Native(Native::String(method)) => method.signature().len() - 1,
            Op::Native(Native::Math(method)) => method.arguments().len(),
            Op::Native(Native::Util(token)) => super::util::arity(*token),
            Op::Native(Native::Aid(2 | 4)) => 4, // AID.equals and partialEquals read a byte array
            Op::Native(Native::SetAtrHistBytes) if self.environment.card_reset_privilege => 3,
            Op::Native(Native::System(11)) => 3, // lookupAID reads the supplied byte array
            Op::Native(Native::BigNumber(owner, method)) => 1 + method.arguments(*owner).len(),
            Op::Native(Native::Duration(owner, method)) => method.arguments(*owner).len(),
            Op::Native(Native::Counter(owner, method)) => method.arguments(*owner).len(),
            _ => return false,
        };
        let Some(args) = stack.len().checked_sub(arity).map(|i| &stack[i..]) else {
            return false;
        };
        // Array stores and Object.equals only access their destination or receiver.
        let args = if matches!(op, Op::ArrayWord { write: true, .. } | Op::Equals { .. }) {
            &args[..1]
        } else {
            args
        };
        args.iter().any(|arg| {
            if matches!(arg, Value::PrivateReference { .. })
                || matches!(arg, Value::ForeignArray(..))
                || (matches!(arg, Value::ForeignObject(_))
                    && matches!(op, Op::TypeCheck { .. } | Op::Throw))
            {
                return true;
            }
            let array = match *arg {
                Value::Array(id, _) => Some(id),
                Value::Object(id)
                    if matches!(
                        op,
                        Op::Native(Native::Duration(..)) | Op::Native(Native::Counter(..))
                    ) =>
                {
                    self.objects
                        .get(id)
                        .and_then(super::HeapObject::private_bytes)
                }
                _ => None,
            };
            array.and_then(|id| self.arrays.get(id)).is_some_and(|a| {
                a.lifetime == super::Lifetime::Deselect && self.outside_selected_context()
            })
        })
    }

    pub(super) fn private_reference(&self, value: Value) -> Exec<Value> {
        let (ty, id) = value.persistent_reference(self.pins).ok_or(FAULT)?;
        let owner = u8::try_from(self.environment.current).map_err(|_| FAULT)?;
        let lifetime = match value {
            Value::Array(id, _) => self.arrays.get(id).ok_or(FAULT)?.lifetime,
            _ => super::Lifetime::Persistent,
        };
        Ok(Value::PrivateReference {
            owner,
            word: super::pack_object(ty, id).ok_or(FAULT)?,
            lifetime,
        })
    }

    /// Platform-owned references cross directly. Preserve the owner of each applet reference.
    /// Convert an object back to its local representation on returning to its owner.
    pub(super) fn value_for_peer(&self, value: Value, destination: usize) -> Exec<Value> {
        if let Value::PrivateReference { owner, word, .. } = value {
            return if usize::from(owner) == destination {
                Value::unpack_reference(word).ok_or(FAULT)
            } else {
                Ok(value)
            };
        }
        if let Value::Array(id, kind) = value {
            return match self.arrays.get(id).ok_or(FAULT)?.peer_global {
                Some(caller) => Ok(Value::Array(caller, kind)),
                None => self.private_reference(value),
            };
        }
        let reference = match value {
            Value::Null
            | Value::Buffer
            | Value::Short(_)
            | Value::Int(_)
            | Value::Aid(_)
            | Value::GpRegistryEntry(_)
            | Value::GpSecureChannel(_)
            | Value::OneShot(..)
            | Value::OneShotCrypto(_) => return Ok(value),
            Value::Shared(reference) => reference,
            Value::This | Value::Object(_) => {
                let table = self.environment.interfaces.ok_or(FAULT)?;
                if self.interface_targets(value, table.shareable).is_none() {
                    return self.private_reference(value);
                }
                let mut reference =
                    Reference::applet(u8::try_from(self.environment.current).map_err(|_| FAULT)?);
                if let Value::Object(id) = value {
                    reference.object =
                        core::num::NonZeroU16::new(u16::try_from(id + 1).map_err(|_| FAULT)?);
                    reference.class = self.objects.get(id).ok_or(FAULT)?.class;
                }
                reference
            }
            _ => return Err(FAULT),
        };
        Ok(if usize::from(reference.owner) == destination {
            reference.local_value()
        } else {
            Value::Shared(reference)
        })
    }

    fn sensitive_result_for(
        &self,
        destination: usize,
    ) -> Exec<Option<(super::sensitive::Kind, Value)>> {
        self.sensitive_result
            .map(|(kind, value)| {
                self.value_for_peer(value, destination)
                    .map(|value| (kind, value))
            })
            .transpose()
    }

    /// None denotes a firewall denial before the ordinary VM type check.
    pub(super) fn peer_type_check(
        &self,
        reference: Reference,
        target: super::MethodType,
        applet_class: Option<u16>,
    ) -> Exec<Option<bool>> {
        use super::MethodType;
        let env = self.environment;
        let owner = env.package_at(usize::from(reference.owner)).ok_or(FAULT)?;
        let current = env.package_at(env.current).ok_or(FAULT)?;
        if owner.aid != current.aid {
            // JCRE §§6.2.8.8–10 permit a foreign Shareable reference to be
            // tested against Shareable and its subinterfaces.
            let MethodType::Interface(interface) = target else {
                return Ok(None);
            };
            if !current.interfaces.is_shareable_interface(interface) {
                return Ok(None);
            }
            return Ok(Some(self.peer_interface(reference, interface).is_some()));
        }
        let table = &owner.interfaces;
        let applet = reference.object.is_none();
        Ok(Some(match target {
            MethodType::Applet => applet,
            MethodType::This => {
                applet && applet_class.is_some_and(|c| table.applet_family.contains(&c))
            }
            MethodType::ExtendedLength { .. } => applet && owner.extended_length,
            MethodType::MultiSelectable { .. } => applet && owner.multi_callbacks.is_some(),
            MethodType::Helper(class) => {
                reference
                    .class
                    .is_some_and(|actual| table.is_subclass(actual, class))
                    || applet && table.applet_family.contains(&class)
            }
            MethodType::Interface(interface) => table
                .implementations
                .contains_key(&(reference.class, interface)),
            _ => target.accepts(Value::Shared(reference)),
        }))
    }

    pub(super) fn invoke_peer_interface(
        &mut self,
        reference: Reference,
        interface: u16,
        token: u8,
        args: &[Value],
    ) -> Exec<Option<Value>> {
        let owner = usize::from(reference.owner);
        let current = self
            .environment
            .package_at(self.environment.current)
            .ok_or(FAULT)?;
        let server = self.environment.package_at(owner).ok_or(FAULT)?;
        if current.aid != server.aid && !current.interfaces.is_shareable_interface(interface) {
            self.raised = Some(ExceptionClass::Security);
            return Ok(None);
        }
        let destination = self.peer_interface(reference, interface).ok_or(FAULT)?;
        self.peer_call(
            owner,
            Method::Interface(reference, destination, token),
            args,
        )
    }

    pub(super) fn peer_interface(&self, reference: Reference, interface: u16) -> Option<u16> {
        let env = &self.environment;
        let server = env.package_at(usize::from(reference.owner))?;
        let table = &server.interfaces;
        let client_table = env.interfaces?;
        let destination = client_table.shareable_destination(
            interface,
            &env.package_at(env.current)?.aid,
            table,
            &server.aid,
        )?;
        table
            .implementations
            .contains_key(&(reference.class, destination))
            .then_some(destination)
    }

    /// Reserve every affected element before an API bulk write. A caught
    /// BUFFER_FULL must leave both the destination and the commit capacity intact.
    pub(super) fn reserve_peer_elements(
        &mut self,
        dest: Value,
        span: core::ops::Range<usize>,
    ) -> Exec<bool> {
        let Some(call) = &self.delegated else {
            return Ok(true);
        };
        if !matches!(dest, Value::Array(..)) {
            return Ok(true);
        }
        let checkpoint = call.budget.map(|budget| {
            (
                budget,
                call.changes.len(),
                call.package_bytes.clone(),
                call.touched_elements.clone(),
                call.static_words.as_deref().cloned(),
            )
        });
        for offset in span {
            if !self.prepare_peer_store(dest, offset, Value::Short(0))? {
                if let Some((budget, count, bytes, touched, words)) = checkpoint {
                    let call = self.delegated.as_mut().ok_or(FAULT)?;
                    call.budget = Some(budget);
                    call.changes.truncate(count);
                    call.package_bytes = bytes;
                    call.touched_elements = touched;
                    if let (Some(previous), Some(target)) =
                        (words, call.static_words.as_deref_mut())
                    {
                        *target = previous;
                    }
                }
                return Ok(false);
            }
        }
        Ok(true)
    }

    // Reserve a peer array element before changing any bytes. Invalid accesses
    // retain the exception and precedence of the ordinary array store.
    pub(super) fn prepare_peer_store(
        &mut self,
        source: Value,
        index: usize,
        value: Value,
    ) -> Exec<bool> {
        let (Some(call), Value::Array(id, _)) = (&mut self.delegated, source) else {
            return Ok(true);
        };
        let array = self.arrays.get(id).ok_or(FAULT)?;
        let width = array.kind.width();
        if self.volatile_array == Some(id)
            || array.peer_global.is_some()
            || array.read_only
            || index >= array.bytes.len() / width
        {
            return Ok(true);
        }
        let slot = index * width;
        let offset = slot;
        let owner = self.environment.current;
        let mut old = [0; 4];
        old[..width].copy_from_slice(&array.bytes[slot..slot + width]);
        let old = super::package_arrays::ElementUndo {
            bytes: old,
            private_reference: array.kind == super::ArrayKind::Reference
                && array.package_id.is_none(),
        };
        let original_budget = call.budget;
        // Reserve both the server view and the canonical package update before
        // recording either. BUFFER_FULL can be caught and the transaction kept.
        let reserve = if original_budget.is_some()
            && array.lifetime == super::Lifetime::Persistent
            && !call.changes.iter().any(|u| matches!(u, PeerUndo::Array {owner:o,id:i,offset:off,..} if (*o,*i,*off)==(owner,id,slot))) {
            size_of::<PeerUndo>() as i16
        } else { 0 };
        let promotion = match value {
            Value::Array(i, _)
                if array.package_id.is_some()
                    && i >= self.processor.interfaces.static_arrays.len()
                    && self.arrays.get(i).ok_or(FAULT)?.package_id.is_none() =>
            {
                Some(i)
            }
            _ => None,
        };
        let journal_root = array.package_id.as_deref().copied().filter(|_| {
            array.lifetime == super::Lifetime::Persistent
                && !self
                    .environment
                    .pending_package_arrays
                    .iter()
                    .any(|a| a.same_package_object(array))
        });
        let mut cost = reserve;
        if promotion.is_some_and(|slot| self.arrays[slot].kind != super::ArrayKind::Reference) {
            cost += size_of::<PeerUndo>() as i16;
        }
        if let Some(root) = journal_root {
            let count = (slot..slot + width)
                .filter(|&off| {
                    !call
                        .package_bytes
                        .contains_key(&(call.foreign_package, root, off))
                })
                .count();
            cost += (count * size_of::<(Option<usize>, i16, usize, u8)>()) as i16;
        }
        if original_budget.is_some_and(|budget| budget < cost) {
            self.raise_with_reason(ExceptionClass::Transaction, 3);
            return Ok(false);
        }
        // Publishing can raise NO_RESOURCE. Only charge the transaction once
        // the source object has a valid package identity.
        if let Value::Object(object) = value {
            if array.package_id.is_some()
                && self.objects.get(object).ok_or(FAULT)?.package_id.is_none()
            {
                if let Some(budget) = &mut call.budget {
                    *budget -= cost;
                }
                let published = self.publish_object_graph(object);
                if let Some(budget) = self
                    .delegated
                    .as_mut()
                    .and_then(|call| call.budget.as_mut())
                {
                    *budget += cost;
                }
                if published?.is_none() {
                    return Ok(false);
                }
            }
        }
        if let Some(child) = promotion {
            if let Some(budget) = self.delegated.as_mut().and_then(|c| c.budget.as_mut()) {
                *budget -= cost;
            }
            let result = self.publish_array(child);
            if let Some(budget) = self.delegated.as_mut().and_then(|c| c.budget.as_mut()) {
                *budget += cost;
            }
            if result?.is_none() {
                return Ok(false);
            }
        }
        let call = self.delegated.as_mut().ok_or(FAULT)?;
        let array = self.arrays.get(id).ok_or(FAULT)?;
        if let Some(budget) = &mut call.budget {
            *budget -= cost;
        }
        if let Some(root) = self.processor.interfaces.static_arrays.get(id) {
            if call.foreign_package.is_some() {
                let dirty = self
                    .environment
                    .static_dirty
                    .is_some_and(core::cell::Cell::get);
                // CAP static roots are packed two bytes per persistent word.
                let mut words = [(0, 0); 2];
                let start = slot / 2;
                let count = (slot % 2 + width).div_ceil(2);
                for (i, word) in words[..count].iter_mut().enumerate() {
                    let off = (start + i) * 2;
                    *word = (
                        root.start + start + i,
                        i16::from_be_bytes([
                            array.bytes[off],
                            array.bytes.get(off + 1).copied().unwrap_or(0),
                        ]),
                    );
                }
                if !call.record_statics(&words[..count], dirty) {
                    call.budget = original_budget;
                    self.raise_with_reason(ExceptionClass::Transaction, 3);
                    return Ok(false);
                }
            }
            call.touched_elements.insert((id, slot));
        } else if let Some(root) = array.package_id.as_deref() {
            if journal_root.is_some() {
                if call.budget.is_some() {
                    for (off, &old) in array.bytes.iter().enumerate().skip(slot).take(width) {
                        call.package_bytes
                            .entry((call.foreign_package, *root, off))
                            .or_insert(old);
                    }
                }
                if let Some(storage) = call.install_storage {
                    let owner = call.foreign_package.unwrap_or(self.environment.current);
                    for (off, &old) in array.bytes.iter().enumerate().skip(slot).take(width) {
                        storage.before_peer_package_byte(
                            owner,
                            *root,
                            off,
                            old,
                            self.environment
                                .static_dirty
                                .is_some_and(core::cell::Cell::get),
                        );
                    }
                }
            }
            call.touched_elements.insert((id, slot));
        }
        if let Some(storage) = call.install_storage {
            storage.before_peer_array(owner, id, offset, old, self.dirty.get());
        }
        if reserve != 0 {
            call.changes.push(PeerUndo::Array {
                owner,
                id,
                offset,
                old,
                dirty: self.dirty.get(),
            });
        }
        Ok(true)
    }

    pub(super) fn journal_service_change(
        &mut self,
        owner: usize,
        name: u16,
        present: bool,
        dirty: bool,
    ) -> bool {
        if let Some(call) = self.delegated.as_mut() {
            if let Some(budget) = call.budget.as_mut() {
                if !call.changes.iter().any(|change| matches!(change, PeerUndo::ServiceName {owner:i,name:n,..} if *i == owner && *n == name)) {
                    let cost = size_of::<PeerUndo>() as i16;
                    if *budget < cost {
                        self.raise_with_reason(ExceptionClass::Transaction, 3);
                        return false;
                    }
                    *budget -= cost;
                    call.changes.push(PeerUndo::ServiceName {owner,name,present,dirty});
                }
            }
            if let Some(store) = call.install_storage {
                store.before_peer_service_name(owner, name, present, dirty);
            }
        } else if let Some(tx) = self.transaction.as_mut() {
            if let alloc::collections::btree_map::Entry::Vacant(slot) =
                tx.undo.service_names.entry(name)
            {
                if tx.undo.unused_capacity < 2 {
                    self.raise_with_reason(ExceptionClass::Transaction, 3);
                    return false;
                }
                slot.insert(present);
                tx.undo.unused_capacity -= 2;
            }
        }
        true
    }

    pub(super) fn journal_registry_state(
        &mut self,
        owner: usize,
        state: super::ContentState,
        dirty: bool,
    ) -> bool {
        let mut journal = None;
        let mut install_storage = self
            .installing
            .then_some(self.environment.writable_files)
            .flatten();
        if let Some(call) = self.delegated.as_mut() {
            install_storage = call.install_storage;
            journal = call
                .budget
                .as_mut()
                .map(|budget| (budget, &mut call.changes));
        } else if owner != self.environment.current {
            journal = self
                .transaction
                .as_mut()
                .map(|tx| (&mut tx.undo.unused_capacity, &mut tx.undo.peer_changes));
        }
        if let Some((budget, changes)) = journal {
            if !changes
                .iter()
                .any(|change| matches!(change, PeerUndo::ContentState{owner:i,..} if *i == owner))
            {
                let cost = size_of::<PeerUndo>() as i16;
                if *budget < cost {
                    self.raise_with_reason(ExceptionClass::Transaction, 3);
                    return false;
                }
                *budget -= cost;
                changes.push(PeerUndo::ContentState {
                    owner,
                    state,
                    dirty,
                });
            }
        }
        if let Some(store) = install_storage {
            store.before_peer_content_state(owner, state.0, dirty);
        }
        true
    }

    pub(super) fn undo_peer_change(
        &mut self,
        undo: PeerUndo,
        backup: &super::BackupReferences,
    ) -> Exec<()> {
        if let PeerUndo::ArrayGraph {
            owner,
            package,
            promotion,
        } = undo
        {
            let heap = match package {
                None => self.environment.package_arrays.ok_or(FAULT)?,
                Some(i) => &self.foreign_statics.get(&i).ok_or(FAULT)?.image.arrays,
            };
            self.environment.peer_applets[owner].undo_array_graph(
                promotion,
                &mut heap.borrow_mut(),
                backup,
            );
            return Ok(());
        }
        if let PeerUndo::ObjectPromotion {
            owner,
            package,
            promotion,
        } = undo
        {
            let heap = match package {
                None => self.environment.package_arrays.ok_or(FAULT)?,
                Some(index) => &self.foreign_statics.get(&index).ok_or(FAULT)?.image.arrays,
            };
            self.environment.peer_applets[owner].undo_object_promotion(
                promotion,
                &mut heap.borrow_mut(),
                backup,
            );
            return Ok(());
        }
        if let PeerUndo::Promotion {
            owner,
            slot,
            package,
            identity,
        } = undo
        {
            let heap = match package {
                None => self.environment.package_arrays.ok_or(FAULT)?,
                Some(index) => &self.foreign_statics.get(&index).ok_or(FAULT)?.image.arrays,
            };
            // The target may now be reachable only through the unconditional
            // elements of a package transient array (RE 7.7).
            if identity.upgrade().is_some_and(|key| {
                heap.borrow()
                    .arrays
                    .values()
                    .filter(|a| a.lifetime != super::Lifetime::Persistent)
                    .flat_map(|a| a.nested_ids())
                    .any(|id| id == *key)
            }) {
                return Ok(());
            }
            self.environment.peer_applets[owner].undo_array_promotion(
                slot,
                &identity,
                &mut heap.borrow_mut(),
                backup,
            );
            return Ok(());
        }
        undo.restore(self.environment.peer_applets).ok_or(FAULT)
    }

    pub(super) fn journal_array_promotion(&mut self, slot: usize, identity: &crate::Shared<i16>) {
        let Some(call) = self.delegated.as_mut() else {
            return;
        };
        let owner = self.environment.current;
        if call.budget.is_some() {
            call.changes.push(PeerUndo::Promotion {
                owner,
                slot,
                package: call.foreign_package,
                identity: crate::Shared::downgrade(identity),
            });
        }
        if let Some(storage) = call.install_storage {
            storage.before_peer_promotion(
                owner,
                slot,
                crate::Shared::downgrade(identity),
                self.dirty.get(),
            );
        }
    }

    pub(super) fn restore_object_words(&self, words: ObjectWords) -> Exec<()> {
        for ((owner, id, slot), value) in words {
            let heap = match owner {
                None => self.environment.package_arrays.ok_or(FAULT)?,
                Some(index) => &self.foreign_statics.get(&index).ok_or(FAULT)?.image.arrays,
            };
            heap.borrow_mut().restore_object_word(id, slot, value);
        }
        Ok(())
    }
    pub(super) fn restore_package_bytes(&self, bytes: PackageBytes) -> Exec<()> {
        for ((owner, id, offset), value) in bytes {
            let heap = match owner {
                None => self.environment.package_arrays.ok_or(FAULT)?,
                Some(index) => &self.foreign_statics.get(&index).ok_or(FAULT)?.image.arrays,
            };
            heap.borrow_mut().arrays.get_mut(&id).ok_or(FAULT)?.bytes[offset] = value;
        }
        Ok(())
    }

    pub(super) fn peer_call(
        &mut self,
        owner: usize,
        method: Method,
        args: &[Value],
    ) -> Exec<Option<Value>> {
        // Release the server heap and package guards before applying the card's
        // transaction boundary. An abort may need to restore this very server.
        self.continue_peer(owner, method, args, None)
    }

    pub(super) fn resume_peer_send(
        &mut self,
        mut saved: SuspendedSend,
        reason: Option<u16>,
    ) -> Exec<Option<Value>> {
        self.call_depth = saved.caller_depth;
        saved.saved.interrupt = reason;
        self.continue_peer(saved.owner, saved.method, &saved.args, Some(saved.saved))
    }

    fn continue_peer(
        &mut self,
        owner: usize,
        method: Method,
        args: &[Value],
        mut continuation: Option<PeerContinuation>,
    ) -> Exec<Option<Value>> {
        loop {
            let result = self.peer_segment(owner, method, args, &mut continuation)?;
            let Some(saved) = &mut continuation else {
                return Ok(result);
            };
            let Some(action) = saved.action else {
                let saved = continuation.take().ok_or(FAULT)?;
                self.waiting_peer = Some(alloc::boxed::Box::new(SuspendedSend {
                    owner,
                    method,
                    args: args.to_vec(),
                    caller_depth: self.call_depth,
                    saved,
                }));
                return Ok(None);
            };
            match action {
                TransactionAction::Begin => self.begin_transaction(),
                TransactionAction::Abort => {
                    self.abort_transaction()?;
                    let clear = |v: &mut Value| {
                        let allocation = match *v {
                            Value::Array(slot, _) => saved
                                .caller_arrays
                                .iter()
                                .find(|(_, old)| *old == slot)
                                .map(|(caller, _)| super::Allocation::Array(*caller)),
                            Value::Object(id) => Some(super::Allocation::PeerObject(owner, id)),
                            Value::PrivateReference { .. } | Value::Shared(_) => {
                                v.allocation_in(self.environment.current)
                            }
                            _ => None,
                        };
                        if allocation.is_some_and(|a| self.deleted.contains(&a)) {
                            *v = Value::Null;
                        }
                    };
                    for frame in &mut saved.frames {
                        frame
                            .locals
                            .iter_mut()
                            .flatten()
                            .chain(&mut frame.stack)
                            .chain(&mut frame.entry_receiver)
                            .for_each(clear);
                    }
                    if let Some((_, ref mut value)) = saved.sensitive {
                        clear(value);
                    }
                }
                TransactionAction::Commit => self.commit_transaction()?,
            }
        }
    }

    fn peer_segment(
        &mut self,
        owner: usize,
        method: Method,
        args: &[Value],
        continuation: &mut Option<PeerContinuation>,
    ) -> Exec<Option<Value>> {
        let env = self.environment;
        let server = env.peer_applets.get(owner).ok_or(FAULT)?;
        let client = env.package_at(env.current).ok_or(FAULT)?;
        let selected_context = env.selected_applet.is_some_and(|index| {
            // Only the installer has no shared statics entry in the registry yet.
            if let Some(selected) = env.peer_applets.get(index) {
                server.shares_context(selected)
            } else {
                env.package_at(index)
                    .is_some_and(|package| server.package_aid() == package.aid)
            }
        });
        let same_package = server.package_aid() == client.aid;
        // RE §6.2.8.4 applies to invokevirtual even on a Shareable object.
        if !same_package && matches!(method, Method::Equals(_)) {
            self.raised = Some(ExceptionClass::Security);
            return Ok(None);
        }
        let switch_context = !same_package && matches!(method, Method::Interface(..));
        // RE §6.2.8.6 checks channel activity each time a saved reference is used.
        if switch_context
            && !selected_context
            && env.shareable_servers.multiselectable & (1_u64 << owner) == 0
            && env.other_channels.contains(&Some(owner))
        {
            self.raised = Some(ExceptionClass::Security);
            return Ok(None);
        }
        if same_package {
            for arg in args {
                if let Value::Array(slot, _) = *arg {
                    let array = self.arrays.get(slot).ok_or(FAULT)?;
                    if !array.global
                        && !array.read_only
                        && slot >= client.interfaces.static_arrays.len()
                        && !self.deleted.contains(&super::Allocation::Array(slot))
                        && self.publish_array(slot)?.is_none()
                    {
                        return Ok(None);
                    }
                }
            }
        }
        let outer_heap_owner = self.global_array_owner();
        let next_caller_slot = self.arrays.len();
        let mut new_volatile = None;
        let caller_capacity = (
            super::MAX_ARRAYS.saturating_sub(self.application_array_count()),
            self.available_data(super::Lifetime::Reset),
        );
        let mut caller_updates = Vec::new();
        let mut returned_package_array = None;
        let mut global_slots = Vec::new();
        let mut locked = core::mem::take(&mut self.foreign_statics);
        if let Some(grant) = env
            .grant
            .filter(|g| g.limit() != crate::domain_memory::DomainGrant::default())
        {
            grant
                .settle(env.quota.charge(self.usage(self.heap_payload())))
                .map_err(|_| FAULT)?;
        }
        let result = server.peer_method(|package, heap, dirty, getter| {
            let program = &package.program;
            let interfaces = &package.interfaces;
            // An authorized sibling sees the same runtime-designated array even when
            // the caller did not pass its reference in the Java argument list.
            let mut map_global = |id: usize, source: &super::HeapArray| match global_slots
                .iter()
                .find(|(caller, _)| *caller == id)
            {
                Some(&(_, peer)) => peer,
                None => {
                    let mut view = source.clone();
                    view.peer_global = Some(id);
                    let slot = match heap
                        .arrays
                        .iter()
                        .position(|a| a.peer_global == Some(usize::MAX))
                    {
                        Some(i) => {
                            heap.arrays[i] = view;
                            i
                        }
                        None => {
                            heap.arrays.push(view);
                            heap.arrays.len() - 1
                        }
                    };
                    global_slots.push((id, slot));
                    slot
                }
            };
            if let Some(saved) = continuation.as_ref() {
                for &(id, _) in &saved.caller_arrays {
                    if self.arrays[id].global || self.arrays[id].read_only {
                        map_global(id, &self.arrays[id]);
                    }
                }
            }
            let peer_volatile = self
                .volatile_array
                .filter(|_| env.can_use_volatile_array(owner))
                .map(|id| map_global(id, &self.arrays[id]));
            let mut sibling_args = Vec::new();
            let mut translate_args = |reference: Reference| -> Exec<Vec<Value>> {
                let mut translated = Vec::with_capacity(args.len() + 1);
                translated.push(reference.local_value());
                for &arg in args {
                    if let Value::Array(id, kind) = arg {
                        if self.deleted.contains(&super::Allocation::Array(id)) {
                            translated.push(Value::Null);
                            continue;
                        }
                        let source = self.arrays.get(id).ok_or(FAULT)?;
                        let value = if source.global || same_package && source.read_only {
                            Value::Array(map_global(id, source), kind)
                        } else if same_package {
                            // Resolve the caller's package identity once the server owns its frame.
                            sibling_args.push((translated.len(), id, kind));
                            arg
                        } else {
                            self.private_reference(arg)?
                        };
                        translated.push(value);
                    } else {
                        translated.push(self.value_for_peer(arg, owner)?);
                    }
                }
                Ok(translated)
            };
            let (index, mut args) = match method {
                Method::Getter(parameter) => (
                    getter,
                    alloc::vec![
                        Value::This,
                        Value::Aid(env.current),
                        Value::Short(i16::from(parameter))
                    ],
                ),
                Method::Interface(reference, interface, token) => {
                    let index = *interfaces
                        .implementations
                        .get(&(reference.class, interface))
                        .and_then(|methods| methods.get(usize::from(token)))
                        .ok_or(FAULT)?;
                    (index, translate_args(reference)?)
                }
                Method::Equals(reference) => {
                    let [other] = args else { return Err(FAULT) };
                    let target = match reference.class {
                        Some(class) => interfaces.helper_equals(class),
                        None => interfaces.applet_equals.as_ref(),
                    };
                    let Some(&index) = target else {
                        let equal = *other == Value::Shared(reference);
                        return Ok(Some(Value::Short(i16::from(equal))));
                    };
                    (index, translate_args(reference)?)
                }
            };
            let target = program.internal_methods.get(index).ok_or(FAULT)?;
            if !target.peer_callable {
                return Err(FAULT);
            }
            // Borrow the package image once for the entire call. A sibling
            // already holds the same lock. Acquire a foreign image before
            // the method can change its receiver or consume transaction space.
            let foreign_package = (!same_package && !package.static_fields.is_empty())
                .then(|| {
                    env.peer_applets
                        .iter()
                        .position(|a| a.shares_context(server))
                        .ok_or(FAULT)
                })
                .transpose()?;
            let local_guard;
            let (statics, static_dirty, static_words, package_arrays) = if let Some(key) =
                foreign_package
            {
                if self.transaction.is_some() {
                    let held = match locked.entry(key) {
                        alloc::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                        alloc::collections::btree_map::Entry::Vacant(entry) => {
                            let image = server.peer_statics().ok_or(FAULT)?;
                            if image.t0_owner.borrow().strong_count() != 0 {
                                return Err(FAULT);
                            }
                            entry.insert(TransactionStatics {
                                dirty: image.dirty.get(),
                                image,
                                words: BTreeMap::new(),
                            })
                        }
                    };
                    (
                        held.image.values.as_slice(),
                        Some(&held.image.dirty),
                        Some(&mut held.words),
                        Some(&held.image.arrays),
                    )
                } else {
                    local_guard = server.peer_statics().ok_or(FAULT)?;
                    if local_guard.t0_owner.borrow().strong_count() != 0 {
                        return Err(FAULT);
                    }
                    (
                        local_guard.values.as_slice(),
                        Some(&local_guard.dirty),
                        None,
                        Some(&local_guard.arrays),
                    )
                }
            } else if same_package {
                (env.statics, env.static_dirty, None, env.package_arrays)
            } else {
                (&[][..], None, None, None)
            };
            // Peer-callable methods may inspect array elements but cannot write them.
            // A sibling must see the caller's current (possibly uncommitted) bytes.
            for (i, root) in interfaces.static_arrays.iter().enumerate() {
                let array = &mut heap.arrays[i];
                if same_package {
                    array.bytes.copy_from_slice(&self.arrays[i].bytes);
                } else {
                    root.load(array, statics);
                }
            }
            let pending_package_arrays: &[super::HeapArray] =
                if same_package { self.arrays } else { &[] };
            if let Some(roots) = package_arrays {
                let roots = roots.borrow();
                for view in heap.arrays.iter_mut().filter(|a| a.package_id.is_some()) {
                    if let Some(source) = pending_package_arrays
                        .iter()
                        .find(|a| a.same_package_object(view))
                    {
                        view.bytes.clone_from(&source.bytes);
                    } else {
                        roots.load(view);
                    }
                }
            }
            // The caller owns its heap borrow for the whole SIO invocation. Charge its
            // live usage directly, including any installation still in progress.
            let available_memory = env.instance_memory_pool.map(|pool| {
                let limits = env.grant.map(|grant| grant.limit()).unwrap_or_default();
                let mut used = env.quota.charge(self.usage(self.heap_payload()));
                if !env.quota.specified() {
                    used.nonvolatile = limits.nonvolatile.map_or(0, |_| used.nonvolatile);
                    used.volatile = limits.volatile.map_or(0, |_| used.volatile);
                }
                for (i, applet) in env.peer_applets.iter().enumerate() {
                    if i != owner && i != env.current {
                        used = used.saturating_add(applet.memory_charge());
                    }
                }
                pool.checked_sub(used)
                    .unwrap_or(crate::security_domain::LoadMemory::ZERO)
            });
            let environment = AppletEnvironment {
                cold_atr_history: env.cold_atr_history,
                uicc_command_array: env.uicc_command_array,
                entropy: env.entropy,
                card_reset_privilege: server.has_card_reset(),
                service_directory: env.service_directory,
                gp_channel: env.gp_channel,
                package_arrays,
                object_schemas: Some(&package.helper_fields),
                pending_package_arrays,
                statics: interfaces.static_array_prefix(statics),
                static_dirty,
                interfaces: Some(interfaces),
                resources: Some(&package.resources),
                grant: Some(&server.grant),
                quota: server.quota,
                available_memory,
                instance_memory_pool: env.instance_memory_pool,
                file_growth: env
                    .writable_files
                    .and_then(|f| f.file_growth())
                    .unwrap_or(env.file_growth),
                suci_owner: server.security_domain(),
                gp_domain: server.associated_security_domain(),
                content_state: Some(&server.content_state),
                installing_package: env.installing_package,
                current: owner,
                selected_applet: env.selected_applet,
                volatile_array_contexts: env.volatile_array_contexts,
                other_channels: env.other_channels,
                shareable_servers: env.shareable_servers,
                extended_length: env.extended_length,
                transport: env.transport,
                aids: env.aids,
                peer_applets: env.peer_applets,
                ..Default::default()
            };
            let inherited_result = if !matches!(method, Method::Getter(_)) {
                self.sensitive_result_for(owner)?
            } else {
                None
            };
            // APDU.getCurrentAPDUBuffer is available only during process in
            // the selected package, including a callback to a sibling instance.
            let has_current_apdu = self.processing && selected_context && !self.in_remote_method;
            let buffer = &mut *self.buffer;
            let mut frame =
                program.instance_execution(heap, dirty, environment, buffer, self.channel);
            frame.volatile_array = peer_volatile;
            frame.peer_global_capacity = Some(caller_capacity);
            let mut sibling_slots = Vec::new();
            for (index, slot, kind) in sibling_args {
                let peer = if slot < interfaces.static_arrays.len() {
                    slot
                } else {
                    let key = *pending_package_arrays[slot]
                        .package_id
                        .as_deref()
                        .ok_or(FAULT)?;
                    let Some(Value::Array(id, _)) = frame.import_array(key, kind)? else {
                        if let Some(exception) = frame.raised {
                            exception.copy_peer_reason(&frame.reasons, &mut self.reasons);
                            self.raised = Some(exception);
                        }
                        return Ok(None);
                    };
                    server.peer_collection_pending.set(true);
                    id
                };
                sibling_slots.push((slot, peer));
                args[index] = Value::Array(peer, kind);
            }
            let first_new_array = frame.arrays.len();
            frame.processing = has_current_apdu;
            // MANAGE CHANNEL can select or deselect on a channel other
            // than the one on which the terminal sent the command.
            frame.assigned_channel = self.assigned_channel;
            // APDU.waitExtension observes the transfer mode of the current command
            // even when a Shareable service in another context requests it.
            frame.no_chaining = self.no_chaining;
            if let super::Outgoing::Interrupted(state) = self.output {
                frame.output = super::Outgoing::Interrupted(state);
            }
            if let Method::Interface(_, interface, token) = method {
                let signature = interfaces.methods.get(&(interface, token)).ok_or(FAULT)?;
                if signature.arguments.len() != args.len()
                    || !signature
                        .arguments
                        .iter()
                        .zip(&args)
                        .all(|(&ty, &arg)| frame.accepts(ty, arg))
                {
                    return Err(FAULT);
                }
            }
            // A Shareable method switches context within the same JCRE entry.
            // Translate its argument state before moving the transaction journal.
            // The getter is itself an applet entry point and starts unassigned.
            frame.sensitive_result = inherited_result;
            frame.delegated = Some(CallState {
                new_package_objects: self
                    .transaction
                    .as_ref()
                    .map(|tx| {
                        let mut ids = if same_package {
                            tx.package_objects.new_publications(tx.object_count)
                        } else {
                            Default::default()
                        };
                        ids.extend(
                            tx.peer_changes
                                .iter()
                                .filter_map(PeerUndo::new_publication)
                                .filter_map(|(package, id)| {
                                    (package == foreign_package).then_some(id)
                                }),
                        );
                        ids
                    })
                    .unwrap_or_default(),
                touched_elements: Default::default(),
                object_words: self
                    .transaction
                    .as_mut()
                    .map(|tx| core::mem::take(&mut tx.object_words))
                    .unwrap_or_default(),
                package_bytes: self
                    .transaction
                    .as_mut()
                    .map(|tx| core::mem::take(&mut tx.package_bytes))
                    .unwrap_or_default(),
                foreign_package,
                static_words,
                selected_context,
                install_storage: self.installing.then_some(env.writable_files).flatten(),
                global_array_owner: outer_heap_owner,
                previous: switch_context.then_some(env.current),
                budget: self.transaction.as_ref().map(|tx| tx.unused_capacity),
                changes: self
                    .transaction
                    .as_mut()
                    .map(|tx| core::mem::take(&mut tx.peer_changes))
                    .unwrap_or_default(),
                library_fields: self
                    .transaction
                    .as_mut()
                    .map(|tx| core::mem::take(&mut tx.library_fields))
                    .unwrap_or_default(),
            });
            frame.remaining = self.remaining;
            frame.call_depth = self.call_depth;
            // Both frames operate on the same command. Move the outgoing state
            // after fallible setup and restore it even when the callback throws.
            if has_current_apdu {
                frame.incoming = self.incoming;
                frame.received = self.received;
                frame.cdata_offset = self.cdata_offset;
                frame.command_cla = self.command_cla;
                frame.expected = self.expected;
                frame.command_le = self.command_le;
                frame.output = core::mem::take(&mut self.output);
                frame.t0_window = self.t0_window.take();
            }
            // Shareable calls run in the outer JCRE entry and use the same OneShot pool.
            core::mem::swap(&mut self.one_shot, &mut frame.one_shot);
            frame.one_shot_generation = self.one_shot_generation;
            if !matches!(method, Method::Getter(_)) {
                frame.crypto_slots = core::mem::take(&mut self.crypto_slots);
            }
            let result = if let Some(mut saved) = continuation.take() {
                for value in saved
                    .frames
                    .iter_mut()
                    .flat_map(|f| {
                        f.locals
                            .iter_mut()
                            .flatten()
                            .chain(&mut f.stack)
                            .chain(&mut f.entry_receiver)
                    })
                    .chain(saved.sensitive.iter_mut().map(|(_, v)| v))
                {
                    if let Value::Array(id, _) = value {
                        if let Some(&(caller, _)) =
                            saved.caller_arrays.iter().find(|(_, old)| old == id)
                        {
                            *id = global_slots
                                .iter()
                                .chain(&sibling_slots)
                                .find(|(src, _)| *src == caller)
                                .ok_or(FAULT)?
                                .1;
                        }
                    }
                }
                frame.reasons = saved.reasons;
                frame.library_references = saved.library_references;
                frame.sensitive_result = saved.sensitive;
                let result = if let Some(reason) = saved.interrupt {
                    frame.raise_with_reason(ExceptionClass::ApduError, reason);
                    Err(FAULT)
                } else {
                    Ok(None)
                };
                frame.resume_frames(saved.frames, result, self.call_depth + 1)
            } else {
                frame.invoke(target, &args)
            };
            // Global arrays created in a peer are rooted in the outer JCRE entry.
            // Publish before a transaction boundary so abort observes the allocation time.
            let mut next = next_caller_slot;
            for (slot, array) in frame.arrays.iter_mut().enumerate().skip(first_new_array) {
                if array.global {
                    array.peer_global = Some(next);
                    global_slots.push((next, slot));
                    if frame.volatile_array == Some(slot) {
                        new_volatile = Some(next);
                    }
                    next += 1;
                }
            }
            if matches!(method, Method::Getter(_)) {
                for (slot, (&before, &after)) in self
                    .one_shot_generation
                    .iter()
                    .zip(&frame.one_shot_generation)
                    .enumerate()
                {
                    if before != after {
                        frame.one_shot[slot] = None;
                    }
                }
            }
            core::mem::swap(&mut self.one_shot, &mut frame.one_shot);
            self.one_shot_generation = frame.one_shot_generation;
            if !matches!(method, Method::Getter(_)) {
                self.crypto_slots = core::mem::take(&mut frame.crypto_slots);
            }
            if server.grant.limit() != crate::domain_memory::DomainGrant::default() {
                server
                    .grant
                    .settle(server.quota.charge(frame.usage(frame.heap_payload())))
                    .map_err(|_| FAULT)?;
            }
            let waiting_for_t0 = frame.waiting_for_t0();
            if has_current_apdu {
                if frame.t0_window.is_some() {
                    self.t0_window = frame.t0_window.take();
                }
                self.output = core::mem::take(&mut frame.output);
                self.received = frame.received;
                self.no_chaining = frame.no_chaining;
            }
            self.remaining = frame.remaining;
            // Publish a sibling's return value while the peer transaction journal
            // is still attached. The caller imports it after both heaps are released.
            if let Ok(Some(Value::Array(slot, kind))) = result {
                let array = &frame.arrays[slot];
                if same_package
                    && slot >= interfaces.static_arrays.len()
                    && !array.global
                    && !array.read_only
                    && frame.raised.is_none()
                {
                    returned_package_array = frame.publish_array(slot)?.map(|key| (key, kind));
                }
            }
            let state = frame.delegated.take().ok_or(FAULT)?;
            for (id, offset) in state.touched_elements {
                let array = frame.arrays.get(id).ok_or(FAULT)?;
                let width = array.kind.width();
                let value = &array.bytes[offset..offset + width];
                let fixed = interfaces.static_arrays.get(id);
                let caller_id = if !same_package {
                    None
                } else if fixed.is_some() {
                    Some(id)
                } else {
                    pending_package_arrays
                        .iter()
                        .position(|a| a.same_package_object(array))
                };
                if let Some(local) = caller_id {
                    let mut bytes = [0; 4];
                    bytes[..width].copy_from_slice(value);
                    caller_updates.push((local, offset, width, bytes));
                } else if let Some(root) = fixed {
                    for (i, byte) in value.iter().enumerate() {
                        let off = offset + i;
                        let word = &statics[root.start + off / 2];
                        let mut bytes = word.get().to_be_bytes();
                        bytes[off % 2] = *byte;
                        word.set(i16::from_be_bytes(bytes));
                    }
                    static_dirty.ok_or(FAULT)?.set(true);
                } else {
                    let key = array.package_id.as_deref().ok_or(FAULT)?;
                    let mut heap = package_arrays.ok_or(FAULT)?.borrow_mut();
                    heap.arrays.get_mut(key).ok_or(FAULT)?.bytes[offset..offset + width]
                        .copy_from_slice(value);
                    static_dirty.ok_or(FAULT)?.set(true);
                }
            }
            if let Some(tx) = &mut self.transaction {
                tx.object_words = state.object_words;
                tx.package_bytes = state.package_bytes;
                tx.unused_capacity = state.budget.ok_or(FAULT)?;
                tx.peer_changes = state.changes;
                tx.library_fields = state.library_fields;
            }
            if frame.peer_transaction.is_some() || waiting_for_t0 {
                result?;
                let mut pins = Vec::new();
                if waiting_for_t0 {
                    // No Java stack may be renumbered between the response TPDUs.
                    pins = frame.pin_suspended_peer_heaps()?;
                    pins.push(server.pin_heap());
                }
                *continuation = Some(PeerContinuation {
                    _pins: pins,
                    caller_arrays: global_slots.iter().chain(&sibling_slots).copied().collect(),
                    library_references: frame.library_references,
                    frames: frame.suspended_frames,
                    reasons: frame.reasons,
                    sensitive: frame.sensitive_result,
                    action: frame.peer_transaction,
                    interrupt: None,
                });
                return Ok(None);
            }
            if !matches!(method, Method::Getter(_)) {
                self.sensitive_result = frame.sensitive_result_for(env.current)?;
            }
            if let Some(exception) = frame.raised {
                if matches!(method, Method::Getter(_)) {
                    return Ok(Some(Value::Null));
                }
                exception.copy_peer_reason(&frame.reasons, &mut self.reasons);
                self.raised = Some(exception);
                self.exception_from_applet = frame.exception_from_applet;
                return Ok(None);
            }
            let result = result?;
            if let Some(Value::Array(peer, _)) = result {
                if same_package && peer < interfaces.static_arrays.len() {
                    return Ok(result);
                }
                if returned_package_array.is_some() {
                    return Ok(None);
                }
            }
            result
                .map(|value| frame.value_for_peer(value, env.current))
                .transpose()
        });
        if !global_slots.is_empty() {
            server
                .peer_method(|_, heap, _, _| {
                    for (id, slot) in global_slots {
                        if id >= next_caller_slot {
                            let mut array = core::mem::take(&mut heap.arrays[slot]);
                            array.peer_global = None;
                            self.arrays.push(array);
                        } else {
                            self.arrays[id].bytes = core::mem::take(&mut heap.arrays[slot].bytes);
                            self.arrays[id].global_elements =
                                core::mem::take(&mut heap.arrays[slot].global_elements);
                        }
                        heap.arrays[slot].peer_global = Some(usize::MAX);
                    }
                    while heap
                        .arrays
                        .last()
                        .is_some_and(|a| a.peer_global == Some(usize::MAX))
                    {
                        heap.arrays.pop();
                    }
                    server.peer_collection_pending.set(true);
                })
                .ok_or(FAULT)?;
        }
        if new_volatile.is_some() {
            self.volatile_array = new_volatile;
        }
        for (id, offset, width, bytes) in caller_updates {
            self.arrays[id].bytes[offset..offset + width].copy_from_slice(&bytes[..width]);
        }
        self.foreign_statics = locked;
        let value = result.ok_or(FAULT)??;
        if let Some((key, kind)) = returned_package_array {
            return self.import_array(key, kind);
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_reason_getter_checks_overrides_through_inherited_native_slots() {
        use super::super::{Entry, InterfaceTable, MethodType, Program};

        let (base, middle, child, sibling) = (10, 20, 30, 40);
        let table = InterfaceTable {
            framework: Some(0x80),
            sim_toolkit_package: Some(0x81),
            helper_parents: [
                (base, 0x8004),
                (middle, base),
                (child, middle),
                (sibling, base),
                (50, 0x8107),
            ]
            .into(),
            helper_virtuals: [((child, 1), 0), ((sibling, 1), 1), ((50, 1), 0)].into(),
            ..Default::default()
        };
        let method = |op| {
            let mut program =
                Program::link(Entry::Process, &[0, 0x20, 0x7a], &[], 0x80, 0, 0).unwrap();
            program.peer_callable = peer_instruction(&op);
            program.ops = alloc::vec![op];
            program
        };
        let read = |owner, virtual_call| {
            Op::Native(Native::FrameworkReason {
                owner,
                write: false,
                virtual_call,
            })
        };
        let mut methods = [
            method(Op::Native(Native::NewPin)),
            method(Op::Push(42)),
            method(read(MethodType::CardException, true)),
            method(read(MethodType::Helper(base), true)),
            method(read(MethodType::Helper(sibling), true)),
            method(read(MethodType::Helper(child), false)),
            method(read(MethodType::CardRuntimeException, true)),
            method(read(MethodType::ToolkitException, true)),
            method(read(MethodType::IsoException, true)),
            method(Op::Native(Native::FrameworkReason {
                owner: MethodType::CardException,
                write: true,
                virtual_call: true,
            })),
        ];
        Program::link_peer_calls(&mut methods, &table, None).unwrap();
        assert_eq!(
            methods.map(|m| m.peer_callable),
            [false, true, false, false, true, true, false, false, true, false]
        );
    }

    #[test]
    fn one_shot_reference_crosses_context_but_use_is_checked_at_the_method() {
        use super::super::{Entry, InstanceFields, OneShotKind, Program, SecurityMethod};
        let program = Program::link(Entry::Process, &[0, 0x20, 0x7a], &[], 0x80, 0, 0).unwrap();
        let mut arrays = Vec::new();
        let mut engines = Vec::new();
        let mut objects = Vec::new();
        let mut pins = Vec::new();
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            engines: &mut engines,
            objects: &mut objects,
            pins: &mut pins,
        };
        let dirty = false.into();
        let mut frame = program.instance_execution(heap, &dirty, Default::default(), &mut [], 0);
        let reference = SecurityMethod::Open(OneShotKind::Digest)
            .invoke(&mut frame, &[Value::Short(4)])
            .unwrap()
            .unwrap();
        assert!(frame.value_for_peer(reference, 1) == Ok(reference));
        frame.environment.current = 1;
        for method in [
            SecurityMethod::DigestLength,
            SecurityMethod::Close(OneShotKind::Digest),
        ] {
            let error = method.invoke(&mut frame, &[reference]).err().unwrap();
            error.raise(&mut frame).unwrap();
            assert_eq!(frame.raised.take(), Some(ExceptionClass::Security));
        }
        frame.environment.current = 0;
        assert!(matches!(
            SecurityMethod::DigestLength.invoke(&mut frame, &[reference]),
            Ok(Some(Value::Short(32)))
        ));
    }

    #[test]
    fn peer_method_can_query_integrity_sensitive_array_support() {
        use super::super::{
            Entry, HeapArray, InstanceFields, Invocation, MethodSignature, MethodType, Program,
        };

        // Return the OR of the platform capability and the argument's array property.
        let method = Program::link(
            Entry::Method(MethodSignature {
                invocation: Invocation::Static,
                arguments: [MethodType::Object].into(),
                result: Some(MethodType::Short),
            }),
            &[2, 0x10, 0x8d, 0, 0, 0x18, 0x8d, 0, 1, 0x55, 0x78],
            &[[6, 0x80, 22, 2], [6, 0x80, 22, 1]],
            0x80,
            0,
            0,
        )
        .unwrap();
        assert!(method.peer_callable);
        let dirty = false.into();
        let mut arrays = alloc::vec![HeapArray::default()];
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            engines: &mut Vec::new(),
            objects: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let mut frame = method.instance_execution(heap, &dirty, Default::default(), &mut [], 0);
        let ordinary = Value::Array(0, super::super::ArrayKind::Byte);
        assert!(matches!(
            frame.invoke(&method, &[ordinary]),
            Ok(Some(Value::Short(0)))
        ));
        assert!(matches!(
            frame.sensitive_result,
            Some((super::super::sensitive::Kind::Boolean, Value::Short(0)))
        ));
        assert!(matches!(frame.invoke(&method, &[Value::Null]), Ok(None)));
        assert_eq!(frame.raised, Some(ExceptionClass::NullPointer));
        assert!(frame.sensitive_result.is_none());
        assert!(!dirty.get());
    }

    #[test]
    fn peer_queries_available_memory_in_the_servers_context() {
        use super::super::{
            Entry, InstanceFields, Invocation, MethodSignature, MethodType, Program,
        };
        use crate::security_domain::MemoryQuota;

        let method = Program::link(
            Entry::Method(MethodSignature {
                invocation: Invocation::Static,
                arguments: [MethodType::Short].into(),
                result: Some(MethodType::Short),
            }),
            &[1, 0x10, 0x1c, 0x8d, 0, 0, 0x78],
            &[[6, 0x80, 8, 16]],
            0x80,
            0,
            0,
        )
        .unwrap();
        assert!(method.peer_callable);
        let dirty = false.into();
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut Vec::new(),
            objects: &mut Vec::new(),
            engines: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let mut frame = method.instance_execution(
            heap,
            &dirty,
            AppletEnvironment {
                quota: MemoryQuota {
                    volatile: Some(73),
                    ..Default::default()
                },
                ..Default::default()
            },
            &mut [],
            0,
        );
        assert!(matches!(
            frame.invoke(&method, &[Value::Short(1)]),
            Ok(Some(Value::Short(73)))
        ));
        assert!(matches!(
            frame.invoke(&method, &[Value::Short(3)]),
            Ok(None)
        ));
        assert_eq!(frame.raised, Some(ExceptionClass::System));
        assert_eq!(frame.reasons[ExceptionClass::System as usize], 1);
    }

    #[test]
    fn peer_memory_query_reserves_both_output_words_before_writing() {
        use super::super::{
            ArrayKind, Entry, HeapArray, InstanceFields, Invocation, MethodSignature, MethodType,
            Program,
        };
        let program = Program::link(
            Entry::Method(MethodSignature {
                invocation: Invocation::Static,
                arguments: [MethodType::ShortArray].into(),
                result: None,
            }),
            &[3, 0x10, 0x18, 0x04, 0x04, 0x8d, 0, 0, 0x7a],
            &[[6, 0x80, 8, 22]],
            0x80,
            0,
            0,
        )
        .unwrap();
        assert!(program.peer_callable);
        let mut arrays = alloc::vec![HeapArray {
            kind: ArrayKind::Short,
            bytes: alloc::vec![0x33; 6],
            ..Default::default()
        }];
        let dirty = false.into();
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            objects: &mut Vec::new(),
            engines: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let mut frame = program.instance_execution(heap, &dirty, Default::default(), &mut [], 0);
        frame.environment.quota.volatile = Some(0x10002);
        let cost = size_of::<PeerUndo>() as i16;
        frame.delegated = Some(CallState {
            new_package_objects: Default::default(),
            touched_elements: Default::default(),
            object_words: Default::default(),
            package_bytes: Default::default(),
            foreign_package: None,
            static_words: None,
            global_array_owner: 0,
            previous: None,
            install_storage: None,
            library_fields: Default::default(),
            selected_context: true,
            budget: Some(cost),
            changes: Vec::new(),
        });
        let destination = Value::Array(0, ArrayKind::Short);
        frame.invoke(&program, &[destination]).unwrap();
        assert_eq!(frame.raised.take(), Some(ExceptionClass::Transaction));
        assert_eq!(frame.reasons[ExceptionClass::Transaction as usize], 3);
        assert_eq!(frame.arrays[0].bytes, [0x33; 6]);
        let call = frame.delegated.as_mut().unwrap();
        assert_eq!(call.budget, Some(cost));
        assert!(call.changes.is_empty());
        call.budget = Some(2 * cost);
        frame.invoke(&program, &[destination]).unwrap();
        assert!(frame.raised.is_none());
        assert_eq!(frame.arrays[0].bytes, [0x33, 0x33, 0, 1, 0, 2]);
    }

    #[test]
    fn peer_aid_copies_reserve_the_whole_destination_before_writing() {
        use super::super::{
            AppletEnvironment, ArrayKind, Entry, HeapArray, InstanceFields, Invocation,
            MethodSignature, MethodType, Program,
        };
        let aids = [alloc::vec![1, 2, 3, 4, 5]];
        for token in [3, 5] {
            let mut method = alloc::vec![5, 0x10, 0x8d, 0, 0]; // JCSystem.getAID()
            if token == 5 {
                method.push(0x05); // source offset 2
            }
            method.extend([0x18, 0x04]); // destination, offset 1
            if token == 5 {
                method.push(0x03); // copy remaining bytes
            }
            method.extend([0x8b, 0, 1, 0x78]); // invokevirtual, sreturn
            let program = Program::link(
                Entry::Method(MethodSignature {
                    invocation: Invocation::Static,
                    arguments: [MethodType::Buffer].into(),
                    result: Some(MethodType::Short),
                }),
                &method,
                &[[6, 0x80, 8, 3], [3, 0x80, 6, token]],
                0x80,
                0,
                0,
            )
            .unwrap();
            assert!(program.peer_callable);
            let mut arrays = alloc::vec![HeapArray {
                kind: ArrayKind::Byte,
                bytes: alloc::vec![0xaa; 7],
                ..Default::default()
            }];
            let dirty = false.into();
            let heap = InstanceFields {
                slots: &[],
                arrays: &mut arrays,
                objects: &mut Vec::new(),
                engines: &mut Vec::new(),
                pins: &mut Vec::new(),
            };
            let mut frame = program.instance_execution(
                heap,
                &dirty,
                AppletEnvironment {
                    aids: &aids,
                    ..Default::default()
                },
                &mut [],
                0,
            );
            let cost = size_of::<PeerUndo>() as i16;
            frame.delegated = Some(CallState {
                new_package_objects: Default::default(),
                touched_elements: Default::default(),
                object_words: Default::default(),
                package_bytes: Default::default(),
                foreign_package: None,
                static_words: None,
                global_array_owner: 0,
                previous: None,
                install_storage: None,
                library_fields: Default::default(),
                selected_context: true,
                budget: Some(cost),
                changes: Vec::new(),
            });
            let args = [Value::Array(0, ArrayKind::Byte)];
            assert!(frame.invoke(&program, &args).unwrap().is_none());
            assert_eq!(frame.raised.take(), Some(ExceptionClass::Transaction));
            assert_eq!(frame.reasons[ExceptionClass::Transaction as usize], 3);
            assert_eq!(frame.arrays[0].bytes, [0xaa; 7]);
            let call = frame.delegated.as_mut().unwrap();
            assert_eq!(call.budget, Some(cost));
            assert!(call.changes.is_empty());
            let expected = if token == 3 {
                &aids[0][..]
            } else {
                &aids[0][2..]
            };
            let count = expected.len() as i16;
            call.budget = Some(count * cost);
            assert_eq!(
                frame.invoke(&program, &args).unwrap().unwrap().short(),
                Ok(count)
            );
            assert_eq!(&frame.arrays[0].bytes[1..1 + expected.len()], expected);
            let call = frame.delegated.as_ref().unwrap();
            assert_eq!(call.budget, Some(0));
            assert_eq!(call.changes.len(), expected.len());
        }
    }

    #[test]
    fn peer_wait_extension_observes_the_current_apdu_transfer_mode() {
        use super::super::{
            ApduError, Entry, InstanceFields, Invocation, MethodSignature, Program,
        };

        // CAP invokestatic APDU.waitExtension(), then return.
        let method = Program::link(
            Entry::Method(MethodSignature {
                invocation: Invocation::Static,
                arguments: [].into(),
                result: None,
            }),
            &[0, 0, 0x8d, 0, 0, 0x7a],
            &[[6, 0x80, 10, 3]],
            0x80,
            0,
            0,
        )
        .unwrap();
        assert!(method.peer_callable);
        let dirty = false.into();
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut Vec::new(),
            engines: &mut Vec::new(),
            objects: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let mut frame = method.instance_execution(heap, &dirty, Default::default(), &mut [], 0);
        frame.invoke(&method, &[]).unwrap();
        assert_eq!(frame.raised, None);
        for state in [-1, -4] {
            frame.output = super::super::Outgoing::Interrupted(state);
            frame.invoke(&method, &[]).unwrap();
            assert_eq!(frame.raised.take(), Some(ExceptionClass::ApduError));
            assert_eq!(frame.reasons[ExceptionClass::ApduError as usize], 4);
        }
        frame.output = Default::default();
        frame.no_chaining = true;
        frame.invoke(&method, &[]).unwrap();
        assert_eq!(frame.raised, Some(ExceptionClass::ApduError));
        assert_eq!(
            frame.reasons[ExceptionClass::ApduError as usize],
            ApduError::IllegalUse as u16
        );
    }

    #[test]
    fn failed_peer_array_store_keeps_unused_commit_capacity() {
        use super::super::{ArrayKind, Entry, HeapArray, InstanceFields, Program, Shared};
        let method = Program::link(Entry::Process, &[0, 0x20, 0x7a], &[], 0x80, 0, 0).unwrap();
        let mut arrays = alloc::vec![HeapArray {
            package_id: Some(Shared::new(-1)),
            kind: ArrayKind::Short,
            bytes: alloc::vec![0, 5],
            ..Default::default()
        }];
        let dirty = false.into();
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            engines: &mut Vec::new(),
            objects: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let mut frame = method.instance_execution(heap, &dirty, Default::default(), &mut [], 0);
        let budget = (2 * size_of::<(Option<usize>, i16, usize, u8)>()) as i16;
        frame.delegated = Some(CallState {
            new_package_objects: Default::default(),
            touched_elements: Default::default(),
            object_words: Default::default(),
            package_bytes: Default::default(),
            foreign_package: Some(0),
            static_words: None,
            global_array_owner: 0,
            previous: None,
            install_storage: None,
            library_fields: Default::default(),
            selected_context: false,
            budget: Some(budget),
            changes: Vec::new(),
        });
        // sastore needs space for both the package heap and the instance view.
        let value = Value::Array(0, ArrayKind::Short);
        let accepted = frame.prepare_peer_store(value, 0, Value::Short(9)).unwrap();
        assert!(!accepted);
        assert_eq!(frame.raised, Some(ExceptionClass::Transaction));
        let call = frame.delegated.unwrap();
        assert_eq!(call.budget, Some(budget));
        assert!(call.package_bytes.is_empty());
        assert!(call.changes.is_empty());
    }

    #[test]
    fn rejected_peer_publication_preserves_commit_capacity() {
        use super::super::{ArrayKind, Entry, HeapArray, InstanceFields, Program, Shared};
        let method = Program::link(Entry::Process, &[0, 0x20, 0x7a], &[], 0x80, 0, 0).unwrap();
        let mut arrays = alloc::vec![
            HeapArray {
                package_id: Some(Shared::new(-1)),
                kind: ArrayKind::Reference,
                bytes: alloc::vec![0, 0],
                ..Default::default()
            },
            HeapArray {
                kind: ArrayKind::Short,
                bytes: alloc::vec![0, 1],
                ..Default::default()
            }
        ];
        let dirty = false.into();
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            engines: &mut Vec::new(),
            objects: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let mut environment = super::super::AppletEnvironment::default();
        environment.quota.nonvolatile = Some(512);
        let mut frame = method.instance_execution(heap, &dirty, environment, &mut [], 0);
        frame.delegated = Some(CallState {
            new_package_objects: Default::default(),
            touched_elements: Default::default(),
            object_words: Default::default(),
            package_bytes: Default::default(),
            foreign_package: Some(0),
            static_words: None,
            global_array_owner: 0,
            previous: None,
            install_storage: None,
            library_fields: Default::default(),
            selected_context: false,
            budget: Some(1024),
            changes: Vec::new(),
        });
        frame
            .access_word_array(
                Value::Array(0, ArrayKind::Reference),
                0,
                Some(Value::Array(1, ArrayKind::Short)),
                ArrayKind::Reference,
            )
            .unwrap();
        assert_eq!(frame.raised, Some(ExceptionClass::System));
        let call = frame.delegated.unwrap();
        assert_eq!(call.budget, Some(1024));
        assert!(call.changes.is_empty());
        assert!(call.package_bytes.is_empty());
    }

    #[test]
    fn foreign_static_store_reserves_undo_space_before_promoting_a_helper() {
        use super::super::{
            ArrayKind, Entry, FieldType, HeapArray, HeapObject, InstanceFields, Program,
        };
        let program = Program::link(Entry::Process, &[0, 0x20, 0x7a], &[], 0x80, 0, 0).unwrap();
        let dirty = false.into();
        let static_dirty = false.into();
        let statics = [0.into(), 0.into()];
        let package = core::cell::RefCell::default();
        let schemas = [(7, Vec::new())].into();
        let mut undo = BTreeMap::new();
        let heap = InstanceFields {
            slots: &[],
            engines: &mut Vec::new(),
            pins: &mut Vec::new(),
            objects: &mut alloc::vec![HeapObject {
                class: Some(7),
                ..Default::default()
            }],
            arrays: &mut alloc::vec![HeapArray {
                kind: ArrayKind::Byte,
                ..Default::default()
            }],
        };
        let mut frame = program.instance_execution(
            heap,
            &dirty,
            AppletEnvironment {
                statics: &statics,
                static_dirty: Some(&static_dirty),
                package_arrays: Some(&package),
                interfaces: Some(&program.interfaces),
                object_schemas: Some(&schemas),
                ..Default::default()
            },
            &mut [],
            0,
        );
        // Leave enough room for the object publication alone, but not the static.
        let promotion =
            (size_of::<PeerUndo>() + size_of::<(usize, crate::Weak<u16>, Vec<i16>)>()) as i16;
        let slot = size_of::<(usize, i16)>() as i16;
        frame.delegated = Some(CallState {
            new_package_objects: Default::default(),
            touched_elements: Default::default(),
            object_words: Default::default(),
            package_bytes: Default::default(),
            foreign_package: Some(0),
            static_words: Some(&mut undo),
            global_array_owner: 0,
            previous: None,
            install_storage: None,
            library_fields: Default::default(),
            selected_context: false,
            budget: Some(promotion),
            changes: Vec::new(),
        });
        for (index, ty, value, budget) in [
            (0, FieldType::Helper(7), Value::Object(0), promotion),
            (1, FieldType::ByteArray, Value::Array(0, ArrayKind::Byte), 0),
        ] {
            frame.delegated.as_mut().unwrap().budget = Some(budget);
            frame
                .static_field(&program.interfaces, index, ty, Some(value))
                .unwrap();
            assert_eq!(frame.raised.take(), Some(ExceptionClass::Transaction));
            assert_eq!(frame.reasons[ExceptionClass::Transaction as usize], 3);
            assert_eq!(frame.delegated.as_ref().unwrap().budget, Some(budget));
            assert!(frame.delegated.as_ref().unwrap().changes.is_empty());
            assert_eq!(statics[index].get(), 0);
            assert!(!static_dirty.get() && !dirty.get());
            assert!(!package.borrow().has_roots());
            assert!(frame.objects[0].package_id.is_none() && frame.arrays[0].package_id.is_none());
        }
        frame.delegated.as_mut().unwrap().budget = Some(promotion + slot);
        frame
            .static_field(
                &program.interfaces,
                0,
                FieldType::Helper(7),
                Some(Value::Object(0)),
            )
            .unwrap();
        assert!(frame.raised.is_none());
        assert_eq!(frame.delegated.as_ref().unwrap().budget, Some(0));
        assert!(static_dirty.get() && dirty.get());
        assert_eq!(statics[0].get(), super::super::package_graph::handle(1));
        drop(frame);
        assert_eq!(undo, BTreeMap::from([(0, 0)]));
    }

    #[test]
    fn two_word_static_write_reserves_both_slots_before_saving_either() {
        let cost = size_of::<(usize, i16)>() as i16;
        let mut undo = BTreeMap::new();
        let mut call = CallState {
            new_package_objects: Default::default(),
            touched_elements: Default::default(),
            object_words: Default::default(),
            package_bytes: Default::default(),
            foreign_package: Some(0),
            static_words: Some(&mut undo),
            install_storage: None,
            library_fields: Default::default(),
            global_array_owner: 0,
            previous: None,
            selected_context: false,
            budget: Some(cost),
            changes: Vec::new(),
        };
        assert!(!call.record_statics(&[(4, 3), (9, -7)], false));
        assert_eq!(call.budget, Some(cost));
        assert!(call.static_words.as_ref().unwrap().is_empty());
        call.budget = Some(2 * cost);
        assert!(call.record_statics(&[(4, 3), (9, -7)], false));
        assert!(call.record_statics(&[(4, 8), (9, 12)], true));
        assert_eq!(call.budget, Some(0));
        assert_eq!(undo, BTreeMap::from([(4, 3), (9, -7)]));
    }

    #[test]
    fn gp_registry_bulk_write_uses_the_servers_transaction() {
        use super::super::{
            gp_registry::Method, ArrayKind, ContentState, Entry, HeapArray, InstanceFields, Program,
        };
        let program = Program::link(Entry::Process, &[0, 0x20, 0x7a], &[], 0x80, 0, 0).unwrap();
        let op = Op::Native(Native::GpRegistry(0, Method::Privileges));
        assert!(peer_instruction(&op));
        let mut arrays = alloc::vec![HeapArray {
            kind: ArrayKind::Byte,
            bytes: alloc::vec![55;3],
            ..Default::default()
        }];
        let state = core::cell::Cell::new(ContentState(7));
        let dirty = false.into();
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            engines: &mut Vec::new(),
            objects: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let mut frame = program.instance_execution(
            heap,
            &dirty,
            AppletEnvironment {
                content_state: Some(&state),
                ..Default::default()
            },
            &mut [],
            0,
        );
        let cost = size_of::<PeerUndo>() as i16;
        frame.delegated = Some(CallState {
            new_package_objects: Default::default(),
            touched_elements: Default::default(),
            object_words: Default::default(),
            package_bytes: Default::default(),
            foreign_package: None,
            static_words: None,
            global_array_owner: 0,
            previous: None,
            install_storage: None,
            library_fields: Default::default(),
            selected_context: true,
            budget: Some(2 * cost),
            changes: Vec::new(),
        });
        let args = [
            Value::GpRegistryEntry(0),
            Value::Array(0, ArrayKind::Byte),
            Value::Short(0),
        ];
        assert!(matches!(
            Method::Privileges.invoke(&mut frame, &args),
            Ok(None)
        ));
        assert_eq!(frame.raised, Some(ExceptionClass::Transaction));
        assert_eq!(frame.arrays[0].bytes, [55; 3]);
        let call = frame.delegated.as_mut().unwrap();
        assert!(call.changes.is_empty());
        assert_eq!(call.budget, Some(2 * cost));
        call.budget = Some(3 * cost);
        frame.raised = None;
        assert!(matches!(
            Method::Privileges.invoke(&mut frame, &args),
            Ok(Some(Value::Short(3)))
        ));
        assert_eq!(frame.arrays[0].bytes, [0; 3]);
        assert_eq!(frame.delegated.unwrap().changes.len(), 3);
    }

    #[test]
    fn peer_helpers_read_and_write_owned_arrays() {
        use super::super::{
            ArrayKind, Entry, HeapArray, InstanceFields, Invocation, MethodSignature, MethodType,
            Program,
        };
        let signature = MethodSignature {
            invocation: Invocation::Static,
            arguments: [MethodType::Buffer, MethodType::ShortArray].into(),
            result: Some(MethodType::Short),
        };
        // byteArray.length + byteArray[1] + shortArray[0] + Util.getShort(byteArray, 0)
        let code = [
            3, 0x20, 0x18, 0x92, 0x18, 4, 0x25, 0x41, 0x19, 3, 0x26, 0x41, 0x18, 3, 0x8d, 0, 0,
            0x41, 0x78,
        ];
        let method = Program::link(
            Entry::Method(signature),
            &code,
            &[[6, 0x80, 16, 4]],
            0x80,
            0,
            0,
        )
        .unwrap();
        assert!(method.peer_callable);
        let mut arrays = alloc::vec![
            HeapArray {
                bytes: alloc::vec![1, 0xfe],
                ..Default::default()
            },
            HeapArray {
                kind: ArrayKind::Short,
                bytes: alloc::vec![0xff, 0xf6],
                ..Default::default()
            },
        ];
        let dirty = false.into();
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut arrays,
            engines: &mut Vec::new(),
            objects: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let mut frame = method.instance_execution(heap, &dirty, Default::default(), &mut [], 0);
        let result = frame
            .invoke(
                &method,
                &[
                    Value::Array(0, ArrayKind::Byte),
                    Value::Array(1, ArrayKind::Short),
                ],
            )
            .unwrap();
        assert!(matches!(result, Some(Value::Short(500))));
        frame.arrays[0].lifetime = super::super::Lifetime::Deselect;
        let source = [Value::Array(0, ArrayKind::Byte)];
        for selected_context in [false, true] {
            frame.delegated = Some(CallState {
                new_package_objects: Default::default(),
                touched_elements: Default::default(),
                object_words: Default::default(),
                package_bytes: Default::default(),
                foreign_package: None,
                static_words: None,
                global_array_owner: 0,
                previous: None,
                install_storage: None,
                library_fields: Default::default(),
                selected_context,
                budget: None,
                changes: Vec::new(),
            });
            assert_eq!(
                frame.array_access_denied(&Op::ArrayLength, &source),
                !selected_context
            );
            assert!(
                !frame.array_access_denied(&Op::ArrayLength, &[Value::Array(1, ArrayKind::Short)])
            );
        }
        assert!(!dirty.get());
        assert!(peer_instruction(&Op::ByteStore));
        assert!(peer_instruction(&Op::ArrayWord {
            kind: ArrayKind::Short,
            write: true
        }));
    }

    #[test]
    fn peer_library_int_writes_share_the_callers_transaction() {
        use super::super::{
            library_fields, Entry, FieldType, InstanceFields, LibraryFields, Program,
        };
        let method = Program::link(Entry::Process, &[0, 0x20, 0x7a], &[], 0x80, 0, 0).unwrap();
        let image = LibraryFields::new(&[1], alloc::vec![(0, FieldType::Int)], alloc::vec![0, 7]);
        image.statics.access().dirty.set(false);
        let dirty = false.into();
        let heap = InstanceFields {
            slots: &[],
            arrays: &mut Vec::new(),
            engines: &mut Vec::new(),
            objects: &mut Vec::new(),
            pins: &mut Vec::new(),
        };
        let mut frame = method.instance_execution(heap, &dirty, Default::default(), &mut [], 0);
        for commit in [false, true] {
            frame.delegated = Some(CallState {
                new_package_objects: Default::default(),
                touched_elements: Default::default(),
                object_words: Default::default(),
                package_bytes: Default::default(),
                foreign_package: None,
                static_words: None,
                install_storage: None,
                library_fields: Default::default(),
                global_array_owner: 0,
                previous: None,
                selected_context: false,
                budget: Some(4),
                changes: Vec::new(),
            });
            for value in [0x1_0008, -0x2_0009] {
                library_fields::access(&mut frame, &image, 0, Some(Value::Int(value))).unwrap();
                assert_eq!(frame.raised, None);
                assert_eq!(
                    library_fields::access(&mut frame, &image, 0, None)
                        .unwrap()
                        .unwrap()
                        .integer()
                        .unwrap(),
                    value
                );
                assert_eq!(frame.delegated.as_ref().unwrap().budget, Some(0));
                assert!(!image.statics.access().dirty.get());
            }
            let pending = frame.delegated.take().unwrap().library_fields;
            if commit {
                pending.commit();
            } else {
                drop(pending);
            }
            assert_eq!(
                library_fields::access(&mut frame, &image, 0, None)
                    .unwrap()
                    .unwrap()
                    .integer()
                    .unwrap(),
                if commit { -0x2_0009 } else { 7 }
            );
            assert_eq!(image.statics.access().dirty.get(), commit);
        }
    }

    #[test]
    fn peer_exception_transfers_only_the_associated_framework_reason() {
        let mut server = [0; ExceptionClass::REASON_SLOTS];
        server[ExceptionClass::Iso as usize] = 0x6985;
        let mut client = [7; ExceptionClass::REASON_SLOTS];
        for class in [
            ExceptionClass::Arithmetic,
            ExceptionClass::NullPointer,
            ExceptionClass::Security,
        ] {
            class.copy_peer_reason(&server, &mut client);
            assert_eq!(client, [7; ExceptionClass::REASON_SLOTS]);
        }
        ExceptionClass::Iso.copy_peer_reason(&server, &mut client);
        assert_eq!(client[ExceptionClass::Iso as usize], 0x6985);
        assert_eq!(client[ExceptionClass::Card as usize], 7);
    }
}
