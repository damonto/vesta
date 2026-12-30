//! Typed, bounded interpreter for Classic applet process methods.
pub(super) mod aid;
mod array_logic;
pub(crate) mod basic_service;
mod ber_tag;
pub(crate) mod big_number;
mod checksum;
pub(super) mod cipher;
mod counter;
pub(super) mod digest;
mod dispatcher;
mod duration;
mod entrypoints;
mod execute;
mod execution;
mod fields;
pub(super) mod file_view;
mod geo;
mod global_arrays;
mod gp_registry;
mod gp_secure;
pub(super) mod handler;
mod heap;
mod integer;
mod interfaces;
mod library;
pub(crate) mod library_fields;
mod link;
mod math;
mod one_shot_crypto;
pub(super) mod package_arrays;
pub(crate) mod package_graph;
mod package_objects;
pub(super) mod pin;
mod random;
pub(super) mod registry;
#[cfg(feature = "local-replay")]
pub mod replay;
mod resources;
pub(super) mod rmi;
mod secret_key;
pub(super) mod security;
mod sensitive;
mod shareable;
pub(super) mod signature;
pub(super) mod string;
pub(super) mod suci;
mod suspend;
pub(crate) use suspend::Callback as SuspensionCallback;
mod t0;
mod terminal_profile;
pub(super) use t0::T0Continuation;
mod transaction;
mod util;
mod verify;

use super::application::ContentState;
use super::cap::FieldType;
use super::{ApduTransport, AppletResponse, Error, Result};
use crate::Shared;
use alloc::{collections::BTreeMap, vec, vec::Vec};
pub(crate) use heap::{
    instance_payload, instance_usage, validate_tlv_graph, ArrayKind, HeapArray, HeapObject,
    Lifetime, StaticArray,
};
use integer::IntegerOp;
pub(crate) use interfaces::{InterfaceTable, VirtualTokens};
pub(super) use library::{
    LibraryClass, LibraryClassRefs, LibraryDependencies, LibraryFieldLayout, LibraryMethodBody,
    ScalarMethod,
};
pub(crate) use library_fields::{Field as BoundLibraryField, LibraryFields};
use math::MathMethod;
use pin::{OwnerPin, PinMethod, MAX_PINS};
use resources::ResourceMethod;
use security::OneShotKind;
use security::{Engine, SecurityMethod};
pub(crate) use transaction::{BackupReferences, Transaction};

#[derive(Clone)]
enum Op {
    Raise(ExceptionClass),
    UnavailableSharedDomainKey(u16),
    UnavailableCryptoFactory {
        result: u16,
    },
    UnavailableKeyPairConstructor {
        class: u16,
        from_keys: bool,
    },
    ConstructReasonException(u16),
    FrameworkReason {
        owner: MethodType,
        write: bool,
        virtual_call: bool,
    },
    Throw,
    Null,
    Push(i16),
    Integer(IntegerOp),
    Intx(integer::Intx),
    Load(usize, bool),
    Store(usize, bool),
    TypeCheck {
        applet_class: Option<u16>,
        target: MethodType,
        cast: bool,
    },
    NewReferenceArray(u16),
    NewArray {
        kind: ArrayKind,
        transient: bool,
    },
    ArrayWord {
        kind: ArrayKind,
        write: bool,
    },
    ArrayLength,
    ByteLoad,
    ByteStore,
    Field {
        declared_here: bool,
        owner: MethodType,
        index: usize,
        implicit: bool,
        write: bool,
        ty: FieldType,
    },
    LibraryField {
        field: library_fields::Field,
        write: bool,
    },
    StaticInt {
        high: usize,
        low: usize,
        write: bool,
    },
    StaticField {
        index: usize,
        ty: FieldType,
        write: bool,
    },
    New,
    NewPin,
    NewObject,
    NewHelper {
        class: u16,
        slots: usize,
    },
    ConstructDependency(u16, u8, MethodSignature, bool),
    ConstructObject,
    ConstructEmptyHelper(u16),
    ConstructLibrary {
        owner: u16,
        method: Option<Shared<ScalarMethod>>,
        protected: bool,
    },
    TagObject(ber_tag::object_api::Call),
    TlvObject(u16, ber_tag::primitive::Method, Option<u8>),
    ConstructPin,
    ConstructAid(u16),
    BuildOwnerPin,
    Pin(PinMethod, MethodType),
    PinSuper(PinMethod, MethodType),
    Stack(StackOp),
    Construct,
    InvokeInternal(usize, MethodSignature),
    InvokeLibrary(Shared<ScalarMethod>),
    InvokeLibraryVirtual(Shared<ScalarMethod>, MethodSignature, Option<(u16, u8)>),
    InvokeDependencyVirtual(u16, u8, MethodSignature),
    InvokeDependencyStatic(u16, u8, MethodSignature),
    InvokeDependencySuper(u16, u8, MethodSignature),
    InvokeHelperVirtual(u8, MethodSignature),
    InvokeConstructor {
        method: usize,
        signature: MethodSignature,
        delegating: bool,
    },
    Equals {
        owner: MethodType,
        dispatch: EqualsDispatch,
    },
    InvokeInterface(u16, u8, MethodSignature),
    InvokeMulti {
        token: u8,
        receiver: MethodType,
    },
    AppletInstall,
    AppletShareable {
        receiver: MethodType,
        virtual_call: bool,
    },
    VirtualApplet {
        token: u8,
        local: bool,
    },
    Binary(ShortOp),
    Negate,
    Increment(usize, i16),
    Switch(usize),
    Narrow,
    Jump(usize),
    Jsr(usize),
    Ret(usize),
    Test(u8, usize),
    Security(SecurityMethod, Option<MethodType>, (u16, u8)),
    Math(MathMethod),
    AssertResult(sensitive::Method),
    GetShareable(u16),
    Counter(u16, counter::Method),
    Duration(u16, duration::Method),
    Uptime(u16),
    SecretKey(u16, secret_key::Method, u8),
    Cipher(cipher::Call),
    Signature(u16, signature::Method, u8),
    Rmi(u16, rmi::Method, Option<u8>),
    BasicService(u16, basic_service::Method, Option<u8>),
    Dispatcher(u16, dispatcher::Method),
    BigNumber(u16, big_number::Method),
    Resource(ResourceMethod),
    String(string::Method),
    ArrayLogic(array_logic::Method),
    BerTag(ber_tag::Method),
    CurrentApdu,
    CurrentBuffer,
    UiccVolatileArray,
    PrioritizedHandlerAvailable,
    TerminalProfile(terminal_profile::Method),
    SuspendUtil(suspend::Method),
    Handler(handler::Call),
    Registry(u16, registry::Method),
    SuciRegistry {
        package: u8,
        explicit: bool,
        register: bool,
    },
    Geo(geo::Call),
    FileView(u16, file_view::Method),
    ReselectingApplet,
    CardState,
    DenyCardLifecycleChange,
    GpSecureChannel(u16),
    GpSecure(gp_secure::Method, u16),
    LookupGpEntry(u16),
    GpRegistry(u16, gp_registry::Method),
    LookupCvm(u16),
    LookupGlobalService(u16),
    SetAtrHistBytes,
    CardContentState,
    SetCardContentState,
    ClaChannel,
    InspectCla(util::ClaMethod),
    Protocol,
    InBlockSize,
    OutBlockSize,
    WaitExtension,
    Call([u8; 2]),
    Return(Option<MethodType>),
}

#[derive(Clone, Copy)]
enum EqualsDispatch {
    Super,
    Virtual { applet: Option<usize> },
}

impl Op {
    fn virtual_reason(owner: MethodType, token: u8) -> Self {
        Self::FrameworkReason {
            owner,
            write: token == 2,
            virtual_call: true,
        }
    }

    // A null receiver throws before a framework method can inspect its arguments
    // or change APDU state. Arity counts logical values in the interpreter.
    fn receiver(&self, stack: &[Value], locals: &[Option<Value>]) -> Option<Value> {
        let arity = match self {
            Self::Field { implicit: true, .. } => {
                return locals.first().copied().flatten();
            }
            Self::TlvObject(owner, method, _) if *method != ber_tag::primitive::Method::Factory => {
                1 + method.arguments(*owner).len()
            }
            Self::TagObject(call) if !call.is_factory() => 1 + call.arguments().len(),
            Self::Field { write, .. } => 1 + usize::from(*write),
            Self::ConstructLibrary { method, .. } => {
                method.as_ref().map_or(1, |m| m.signature.arguments.len())
            }
            Self::InvokeInterface(_, _, sig)
            | Self::InvokeLibraryVirtual(_, sig, _)
            | Self::ConstructDependency(_, _, sig, _)
            | Self::InvokeDependencySuper(_, _, sig)
            | Self::InvokeDependencyVirtual(_, _, sig)
            | Self::InvokeHelperVirtual(_, sig) => sig.arguments.len(),
            Self::InvokeInternal(_, sig) if sig.invocation != Invocation::Static => {
                sig.arguments.len()
            }
            Self::AppletShareable { .. } => 3,
            Self::VirtualApplet { token, .. } => 1 + usize::from(*token == 7),
            Self::Resource(method) if !matches!(method, ResourceMethod::Instance) => {
                method.arguments().len()
            }
            Self::Counter(owner, method) if *method != counter::Method::Instance => {
                method.arguments(*owner).len()
            }
            Self::Duration(owner, method) if !method.factory() => method.arguments(*owner).len(),
            Self::GpSecure(m, _) => 1 + m.args().len(),
            Self::GpRegistry(_, m) => 1 + m.args().len(),
            Self::Registry(_, m) if *m != registry::Method::Entry => 1 + m.args().len(),
            Self::Geo(call) if !call.factory() => 1 + call.arity(),
            Self::FileView(_, method) if !method.factory() => 1 + method.args().len(),
            Self::Handler(call) if !call.factory() => 1 + call.args().len(),
            Self::Signature(owner, m, _) if !m.factory() => m.arguments(*owner).len(),
            Self::Cipher(call) if !call.factory() => 1 + call.arity(),
            Self::SecretKey(_, method, _) if !method.builds() => 1 + method.args().len(),
            Self::Rmi(_, method, _) if method.has_receiver() => method.arity(),
            Self::BasicService(_, method, _) => 1 + method.arity(),
            Self::Dispatcher(_, method) => 1 + method.arity(),
            Self::BigNumber(owner, method) => 1 + method.arguments(*owner).len(),
            Self::Pin(method, _) => 1 + method.arguments().len(),
            Self::Security(method, _, _) if !method.is_static() => method.arguments().len(),
            Self::FrameworkReason { write, .. } => 1 + usize::from(*write),
            Self::InvokeMulti { .. } | Self::Equals { .. } => 2,
            Self::Call([3, 2]) => 4, // register(byte[], short, byte)
            Self::Call([3, 0 | 1 | 3 | 4 | 6]) => 1,
            Self::Call([10, 1 | 2 | 6 | 7 | 10..=17]) => 1,
            Self::Call([10, 3 | 9]) => 2,
            Self::Call([10, 4 | 8]) => 3,
            Self::Call([10, 5]) => 4,
            Self::Call([6, 1]) => 2,
            Self::Call([6, 2 | 4]) => 4,
            Self::Call([6, 3]) => 3,
            Self::Call([6, 5]) => 5,
            _ => return None,
        };
        stack
            .len()
            .checked_sub(arity)
            .and_then(|i| stack.get(i))
            .copied()
    }
}

#[derive(Clone, Copy)]
enum StackOp {
    Nop,
    Pop(usize),
    Dup {
        count: usize,
        depth: usize,
    },
    Swap {
        top_words: usize,
        below_words: usize,
    },
}

trait WordSize: Copy {
    fn words(self) -> usize;

    fn store(self, locals: &mut [Option<Self>], index: usize) {
        // Overwriting the second word invalidates the original int local.
        if index != 0 && locals[index - 1].is_some_and(|v| v.words() == 2) {
            locals[index - 1] = None;
        }
        if self.words() == 2 {
            locals[index + 1] = None;
        }
        locals[index] = Some(self);
    }
}
impl WordSize for Value {
    fn words(self) -> usize {
        if matches!(self, Value::Int(_)) {
            2
        } else {
            1
        }
    }
}
impl WordSize for MethodType {
    fn words(self) -> usize {
        if self == MethodType::Int {
            2
        } else {
            1
        }
    }
}
fn words<T: WordSize>(values: &[T]) -> usize {
    values.iter().map(|v| v.words()).sum()
}

fn word_boundary<T: WordSize>(values: &[T], mut remaining: usize) -> Result<usize> {
    let mut index = values.len();
    while remaining != 0 {
        index = index.checked_sub(1).ok_or(Error::Encoding)?;
        remaining = remaining
            .checked_sub(values[index].words())
            .ok_or(Error::Encoding)?;
    }
    Ok(index)
}

impl StackOp {
    // Instructions count words. Never duplicate, remove or swap half an int.
    fn apply<T: WordSize>(self, stack: &mut Vec<T>) -> Result<()> {
        let len = stack.len();
        let boundary = |n| word_boundary(stack, n);
        match self {
            Self::Nop => (),
            Self::Pop(count) => stack.truncate(boundary(count)?),
            Self::Dup { count, depth } => {
                let start = boundary(depth)?;
                let top = boundary(count)?;
                // JVMS §7.5.18 permits at most two complete values in each group.
                if len - top > 2 || (depth > count && top - start > 2) {
                    return Err(Error::Encoding);
                }
                stack.extend_from_within(top..);
                stack[start..].rotate_right(len - top);
            }
            Self::Swap {
                top_words,
                below_words,
            } => {
                let top = boundary(top_words)?;
                let below = boundary(top_words + below_words)?;
                // Each group can contain two one-word values or one two-word value.
                stack[below..].rotate_right(len - top);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum ShortOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Shl,
    Shr,
    Ushr,
    And,
    Or,
    Xor,
}

impl ShortOp {
    fn apply(self, x: i16, y: i16) -> core::result::Result<i16, ExceptionClass> {
        let shift = (y & 31) as u32;
        Ok(match self {
            Self::Add => x.wrapping_add(y),
            Self::Sub => x.wrapping_sub(y),
            Self::Mul => x.wrapping_mul(y),
            Self::Div | Self::Rem if y == 0 => return Err(ExceptionClass::Arithmetic),
            Self::Div => x.wrapping_div(y),
            Self::Rem => x.wrapping_rem(y),
            Self::Shl => (i32::from(x) << shift) as i16,
            Self::Shr => (i32::from(x) >> shift) as i16,
            Self::Ushr => ((i32::from(x) as u32) >> shift) as i16,
            Self::And => x & y,
            Self::Or => x | y,
            Self::Xor => x ^ y,
        })
    }
}

enum SwitchKeys {
    Dense { low: i32 },
    Sparse(Vec<i32>),
}

struct Switch {
    default: usize,
    targets: Vec<usize>,
    keys: SwitchKeys,
    int_key: bool,
}

impl Switch {
    fn target(&self, key: i32) -> usize {
        let index = match &self.keys {
            SwitchKeys::Dense { low } => usize::try_from(i64::from(key) - i64::from(*low)).ok(),
            SwitchKeys::Sparse(keys) => keys.binary_search(&key).ok(),
        };
        index
            .and_then(|i| self.targets.get(i))
            .copied()
            .unwrap_or(self.default)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExceptionClass {
    CardRuntime,
    Iso,
    Transaction,
    ApduError,
    System,
    Card,
    User,
    Pin,
    Crypto,
    Util,
    Tlv,
    DateTime,
    Suci,
    Geo,
    SimView,
    UiccAccess,
    UiccSystem,
    Suspend,
    UiccAdmin,
    Toolkit,
    String,
    Service,
    Arithmetic,
    ClassCast,
    IndexBounds,
    ArrayBounds,
    ArrayStore,
    NullPointer,
    NegativeArraySize,
    Security,
    Io,
    Remote,
    Throwable,
    Checked,
    Runtime,
}

impl ExceptionClass {
    const REASON_SLOTS: usize = Self::Service as usize + 1;

    fn framework(token: u8) -> Option<Self> {
        Some(match token {
            4 => Self::Card,
            5 => Self::CardRuntime,
            7 => Self::Iso,
            11 => Self::Pin,
            12 => Self::ApduError,
            13 => Self::System,
            14 => Self::Transaction,
            15 => Self::User,
            _ => return None,
        })
    }

    fn java_lang(token: u8) -> Option<Self> {
        Some(match token {
            1 => Self::Throwable,
            2 => Self::Checked,
            3 => Self::Runtime,
            4 => Self::IndexBounds,
            5 => Self::ArrayBounds,
            6 => Self::NegativeArraySize,
            7 => Self::NullPointer,
            8 => Self::ClassCast,
            9 => Self::Arithmetic,
            10 => Self::Security,
            11 => Self::ArrayStore,
            _ => return None,
        })
    }

    fn method_type(self) -> MethodType {
        match self {
            Self::CardRuntime => MethodType::CardRuntimeException,
            Self::Transaction => MethodType::TransactionException,
            Self::System => MethodType::SystemException,
            Self::Card => MethodType::CardException,
            Self::User => MethodType::UserException,
            Self::Pin => MethodType::PinException,
            Self::Service => MethodType::ServiceException,
            Self::String => MethodType::StringException,
            Self::Suci => MethodType::SuciException,
            Self::Geo => MethodType::GeoException,
            Self::SimView => MethodType::SimViewException,
            Self::UiccAccess => MethodType::UiccException,
            Self::UiccSystem => MethodType::UiccSystemException,
            Self::Suspend => MethodType::SuspendException,
            Self::UiccAdmin => MethodType::AdminException,
            Self::Toolkit => MethodType::ToolkitException,
            Self::DateTime => MethodType::DateTimeException,
            Self::Tlv => MethodType::TlvException,
            Self::Util => MethodType::UtilException,
            Self::Crypto => MethodType::CryptoException,
            Self::ApduError => MethodType::ApduException,
            Self::Iso => MethodType::IsoException,
            Self::Arithmetic => MethodType::ArithmeticException,
            Self::ClassCast => MethodType::ClassCastException,
            Self::IndexBounds => MethodType::IndexOutOfBoundsException,
            Self::ArrayStore => MethodType::ArrayStoreException,
            Self::ArrayBounds => MethodType::ArrayIndexOutOfBoundsException,
            Self::NullPointer => MethodType::NullPointerException,
            Self::NegativeArraySize => MethodType::NegativeArraySizeException,
            Self::Security => MethodType::SecurityException,
            Self::Io => MethodType::IoException,
            Self::Remote => MethodType::RemoteException,
            Self::Throwable => MethodType::Throwable,
            Self::Checked => MethodType::Exception,
            Self::Runtime => MethodType::RuntimeException,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    GeoInfo,
    EnvelopeHandler,
    TerminalCapabilityHandler,
    UsatEnvelopeHandler,
    EnvelopeResponseHandler,
    ProactiveHandler,
    ProactiveResponseHandler,
    Object(usize),
    Shared(shareable::Reference),
    GpRegistryEntry(usize),
    GpSecureChannel(usize),
    Resources,
    Digest(usize),
    Checksum(usize),
    RandomData(usize),
    OneShot(OneShotKind, usize, u8),
    OneShotCrypto(one_shot_crypto::Handle),
    Aid(usize),
    Pin(usize),
    Array(usize, ArrayKind),
    ForeignArray(usize, ArrayKind),
    ForeignObject(usize),
    PrivateReference {
        owner: u8,
        word: i16,
        lifetime: Lifetime,
    },
    ReturnAddress(usize),
    Exception(ExceptionClass),
    Null,
    Short(i16),
    Int(i32),
    This,
    Apdu,
    Buffer,
}
// Object field words carry a stable type tag. Concrete reference fields keep
// their historical one-based indices. Zero represents null in both formats.
const OBJECT_TYPES: [FieldType; 16] = [
    FieldType::Applet,
    FieldType::Resources,
    FieldType::Aid,
    FieldType::OwnerPin,
    FieldType::Digest,
    FieldType::Checksum,
    FieldType::ByteArray,
    FieldType::BooleanArray,
    FieldType::ShortArray,
    FieldType::Object,
    FieldType::ObjectArray,
    FieldType::RandomData,
    FieldType::ExtendedPin,
    FieldType::PredecrementPin,
    FieldType::SharedApplet,
    FieldType::IntArray,
];
const INDEX_BITS: u32 = 11;
const INDEX_MASK: i16 = (1 << INDEX_BITS) - 1;
pub(super) const MAX_OBJECTS: usize = INDEX_MASK as usize;
const _: () = assert!(MAX_ARRAYS <= INDEX_MASK as usize);

fn valid_object_index(ty: FieldType, index: i16) -> bool {
    match ty {
        FieldType::Applet => matches!(index, 0 | 1), // null or this
        FieldType::Resources => index == 1,
        FieldType::SharedApplet => (1..=64).contains(&index),
        _ => (1..=INDEX_MASK).contains(&index),
    }
}

pub(super) fn pack_object(ty: FieldType, index: i16) -> Option<i16> {
    // The Shareable tag reserves 64 slots for each kind of platform SIO.
    if ty == FieldType::GpSecureChannel {
        return (1..=64)
            .contains(&index)
            .then_some((14 << INDEX_BITS) | (128 + index));
    }
    if ty == FieldType::GpRegistryEntry {
        return (1..=64)
            .contains(&index)
            .then_some((14 << INDEX_BITS) | (64 + index));
    }
    let tag = OBJECT_TYPES.iter().position(|kind| *kind == ty)? as i16;
    valid_object_index(ty, index).then_some((tag << INDEX_BITS) | index)
}

pub(super) fn unpack_object(word: i16) -> Option<(FieldType, i16)> {
    let ty = *OBJECT_TYPES.get((word as u16 >> INDEX_BITS) as usize)?;
    let index = word & INDEX_MASK;
    if ty == FieldType::SharedApplet && (129..=192).contains(&index) {
        return Some((FieldType::GpSecureChannel, index - 128));
    }
    if ty == FieldType::SharedApplet && (65..=128).contains(&index) {
        return Some((FieldType::GpRegistryEntry, index - 64));
    }
    valid_object_index(ty, index).then_some((ty, index))
}

// Object and interface fields carry a tag distinguishing their possible runtime referents.
pub(super) fn effective_field(declared: FieldType, word: i16) -> Option<(FieldType, i16)> {
    if matches!(declared, FieldType::Object | FieldType::Interface(_)) {
        unpack_object(word)
    } else if matches!(declared, FieldType::Helper(_)) && word < 0 {
        // InitializedMessageDigest fields store positive applet object indices
        // or negative native digest indices. Heap tracing checks class and factory.
        Some((FieldType::Digest, word.checked_neg()?))
    } else if declared.allows_object_index() && word < 0 {
        Some((FieldType::Object, word.checked_neg()?))
    } else {
        Some((declared, word))
    }
}

impl Value {
    fn persistent_reference(self, pins: &[OwnerPin]) -> Option<(FieldType, i16)> {
        let (ty, index) = match self {
            Self::Object(id) => (FieldType::Object, id),
            Self::Shared(reference) => (FieldType::SharedApplet, reference.applet_owner()?),
            Self::GpSecureChannel(owner) => (FieldType::GpSecureChannel, owner),
            Self::GpRegistryEntry(owner) => (FieldType::GpRegistryEntry, owner),
            Self::Null => return Some((FieldType::Applet, 0)),
            Self::This => return Some((FieldType::Applet, 1)),
            Self::Resources => return Some((FieldType::Resources, 1)),
            Self::Aid(id) => (FieldType::Aid, id),
            Self::Digest(id) => (FieldType::Digest, id),
            Self::Checksum(id) => (FieldType::Checksum, id),
            Self::RandomData(id) => (FieldType::RandomData, id),
            Self::Pin(id) => (pins.get(id)?.kind.field_type(), id),
            Self::Array(id, kind) => (
                match kind {
                    ArrayKind::Boolean => FieldType::BooleanArray,
                    ArrayKind::Byte => FieldType::ByteArray,
                    ArrayKind::Short => FieldType::ShortArray,
                    ArrayKind::Int => FieldType::IntArray,
                    ArrayKind::Reference => FieldType::ObjectArray,
                },
                id,
            ),
            _ => return None,
        };
        Some((ty, i16::try_from(index.checked_add(1)?).ok()?))
    }

    fn from_reference(ty: FieldType, word: i16) -> Option<Self> {
        if word == 0 {
            return Some(Self::Null);
        }
        if ty.allows_object_index() && word < 0 {
            return Some(Self::Object(
                usize::try_from(word.checked_neg()?).ok()?.checked_sub(1)?,
            ));
        }
        let id = usize::try_from(word).ok()?.checked_sub(1)?;
        Some(match ty {
            FieldType::Object | FieldType::Helper(_) => Self::Object(id),
            FieldType::GpRegistryEntry => Self::GpRegistryEntry(id),
            FieldType::GpSecureChannel => Self::GpSecureChannel(id),
            FieldType::SharedApplet => {
                Self::Shared(shareable::Reference::applet(u8::try_from(id).ok()?))
            }
            FieldType::This | FieldType::Applet if id == 0 => Self::This,
            FieldType::Resources if id == 0 => Self::Resources,
            FieldType::Aid => Self::Aid(id),
            FieldType::Digest => Self::Digest(id),
            FieldType::Checksum => Self::Checksum(id),
            FieldType::RandomData => Self::RandomData(id),
            FieldType::Pin
            | FieldType::OwnerPin
            | FieldType::ExtendedPin
            | FieldType::PredecrementPin => Self::Pin(id),
            _ => Self::Array(id, ty.array_kind()?),
        })
    }

    /// Resolve a reference against the allocation journal of the outer transaction.
    fn allocation_in(self, transaction_owner: usize) -> Option<Allocation> {
        let (owner, local) = match self {
            Self::PrivateReference { owner, word, .. } => {
                (usize::from(owner), Self::unpack_reference(word)?)
            }
            Self::Shared(reference) => (usize::from(reference.owner), reference.local_value()),
            local => (transaction_owner, local),
        };
        if owner != transaction_owner {
            return match local {
                Self::Object(id) => Some(Allocation::PeerObject(owner, id)),
                _ => None,
            };
        }
        match local {
            Self::Array(id, _) => Some(Allocation::Array(id)),
            Self::Pin(id) => Some(Allocation::Pin(id)),
            Self::Object(id) => Some(Allocation::Object(id)),
            Self::Digest(id) | Self::Checksum(id) | Self::RandomData(id) => {
                Some(Allocation::Engine(id))
            }
            _ => None,
        }
    }

    fn unpack_reference(word: i16) -> Option<Self> {
        let (ty, index) = unpack_object(word)?;
        Self::from_reference(ty, index)
    }

    fn short(self) -> Exec<i16> {
        if let Self::Short(x) = self {
            Ok(x)
        } else {
            Err(FAULT)
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MethodType {
    /// One untyped argument word in an unreferenced stripped method.
    /// Reserves a local slot but accepts no value at a call site.
    Unused,
    Interface(u16),
    Helper(u16),
    Resources,
    IoException,
    RemoteException,
    Throwable,
    Exception,
    RuntimeException,
    ArithmeticException,
    ClassCastException,
    IndexOutOfBoundsException,
    ArrayIndexOutOfBoundsException,
    ArrayStoreException,
    NullPointerException,
    NegativeArraySizeException,
    SecurityException,
    CardException,
    UserException,
    PinException,
    OwnerPin,
    ExtendedPin,
    PredecrementPin,
    Pin,
    CryptoException,
    UtilException,
    TlvException,
    SuciException,
    GeoException,
    SimViewException,
    UiccException,
    UiccSystemException,
    SuspendException,
    AdminException,
    ToolkitException,
    DateTimeException,
    StringException,
    ServiceException,
    Digest,
    Checksum,
    RandomData,
    OneShot(OneShotKind),
    CardRuntimeException,
    IsoException,
    TransactionException,
    ApduException,
    SystemException,
    Aid,
    Object,
    ExtendedLength {
        implemented_by_this: bool,
    },
    MultiSelectable {
        implemented_by_this: bool,
    },
    Applet,
    Short,
    Int,
    BooleanArray,
    ShortArray,
    IntArray,
    ObjectArray,
    TypedArray(u16),
    Buffer,
    Apdu,
    This,
}

impl MethodType {
    fn exception_parent(self) -> Option<Self> {
        match self {
            Self::IsoException
            | Self::ServiceException
            | Self::StringException
            | Self::SuciException
            | Self::GeoException
            | Self::SimViewException
            | Self::UiccException
            | Self::UiccSystemException
            | Self::SuspendException
            | Self::AdminException
            | Self::ToolkitException
            | Self::DateTimeException
            | Self::TlvException
            | Self::UtilException
            | Self::CryptoException
            | Self::PinException
            | Self::TransactionException
            | Self::ApduException
            | Self::SystemException => Some(Self::CardRuntimeException),
            Self::ArrayIndexOutOfBoundsException => Some(Self::IndexOutOfBoundsException),
            Self::CardRuntimeException
            | Self::IndexOutOfBoundsException
            | Self::ArrayStoreException
            | Self::NegativeArraySizeException
            | Self::SecurityException
            | Self::NullPointerException
            | Self::ArithmeticException
            | Self::ClassCastException => Some(Self::RuntimeException),
            Self::UserException => Some(Self::CardException),
            Self::RemoteException => Some(Self::IoException),
            Self::RuntimeException | Self::CardException | Self::IoException => {
                Some(Self::Exception)
            }
            Self::Exception => Some(Self::Throwable),
            _ => None,
        }
    }

    fn exception_ancestors(self) -> impl Iterator<Item = Self> {
        core::iter::successors(Some(self), |ty| ty.exception_parent())
    }

    fn accepts(self, value: Value) -> bool {
        match self {
            Self::Unused => false,
            Self::Interface(_) | Self::Helper(_) => value == Value::Null, // Non-null helpers require the instance heap.
            Self::Resources => matches!(value, Value::Resources | Value::Null),
            Self::OwnerPin | Self::ExtendedPin | Self::PredecrementPin => value == Value::Null,
            Self::Pin => matches!(value, Value::Pin(_) | Value::Null),
            Self::RandomData => matches!(
                value,
                Value::RandomData(_) | Value::OneShot(OneShotKind::Random, ..) | Value::Null
            ),
            Self::OneShot(kind) => {
                value == Value::Null || matches!(value, Value::OneShot(k, ..) if k == kind)
            }
            Self::Checksum => matches!(value, Value::Checksum(_) | Value::Null),
            Self::Digest => matches!(
                value,
                Value::Digest(_)
                    | Value::OneShot(OneShotKind::Digest | OneShotKind::InitializedDigest, ..)
                    | Value::Null
            ),
            Self::Aid => matches!(value, Value::Null | Value::Aid(_)),
            Self::Object => !matches!(
                value,
                Value::Short(_) | Value::Int(_) | Value::ReturnAddress(_)
            ),
            Self::IsoException
            | Self::ServiceException
            | Self::StringException
            | Self::SuciException
            | Self::GeoException
            | Self::SimViewException
            | Self::UiccException
            | Self::UiccSystemException
            | Self::SuspendException
            | Self::AdminException
            | Self::ToolkitException
            | Self::DateTimeException
            | Self::TlvException
            | Self::UtilException
            | Self::CryptoException
            | Self::PinException
            | Self::TransactionException
            | Self::ApduException
            | Self::SystemException
            | Self::CardRuntimeException
            | Self::ArithmeticException
            | Self::ClassCastException
            | Self::IndexOutOfBoundsException
            | Self::ArrayIndexOutOfBoundsException
            | Self::ArrayStoreException
            | Self::NegativeArraySizeException
            | Self::SecurityException
            | Self::NullPointerException
            | Self::RuntimeException
            | Self::Exception
            | Self::CardException
            | Self::UserException
            | Self::IoException
            | Self::RemoteException
            | Self::Throwable => match value {
                Value::Exception(class) => class
                    .method_type()
                    .exception_ancestors()
                    .any(|ty| ty == self),
                Value::Null => true,
                _ => false,
            },
            Self::ExtendedLength {
                implemented_by_this,
            }
            | Self::MultiSelectable {
                implemented_by_this,
            } => value == Value::Null || (implemented_by_this && value == Value::This),
            Self::Short => matches!(value, Value::Short(_)),
            Self::Int => matches!(value, Value::Int(_)),
            Self::BooleanArray => {
                matches!(
                    value,
                    Value::Array(_, ArrayKind::Boolean)
                        | Value::ForeignArray(_, ArrayKind::Boolean)
                        | Value::Null
                )
            }
            Self::TypedArray(_) => value == Value::Null,
            Self::ObjectArray => {
                matches!(
                    value,
                    Value::Array(_, ArrayKind::Reference)
                        | Value::ForeignArray(_, ArrayKind::Reference)
                        | Value::Null
                )
            }
            Self::IntArray => matches!(
                value,
                Value::Array(_, ArrayKind::Int)
                    | Value::ForeignArray(_, ArrayKind::Int)
                    | Value::Null
            ),
            Self::ShortArray => matches!(
                value,
                Value::Array(_, ArrayKind::Short)
                    | Value::ForeignArray(_, ArrayKind::Short)
                    | Value::Null
            ),
            Self::Buffer => matches!(
                value,
                Value::Buffer
                    | Value::Array(_, ArrayKind::Byte)
                    | Value::ForeignArray(_, ArrayKind::Byte)
                    | Value::Null
            ),
            Self::Apdu => matches!(value, Value::Apdu | Value::Null),
            Self::Applet | Self::This => matches!(value, Value::This | Value::Null),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Invocation {
    HelperConstructor(u16),
    HelperPrivate(u16),
    HelperVirtual(u16, u8),
    Constructor,
    Static,
    Private,
    Virtual(u8),
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct MethodSignature {
    pub invocation: Invocation,
    pub arguments: Shared<[MethodType]>,
    pub result: Option<MethodType>,
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Entry {
    Method(MethodSignature),
    Select,
    Deselect,
    Install,
    Constructor,
    Process,
}

type ImportedFields = BTreeMap<(u16, u8), library_fields::Field>;

#[derive(Clone, Copy, Default)]
pub(super) struct Imports<'a> {
    pub library_dependencies: Option<&'a LibraryDependencies>,
    pub applet_event: Option<u16>,
    pub applet_ancestors: &'a [u16],
    pub interfaces: &'a [u16],
    pub external_classes: &'a [u16],
    pub external_interfaces: &'a [super::cap::ImportedInterface],
    pub framework: u8,
    pub multiselectable: bool,
    pub java_io: Option<u8>,
    pub java_rmi: Option<u8>,
    pub framework_service: Option<u8>,
    pub java_lang: Option<u8>,
    pub globalplatform: Option<u8>,
    pub string: Option<u8>,
    pub sensitive: Option<u8>,
    pub suci_package: Option<u8>,
    pub geo_package: Option<u8>,
    pub sim_access: Option<u8>,
    pub scalar_int: bool,
    pub uicc_access: Option<u8>,
    pub uicc_admin: Option<u8>,
    pub toolkit: Option<u8>,
    pub sim_toolkit: Option<u8>,
    pub usat: Option<u8>,
    pub uicc_system: Option<u8>,
    pub suspend_resume: Option<u8>,
    pub apdu_util: Option<u8>,
    pub array_logic: Option<u8>,
    pub intx: Option<u8>,
    pub tlv: Option<u8>,
    pub counter: Option<u8>,
    pub time: Option<u8>,
    pub math: Option<u8>,
    pub security: Option<u8>,
    pub crypto: Option<u8>,
    /// Imported javacardx.apdu package token and membership of the linked applet class.
    pub apdu: Option<(u8, bool)>,
}

impl Imports<'_> {
    /// Export token of a platform exception constructor taking one short reason.
    pub(super) fn reason_constructor_token(self, package: u8, class: u8) -> Option<u8> {
        let p = Some(package);
        match class {
            15 if package == self.framework => Some(1),
            7 if p == self.sim_toolkit => Some(1),
            4 | 5 | 7 | 11..=14 if package == self.framework => Some(0),
            0 if p == self.time || p == self.string => Some(0),
            1 if p == self.suci_package || p == self.uicc_admin || p == self.array_logic => Some(0),
            2 if p == self.sim_access || p == self.uicc_access || p == self.suspend_resume => {
                Some(0)
            }
            3 if p == self.geo_package => Some(0),
            4 if p == self.uicc_system => Some(0),
            6 if p == self.tlv => Some(0),
            7 if p == self.framework_service => Some(0),
            12 if p == self.security => Some(0),
            13 if p == self.toolkit => Some(0),
            _ => None,
        }
    }

    pub fn reference_type(self, class: u16, current_class: u16) -> Result<MethodType> {
        if class == current_class || self.applet_ancestors.contains(&class) {
            return Ok(MethodType::This);
        }
        if self.interfaces.binary_search(&class).is_ok()
            || super::cap::ImportedInterface::find(self.external_interfaces, class).is_some()
            || self.applet_event == Some(class)
        {
            return Ok(MethodType::Interface(class));
        }
        if class < 0x8000 || self.external_classes.binary_search(&class).is_ok() {
            return Ok(MethodType::Helper(class));
        }
        let [package, token] = class.to_be_bytes();
        if let Some((apdu, implemented_by_this)) = self.apdu {
            if (package, token) == (apdu, 0) {
                return Ok(MethodType::ExtendedLength {
                    implemented_by_this,
                });
            }
        }
        match (package, token) {
            (p, 0 | 2) if p == self.framework => Ok(MethodType::Interface(class)),
            (p, 23) if p == self.framework => Ok(MethodType::Resources),
            (p, 0..=2) if Some(p) == self.framework_service => Ok(MethodType::Interface(class)),
            (p, 3..=6) if Some(p) == self.framework_service => Ok(MethodType::Helper(class)),
            (p, 7) if Some(p) == self.framework_service => Ok(MethodType::ServiceException),
            (p, 0) if Some(p) == self.java_rmi => Ok(MethodType::Interface(class)),
            (p, 1) if Some(p) == self.java_rmi => Ok(MethodType::RemoteException),
            (p, 0) if Some(p) == self.java_io => Ok(MethodType::IoException),
            (p, 1) if p == self.framework => Ok(MethodType::Pin),
            (p, 19) if p == self.framework => Ok(MethodType::ExtendedPin),
            (p, 20) if p == self.framework => Ok(MethodType::PredecrementPin),
            (p, 9) if p == self.framework => Ok(MethodType::OwnerPin),
            (p, token @ 30..=32) if Some(p) == self.security => Ok(MethodType::OneShot(
                OneShotKind::from_class(token).ok_or(Error::Encoding)?,
            )),
            (p, 0 | 2 | 3 | 4 | 10 | 20 | 23) if Some(p) == self.security => {
                Ok(MethodType::Interface(class))
            }
            (p, token) if Some(p) == self.crypto && (1..=3).contains(&token) => {
                Ok(MethodType::Helper(class))
            }
            (p, 15 | 33) if Some(p) == self.security => Ok(MethodType::Helper(class)),
            (p, 16 | 22 | 26) if Some(p) == self.security => Ok(MethodType::Helper(class)),
            (p, 3) if Some(p) == self.globalplatform => Ok(MethodType::Helper(class)),
            (p, 0..=2 | 4..=11) if Some(p) == self.globalplatform => {
                Ok(MethodType::Interface(class))
            }
            (p, 14) if Some(p) == self.security => Ok(MethodType::RandomData),
            (p, 21) if Some(p) == self.security => Ok(MethodType::Checksum),
            (p, 11) if Some(p) == self.security => Ok(MethodType::Digest),
            (p, 0) if Some(p) == self.uicc_access || Some(p) == self.sim_access => {
                Ok(MethodType::Interface(class))
            }
            (p, 0) if Some(p) == self.suci_package => Ok(MethodType::Interface(class)),
            (p, 1) if Some(p) == self.suci_package => Ok(MethodType::SuciException),
            (p, 0..=2) if Some(p) == self.geo_package => Ok(MethodType::Interface(class)),
            (p, 3) if Some(p) == self.geo_package => Ok(MethodType::GeoException),
            (p, 4) if Some(p) == self.geo_package => Ok(MethodType::Helper(class)),
            (p, 2) if Some(p) == self.sim_access => Ok(MethodType::SimViewException),
            (p, 2) if Some(p) == self.uicc_access => Ok(MethodType::UiccException),
            (p, 0) if Some(p) == self.uicc_admin => Ok(MethodType::Interface(class)),
            (p, 2) if Some(p) == self.suspend_resume => Ok(MethodType::SuspendException),
            (p, 4) if Some(p) == self.uicc_system => Ok(MethodType::UiccSystemException),
            (p, 1) if Some(p) == self.uicc_admin => Ok(MethodType::AdminException),
            (p, 7) if Some(p) == self.sim_toolkit => Ok(MethodType::ToolkitException),
            (p, 1 | 2 | 4..=6 | 8..=10) if Some(p) == self.sim_toolkit => {
                Ok(MethodType::Interface(class))
            }
            (p, 0..=6 | 8..=10) if Some(p) == self.toolkit => Ok(MethodType::Interface(class)),
            (p, 1) if Some(p) == self.usat => Ok(MethodType::Interface(class)),
            (p, 13) if Some(p) == self.toolkit => Ok(MethodType::ToolkitException),
            (p, 0) if Some(p) == self.time => Ok(MethodType::DateTimeException),
            (p, 2) if Some(p) == self.time => Ok(MethodType::Helper(class)),
            (p, 0) if Some(p) == self.counter => Ok(MethodType::Helper(class)),
            (p, 0..=2) if Some(p) == self.math => Ok(MethodType::Helper(class)),
            (p, 0..=5) if Some(p) == self.tlv => Ok(MethodType::Helper(class)),
            (p, 0) if Some(p) == self.string => Ok(MethodType::StringException),
            (p, 6) if Some(p) == self.tlv => Ok(MethodType::TlvException),
            (p, 1) if Some(p) == self.array_logic => Ok(MethodType::UtilException),
            (p, 12) if Some(p) == self.security => Ok(MethodType::CryptoException),
            (p, 17) if p == self.framework => Ok(MethodType::MultiSelectable {
                implemented_by_this: self.multiselectable,
            }),
            (p, 3) if p == self.framework => Ok(MethodType::Applet),
            (p, 6) if p == self.framework => Ok(MethodType::Aid),
            (p, 10) if p == self.framework => Ok(MethodType::Apdu),
            (p, token) if p == self.framework => ExceptionClass::framework(token)
                .map(ExceptionClass::method_type)
                .ok_or(Error::Unsupported),
            (p, 0) if Some(p) == self.java_lang => Ok(MethodType::Object),
            (p, token) if Some(p) == self.java_lang => ExceptionClass::java_lang(token)
                .map(ExceptionClass::method_type)
                .ok_or(Error::Unsupported),
            _ => Err(Error::Unsupported),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum PersonalizationMethod {
    Application(usize),
    WithResponse(usize),
}

pub(super) struct Linkage<'a> {
    pub declaring_class: Option<u16>,
    pub interfaces: &'a Shared<InterfaceTable>,
    pub helper_fields: &'a BTreeMap<u16, Vec<FieldType>>,
    pub pool: &'a [[u8; 4]],
    pub imports: Imports<'a>,
    pub class_offset: u16,
    pub field_count: u8,
    pub field_types: Option<&'a [FieldType]>,
    pub static_fields: &'a [(usize, FieldType)],
    pub internal_methods: &'a [(usize, MethodSignature)],
    pub constructor_offset: Option<usize>,
}

/// Registry capabilities indexed by instance, including for stand-alone applet calls.
#[derive(Clone, Copy, Default)]
pub(super) struct ShareableServers {
    custom_getters: u64,
    multiselectable: u64,
}

impl ShareableServers {
    pub(super) fn register(&mut self, current: usize, custom_getter: bool, multi: bool) {
        self.custom_getters |= u64::from(custom_getter) << current;
        self.multiselectable |= u64::from(multi) << current;
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct AppletEnvironment<'a> {
    pub t0_owner: Option<&'a core::cell::RefCell<crate::Weak<()>>>,
    pub t0: Option<&'a core::cell::RefCell<Option<alloc::boxed::Box<T0Continuation>>>>,
    pub cold_atr_history: Option<&'a core::cell::RefCell<Vec<u8>>>,
    pub uicc_command_array: Option<&'a core::cell::Cell<[u8; UICC_VOLATILE_BYTES]>>,
    pub gp_channel: Option<&'a dyn crate::GpChannelService>,
    pub card_reset_privilege: bool,
    pub service_directory: &'a crate::application::ServiceDirectory,
    pub grant: Option<&'a crate::application::AppletGrant>,
    pub quota: crate::security_domain::MemoryQuota,
    /// Card-wide instance pool, before charges by individual applets.
    pub instance_memory_pool: Option<crate::security_domain::LoadMemory>,
    /// Budget after other managed instances, before this instance and its Profile's EF growth.
    pub available_memory: Option<crate::security_domain::LoadMemory>,
    pub file_growth: u32,
    pub toolkit_has_tar: bool,
    pub toolkit_priority: u8,
    pub file_growth_limit: Option<u32>,
    pub gp_domain: Option<&'a [u8]>,
    pub suci_owner: Option<&'a [u8]>,
    pub peer_applets: &'a [crate::Applet],
    pub other_profile_rmi_ids: Option<&'a dyn Fn() -> Vec<u16>>,
    pub files: Option<crate::ProfileFiles<'a>>,
    pub writable_files: Option<&'a dyn crate::WritableFiles>,
    pub file_control: Option<&'a dyn crate::FileControl>,
    pub file_access: Option<&'a crate::application::FileAccess>,
    /// Direct callback while another package is selected on the originating channel.
    pub outside_selected_context: bool,
    pub terminal_profile: &'a [u8],
    pub terminal_capability: Option<&'a [u8]>,
    pub location_pending: bool,
    pub menu: Option<&'a crate::toolkit_menu::Menu>,
    pub watches: Option<&'a crate::toolkit_files::Watches>,
    pub exclusive_events: Option<&'a crate::toolkit_identifiers::ExclusiveEvents>,
    pub timers: Option<&'a crate::toolkit_identifiers::Timers>,
    pub services: Option<&'a crate::toolkit_identifiers::Services>,
    pub bip: Option<&'a crate::BipChannels>,
    pub poll_request: Option<&'a core::cell::Cell<i16>>,
    pub poll_interval: Option<u16>,
    pub poll_limit: Option<u16>,
    pub clock: Option<crate::CardClock>,
    pub entropy: Option<crate::EntropySource>,
    pub interfaces: Option<&'a InterfaceTable>,
    pub resources: Option<&'a BTreeMap<u16, Shared<[u8]>>>,
    pub object_schemas: Option<&'a BTreeMap<u16, Vec<FieldType>>>,
    pub pending_package_arrays: &'a [HeapArray],
    pub package_arrays: Option<&'a core::cell::RefCell<package_arrays::PackageArrays>>,
    pub statics: &'a [core::cell::Cell<i16>],
    pub static_dirty: Option<&'a core::cell::Cell<bool>>,
    pub aids: &'a [Vec<u8>],
    pub shareable_servers: ShareableServers,
    pub shareable_getter: Option<usize>,
    pub multi_callbacks: Option<[usize; 2]>,
    pub context_active: bool,
    pub reselecting: bool,
    pub content_state: Option<&'a core::cell::Cell<ContentState>>,
    pub other_channels: &'a [Option<usize>],
    pub current: usize,
    /// Applet selected on the channel of this entry, retained across SIO calls.
    pub selected_applet: Option<usize>,
    /// Instances in the selected or triggered applet context, for UICCPlatform scratch storage.
    pub volatile_array_contexts: u64,
    /// An installing instance is published to the registry only after install returns.
    pub installing_package: Option<(usize, &'a crate::cap::Package)>,
    pub extended_length: bool,
    pub transport: ApduTransport,
    pub select: Option<&'a Program>,
    pub deselect: Option<&'a Program>,
}

impl AppletEnvironment<'_> {
    fn can_use_volatile_array(&self, instance: usize) -> bool {
        instance < u64::BITS as usize && self.volatile_array_contexts & (1_u64 << instance) != 0
    }

    fn file_domain(&self, aid: &[u8], admin: bool) -> crate::access::FileAccessDomain {
        self.file_access
            .map(|grants| {
                if admin {
                    grants.admin_domain(aid)
                } else {
                    grants.domain(aid)
                }
            })
            .unwrap_or_default()
    }

    pub(super) fn set_instance_memory(
        &mut self,
        quota: crate::security_domain::MemoryQuota,
        pool: Option<crate::security_domain::LoadMemory>,
    ) {
        self.quota = quota;
        self.available_memory = pool.map(|available| {
            self.peer_applets
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != self.current)
                .fold(available, |n, (_, app)| {
                    n.checked_sub(app.memory_charge())
                        .unwrap_or(crate::security_domain::LoadMemory::ZERO)
                })
        });
        if let Some(budget) = self.available_memory {
            self.file_growth_limit = Some(budget.nonvolatile);
            self.file_growth = self
                .writable_files
                .and_then(|f| f.file_growth())
                .unwrap_or(0);
        }
    }
}

const UICC_VOLATILE_BYTES: usize = 256;
const MAX_METHOD_BYTES: usize = i16::MAX as usize;
// Allow one full straight-line method while bounding loops and nested calls.
const INSTRUCTION_BUDGET: u32 = MAX_METHOD_BYTES as u32;
pub(super) const MAX_ARRAYS: usize = 1024;
// A VM supporting int must be able to hold 32,767 four-byte array
// components (JCVM §2.2.4.3.3). Instance quotas are checked separately.
pub(super) const MAX_HEAP_BYTES: usize = 128 * 1024;
pub(super) struct InstallParameters<'a> {
    pub aid: &'a [u8],
    pub privileges: &'a [u8],
    pub application: &'a [u8],
}

pub(super) struct InstanceFields<'a> {
    pub slots: &'a [core::cell::Cell<i16>],
    pub arrays: &'a mut Vec<HeapArray>,
    pub engines: &'a mut Vec<Engine>,
    pub objects: &'a mut Vec<HeapObject>,
    pub pins: &'a mut Vec<OwnerPin>,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Allocation {
    Object(usize),
    PeerObject(usize, usize),
    Array(usize),
    Engine(usize),
    Pin(usize),
}

pub(super) struct ToolkitCallback<'a> {
    pub event: registry::ToolkitEvent,
    pub proactive_available: bool,
    pub envelope: Option<(u8, &'a [u8])>,
    pub response: Option<&'a mut Option<crate::PostedEnvelope>>,
}

struct Execution<'a> {
    geo_info: Option<crate::geolocation::LocationReport<'a>>,
    envelope: Option<&'a handler::Envelope<'a>>,
    capability_cursor: core::cell::Cell<i16>,
    response: handler::Response,
    proactive: handler::Proactive,
    peer_transaction: Option<shareable::TransactionAction>,
    peer_global_capacity: Option<(usize, usize)>,
    suspended_frames: Vec<SuspendedFrame>,
    volatile_array: Option<usize>,
    one_shot: [Option<Engine>; 3],
    crypto_slots: [one_shot_crypto::Slot; 2],
    one_shot_generation: [usize; 3],
    objects: &'a mut Vec<HeapObject>,
    engines: &'a mut Vec<Engine>,
    pins: &'a mut Vec<OwnerPin>,
    arrays: &'a mut Vec<HeapArray>,
    // Aborted allocations keep their indices until this entry point exits.
    // Suspended frames may still contain references to these objects.
    deleted: alloc::collections::BTreeSet<Allocation>,
    internal_methods: &'a [Program],
    call_depth: u8,
    library_class_refs: Option<Shared<LibraryClassRefs>>,
    library_programs: Option<Shared<[Program]>>,
    delegated: Option<shareable::CallState<'a>>,
    foreign_statics: alloc::collections::BTreeMap<usize, shareable::TransactionStatics<'a>>,
    raised: Option<ExceptionClass>,
    raised_object: Option<usize>,
    exception_from_applet: bool,
    library_references: Vec<library_fields::ReferenceRoot>,
    sensitive_result: Option<(sensitive::Kind, Value)>,
    reasons: [u16; ExceptionClass::REASON_SLOTS],
    fields: &'a [core::cell::Cell<i16>],
    dirty: &'a core::cell::Cell<bool>,
    buffer: &'a mut [u8],
    constructor: Option<&'a Program>,
    environment: AppletEnvironment<'a>,
    processor: &'a Program,
    allocated: bool,
    constructed: bool,
    initialized: bool,
    installing: bool,
    pending_instance_aid: Option<&'a [u8]>,
    module_registry: Option<&'a [Vec<u8>]>,
    processing: bool,
    processing_toolkit: bool,
    in_remote_method: bool,
    command_cla: u8,
    command_le: Option<usize>,
    selecting: bool,
    channel: u8,
    assigned_channel: u8,
    remaining: u32,
    transaction: Option<Transaction>,
    waiting_peer: Option<alloc::boxed::Box<shareable::SuspendedSend>>,
    t0_window: Option<t0::Window>,
    output: Outgoing,
    no_chaining: bool,
    expected: i16,
    csf_length_256: bool,
    received: Option<usize>,
    incoming: &'a [u8],
    cdata_offset: usize,
}

#[derive(Default)]
enum Outgoing {
    #[default]
    Idle,
    Started,
    Sending {
        len: usize,
        data: Vec<u8>,
        send_called: bool,
    },
    Complete(Vec<u8>),
    CombinedSend(Vec<u8>),
    Interrupted(i16),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApduError {
    IllegalUse = 1,
    BufferBounds = 2,
    BadLength = 3,
    IoError = 4,
}

impl Outgoing {
    fn start(&mut self) -> core::result::Result<(), ApduError> {
        if !matches!(self, Self::Idle) {
            return Err(ApduError::IllegalUse);
        }
        *self = Self::Started;
        Ok(())
    }
    fn length(&mut self, len: i16, maximum: i16) -> core::result::Result<(), ApduError> {
        if !matches!(self, Self::Started) {
            return Err(ApduError::IllegalUse);
        }
        if !(0..=maximum).contains(&len) {
            return Err(ApduError::BadLength);
        }
        *self = Self::Sending {
            len: len as usize,
            data: Vec::with_capacity(len as usize),
            send_called: false,
        };
        Ok(())
    }
    fn send(&mut self, buffer: &[u8], off: i16, count: i16) -> core::result::Result<(), ApduError> {
        let off = usize::try_from(off).map_err(|_| ApduError::BufferBounds)?;
        let count = usize::try_from(count).map_err(|_| ApduError::BufferBounds)?;
        let bytes = buffer
            .get(off..off + count)
            .ok_or(ApduError::BufferBounds)?;
        if matches!(self, Self::Complete(_)) && count == 0 {
            return Ok(());
        }
        let Self::Sending {
            len,
            data,
            send_called,
        } = self
        else {
            return Err(ApduError::IllegalUse);
        };
        if count > *len - data.len() {
            return Err(ApduError::IllegalUse);
        }
        data.extend_from_slice(bytes);
        *send_called = true;
        if data.len() == *len {
            *self = Self::Complete(core::mem::take(data));
        }
        Ok(())
    }
    fn send_all(
        &mut self,
        buffer: &[u8],
        off: i16,
        count: i16,
        maximum: i16,
    ) -> core::result::Result<(), ApduError> {
        self.start()?;
        self.length(count, maximum)?;
        self.send(buffer, off, count)?;
        if let Self::Complete(data) = self {
            *self = Self::CombinedSend(core::mem::take(data));
        }
        Ok(())
    }
    fn finish(self, no_chaining: bool) -> Vec<u8> {
        match self {
            Self::Complete(data) | Self::CombinedSend(data) => data,
            Self::Idle | Self::Started | Self::Interrupted(_) => Vec::new(),
            Self::Sending { len, mut data, .. } => {
                if no_chaining {
                    data.resize(len, 0);
                }
                data
            }
        }
    }
}
/// Methods are addressed within the installed package, without borrowing its heap.
enum FrameMethod {
    Internal(usize),
    Library {
        programs: Shared<[Program]>,
        refs: Option<Shared<LibraryClassRefs>>,
        index: usize,
    },
    Process,
    Select,
    Deselect,
}

struct SuspendedFrame {
    entry_receiver: Option<Value>,
    method: FrameMethod,
    locals: Vec<Option<Value>>,
    stack: Vec<Value>,
    next: usize,
    sensitive: Option<sensitive::Kind>,
}

struct SavedEnvelope {
    formatted: bool,
    tag: u8,
    list: Vec<u8>,
    selected: i16,
    usat_selected: i16,
}

#[derive(Clone, Copy)]
pub(super) struct LocationReceiver(Value);

pub(super) struct ToolkitContinuation {
    geo_info: Option<crate::geolocation::SavedReport>,
    // Held until resume, cancellation, or reset drops the saved frames.
    heap_pins: Vec<Shared<()>>,
    // Innermost frame first. A second send may suspend inside any resumed frame.
    frames: Vec<SuspendedFrame>,
    envelope: Option<SavedEnvelope>,
    capability_cursor: i16,
    proactive: handler::Proactive,
    reasons: [u16; ExceptionClass::REASON_SLOTS],
    remaining: u32,
    volatile_array: Option<usize>,
    deleted: alloc::collections::BTreeSet<Allocation>,
    one_shot: [Option<Engine>; 3],
    crypto_slots: [one_shot_crypto::Slot; 2],
    one_shot_generation: [usize; 3],
    library_references: Vec<library_fields::ReferenceRoot>,
    sensitive_result: Option<(sensitive::Kind, Value)>,
}

impl ToolkitContinuation {
    pub(super) fn location_listener(
        &self,
        issuer: &crate::Applet,
    ) -> Option<crate::GeographicalLocationListener> {
        Some(self.proactive.geo_listener.as_ref()?.bind(issuer))
    }
    pub(super) fn has_pinned_peers(&self) -> bool {
        !self.heap_pins.is_empty()
    }
}

pub(crate) type ResourceDirectory = BTreeMap<u16, Shared<[u8]>>;

pub(super) type ToolkitOutcome = Option<(Vec<u8>, alloc::boxed::Box<ToolkitContinuation>)>;

struct Handler {
    exception: MethodType,
    range: core::ops::Range<usize>,
    target: usize,
}

pub struct Program {
    interfaces: Shared<InterfaceTable>,
    handlers: Vec<Handler>,
    pub(super) internal_methods: Shared<[Program]>,
    arguments: usize,
    ops: Vec<Op>,
    peer_callable: bool,
    switches: Vec<Switch>,
    locals: usize,
    stack: usize,
}
const FAULT: u16 = 0x6f00;
type Exec<T> = core::result::Result<T, u16>;

#[cfg(test)]
mod apdu_tests;

#[cfg(test)]
mod reference_tests;

#[cfg(test)]
mod control_flow_tests;
