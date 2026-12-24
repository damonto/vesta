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
mod execute;
pub(super) mod file_view;
mod geo;
mod global_arrays;
mod gp_registry;
mod gp_secure;
pub(super) mod handler;
mod integer;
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
mod resources;
pub(super) mod rmi;
mod secret_key;
pub(super) mod security;
mod sensitive;
mod shareable;
pub(super) mod signature;
pub(super) mod string;
pub(super) mod suci;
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
use integer::IntegerOp;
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
    ExtendedLength { implemented_by_this: bool },
    MultiSelectable { implemented_by_this: bool },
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

#[derive(Default)]
pub(super) struct InterfaceTable {
    pub library_resources: Option<Shared<ResourceDirectory>>,
    /// Class describes the applet reference slots but omits their exact types.
    pub stripped_local_reference_fields: bool,
    /// Framework class reference when this CAP uses AppletEvent.
    pub applet_event: Option<u16>,
    pub shareable: u16,
    pub ordinary_interfaces: alloc::collections::BTreeSet<u16>,
    pub library_interface_signatures: bool,
    pub library_array_covariance: bool,
    pub library_indirect_types: bool,
    pub library_class_array_signatures: bool,
    /// Package-visible virtual method bodies, addressed by runtime class token and private virtual token.
    pub local_virtual_methods: Option<Shared<BTreeMap<(u8, u8), usize>>>,
    /// Package-visible classes have runtime identities but no external CAP tokens.
    pub hidden_classes: BTreeMap<u8, Shared<LibraryClass>>,
    pub class_exports: BTreeMap<u8, Shared<LibraryClass>>,
    /// Public types whose identity is only needed when an importing CAP names them.
    pub type_only_exports: BTreeMap<u8, Shared<LibraryClass>>,
    /// Public instance fields of exported classes with no linked instance methods
    /// or constructors. Unused pool entries may still name these fields.
    pub unlinked_instance_fields: alloc::collections::BTreeSet<(u8, u8)>,
    /// Virtual references in a library's own package-token namespace.
    pub virtual_dependencies: alloc::collections::BTreeSet<(u16, u8)>,
    pub bound_static_calls: alloc::collections::BTreeSet<(u16, u8)>,
    pub dependency_static_targets: BTreeMap<(u16, u8), Shared<ScalarMethod>>,
    pub constructed_dependencies: alloc::collections::BTreeSet<u16>,
    /// Default implementations bound to the executing applet's type namespace.
    pub dependency_virtual_targets: BTreeMap<(u16, u8), Shared<ScalarMethod>>,
    pub class_imports: BTreeMap<u16, Shared<LibraryClass>>,
    pub static_exports: BTreeMap<(u8, u8), Shared<ScalarMethod>>,
    pub scalar_fields: Option<Shared<LibraryFields>>,
    pub field_exports: BTreeMap<(u8, u8), usize>,
    pub field_imports: ImportedFields,
    /// Library field component IDs in this client's namespace, by defining package.
    pub library_field_components: BTreeMap<Shared<[u8]>, BTreeMap<u16, u16>>,
    pub static_imports: BTreeMap<(u16, u8), Shared<ScalarMethod>>,
    /// Provider class offsets and dependency package tokens, before client relocation.
    pub library_class_tokens: Shared<BTreeMap<u16, u8>>,
    pub library_type_imports: BTreeMap<u8, Shared<[u8]>>,
    pub static_dependencies: alloc::collections::BTreeSet<Shared<[u8]>>,
    /// Export class token to local Class component offset.
    pub exported: BTreeMap<u8, u16>,
    /// Exact CAP method descriptors retained for externally visible interfaces.
    pub descriptors: BTreeMap<u16, Vec<Vec<super::cap::DescriptorType>>>,
    /// Imported class reference to defining package AID and Class component offset.
    pub imported: BTreeMap<u16, (Shared<[u8]>, u16)>,
    /// Per-declaring-class slots in the single concrete applet instance.
    pub applet_field_ranges: BTreeMap<u16, core::ops::Range<usize>>,
    /// Concrete destination of a virtual call through a family class.
    pub applet_native_slots: BTreeMap<u16, [Option<u8>; 8]>,
    pub applet_equals: Option<usize>,
    pub applet_virtuals: BTreeMap<(u16, u8), usize>,
    /// A local super implementation is either an internal program or the
    /// selected lifecycle callback (which is stored separately).
    pub applet_supers: BTreeMap<(u16, u8), Option<usize>>,
    pub tlv_package: Option<u8>,
    pub string_package: Option<u8>,
    pub util_package: Option<u8>,
    pub toolkit_package: Option<u8>,
    pub sim_toolkit_package: Option<u8>,
    pub toolkit_interface: Option<u16>,
    pub usat_package: Option<u8>,
    pub dispatcher_class: Option<u16>,
    pub remote_interfaces: BTreeMap<u16, rmi::InterfaceName>,
    pub remote_classes: BTreeMap<u16, rmi::RemoteClass>,
    pub rmi_package_name: Vec<u8>,
    pub remote_applet_class: Option<u16>,
    pub remote_marker: Option<u16>,
    pub helper_field_ranges: BTreeMap<u16, core::ops::Range<usize>>,
    pub owner_pin_slots: BTreeMap<u16, usize>,
    pub rmi_service_offsets: BTreeMap<u16, usize>,
    pub java_lang: Option<u8>,
    pub framework: Option<u8>,
    pub service_exception_class: Option<u16>,
    pub remote_exception_class: Option<u16>,
    pub io_exception_class: Option<u16>,
    pub aid_class: Option<u16>,
    pub static_aids: aid::StaticLayout,
    pub static_arrays: Vec<StaticArray>,
    pub array_fields: Vec<usize>,
    pub applet_family: Vec<u16>,
    pub array_components: BTreeMap<u16, MethodType>,
    pub suci_package: Option<u8>,
    pub geo_package: Option<u8>,
    pub sim_view_class: Option<u16>,
    pub file_view_class: Option<u16>,
    pub admin_file_view_class: Option<u16>,
    pub registry_class: Option<u16>,
    pub gp_registry_class: Option<u16>,
    pub duration_class: Option<u16>,
    pub counter_class: Option<u16>,
    pub security_package: Option<u8>,
    pub cipher_class: Option<u16>,
    pub big_number_class: Option<u16>,
    pub abstract_helpers: alloc::collections::BTreeSet<u16>,
    pub helper_parents: BTreeMap<u16, u16>,
    pub(super) library_ancestry: Option<Shared<super::cap::RuntimeParents>>,
    pub helper_virtuals: BTreeMap<(u16, u8), usize>,
    pub helper_equals_slots: BTreeMap<u16, Option<u8>>,
    pub library_equals_methods: BTreeMap<u16, usize>,
    pub virtual_tokens: BTreeMap<u16, VirtualTokens>,
    pub parents: BTreeMap<u16, Vec<u16>>,
    pub methods: BTreeMap<(u16, u8), MethodSignature>,
    pub implementations: BTreeMap<(Option<u16>, u16), Vec<usize>>,
}

/// VM 3.1 §6.9.2.7. Entries name direct superclass tokens in the
/// subclass namespace. Package-visible tokens retain their own namespace.
#[derive(Clone, Default)]
pub(crate) struct VirtualTokens {
    inherited: u8,
    mapping: Option<Shared<[u8]>>,
}

impl VirtualTokens {
    pub(crate) fn identity(inherited: u8) -> Self {
        Self {
            inherited,
            mapping: None,
        }
    }

    pub(crate) fn explicit(entries: &[u8]) -> Self {
        Self {
            inherited: 0,
            mapping: Some(entries.into()),
        }
    }

    pub(crate) fn parent_token(&self, child: u8) -> Option<u8> {
        if child >= 128 {
            return Some(child);
        }
        match &self.mapping {
            Some(entries) => entries
                .get(usize::from(child))
                .copied()
                .filter(|&t| t != 0xff),
            None => (child < self.inherited).then_some(child),
        }
    }

    pub(crate) fn child_token(&self, parent: u8) -> Option<u8> {
        if parent >= 128 {
            return Some(parent);
        }
        match &self.mapping {
            Some(entries) => entries.iter().position(|&t| t == parent).map(|i| i as u8),
            None => (parent < self.inherited).then_some(parent),
        }
    }
}

impl InterfaceTable {
    pub(super) fn initialized_digest_class(&self) -> Option<u16> {
        self.security_package
            .map(|package| u16::from_be_bytes([package, 26]))
    }

    pub(super) fn static_array_prefix<'a, T>(&self, image: &'a [T]) -> &'a [T] {
        &image[..self
            .static_arrays
            .first()
            .map_or(image.len(), |root| root.start)]
    }

    // Package array references use one-based indices into the fixed roots
    // present in the same order in every instance heap. Zero is null.
    pub(super) fn valid_static_array(&self, ty: FieldType, reference: i16) -> bool {
        reference == 0
            || usize::try_from(reference)
                .ok()
                .and_then(|word| word.checked_sub(1))
                .and_then(|id| self.static_arrays.get(id))
                .is_some_and(|root| root.ty == ty)
    }

    fn tokens(&self, class: u16) -> Option<&VirtualTokens> {
        self.virtual_tokens
            .get(&class)
            .or_else(|| Some(&self.class_imports.get(&class)?.token_map))
    }

    /// Translate the referenced slot toward the receiver. If a subclass
    /// cannot name a method added to a newer superclass, lookup resumes at
    /// the closest ancestor with a corresponding token (§7.5.57.1).
    pub(super) fn dispatch_slot(&self, receiver: u16, owner: u16, token: u8) -> Option<(u16, u8)> {
        let mut path = Vec::new();
        let mut class = receiver;
        while class != owner {
            path.push(class);
            class = self.helper_parent(class)?;
        }
        let mut slot = token;
        for child in path.into_iter().rev() {
            if let Some(map) = self.tokens(child) {
                let Some(next) = map.child_token(slot) else {
                    break;
                };
                slot = next;
            }
            class = child;
        }
        Some((class, slot))
    }

    pub(super) fn equals_slot(&self, class: u16) -> Option<u8> {
        self.helper_equals_slots
            .get(&class)
            .copied()
            .or_else(|| {
                self.class_imports
                    .get(&class)
                    .map(|definition| definition.equals_slot)
            })
            .unwrap_or(Some(0))
    }

    pub(super) fn helper_equals(&self, class: u16) -> Option<&usize> {
        core::iter::successors(Some(class), |c| self.helper_parent(*c)).find_map(|owner| {
            self.helper_virtuals
                .get(&(owner, self.equals_slot(owner)?))
                .or_else(|| self.library_equals_methods.get(&owner))
        })
    }

    fn applet_native_token(&self, owner: u16, token: u8) -> Option<u8> {
        self.applet_native_slots
            .get(&owner)
            .map_or(Some(token), |slots| {
                slots
                    .iter()
                    .position(|slot| *slot == Some(token))
                    .map(|i| i as u8)
            })
    }

    fn platform_token(&self, mut class: u16, mut token: u8) -> Option<u8> {
        while class < 0x8000 {
            token = self.tokens(class)?.parent_token(token)?;
            class = self.helper_parent(class)?;
        }
        Some(token)
    }

    pub(super) fn platform_dispatch_slot(&self, class: u16, token: u8) -> Option<(u16, u8)> {
        let mut platform = class;
        while platform < 0x8000 {
            platform = self.helper_parent(platform)?;
        }
        self.dispatch_slot(class, platform, token)
    }

    fn helper_parent(&self, class: u16) -> Option<u16> {
        let [pkg, token] = class.to_be_bytes();
        if token == 33 && Some(pkg) == self.security_package {
            return Some(u16::from_be_bytes([pkg, 15]));
        }
        if token == 2 && self.cipher_class == Some(class - 1) {
            return self.cipher_class;
        }
        self.helper_parents
            .get(&class)
            .copied()
            .or_else(|| self.class_imports.get(&class)?.library_parent)
            .or_else(|| self.library_ancestry.as_ref()?.classes.get(&class).copied())
    }

    pub(super) fn include_library_interfaces(&mut self) {
        // The verifier and snapshot tracer use this map for interface membership.
        // Library-owned implementations dispatch by virtual token in the defining package.
        let mut inherited = Vec::new();
        for &class in self.helper_parents.keys().chain(self.class_imports.keys()) {
            let hierarchy = core::iter::successors(Some(class), |id| self.helper_parent(*id));
            for ancestor in hierarchy {
                if let Some(definition) = self.class_imports.get(&ancestor) {
                    inherited.extend(
                        definition
                            .interface_slots
                            .keys()
                            .map(|&id| (Some(class), id)),
                    );
                }
            }
        }
        for entry in inherited {
            self.implementations.entry(entry).or_default();
        }
    }

    fn library_interface_slots(&self, class: u16, interface: u16) -> Option<(u16, &[u8])> {
        core::iter::successors(Some(class), |id| self.helper_parent(*id)).find_map(|id| {
            self.class_imports
                .get(&id)?
                .interface_slots
                .get(&interface)
                .map(|slots| (id, slots.as_slice()))
        })
    }

    pub(super) fn library_virtual(
        &self,
        class: u16,
        token: u8,
    ) -> Option<(u16, u8, &LibraryClass, &Shared<ScalarMethod>)> {
        let (mut class, mut token) = (class, token);
        loop {
            if let Some((definition, (method, _))) = self
                .class_imports
                .get(&class)
                .and_then(|d| Some((d.as_ref(), d.virtuals.get(&token)?)))
            {
                return Some((class, token, definition, method));
            }
            if let Some(map) = self.tokens(class) {
                token = map.parent_token(token)?;
            }
            class = self.helper_parent(class)?;
        }
    }

    pub(crate) fn gp_interface(&self, ty: FieldType, interface: u16) -> bool {
        interface == self.shareable
            || self.gp_registry_class.is_some_and(|id| {
                interface
                    == if ty == FieldType::GpSecureChannel {
                        id - 2
                    } else {
                        id
                    }
            })
    }

    fn interface_ancestors(&self, id: u16) -> &[u16] {
        self.parents
            .get(&id)
            .or_else(|| self.library_ancestry.as_ref()?.interfaces.get(&id))
            .map_or(&[], Vec::as_slice)
    }

    fn exception_class(&self, class: u16) -> Option<ExceptionClass> {
        let root = core::iter::successors(Some(class), |c| self.helper_parent(*c)).last()?;
        if let Some(imported) = self.class_imports.get(&root) {
            return ExceptionClass::java_lang(imported.lang_parent);
        }
        self.platform_exception_class(root)
    }

    // Match a platform class itself, without widening an application class to its ancestor.
    fn platform_exception_class(&self, class: u16) -> Option<ExceptionClass> {
        if Some(class) == self.file_view_class.map(|id| id | 2) {
            return Some(ExceptionClass::UiccAccess);
        }
        if Some(class) == self.io_exception_class {
            return Some(ExceptionClass::Io);
        }
        let [package, token] = class.to_be_bytes();
        if Some(package) == self.string_package && token == 0 {
            return Some(ExceptionClass::String);
        }
        if Some(package) == self.util_package && token == 1 {
            return Some(ExceptionClass::Util);
        }
        if Some(package) == self.tlv_package && token == 6 {
            return Some(ExceptionClass::Tlv);
        }
        if Some(package) == self.security_package && token == 12 {
            return Some(ExceptionClass::Crypto);
        }
        if Some(class) == self.admin_file_view_class.map(|c| c + 1) {
            return Some(ExceptionClass::UiccAdmin);
        }
        if Some(class) == self.duration_class.map(|c| c - 2) {
            return Some(ExceptionClass::DateTime);
        }
        if (Some(package) == self.toolkit_package && token == 13)
            || (Some(package) == self.sim_toolkit_package && token == 7)
        {
            return Some(ExceptionClass::Toolkit);
        }
        if Some(package) == self.framework {
            return ExceptionClass::framework(token);
        }
        if Some(package) == self.java_lang {
            return ExceptionClass::java_lang(token);
        }
        if self
            .suci_package
            .is_some_and(|p| class == u16::from_be_bytes([p, 1]))
        {
            Some(ExceptionClass::Suci)
        } else if Some(class) == self.service_exception_class {
            Some(ExceptionClass::Service)
        } else if self
            .geo_package
            .is_some_and(|p| class == u16::from_be_bytes([p, 3]))
        {
            Some(ExceptionClass::Geo)
        } else if Some(class) == self.sim_view_class.map(|id| id | 2) {
            Some(ExceptionClass::SimView)
        } else if Some(class) == self.remote_exception_class {
            Some(ExceptionClass::Remote)
        } else {
            None
        }
    }

    pub(super) fn rmi_service_offset(&self, class: Option<u16>) -> Option<usize> {
        self.rmi_service_offsets.get(&class?).copied()
    }

    fn is_file_view(&self, class: u16) -> bool {
        Some(class) == self.sim_view_class
            || Some(class) == self.sim_view_class.map(file_view::toolkit_context_class)
            || file_view::is_native(class, self.file_view_class)
            || file_view::is_native(class, self.admin_file_view_class)
    }

    pub(super) fn is_secret_key(&self, class: Option<u16>) -> bool {
        matches!(class.map(u16::to_be_bytes), Some([p, 10 | 20 | 23]) if Some(p) == self.security_package)
    }

    pub(super) fn owns_private_bytes(&self, class: Option<u16>) -> bool {
        handler::is_native(class, self.toolkit_package)
            || self.is_secret_key(class)
            || class.is_some_and(|id| {
                self.geo_package
                    .is_some_and(|p| id == u16::from_be_bytes([p, 0]))
                    || self.is_file_view(id)
                    || Some(id) == self.duration_class
                    || Some(id) == self.counter_class
                    || Some(id) == self.cipher_class
            })
    }

    fn common_helper(&self, a: u16, b: u16) -> Option<u16> {
        core::iter::successors(Some(a), |class| {
            let [package, token] = class.to_be_bytes();
            if (Some(package) == self.toolkit_package && token == 13)
                || Some(*class) == self.file_view_class.map(|id| id | 2)
            {
                self.framework.map(|p| u16::from_be_bytes([p, 5]))
            } else if Some(*class) == self.io_exception_class {
                self.java_lang.map(|p| u16::from_be_bytes([p, 2]))
            } else if Some(*class) == self.remote_exception_class {
                self.io_exception_class
                    .or_else(|| self.java_lang.map(|p| u16::from_be_bytes([p, 2])))
            } else if Some(package) == self.java_lang && (2..=3).contains(&token) {
                Some(u16::from_be_bytes([package, token - 1]))
            } else if Some(package) == self.java_lang && token == 5 {
                Some(u16::from_be_bytes([package, 4]))
            } else if Some(package) == self.java_lang && (4..=11).contains(&token) {
                Some(u16::from_be_bytes([package, 3]))
            } else if Some(package) == self.framework && matches!(token, 4 | 5) {
                self.java_lang.map(|p| u16::from_be_bytes([p, token - 2]))
            } else if let Some(imported) = self.class_imports.get(class) {
                imported.library_parent.or_else(|| {
                    self.java_lang
                        .map(|p| u16::from_be_bytes([p, imported.lang_parent]))
                })
            } else {
                self.helper_parent(*class)
            }
        })
        .find(|&class| self.is_subclass(b, class))
    }

    pub(super) fn is_subclass(&self, actual: u16, expected: u16) -> bool {
        let [package, token] = expected.to_be_bytes();
        if Some(expected) == self.io_exception_class
            || (Some(package) == self.java_lang && matches!(token, 1..=11))
            || (Some(package) == self.framework && matches!(token, 4 | 5))
        {
            let Some(bound) = self
                .exception_class(expected)
                .map(ExceptionClass::method_type)
            else {
                return false;
            };
            return self.exception_class(actual).is_some_and(|class| {
                class
                    .method_type()
                    .exception_ancestors()
                    .any(|ty| ty == bound)
            });
        }
        core::iter::successors(Some(actual), |class| self.helper_parent(*class))
            .any(|class| class == expected)
    }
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
    pub file_view_selected_context: bool,
    /// Direct callback while another package is selected on the originating channel.
    pub outside_selected_context: bool,
    pub terminal_profile: &'a [u8],
    pub location_pending: bool,
    pub menu: Option<&'a crate::toolkit_menu::Menu>,
    pub watches: Option<&'a crate::toolkit_files::Watches>,
    pub exclusive_events: Option<&'a crate::toolkit_identifiers::ExclusiveEvents>,
    pub timers: Option<&'a crate::toolkit_identifiers::Timers>,
    pub services: Option<&'a crate::toolkit_identifiers::Services>,
    pub bip: Option<&'a crate::BipChannels>,
    pub poll_request: Option<&'a core::cell::Cell<i16>>,
    pub poll_interval: Option<u16>,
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
/// The reference and length survive a reset even when the elements do not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Lifetime {
    #[default]
    Persistent = 0,
    Reset = 1,
    Deselect = 2,
}
impl Lifetime {
    pub(super) fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Persistent),
            1 => Some(Self::Reset),
            2 => Some(Self::Deselect),
            _ => None,
        }
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ArrayKind {
    #[default]
    Byte = 0,
    Boolean = 0x40,
    Short = 0x80,
    Int = 0x10,
    Reference = 0xc0,
}

impl ArrayKind {
    /// The snapshot stores the number of elements as an unsigned Java short.
    pub(super) fn read_snapshot_length(self, input: &mut &[u8]) -> Result<usize> {
        let (count, rest) = input.split_first_chunk::<2>().ok_or(Error::Encoding)?;
        let count = u16::from_be_bytes(*count);
        if count > i16::MAX as u16 {
            return Err(Error::Encoding);
        }
        *input = rest;
        Ok(usize::from(count) * self.width())
    }

    /// Array type constant used by the Java Card framework allocation APIs.
    fn from_framework_type(value: i8) -> Option<Self> {
        match value {
            1 => Some(Self::Boolean),
            2 => Some(Self::Byte),
            3 => Some(Self::Short),
            4 => Some(Self::Int),
            5 => Some(Self::Reference),
            _ => None,
        }
    }

    pub(super) fn width(self) -> usize {
        match self {
            Self::Boolean | Self::Byte => 1,
            Self::Short | Self::Reference => 2,
            Self::Int => 4,
        }
    }
}

/// CAP-initialized primitive array. Its stable heap index preserves object
/// identity across package instances, while the package image owns the bytes.
pub(super) struct StaticArray {
    pub ty: FieldType,
    pub start: usize,
    pub len: usize,
}

impl StaticArray {
    pub fn heap_view(&self) -> HeapArray {
        HeapArray {
            kind: self.ty.array_kind().expect("linked primitive array"),
            bytes: alloc::vec![0; self.len],
            ..Default::default()
        }
    }

    pub fn load(&self, array: &mut HeapArray, words: &[core::cell::Cell<i16>]) {
        for (bytes, word) in array.bytes.chunks_mut(2).zip(&words[self.start..]) {
            bytes.copy_from_slice(&word.get().to_be_bytes()[..bytes.len()]);
        }
    }

    pub fn save(&self, array: &HeapArray, words: &[core::cell::Cell<i16>]) -> bool {
        let mut changed = false;
        for (bytes, slot) in array.bytes.chunks(2).zip(&words[self.start..]) {
            let word = i16::from_be_bytes([bytes[0], bytes.get(1).copied().unwrap_or(0)]);
            changed |= slot.replace(word) != word;
        }
        changed
    }
}

#[derive(Clone, Default)]
pub(super) struct HeapArray {
    pub package_id: Option<Shared<i16>>,
    /// Package class reference for anewarray. None denotes Object[] or a primitive array.
    pub component: Option<u16>,
    pub global: bool,
    /// Caller heap slot while a Shareable method borrows a global primitive array.
    /// A vacant view may be reused until the next collection renumbers local slots.
    pub peer_global: Option<usize>,
    pub global_elements: global_arrays::Elements,
    pub read_only: bool,
    pub kind: ArrayKind,
    pub bytes: Vec<u8>,
    pub lifetime: Lifetime,
}
impl HeapArray {
    pub(super) fn write_snapshot_length(&self, output: &mut Vec<u8>) {
        let count = self.bytes.len() / self.kind.width();
        output.extend((count as u16).to_be_bytes());
    }

    fn writable(&mut self) -> core::result::Result<&mut [u8], ExceptionClass> {
        if self.read_only {
            return Err(ExceptionClass::Security);
        }
        Ok(&mut self.bytes)
    }
}

#[derive(Default)]
pub(super) struct HeapObject {
    pub package_id: Option<Shared<u16>>,
    pub class: Option<u16>,
    pub fields: Vec<core::cell::Cell<i16>>,
    pub(super) mac: Option<alloc::boxed::Box<dyn signature::MacStream>>,
}

pub(super) fn instance_payload(
    objects: &[HeapObject],
    arrays: &[HeapArray],
    registry: Option<u16>,
    runtime: Option<usize>,
) -> (usize, usize) {
    let fields = objects
        .iter()
        .map(|obj| {
            if obj.class.is_some() && obj.class == registry {
                registry::BASE_FIELDS
            } else {
                obj.fields.len()
            }
        })
        .sum::<usize>()
        * size_of::<i16>();
    let mut persistent = fields;
    let mut volatile = 0;
    for (i, array) in arrays.iter().enumerate() {
        if Some(i) == runtime || array.peer_global.is_some() {
            continue;
        }
        if array.lifetime == Lifetime::Persistent {
            persistent += array.bytes.len();
        } else {
            volatile += array.bytes.len();
        }
    }
    (persistent, volatile)
}

pub(super) fn instance_usage(
    payload: (usize, usize),
    fields: usize,
    engines: usize,
    pins: &[OwnerPin],
    interfaces: Option<&InterfaceTable>,
) -> crate::security_domain::LoadMemory {
    let static_bytes: usize = interfaces.map_or(0, |i| i.static_arrays.iter().map(|a| a.len).sum());
    crate::security_domain::LoadMemory {
        nonvolatile: (payload.0 - static_bytes
            + fields * size_of::<i16>()
            + engines
            + pins.iter().map(OwnerPin::allocated_bytes).sum::<usize>())
            as u32,
        volatile: payload.1 as u32,
    }
}

pub(super) fn validate_tlv_graph(
    objects: &[HeapObject],
    arrays: &[HeapArray],
    interfaces: &InterfaceTable,
) -> Result<()> {
    if let Some(package) = interfaces.tlv_package {
        ber_tag::constructed::validate_graph(objects, arrays, package)?;
    }
    Ok(())
}

impl HeapObject {
    fn private_bytes(&self) -> Option<usize> {
        let [index] = self.fields.as_slice() else {
            return None;
        };
        usize::try_from(index.get()).ok()?.checked_sub(1)
    }

    pub(super) fn validate_native_state(
        &self,
        interfaces: &InterfaceTable,
        arrays: &[HeapArray],
        objects: &[HeapObject],
        applet_word: Option<i16>,
    ) -> Result<()> {
        if let Some(class) = self
            .class
            .filter(|id| Some(*id) == interfaces.dispatcher_class)
        {
            return dispatcher::validate(self, arrays, objects, interfaces, class & 0xff00);
        }
        if interfaces.rmi_service_offset(self.class).is_some() {
            rmi::validate(self, arrays, objects, interfaces, applet_word)?;
        }
        if matches!(self.class.map(u16::to_be_bytes),Some([p,0]) if Some(p)==interfaces.geo_package)
        {
            return geo::validate(self, arrays);
        }
        if self.class.is_some_and(|id| interfaces.is_file_view(id)) {
            return file_view::validate(self, arrays);
        }
        if self.class.is_some() && self.class == interfaces.aid_class {
            return aid::validate(self);
        }
        if self.class.is_some() && self.class == interfaces.registry_class {
            return registry::validate(self);
        }
        if handler::is_native(self.class, interfaces.toolkit_package) {
            return handler::validate(self, arrays);
        }
        if let Some([package, 4]) = self.class.map(u16::to_be_bytes) {
            if Some(package) == interfaces.tlv_package {
                return ber_tag::primitive::validate(self, arrays);
            }
        }
        if self.class.is_some()
            && (self.class == interfaces.counter_class || self.class == interfaces.duration_class)
        {
            let array = self
                .private_bytes()
                .and_then(|i| arrays.get(i))
                .ok_or(Error::Encoding)?;
            return (array.kind == ArrayKind::Byte
                && !array.read_only
                && !array.global
                && (1..=8).contains(&array.bytes.len())
                && (self.class != interfaces.duration_class || array.bytes.len() == 8))
                .then_some(())
                .ok_or(Error::Encoding);
        }
        if self.class.is_some() && self.class == interfaces.cipher_class {
            return cipher::validate(self, arrays, objects, interfaces.security_package);
        }
        if let Some([pkg, 15]) = self.class.map(u16::to_be_bytes) {
            if Some(pkg) == interfaces.security_package {
                return signature::validate(self, objects, pkg);
            }
        }
        if interfaces.is_secret_key(self.class) {
            return secret_key::validate(self, arrays);
        }
        if self.class.is_some() && self.class == interfaces.big_number_class {
            return big_number::validate(self);
        }
        if let Some([package, 3 | 5]) = self.class.map(u16::to_be_bytes) {
            if Some(package) == interfaces.tlv_package {
                return ber_tag::object_api::validate_state(self);
            }
        }
        Ok(())
    }
}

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
impl Execution<'_> {
    fn pin_suspended_peer_heaps(&self) -> Exec<Vec<Shared<()>>> {
        let mut owners = 0u64;
        for value in self
            .suspended_frames
            .iter()
            .flat_map(|frame| frame.locals.iter().flatten().chain(&frame.stack))
            .chain(self.sensitive_result.as_ref().map(|(_, value)| value))
        {
            let owner = match value {
                Value::Shared(reference) => reference.helper_owner(),
                Value::PrivateReference { owner, .. } => Some(*owner),
                _ => None,
            };
            if let Some(owner) = owner {
                owners |= 1u64 << owner;
            }
        }
        let mut pins = Vec::with_capacity(owners.count_ones() as usize);
        while owners != 0 {
            let owner = owners.trailing_zeros() as usize;
            pins.push(
                self.environment
                    .peer_applets
                    .get(owner)
                    .ok_or(FAULT)?
                    .pin_heap(),
            );
            owners &= owners - 1;
        }
        Ok(pins)
    }

    fn resume_frames(
        &mut self,
        frames: Vec<SuspendedFrame>,
        mut result: Exec<Option<Value>>,
        base_depth: u8,
    ) -> Exec<Option<Value>> {
        let mut frames = frames.into_iter();
        while let Some(mut frame) = frames.next() {
            let (method, methods) = match &frame.method {
                FrameMethod::Library {
                    programs,
                    refs,
                    index,
                } => {
                    self.library_programs = Some(programs.clone());
                    self.library_class_refs = refs.clone();
                    (programs.get(*index), programs.as_ref())
                }
                entry => {
                    self.library_programs = None;
                    self.library_class_refs = None;
                    let method = match entry {
                        FrameMethod::Internal(index) => self.internal_methods.get(*index),
                        FrameMethod::Process => Some(self.processor),
                        FrameMethod::Select => self.environment.select,
                        FrameMethod::Deselect => self.environment.deselect,
                        FrameMethod::Library { .. } => unreachable!(),
                    };
                    (method, self.internal_methods)
                }
            };
            let method = method.ok_or(FAULT)?;
            self.call_depth = base_depth + frames.len() as u8;
            log::trace!(
                "JCVM resume method={:p} next={} channel={} depth={} result={result:?}",
                method.ops.as_ptr(),
                frame.next,
                self.channel,
                self.call_depth
            );
            if let Some(kind) = frame.sensitive {
                self.sensitive_result = result.as_ref().ok().and_then(|v| v.map(|v| (kind, v)));
            }
            if let Op::GetShareable(_) = method.ops[frame.next - 1] {
                // RE 6.2.7.2 also maps exceptions from a resumed getter to null.
                if self.raised.take().is_some() {
                    self.raised_object = None;
                    result = Ok(Some(Value::Null));
                }
            }
            if let Some(class) = self.raised {
                let Some(target) = method.catch_target(frame.next - 1, self, class) else {
                    continue;
                };
                frame.next = target;
                frame.stack.clear();
                frame.stack.push(self.take_exception(class));
            } else {
                frame.stack.extend(result?);
            }
            result = method
                .execute_frame(
                    self,
                    frame.locals,
                    frame.stack,
                    frame.next,
                    methods,
                    frame.entry_receiver,
                )
                .inspect_err(|status| {
                    log::debug!(
                    "JCVM resumed frame failed method={:p} channel={} depth={} status={status:04X}",
                    method.ops.as_ptr(),
                    self.channel,
                    self.call_depth
                );
                });
            if self.proactive.command.is_some()
                || self.peer_transaction.is_some()
                || self.waiting_for_t0()
            {
                self.suspended_frames.extend(frames);
                break;
            }
        }
        result
    }

    fn publish_uicc_array(&self) {
        if let (Some(id), Some(target)) = (self.volatile_array, self.environment.uicc_command_array)
        {
            let bytes = self.arrays[id]
                .bytes
                .as_slice()
                .try_into()
                .expect("UICC array length");
            target.set(bytes);
        }
    }

    fn toolkit_outcome(mut self, result: Exec<Option<Value>>) -> Exec<ToolkitOutcome> {
        if let Some(command) = self.proactive.command.take() {
            self.publish_uicc_array();
            result?;
            let heap_pins = self.pin_suspended_peer_heaps()?;
            let continuation = ToolkitContinuation {
                geo_info: self.geo_info.as_ref().map(|info| info.save()),
                heap_pins,
                frames: self.suspended_frames,
                envelope: self.envelope.map(|e| SavedEnvelope {
                    formatted: e.formatted,
                    tag: e.tag,
                    list: e.list.to_vec(),
                    selected: e.selected.get(),
                    usat_selected: e.usat_selected.get(),
                }),
                proactive: self.proactive,
                reasons: self.reasons,
                remaining: self.remaining,
                volatile_array: self.volatile_array,
                deleted: self.deleted,
                one_shot: self.one_shot,
                crypto_slots: self.crypto_slots,
                one_shot_generation: self.one_shot_generation,
                library_references: self.library_references,
                sensitive_result: self.sensitive_result,
            };
            return Ok(Some((command, continuation)));
        }
        let result = self.finish(result);
        file_view::clear_toolkit_context(&mut self);
        result.map(|_| None)
    }

    fn restricted_reference(&self, value: Value) -> bool {
        match value {
            Value::Array(id, _) => self.arrays[id].global || self.arrays[id].read_only,
            Value::GeoInfo
            | Value::EnvelopeHandler
            | Value::UsatEnvelopeHandler
            | Value::ProactiveHandler
            | Value::ProactiveResponseHandler
            | Value::EnvelopeResponseHandler
            | Value::OneShot(..)
            | Value::OneShotCrypto(_)
            | Value::Apdu
            | Value::Buffer
            | Value::Exception(_) => true,
            _ => false,
        }
    }

    fn new_byte_object(&mut self, class: u16, length: i16, lifetime: Lifetime) -> Option<Value> {
        self.new_byte_object_with_fields(class, length, lifetime, &[])
    }

    fn new_byte_object_with_fields(
        &mut self,
        class: u16,
        length: i16,
        lifetime: Lifetime,
        extra: &[i16],
    ) -> Option<Value> {
        let field_bytes = (1 + extra.len()) * size_of::<i16>();
        if self.objects.len() >= MAX_OBJECTS || self.remaining_heap_bytes() < field_bytes {
            self.raise_with_reason(ExceptionClass::System, 5);
            return None;
        }
        let array_space = self.available_data(lifetime);
        let field_charge = if lifetime == Lifetime::Persistent {
            field_bytes
        } else {
            0
        };
        if length as usize > array_space.saturating_sub(field_charge)
            || length as usize + field_bytes > self.heap_headroom()
        {
            self.raise_with_reason(
                ExceptionClass::System,
                if lifetime == Lifetime::Persistent {
                    5
                } else {
                    2
                },
            );
            return None;
        }
        let Value::Array(id, _) = self.allocate_array(ArrayKind::Byte, length, lifetime, false)?
        else {
            unreachable!()
        };
        let index = self.objects.len();
        self.objects.push(HeapObject {
            class: Some(class),
            fields: core::iter::once((id + 1) as i16)
                .chain(extra.iter().copied())
                .map(core::cell::Cell::new)
                .collect(),
            ..Default::default()
        });
        Some(Value::Object(index))
    }

    fn allocate_array(
        &mut self,
        kind: ArrayKind,
        length: i16,
        lifetime: Lifetime,
        global: bool,
    ) -> Option<Value> {
        let Ok(length) = usize::try_from(length) else {
            self.raised = Some(ExceptionClass::NegativeArraySize);
            return None;
        };
        let bytes = length * kind.width();
        let entry_full = global
            && self
                .peer_global_capacity
                .is_some_and(|(slots, space)| slots == 0 || space < bytes);
        if entry_full
            || self.application_array_count() >= MAX_ARRAYS
            || bytes > self.available_data(lifetime)
        {
            let reason = if lifetime == Lifetime::Persistent {
                5
            } else {
                2
            };
            self.raise_with_reason(ExceptionClass::System, reason);
            return None;
        }
        if global {
            if let Some((slots, space)) = &mut self.peer_global_capacity {
                *slots -= 1;
                *space -= bytes;
            }
        }
        let id = self.arrays.len();
        self.arrays.push(HeapArray {
            package_id: None,
            component: None,
            kind,
            lifetime,
            global,
            peer_global: None,
            global_elements: Default::default(),
            bytes: vec![0; bytes],
            read_only: false,
        });
        Some(Value::Array(id, kind))
    }

    fn access_word_array(
        &mut self,
        source: Value,
        index: usize,
        value: Option<Value>,
        expected: ArrayKind,
    ) -> Exec<Option<Value>> {
        let reference = expected == ArrayKind::Reference;
        // JCRE §6.2.8.2 applies the reference firewall before aastore's
        // index and component checks on the referenced array.
        if reference
            && matches!(source, Value::Array(_, ArrayKind::Reference))
            && value.is_some_and(|v| self.restricted_reference(v))
        {
            self.raised = Some(ExceptionClass::Security);
            return Ok(None);
        }
        let wrong_component = match (source, value) {
            (Value::Array(id, ArrayKind::Reference), Some(value)) => self
                .arrays
                .get(id)
                .and_then(|a| a.component)
                .is_some_and(|component| {
                    self.processor
                        .interfaces
                        .array_components
                        .get(&component)
                        .is_none_or(|ty| !self.accepts(*ty, value))
                }),
            _ => false,
        };
        let id = match source {
            Value::Null => {
                self.raised = Some(ExceptionClass::NullPointer);
                return Ok(None);
            }
            Value::Array(id, kind) if kind == expected => id,
            _ => return Err(FAULT),
        };
        let array = self.arrays.get(id).ok_or(FAULT)?;
        if index >= array.bytes.len() / expected.width() {
            self.raised = Some(ExceptionClass::ArrayBounds);
            return Ok(None);
        }
        if reference && array.global {
            return self.global_array_element(id, index, value);
        }
        if let Some(value) = value {
            if array.read_only {
                self.raised = Some(ExceptionClass::Security);
                return Ok(None);
            }
            if wrong_component {
                self.raised = Some(ExceptionClass::ArrayStore);
                return Ok(None);
            }
            if !self.prepare_peer_store(source, index, value)? {
                return Ok(None);
            }
        }
        let array = &mut self.arrays[id];
        if expected == ArrayKind::Int {
            let slot = &mut array.bytes.as_chunks_mut::<4>().0[index];
            let Some(value) = value else {
                return Ok(Some(Value::Int(i32::from_be_bytes(*slot))));
            };
            *slot = value.integer()?.to_be_bytes();
            if array.lifetime == Lifetime::Persistent {
                self.dirty.set(true);
            }
            return Ok(None);
        }
        let slot = &mut array.bytes.as_chunks_mut::<2>().0[index];
        let Some(value) = value else {
            let word = i16::from_be_bytes(*slot);
            if reference && array.package_id.is_some() && word < 0 {
                return self.import_array_element(word);
            }
            return Ok(Some(if reference {
                Value::unpack_reference(word).ok_or(FAULT)?
            } else {
                Value::Short(word)
            }));
        };
        if reference && array.package_id.is_some() {
            if let Value::Object(object) = value {
                let Value::Array(parent, _) = source else {
                    return Err(FAULT);
                };
                if let Some(id) = self.publish_object_graph(object)? {
                    self.arrays[parent].bytes.as_chunks_mut::<2>().0[index] =
                        package_graph::handle(id).to_be_bytes();
                    self.dirty.set(true);
                }
                return Ok(None);
            }
            if let Value::Array(child, _) = value {
                if child >= self.processor.interfaces.static_arrays.len() {
                    let Value::Array(parent, _) = source else {
                        return Err(FAULT);
                    };
                    if let Some(id) = self.publish_array(child)? {
                        self.arrays[parent].bytes.as_chunks_mut::<2>().0[index] = id.to_be_bytes();
                        self.dirty.set(true);
                    }
                    return Ok(None);
                }
            }
        }
        let word = if reference {
            let (ty, index) = value.persistent_reference(self.pins).ok_or(FAULT)?;
            let word = pack_object(ty, index).ok_or(FAULT)?;
            if array.package_id.is_some()
                && !self
                    .processor
                    .interfaces
                    .stable_array_element(array.component, word)
            {
                return Err(FAULT);
            }
            word
        } else {
            value.short()?
        };
        *slot = word.to_be_bytes();
        if array.lifetime == Lifetime::Persistent {
            self.dirty.set(true);
        }
        Ok(None)
    }

    fn interface_targets(&self, value: Value, interface: u16) -> Option<&[usize]> {
        let class = match value {
            Value::This => None,
            Value::Object(id) => Some(self.objects.get(id)?.class?),
            _ => return None,
        };
        self.environment
            .interfaces?
            .implementations
            .get(&(class, interface))
            .map(Vec::as_slice)
    }

    fn get_shareable(&mut self, server: Value, parameter: i8) -> Exec<Option<Value>> {
        if server == Value::Null || self.pending_instance_aid.is_some() {
            return Ok(Some(Value::Null));
        }
        let name = aid::Name::resolve(self, server).map_err(|_| FAULT)?;
        let env = &self.environment;
        let Some(index) = env.aids.iter().position(|aid| aid == name.as_slice()) else {
            return Ok(Some(Value::Null));
        };
        let bit = 1_u64 << index;
        if env.shareable_servers.multiselectable & bit == 0
            && env.other_channels.contains(&Some(index))
        {
            self.raised = Some(ExceptionClass::Security);
            return Ok(Some(Value::Null));
        }
        if env.shareable_servers.custom_getters & bit == 0 {
            return Ok(Some(Value::Null));
        }
        if index != env.current {
            return self.peer_call(index, shareable::Method::Getter(parameter), &[]);
        }
        let method = self
            .internal_methods
            .get(env.shareable_getter.ok_or(FAULT)?)
            .ok_or(FAULT)?;
        let args = [
            Value::This,
            Value::Aid(index),
            Value::Short(i16::from(parameter)),
        ];
        self.sensitive_result = None; // The getter starts an applet entry even in this context.
        let outcome = self.invoke(method, &args)?;
        // RE §6.2.7.2 converts an uncaught Java exception from the getter to null.
        if self.raised.take().is_some() {
            self.raised_object = None;
            return Ok(Some(Value::Null));
        }
        if self.waiting_for_t0() {
            return Ok(None);
        }
        let value = outcome.ok_or(FAULT)?;
        self.accepts(
            MethodType::Interface(self.processor.interfaces.shareable),
            value,
        )
        .then_some(Some(value))
        .ok_or(FAULT)
    }

    fn object_exception_reason(&self, id: usize) -> Option<&core::cell::Cell<i16>> {
        let class = self.object_exception(id)?;
        if class as usize >= ExceptionClass::REASON_SLOTS {
            return None;
        }
        self.objects[id].fields.first()
    }

    fn object_exception(&self, id: usize) -> Option<ExceptionClass> {
        self.environment
            .interfaces?
            .exception_class(self.objects.get(id)?.class?)
    }

    fn access_exception_reason(
        &mut self,
        receiver: Value,
        write: Option<i16>,
    ) -> Exec<Option<Value>> {
        match receiver {
            Value::Exception(class) => {
                let slot = self.reasons.get_mut(class as usize).ok_or(FAULT)?;
                if let Some(reason) = write {
                    *slot = reason as u16;
                } else {
                    return Ok(Some(Value::Short(*slot as i16)));
                }
            }
            Value::Object(id) => {
                let slot = self.object_exception_reason(id).ok_or(FAULT)?;
                if let Some(reason) = write {
                    slot.set(reason);
                    self.dirty.set(true);
                    if let Some(before) = &mut self.transaction {
                        if id < before.object_count {
                            before.dirty = true;
                        }
                    }
                } else {
                    return Ok(Some(Value::Short(slot.get())));
                }
            }
            _ => return Err(FAULT),
        }
        Ok(None)
    }

    fn take_exception(&mut self, class: ExceptionClass) -> Value {
        self.raised = None;
        self.exception_from_applet = false;
        self.raised_object
            .take()
            .map_or(Value::Exception(class), Value::Object)
    }

    fn accepts(&self, ty: MethodType, value: Value) -> bool {
        if let Value::PrivateReference { word, .. } = value {
            return Value::unpack_reference(word).is_some_and(|local| ty.accepts(local));
        }
        if let MethodType::TypedArray(expected) = ty {
            return match value {
                Value::Null => true,
                Value::Array(id, ArrayKind::Reference) => self
                    .arrays
                    .get(id)
                    .and_then(|a| a.component)
                    .is_some_and(|actual| {
                        self.processor
                            .interfaces
                            .component_assignable(actual, expected)
                    }),
                _ => false,
            };
        }
        if let Value::Object(id) = value {
            if matches!(
                ty,
                MethodType::Checksum | MethodType::Digest | MethodType::RandomData
            ) {
                return self
                    .objects
                    .get(id)
                    .and_then(|o| o.class)
                    .is_some_and(|class| {
                        self.processor
                            .interfaces
                            .reference_assignable(MethodType::Helper(class), ty)
                    });
            }
            if self.object_exception(id).is_some_and(|class| {
                class
                    .method_type()
                    .exception_ancestors()
                    .any(|ancestor| ancestor == ty)
            }) {
                return true;
            }
        }
        if let (MethodType::Aid, Value::Object(id)) = (ty, value) {
            return self
                .objects
                .get(id)
                .and_then(|o| o.class)
                .is_some_and(|c| Some(c) == self.environment.interfaces.and_then(|t| t.aid_class));
        }
        if let MethodType::Interface(interface) = ty {
            if matches!(value, Value::GpRegistryEntry(_)) {
                return self
                    .processor
                    .interfaces
                    .gp_interface(FieldType::GpRegistryEntry, interface);
            }
            if matches!(value, Value::GpSecureChannel(_)) {
                return self
                    .processor
                    .interfaces
                    .gp_interface(FieldType::GpSecureChannel, interface);
            }
            if let Value::Shared(reference) = value {
                return self.peer_interface(reference, interface).is_some();
            }
            if value == Value::GeoInfo {
                return self.geo_info.is_some()
                    && self
                        .environment
                        .interfaces
                        .and_then(|i| i.geo_package)
                        .is_some_and(|p| interface == u16::from_be_bytes([p, 2]));
            }
            if matches!(
                value,
                Value::EnvelopeHandler
                    | Value::UsatEnvelopeHandler
                    | Value::ProactiveHandler
                    | Value::ProactiveResponseHandler
                    | Value::EnvelopeResponseHandler
            ) {
                let [package, class] = interface.to_be_bytes();
                if self
                    .environment
                    .interfaces
                    .and_then(|i| i.sim_toolkit_package)
                    == Some(package)
                {
                    return matches!(
                        (value, class),
                        (Value::EnvelopeHandler, 2 | 8)
                            | (Value::ProactiveResponseHandler, 2 | 5)
                            | (Value::EnvelopeResponseHandler, 2 | 4 | 6)
                            | (Value::ProactiveHandler, 2 | 4 | 10)
                    );
                }
                if self.environment.interfaces.and_then(|i| i.usat_package) == Some(package) {
                    return value == Value::UsatEnvelopeHandler && class == 1;
                }
                return matches!(
                    (value, class),
                    (
                        Value::EnvelopeHandler | Value::UsatEnvelopeHandler,
                        0 | 1 | 3
                    ) | (Value::EnvelopeResponseHandler, 0 | 2 | 4)
                        | (Value::ProactiveHandler, 0 | 2 | 5)
                        | (Value::ProactiveResponseHandler, 0 | 6)
                ) && self.environment.interfaces.and_then(|i| i.toolkit_package)
                    == Some(package);
            }
            return value == Value::Null || self.interface_targets(value, interface).is_some();
        }
        if let MethodType::Helper(class) = ty {
            if Some(class) == self.processor.interfaces.initialized_digest_class() {
                match value {
                    Value::Digest(index) => {
                        return self.engines.get(index).is_some_and(Engine::initializable)
                    }
                    Value::OneShot(OneShotKind::InitializedDigest, ..) => return true,
                    _ => (),
                }
            }
        }
        if let (MethodType::Helper(class), Value::OneShotCrypto(handle)) = (ty, value) {
            let table = &self.processor.interfaces;
            return handle
                .class(table)
                .is_some_and(|actual| table.is_subclass(actual, class));
        }
        if let (MethodType::Helper(class), Value::Exception(actual)) = (ty, value) {
            return self
                .environment
                .interfaces
                .and_then(|table| table.platform_exception_class(class))
                .is_some_and(|bound| bound.method_type().accepts(Value::Exception(actual)));
        }
        if let (MethodType::Helper(class), Value::Object(id)) = (ty, value) {
            return self
                .objects
                .get(id)
                .and_then(|o| o.class)
                .is_some_and(|actual| {
                    actual == class
                        || self
                            .environment
                            .interfaces
                            .is_some_and(|table| table.is_subclass(actual, class))
                });
        }
        if let Value::Object(id) = value {
            if matches!(ty, MethodType::Pin | MethodType::OwnerPin) {
                return self
                    .objects
                    .get(id)
                    .and_then(|obj| obj.class)
                    .is_some_and(|c| self.processor.interfaces.owner_pin_slots.contains_key(&c));
            }
        }
        if let Value::Pin(id) = value {
            let kind = self.pins[id].kind;
            match ty {
                MethodType::OwnerPin => return kind == pin::PinType::Legacy,
                MethodType::ExtendedPin => return kind != pin::PinType::Legacy,
                MethodType::PredecrementPin => return kind == pin::PinType::Predecrement,
                _ => (),
            }
        }
        ty.accepts(value)
    }

    fn application_array_count(&self) -> usize {
        self.arrays
            .iter()
            .enumerate()
            .filter(|(id, a)| Some(*id) != self.volatile_array && a.peer_global.is_none())
            .count()
    }

    fn remaining_heap_bytes(&self) -> usize {
        self.available_data(Lifetime::Persistent)
    }

    fn heap_headroom(&self) -> usize {
        let (persistent, volatile) = self.heap_payload();
        MAX_HEAP_BYTES.saturating_sub(persistent + volatile)
    }

    fn heap_payload(&self) -> (usize, usize) {
        instance_payload(
            self.objects,
            self.arrays,
            self.environment.interfaces.and_then(|i| i.registry_class),
            self.volatile_array,
        )
    }

    fn usage(&self, payload: (usize, usize)) -> crate::security_domain::LoadMemory {
        instance_usage(
            payload,
            self.fields.len(),
            self.engines.len(),
            self.pins,
            self.environment.interfaces,
        )
    }

    fn file_growth_limit(&self) -> Option<u32> {
        let limit = self.environment.file_growth_limit?;
        let quota = self.environment.quota;
        if self.environment.available_memory.is_some() && quota.specified() {
            Some(limit.saturating_sub(quota.charge(self.usage(self.heap_payload())).nonvolatile))
        } else {
            Some(limit)
        }
    }

    fn available_data(&self, lifetime: Lifetime) -> usize {
        let payload = self.heap_payload();
        let heap = MAX_HEAP_BYTES.saturating_sub(payload.0 + payload.1);
        let quota = self.environment.quota;
        let limits = self
            .environment
            .grant
            .map(|grant| grant.limit())
            .unwrap_or_default();
        if !quota.specified() && limits == crate::domain_memory::DomainGrant::default() {
            return heap;
        }
        let usage = self.usage(payload);
        let budget = self.environment.available_memory;
        let available = if lifetime == Lifetime::Persistent {
            let growth = self
                .environment
                .writable_files
                .and_then(|f| f.file_growth())
                .unwrap_or(self.environment.file_growth);
            let pool = budget.map_or(u32::MAX, |m| m.nonvolatile.saturating_sub(growth));
            limits
                .nonvolatile
                .unwrap_or(pool)
                .min(quota.nonvolatile.unwrap_or(u32::MAX))
                .saturating_sub(usage.nonvolatile)
        } else {
            let pool = budget.map_or(u32::MAX, |m| m.volatile);
            limits
                .volatile
                .unwrap_or(pool)
                .min(quota.volatile.unwrap_or(u32::MAX))
                .saturating_sub(usage.volatile)
        };
        heap.min(available as usize)
    }

    fn lifecycle_callback(&mut self, selecting: bool) -> Exec<Option<Value>> {
        self.selecting = selecting;
        let result = if let Some(callbacks) = self
            .environment
            .multi_callbacks
            .filter(|_| self.environment.context_active)
        {
            let method = self
                .internal_methods
                .get(callbacks[usize::from(!selecting)])
                .ok_or(FAULT)?;
            let active = self
                .environment
                .other_channels
                .contains(&Some(self.environment.current));
            method.execute(self, &[Value::This, Value::Short(i16::from(active))])
        } else if selecting {
            match self.environment.select {
                Some(method) => method.execute(self, &[Value::This]),
                None => Ok(Some(Value::Short(1))),
            }
        } else {
            match self.environment.deselect {
                Some(method) => method.execute(self, &[Value::This]),
                None => Ok(None),
            }
        };
        self.finish(result)
    }

    fn accept_selection(&mut self) -> Exec<()> {
        match self.lifecycle_callback(true) {
            Ok(Some(Value::Short(1))) => Ok(()),
            _ => Err(0x6999),
        }
    }

    fn receive(&mut self, offset: usize) -> i16 {
        let start = self.received.unwrap_or(0);
        let count = (self.incoming.len() - start).min(self.buffer.len() - offset);
        self.buffer[offset..offset + count].copy_from_slice(&self.incoming[start..start + count]);
        self.received = Some(start + count);
        count as i16
    }

    fn register(&mut self, args: &[Value]) -> Exec<()> {
        let Some((Value::This, args)) = args.split_first() else {
            return Err(FAULT);
        };
        if !self.initialized {
            return Err(FAULT);
        }
        let Some(expected) = self.pending_instance_aid else {
            self.raise_with_reason(ExceptionClass::System, 4); // ILLEGAL_AID
            return Ok(());
        };
        if let [source, Value::Short(offset), Value::Short(len)] = args {
            if !(5..=16).contains(len) {
                self.raise_with_reason(ExceptionClass::System, 1); // ILLEGAL_VALUE
                return Ok(());
            }
            let supplied = util::read(*source, self.buffer, self.arrays).and_then(|bytes| {
                let range = util::range(*offset, *len, bytes.len())?;
                Ok(&bytes[range])
            });
            match supplied {
                Ok(aid) if aid == expected => (),
                Ok(_) => self.raise_with_reason(ExceptionClass::System, 4),
                Err(error) => error.raise(self)?,
            }
        } else if !args.is_empty() {
            return Err(FAULT);
        } else if self
            .environment
            .installing_package
            .is_some_and(|(_, package)| {
                self.environment
                    .peer_applets
                    .iter()
                    .any(|app| app.aid() == package.class)
            })
        {
            self.raise_with_reason(ExceptionClass::System, 4); // ILLEGAL_AID
        }
        if self.raised.is_none() {
            if args.is_empty() {
                if let Some(registry) = self.module_registry {
                    self.environment.aids = registry;
                }
            }
            self.pending_instance_aid = None;
        }
        Ok(())
    }

    fn invoke_library(&mut self, method: &ScalarMethod, args: &[Value]) -> Exec<Option<Value>> {
        let program = method.programs.get(method.entry).ok_or(FAULT)?;
        let outer = core::mem::replace(&mut self.library_class_refs, method.class_refs.clone());
        let outer_programs = self.library_programs.replace(method.programs.clone());
        let result = self.invoke_in(program, args, &method.programs);
        self.library_programs = outer_programs;
        self.library_class_refs = outer;
        result
    }

    fn frame_type(&self, ty: MethodType) -> MethodType {
        self.library_class_refs
            .as_ref()
            .map_or(ty, |refs| refs.relocate(ty))
    }

    fn accepts_frame_type(&self, ty: MethodType, value: Value) -> bool {
        self.accepts(self.frame_type(ty), value)
    }

    fn invoke(&mut self, method: &Program, args: &[Value]) -> Exec<Option<Value>> {
        // A native callback dispatches in the applet's CAP, even when invoked by a library.
        let refs = self.library_class_refs.take();
        let programs = self.library_programs.take();
        let result = self.invoke_in(method, args, self.internal_methods);
        self.library_programs = programs;
        self.library_class_refs = refs;
        result
    }

    fn invoke_in(
        &mut self,
        method: &Program,
        args: &[Value],
        methods: &[Program],
    ) -> Exec<Option<Value>> {
        if self.call_depth == 16 || (self.delegated.is_some() && !method.peer_callable) {
            log::debug!(
                "JCVM invocation rejected method={:p} depth={} limit=16 delegated={} peer_callable={}",
                method.ops.as_ptr(), self.call_depth, self.delegated.is_some(), method.peer_callable
            );
            return Err(FAULT);
        }
        self.call_depth += 1;
        let result = method.execute_in(self, args, methods);
        self.call_depth -= 1;
        if self.raised.is_some() {
            Ok(None)
        } else {
            result
        }
    }

    fn apdu_error(&mut self, reason: ApduError) {
        self.raise_with_reason(ExceptionClass::ApduError, reason as u16);
    }

    fn raise_with_reason(&mut self, class: ExceptionClass, reason: u16) {
        self.reasons[class as usize] = reason;
        self.raised = Some(class);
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

pub(super) type ToolkitOutcome = Option<(Vec<u8>, ToolkitContinuation)>;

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

impl Program {
    #[cfg(test)]
    pub fn run(
        &self,
        raw: &[u8],
        selecting: bool,
        fields: &[core::cell::Cell<i16>],
        dirty: &core::cell::Cell<bool>,
    ) -> Exec<Vec<u8>> {
        self.run_with_select(
            raw,
            selecting,
            InstanceFields {
                slots: fields,
                arrays: &mut Vec::new(),
                engines: &mut Vec::new(),
                objects: &mut Vec::new(),
                pins: &mut Vec::new(),
            },
            dirty,
            AppletEnvironment::default(),
        )?
        .into_data()
    }

    pub(super) fn run_with_select(
        &self,
        raw: &[u8],
        selecting: bool,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<AppletResponse> {
        let body =
            crate::apdu::CommandBody::parse(raw.get(4..).ok_or(0x6700u16)?).ok_or(0x6700u16)?;
        if body.extended && (!environment.extended_length || body.data.len() > i16::MAX as usize) {
            return Err(0x6700);
        }
        // At the T=0 interface P3=00 cannot distinguish a 256-byte response
        // from extended Le. The selected applet determines the API semantics.
        let expected =
            if environment.transport == ApduTransport::T0 && (raw.len() != 5 || raw[4] == 0) {
                if environment.extended_length {
                    i16::MAX
                } else {
                    256
                }
            } else {
                body.le.unwrap_or(0).min(i16::MAX as usize) as i16
            };
        let cdata_offset = if body.extended && !body.data.is_empty() {
            7
        } else {
            5
        };
        let mut buffer = [0u8; 261];
        let header_len = raw.len().min(cdata_offset);
        buffer[..header_len].copy_from_slice(&raw[..header_len]);
        let channel = util::ClaMethod::Channel.inspect(raw[0]);
        let mut cx = self.instance_execution(fields, dirty, environment, &mut buffer, channel);
        cx.command_cla = raw[0];
        cx.command_le = body.le;
        cx.incoming = body.data;
        cx.cdata_offset = cdata_offset;
        cx.expected = expected;
        if selecting {
            cx.accept_selection()?;
            cx.one_shot = [None, None, None];
            cx.crypto_slots = Default::default();
        }
        cx.processing = true;
        if cx.environment.t0.is_some() {
            // An extended command in this TPDU path is the inner APDU of a
            // case-3 ENVELOPE. Its Le does not grant a response window on
            // the outer TPDU (RE 9.4.4.1.1).
            let tpdu_le = body.le.filter(|_| !body.extended);
            cx.t0_window = Some(t0::Window::new(tpdu_le, !body.data.is_empty()));
        }
        let result = self.execute(&mut cx, &[Value::This, Value::Apdu]);
        cx.apdu_outcome(result)
    }
}

impl Execution<'_> {
    fn apdu_outcome(mut self, result: Exec<Option<Value>>) -> Exec<AppletResponse> {
        if self.waiting_for_t0() {
            self.publish_uicc_array();
            result?;
            return self.suspend_t0();
        }
        let delivered = self.t0_window.as_ref().map_or(0, |w| w.delivered);
        // An open transaction on normal return is a runtime failure. A thrown
        // applet exception, however, can follow bytes already sent to the CAD.
        let applet_threw = result.is_err() && self.raised.is_some();
        let completion = self.finish(result).map(|_| ());
        // Once process starts its status cannot undo an accepted selection.
        // Only applet exceptions may carry partial output from a failed command.
        let mut data = if completion.is_ok() || applet_threw {
            self.output.finish(self.no_chaining)
        } else {
            Vec::new()
        };
        data.drain(..delivered.min(data.len()));
        Ok(AppletResponse {
            t0_remaining: None,
            data,
            completion,
            no_chaining: self.no_chaining,
        })
    }
}

impl Program {
    fn instance_execution<'a>(
        &'a self,
        fields: InstanceFields<'a>,
        dirty: &'a core::cell::Cell<bool>,
        environment: AppletEnvironment<'a>,
        buffer: &'a mut [u8],
        channel: u8,
    ) -> Execution<'a> {
        Execution {
            envelope: None,
            response: handler::Response::default(),
            proactive: Default::default(),
            peer_transaction: None,
            peer_global_capacity: None,
            suspended_frames: Vec::new(),
            volatile_array: None,
            one_shot: [None, None, None],
            crypto_slots: Default::default(),
            one_shot_generation: [0; 3],
            internal_methods: &self.internal_methods,
            call_depth: 0,
            library_class_refs: None,
            library_programs: None,
            delegated: None,
            foreign_statics: Default::default(),
            raised: None,
            raised_object: None,
            exception_from_applet: false,
            library_references: Vec::new(),
            sensitive_result: None,
            reasons: [0; ExceptionClass::REASON_SLOTS],
            fields: fields.slots,
            arrays: fields.arrays,
            engines: fields.engines,
            objects: fields.objects,
            pins: fields.pins,
            deleted: Default::default(),
            dirty,
            buffer,
            constructor: None,
            environment,
            processor: self,
            allocated: true,
            constructed: true,
            initialized: true,
            installing: false,
            pending_instance_aid: None,
            module_registry: None,
            incoming: &[],
            cdata_offset: 5,
            processing: false,
            geo_info: None,
            processing_toolkit: false,
            in_remote_method: false,
            command_cla: 0,
            command_le: None,
            selecting: false,
            channel,
            assigned_channel: channel,
            remaining: INSTRUCTION_BUDGET,
            transaction: None,
            waiting_peer: None,
            t0_window: None,
            output: Outgoing::Idle,
            no_chaining: false,
            csf_length_256: false,
            received: None,
            expected: 0,
        }
    }

    pub(super) fn toolkit_event(
        &self,
        callback: ToolkitCallback<'_>,
        getter: usize,
        registry: usize,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<ToolkitOutcome> {
        let ToolkitCallback {
            proactive_available,
            event,
            envelope,
            response,
        } = callback;
        let limit = if matches!(
            event,
            registry::ToolkitEvent::FormattedSmsPpEnv
                | registry::ToolkitEvent::FormattedSmsPpUpdate
                | registry::ToolkitEvent::UnformattedSmsPpEnv
                | registry::ToolkitEvent::UnformattedSmsPpUpdate
        ) {
            crate::MAX_TOOLKIT_SMS_LIST
        } else if matches!(
            event,
            registry::ToolkitEvent::FormattedSmsCb | registry::ToolkitEvent::UnformattedSmsCb
        ) {
            // Device identities, page TLV and CBS header, up to 15 linked pages.
            4 + 4 + 6 + 15 * 82
        } else if event == registry::ToolkitEvent::FormattedUssd {
            crate::MAX_TOOLKIT_USSD_LIST
        } else {
            usize::from(u8::MAX)
        };
        if envelope.is_some_and(|(_, list)| list.len() > limit) {
            return Err(0x6700);
        }
        let envelope =
            envelope.map(|(tag, list)| handler::Envelope::new(tag, list, event.requires_tar()));
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], 0);
        let interface = self.interfaces.toolkit_interface.ok_or(FAULT)?;
        let cached = cx.objects[registry].fields[1].get();
        let receiver = if cached == 0 {
            let result = self.internal_methods[getter]
                .execute(&mut cx, &[Value::This, Value::Null, Value::Short(1)]);
            cx.finish(result)?.unwrap_or(Value::Null)
        } else {
            Value::unpack_reference(cached).ok_or(FAULT)?
        };
        let Some(&method) = cx
            .interface_targets(receiver, interface)
            .and_then(|slots| slots.first())
        else {
            return Ok(None);
        };
        if cached == 0 {
            let (ty, index) = receiver.persistent_reference(cx.pins).ok_or(FAULT)?;
            cx.objects[registry].fields[1].set(pack_object(ty, index).ok_or(FAULT)?);
            dirty.set(true);
            cx.sensitive_result = None;
            cx.one_shot = [None, None, None];
            cx.crypto_slots = Default::default();
        }
        cx.processing_toolkit = true;
        cx.envelope = envelope.as_ref();
        file_view::clear_toolkit_context(&mut cx);
        cx.proactive.available = proactive_available
            && !cx.environment.terminal_profile.is_empty()
            && !matches!(
                event,
                registry::ToolkitEvent::FirstCommandAfterAtr
                    | registry::ToolkitEvent::FirstCommandAfterGsmSelect
                    | registry::ToolkitEvent::ApplicationDeselect
            );
        if response.as_ref().is_some_and(|slot| slot.is_none()) {
            cx.response.begin(event);
        }
        let number = match event {
            registry::ToolkitEvent::FirstCommandAfterGsmSelect => 127,
            _ => event as i16,
        };
        let result =
            self.internal_methods[method].execute(&mut cx, &[receiver, Value::Short(number)]);
        if let (Some(slot), Some(posted)) = (response, cx.response.posted.take()) {
            *slot = Some(posted);
        }
        // TS 31.130 §6.1.1 propagates only ISOException from formatted
        // SMS-PP. Other uncaught Java exceptions use the same 6F00 as an
        // explicit ISOException.throwIt(0x6f00) at the APDU entry point.
        let ignore_exception = event == registry::ToolkitEvent::FormattedSmsPpEnv
            && cx.raised.is_some_and(|class| class != ExceptionClass::Iso);
        let outcome = cx.toolkit_outcome(result);
        if ignore_exception {
            Ok(None)
        } else {
            outcome
        }
    }

    pub(super) fn location_callback(
        &self,
        receiver: LocationReceiver,
        report: crate::geolocation::LocationReport<'_>,
        available: bool,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<ToolkitOutcome> {
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], 0);
        let package = self.interfaces.geo_package.ok_or(FAULT)?;
        let method = *cx
            .interface_targets(receiver.0, u16::from_be_bytes([package, 1]))
            .and_then(|slots| slots.first())
            .ok_or(FAULT)?;
        cx.processing_toolkit = true;
        cx.geo_info = Some(report);
        cx.proactive.available = available && !cx.environment.terminal_profile.is_empty();
        file_view::clear_toolkit_context(&mut cx);
        let result = self.internal_methods[method].execute(&mut cx, &[receiver.0, Value::GeoInfo]);
        cx.toolkit_outcome(result)
    }

    pub(super) fn resume_toolkit(
        &self,
        saved: ToolkitContinuation,
        terminal_response: (&[u8], Exec<u8>),
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<ToolkitOutcome> {
        let (response, result) = terminal_response;
        let envelope = saved.envelope.as_ref().map(|saved| {
            let envelope = handler::Envelope::new(saved.tag, &saved.list, saved.formatted);
            envelope.selected.set(saved.selected);
            envelope.usat_selected.set(saved.usat_selected);
            envelope
        });
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], 0);
        cx.processing_toolkit = true;
        cx.envelope = envelope.as_ref();
        cx.geo_info = saved
            .geo_info
            .as_ref()
            .map(|report| report.report())
            .transpose()
            .map_err(|_| FAULT)?;
        cx.proactive = saved.proactive;
        cx.reasons = saved.reasons;
        cx.remaining = saved.remaining;
        cx.one_shot = saved.one_shot;
        cx.crypto_slots = saved.crypto_slots;
        cx.one_shot_generation = saved.one_shot_generation;
        cx.library_references = saved.library_references;
        cx.sensitive_result = saved.sensitive_result;
        cx.deleted = saved.deleted;
        cx.volatile_array = saved.volatile_array;
        if let Some(services) = cx.environment.services {
            services.finish(result.is_ok_and(|r| r < 0x10));
        }
        let geo_request = cx.proactive.geo_listener.take().is_some();
        let result = match result {
            Ok(code) if geo_request => {
                cx.proactive.receive(response);
                if code < 0x10 {
                    Ok(None)
                } else {
                    cx.raise_with_reason(ExceptionClass::Geo, if code == 0x20 { 2 } else { 3 });
                    Err(FAULT)
                }
            }
            Ok(general_result) => {
                cx.proactive.receive(response);
                Ok(Some(Value::Short(i16::from(general_result as i8))))
            }
            Err(reason) => {
                cx.raise_with_reason(ExceptionClass::Toolkit, reason);
                Err(FAULT)
            }
        };
        let result = cx.resume_frames(saved.frames, result, 0);
        cx.toolkit_outcome(result)
    }

    pub(super) fn select_on_channel(
        &self,
        origin: u8,
        assigned: u8,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<()> {
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], origin);
        cx.assigned_channel = assigned;
        cx.accept_selection()
    }

    pub(super) fn deselect(
        &self,
        channel: u8,
        assigned_channel: u8,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) {
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], channel);
        cx.assigned_channel = assigned_channel;
        // The runtime consumes exceptions after rolling back an open transaction.
        let _ = cx.lifecycle_callback(false);
    }

    pub(super) fn personalize(
        &self,
        callback: PersonalizationMethod,
        data: &[u8],
        channel: u8,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<Vec<u8>> {
        let length = i16::try_from(data.len()).map_err(|_| 0x6700u16)?;
        // The GP entry point receives a temporary entry-point buffer. Input and
        // output can occupy the same APDU buffer, starting at offset zero.
        let mut buffer = vec![0; data.len().max(260)];
        buffer[..data.len()].copy_from_slice(data);
        let mut cx = self.instance_execution(fields, dirty, environment, &mut buffer, channel);
        let args = [
            Value::This,
            Value::Buffer,
            Value::Short(0),
            Value::Short(length),
            Value::Buffer,
            Value::Short(0),
        ];
        let (method, argc) = match callback {
            PersonalizationMethod::Application(method) => (method, 4),
            PersonalizationMethod::WithResponse(method) => (method, 6),
        };
        let result = self.internal_methods[method].execute(&mut cx, &args[..argc]);
        match (callback, cx.finish(result)?) {
            (PersonalizationMethod::Application(_), None) => Ok(Vec::new()),
            (PersonalizationMethod::WithResponse(_), Some(Value::Short(n))) => {
                let length = usize::try_from(n).map_err(|_| FAULT)?;
                Ok(cx.buffer.get(..length).ok_or(FAULT)?.to_vec())
            }
            _ => Err(FAULT),
        }
    }

    pub(super) fn uninstall(
        &self,
        callback: usize,
        channel: u8,
        fields: InstanceFields<'_>,
        dirty: &core::cell::Cell<bool>,
        environment: AppletEnvironment<'_>,
    ) -> Exec<()> {
        let mut cx = self.instance_execution(fields, dirty, environment, &mut [], channel);
        let result = self.internal_methods[callback].execute(&mut cx, &[Value::This]);
        // JCRE §§7.6.2, 11.3.4.1 consume Java exceptions, including the
        // implicit exception on return with an open transaction. VM faults
        // (for example, a spent instruction budget) still fail the request.
        if cx.transaction.is_some() {
            cx.abort_transaction()?;
        }
        if cx.raised.is_some() {
            Ok(())
        } else {
            result.map(|_| ())
        }
    }

    pub(super) fn install(
        &self,
        constructor: Option<&Program>,
        environment: AppletEnvironment<'_>,
        processor: &Program,
        fields: InstanceFields<'_>,
        params: InstallParameters<'_>,
    ) -> Result<Vec<u8>> {
        let module_registry = environment.installing_package.and_then(|(index, package)| {
            if package.class == params.aid {
                return None;
            }
            let mut registry = environment.aids.to_vec();
            registry.get_mut(index)?.clone_from(&package.class);
            Some(registry)
        });
        // GP Card 2.3 Annex A.1 supplies all three consecutive LV fields.
        let mut buffer = Vec::new();
        for value in [params.aid, params.privileges, params.application] {
            buffer.push(u8::try_from(value.len()).map_err(|_| Error::Limit)?);
            buffer.extend_from_slice(value);
        }
        let len = i8::try_from(buffer.len()).map_err(|_| Error::Limit)?;
        let dirty = core::cell::Cell::new(false);
        let mut cx = Execution {
            envelope: None,
            response: handler::Response::default(),
            proactive: Default::default(),
            peer_transaction: None,
            peer_global_capacity: None,
            suspended_frames: Vec::new(),
            volatile_array: None,
            one_shot: [None, None, None],
            crypto_slots: Default::default(),
            one_shot_generation: [0; 3],
            internal_methods: &self.internal_methods,
            call_depth: 0,
            library_class_refs: None,
            library_programs: None,
            delegated: None,
            foreign_statics: Default::default(),
            raised: None,
            raised_object: None,
            exception_from_applet: false,
            library_references: Vec::new(),
            sensitive_result: None,
            reasons: [0; ExceptionClass::REASON_SLOTS],
            fields: fields.slots,
            arrays: fields.arrays,
            engines: fields.engines,
            objects: fields.objects,
            pins: fields.pins,
            deleted: Default::default(),
            dirty: &dirty,
            buffer: &mut buffer,
            constructor,
            environment,
            processor,
            allocated: false,
            constructed: false,
            initialized: false,
            installing: true,
            pending_instance_aid: Some(params.aid),
            module_registry: module_registry.as_deref(),
            incoming: &[],
            cdata_offset: 5,
            processing: false,
            geo_info: None,
            processing_toolkit: false,
            in_remote_method: false,
            command_cla: 0,
            command_le: None,
            selecting: false,
            channel: 0,
            assigned_channel: 0,
            remaining: INSTRUCTION_BUDGET,
            transaction: None,
            waiting_peer: None,
            t0_window: None,
            output: Outgoing::Idle,
            no_chaining: false,
            csf_length_256: false,
            received: None,
            expected: 0,
        };
        let result = self.execute(
            &mut cx,
            &[Value::Buffer, Value::Short(0), Value::Short(len.into())],
        );
        // RE §§3.1 and 11.2 make successful registration the completion point.
        // On return to the RE, discard any transaction left open by install.
        if cx.transaction.is_some() {
            cx.abort_transaction().map_err(|_| Error::Encoding)?;
        }
        // GP Card Specification §9.7 also fails INSTALL on memory exhaustion.
        if (cx.environment.quota.specified()
            || cx
                .environment
                .grant
                .is_some_and(|g| g.limit() != crate::domain_memory::DomainGrant::default()))
            && !cx.exception_from_applet
            && cx.raised == Some(ExceptionClass::System)
            && matches!(cx.reasons[ExceptionClass::System as usize], 2 | 5)
        {
            return Err(Error::InsufficientMemory);
        }
        if cx.pending_instance_aid.is_none() && (result.is_ok() || cx.raised.is_some()) {
            Ok(cx
                .environment
                .aids
                .get(cx.environment.current)
                .cloned()
                .unwrap_or_else(|| params.aid.to_vec()))
        } else {
            Err(Error::Encoding)
        }
    }
}

#[cfg(test)]
mod apdu_tests;

#[cfg(test)]
mod reference_tests;

#[cfg(test)]
mod control_flow_tests;
