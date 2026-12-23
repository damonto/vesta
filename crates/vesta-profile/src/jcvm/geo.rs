//! Java Card bindings for the 3GPP TS 31.130 geographical location interfaces.
use super::{
    util, ArrayKind, Error, ExceptionClass, Exec, Execution, HeapArray, HeapObject, Lifetime,
    MethodType, Value, FAULT,
};
use alloc::vec::Vec;

pub(super) enum Listener {
    Local(super::LocationReceiver),
    Peer(crate::GeographicalLocationListener),
}

impl Listener {
    pub(super) fn bind(&self, issuer: &crate::Applet) -> crate::GeographicalLocationListener {
        match self {
            Self::Local(receiver) => crate::GeographicalLocationListener::new(*receiver, issuer),
            Self::Peer(listener) => listener.clone(),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Call {
    package: u8,
    method: Method,
}

#[derive(Clone, Copy)]
enum Method {
    Build,
    Alpha,
    Icon,
    Parameter(u8),
    Perform,
    Latitude,
    Longitude,
    Altitude,
    Velocity,
    Response,
}

// Each request owns a byte array with six parameters, icon qualifier and record,
// followed by a byte count and the complete optional alpha identifier TLV.
const PREFIX: usize = 9;
const MAX_ALPHA: usize = 236;
const LENGTH: usize = PREFIX + MAX_ALPHA;
const DEFAULTS: [u8; 6] = [0x81, 0x80, 0, 1, 1, 7];

fn parameter_valid(index: u8, value: u8) -> bool {
    match index {
        0 => value <= 0x7f || value == 0x81,
        1 => value <= 0x81,
        2 => matches!(value, 0 | 1 | 3 | 5 | 7 | 15),
        3 => value <= 0x7f,
        4 => value <= 15,
        5 => (2..=7).contains(&value),
        _ => false,
    }
}

fn alpha_valid(bytes: &[u8]) -> bool {
    if bytes.len() > MAX_ALPHA {
        return false;
    }
    match bytes {
        [] => true,
        [0x05 | 0x85, 0x81, len, value @ ..] => *len >= 128 && usize::from(*len) == value.len(),
        [0x05 | 0x85, len @ 0..=127, value @ ..] => usize::from(*len) == value.len(),
        _ => false,
    }
}

pub(super) fn validate(object: &HeapObject, arrays: &[HeapArray]) -> super::Result<()> {
    let array = object
        .private_bytes()
        .and_then(|i| arrays.get(i))
        .ok_or(Error::Encoding)?;
    let bytes = &array.bytes;
    if array.kind != ArrayKind::Byte
        || array.lifetime != Lifetime::Persistent
        || array.read_only
        || array.global
        || bytes.len() != LENGTH
        || bytes[..6]
            .iter()
            .enumerate()
            .any(|(i, v)| !parameter_valid(i as u8, *v))
        || bytes[6] > 1
        || (bytes[7] == 0 && bytes[6] != 0)
        || !bytes
            .get(PREFIX..PREFIX + usize::from(bytes[8]))
            .is_some_and(alpha_valid)
    {
        return Err(Error::Encoding);
    }
    Ok(())
}

impl Call {
    pub(super) fn builder(package: u8) -> Self {
        Self {
            package,
            method: Method::Build,
        }
    }
    pub(super) fn interface(package: u8, class: u8, token: u8) -> super::Result<Self> {
        use Method::*;
        let method = match (class, token) {
            (0, 0) => Alpha,
            (0, 1) => Icon,
            (0, 2..=7) => Parameter(token - 2),
            (0, 8) => Perform,
            (2, 0) => Latitude,
            (2, 1) => Longitude,
            (2, 2) => Altitude,
            (2, 3) => Velocity,
            (2, 4) => Response,
            _ => return Err(Error::Unsupported),
        };
        Ok(Self { package, method })
    }
    fn class(self, token: u8) -> u16 {
        u16::from_be_bytes([self.package, token])
    }
    pub(super) fn factory(self) -> bool {
        matches!(self.method, Method::Build)
    }
    pub(super) fn owner(self) -> u16 {
        self.class(match self.method {
            Method::Build
            | Method::Alpha
            | Method::Icon
            | Method::Parameter(_)
            | Method::Perform => 0,
            _ => 2,
        })
    }
    pub(super) fn arity(self) -> usize {
        match self.method {
            Method::Build | Method::Latitude | Method::Longitude | Method::Altitude => 0,
            Method::Response => 3,
            _ => 1,
        }
    }
    pub(super) fn argument(self, i: usize) -> MethodType {
        match self.method {
            Method::Alpha => MethodType::Buffer,
            Method::Perform => MethodType::Interface(self.class(1)),
            Method::Response if i == 0 => MethodType::Buffer,
            _ => MethodType::Short,
        }
    }
    pub(super) fn result(self) -> Option<MethodType> {
        match self.method {
            Method::Build => Some(MethodType::Interface(self.owner())),
            Method::Response => Some(MethodType::Short),
            Method::Latitude | Method::Longitude | Method::Altitude | Method::Velocity => {
                Some(MethodType::Int)
            }
            _ => None,
        }
    }

    pub(super) fn invoke(self, cx: &mut Execution<'_>, args: &[Value]) -> Exec<Option<Value>> {
        if self.factory() {
            let Some(value @ Value::Object(id)) =
                cx.new_byte_object(self.owner(), LENGTH as i16, Lifetime::Persistent)
            else {
                return Ok(None);
            };
            let index = cx.objects[id].private_bytes().ok_or(FAULT)?;
            cx.arrays[index].bytes[..6].copy_from_slice(&DEFAULTS);
            return Ok(Some(value));
        }
        let (receiver, args) = args.split_first().ok_or(FAULT)?;
        if *receiver == Value::GeoInfo {
            return self.information(cx, args);
        }
        let Value::Object(id) = receiver else {
            return Err(FAULT);
        };
        let obj = cx
            .objects
            .get(*id)
            .filter(|o| o.class == Some(self.owner()))
            .ok_or(FAULT)?;
        let index = obj.private_bytes().ok_or(FAULT)?;
        let bytes = &cx.arrays.get(index).ok_or(FAULT)?.bytes;
        let bad_parameter = |cx: &mut Execution<'_>| {
            cx.raise_with_reason(ExceptionClass::Geo, 1);
            Ok(None)
        };
        match (self.method, args) {
            (Method::Alpha, [alpha]) => {
                let alpha = match util::read(*alpha, cx.buffer, cx.arrays) {
                    Ok(data) => data,
                    Err(error) => {
                        error.raise(cx)?;
                        return Ok(None);
                    }
                };
                if !alpha_valid(alpha) {
                    return bad_parameter(cx);
                }
                let alpha = alpha.to_vec();
                let bytes = &mut cx.arrays[index].bytes;
                bytes[8] = alpha.len() as u8;
                bytes[PREFIX..].fill(0);
                bytes[PREFIX..PREFIX + alpha.len()].copy_from_slice(&alpha);
            }
            (Method::Icon, [Value::Short(icon)]) => {
                let [qualifier, record] = icon.to_be_bytes();
                if qualifier > 1 || record == 0 {
                    return bad_parameter(cx);
                }
                cx.arrays[index].bytes[6..8].copy_from_slice(&[qualifier, record]);
            }
            (Method::Parameter(i), [Value::Short(v)]) => {
                if !parameter_valid(i, *v as u8) {
                    return bad_parameter(cx);
                }
                cx.arrays[index].bytes[usize::from(i)] = *v as u8;
            }
            (Method::Perform, [listener]) => {
                if *listener == Value::Null {
                    cx.raised = Some(ExceptionClass::NullPointer);
                    return Ok(None);
                }
                if !cx.accepts(MethodType::Interface(self.class(1)), *listener) {
                    return Err(FAULT);
                }
                if cx
                    .environment
                    .terminal_profile
                    .get(29)
                    .is_none_or(|p| p & 0x20 == 0)
                {
                    cx.raise_with_reason(ExceptionClass::Geo, 3);
                    return Ok(None);
                }
                if cx.environment.location_pending {
                    cx.raise_with_reason(ExceptionClass::Geo, 6);
                    return Ok(None);
                }
                if !cx.proactive.available {
                    cx.raise_with_reason(ExceptionClass::Toolkit, 2);
                    return Ok(None);
                }
                let mut fields = Vec::from(&bytes[PREFIX..PREFIX + usize::from(bytes[8])]);
                if bytes[7] != 0 {
                    fields.extend([0x9e, 2, bytes[6], bytes[7]]);
                }
                fields.extend([0xf6, 6]);
                fields.extend_from_slice(&bytes[..6]);
                if cx.transaction.is_some() {
                    cx.abort_transaction()?;
                    // Aborting clears references to objects allocated in the transaction.
                    if listener
                        .allocation_in(cx.environment.current)
                        .is_some_and(|id| cx.deleted.contains(&id))
                    {
                        cx.raised = Some(ExceptionClass::NullPointer);
                        return Ok(None);
                    }
                }
                // A peer's object index must stay valid from FETCH through report delivery.
                let listener = match *listener {
                    Value::Shared(reference) => {
                        let owner = cx
                            .environment
                            .peer_applets
                            .get(usize::from(reference.owner))
                            .ok_or(FAULT)?;
                        Listener::Peer(crate::GeographicalLocationListener::new(
                            super::LocationReceiver(reference.local_value()),
                            owner,
                        ))
                    }
                    value @ (Value::This | Value::Object(_)) => {
                        Listener::Local(super::LocationReceiver(value))
                    }
                    _ => return Err(FAULT),
                };
                match cx.proactive.send_geo(&fields, listener) {
                    Ok(()) => cx.response.available = false,
                    Err(reason) => cx.raise_with_reason(ExceptionClass::Toolkit, reason),
                }
                return Ok(None);
            }
            _ => return Err(FAULT),
        }
        cx.dirty.set(true);
        Ok(None)
    }

    fn information(self, cx: &mut Execution<'_>, args: &[Value]) -> Exec<Option<Value>> {
        let info = cx.geo_info.ok_or(FAULT)?;
        let result = match (self.method, args) {
            (Method::Latitude, []) => info.latitude(),
            (Method::Longitude, []) => info.longitude(),
            (Method::Altitude, []) => info.altitude(),
            (Method::Velocity, [Value::Short(field)]) => info.velocity(*field as u8),
            (Method::Response, [buffer, Value::Short(offset), Value::Short(length)]) => {
                let bytes = info.response_buffer();
                let result = util::write(*buffer, cx.buffer, cx.arrays).and_then(|dest| {
                    let count = usize::try_from(*length)
                        .map_err(|_| util::UtilError::Raised(ExceptionClass::ArrayBounds))?
                        .min(bytes.len());
                    let range = util::range(*offset, count as i16, dest.len())?;
                    dest[range.clone()].copy_from_slice(&bytes[..count]);
                    Ok(range)
                });
                match result {
                    Ok(range) => {
                        let n = range.len();
                        cx.record_mutation(util::mutation(*buffer, range, false));
                        return Ok(Some(Value::Short(n as i16)));
                    }
                    Err(error) => {
                        error.raise(cx)?;
                        return Ok(None);
                    }
                }
            }
            _ => return Err(FAULT),
        };
        match result {
            Ok(n) => Ok(Some(Value::Int(n))),
            Err(reason) => {
                cx.raise_with_reason(ExceptionClass::Geo, reason as u16);
                Ok(None)
            }
        }
    }
}
