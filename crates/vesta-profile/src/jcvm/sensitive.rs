//! SensitiveResult has one typed slot per JCRE entry, shared by nested calls.
use super::signature::Method as SignatureMethod;
use super::{
    big_number, counter, duration, MethodType, Native, Op, PinMethod, SecurityMethod, Value,
};

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Boolean,
    Number,
    Reference,
}

impl Kind {
    pub(super) fn returned_by(op: &Op) -> Option<Self> {
        Some(match op {
            Op::Native(Native::Counter(_, counter::Method::Maximum)) => Self::Boolean,
            Op::Native(Native::Counter(
                _,
                counter::Method::Set
                | counter::Method::Increment
                | counter::Method::CompareBytes
                | counter::Method::CompareObject,
            )) => Self::Number,
            Op::Native(Native::Duration(
                _,
                duration::Method::Compare | duration::Method::CompareAmount,
            )) => Self::Number,
            Op::Native(Native::Signature(
                _,
                SignatureMethod::Sign | SignatureMethod::SignHash,
                _,
            )) => Self::Number,
            Op::Native(Native::Signature(
                _,
                SignatureMethod::Verify | SignatureMethod::VerifyHash,
                _,
            )) => Self::Boolean,
            Op::Native(Native::Cipher(call)) if call.data_method() => Self::Number,
            Op::Native(Native::GetShareable(_)) | Op::Native(Native::System(3 | 6 | 11)) => {
                Self::Reference
            }
            Op::Native(Native::PinSuper(
                PinMethod::Check | PinMethod::GetFlag | PinMethod::Validated,
                _,
            ))
            | Op::Native(Native::Pin(
                PinMethod::Check | PinMethod::GetFlag | PinMethod::Validated,
                _,
            ))
            | Op::Native(Native::Aid(1 | 2 | 4))
            | Op::Native(Native::SensitiveArrays(1 | 2)) => Self::Boolean,
            Op::Equals {
                owner: MethodType::Aid,
                ..
            } => Self::Boolean,
            Op::Native(Native::Util(0..=3 | 7))
            | Op::Native(Native::SensitiveArrays(4))
            | Op::Native(Native::PinSuper(PinMethod::Remaining, _))
            | Op::Native(Native::Pin(
                PinMethod::Remaining | PinMethod::Decrement | PinMethod::Limit,
                _,
            ))
            | Op::Native(Native::BigNumber(
                _,
                big_number::Method::CompareObject | big_number::Method::CompareBytes,
            ))
            | Op::Native(Native::Security(
                SecurityMethod::FinalChecksum
                | SecurityMethod::FinalDigest
                | SecurityMethod::NextRandom
                | SecurityMethod::RandomAlgorithm,
                _,
                _,
            )) => Self::Number,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy)]
pub(super) enum Method {
    Reference,
    True,
    False,
    Negative,
    Positive,
    Zero,
    Equal,
    Greater,
    Less,
    Reset,
}
impl Method {
    pub(super) fn resolve(token: u8) -> crate::Result<Self> {
        Ok(match token {
            0 => Self::Reference,
            1 => Self::True,
            2 => Self::False,
            3 => Self::Negative,
            4 => Self::Positive,
            5 => Self::Zero,
            6 => Self::Equal,
            7 => Self::Greater,
            8 => Self::Less,
            9 => Self::Reset,
            _ => return Err(crate::Error::Unsupported),
        })
    }
    pub(super) fn argument(self) -> Option<MethodType> {
        match self {
            Self::Reference => Some(MethodType::Object),
            Self::Equal | Self::Greater | Self::Less => Some(MethodType::Short),
            _ => None,
        }
    }
    pub(super) fn apply(self, stored: &mut Option<(Kind, Value)>, arg: Option<Value>) -> bool {
        match (self, *stored, arg) {
            (Self::Reset, _, _) => {
                *stored = None;
                true
            }
            (Self::Reference, Some((Kind::Reference, reference)), Some(other)) => {
                reference == other
            }
            (Self::True, Some((Kind::Boolean, Value::Short(n))), _) => n != 0,
            (Self::False, Some((Kind::Boolean, Value::Short(n))), _) => n == 0,
            (method, Some((Kind::Number, Value::Short(n))), arg) => match (method, arg) {
                (Self::Negative, _) => n < 0,
                (Self::Positive, _) => n > 0,
                (Self::Zero, _) => n == 0,
                (Self::Equal, Some(Value::Short(other))) => n == other,
                (Self::Greater, Some(Value::Short(other))) => n > other,
                (Self::Less, Some(Value::Short(other))) => n < other,
                _ => false,
            },
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precomputed_signature_operations_participate_in_sensitive_results() {
        // The interpreter uses the result kind even when the algorithm raises
        // CryptoException: an abnormal return must mark the result unassigned.
        let sign = Op::Native(Native::Signature(15, SignatureMethod::SignHash, 9));
        let verify = Op::Native(Native::Signature(15, SignatureMethod::VerifyHash, 10));
        assert!(matches!(Kind::returned_by(&sign), Some(Kind::Number)));
        assert!(matches!(Kind::returned_by(&verify), Some(Kind::Boolean)));
    }
}
