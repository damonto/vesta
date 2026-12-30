//! RFC 5639 §3.7 domain parameters for the RustCrypto prime-order curve backend.
#![allow(deprecated, reason = "primefield 0.14 field macros use Uint::bits")]
use p256::elliptic_curve::{
    self,
    bigint::{Odd, U512},
    consts::U64,
    ff::PrimeField,
    hazmat::FieldArithmetic,
    ops::BatchInvert,
    point::PointCompression,
    scalar::{FromUintUnchecked, IsHigh},
    subtle::{Choice, ConstantTimeEq, ConstantTimeGreater, CtOption},
    Curve, CurveArithmetic, PrimeCurve, PrimeCurveArithmetic,
};
use primeorder::{mul_backend, point_arithmetic, PrimeCurveParams};

const PRIME: &str = "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3";
const ORDER: &str = "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069";

mod field {
    use super::*;
    primefield::monty_field_params! {
        name: FieldParams, modulus: PRIME, uint: U512, byte_order: primefield::ByteOrder::BigEndian,
        multiplicative_generator: 2, doc: "Brainpool P512 base field"
    }
    primefield::monty_field_element! {
        name: FieldElement, params: FieldParams, uint: U512, doc: "Base field element"
    }
    primefield::monty_field_arithmetic! { name: FieldElement, params: FieldParams, uint: U512 }
    impl BatchInvert for FieldElement {}
}
use field::FieldElement;

primefield::monty_field_params! {
    name: ScalarParams, modulus: ORDER, uint: U512, byte_order: primefield::ByteOrder::BigEndian,
    multiplicative_generator: 7, doc: "Brainpool P512 scalar field"
}
primefield::monty_field_element! {
    name: Scalar, params: ScalarParams, uint: U512, doc: "Scalar field element"
}
primefield::monty_field_arithmetic! { name: Scalar, params: ScalarParams, uint: U512 }
primefield::monty_field_reduce! { name: Scalar, params: ScalarParams, uint: U512, }
primeorder::wnaf::impl_wnaf_size_for_scalar!(Scalar);
impl AsRef<Scalar> for Scalar {
    fn as_ref(&self) -> &Self {
        self
    }
}
impl FromUintUnchecked for Scalar {
    type Uint = U512;
    fn from_uint_unchecked(uint: U512) -> Self {
        Self::from_uint_unchecked(uint)
    }
}
impl IsHigh for Scalar {
    fn is_high(&self) -> Choice {
        self.to_canonical()
            .ct_gt(&U512::from_be_hex(ORDER).shr_vartime(1))
    }
}

macro_rules! curve {
    ($name:ident, $oid:literal, $arithmetic:ty, $a:expr, $b:literal, $x:literal, $y:literal) => {
        #[derive(Clone, Copy, Default, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name;
        impl pkcs8::AssociatedOid for $name {
            const OID: pkcs8::ObjectIdentifier = pkcs8::ObjectIdentifier::new_unwrap($oid);
        }
        impl Curve for $name {
            type FieldBytesSize = U64;
            type Uint = U512;
            const ORDER: Odd<U512> = Odd::<U512>::from_be_hex(ORDER);
        }
        impl PrimeCurve for $name {}
        impl PointCompression for $name {
            const COMPRESS_POINTS: bool = false;
        }
        impl CurveArithmetic for $name {
            type AffinePoint = primeorder::AffinePoint<Self>;
            type ProjectivePoint = primeorder::ProjectivePoint<Self>;
            type Scalar = Scalar;
        }
        impl PrimeCurveArithmetic for $name {
            type CurveGroup = Self::ProjectivePoint;
        }
        impl FieldArithmetic for $name {
            type FieldElement = FieldElement;
        }
        impl PrimeCurveParams for $name {
            type PointArithmetic = $arithmetic;
            type Backend = mul_backend::VariableOnly;
            const EQUATION_A: FieldElement = $a;
            const EQUATION_B: FieldElement = FieldElement::from_hex_vartime($b);
            const GENERATOR: (FieldElement, FieldElement) = (
                FieldElement::from_hex_vartime($x),
                FieldElement::from_hex_vartime($y),
            );
        }
        elliptic_curve::scalar_impls!($name, Scalar);
        impl ecdsa::EcdsaCurve for $name {
            const NORMALIZE_S: bool = false;
        }
        impl ecdsa::DigestAlgorithm for $name {
            type Digest = sha2::Sha512;
        }
    };
}

curve!(R1, "1.3.36.3.3.2.8.1.1.13", point_arithmetic::EquationAIsGeneric,
    FieldElement::from_hex_vartime("7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA"),
    "3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723",
    "81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822",
    "7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892");
curve!(T1, "1.3.36.3.3.2.8.1.1.14", point_arithmetic::EquationAIsMinusThree, FieldElement::from_u64(3).neg(),
    "7CBBBCF9441CFAB76E1890E46884EAE321F70C0BCB4981527897504BEC3E36A62BCDFA2304976540F6450085F2DAE145C22553B465763689180EA2571867423E",
    "640ECE5C12788717B9C1BA06CBC2A6FEBA85842458C56DDE9DB1758D39C0313D82BA51735CDB3EA499AA77A7D6943A64F7A3F25FE26F06B51BAA2696FA9035DA",
    "5B534BD595F5AF0FA2C892376C84ACE1BB4E3019B71634C01131159CAE03CEE9D9932184BEEF216BD71DF2DADF86A627306ECFF96DBB8BACE198B61E00F8B332");
