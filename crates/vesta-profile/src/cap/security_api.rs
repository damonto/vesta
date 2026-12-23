//! Java Card Classic 3.0.5 security.exp interface slots, including inherited methods.
use super::{
    DescriptorType, ImportedInterface, InterfaceTable, Invocation, MethodSignature, MethodType,
};
use alloc::vec::Vec;

#[derive(Clone, Copy)]
enum Type {
    Void,
    Boolean,
    Byte,
    Short,
    Bytes,
    Shorts,
    Key,
    EcKey,
}

impl Type {
    fn descriptor(self, package: u8) -> (DescriptorType, Option<MethodType>) {
        use DescriptorType::Primitive as P;
        match self {
            Self::Void => (P(1), None),
            Self::Boolean => (P(2), Some(MethodType::Short)),
            Self::Byte => (P(3), Some(MethodType::Short)),
            Self::Short => (P(4), Some(MethodType::Short)),
            Self::Bytes => (P(11), Some(MethodType::Buffer)),
            Self::Shorts => (P(12), Some(MethodType::ShortArray)),
            Self::Key | Self::EcKey => {
                let token = if matches!(self, Self::Key) { 0 } else { 17 };
                let class = u16::from_be_bytes([package, token]);
                (
                    DescriptorType::Reference {
                        class,
                        array: false,
                    },
                    Some(MethodType::Interface(class)),
                )
            }
        }
    }
}

// Export slots include inherited methods. The final type in each signature is its result.
fn signature(class: u8, slot: u8) -> Option<&'static [Type]> {
    use Type::*;
    const READ: &[Type] = &[Bytes, Short, Short];
    const WRITE: &[Type] = &[Bytes, Short, Short, Void];
    // All javacard.security.Key subinterfaces begin with clearKey, getSize, getType, isInitialized.
    let key = matches!(class, 0 | 2..=10 | 18..=20 | 23 | 24 | 28 | 29);
    if key && slot < 4 {
        return Some(match slot {
            0 => &[Void],
            1 => &[Short],
            2 => &[Byte],
            _ => &[Boolean],
        });
    }
    let method = if key { slot - 4 } else { slot };
    Some(match (class, method) {
        // DSA parameter readers and writers, followed by the pair component.
        (1 | 5 | 6, 0..=2) | (5 | 6, 6) => READ,
        (1 | 5 | 6, 3..=5) | (5 | 6, 7) => WRITE,
        (7, 0..=4) | (8 | 9, 0..=1) => READ,
        (7, 5..=9) | (8 | 9, 2..=3) => WRITE,
        // ECKey parameters; copyDomainParametersFrom was appended to each export.
        (17..=19, 0 | 3..=6) | (18 | 19, 14) => WRITE,
        (17..=19, 1 | 7) => &[Short, Void],
        (17..=19, 2) => &[Short, Short, Short, Void],
        (17..=19, 8..=12) | (18 | 19, 15) => READ,
        (17..=19, 13) => &[Short],
        (17, 14) | (18 | 19, 16) => &[EcKey, Void],
        (10, 0) | (20 | 23 | 24, 1) => &[Bytes, Short, Byte],
        (10, 1) | (20 | 24, 0) => &[Bytes, Short, Void],
        (23, 0) => WRITE,
        // SignatureMessageRecovery
        (25, 0) => &[Key, Byte, Void],
        (25, 1) => &[Bytes, Short, Short, Short],
        (25, 2) => &[Bytes, Short, Short, Bytes, Short, Shorts, Short, Short],
        (25, 3) => &[Bytes, Short, Short, Boolean],
        (25, 4) => &[Byte],
        (25, 5) => &[Short],
        (25, 6) => WRITE,
        // DH parameters and public/private components.
        (27..=29, 0..=2) | (28 | 29, 6) => WRITE,
        (27..=29, 3..=5) | (28 | 29, 7) => READ,
        _ => return None,
    })
}

pub(super) fn import(
    table: &mut InterfaceTable,
    declarations: &mut Vec<ImportedInterface>,
    package: u8,
) {
    let class = |token| u16::from_be_bytes([package, token]);
    for token in [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 17, 18, 19, 20, 23, 24, 25, 27, 28, 29,
    ] {
        let parents: &[u8] = match token {
            2..=4 => &[0],
            5 => &[0, 2, 1],
            6 => &[0, 3, 1],
            7 | 8 => &[0, 2],
            9 => &[0, 3],
            10 | 20 | 23 | 24 => &[0, 4],
            18 => &[0, 2, 17],
            19 => &[0, 3, 17],
            28 => &[0, 2, 27],
            29 => &[0, 3, 27],
            _ => &[],
        };
        let id = class(token);
        table.ordinary_interfaces.insert(id);
        table
            .parents
            .insert(id, parents.iter().copied().map(class).collect());
        let mut methods = Vec::new();
        for slot in 0.. {
            let Some(signature) = signature(token, slot) else {
                break;
            };
            let types: Vec<_> = signature.iter().map(|ty| ty.descriptor(package)).collect();
            let (result, args) = types.split_last().unwrap();
            table.methods.insert(
                (id, slot),
                MethodSignature {
                    invocation: Invocation::Static,
                    arguments: core::iter::once(MethodType::Interface(id))
                        .chain(args.iter().map(|(_, ty)| ty.unwrap()))
                        .collect::<Vec<_>>()
                        .into(),
                    result: result.1,
                },
            );
            methods.push(
                types
                    .into_iter()
                    .map(|(descriptor, _)| descriptor)
                    .collect(),
            );
        }
        declarations.push(ImportedInterface {
            id,
            methods: Some(methods),
        });
    }
    declarations.sort_unstable_by_key(|interface| interface.id);
}

/// KeyEncryption belongs to javacardx.crypto; both methods use that package's Cipher.
pub(super) fn import_key_encryption(
    table: &mut InterfaceTable,
    declarations: &mut Vec<ImportedInterface>,
    package: u8,
) {
    let id = u16::from_be_bytes([package, 0]);
    let cipher = id + 1;
    let reference = DescriptorType::Reference {
        array: false,
        class: cipher,
    };
    let receiver = MethodType::Interface(id);
    let ty = MethodType::Helper(cipher);
    table.ordinary_interfaces.insert(id);
    table.parents.insert(id, Vec::new());
    for (token, arguments, result) in [
        (0, alloc::vec![receiver], Some(ty)),
        (1, alloc::vec![receiver, ty], None),
    ] {
        table.methods.insert(
            (id, token),
            MethodSignature {
                invocation: Invocation::Static,
                arguments: arguments.into(),
                result,
            },
        );
    }
    declarations.push(ImportedInterface {
        id,
        methods: Some(alloc::vec![
            alloc::vec![reference],
            alloc::vec![reference, DescriptorType::Primitive(1)],
        ]),
    });
    declarations.sort_unstable_by_key(|interface| interface.id);
}
