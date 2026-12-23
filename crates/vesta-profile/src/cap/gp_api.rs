//! Public interface declarations from the GlobalPlatform 1.6 export.
use super::{
    DescriptorType, ImportedInterface, InterfaceTable, Invocation, MethodSignature, MethodType,
    Shared,
};
use alloc::vec::Vec;

pub(super) fn import(
    table: &mut InterfaceTable,
    declarations: &mut Vec<ImportedInterface>,
    package: u8,
    framework: u8,
) {
    let gp = |class| u16::from_be_bytes([package, class]);
    let jc = |class| u16::from_be_bytes([framework, class]);
    let primitive = |tag, ty| (DescriptorType::Primitive(tag), ty);
    let reference = |class, ty| {
        (
            DescriptorType::Reference {
                array: false,
                class,
            },
            Some(ty),
        )
    };
    let void = primitive(1, None);
    let boolean = primitive(2, Some(MethodType::Short));
    let byte = primitive(3, Some(MethodType::Short));
    let short = primitive(4, Some(MethodType::Short));
    let bytes = primitive(11, Some(MethodType::Buffer));
    let aid = reference(jc(6), MethodType::Aid);
    let apdu = reference(jc(10), MethodType::Apdu);
    let shareable = reference(jc(2), MethodType::Interface(jc(2)));
    let registry = reference(gp(4), MethodType::Interface(gp(4)));

    for class in [0, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11] {
        let id = gp(class);
        let parents = if matches!(class, 6 | 11) {
            alloc::vec![gp(2), jc(2)]
        } else {
            alloc::vec![jc(2)]
        };
        table.parents.insert(id, parents);
        let mut methods = Vec::new();
        for token in 0.. {
            let signature: &[_] = match (class, token) {
                (0 | 9, 0) | (7, 2) => &[bytes, short, short, void],
                (1, 0..=3 | 6..=8) => &[boolean],
                (1, 4) | (2 | 6 | 11, 6) | (4, 3) => &[byte],
                (1, 5) => &[bytes, short, byte, byte, boolean],
                (1, 9) | (4, 5 | 7) => &[byte, boolean],
                (1, 10) => &[bytes, short, byte, byte, short],
                (2 | 6 | 11, 0) => &[apdu, short],
                (2 | 6 | 11, 1..=4) => &[bytes, short, short, short],
                (2 | 6 | 11, 5) => &[void],
                (4, 0 | 6) | (10, 0) => &[short, void],
                (4, 1) => &[aid],
                (4, 2) => &[bytes, short, short],
                (4, 4) => &[aid, boolean],
                (5, 0) => &[registry, short, bytes, short, short, shareable],
                (6, 7) | (7, 0) => &[byte, void],
                (7, 1 | 3) | (8, 0) => &[bytes, short, short, bytes, short, short],
                (11, 7) => &[bytes, short, short, short, short],
                _ => break,
            };
            let (result, args) = signature.split_last().unwrap();
            let arguments = core::iter::once(MethodType::Interface(id))
                .chain(args.iter().filter_map(|(_, ty)| *ty))
                .collect::<Vec<_>>();
            table.methods.insert(
                (id, token),
                MethodSignature {
                    invocation: Invocation::Static,
                    arguments: Shared::from(arguments),
                    result: result.1,
                },
            );
            methods.push(signature.iter().map(|(desc, _)| *desc).collect());
        }
        declarations.push(ImportedInterface {
            id,
            methods: Some(methods),
        });
    }
    declarations.sort_unstable_by_key(|interface| interface.id);
}
