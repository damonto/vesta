//! Framework method descriptors shared by applet and library CAP linking.
use super::DescriptorType::{self, Primitive as P, Reference};

/// Framework reference types accepted in executable library descriptors.
pub(super) const LIBRARY_CLASSES: &[u8] = &[2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15, 23];

/// Match the original Java types, before byte, boolean and short become one VM word.
pub(super) fn matches_method(
    [kind, package, class, token]: [u8; 4],
    java_lang: Option<u8>,
    descriptor: &[DescriptorType],
) -> Option<bool> {
    let reference = |token| Reference {
        array: false,
        class: u16::from_be_bytes([package, token]),
    };
    let expected: &[DescriptorType] = match (kind, class, token) {
        // Applet.install and the public instance callbacks.
        (6, 3, 1) => &[P(11), P(4), P(3), P(1)],
        (3, 3, 4) => &[P(1)],
        (3, 3, 5) => &[reference(6), P(3), reference(2)],
        (3, 3, 6) => &[P(2)],
        (3, 3, 7) => &[reference(10), P(1)],
        // JCSystem
        (6, 8, 0..=2 | 18) => &[P(1)],
        (6, 8, 3 | 6) => &[reference(6)],
        (6, 8, 4) => &[reference(6), P(3), reference(2)],
        (6, 8, 5 | 8 | 9) => &[P(4)],
        (6, 8, 7 | 19) => &[P(3)],
        (6, 8, 10 | 14 | 21) => {
            let Some(lang) = java_lang else {
                return Some(false);
            };
            let object = Reference {
                array: token == 14,
                class: u16::from_be_bytes([lang, 0]),
            };
            return Some(match token {
                10 => descriptor == [object, P(3)],
                14 => descriptor == [P(4), P(3), object],
                _ => descriptor == [P(3), P(4), object],
            });
        }
        (6, 8, 11) => &[P(11), P(4), P(3), reference(6)],
        (6, 8, 12) => &[P(4), P(3), P(10)],
        (6, 8, 13) => &[P(4), P(3), P(11)],
        (6, 8, 15) => &[P(4), P(3), P(12)],
        (6, 8, 16) => &[P(3), P(4)],
        (6, 8, 17) => &[P(2)],
        (6, 8, 20) => &[reference(6), P(2)],
        (6, 8, 22) => &[P(12), P(4), P(3), P(1)],
        // APDU
        (6, 10, 0 | 1) | (3, 10, 6 | 7 | 10 | 15 | 16) => &[P(4)],
        (6, 10, 2 | 6) | (3, 10, 2 | 11) => &[P(3)],
        (6, 10, 3) => &[P(1)],
        (6, 10, 4) => &[reference(10)],
        (6, 10, 5) | (3, 10, 1) => &[P(11)],
        (3, 10, 3) => &[P(4), P(4)],
        (3, 10, 4 | 8) => &[P(4), P(4), P(1)],
        (3, 10, 5) => &[P(11), P(4), P(4), P(1)],
        (3, 10, 9) => &[P(4), P(1)],
        (3, 10, 12..=14 | 17) => &[P(2)],
        (6, 16, token) => util_descriptor(token)?,
        // Exceptions with a reason code
        (6, 4 | 5 | 7 | 11..=14, 1) | (6, 15, 2) => &[P(4), P(1)],
        (3, 4 | 5 | 7 | 11..=15, 1) => &[P(4)],
        (3, 4 | 5 | 7 | 11..=15, 2) => &[P(4), P(1)],
        // Resources (compact CAP 2.3)
        (6, 23, 0) => &[reference(23)],
        (3, 23, 1) => &[P(4), P(4)],
        (3, 23, 2) => &[P(4), P(11)],
        (3, 23, 3) => &[P(4), P(4), P(4), P(11)],
        _ => return None,
    };
    Some(descriptor == expected)
}

pub(super) fn util_descriptor(token: u8) -> Option<&'static [DescriptorType]> {
    Some(match token {
        0 => &[P(11), P(4), P(11), P(4), P(4), P(3)],
        1 | 2 => &[P(11), P(4), P(11), P(4), P(4), P(4)],
        3 | 7 => &[P(11), P(4), P(4), P(3), P(4)],
        4 => &[P(11), P(4), P(4)],
        5 => &[P(3), P(3), P(4)],
        6 => &[P(11), P(4), P(4), P(4)],
        _ => return None,
    })
}
