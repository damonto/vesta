//! Recover local reference field types from the instructions that assign them.
use super::{signatures::operands, *};

pub(in crate::cap) fn recover(
    methods: &[u8],
    starts: &[(usize, Entry)],
    pool: &[[u8; 4]],
    access: &MemberAccess,
    imports: Imports,
    applet: u16,
) -> Result<BTreeMap<(u16, u8), FieldType>> {
    let mut writes = BTreeMap::new();
    let mut targets = handler_targets(methods)?;
    for (index, (start, entry)) in starts.iter().enumerate() {
        let end = starts.get(index + 1).map_or(methods.len(), |e| e.0);
        let code = method_code(methods, *start, end)?;
        let mut parameters = BTreeMap::new();
        if let Entry::Method(sig) = entry {
            let mut slot = 0;
            for &ty in sig.arguments.iter() {
                let field = match ty {
                    MethodType::Helper(class) => Some(FieldType::Helper(class)),
                    MethodType::Interface(id) => Some(FieldType::Interface(id)),
                    MethodType::Buffer => Some(FieldType::ByteArray),
                    MethodType::ShortArray => Some(FieldType::ShortArray),
                    MethodType::BooleanArray => Some(FieldType::BooleanArray),
                    MethodType::IntArray => Some(FieldType::IntArray),
                    _ => None,
                };
                if let Some(field) = field {
                    parameters.insert(slot, field);
                }
                slot += if ty == MethodType::Int { 2 } else { 1 };
            }
        }
        scan_locals(code, end, &mut targets, &mut parameters)?;
        let mut value = None;
        let mut allocation = None;
        let mut prev = None;
        let mut rest = code;
        while !rest.is_empty() {
            let pc = end - rest.len();
            let op = bytes(&mut rest, 1)?[0];
            let args = operands(op, &mut rest)?;
            if targets.contains(&pc) {
                value = None;
                allocation = None;
                prev = None;
            }
            let entry = match args {
                [lo] => pool.get(usize::from(*lo)),
                [hi, lo] => pool.get(usize::from(u16::from_be_bytes([*hi, *lo]))),
                _ => None,
            };
            if let (0x87 | 0xb1 | 0xb5, Some(&[2, hi, lo, token])) = (op, entry) {
                if hi < 0x80 && prev != Some(0x01) {
                    writes
                        .entry((u16::from_be_bytes([hi, lo]), token))
                        .and_modify(|other| {
                            if *other != value {
                                *other = None;
                            }
                        })
                        .or_insert(value);
                }
            }
            value = match (op, entry) {
                (0x15 | 0x18..=0x1b, _) => {
                    let slot = if op == 0x15 { args[0] } else { op - 0x18 };
                    parameters.get(&usize::from(slot)).copied()
                }
                (0x8c, Some(&[6, 0, hi, lo])) if matches!(prev, Some(0x3d | 0xad)) => allocation
                    .filter(|class| {
                        access
                            .callers
                            .get(&usize::from(u16::from_be_bytes([hi, lo])))
                            == Some(&(*class, true))
                    })
                    .map(FieldType::Helper),
                (0x90, _) => match args {
                    [10] => Some(FieldType::BooleanArray),
                    [11] => Some(FieldType::ByteArray),
                    [12] => Some(FieldType::ShortArray),
                    [13] if imports.scalar_int => Some(FieldType::IntArray),
                    _ => None,
                },
                (0x94, _) => match args {
                    [0, hi, lo] => match pool.get(usize::from(u16::from_be_bytes([*hi, *lo]))) {
                        Some(&[1, hi, lo, 0]) => {
                            let class = u16::from_be_bytes([hi, lo]);
                            match imports.reference_type(class, applet) {
                                Ok(MethodType::This) => Some(FieldType::This),
                                Ok(MethodType::Interface(id)) => Some(FieldType::Interface(id)),
                                Ok(MethodType::Helper(id)) => Some(FieldType::Helper(id)),
                                _ => None,
                            }
                        }
                        _ => None,
                    },
                    _ => None,
                },
                (0x8d, Some(&[6, p, 16, 0])) if Some(p) == imports.toolkit => {
                    Some(FieldType::Interface(u16::from_be_bytes([p, 9])))
                }
                (0x8d, Some(&[6, p, 3, 0..=2])) if Some(p) == imports.uicc_access => {
                    Some(FieldType::Interface(u16::from_be_bytes([p, 0])))
                }
                (0x8d, Some(&[6, p, 14, 0])) if Some(p) == imports.security => {
                    Some(FieldType::RandomData)
                }
                (0x8d, Some(&[6, p, c @ 1, 0 | 2] | &[6, p, c @ 2, 0]))
                    if Some(p) == imports.crypto =>
                {
                    Some(FieldType::Helper(u16::from_be_bytes([p, c])))
                }
                (0x8d, Some(&[6, p, 8, token])) if p == imports.framework => match token {
                    12 => Some(FieldType::BooleanArray),
                    13 => Some(FieldType::ByteArray),
                    14 => Some(FieldType::ObjectArray),
                    15 => Some(FieldType::ShortArray),
                    _ => None,
                },
                _ => None,
            };
            // new; dup; zero or more getfield_a_this; invokespecial <init>
            // leaves a reference to the initialized allocation on the stack.
            allocation = match (op, entry) {
                (0x8f, Some(&[1, hi, lo, 0])) if hi < 0x80 => Some(u16::from_be_bytes([hi, lo])),
                (0x3d, _) if prev == Some(0x8f) => allocation,
                (0xad, _) if matches!(prev, Some(0x3d | 0xad)) => allocation,
                _ => None,
            };
            prev = Some(op);
        }
    }
    Ok(writes
        .into_iter()
        .filter_map(|(field, ty)| Some((field, ty?)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single(code: &[u8]) -> Result<Option<FieldType>> {
        let mut methods = alloc::vec![0, 3, 0x10];
        methods.extend_from_slice(code);
        let pool = [[2, 0, 20, 0]];
        Ok(recover(
            &methods,
            &[(1, Entry::Constructor)],
            &pool,
            &MemberAccess::default(),
            Imports::default(),
            20,
        )?
        .get(&(20, 0))
        .copied())
    }

    #[test]
    fn identical_array_writes_include_nullable_fields() {
        assert_eq!(
            single(&[0x03, 0x90, 11, 0xb5, 0, 0x01, 0xb5, 0, 0x7a]),
            Ok(Some(FieldType::ByteArray))
        );
    }

    #[test]
    fn initialized_helper_requires_a_matching_constructor() {
        let methods = [0, 3, 0x10, 0x8f, 0, 0, 0x3d, 0x8c, 0, 1, 0xb5, 2, 0x7a];
        let pool = [[1, 0, 9, 0], [6, 0, 0, 25], [2, 0, 20, 0]];
        let mut access = MemberAccess::default();
        for (constructor, expected) in [(true, Some(FieldType::Helper(9))), (false, None)] {
            access.callers.insert(25, (9, constructor));
            let fields = recover(
                &methods,
                &[(1, Entry::Constructor)],
                &pool,
                &access,
                Imports::default(),
                20,
            )
            .unwrap();
            assert_eq!(fields.get(&(20, 0)).copied(), expected);
        }
    }

    #[test]
    fn conflicting_or_ambiguous_writes_keep_the_erased_field() {
        assert_eq!(
            single(&[0x03, 0x90, 11, 0xb5, 0, 0x03, 0x90, 12, 0xb5, 0, 0x7a]),
            Ok(None)
        );
        // The branch can enter the store without executing newarray.
        assert_eq!(
            single(&[0x01, 0x03, 0x60, 5, 0x03, 0x90, 11, 0xb5, 0, 0x7a]),
            Ok(None)
        );
    }
}
