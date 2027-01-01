//! JCVM 3.0.5 §7.5. Decode a method one instruction at a time. The CAP
//! inference passes can walk the wire representation without allocating an IR.
//! Only the linker resolves constant pool references and opcode boundaries.
use super::{Error, Result};

#[derive(Clone, Copy)]
pub(crate) struct Instruction<'a> {
    pub(crate) opcode: u8,
    pub(crate) args: &'a [u8],
    table: Option<Table<'a>>,
}

pub(super) enum Branch<'a> {
    Test(u8, usize),
    Jump(usize),
    Jsr(usize),
    Switch(Table<'a>),
}

fn target(start: usize, delta: i16) -> Result<usize> {
    start
        .checked_add_signed(isize::from(delta))
        .ok_or(Error::Encoding)
}

// §§7.5.50, 66, 94, 106. Dense tables carry low/high bounds, sparse
// tables carry a count of key-offset pairs. Offsets are always signed shorts.
#[derive(Clone, Copy)]
pub(super) struct Table<'a> {
    pub(super) int_key: bool,
    pub(super) low: Option<i32>,
    default: i16,
    entries: &'a [u8],
}

fn fixed<const N: usize>(code: &mut &[u8]) -> Result<[u8; N]> {
    let (value, tail) = code.split_first_chunk().ok_or(Error::Encoding)?;
    *code = tail;
    Ok(*value)
}

fn key(code: &mut &[u8], int_key: bool) -> Result<i32> {
    if int_key {
        Ok(i32::from_be_bytes(fixed(code)?))
    } else {
        Ok(i32::from(i16::from_be_bytes(fixed(code)?)))
    }
}

impl<'a> Table<'a> {
    fn read(opcode: u8, code: &mut &'a [u8]) -> Result<Self> {
        let default = i16::from_be_bytes(fixed(code)?);
        let int_key = matches!(opcode, 0x74 | 0x76);
        let (low, count) = if matches!(opcode, 0x73 | 0x74) {
            let low = key(code, int_key)?;
            let high = key(code, int_key)?;
            let span =
                usize::try_from(i64::from(high) - i64::from(low)).map_err(|_| Error::Encoding)?;
            (Some(low), span.checked_add(1).ok_or(Error::Encoding)?)
        } else {
            (None, usize::from(u16::from_be_bytes(fixed(code)?)))
        };
        let mut table = Self {
            int_key,
            low,
            default,
            entries: &[],
        };
        let size = count.checked_mul(table.width()).ok_or(Error::Encoding)?;
        (table.entries, *code) = code.split_at_checked(size).ok_or(Error::Encoding)?;
        Ok(table)
    }

    fn width(self) -> usize {
        match (self.low, self.int_key) {
            (Some(_), _) => 2,
            (None, false) => 4,
            (None, true) => 6,
        }
    }

    pub(super) fn default_target(self, start: usize) -> Result<usize> {
        target(start, self.default)
    }

    pub(super) fn cases(
        self,
        start: usize,
    ) -> impl ExactSizeIterator<Item = Result<(Option<i32>, usize)>> + 'a {
        self.entries
            .chunks_exact(self.width())
            .map(move |mut entry| {
                let value = self
                    .low
                    .is_none()
                    .then(|| key(&mut entry, self.int_key))
                    .transpose()?;
                let delta = i16::from_be_bytes(fixed(&mut entry)?);
                Ok((value, target(start, delta)?))
            })
    }
}

impl<'a> Instruction<'a> {
    pub(crate) fn read(code: &mut &'a [u8]) -> Result<Self> {
        let [opcode] = fixed(code)?;
        let operands = *code;
        let mut table = None;
        let count = match opcode {
            0..=0x0f
            | 0x18..=0x27
            | 0x2b..=0x3e
            | 0x41..=0x58
            | 0x5b..=0x5f
            | 0x77..=0x7a
            | 0x92..=0x93 => 0,
            0x10
            | 0x12
            | 0x15..=0x17
            | 0x28..=0x2a
            | 0x3f..=0x40
            | 0x60..=0x70
            | 0x72
            | 0x83..=0x8a
            | 0x90
            | 0xad..=0xb0
            | 0xb5..=0xb8 => 1,
            0x11
            | 0x13
            | 0x59..=0x5a
            | 0x71
            | 0x7b..=0x82
            | 0x8b..=0x8d
            | 0x8f
            | 0x91
            | 0x98..=0xac
            | 0xb1..=0xb4 => 2,
            0x94..=0x97 => 3,
            0x14 | 0x8e => 4,
            0x73..=0x76 => {
                table = Some(Table::read(opcode, code)?);
                operands.len() - code.len()
            }
            _ => return Err(Error::Unsupported),
        };
        let (args, tail) = operands.split_at_checked(count).ok_or(Error::Encoding)?;
        *code = tail;
        Ok(Self {
            opcode,
            args,
            table,
        })
    }

    // JCVM §6.12. invokeinterface has an argument count before the index.
    // checkcast and instanceof have an array type and use a zero index for
    // primitive arrays. The linker decides which indexes need relocations.
    pub(crate) fn pool_index(self) -> Result<usize> {
        match (self.opcode, self.args) {
            (0x83..=0x8a | 0xad..=0xb0 | 0xb5..=0xb8, &[lo]) => Ok(usize::from(lo)),
            (0x7b..=0x82 | 0x8b..=0x8d | 0x8f | 0x91 | 0xa9..=0xac | 0xb1..=0xb4, &[hi, lo])
            | (0x8e, &[_, hi, lo, _])
            | (0x94 | 0x95, &[_, hi, lo]) => Ok(usize::from(u16::from_be_bytes([hi, lo]))),
            _ => Err(Error::Encoding),
        }
    }

    // Resolve only when the caller has the opcode offset. Inference may walk
    // a slice in the middle of the method merely to recover argument pushes.
    pub(super) fn branch(self, start: usize) -> Result<Option<Branch<'a>>> {
        if let Some(table) = self.table {
            return Ok(Some(Branch::Switch(table)));
        }
        let (opcode, delta) = match (self.opcode, self.args) {
            (op @ 0x60..=0x70, &[byte]) => (op, i16::from(byte as i8)),
            (0x71, &[hi, lo]) => (0x71, i16::from_be_bytes([hi, lo])),
            (op @ 0x98..=0xa8, &[hi, lo]) => (op - 0x38, i16::from_be_bytes([hi, lo])),
            _ => return Ok(None),
        };
        let target = target(start, delta)?;
        Ok(Some(match opcode {
            0x70 => Branch::Jump(target),
            0x71 => Branch::Jsr(target),
            _ => Branch::Test(opcode, target),
        }))
    }

    pub(crate) fn falls_through(self) -> bool {
        !matches!(self.opcode, 0x70..=0x7a | 0x93 | 0xa8)
    }

    pub(crate) fn branch_targets(self, start: usize, mut edge: impl FnMut(usize)) -> Result<()> {
        match self.branch(start)? {
            Some(Branch::Jump(at) | Branch::Test(_, at) | Branch::Jsr(at)) => edge(at),
            Some(Branch::Switch(table)) => {
                for case in table.cases(start) {
                    edge(case?.1);
                }
                edge(table.default_target(start)?);
            }
            None => (),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_switches_end_after_the_last_signed_displacement() {
        // Two cases with negative keys. The following return must be decoded
        // separately even if a preceding offset looks like a return opcode.
        for wire in [
            &[
                0x73, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xfe, 0, 0x78, 0x7a,
            ][..],
            &[
                0x74, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0,
                0x78, 0x7a,
            ],
            &[
                0x75, 0xff, 0xff, 0, 2, 0xff, 0xfe, 0xff, 0xfe, 0xff, 0xff, 0, 0x78, 0x7a,
            ],
            &[
                0x76, 0xff, 0xff, 0, 2, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff,
                0, 0x78, 0x7a,
            ],
        ] {
            for n in 0..wire.len() - 1 {
                assert!(matches!(
                    Instruction::read(&mut &wire[..n]),
                    Err(Error::Encoding)
                ));
            }
            let mut code = wire;
            let instruction = Instruction::read(&mut code).unwrap();
            let mut targets = alloc::vec::Vec::new();
            instruction
                .branch_targets(2, |target| targets.push(target))
                .unwrap();
            assert_eq!(targets, [0, 122, 1]);
            assert_eq!(instruction.branch_targets(1, |_| ()), Err(Error::Encoding));
            assert!(!instruction.falls_through());
            assert_eq!(Instruction::read(&mut code).unwrap().opcode, 0x7a);
            assert!(code.is_empty());
        }
    }

    #[test]
    fn short_wide_and_subroutine_branches_are_relative_to_the_opcode() {
        for wire in [
            &[0x60, 0xfe][..],
            &[0x70, 0xfe],
            &[0x71, 0xff, 0xfe],
            &[0x98, 0xff, 0xfe],
            &[0xa8, 0xff, 0xfe],
        ] {
            let instruction = Instruction::read(&mut &wire[..]).unwrap();
            let mut target = None;
            instruction
                .branch_targets(2, |at| target = Some(at))
                .unwrap();
            assert_eq!(target, Some(0));
            assert_eq!(instruction.falls_through(), matches!(wire[0], 0x60 | 0x98));
            assert_eq!(instruction.branch_targets(1, |_| ()), Err(Error::Encoding));
        }
    }

    #[test]
    fn constant_pool_indexes_exclude_the_invoke_count_token_and_type() {
        for (wire, expected) in [
            (&[0x83, 0x78][..], 0x78),
            (&[0xad, 0x78], 0x78),
            (&[0x8b, 0x12, 0x34], 0x1234),
            (&[0xb4, 0x12, 0x34], 0x1234),
            (&[0x8e, 3, 0x12, 0x34, 0x78], 0x1234),
            (&[0x94, 14, 0x12, 0x34], 0x1234),
            (&[0x95, 10, 0, 0], 0),
        ] {
            let instruction = Instruction::read(&mut &wire[..]).unwrap();
            assert_eq!(instruction.pool_index(), Ok(expected));
            assert!(matches!(
                Instruction::read(&mut &wire[..wire.len() - 1]),
                Err(Error::Encoding)
            ));
        }
    }

    #[test]
    fn malformed_table_sizes_are_encoding_errors() {
        for wire in [
            &[0x73, 0, 0, 0, 0, 0xff, 0xff][..], // high below low
            &[0x74, 0, 0, 0x80, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff], // 2^32 entries
            &[0x75, 0, 0, 0xff, 0xff],
            &[0x76, 0, 0, 0xff, 0xff],
        ] {
            assert!(matches!(
                Instruction::read(&mut &wire[..]),
                Err(Error::Encoding)
            ));
        }
        assert!(matches!(
            Instruction::read(&mut &[0xb9][..]),
            Err(Error::Unsupported)
        ));
    }
}
