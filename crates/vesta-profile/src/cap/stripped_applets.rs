//! Link independent applet classes when only the on-card CAP components are present.
use super::*;

pub(super) struct Installers {
    pub(super) owners: Vec<u16>,
    pub(super) constructors: Vec<usize>,
    static_helpers: Vec<(usize, Entry)>,
}

impl Installers {
    pub(super) fn read(
        methods: &[u8],
        mut relocations: &[u8],
        pool: &[[u8; 4]],
        modules: &[(&[u8], usize)],
        classes: &BTreeMap<u16, ClassInfo>,
    ) -> Result<Self> {
        // §6.6 identifies the install entry points, §6.9 provides virtual
        // method starts, and §6.8 provides the targets of static references.
        let mut boundaries: BTreeSet<_> = modules.iter().map(|m| m.1).collect();
        boundaries.extend(
            classes
                .values()
                .flat_map(|class| class.virtuals.iter().map(|v| v.1)),
        );
        let static_targets: BTreeSet<_> = pool
            .iter()
            .filter_map(|entry| match *entry {
                [6, 0, hi, lo] => Some(usize::from(u16::from_be_bytes([hi, lo]))),
                _ => None,
            })
            .collect();
        if !boundaries.is_disjoint(&static_targets) {
            return Err(Error::Unsupported);
        }
        boundaries.extend(&static_targets);
        boundaries.insert(methods.len());

        // Only relocated operands can identify a 'new' or 'invokespecial'.
        // Both have a two-byte CP index. Skip any handler catch_type_index.
        let code_start = 1 + 8 * usize::from(*methods.first().ok_or(Error::Encoding)?);
        Locations::read(&mut relocations)?;
        let mut wide = Locations::read(&mut relocations)?;
        let mut references = Vec::new();
        while !wide.deltas.is_empty() {
            let position = wide.next_position()?;
            if position <= code_start {
                continue;
            }
            let opcode = *methods.get(position - 1).ok_or(Error::Encoding)?;
            if matches!(opcode, 0x8c | 0x8f) {
                let index = word(&mut methods.get(position..).ok_or(Error::Encoding)?)?;
                references.push((position, opcode, *pool.get(index).ok_or(Error::Encoding)?));
            }
        }
        let mut owners = Vec::new();
        let mut constructors = Vec::new();
        for &(_, install) in modules {
            let header = if methods.get(install).ok_or(Error::Encoding)? & 0x80 == 0 {
                2
            } else {
                4
            };
            let end = *boundaries
                .range(install + 1..)
                .next()
                .ok_or(Error::Encoding)?;
            let first = references.partition_point(|r| r.0 <= install + header);
            let last = references.partition_point(|r| r.0 < end);
            let mut owner = None;
            let mut ctor = None;
            for &(_, opcode, entry) in references.get(first..last).ok_or(Error::Encoding)? {
                match (opcode, entry) {
                    (0x8f, [1, hi, lo, 0]) => {
                        let class = u16::from_be_bytes([hi, lo]);
                        if classes.get(&class).is_some_and(|info| info.extends_applet)
                            && owner.replace(class).is_some_and(|prev| prev != class)
                        {
                            return Err(Error::Unsupported);
                        }
                    }
                    (0x8c, [6, 0, hi, lo]) => {
                        let address = usize::from(u16::from_be_bytes([hi, lo]));
                        if ctor.replace(address).is_some_and(|prev| prev != address) {
                            return Err(Error::Unsupported);
                        }
                    }
                    _ => (),
                }
            }
            let owner = owner.ok_or(Error::Unsupported)?;
            let ctor = ctor.ok_or(Error::Unsupported)?;
            if owners.contains(&owner) || constructors.contains(&ctor) {
                return Err(Error::Unsupported);
            }
            owners.push(owner);
            constructors.push(ctor);
        }
        let mut static_helpers = Vec::new();
        for offset in static_targets {
            if constructors.contains(&offset) {
                continue;
            }
            let end = boundaries
                .range(offset + 1..)
                .next()
                .ok_or(Error::Encoding)?;
            let method = methods.get(offset..*end).ok_or(Error::Encoding)?;
            // For zero-argument helpers, the header and return opcode provide a
            // complete primitive signature. Normal linkage verifies every return.
            let nargs = match method {
                [flags, packed, ..] if flags & 0x80 == 0 => packed >> 4,
                [_, _, args, _, ..] => *args,
                _ => return Err(Error::Encoding),
            };
            if nargs != 0 {
                return Err(Error::Unsupported);
            }
            let result = match method.last() {
                Some(0x78) => Some(MethodType::Short),
                Some(0x79) => Some(MethodType::Int),
                Some(0x7a) => None,
                _ => return Err(Error::Unsupported),
            };
            static_helpers.push((
                offset,
                Entry::Method(MethodSignature {
                    invocation: Invocation::Static,
                    arguments: Shared::from([]),
                    result,
                }),
            ));
        }
        Ok(Self {
            owners,
            constructors,
            static_helpers,
        })
    }

    pub(super) fn methods(
        &self,
        selected: usize,
        modules: &[(&[u8], usize)],
        classes: &BTreeMap<u16, ClassInfo>,
        starts: &mut Vec<(usize, Entry)>,
    ) -> Result<MemberAccess> {
        let mut access = MemberAccess::default();
        // Peer methods are fully linked in their own receiver's pass. Retain their
        // offsets so each pass observes identical bytecode and relocation boundaries.
        for (index, &(_, install)) in modules.iter().enumerate() {
            if index == selected {
                continue;
            }
            let class = classes.get(&self.owners[index]).ok_or(Error::Encoding)?;
            for offset in [install, self.constructors[index]]
                .into_iter()
                .chain(class.virtuals.iter().map(|v| v.1))
            {
                if !access.sibling_methods.insert(offset)
                    || starts.iter().any(|v| v.0 == offset)
                    || offset == self.constructors[selected]
                {
                    return Err(Error::Encoding);
                }
                starts.push((offset, Entry::Process));
            }
        }
        starts.extend_from_slice(&self.static_helpers);
        Ok(access)
    }
}
