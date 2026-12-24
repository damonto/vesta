//! Link independent applet classes when only the on-card CAP components are present.
use super::*;

mod signatures;

pub(super) struct Installers<'a> {
    pub(super) owners: Vec<u16>,
    pub(super) constructors: Vec<usize>,
    helpers: Vec<(usize, Entry)>,
    methods: &'a [u8],
    boundaries: BTreeSet<usize>,
    virtuals: BTreeMap<u16, Vec<(u8, usize)>>,
    toolkit: BTreeMap<u16, u8>,
}

impl<'a> Installers<'a> {
    pub(super) fn read(
        methods: &'a [u8],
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
            if matches!(opcode, 0x8c | 0x8d | 0x8f) {
                let index = word(&mut methods.get(position..).ok_or(Error::Encoding)?)?;
                references.push((position, opcode, *pool.get(index).ok_or(Error::Encoding)?));
            }
        }
        // A CONSTANT_StaticMethodref can also name a private method or a
        // constructor. Identify a constructor from a direct allocation.
        let mut allocated = BTreeMap::new();
        let mut special_targets = BTreeSet::new();
        let mut called_static = BTreeSet::new();
        for (index, &(position, opcode, entry)) in references.iter().enumerate() {
            let [6, 0, hi, lo] = entry else { continue };
            let target = usize::from(u16::from_be_bytes([hi, lo]));
            if opcode == 0x8d {
                called_static.insert(target);
                continue;
            }
            if opcode != 0x8c {
                continue;
            }
            special_targets.insert(target);
            let Some(&(previous, 0x8f, [1, hi, lo, 0])) =
                index.checked_sub(1).and_then(|i| references.get(i))
            else {
                continue;
            };
            let class = u16::from_be_bytes([hi, lo]);
            let adjacent = position == previous + 3
                || (position == previous + 4 && methods[previous + 2] == 0x3d);
            if !classes.contains_key(&class)
                || !adjacent
                || boundaries.range(previous..=position).next().is_some()
            {
                continue;
            }
            if allocated
                .insert(target, class)
                .is_some_and(|old| old != class)
            {
                return Err(Error::Encoding);
            }
        }
        if !special_targets.is_disjoint(&called_static) {
            return Err(Error::Encoding);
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
            let mut calls = BTreeSet::new();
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
                        calls.insert(address);
                    }
                    _ => (),
                }
            }
            let owner = owner.ok_or(Error::Unsupported)?;
            // An installer may also construct helpers or call a private method.
            // Prefer a constructor proven by the immediate allocation. Older
            // installers which push arguments between new and invokespecial
            // still identify their constructor when there is a sole candidate.
            let mut proven = calls
                .iter()
                .copied()
                .filter(|at| allocated.get(at) == Some(&owner));
            let ctor = match (proven.next(), proven.next()) {
                (Some(ctor), None) => ctor,
                (None, None) if calls.len() == 1 => {
                    let ctor = *calls.first().ok_or(Error::Unsupported)?;
                    if allocated.contains_key(&ctor) {
                        return Err(Error::Encoding);
                    }
                    ctor
                }
                _ => return Err(Error::Unsupported),
            };
            if owners.contains(&owner) || constructors.contains(&ctor) {
                return Err(Error::Unsupported);
            }
            owners.push(owner);
            constructors.push(ctor);
        }
        // Non-constructor invokespecial calls address private instance methods.
        // Every call to a private method must originate in its declaring class.
        let mut declared = allocated.clone();
        for ((&owner, &ctor), &(_, install)) in owners.iter().zip(&constructors).zip(modules) {
            declared.insert(ctor, owner);
            declared.insert(install, owner);
        }
        for (&owner, info) in classes {
            for &(_, start) in &info.virtuals {
                if declared
                    .insert(start, owner)
                    .is_some_and(|old| old != owner)
                {
                    return Err(Error::Unsupported);
                }
            }
        }
        let mut private = BTreeMap::new();
        for &(position, opcode, entry) in &references {
            let (0x8c, [6, 0, hi, lo]) = (opcode, entry) else {
                continue;
            };
            let target = usize::from(u16::from_be_bytes([hi, lo]));
            if allocated.contains_key(&target) || constructors.contains(&target) {
                continue;
            }
            let caller = boundaries
                .range(..position)
                .next_back()
                .ok_or(Error::Encoding)?;
            let owner = *declared.get(caller).ok_or(Error::Unsupported)?;
            if private
                .insert(target, owner)
                .is_some_and(|previous| previous != owner)
            {
                return Err(Error::Encoding);
            }
        }
        let mut helpers = Vec::new();
        for offset in static_targets {
            if constructors.contains(&offset) {
                continue;
            }
            let invocation = if let Some(&owner) = allocated.get(&offset) {
                if classes[&owner].extends_applet {
                    return Err(Error::Unsupported);
                }
                Invocation::HelperConstructor(owner)
            } else if let Some(&owner) = private.get(&offset) {
                if owners.contains(&owner) {
                    // Private applet methods use the selected applet's receiver.
                    if owners.len() != 1 {
                        return Err(Error::Unsupported);
                    }
                    Invocation::Private
                } else {
                    Invocation::HelperPrivate(owner)
                }
            } else {
                Invocation::Static
            };
            let signature = signatures::infer(methods, &boundaries, offset, invocation)?;
            // Without a call opcode only a zero-word frame rules out a receiver.
            if invocation == Invocation::Static
                && !signature.arguments.is_empty()
                && !called_static.contains(&offset)
            {
                return Err(Error::Unsupported);
            }
            // Without a direct allocation, a void invokespecial target might be
            // a constructor. Only a value return rules out that interpretation.
            if private.contains_key(&offset) && signature.result.is_none() {
                return Err(Error::Unsupported);
            }
            helpers.push((offset, Entry::Method(signature)));
        }
        Ok(Self {
            owners,
            constructors,
            helpers,
            methods,
            boundaries,
            virtuals: classes
                .iter()
                .map(|(&owner, info)| (owner, info.virtuals.clone()))
                .collect(),
            toolkit: classes
                .iter()
                .filter_map(|(&owner, info)| Some((owner, info.interfaces.process_toolkit?)))
                .collect(),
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
        let owner = self.owners[selected];
        for (&class, methods) in &self.virtuals {
            if class != owner && self.owners.contains(&class) {
                continue;
            }
            for &(token, offset) in methods {
                if starts.iter().any(|v| v.0 == offset) {
                    continue;
                }
                let invocation = if class == owner {
                    Invocation::Virtual(token)
                } else {
                    Invocation::HelperVirtual(class, token)
                };
                let signature = if self.toolkit.get(&class) == Some(&token) {
                    MethodSignature {
                        invocation,
                        arguments: Shared::from([
                            if class == owner {
                                MethodType::This
                            } else {
                                MethodType::Helper(class)
                            },
                            MethodType::Short,
                        ]),
                        result: None,
                    }
                } else {
                    signatures::infer(self.methods, &self.boundaries, offset, invocation)?
                };
                access.callers.insert(offset, (class, false));
                starts.push((offset, Entry::Method(signature)));
            }
        }
        access
            .callers
            .insert(self.constructors[selected], (owner, true));
        for (offset, _) in starts.iter() {
            if !access.sibling_methods.contains(offset) {
                access.callers.entry(*offset).or_insert((owner, false));
            }
        }
        for (offset, entry) in &self.helpers {
            if let Entry::Method(signature) = entry {
                let caller = match signature.invocation {
                    Invocation::HelperConstructor(class) => Some((class, true)),
                    Invocation::HelperPrivate(class) => Some((class, false)),
                    Invocation::Private => Some((owner, false)),
                    _ => None,
                };
                if let Some(caller) = caller {
                    access.callers.insert(*offset, caller);
                }
            }
            starts.push((*offset, entry.clone()));
        }
        Ok(access)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_a_value_returning_private_method_from_its_declaring_class() {
        let class = ClassInfo::read(
            &mut &[0, 18][..],
            &[0, 0x80, 3, 0, 0xff, 0, 7, 1, 0, 0],
            0,
            2,
            0x80,
            Default::default(),
            None,
        )
        .unwrap();
        let classes = BTreeMap::from([(0, class)]);
        let mut methods = [
            0, // Exception handlers
            2, 0x30, 0x8f, 0, 0, 0x3d, 0x8c, 0, 1, 0x7a, // install at 1
            1, 0x10, 0x18, 0x8c, 0, 3, 0x7a, // constructor at 11
            1, 0x20, 0x18, 0x8c, 0, 2, 0x3b, 0x7a, // process at 18
            1, 0x10, 4, 0x78, // private short method at 26
        ];
        let pool = [[1, 0, 0, 0], [6, 0, 0, 11], [6, 0, 0, 26], [6, 0x80, 3, 0]];
        let relocations = [0, 0, 0, 4, 4, 4, 7, 7];
        let modules: &[(&[u8], usize)] = &[(&[], 1)];
        let link = |code: &[u8]| {
            let installers = Installers::read(code, &relocations, &pool, modules, &classes)?;
            let mut starts = alloc::vec![(1, Entry::Install), (18, Entry::Process)];
            let access = installers.methods(0, modules, &BTreeMap::new(), &mut starts)?;
            Ok((starts, access))
        };
        let (starts, access) = link(&methods).unwrap();
        assert_eq!(access.callers.get(&26), Some(&(0, false)));
        assert!(starts.iter().any(|(address, entry)| *address == 26
            && matches!(entry, Entry::Method(sig) if sig.invocation == Invocation::Private
                && sig.arguments.as_ref() == [MethodType::This]
                && sig.result == Some(MethodType::Short))));
        methods[29] = 0x7a;
        assert!(matches!(link(&methods), Err(Error::Unsupported)));
    }
}
