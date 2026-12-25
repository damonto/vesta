//! Link independent applet classes when only the on-card CAP components are present.
use super::*;

pub(super) mod arguments;
pub(super) mod fields;
mod signatures;

// The framework exports fix these signatures when the Descriptor component
// is absent (§6.14). Applet overrides are optional. Declared callbacks must
// have an entry in the virtual method table.
pub(super) fn callbacks(
    applet: &ClassInfo,
    shareable: u16,
    starts: &mut Vec<(usize, Entry)>,
) -> Result<()> {
    use MethodType::{Aid, Buffer, Interface, Object, Short, This};
    let mut register = |slot, offset, arguments: &[MethodType], result| {
        starts.push((
            offset,
            Entry::Method(MethodSignature {
                invocation: Invocation::Virtual(slot),
                arguments: arguments.into(),
                result,
            }),
        ));
    };
    if let Some((slot, offset)) = applet.callback(0) {
        register(slot, offset, &[This, Object], Some(Short));
    }
    if let Some((slot, offset)) = applet.callback(5) {
        register(
            slot,
            offset,
            &[This, Aid, Short],
            Some(Interface(shareable)),
        );
    }
    let offset = |slot| applet.virtual_offset(slot).ok_or(Error::Encoding);
    let interfaces = &applet.interfaces;
    if let Some([select, deselect]) = interfaces.multi {
        register(select, offset(select)?, &[This, Short], Some(Short));
        register(deselect, offset(deselect)?, &[This, Short], None);
    }
    if let Some(slot) = interfaces.process_data[0] {
        register(slot, offset(slot)?, &[This, Buffer, Short, Short], None);
    }
    if let Some(slot) = interfaces.process_data[1] {
        register(
            slot,
            offset(slot)?,
            &[This, Buffer, Short, Short, Buffer, Short],
            Some(Short),
        );
    }
    if let Some(slot) = interfaces.uninstall {
        register(slot, offset(slot)?, &[This], None);
    }
    Ok(())
}

fn handler_targets(methods: &[u8]) -> Result<BTreeSet<usize>> {
    let mut data = methods;
    let count = usize::from(bytes(&mut data, 1)?[0]);
    Ok(bytes(&mut data, count * 8)?
        .as_chunks::<8>()
        .0
        .iter()
        .map(|handler| usize::from(u16::from_be_bytes([handler[4], handler[5]])))
        .collect())
}

fn method_code(methods: &[u8], start: usize, end: usize) -> Result<&[u8]> {
    match methods.get(start..end) {
        Some([flags, _, code @ ..]) if flags & !0x4f == 0 => Ok(code),
        Some([0x80 | 0xc0, _, _, _, code @ ..]) => Ok(code),
        _ => Err(Error::Encoding),
    }
}

// Inference can trust an incoming local only if no instruction overwrites it.
// An int occupies two adjacent VM words, including for in-place increments.
fn scan_locals<T>(
    code: &[u8],
    end: usize,
    targets: &mut BTreeSet<usize>,
    locals: &mut BTreeMap<usize, T>,
) -> Result<()> {
    let mut rest = code;
    while !rest.is_empty() {
        let pc = end - rest.len();
        let op = bytes(&mut rest, 1)?[0];
        let args = signatures::operands(op, &mut rest)?;
        signatures::branch_targets(op, args, pc, |at| {
            targets.insert(at);
        })?;
        if op == 0x71 {
            targets.insert(end - rest.len());
        }
        let slot = match op {
            0x28..=0x2a | 0x59..=0x5a | 0x96..=0x97 => usize::from(args[0]),
            0x2b..=0x36 => usize::from((op - 0x2b) % 4),
            _ => continue,
        };
        locals.remove(&slot);
        if matches!(op, 0x2a | 0x33..=0x36 | 0x5a | 0x97) {
            locals.remove(&(slot + 1));
        }
    }
    Ok(())
}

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
        let mut narrow = Locations::read(&mut relocations)?;
        let mut narrow_operands = BTreeSet::new();
        while !narrow.deltas.is_empty() {
            narrow_operands.insert(narrow.next_position()?);
        }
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
            if !classes.contains_key(&class)
                || boundaries.range(previous..=position).next().is_some()
            {
                continue;
            }
            if !allocation_receiver(methods, previous, position, target, &narrow_operands)? {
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
        let (private, possible_ctor) = private_methods(
            &references,
            &boundaries,
            &declared,
            &allocated,
            &constructors,
            classes,
        )?;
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
            let signature =
                signatures::infer_at_calls(methods, &boundaries, offset, invocation, &references)?;
            // Without a call opcode only a zero-word frame rules out a receiver.
            if invocation == Invocation::Static
                && !signature.arguments.is_empty()
                && !called_static.contains(&offset)
            {
                return Err(Error::Unsupported);
            }
            if possible_ctor.contains(&offset) && signature.result.is_none() {
                return Err(Error::Unsupported);
            }
            helpers.push((offset, Entry::Method(signature)));
        }
        signatures::install_buffers(methods, &boundaries, modules, &references, &mut helpers)?;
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

// JCVM §6.10. The receiver from new stays below the arguments. An optional dup
// preserves a copy. Each getfield_a_this contributes a reference without
// consuming a stack operand. Relocations identify field operand positions.
fn allocation_receiver(
    methods: &[u8],
    allocation: usize,
    call: usize,
    target: usize,
    narrow_operands: &BTreeSet<usize>,
) -> Result<bool> {
    let Some(setup) = methods.get(allocation + 2..call - 1) else {
        return Ok(false);
    };
    let args = setup.strip_prefix(&[0x3d]).unwrap_or(setup);
    let words = match methods.get(target..).ok_or(Error::Encoding)? {
        [flags, packed, ..] if flags & 0xf0 == 0 => packed >> 4,
        [0x80, _, words, _, ..] => *words,
        _ => return Err(Error::Unsupported),
    };
    let (fields, trailing) = args.as_chunks::<2>();
    let first_operand = call - args.len();
    Ok(trailing.is_empty()
        && fields.len() + 1 == usize::from(words)
        && fields.iter().enumerate().all(|(i, field)| {
            field[0] == 0xad && narrow_operands.contains(&(first_operand + 2 * i))
        }))
}

fn private_methods(
    references: &[(usize, u8, [u8; 4])],
    boundaries: &BTreeSet<usize>,
    declared: &BTreeMap<usize, u16>,
    allocated: &BTreeMap<usize, u16>,
    constructors: &[usize],
    classes: &BTreeMap<u16, ClassInfo>,
) -> Result<(BTreeMap<usize, u16>, BTreeSet<usize>)> {
    let mut calls: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut callers: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    let mut external_special = Vec::new();
    for &(position, opcode, entry) in references {
        if opcode != 0x8c {
            continue;
        }
        let caller = *boundaries
            .range(..position)
            .next_back()
            .ok_or(Error::Encoding)?;
        match entry {
            [6, 0, hi, lo] => {
                let target = usize::from(u16::from_be_bytes([hi, lo]));
                callers.entry(target).or_default().push(caller);
                if !declared.contains_key(&target) {
                    calls.entry(caller).or_default().push(target);
                }
            }
            [6, package, class, _] if package & 0x80 != 0 => {
                external_special.push((caller, u16::from_be_bytes([package, class])));
            }
            _ => (),
        }
    }
    let mut private = BTreeMap::new();
    let mut pending: Vec<_> = declared.iter().map(|(&at, &owner)| (at, owner)).collect();
    while let Some((at, owner)) = pending.pop() {
        for target in calls.remove(&at).into_iter().flatten() {
            match private.insert(target, owner) {
                Some(old) if old != owner => return Err(Error::Encoding),
                None => pending.push((target, owner)),
                _ => (),
            }
        }
    }
    if !calls.is_empty() {
        return Err(Error::Unsupported);
    }

    // A normally returning initializer must invoke an initializer on this
    // or its parent. Mark candidates that could reach such a call,
    // working backwards through the graph. Program::link subsequently
    // verifies each private call uses an initialized, compatible receiver.
    let mut possible_ctor = BTreeSet::new();
    let mut pending: Vec<_> = allocated.keys().chain(constructors).copied().collect();
    for (caller, external) in external_special {
        if let Some(owner) = private.get(&caller) {
            let parent = classes[owner].declared_parent;
            if (external == parent || parent & 0x8000 == 0) && possible_ctor.insert(caller) {
                pending.push(caller);
            }
        }
    }
    while let Some(target) = pending.pop() {
        for &caller in callers.get(&target).into_iter().flatten() {
            let Some(owner) = private.get(&caller) else {
                continue;
            };
            let parent = classes[owner].declared_parent;
            if declared
                .get(&target)
                .is_some_and(|class| class != owner && parent & 0x8000 != 0)
            {
                continue;
            }
            if possible_ctor.insert(caller) {
                pending.push(caller);
            }
        }
    }
    Ok((private, possible_ctor))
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
        let methods = [
            0, // Exception handlers
            2, 0x30, 0x8f, 0, 0, 0x3d, 0x8c, 0, 1, 0x7a, // install at 1
            1, 0x10, 0x18, 0x8c, 0, 3, 0x7a, // constructor at 11
            1, 0x20, 0x18, 0x8c, 0, 2, 0x3b, 0x7a, // process at 18
            1, 0x10, 4, 0x78, // private short method at 26
        ];
        let pool = [[1, 0, 0, 0], [6, 0, 0, 11], [6, 0, 0, 26], [6, 0x80, 3, 0]];
        let relocations = [0, 0, 0, 4, 4, 4, 7, 7];
        let modules: &[(&[u8], usize)] = &[(&[], 1)];
        let link = |code: &[u8]| -> Result<_> {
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
        let mut void = methods[..28].to_vec();
        void[24] = 0; // process has no result to pop
        void.push(0x7a);
        assert!(link(&void).is_ok());

        // This body could delegate to an initializer on the direct parent.
        void.truncate(28);
        void.extend_from_slice(&[0x18, 0x8c, 0, 3, 0x7a]);
        let relocations = [0, 0, 0, 5, 4, 4, 7, 7, 8];
        assert!(matches!(
            Installers::read(&void, &relocations, &pool, modules, &classes),
            Err(Error::Unsupported)
        ));
    }

    #[test]
    fn matches_relocated_arguments_above_an_allocated_receiver() {
        let mut code = [0x8f, 0, 0, 0x3d, 0xad, 2, 0xad, 1, 0x8c, 0, 1, 1, 0x30];
        let narrow = BTreeSet::from([5, 7]);
        assert!(allocation_receiver(&code, 1, 9, 11, &narrow).unwrap());
        assert!(!allocation_receiver(&code, 1, 9, 11, &BTreeSet::from([7])).unwrap());
        code[12] = 0x20;
        assert!(!allocation_receiver(&code, 1, 9, 11, &narrow).unwrap());
        code[12] = 0x30;
        code[4] = 0x83; // explicit getfield consumes a stack operand
        assert!(!allocation_receiver(&code, 1, 9, 11, &narrow).unwrap());
    }

    #[test]
    fn propagates_private_ownership_and_rejects_conflicts_or_missing_roots() {
        // The last method calls the middle method which calls the first.
        let boundaries = BTreeSet::from([1, 8, 15, 22]);
        let mut refs = alloc::vec![(12, 0x8c, [6, 0, 0, 1]), (19, 0x8c, [6, 0, 0, 8])];
        let mut roots = BTreeMap::from([(15, 7)]);
        let resolve = |calls: &[_], roots: &_| {
            private_methods(
                calls,
                &boundaries,
                roots,
                &BTreeMap::new(),
                &[],
                &BTreeMap::new(),
            )
        };
        assert_eq!(
            resolve(&refs, &roots).unwrap().0,
            BTreeMap::from([(1, 7), (8, 7)])
        );
        assert!(matches!(
            resolve(&refs, &BTreeMap::new()),
            Err(Error::Unsupported)
        ));
        roots.insert(22, 6);
        refs.push((26, 0x8c, [6, 0, 0, 1]));
        assert!(matches!(resolve(&refs, &roots), Err(Error::Encoding)));
    }
}
