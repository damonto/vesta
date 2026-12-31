//! Link independent applet classes when only the on-card CAP components are present.
use super::*;

mod arguments;
mod fields;
mod references;
mod signatures;

pub(super) struct FieldLayouts<'a> {
    pub(super) instance: Option<&'a mut [FieldType]>,
    pub(super) statics: &'a mut [(usize, FieldType)],
    pub(super) helpers: &'a mut BTreeMap<u16, Vec<FieldType>>,
}

impl FieldLayouts<'_> {
    // Recover erased references before Program::link verifies each use. Parameter
    // types can reveal field types, and both static and instance fields can supply
    // arguments to later calls. Each iteration must specialize at least one Object
    // parameter or stop. No inferred signature can revert to an erased type.
    pub(super) fn recover(
        self,
        methods: &[u8],
        starts: &mut [(usize, Entry)],
        pool: &[[u8; 4]],
        access: &MemberAccess,
        imports: Imports,
        applet: u16,
    ) -> Result<()> {
        let Self {
            mut instance,
            statics,
            helpers,
        } = self;
        let copies = references::scan(methods, starts, pool, applet, imports)?;
        let recovered = loop {
            let fields = fields::recover(methods, starts, pool, access, imports, applet, statics)?;
            // Copies through locals and returns can identify fields on both
            // the applet and its helpers. Use the same types at call sites.
            let references::Recovered { fields, locals } =
                copies.recover(starts, statics, fields)?;
            if !arguments::recover(
                methods,
                starts,
                pool,
                &fields,
                applet,
                (statics, &locals),
                imports,
            )? {
                break fields;
            }
        };
        for ((class, slot), ty) in recovered {
            let layout = if class == applet {
                instance.as_deref_mut()
            } else {
                helpers.get_mut(&class).map(Vec::as_mut_slice)
            };
            if let Some(field @ FieldType::Object) =
                layout.and_then(|f| f.get_mut(usize::from(slot)))
            {
                *field = ty;
            }
        }
        Ok(())
    }
}

// JCVM §6.9.2.4. GP Application, Personalization and HTTPReportListener
// have one slot each. SuspendMechanism has three slots in export token order.
pub(super) fn imported_callbacks(
    applet: &ClassInfo,
    globalplatform: Option<u8>,
    suspend_mechanism: Option<u16>,
) -> Result<Vec<(u16, &[u8])>> {
    let mut callbacks = Vec::new();
    let mut seen = BTreeSet::new();
    let interfaces = &applet.interfaces;
    let gp = globalplatform
        .into_iter()
        .flat_map(|package| [0, 8, 10].map(|token| (u16::from_be_bytes([package, token]), 1)));
    for (id, count) in gp.chain(suspend_mechanism.map(|id| (id, 3))) {
        let Some(slots) = interfaces.declared.get(&id) else {
            continue;
        };
        if slots.len() != count
            || slots.iter().any(|&slot| {
                slot > 127
                    || applet.applet_callback(slot).is_some()
                    || interfaces.multi.is_some_and(|pair| pair.contains(&slot))
                    || interfaces.uninstall == Some(slot)
                    || interfaces.process_toolkit == Some(slot)
                    || !seen.insert(slot)
            })
        {
            return Err(Error::Encoding);
        }
        callbacks.push((id, slots.as_slice()));
    }
    Ok(callbacks)
}

// The framework exports fix these signatures when the Descriptor component
// is absent (§6.14). Applet overrides are optional. Declared callbacks must
// have an entry in the virtual method table.
pub(super) fn callbacks(
    applet: &ClassInfo,
    imports: &InterfaceTable,
    imported_callbacks: &[(u16, &[u8])],
    starts: &mut Vec<(usize, Entry)>,
) -> Result<()> {
    use MethodType::{Aid, Interface, Object, Short, This};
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
            Some(Interface(imports.shareable)),
        );
    }
    let offset = |slot| applet.virtual_offset(slot).ok_or(Error::Encoding);
    let interfaces = &applet.interfaces;
    if let Some([select, deselect]) = interfaces.multi {
        register(select, offset(select)?, &[This, Short], Some(Short));
        register(deselect, offset(deselect)?, &[This, Short], None);
    }
    if let Some(slot) = interfaces.uninstall {
        register(slot, offset(slot)?, &[This], None);
    }
    // Use the same export as invokeinterface, with the applet as receiver.
    for &(id, slots) in imported_callbacks {
        for (token, &slot) in slots.iter().enumerate() {
            let mut method = imports
                .methods
                .get(&(id, token as u8))
                .ok_or(Error::Encoding)?
                .clone();
            method.invocation = Invocation::Virtual(slot);
            Shared::make_mut(&mut method.arguments)[0] = This;
            starts.push((offset(slot)?, Entry::Method(method)));
        }
    }
    Ok(())
}

fn handler_targets(methods: &[u8]) -> Result<BTreeSet<usize>> {
    let (_, handlers) = method_header(methods)?;
    Ok(collect_targets(handlers))
}

fn collect_targets(handlers: &[[u8; 8]]) -> BTreeSet<usize> {
    handlers
        .iter()
        .map(|handler| usize::from(u16::from_be_bytes([handler[4], handler[5]])))
        .collect()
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
        arguments::invalidate_local(op, args, locals);
    }
    Ok(())
}

// A stripped CAP may retain unreferenced overloads. Look for compact
// headers only after a return with no outstanding forward edge. Never
// split off a handler. The linker still checks each body, its relocations,
// branch endpoints, handler ranges, stack and locals independently.
fn unreferenced(
    methods: &[u8],
    boundaries: &mut BTreeSet<usize>,
    pool: &[[u8; 4]],
    classes: &BTreeMap<u16, ClassInfo>,
) -> Result<Vec<(usize, Entry)>> {
    let (first, table) = method_header(methods)?;
    let handlers = collect_targets(table);
    // The first method may be an unused constructor with no constant pool or virtual entry.
    let mut extra = Vec::new();
    if first >= methods.len() || boundaries.first().is_some_and(|&offset| offset < first) {
        return Err(Error::Encoding);
    }
    if boundaries.insert(first) {
        extra.push(first);
    }
    let known: Vec<_> = boundaries.iter().copied().collect();
    for span in known.windows(2) {
        let (start, end) = (span[0], span[1]);
        let mut code = method_code(methods, start, end)?;
        let mut last = handlers
            .range(start..end)
            .next_back()
            .copied()
            .unwrap_or(start);
        while !code.is_empty() {
            let pc = end - code.len();
            let op = bytes(&mut code, 1)?[0];
            let args = signatures::operands(op, &mut code)?;
            signatures::branch_targets(op, args, pc, |target| last = last.max(target))?;
            if !matches!(op, 0x77..=0x7a) || last > pc || !matches!(code, [1..=15, _, _, ..]) {
                continue;
            }
            let offset = end - code.len();
            boundaries.insert(offset);
            extra.push(offset);
            code = &code[2..];
        }
    }
    extra
        .into_iter()
        .map(|offset| {
            let end = *boundaries
                .range(offset + 1..)
                .next()
                .ok_or(Error::Encoding)?;
            let invocation = unreferenced_invocation(&methods[offset..end], pool, classes)?;
            let signature = signatures::infer_signature(
                methods,
                boundaries,
                offset,
                invocation,
                signatures::CallSites::Unreferenced,
            )?;
            Ok((offset, Entry::Method(signature)))
        })
        .collect()
}

// Resolve each candidate only after all boundaries are known. A field store
// in the next method cannot identify this constructor's receiver.
fn unreferenced_invocation(
    code: &[u8],
    pool: &[[u8; 4]],
    classes: &BTreeMap<u16, ClassInfo>,
) -> Result<Invocation> {
    let [_, frame, 0x18, 0x8c, hi, lo, tail @ ..] = code else {
        return Ok(Invocation::Static);
    };
    let cp = usize::from(u16::from_be_bytes([*hi, *lo]));
    let Some(&[6, pkg @ 0x80..=0xff, class, 0]) = pool.get(cp) else {
        return Err(Error::Unsupported);
    };
    let parent = u16::from_be_bytes([pkg, class]);
    let compatible = |c: &ClassInfo| !c.extends_applet && c.declared_parent == parent;
    if *frame == 0x10 && tail == [0x7a] && classes.values().any(compatible) {
        // No field or method ever references this anonymous receiver.
        return Ok(Invocation::HelperConstructor(u16::MAX));
    }
    let owner = initial_receiver_store(tail, pool)?;
    if !classes.get(&owner).is_some_and(compatible) {
        return Err(Error::Unsupported);
    }
    Ok(Invocation::HelperConstructor(owner))
}

// Only use a store in the straight-line prefix following super(). Track the
// top two one-word operands until the first store. A store through a different
// object supplies no evidence about the enclosing class. The verifier still
// checks the value type, the receiver and the relocation for each access.
fn initial_receiver_store(mut code: &[u8], pool: &[[u8; 4]]) -> Result<u16> {
    let mut top_is_this = false;
    let mut below_is_this = false;
    while !code.is_empty() {
        let op = bytes(&mut code, 1)?[0];
        let args = signatures::operands(op, &mut code)?;
        match op {
            0x01..=0x08 | 0x10..=0x11 | 0x15..=0x16 | 0x18..=0x1f | 0x7b..=0x7d | 0xad..=0xaf => {
                below_is_this = top_is_this;
                top_is_this = op == 0x18 || (op == 0x15 && args == [0]);
            }
            // newarray, anewarray, arraylength and s2b replace the top word.
            0x90..=0x92 | 0x5b => top_is_this = false,
            0x87..=0x89 | 0xb1..=0xb3 | 0xb5..=0xb8 if below_is_this || op >= 0xb5 => {
                let cp = match args {
                    [lo] => usize::from(*lo),
                    [hi, lo] => usize::from(u16::from_be_bytes([*hi, *lo])),
                    _ => return Err(Error::Encoding),
                };
                return match pool.get(cp) {
                    Some(&[2, hi, lo, _]) if hi < 0x80 => Ok(u16::from_be_bytes([hi, lo])),
                    _ => Err(Error::Encoding),
                };
            }
            _ => return Err(Error::Unsupported),
        }
    }
    Err(Error::Unsupported)
}

pub(super) struct Installers<'a> {
    pub(super) owners: Vec<u16>,
    pub(super) constructors: Vec<usize>,
    helpers: Vec<(usize, Entry)>,
    methods: &'a [u8],
    boundaries: BTreeSet<usize>,
    calls: BTreeMap<usize, Vec<usize>>,
    static_owners: BTreeMap<usize, u16>,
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

        // Only relocated operands can identify an allocation or invocation.
        // Skip any handler catch_type_index.
        let (code_start, _) = method_header(methods)?;
        let mut narrow = Locations::read(&mut relocations)?;
        let mut narrow_operands = BTreeSet::new();
        while !narrow.deltas.is_empty() {
            narrow_operands.insert(narrow.next_position()?);
        }
        let mut wide = Locations::read(&mut relocations)?;
        let mut references = Vec::new();
        let mut calls: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        while !wide.deltas.is_empty() {
            let position = wide.next_position()?;
            if position <= code_start {
                continue;
            }
            let opcode = *methods.get(position - 1).ok_or(Error::Encoding)?;
            if matches!(opcode, 0x8b..=0x8d | 0x8f) {
                let index = word(&mut methods.get(position..).ok_or(Error::Encoding)?)?;
                let entry = *pool.get(index).ok_or(Error::Encoding)?;
                // Resolve local calls by Method offset or by class and virtual token.
                let target = match (opcode, entry) {
                    (0x8b, [3, hi, lo, token]) if hi < 0x80 => classes
                        .get(&u16::from_be_bytes([hi, lo]))
                        .and_then(|class| class.virtual_offset(token)),
                    (0x8c | 0x8d, [6, 0, hi, lo]) => {
                        Some(usize::from(u16::from_be_bytes([hi, lo])))
                    }
                    _ => None,
                };
                if let Some(target) = target {
                    calls.entry(target).or_default().push(position - 1);
                }
                references.push((position, opcode, entry));
            }
        }
        let mut helpers = unreferenced(methods, &mut boundaries, pool, classes)?;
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
        // A static caller has no receiver from which to infer its owner.
        // For private calls, the callee's implicit field accesses can identify
        // their common class. Exclude constructors, which can cross classes.
        let mut static_owners = BTreeMap::new();
        let mut callers = Vec::new();
        for target in special_targets {
            if declared.contains_key(&target) {
                continue;
            }
            callers.clear();
            for &call in calls.get(&target).ok_or(Error::Encoding)? {
                let caller = *boundaries
                    .range(..=call)
                    .next_back()
                    .ok_or(Error::Encoding)?;
                if called_static.contains(&caller) {
                    callers.push(caller);
                }
            }
            if callers.is_empty() {
                continue;
            }
            let end = *boundaries
                .range(target + 1..)
                .next()
                .ok_or(Error::Encoding)?;
            let Some(class) = implicit_owner(
                methods,
                narrow_operands.range(target + 1..end).copied(),
                pool,
                classes,
            )?
            else {
                continue;
            };
            for &caller in &callers {
                if static_owners
                    .insert(caller, class)
                    .is_some_and(|old| old != class)
                {
                    return Err(Error::Encoding);
                }
            }
        }
        declared.extend(&static_owners);
        let (private, possible_ctor) = private_methods(
            &references,
            &boundaries,
            &declared,
            &allocated,
            &constructors,
            classes,
        )?;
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
            let signature = signatures::infer_signature(
                methods,
                &boundaries,
                offset,
                invocation,
                signatures::CallSites::Referenced(calls.get(&offset).map_or(&[], Vec::as_slice)),
            )?;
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
            calls,
            static_owners,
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
                    signatures::infer_signature(
                        self.methods,
                        &self.boundaries,
                        offset,
                        invocation,
                        signatures::CallSites::Referenced(
                            self.calls.get(&offset).map_or(&[], Vec::as_slice),
                        ),
                    )?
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
                    Invocation::Static => {
                        self.static_owners.get(offset).map(|&class| (class, false))
                    }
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
// preserves a copy. Short constants, one-word loads, null and
// getfield_a_this consume no operands. Relocations identify field operand positions.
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
    let mut rest = args;
    for _ in 1..words {
        rest = match rest {
            [0x01..=0x08 | 0x18..=0x1f, tail @ ..] => tail,
            [0x10 | 0x15 | 0x16, _, tail @ ..] => tail,
            [0x11, _, _, tail @ ..] => tail,
            [0xad, _, tail @ ..] if narrow_operands.contains(&(call - rest.len())) => tail,
            _ => return Ok(false),
        };
    }
    Ok(words != 0 && rest.is_empty())
}

// The stripped linker supports independent classes without local inheritance.
// JCVM §7.5.21 and §7.5.76 use this as the receiver of the _this forms.
// An explicit field receiver provides no evidence about the enclosing class.
fn implicit_owner(
    methods: &[u8],
    operands: impl Iterator<Item = usize>,
    pool: &[[u8; 4]],
    classes: &BTreeMap<u16, ClassInfo>,
) -> Result<Option<u16>> {
    let mut owner = None;
    for operand in operands {
        if !matches!(methods.get(operand - 1), Some(0xad..=0xb0 | 0xb5..=0xb8)) {
            continue;
        }
        let index = usize::from(*methods.get(operand).ok_or(Error::Encoding)?);
        let Some(&[2, hi, lo, _]) = pool.get(index) else {
            return Err(Error::Encoding);
        };
        let class = u16::from_be_bytes([hi, lo]);
        if classes.contains_key(&class) && owner.replace(class).is_some_and(|other| other != class)
        {
            return Err(Error::Encoding);
        }
    }
    Ok(owner)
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
    fn initialized_applet_array_reaches_static_alias_and_method_argument() {
        // process stores an initialized byte[] in this.field, copies it
        // to a static and passes this.field to a method using arraylength.
        let methods = [
            0, 4, 0x20, 4, 0x90, 11, 0x3d, 3, 4, 0x38, 0xb5, 0, 0xad, 0, 0x7f, 0, 1, 0xad, 0, 0x8d,
            0, 2, 0x7a, 1, 0x10, 0x18, 0x92, 0x3b, 0x7a,
        ];
        let pool = [[2, 0, 9, 0], [5, 0, 0, 0], [6, 0, 0, 23]];
        let method = Entry::Method(MethodSignature {
            invocation: Invocation::Static,
            arguments: Shared::from([MethodType::Object]),
            result: None,
        });
        let mut starts = [(1, Entry::Process), (23, method)];
        let mut instance = [FieldType::Object];
        let mut statics = [(0, FieldType::Object)];
        FieldLayouts {
            instance: Some(&mut instance),
            statics: &mut statics,
            helpers: &mut BTreeMap::new(),
        }
        .recover(
            &methods,
            &mut starts,
            &pool,
            &MemberAccess::default(),
            Imports::default(),
            9,
        )
        .unwrap();
        assert_eq!(instance, [FieldType::ByteArray]);
        assert_eq!(statics, [(0, FieldType::ByteArray)]);
        assert!(matches!(&starts[1].1, Entry::Method(sig)
            if sig.arguments.as_ref() == [MethodType::Buffer]));
    }

    #[test]
    fn static_field_types_reach_later_calls_without_instance_fields() {
        // Pass a new byte array via static A to the first method, which
        // stores its argument into static B and calls the second method.
        let methods = [
            0, 1, 0x20, 3, 0x90, 11, 0x7f, 0, 0, 0x7b, 0, 0, 0x8d, 0, 2, 0x7a, 1, 0x10, 0x18, 0x7f,
            0, 1, 0x7b, 0, 1, 0x8d, 0, 3, 0x7a, 1, 0x10, 0x18, 0x92, 0x3b, 0x7a,
        ];
        let pool = [[5, 0, 0, 0], [5, 0, 0, 2], [6, 0, 0, 16], [6, 0, 0, 29]];
        let method = || {
            Entry::Method(MethodSignature {
                invocation: Invocation::Static,
                arguments: Shared::from([MethodType::Object]),
                result: None,
            })
        };
        let mut starts = [(1, Entry::Process), (16, method()), (29, method())];
        let mut statics = [(0, FieldType::Object), (2, FieldType::Object)];
        FieldLayouts {
            instance: None,
            statics: &mut statics,
            helpers: &mut BTreeMap::new(),
        }
        .recover(
            &methods,
            &mut starts,
            &pool,
            &MemberAccess::default(),
            Imports::default(),
            0,
        )
        .unwrap();
        assert!(statics.iter().all(|(_, ty)| *ty == FieldType::ByteArray));
        assert!(starts[1..].iter().all(|(_, entry)| matches!(entry,
            Entry::Method(sig) if sig.arguments.as_ref() == [MethodType::Buffer])));
    }

    #[test]
    fn refined_parameter_reaches_the_next_call_through_a_return() {
        // process calls consume(identity(buffer)). The first pass identifies
        // the argument to identity, the next propagates it through areturn.
        let methods = [
            0, 1, 0x20, 0x7b, 0, 0, 0x8d, 0, 1, 0x8d, 0, 2, 0x7a, // process
            1, 0x10, 0x18, 0x77, // identity
            1, 0x10, 0x18, 0x3b, 0x7a, // consume
        ];
        let pool = [[5, 0, 0, 0], [6, 0, 0, 13], [6, 0, 0, 17]];
        let method = |result| {
            Entry::Method(MethodSignature {
                invocation: Invocation::Static,
                arguments: Shared::from([MethodType::Object]),
                result,
            })
        };
        for (field, expected) in [
            (FieldType::ByteArray, MethodType::Buffer),
            (FieldType::Object, MethodType::Object),
        ] {
            let mut starts = [
                (1, Entry::Process),
                (13, method(Some(MethodType::Object))),
                (17, method(None)),
            ];
            FieldLayouts {
                instance: None,
                statics: &mut [(0, field)],
                helpers: &mut BTreeMap::new(),
            }
            .recover(
                &methods,
                &mut starts,
                &pool,
                &MemberAccess::default(),
                Imports::default(),
                0,
            )
            .unwrap();
            assert!(matches!(&starts[1].1, Entry::Method(sig) if sig.result == Some(expected)));
            assert!(
                matches!(&starts[2].1, Entry::Method(sig) if sig.arguments.as_ref() == [expected])
            );
        }
    }

    #[test]
    fn constructor_ownership_stops_at_the_next_unreferenced_header() {
        let helper = ClassInfo::read(
            &mut &[][..],
            &[0, 0x81, 0, 1, 255, 0, 1, 0, 0, 0],
            9,
            2,
            0x80,
            Default::default(),
            None,
        )
        .unwrap();
        let classes = BTreeMap::from([(9, helper)]);
        let pool = [[6, 0x81, 0, 0], [2, 0, 9, 0]];
        let methods = [
            0, 1, 0, 0x7a, // known method
            1, 0x10, 0x18, 0x8c, 0, 0, 0x7a, // empty initializer
            2, 0x10, 0x18, 3, 0x89, 1, 0x7a, // static setter
        ];
        let mut boundaries = BTreeSet::from([1, methods.len()]);
        let methods = unreferenced(&methods, &mut boundaries, &pool, &classes).unwrap();
        assert_eq!(boundaries, BTreeSet::from([1, 4, 11, 18]));
        assert!(matches!(&methods[0].1, Entry::Method(sig)
            if sig.invocation == Invocation::HelperConstructor(u16::MAX)));
        assert!(matches!(&methods[1].1, Entry::Method(sig)
            if sig.invocation == Invocation::Static));
    }

    #[test]
    fn constructor_identity_requires_a_store_through_this() {
        let pool = [[2, 0, 9, 0]];
        for code in [
            &[0x18, 0x1d, 0x91, 0, 1, 0x87, 0][..],
            &[0x15, 0, 3, 0xb3, 0, 0],
            &[3, 0xb7, 0],
        ] {
            assert_eq!(initial_receiver_store(code, &pool), Ok(9));
        }
        for code in [
            &[0x19, 3, 0x89, 0][..],      // another argument
            &[0x18, 0x19, 3, 0x89, 0],    // another argument above this
            &[0x18, 3, 0x60, 3, 0x89, 0], // conditional branch
            &[0x7a, 0x18, 3, 0x89, 0],    // adjacent method
        ] {
            assert_eq!(initial_receiver_store(code, &pool), Err(Error::Unsupported));
        }
    }

    #[test]
    fn leading_unreferenced_method_follows_the_handler_table() {
        let methods = [
            1, 0, 15, 0x80, 2, 0, 19, 0, 0, // handler for the second method
            1, 0x10, 0x1c, 0x78, // unreferenced short identity
            2, 0, 1, 0x92, 0x3b, 0x7a, 0x3b, 0x7a,
        ];
        let mut boundaries = BTreeSet::from([13, methods.len()]);
        let entries = unreferenced(&methods, &mut boundaries, &[], &BTreeMap::new()).unwrap();
        assert!(matches!(entries.as_slice(), [(9, Entry::Method(sig))]
            if sig.arguments.as_ref() == [MethodType::Short] && sig.result == Some(MethodType::Short)));
        boundaries.insert(2);
        assert!(matches!(
            unreferenced(&methods, &mut boundaries, &[], &BTreeMap::new()),
            Err(Error::Encoding)
        ));
    }

    #[test]
    fn unreferenced_overloads_follow_the_last_reachable_return() {
        let methods = [
            0, // No exception handlers
            1, 0x10, 0x1c, 0x60, 3, 0x7a, 0x7a, // ifeq targets the second return
            1, 0x10, 0x1c, 0x78, // short identity at 8
            1, 0x10, 0x18, 0x77, // reference identity at 12
        ];
        let mut boundaries = BTreeSet::from([1, methods.len()]);
        let entries = unreferenced(&methods, &mut boundaries, &[], &BTreeMap::new()).unwrap();
        assert_eq!(boundaries, BTreeSet::from([1, 8, 12, methods.len()]));
        assert_eq!(entries.len(), 2);
        for ((offset, entry), (start, ty)) in entries
            .iter()
            .zip([(8, MethodType::Short), (12, MethodType::Object)])
        {
            assert_eq!(*offset, start);
            assert!(
                matches!(entry, Entry::Method(sig) if sig.invocation == Invocation::Static
                && sig.arguments.as_ref() == [ty] && sig.result == Some(ty))
            );
        }
    }

    #[test]
    fn only_unreferenced_overloads_can_reserve_untyped_argument_words() {
        let methods = [
            0, 1, 0, 0x7a, // known method
            1, 0x20, 0x1d, 0x78, // return the second short, without reading slot zero
        ];
        let mut boundaries = BTreeSet::from([1, methods.len()]);
        let entries = unreferenced(&methods, &mut boundaries, &[], &BTreeMap::new()).unwrap();
        assert!(matches!(entries.as_slice(), [(4, Entry::Method(sig))]
            if sig.arguments.as_ref() == [MethodType::Unused, MethodType::Short]
                && sig.result == Some(MethodType::Short)));
        // A named entry with the same body still needs a complete signature.
        assert!(matches!(
            signatures::infer_signature(
                &methods,
                &boundaries,
                4,
                Invocation::Static,
                signatures::CallSites::Referenced(&[]),
            ),
            Err(Error::Unsupported)
        ));
    }

    #[test]
    fn unreferenced_does_not_split_branch_or_handler_targets() {
        // sconst_0; nop resembles a compact header after an early return.
        let branch = [
            0, 1, 0x10, 0x1c, 0x60, 3, 0x7a, // ifeq targets offset 7
            3, 0, 0x3b, 0x7a,
        ];
        let handler = [
            1, 0, 11, 0x80, 2, 0, 15, 0, 0, // catch-all handler at 15
            2, 0, 1, 0x92, 0x3b, 0x7a, // aconst_null; arraylength; pop; return
            3, 0, 0x3b, 0x3b, 0x7a, // discard both the short and the exception
        ];
        for (methods, start) in [(branch.as_slice(), 1), (handler.as_slice(), 9)] {
            let mut boundaries = BTreeSet::from([start, methods.len()]);
            let entries = unreferenced(methods, &mut boundaries, &[], &BTreeMap::new()).unwrap();
            assert!(entries.is_empty());
            assert_eq!(boundaries, BTreeSet::from([start, methods.len()]));
        }
    }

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
    fn virtual_call_identifies_an_overwritten_argument_by_class_and_token() {
        let applet = ClassInfo::read(
            &mut &[0, 18, 0, 27][..],
            &[0, 0x80, 3, 1, 0, 1, 7, 2, 0, 0],
            0,
            2,
            0x80,
            Default::default(),
            None,
        )
        .unwrap();
        let classes = BTreeMap::from([(0, applet)]);
        let methods = [
            0, 2, 0x30, 0x8f, 0, 0, 0x3d, 0x8c, 0, 1, 0x7a, // install
            1, 0x10, 0x18, 0x8c, 0, 3, 0x7a, // constructor
            2, 0x20, 0x18, 0xad, 4, 0x8b, 0, 2, 0x7a, // this.method(this.field)
            1, 0x20, 0x01, 0x2c, 0x7a, // overwrite the incoming argument
        ];
        let modules: &[(&[u8], usize)] = &[(&[], 1)];
        let link = |reference, relocations: &[u8]| -> Result<_> {
            let pool = [
                [1, 0, 0, 0],
                [6, 0, 0, 11],
                reference,
                [6, 0x80, 3, 0],
                [2, 0, 0, 0],
            ];
            let installers = Installers::read(&methods, relocations, &pool, modules, &classes)?;
            let mut starts = alloc::vec![(1, Entry::Install), (18, Entry::Process)];
            installers.methods(0, modules, &classes, &mut starts)?;
            Ok(starts)
        };
        let relocations = [0, 1, 22, 0, 4, 4, 4, 7, 9];
        let starts = link([3, 0, 0, 8], &relocations).unwrap();
        assert!(starts.iter().any(|(address, entry)| *address == 27
            && matches!(entry, Entry::Method(sig) if sig.invocation == Invocation::Virtual(8)
                && sig.arguments.as_ref() == [MethodType::This, MethodType::Object])));
        for other in [[3, 0, 0, 7], [3, 0x80, 0, 8]] {
            assert!(matches!(link(other, &relocations), Err(Error::Unsupported)));
        }
        assert!(matches!(
            link([3, 0, 0, 8], &[0, 1, 22, 0, 3, 4, 4, 7]),
            Err(Error::Unsupported)
        ));
    }

    #[test]
    fn private_callee_identifies_its_static_caller_through_implicit_fields() {
        let applet = ClassInfo::read(
            &mut &[0, 18][..],
            &[0, 0x80, 3, 1, 0, 1, 7, 1, 0, 0],
            0,
            2,
            0x80,
            Default::default(),
            None,
        )
        .unwrap();
        let helper = ClassInfo::read(
            &mut &[][..],
            &[0, 0x81, 0, 1, 0, 1, 1, 0, 0, 0],
            20,
            2,
            0x80,
            Default::default(),
            None,
        )
        .unwrap();
        let classes = BTreeMap::from([(0, applet), (20, helper)]);
        let methods = [
            0, 2, 0x30, 0x8f, 0, 0, 0x3d, 0x8c, 0, 1, 0x7a, // install
            1, 0x10, 0x18, 0x8c, 0, 6, 0x7a, // constructor
            1, 0x20, 0x01, 0x8d, 0, 2, 0x7a, // process
            1, 0x10, 0x18, 0x8c, 0, 3, 0x7a, // static method
            1, 0x10, 0xad, 4, 0xb5, 5, 0x7a, // private method
        ];
        let modules: &[(&[u8], usize)] = &[(&[], 1)];
        let link = |owner, relocations: &[u8]| -> Result<_> {
            let pool = [
                [1, 0, 0, 0],
                [6, 0, 0, 11],
                [6, 0, 0, 25],
                [6, 0, 0, 32],
                [2, 0, 20, 0],
                [2, 0, owner, 0],
                [6, 0x80, 3, 0],
            ];
            let installers = Installers::read(&methods, relocations, &pool, modules, &classes)?;
            let mut starts = alloc::vec![(1, Entry::Install), (18, Entry::Process)];
            let access = installers.methods(0, modules, &classes, &mut starts)?;
            Ok((starts, access))
        };
        let relocations = [0, 2, 35, 2, 0, 5, 4, 4, 7, 7, 7];
        let (starts, access) = link(20, &relocations).unwrap();
        assert_eq!(access.callers.get(&25), Some(&(20, false)));
        assert_eq!(access.callers.get(&32), Some(&(20, false)));
        assert!(starts.iter().any(|(address, entry)| *address == 32
            && matches!(entry, Entry::Method(sig) if sig.invocation == Invocation::HelperPrivate(20))));
        assert!(matches!(link(0, &relocations), Err(Error::Encoding)));
        assert!(matches!(
            link(20, &[0, 0, 0, 5, 4, 4, 7, 7, 7]),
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
    fn short_constants_each_supply_one_constructor_argument() {
        let mut code = [
            0x8f, 0, 0, 0x3d, 3, 0x10, 0xff, 0x11, 0, 1, 0x8c, 0, 1, 1, 0x40,
        ];
        let narrow = BTreeSet::new();
        assert!(allocation_receiver(&code, 1, 11, 13, &narrow).unwrap());
        code[14] = 0x30;
        assert!(!allocation_receiver(&code, 1, 11, 13, &narrow).unwrap());
    }

    #[test]
    fn null_constructor_arguments_count_as_one_word_without_relocations() {
        // new, dup, null, getfield_a_this, null, invokespecial, extended header.
        let mut code = [0x8f, 0, 0, 0x3d, 1, 0xad, 2, 1, 0x8c, 0, 1, 0x80, 1, 4, 0];
        let narrow = BTreeSet::from([6]);
        assert!(allocation_receiver(&code, 1, 9, 11, &narrow).unwrap());
        assert!(!allocation_receiver(&code, 1, 9, 11, &BTreeSet::new()).unwrap());
        for words in [0, 3, 5] {
            code[13] = words;
            assert!(!allocation_receiver(&code, 1, 9, 11, &narrow).unwrap());
        }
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
