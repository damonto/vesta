//! References in a global Object[] retain their owner across firewall context switches.
use super::{library_fields, Allocation, Exec, Execution, Value, FAULT};
use crate::Shared;
use alloc::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
enum Element {
    Value(Value),
    Library(library_fields::ReferenceRoot),
}

#[derive(Clone)]
struct Entry {
    element: Element,
    _owner_pin: Option<Shared<()>>,
}

#[derive(Default, Clone)]
pub(crate) struct Elements(BTreeMap<usize, Entry>);

impl Elements {
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    pub(super) fn clear_deleted(&mut self, current: usize, deleted: &BTreeSet<Allocation>) {
        self.0.retain(|_, entry| {
            let allocation = match &entry.element {
                Element::Value(value) => value.allocation_in(current),
                _ => None,
            };
            !allocation.is_some_and(|id| deleted.contains(&id))
        });
    }
}

impl Execution<'_> {
    // Global arrays created or borrowed during SIO calls all return to the
    // outer entry's heap, including arrays first allocated by the server.
    pub(super) fn global_array_owner(&self) -> usize {
        self.delegated
            .as_ref()
            .map_or(self.environment.current, |call| call.global_array_owner)
    }

    pub(super) fn global_array_element(
        &mut self,
        array: usize,
        index: usize,
        write: Option<Value>,
    ) -> Exec<Option<Value>> {
        let Some(value) = write else {
            let entry = self.arrays[array].global_elements.0.get(&index);
            return match entry.map(|e| e.element.clone()) {
                None => Ok(Some(Value::Null)),
                Some(Element::Library(root)) => library_fields::load_reference(self, root),
                Some(Element::Value(Value::PrivateReference { owner, word, .. }))
                    if usize::from(owner) == self.environment.current =>
                {
                    Value::unpack_reference(word).map(Some).ok_or(FAULT)
                }
                Some(Element::Value(Value::Shared(reference)))
                    if usize::from(reference.owner) == self.environment.current =>
                {
                    Ok(Some(reference.local_value()))
                }
                Some(Element::Value(value)) => Ok(Some(value)),
            };
        };
        if value == Value::Null {
            self.arrays[array].global_elements.0.remove(&index);
            return Ok(None);
        }
        let element = match value {
            Value::ForeignArray(i, _) | Value::ForeignObject(i) => {
                Element::Library(self.library_references.get(i).ok_or(FAULT)?.clone())
            }
            Value::PrivateReference { .. } | Value::Shared(_) => Element::Value(value),
            Value::This | Value::Object(_)
                if self.environment.interfaces.is_some_and(|table| {
                    self.interface_targets(value, table.shareable).is_some()
                }) =>
            {
                Element::Value(self.value_for_peer(value, usize::MAX)?)
            }
            Value::Aid(_) | Value::GpRegistryEntry(_) | Value::GpSecureChannel(_) => {
                Element::Value(value)
            }
            _ => Element::Value(self.private_reference(value)?),
        };
        let owner = match element {
            Element::Value(Value::PrivateReference { owner, .. }) => Some(owner),
            Element::Value(Value::Shared(reference)) => reference.helper_owner(),
            _ => None,
        };
        // A context retaining a foreign slot across a T=0 suspension must keep
        // its owner's heap indices stable until the next element overwrite/reset.
        let array_owner = self.global_array_owner();
        let pin = owner
            .map(usize::from)
            .filter(|&o| o != array_owner)
            .and_then(|o| self.environment.peer_applets.get(o))
            .map(crate::Applet::pin_heap);
        self.arrays[array].global_elements.0.insert(
            index,
            Entry {
                element,
                _owner_pin: pin,
            },
        );
        Ok(None)
    }
}
