//! Translate VM field values according to their storage owner.
use super::*;

impl Execution<'_> {
    pub(super) fn static_field(
        &mut self,
        table: &InterfaceTable,
        index: usize,
        ty: FieldType,
        value: Option<Value>,
    ) -> Exec<Option<Value>> {
        let field = self.environment.statics.get(index).ok_or(FAULT)?;
        if ty == FieldType::Aid && table.static_aids.contains(index) {
            return aid::access_static(self, table, index, value);
        }
        // Native roots are private instance fields of a single-instance
        // package. Use the same encoding, access checks and undo journal.
        if let Some(&root) = table.native_static_roots.get(&index) {
            return self.instance_field(Value::This, root, ty, value);
        }
        let old = field.get();
        let Some(value) = value else {
            if !ty.reference() {
                return Ok(Some(Value::Short(old)));
            }
            if old != 0 && matches!(ty, FieldType::Helper(_) | FieldType::Interface(_)) {
                return self.import_object(package_graph::object_id(old).ok_or(FAULT)?);
            }
            if let Some(kind) = ty.array_kind().filter(|_| old < 0) {
                return self.import_array(old, kind);
            }
            return Value::from_reference(ty, old).map(Some).ok_or(FAULT);
        };
        if ty.reference() && self.restricted_reference(value) {
            self.raised = Some(ExceptionClass::Security);
            return Ok(None);
        }
        let word = match (ty, value) {
            (FieldType::Helper(_) | FieldType::Interface(_), Value::Null) => 0,
            (FieldType::Helper(_) | FieldType::Interface(_), Value::Object(local)) => {
                let expected = match ty {
                    FieldType::Helper(id) => MethodType::Helper(id),
                    FieldType::Interface(id) => MethodType::Interface(id),
                    _ => return Err(FAULT),
                };
                if !self.accepts(expected, value) {
                    return Err(FAULT);
                }
                // Static fields hold package handles, never local heap indices.
                if let Some(&id) = self.objects.get(local).ok_or(FAULT)?.package_id.as_deref() {
                    package_graph::handle(id)
                } else {
                    let Some(id) =
                        self.publish_for_static(index, |cx| cx.publish_object_graph(local))?
                    else {
                        return Ok(None);
                    };
                    package_graph::handle(id)
                }
            }
            (FieldType::Helper(_) | FieldType::Interface(_), _) => return Err(FAULT),
            (_, Value::Array(local, actual)) if ty.array_kind().is_some() => {
                let array = self.arrays.get(local).ok_or(FAULT)?;
                if actual != array.kind || !array.matches_package_field(ty, table) {
                    return Err(FAULT);
                }
                if local < table.static_arrays.len() {
                    i16::try_from(local + 1).map_err(|_| FAULT)?
                } else if let Some(&id) = array.package_id.as_deref() {
                    id
                } else {
                    let Some(word) =
                        self.publish_for_static(index, |cx| cx.publish_array(local))?
                    else {
                        return Ok(None);
                    };
                    word
                }
            }
            _ if ty.reference() => {
                let (actual, word) = value.persistent_reference(self.pins).ok_or(FAULT)?;
                if word != 0 && actual != ty
                    || ty.array_kind().is_some() && !table.valid_static_array(ty, word)
                {
                    return Err(FAULT);
                }
                word
            }
            _ if ty.byte() => i16::from(value.short()? as i8),
            _ => value.short()?,
        };
        if old != word && self.record_static_write(&[(index, old)]) {
            field.set(word);
        }
        Ok(None)
    }

    fn publish_for_static<T>(
        &mut self,
        index: usize,
        publish: impl FnOnce(&mut Self) -> Exec<Option<T>>,
    ) -> Exec<Option<T>> {
        let cost = self
            .delegated
            .as_ref()
            .map_or(0, |call| call.static_undo_cost(index));
        self.publish_with_reservation(cost, publish)
    }

    // Leave room for the destination word while publication charges the
    // delegated undo budget. A caught BUFFER_FULL must not publish a graph
    // or spend commit capacity on a store that never took place.
    pub(super) fn publish_with_reservation<T>(
        &mut self,
        cost: i16,
        publish: impl FnOnce(&mut Self) -> Exec<Option<T>>,
    ) -> Exec<Option<T>> {
        let Some(budget) = self
            .delegated
            .as_mut()
            .and_then(|call| call.budget.as_mut())
        else {
            return publish(self);
        };
        if *budget < cost {
            self.raise_with_reason(ExceptionClass::Transaction, 3);
            return Ok(None);
        }
        *budget -= cost;
        let result = publish(self);
        *self
            .delegated
            .as_mut()
            .and_then(|call| call.budget.as_mut())
            .ok_or(FAULT)? += cost;
        result
    }

    // Caller has checked the receiver against the declaring class.
    pub(super) fn instance_field(
        &mut self,
        receiver: Value,
        index: usize,
        ty: FieldType,
        value: Option<Value>,
    ) -> Exec<Option<Value>> {
        let fields = match receiver {
            Value::This => self.fields,
            Value::Object(local) => {
                let obj = self.objects.get(local).ok_or(FAULT)?;
                if let Some(&id) = obj.package_id.as_deref() {
                    return self.package_object_field(id, index, ty, value);
                }
                obj.fields.as_slice()
            }
            _ => return Err(FAULT),
        };
        let slot = fields.get(index).ok_or(FAULT)?;
        let low = (ty == FieldType::Int)
            .then(|| fields.get(index + 1).ok_or(FAULT))
            .transpose()?;
        let Some(value) = value else {
            let word = slot.get();
            let result = if let Some(low) = low {
                let [a, b] = word.to_be_bytes();
                let [c, d] = low.get().to_be_bytes();
                Value::Int(i32::from_be_bytes([a, b, c, d]))
            } else if ty.reference() {
                let (actual, word) = effective_field(ty, word).ok_or(FAULT)?;
                Value::from_reference(actual, word).ok_or(FAULT)?
            } else {
                Value::Short(if ty.byte() {
                    i16::from(word as i8)
                } else {
                    word
                })
            };
            return Ok(Some(result));
        };
        let (word, low) = if let Some(low) = low {
            let [a, b, c, d] = value.integer()?.to_be_bytes();
            (
                i16::from_be_bytes([a, b]),
                Some((low, i16::from_be_bytes([c, d]))),
            )
        } else if ty.reference() {
            if self.restricted_reference(value) {
                self.raised = Some(ExceptionClass::Security);
                return Ok(None);
            }
            (self.instance_reference(ty, value)?, None)
        } else {
            let word = value.short()?;
            (
                if ty.byte() {
                    i16::from(word as i8)
                } else {
                    word
                },
                None,
            )
        };
        if let Some(call) = &mut self.delegated {
            if !call.record(
                self.environment.current,
                receiver,
                index,
                slot.get(),
                low.map(|(slot, _)| slot.get()),
                self.dirty.get(),
            )? {
                self.raise_with_reason(ExceptionClass::Transaction, 3);
                return Ok(None);
            }
        }
        slot.set(word);
        if let Some((slot, word)) = low {
            slot.set(word);
        }
        self.dirty.set(true);
        Ok(None)
    }

    fn instance_reference(&self, ty: FieldType, v: Value) -> Exec<i16> {
        let (actual, index) = v.persistent_reference(self.pins).ok_or(FAULT)?;
        if index == 0 {
            return Ok(0);
        }
        match ty {
            FieldType::Interface(iface) if !self.accepts(MethodType::Interface(iface), v) => {
                Err(FAULT)
            }
            FieldType::Object | FieldType::Interface(_) => pack_object(actual, index).ok_or(FAULT),
            FieldType::Helper(class) if self.accepts(MethodType::Helper(class), v) => {
                Ok(if actual == FieldType::Digest {
                    -index
                } else {
                    index
                })
            }
            _ if actual == FieldType::Object
                && (ty.engine_type().is_some_and(|t| self.accepts(t, v))
                    || (ty == FieldType::Aid && self.accepts(MethodType::Aid, v))
                    || (matches!(ty, FieldType::Pin | FieldType::OwnerPin)
                        && self.accepts(MethodType::OwnerPin, v))) =>
            {
                Ok(-index)
            }
            FieldType::TypedArray(id) if self.accepts(MethodType::TypedArray(id), v) => Ok(index),
            FieldType::This if v == Value::This => Ok(index),
            FieldType::Pin if actual.is_pin() => Ok(index),
            FieldType::ExtendedPin if actual == FieldType::PredecrementPin => Ok(index),
            _ if ty == actual => Ok(index),
            _ => Err(FAULT),
        }
    }
}
