//! Entry-scoped backing storage for OneShot Signature and Cipher delegates.
use super::{
    util::UtilError, ExceptionClass, Execution, HeapArray, HeapObject, InterfaceTable, Value,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Signature,
    Cipher,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Handle {
    kind: Kind,
    owner: usize,
    generation: usize,
}

impl Handle {
    pub(super) fn class(self, table: &InterfaceTable) -> Option<u16> {
        match self.kind {
            Kind::Signature => Some(u16::from_be_bytes([table.security_package?, 33])),
            Kind::Cipher => Some(table.cipher_class? + 1),
        }
    }
}

#[derive(Default)]
pub(super) struct Slot {
    generation: usize,
    key: Option<SavedKey>,
    delegate: Option<(HeapObject, Option<HeapArray>)>,
}

// init fixes the key for this native operation. In particular, when a
// sibling instance calls doFinal the same package has a different heap.
struct SavedKey {
    class: u16,
    bytes: zeroize::Zeroizing<alloc::vec::Vec<u8>>,
}

impl Execution<'_> {
    pub(super) fn open_crypto(
        &mut self,
        kind: Kind,
        object: HeapObject,
        work: Option<HeapArray>,
    ) -> Result<Option<Value>, UtilError> {
        let slot = &mut self.crypto_slots[kind as usize];
        if slot.delegate.is_some() {
            self.raise_with_reason(ExceptionClass::System, 5);
            return Ok(None);
        }
        slot.generation += 1;
        slot.delegate = Some((object, work));
        Ok(Some(Value::OneShotCrypto(Handle {
            kind,
            owner: self.environment.current,
            generation: slot.generation,
        })))
    }

    pub(super) fn invoke_crypto(
        &mut self,
        handle: Handle,
        close: bool,
        update: bool,
        init_key: Option<Value>,
        invoke: impl FnOnce(&mut Self, usize) -> Result<Option<Value>, UtilError>,
    ) -> Result<Option<Value>, UtilError> {
        let applets = self.environment.peer_applets;
        if handle.owner != self.environment.current
            && !applets
                .get(handle.owner)
                .zip(applets.get(self.environment.current))
                .is_some_and(|(owner, current)| owner.shares_context(current))
        {
            return Err(UtilError::Raised(ExceptionClass::Security));
        }
        let slot = &mut self.crypto_slots[handle.kind as usize];
        if close {
            if slot.generation == handle.generation {
                slot.delegate = None;
                slot.key = None;
            }
            return Ok(None);
        }
        if update || slot.generation != handle.generation || slot.delegate.is_none() {
            self.raise_with_reason(ExceptionClass::Crypto, 5);
            return Ok(None);
        }
        // The native method can address the same heap and use the same key, array
        // and transaction helpers as its persistent counterpart. No Java frame
        // or allocation runs while its private backing storage is attached.
        let (object, work) = slot.delegate.take().ok_or(UtilError::InvalidArguments)?;
        let has_work = work.is_some();
        if let Some(work) = work {
            object.fields[3].set((self.arrays.len() + 1) as i16);
            self.arrays.push(work);
        }
        let mut key = slot.key.take();
        let has_key = key.is_some();
        if let Some(key) = &mut key {
            let backing = self.arrays.len();
            self.arrays.push(HeapArray {
                bytes: core::mem::take(&mut *key.bytes),
                kind: super::ArrayKind::Byte,
                ..Default::default()
            });
            object.fields[2].set((self.objects.len() + 1) as i16);
            self.objects.push(HeapObject {
                class: Some(key.class),
                fields: alloc::vec![((backing + 1) as i16).into()],
                ..Default::default()
            });
        }
        let id = self.objects.len();
        self.objects.push(object);
        let result = invoke(self, id);
        let object = self.objects.pop().ok_or(UtilError::InvalidArguments)?;
        if has_key {
            self.objects.pop().ok_or(UtilError::InvalidArguments)?;
            *key.as_mut().ok_or(UtilError::InvalidArguments)?.bytes =
                self.arrays.pop().ok_or(UtilError::InvalidArguments)?.bytes;
        }
        let work = if has_work { self.arrays.pop() } else { None };
        if let Some(Value::Object(id)) = init_key {
            if result.is_ok() && self.raised.is_none() {
                let initialized = self.objects.get(id).ok_or(UtilError::InvalidArguments)?;
                let array = initialized
                    .private_bytes()
                    .and_then(|index| self.arrays.get(index))
                    .ok_or(UtilError::InvalidArguments)?;
                key = Some(SavedKey {
                    class: initialized.class.ok_or(UtilError::InvalidArguments)?,
                    bytes: zeroize::Zeroizing::new(array.bytes.clone()),
                });
            }
        }
        self.crypto_slots[handle.kind as usize].key = key;
        self.crypto_slots[handle.kind as usize].delegate = Some((object, work));
        result
    }
}
