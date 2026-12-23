//! CAP resources are resolved against the executing package on every call.
use super::{
    ArrayKind, ExceptionClass, Exec, Execution, HeapArray, Lifetime, MethodType, Value, FAULT,
    MAX_ARRAYS,
};

#[derive(Clone, Copy)]
pub(super) enum ResourceMethod {
    Instance,
    Size,
    View,
    Range,
}

impl ResourceMethod {
    pub(super) fn arguments(self) -> &'static [MethodType] {
        use MethodType::{Resources, Short};
        match self {
            Self::Instance => &[],
            Self::Size | Self::View => &[Resources, Short],
            Self::Range => &[Resources, Short, Short, Short],
        }
    }

    pub(super) fn result(self) -> MethodType {
        match self {
            Self::Instance => MethodType::Resources,
            Self::Size => MethodType::Short,
            Self::View | Self::Range => MethodType::Buffer,
        }
    }

    pub(super) fn invoke(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
        resources: Option<&super::ResourceDirectory>,
    ) -> Exec<Option<Value>> {
        if matches!(self, Self::Instance) {
            return Ok(Some(Value::Resources));
        }
        let [Value::Resources, Value::Short(id), rest @ ..] = args else {
            return Err(FAULT);
        };
        let Some(bytes) = resources.and_then(|resources| resources.get(&(*id as u16))) else {
            cx.raised = Some(ExceptionClass::Io);
            return Ok(None);
        };
        let view = match (self, rest) {
            (Self::Size, []) => return Ok(Some(Value::Short(bytes.len() as i16))),
            (Self::View, []) => bytes.as_ref(),
            (Self::Range, [Value::Short(offset), Value::Short(len)]) => {
                let range = super::util::range(*offset, *len, bytes.len());
                let Ok(range) = range else {
                    cx.raised = Some(ExceptionClass::Io);
                    return Ok(None);
                };
                &bytes[range]
            }
            _ => return Err(FAULT),
        };
        if cx.application_array_count() >= MAX_ARRAYS || view.len() > cx.remaining_heap_bytes() {
            cx.raise_with_reason(ExceptionClass::System, 5);
            return Ok(None);
        }
        let id = cx.arrays.len();
        cx.arrays.push(HeapArray {
            package_id: None,
            component: None,
            kind: ArrayKind::Byte,
            lifetime: Lifetime::Persistent,
            bytes: view.to_vec(),
            global: false,
            peer_global: None,
            global_elements: Default::default(),
            read_only: true,
        });
        Ok(Some(Value::Array(id, ArrayKind::Byte)))
    }
}
