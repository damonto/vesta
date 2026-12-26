//! File-list and FileView overloads of ToolkitRegistry.registerFileEvent.
use super::{util, ExceptionClass, Execution, Method, Value};
use crate::toolkit_files::{self, Watch};
use alloc::{vec, vec::Vec};

impl Method {
    pub(super) fn file_event(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<(), util::UtilError> {
        use Value::Short as S;
        let Some(S(event)) = args.first() else {
            return Err(util::UtilError::InvalidArguments);
        };
        let event = match *event {
            124 => crate::ToolkitEvent::ExternalFileUpdate,
            125 => crate::ToolkitEvent::RemoteFileUpdate,
            _ => {
                cx.raise_with_reason(
                    ExceptionClass::Toolkit,
                    if matches!(event, 7 | 8 | 11 | 19) {
                        13
                    } else {
                        6
                    },
                );
                return Ok(());
            }
        };
        let watches = cx
            .environment
            .watches
            .ok_or(util::UtilError::InvalidArguments)?;
        let storage = cx.environment.writable_files;
        let files = storage.map(|s| s.borrow_files());
        let tree = storage
            .zip(files.as_ref())
            .map(|(s, f)| s.view(f))
            .or(cx.environment.files);
        let requested = match args {
            [_] => Vec::new(), // clearEvent
            [_, Value::Null] => return Err(util::UtilError::Raised(ExceptionClass::NullPointer)),
            [_, Value::Object(index)] => {
                let watch = tree.and_then(|t| {
                    super::super::file_view::watched_file(
                        cx.objects.get(*index)?,
                        cx.arrays,
                        cx.environment.interfaces?,
                        t,
                    )
                });
                let Some(watch) = watch else {
                    cx.raise_with_reason(ExceptionClass::UiccAccess, 4);
                    return Ok(());
                };
                vec![watch]
            }
            [_, list, S(off), S(len), aid, S(off2), S(len2)] => {
                let bytes = util::read(*list, cx.buffer, cx.arrays)?;
                let list = &bytes[util::range(*off, *len, bytes.len())?];
                let aid = if *aid == Value::Null {
                    &[][..]
                } else {
                    if !(5..=16).contains(len2) {
                        cx.raise_with_reason(ExceptionClass::System, 1);
                        return Ok(());
                    }
                    let bytes = util::read(*aid, cx.buffer, cx.arrays)?;
                    &bytes[util::range(*off2, *len2, bytes.len())?]
                };
                let Some(paths) = toolkit_files::parse_list(list, aid) else {
                    cx.raise_with_reason(ExceptionClass::Toolkit, 14);
                    return Ok(());
                };
                paths
            }
            _ => return Err(util::UtilError::InvalidArguments),
        };
        let file_list = matches!(self, Method::RegisterFiles | Method::DeregisterFiles);
        let mut next = watches.borrow().clone();
        for mut path in requested {
            path.event = event;
            if let Err(reason) = tree.ok_or(4u16).and_then(|t| path.validate(t, file_list)) {
                cx.raise_with_reason(ExceptionClass::UiccAccess, reason);
                return Ok(());
            }
            match next.binary_search(&path) {
                Err(i) if matches!(self, Method::RegisterFiles | Method::RegisterView) => {
                    next.insert(i, path)
                }
                Ok(i) if matches!(self, Method::DeregisterFiles | Method::DeregisterView) => {
                    next.remove(i);
                }
                _ => (),
            }
        }
        if self == Method::Clear {
            next.retain(|watch| watch.event != event);
        }
        if next.len() > toolkit_files::MAX_WATCHES {
            cx.raise_with_reason(ExceptionClass::System, 5);
            return Ok(());
        }
        let mut previous = watches.borrow_mut();
        if *previous != next {
            if let Some(tx) = &mut cx.transaction {
                if tx.watches.is_none() {
                    let cost =
                        previous.iter().map(Watch::bytes).sum::<usize>() + size_of::<usize>();
                    if cost > tx.unused_capacity as usize {
                        cx.raise_with_reason(ExceptionClass::Transaction, 3);
                        return Ok(());
                    }
                    tx.unused_capacity -= cost as i16;
                    tx.watches = Some(previous.clone());
                }
            }
            *previous = next;
            cx.dirty.set(true);
        }
        Ok(())
    }
}
