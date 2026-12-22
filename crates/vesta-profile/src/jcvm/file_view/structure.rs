//! Structural file administration scoped to the applet's MF or named ADF grant.
use super::{Error, ExceptionClass, Execution, ScopedFiles, ViewUpdate, CONTEXT_SIZE, NOT_FOUND};
use crate::tree::StructurePlan;

type Failure = (ExceptionClass, u16);
const DENIED: Failure = (ExceptionClass::UiccAccess, 3);
const MISSING: Failure = (ExceptionClass::UiccAccess, NOT_FOUND);
const PARAMETERS: Failure = (ExceptionClass::UiccAdmin, 1);

pub(super) struct Change {
    pub plan: StructurePlan,
    selection: Option<super::Selection>,
}

fn authorize_directory(
    files: ScopedFiles<'_>,
    path: &[u8],
    am: u8,
    ins: u8,
) -> Result<(), Failure> {
    let rule = files.tree.directory_rule(path, Some(1)).ok_or(DENIED)?;
    files
        .domain
        .permits(am, rule, [0, ins, 0, 0], !files.root.is_empty())
        .then_some(())
        .ok_or(DENIED)
}

fn selection(path: &[u8]) -> [u8; CONTEXT_SIZE] {
    let mut state = [0; CONTEXT_SIZE];
    state[0] = path.len() as u8;
    state[1..1 + path.len()].copy_from_slice(path);
    state
}

/// Compute the selection left by erasing entries. A GFM alias has a separate
/// directory entry, so deleting an alias must not clear views of its backing file.
pub(crate) fn removed_view(
    (index, object): (usize, &super::HeapObject),
    arrays: &[super::HeapArray],
    interfaces: &super::super::InterfaceTable,
    tree: crate::ProfileFiles<'_>,
    removed_files: &[usize],
    removed_dirs: &[usize],
) -> Option<ViewUpdate> {
    let view = super::StoredView::resolve(object, arrays, interfaces)?;
    if view.adf_root.is_some_and(|root| {
        tree.directory_entry_index(&root)
            .is_some_and(|entry| removed_dirs.binary_search(&entry).is_ok())
    }) {
        return Some(ViewUpdate::AdfRoot(index, super::DELETED_ADF));
    }
    let path = view.directory();
    for depth in (2..=path.len()).step_by(2) {
        let entry = tree.directory_entry_index(&path[..depth])?;
        if removed_dirs.binary_search(&entry).is_ok() {
            return Some(ViewUpdate::Selection(
                view.array,
                selection(&path[..depth - 2]),
            ));
        }
    }
    let (fid, _) = view.file?;
    let entry = tree.entry_index(path, fid)?;
    removed_files
        .binary_search(&entry)
        .is_ok()
        .then(|| ViewUpdate::Selection(view.array, selection(path)))
}

impl Change {
    pub(super) fn peer_updates(
        &self,
        tree: crate::ProfileFiles<'_>,
        cx: &Execution<'_>,
    ) -> Result<alloc::vec::Vec<(usize, ViewUpdate)>, Failure> {
        let mut updates = alloc::vec::Vec::new();
        if let StructurePlan::Delete { files, dirs } = &self.plan {
            for (peer, applet) in cx.environment.peer_applets.iter().enumerate() {
                if peer != cx.environment.current {
                    applet
                        .deleted_views(tree, files, dirs, |update| {
                            updates.push((peer, update));
                        })
                        .ok_or(DENIED)?;
                }
            }
        }
        Ok(updates)
    }

    pub(super) fn local_updates(
        &self,
        tree: crate::ProfileFiles<'_>,
        current: usize,
        cx: &Execution<'_>,
        interfaces: &super::super::InterfaceTable,
    ) -> alloc::vec::Vec<ViewUpdate> {
        let mut updates = alloc::vec::Vec::new();
        if let StructurePlan::Delete { files, dirs } = &self.plan {
            updates.extend(
                cx.objects
                    .iter()
                    .enumerate()
                    .filter_map(|obj| {
                        removed_view(obj, cx.arrays, interfaces, tree, files, dirs)
                    })
                    .filter(|update| !matches!(update, ViewUpdate::Selection(array, _) if *array == current)),
            );
        }
        if let Some(next) = self.selection {
            updates.push(ViewUpdate::Selection(current, next));
        }
        updates
    }
}

pub(super) fn create(
    files: ScopedFiles<'_>,
    path: &[u8],
    fcp: &[u8],
    cx: &Execution<'_>,
) -> Result<Change, Failure> {
    let parent = files.tree.children(path).ok_or(MISSING)?;
    let mut fields = fcp;
    let descriptor = crate::required(&mut fields, 0x82).map_err(|_| PARAMETERS)?;
    let am = if matches!(descriptor, [0x38 | 0x78, 0x21]) {
        4
    } else {
        2
    };
    authorize_directory(files, path, am, 0xe0)?;
    if parent.path != path {
        // A linked DF exposes the same children through both entries.
        if !files.contains_directory(&parent.path) {
            return Err(DENIED);
        }
        authorize_directory(files, &parent.path, am, 0xe0)?;
    }
    let platform_files = cx
        .environment
        .file_control
        .map_or(&[][..], |c| c.platform_mf_files());
    let plan = StructurePlan::create(
        files.tree,
        path,
        fcp,
        cx.file_growth_limit(),
        platform_files,
    )
    .map_err(|e| match e {
        Error::Conflict => (ExceptionClass::UiccAdmin, 2),
        Error::DuplicateApplication => (ExceptionClass::UiccAdmin, 5),
        Error::Limit | Error::InsufficientMemory => (ExceptionClass::UiccAdmin, 4),
        _ => PARAMETERS,
    })?;
    let state = match &plan {
        StructurePlan::File(file) => {
            let mut state = selection(path);
            state[10..].copy_from_slice(&file.fid.to_be_bytes());
            state[9] = if file.descriptor[0] & 7 == 6 {
                let (width, _) = super::record_layout(file).map_err(|_| PARAMETERS)?;
                (file.data.len() / width) as u8 + 1
            } else {
                1
            };
            state
        }
        StructurePlan::Directory(dir) => {
            // TS 102 241 §8.2 leaves ADF creation through this API for further study.
            if dir.is_application() {
                return Err(DENIED);
            }
            if !cx.environment.file_control.is_some_and(|control| {
                dir.references.is_empty()
                    || control.supports_directory_pins(files.tree, &parent.path, &dir.references)
            }) {
                return Err(PARAMETERS);
            }
            // The directory is stored at its canonical parent. Keep the view on
            // the caller's logical path so subsequent relative SELECTs work.
            let fid = dir.path.last_chunk::<2>().ok_or(PARAMETERS)?;
            if path.len() + fid.len() > 8 {
                return Err((ExceptionClass::UiccAdmin, 4));
            }
            selection(&[path, fid].concat())
        }
        StructurePlan::Delete { .. } => return Err(PARAMETERS),
    };
    Ok(Change {
        plan,
        selection: Some(state),
    })
}

pub(super) fn delete(
    files: ScopedFiles<'_>,
    path: &[u8],
    fid: u16,
    cx: &Execution<'_>,
) -> Result<Change, Failure> {
    if fid == 0x7fff {
        let root: [u8; 2] = files.root.try_into().map_err(|_| MISSING)?;
        let adf = files
            .tree
            .directory(&root)
            .filter(|dir| dir.is_application())
            .ok_or(MISSING)?;
        authorize_directory(files, &root, 0x40, 0xe4)?;
        if cx
            .environment
            .file_control
            .is_some_and(|control| !control.allows_adf_deletion(adf))
            || (adf.descriptor[0] & 0x40 == 0
                && cx
                    .environment
                    .peer_applets
                    .iter()
                    .enumerate()
                    .any(|(i, app)| {
                        i != cx.environment.current && app.holds_directory_view(files.tree, &root)
                    }))
        {
            return Err(DENIED);
        }
        return Ok(Change {
            plan: StructurePlan::delete(files.tree, &[], u16::from_be_bytes(root))
                .map_err(|_| DENIED)?,
            selection: None,
        });
    }
    let base = &files.tree.children(path).ok_or(MISSING)?.path;
    if base != path && !files.contains_directory(base) {
        return Err(DENIED);
    }
    let child = [path, &fid.to_be_bytes()].concat();
    let occupied =
        if let Some(entry) = files.entry(path, fid) {
            files
                .authorize(0x40, path, entry, [0, 0xe4, 0, 0])
                .map_err(|reason| (ExceptionClass::UiccAccess, reason))?;
            if base != path {
                files
                    .authorize(0x40, base, entry, [0, 0xe4, 0, 0])
                    .map_err(|reason| (ExceptionClass::UiccAccess, reason))?;
            }
            let file = &files.tree.files[entry.content_index];
            entry.descriptor[0] & file.descriptor[0] & 0x40 == 0
                && (cx.environment.file_control.is_some_and(|control| {
                    !control.allows_resize(files.tree, path, fid, cx.channel)
                }) || cx
                    .environment
                    .peer_applets
                    .iter()
                    .enumerate()
                    .any(|(i, app)| {
                        i != cx.environment.current
                            && app.holds_file_view(files.tree, entry.content_index)
                    }))
        } else {
            let dir = files
                .tree
                .directory(&child)
                .filter(|_| files.contains_directory(&child))
                .ok_or(MISSING)?;
            authorize_directory(files, &child, 0x40, 0xe4)?;
            if dir.path != child {
                authorize_directory(files, &dir.path, 0x40, 0xe4)?;
            }
            dir.descriptor[0] & 0x40 == 0
                && (cx.environment.file_control.is_some_and(|control| {
                    !control.allows_directory_change(files.tree, &child, cx.channel)
                }) || cx
                    .environment
                    .peer_applets
                    .iter()
                    .enumerate()
                    .any(|(i, app)| {
                        i != cx.environment.current && app.holds_directory_view(files.tree, &child)
                    }))
        };
    if occupied {
        return Err(DENIED);
    }
    let plan = StructurePlan::delete(files.tree, path, fid).map_err(|_| DENIED)?;
    Ok(Change {
        plan,
        selection: Some(selection(path)),
    })
}
