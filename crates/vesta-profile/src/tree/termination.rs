//! Lifecycle state is attached to an entry. A terminated directory also blocks its subtree.
use super::*;

const TERMINATED: u8 = 0x0c;

fn is_terminated(life_cycle: u8) -> bool {
    life_cycle & 0xfc == TERMINATED
}

impl Directory {
    pub fn is_terminated(&self) -> bool {
        is_terminated(self.life_cycle)
    }
}

impl InstalledFile {
    pub fn is_terminated(&self) -> bool {
        is_terminated(self.life_cycle)
    }
}

fn parent(path: &[u8]) -> Option<&[u8]> {
    path.get(..path.len().checked_sub(2)?)
}

impl ProfileFiles<'_> {
    /// Include both the addressed directory chain and the ancestry of linked children.
    pub fn is_directory_terminated(self, path: &[u8]) -> bool {
        let mut current = Some(path);
        while let Some(path) = current {
            let Some(dir) = self.directory(path) else {
                return false;
            };
            let backing = &self.directories[dir.children];
            if dir.is_terminated()
                || backing.is_terminated()
                || (backing.path != path
                    && parent(&backing.path).is_some_and(|p| self.is_directory_terminated(p)))
            {
                return true;
            }
            current = parent(path);
        }
        false
    }

    /// A direct SELECT of a terminated directory is permitted.
    pub fn directory_in_terminated_subtree(self, path: &[u8]) -> bool {
        parent(path).is_some_and(|p| self.is_directory_terminated(p))
    }

    pub fn file_in_terminated_subtree(self, path: &[u8], file: &InstalledFile) -> bool {
        let backing = &self.files[file.content_index].aid;
        self.is_directory_terminated(path)
            || (backing != path && self.is_directory_terminated(backing))
    }
}

impl InstalledProfile {
    /// Apply terminal lifecycle changes after the caller has checked the target's security attributes.
    pub fn terminate_entry(&mut self, path: &[u8], fid: Option<u16>) -> Result<()> {
        let tree = self.file_tree();
        if let Some(fid) = fid {
            let file = tree.entry(path, fid).ok_or(Error::Conflict)?;
            let backing = &self.files[file.content_index];
            if is_environment_classes(&file.aid, fid) || tree.file_in_terminated_subtree(path, file)
            {
                return Err(Error::Unsupported);
            }
            if file.descriptor[0] & backing.descriptor[0] & 0x40 == 0
                && self
                    .applets
                    .iter()
                    .any(|app| app.holds_file_view(tree, file.content_index))
            {
                return Err(Error::Conflict);
            }
        } else {
            let dir = tree.directory(path).ok_or(Error::Conflict)?;
            if tree.is_directory_terminated(path) {
                return Err(Error::Unsupported);
            }
            if dir.descriptor[0] & 0x40 == 0
                && self
                    .applets
                    .iter()
                    .any(|app| app.holds_directory_view(tree, path))
            {
                return Err(Error::Conflict);
            }
        }
        self.set_terminated(path, fid)
    }

    fn set_terminated(&mut self, path: &[u8], fid: Option<u16>) -> Result<()> {
        let tree = self.file_tree();
        let (life_cycle, modified) = if let Some(fid) = fid {
            let index = tree.entry_index(path, fid).ok_or(Error::Conflict)?;
            let file = &mut self.files[index];
            (&mut file.life_cycle, &mut file.modified_status)
        } else {
            if path.is_empty() {
                return Err(Error::Unsupported);
            }
            let index = tree.directory_entry_index(path).ok_or(Error::Conflict)?;
            let dir = &mut self.directories[index];
            (&mut dir.life_cycle, &mut dir.modified_status)
        };
        if is_terminated(*life_cycle) {
            return Err(Error::Conflict);
        }
        *life_cycle = TERMINATED;
        *modified = true;
        Ok(())
    }

    /// Apply a committed lifecycle overlay after reconstructing the filesystem.
    pub fn restore_termination(&mut self, path: &[u8]) -> Result<()> {
        if self.directory(path).is_some_and(|dir| dir.path == path) {
            return self.set_terminated(path, None);
        }
        let (base, fid) = path.split_last_chunk::<2>().ok_or(Error::Encoding)?;
        let fid = u16::from_be_bytes(*fid);
        if is_environment_classes(base, fid)
            || self.children(base).is_none_or(|dir| dir.path != base)
        {
            return Err(Error::Conflict);
        }
        self.set_terminated(base, Some(fid))
    }

    pub fn modified_terminations(&self) -> impl Iterator<Item = Vec<u8>> + '_ {
        self.directories()
            .filter(|d| d.modified_status && d.is_terminated())
            .map(|d| d.path.clone())
            .chain(
                self.files
                    .iter()
                    .filter(|f| !f.entry_state.deleted && f.modified_status && f.is_terminated())
                    .map(|f| [f.aid.as_slice(), &f.fid.to_be_bytes()].concat()),
            )
    }
}
