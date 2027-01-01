//! Persist EF overlays and reconstruct file layout before applying content.
use super::{
    fields::{EncodeField, Field},
    layout,
    records::Record,
    schema,
};
use crate::storage::access::profiles as profile_records;
use crate::storage::{fields, OptionalRecord, Store};
use crate::{aka, Error};
use vesta_card::CardProfile;
use vesta_profile::InstalledProfile;

pub(super) fn save(db: &Store, p: &CardProfile) -> Result<(), Error> {
    let iccid = p.wire_iccid();
    let snapshot = p.image.structure_snapshot();
    if snapshot.is_some() || p.image.modified_files().next().is_some() {
        aka::bcmcs::prune_records(db, &iccid, &p.image)?;
    }
    if let Some(snapshot) = snapshot {
        schema::execute_one(
            db,
            profile_records::SAVE_PROFILE_FILE_STRUCTURE,
            fields![iccid.as_slice(), snapshot],
        )?;
        // A new entry may have the same path as a deleted EF. Its predecessor's
        // bytes, size (via cascade) and lifecycle must disappear in this transaction.
        let contents = db.request(profile_records::REMOVE_PROFILE_FILES);
        let statuses = db.request(profile_records::REMOVE_PROFILE_FILE_STATUS);
        let terminations = db.request(profile_records::REMOVE_PROFILE_TERMINATED_ENTRIES);
        for (parent, fid) in p.image.structural_invalidations() {
            contents.execute(fields![iccid.as_slice(), parent, fid])?;
            statuses.execute(fields![iccid.as_slice(), parent, fid])?;
            let path = [parent, &fid.to_be_bytes()].concat();
            terminations.execute(fields![iccid.as_slice(), path])?;
        }
        for path in p.image.structural_directory_invalidations() {
            terminations.execute(fields![iccid.as_slice(), path])?;
        }
    }
    for path in p.image.modified_terminations() {
        schema::execute_one(
            db,
            profile_records::INSERT_PROFILE_TERMINATED_ENTRIES,
            fields![iccid.as_slice(), path],
        )?;
    }
    for (parent, fid, content) in p.image.modified_files() {
        schema::expect_one(db.execute(
            profile_records::SAVE_PROFILE_FILES,
            fields![iccid.as_slice(), parent, fid, content],
        )?)?;
    }
    for (parent, fid, size) in p.image.resized_files() {
        schema::execute_one(
            db,
            profile_records::SAVE_PROFILE_FILE_SIZES,
            fields![iccid.as_slice(), parent, fid, size],
        )?;
    }
    for (parent, fid, limits) in p.image.modified_ber_limits() {
        schema::execute_one(
            db,
            profile_records::SAVE_PROFILE_BER_LIMITS,
            fields![
                iccid.as_slice(),
                parent,
                fid,
                limits.reserved,
                limits.maximum
            ],
        )?;
    }
    for (parent, fid, active) in p.image.modified_statuses() {
        schema::execute_one(
            db,
            profile_records::SAVE_PROFILE_FILE_STATUS,
            fields![iccid.as_slice(), parent, fid, active],
        )?;
    }
    Ok(())
}

fn file_key(file: &Record) -> [(&'static str, &Field); 3] {
    [
        ("iccid", &file["iccid"]),
        ("parent", &file["parent"]),
        ("fid", &file["fid"]),
    ]
}

fn stored_content(db: &Store, file: &Record) -> Result<Vec<u8>, Error> {
    let mut stored = db
        .matching(&layout::PROFILE_FILES, &file_key(file))?
        .pop()
        .ok_or("missing stored EF content")?;
    stored["content"].take_blob()
}

#[derive(Clone)]
pub(super) struct FileLayout {
    structure: Option<Vec<u8>>,
    sizes: Vec<(Vec<u8>, u16, usize)>,
    ber: Vec<vesta_profile::ber_file::StoredFile>,
}

impl FileLayout {
    pub(super) fn apply(&self, image: &mut InstalledProfile) -> Result<(), Error> {
        image
            .restore_file_layout(self.structure.as_deref(), &self.sizes, self.ber.clone())
            .map_err(|e| format!("invalid stored EF size or file structure: {e:?}").into())
    }
}

pub(super) fn read_layout(db: &Store, iccid: &[u8; 10]) -> Result<FileLayout, Error> {
    let owner = iccid.field()?;
    let by_profile = [("iccid", &owner)];
    let mut sizes = Vec::new();
    for file in db.matching(&layout::PROFILE_FILE_SIZES, &by_profile)? {
        let size = file.get("size")?;
        if stored_content(db, &file)?.len() != size {
            return Err("inconsistent resized EF content".into());
        }
        sizes.push((file.get("parent")?, file.get("fid")?, size));
    }
    let structure: Option<Vec<u8>> = db
        .request(profile_records::PROFILE_FILE_STRUCTURE_SNAPSHOT)
        .query_row([iccid.as_slice()], |row| row.get(0))
        .optional()?;
    let mut ber = Vec::new();
    for file in db.matching(&layout::PROFILE_BER_LIMITS, &by_profile)? {
        ber.push(vesta_profile::ber_file::StoredFile {
            parent: file.get("parent")?,
            fid: file.get("fid")?,
            limits: vesta_profile::ber_file::Limits {
                reserved: file.get("reserved")?,
                maximum: file.get("maximum")?,
            },
            data: stored_content(db, &file)?,
        });
    }
    Ok(FileLayout {
        structure,
        sizes,
        ber,
    })
}

pub(super) enum FileChange {
    Contents(Vec<u8>, u16, zeroize::Zeroizing<Vec<u8>>),
    Active(Vec<u8>, u16, bool),
    Terminated(Vec<u8>),
}

impl FileChange {
    pub(super) fn apply(&self, image: &mut InstalledProfile) -> Result<(), Error> {
        match self {
            Self::Contents(parent, fid, content) => {
                image.restore_content(parent, *fid, content.to_vec())
            }
            Self::Active(parent, fid, active) => image.restore_active(parent, *fid, *active),
            Self::Terminated(path) => image.restore_termination(path),
        }
        .map_err(|e| format!("invalid stored EF overlay: {e:?}").into())
    }
}

pub(super) fn read_changes(db: &Store, iccid: &[u8; 10]) -> Result<Vec<FileChange>, Error> {
    let mut changes = Vec::new();
    let owner = iccid.field()?;
    let by_profile = [("iccid", &owner)];
    for mut file in db.matching(&layout::PROFILE_FILES, &by_profile)? {
        if !db
            .matching(&layout::PROFILE_BER_LIMITS, &file_key(&file))?
            .is_empty()
        {
            continue;
        }
        let content = file["content"].take_blob()?;
        let parent = file["parent"].as_blob()?;
        let fid = file.get("fid")?;
        if vesta_profile::is_environment_classes(parent, fid) {
            return Err("stored Profile overrides platform environment classes".into());
        }
        changes.push(FileChange::Contents(parent.to_vec(), fid, content.into()));
    }
    for file in db.matching(&layout::PROFILE_FILE_STATUS, &by_profile)? {
        let parent = file["parent"].as_blob()?;
        let fid = file.get("fid")?;
        if vesta_profile::is_environment_classes(parent, fid) {
            return Err("stored Profile overrides platform environment classes".into());
        }
        changes.push(FileChange::Active(
            parent.to_vec(),
            fid,
            file.get("active")?,
        ));
    }
    for file in db.matching(&layout::PROFILE_TERMINATED_ENTRIES, &by_profile)? {
        changes.push(FileChange::Terminated(file.get("path")?));
    }
    Ok(changes)
}
