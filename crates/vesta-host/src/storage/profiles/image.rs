//! Immutable reopen inputs for a disabled Profile. The initial validation and
//! later materialization use the same file, journal and VM recovery sequence.
use super::super::{applets, files, Store};
use crate::runtime::platform_entropy;
use crate::storage::access::registry as registry_records;
use crate::Error;
use std::sync::{Arc, Weak};
use vesta_profile::{ApduTransport, AppletSession, CardClock, InstalledProfile, ProfileSource};
use zeroize::Zeroizing;

// A change to EF.ICCID should only make the surrounding part of the UPP
// private. Each position weakly references the previous package's bytes.
const PART_BYTES: usize = 1024;
type Part = Zeroizing<Vec<u8>>;

#[derive(Default)]
pub(super) struct PackagePool(Vec<Weak<Part>>);

pub(super) struct Package {
    parts: Vec<Arc<Part>>,
    length: usize,
}

impl PackagePool {
    pub(super) fn capture(&mut self, source: &mut impl ProfileSource) -> Result<Package, Error> {
        let length = source.package_len();
        let count = length.div_ceil(PART_BYTES);
        self.0.resize_with(count, Weak::new);
        let mut parts = Vec::with_capacity(count);
        for (slot, start) in self.0.iter_mut().zip((0..length).step_by(PART_BYTES)) {
            let mut bytes = Zeroizing::new(vec![0; PART_BYTES.min(length - start)]);
            source
                .read_exact_at(start, &mut bytes)
                .map_err(|_| "invalid stored profile: Encoding")?;
            let shared = slot
                .upgrade()
                .filter(|part| part.as_slice() == bytes.as_slice());
            parts.push(shared.unwrap_or_else(|| {
                let part = Arc::new(bytes);
                *slot = Arc::downgrade(&part);
                part
            }));
        }
        Ok(Package { parts, length })
    }
}

impl ProfileSource for Package {
    fn package_len(&self) -> usize {
        self.length
    }

    fn read_exact_at(
        &mut self,
        mut start: usize,
        mut out: &mut [u8],
    ) -> Result<(), vesta_profile::Error> {
        if start
            .checked_add(out.len())
            .is_none_or(|end| end > self.length)
        {
            return Err(vesta_profile::Error::Encoding);
        }
        while !out.is_empty() {
            let part = &self.parts[start / PART_BYTES][start % PART_BYTES..];
            let count = part.len().min(out.len());
            out[..count].copy_from_slice(&part[..count]);
            out = &mut out[count..];
            start += count;
        }
        Ok(())
    }
}

pub(super) fn link(
    source: &mut dyn ProfileSource,
    transport: ApduTransport,
    clock: Option<CardClock>,
) -> Result<InstalledProfile, Error> {
    vesta_profile::relink_profile_stream(
        source,
        AppletSession {
            clock,
            ..transport.into()
        },
        platform_entropy,
    )
    .map_err(|e| format!("invalid stored profile: {e:?}").into())
}

pub(super) struct Overlays {
    layout: files::FileLayout,
    files: Vec<files::FileChange>,
    allocations: Vec<(Vec<u8>, u32)>,
    ara_size: Option<usize>,
    has_ara_master: bool,
}

impl Overlays {
    pub(super) fn read(
        db: &Store,
        iccid: &[u8; 10],
        ara: Option<&vesta_profile::ara::RuleSet>,
    ) -> Result<Self, Error> {
        let allocations = db
            .request(registry_records::READ_DOMAIN_KEY_ALLOCATIONS)
            .query_map([iccid.as_slice()], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<_, _>>()?;
        Ok(Self {
            layout: files::read_layout(db, iccid)?,
            files: files::read_changes(db, iccid)?,
            allocations,
            ara_size: ara.map(|rules| rules.master().len()),
            has_ara_master: ara.is_some_and(|rules| rules.has_master()),
        })
    }

    pub(super) fn apply(
        &self,
        mut image: InstalledProfile,
        restore_vm: impl FnOnce(InstalledProfile) -> Result<InstalledProfile, Error>,
    ) -> Result<InstalledProfile, Error> {
        self.layout.apply(&mut image)?;
        image
            .defer_ara_memory_restore()
            .map_err(|_| "invalid stored ARA-M grant")?;
        image = restore_vm(image)?;
        for change in &self.files {
            change.apply(&mut image)?;
        }
        for (aid, bytes) in &self.allocations {
            image
                .restore_domain_key_allocation(aid, *bytes)
                .map_err(|_| "invalid persisted security domain key allocation")?;
        }
        if image.ara.take().is_some() && !self.has_ara_master {
            return Err("missing stored ARA-M policy".into());
        }
        if let Some(size) = self.ara_size {
            image
                .set_ara_master_size(size)
                .map_err(|_| "stored ARA-M exceeds its instance quota")?;
        }
        image.clear_modified();
        image.clear_modified_package_fields();
        for applet in &image.applets {
            applet.clear_modified();
        }
        Ok(image)
    }
}

pub(super) struct DormantImage {
    pub package: Package,
    pub transport: ApduTransport,
    pub clock: Option<CardClock>,
    pub overlays: Overlays,
    pub journal: Vec<Vec<u8>>,
    pub snapshots: applets::Snapshots,
}

impl DormantImage {
    fn restore(&self, image: InstalledProfile) -> Result<InstalledProfile, Error> {
        self.overlays.apply(image, |image| {
            self.snapshots.restore(image, self.transport, &self.journal)
        })
    }

    pub(super) fn validate(
        mut self,
        linked: InstalledProfile,
    ) -> Result<(InstalledProfile, vesta_profile::ReloadProfile), Error> {
        let validated = self.restore(linked)?;
        // Both passes use the same immutable inputs. Relinking uses no host
        // I/O or installer callbacks.
        let reload = Box::new(move || {
            let image = link(&mut self.package, self.transport, self.clock)
                .and_then(|image| self.restore(image))
                .expect("previously validated Profile recovery inputs");
            Box::new(image)
        });
        Ok((validated, reload))
    }
}
