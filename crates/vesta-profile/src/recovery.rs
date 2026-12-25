//! Rebuild an installed Profile from its UPP, GP journal and VM snapshots.
use crate::{
    application, interpret_profile, parameter_dap, ApduTransport, AppletSession, EntropySource,
    Error, InstallMode, Installation, InstalledProfile, Interpreter, MenuTitle, Result,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

/// Relink the original UPP from trusted, complete applet and package
/// snapshots. Skipping installation preserves secrets generated at install time.
pub fn restore_with_entropy(
    der: &[u8],
    transport: ApduTransport,
    entropy: EntropySource,
    instances: &BTreeMap<Vec<u8>, Vec<u8>>,
    packages: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<InstalledProfile> {
    restore_with_gp_records(der, transport, entropy, instances, packages, &[])
}

/// Relink committed content-management operations before applying the complete
/// instance snapshots. The card must never replay an installer's side effects.
pub fn restore_with_gp_records(
    der: &[u8],
    transport: ApduTransport,
    entropy: EntropySource,
    instances: &BTreeMap<Vec<u8>, Vec<u8>>,
    packages: &BTreeMap<Vec<u8>, Vec<u8>>,
    records: &[Vec<u8>],
) -> Result<InstalledProfile> {
    relink_profile(der, transport.into(), entropy)?
        .restore_applet_state(transport, instances, packages, records)
}

/// Validate and link the UPP without executing applet installers. Apply persisted
/// file changes before replaying GP records and restoring complete VM snapshots.
pub fn relink_profile(
    mut der: &[u8],
    session: AppletSession<'_>,
    entropy: EntropySource,
) -> Result<InstalledProfile> {
    relink_package(&mut der, session, entropy)
}

pub(super) fn relink_package(
    package: &mut dyn crate::stream::Elements,
    session: AppletSession<'_>,
    entropy: EntropySource,
) -> Result<InstalledProfile> {
    interpret_profile(
        package,
        Installation {
            grants: None,
            parameter_dap: parameter_dap::Policy::ProfilePackage,
            session,
            entropy: Some(entropy),
            mode: InstallMode::RelinkProfile,
        },
        &mut Interpreter::new(&mut |_| {}),
    )
}

impl InstalledProfile {
    /// Replay the GP registry against the recovered filesystem and load the VM snapshots.
    pub fn restore_applet_state(
        self,
        transport: ApduTransport,
        instances: &BTreeMap<Vec<u8>, Vec<u8>>,
        packages: &BTreeMap<Vec<u8>, Vec<u8>>,
        records: &[Vec<u8>],
    ) -> Result<Self> {
        self.restore_applet_state_from(transport, instances, packages, records, |_, v| Ok(v))
    }

    /// Restore from an AID index. Read one instance or package snapshot at a
    /// time, after applying committed GP records in order. The source must
    /// stay stable throughout recovery.
    pub fn restore_applet_state_from<'a, T: 'a, V: AsRef<[u8]>>(
        mut self,
        transport: ApduTransport,
        instances: &'a BTreeMap<Vec<u8>, T>,
        packages: &'a BTreeMap<Vec<u8>, T>,
        records: &[Vec<u8>],
        mut read: impl FnMut(&[u8], &'a T) -> Result<V>,
    ) -> Result<Self> {
        let installation = Installation {
            grants: None,
            parameter_dap: parameter_dap::Policy::ProfilePackage,
            session: transport.into(),
            entropy: self.entropy,
            mode: InstallMode::ReplayRecord,
        };
        log::debug!(
            "Restore profile ICCID={:02X?} records={} instance_snapshots={} package_snapshots={}",
            self.iccid,
            records.len(),
            instances.len(),
            packages.len()
        );
        for record in records {
            log::trace!("Restore GP record={record:02X?}");
            if let Some(aid) = Self::deleted_profile_instance(record)? {
                self.replay_profile_instance_deletion(aid)?;
            } else if record == &application::DELETE_ARA_MASTER {
                self.replay_ara_master_deletion()?;
            } else if let Some(aid) = Self::deleted_profile_rfm(record)? {
                self.replay_profile_rfm_deletion(aid)?;
            } else if let Some(aid) = Self::deleted_profile_load(record)? {
                self.replay_profile_load_deletion(aid)?;
            } else if let Some((aid, fields)) = Self::domain_record(record)? {
                if fields.is_empty() || self.domain_objects.contains_key(aid) {
                    return Err(Error::Conflict);
                }
                self.restore_domain_objects(aid, fields)?;
            } else {
                self.manage_content(record, installation)?;
            }
        }
        for aid in packages.keys() {
            self.restore_dormant_package(aid)?;
        }
        if self.applets.len() != instances.len() {
            return Err(Error::Encoding);
        }
        let mut occupied = [false; 256];
        let mut suci_owners = BTreeSet::new();
        for applet in &mut self.applets {
            let bytes = read(
                applet.aid(),
                instances.get(applet.aid()).ok_or(Error::Encoding)?,
            )?;
            let fields = bytes.as_ref();
            log::trace!(
                "Restore applet AID={:02X?} snapshot={fields:02X?}",
                applet.aid()
            );
            applet.restore_registry_fields(fields, applet.installed_online(), &mut occupied)?;
            applet.validate_suci_owners(&mut suci_owners)?;
        }
        // EF.SUME can have been rewritten since installation; its formatting
        // remains independently recoverable. Item allocations alone must fit.
        if !self.menu_fits_title(&MenuTitle::default()) {
            return Err(Error::Encoding);
        }
        // Instance views need their canonical package heap even if the package
        // declares no static fields and all library references have been cleared.
        if self
            .applets
            .iter()
            .any(|a| a.has_package_views() && !packages.contains_key(a.package_aid()))
        {
            return Err(Error::Encoding);
        }
        // Resolve persistent library fields only after their owners' heaps.
        for library in [false, true] {
            for package in &self.packages {
                if package.exports().scalar_fields.is_some() == library {
                    if let Some(entry) = packages.get(&package.aid) {
                        let bytes = read(&package.aid, entry)?;
                        let fields = bytes.as_ref();
                        log::trace!(
                            "Restore package AID={:02X?} snapshot={fields:02X?}",
                            package.aid
                        );
                        self.restore_package_fields(&package.aid, fields)?;
                    }
                }
            }
        }
        if self
            .packages
            .iter()
            .filter(|p| p.has_static_image())
            .count()
            != packages.len()
        {
            return Err(Error::Encoding);
        }
        Ok(self)
    }
}
