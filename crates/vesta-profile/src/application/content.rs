//! Apply GlobalPlatform content management and record durable changes.
use super::*;

impl InstalledProfile {
    /// Canonical load/instance records in commit order since the last host sync.
    pub fn pending_gp_records(&self) -> &[Vec<u8>] {
        &self.pending_gp
    }

    /// Canonical load-record prefixes to remove before committing new records.
    pub fn removed_gp_records(&self) -> &[Vec<u8>] {
        &self.removed_gp
    }

    pub fn dynamic_load_size(&self, aid: &[u8]) -> Option<u32> {
        self.dynamic_loads.get(aid).map(|record| record.size)
    }

    pub(crate) fn remove_gp_record(&mut self, prefix: Vec<u8>) {
        if let Some(index) = self.pending_gp.iter().rposition(|r| r.starts_with(&prefix)) {
            self.pending_gp.remove(index);
        } else {
            self.removed_gp.push(prefix);
        }
    }

    // Each SD owns at most one D9 marker. All markers use short, definite lengths.
    fn restriction_marker(fields: &[u8]) -> Result<Option<(&[u8], u8)>> {
        if fields.first() != Some(&crate::security_domain::RESTRICT_DOMAIN_RECORD) {
            return Ok(None);
        }
        let [_, length, body @ ..] = fields else {
            return Err(Error::Encoding);
        };
        let (&bits, aid) = body.split_last().ok_or(Error::Encoding)?;
        if usize::from(*length) != body.len() || !(5..=16).contains(&aid.len()) || bits & 0x80 != 0
        {
            return Err(Error::Encoding);
        }
        Ok(Some((aid, bits)))
    }

    /// Net NVM charge when committing an online GP registry record.
    pub fn gp_record_size_change(&self, fields: &[u8]) -> Result<i32> {
        let length = i32::try_from(fields.len()).map_err(|_| Error::Limit)?;
        if let Some((aid, objects)) = Self::domain_record(fields)? {
            let previous = self
                .domain_objects
                .get(aid)
                .map_or(0, |v| 2 + aid.len() + v.len());
            let next = if objects.is_empty() { 0 } else { length };
            return Ok(next - i32::try_from(previous).map_err(|_| Error::Limit)?);
        }
        Ok(match Self::restriction_marker(fields)? {
            Some((aid, next)) => {
                length * (i32::from(next != 0) - i32::from(self.domain_restrictions(aid) != 0))
            }
            None => length,
        })
    }

    pub fn apply_gp_record(&mut self, fields: &[u8], transport: ApduTransport) -> Result<()> {
        self.apply_gp_record_with_clock(fields, transport, None)
    }

    /// Commit the two ordinary journal entries together. A failed constructor
    /// restores its own effects, leaving only the uncommitted load to discard.
    pub fn apply_gp_load_install(
        &mut self,
        load: &[u8],
        instance: &[u8],
        session: AppletSession<'_>,
    ) -> Result<()> {
        let mut load_fields = load;
        let mut load_body = required(&mut load_fields, 0xa1)?;
        let package = required(&mut load_body, 0x4f)?;
        let mut instance_fields = instance;
        let mut apps = required(&mut instance_fields, 0xa2)?;
        let mut fields = required(&mut apps, 0x30)?;
        if !apps.is_empty() || required(&mut fields, 0x4f)? != package {
            return Err(Error::Conflict);
        }
        self.apply_gp_record_with_session(load, session)?;
        if let Err(error) = self.apply_gp_record_with_session(instance, session) {
            self.packages.pop();
            self.dynamic_loads.remove(package);
            self.pending_gp.pop();
            return Err(error);
        }
        Ok(())
    }

    pub fn apply_gp_record_with_clock(
        &mut self,
        fields: &[u8],
        transport: ApduTransport,
        clock: Option<CardClock>,
    ) -> Result<()> {
        self.apply_gp_record_with_session(
            fields,
            AppletSession {
                clock,
                ..transport.into()
            },
        )
    }

    pub fn apply_gp_record_with_session(
        &mut self,
        fields: &[u8],
        session: AppletSession<'_>,
    ) -> Result<()> {
        if let Some((aid, objects)) = Self::domain_record(fields)? {
            let replace = self.domain_objects.contains_key(aid);
            self.restore_domain_objects(aid, objects)?;
            if replace {
                self.remove_gp_record(fields[..2 + aid.len()].into());
            }
            if !objects.is_empty() {
                self.pending_gp.push(fields.into());
            }
            return Ok(());
        }
        let marker = Self::restriction_marker(fields)?
            .map(|(aid, next)| (self.domain_restrictions(aid), next));
        self.manage_content(
            fields,
            crate::Installation {
                grants: None,
                parameter_dap: DapPolicy::ProfilePackage,
                session,
                entropy: self.entropy,
                mode: InstallMode::Live,
            },
        )?;
        if let Some((old, next)) = marker {
            if old != 0 {
                self.remove_gp_record(fields[..fields.len() - 1].to_vec());
            }
            if next == 0 {
                return Ok(());
            }
        }
        self.pending_gp.push(fields.into());
        Ok(())
    }

    pub(crate) fn install_registry_metadata<'a>(
        &self,
        mut data: &'a [u8],
    ) -> Result<(Option<&'a [u8]>, Option<u8>)> {
        let provider = if data.first() == Some(&0x5f) {
            let id = required(&mut data, 0x5f20)?;
            if id.is_empty() {
                return Err(Error::Encoding);
            }
            Some(id)
        } else {
            None
        };
        let channel = if data.is_empty() {
            None
        } else {
            let [parameter @ 0x41..=0x53] = required(&mut data, 0xcf)? else {
                return Err(Error::Encoding);
            };
            let channel = parameter & 0x1f;
            if !self.implicit_channel_available(channel) {
                return Err(Error::Conflict);
            }
            Some(channel)
        };
        if !data.is_empty() {
            return Err(Error::Encoding);
        }
        Ok((provider, channel))
    }

    fn restore_extradition(
        &mut self,
        kind: u16,
        record: &[u8],
        mut fields: &[u8],
        source: Option<&[u8]>,
    ) -> Result<()> {
        let id = required(&mut fields, 0x4f)?;
        let destination = required(&mut fields, 0x4f)?;
        let channel = if kind == u16::from(crate::security_domain::EXTRADITE_CHANNEL_RECORD) {
            let (None, Some(channel)) = self.install_registry_metadata(fields)? else {
                return Err(Error::Encoding);
            };
            Some(channel)
        } else if fields.is_empty() {
            None
        } else {
            return Err(Error::Encoding);
        };
        let file = kind == u16::from(crate::security_domain::EXTRADITE_LOAD_RECORD);
        let index = {
            let mut domains = self.security_domains();
            let issuer = domains.next().ok_or(Error::Conflict)?.aid;
            let target = domains
                .find(|domain| domain.aid == destination)
                .ok_or(Error::Conflict)?;
            let expected_owner = source.unwrap_or_else(|| target.parent.unwrap_or(issuer));
            if expected_owner == destination {
                return Err(Error::Conflict);
            }
            if file {
                if target.privileges[0] & 0x40 != 0 {
                    return Err(Error::Conflict);
                }
                self.packages.iter().position(|p| {
                    p.aid == id && p.security_domain.as_deref().unwrap_or(issuer) == expected_owner
                })
            } else {
                self.applets.iter().position(|app| {
                    app.aid() == id && app.security_domain().unwrap_or(issuer) == expected_owner
                })
            }
            .ok_or(Error::Conflict)?
        };
        if file {
            let package = &mut self.packages[index];
            package.security_domain = Some(destination.into());
            package.extraditions.push(record.into());
        } else {
            let account = self.domain_memory.java_grant(
                Some(destination),
                crate::security_domain::registry(&self.provisioning, &self.registry_states),
            )?;
            let next = AppletGrant::new(account);
            let app = &mut self.applets[index];
            let previous = app.grant.charged.get();
            app.grant.settle(LoadMemory::ZERO)?;
            if let Err(err) = next.settle(app.allocated_or_reserved_memory()) {
                app.grant.settle(previous)?;
                return Err(err);
            }
            app.grant = next;
            app.security_domain = Some(destination.into());
            self.record_instance_change(id, record, channel);
        }
        Ok(())
    }

    fn install_native_domain(
        &mut self,
        fields: &[u8],
        provider: Option<&[u8]>,
        pool: Option<crate::security_domain::LoadMemory>,
        created_in_scp11c: bool,
    ) -> Result<()> {
        let domain = crate::security_domain::SecurityDomain::parse(fields)?;
        let issuer = self.security_domains().next().ok_or(Error::Conflict)?;
        // The issuer owns the native implementation. A new domain starts without keys.
        if domain.package != issuer.package
            || domain.module != issuer.module
            || domain.parent != Some(issuer.aid)
            || !matches!(domain.life_cycle, 3 | 7)
            || !matches!(
                domain.privileges,
                [0x80 | 0x84] | [0x80 | 0x84, 0 | 0x80, 0]
            )
        {
            return Err(Error::Unsupported);
        }
        if domain.has_card_reset_privilege()
            && (domain.life_cycle != 7 || !self.can_grant_card_reset())
        {
            return Err(Error::Conflict);
        }
        let implicit_reset =
            domain.has_card_reset_privilege() && domain.implicit_parameter()?.is_none();
        if domain.aid == ARA_M_AID
            || self.has_aid(domain.aid)
            || self
                .security_domains()
                .any(|s| [s.aid, s.package].contains(&domain.aid))
            || self.rfm_instances().any(|r| r.aid == domain.aid)
            || self.applets.iter().any(|a| a.aid() == domain.aid)
            || self.load_files().any(|f| f.aid == domain.aid)
        {
            return Err(Error::Conflict);
        }
        let mut pe = fields;
        required(&mut pe, 0xa1)?;
        if !pe.is_empty() {
            return Err(Error::Encoding);
        }
        domain.for_each_supported_protocol(|_, _| ())?;
        let mut options = domain.instance_options;
        if options.first() == Some(&0xef) {
            required(&mut options, 0xef)?;
        }
        uicc_parameters(
            options,
            domain.aid,
            DapPolicy::Online(issuer.parameter_dap_key()?),
            true,
        )?;
        for tar in domain.ram_parameters()?.1 {
            for existing in self.security_domains() {
                if existing.ram_minimum(*tar)?.is_some() {
                    return Err(Error::Conflict);
                }
            }
            if self
                .rfm_instances()
                .any(|r| r.target_addresses().any(|t| t == *tar))
                || self
                    .applets
                    .iter()
                    .any(|a| a.toolkit_addresses().contains(tar))
            {
                return Err(Error::Conflict);
            }
        }
        // Runtime native objects share the PE registry and its lifecycle overrides.
        // Allocate from the high end, checking sparse provisioned identifiers too.
        let used: alloc::collections::BTreeSet<_> =
            self.provisioning.iter().map(|p| p.identification).collect();
        let identification = (0..=u16::MAX)
            .rev()
            .find(|id| !used.contains(id))
            .ok_or(Error::Limit)?;
        let elements: alloc::collections::BTreeSet<_> = self
            .provisioning
            .iter()
            .map(|p| p.element)
            .chain(self.ara_element)
            .collect();
        let element = (0..=u32::MAX)
            .rev()
            .find(|id| !elements.contains(id))
            .ok_or(Error::Limit)?;
        self.record_domain_grant(
            &domain,
            fields.len(),
            crate::domain_memory::DomainParameterMode::Install,
            pool,
        )?;
        self.dynamic_domains.insert(element, created_in_scp11c);
        self.provisioning.push(crate::ProvisioningRecord {
            scope: Vec::new(),
            tag: 0xa6,
            identification,
            element,
            mandated: true,
            encoded_fields: fields.into(),
            fields_offset: 0,
            assigned_ssd_privileges: None,
            assigned_sd_provider: provider.map(Vec::from),
        });
        if domain.has_card_reset_privilege() {
            self.transfer_reset_from_issuer(domain.aid, implicit_reset);
        }
        Ok(())
    }

    pub(crate) fn manage_content(
        &mut self,
        fields: &[u8],
        installation: crate::Installation<'_>,
    ) -> Result<()> {
        // Accept exactly one registry mutation. Validate the shape before running
        // an installer, so a trailing instance cannot invalidate a committed one.
        let mut tail = fields;
        let (kind, mut body) = crate::take(&mut tail)?;
        let mutation = &fields[..fields.len() - tail.len()];
        // GP records may carry registry metadata after the SAIP mutation.
        let domain_reset = kind == u16::from(crate::security_domain::SELECT_DOMAIN_RECORD)
            && take_reset_grant(&mut tail)?;
        if domain_reset && !self.can_grant_card_reset() {
            return Err(Error::Conflict);
        }
        let (provider, channel) = self.install_registry_metadata(tail)?;
        let created_in_scp11c =
            kind == u16::from(crate::security_domain::SCP11C_INSTALL_DOMAIN_RECORD);
        let install_domain =
            created_in_scp11c || kind == u16::from(crate::security_domain::INSTALL_DOMAIN_RECORD);
        let sd_with_provider =
            install_domain || kind == u16::from(crate::security_domain::SELECT_DOMAIN_RECORD);
        if provider.is_some() && !matches!(kind, 0xa1 | 0xa2) && !sd_with_provider
            || channel.is_some() && kind != 0xa2
        {
            return Err(Error::Encoding);
        }
        if install_domain || kind == u16::from(crate::security_domain::RESIZE_DOMAIN_GRANT_RECORD) {
            let available = installation
                .session
                .instance_memory
                .map(|n| {
                    n.saturating_add(self.domain_memory_reservation())
                        .checked_sub(self.applet_memory_charge())?
                        .checked_sub(crate::security_domain::LoadMemory {
                            nonvolatile: self.file_tree().file_growth(),
                            volatile: 0,
                        })
                })
                .transpose()?;
            return if install_domain {
                self.install_native_domain(body, provider, available, created_in_scp11c)
            } else {
                self.resize_domain_grant(body, available)
            };
        }
        if kind == u16::from(crate::security_domain::CUMULATIVE_DOMAIN_RECORD) {
            return self.remove_hierarchy_domain(body);
        }
        if kind == u16::from(crate::security_domain::CUMULATIVE_LOAD_RECORD) {
            return self.retire_hierarchy_load(body, false);
        }
        if kind == u16::from(crate::security_domain::ROLLBACK_DOMAIN_RECORD) {
            return self.remove_pending_domain(body);
        }
        if kind == u16::from(crate::security_domain::DELETE_DOMAIN_RECORD) {
            return self.remove_native_domain(body);
        }
        if kind == u16::from(crate::security_domain::SELECT_DOMAIN_RECORD) {
            let index = self
                .provisioning
                .iter()
                .position(|record| {
                    record.tag == 0xa6
                        && crate::security_domain::SecurityDomain::parse(&record.encoded_fields)
                            .is_ok_and(|sd| sd.aid == body)
                })
                .ok_or(Error::Conflict)?;
            let existing = &self.provisioning[index];
            let inherited =
                crate::security_domain::SecurityDomain::parse(&existing.encoded_fields)?.provider;
            if provider
                .zip(existing.assigned_sd_provider.as_deref().or(inherited))
                .is_some_and(|(new, old)| new != old)
            {
                return Err(Error::Conflict);
            }
            self.update_domain_state(body, crate::security_domain::SELECT_DOMAIN_RECORD)?;
            if domain_reset {
                self.set_domain_reset(body, true);
                self.transfer_reset_from_issuer(body, true);
            }
            if let Some(provider) = provider {
                self.provisioning[index].assigned_sd_provider = Some(provider.into());
            }
            return Ok(());
        }
        if kind == u16::from(crate::security_domain::IMPLICIT_CHANNEL_RECORD) {
            let (&channel, aid) = body.split_first().ok_or(Error::Encoding)?;
            if aid.is_empty() && !installation.mode.is_live() {
                if !(1..=19).contains(&channel) || !self.implicit_channel_available(channel) {
                    return Err(Error::Conflict);
                }
                let issuer = self
                    .security_domains()
                    .next()
                    .ok_or(Error::Conflict)?
                    .aid
                    .to_vec();
                self.implicit_apps.channels.insert(channel, issuer);
                return Ok(());
            }
            if !(1..=19).contains(&channel) || !(5..=16).contains(&aid.len()) {
                return Err(Error::Encoding);
            }
            if !self.implicit_channel_available(channel)
                || !(self.applets.iter().any(|app| app.aid() == aid)
                    || self.security_domains().any(|domain| domain.aid == aid)
                    || self.native_application_state(aid).is_some())
            {
                return Err(Error::Conflict);
            }
            if self.rfm_instances().any(|rfm| rfm.aid == aid) {
                return self.record_rfm_change(aid, fields, Some(channel), None);
            }
            self.record_instance_change(aid, fields, Some(channel));
            return Ok(());
        }
        if kind == u16::from(crate::security_domain::EXTRADITE_RFM_RECORD) {
            return self.restore_rfm_transfer(body, fields);
        }
        if kind == u16::from(crate::security_domain::RESTRICT_OPEN_RECORD) {
            let [bits] = body else {
                return Err(Error::Encoding);
            };
            if *bits == 0 || bits & 0x80 != 0 || bits & self.open_restrictions() != 0 {
                return Err(Error::Conflict);
            }
            self.additional_open_restrictions |= bits;
            return Ok(());
        }
        if let Some((aid, bits)) = Self::restriction_marker(fields)? {
            if self.domain_restrictions(aid) == bits
                || !self.security_domains().any(|d| d.aid == aid)
            {
                return Err(Error::Conflict);
            }
            if bits == 0 {
                self.domain_restrictions.remove(aid);
            } else {
                self.domain_restrictions.insert(aid.into(), bits);
            }
            return Ok(());
        }
        let from_record = kind == u16::from(crate::security_domain::EXTRADITE_FROM_RECORD);
        let (operation, transfer, source) = if from_record {
            let source = required(&mut body, 0x4f)?;
            let (nested, transfer) = crate::take(&mut body)?;
            if !body.is_empty() {
                return Err(Error::Encoding);
            }
            (nested, transfer, Some(source))
        } else {
            (kind, body, None)
        };
        if matches!(
            u8::try_from(operation),
            Ok(crate::security_domain::EXTRADITE_APPLET_RECORD
                | crate::security_domain::EXTRADITE_LOAD_RECORD
                | crate::security_domain::EXTRADITE_CHANNEL_RECORD)
        ) {
            self.restore_extradition(operation, fields, transfer, source)?;
            return Ok(());
        }
        if from_record {
            return Err(Error::Encoding);
        }
        if kind == u16::from(crate::security_domain::MAKE_SELECTABLE_RECORD) {
            let aid = required(&mut body, 0x4f)?;
            let reset = take_reset_grant(&mut body)?;
            if reset && !self.can_grant_card_reset() {
                return Err(Error::Conflict);
            }
            let (provider, channel) = self.install_registry_metadata(body)?;
            if !reset && provider.is_none() && channel.is_none() {
                return Err(Error::Encoding);
            }
            let app = self
                .applets
                .iter_mut()
                .find(|app| app.aid() == aid)
                .ok_or(Error::Conflict)?;
            // The snapshot restored after replay holds the latest lifecycle.
            if installation.mode.is_live() && !app.make_selectable() {
                return Err(Error::Conflict);
            }
            if let Some(provider) = provider {
                app.provider = Some(provider.into());
            }
            if reset {
                app.card_reset = true;
                self.transfer_reset_from_issuer(aid, channel.is_none());
            }
            self.record_instance_change(aid, fields, channel);
            return Ok(());
        }
        if let Ok(
            operation @ (crate::security_domain::PERSONALIZE_RECORD
            | crate::security_domain::LOCK_RECORD),
        ) = u8::try_from(kind)
        {
            return self.update_domain_state(body, operation);
        }
        let aid = match kind {
            0xa1 => required(&mut body, 0x4f)?,
            0xa2 => gp_instance_aid(body)?,
            _ => return Err(Error::Unsupported),
        };
        if aid == ARA_M_AID
            || self.has_aid(aid)
            || self.rfm_instances().any(|instance| instance.aid == aid)
            || self.security_domains().any(|sd| sd.aid == aid)
            || self.packages.iter().any(|package| package.aid == aid)
            || self.applets.iter().any(|app| app.aid() == aid)
        {
            return Err(Error::Conflict);
        }
        let load_record = if kind == 0xa1 {
            Some(crate::DynamicLoad {
                size: u32::try_from(fields.len()).map_err(|_| Error::Limit)?,
                prefix: mutation[..mutation.len() - body.len()].into(),
                provider: provider.map(Vec::from),
            })
        } else {
            None
        };
        // Only live GP INSTALL commands require parameter verification. Restoring
        // a committed record never enters its constructor or grants new rights.
        let parameter_dap = if kind == 0xa2 && installation.mode.is_live() {
            let mno = self.provisioning.iter().find(|p| p.tag == 0xa6);
            let key = mno
                .map(|p| {
                    crate::security_domain::SecurityDomain::parse(&p.encoded_fields)?
                        .parameter_dap_key()
                })
                .transpose()?
                .flatten();
            DapPolicy::Online(key)
        } else {
            DapPolicy::ProfilePackage
        };
        let installation = crate::Installation {
            parameter_dap,
            grants: Some(&self.domain_memory),
            ..installation
        };
        let storage = crate::AppletFiles::new(
            &mut self.files,
            &mut self.directories,
            &self.provisioning,
            self.iccid,
        );
        let previous_history = installation
            .session
            .cold_atr_history
            .map(|history| (history, history.borrow().clone()));
        storage
            .installing(&mut self.applets, |files, peers| {
                install(
                    mutation,
                    true,
                    installation.with_files(files),
                    crate::security_domain::registry(&self.provisioning, &self.registry_states),
                    &mut self.packages,
                    peers,
                    None,
                )
            })
            .inspect_err(|_| {
                if let Some((history, previous)) = previous_history {
                    history.replace(previous);
                }
            })?;
        if let Some(record) = load_record {
            self.dynamic_loads.insert(aid.into(), record);
        } else {
            Applet::finish_registry(&mut self.applets);
            let applet = self.applets.last_mut().ok_or(Error::Encoding)?;
            applet.provider = provider.map(Vec::from);
            if installation.mode.is_live() {
                applet.dirty.set(true);
            }
            if applet.card_reset {
                self.transfer_reset_from_issuer(aid, channel.is_none());
            }
            self.record_instance_change(aid, fields, channel);
        }
        Ok(())
    }
}
