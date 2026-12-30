//! Run applets against the selected Profile and account for their changes.
use super::*;

impl Card {
    pub(super) fn process_applet(
        &mut self,
        slot: usize,
        channel: usize,
        raw: &[u8],
        channels: &[Option<usize>],
        rsp: &mut impl CardBackend,
    ) -> Result<vesta_profile::AppletResponse> {
        self.with_applet_security(channel, channels, rsp, |apps, session| {
            apps.get(slot)
                .ok_or(Sw::CONDITIONS)?
                .process_with_transport(raw, false, session)
                .map_err(Sw)
        })
    }

    pub(super) fn with_applets<T>(
        &mut self,
        channels: &[Option<usize>],
        callback: impl FnOnce(&[Applet], AppletSession<'_>) -> Result<T>,
    ) -> Result<T> {
        let index = self
            .profiles
            .active_index(self.port.number)
            .ok_or(Sw::CONDITIONS)?;
        self.with_profile_session(index, channels, None, |image, session| {
            let (apps, storage) = image.applet_files();
            callback(
                apps,
                AppletSession {
                    writable_files: Some(&storage),
                    ..session
                },
            )
        })
    }

    pub(super) fn with_profile_session<T>(
        &mut self,
        index: usize,
        channels: &[Option<usize>],
        on_success: Option<FileQuota>,
        callback: impl FnOnce(&mut InstalledProfile, AppletSession<'_>) -> Result<T>,
    ) -> Result<T> {
        let factory_fids = self.factory_fids();
        let (profile, pins, before, after) = self.profiles.with_peers(index);
        let other_rmi_ids = || {
            let mut ids = Vec::new();
            for app in before.iter().chain(after).flat_map(|p| &p.image.applets) {
                app.append_remote_ids(&mut ids);
            }
            ids
        };
        let selections = crate::files::TerminalSelection::capture(
            self.port.channels.file_contexts(),
            profile.image.file_tree(),
        );
        let quota = FileQuota::new(profile, 0, self.free_nvm_bytes)?;
        // A callback may commit file changes even if registry deletion later fails.
        // Only spend space that is available in either outcome.
        let limit = on_success
            .as_ref()
            .map_or(quota.limit(), |q| q.limit().min(quota.limit()));
        let control = files::FileControlState {
            factory_fids,
            env_conditions: self.env_classes.as_ref().map_or(0, |env| env.conditions),
            pins: Some(pins),
            channels: Some(&self.port.channels),
            busy_ecat_aid: self
                .port
                .busy_ecat_aid(self.ecat_endpoint.as_ref(), profile),
            released_channel: None,
            file_growth_limit: limit,
        };
        let ram_pool = self
            .free_ram_bytes
            .saturating_add(profile.image.profile_memory_charge().volatile);
        let instance_memory = Some(
            vesta_profile::security_domain::LoadMemory {
                nonvolatile: on_success.as_ref().map_or(quota.combined_limit(), |q| {
                    q.combined_limit().min(quota.combined_limit())
                }),
                volatile: ram_pool,
            }
            .checked_sub(profile.image.domain_memory_reservation())
            .and_then(|pool| pool.checked_sub(profile.image.ara_master_charge()))
            .map_err(|_| Sw(0x6a84))?,
        );
        let result = callback(
            &mut profile.image,
            AppletSession {
                gp_channel: None,
                t0_tpdu: false,
                cold_atr_history: Some(&self.cold_atr_history),
                uicc_command_array: Some(&self.uicc_command_array),
                other_profile_rmi_ids: Some(&other_rmi_ids),
                instance_memory,
                file_growth_limit: Some(limit),
                files: None,
                writable_files: None,
                file_control: Some(&control),
                terminal_profile: &self.port.terminal_profile,
                terminal_capability: self.port.capability_value(),
                location_pending: self.port.location.is_some(),
                poll_interval: self.port.polling.active_seconds,
                clock: self.port.clock,
                transport: self.transport,
                basic_channel_applet: self.port.channels[0].as_ref().and_then(|ch| ch.applet),
                other_channels: channels,
            },
        );
        crate::files::TerminalSelection::reconcile(
            selections,
            self.port.channels.file_contexts_mut(),
            profile.image.file_tree(),
        );
        profile
            .details
            .application_history
            .retain_existing(&profile.image);
        let settled = if result.is_ok() {
            on_success.unwrap_or(quota)
        } else {
            quota
        };
        self.free_ram_bytes =
            ram_pool.saturating_sub(profile.image.profile_memory_charge().volatile);
        settled.settle(profile, &mut self.free_nvm_bytes);
        // A callback may delete an ADF through FileView, even if a later
        // operation fails. Check the final state after any VM rollback.
        self.reconcile_ecat_endpoint();
        result
    }

    pub(super) fn other_applet_channels(&self, assigned: usize) -> [Option<usize>; 20] {
        core::array::from_fn(|i| {
            self.port.channels[i]
                .as_ref()
                .filter(|_| i != assigned)
                .and_then(|ch| ch.applet)
        })
    }

    pub(super) fn deselect_applet(&mut self, index: Option<usize>, origin: usize, assigned: usize) {
        let Some(index) = index else { return };
        let channels = self.other_applet_channels(assigned);
        let _ = self.with_applets(&channels, |apps, session| {
            Applet::deselect_from(apps, index, origin as u8, assigned as u8, session, false);
            Ok(())
        });
    }
}
