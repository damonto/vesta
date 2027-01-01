use super::{
    notifications::{management_notification, save_subscriptions, store_notification},
    stage::Package,
    Session,
};
use crate::storage::access::profiles as profile_records;
use crate::storage::fields;
use crate::{
    backend::Backend,
    der::wrap,
    download::{Metadata, Reason},
    identity::{crypto, Identity},
    storage::schema::execute_one,
};
use vesta_card::{CardProfile, DownloadTerminal, Result, Sw};
use vesta_rsp::provisioning::{
    append_pe_status, failure_outcome, installation_result, interpreter_failure,
    interpreter_response, DeviceCapabilities,
};

impl Backend<'_> {
    pub(super) fn failure(
        &mut self,
        iccid: Option<[u8; 10]>,
        command: u32,
        reason: Reason,
    ) -> Result<Vec<u8>> {
        log::debug!("Installation failed command={command} reason={reason:?} iccid={iccid:02X?}");
        let seq = self.next_sequence()?;
        self.record_installation(seq, iccid, failure_outcome(command, reason))
    }

    fn record_installation(
        &mut self,
        seq: u64,
        iccid: Option<[u8; 10]>,
        outcome: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let (meta, pir) = installation_result(
            seq,
            iccid,
            &self.session.server_address,
            &self.session.tx,
            self.session.profile_server().ok_or(Sw::CONDITIONS)?.oid(),
            &outcome,
        );
        // A signing failure after reserving a sequence number must abort the host transaction.
        let sig = self
            .session
            .signer()?
            .sign(&pir)
            .map_err(|_| self.tx.card_error("could not sign installation result"))?;
        let result = wrap(0xbf37, &[pir, sig].concat());
        self.tx
            .card_result(store_notification(&self.tx, seq, 128, &meta, &result))?;
        log::debug!(
            "Installation notification staged port={} transaction={:02X?} seq={seq} iccid={iccid:02X?} outcome={outcome:02X?}",
            self.port,
            self.session.tx,
        );
        *self.session = Session::default();
        Ok(result)
    }

    #[cfg(test)]
    pub(super) fn finish(
        &mut self,
        id: &Identity,
        aid: [u8; 16],
        data: Metadata,
        der: &[u8],
        terminal: DownloadTerminal<'_>,
    ) -> Result<Vec<u8>> {
        let mut stage = Package::default();
        crate::download::Stage::append(&mut stage, der)
            .map_err(|_| self.tx.card_error("could not stage Profile package"))?;
        self.install_staged(id, aid, data, stage, terminal)
    }

    pub(super) fn install_staged(
        &mut self,
        id: &Identity,
        aid: [u8; 16],
        data: Metadata,
        mut der: Package,
        terminal: DownloadTerminal<'_>,
    ) -> Result<Vec<u8>> {
        let iccid = Some(data.iccid);
        // ES6 can change the reference rule between StoreMetadata and the final segment.
        if let Some(reason) = vesta_rsp::policy::installation_rejection(
            &crate::enterprise::Directory(&self.tx),
            &data,
            DeviceCapabilities::from_terminal(terminal.lpa_capabilities),
            &aid,
        )? {
            log::debug!("LoadProfileElements directory recheck rejected iccid={iccid:02X?} reason={reason:?}");
            // Table 4a reserves the specific metadata rejection codes for
            // StoreMetadata. At this point LoadProfileElements is executing.
            let reason = if reason == Reason::Profile {
                reason
            } else {
                Reason::Unknown
            };
            return self.failure(iccid, 5, reason);
        }
        let metadata_size = data.vendor_services.as_ref().map_or(0, Vec::len)
            + data.android_carrier_rules.as_ref().map_or(0, Vec::len);
        let Some(profile_pool) = (self.free_nvm_bytes as usize).checked_sub(metadata_size) else {
            return self.failure(iccid, 5, Reason::InsufficientMemory);
        };
        let Some(growth_limit) = profile_pool.checked_sub(der.len()) else {
            return self.failure(iccid, 5, Reason::InsufficientMemory);
        };
        let growth_limit = growth_limit as u32;
        let mut statuses = Vec::new();
        let eap = |client: vesta_profile::EapClient<'_>| id.eap.supports(client);
        let mut image = match der.interpret(
            vesta_profile::AppletSession {
                instance_memory: Some(vesta_profile::security_domain::LoadMemory {
                    nonvolatile: growth_limit,
                    volatile: self.free_ram_bytes,
                }),
                file_growth_limit: Some(growth_limit),
                files: None,
                file_control: Some(&self.file_control.with_growth_limit(growth_limit)),
                terminal_profile: terminal.profile,
                terminal_capability: terminal.capability,
                clock: self.clock,
                ..self.transport.into()
            },
            vesta_profile::security_domain::LoadMemory {
                nonvolatile: profile_pool as u32,
                volatile: self.free_ram_bytes,
            },
            id.eap.configured().then_some(&eap),
            |pe| {
                if pe.status != 0 {
                    append_pe_status(&mut statuses, pe);
                }
            },
        ) {
            Ok(image) => image,
            Err(_) if der.read_failed() => {
                return Err(self.tx.card_error("could not read staged Profile package"))
            }
            Err(error) => {
                let seq = self.next_sequence()?;
                return self.record_installation(
                    seq,
                    iccid,
                    interpreter_failure(error.pe_status(), &statuses),
                );
            }
        };
        let pins = match vesta_aka::prepare_credentials(&image, data.class) {
            Ok(pins) => pins,
            Err(crate::aka::ValidationError::InvalidTestKey) => {
                return self.failure(iccid, 5, Reason::InvalidTestKey);
            }
            Err(crate::aka::ValidationError::Interpreter(pe)) => {
                append_pe_status(&mut statuses, image.locate_personalization(pe));
                let seq = self.next_sequence()?;
                return self.record_installation(
                    seq,
                    iccid,
                    interpreter_failure(pe.status, &statuses),
                );
            }
        };
        if !vesta_rsp::policy::matches_profile(&data, &image)? {
            return self.failure(iccid, 5, Reason::Mismatch);
        }
        // Generate the refresh tag before reserving a notification sequence or
        // writing profile rows. Entropy failure must leave the database unchanged.
        if let Some(policy) = &mut image.ara {
            policy.refresh = crypto(crate::ara::refresh_tag(Some(policy.refresh)))?;
        }
        let seq = self.next_sequence()?;
        if vesta_card::Card::validate_profile_aids(&image, &aid).is_err() {
            return self.record_installation(seq, iccid, failure_outcome(5, Reason::Profile));
        }
        let ara = image.ara.take();
        self.persist_installation(&data, aid, &mut der, ara.as_ref())?;
        append_pe_status(&mut statuses, vesta_profile::PeStatus::OK);
        let success = wrap(
            0xa0,
            &[
                wrap(0x4f, &aid),
                wrap(4, &interpreter_response(&statuses, false)),
            ]
            .concat(),
        );
        let result = self.record_installation(seq, iccid, success)?;
        management_notification(&self.tx, Some(id), &data.iccid, 128)
            .map_err(|e| self.tx.card_error(e))?;
        self.effects.installed = Some((
            CardProfile {
                details: vesta_card::ProfileDetails {
                    esim_port: 0,
                    ara,
                    ara_client_registry: Default::default(),
                    preloaded_test: false,
                    icon_type: data.icon_type,
                    icon: data.icon,
                    empty_notification_configuration: data
                        .subscriptions
                        .as_ref()
                        .is_some_and(Vec::is_empty),
                    subscriptions: data.subscriptions.unwrap_or_default(),
                    owner: data.owner,
                    policy: data.policy,
                    application_history: Default::default(),
                    rpm_configuration: data.rpm_configuration,
                    device_change: data.device_change,
                    lpr: data.lpr,
                    enterprise: data.enterprise,
                    enterprise_modified: false,
                    operator_metadata_modified: false,
                    vendor_services: data.vendor_services,
                    android_carrier_rules: data.android_carrier_rules,
                    dp_proprietary_data: data.dp_proprietary_data,
                    hri_server_address: data.hri_server_address,
                    service_description: data.service_description,
                    size: (der.len() + metadata_size) as u32
                        + image.file_tree().file_growth()
                        + image.profile_memory_charge().nonvolatile,
                },
                image: image.into(),
                isdp_aid: aid.to_vec(),
                provider: Some(data.provider),
                name: Some(data.name),
                class: data.class,
                nickname: String::new(),
                enabled: false,
            },
            pins,
        ));
        Ok(result)
    }

    fn persist_installation(
        &self,
        data: &Metadata,
        aid: [u8; 16],
        der: &mut Package,
        ara: Option<&vesta_profile::ara::RuleSet>,
    ) -> Result<()> {
        self.tx.card_result(execute_one(
            &self.tx,
            profile_records::INSERT_PROFILES,
            fields![
                data.iccid.as_slice(),
                aid,
                data.provider,
                data.name,
                data.class,
                der.len(),
                data.policy.mask()
            ],
        ))?;
        der.persist(&self.tx, &data.iccid)?;
        let signer = self.session.signer()?.id();
        self.tx.card_result(execute_one(
            &self.tx,
            profile_records::INSERT_PROFILE_SIGNERS,
            fields![data.iccid.as_slice(), signer.ci.as_slice(), signer.v3],
        ))?;
        if let vesta_card::ApduTransport::T1 { ifsc, ifsd, nad } = self.transport {
            self.tx.card_result(execute_one(
                &self.tx,
                profile_records::INSERT_PROFILE_INSTALL_T1,
                fields![data.iccid.as_slice(), ifsc, ifsd, nad],
            ))?;
        }
        if let Some(policy) = ara {
            self.tx
                .card_result(crate::ara::insert_policy(&self.tx, &data.iccid, policy))?;
        }
        if let Some(config) = &data.rpm_configuration {
            self.tx.card_result(execute_one(
                &self.tx,
                profile_records::INSERT_PROFILE_RPM_CONFIGURATION,
                fields![data.iccid.as_slice(), config.as_bytes()],
            ))?;
        }
        if let Some(config) = &data.enterprise {
            self.tx
                .card_result(crate::enterprise::save(&self.tx, &data.iccid, config))?;
        }
        if let Some(config) = &data.device_change {
            self.tx.card_result(execute_one(
                &self.tx,
                profile_records::INSERT_PROFILE_DEVICE_CHANGE_CONFIGURATION,
                fields![data.iccid.as_slice(), config.as_bytes()],
            ))?;
        }
        if let Some(config) = &data.lpr {
            self.tx.card_result(execute_one(
                &self.tx,
                profile_records::INSERT_PROFILE_LPR_CONFIGURATION,
                fields![data.iccid.as_slice(), config.as_bytes()],
            ))?;
        }
        if let Some(records) = &data.android_carrier_rules {
            self.tx.card_result(execute_one(
                &self.tx,
                profile_records::INSERT_PROFILE_ANDROID_CARRIER_RULES,
                fields![data.iccid.as_slice(), records],
            ))?;
        }
        if let Some(services) = &data.vendor_services {
            self.tx.card_result(execute_one(
                &self.tx,
                profile_records::INSERT_PROFILE_VENDOR_SERVICES,
                fields![data.iccid.as_slice(), services],
            ))?;
        }
        if let Some(raw) = &data.dp_proprietary_data {
            self.tx.card_result(execute_one(
                &self.tx,
                profile_records::INSERT_PROFILE_DP_DATA,
                fields![data.iccid.as_slice(), raw],
            ))?;
        }
        if let Some(owner) = &data.owner {
            self.tx.card_result(execute_one(
                &self.tx,
                profile_records::INSERT_PROFILE_OWNER,
                fields![data.iccid.as_slice(), owner],
            ))?;
        }
        if data.hri_server_address.is_some() || data.service_description.is_some() {
            self.tx.card_result(execute_one(
                &self.tx,
                profile_records::INSERT_PROFILE_SERVICES,
                fields![
                    data.iccid.as_slice(),
                    data.hri_server_address,
                    data.service_description.map(|s| s.der_value())
                ],
            ))?;
        }
        if data.icon_type.is_some() {
            self.tx.card_result(execute_one(
                &self.tx,
                profile_records::INSERT_PROFILE_ICONS,
                fields![data.iccid.as_slice(), data.icon_type, data.icon],
            ))?;
        }
        self.tx.card_result(save_subscriptions(
            &self.tx,
            &data.iccid,
            data.subscriptions.as_deref(),
        ))
    }
}
