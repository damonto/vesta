use super::*;

projection!(
    PROFILE_ENTERPRISE_CONFIGURATION_CONFIGURATION,
    PROFILE_ENTERPRISE_CONFIGURATION,
    &["iccid"],
    &["configuration"]
);

pub(crate) const SAVE_PROFILE_ENTERPRISE_CONFIGURATION: Operation =
    Operation::write(2, |store, args| {
        Ok({
            let mut outcome = Outcome::default();
            let mut incoming = layout::PROFILE_ENTERPRISE_CONFIGURATION.blank();
            incoming["iccid"] = args[0].clone();
            incoming["configuration"] = args[1].clone();
            #[cfg(test)]
            store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
            let previous = existing(store, &incoming, &["iccid"])?;
            if let Some(previous) = previous {
                let mut updated = previous.clone();
                updated["configuration"] = args[1].clone();
                store.write_record(updated, Some(&previous))?
            } else {
                store.write_record(incoming, None)?
            };
            outcome.changed += 1;
            outcome
        })
    });

pub(crate) const HAS_PROFILES: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(&layout::PROFILES, &[("iccid", &args[0])])?
            .is_empty(),
    )]))
});

pub(crate) const HAS_PROFILES_BY_ALL: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(&layout::PROFILES, &[("aid", &args[0])])?
            .is_empty(),
    )]))
});

pub(crate) const HAS_PROFILES_BY_ALL_HAS_OPERATIONAL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(&layout::PROFILES, &[("class", &Field::Integer(2))])?
            .is_empty(),
    )]))
});

pub(crate) const HAS_PROFILES_BY_ALL_HAS_PPR1: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::read(vec![Row(vec![Field::boolean(
        !({
            let mut selected = Vec::new();
            for profile in store.matching(&layout::PROFILES, &[])? {
                if !(profile["policy"]
                    .arithmetic(&args[0], |left, right| Some(left & right))?
                    .compare(&Field::Integer(0), |left, right| left != right))
                .is_true()
                {
                    continue;
                }
                selected.push(Row(vec![Field::Integer(1)]));
            }
            selected
        })
        .is_empty(),
    )])]))
});

projection!(
    PROFILE_ENTERPRISE_CONFIGURATION_CONFIGURATION_BY_ALL,
    PROFILE_ENTERPRISE_CONFIGURATION,
    &[],
    &["configuration"]
);

insertion!(
    INSERT_PROFILES,
    PROFILES,
    &[
        "iccid",
        "aid",
        "provider",
        "name",
        "class",
        "package_length",
        "policy"
    ],
    Conflict::Reject
);

insertion!(
    INSERT_PROFILE_SIGNERS,
    PROFILE_SIGNERS,
    &["iccid", "ci", "v3"],
    Conflict::Reject
);

insertion!(
    INSERT_PROFILE_INSTALL_T1,
    PROFILE_INSTALL_T1,
    &["iccid", "ifsc", "ifsd", "nad"],
    Conflict::Reject
);

insertion!(
    INSERT_PROFILE_RPM_CONFIGURATION,
    PROFILE_RPM_CONFIGURATION,
    &["iccid", "configuration"],
    Conflict::Reject
);

insertion!(
    INSERT_PROFILE_DEVICE_CHANGE_CONFIGURATION,
    PROFILE_DEVICE_CHANGE_CONFIGURATION,
    &["iccid", "configuration"],
    Conflict::Reject
);

insertion!(
    INSERT_PROFILE_LPR_CONFIGURATION,
    PROFILE_LPR_CONFIGURATION,
    &["iccid", "configuration"],
    Conflict::Reject
);

insertion!(
    INSERT_PROFILE_ANDROID_CARRIER_RULES,
    PROFILE_ANDROID_CARRIER_RULES,
    &["iccid", "records"],
    Conflict::Reject
);

insertion!(
    INSERT_PROFILE_VENDOR_SERVICES,
    PROFILE_VENDOR_SERVICES,
    &["iccid", "services"],
    Conflict::Reject
);

insertion!(
    INSERT_PROFILE_DP_DATA,
    PROFILE_DP_DATA,
    &["iccid", "data"],
    Conflict::Reject
);

insertion!(
    INSERT_PROFILE_OWNER,
    PROFILE_OWNER,
    &["iccid", "owner"],
    Conflict::Reject
);

insertion!(
    INSERT_PROFILE_SERVICES,
    PROFILE_SERVICES,
    &["iccid", "hri_address", "service_description"],
    Conflict::Reject
);

insertion!(
    INSERT_PROFILE_ICONS,
    PROFILE_ICONS,
    &["iccid", "kind", "icon"],
    Conflict::Reject
);

removal!(REMOVE_SUBSCRIPTIONS, SUBSCRIPTIONS, &["iccid"]);

removal!(
    REMOVE_PROFILE_EMPTY_NOTIFICATION_CONFIG,
    PROFILE_EMPTY_NOTIFICATION_CONFIG,
    &["iccid"]
);

insertion!(
    INSERT_PROFILE_EMPTY_NOTIFICATION_CONFIG,
    PROFILE_EMPTY_NOTIFICATION_CONFIG,
    &["iccid"],
    Conflict::Reject
);

insertion!(
    INSERT_SUBSCRIPTIONS,
    SUBSCRIPTIONS,
    &["iccid", "event", "address"],
    Conflict::Reject
);

pub(crate) const SUBSCRIPTIONS_ADDRESS: Operation = Operation::read(3, |store, args| {
    let mask = args[1].number()?;
    let default_server = match &args[2] {
        Field::Absent => None,
        value => Some(value.text()?.trim_end_matches('.')),
    };
    let mut recipients = Vec::new();
    for subscription in store.matching(&layout::SUBSCRIPTIONS, &[("iccid", &args[0])])? {
        if subscription["event"].number()? & mask == 0 {
            continue;
        }
        let address = subscription["address"].text()?;
        recipients.push((
            default_server
                .is_some_and(|server| address.trim_end_matches('.').eq_ignore_ascii_case(server)),
            address.to_owned(),
        ));
    }
    recipients.sort();
    Ok(Outcome::read(
        recipients
            .into_iter()
            .map(|(_, address)| Row(vec![Field::Text(address)]))
            .collect(),
    ))
});

projection!(
    READ_PROFILE_SIGNERS,
    PROFILE_SIGNERS,
    &["iccid"],
    &["ci", "v3"]
);

pub(crate) const HAS_FACTORY_TEST_PROFILES: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(&layout::FACTORY_TEST_PROFILES, &[("iccid", &args[0])])?
            .is_empty(),
    )]))
});

pub(crate) const SET_PROFILES_PROVIDER: Operation = Operation::write(4, |store, args| {
    update_fields(
        store,
        &layout::PROFILES,
        &[("iccid", &args[3])],
        &[
            ("provider", &args[0]),
            ("name", &args[1]),
            ("policy", &args[2]),
        ],
    )
});

removal!(REMOVE_PROFILE_ICONS, PROFILE_ICONS, &["iccid"]);

removal!(
    REMOVE_PROFILE_VENDOR_SERVICES,
    PROFILE_VENDOR_SERVICES,
    &["iccid"]
);

removal!(
    REMOVE_PROFILE_RPM_CONFIGURATION,
    PROFILE_RPM_CONFIGURATION,
    &["iccid"]
);

removal!(
    REMOVE_PROFILE_DEVICE_CHANGE_CONFIGURATION,
    PROFILE_DEVICE_CHANGE_CONFIGURATION,
    &["iccid"]
);

removal!(
    REMOVE_PROFILE_LPR_CONFIGURATION,
    PROFILE_LPR_CONFIGURATION,
    &["iccid"]
);

removal!(REMOVE_PROFILE_SERVICES, PROFILE_SERVICES, &["iccid"]);

pub(crate) const PROFILES_AID: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for profile in store.matching(&layout::PROFILES, &[])? {
            if !(profile["aid"].compare(&args[0], |left, right| left >= right)).is_true() {
                continue;
            }
            selected.push((
                vec![profile["aid"].clone()],
                Row(vec![profile["aid"].clone()]),
            ));
        }
        selected.sort_by(|left, right| left.0[0].cmp(&right.0[0]));
        selected.into_iter().map(|(_, row)| row).collect::<Vec<_>>()
    }))
});

pub(crate) const INSERT_PROFILES_BY_ICCID_AID_PROVIDER_NAME: Operation =
    Operation::write(4, |store, args| {
        insert(
            store,
            &layout::PROFILES,
            &[
                ("iccid", &args[0]),
                ("aid", &args[1]),
                ("provider", &Field::Text("".into())),
                ("name", &args[2]),
                ("class", &Field::Integer(0)),
                ("package_length", &args[3]),
            ],
            Conflict::Reject,
        )
    });

insertion!(
    INSERT_FACTORY_TEST_PROFILES,
    FACTORY_TEST_PROFILES,
    &["iccid"],
    Conflict::Reject
);

insertion!(
    SAVE_PROFILE_FILE_STRUCTURE,
    PROFILE_FILE_STRUCTURE,
    &["iccid", "snapshot"],
    Conflict::Update(&["snapshot"])
);

removal!(
    REMOVE_PROFILE_FILES,
    PROFILE_FILES,
    &["iccid", "parent", "fid"]
);

removal!(
    REMOVE_PROFILE_FILE_STATUS,
    PROFILE_FILE_STATUS,
    &["iccid", "parent", "fid"]
);

removal!(
    REMOVE_PROFILE_TERMINATED_ENTRIES,
    PROFILE_TERMINATED_ENTRIES,
    &["iccid", "path"]
);

insertion!(
    INSERT_PROFILE_TERMINATED_ENTRIES,
    PROFILE_TERMINATED_ENTRIES,
    &["iccid", "path"],
    Conflict::Reject
);

insertion!(
    SAVE_PROFILE_FILES,
    PROFILE_FILES,
    &["iccid", "parent", "fid", "content"],
    Conflict::Update(&["content"])
);

insertion!(
    SAVE_PROFILE_FILE_SIZES,
    PROFILE_FILE_SIZES,
    &["iccid", "parent", "fid", "size"],
    Conflict::Update(&["size"])
);

insertion!(
    SAVE_PROFILE_BER_LIMITS,
    PROFILE_BER_LIMITS,
    &["iccid", "parent", "fid", "reserved", "maximum"],
    Conflict::Update(&["reserved", "maximum"])
);

insertion!(
    SAVE_PROFILE_FILE_STATUS,
    PROFILE_FILE_STATUS,
    &["iccid", "parent", "fid", "active"],
    Conflict::Update(&["active"])
);

projection!(
    PROFILE_FILE_STRUCTURE_SNAPSHOT,
    PROFILE_FILE_STRUCTURE,
    &["iccid"],
    &["snapshot"]
);

pub(crate) const SET_PROFILES_ESIM_PORT: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::PROFILES,
        &[("esim_port", &args[0])],
        &[("esim_port", &Field::Absent)],
    )
});

projection!(PIN_STATE_STATE, PIN_STATE, &["iccid"], &["state"]);

projection!(
    READ_PROFILE_INSTALL_T1,
    PROFILE_INSTALL_T1,
    &["iccid"],
    &["ifsc", "ifsd", "nad"]
);

projection!(PROFILE_OWNER_OWNER, PROFILE_OWNER, &["iccid"], &["owner"]);

projection!(
    READ_PROFILE_ICONS,
    PROFILE_ICONS,
    &["iccid"],
    &["kind", "icon"]
);

projection!(
    READ_PROFILE_SERVICES,
    PROFILE_SERVICES,
    &["iccid"],
    &["hri_address", "service_description"]
);

projection!(
    PROFILE_VENDOR_SERVICES_SERVICES,
    PROFILE_VENDOR_SERVICES,
    &["iccid"],
    &["services"]
);

projection!(
    PROFILE_RPM_CONFIGURATION_CONFIGURATION,
    PROFILE_RPM_CONFIGURATION,
    &["iccid"],
    &["configuration"]
);

projection!(
    PROFILE_DEVICE_CHANGE_CONFIGURATION_CONFIGURATION,
    PROFILE_DEVICE_CHANGE_CONFIGURATION,
    &["iccid"],
    &["configuration"]
);

projection!(
    PROFILE_LPR_CONFIGURATION_CONFIGURATION,
    PROFILE_LPR_CONFIGURATION,
    &["iccid"],
    &["configuration"]
);

projection!(PROFILE_DP_DATA_DATA, PROFILE_DP_DATA, &["iccid"], &["data"]);

pub(crate) const READ_SUBSCRIPTIONS: Operation = Operation::read(1, |store, args| {
    ordered(
        store,
        &layout::SUBSCRIPTIONS,
        &[("iccid", &args[0])],
        &[("rowid", false)],
        &["event", "address"],
        usize::MAX,
    )
});

pub(crate) const APPLICATION_HISTORY_AID: Operation = Operation::read(1, |store, args| {
    ordered(
        store,
        &layout::APPLICATION_HISTORY,
        &[("iccid", &args[0])],
        &[("position", false)],
        &["aid"],
        usize::MAX,
    )
});

projection!(
    PROFILE_ANDROID_CARRIER_RULES_RECORDS,
    PROFILE_ANDROID_CARRIER_RULES,
    &["iccid"],
    &["records"]
);

pub(crate) const HAS_PROFILE_EMPTY_NOTIFICATION_CONFIG: Operation =
    Operation::read(1, |store, args| {
        Ok(Outcome::one(vec![Field::boolean(
            !store
                .matching(
                    &layout::PROFILE_EMPTY_NOTIFICATION_CONFIG,
                    &[("iccid", &args[0])],
                )?
                .is_empty(),
        )]))
    });

removal!(
    REMOVE_PROFILE_ENTERPRISE_CONFIGURATION,
    PROFILE_ENTERPRISE_CONFIGURATION,
    &["iccid"]
);

removal!(REMOVE_APPLICATION_HISTORY, APPLICATION_HISTORY, &["iccid"]);

insertion!(
    INSERT_APPLICATION_HISTORY,
    APPLICATION_HISTORY,
    &["iccid", "aid", "position"],
    Conflict::Reject
);

pub(crate) const PROFILE_STATE_MATCHES: Operation = Operation::read(3, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for profile in store.matching(&layout::PROFILES, &[("iccid", &args[2])])? {
            selected.push(Row(vec![profile["nickname"]
                .compare(&args[0], |left, right| left == right)
                .and(Field::boolean(
                    profile["esim_port"].clone() == args[1].clone(),
                ))]));
        }
        selected
    }))
});

pub(crate) const SET_PROFILES_NICKNAME: Operation = Operation::write(3, |store, args| {
    update_fields(
        store,
        &layout::PROFILES,
        &[("iccid", &args[2])],
        &[("nickname", &args[0]), ("esim_port", &args[1])],
    )
});

pub(crate) const HAS_PIN_STATE: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::PIN_STATE,
                &[("iccid", &args[0]), ("state", &args[1])],
            )?
            .is_empty(),
    )]))
});

insertion!(
    SAVE_PIN_STATE,
    PIN_STATE,
    &["iccid", "state"],
    Conflict::Update(&["state"])
);

removal!(REMOVE_PROFILES, PROFILES, &["iccid"]);

#[cfg(test)]
removal!(REMOVE_PROFILES_BY_ALL, PROFILES, &[]);

#[cfg(test)]
pub(crate) const PROFILES_UPP: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read(
        store
            .matching(&layout::PROFILES, &[])?
            .iter()
            .map(|profile| Ok(Row(vec![Field::Bytes(store.package_contents(profile)?)])))
            .collect::<Result<_>>()?,
    ))
});

#[cfg(test)]
pub(crate) const SET_PROFILES_UPP: Operation = Operation::write(1, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(&layout::PROFILES, &[])? {
            let mut updated = previous.clone();
            let iccid = previous["iccid"].as_blob()?.try_into()?;
            super::super::packages::remove(
                store,
                iccid,
                previous["package_length"].number()?.try_into()?,
            )?;
            let bytes = args[0].as_blob()?;
            super::super::packages::save_bytes(store, iccid, bytes)?;
            updated["package_length"] = Field::Integer(bytes.len().try_into()?);
            store.write_record(updated, Some(&previous))?;
            outcome.changed += 1;
        }
        outcome
    })
});

#[cfg(test)]
pub(crate) const SET_PROFILES_POLICY_BY_ALL_DIRECT: Operation =
    Operation::write(1, |store, args| {
        for old in store.matching(&layout::PROFILES, &[])? {
            let mut updated = old.clone();
            updated["policy"] = args[0].clone();
            store.write_record(updated, Some(&old))?;
        }
        Ok(Outcome::changed(1))
    });

#[cfg(test)]
pub(crate) const SET_PROFILES_POLICY: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::PROFILES,
        &[],
        &[("policy", &Field::Integer(0))],
    )
});

#[cfg(test)]
projection!(PROFILES_ICCID, PROFILES, &[], &["iccid"]);

#[cfg(test)]
pub(crate) const INSERT_SUBSCRIPTIONS_BY_ALL: Operation = Operation::write(2, |store, args| {
    insert(
        store,
        &layout::SUBSCRIPTIONS,
        &[
            ("iccid", &args[0]),
            ("event", &Field::Integer(16)),
            ("address", &args[1]),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const READ_SUBSCRIPTIONS_BY_ALL: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::read(vec![Row(vec![
        Field::Integer(
            store
                .matching(&layout::SUBSCRIPTIONS, &[("iccid", &args[0])])?
                .len()
                .try_into()?,
        ),
        Field::Integer(
            store
                .matching(&layout::NOTIFICATIONS, &[])?
                .len()
                .try_into()?,
        ),
    ])]))
});

#[cfg(test)]
removal!(REMOVE_PROFILES_BY_AID, PROFILES, &["aid"]);

#[cfg(test)]
pub(crate) const SET_PROFILES_CLASS: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::PROFILES,
        &[],
        &[("class", &Field::Integer(0))],
    )
});

#[cfg(test)]
pub(crate) const SET_PROFILES_CLASS_BY_ALL: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::PROFILES,
        &[],
        &[("class", &Field::Integer(2))],
    )
});

#[cfg(test)]
pub(crate) const INSERT_PROFILE_FILES: Operation = Operation::write(1, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for profile in store.matching(&layout::PROFILES, &[])? {
            insert(
                store,
                &layout::PROFILE_FILES,
                &[
                    ("iccid", &profile["iccid"]),
                    ("parent", &Field::Bytes(vec![])),
                    ("fid", &Field::Integer(12032)),
                    ("content", &args[0]),
                ],
                Conflict::Reject,
            )?;
            outcome.changed += 1;
        }
        outcome
    })
});

#[cfg(test)]
pub(crate) const INSERT_PROFILE_FILE_SIZES: Operation = Operation::write(1, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for profile in store.matching(&layout::PROFILES, &[])? {
            insert(
                store,
                &layout::PROFILE_FILE_SIZES,
                &[
                    ("iccid", &profile["iccid"]),
                    ("parent", &Field::Bytes(vec![])),
                    ("fid", &Field::Integer(12032)),
                    ("size", &args[0]),
                ],
                Conflict::Reject,
            )?;
            outcome.changed += 1;
        }
        outcome
    })
});

#[cfg(test)]
pub(crate) const SET_PROFILE_FILE_SIZES_SIZE: Operation = Operation::write(0, |store, _| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(&layout::PROFILE_FILE_SIZES, &[])? {
            let mut updated = previous.clone();
            updated["size"] = previous["size"].arithmetic(&Field::Integer(1), i64::checked_sub)?;
            store.write_record(updated, Some(&previous))?;
            outcome.changed += 1;
        }
        outcome
    })
});

#[cfg(test)]
pub(crate) const SET_PROFILE_FILES_CONTENT: Operation = Operation::write(0, |store, _| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(&layout::PROFILE_FILES, &[])? {
            let mut updated = previous.clone();
            updated["content"] = previous["content"].slice(
                1_i64,
                Some(
                    previous["content"]
                        .length()?
                        .arithmetic(&Field::Integer(1), i64::checked_sub)?
                        .number()?,
                ),
            )?;
            store.write_record(updated, Some(&previous))?;
            outcome.changed += 1;
        }
        outcome
    })
});

#[cfg(test)]
projection!(PROFILES_ESIM_PORT, PROFILES, &[], &["esim_port"]);

#[cfg(test)]
pub(crate) const SET_PROFILES_AID: Operation = Operation::write(1, |store, args| {
    update_fields(store, &layout::PROFILES, &[], &[("aid", &args[0])])
});

#[cfg(test)]
projection!(PROFILES_AID_BY_ALL, PROFILES, &[], &["aid"]);

#[cfg(test)]
pub(crate) const INSERT_SUBSCRIPTIONS_BY_ICCID_EVENT_ADDRESS: Operation =
    Operation::write(1, |store, args| {
        insert(
            store,
            &layout::SUBSCRIPTIONS,
            &[
                ("iccid", &args[0]),
                ("event", &Field::Integer(1)),
                ("address", &Field::Text("example.test".into())),
            ],
            Conflict::Reject,
        )
    });

#[cfg(test)]
pub(crate) const COUNT_FACTORY_TEST_PROFILES: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::FACTORY_TEST_PROFILES, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const REMOVE_PROFILE_FILES_BY_PARENT_FID: Operation = Operation::write(0, |store, _| {
    erase(
        store,
        &layout::PROFILE_FILES,
        &[
            ("parent", &Field::Bytes(vec![])),
            ("fid", &Field::Integer(12039)),
        ],
    )
});

#[cfg(test)]
pub(crate) const REMOVE_PROFILE_FILE_STATUS_BY_PARENT_FID: Operation =
    Operation::write(0, |store, _| {
        erase(
            store,
            &layout::PROFILE_FILE_STATUS,
            &[
                ("parent", &Field::Bytes(vec![])),
                ("fid", &Field::Integer(12039)),
            ],
        )
    });

#[cfg(test)]
pub(crate) const INSERT_PROFILE_FILES_BY_ALL: Operation = Operation::write(2, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for profile in store.matching(&layout::PROFILES, &[])? {
            insert(
                store,
                &layout::PROFILE_FILES,
                &[
                    ("iccid", &profile["iccid"]),
                    ("parent", &args[0]),
                    ("fid", &Field::Integer(28472)),
                    ("content", &args[1]),
                ],
                Conflict::Reject,
            )?;
            outcome.changed += 1;
        }
        outcome
    })
});

#[cfg(test)]
pub(crate) const INSERT_PROFILE_OWNER_BY_ALL: Operation = Operation::write(0, |store, _| {
    Ok({
        let mut outcome = Outcome::default();
        for profile in store.matching(&layout::PROFILES, &[])? {
            insert(
                store,
                &layout::PROFILE_OWNER,
                &[
                    ("iccid", &profile["iccid"]),
                    ("owner", &Field::Bytes(vec![0x80, 0x3, 0x99, 0xf9, 0x99])),
                ],
                Conflict::Reject,
            )?;
            outcome.changed += 1;
        }
        outcome
    })
});

#[cfg(test)]
removal!(REMOVE_PROFILE_OWNER, PROFILE_OWNER, &[]);

#[cfg(test)]
pub(crate) const SET_PROFILES_ESIM_PORT_BY_ICCID: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::PROFILES,
        &[("iccid", &args[0])],
        &[("esim_port", &Field::Integer(1))],
    )
});

#[cfg(test)]
insertion!(
    SAVE_PROFILE_RPM_CONFIGURATION,
    PROFILE_RPM_CONFIGURATION,
    &["iccid", "configuration"],
    Conflict::Replace
);

#[cfg(test)]
pub(crate) const COUNT_PROFILES: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store.matching(&layout::PROFILES, &[])?.len().try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const ASSIGN_ALL_PROFILES_TO_PORT: Operation = Operation::write(1, |store, args| {
    update_fields(store, &layout::PROFILES, &[], &[("esim_port", &args[0])])
});

#[cfg(test)]
projection!(PIN_STATE_STATE_BY_ALL, PIN_STATE, &[], &["state"]);

#[cfg(test)]
removal!(REMOVE_PIN_STATE, PIN_STATE, &[]);

#[cfg(test)]
removal!(REMOVE_PIN_STATE_BY_ICCID, PIN_STATE, &["iccid"]);

#[cfg(test)]
pub(crate) const SET_PROFILES_NICKNAME_BY_ALL: Operation = Operation::write(1, |store, args| {
    update_fields(store, &layout::PROFILES, &[], &[("nickname", &args[0])])
});

#[cfg(test)]
pub(crate) const SEED_MANAGEMENT_SUBSCRIPTION: Operation = Operation::write(1, |store, args| {
    insert(
        store,
        &layout::SUBSCRIPTIONS,
        &[
            ("iccid", &args[0]),
            ("event", &Field::Integer(112)),
            ("address", &Field::Text("notify.example".into())),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const SET_PROFILES_NICKNAME_BY_AID: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::PROFILES,
        &[("aid", &args[0])],
        &[("nickname", &Field::Text("Nickname 3".into()))],
    )
});

#[cfg(test)]
pub(crate) const INSERT_PROFILES_BY_ICCID_AID_PROVIDER_NAME_INSERT_PROFILE: Operation =
    Operation::write(5, |store, args| {
        insert(
            store,
            &layout::PROFILES,
            &[
                ("iccid", &args[0]),
                ("aid", &args[1]),
                ("provider", &Field::Text("Vesta".into())),
                ("name", &Field::Text("TS.48".into())),
                ("class", &args[2]),
                ("esim_port", &args[3]),
                ("package_length", &args[4]),
            ],
            Conflict::Reject,
        )
    });

#[cfg(test)]
insertion!(
    INSERT_PIN_STATE,
    PIN_STATE,
    &["iccid", "state"],
    Conflict::Reject
);

#[cfg(test)]
pub(crate) const INSERT_PROFILE_SIGNERS_BY_ICCID_CI_V3: Operation =
    Operation::write(2, |store, args| {
        Ok({
            let mut outcome = Outcome::default();
            for profile in store.matching(&layout::PROFILES, &[])? {
                insert(
                    store,
                    &layout::PROFILE_SIGNERS,
                    &[
                        ("iccid", &profile["iccid"]),
                        ("ci", &args[0]),
                        ("v3", &args[1]),
                    ],
                    Conflict::Reject,
                )?;
                outcome.changed += 1;
            }
            outcome
        })
    });

#[cfg(test)]
pub(crate) const READ_PROFILES_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read(
        store
            .matching(&layout::PROFILES, &[])?
            .iter()
            .map(|profile| {
                Ok(Row(vec![
                    profile["class"].clone(),
                    Field::Bytes(store.package_contents(profile)?),
                ]))
            })
            .collect::<Result<_>>()?,
    ))
});

#[cfg(all(test, feature = "rsp-v3"))]
pub(crate) const COUNT_SUBSCRIPTIONS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::SUBSCRIPTIONS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const INSERT_PROFILES_BY_ICCID_AID_UPP_PROVIDER: Operation =
    Operation::write(3, |store, args| {
        insert(
            store,
            &layout::PROFILES,
            &[
                ("iccid", &args[0]),
                ("aid", &args[1]),
                ("package_length", &args[2]),
                ("provider", &Field::Text("SP".into())),
                ("name", &Field::Text("Ref".into())),
                ("class", &Field::Integer(2)),
            ],
            Conflict::Reject,
        )
    });

#[cfg(test)]
pub(crate) const INSTALLED_PROFILE_RETAINS_ITS_NOTIFICATION_SIGNER_ACROSS_REOPEN_PROFILES:
    Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for profile in store.matching(&layout::PROFILES, &[])? {
            selected.push(Row(vec![Field::boolean(
                profile["esim_port"].clone() == Field::Absent,
            )
            .negate()]));
        }
        selected
    }))
});

#[cfg(all(test, feature = "rsp-v3"))]
projection!(PROFILES_NAME, PROFILES, &[], &["name"]);
