use super::*;

projection!(
    READ_ARA_CLIENT_REGISTRY,
    ARA_CLIENT_REGISTRY,
    &["iccid"],
    &["aid", "domain", "locked"]
);

pub(crate) const SET_ARA_POLICY_REFRESH: Operation = Operation::write(2, |store, args| {
    update_fields(
        store,
        &layout::ARA_POLICY,
        &[("iccid", &args[1])],
        &[("refresh", &args[0])],
    )
});

insertion!(
    SAVE_ARA_CLIENT_REGISTRY,
    ARA_CLIENT_REGISTRY,
    &["iccid", "aid", "domain", "locked"],
    Conflict::Update(&["domain", "locked"])
);

removal!(
    REMOVE_ARA_CLIENT_REGISTRY,
    ARA_CLIENT_REGISTRY,
    &["iccid", "aid"]
);

pub(crate) const HAS_ARA_CLIENT_REGISTRY: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::ARA_CLIENT_REGISTRY,
                &[("iccid", &args[0]), ("aid", &args[1])],
            )?
            .is_empty(),
    )]))
});

projection!(
    READ_ARA_POLICY,
    ARA_POLICY,
    &["iccid"],
    &["records", "refresh"]
);

pub(crate) const HAS_ARA_ABSENT_MASTERS: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(&layout::ARA_ABSENT_MASTERS, &[("iccid", &args[0])])?
            .is_empty(),
    )]))
});

pub(crate) const READ_ARA_CLIENTS: Operation = Operation::read(1, |store, args| {
    ordered(
        store,
        &layout::ARA_CLIENTS,
        &[("iccid", &args[0])],
        &[("aid", false)],
        &["aid", "records", "registered"],
        usize::MAX,
    )
});

insertion!(
    INSERT_ARA_POLICY,
    ARA_POLICY,
    &["iccid", "records", "refresh"],
    Conflict::Reject
);

pub(crate) const SET_ARA_POLICY_RECORDS: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::ARA_POLICY,
        &[("iccid", &args[0])],
        &[
            ("records", &Field::Bytes(vec![])),
            ("refresh", &Field::Bytes(vec![0; 8_i64.try_into()?])),
        ],
    )
});

pub(crate) const SET_ARA_CLIENTS_REGISTERED: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::ARA_CLIENTS,
        &[("iccid", &args[0]), ("registered", &Field::Integer(1))],
        &[("registered", &Field::Integer(0))],
    )
});

removal!(REMOVE_ARA_KEYS, ARA_KEYS, &["iccid"]);

pub(crate) const REMOVE_MASTER_ARA_CLIENTS: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::ARA_CLIENTS,
                &[("iccid", &args[0]), ("registered", &Field::Integer(1))],
            )?
            .is_empty(),
    )
    .or(Field::boolean(
        !store
            .matching(&layout::ARA_KEYS, &[("iccid", &args[0])])?
            .is_empty(),
    ))]))
});

insertion!(
    INSERT_ARA_ABSENT_MASTERS,
    ARA_ABSENT_MASTERS,
    &["iccid"],
    Conflict::Reject
);

pub(crate) const READ_CARD_ARA_POLICY: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::CARD_ARA_POLICY,
        &[("slot", &Field::Integer(1))],
        &["records", "refresh"],
    )
});

#[cfg(any(test, feature = "cli-support"))]
pub(crate) const SAVE_CARD_ARA_POLICY: Operation = Operation::write(2, |store, args| {
    insert(
        store,
        &layout::CARD_ARA_POLICY,
        &[
            ("slot", &Field::Integer(1)),
            ("records", &args[0]),
            ("refresh", &args[1]),
        ],
        Conflict::Update(&["records", "refresh"]),
    )
});

#[cfg(any(test, feature = "cli-support"))]
pub(crate) const REMOVE_CARD_ARA_POLICY: Operation = Operation::write(0, |store, _| {
    erase(
        store,
        &layout::CARD_ARA_POLICY,
        &[("slot", &Field::Integer(1))],
    )
});

insertion!(
    SAVE_ARA_POLICY,
    ARA_POLICY,
    &["iccid", "records", "refresh"],
    Conflict::Update(&["records", "refresh"])
);

#[cfg(any(test, feature = "cli-support"))]
removal!(REMOVE_ARA_ABSENT_MASTERS, ARA_ABSENT_MASTERS, &["iccid"]);

#[cfg(any(test, feature = "cli-support"))]
insertion!(
    SAVE_ARA_POLICY_BY_ALL,
    ARA_POLICY,
    &["iccid", "records", "refresh"],
    Conflict::Ignore
);

#[cfg(any(test, feature = "cli-support"))]
pub(crate) const SAVE_ARA_CLIENTS: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::ARA_CLIENTS.blank();
        incoming["iccid"] = args[0].clone();
        incoming["aid"] = args[1].clone();
        incoming["records"] = args[2].clone();
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid", "aid"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            if !(previous["records"].compare(&incoming["records"], |left, right| left != right))
                .is_true()
            {
                return Ok(Outcome::default());
            }
            updated["records"] = incoming["records"].clone();
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome
    })
});

#[cfg(any(test, feature = "cli-support"))]
pub(crate) const INSERT_ARA_CLIENT_REGISTRY: Operation = Operation::write(3, |store, args| {
    insert(
        store,
        &layout::ARA_CLIENT_REGISTRY,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("domain", &args[2]),
            ("locked", &Field::Integer(0)),
        ],
        Conflict::Reject,
    )
});

#[cfg(any(test, feature = "cli-support"))]
insertion!(
    SAVE_ARA_CLIENT_KEYS,
    ARA_CLIENT_KEYS,
    &["iccid", "aid", "keyset"],
    Conflict::Update(&["keyset"])
);

#[cfg(any(test, feature = "cli-support"))]
insertion!(
    SAVE_ARA_KEYS,
    ARA_KEYS,
    &["iccid", "keyset"],
    Conflict::Update(&["keyset"])
);

pub(crate) const SET_ARA_CLIENTS_REGISTERED_BY_REGISTERED_ICCID_AID: Operation =
    Operation::write(2, |store, args| {
        update_fields(
            store,
            &layout::ARA_CLIENTS,
            &[
                ("iccid", &args[0]),
                ("aid", &args[1]),
                ("registered", &Field::Integer(0)),
            ],
            &[("registered", &Field::Integer(1))],
        )
    });

removal!(REMOVE_ARA_CLIENTS, ARA_CLIENTS, &["iccid", "aid"]);

pub(crate) const SET_ARA_CLIENTS_RECORDS: Operation = Operation::write(3, |store, args| {
    update_fields(
        store,
        &layout::ARA_CLIENTS,
        &[("iccid", &args[1]), ("aid", &args[2])],
        &[("records", &args[0])],
    )
});

projection!(
    ARA_CLIENT_KEYS_KEYSET,
    ARA_CLIENT_KEYS,
    &["iccid", "aid"],
    &["keyset"]
);

projection!(ARA_KEYS_KEYSET, ARA_KEYS, &["iccid"], &["keyset"]);

pub(crate) const HAS_SCP03_MANAGED_VERSIONS: Operation = Operation::read(3, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::SCP03_MANAGED_VERSIONS,
                &[
                    ("iccid", &args[0]),
                    ("aid", &args[1]),
                    ("version", &args[2]),
                ],
            )?
            .is_empty(),
    )]))
});

pub(crate) const READ_SCP03_KEYSETS: Operation = Operation::read(3, |store, args| {
    Ok(Outcome::read({
        let mut combined = {
            let mut selected = Vec::new();
            for scp03_keysets in store.matching(
                &layout::SCP03_KEYSETS,
                &[
                    ("iccid", &args[0]),
                    ("aid", &args[1]),
                    ("version", &args[2]),
                ],
            )? {
                selected.push(Row(vec![Field::Integer(7), scp03_keysets["keys"].clone()]));
            }
            selected
        };
        combined.extend(
            project(
                store,
                &layout::SCP03_INCOMPLETE,
                &[
                    ("iccid", &args[0]),
                    ("aid", &args[1]),
                    ("version", &args[2]),
                ],
                &["slots", "keys"],
            )?
            .rows,
        );
        combined
    }))
});

removal!(
    REMOVE_SCP03_KEYSETS,
    SCP03_KEYSETS,
    &["iccid", "aid", "version"]
);

removal!(
    REMOVE_SCP03_INCOMPLETE,
    SCP03_INCOMPLETE,
    &["iccid", "aid", "version"]
);

insertion!(
    INSERT_SCP03_KEYSETS,
    SCP03_KEYSETS,
    &["iccid", "aid", "version", "keys"],
    Conflict::Reject
);

insertion!(
    INSERT_SCP03_INCOMPLETE,
    SCP03_INCOMPLETE,
    &["iccid", "aid", "version", "slots", "keys"],
    Conflict::Reject
);

insertion!(
    INSERT_SCP03_MANAGED_VERSIONS,
    SCP03_MANAGED_VERSIONS,
    &["iccid", "aid", "version"],
    Conflict::Reject
);

insertion!(
    INSERT_SCP80_KEYS,
    SCP80_KEYS,
    &["iccid", "aid", "version", "id", "key"],
    Conflict::Reject
);

pub(crate) const SAVE_SCP80_COUNTERS: Operation = Operation::write(6, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::SCP80_COUNTERS.blank();
        incoming["iccid"] = args[0].clone();
        incoming["sd"] = args[1].clone();
        incoming["version"] = args[3].clone();
        incoming["value"] = args[5].clone().max(
            (project(
                store,
                &layout::SCP80_COUNTERS,
                &[("iccid", &args[0]), ("sd", &args[1]), ("version", &args[2])],
                &["value"],
            )?
            .rows)
                .into_iter()
                .next()
                .and_then(|row| row.0.into_iter().next())
                .unwrap_or_default()
                .or_value(args[4].clone()),
        );
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid", "sd", "version"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["value"] = previous["value"].clone().max(incoming["value"].clone());
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome
    })
});

pub(crate) const SET_SCP80_KEYS_VERSION: Operation = Operation::write(6, |store, args| {
    update_fields(
        store,
        &layout::SCP80_KEYS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("version", &args[2]),
            ("id", &args[5]),
        ],
        &[("version", &args[3]), ("key", &args[4])],
    )
});

insertion!(
    SAVE_SCP80_KEYS,
    SCP80_KEYS,
    &["iccid", "aid", "version", "id", "key"],
    Conflict::Update(&["key"])
);

pub(crate) const REMOVE_SCP80_ADDED_SETS: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(
            &layout::SCP80_ADDED_SETS,
            &[
                ("iccid", &args[0]),
                ("aid", &args[1]),
                ("version", &args[2]),
            ],
        )? {
            if !(Field::boolean(
                !store
                    .matching(
                        &layout::SCP80_KEYS,
                        &[
                            ("iccid", &args[0]),
                            ("aid", &args[1]),
                            ("version", &args[2]),
                        ],
                    )?
                    .is_empty(),
            )
            .negate())
            .is_true()
            {
                continue;
            }
            if !(Field::boolean(
                !store
                    .matching(
                        &layout::SCP80_MANAGED_FACTORY_SETS,
                        &[
                            ("iccid", &args[0]),
                            ("aid", &args[1]),
                            ("version", &args[2]),
                        ],
                    )?
                    .is_empty(),
            )
            .negate())
            .is_true()
            {
                continue;
            }
            store.erase_record(&previous)?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const SAVE_SCP80_ADDED_SETS: Operation = Operation::write(4, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::SCP80_ADDED_SETS.blank();
        incoming["iccid"] = args[0].clone();
        incoming["aid"] = args[1].clone();
        incoming["version"] = args[2].clone();
        incoming["mac_len"] = args[3].clone().or_value(Field::Integer(8));
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid", "aid", "version"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["mac_len"] = args[3].clone().or_value(previous["mac_len"].clone());
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome
    })
});

insertion!(
    INSERT_SCP80_MANAGED_FACTORY_SETS,
    SCP80_MANAGED_FACTORY_SETS,
    &["iccid", "aid", "version", "prepaid"],
    Conflict::Reject
);

projection!(
    SCP11_PEERS_GENERATION,
    SCP11_PEERS,
    &["iccid", "aid"],
    &["generation"]
);

insertion!(
    SAVE_SCP11_PEERS,
    SCP11_PEERS,
    &["iccid", "aid", "certificate"],
    Conflict::Update(&["certificate"])
);

pub(crate) const READ_SCP11_PEERS: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for scp11_peers in store.matching(
            &layout::SCP11_PEERS,
            &[("iccid", &args[0]), ("aid", &args[1])],
        )? {
            if !(Field::boolean(scp11_peers["certificate"].clone() == Field::Absent).negate())
                .is_true()
            {
                continue;
            }
            selected.push(Row(vec![
                scp11_peers["generation"].clone(),
                scp11_peers["certificate"].clone(),
            ]));
        }
        selected
    }))
});

pub(crate) const SAVE_SCP11_PEERS_BY_ICCID_AID_GENERATION: Operation =
    Operation::write(2, |store, args| {
        Ok({
            let mut outcome = Outcome::default();
            let mut incoming = layout::SCP11_PEERS.blank();
            incoming["iccid"] = args[0].clone();
            incoming["aid"] = args[1].clone();
            incoming["generation"] = Field::Integer(1);
            #[cfg(test)]
            store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
            let previous = existing(store, &incoming, &["iccid", "aid"])?;
            if let Some(previous) = previous {
                let mut updated = previous.clone();
                updated["generation"] =
                    previous["generation"].arithmetic(&Field::Integer(1), i64::checked_add)?;
                updated["certificate"] = Field::Absent;
                store.write_record(updated, Some(&previous))?
            } else {
                store.write_record(incoming, None)?
            };
            outcome.changed += 1;
            outcome
        })
    });

projection!(
    DOMAIN_RECEIPT_COUNTERS_VALUE,
    DOMAIN_RECEIPT_COUNTERS,
    &["iccid", "aid"],
    &["value"]
);

pub(crate) const SAVE_DOMAIN_RECEIPT_COUNTERS: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for values in if (args[2].clone().compare(
            &(project(
                store,
                &layout::DOMAIN_RECEIPT_COUNTERS,
                &[("iccid", &args[0]), ("aid", &args[1])],
                &["value"],
            )?
            .rows)
                .into_iter()
                .next()
                .and_then(|row| row.0.into_iter().next())
                .unwrap_or_default()
                .or_value(Field::Integer(0)),
            |left, right| left == right,
        ))
        .is_true()
        {
            vec![Row(vec![
                args[0].clone(),
                args[1].clone(),
                args[2]
                    .clone()
                    .arithmetic(&Field::Integer(1), i64::checked_add)?,
            ])]
        } else {
            Vec::new()
        } {
            let mut incoming = layout::DOMAIN_RECEIPT_COUNTERS.blank();
            incoming["iccid"] = values.0[0].clone();
            incoming["aid"] = values.0[1].clone();
            incoming["value"] = values.0[2].clone();
            #[cfg(test)]
            store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
            let previous = existing(store, &incoming, &["iccid", "aid"])?;
            if let Some(previous) = previous {
                let mut updated = previous.clone();
                updated["value"] = incoming["value"].clone();
                store.write_record(updated, Some(&previous))?
            } else {
                store.write_record(incoming, None)?
            };
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const READ_SCP03_KEYSETS_BY_ICCID_AID: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for scp03_keysets in store.matching(
            &layout::SCP03_KEYSETS,
            &[("iccid", &args[0]), ("aid", &args[1])],
        )? {
            selected.push((
                vec![scp03_keysets["version"].clone()],
                Row(vec![
                    scp03_keysets["version"].clone(),
                    scp03_keysets["keys"]
                        .length()?
                        .arithmetic(&Field::Integer(3), i64::checked_div)?,
                ]),
            ));
        }
        selected.sort_by(|left, right| left.0[0].cmp(&right.0[0]));
        selected.into_iter().map(|(_, row)| row).collect::<Vec<_>>()
    }))
});

pub(crate) const READ_SCP03_INCOMPLETE: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for scp03_incomplete in store.matching(
            &layout::SCP03_INCOMPLETE,
            &[("iccid", &args[0]), ("aid", &args[1])],
        )? {
            selected.push((
                vec![scp03_incomplete["version"].clone()],
                Row(vec![
                    scp03_incomplete["version"].clone(),
                    scp03_incomplete["keys"]
                        .length()?
                        .arithmetic(&Field::Integer(3), i64::checked_div)?,
                    scp03_incomplete["slots"].clone(),
                ]),
            ));
        }
        selected.sort_by(|left, right| left.0[0].cmp(&right.0[0]));
        selected.into_iter().map(|(_, row)| row).collect::<Vec<_>>()
    }))
});

pub(crate) const SCP80_MANAGED_FACTORY_SETS_VERSION: Operation =
    Operation::read(2, |store, args| {
        Ok(Outcome::read({
            let mut combined = project(
                store,
                &layout::SCP80_MANAGED_FACTORY_SETS,
                &[("iccid", &args[0]), ("aid", &args[1])],
                &["version"],
            )?
            .rows;
            combined.extend(
                project(
                    store,
                    &layout::SCP03_MANAGED_VERSIONS,
                    &[("iccid", &args[0]), ("aid", &args[1])],
                    &["version"],
                )?
                .rows,
            );
            combined
        }))
    });

pub(crate) const READ_SCP80_KEYS: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for scp80_key in store.matching(
            &layout::SCP80_KEYS,
            &[("iccid", &args[0]), ("aid", &args[1])],
        )? {
            selected.push((
                vec![scp80_key["version"].clone(), scp80_key["id"].clone()],
                Row(vec![
                    scp80_key["version"].clone(),
                    scp80_key["key"].length()?,
                    Field::Integer(1).arithmetic(
                        &scp80_key["id"].arithmetic(&Field::Integer(1), i64::checked_sub)?,
                        |left, right| left.checked_shl(right.try_into().ok()?),
                    )?,
                ]),
            ));
        }
        selected.sort_by(|left, right| {
            left.0[0]
                .cmp(&right.0[0])
                .then_with(|| left.0[1].cmp(&right.0[1]))
        });
        selected.into_iter().map(|(_, row)| row).collect::<Vec<_>>()
    }))
});

pub(crate) const HAS_SCP03_KEYSETS: Operation = Operation::read(3, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::SCP03_KEYSETS,
                &[
                    ("iccid", &args[0]),
                    ("aid", &args[1]),
                    ("version", &args[2]),
                ],
            )?
            .is_empty(),
    )]))
});

projection!(
    READ_SCP03_INCOMPLETE_BY_VERSION_ICCID_AID,
    SCP03_INCOMPLETE,
    &["iccid", "aid", "version"],
    &["slots", "keys"]
);

pub(crate) const SAVE_SCP03_DOMAIN_ALLOCATIONS: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::SCP03_DOMAIN_ALLOCATIONS.blank();
        incoming["iccid"] = args[0].clone();
        incoming["aid"] = args[1].clone();
        incoming["bytes"] = args[2].clone();
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid", "aid"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["bytes"] =
                previous["bytes"].arithmetic(&incoming["bytes"], i64::checked_add)?;
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome
    })
});

insertion!(
    SAVE_SCP03_KEYSETS,
    SCP03_KEYSETS,
    &["iccid", "aid", "version", "keys"],
    Conflict::Ignore
);

insertion!(
    SAVE_SCP03_KEYSETS_BY_ICCID_AID_VERSION_KEYS,
    SCP03_KEYSETS,
    &["iccid", "aid", "version", "keys"],
    Conflict::Update(&["keys"])
);

insertion!(
    SAVE_SCP03_INCOMPLETE,
    SCP03_INCOMPLETE,
    &["iccid", "aid", "version", "slots", "keys"],
    Conflict::Update(&["slots", "keys"])
);

projection!(
    SCP03_KEYSETS_KEYS,
    SCP03_KEYSETS,
    &["iccid", "aid", "version"],
    &["keys"]
);

projection!(
    SCP80_COUNTERS_VALUE,
    SCP80_COUNTERS,
    &["iccid", "sd", "version"],
    &["value"]
);

insertion!(
    SAVE_SCP80_COUNTERS_BY_ALL,
    SCP80_COUNTERS,
    &["iccid", "sd", "version", "value"],
    Conflict::Update(&["value"])
);

removal!(REMOVE_SCP11_PENDING_CONTENT, SCP11_PENDING_CONTENT, &[]);

pub(crate) const AVAILABLE_PROFILE_BYTES: Operation = Operation::read(1, |store, args| {
    let mut available = args[0].number()?;
    let mut charge = |bytes: i64| -> Result<()> {
        available = available
            .checked_sub(bytes)
            .ok_or("card allocation overflow")?;
        Ok(())
    };
    for profile in store.matching(&layout::PROFILES, &[])? {
        charge(profile["package_length"].number()?)?;
    }
    for entry in store.matching(&layout::GP_RECORDS, &[])? {
        charge(entry["fields"].size()?)?;
    }
    for report in store.matching(&layout::CAT_PROSE_REPORTS, &[])? {
        charge(report["data"].size()?)?;
    }
    for bytes in crate::storage::registry::key_allocations(store)?.into_values() {
        charge(bytes)?;
    }
    for client in store.matching(&layout::ARA_CLIENTS, &[])? {
        charge(client["aid"].size()? + client["records"].size()? + 1)?;
    }
    for entry in store.matching(&layout::ARA_CLIENT_REGISTRY, &[])? {
        if entry["domain"] != Field::Absent {
            charge(entry["domain"].size()?)?;
        }
    }
    Ok(Outcome::one(vec![Field::Integer(available)]))
});

projection!(
    READ_SCP80_KEYS_BY_VERSION_ICCID_AID,
    SCP80_KEYS,
    &["iccid", "aid", "version"],
    &["id", "key"]
);

projection!(
    SCP80_ADDED_SETS_MAC_LEN,
    SCP80_ADDED_SETS,
    &["iccid", "aid", "version"],
    &["mac_len"]
);

removal!(REMOVE_SCP81_SESSIONS, SCP81_SESSIONS, &["port"]);

pub(crate) const INSERT_SCP81_SESSIONS: Operation = Operation::write(8, |store, args| {
    insert(
        store,
        &layout::SCP81_SESSIONS,
        &[
            ("port", &args[0]),
            ("position", &args[1]),
            ("iccid", &args[2]),
            ("domain", &args[3]),
            ("tar", &args[4]),
            ("attempts", &args[5]),
            ("addresses", &args[6]),
            ("client", &args[7]),
            ("parked", &Field::Integer(0)),
        ],
        Conflict::Reject,
    )
});

pub(crate) const SET_SCP81_SESSIONS_PARKED: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::SCP81_SESSIONS,
        &[("port", &args[0]), ("parked", &Field::Integer(0))],
        &[("parked", &Field::Integer(1))],
    )
});

pub(crate) const HAS_SCP81_SESSIONS: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::SCP81_SESSIONS,
                &[("port", &args[0]), ("parked", &Field::Integer(0))],
            )?
            .is_empty(),
    )]))
});

pub(crate) const READ_SCP81_SESSIONS: Operation = Operation::read(1, |store, args| {
    ordered(
        store,
        &layout::SCP81_SESSIONS,
        &[("port", &args[0]), ("parked", &Field::Integer(1))],
        &[("position", false)],
        &["iccid", "domain", "tar", "attempts", "addresses", "client"],
        usize::MAX,
    )
});

pub(crate) const REMOVE_SCP81_SESSIONS_BY_PORT_PARKED: Operation =
    Operation::write(1, |store, args| {
        erase(
            store,
            &layout::SCP81_SESSIONS,
            &[("port", &args[0]), ("parked", &Field::Integer(1))],
        )
    });

removal!(REMOVE_APPLET_FIELDS, APPLET_FIELDS, &["iccid", "aid"]);

removal!(
    REMOVE_PACKAGE_STATIC_FIELDS,
    PACKAGE_STATIC_FIELDS,
    &["iccid", "aid"]
);

insertion!(
    SAVE_PACKAGE_STATIC_FIELDS,
    PACKAGE_STATIC_FIELDS,
    &["iccid", "aid", "fields"],
    Conflict::Update(&["fields"])
);

insertion!(
    SAVE_APPLET_FIELDS,
    APPLET_FIELDS,
    &["iccid", "aid", "fields"],
    Conflict::Update(&["fields"])
);

projection!(APPLET_FIELDS_AID, APPLET_FIELDS, &["iccid"], &["aid"]);

projection!(
    PACKAGE_STATIC_FIELDS_AID,
    PACKAGE_STATIC_FIELDS,
    &["iccid"],
    &["aid"]
);

projection!(
    PACKAGE_STATIC_FIELDS_FIELDS,
    PACKAGE_STATIC_FIELDS,
    &["iccid", "aid"],
    &["fields"]
);

projection!(
    APPLET_FIELDS_FIELDS,
    APPLET_FIELDS,
    &["iccid", "aid"],
    &["fields"]
);

projection!(
    READ_DOMAIN_KEY_ALLOCATIONS,
    DOMAIN_KEY_ALLOCATIONS,
    &["iccid"],
    &["aid", "bytes"]
);

insertion!(
    SAVE_DOMAIN_KEY_ALLOCATIONS,
    DOMAIN_KEY_ALLOCATIONS,
    &["iccid", "aid", "bytes"],
    Conflict::Update(&["bytes"])
);

removal!(REMOVE_SCP11_PEERS, SCP11_PEERS, &["iccid", "aid"]);

removal!(
    REMOVE_SCP03_KEYSETS_BY_ICCID_AID,
    SCP03_KEYSETS,
    &["iccid", "aid"]
);

removal!(
    REMOVE_SCP03_INCOMPLETE_BY_ICCID_AID,
    SCP03_INCOMPLETE,
    &["iccid", "aid"]
);

removal!(
    REMOVE_SCP03_MANAGED_VERSIONS,
    SCP03_MANAGED_VERSIONS,
    &["iccid", "aid"]
);

removal!(
    REMOVE_SCP03_DOMAIN_ALLOCATIONS,
    SCP03_DOMAIN_ALLOCATIONS,
    &["iccid", "aid"]
);

removal!(REMOVE_SCP80_KEYS, SCP80_KEYS, &["iccid", "aid"]);

removal!(
    REMOVE_SCP80_ADDED_SETS_BY_ICCID_AID,
    SCP80_ADDED_SETS,
    &["iccid", "aid"]
);

removal!(
    REMOVE_SCP80_MANAGED_FACTORY_SETS,
    SCP80_MANAGED_FACTORY_SETS,
    &["iccid", "aid"]
);

removal!(
    REMOVE_DOMAIN_KEY_ALLOCATIONS,
    DOMAIN_KEY_ALLOCATIONS,
    &["iccid", "aid"]
);

removal!(
    REMOVE_DOMAIN_RECEIPT_COUNTERS,
    DOMAIN_RECEIPT_COUNTERS,
    &["iccid", "aid"]
);

pub(crate) const REMOVE_GP_RECORDS: Operation = Operation::write(3, |store, args| {
    let prefix = args[1].as_blob()?;
    let mut journal = store.matching(&layout::GP_RECORDS, &[("iccid", &args[0])])?;
    journal.sort_by(|left, right| right["position"].cmp(&left["position"]));
    let matching = journal.into_iter().filter(|entry| {
        entry["fields"]
            .as_blob()
            .is_ok_and(|fields| fields.starts_with(prefix))
    });
    erase_records(store, matching.take(args[2].number()?.try_into()?))
});

pub(crate) const INSERT_GP_RECORDS: Operation = Operation::write(2, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for values in {
            let members = store.matching(&layout::GP_RECORDS, &[("iccid", &args[0])])?;
            vec![Row(vec![
                args[0].clone(),
                aggregate_max(
                    members
                        .iter()
                        .map(|member| -> Result<Field> { Ok(member["position"].clone()) }),
                )?
                .arithmetic(&Field::Integer(1), i64::checked_add)?
                .or_value(Field::Integer(0)),
                args[1].clone(),
            ])]
        } {
            let mut incoming = layout::GP_RECORDS.blank();
            incoming["iccid"] = values.0[0].clone();
            incoming["position"] = values.0[1].clone();
            incoming["fields"] = values.0[2].clone();
            store.write_record(incoming, None)?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const READ_SCP11_PENDING_CONTENT: Operation = Operation::read(0, |store, _| {
    ordered(
        store,
        &layout::SCP11_PENDING_CONTENT,
        &[],
        &[("position", true)],
        &["iccid", "aid"],
        usize::MAX,
    )
});

pub(crate) const GP_RECORDS_FIELDS: Operation = Operation::read(1, |store, args| {
    ordered(
        store,
        &layout::GP_RECORDS,
        &[("iccid", &args[0])],
        &[("position", false)],
        &["fields"],
        usize::MAX,
    )
});

insertion!(
    INSERT_SCP11_PENDING_CONTENT,
    SCP11_PENDING_CONTENT,
    &["position", "iccid", "aid"],
    Conflict::Reject
);

#[cfg(test)]
pub(crate) const INSERT_ARA_KEYS: Operation = Operation::write(0, |store, _| {
    insert(
        store,
        &layout::ARA_KEYS,
        &[
            ("iccid", &Field::Bytes(vec![1; 10])),
            ("keyset", &Field::Bytes(vec![0; 48_i64.try_into()?])),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const SET_ARA_KEYS_KEYSET: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::ARA_KEYS,
        &[],
        &[(
            "keyset",
            &Field::Bytes(vec![0; args[0].clone().number()?.try_into()?]),
        )],
    )
});

#[cfg(test)]
pub(crate) const SET_ARA_KEYS_KEYSET_BY_ALL: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::ARA_KEYS,
        &[],
        &[("keyset", &Field::Bytes(vec![0; 49_i64.try_into()?]))],
    )
});

#[cfg(test)]
pub(crate) const COUNT_ARA_KEYS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store.matching(&layout::ARA_KEYS, &[])?.len().try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_DOMAIN_KEY_ALLOCATIONS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::DOMAIN_KEY_ALLOCATIONS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
projection!(
    DOMAIN_KEY_ALLOCATIONS_BYTES,
    DOMAIN_KEY_ALLOCATIONS,
    &[],
    &["bytes"]
);

#[cfg(test)]
pub(crate) const COUNT_SCP80_ADDED_SETS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(
                &layout::SCP80_ADDED_SETS,
                &[("version", &Field::Integer(4))],
            )?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_SCP80_ADDED_SETS_BY_VERSION: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(
                &layout::SCP80_ADDED_SETS,
                &[("version", &Field::Integer(2))],
            )?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const SCP80_COUNTERS_VALUE_BY_VERSION: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::SCP80_COUNTERS,
        &[("version", &Field::Integer(4))],
        &["value"],
    )
});

#[cfg(test)]
pub(crate) const COUNT_SCP80_MANAGED_FACTORY_SETS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::SCP80_MANAGED_FACTORY_SETS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_SCP80_KEYS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store.matching(&layout::SCP80_KEYS, &[])?.len().try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_GP_RECORDS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store.matching(&layout::GP_RECORDS, &[])?.len().try_into()?,
    )]))
});

#[cfg(test)]
projection!(
    PACKAGE_STATIC_FIELDS_FIELDS_BY_AID,
    PACKAGE_STATIC_FIELDS,
    &["aid"],
    &["fields"]
);

#[cfg(test)]
removal!(
    REMOVE_PACKAGE_STATIC_FIELDS_BY_AID,
    PACKAGE_STATIC_FIELDS,
    &["aid"]
);

#[cfg(test)]
pub(crate) const INSERT_DOMAIN_RECEIPT_COUNTERS: Operation = Operation::write(2, |store, args| {
    insert(
        store,
        &layout::DOMAIN_RECEIPT_COUNTERS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("value", &Field::Integer(65535)),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const COUNT_APPLET_FIELDS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::APPLET_FIELDS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
removal!(REMOVE_APPLET_FIELDS_BY_AID, APPLET_FIELDS, &["aid"]);

#[cfg(test)]
pub(crate) const SET_APPLET_FIELDS_FIELDS: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::APPLET_FIELDS,
        &[("aid", &args[0])],
        &[(
            "fields",
            &Field::Bytes(vec![0x0, 0x7b, 0x0, 0x80, 0x0, 0x1]),
        )],
    )
});

#[cfg(test)]
pub(crate) const COUNT_PACKAGE_STATIC_FIELDS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::PACKAGE_STATIC_FIELDS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const SET_PACKAGE_STATIC_FIELDS_FIELDS: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::PACKAGE_STATIC_FIELDS,
        &[],
        &[(
            "fields",
            &Field::Bytes(vec![0x1, 0x0, 0x1, 0x0, 0x1, 0x0, 0x1, 0x0]),
        )],
    )
});

#[cfg(test)]
projection!(SCP80_COUNTERS_VALUE_BY_ALL, SCP80_COUNTERS, &[], &["value"]);

#[cfg(test)]
pub(crate) const COUNT_SCP80_COUNTERS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::SCP80_COUNTERS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const MAX_SCP80_COUNTERS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let members = store.matching(&layout::SCP80_COUNTERS, &[])?;
        vec![Row(vec![aggregate_max(members.iter().map(
            |member| -> Result<Field> { Ok(member["value"].clone()) },
        ))?])]
    }))
});

#[cfg(test)]
pub(crate) const COUNT_ARA_CLIENTS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::ARA_CLIENTS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_ARA_CLIENT_KEYS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::ARA_CLIENT_KEYS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const INSERT_CARD_ARA_POLICY: Operation = Operation::write(0, |store, _| {
    insert(
        store,
        &layout::CARD_ARA_POLICY,
        &[
            ("slot", &Field::Integer(1)),
            ("records", &Field::Bytes(vec![0xff])),
            ("refresh", &Field::Bytes(vec![0; 8_i64.try_into()?])),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
removal!(REMOVE_ARA_POLICY, ARA_POLICY, &[]);

#[cfg(test)]
pub(crate) const READ_GP_RECORDS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read(vec![Row(vec![
        Field::Integer(store.matching(&layout::GP_RECORDS, &[])?.len().try_into()?),
        Field::Integer(
            store
                .matching(&layout::APPLET_FIELDS, &[])?
                .len()
                .try_into()?,
        ),
    ])]))
});

#[cfg(test)]
projection!(
    ARA_CLIENT_REGISTRY_LOCKED,
    ARA_CLIENT_REGISTRY,
    &["aid"],
    &["locked"]
);

#[cfg(test)]
pub(crate) const COUNT_ARA_CLIENTS_BY_AID: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::ARA_CLIENTS, &[("aid", &args[0])])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_PACKAGE_STATIC_FIELDS_BY_AID: Operation =
    Operation::read(1, |store, args| {
        Ok(Outcome::one(vec![Field::Integer(
            store
                .matching(&layout::PACKAGE_STATIC_FIELDS, &[("aid", &args[0])])?
                .len()
                .try_into()?,
        )]))
    });

#[cfg(test)]
pub(crate) const INSERT_GP_RECORDS_BY_ALL: Operation = Operation::write(2, |store, args| {
    insert(
        store,
        &layout::GP_RECORDS,
        &[
            ("iccid", &args[0]),
            ("position", &Field::Integer(7)),
            ("fields", &args[1]),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const SEED_FIRST_JOURNAL_RECORD: Operation = Operation::write(2, |store, args| {
    insert(
        store,
        &layout::GP_RECORDS,
        &[
            ("iccid", &args[0]),
            ("position", &Field::Integer(0)),
            ("fields", &args[1]),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const INSERT_SCP11_PENDING_CONTENT_BY_ALL: Operation =
    Operation::write(2, |store, args| {
        insert(
            store,
            &layout::SCP11_PENDING_CONTENT,
            &[
                ("position", &Field::Integer(0)),
                ("iccid", &args[0]),
                ("aid", &args[1]),
            ],
            Conflict::Reject,
        )
    });

#[cfg(test)]
pub(crate) const INSERT_SCP03_DOMAIN_ALLOCATIONS: Operation = Operation::write(2, |store, args| {
    insert(
        store,
        &layout::SCP03_DOMAIN_ALLOCATIONS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("bytes", &Field::Integer(48)),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const INSERT_SCP03_KEYSETS_BY_ALL: Operation = Operation::write(2, |store, args| {
    insert(
        store,
        &layout::SCP03_KEYSETS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("version", &Field::Integer(48)),
            ("keys", &Field::Bytes(vec![0; 48_i64.try_into()?])),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
insertion!(
    INSERT_SCP11_PEERS,
    SCP11_PEERS,
    &["iccid", "aid"],
    Conflict::Reject
);

#[cfg(test)]
pub(crate) const READ_GP_RECORDS_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read(vec![Row(vec![
        Field::Integer(store.matching(&layout::GP_RECORDS, &[])?.len().try_into()?),
        Field::Integer(
            store
                .matching(&layout::SCP11_PENDING_CONTENT, &[])?
                .len()
                .try_into()?,
        ),
    ])]))
});

#[cfg(test)]
pub(crate) const SCP11C_PENDING_DOMAIN_RECOVERY_RETRIES_ATOMICALLY_SCP11_PEERS: Operation =
    Operation::read(0, |store, _| {
        Ok(Outcome::read(vec![Row(vec![Field::Integer(
            store
                .matching(&layout::SCP03_KEYSETS, &[])?
                .len()
                .try_into()?,
        )
        .arithmetic(
            &Field::Integer(
                store
                    .matching(&layout::SCP03_DOMAIN_ALLOCATIONS, &[])?
                    .len()
                    .try_into()?,
            ),
            i64::checked_add,
        )?
        .arithmetic(
            &Field::Integer(
                store
                    .matching(&layout::SCP11_PEERS, &[])?
                    .len()
                    .try_into()?,
            ),
            i64::checked_add,
        )?])]))
    });

#[cfg(test)]
pub(crate) const APPLET_FIELDS_FIELDS_BY_AID: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::APPLET_FIELDS,
        &[(
            "aid",
            &Field::Bytes(vec![0xf0, 0x56, 0x45, 0x53, 0x54, 0x1, 0x1]),
        )],
        &["fields"],
    )
});

#[cfg(test)]
pub(crate) const SET_ARA_POLICY_RECORDS_BY_ICCID: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::ARA_POLICY,
        &[("iccid", &args[0])],
        &[("records", &Field::Bytes(vec![]))],
    )
});

#[cfg(test)]
pub(crate) const SET_ARA_CLIENT_REGISTRY_LOCKED: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::ARA_CLIENT_REGISTRY,
        &[],
        &[("locked", &Field::Integer(1))],
    )
});

#[cfg(test)]
pub(crate) const SAVE_ARA_POLICY_BY_ICCID_RECORDS_REFRESH: Operation =
    Operation::write(0, |store, _| {
        Ok({
            let mut outcome = Outcome::default();
            for values in {
                let mut selected = Vec::new();
                for profile in store.matching(&layout::PROFILES, &[])? {
                    for card_ara_policy in store.matching(&layout::CARD_ARA_POLICY, &[])? {
                        selected.push(Row(vec![
                            profile["iccid"].clone(),
                            card_ara_policy["records"].clone(),
                            card_ara_policy["refresh"].clone(),
                        ]));
                    }
                }
                selected
            } {
                let mut incoming = layout::ARA_POLICY.blank();
                incoming["iccid"] = values.0[0].clone();
                incoming["records"] = values.0[1].clone();
                incoming["refresh"] = values.0[2].clone();
                #[cfg(test)]
                store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
                let previous = existing(store, &incoming, &["iccid"])?;
                if let Some(previous) = previous {
                    store.erase_record(&previous)?;
                    store.write_record(incoming, None)?
                } else {
                    store.write_record(incoming, None)?
                };
                outcome.changed += 1;
            }
            outcome
        })
    });

#[cfg(test)]
pub(crate) const SUM_SCP81_SESSIONS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let members = store.matching(&layout::SCP81_SESSIONS, &[])?;
        vec![Row(vec![aggregate_sum(members.iter().map(
            |member| -> Result<Field> { Ok(member["attempts"].clone()) },
        ))?])]
    }))
});

#[cfg(all(test, feature = "rsp-v3"))]
removal!(REMOVE_APPLET_FIELDS_BY_ALL, APPLET_FIELDS, &[]);

#[cfg(test)]
projection!(READ_SCP80_COUNTERS, SCP80_COUNTERS, &[], &["sd", "value"]);
