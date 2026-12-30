use super::*;

pub(crate) const SET_RSP_CLOCK_LOWER_TIME: Operation = Operation::write(1, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(&layout::RSP_CLOCK, &[("slot", &Field::Integer(1))])? {
            let mut updated = previous.clone();
            updated["lower_time"] = previous["lower_time"].clone().max(args[0].clone());
            let saved = store.write_record(updated, Some(&previous))?;
            outcome.changed += 1;
            outcome.rows.push(Row(vec![saved["lower_time"].clone()]));
        }
        outcome
    })
});

pub(crate) const CAN_ALLOCATE_NOTIFICATION: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for card in store.matching(&layout::CARD, &[])? {
            selected.push(Row(vec![card["seq"].between(&Field::Integer(0), &args[0])]));
        }
        selected
    }))
});

pub(crate) const NEXT_NOTIFICATION_SEQUENCE: Operation = Operation::write(1, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(&layout::CARD, &[])? {
            if !(previous["seq"].between(&Field::Integer(0), &args[0])).is_true() {
                continue;
            }
            let mut updated = previous.clone();
            updated["seq"] = previous["seq"].arithmetic(&Field::Integer(1), i64::checked_add)?;
            let saved = store.write_record(updated, Some(&previous))?;
            outcome.changed += 1;
            outcome.rows.push(Row(vec![saved["seq"].clone()]));
        }
        outcome
    })
});

insertion!(
    INSERT_NOTIFICATIONS,
    NOTIFICATIONS,
    &["seq", "event", "metadata", "result"],
    Conflict::Reject
);

pub(crate) const PRUNE_NOTIFICATIONS: Operation = Operation::write(2, |store, args| {
    let other_notification = args[0].is_true();
    let mut entries = store.matching(&layout::NOTIFICATIONS, &[])?;
    entries.sort_by(|left, right| right["seq"].cmp(&left["seq"]));
    let same_kind = entries.into_iter().filter(|entry| {
        entry["result"]
            .as_blob()
            .is_ok_and(|result| result.starts_with(&[0x30]) == other_notification)
    });
    erase_records(store, same_kind.skip(args[1].number()?.try_into()?))
});

pub(crate) const REMOVE_NOTIFICATIONS_BY_SEQ_EVENT: Operation =
    Operation::write(2, |store, args| {
        Ok({
            let mut outcome = Outcome::default();
            for previous in store.matching(&layout::NOTIFICATIONS, &[("seq", &args[0])])? {
                if !(previous["event"]
                    .arithmetic(&args[1], |left, right| Some(left & right))?
                    .compare(&Field::Integer(0), |left, right| left != right))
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

pub(crate) const NOTIFICATIONS_METADATA: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for notification in store.matching(&layout::NOTIFICATIONS, &[])? {
            if !(Field::boolean(args[0].clone() == Field::Absent)
                .or(notification["seq"].compare(&args[0], |left, right| left == right)))
            .is_true()
            {
                continue;
            }
            if !(notification["event"]
                .arithmetic(&args[1], |left, right| Some(left & right))?
                .compare(&Field::Integer(0), |left, right| left != right))
            .is_true()
            {
                continue;
            }
            selected.push((
                vec![notification["seq"].clone()],
                Row(vec![notification["metadata"].clone()]),
            ));
        }
        selected.sort_by(|left, right| left.0[0].cmp(&right.0[0]));
        selected.into_iter().map(|(_, row)| row).collect::<Vec<_>>()
    }))
});

pub(crate) const NOTIFICATIONS_RESULT: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for notification in store.matching(&layout::NOTIFICATIONS, &[])? {
            if !(Field::boolean(args[0].clone() == Field::Absent)
                .or(notification["seq"].compare(&args[0], |left, right| left == right)))
            .is_true()
            {
                continue;
            }
            if !(notification["event"]
                .arithmetic(&args[1], |left, right| Some(left & right))?
                .compare(&Field::Integer(0), |left, right| left != right))
            .is_true()
            {
                continue;
            }
            selected.push((
                vec![notification["seq"].clone()],
                Row(vec![notification["result"].clone()]),
            ));
        }
        selected.sort_by(|left, right| left.0[0].cmp(&right.0[0]));
        selected.into_iter().map(|(_, row)| row).collect::<Vec<_>>()
    }))
});

#[cfg(test)]
projection!(CARD_SEQ, CARD, &[], &["seq"]);

#[cfg(test)]
pub(crate) const NOTIFICATIONS_SEQ: Operation = Operation::read(1, |store, args| {
    ordered(
        store,
        &layout::NOTIFICATIONS,
        &[("result", &args[0])],
        &[("seq", false)],
        &["seq"],
        usize::MAX,
    )
});

pub(crate) const REMOVE_NOTIFICATIONS_BY_SEQ_EVENT_STAGE_INTERRUPTION: Operation =
    Operation::write(1, |store, args| {
        erase(
            store,
            &layout::NOTIFICATIONS,
            &[("seq", &args[0]), ("event", &Field::Integer(1))],
        )
    });

pub(crate) const SET_CARD_SEQ_BY_SEQ: Operation = Operation::write(1, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(&layout::CARD, &[("seq", &args[0])])? {
            let mut updated = previous.clone();
            updated["seq"] = previous["seq"].arithmetic(&Field::Integer(1), i64::checked_sub)?;
            store.write_record(updated, Some(&previous))?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const FACTORY_RAT_DER: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::FACTORY_RAT,
        &[("slot", &Field::Integer(1))],
        &["der"],
    )
});

pub(crate) const READ_FACTORY_TRE: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::FACTORY_TRE,
        &[("slot", &Field::Integer(1))],
        &["product_reference", "remote_memory"],
    )
});

pub(crate) const FACTORY_SAS_NUMBER: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::FACTORY_SAS,
        &[("slot", &Field::Integer(1))],
        &["number"],
    )
});

pub(crate) const FACTORY_PP_VERSION: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::FACTORY_PP,
        &[("slot", &Field::Integer(1))],
        &["version"],
    )
});

pub(crate) const READ_FACTORY_CERTIFICATION: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::FACTORY_CERTIFICATION,
        &[("slot", &Field::Integer(1))],
        &["platform_label", "discovery_url"],
    )
});

pub(crate) const FACTORY_ENV_CLASSES_VALUE: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::FACTORY_ENV_CLASSES,
        &[("slot", &Field::Integer(1))],
        &["value"],
    )
});

pub(crate) const FACTORY_UMPC_VALUE: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::FACTORY_UMPC,
        &[("slot", &Field::Integer(1))],
        &["value"],
    )
});

pub(crate) const EUM_INFO_ADDITIONAL_INFO: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::EUM_INFO,
        &[("slot", &Field::Integer(1))],
        &["additional_info"],
    )
});

pub(crate) const ROOT_DISCOVERY_ADDRESS: Operation = Operation::read(0, |store, _| {
    ordered(
        store,
        &layout::ROOT_DISCOVERY,
        &[],
        &[("position", false)],
        &["address"],
        usize::MAX,
    )
});

pub(crate) const READ_FACTORY_DP: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::FACTORY_DP,
        &[("slot", &Field::Integer(1))],
        &["address", "allowed_ci"],
    )
});

pub(crate) const READ_CONFIGURED_DP: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::CONFIGURED_DP,
        &[("slot", &Field::Integer(1))],
        &["address", "allowed_ci"],
    )
});

pub(crate) const REMOVE_PENDING_MEMORY_RESET: Operation = Operation::write(0, |store, _| {
    erase(
        store,
        &layout::PENDING_MEMORY_RESET,
        &[("slot", &Field::Integer(1))],
    )
});

pub(crate) const INSERT_PENDING_MEMORY_RESET: Operation = Operation::write(2, |store, args| {
    insert(
        store,
        &layout::PENDING_MEMORY_RESET,
        &[
            ("slot", &Field::Integer(1)),
            ("port", &args[0]),
            ("mask", &args[1]),
        ],
        Conflict::Reject,
    )
});

pub(crate) const HAS_PENDING_MEMORY_RESET: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::PENDING_MEMORY_RESET,
                &[("slot", &Field::Integer(1))],
            )?
            .is_empty(),
    )]))
});

pub(crate) const SET_PENDING_MEMORY_RESET_MASK: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::PENDING_MEMORY_RESET,
        &[("slot", &Field::Integer(1))],
        &[("mask", &Field::Integer(0))],
    )
});

pub(crate) const READ_PENDING_MEMORY_RESET: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::PENDING_MEMORY_RESET,
        &[("slot", &Field::Integer(1))],
        &["port", "mask"],
    )
});

insertion!(
    INSERT_ROOT_DISCOVERY,
    ROOT_DISCOVERY,
    &["address"],
    Conflict::Reject
);

insertion!(
    INSERT_CARD_BY_EID_MEP_MODE,
    CARD,
    &["eid", "mep_mode"],
    Conflict::Reject
);

insertion!(INSERT_CARD_PORTS, CARD_PORTS, &["port"], Conflict::Reject);

pub(crate) const INSERT_FACTORY_TRE: Operation = Operation::write(2, |store, args| {
    insert(
        store,
        &layout::FACTORY_TRE,
        &[
            ("slot", &Field::Integer(1)),
            ("product_reference", &args[0]),
            ("remote_memory", &args[1]),
        ],
        Conflict::Reject,
    )
});

pub(crate) const INSERT_EUM_INFO: Operation = Operation::write(1, |store, args| {
    insert(
        store,
        &layout::EUM_INFO,
        &[("slot", &Field::Integer(1)), ("additional_info", &args[0])],
        Conflict::Reject,
    )
});

pub(crate) const INSERT_FACTORY_DP: Operation = Operation::write(2, |store, args| {
    insert(
        store,
        &layout::FACTORY_DP,
        &[
            ("slot", &Field::Integer(1)),
            ("address", &args[0]),
            ("allowed_ci", &args[1]),
        ],
        Conflict::Reject,
    )
});

pub(crate) const INSERT_CONFIGURED_DP: Operation = Operation::write(0, |store, _| {
    Ok({
        let mut outcome = Outcome::default();
        for values in project(
            store,
            &layout::FACTORY_DP,
            &[],
            &["slot", "address", "allowed_ci"],
        )?
        .rows
        {
            let mut incoming = layout::CONFIGURED_DP.blank();
            incoming["slot"] = values.0[0].clone();
            incoming["address"] = values.0[1].clone();
            incoming["allowed_ci"] = values.0[2].clone();
            store.write_record(incoming, None)?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const SET_FACTORY_RAT_DER: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::FACTORY_RAT,
        &[("slot", &Field::Integer(1))],
        &[("der", &args[0])],
    )
});

pub(crate) const INSERT_FACTORY_UMPC: Operation = Operation::write(1, |store, args| {
    insert(
        store,
        &layout::FACTORY_UMPC,
        &[("slot", &Field::Integer(1)), ("value", &args[0])],
        Conflict::Reject,
    )
});

pub(crate) const INSERT_FACTORY_ENV_CLASSES: Operation = Operation::write(1, |store, args| {
    insert(
        store,
        &layout::FACTORY_ENV_CLASSES,
        &[("slot", &Field::Integer(1)), ("value", &args[0])],
        Conflict::Reject,
    )
});

pub(crate) const INSERT_FACTORY_CERTIFICATION: Operation = Operation::write(2, |store, args| {
    insert(
        store,
        &layout::FACTORY_CERTIFICATION,
        &[
            ("slot", &Field::Integer(1)),
            ("platform_label", &args[0]),
            ("discovery_url", &args[1]),
        ],
        Conflict::Reject,
    )
});

pub(crate) const INSERT_FACTORY_SAS: Operation = Operation::write(1, |store, args| {
    insert(
        store,
        &layout::FACTORY_SAS,
        &[("slot", &Field::Integer(1)), ("number", &args[0])],
        Conflict::Reject,
    )
});

pub(crate) const INSERT_FACTORY_PP: Operation = Operation::write(1, |store, args| {
    insert(
        store,
        &layout::FACTORY_PP,
        &[("slot", &Field::Integer(1)), ("version", &args[0])],
        Conflict::Reject,
    )
});

projection!(CARD_EID, CARD, &[], &["eid"]);

projection!(CARD_COLD_ATR_HISTORY, CARD, &[], &["cold_atr_history"]);

pub(crate) const READ_CARD_PORTS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let members = store.matching(&layout::CARD_PORTS, &[])?;
        vec![Row(vec![
            aggregate_max(
                members
                    .iter()
                    .map(|member| -> Result<Field> { Ok(member["port"].clone()) }),
            )?,
            Field::Integer(members.len().try_into()?),
        ])]
    }))
});

projection!(CARD_MEP_MODE, CARD, &[], &["mep_mode"]);

projection!(
    READ_CARD_PORTS_BY_PORT,
    CARD_PORTS,
    &["port"],
    &[
        "prior_operational",
        "pending_iccid",
        "pending_enable",
        "terminated"
    ]
);

pub(crate) const SAVE_CARD_PORTS: Operation = Operation::read(5, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for card_port in store.matching(&layout::CARD_PORTS, &[("port", &args[4])])? {
            selected.push(Row(vec![Field::boolean(
                card_port["prior_operational"].clone() == args[0].clone(),
            )
            .and(Field::boolean(
                card_port["pending_iccid"].clone() == args[1].clone(),
            ))
            .and(Field::boolean(
                card_port["pending_enable"].clone() == args[2].clone(),
            ))
            .and(
                card_port["terminated"].compare(&args[3], |left, right| left == right),
            )]));
        }
        selected
    }))
});

pub(crate) const SET_CARD_PORTS_PRIOR_OPERATIONAL: Operation =
    Operation::write(5, |store, args| {
        update_fields(
            store,
            &layout::CARD_PORTS,
            &[("port", &args[4])],
            &[
                ("prior_operational", &args[0]),
                ("pending_iccid", &args[1]),
                ("pending_enable", &args[2]),
                ("terminated", &args[3]),
            ],
        )
    });

projection!(
    READ_RFM_CHAINS,
    RFM_CHAINS,
    &[],
    &["port", "iccid", "context"]
);

pub(crate) const SAVE_RFM_CHAINS: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::RFM_CHAINS.blank();
        incoming["port"] = args[0].clone();
        incoming["iccid"] = args[1].clone();
        incoming["context"] = args[2].clone();
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["port"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["iccid"] = args[1].clone();
            updated["context"] = args[2].clone();
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome
    })
});

removal!(REMOVE_RFM_CHAINS, RFM_CHAINS, &["port"]);

pub(crate) const READ_RPM_PENDING: Operation = Operation::read(0, |store, _| {
    ordered(
        store,
        &layout::RPM_PENDING,
        &[],
        &[("port", false)],
        &["disable_iccid", "delete_disabled", "enable_iccid", "port"],
        usize::MAX,
    )
});

projection!(
    READ_RPM_PENDING_BY_PORT,
    RPM_PENDING,
    &["port"],
    &["disable_iccid", "delete_disabled", "enable_iccid"]
);

pub(crate) const SAVE_RPM_PENDING: Operation = Operation::write(4, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::RPM_PENDING.blank();
        incoming["port"] = args[0].clone();
        incoming["disable_iccid"] = args[1].clone();
        incoming["delete_disabled"] = args[2].clone();
        incoming["enable_iccid"] = args[3].clone();
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["port"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["disable_iccid"] = args[1].clone();
            updated["delete_disabled"] = args[2].clone();
            updated["enable_iccid"] = args[3].clone();
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome
    })
});

removal!(REMOVE_RPM_PENDING, RPM_PENDING, &["port"]);

pub(crate) const INSERT_FACTORY_RAT: Operation = Operation::write(0, |store, _| {
    insert(
        store,
        &layout::FACTORY_RAT,
        &[
            ("slot", &Field::Integer(1)),
            ("der", &Field::Bytes(vec![0xbf, 0x43, 0x2, 0xa0, 0x0])),
        ],
        Conflict::Reject,
    )
});

pub(crate) const INSERT_RSP_CLOCK: Operation = Operation::write(0, |store, _| {
    insert(
        store,
        &layout::RSP_CLOCK,
        &[
            ("slot", &Field::Integer(1)),
            ("lower_time", &current_time()?),
        ],
        Conflict::Reject,
    )
});

pub(crate) const HAS_PENDING_MEMORY_RESET_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read(vec![Row(vec![Field::boolean(
        !({
            let mut selected = Vec::new();
            for pending_memory_reset in store.matching(&layout::PENDING_MEMORY_RESET, &[])? {
                if !(pending_memory_reset["slot"]
                    .compare(&Field::Integer(1), |left, right| left != right)
                    .or(Field::boolean(
                        (project(store, &layout::CARD_PORTS, &[], &["port"])?.rows)
                            .contains(&Row(vec![pending_memory_reset["port"].clone()])),
                    )
                    .negate())
                    .or(pending_memory_reset["mask"]
                        .kind()
                        .compare(&Field::Text("integer".into()), |left, right| left != right))
                    .or(pending_memory_reset["mask"]
                        .between(&Field::Integer(0), &Field::Integer(248))
                        .negate())
                    .or(pending_memory_reset["mask"]
                        .arithmetic(&Field::Integer(7), |left, right| Some(left & right))?
                        .compare(&Field::Integer(0), |left, right| left != right)))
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

pub(crate) const HAS_UICC_SUSPENSION: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(&layout::UICC_SUSPENSION, &[("slot", &Field::Integer(1))])?
            .is_empty(),
    )]))
});

pub(crate) const INSERT_UICC_SUSPENSION: Operation = Operation::write(4, |store, args| {
    insert(
        store,
        &layout::UICC_SUSPENSION,
        &[
            ("slot", &Field::Integer(1)),
            ("token", &args[0]),
            ("issued_ms", &args[1]),
            ("expires_ms", &args[2]),
            ("context", &args[3]),
        ],
        Conflict::Reject,
    )
});

pub(crate) const REMOVE_UICC_SUSPENSION: Operation = Operation::write(0, |store, _| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(&layout::UICC_SUSPENSION, &[("slot", &Field::Integer(1))])? {
            store.erase_record(&previous)?;
            outcome.changed += 1;
            outcome.rows.push(Row(vec![
                previous["token"].clone(),
                previous["issued_ms"].clone(),
                previous["expires_ms"].clone(),
                previous["context"].clone(),
            ]));
        }
        outcome
    })
});

pub(crate) const REMOVE_UICC_SUSPENSION_BY_SLOT: Operation = Operation::write(0, |store, _| {
    erase(
        store,
        &layout::UICC_SUSPENSION,
        &[("slot", &Field::Integer(1))],
    )
});

pub(crate) const ATR_HISTORY_MATCHES: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for card in store.matching(&layout::CARD, &[])? {
            selected.push(Row(vec![Field::boolean(
                card["cold_atr_history"].clone() == args[0].clone(),
            )]));
        }
        selected
    }))
});

pub(crate) const SET_CARD_COLD_ATR_HISTORY: Operation = Operation::write(1, |store, args| {
    update_fields(store, &layout::CARD, &[], &[("cold_atr_history", &args[0])])
});

pub(crate) const CONFIGURED_DP_MATCHES: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        (project(
            store,
            &layout::CONFIGURED_DP,
            &[("slot", &Field::Integer(1))],
            &["address"],
        )?
        .rows)
            .into_iter()
            .next()
            .and_then(|row| row.0.into_iter().next())
            .unwrap_or_default()
            == args[0].clone(),
    )
    .and(Field::boolean(
        (project(
            store,
            &layout::CONFIGURED_DP,
            &[("slot", &Field::Integer(1))],
            &["allowed_ci"],
        )?
        .rows)
            .into_iter()
            .next()
            .and_then(|row| row.0.into_iter().next())
            .unwrap_or_default()
            == args[1].clone(),
    ))]))
});

pub(crate) const SAVE_CONFIGURED_DP: Operation = Operation::write(2, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::CONFIGURED_DP.blank();
        incoming["slot"] = Field::Integer(1);
        incoming["address"] = args[0].clone();
        incoming["allowed_ci"] = args[1].clone();
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["slot"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["address"] = args[0].clone();
            updated["allowed_ci"] = args[1].clone();
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome
    })
});

pub(crate) const REMOVE_CONFIGURED_DP: Operation = Operation::write(0, |store, _| {
    erase(
        store,
        &layout::CONFIGURED_DP,
        &[("slot", &Field::Integer(1))],
    )
});

#[cfg(test)]
pub(crate) const SET_RSP_CLOCK_LOWER_TIME_BY_ALL: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::RSP_CLOCK,
        &[],
        &[("lower_time", &Field::Integer(1735689600))],
    )
});

#[cfg(test)]
pub(crate) const RSP_CLOCK_LOWER_TIME: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::RSP_CLOCK,
        &[("slot", &Field::Integer(1))],
        &["lower_time"],
    )
});

#[cfg(test)]
pub(crate) const CLEAR_CLOCK_FLOOR: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::RSP_CLOCK,
        &[],
        &[("lower_time", &Field::Integer(0))],
    )
});

#[cfg(test)]
projection!(RSP_CLOCK_LOWER_TIME_BY_ALL, RSP_CLOCK, &[], &["lower_time"]);

#[cfg(test)]
pub(crate) const NOTIFICATIONS_RESULT_BY_ALL: Operation = Operation::read(0, |store, _| {
    ordered(
        store,
        &layout::NOTIFICATIONS,
        &[],
        &[("seq", false)],
        &["result"],
        usize::MAX,
    )
});

#[cfg(test)]
pub(crate) const SET_FACTORY_UMPC_VALUE: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::FACTORY_UMPC,
        &[],
        &[("value", &Field::Bytes(vec![0x1e, 0xa, 0x1, 0xff, 0xff]))],
    )
});

#[cfg(test)]
pub(crate) const SET_FACTORY_CERTIFICATION_DISCOVERY_URL: Operation =
    Operation::write(0, |store, _| {
        update_fields(
            store,
            &layout::FACTORY_CERTIFICATION,
            &[],
            &[("discovery_url", &Field::Text("unknown".into()))],
        )
    });

#[cfg(test)]
removal!(REMOVE_FACTORY_CERTIFICATION, FACTORY_CERTIFICATION, &[]);

#[cfg(test)]
pub(crate) const INSERT_FACTORY_UMPC_BY_ALL: Operation = Operation::write(0, |store, _| {
    insert(
        store,
        &layout::FACTORY_UMPC,
        &[
            ("slot", &Field::Integer(1)),
            ("value", &Field::Bytes(vec![0x1e, 0xa, 0x2, 0x0, 0x0])),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const SEED_NOTIFICATION_SEQUENCE: Operation = Operation::write(1, |store, args| {
    update_fields(store, &layout::CARD, &[], &[("seq", &args[0])])
});

#[cfg(test)]
pub(crate) const COUNT_NOTIFICATIONS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::NOTIFICATIONS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const INSERT_NOTIFICATIONS_BY_ALL: Operation = Operation::write(0, |store, _| {
    insert(
        store,
        &layout::NOTIFICATIONS,
        &[
            ("seq", &Field::Integer(1)),
            ("event", &Field::Integer(1)),
            ("metadata", &Field::Bytes(vec![0xbf, 0x2f, 0x0])),
            ("result", &Field::Bytes(vec![0xa1, 0x0])),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const READ_CARD: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for card in store.matching(&layout::CARD, &[])? {
            selected.push(Row(vec![
                Field::Integer(store.matching(&layout::PROFILES, &[])?.len().try_into()?),
                Field::Integer(
                    store
                        .matching(&layout::SUBSCRIPTIONS, &[])?
                        .len()
                        .try_into()?,
                ),
                Field::Integer(
                    store
                        .matching(&layout::NOTIFICATIONS, &[])?
                        .len()
                        .try_into()?,
                ),
                card["seq"].clone(),
            ]));
        }
        selected
    }))
});

#[cfg(test)]
projection!(
    PENDING_MEMORY_RESET_MASK,
    PENDING_MEMORY_RESET,
    &[],
    &["mask"]
);

#[cfg(test)]
pub(crate) const SET_CONFIGURED_DP_ADDRESS: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::CONFIGURED_DP,
        &[("slot", &Field::Integer(1))],
        &[
            ("address", &Field::Text("user.example".into())),
            ("allowed_ci", &args[0]),
        ],
    )
});

#[cfg(test)]
pub(crate) const NOTIFICATIONS_RESULT_BY_SEQ_EVENT: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::NOTIFICATIONS,
        &[("seq", &Field::Integer(1)), ("event", &Field::Integer(16))],
        &["result"],
    )
});

#[cfg(test)]
pub(crate) const READ_NOTIFICATIONS: Operation = Operation::read(0, |store, _| {
    ordered(
        store,
        &layout::NOTIFICATIONS,
        &[],
        &[("seq", false)],
        &["event", "metadata"],
        usize::MAX,
    )
});

#[cfg(test)]
pub(crate) const INSERT_RPM_PENDING: Operation = Operation::write(0, |store, _| {
    Ok({
        let mut outcome = Outcome::default();
        for profile in store.matching(&layout::PROFILES, &[])? {
            insert(
                store,
                &layout::RPM_PENDING,
                &[
                    ("port", &profile["esim_port"]),
                    ("disable_iccid", &profile["iccid"]),
                    ("delete_disabled", &Field::Integer(0)),
                ],
                Conflict::Reject,
            )?;
            outcome.changed += 1;
        }
        outcome
    })
});

#[cfg(test)]
pub(crate) const SET_RPM_PENDING_DELETE_DISABLED: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::RPM_PENDING,
        &[],
        &[("delete_disabled", &args[0])],
    )
});

#[cfg(test)]
projection!(
    RPM_PENDING_DELETE_DISABLED,
    RPM_PENDING,
    &[],
    &["delete_disabled"]
);

#[cfg(test)]
insertion!(
    INSERT_PENDING_MEMORY_RESET_BY_SLOT_PORT_MASK,
    PENDING_MEMORY_RESET,
    &["slot", "port", "mask"],
    Conflict::Reject
);

#[cfg(test)]
projection!(
    READ_PENDING_MEMORY_RESET_BY_ALL,
    PENDING_MEMORY_RESET,
    &[],
    &["slot", "port", "mask"]
);

#[cfg(test)]
removal!(
    REMOVE_PENDING_MEMORY_RESET_BY_ALL,
    PENDING_MEMORY_RESET,
    &[]
);

#[cfg(test)]
pub(crate) const SET_CARD_PORTS_PENDING_ICCID: Operation = Operation::write(3, |store, args| {
    update_fields(
        store,
        &layout::CARD_PORTS,
        &[("port", &args[2])],
        &[("pending_iccid", &args[0]), ("pending_enable", &args[1])],
    )
});

#[cfg(test)]
pub(crate) const SET_CARD_PORTS_TERMINATED: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::CARD_PORTS,
        &[("port", &args[0])],
        &[("terminated", &Field::Integer(1))],
    )
});

#[cfg(test)]
pub(crate) const SET_CARD_PORTS_TERMINATED_BY_PORT: Operation =
    Operation::write(1, |store, args| {
        update_fields(
            store,
            &layout::CARD_PORTS,
            &[("port", &args[0])],
            &[("terminated", &Field::Integer(0))],
        )
    });

#[cfg(test)]
pub(crate) const SET_CARD_PORTS_TERMINATED_BY_PORT_VARIANT_2: Operation =
    Operation::write(0, |store, _| {
        update_fields(
            store,
            &layout::CARD_PORTS,
            &[("port", &Field::Integer(1))],
            &[(
                "terminated",
                &Field::Integer(0).arithmetic(&Field::Integer(1), i64::checked_sub)?,
            )],
        )
    });

#[cfg(test)]
pub(crate) const SET_CARD_PORTS_TERMINATED_BY_PORT_VARIANT_3: Operation =
    Operation::write(0, |store, _| {
        update_fields(
            store,
            &layout::CARD_PORTS,
            &[("port", &Field::Integer(1))],
            &[("terminated", &Field::Integer(1))],
        )
    });

#[cfg(test)]
pub(crate) const COUNT_RFM_CHAINS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store.matching(&layout::RFM_CHAINS, &[])?.len().try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const REL17_BOTH_INSTANCES_RECEIVE_THE_ORIGINAL_BOUNDS_AND_THE_LOWER_LIMIT_UICC_SUSPENSION: Operation = Operation::read(0, |store, _| Ok(Outcome::read({
let mut selected = Vec::new();
for uicc_suspension in store.matching(&layout::UICC_SUSPENSION, &[])? {
selected.push(Row(vec![uicc_suspension["expires_ms"].arithmetic(&uicc_suspension["issued_ms"], i64::checked_sub)?]));
}
selected
})));

#[cfg(test)]
pub(crate) const COUNT_UICC_SUSPENSION: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::UICC_SUSPENSION, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
projection!(UICC_SUSPENSION_CONTEXT, UICC_SUSPENSION, &[], &["context"]);

#[cfg(test)]
pub(crate) const SET_UICC_SUSPENSION_CONTEXT: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::UICC_SUSPENSION,
        &[],
        &[("context", &args[0])],
    )
});

#[cfg(test)]
pub(crate) const SET_UICC_SUSPENSION_ISSUED_MS: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::UICC_SUSPENSION,
        &[],
        &[
            ("issued_ms", &Field::Integer(0)),
            ("expires_ms", &Field::Integer(1)),
        ],
    )
});

#[cfg(test)]
pub(crate) const COLD_RESUME_PRESERVES_COMPLETED_USIM_PAIRING_UICC_SUSPENSION: Operation =
    Operation::read(0, |store, _| {
        Ok(Outcome::read({
            let mut selected = Vec::new();
            for uicc_suspension in store.matching(&layout::UICC_SUSPENSION, &[])? {
                selected.push(Row(vec![
                    uicc_suspension["context"].slice(1_i64, Some(4_i64))?
                ]));
            }
            selected
        }))
    });

#[cfg(test)]
projection!(
    NOTIFICATIONS_RESULT_BY_ALL_CHECK_INSTALLATIONS,
    NOTIFICATIONS,
    &[],
    &["result"]
);

#[cfg(test)]
projection!(
    NOTIFICATIONS_RESULT_BY_SEQ,
    NOTIFICATIONS,
    &["seq"],
    &["result"]
);

#[cfg(test)]
pub(crate) const READ_CARD_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for card in store.matching(&layout::CARD, &[])? {
            selected.push(Row(vec![
                card["seq"].clone(),
                Field::Integer(
                    store
                        .matching(&layout::NOTIFICATIONS, &[])?
                        .len()
                        .try_into()?,
                ),
                Field::Integer(store.matching(&layout::PROFILES, &[])?.len().try_into()?),
            ]));
        }
        selected
    }))
});

#[cfg(test)]
pub(crate) const SET_FACTORY_RAT_DER_BY_ALL: Operation = Operation::write(1, |store, args| {
    update_fields(store, &layout::FACTORY_RAT, &[], &[("der", &args[0])])
});

#[cfg(test)]
pub(crate) const NOTIFICATIONS_RESULT_BY_SEQ_VARIANT_2: Operation =
    Operation::read(0, |store, _| {
        project(
            store,
            &layout::NOTIFICATIONS,
            &[("seq", &Field::Integer(1))],
            &["result"],
        )
    });

#[cfg(test)]
pub(crate) const NOTIFICATIONS_RESULT_BY_EVENT_RESULT: Operation =
    Operation::read(1, |store, args| {
        Ok(Outcome::read({
            let mut selected = Vec::new();
            for notification in store.matching(&layout::NOTIFICATIONS, &[("event", &args[0])])? {
                if !(notification["result"]
                    .slice(1_i64, Some(1_i64))?
                    .compare(&Field::Bytes(vec![0x30]), |left, right| left == right))
                .is_true()
                {
                    continue;
                }
                selected.push(Row(vec![notification["result"].clone()]));
            }
            selected
        }))
    });

#[cfg(test)]
pub(crate) const SET_CARD_EID: Operation = Operation::write(1, |store, args| {
    update_fields(store, &layout::CARD, &[], &[("eid", &args[0])])
});

#[cfg(test)]
insertion!(INSERT_CARD_BY_EID, CARD, &["eid"], Conflict::Reject);

#[cfg(all(test, target_os = "linux"))]
pub(crate) const INSERT_NOTIFICATIONS_BY_ALL_CHECK_INVENTORY: Operation =
    Operation::write(1, |store, args| {
        insert(
            store,
            &layout::NOTIFICATIONS,
            &[
                ("seq", &Field::Integer(21)),
                ("event", &Field::Integer(16)),
                ("metadata", &Field::Bytes(vec![0xbf, 0x2f, 0x0])),
                ("result", &args[0]),
            ],
            Conflict::Reject,
        )
    });

#[cfg(all(test, target_os = "linux"))]
pub(crate) const SET_CARD_PORTS_PENDING_ICCID_BY_PORT: Operation =
    Operation::write(1, |store, args| {
        update_fields(
            store,
            &layout::CARD_PORTS,
            &[("port", &Field::Integer(0))],
            &[
                ("pending_iccid", &args[0]),
                ("pending_enable", &Field::Integer(0)),
            ],
        )
    });
