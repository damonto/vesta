use super::*;

insertion!(
    SAVE_CAT_CDMA_SMS,
    CAT_CDMA_SMS,
    &["iccid", "aid", "envelope", "tpdu"],
    Conflict::Update(&["tpdu"])
);

insertion!(
    SAVE_CAT_CELL_BROADCAST,
    CAT_CELL_BROADCAST,
    &["iccid", "aid", "page"],
    Conflict::Update(&["page"])
);

pub(crate) const REMOVE_CAT_CB_PARTS: Operation = Operation::write(2, |store, args| {
    erase_expired_groups(
        store,
        &layout::CAT_CB_PARTS,
        &[("iccid", &args[0]), ("aid", &args[1])],
        &["header"],
    )
});

pub(crate) const READ_CAT_CB_PARTS: Operation = Operation::read(3, |store, args| {
    ordered(
        store,
        &layout::CAT_CB_PARTS,
        &[("iccid", &args[0]), ("aid", &args[1]), ("header", &args[2])],
        &[("seq", false)],
        &["seq", "total", "data"],
        usize::MAX,
    )
});

pub(crate) const COUNT_CAT_CB_PARTS: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::read({
        let members = store.matching(
            &layout::CAT_CB_PARTS,
            &[("iccid", &args[0]), ("aid", &args[1])],
        )?;
        vec![Row(vec![Field::Integer(
            members
                .iter()
                .map(|member| -> Result<Field> { Ok(member["header"].clone()) })
                .collect::<Result<std::collections::BTreeSet<_>>>()?
                .into_iter()
                .filter(|value| *value != Field::Absent)
                .count()
                .try_into()?,
        )])]
    }))
});

pub(crate) const INSERT_CAT_CB_PARTS: Operation = Operation::write(6, |store, args| {
    insert(
        store,
        &layout::CAT_CB_PARTS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("header", &args[2]),
            ("seq", &args[3]),
            ("total", &args[4]),
            ("data", &args[5]),
            ("received", &current_time()?),
        ],
        Conflict::Reject,
    )
});

removal!(
    REMOVE_CAT_CB_PARTS_BY_HEADER_ICCID_AID,
    CAT_CB_PARTS,
    &["iccid", "aid", "header"]
);

pub(crate) const CAT_MMS_NOTIFICATIONS_DATA: Operation = Operation::read(2, |store, args| {
    project(
        store,
        &layout::CAT_MMS_NOTIFICATIONS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("complete", &Field::Integer(0)),
        ],
        &["data"],
    )
});

pub(crate) const REMOVE_CAT_MMS_NOTIFICATIONS: Operation = Operation::write(2, |store, args| {
    erase(
        store,
        &layout::CAT_MMS_NOTIFICATIONS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("complete", &Field::Integer(0)),
        ],
    )
});

insertion!(
    SAVE_CAT_MMS_NOTIFICATIONS,
    CAT_MMS_NOTIFICATIONS,
    &["iccid", "aid", "complete", "data"],
    Conflict::Update(&["data"])
);

pub(crate) const COUNT_CAT_MMS_TRANSFERS: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(
                &layout::CAT_MMS_TRANSFERS,
                &[
                    ("iccid", &args[0]),
                    ("aid", &args[1]),
                    ("complete", &Field::Integer(0)),
                ],
            )?
            .len()
            .try_into()?,
    )]))
});

pub(crate) const SAVE_CAT_MMS_TRANSFERS: Operation = Operation::write(5, |store, args| {
    insert(
        store,
        &layout::CAT_MMS_TRANSFERS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("path", &args[2]),
            ("identifier", &args[3]),
            ("submission", &args[4]),
            ("complete", &Field::Integer(0)),
            ("data", &Field::Bytes(vec![])),
        ],
        Conflict::Ignore,
    )
});

pub(crate) const UPDATE_TRANSFER_CAT_MMS_TRANSFERS: Operation =
    Operation::read(5, |store, args| {
        Ok(Outcome::read({
            let mut selected = Vec::new();
            for cat_mms_transfers in store.matching(
                &layout::CAT_MMS_TRANSFERS,
                &[
                    ("iccid", &args[0]),
                    ("aid", &args[1]),
                    ("path", &args[2]),
                    ("identifier", &args[3]),
                    ("submission", &args[4]),
                    ("complete", &Field::Integer(0)),
                ],
            )? {
                selected.push(Row(vec![cat_mms_transfers["data"].length()?]));
            }
            selected
        }))
    });

pub(crate) const REMOVE_CAT_MMS_TRANSFERS: Operation = Operation::write(5, |store, args| {
    erase(
        store,
        &layout::CAT_MMS_TRANSFERS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("path", &args[2]),
            ("identifier", &args[3]),
            ("submission", &args[4]),
            ("complete", &Field::Integer(0)),
        ],
    )
});

pub(crate) const REMOVE_CAT_MMS_TRANSFERS_BY_COMPLETE_ICCID_AID: Operation =
    Operation::write(2, |store, args| {
        erase(
            store,
            &layout::CAT_MMS_TRANSFERS,
            &[
                ("iccid", &args[0]),
                ("aid", &args[1]),
                ("complete", &Field::Integer(1)),
            ],
        )
    });

pub(crate) const SET_CAT_MMS_TRANSFERS_DATA: Operation = Operation::write(7, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(
            &layout::CAT_MMS_TRANSFERS,
            &[
                ("iccid", &args[0]),
                ("aid", &args[1]),
                ("path", &args[2]),
                ("identifier", &args[3]),
                ("submission", &args[4]),
                ("complete", &Field::Integer(0)),
            ],
        )? {
            if !(args[6]
                .clone()
                .compare(&Field::Integer(0), |left, right| left == right)
                .or(Field::boolean(
                    !store
                        .matching(
                            &layout::CAT_MMS_TRANSFERS,
                            &[
                                ("iccid", &args[0]),
                                ("aid", &args[1]),
                                ("complete", &Field::Integer(1)),
                            ],
                        )?
                        .is_empty(),
                )
                .negate()))
            .is_true()
            {
                continue;
            }
            let mut updated = previous.clone();
            updated["data"] = previous["data"]
                .clone()
                .concatenate(args[5].clone())?
                .into_bytes()?;
            updated["complete"] = args[6].clone();
            store.write_record(updated, Some(&previous))?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const HAS_SCP80_SMS_SUBMIT: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(&layout::SCP80_SMS_SUBMIT, &[("iccid", &args[0])])?
            .is_empty(),
    )]))
});

projection!(
    SCP80_SMS_SUBMIT_COMMAND,
    SCP80_SMS_SUBMIT,
    &["iccid"],
    &["command"]
);

pub(crate) const READ_SCP80_SMS_SUBMIT_PARTS: Operation = Operation::read(1, |store, args| {
    ordered(
        store,
        &layout::SCP80_SMS_SUBMIT_PARTS,
        &[("iccid", &args[0])],
        &[("seq", false)],
        &["seq", "command"],
        1,
    )
});

pub(crate) const SET_SCP80_SMS_SUBMIT_COMMAND: Operation = Operation::write(2, |store, args| {
    update_fields(
        store,
        &layout::SCP80_SMS_SUBMIT,
        &[("iccid", &args[1])],
        &[("command", &args[0])],
    )
});

removal!(
    REMOVE_SCP80_SMS_SUBMIT_PARTS,
    SCP80_SMS_SUBMIT_PARTS,
    &["iccid", "seq"]
);

removal!(REMOVE_SCP80_SMS_SUBMIT, SCP80_SMS_SUBMIT, &["iccid"]);

insertion!(
    INSERT_SCP80_SMS_SUBMIT,
    SCP80_SMS_SUBMIT,
    &["iccid", "command"],
    Conflict::Reject
);

pub(crate) const SAVE_SCP80_SMS_REFS: Operation = Operation::write(1, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::SCP80_SMS_REFS.blank();
        incoming["iccid"] = args[0].clone();
        incoming["ref"] = Field::Integer(0);
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid"])?;
        let saved = if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["ref"] = previous["ref"]
                .arithmetic(&Field::Integer(1), i64::checked_add)?
                .arithmetic(&Field::Integer(65536), i64::checked_rem)?;
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome.rows.push(Row(vec![saved["ref"].clone()]));
        outcome
    })
});

insertion!(
    INSERT_SCP80_SMS_SUBMIT_PARTS,
    SCP80_SMS_SUBMIT_PARTS,
    &["iccid", "seq", "command"],
    Conflict::Reject
);

pub(crate) const REMOVE_CAT_SMS_PARTS: Operation = Operation::write(2, |store, args| {
    erase_expired_groups(
        store,
        &layout::CAT_SMS_PARTS,
        &[("iccid", &args[0]), ("aid", &args[1])],
        &["sender", "ref"],
    )
});

pub(crate) const READ_CAT_SMS_PARTS: Operation = Operation::read(4, |store, args| {
    let segments = store.matching(
        &layout::CAT_SMS_PARTS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("sender", &args[2]),
            ("ref", &args[3]),
        ],
    )?;
    let mut counts = std::collections::BTreeMap::new();
    for part in segments {
        let header = (
            part["total"].clone(),
            part["pid"].clone(),
            part["dcs"].clone(),
        );
        *counts.entry(header).or_insert(0i64) += 1;
    }
    Ok(Outcome::read(
        counts
            .into_iter()
            .map(|((total, pid, dcs), count)| Row(vec![total, pid, dcs, Field::Integer(count)]))
            .collect(),
    ))
});

pub(crate) const COUNT_CAT_SMS_PARTS: Operation = Operation::read(2, |store, args| {
    let segments = store.matching(
        &layout::CAT_SMS_PARTS,
        &[("iccid", &args[0]), ("aid", &args[1])],
    )?;
    let groups: std::collections::BTreeSet<_> = segments
        .iter()
        .map(|part| (&part["sender"], &part["ref"]))
        .collect();
    Ok(Outcome::one(vec![Field::Integer(groups.len().try_into()?)]))
});

projection!(
    READ_CAT_SMS_PARTS_BY_SEQ_REF_SENDER_ICCID,
    CAT_SMS_PARTS,
    &["iccid", "aid", "sender", "ref", "seq"],
    &["data", "secured"]
);

pub(crate) const INSERT_CAT_SMS_PARTS: Operation = Operation::write(10, |store, args| {
    insert(
        store,
        &layout::CAT_SMS_PARTS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("sender", &args[2]),
            ("ref", &args[3]),
            ("seq", &args[4]),
            ("total", &args[5]),
            ("pid", &args[6]),
            ("dcs", &args[7]),
            ("data", &args[8]),
            ("secured", &args[9]),
            ("received", &current_time()?),
        ],
        Conflict::Reject,
    )
});

pub(crate) const READ_CAT_SMS_PARTS_BY_REF_SENDER_ICCID_AID: Operation =
    Operation::read(4, |store, args| {
        ordered(
            store,
            &layout::CAT_SMS_PARTS,
            &[
                ("iccid", &args[0]),
                ("aid", &args[1]),
                ("sender", &args[2]),
                ("ref", &args[3]),
            ],
            &[("seq", false)],
            &["seq", "data", "secured"],
            usize::MAX,
        )
    });

insertion!(
    SAVE_CAT_SMS_ASSEMBLED,
    CAT_SMS_ASSEMBLED,
    &[
        "iccid",
        "aid",
        "sender",
        "pid",
        "dcs",
        "data",
        "user_header"
    ],
    Conflict::Update(&["sender", "pid", "dcs", "data", "user_header"])
);

removal!(
    REMOVE_CAT_SMS_PARTS_BY_REF_SENDER_ICCID_AID,
    CAT_SMS_PARTS,
    &["iccid", "aid", "sender", "ref"]
);

insertion!(
    SAVE_CAT_SMS_PP,
    CAT_SMS_PP,
    &["iccid", "aid", "envelope"],
    Conflict::Update(&["envelope"])
);

pub(crate) const REMOVE_SCP80_USSD_PARTS: Operation = Operation::write(2, |store, args| {
    erase_expired_groups(
        store,
        &layout::SCP80_USSD_PARTS,
        &[("iccid", &args[0]), ("aid", &args[1])],
        &["ref"],
    )
});

pub(crate) const READ_SCP80_USSD_PARTS: Operation = Operation::read(4, |store, args| {
    Ok(Outcome::read({
        let members = store.matching(
            &layout::SCP80_USSD_PARTS,
            &[("iccid", &args[0]), ("aid", &args[1]), ("ref", &args[2])],
        )?;
        vec![Row(vec![
            aggregate_min(
                members
                    .iter()
                    .map(|member| -> Result<Field> { Ok(member["total"].clone()) }),
            )?,
            Field::Integer(members.len().try_into()?),
            aggregate_max(members.iter().map(|member| -> Result<Field> {
                Ok(
                    if member["seq"]
                        .compare(&args[3], |left, right| left == right)
                        .is_true()
                    {
                        member["data"].clone()
                    } else {
                        Field::Absent
                    },
                )
            }))?,
        ])]
    }))
});

pub(crate) const COUNT_SCP80_USSD_PARTS: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::read({
        let members = store.matching(
            &layout::SCP80_USSD_PARTS,
            &[("iccid", &args[0]), ("aid", &args[1])],
        )?;
        vec![Row(vec![Field::Integer(
            members
                .iter()
                .map(|member| -> Result<Field> { Ok(member["ref"].clone()) })
                .collect::<Result<std::collections::BTreeSet<_>>>()?
                .into_iter()
                .filter(|value| *value != Field::Absent)
                .count()
                .try_into()?,
        )])]
    }))
});

pub(crate) const INSERT_SCP80_USSD_PARTS: Operation = Operation::write(6, |store, args| {
    insert(
        store,
        &layout::SCP80_USSD_PARTS,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("ref", &args[2]),
            ("total", &args[3]),
            ("seq", &args[4]),
            ("data", &args[5]),
            ("received", &current_time()?),
        ],
        Conflict::Reject,
    )
});

pub(crate) const READ_SCP80_USSD_PARTS_BY_ALL: Operation = Operation::read(5, |store, args| {
    Ok(Outcome::read({
        let mut combined = project(
            store,
            &layout::SCP80_USSD_PARTS,
            &[("iccid", &args[0]), ("aid", &args[1]), ("ref", &args[2])],
            &["data", "seq"],
        )?
        .rows;
        combined.extend(vec![Row(vec![args[3].clone(), args[4].clone()])]);
        combined.sort_by(|left, right| left.0[1].cmp(&right.0[1]));
        combined
    }))
});

removal!(
    REMOVE_SCP80_USSD_PARTS_BY_REF_ICCID_AID,
    SCP80_USSD_PARTS,
    &["iccid", "aid", "ref"]
);

pub(crate) const HAS_SCP80_NAA_USSD_SUBMIT: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::read(vec![Row(vec![Field::boolean(
        !({
            let mut combined = {
                let mut selected = Vec::new();
                for scp80_naa_ussd_submit in store.matching(
                    &layout::SCP80_NAA_USSD_SUBMIT,
                    &[("iccid", &args[0]), ("aid", &args[1])],
                )? {
                    if !(Field::boolean(scp80_naa_ussd_submit["packet"].clone() == Field::Absent)
                        .negate())
                    .is_true()
                    {
                        continue;
                    }
                    selected.push(Row(vec![Field::Integer(1)]));
                }
                selected
            };
            combined.extend({
                let mut selected = Vec::new();
                for _scp80_short_ussd_submit in store.matching(
                    &layout::SCP80_SHORT_USSD_SUBMIT,
                    &[("iccid", &args[0]), ("aid", &args[1])],
                )? {
                    selected.push(Row(vec![Field::Integer(1)]));
                }
                selected
            });
            combined
        })
        .is_empty(),
    )])]))
});

insertion!(
    INSERT_SCP80_SHORT_USSD_SUBMIT,
    SCP80_SHORT_USSD_SUBMIT,
    &["iccid", "aid", "packet"],
    Conflict::Reject
);

pub(crate) const SAVE_SCP80_NAA_USSD_SUBMIT: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::SCP80_NAA_USSD_SUBMIT.blank();
        incoming["iccid"] = args[0].clone();
        incoming["aid"] = args[1].clone();
        incoming["ref"] = Field::Integer(0);
        incoming["seq"] = Field::Integer(1);
        incoming["packet"] = args[2].clone();
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid", "aid"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            if !(Field::boolean(previous["packet"].clone() == Field::Absent)).is_true() {
                return Ok(Outcome::default());
            }
            updated["ref"] = previous["ref"]
                .arithmetic(&Field::Integer(1), i64::checked_add)?
                .arithmetic(&Field::Integer(256), i64::checked_rem)?;
            updated["seq"] = Field::Integer(1);
            updated["packet"] = incoming["packet"].clone();
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome
    })
});

pub(crate) const READ_SCP80_NAA_USSD_SUBMIT: Operation = Operation::read(3, |store, args| {
    Ok(Outcome::read({
        let mut combined = {
            let mut selected = Vec::new();
            for scp80_naa_ussd_submit in store.matching(
                &layout::SCP80_NAA_USSD_SUBMIT,
                &[("iccid", &args[0]), ("aid", &args[1])],
            )? {
                if !(Field::boolean(scp80_naa_ussd_submit["packet"].clone() == Field::Absent)
                    .negate())
                .is_true()
                {
                    continue;
                }
                selected.push(Row(vec![
                    scp80_naa_ussd_submit["ref"].clone(),
                    scp80_naa_ussd_submit["seq"].clone(),
                    scp80_naa_ussd_submit["packet"]
                        .length()?
                        .arithmetic(&args[2], i64::checked_add)?
                        .arithmetic(&Field::Integer(1), i64::checked_sub)?
                        .arithmetic(&args[2], i64::checked_div)?,
                    scp80_naa_ussd_submit["packet"].slice(
                        scp80_naa_ussd_submit["seq"]
                            .arithmetic(&Field::Integer(1), i64::checked_sub)?
                            .arithmetic(&args[2], i64::checked_mul)?
                            .arithmetic(&Field::Integer(1), i64::checked_add)?
                            .number()?,
                        Some(args[2].clone().number()?),
                    )?,
                ]));
            }
            selected
        };
        combined.extend({
            let mut selected = Vec::new();
            for scp80_short_ussd_submit in store.matching(
                &layout::SCP80_SHORT_USSD_SUBMIT,
                &[("iccid", &args[0]), ("aid", &args[1])],
            )? {
                selected.push(Row(vec![
                    Field::Integer(0),
                    Field::Integer(1),
                    Field::Integer(1),
                    scp80_short_ussd_submit["packet"].clone(),
                ]));
            }
            selected
        });
        combined
    }))
});

removal!(
    REMOVE_SCP80_SHORT_USSD_SUBMIT,
    SCP80_SHORT_USSD_SUBMIT,
    &["iccid", "aid"]
);

pub(crate) const SET_SCP80_NAA_USSD_SUBMIT_SEQ: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(
            &layout::SCP80_NAA_USSD_SUBMIT,
            &[("iccid", &args[0]), ("aid", &args[1])],
        )? {
            if !(previous["seq"]
                .arithmetic(&args[2], i64::checked_mul)?
                .compare(&previous["packet"].length()?, |left, right| left < right))
            .is_true()
            {
                continue;
            }
            let mut updated = previous.clone();
            updated["seq"] = previous["seq"].arithmetic(&Field::Integer(1), i64::checked_add)?;
            store.write_record(updated, Some(&previous))?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const SET_SCP80_NAA_USSD_SUBMIT_PACKET: Operation =
    Operation::write(4, |store, args| {
        Ok({
            let mut outcome = Outcome::default();
            for previous in store.matching(
                &layout::SCP80_NAA_USSD_SUBMIT,
                &[("iccid", &args[0]), ("aid", &args[1])],
            )? {
                if !(Field::boolean(previous["packet"].clone() == Field::Absent).negate()).is_true()
                {
                    continue;
                }
                if !(args[2].clone().negate().or(previous["seq"]
                    .arithmetic(&args[3], i64::checked_mul)?
                    .compare(&previous["packet"].length()?, |left, right| left >= right)))
                .is_true()
                {
                    continue;
                }
                let mut updated = previous.clone();
                updated["packet"] = Field::Absent;
                store.write_record(updated, Some(&previous))?;
                outcome.changed += 1;
            }
            outcome
        })
    });

pub(crate) const REMOVE_CAT_PROSE_REPORTS: Operation = Operation::write(4, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(
            &layout::CAT_PROSE_REPORTS,
            &[
                ("id", &args[0]),
                ("iccid", &args[1]),
                ("aid", &args[2]),
                ("server", &args[3]),
            ],
        )? {
            if !(Field::boolean(previous["transaction_id"].clone() == Field::Absent).negate())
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

pub(crate) const READ_CAT_PROSE_REPORTS: Operation = Operation::read(3, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for cat_prose_report in store.matching(
            &layout::CAT_PROSE_REPORTS,
            &[("iccid", &args[0]), ("aid", &args[1]), ("server", &args[2])],
        )? {
            let mut joined = store.matching(&layout::CAT_PROSE_ATTEMPTS, &[])?;
            let mut matching_join = Vec::new();
            for cat_prose_attempt in joined {
                if !(cat_prose_attempt["report"]
                    .compare(&cat_prose_report["id"], |left, right| left == right))
                .is_true()
                {
                    continue;
                }
                matching_join.push(cat_prose_attempt);
            }
            joined = matching_join;
            if joined.is_empty() {
                joined.push(layout::CAT_PROSE_ATTEMPTS.empty());
            }
            for cat_prose_attempt in joined {
                if !(Field::boolean(cat_prose_report["transaction_id"].clone() == Field::Absent)
                    .negate())
                .is_true()
                {
                    continue;
                }
                if !(Field::boolean(cat_prose_attempt["retry_after"].clone() == Field::Absent)
                    .or(cat_prose_attempt["retry_after"]
                        .compare(&current_time()?, |left, right| left <= right)))
                .is_true()
                {
                    continue;
                }
                selected.push((
                    vec![cat_prose_report["id"].clone()],
                    Row(vec![
                        cat_prose_report["id"].clone(),
                        cat_prose_report["transaction_id"].clone(),
                    ]),
                ));
            }
        }
        selected.sort_by(|left, right| left.0[0].cmp(&right.0[0]));
        let selected = selected.into_iter().map(|(_, row)| row).collect::<Vec<_>>();
        selected
            .into_iter()
            .take(usize::try_from(1_i64).unwrap_or(usize::MAX))
            .collect::<Vec<_>>()
    }))
});

projection!(
    CAT_PROSE_REPORTS_DATA,
    CAT_PROSE_REPORTS,
    &["id"],
    &["data"]
);

pub(crate) const SAVE_CAT_PROSE_ATTEMPTS: Operation = Operation::write(1, |store, args| {
    insert(
        store,
        &layout::CAT_PROSE_ATTEMPTS,
        &[
            ("report", &args[0]),
            (
                "retry_after",
                &current_time()?.arithmetic(&Field::Integer(60), i64::checked_add)?,
            ),
        ],
        Conflict::Update(&["retry_after"]),
    )
});

pub(crate) const READ_CAT_PROSE_REPORTS_BY_TRANSACTION_ID_SERVER_ICCID_AID: Operation =
    Operation::read(3, |store, args| {
        Ok(Outcome::read({
            let mut selected = Vec::new();
            for cat_prose_report in store.matching(
                &layout::CAT_PROSE_REPORTS,
                &[("iccid", &args[0]), ("aid", &args[1]), ("server", &args[2])],
            )? {
                if !(Field::boolean(cat_prose_report["transaction_id"].clone() == Field::Absent))
                    .is_true()
                {
                    continue;
                }
                selected.push(Row(vec![
                    cat_prose_report["id"].clone(),
                    cat_prose_report["data"].clone(),
                ]));
            }
            selected
        }))
    });

pub(crate) const REMOVE_CAT_PROSE_REPORTS_BY_ID_TRANSACTION_ID: Operation =
    Operation::write(1, |store, args| {
        Ok({
            let mut outcome = Outcome::default();
            for previous in store.matching(&layout::CAT_PROSE_REPORTS, &[("id", &args[0])])? {
                if !(Field::boolean(previous["transaction_id"].clone() == Field::Absent)).is_true()
                {
                    continue;
                }
                store.erase_record(&previous)?;
                outcome.changed += 1;
            }
            outcome
        })
    });

pub(crate) const HAS_CAT_PROSE_REPORTS: Operation = Operation::read(5, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::CAT_PROSE_REPORTS,
                &[
                    ("iccid", &args[0]),
                    ("aid", &args[1]),
                    ("server", &args[2]),
                    ("transaction_id", &args[3]),
                    ("data", &args[4]),
                ],
            )?
            .is_empty(),
    )]))
});

pub(crate) const SET_CAT_PROSE_REPORTS_TRANSACTION_ID: Operation =
    Operation::write(3, |store, args| {
        Ok({
            let mut outcome = Outcome::default();
            for previous in store.matching(&layout::CAT_PROSE_REPORTS, &[("id", &args[2])])? {
                if !(Field::boolean(previous["transaction_id"].clone() == Field::Absent)).is_true()
                {
                    continue;
                }
                let mut updated = previous.clone();
                updated["transaction_id"] = args[0].clone();
                updated["data"] = args[1].clone();
                store.write_record(updated, Some(&previous))?;
                outcome.changed += 1;
            }
            outcome
        })
    });

pub(crate) const COUNT_CAT_PROSE_REPORTS: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(
                &layout::CAT_PROSE_REPORTS,
                &[("iccid", &args[0]), ("aid", &args[1])],
            )?
            .len()
            .try_into()?,
    )]))
});

insertion!(
    INSERT_CAT_PROSE_REPORTS,
    CAT_PROSE_REPORTS,
    &["iccid", "aid", "server", "transaction_id", "data"],
    Conflict::Reject
);

pub(crate) const READ_CAT_FILE_UPDATES: Operation = Operation::read(0, |store, _| {
    ordered(
        store,
        &layout::CAT_FILE_UPDATES,
        &[],
        &[("port", false), ("channel", false)],
        &["port", "channel", "iccid", "aid", "path", "tag"],
        usize::MAX,
    )
});

removal!(REMOVE_CAT_FILE_UPDATES, CAT_FILE_UPDATES, &["port"]);

insertion!(
    INSERT_CAT_FILE_UPDATES,
    CAT_FILE_UPDATES,
    &["port", "channel", "iccid", "aid", "path", "tag"],
    Conflict::Reject
);

#[cfg(test)]
pub(crate) const READ_CAT_MMS_TRANSFERS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for cat_mms_transfers in store.matching(&layout::CAT_MMS_TRANSFERS, &[])? {
            selected.push((
                vec![Field::Integer(1), Field::Integer(2)],
                Row(vec![
                    cat_mms_transfers["submission"].clone(),
                    cat_mms_transfers["complete"].clone(),
                    cat_mms_transfers["data"].clone(),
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

#[cfg(test)]
pub(crate) const CAT_MMS_TRANSFERS_DATA: Operation = Operation::read(0, |store, _| {
    project(
        store,
        &layout::CAT_MMS_TRANSFERS,
        &[
            ("identifier", &Field::Bytes(vec![0x2])),
            ("complete", &Field::Integer(0)),
        ],
        &["data"],
    )
});

#[cfg(test)]
pub(crate) const CAT_MMS_TRANSFERS_DATA_BY_IDENTIFIER_COMPLETE: Operation =
    Operation::read(1, |store, args| {
        project(
            store,
            &layout::CAT_MMS_TRANSFERS,
            &[
                ("identifier", &Field::Bytes(vec![0x1])),
                ("complete", &args[0]),
            ],
            &["data"],
        )
    });

#[cfg(test)]
pub(crate) const COUNT_CAT_MMS_TRANSFERS_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::CAT_MMS_TRANSFERS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
projection!(
    CAT_MMS_NOTIFICATIONS_DATA_BY_COMPLETE_ICCID_AID,
    CAT_MMS_NOTIFICATIONS,
    &["iccid", "aid", "complete"],
    &["data"]
);

#[cfg(test)]
pub(crate) const COUNT_SCP80_SMS_SUBMIT_PARTS: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::SCP80_SMS_SUBMIT_PARTS, &[("iccid", &args[0])])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_SCP80_SMS_SUBMIT_PARTS_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::SCP80_SMS_SUBMIT_PARTS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_CAT_SMS_PARTS_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::CAT_SMS_PARTS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const SET_CAT_SMS_PARTS_RECEIVED: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::CAT_SMS_PARTS,
        &[("seq", &Field::Integer(1))],
        &[(
            "received",
            &current_time()?.arithmetic(&Field::Integer(86401), i64::checked_sub)?,
        )],
    )
});

#[cfg(test)]
projection!(CAT_SMS_ASSEMBLED_DATA, CAT_SMS_ASSEMBLED, &[], &["data"]);

#[cfg(test)]
projection!(CAT_SMS_PARTS_DATA, CAT_SMS_PARTS, &[], &["data"]);

#[cfg(test)]
pub(crate) const READ_CAT_SMS_ASSEMBLED: Operation = Operation::read(0, |store, _| {
    ordered(
        store,
        &layout::CAT_SMS_ASSEMBLED,
        &[],
        &[("aid", false)],
        &["aid", "data"],
        usize::MAX,
    )
});

#[cfg(test)]
pub(crate) const READ_CAT_CB_PARTS_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read(vec![Row(vec![
        Field::Integer(
            store
                .matching(&layout::CAT_CB_PARTS, &[])?
                .len()
                .try_into()?,
        ),
        {
            let members = store.matching(&layout::SCP80_COUNTERS, &[])?;
            aggregate_max(
                members
                    .iter()
                    .map(|member| -> Result<Field> { Ok(member["value"].clone()) }),
            )?
            .or_value(Field::Integer(0))
        },
    ])]))
});

#[cfg(test)]
pub(crate) const COUNT_CAT_CDMA_SMS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::CAT_CDMA_SMS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const CAT_CDMA_SMS_TPDU: Operation = Operation::read(1, |store, args| {
    project(
        store,
        &layout::CAT_CDMA_SMS,
        &[("aid", &args[0]), ("envelope", &Field::Integer(209))],
        &["tpdu"],
    )
});

#[cfg(test)]
pub(crate) const COUNT_SCP80_USSD_PARTS_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::SCP80_USSD_PARTS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const READ_CAT_CELL_BROADCAST: Operation = Operation::read(0, |store, _| {
    ordered(
        store,
        &layout::CAT_CELL_BROADCAST,
        &[],
        &[("iccid", false)],
        &["iccid", "aid", "page"],
        usize::MAX,
    )
});

#[cfg(test)]
projection!(
    READ_CAT_CELL_BROADCAST_BY_ALL,
    CAT_CELL_BROADCAST,
    &[],
    &["iccid", "aid", "page"]
);

#[cfg(test)]
pub(crate) const COUNT_CAT_CELL_BROADCAST: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::CAT_CELL_BROADCAST, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
projection!(READ_CAT_SMS_PP, CAT_SMS_PP, &[], &["iccid", "envelope"]);

#[cfg(test)]
pub(crate) const COUNT_CAT_SMS_PP: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store.matching(&layout::CAT_SMS_PP, &[])?.len().try_into()?,
    )]))
});

#[cfg(test)]
projection!(CAT_SMS_PP_ENVELOPE, CAT_SMS_PP, &[], &["envelope"]);

#[cfg(test)]
projection!(
    READ_CAT_SMS_ASSEMBLED_BY_ALL,
    CAT_SMS_ASSEMBLED,
    &[],
    &["user_header", "sender"]
);

#[cfg(test)]
pub(crate) const SET_CAT_PROSE_ATTEMPTS_RETRY_AFTER: Operation =
    Operation::write(1, |store, args| {
        Ok({
            let mut outcome = Outcome::default();
            for previous in store.matching(&layout::CAT_PROSE_ATTEMPTS, &[])? {
                if !(previous["retry_after"]
                    .compare(&Field::Integer(0), |left, right| left > right))
                .is_true()
                {
                    continue;
                }
                let mut updated = previous.clone();
                updated["retry_after"] = args[0].clone();
                store.write_record(updated, Some(&previous))?;
                outcome.changed += 1;
            }
            outcome
        })
    });

#[cfg(test)]
pub(crate) const COUNT_CAT_PROSE_REPORTS_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::CAT_PROSE_REPORTS, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const SET_CAT_PROSE_ATTEMPTS_RETRY_AFTER_BY_ALL: Operation =
    Operation::write(0, |store, _| {
        update_fields(
            store,
            &layout::CAT_PROSE_ATTEMPTS,
            &[],
            &[("retry_after", &Field::Integer(0))],
        )
    });

#[cfg(test)]
pub(crate) const CAT_PROSE_REPORTS_DATA_BY_TRANSACTION_ID: Operation =
    Operation::read(0, |store, _| {
        project(
            store,
            &layout::CAT_PROSE_REPORTS,
            &[("transaction_id", &Field::Integer(42))],
            &["data"],
        )
    });

#[cfg(test)]
pub(crate) const COUNT_CAT_PROSE_REPORTS_BY_TRANSACTION_ID: Operation =
    Operation::read(0, |store, _| {
        Ok(Outcome::one(vec![Field::Integer(
            store
                .matching(
                    &layout::CAT_PROSE_REPORTS,
                    &[("transaction_id", &Field::Integer(42))],
                )?
                .len()
                .try_into()?,
        )]))
    });

fn erase_expired_groups(
    store: &Store,
    table: &'static super::super::records::Definition,
    owner: &[(&str, &Field)],
    group_fields: &[&str],
) -> Result<Outcome> {
    let cutoff = current_time()?.number()? - 86400;
    let mut groups = std::collections::BTreeMap::<Vec<Field>, (i64, Vec<Record>)>::new();
    for record in store.matching(table, owner)? {
        let key = group_fields
            .iter()
            .map(|name| record[*name].clone())
            .collect();
        let received = record["received"].number()?;
        let (latest, parts) = groups.entry(key).or_insert_with(|| (received, Vec::new()));
        *latest = (*latest).max(received);
        parts.push(record);
    }
    erase_records(
        store,
        groups
            .into_values()
            .filter(|(latest, _)| *latest < cutoff)
            .flat_map(|(_, parts)| parts),
    )
}
