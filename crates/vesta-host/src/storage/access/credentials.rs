use super::*;

#[cfg(any(test, feature = "cli-support"))]
insertion!(
    INSERT_CSIM_SERVICE_KEY,
    CSIM_SERVICE_KEY,
    &["iccid", "aid", "service", "service_key"],
    Conflict::Reject
);

projection!(
    READ_CSIM_BAK,
    CSIM_BAK,
    &["iccid"],
    &["aid", "fid", "metadata"]
);

removal!(
    REMOVE_CSIM_BAK,
    CSIM_BAK,
    &["iccid", "aid", "fid", "metadata"]
);

projection!(SIM_AKA_BINDING_AID, SIM_AKA_BINDING, &["iccid"], &["aid"]);

#[cfg(any(test, feature = "cli-support"))]
insertion!(
    SAVE_SIM_AKA_BINDING,
    SIM_AKA_BINDING,
    &["iccid", "aid"],
    Conflict::Ignore
);

#[cfg(any(test, feature = "cli-support"))]
pub(crate) const INSERT_CSIM_OTASP_PASSWORD: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::CSIM_OTASP_PASSWORD.blank();
        incoming["iccid"] = args[0].clone();
        incoming["aid"] = args[1].clone();
        incoming["password"] = args[2].clone();
        store.write_record(incoming, None)?;
        outcome.changed += 1;
        outcome.rows.push(Row(vec![Field::Integer(1)]));
        outcome
    })
});

projection!(
    CSIM_OTASP_PASSWORD_PASSWORD,
    CSIM_OTASP_PASSWORD,
    &["iccid", "aid"],
    &["password"]
);

pub(crate) struct GbaMaster {
    pub(crate) key: zeroize::Zeroizing<[u8; 32]>,
    pub(crate) connections: u32,
    pub(crate) counter_limit: [u8; 16],
}

pub(crate) struct GbaBinding<'a> {
    pub(crate) iccid: [u8; 10],
    pub(crate) endpoint: &'a [u8],
    pub(crate) id: &'a [u8; 16],
    pub(crate) require_applet: bool,
}

impl Store {
    fn gba_records(&self, binding: GbaBinding<'_>) -> Result<Option<(Record, Record)>> {
        let iccid = &Field::Bytes(binding.iccid.to_vec());
        let endpoint = &Field::Bytes(binding.endpoint.to_vec());
        let id = &Field::Bytes(binding.id.to_vec());
        let Some(association) = self
            .matching(
                &layout::GBA_MASTER_SA,
                &[("id", id), ("endpoint", endpoint)],
            )?
            .pop()
        else {
            return Ok(None);
        };
        let parent = &association["parent"];
        if !self
            .matching(&layout::GBA_RETIRED_ENDPOINT_KEY, &[("parent", parent)])?
            .is_empty()
        {
            return Ok(None);
        }
        if binding.require_applet
            && self
                .matching(
                    &layout::GBA_APPLET_KEY,
                    &[("parent", parent), ("endpoint", endpoint)],
                )?
                .is_empty()
        {
            return Ok(None);
        }
        let key = self
            .matching(
                &layout::GBA_LOCAL_KEY,
                &[("last_use", parent), ("iccid", iccid)],
            )?
            .pop();
        Ok(key.map(|key| (association, key)))
    }

    pub(crate) fn has_gba_master(&self, binding: GbaBinding<'_>) -> Result<bool> {
        Ok(self.gba_records(binding)?.is_some())
    }

    pub(crate) fn active_gba_master(&self, binding: GbaBinding<'_>) -> Result<Option<GbaMaster>> {
        self.gba_records(binding)?
            .map(|(association, key)| {
                Ok(GbaMaster {
                    key: zeroize::Zeroizing::new(key.get("key")?),
                    connections: association.get("connections")?,
                    counter_limit: key.get("counter_limit")?,
                })
            })
            .transpose()
    }
}

impl crate::storage::Transaction<'_> {
    pub(crate) fn expire_gba_master(&self, id: &[u8; 16]) -> Result<()> {
        crate::storage::schema::execute_one(self, REMOVE_GBA_MASTER_SA, [id])
    }

    pub(crate) fn consume_gba_connection(&self, id: &[u8; 16]) -> Result<()> {
        crate::storage::schema::execute_one(self, SET_GBA_MASTER_SA_CONNECTIONS, [id])
    }
}

removal!(REMOVE_GBA_MASTER_SA, GBA_MASTER_SA, &["id"]);

const SET_GBA_MASTER_SA_CONNECTIONS: Operation = Operation::write(1, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(&layout::GBA_MASTER_SA, &[("id", &args[0])])? {
            let mut updated = previous.clone();
            updated["connections"] =
                previous["connections"].arithmetic(&Field::Integer(1), i64::checked_sub)?;
            store.write_record(updated, Some(&previous))?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const READ_GBA_LOCAL_KEY: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for gba_local_key in store.matching(&layout::GBA_LOCAL_KEY, &[("iccid", &args[0])])? {
            let mut joined = store.matching(
                &layout::GBA_APPLET_KEY,
                &[("parent", &gba_local_key["last_use"])],
            )?;
            if joined.is_empty() {
                joined.push(layout::GBA_APPLET_KEY.empty());
            }
            for gba_applet_key in joined {
                if !(Field::boolean(
                    !store
                        .matching(
                            &layout::GBA_RETIRED_ENDPOINT_KEY,
                            &[("parent", &gba_local_key["last_use"])],
                        )?
                        .is_empty(),
                )
                .negate())
                .is_true()
                {
                    continue;
                }
                selected.push(Row(vec![
                    gba_local_key["identifier"].clone(),
                    gba_applet_key["endpoint"].clone(),
                ]));
            }
        }
        selected
    }))
});

pub(crate) const REMOVE_GBA_LOCAL_KEY: Operation = Operation::write(2, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(&layout::GBA_LOCAL_KEY, &[("iccid", &args[0])])? {
            if !(Field::boolean(
                (project(
                    store,
                    &layout::GBA_APPLET_KEY,
                    &[("endpoint", &args[1])],
                    &["parent"],
                )?
                .rows)
                    .contains(&Row(vec![previous["last_use"].clone()])),
            ))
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

pub(crate) const READ_GBA_LOCAL_KEY_BY_ICCID_PARENT_LAST_USE: Operation =
    Operation::read(1, |store, args| {
        Ok(Outcome::read({
            let mut selected = Vec::new();
            for gba_local_key in store.matching(&layout::GBA_LOCAL_KEY, &[("iccid", &args[0])])? {
                if !(Field::boolean(
                    !store
                        .matching(
                            &layout::GBA_RETIRED_ENDPOINT_KEY,
                            &[("parent", &gba_local_key["last_use"])],
                        )?
                        .is_empty(),
                )
                .negate())
                .is_true()
                {
                    continue;
                }
                selected.push((
                    vec![gba_local_key["last_use"].clone()],
                    Row(vec![
                        gba_local_key["last_use"].clone(),
                        gba_local_key["identifier"].clone(),
                    ]),
                ));
            }
            selected.sort_by(|left, right| left.0[0].cmp(&right.0[0]).reverse());
            selected.into_iter().map(|(_, row)| row).collect::<Vec<_>>()
        }))
    });

insertion!(
    INSERT_GBA_RETIRED_ENDPOINT_KEY,
    GBA_RETIRED_ENDPOINT_KEY,
    &["parent"],
    Conflict::Reject
);

removal!(REMOVE_GBA_MASTER_SA_BY_PARENT, GBA_MASTER_SA, &["parent"]);

pub(crate) const HAS_GBA_APPLET_KEY: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::GBA_APPLET_KEY,
                &[("parent", &args[0]), ("endpoint", &args[1])],
            )?
            .is_empty(),
    )]))
});

projection!(
    GBA_LOCAL_KEY_COUNTER_LIMIT,
    GBA_LOCAL_KEY,
    &["last_use"],
    &["counter_limit"]
);

removal!(
    REMOVE_GBA_LOCAL_KEY_BY_LAST_USE,
    GBA_LOCAL_KEY,
    &["last_use"]
);

insertion!(
    INSERT_GBA_MASTER_SA,
    GBA_MASTER_SA,
    &["id", "parent", "endpoint", "connections"],
    Conflict::Reject
);

pub(crate) const SET_GBA_LOCAL_KEY_COUNTER_LIMIT: Operation = Operation::write(2, |store, args| {
    update_fields(
        store,
        &layout::GBA_LOCAL_KEY,
        &[("last_use", &args[1])],
        &[("counter_limit", &args[0])],
    )
});

pub(crate) const GBA_MASTER_SA_KEY: Operation = Operation::read(3, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for gba_master_sa in store.matching(
            &layout::GBA_MASTER_SA,
            &[("endpoint", &args[1]), ("id", &args[2])],
        )? {
            for gba_local_key in store.matching(
                &layout::GBA_LOCAL_KEY,
                &[("last_use", &gba_master_sa["parent"])],
            )? {
                if !(gba_local_key["iccid"].compare(&args[0], |left, right| left == right))
                    .is_true()
                {
                    continue;
                }
                if !(Field::boolean(
                    !store
                        .matching(
                            &layout::GBA_RETIRED_ENDPOINT_KEY,
                            &[("parent", &gba_master_sa["parent"])],
                        )?
                        .is_empty(),
                )
                .negate())
                .is_true()
                {
                    continue;
                }
                selected.push(Row(vec![gba_local_key["key"].clone()]));
            }
        }
        selected
    }))
});

pub(crate) const HAS_GBA_LOCAL_POLICY: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::GBA_LOCAL_POLICY,
                &[("singleton", &Field::Integer(1))],
            )?
            .is_empty(),
    )]))
});

pub(crate) const INSERT_GBA_LOCAL_POLICY: Operation = Operation::write(0, |store, _| {
    insert(
        store,
        &layout::GBA_LOCAL_POLICY,
        &[("singleton", &Field::Integer(1))],
        Conflict::Reject,
    )
});

pub(crate) const SET_GBA_LOCAL_POLICY_SLOTS: Operation = Operation::write(1, |store, args| {
    update_fields(
        store,
        &layout::GBA_LOCAL_POLICY,
        &[("singleton", &Field::Integer(1))],
        &[("slots", &args[0])],
    )
});

pub(crate) const HAS_GBA_LOCAL_RULE: Operation = Operation::read(3, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::GBA_LOCAL_RULE,
                &[
                    ("terminal", &args[0]),
                    ("terminal_app", &args[1]),
                    ("card_app", &args[2]),
                ],
            )?
            .is_empty(),
    )]))
});

insertion!(
    INSERT_GBA_LOCAL_RULE,
    GBA_LOCAL_RULE,
    &["terminal", "terminal_app", "card_app"],
    Conflict::Reject
);

projection!(
    READ_GBA_NAF,
    GBA_NAF,
    &["iccid", "aid", "naf"],
    &["record", "btid", "internal_key"]
);

pub(crate) const AUTHORIZE_GBA_LOCAL_RULE: Operation = Operation::read(3, |store, args| {
    Ok(Outcome::read(vec![Row(vec![Field::boolean(
        !store.matching(&layout::GBA_LOCAL_RULE, &[])?.is_empty(),
    )
    .negate()
    .or(Field::boolean(
        !({
            let mut selected = Vec::new();
            for gba_local_rule in store.matching(&layout::GBA_LOCAL_RULE, &[])? {
                if !(Field::boolean(
                    [Field::Bytes(vec![]), args[0].clone()].contains(&gba_local_rule["terminal"]),
                ))
                .is_true()
                {
                    continue;
                }
                if !(Field::boolean(
                    [Field::Bytes(vec![]), args[1].clone()]
                        .contains(&gba_local_rule["terminal_app"]),
                ))
                .is_true()
                {
                    continue;
                }
                if !(Field::boolean(
                    [Field::Bytes(vec![]), args[2].clone()].contains(&gba_local_rule["card_app"]),
                ))
                .is_true()
                {
                    continue;
                }
                selected.push(Row(vec![Field::Integer(1)]));
            }
            selected
        })
        .is_empty(),
    ))])]))
});

pub(crate) const SET_GBA_NAF_LAST_USE: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(
            &layout::GBA_NAF,
            &[("iccid", &args[0]), ("aid", &args[1]), ("record", &args[2])],
        )? {
            let mut updated = previous.clone();
            updated["last_use"] = {
                let members = store.matching(&layout::GBA_NAF, &[])?;
                aggregate_max(
                    members
                        .iter()
                        .map(|member| -> Result<Field> { Ok(member["last_use"].clone()) }),
                )?
                .arithmetic(&Field::Integer(1), i64::checked_add)?
            };
            store.write_record(updated, Some(&previous))?;
            outcome.changed += 1;
        }
        outcome
    })
});

insertion!(
    INSERT_GBA_APPLET_KEY,
    GBA_APPLET_KEY,
    &["parent", "endpoint"],
    Conflict::Reject
);

projection!(
    GBA_LOCAL_KEY_LAST_USE,
    GBA_LOCAL_KEY,
    &["iccid", "aid", "identifier"],
    &["last_use"]
);

pub(crate) const INSERT_GBA_LOCAL_KEY: Operation = Operation::write(5, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::GBA_LOCAL_KEY.blank();
        incoming["iccid"] = args[0].clone();
        incoming["aid"] = args[1].clone();
        incoming["identifier"] = args[2].clone();
        incoming["key"] = args[3].clone();
        incoming["counter_limit"] = args[4].clone();
        let saved = store.write_record(incoming, None)?;
        outcome.changed += 1;
        outcome.rows.push(Row(vec![saved["last_use"].clone()]));
        outcome
    })
});

pub(crate) const EXCESS_LOCAL_KEYS: Operation = Operation::read(2, |store, args| {
    let keys = store.matching(
        &layout::GBA_LOCAL_KEY,
        &[("iccid", &args[0]), ("aid", &args[1])],
    )?;
    let policy = store
        .matching(
            &layout::GBA_LOCAL_POLICY,
            &[("singleton", &Field::Integer(1))],
        )?
        .pop()
        .ok_or("missing GBA local policy")?;
    let limit = usize::try_from(policy["slots"].number()?)?;
    Ok(Outcome::one(vec![Field::Integer(
        keys.len().saturating_sub(limit).try_into()?,
    )]))
});

pub(crate) const EVICT_OLDEST_LOCAL_KEYS: Operation = Operation::write(3, |store, args| {
    let mut keys = store.matching(
        &layout::GBA_LOCAL_KEY,
        &[("iccid", &args[0]), ("aid", &args[1])],
    )?;
    keys.sort_by(|left, right| left["last_use"].cmp(&right["last_use"]));
    erase_records(store, keys.into_iter().take(args[2].number()?.try_into()?))
});

pub(crate) const HAS_GBA_LOCAL_KEY: Operation = Operation::read(3, |store, args| {
    Ok(Outcome::one(vec![Field::boolean(
        !store
            .matching(
                &layout::GBA_LOCAL_KEY,
                &[
                    ("iccid", &args[0]),
                    ("aid", &args[1]),
                    ("identifier", &args[2]),
                ],
            )?
            .is_empty(),
    )]))
});

insertion!(
    SAVE_GBA_BOOTSTRAP,
    GBA_BOOTSTRAP,
    &["iccid", "aid", "rand", "ks"],
    Conflict::Update(&["rand", "ks"])
);

projection!(
    GBA_BOOTSTRAP_KS,
    GBA_BOOTSTRAP,
    &["iccid", "aid", "rand"],
    &["ks"]
);

projection!(
    READ_GBA_NAF_BY_ICCID_AID,
    GBA_NAF,
    &["iccid", "aid"],
    &["record", "last_use"]
);

projection!(
    READ_GBA_BOOTSTRAP,
    GBA_BOOTSTRAP,
    &["iccid", "aid"],
    &["rand", "ks"]
);

pub(crate) const REMOVE_GBA_NAF: Operation = Operation::write(4, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in
            store.matching(&layout::GBA_NAF, &[("iccid", &args[0]), ("aid", &args[1])])?
        {
            if !(previous["naf"]
                .compare(&args[2], |left, right| left == right)
                .or(previous["record"].compare(&args[3], |left, right| left == right)))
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

pub(crate) const INSERT_GBA_NAF: Operation = Operation::write(6, |store, args| {
    if !store
        .matching(
            &layout::GBA_NAF,
            &[("iccid", &args[0]), ("aid", &args[1]), ("naf", &args[3])],
        )?
        .is_empty()
    {
        return Ok(Outcome::default());
    }
    insert(
        store,
        &layout::GBA_NAF,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("record", &args[2]),
            ("naf", &args[3]),
            ("btid", &args[4]),
            ("internal_key", &args[5]),
        ],
        Conflict::Reject,
    )
});

projection!(
    READ_MBMS_SERVICE,
    MBMS_SERVICE,
    &["iccid", "aid", "domain", "id", "slot"],
    &[
        "key",
        "rand",
        "lower_seq",
        "upper_seq",
        "streaming",
        "stamp"
    ]
);

projection!(
    READ_MBMS_USER,
    MBMS_USER,
    &["iccid", "aid", "idi"],
    &["idr", "key", "stamp"]
);

pub(crate) const REMOVE_MBMS_USER: Operation = Operation::write(4, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(
            &layout::MBMS_USER,
            &[("iccid", &args[0]), ("aid", &args[1]), ("slot", &args[2])],
        )? {
            if !(previous["idi"].compare(&args[3], |left, right| left != right)).is_true() {
                continue;
            }
            store.erase_record(&previous)?;
            outcome.changed += 1;
        }
        outcome
    })
});

insertion!(
    SAVE_MBMS_USER,
    MBMS_USER,
    &["iccid", "aid", "idi", "idr", "slot", "key", "stamp"],
    Conflict::Update(&["idr", "slot", "key", "stamp"])
);

pub(crate) const SET_GBA_NAF_LAST_USE_BY_NAF_ICCID_AID: Operation =
    Operation::write(3, |store, args| {
        Ok({
            let mut outcome = Outcome::default();
            for previous in store.matching(
                &layout::GBA_NAF,
                &[("iccid", &args[0]), ("aid", &args[1]), ("naf", &args[2])],
            )? {
                let mut updated = previous.clone();
                updated["last_use"] = {
                    let members = store.matching(&layout::GBA_NAF, &[])?;
                    aggregate_max(
                        members
                            .iter()
                            .map(|member| -> Result<Field> { Ok(member["last_use"].clone()) }),
                    )?
                    .arithmetic(&Field::Integer(1), i64::checked_add)?
                };
                store.write_record(updated, Some(&previous))?;
                outcome.changed += 1;
            }
            outcome
        })
    });

pub(crate) const REMOVE_MBMS_SERVICE: Operation = Operation::write(6, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for previous in store.matching(
            &layout::MBMS_SERVICE,
            &[("iccid", &args[0]), ("aid", &args[1]), ("slot", &args[2])],
        )? {
            if !(previous["domain"]
                .compare(&args[3], |left, right| left != right)
                .or(previous["id"]
                    .compare(&args[4], |left, right| left != right)
                    .and(Field::boolean(previous["id"].clone() != args[5].clone()))))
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

insertion!(
    SAVE_MBMS_SERVICE,
    MBMS_SERVICE,
    &[
        "iccid",
        "aid",
        "domain",
        "id",
        "slot",
        "key",
        "rand",
        "lower_seq",
        "upper_seq",
        "streaming",
        "stamp"
    ],
    Conflict::Update(&[
        "slot",
        "key",
        "rand",
        "lower_seq",
        "upper_seq",
        "streaming",
        "stamp"
    ])
);

pub(crate) const SET_MBMS_SERVICE_LOWER_SEQ: Operation = Operation::write(6, |store, args| {
    update_fields(
        store,
        &layout::MBMS_SERVICE,
        &[
            ("iccid", &args[2]),
            ("aid", &args[3]),
            ("domain", &args[4]),
            ("id", &args[5]),
        ],
        &[("lower_seq", &args[0]), ("stamp", &args[1])],
    )
});

pub(crate) const REMOVE_MBMS_SERVICE_BY_DOMAIN_ID_ICCID_AID: Operation =
    Operation::write(4, |store, args| {
        Ok({
            let mut outcome = Outcome::default();
            for previous in store.matching(
                &layout::MBMS_SERVICE,
                &[("iccid", &args[0]), ("aid", &args[1]), ("domain", &args[2])],
            )? {
                if !(previous["id"]
                    .slice(1_i64, Some(2_i64))?
                    .compare(&args[3], |left, right| left == right))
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

projection!(
    GBA_NAF_RECORD,
    GBA_NAF,
    &["iccid", "aid", "naf"],
    &["record"]
);

projection!(
    GBA_BOOTSTRAP_RAND,
    GBA_BOOTSTRAP,
    &["iccid", "aid"],
    &["rand"]
);

removal!(
    REMOVE_MBMS_USER_BY_IDI_ICCID_AID,
    MBMS_USER,
    &["iccid", "aid", "idi"]
);

removal!(
    REMOVE_GBA_NAF_BY_NAF_ICCID_AID,
    GBA_NAF,
    &["iccid", "aid", "naf"]
);

removal!(REMOVE_GBA_BOOTSTRAP, GBA_BOOTSTRAP, &["iccid", "aid"]);

#[cfg(any(test, feature = "cli-support"))]
insertion!(
    SAVE_CSIM_AKA_BINDING,
    CSIM_AKA_BINDING,
    &["iccid", "aid", "purpose", "owner_aid"],
    Conflict::Ignore
);

#[cfg(any(test, feature = "cli-support"))]
projection!(
    CSIM_AKA_BINDING_OWNER_AID,
    CSIM_AKA_BINDING,
    &["iccid", "aid", "purpose"],
    &["owner_aid"]
);

pub(crate) const SAVE_CSIM_EHRPD: Operation = Operation::write(4, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::CSIM_EHRPD.blank();
        incoming["iccid"] = args[0].clone();
        incoming["aid"] = args[1].clone();
        incoming["root_key"] = args[2].clone();
        incoming["operator"] = args[3].clone();
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid", "aid"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["root_key"] = incoming["root_key"]
                .clone()
                .or_value(previous["root_key"].clone());
            updated["operator"] = incoming["operator"]
                .clone()
                .or_value(previous["operator"].clone());
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome
    })
});

pub(crate) const CSIM_EHRPD_OPERATOR: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for csim_ehrpd in store.matching(
            &layout::CSIM_EHRPD,
            &[("iccid", &args[0]), ("aid", &args[1])],
        )? {
            if !(Field::boolean(csim_ehrpd["operator"].clone() == Field::Absent).negate()).is_true()
            {
                continue;
            }
            selected.push(Row(vec![csim_ehrpd["operator"].clone()]));
        }
        selected
    }))
});

pub(crate) const CSIM_AKA_BINDING_OWNER_AID_BY_PURPOSE_ICCID_AID: Operation =
    Operation::read(2, |store, args| {
        project(
            store,
            &layout::CSIM_AKA_BINDING,
            &[
                ("iccid", &args[0]),
                ("aid", &args[1]),
                ("purpose", &Field::Text("ehrpd".into())),
            ],
            &["owner_aid"],
        )
    });

pub(crate) const READ_CSIM_AKA_BINDING: Operation = Operation::read(2, |store, args| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for csim_aka_binding in store.matching(
            &layout::CSIM_AKA_BINDING,
            &[("iccid", &args[0]), ("owner_aid", &args[1])],
        )? {
            let mut joined = store.matching(
                &layout::CSIM_EHRPD,
                &[
                    ("iccid", &csim_aka_binding["iccid"]),
                    ("aid", &csim_aka_binding["aid"]),
                ],
            )?;
            let mut matching_join = Vec::new();
            for csim_ehrpd in joined {
                if !(csim_aka_binding["purpose"]
                    .compare(&Field::Text("ehrpd".into()), |left, right| left == right))
                .is_true()
                {
                    continue;
                }
                matching_join.push(csim_ehrpd);
            }
            joined = matching_join;
            if joined.is_empty() {
                joined.push(layout::CSIM_EHRPD.empty());
            }
            for csim_ehrpd in joined {
                let mut joined = store.matching(
                    &layout::CSIM_SERVICE_KEY,
                    &[
                        ("iccid", &csim_aka_binding["iccid"]),
                        ("aid", &csim_aka_binding["aid"]),
                        ("service", &Field::Integer(128)),
                    ],
                )?;
                let mut matching_join = Vec::new();
                for csim_service_key in joined {
                    if !(csim_aka_binding["purpose"]
                        .compare(&Field::Text("ims".into()), |left, right| left == right))
                    .is_true()
                    {
                        continue;
                    }
                    matching_join.push(csim_service_key);
                }
                joined = matching_join;
                if joined.is_empty() {
                    joined.push(layout::CSIM_SERVICE_KEY.empty());
                }
                for csim_service_key in joined {
                    selected.push(Row(vec![
                        csim_ehrpd["root_key"]
                            .clone()
                            .or_value(csim_service_key["service_key"].clone()),
                        csim_ehrpd["operator"].clone(),
                    ]));
                }
            }
        }
        selected
    }))
});

#[cfg(any(test, feature = "cli-support"))]
insertion!(
    INSERT_CSIM_UAK,
    CSIM_UAK,
    &["iccid", "aid", "family", "key"],
    Conflict::Reject
);

projection!(
    USIM_GROUP_CMAC_KEY,
    USIM_GROUP_CMAC,
    &["iccid", "aid", "list_fid", "group_id", "slot"],
    &["key"]
);

#[cfg(any(test, feature = "cli-support"))]
insertion!(
    SAVE_USIM_GROUP_CMAC,
    USIM_GROUP_CMAC,
    &["iccid", "aid", "list_fid", "group_id", "slot", "key"],
    Conflict::Update(&["key"])
);

#[cfg(any(test, feature = "cli-support"))]
removal!(
    REMOVE_USIM_GROUP_CMAC,
    USIM_GROUP_CMAC,
    &["iccid", "aid", "list_fid", "group_id", "slot"]
);

#[cfg(any(test, feature = "cli-support"))]
insertion!(
    SAVE_CSIM_WLAN,
    CSIM_WLAN,
    &["iccid", "aid", "k", "opc", "sqn"],
    Conflict::Ignore
);

projection!(
    READ_CSIM_WLAN,
    CSIM_WLAN,
    &["iccid", "aid"],
    &["k", "opc", "sqn"]
);

projection!(
    READ_CSIM_SERVICE_KEY,
    CSIM_SERVICE_KEY,
    &["iccid", "aid", "service"],
    &["service_key", "wlan_sqn"]
);

pub(crate) const SET_CSIM_SERVICE_KEY_WLAN_SQN: Operation = Operation::write(5, |store, args| {
    update_fields(
        store,
        &layout::CSIM_SERVICE_KEY,
        &[
            ("iccid", &args[1]),
            ("aid", &args[2]),
            ("service", &args[3]),
            ("wlan_sqn", &args[4]),
        ],
        &[("wlan_sqn", &args[0])],
    )
});

pub(crate) const SET_CSIM_WLAN_SQN: Operation = Operation::write(4, |store, args| {
    update_fields(
        store,
        &layout::CSIM_WLAN,
        &[("iccid", &args[1]), ("aid", &args[2]), ("sqn", &args[3])],
        &[("sqn", &args[0])],
    )
});

pub(crate) const TEST_PROFILE_KEYS: Operation = Operation::read(0, |store, _| {
    let mut keys = Vec::new();
    for profile in store.matching(&layout::PROFILES, &[("class", &Field::Integer(0))])? {
        let owner = [("iccid", &profile["iccid"])];
        for (table, field) in [
            (&layout::CSIM_A_KEY, "a_key"),
            (&layout::CSIM_ROOT_KEY, "root_key"),
            (&layout::CSIM_EHRPD, "root_key"),
            (&layout::CSIM_WLAN, "k"),
            (&layout::CSIM_SERVICE_KEY, "service_key"),
        ] {
            for record in store.matching(table, &owner)? {
                if record[field] != Field::Absent {
                    keys.push(Row(vec![record[field].clone()]));
                }
            }
        }
    }
    Ok(Outcome::read(keys))
});

projection!(
    CSIM_ROOT_KEY_ROOT_KEY,
    CSIM_ROOT_KEY,
    &["iccid", "owner_aid"],
    &["root_key"]
);

pub(crate) const COUNT_AUTHENTICATION_AKA_USES: Operation = Operation::read(1, |store, args| {
    Ok(Outcome::one(vec![(project(
        store,
        &layout::AKA_USES,
        &[("iccid", &args[0])],
        &["uses"],
    )?
    .rows)
        .into_iter()
        .next()
        .and_then(|row| row.0.into_iter().next())
        .unwrap_or_default()
        .or_value(Field::Integer(0))]))
});

pub(crate) const SAVE_AKA_USES: Operation = Operation::write(1, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::AKA_USES.blank();
        incoming["iccid"] = args[0].clone();
        incoming["uses"] = Field::Integer(1);
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["uses"] = previous["uses"].arithmetic(&Field::Integer(1), i64::checked_add)?;
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome
    })
});

projection!(
    AKA_SEQUENCE_SEQUENCE,
    AKA_SEQUENCE,
    &["iccid", "aid"],
    &["sequence"]
);

insertion!(
    SAVE_AKA_SEQUENCE,
    AKA_SEQUENCE,
    &["iccid", "aid", "sequence"],
    Conflict::Update(&["sequence"])
);

pub(crate) const SAVE_CSIM_ROOT_KEY: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::CSIM_ROOT_KEY.blank();
        incoming["iccid"] = args[0].clone();
        incoming["owner_aid"] = args[1].clone();
        incoming["root_key"] = args[2].clone();
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid", "owner_aid"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["root_key"] = incoming["root_key"].clone();
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome.rows.push(Row(vec![Field::Integer(1)]));
        outcome
    })
});

projection!(CSIM_A_KEY_A_KEY, CSIM_A_KEY, &["iccid", "aid"], &["a_key"]);

projection!(
    CSIM_SERVICE_KEY_SERVICE_KEY,
    CSIM_SERVICE_KEY,
    &["iccid", "aid", "service"],
    &["service_key"]
);

projection!(
    CSIM_BAK_KEY,
    CSIM_BAK,
    &["iccid", "aid", "fid", "metadata"],
    &["key"]
);

insertion!(
    SAVE_CSIM_BAK,
    CSIM_BAK,
    &["iccid", "aid", "fid", "metadata", "key"],
    Conflict::Update(&["key"])
);

pub(crate) const SAVE_CSIM_SERVICE_KEY: Operation = Operation::write(5, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::CSIM_SERVICE_KEY.blank();
        incoming["iccid"] = args[0].clone();
        incoming["aid"] = args[1].clone();
        incoming["service"] = args[2].clone();
        incoming["service_key"] = args[3].clone();
        incoming["wlan_sqn"] = args[4].clone();
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid", "aid", "service"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["service_key"] = incoming["service_key"].clone();
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome.rows.push(Row(vec![Field::Integer(1)]));
        outcome
    })
});

pub(crate) const SAVE_CSIM_A_KEY: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::CSIM_A_KEY.blank();
        incoming["iccid"] = args[0].clone();
        incoming["aid"] = args[1].clone();
        incoming["a_key"] = args[2].clone();
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid", "aid"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["a_key"] = incoming["a_key"].clone();
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome.rows.push(Row(vec![Field::Integer(1)]));
        outcome
    })
});

projection!(CSIM_SSD_SSD, CSIM_SSD, &["iccid", "aid"], &["ssd"]);

pub(crate) const SAVE_CSIM_SSD: Operation = Operation::write(3, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        let mut incoming = layout::CSIM_SSD.blank();
        incoming["iccid"] = args[0].clone();
        incoming["aid"] = args[1].clone();
        incoming["ssd"] = args[2].clone();
        #[cfg(test)]
        store.check_write(super::super::testing::Write::Insert, &incoming, None)?;
        let previous = existing(store, &incoming, &["iccid", "aid"])?;
        if let Some(previous) = previous {
            let mut updated = previous.clone();
            updated["ssd"] = incoming["ssd"].clone();
            store.write_record(updated, Some(&previous))?
        } else {
            store.write_record(incoming, None)?
        };
        outcome.changed += 1;
        outcome.rows.push(Row(vec![Field::Integer(1)]));
        outcome
    })
});

projection!(
    READ_CSIM_UAK,
    CSIM_UAK,
    &["iccid", "aid"],
    &["family", "key"]
);

pub(crate) const SET_CSIM_UAK_KEY: Operation = Operation::write(3, |store, args| {
    update_fields(
        store,
        &layout::CSIM_UAK,
        &[("iccid", &args[1]), ("aid", &args[2])],
        &[("key", &args[0])],
    )
});

projection!(
    READ_EAP_SIM_STATE,
    EAP_SIM_STATE,
    &["iccid", "aid", "df", "key_reference", "permanent"],
    &["pseudonym", "reauth_identity", "master_key", "counter"]
);

insertion!(
    SAVE_EAP_SIM_STATE,
    EAP_SIM_STATE,
    &[
        "iccid",
        "aid",
        "df",
        "key_reference",
        "permanent",
        "pseudonym",
        "reauth_identity",
        "master_key",
        "counter"
    ],
    Conflict::Update(&[
        "permanent",
        "pseudonym",
        "reauth_identity",
        "master_key",
        "counter"
    ])
);

projection!(
    CSIM_PACKET_DATA_DATA,
    CSIM_PACKET_DATA,
    &["iccid", "aid", "block_id"],
    &["data"]
);

insertion!(
    SAVE_CSIM_PACKET_DATA,
    CSIM_PACKET_DATA,
    &["iccid", "aid", "block_id", "data"],
    Conflict::Update(&["data"])
);

#[cfg(test)]
pub(crate) const COUNT_CSIM_PACKET_DATA: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::CSIM_PACKET_DATA, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const READ_GBA_LOCAL_POLICY: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for gba_local_policy in store.matching(&layout::GBA_LOCAL_POLICY, &[])? {
            selected.push(Row(vec![
                gba_local_policy["slots"].clone(),
                Field::Integer(
                    store
                        .matching(&layout::GBA_LOCAL_RULE, &[])?
                        .len()
                        .try_into()?,
                ),
            ]));
        }
        selected
    }))
});

#[cfg(test)]
projection!(GBA_NAF_LAST_USE, GBA_NAF, &["naf"], &["last_use"]);

#[cfg(test)]
pub(crate) const COUNT_GBA_LOCAL_KEY: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::GBA_LOCAL_KEY, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
insertion!(
    INSERT_GBA_LOCAL_KEY_BY_ICCID_AID_IDENTIFIER_KEY,
    GBA_LOCAL_KEY,
    &["iccid", "aid", "identifier", "key", "counter_limit"],
    Conflict::Reject
);

#[cfg(test)]
pub(crate) const COUNT_GBA_MASTER_SA: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::GBA_MASTER_SA, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const FAILED_PRIVATE_OR_PUBLIC_WRITES_ROLL_BACK_KEYS_COUNTERS_AND_EFS_MBMS_USER:
    Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read(vec![Row(vec![Field::Integer(
        store.matching(&layout::MBMS_USER, &[])?.len().try_into()?,
    )
    .arithmetic(
        &Field::Integer(
            store
                .matching(&layout::MBMS_SERVICE, &[])?
                .len()
                .try_into()?,
        ),
        i64::checked_add,
    )?])]))
});

#[cfg(test)]
projection!(
    READ_MBMS_SERVICE_BY_ALL,
    MBMS_SERVICE,
    &[],
    &["lower_seq", "stamp"]
);

#[cfg(test)]
pub(crate) const COUNT_USIM_GROUP_CMAC: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::USIM_GROUP_CMAC, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const INSERT_CSIM_SERVICE_KEY_BY_ICCID_AID_SERVICE_SERVICE_KEY: Operation =
    Operation::write(3, |store, args| {
        insert(
            store,
            &layout::CSIM_SERVICE_KEY,
            &[
                ("iccid", &args[0]),
                ("aid", &args[1]),
                ("service", &Field::Integer(128)),
                ("service_key", &args[2]),
            ],
            Conflict::Reject,
        )
    });

#[cfg(test)]
projection!(
    CSIM_AKA_BINDING_OWNER_AID_BY_ALL,
    CSIM_AKA_BINDING,
    &[],
    &["owner_aid"]
);

#[cfg(test)]
pub(crate) const SAVED_AKA_SEQUENCE_AND_USE_COUNT: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read(vec![Row(vec![Field::Integer(
        store.matching(&layout::AKA_USES, &[])?.len().try_into()?,
    )
    .arithmetic(
        &Field::Integer(
            store
                .matching(&layout::AKA_SEQUENCE, &[])?
                .len()
                .try_into()?,
        ),
        i64::checked_add,
    )?])]))
});

#[cfg(test)]
pub(crate) const TUAK_KNOWN_ANSWER_APDU_COUNTER_ROLLBACK_AND_DELETION_AKA_SEQUENCE: Operation =
    Operation::read(0, |store, _| {
        Ok(Outcome::read(vec![Row(vec![Field::Integer(
            store
                .matching(&layout::AKA_SEQUENCE, &[])?
                .len()
                .try_into()?,
        )
        .arithmetic(
            &Field::Integer(store.matching(&layout::AKA_USES, &[])?.len().try_into()?),
            i64::checked_add,
        )?])]))
    });

#[cfg(test)]
pub(crate) const READ_GBA_NAF_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let members = store.matching(&layout::GBA_NAF, &[])?;
        vec![Row(vec![
            Field::Integer(members.len().try_into()?),
            aggregate_min(
                members
                    .iter()
                    .map(|member| -> Result<Field> { Ok(member["record"].clone()) }),
            )?,
        ])]
    }))
});

#[cfg(test)]
pub(crate) const NAF_KEY_SLOTS: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for gba_naf in store.matching(&layout::GBA_NAF, &[])? {
            selected.push((
                vec![gba_naf["record"].clone()],
                Row(vec![
                    gba_naf["record"].clone(),
                    gba_naf["naf"].slice(1_i64, Some(1_i64))?,
                    gba_naf["internal_key"].clone().hex()?,
                ]),
            ));
        }
        selected.sort_by(|left, right| left.0[0].cmp(&right.0[0]));
        selected.into_iter().map(|(_, row)| row).collect::<Vec<_>>()
    }))
});

#[cfg(test)]
pub(crate) const COUNT_GBA_BOOTSTRAP: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::GBA_BOOTSTRAP, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const SET_CSIM_WLAN_SQN_BY_ALL: Operation = Operation::write(1, |store, args| {
    update_fields(store, &layout::CSIM_WLAN, &[], &[("sqn", &args[0])])
});

#[cfg(test)]
projection!(CSIM_WLAN_SQN, CSIM_WLAN, &[], &["sqn"]);

#[cfg(test)]
pub(crate) const COUNT_CSIM_WLAN: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store.matching(&layout::CSIM_WLAN, &[])?.len().try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_CSIM_BAK: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::CSIM_BAK, &[("fid", &Field::Integer(28515))])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_CSIM_BAK_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store.matching(&layout::CSIM_BAK, &[])?.len().try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_CSIM_SSD: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store.matching(&layout::CSIM_SSD, &[])?.len().try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_CSIM_A_KEY: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store.matching(&layout::CSIM_A_KEY, &[])?.len().try_into()?,
    )]))
});

#[cfg(test)]
projection!(CSIM_A_KEY_A_KEY_BY_ALL, CSIM_A_KEY, &[], &["a_key"]);

#[cfg(test)]
pub(crate) const SET_CSIM_A_KEY_A_KEY: Operation = Operation::write(1, |store, args| {
    update_fields(store, &layout::CSIM_A_KEY, &[], &[("a_key", &args[0])])
});

#[cfg(test)]
pub(crate) const INSERT_CSIM_ROOT_KEY: Operation = Operation::write(1, |store, args| {
    Ok({
        let mut outcome = Outcome::default();
        for csim_a_key in store.matching(&layout::CSIM_A_KEY, &[])? {
            insert(
                store,
                &layout::CSIM_ROOT_KEY,
                &[
                    ("iccid", &csim_a_key["iccid"]),
                    ("owner_aid", &csim_a_key["aid"]),
                    ("root_key", &args[0]),
                ],
                Conflict::Reject,
            )?;
            outcome.changed += 1;
        }
        outcome
    })
});

#[cfg(test)]
insertion!(
    INSERT_CSIM_ROOT_KEY_BY_ICCID_OWNER_AID_ROOT_KEY,
    CSIM_ROOT_KEY,
    &["iccid", "owner_aid", "root_key"],
    Conflict::Reject
);

#[cfg(test)]
pub(crate) const COUNT_CSIM_SERVICE_KEY: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::CSIM_SERVICE_KEY, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const INSERT_CSIM_WLAN: Operation = Operation::write(3, |store, args| {
    insert(
        store,
        &layout::CSIM_WLAN,
        &[
            ("iccid", &args[0]),
            ("aid", &args[1]),
            ("k", &args[2]),
            ("opc", &Field::Bytes(vec![0; 16_i64.try_into()?])),
            ("sqn", &Field::Bytes(vec![0; 6_i64.try_into()?])),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const INSERT_CSIM_SERVICE_KEY_BY_ICCID_AID_SERVICE_KEY_SERVICE: Operation =
    Operation::write(3, |store, args| {
        insert(
            store,
            &layout::CSIM_SERVICE_KEY,
            &[
                ("iccid", &args[0]),
                ("aid", &args[1]),
                ("service_key", &args[2]),
                ("service", &Field::Integer(32)),
                ("wlan_sqn", &Field::Bytes(vec![0; 6_i64.try_into()?])),
            ],
            Conflict::Reject,
        )
    });

#[cfg(test)]
insertion!(
    INSERT_CSIM_EHRPD,
    CSIM_EHRPD,
    &["iccid", "aid", "root_key"],
    Conflict::Reject
);

#[cfg(test)]
pub(crate) const COUNT_CSIM_AKA_BINDING: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::CSIM_AKA_BINDING, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
projection!(CSIM_EHRPD_ROOT_KEY, CSIM_EHRPD, &[], &["root_key"]);

#[cfg(test)]
pub(crate) const COUNT_CSIM_ROOT_KEY: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::CSIM_ROOT_KEY, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
pub(crate) const COUNT_CSIM_OTASP_PASSWORD: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::one(vec![Field::Integer(
        store
            .matching(&layout::CSIM_OTASP_PASSWORD, &[])?
            .len()
            .try_into()?,
    )]))
});

#[cfg(test)]
projection!(
    CSIM_OTASP_PASSWORD_PASSWORD_BY_ALL,
    CSIM_OTASP_PASSWORD,
    &[],
    &["password"]
);

#[cfg(test)]
projection!(
    READ_CSIM_ROOT_KEY,
    CSIM_ROOT_KEY,
    &[],
    &["owner_aid", "root_key"]
);

#[cfg(test)]
pub(crate) const COUNT_CSIM_SERVICE_KEY_BY_SERVICE_KEY_AID_SERVICE: Operation =
    Operation::read(3, |store, args| {
        Ok(Outcome::one(vec![Field::Integer(
            store
                .matching(
                    &layout::CSIM_SERVICE_KEY,
                    &[
                        ("aid", &args[0]),
                        ("service", &args[1]),
                        ("service_key", &args[2]),
                    ],
                )?
                .len()
                .try_into()?,
        )]))
    });

#[cfg(test)]
pub(crate) const READ_CSIM_A_KEY: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let mut selected = Vec::new();
        for csim_a_key in store.matching(&layout::CSIM_A_KEY, &[])? {
            for csim_ssd in store.matching(
                &layout::CSIM_SSD,
                &[("iccid", &csim_a_key["iccid"]), ("aid", &csim_a_key["aid"])],
            )? {
                selected.push(Row(vec![
                    csim_a_key["a_key"].clone(),
                    csim_ssd["ssd"].clone(),
                ]));
            }
        }
        selected
    }))
});

#[cfg(test)]
projection!(AKA_USES_USES, AKA_USES, &[], &["uses"]);

#[cfg(test)]
pub(crate) const COUNT_AKA_SEQUENCE: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let members = store.matching(&layout::AKA_SEQUENCE, &[])?;
        vec![Row(vec![Field::Integer(
            members
                .iter()
                .map(|member| -> Result<Field> { Ok(member["aid"].clone()) })
                .collect::<Result<std::collections::BTreeSet<_>>>()?
                .into_iter()
                .filter(|value| *value != Field::Absent)
                .count()
                .try_into()?,
        )])]
    }))
});

#[cfg(test)]
pub(crate) const READ_AKA_SEQUENCE: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read({
        let members = store.matching(&layout::AKA_SEQUENCE, &[])?;
        vec![Row(vec![
            Field::Integer(
                members
                    .iter()
                    .map(|member| -> Result<Field> { Ok(member["iccid"].clone()) })
                    .collect::<Result<std::collections::BTreeSet<_>>>()?
                    .into_iter()
                    .filter(|value| *value != Field::Absent)
                    .count()
                    .try_into()?,
            ),
            Field::Integer(
                members
                    .iter()
                    .map(|member| -> Result<Field> { Ok(member["aid"].clone()) })
                    .collect::<Result<std::collections::BTreeSet<_>>>()?
                    .into_iter()
                    .filter(|value| *value != Field::Absent)
                    .count()
                    .try_into()?,
            ),
            Field::Integer(members.len().try_into()?),
        ])]
    }))
});

#[cfg(test)]
pub(crate) const INSERT_GBA_LOCAL_KEY_BY_ALL: Operation = Operation::write(4, |store, args| {
    insert(
        store,
        &layout::GBA_LOCAL_KEY,
        &[
            ("last_use", &args[0]),
            ("iccid", &args[1]),
            ("aid", &args[2]),
            ("identifier", &args[3]),
            ("key", &Field::Bytes(vec![0; 32_i64.try_into()?])),
            ("counter_limit", &Field::Bytes(vec![0; 16_i64.try_into()?])),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const INSERT_GBA_RETIRED_ENDPOINT_KEY_BY_ALL: Operation =
    Operation::write(0, |store, _| {
        insert(
            store,
            &layout::GBA_RETIRED_ENDPOINT_KEY,
            &[("parent", &Field::Integer(1))],
            Conflict::Reject,
        )
    });

#[cfg(test)]
pub(crate) const INSERT_GBA_MASTER_SA_BY_ALL: Operation = Operation::write(1, |store, args| {
    insert(
        store,
        &layout::GBA_MASTER_SA,
        &[
            ("id", &Field::Bytes(vec![0; 16_i64.try_into()?])),
            ("parent", &Field::Integer(2)),
            ("endpoint", &args[0]),
            ("connections", &Field::Integer(1)),
        ],
        Conflict::Reject,
    )
});

#[cfg(test)]
pub(crate) const READ_GBA_LOCAL_KEY_BY_ALL: Operation = Operation::read(0, |store, _| {
    Ok(Outcome::read(vec![Row(vec![
        Field::Integer(
            store
                .matching(&layout::GBA_LOCAL_KEY, &[])?
                .len()
                .try_into()?,
        ),
        Field::Integer(
            store
                .matching(&layout::GBA_RETIRED_ENDPOINT_KEY, &[])?
                .len()
                .try_into()?,
        ),
        Field::Integer(
            store
                .matching(&layout::GBA_MASTER_SA, &[])?
                .len()
                .try_into()?,
        ),
    ])]))
});

#[cfg(test)]
projection!(
    GBA_LOCAL_KEY_LAST_USE_BY_ALL,
    GBA_LOCAL_KEY,
    &[],
    &["last_use"]
);

pub(crate) struct EapSimBinding<'a> {
    pub(crate) iccid: [u8; 10],
    pub(crate) aid: &'a [u8],
    pub(crate) df: u16,
    pub(crate) key_reference: u8,
    pub(crate) permanent: &'a [u8],
}

impl Store {
    pub(crate) fn eap_sim_state(&self, key: EapSimBinding<'_>) -> Result<vesta_card::EapSimState> {
        use crate::storage::{fields, OptionalRecord};
        use vesta_card::{EapSimReauth, EapSimState};
        self.query_row(
            READ_EAP_SIM_STATE,
            fields![key.iccid, key.aid, key.df, key.key_reference, key.permanent],
            |r| {
                Ok(EapSimState {
                    pseudonym: r.get(0)?,
                    reauth: match r.get(1)? {
                        Some(identity) => Some(EapSimReauth {
                            identity,
                            mk: r.get(2)?,
                            counter: r.get(3)?,
                        }),
                        None => None,
                    },
                })
            },
        )
        .optional()
        .map(Option::unwrap_or_default)
    }
}

impl crate::storage::Transaction<'_> {
    pub(crate) fn save_eap_sim_state(
        &self,
        key: EapSimBinding<'_>,
        state: &vesta_card::EapSimState,
    ) -> Result<()> {
        let reauth = state.reauth.as_ref();
        crate::storage::schema::execute_one(
            self,
            SAVE_EAP_SIM_STATE,
            crate::storage::fields![
                key.iccid,
                key.aid,
                key.df,
                key.key_reference,
                key.permanent,
                state.pseudonym,
                reauth.map(|v| &v.identity),
                reauth.map(|v| &v.mk),
                reauth.map(|v| v.counter)
            ],
        )
    }
}
