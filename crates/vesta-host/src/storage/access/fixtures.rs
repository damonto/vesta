use super::*;

pub(crate) const SET_PROFILES_NICKNAME: Operation = Operation::write(0, |store, _| {
    update_fields(
        store,
        &layout::PROFILES,
        &[],
        &[("nickname", &Field::Text("Original".into()))],
    )
});

pub(crate) const INSERT_PROFILE_FILES: Operation = Operation::write(0, |store, _| {
    Ok({
        let mut outcome = Outcome::default();
        for profile in store.matching(&layout::PROFILES, &[])? {
            insert(
                store,
                &layout::PROFILE_FILES,
                &[
                    ("iccid", &profile["iccid"]),
                    ("parent", &Field::Bytes(vec![])),
                    ("fid", &Field::Integer(12039)),
                    ("content", &Field::Bytes(vec![0xff])),
                ],
                Conflict::Reject,
            )?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const INSERT_PROFILE_FILE_STATUS: Operation = Operation::write(0, |store, _| {
    Ok({
        let mut outcome = Outcome::default();
        for profile in store.matching(&layout::PROFILES, &[])? {
            insert(
                store,
                &layout::PROFILE_FILE_STATUS,
                &[
                    ("iccid", &profile["iccid"]),
                    ("parent", &Field::Bytes(vec![])),
                    ("fid", &Field::Integer(12039)),
                    ("active", &Field::Integer(0)),
                ],
                Conflict::Reject,
            )?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const INSERT_PROFILE_FILES_BY_ALL: Operation = Operation::write(0, |store, _| {
    Ok({
        let mut outcome = Outcome::default();
        for profile in store.matching(&layout::PROFILES, &[])? {
            insert(
                store,
                &layout::PROFILE_FILES,
                &[
                    ("iccid", &profile["iccid"]),
                    ("parent", &Field::Bytes(vec![0x7f, 0x10])),
                    ("fid", &Field::Integer(12039)),
                    ("content", &Field::Bytes(vec![0x12, 0x13])),
                ],
                Conflict::Reject,
            )?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const INSERT_SCP80_COUNTERS: Operation = Operation::write(0, |store, _| {
    Ok({
        let mut outcome = Outcome::default();
        for scp80_added_sets in store.matching(
            &layout::SCP80_ADDED_SETS,
            &[("version", &Field::Integer(2))],
        )? {
            insert(
                store,
                &layout::SCP80_COUNTERS,
                &[
                    ("iccid", &scp80_added_sets["iccid"]),
                    ("sd", &scp80_added_sets["aid"]),
                    ("version", &scp80_added_sets["version"]),
                    ("value", &Field::Integer(15)),
                ],
                Conflict::Reject,
            )?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const INSERT_SCP80_COUNTERS_BY_ALL: Operation = Operation::write(0, |store, _| {
    Ok({
        let mut outcome = Outcome::default();
        for profile in store.matching(&layout::PROFILES, &[])? {
            insert(
                store,
                &layout::SCP80_COUNTERS,
                &[
                    ("iccid", &profile["iccid"]),
                    (
                        "sd",
                        &Field::Bytes(vec![0xf0, 0x56, 0x45, 0x53, 0x54, 0xd0]),
                    ),
                    ("version", &Field::Integer(4)),
                    ("value", &Field::Integer(19)),
                ],
                Conflict::Reject,
            )?;
            outcome.changed += 1;
        }
        outcome
    })
});

pub(crate) const INSERT_CAT_MMS_TRANSFERS: Operation = Operation::write(0, |store, _| {
    insert(
        store,
        &layout::CAT_MMS_TRANSFERS,
        &[
            ("iccid", &Field::Bytes(vec![0; 10_i64.try_into()?])),
            ("aid", &Field::Bytes(vec![0x1])),
            ("path", &Field::Bytes(vec![0x3f, 0x0, 0x7f, 0xff])),
            ("identifier", &Field::Bytes(vec![])),
            ("submission", &Field::Integer(0)),
            ("complete", &Field::Integer(1)),
            ("data", &Field::Bytes(vec![0x1])),
        ],
        Conflict::Reject,
    )
});

pub(crate) const INSERT_CAT_MMS_TRANSFERS_BY_ALL: Operation = Operation::write(0, |store, _| {
    insert(
        store,
        &layout::CAT_MMS_TRANSFERS,
        &[
            ("iccid", &Field::Bytes(vec![0; 10_i64.try_into()?])),
            ("aid", &Field::Bytes(vec![0x1])),
            ("path", &Field::Bytes(vec![0x3f, 0x0, 0x7f, 0xff])),
            ("identifier", &Field::Bytes(vec![])),
            ("submission", &Field::Integer(1)),
            ("complete", &Field::Integer(0)),
            ("data", &Field::Bytes(vec![0x2])),
        ],
        Conflict::Reject,
    )
});

removal!(REMOVE_GBA_LOCAL_POLICY, GBA_LOCAL_POLICY, &[]);

pub(crate) const SUBSCRIBE_PROFILES: Operation = Operation::write(2, |store, args| {
    let profiles = store.matching(&layout::PROFILES, &[])?;
    for profile in &profiles {
        insert(
            store,
            &layout::SUBSCRIPTIONS,
            &[
                ("iccid", &profile["iccid"]),
                ("event", &args[0]),
                ("address", &args[1]),
            ],
            Conflict::Reject,
        )?;
    }
    Ok(Outcome::changed(profiles.len()))
});
