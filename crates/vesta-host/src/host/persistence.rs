//! Synchronize card state within the transaction that processed the APDU.
use crate::host::{wire_iccid, Host};
use crate::identity::Identity;
use crate::{aka, ara, enterprise, port_state, rfm_chain, rpm_switch, rsp, schema, scp81, Error};
use rusqlite::{params, Connection};
use vesta_card::{Card, CardProfile};
use vesta_profile::InstalledProfile;

impl Host {
    fn clear_domain_resources(
        db: &Connection,
        iccid: &[u8; 10],
        aid: &[u8],
    ) -> rusqlite::Result<()> {
        for table in [
            "scp11_peers WHERE iccid=? AND aid=?",
            "scp03_keysets WHERE iccid=? AND aid=?",
            "scp03_incomplete WHERE iccid=? AND aid=?",
            "scp03_managed_versions WHERE iccid=? AND aid=?",
            "scp03_domain_allocations WHERE iccid=? AND aid=?",
            "scp80_keys WHERE iccid=? AND aid=?",
            "scp80_added_sets WHERE iccid=? AND aid=?",
            "scp80_managed_factory_sets WHERE iccid=? AND aid=?",
            "domain_key_allocations WHERE iccid=? AND aid=?",
            "domain_receipt_counters WHERE iccid=? AND aid=?",
        ] {
            schema::DeleteRows::prepare(db, table)?.execute(params![iccid, aid])?;
        }
        Ok(())
    }

    pub(crate) fn save_applet_fields(
        db: &Connection,
        iccid: &[u8; 10],
        image: &InstalledProfile,
    ) -> rusqlite::Result<()> {
        aka::gba::local::master::remove_endpoints(db, iccid, image.removed_applet_fields())?;
        // A script can reuse an AID after DELETE. Remove old snapshots before
        // saving their replacements. Package statics outlive instance deletion.
        for (selection, removed) in [
            (
                "applet_fields WHERE iccid=? AND aid=?",
                image.removed_applet_fields(),
            ),
            (
                "package_static_fields WHERE iccid=? AND aid=?",
                image.removed_package_fields(),
            ),
        ] {
            if removed.is_empty() {
                continue;
            }
            let mut delete = schema::DeleteRows::prepare(db, selection)?;
            for aid in removed {
                delete.execute(params![iccid.as_slice(), aid])?;
            }
        }
        for (aid, fields) in image.modified_package_fields() {
            db.execute(
                "INSERT INTO package_static_fields(iccid,aid,fields) VALUES(?,?,?)
                 ON CONFLICT(iccid,aid) DO UPDATE SET fields=excluded.fields",
                params![iccid.as_slice(), aid, fields],
            )
            .and_then(schema::expect_one)?;
        }
        for app in &image.applets {
            if let Some(fields) = app.modified_fields() {
                db.execute(
                    "INSERT INTO applet_fields(iccid,aid,fields) VALUES(?,?,?)
                     ON CONFLICT(iccid,aid) DO UPDATE SET fields=excluded.fields",
                    params![iccid.as_slice(), app.aid(), fields],
                )
                .and_then(schema::expect_one)?;
            }
        }
        Ok(())
    }

    pub(crate) fn enabled_profiles(card: &Card) -> Vec<(u8, [u8; 10], u8)> {
        card.profiles()
            .iter()
            .filter_map(|p| Some((p.assigned_port()?, p.wire_iccid(), p.class)))
            .collect()
    }

    pub(crate) fn sync(
        card: &Card,
        db: &Connection,
        old: &[[u8; 10]],
        previously_enabled: &[(u8, [u8; 10], u8)],
        identity: Option<&Identity>,
    ) -> Result<(), Error> {
        let history = card.cold_atr_history();
        let unchanged = db.query_one(
            "SELECT cold_atr_history IS ?1 FROM card",
            [history.as_ref()],
            |row| row.get::<_, bool>(0),
        )?;
        if !unchanged {
            schema::execute_one(
                db,
                "UPDATE card SET cold_atr_history=?1",
                [history.as_ref()],
            )?;
        }
        let desired_dp = card.addresses.default_dp();
        let dp_fields = params![desired_dp, card.addresses.allowed_ci()];
        let matches_dp = || {
            db.query_row(
                "SELECT (SELECT address FROM configured_dp WHERE slot=1) IS ?1
                    AND (SELECT allowed_ci FROM configured_dp WHERE slot=1) IS ?2",
                dp_fields,
                |row| row.get::<_, bool>(0),
            )
        };
        if !matches_dp()? {
            if desired_dp.is_some() {
                schema::execute_one(
                    db,
                    "INSERT INTO configured_dp VALUES(1,?1,?2) ON CONFLICT(slot) DO UPDATE SET address=?1,allowed_ci=?2",
                    dp_fields,
                )?;
            } else {
                schema::execute_one(db, "DELETE FROM configured_dp WHERE slot=1", [])?;
            }
            if !matches_dp()? {
                return Err(
                    "stored default SM-DP+ address or CI differs from the requested value".into(),
                );
            }
        }
        for (port, markers) in card.modified_file_updates() {
            schema::DeleteRows::prepare(db, "cat_file_updates WHERE port=?")?
                .execute(params![port])?;
            for marker in markers {
                schema::execute_one(
                    db,
                    "INSERT INTO cat_file_updates(port,channel,iccid,aid,path,tag) VALUES(?,?,?,?,?,?)",
                    params![
                        port,
                        marker.channel,
                        marker.iccid.as_slice(),
                        marker.aid,
                        marker.path,
                        marker.tag
                    ],
                )?;
            }
        }
        if card.pending_content_modified() {
            schema::DeleteRows::prepare(db, "scp11_pending_content")?.execute(&[])?;
            let mut insert =
                db.prepare("INSERT INTO scp11_pending_content(position,iccid,aid) VALUES(?,?,?)")?;
            for (position, (iccid, aid)) in card.pending_content().enumerate() {
                insert
                    .execute(params![position, iccid, aid])
                    .and_then(schema::expect_one)?;
            }
        }
        rfm_chain::save(db, card)?;
        let remote_events = card.rpm_events();
        for (id, event) in remote_events {
            rsp::management_notification(db, identity, id, *event)?;
        }
        let current = Self::enabled_profiles(card);
        for port in card.port_states() {
            rpm_switch::save(db, port.number, port.pending_rpm)?;
            port_state::save(db, port)?;
            let old = previously_enabled
                .iter()
                .find(|entry| entry.0 == port.number);
            let new = current.iter().find(|entry| entry.0 == port.number);
            if old == new {
                continue;
            }
            scp81::recovery::clear(db, port.number)?;
            // Release assignments before writing replacements in installation order.
            db.execute(
                "UPDATE profiles SET esim_port=NULL WHERE esim_port=?",
                [port.number],
            )?;
            if matches!(old, Some((_, _, 0))) || matches!(new, Some((_, _, 0))) {
                continue;
            }
            if let Some((_, id, _)) = old {
                if !remote_events.contains(&(*id, 4))
                    && card.profiles().iter().any(|p| p.wire_iccid() == *id)
                {
                    rsp::management_notification(db, identity, id, 32)?;
                }
            }
            if let Some((_, id, _)) = new {
                if !remote_events.contains(&(*id, 8)) {
                    rsp::management_notification(db, identity, id, 64)?;
                }
            }
        }
        for p in card.profiles() {
            let iccid = wire_iccid(&p.image);
            for (aid, allocated) in p.image.changed_domain_key_allocations() {
                schema::execute_one(
                    db,
                    "INSERT INTO domain_key_allocations(iccid,aid,bytes) VALUES(?,?,?)
                     ON CONFLICT(iccid,aid) DO UPDATE SET bytes=excluded.bytes",
                    params![iccid, aid, allocated],
                )?;
            }
            ara::save_registry(
                db,
                &iccid,
                &p.details.ara_client_registry,
                p.details.ara.as_ref(),
            )?;
            if p.details.operator_metadata_modified {
                rsp::save_metadata(db, p)?;
            }
            if p.details.enterprise_modified {
                if let Some(config) = &p.details.enterprise {
                    enterprise::save(db, &iccid, config)?;
                } else {
                    schema::DeleteRows::prepare(
                        db,
                        "profile_enterprise_configuration WHERE iccid=?",
                    )?
                    .execute(params![iccid.as_slice()])?;
                }
            }
            // A sequence of valid transfers may visit the same owners more than once.
            let mut removals = std::collections::BTreeMap::new();
            for prefix in p.image.removed_gp_records() {
                *removals.entry(prefix).or_insert(0usize) += 1;
            }
            for (prefix, expected) in removals {
                let count = db.execute(
                    "DELETE FROM gp_records WHERE iccid=?1 AND position IN
                       (SELECT position FROM gp_records WHERE iccid=?1 AND substr(fields,1,length(?2))=?2
                        ORDER BY position DESC LIMIT ?3)",
                    params![iccid.as_slice(), prefix, expected],
                )?;
                if count != expected {
                    return Err("missing GP registry record".into());
                }
            }
            let records = p.image.pending_gp_records();
            if !records.is_empty() {
                if p.image.has_pending_ara_master_deletion() {
                    ara::remove_master(db, &iccid)?;
                }
                let mut insert = db.prepare(
                    "INSERT INTO gp_records(iccid,position,fields)
                     SELECT ?1,coalesce(max(position)+1,0),?2 FROM gp_records WHERE iccid=?1",
                )?;
                for fields in records {
                    if let [vesta_profile::security_domain::DELETE_DOMAIN_RECORD
                    | vesta_profile::security_domain::ROLLBACK_DOMAIN_RECORD
                    | vesta_profile::security_domain::CUMULATIVE_DOMAIN_RECORD, _, aid @ ..] =
                        fields.as_slice()
                    {
                        Self::clear_domain_resources(db, &iccid, aid)?;
                    }
                    insert
                        .execute(params![iccid.as_slice(), fields])
                        .and_then(schema::expect_one)?;
                }
            }
            if let Some(history) = p.details.application_history.modified() {
                schema::DeleteRows::prepare(db, "application_history WHERE iccid=?")?
                    .execute(params![iccid.as_slice()])?;
                let mut insert = db
                    .prepare("INSERT INTO application_history(iccid,aid,position) VALUES(?,?,?)")?;
                for (position, aid) in history.iter().enumerate() {
                    insert
                        .execute(params![iccid.as_slice(), aid, position])
                        .and_then(schema::expect_one)?;
                }
            }
            Self::save_applet_fields(db, &iccid, &p.image)?;
            let snapshot = p.image.structure_snapshot();
            if snapshot.is_some() || p.image.modified_files().next().is_some() {
                aka::bcmcs::prune_records(db, &iccid, &p.image)?;
            }
            if let Some(snapshot) = snapshot {
                schema::execute_one(
                    db,
                    "INSERT INTO profile_file_structure(iccid,snapshot) VALUES(?,?)
                     ON CONFLICT(iccid) DO UPDATE SET snapshot=excluded.snapshot",
                    params![iccid.as_slice(), snapshot],
                )?;
                // A new entry may have the same path as a deleted EF. Its predecessor's
                // bytes, size (via cascade) and lifecycle must disappear in this transaction.
                let mut contents = schema::DeleteRows::prepare(
                    db,
                    "profile_files WHERE iccid=? AND parent=? AND fid=?",
                )?;
                let mut statuses = schema::DeleteRows::prepare(
                    db,
                    "profile_file_status WHERE iccid=? AND parent=? AND fid=?",
                )?;
                let mut terminations = schema::DeleteRows::prepare(
                    db,
                    "profile_terminated_entries WHERE iccid=? AND path=?",
                )?;
                for (parent, fid) in p.image.structural_invalidations() {
                    contents.execute(params![iccid.as_slice(), parent, fid])?;
                    statuses.execute(params![iccid.as_slice(), parent, fid])?;
                    let path = [parent, &fid.to_be_bytes()].concat();
                    terminations.execute(params![iccid.as_slice(), path])?;
                }
                for path in p.image.structural_directory_invalidations() {
                    terminations.execute(params![iccid.as_slice(), path])?;
                }
            }
            for path in p.image.modified_terminations() {
                schema::execute_one(
                    db,
                    "INSERT INTO profile_terminated_entries VALUES(?,?)",
                    params![iccid.as_slice(), path],
                )?;
            }
            for (parent, fid, content) in p.image.modified_files() {
                schema::expect_one(db.execute(
                    "INSERT INTO profile_files(iccid,parent,fid,content) VALUES(?,?,?,?)
                    ON CONFLICT(iccid,parent,fid) DO UPDATE SET content=excluded.content",
                    params![iccid.as_slice(), parent, fid, content],
                )?)?;
            }
            for (parent, fid, size) in p.image.resized_files() {
                schema::execute_one(
                    db,
                    "INSERT INTO profile_file_sizes(iccid,parent,fid,size) VALUES(?,?,?,?)
                     ON CONFLICT(iccid,parent,fid) DO UPDATE SET size=excluded.size",
                    params![iccid.as_slice(), parent, fid, size],
                )?;
            }
            for (parent, fid, limits) in p.image.modified_ber_limits() {
                schema::execute_one(db,
                    "INSERT INTO profile_ber_limits(iccid,parent,fid,reserved,maximum) VALUES(?,?,?,?,?)
                     ON CONFLICT(iccid,parent,fid) DO UPDATE SET reserved=excluded.reserved,maximum=excluded.maximum",
                    params![iccid.as_slice(), parent, fid, limits.reserved, limits.maximum],
                )?;
            }
            for (parent, fid, active) in p.image.modified_statuses() {
                schema::execute_one(
                    db,
                    "INSERT INTO profile_file_status VALUES(?,?,?,?) ON CONFLICT(iccid,parent,fid) DO UPDATE SET active=excluded.active",
                    params![iccid.as_slice(), parent, fid, active],
                )?;
            }
            let port = p.assigned_port();
            let fields = params![p.nickname, port, iccid.as_slice()];
            let unchanged: bool = db.query_row(
                "SELECT nickname=?1 AND esim_port IS ?2 FROM profiles WHERE iccid=?3",
                fields,
                |row| row.get(0),
            )?;
            if !unchanged {
                schema::expect_one(db.execute(
                    "UPDATE profiles SET nickname=?1, esim_port=?2 WHERE iccid=?3",
                    fields,
                )?)?;
            }
        }
        let mut matches_pin =
            db.prepare("SELECT EXISTS(SELECT 1 FROM pin_state WHERE iccid=?1 AND state=?2)")?;
        let mut save_pin = db.prepare(
            "INSERT INTO pin_state VALUES(?,?) ON CONFLICT(iccid) DO UPDATE SET state=excluded.state",
        )?;
        for (iccid, bytes) in card.pin_states() {
            let state = zeroize::Zeroizing::new(bytes);
            let fields = params![iccid.as_slice(), state.as_slice()];
            if !matches_pin.query_row(fields, |row| row.get::<_, bool>(0))? {
                schema::expect_one(save_pin.execute(fields)?)?;
            }
        }

        // Profiles retain installation order. Most APDUs leave the directory
        // untouched or append a Profile, so no set allocation is needed.
        let directory = card.profiles().iter().map(CardProfile::wire_iccid);
        if directory.clone().take(old.len()).eq(old.iter().copied()) {
            return Ok(());
        }
        let installed: std::collections::HashSet<_> = directory.collect();
        for id in old.iter().filter(|id| !installed.contains(*id)) {
            if !remote_events.contains(&(*id, 2)) {
                rsp::management_notification(db, identity, id, 16)?;
            }
            schema::expect_one(db.execute("DELETE FROM profiles WHERE iccid=?", [id.as_slice()])?)?;
        }
        Ok(())
    }
}
