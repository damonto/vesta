//! UICC-based MBMS key management (TS 31.102 §7.1 and TS 33.246 Annex D).
mod mikey;
mod records;

use super::{gba, STORE};
use crate::der::{next, single, wrap, Result};
use mikey::{Delivery, Ids, Message, ServiceKey};
use records::{RecordEdit, Records, ServiceSlot, MSK, MUK, NAF};
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::{CardProfile, Sw};
use zeroize::Zeroizing;

const MISSING: Sw = Sw(0x6a88);
const STALE: Sw = Sw(0x9865);
const GBABP: u16 = 0x6fd6;
const UA_PROTOCOL: [u8; 5] = [1, 0, 0, 0, 1]; // TS 33.220 Annex H.3

pub(super) fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS mbms_user (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE, aid BLOB NOT NULL,
         idi BLOB NOT NULL, idr BLOB NOT NULL, slot INTEGER NOT NULL, key BLOB NOT NULL CHECK(length(key)=32),
         stamp INTEGER NOT NULL, PRIMARY KEY(iccid,aid,idi), UNIQUE(iccid,aid,slot)) WITHOUT ROWID;
         CREATE TABLE IF NOT EXISTS mbms_service (
         iccid BLOB NOT NULL REFERENCES profiles(iccid) ON DELETE CASCADE, aid BLOB NOT NULL,
         domain BLOB NOT NULL CHECK(length(domain)=3), id BLOB NOT NULL CHECK(length(id)=4),
         slot INTEGER NOT NULL, key BLOB NOT NULL, rand BLOB NOT NULL, lower_seq INTEGER NOT NULL,
         upper_seq INTEGER NOT NULL, streaming INTEGER NOT NULL, stamp INTEGER,
         PRIMARY KEY(iccid,aid,domain,id)) WITHOUT ROWID;"
    )
}

struct App<'a> {
    db: &'a Connection,
    profile: &'a mut CardProfile,
    aid: &'a [u8],
    iccid: [u8; 10],
    path: Vec<u8>,
}

struct StoredService {
    key: Zeroizing<Vec<u8>>,
    random: Vec<u8>,
    lower: u16,
    upper: u16,
    streaming: bool,
    stamp: Option<u32>,
}

pub(crate) fn authenticate(
    db: &Connection,
    profile: &mut CardProfile,
    aid: &[u8],
    request: &[u8],
) -> Result<Vec<u8>> {
    let (&mode, body) = single(request, 0x53)?.split_first().ok_or(Sw::DATA)?;
    let path = profile.image.adf(aid).ok_or(Sw::CONDITIONS)?.path.clone();
    let iccid = profile.wire_iccid();
    let mut app = App {
        db,
        profile,
        aid,
        iccid,
        path,
    };
    let value = match mode {
        1 | 2 => {
            let message = Message::parse(body, mode == 1)?;
            match message.delivery {
                Delivery::Service {
                    ids,
                    random,
                    acknowledge,
                    streaming,
                } => app.service(&message, ids, random, acknowledge, streaming)?,
                Delivery::Traffic { sequence } => app.traffic(&message, sequence)?,
            }
        }
        3 => {
            let &[d1, d2, d3, g1, g2] = body else {
                return Err(Sw::DATA);
            };
            app.delete_group(&[d1, d2, d3], &[g1, g2])?;
            Vec::new()
        }
        4 => {
            app.delete_user(records::decode_ids(single(body, 0xa0)?)?)?;
            Vec::new()
        }
        _ => return Err(Sw::DATA),
    };
    Ok(wrap(0x53, &[&[0xdb], value.as_slice()].concat()))
}

fn newer(stamp: u32, previous: u32) -> Result<()> {
    match stamp.wrapping_sub(previous) {
        1..=0x7fff_ffff => Ok(()),
        _ => Err(STALE),
    }
}

fn written(count: rusqlite::Result<usize>) -> Result<()> {
    if count.map_err(|_| STORE)? == 1 {
        Ok(())
    } else {
        Err(STORE)
    }
}

impl App<'_> {
    fn records(&self, fid: u16) -> Result<Records<'_>> {
        Records::read(self.profile, &self.path, fid)
    }

    fn stored_service(&self, message: &Message<'_>, index: usize) -> Result<Option<StoredService>> {
        self.db
            .query_row(
                "SELECT key,rand,lower_seq,upper_seq,streaming,stamp FROM mbms_service
             WHERE iccid=? AND aid=? AND domain=? AND id=? AND slot=?",
                params![
                    self.iccid,
                    self.aid,
                    message.domain,
                    message.service_id,
                    index
                ],
                |r| {
                    Ok(StoredService {
                        key: Zeroizing::new(r.get(0)?),
                        random: r.get(1)?,
                        lower: r.get(2)?,
                        upper: r.get(3)?,
                        streaming: r.get(4)?,
                        stamp: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(|_| STORE)
    }

    fn generated_muk(&self, naf: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        let (record, btid, key) = self
            .db
            .query_row(
                "SELECT record,btid,internal_key FROM gba_naf WHERE iccid=? AND aid=? AND naf=?",
                params![self.iccid, self.aid, naf],
                |r| {
                    Ok((
                        r.get::<_, usize>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        Zeroizing::new(r.get::<_, [u8; 32]>(2)?),
                    ))
                },
            )
            .optional()
            .map_err(|_| STORE)?
            .ok_or(Sw::CONDITIONS)?;
        let mut visible = self
            .records(NAF)?
            .record(record.checked_sub(1).ok_or(STORE)?)?;
        if next(&mut visible, 0x80)?.value != naf || next(&mut visible, 0x81)?.value != btid {
            return Err(Sw::CONDITIONS);
        }
        Ok((btid, key))
    }

    fn service(
        &mut self,
        message: &Message<'_>,
        ids: Ids<'_>,
        random: &[u8],
        acknowledge: bool,
        streaming: bool,
    ) -> Result<Vec<u8>> {
        let naf = [ids.initiator, &UA_PROTOCOL].concat();
        let (btid, key) = self.generated_muk(&naf)?;
        let users = self.records(MUK)?;
        let current = users.user(ids.initiator)?;
        let index = match current {
            Some((index, _, _)) => index,
            None => users.vacant()?,
        };
        let last = self
            .db
            .query_row(
                "SELECT idr,key,stamp FROM mbms_user WHERE iccid=? AND aid=? AND idi=?",
                params![self.iccid, self.aid, ids.initiator],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        Zeroizing::new(r.get::<_, [u8; 32]>(1)?),
                        r.get::<_, u32>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| STORE)?;
        let mut public_counter = None;
        if let Some((_, _, stamp)) = current.filter(|(_, seen, _)| seen.responder == btid) {
            public_counter = Some(stamp);
        } else {
            // A newly generated MUK is made visible before testing the delivered
            // MUK ID. The previously successful key stays available to verify an old delivery.
            let generated = Ids {
                initiator: ids.initiator,
                responder: &btid,
            };
            users
                .edit(index, &records::user_record(generated, 0))?
                .apply(self.profile, &self.path)?;
        }
        if ids.responder != btid {
            let (_, previous, _) = last
                .filter(|(id, _, _)| id == ids.responder)
                .ok_or(MISSING)?;
            message.authenticate(previous.as_slice(), random)?;
            return Err(STALE);
        }
        let auth_key = message.authenticate(key.as_slice(), random)?;
        if let Some((_, _, stamp)) = last.filter(|(id, _, _)| id == ids.responder) {
            newer(message.timestamp, stamp)?;
        }
        if let Some(stamp) = public_counter.filter(|&n| n != 0) {
            newer(message.timestamp, stamp)?;
        }
        let plaintext = message.decrypt(key.as_slice(), random)?;
        let receipt = if acknowledge {
            message.verification(auth_key.as_slice(), ids)?
        } else {
            Vec::new()
        };
        let user_edit = self
            .records(MUK)?
            .edit(index, &records::user_record(ids, message.timestamp))?;
        if message.service_id[2..] == [0, 0] {
            if acknowledge || !plaintext.is_empty() {
                return Err(Sw::DATA);
            }
        } else {
            self.store_service(message, ServiceKey::parse(&plaintext)?, random, streaming)?;
        }
        self.db
            .execute(
                "DELETE FROM mbms_user WHERE iccid=? AND aid=? AND slot=? AND idi<>?",
                params![self.iccid, self.aid, index, ids.initiator],
            )
            .map_err(|_| STORE)?;
        written(self.db.execute(
            "INSERT INTO mbms_user(iccid,aid,idi,idr,slot,key,stamp) VALUES(?,?,?,?,?,?,?)
             ON CONFLICT(iccid,aid,idi) DO UPDATE SET idr=excluded.idr,slot=excluded.slot,key=excluded.key,stamp=excluded.stamp",
            params![self.iccid,self.aid,ids.initiator,ids.responder,index,key.as_slice(),message.timestamp],
        ))?;
        written(self.db.execute(
            "UPDATE gba_naf SET last_use=(SELECT max(last_use)+1 FROM gba_naf)
              WHERE iccid=? AND aid=? AND naf=?",
            params![self.iccid, self.aid, naf],
        ))?;
        user_edit.apply(self.profile, &self.path)?;
        Ok(receipt)
    }

    fn store_service(
        &mut self,
        message: &Message<'_>,
        received: ServiceKey<'_>,
        random: &[u8],
        streaming: bool,
    ) -> Result<()> {
        let file = self.records(MSK)?;
        let (index, mut slots) = match file.group(&message.domain, &message.service_id[..2])? {
            Some(group) => group,
            None => (file.vacant()?, Vec::new()),
        };
        let previous = slots
            .iter()
            .position(|s| s.id == message.service_id)
            .map(|i| slots.remove(i));
        let stored = if previous.is_some() {
            self.stored_service(message, index)?
        } else {
            None
        };
        let key = if received.key.is_empty() {
            stored.as_ref().ok_or(MISSING)?.key.as_slice()
        } else {
            received.key
        };
        let stamp = stored.as_ref().and_then(|s| s.stamp);
        slots.truncate(1);
        slots.insert(
            0,
            previous.unwrap_or(ServiceSlot {
                id: message.service_id,
                timestamp: 0,
            }),
        );
        let edit = file.edit(index, &records::service_record(&message.domain, &slots))?;
        // The record holds only the two most recently delivered *distinct* MSKs.
        self.db
            .execute(
                "DELETE FROM mbms_service WHERE iccid=? AND aid=? AND slot=?
              AND (domain<>? OR (id<>? AND id IS NOT ?))",
                params![
                    self.iccid,
                    self.aid,
                    index,
                    message.domain,
                    message.service_id,
                    slots.get(1).map(|s| s.id)
                ],
            )
            .map_err(|_| STORE)?;
        written(self.db.execute(
            "INSERT INTO mbms_service(iccid,aid,domain,id,slot,key,rand,lower_seq,upper_seq,streaming,stamp)
             VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(iccid,aid,domain,id) DO UPDATE SET slot=excluded.slot,
             key=excluded.key,rand=excluded.rand,lower_seq=excluded.lower_seq,upper_seq=excluded.upper_seq,
             streaming=excluded.streaming,stamp=excluded.stamp",
            params![self.iccid,self.aid,message.domain,message.service_id,index,key,random,
                received.lower,received.upper,streaming,stamp],
        ))?;
        edit.apply(self.profile, &self.path)
    }

    fn traffic(&mut self, message: &Message<'_>, sequence: u16) -> Result<Vec<u8>> {
        let file = self.records(MSK)?;
        let (index, mut slots) = file
            .group(&message.domain, &message.service_id[..2])?
            .ok_or(MISSING)?;
        let slot = slots
            .iter_mut()
            .find(|s| s.id == message.service_id)
            .ok_or(MISSING)?;
        let stored = self.stored_service(message, index)?.ok_or(MISSING)?;
        if stored.lower > stored.upper {
            return Err(Sw::CONDITIONS);
        }
        if sequence <= stored.lower || sequence > stored.upper {
            return Err(STALE);
        }
        if let Some(last) = stored.stamp {
            newer(message.timestamp, last)?;
        }
        if slot.timestamp != 0 {
            newer(message.timestamp, slot.timestamp)?;
        }
        message.authenticate(&stored.key, &stored.random)?;
        let plain = message.decrypt(&stored.key, &stored.random)?;
        let result = mikey::traffic_key(&plain, stored.streaming)?;
        slot.timestamp = message.timestamp;
        let edit = file.edit(index, &records::service_record(&message.domain, &slots))?;
        written(self.db.execute("UPDATE mbms_service SET lower_seq=?,stamp=? WHERE iccid=? AND aid=? AND domain=? AND id=?",
              params![sequence,message.timestamp,self.iccid,self.aid,message.domain,message.service_id]))?;
        edit.apply(self.profile, &self.path)?;
        Ok(result)
    }

    fn delete_group(&mut self, domain: &[u8; 3], group: &[u8; 2]) -> Result<()> {
        let file = self.records(MSK)?;
        let (index, _) = file.group(domain, group)?.ok_or(MISSING)?;
        let edit = file.edit(index, &[])?;
        self.db.execute("DELETE FROM mbms_service WHERE iccid=? AND aid=? AND domain=? AND substr(id,1,2)=?",
            params![self.iccid,self.aid,domain,group]).map_err(|_| STORE)?;
        edit.apply(self.profile, &self.path)
    }

    fn delete_user(&mut self, ids: Ids<'_>) -> Result<()> {
        let users = self.records(MUK)?;
        let (index, _, _) = users
            .user(ids.initiator)?
            .filter(|(_, v, _)| v.responder == ids.responder)
            .ok_or(MISSING)?;
        let mut edits: Vec<RecordEdit> = vec![users.edit(index, &[])?];
        let naf = [ids.initiator, &UA_PROTOCOL].concat();
        let naf_record: Option<usize> = self
            .db
            .query_row(
                "SELECT record FROM gba_naf WHERE iccid=? AND aid=? AND naf=?",
                params![self.iccid, self.aid, naf],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| STORE)?;
        if let Some(number) = naf_record {
            let file = self.records(NAF)?;
            let slot = number.checked_sub(1).ok_or(STORE)?;
            let mut public = file.record(slot)?;
            if next(&mut public, 0x80).is_ok_and(|field| field.value == naf) {
                edits.push(file.edit(slot, &[])?);
            }
        }
        let rand: Option<[u8; 16]> = self
            .db
            .query_row(
                "SELECT rand FROM gba_bootstrap WHERE iccid=? AND aid=?",
                params![self.iccid, self.aid],
                |r| r.get(0),
            )
            .optional()
            .map_err(|_| STORE)?;
        let remove_bootstrap = rand.is_some_and(|rand| {
            self.profile
                .image
                .content(&self.path, GBABP)
                .is_some_and(|mut data| {
                    gba::lv(&mut data) == Ok(rand.as_slice())
                        && gba::lv(&mut data) == Ok(ids.responder)
                })
        });
        self.db
            .execute(
                "DELETE FROM mbms_user WHERE iccid=? AND aid=? AND idi=?",
                params![self.iccid, self.aid, ids.initiator],
            )
            .map_err(|_| STORE)?;
        if naf_record.is_some() {
            written(self.db.execute(
                "DELETE FROM gba_naf WHERE iccid=? AND aid=? AND naf=?",
                params![self.iccid, self.aid, naf],
            ))?;
        }
        if remove_bootstrap {
            written(self.db.execute(
                "DELETE FROM gba_bootstrap WHERE iccid=? AND aid=?",
                params![self.iccid, self.aid],
            ))?;
            self.profile
                .image
                .contents_mut(&self.path, GBABP)
                .ok_or(STORE)?
                .fill(0xff);
        }
        for edit in edits {
            edit.apply(self.profile, &self.path)?;
        }
        Ok(())
    }
}
