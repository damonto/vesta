//! ETSI TS 102 484 §7.3 strong-GBA APDU connections.
use super::{hmac, payload, STORE};
use crate::{
    der::{end, next, single, wrap, Result},
    identity::crypto,
    storage::schema::execute_one,
};
use openssl::{memcmp, rand::rand_bytes};
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::{CardProfile, EstablishedConnection, GbaConnection, Sw};
use zeroize::Zeroizing;

const EXPIRED: Sw = Sw(0x9863);

struct Session {
    master_id: [u8; 16],
    id: [u8; 16],
    nonce: [u8; 16],
    proof: [u8; 16],
    handshake: Zeroizing<[u8; 16]>,
    protection: payload::Protection,
    counter: u64,
    limit: u64,
}

pub(crate) fn live(
    db: &Connection,
    profile: &CardProfile,
    aid: &[u8],
    id: &[u8; 16],
) -> Result<bool> {
    let applet = profile.image.applets.iter().any(|app| app.aid() == aid);
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM gba_active_master WHERE iccid=? AND endpoint=? AND id=?
         AND (NOT ? OR applet_bound))",
        params![profile.wire_iccid(), aid, id, applet],
        |row| row.get(0),
    )
    .map_err(|_| STORE)
}

pub(crate) fn begin(
    db: &Connection,
    profile: &CardProfile,
    aid: &[u8],
    request: &[u8],
) -> Result<EstablishedConnection> {
    let mut fields = single(request, 0x73)?;
    let algorithms = next(&mut fields, 0x89)?.value;
    let master_id: [u8; 16] = next(&mut fields, 0x88)?
        .value
        .try_into()
        .map_err(|_| Sw::DATA)?;
    let terminal_nonce: [u8; 16] = next(&mut fields, 0x8a)?
        .value
        .try_into()
        .map_err(|_| Sw::DATA)?;
    end(fields)?;
    let suite = payload::Protection::choose(algorithms)?;
    let applet = profile.image.applets.iter().any(|app| app.aid() == aid);
    let (psk, connections, limit) = db
        .query_row(
            "SELECT key,connections,counter_limit FROM gba_active_master
         WHERE iccid=? AND endpoint=? AND id=? AND (NOT ? OR applet_bound)",
            params![profile.wire_iccid(), aid, master_id, applet],
            |row| {
                Ok((
                    Zeroizing::new(row.get::<_, [u8; 32]>(0)?),
                    row.get::<_, u32>(1)?,
                    row.get::<_, [u8; 16]>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|_| STORE)?
        .ok_or(EXPIRED)?;
    if connections <= 1 {
        execute_one(db, "DELETE FROM gba_master_sa WHERE id=?", [master_id]).map_err(|_| STORE)?;
        return Err(EXPIRED);
    }
    let limit = u64::from_be_bytes(limit[8..].try_into().map_err(|_| STORE)?);
    if limit < 2 {
        return Err(EXPIRED);
    }
    let mut id = [0u8; 16];
    let mut nonce = [0u8; 16];
    crypto(rand_bytes(&mut id))?;
    crypto(rand_bytes(&mut nonce))?;
    let master = hmac(psk.as_slice(), &master_id)?;
    // §11 Kexp: 128 bits for K_MAC, then 336 bits for the traffic keys.
    let seed = [nonce, terminal_nonce].concat();
    let t1 = hmac(&master, &[seed.as_slice(), &[1]].concat())?;
    let mut expansion = Zeroizing::new(t1.to_vec());
    expansion.extend(&seed);
    expansion.push(2);
    let t2 = hmac(&master, &expansion)?;
    let mut handshake = Zeroizing::new([0; 16]);
    handshake.copy_from_slice(&t1[..16]);
    let mut traffic = Zeroizing::new([0; 42]);
    traffic[..16].copy_from_slice(&t1[16..]);
    traffic[16..].copy_from_slice(&t2[..26]);
    let protection = payload::Protection::derive(suite, &traffic)?;
    let authenticated = [
        master_id.as_slice(),
        &terminal_nonce,
        algorithms,
        &id,
        &nonce,
        &suite,
    ]
    .concat();
    let proof: [u8; 16] = hmac(handshake.as_slice(), &authenticated)?[..16]
        .try_into()
        .map_err(|_| Sw::DATA)?;
    let response = wrap(
        0x73,
        &[
            wrap(0x89, &suite),
            wrap(0x8b, &id),
            wrap(0x8c, &nonce),
            wrap(0x8f, &proof),
        ]
        .concat(),
    );
    execute_one(
        db,
        "UPDATE gba_master_sa SET connections=connections-1 WHERE id=?",
        [master_id],
    )
    .map_err(|_| STORE)?;
    Ok((
        Box::new(Session {
            master_id,
            id,
            nonce,
            proof,
            handshake,
            protection,
            counter: 0,
            limit,
        }),
        response,
    ))
}

impl GbaConnection for Session {
    fn master_id(&self) -> &[u8; 16] {
        &self.master_id
    }
    fn id(&self) -> &[u8; 16] {
        &self.id
    }
    fn start(&mut self, algorithms: &[u8], proof: &[u8]) -> Result<()> {
        let message = [
            self.id.as_slice(),
            &self.nonce,
            self.protection.algorithms(),
            &self.proof,
        ]
        .concat();
        if algorithms != self.protection.algorithms()
            || !memcmp::eq(&hmac(self.handshake.as_slice(), &message)?[..16], proof)
        {
            return Err(Sw(0x9862));
        }
        Ok(())
    }
    fn terminate(&self, proof: &[u8]) -> Result<()> {
        if !memcmp::eq(&hmac(self.handshake.as_slice(), &self.id)?[..16], proof) {
            return Err(Sw(0x9862));
        }
        Ok(())
    }
    fn decrypt(&mut self, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        // Reserve the response counter before dispatching any command with side effects.
        if self.limit - self.counter < 2 {
            return Err(EXPIRED);
        }
        self.counter += 1;
        self.protection.open(self.counter, blob)
    }
    fn abort_request(&mut self) -> Result<()> {
        self.counter = self
            .counter
            .checked_add(1)
            .filter(|count| *count < self.limit)
            .ok_or(EXPIRED)?;
        Ok(())
    }
    fn encrypt(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
        self.counter = self
            .counter
            .checked_add(1)
            .filter(|n| *n <= self.limit)
            .ok_or(EXPIRED)?;
        self.protection.seal(self.counter, apdu)
    }
}
