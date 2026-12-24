mod csim_backend;
mod device_change;
mod device_change_encryption;
mod domain_key_move;
mod load_dap;
mod messaging_backend;
mod network_backend;
mod ram_keys;
mod rpm;
mod scp11;
pub(crate) mod scp11_cert;
mod security_domain_backend;
use crate::{
    der::*,
    download::{Download, Metadata, Progress, Reason},
    identity::{crypto, ephemeral, verify, CardSigner, Identity, Server, SignerId},
};
use openssl::{ec::EcKey, pkey::Private, rand::rand_bytes};
pub(crate) use rpm::save_metadata;
use rusqlite::{params, Connection};
use std::sync::Arc;
use vesta_card::{CardProfile, ProfilePolicyRules, RspBackend, Sw};
struct Authenticated {
    server: Server,
    signer: Arc<CardSigner>,
}

#[cfg(test)]
impl Authenticated {
    fn primary(id: &Identity) -> Self {
        Self {
            server: id.servers.primary(),
            signer: Arc::clone(id.signers.primary()),
        }
    }
}

struct PreparedDownload {
    key: EcKey<Private>,
    public: Vec<u8>,
    binding: openssl::x509::X509,
}

#[derive(Default)]
pub struct Session {
    port: Option<u8>,
    challenge: Option<[u8; 16]>,
    authenticated: Option<Authenticated>,
    tx: Vec<u8>,
    server_address: Vec<u8>,
    card_sig: Vec<u8>,
    device_change: Option<device_change_encryption::PreparedChange>,
    ephemeral: Option<PreparedDownload>,
    download: Option<Download>,
}
impl Session {
    fn profile_server(&self) -> Option<&Server> {
        self.server().filter(|peer| !peer.is_discovery())
    }

    fn server(&self) -> Option<&Server> {
        self.authenticated.as_ref().map(|auth| &auth.server)
    }

    fn signer(&self) -> Result<&CardSigner> {
        self.authenticated
            .as_ref()
            .map(|auth| auth.signer.as_ref())
            .ok_or(Sw::CONDITIONS)
    }

    // SGP.22 §5.7.5 assigns distinct protocol errors in this order.
    fn verify_prepare_download(
        &self,
        certificate: &[u8],
        signed: &[u8],
        signature: &[u8],
        transaction: &[u8],
    ) -> std::result::Result<openssl::x509::X509, u32> {
        let server = self.profile_server().ok_or(4u32)?;
        if self.tx.is_empty()
            || self.device_change.is_some()
            || self.ephemeral.is_some()
            || self.download.is_some()
        {
            return Err(4);
        }
        let pb = server.binding_certificate(certificate).map_err(|_| 1u32)?;
        verify(&pb, &[signed, &self.card_sig].concat(), signature).map_err(|_| 2u32)?;
        if self.tx != transaction {
            return Err(5);
        }
        Ok(pb)
    }

    pub fn reset_port(&mut self, port: u8) {
        if self.port == Some(port) {
            *self = Self::default();
        }
    }
}
fn log_prepare_download_replay(
    key: &EcKey<Private>,
    public: &[u8],
    binding: &openssl::x509::X509,
    session: &Session,
) -> std::result::Result<(), crate::Error> {
    if !log::log_enabled!(log::Level::Debug) {
        return Ok(());
    }
    let auth = session
        .authenticated
        .as_ref()
        .ok_or("missing authenticated server")?;
    let issuers = auth.server.issuers();
    let mut chain = Vec::new();
    for cert in &issuers[..issuers.len().saturating_sub(1)] {
        chain.extend_from_slice(&cert.to_der()?);
    }
    let signer = auth.signer.id();
    let pkey = openssl::pkey::PKey::from_ec_key(key.clone())?;
    let pem = zeroize::Zeroizing::new(pkey.private_key_to_pem_pkcs8()?);
    log::debug!(
        "PrepareDownload replay tx.bin={:02X?} ephemeral-key.pem={:02X?} ephemeral-otpk.bin={public:02X?} \
         binding.der={:02X?} server-address.txt={:02X?} server-auth.der={:02X?} \
         server-intermediates.der={chain:02X?} signer-ci.bin={:02X?} signer-v3.txt={}",
        session.tx,
        pem.as_slice(),
        binding.to_der()?,
        session.server_address,
        auth.server.auth.to_der()?,
        signer.ci,
        u8::from(signer.v3),
    );
    Ok(())
}

pub struct Handler<'a> {
    pub port: u8,
    pub file_control: vesta_card::InstallerFileControl,
    pub free_nvm_bytes: u32,
    pub free_ram_bytes: u32,
    pub session: &'a mut Session,
    pub identity: Option<&'a Identity>,
    pub info2: Result<Vec<u8>>,
    pub transport: vesta_card::ApduTransport,
    pub clock: Option<vesta_profile::CardClock>,
    pub eid: [u8; 16],
    pub db: &'a Connection,
    /// APDU transaction, rotated when a command needs a durable interruption record.
    pub transaction: Option<rusqlite::Transaction<'a>>,
    pub installed: Option<(CardProfile, zeroize::Zeroizing<Vec<u8>>)>,
    pub storage_failed: bool,
    pub report_storage_changed: bool,
}
fn failure_outcome(command: u32, reason: Reason) -> Vec<u8> {
    let code = reason as u32;
    let code = if !vesta_card::RSP_V3 && (16..127).contains(&code) {
        Reason::Unknown as u32
    } else {
        code
    };
    wrap(0xa1, &[uint(0x80, command), uint(0x81, code)].concat())
}

fn append_pe_status(statuses: &mut Vec<u8>, pe: vesta_profile::PeStatus) {
    let mut entry = uint(0x80, pe.status.into());
    if let Some(id) = pe.identification {
        entry.extend(uint(0x81, id.into()));
    }
    if let Some(info) = pe.additional_information {
        entry.extend(uint(0x82, info.into()));
    }
    if let Some(offset) = pe.offset {
        entry.extend(uint(0x83, offset));
    }
    statuses.extend(wrap(0x30, &entry));
}

fn interpreter_response(statuses: &[u8], aborted: bool) -> Vec<u8> {
    let mut fields = wrap(0xa0, statuses);
    if aborted {
        fields.extend(wrap(0x81, &[]));
    }
    wrap(0x30, &fields)
}

fn interpreter_failure(final_status: u8, statuses: &[u8]) -> Vec<u8> {
    // SGP.22 Table 4b applies equally to errors found during personalization.
    let reason = if final_status == 4 {
        Reason::InsufficientMemory
    } else {
        Reason::Profile
    };
    wrap(
        0xa1,
        &[
            uint(0x80, 5),
            uint(0x81, reason as u32),
            wrap(0x82, &interpreter_response(statuses, true)),
        ]
        .concat(),
    )
}

#[track_caller]
pub(crate) fn sql<T>(v: rusqlite::Result<T>) -> Result<T> {
    match v {
        Ok(value) => Ok(value),
        Err(error) => {
            log::debug!(
                "SQLite error at {}: {error}; SW=6581",
                std::panic::Location::caller()
            );
            Err(Sw(0x6581))
        }
    }
}
pub(crate) fn parse_int(v: &[u8]) -> Result<u32> {
    let magnitude = unsigned_magnitude(v)?;
    if magnitude.len() > 4 {
        return Err(Sw::DATA);
    }
    Ok(magnitude.iter().fold(0, |a, b| a * 256 + u32::from(*b)))
}

// ES10b uses an unconstrained ASN.1 INTEGER. A canonical value outside
// the SQLite counter's range cannot match a stored notification.
fn notification_filter(bytes: &[u8]) -> Result<Option<i64>> {
    match bytes {
        [] => Err(Sw::DATA),
        [0, next, ..] if next & 0x80 == 0 => Err(Sw::DATA),
        [0xff, next, ..] if next & 0x80 != 0 => Err(Sw::DATA),
        [first, ..] if first & 0x80 != 0 || bytes.len() > 8 => Ok(None),
        _ => Ok(Some(bytes.iter().fold(0, |n, b| (n << 8) | i64::from(*b)))),
    }
}

pub(super) fn receipt_number_available(db: &Connection) -> rusqlite::Result<bool> {
    db.prepare_cached("SELECT seq BETWEEN 0 AND ?1 FROM card")?
        .query_one([i64::MAX - 1], |row| row.get(0))
}

fn allocate_sequence(db: &Connection) -> rusqlite::Result<u64> {
    // Guard the addition: SQLite would promote an overflowing INTEGER to REAL.
    let seq = db.query_row(
        "UPDATE card SET seq=seq+1 WHERE seq BETWEEN 0 AND ?1 RETURNING seq",
        [i64::MAX - 1],
        |r| r.get(0),
    )?;
    Ok(seq)
}

// SGP.22 §§2.5.6, 2.10.2 and 3.5: installation and RPM results share
// eviction order. Other notifications have separate storage.
// A signed OtherNotification starts with SEQUENCE, even for notificationInstall.
fn store_notification(
    db: &Connection,
    seq: u64,
    event: u8,
    metadata: &[u8],
    result: &[u8],
) -> rusqlite::Result<()> {
    let other = result.first() == Some(&0x30);
    let capacity = if other { 48 } else { 16 };
    crate::schema::expect_one(db.execute(
        "INSERT INTO notifications VALUES(?,?,?,?)",
        params![seq, event, metadata, result],
    )?)?;
    crate::schema::DeleteRows::prepare(
        db,
        "notifications WHERE seq IN (
        SELECT seq FROM notifications WHERE (substr(result,1,1)=x'30')=?1
        ORDER BY seq DESC LIMIT -1 OFFSET ?2)",
    )?
    .execute(params![other, capacity])
}

/// Verify that every matching notification recipient was removed.
pub(super) fn clear_subscriptions(db: &Connection, iccid: &[u8]) -> rusqlite::Result<()> {
    crate::schema::DeleteRows::prepare(db, "subscriptions WHERE iccid=?")?.execute(params![iccid])
}

// The enclosing APDU transaction covers both the configuration and its recipients.
fn save_subscriptions(
    db: &Connection,
    iccid: &[u8],
    entries: Option<&[(u8, String)]>,
) -> rusqlite::Result<()> {
    clear_subscriptions(db, iccid)?;
    crate::schema::DeleteRows::prepare(db, "profile_empty_notification_config WHERE iccid=?")?
        .execute(params![iccid])?;
    match entries {
        Some([]) => {
            crate::schema::expect_one(db.execute(
                "INSERT INTO profile_empty_notification_config VALUES(?)",
                [iccid],
            )?)?;
        }
        Some(entries) => {
            let mut insert = db.prepare("INSERT INTO subscriptions VALUES(?,?,?)")?;
            for (event, address) in entries {
                crate::schema::expect_one(insert.execute(params![iccid, event, address])?)?;
            }
        }
        None => (),
    }
    Ok(())
}

pub fn management_notification(
    db: &Connection,
    identity: Option<&Identity>,
    iccid: &[u8; 10],
    event: u8,
) -> std::result::Result<(), crate::Error> {
    ordered_management_notification(db, identity, iccid, event, None)
}

fn ordered_management_notification(
    db: &Connection,
    identity: Option<&Identity>,
    iccid: &[u8; 10],
    event: u8,
    last_address: Option<&str>,
) -> std::result::Result<(), crate::Error> {
    let mut stmt = db.prepare(
        "SELECT address FROM subscriptions WHERE iccid=?1 AND (event & ?2) != 0
         ORDER BY (rtrim(address, '.') = rtrim(?3, '.') COLLATE NOCASE), address",
    )?;
    let addresses = stmt
        .query_map(params![iccid.as_slice(), event, last_address], |r| {
            r.get::<_, String>(0)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if addresses.is_empty() {
        return Ok(());
    }
    use rusqlite::OptionalExtension;
    let id = identity.ok_or("subscribed notification requires a signing identity")?;
    let selected = db
        .query_row(
            "SELECT ci,v3 FROM profile_signers WHERE iccid=?",
            [iccid.as_slice()],
            |r| {
                Ok(SignerId {
                    ci: r.get(0)?,
                    v3: r.get(1)?,
                })
            },
        )
        .optional()?;
    // Factory Profiles use the primary identity. Downloads bind a signer at installation.
    let signer = match selected {
        Some(selected) => id
            .signers
            .get(selected)
            .ok_or("Profile notification signing credential unavailable")?,
        None if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM factory_test_profiles WHERE iccid=?)",
            [iccid.as_slice()],
            |row| row.get::<_, bool>(0),
        )? =>
        {
            id.signers.primary()
        }
        None => return Err("missing Profile notification signing credential".into()),
    };
    if !vesta_card::RSP_V3 && signer.id().v3 {
        return Err("Profile notification requires its v3 signing credential".into());
    }
    let euicc_certificate = signer.euicc.to_der()?;
    let issuers = signer.issuers.encoded(0xa1)?;
    for address in addresses {
        let seq = allocate_sequence(db)?;
        let meta = wrap(
            0xbf2f,
            &[
                uint64(0x80, seq),
                wrap(0x81, &[event.trailing_zeros() as u8, event]),
                wrap(12, address.as_bytes()),
                wrap(0x5a, iccid),
            ]
            .concat(),
        );
        let sig = signer
            .sign(&meta)
            .map_err(|_| "notification signing failed")?;
        let result = wrap(
            0x30,
            &[meta.as_slice(), &sig, &euicc_certificate, &issuers].concat(),
        );
        store_notification(db, seq, event, &meta, &result)?;
    }
    Ok(())
}
/// Check StoreMetadata before accepting the first protected profile element.
fn metadata_rejection(
    db: &Connection,
    data: &Metadata,
    capabilities: DeviceCapabilities,
) -> Result<Option<Reason>> {
    let duplicate = sql(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM profiles WHERE iccid=?)",
        [data.iccid.as_slice()],
        |r| r.get::<_, bool>(0),
    ))?;
    if duplicate {
        return Ok(Some(Reason::Duplicate));
    }
    if data.policy.mask() != 0 {
        let rat = crate::host::configuration::factory_rat(db).map_err(|_| Sw(0x6581))?;
        if !data
            .owner
            .as_deref()
            .is_some_and(|owner| rat.allows(data.policy, owner))
        {
            return Ok(Some(Reason::PolicyNotAllowed));
        }
        if data.policy.mask() & ProfilePolicyRules::PPR1 != 0
            && sql(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM profiles WHERE class=2)",
                [],
                |r| r.get::<_, bool>(0),
            ))?
        {
            return Ok(Some(Reason::PolicyNotAllowed));
        }
    }
    if let Some(reason) = crate::enterprise::reject_install(db, data, capabilities.enterprise)? {
        return Ok(Some(reason));
    }
    Ok((data.lpr.is_some() && !capabilities.lpa_proxy).then_some(Reason::LprUnsupported))
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct DeviceCapabilities {
    enterprise: bool,
    lpa_proxy: bool,
}

impl DeviceCapabilities {
    // SGP.22 §§3.4.2, 5.7.13: only TERMINAL CAPABILITY determines
    // installation policy. The signed DeviceInfo is for the server.
    fn from_terminal(bits: u8) -> Self {
        Self {
            enterprise: bits & 0x20 != 0,
            lpa_proxy: bits & 0x80 != 0,
        }
    }
}

/// DER omits trailing zero bits from a named BIT STRING (X.690 §11.2).
fn named_bits(value: &[u8]) -> Result<&[u8]> {
    let (&unused, bits) = value.split_first().ok_or(Sw::DATA)?;
    match bits.last() {
        None if unused == 0 => Ok(bits),
        Some(last) if unused < 8 && last.trailing_zeros() == u32::from(unused) => Ok(bits),
        _ => Err(Sw::DATA),
    }
}

/// Negotiation fields covered by serverSignature1 (SGP.22 §5.7.13).
#[derive(Debug, Default, PartialEq, Eq)]
struct ServerOptions<'a> {
    stapled: bool,
    signing_key_v3: Option<&'a [u8]>,
}

fn server_options(mut fields: &[u8]) -> Result<ServerOptions<'_>> {
    let mut options = ServerOptions::default();
    if fields.first() == Some(&0xa5) {
        let mut ctx = next(&mut fields, 0xa5)?.value;
        if next(&mut ctx, 0x80)?.value.len() != 3 {
            return Err(Sw::DATA);
        }
        match next(&mut ctx, 0x81)?.value {
            [0] => (),
            [0xff] => options.stapled = true,
            _ => return Err(Sw::DATA),
        }
        if ctx.first() == Some(&0x82) {
            options.signing_key_v3 = Some(next(&mut ctx, 0x82)?.value);
        }
        if ctx.first() == Some(&0xa3) {
            let mut oids = next(&mut ctx, 0xa3)?.value;
            while !oids.is_empty() {
                validate_oid(next(&mut oids, 6)?.value)?;
            }
        }
        end(ctx)?;
    }
    if fields.first() == Some(&0x86) {
        named_bits(next(&mut fields, 0x86)?.value)?;
    }
    end(fields)?;
    Ok(options)
}
// SGP.22 v2.1 §§4.5.2, 5.7.13 and Annex A.
fn legacy_authentication_context(mut common: &[u8]) -> Result<()> {
    if common.first() == Some(&0x80) {
        std::str::from_utf8(next(&mut common, 0x80)?.value).map_err(|_| Sw::DATA)?;
    }
    let mut device = next(&mut common, 0xa1)?.value;
    end(common)?;
    if next(&mut device, 0x80)?.value.len() != 4 {
        return Err(Sw::DATA);
    }
    let mut capabilities = next(&mut device, 0xa1)?.value;
    for tag in 0x80..=0x87 {
        if capabilities.first() == Some(&tag)
            && next(&mut capabilities, tag.into())?.value.len() != 3
        {
            return Err(Sw::DATA);
        }
    }
    // Forward well-formed extensions from newer terminals in the signed
    // DeviceInfo. They do not grant any card-side capability (§2.8).
    while !capabilities.is_empty() {
        if matches!(skip_der_object(&mut capabilities)?, Some(0x80..=0x87)) {
            return Err(Sw::DATA);
        }
    }
    if device.first() == Some(&0x82) && next(&mut device, 0x82)?.value.len() != 8 {
        return Err(Sw::DATA);
    }
    while !device.is_empty() {
        if matches!(skip_der_object(&mut device)?, Some(0x80 | 0xa1 | 0x82)) {
            return Err(Sw::DATA);
        }
    }
    Ok(())
}

fn protocol_error(tag: u16, tx: &[u8], reason: u32) -> Vec<u8> {
    log::debug!("RSP protocol error tag={tag:04X} transaction={tx:02X?} reason={reason}");
    wrap(
        tag,
        &wrap(0xa1, &[wrap(0x80, tx), uint(2, reason)].concat()),
    )
}
impl Handler<'_> {
    fn notifications(&self, tag: u16, mut v: &[u8]) -> Result<Vec<u8>> {
        let mut mask: u8 = if vesta_card::RSP_V3 { 0xff } else { 0xf0 };
        if tag == 0xbf30 {
            let seq = notification_filter(next(&mut v, 0x80)?.value)?;
            end(v)?;
            let mut delete = sql(crate::schema::DeleteRows::prepare(
                self.db,
                "notifications WHERE seq=?1 AND (event & ?2) != 0",
            ))?;
            let rows = sql(delete.execute_count(params![seq, mask]))?;
            return Ok(wrap(tag, &uint(0x80, u32::from(rows == 0))));
        }
        let mut seq = None;
        if !v.is_empty() {
            if tag == 0xbf2b {
                let inner = next(&mut v, 0xa0)?;
                end(v)?;
                v = inner.value;
            }
            let f = take(&mut v)?;
            end(v)?;
            match (tag, f.tag) {
                (0xbf2b, 0x80) => {
                    seq = notification_filter(f.value)?;
                    if seq.is_none() {
                        return Ok(wrap(tag, &wrap(0xa0, &[])));
                    }
                }
                (_, 0x81) => {
                    // All SGP.22 v3.1 events occupy the first octet. Additional
                    // bits in a well-formed filter match no locally stored event.
                    mask &= named_bits(f.value)?.first().copied().unwrap_or(0);
                }
                _ => return Err(Sw::DATA),
            }
        }
        let mut data = vec![];
        {
            let q = if tag == 0xbf28 {
                "SELECT metadata FROM notifications WHERE (?1 IS NULL OR seq=?1) AND (event & ?2) != 0 ORDER BY seq"
            } else {
                "SELECT result FROM notifications WHERE (?1 IS NULL OR seq=?1) AND (event & ?2) != 0 ORDER BY seq"
            };
            let mut stmt = sql(self.db.prepare(q))?;
            for row in sql(stmt.query_map(params![seq, mask], |r| r.get::<_, Vec<u8>>(0)))? {
                data.extend(sql(row)?);
            }
        }
        Ok(wrap(tag, &wrap(0xa0, &data)))
    }
    fn authenticate(&mut self, id: &Identity, mut body: &[u8]) -> Result<Vec<u8>> {
        // AuthenticateServer consumes the previous RSP session. Publish its
        // replacement only after building the complete signed response.
        let challenge = std::mem::take(self.session).challenge;
        let signed = next(&mut body, 0x30)?;
        let sig = next(&mut body, 0x5f37)?;
        let kid = if body.first() == Some(&4) {
            Some(next(&mut body, 4)?.value)
        } else {
            None
        };
        let cert = next(&mut body, 0x30)?;
        let ctx = take(&mut body)?;
        if !matches!(ctx.tag, 0xa0..=0xa3) {
            return Err(Sw::DATA);
        }
        let other_certs = if body.first() == Some(&0xa1) {
            Some(next(&mut body, 0xa1)?.value)
        } else {
            None
        };
        let crls = if body.first() == Some(&0xa2) {
            Some(next(&mut body, 0xa2)?.value)
        } else {
            None
        };
        end(body)?;
        let mut fields = signed.value;
        let tx = match next(&mut fields, 0x80) {
            Ok(tx) if (1..=16).contains(&tx.value.len()) => tx,
            _ if vesta_card::RSP_V3 => return Ok(protocol_error(0xbf38, &[], 8)),
            _ => return Err(Sw::DATA),
        };
        let Some(challenge) = challenge else {
            return Ok(protocol_error(0xbf38, tx.value, 4));
        };
        let echo = next(&mut fields, 0x81)?;
        let addr = next(&mut fields, 0x83)?;
        let server = next(&mut fields, 0x84)?;
        if !vesta_card::RSP_V3 {
            if kid.is_none() || ctx.tag != 0xa0 || other_certs.is_some() || crls.is_some() {
                return Err(Sw::DATA);
            }
            end(fields)?;
            legacy_authentication_context(ctx.value)?;
        }
        let options = server_options(fields)?;
        if server.value.len() != 16 {
            return Err(Sw::DATA);
        }
        let peer = match id.servers.authenticate(addr.value, cert.raw, other_certs) {
            Ok(signer) => signer,
            Err(reason) => return Ok(protocol_error(0xbf38, tx.value, reason as u32)),
        };
        let error = |code| protocol_error(0xbf38, tx.value, code);
        if verify(&peer.auth, signed.raw, sig.value).is_err() {
            return Ok(error(2));
        }
        if challenge.as_slice() != echo.value {
            return Ok(error(6));
        }
        let Some(signer) = id.signers.select(kid, options.signing_key_v3) else {
            return Ok(error(7));
        };
        let err = match (options.stapled, crls) {
            (true, Some(list)) => sql(crate::crl::check(
                self.db,
                &peer.issuers(),
                &peer.auth,
                list,
            ))?
            .unwrap_or(0),
            (true, None) => 9,
            (false, Some(_)) => 13,
            (false, None) => 0,
        };
        if err != 0 {
            return Ok(protocol_error(0xbf38, tx.value, err));
        }
        let mut context = ctx.value;
        if ctx.tag == 0xa3 {
            validate_oid(next(&mut context, 0x80)?.value)?;
            std::str::from_utf8(next(&mut context, 0x81)?.value).map_err(|_| Sw::DATA)?;
            end(context)?;
        } else if ctx.tag != 0xa0 {
            let iccid = next(&mut context, 0x5a)?.value;
            if iccid.len() != 10 {
                return Err(Sw::DATA);
            }
            if ctx.tag == 0xa1
                && !sql(self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM profiles WHERE iccid=?)",
                    [iccid],
                    |row| row.get::<_, bool>(0),
                ))?
            {
                return Ok(protocol_error(0xbf38, tx.value, 14));
            }
        }
        let euicc = wrap(
            0x30,
            &[
                tx.raw,
                addr.raw,
                server.raw,
                self.info2.as_deref().map_err(|sw| *sw)?,
                ctx.raw,
            ]
            .concat(),
        );
        let card_sig = signer.sign(&euicc)?;
        let response = wrap(
            0xbf38,
            &wrap(
                0xa0,
                &[
                    euicc.as_slice(),
                    &card_sig,
                    &crypto(signer.euicc.to_der())?,
                    &crypto(signer.issuers.encoded(0xa0))?,
                ]
                .concat(),
            ),
        );
        *self.session = Session {
            port: Some(self.port),
            authenticated: Some(Authenticated {
                server: peer,
                signer: Arc::clone(signer),
            }),
            tx: tx.value.into(),
            server_address: addr.value.into(),
            card_sig,
            ..Default::default()
        };
        log::debug!(
            "AuthenticateServer accepted port={} transaction={:02X?} server={}",
            self.port,
            tx.value,
            String::from_utf8_lossy(addr.value)
        );
        Ok(response)
    }
    // SGP.22 §5.7.24. Every outcome consumes the authenticated SM-DS session.
    fn verify_smds(&mut self, mut body: &[u8]) -> Result<Vec<u8>> {
        let session = std::mem::take(self.session);
        let error = |n| wrap(0xbf45, &uint(0x81, n));
        let Some(server) = session.server().filter(|s| s.is_discovery()) else {
            return Ok(error(4));
        };
        let signed = next(&mut body, 0x30)?;
        let signature = next(&mut body, 0x5f37)?;
        end(body)?;
        if verify(
            &server.auth,
            &[signed.raw, &session.card_sig].concat(),
            signature.value,
        )
        .is_err()
        {
            return Ok(error(2));
        }
        let tx = next(&mut &*signed.value, 0x80)?;
        if tx.value != session.tx {
            return Ok(error(5));
        }
        Ok(wrap(0xbf45, &wrap(0x80, &[])))
    }

    fn prepare(&mut self, mut body: &[u8]) -> Result<Vec<u8>> {
        let signed = next(&mut body, 0x30)?;
        let sig = next(&mut body, 0x5f37)?;
        let cc = if body.first() == Some(&4) {
            Some(next(&mut body, 4)?)
        } else {
            None
        };
        let cert = next(&mut body, 0x30)?;
        end(body)?;
        let mut fields = signed.value;
        let tx = next(&mut fields, 0x80)?;
        let flag = next(&mut fields, 1)?;
        if fields.starts_with(&[0x5f, 0x49]) {
            next(&mut fields, 0x5f49)?;
        }
        // rpmPending informs the LPA about a separate operation. It remains
        // part of the authenticated SmdpSigned2 even on a single-port card.
        if vesta_card::RSP_V3 && fields.first() == Some(&0x05) {
            end(next(&mut fields, 0x05)?.value)?;
        }
        end(fields)?;
        if !(1..=16).contains(&tx.value.len())
            || !matches!((flag.value, cc), ([0], None) | ([0xff], Some(_)))
            || cc.is_some_and(|c| c.value.len() != 32)
        {
            return Err(Sw::DATA);
        }
        let binding = match self
            .session
            .verify_prepare_download(cert.raw, signed.raw, sig.value, tx.value)
        {
            Ok(binding) => binding,
            Err(code) => {
                let transaction = if code == 5 {
                    &self.session.tx
                } else {
                    tx.value
                };
                let response = protocol_error(0xbf21, transaction, code);
                *self.session = Session::default();
                return Ok(response);
            }
        };
        let (key, public) = ephemeral(&binding)?;
        if let Err(error) = log_prepare_download_replay(&key, &public, &binding, self.session) {
            log::debug!("Failed to log PrepareDownload replay: {error}");
        }
        let euicc = wrap(
            0x30,
            &[
                tx.raw,
                &wrap(0x5f49, &public),
                cc.map(|c| c.raw).unwrap_or_default(),
            ]
            .concat(),
        );
        let sign = self
            .session
            .signer()?
            .sign(&[&euicc[..], sig.raw].concat())?;
        self.session.ephemeral = Some(PreparedDownload {
            key,
            public,
            binding,
        });
        log::debug!(
            "PrepareDownload accepted port={} transaction={:02X?}",
            self.port,
            tx.value
        );
        Ok(wrap(0xbf21, &wrap(0xa0, &[euicc, sign].concat())))
    }
    fn next_sequence(&self) -> Result<u64> {
        sql(allocate_sequence(self.db))
    }
    fn failure(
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
        let mut fields = [
            uint64(0x80, seq),
            wrap(0x81, &[7, 0x80]),
            wrap(0x0c, &self.session.server_address),
        ]
        .concat();
        if let Some(iccid) = iccid {
            fields.extend(wrap(0x5a, &iccid))
        }
        let meta = wrap(0xbf2f, &fields);
        let pir = wrap(
            0xbf27,
            &[
                wrap(0x80, &self.session.tx),
                meta.clone(),
                wrap(
                    6,
                    self.session.profile_server().ok_or(Sw::CONDITIONS)?.oid(),
                ),
                wrap(0xa2, &outcome),
            ]
            .concat(),
        );
        // A signing failure after reserving a sequence number must abort the host transaction.
        let sig = self.session.signer()?.sign(&pir).map_err(|_| Sw(0x6581))?;
        let result = wrap(0xbf37, &[pir, sig].concat());
        sql(store_notification(self.db, seq, 128, &meta, &result))?;
        log::debug!(
            "Installation notification staged port={} transaction={:02X?} seq={seq} iccid={iccid:02X?} outcome={outcome:02X?}",
            self.port,
            self.session.tx,
        );
        *self.session = Session::default();
        Ok(result)
    }
    fn finish(
        &mut self,
        id: &Identity,
        aid: [u8; 16],
        data: Metadata,
        der: &[u8],
        terminal_profile: &[u8],
        capabilities: DeviceCapabilities,
    ) -> Result<Vec<u8>> {
        let iccid = Some(data.iccid);
        // ES6 can change the reference rule between StoreMetadata and the final segment.
        if let Some(reason) = metadata_rejection(self.db, &data, capabilities)? {
            log::debug!("LoadProfileElements metadata recheck rejected iccid={iccid:02X?} reason={reason:?}");
            // Table 4a reserves the specific metadata rejection codes for
            // StoreMetadata. At this point LoadProfileElements is executing.
            return self.failure(iccid, 5, Reason::Unknown);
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
        let mut image = match vesta_profile::interpret_with_eap(
            der,
            vesta_profile::AppletSession {
                instance_memory: Some(vesta_profile::security_domain::LoadMemory {
                    nonvolatile: growth_limit,
                    volatile: self.free_ram_bytes,
                }),
                file_growth_limit: Some(growth_limit),
                files: None,
                file_control: Some(&self.file_control.with_growth_limit(growth_limit)),
                terminal_profile,
                clock: self.clock,
                ..self.transport.into()
            },
            crate::host::platform_entropy,
            Some(vesta_profile::security_domain::LoadMemory {
                nonvolatile: profile_pool as u32,
                volatile: self.free_ram_bytes,
            }),
            id.eap.configured().then_some(&eap),
            |pe| {
                if pe.status != 0 {
                    append_pe_status(&mut statuses, pe);
                }
            },
        ) {
            Ok(image) => image,
            Err(error) => {
                let seq = self.next_sequence()?;
                return self.record_installation(
                    seq,
                    iccid,
                    interpreter_failure(error.pe_status(), &statuses),
                );
            }
        };
        let validation = vesta_card::Card::initial_pin_state(&image)
            .map_err(crate::aka::ValidationError::Interpreter)
            .and_then(|pins| crate::aka::validate_profile(&image, data.class).map(|()| pins));
        let pins = match validation {
            Ok(pins) => pins,
            Err(error) => {
                let pe = match error {
                    crate::aka::ValidationError::Interpreter(pe) => pe,
                    crate::aka::ValidationError::InvalidTestKey => {
                        return self.failure(iccid, 5, Reason::InvalidTestKey);
                    }
                };
                append_pe_status(&mut statuses, pe.locate_personalization(der));
                let seq = self.next_sequence()?;
                return self.record_installation(
                    seq,
                    iccid,
                    interpreter_failure(pe.status, &statuses),
                );
            }
        };
        if let Some(owner) = &data.owner {
            if !vesta_card::OperatorId::parse(owner)?.matches_profile(&image) {
                return self.failure(iccid, 5, Reason::Mismatch);
            }
        }
        if crate::host::wire_iccid(&image) != data.iccid {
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
        sql(crate::schema::execute_one(
            self.db,
            "INSERT INTO profiles(iccid,aid,provider,name,class,upp,policy) VALUES(?,?,?,?,?,?,?)",
            params![
                data.iccid.as_slice(),
                aid,
                data.provider,
                data.name,
                data.class,
                der,
                data.policy.mask()
            ],
        ))?;
        let signer = self.session.signer()?.id();
        sql(crate::schema::execute_one(
            self.db,
            "INSERT INTO profile_signers(iccid,ci,v3) VALUES(?,?,?)",
            params![data.iccid.as_slice(), signer.ci.as_slice(), signer.v3],
        ))?;
        if let vesta_card::ApduTransport::T1 { ifsc, ifsd, nad } = self.transport {
            sql(crate::schema::execute_one(
                self.db,
                "INSERT INTO profile_install_t1(iccid,ifsc,ifsd,nad) VALUES(?,?,?,?)",
                params![data.iccid.as_slice(), ifsc, ifsd, nad],
            ))?;
        }
        if let Some(policy) = &ara {
            sql(crate::ara::insert_policy(self.db, &data.iccid, policy))?;
        }
        if let Some(config) = &data.rpm_configuration {
            sql(crate::schema::execute_one(
                self.db,
                "INSERT INTO profile_rpm_configuration(iccid,configuration) VALUES(?,?)",
                params![data.iccid.as_slice(), config.as_bytes()],
            ))?;
        }
        if let Some(config) = &data.enterprise {
            sql(crate::enterprise::save(self.db, &data.iccid, config))?;
        }
        if let Some(config) = &data.device_change {
            sql(crate::schema::execute_one(
                self.db,
                "INSERT INTO profile_device_change_configuration(iccid,configuration) VALUES(?,?)",
                params![data.iccid.as_slice(), config.as_bytes()],
            ))?;
        }
        if let Some(config) = &data.lpr {
            sql(crate::schema::execute_one(
                self.db,
                "INSERT INTO profile_lpr_configuration(iccid,configuration) VALUES(?,?)",
                params![data.iccid.as_slice(), config.as_bytes()],
            ))?;
        }
        if let Some(records) = &data.android_carrier_rules {
            sql(crate::schema::execute_one(
                self.db,
                "INSERT INTO profile_android_carrier_rules(iccid,records) VALUES(?,?)",
                params![data.iccid.as_slice(), records],
            ))?;
        }
        if let Some(services) = &data.vendor_services {
            sql(crate::schema::execute_one(
                self.db,
                "INSERT INTO profile_vendor_services(iccid,services) VALUES(?,?)",
                params![data.iccid.as_slice(), services],
            ))?;
        }
        if let Some(raw) = &data.dp_proprietary_data {
            sql(crate::schema::execute_one(
                self.db,
                "INSERT INTO profile_dp_data(iccid,data) VALUES(?,?)",
                params![data.iccid.as_slice(), raw],
            ))?;
        }
        if let Some(owner) = &data.owner {
            sql(crate::schema::execute_one(
                self.db,
                "INSERT INTO profile_owner VALUES(?,?)",
                params![data.iccid.as_slice(), owner],
            ))?;
        }
        if data.hri_server_address.is_some() || data.service_description.is_some() {
            sql(crate::schema::execute_one(
                self.db,
                "INSERT INTO profile_services(iccid,hri_address,service_description) VALUES(?,?,?)",
                params![
                    data.iccid.as_slice(),
                    data.hri_server_address,
                    data.service_description.map(|s| s.der_value())
                ],
            ))?;
        }
        if data.icon_type.is_some() {
            sql(crate::schema::execute_one(
                self.db,
                "INSERT INTO profile_icons VALUES(?,?,?)",
                params![data.iccid.as_slice(), data.icon_type, data.icon],
            ))?;
        }
        sql(save_subscriptions(
            self.db,
            &data.iccid,
            data.subscriptions.as_deref(),
        ))?;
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
        management_notification(self.db, Some(id), &data.iccid, 128).map_err(|_| Sw(0x6581))?;
        self.installed = Some((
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
                image,
                isdp_aid: aid.to_vec(),
                provider: data.provider,
                name: data.name,
                class: data.class,
                nickname: String::new(),
                enabled: false,
            },
            pins,
        ));
        Ok(result)
    }
    fn route(
        &mut self,
        raw: &[u8],
        terminal_profile: &[u8],
        lpa_capabilities: u8,
    ) -> Result<Vec<u8>> {
        let (tag, _, _) = header(raw)?;
        log::debug!(
            "RSP command port={} tag={tag:04X} bytes={}",
            self.port,
            raw.len()
        );
        if matches!(tag, 0xbf28 | 0xbf2b | 0xbf30) {
            let mut input = raw;
            let v = take(&mut input)?;
            end(input)?;
            return self.notifications(tag, v.value);
        }

        if tag == 0xbf36 {
            log::debug!(
                "BPP start terminal_profile={:02X?} lpa_capabilities={lpa_capabilities:02X}",
                terminal_profile
            );
            self.identity.ok_or(Sw::CONDITIONS)?;
            let prepared = self.session.ephemeral.take().ok_or(Sw::CONDITIONS)?;
            match Download::start(
                raw,
                &self.session.tx,
                &prepared.key,
                &prepared.public,
                &prepared.binding,
                &self.eid,
            ) {
                Ok(download) => self.session.download = Some(download),
                Err(reason) => return self.failure(None, 0, reason),
            }
            return Ok(vec![]);
        }
        if matches!(tag,0xa0..=0xa3|0x86..=0x88) {
            let id = self.identity.ok_or(Sw::CONDITIONS)?;
            let capabilities = DeviceCapabilities::from_terminal(lpa_capabilities);
            let download = self.session.download.as_mut().ok_or(Sw::CONDITIONS)?;
            let command = download.command(tag).ok_or(Sw::CONDITIONS)?;
            return match download.push(raw, self.free_nvm_bytes as usize) {
                Err(reason) => {
                    let iccid = download.known_iccid();
                    self.failure(iccid, command, reason)
                }
                Ok(Progress::Configured) => {
                    // §5.5.2. The host holds the card lock and all ports share one RSP
                    // session. Dropping an incomplete download releases its ISD-P.
                    let Some(aid) = sql(crate::personalisation::available_isdp_aid(
                        self.db,
                        0,
                        |_| true,
                    ))?
                    else {
                        return self.failure(None, command, Reason::InsufficientMemory);
                    };
                    download.isdp_aid = Some(aid);
                    log::debug!(
                        "BPP ConfigureISDP accepted port={} isdp_aid={aid:02X?}",
                        self.port
                    );
                    Ok(vec![])
                }
                Ok(Progress::Metadata(data)) => {
                    let iccid = data.iccid;
                    match metadata_rejection(self.db, data, capabilities)? {
                        Some(reason) => self.failure(Some(iccid), 2, reason),
                        None => {
                            log::debug!(
                                "BPP StoreMetadata accepted port={} iccid={iccid:02X?} class={} provider={:?} name={:?}",
                                self.port,
                                data.class,
                                data.provider,
                                data.name,
                            );
                            Ok(vec![])
                        }
                    }
                }
                Ok(Progress::Complete(aid, data, der)) => {
                    log::debug!(
                        "BPP LoadProfileElements complete port={} isdp_aid={aid:02X?} iccid={:02X?} profile_bytes={}",
                        self.port,
                        data.iccid,
                        der.len(),
                    );
                    self.finish(id, aid, *data, &der, terminal_profile, capabilities)
                }
                Ok(Progress::More) => Ok(vec![]),
            };
        }
        let mut input = raw;
        let mut body = take(&mut input)?.value;
        end(input)?;
        match tag {
            0xbf2e => {
                end(body)?;
                *self.session = Session::default();
                let mut c = [0; 16];
                crypto(rand_bytes(&mut c))?;
                self.session.challenge = Some(c);
                self.session.port = Some(self.port);
                Ok(wrap(tag, &wrap(0x80, &c)))
            }
            0xbf38 => self.authenticate(self.identity.ok_or(Sw::CONDITIONS)?, body),
            0xbf4d => self.prepare_device_change(body),
            0xbf60 | 0xbf62 => self.verify_dp_response(tag, body),
            0xbf45 => {
                self.identity.ok_or(Sw::CONDITIONS)?;
                self.verify_smds(body)
            }
            0xbf21 => {
                self.identity.ok_or(Sw::CONDITIONS)?;
                self.prepare(body)
            }
            0xbf41 => {
                let tx = next(&mut body, 0x80)?;
                if !(1..=16).contains(&tx.value.len()) {
                    return Err(Sw::DATA);
                }
                let reason = next(&mut body, 0x81)?;
                end(body)?;
                let code = parse_int(reason.value)?;
                if !(matches!(code, 0..=5 | 127)
                    || vesta_card::RSP_V3 && matches!(code, 16..=25 | 27..=30))
                {
                    return Err(Sw::DATA);
                }
                if self.session.tx.is_empty() {
                    *self.session = Session::default();
                    return Ok(wrap(tag, &uint(0x81, 5)));
                }
                if tx.value != self.session.tx {
                    return Ok(wrap(tag, &uint(0x81, 5)));
                }
                let auth = self.session.authenticated.as_ref().ok_or(Sw::CONDITIONS)?;
                let oid = auth.server.oid();
                let signed = wrap(
                    0x30,
                    &[tx.raw, &wrap(0x81, oid), &wrap(0x82, reason.value)].concat(),
                );
                let signature = auth.signer.sign(&signed)?;
                *self.session = Session::default();
                Ok(wrap(tag, &wrap(0xa0, &[signed, signature].concat())))
            }
            _ => Err(Sw::UNKNOWN),
        }
    }
}
impl Handler<'_> {
    fn save_partial_domain_keys(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        version: u8,
        slots: u8,
        keys: &[u8],
    ) -> Result<()> {
        let saved = self.db.execute(
            "INSERT INTO scp03_incomplete(iccid,aid,version,slots,keys) VALUES(?,?,?,?,?)
             ON CONFLICT(iccid,aid,version) DO UPDATE SET slots=excluded.slots,keys=excluded.keys",
            params![iccid, aid, version, slots, keys],
        );
        self.storage_result(sql(saved.and_then(crate::schema::expect_one)))
    }

    fn saved_domain_keyset(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        version: u8,
        width: usize,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>> {
        use rusqlite::OptionalExtension;
        let saved = sql(self
            .db
            .query_row(
                "SELECT keys FROM scp03_keysets WHERE iccid=? AND aid=? AND version=?",
                params![iccid.as_slice(), aid, version],
                |row| row.get::<_, Vec<u8>>(0).map(zeroize::Zeroizing::new),
            )
            .optional());
        let saved = self.storage_result(saved)?;
        if saved.as_ref().is_some_and(|keys| keys.len() != 3 * width) {
            return self.storage_result(Err(Sw(0x6581)));
        }
        Ok(saved)
    }
    // Applets may return arbitrary ISO status words, including 6581. Only a
    // backend storage error poisons the host transaction.
    fn storage_result<T>(&mut self, result: Result<T>) -> Result<T> {
        self.storage_failed |= result.as_ref().err() == Some(&Sw(0x6581));
        result
    }
}
impl vesta_card::RspBackend for Handler<'_> {
    fn begin_memory_reset(&mut self, mask: u8) -> Result<()> {
        let result = self.stage_memory_reset(mask);
        self.storage_result(result)
    }

    fn discard_session(&mut self) {
        *self.session = Session::default();
    }

    fn persist_metadata(&mut self, profile: &CardProfile) -> Result<()> {
        self.storage_result(sql(rpm::save_metadata(self.db, profile)))
    }

    fn verify_device_change(
        &mut self,
        card: &mut vesta_card::Card,
        value: &[u8],
    ) -> Result<Vec<u8>> {
        if !vesta_card::RSP_V3 {
            return Err(Sw::UNKNOWN);
        }
        if self.session.port.is_some_and(|port| port != self.port) {
            self.discard_session();
            return Err(Sw::CONDITIONS);
        }
        if self.session.download.is_some() {
            return Err(Sw::CONDITIONS);
        }
        let result = self.confirm_device_change(card, value);
        self.storage_result(result)
    }

    fn load_rpm_package(&mut self, card: &mut vesta_card::Card, value: &[u8]) -> Result<Vec<u8>> {
        if !vesta_card::RSP_V3 {
            return Err(Sw::UNKNOWN);
        }
        let result = self.process_rpm(card, value);
        self.storage_result(result)
    }

    fn exchange(&mut self, raw: &[u8]) -> Result<Vec<u8>> {
        self.exchange_download(raw, &[], self.free_nvm_bytes, 0)
    }

    fn exchange_download(
        &mut self,
        raw: &[u8],
        terminal_profile: &[u8],
        free_nvm: u32,
        lpa_capabilities: u8,
    ) -> Result<Vec<u8>> {
        log::trace!(
            "RSP exchange port={} session_port={:?} transaction={:02X?} challenge_pending={} authenticated={} prepared={} downloading={} free_nvm={free_nvm} lpa_capabilities={lpa_capabilities:02X}",
            self.port,
            self.session.port,
            self.session.tx,
            self.session.challenge.is_some(),
            self.session.authenticated.is_some(),
            self.session.ephemeral.is_some(),
            self.session.download.is_some(),
        );
        if !vesta_card::RSP_V3 && matches!(raw, [0xbf, 0x44 | 0x45 | 0x4b | 0x4d | 0x60 | 0x62, ..])
        {
            log::debug!("RSP command {:02X?} requires rsp-v3", &raw[..2]);
            return Err(Sw::UNKNOWN);
        }
        self.free_nvm_bytes = free_nvm;
        let auth_step = matches!(raw, [0xbf, 0x21 | 0x38 | 0x45 | 0x4d | 0x60 | 0x62, ..]);
        let session_step =
            auth_step || matches!(raw, [0xbf, 0x36 | 0x41, ..] | [0xa0..=0xa3 | 0x86..=0x88, ..]);
        if session_step && self.session.port.is_some_and(|p| p != self.port) {
            log::debug!(
                "RSP discarded session on port {:?} after command on port {}",
                self.session.port,
                self.port
            );
            self.discard_session();
            return Err(Sw::CONDITIONS);
        }
        // During SBPP delivery, these commands cannot advance installation.
        // Reject them before their error handlers consume the authenticated session (§3.1.5).
        if self.session.download.is_some() && auth_step {
            log::debug!(
                "RSP rejected authentication command during active BPP delivery on port {}",
                self.port
            );
            return Err(Sw::CONDITIONS);
        }
        let r = self.route(raw, terminal_profile, lpa_capabilities);
        if let Err(sw) = &r {
            log::debug!(
                "RSP command failed port={} sw={:04X} discard_auth_session={auth_step}",
                self.port,
                sw.0
            );
            if auth_step {
                *self.session = Session::default();
            }
        }
        self.storage_result(r)
    }
}

impl vesta_card::CardBackend for Handler<'_> {
    fn resume_cat_tp_ota(
        &mut self,
        card: &mut vesta_card::Card,
        command: vesta_card::DeferredCatTpOta,
    ) -> Result<Vec<u8>> {
        let result = command(card, self);
        self.storage_result(result)
    }

    fn random_bytes(&mut self, out: &mut [u8]) -> Result<()> {
        crypto(rand_bytes(out))
    }

    fn store_suspension(&mut self, context: &[u8], seconds: u32) -> Result<[u8; 8]> {
        if self.session.port.is_some() {
            return Err(Sw::CONDITIONS);
        }
        let mut token = [0; 8];
        self.random_bytes(&mut token)?;
        self.storage_result(crate::suspension::store(self.db, &token, context, seconds))?;
        Ok(token)
    }

    fn take_suspension(&mut self, token: &[u8; 8]) -> Result<Vec<u8>> {
        self.storage_result(crate::suspension::take(self.db, token))
    }

    fn discard_suspension(&mut self) -> Result<()> {
        self.storage_result(crate::suspension::discard(self.db))
    }
}

#[cfg(test)]
mod bpp_failures;

#[cfg(test)]
mod negotiation_tests {
    use super::*;

    #[test]
    fn unsupported_key_selection_still_parses_the_complete_signed_context() {
        let options = |extra: &[u8], caps: &[u8]| {
            let context = [
                wrap(0x80, &[3, 1, 0]),
                wrap(0x81, &[0xff]),
                wrap(0x82, &[1; 20]),
                extra.to_vec(),
            ]
            .concat();
            [wrap(0xa5, &context), wrap(0x86, caps)].concat()
        };
        let services = wrap(0xa3, &wrap(6, &[0x2a, 3]));
        assert_eq!(
            server_options(&options(&services, &[3, 0x18])),
            Ok(ServerOptions {
                stapled: true,
                signing_key_v3: Some(&[1; 20])
            })
        );
        for invalid in [wrap(0xa3, &wrap(6, &[0x80])), wrap(0x82, &[])] {
            assert_eq!(server_options(&options(&invalid, &[0])), Err(Sw::DATA));
        }
        for caps in [&[][..], &[0, 0], &[8, 0], &[2, 0x18]] {
            assert_eq!(server_options(&options(&services, caps)), Err(Sw::DATA));
        }
        assert_eq!(server_options(&[]), Ok(ServerOptions::default()));
    }
}

#[cfg(test)]
mod notification_tests {
    use super::*;

    #[test]
    fn counter_exhaustion_keeps_the_high_water_mark() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE card(seq INTEGER NOT NULL)")
            .unwrap();
        db.execute("INSERT INTO card VALUES(?)", [i64::MAX - 1])
            .unwrap();
        assert_eq!(allocate_sequence(&db).unwrap(), i64::MAX as u64);
        assert!(matches!(
            allocate_sequence(&db),
            Err(rusqlite::Error::QueryReturnedNoRows)
        ));
        let seq: i64 = db
            .query_row("SELECT seq FROM card", [], |r| r.get(0))
            .unwrap();
        assert_eq!(seq, i64::MAX);
    }

    #[test]
    fn queues_evict_the_oldest_entry_of_the_same_kind() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE notifications(seq INTEGER PRIMARY KEY,event INTEGER,metadata BLOB,result BLOB)").unwrap();
        // Both queues straddle the first sequence number wider than u32.
        let base = u64::from(u32::MAX) - 69;
        for n in 1..=49 {
            let (event, result) = if n % 2 == 0 {
                (128, &[0xbf, 0x37][..]) // ProfileInstallationResult
            } else {
                (1, &[0xa1][..]) // LoadRpmPackageResultSigned
            };
            store_notification(&db, base + 2 * n, event, &[], result).unwrap();
            // An OtherSignedNotification can also report an install event.
            store_notification(&db, base + 2 * n + 1, 128, &[], &[0x30]).unwrap();
        }
        let check = |result: &[u8], first, last, step| {
            let mut query = db
                .prepare("SELECT seq FROM notifications WHERE result=? ORDER BY seq")
                .unwrap();
            let stored = query
                .query_map([result], |row| row.get::<_, u64>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            let expected: Vec<_> = (base + first..=base + last).step_by(step).collect();
            assert_eq!(stored, expected);
        };
        let before_retry = || {
            check(&[0xbf, 0x37], 68u64, 96u64, 4);
            check(&[0xa1], 70, 98, 4);
            check(&[0x30], 5, 99, 2);
        };
        before_retry();
        db.execute_batch(
            "CREATE TEMP TRIGGER keep_oldest BEFORE DELETE ON notifications
             BEGIN SELECT RAISE(IGNORE); END;",
        )
        .unwrap();
        for (offset, result) in [(100, &[0xbf, 0x37][..]), (101, &[0x30])] {
            let tx = db.unchecked_transaction().unwrap();
            assert!(matches!(
                store_notification(&tx, base + offset, 128, &[], result),
                Err(rusqlite::Error::StatementChangedRows(_))
            ));
            tx.rollback().unwrap();
            before_retry();
        }
        db.execute_batch("DROP TRIGGER keep_oldest").unwrap();
        store_notification(&db, base + 100, 128, &[], &[0xbf, 0x37]).unwrap();
        store_notification(&db, base + 101, 128, &[], &[0x30]).unwrap();
        check(&[0xbf, 0x37], 72, 100, 4);
        check(&[0xa1], 70, 98, 4);
        check(&[0x30], 7, 101, 2);
        assert_eq!(parse_int(&[0, 255, 255, 255, 255]), Ok(u32::MAX));
        assert_eq!(parse_int(&[0, 127]), Err(Sw::DATA));
    }
}
