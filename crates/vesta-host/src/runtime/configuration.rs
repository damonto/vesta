//! Build the platform card from its SQLite settings before installing or restoring Profiles.
use crate::{
    identity::Identity,
    runtime::{monotonic_micros, RAM_CAPACITY},
    Error,
};
use rusqlite::{Connection, OptionalExtension};
use vesta_card::{lsi::MepMode, Card, Eid, RulesAuthorisationTable, TreInfo};

pub(crate) fn factory_rat(db: &Connection) -> Result<RulesAuthorisationTable, Error> {
    let der: Vec<u8> =
        db.query_row("SELECT der FROM factory_rat WHERE slot=1", [], |r| r.get(0))?;
    RulesAuthorisationTable::parse(&der).map_err(|_| "invalid factory RAT".into())
}

pub(crate) fn load(
    db: &Connection,
    card_eid: Eid,
    highest_port: u8,
    mode: MepMode,
) -> Result<Card, Error> {
    let tre = db
        .query_row(
            "SELECT product_reference,remote_memory FROM factory_tre WHERE slot=1",
            [],
            |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, bool>(1)?)),
        )
        .optional()?
        .map(|(label, remote)| TreInfo::new(label.as_deref(), remote))
        .transpose()
        .map_err(|_| "invalid stored TRE configuration")?;
    let mut card = Card::new_with_tre(card_eid, tre);
    card.set_card_ara(crate::ara::load_card(db)?);
    if let Some(number) = db
        .query_row("SELECT number FROM factory_sas WHERE slot=1", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
    {
        card.set_sas_accreditation_number(&number)
            .map_err(|_| "invalid stored SAS accreditation number")?;
    }
    if let Some(version) = db
        .query_row("SELECT version FROM factory_pp WHERE slot=1", [], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .optional()?
    {
        let version: [u8; 3] = version
            .try_into()
            .map_err(|_| "invalid stored protection profile version")?;
        card.set_pp_version(version);
    }
    let certification: Option<(String, String)> = db
        .query_row(
            "SELECT platform_label,discovery_url FROM factory_certification WHERE slot=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((label, url)) = certification {
        card.set_certification_data(&label, &url)
            .map_err(|_| "invalid stored certification data")?;
    }
    let classes: Option<Vec<u8>> = db
        .query_row(
            "SELECT value FROM factory_env_classes WHERE slot=1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    card.set_factory_env_classes(classes.as_deref())
        .map_err(|_| "invalid stored factory EF.ENV-CLASSES")?;
    let umpc = db
        .query_row("SELECT value FROM factory_umpc WHERE slot=1", [], |r| {
            r.get(0)
        })
        .optional()?;
    card.set_factory_umpc(umpc)
        .map_err(|_| "invalid stored factory EF.UMPC")?;
    let info: Option<Vec<u8>> = db
        .query_row(
            "SELECT additional_info FROM eum_info WHERE slot=1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    card.set_additional_euicc_info(info.as_deref())
        .map_err(|_| "invalid stored additional eUICC information")?;
    card.set_clock(monotonic_micros);
    card.set_port_layout(highest_port, mode)
        .map_err(|_| "invalid stored port count")?;
    card.set_rat(factory_rat(db)?)
        .map_err(|_| "SGP.22 forbids a PPR1 authorisation rule on a MEP card")?;
    // SGP.22 §4.3 selects the TCA 3.3.1 UICCCapability definition here.
    card.set_uicc_capabilities([
        0x7f, // USIM, ISIM, CSIM, Milenage, CAVE, TUAK-128/256
        0xba, // USIM test algorithm, USIM/ISIM GBA, USIM MBMS and Java Card
        0xff, // Multiple NAAs, BER-TLV EFs, DF links, CAT-TP, GET IDENTITY, ECIES A
        0xff, // ECIES B, SUCI, DNS, SCP11a/c, BF20, S16, enhanced AKA and IoT minimal
    ])
    .map_err(|_| "invalid platform UICC capability bits")?;
    let mut roots = db.prepare("SELECT address FROM root_discovery ORDER BY position")?;
    for root in roots.query_map([], |r| r.get::<_, String>(0))? {
        card.addresses
            .add_root_ds(&root?)
            .map_err(|_| "invalid or duplicate Root SM-DS address")?;
    }
    drop(roots);
    if let Some((name, ci)) = db
        .query_row(
            "SELECT address,allowed_ci FROM factory_dp WHERE slot=1",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get(1)?)),
        )
        .optional()?
    {
        card.addresses
            .set_factory_dp(&name, ci)
            .map_err(|_| "invalid stored factory SM-DP+ address")?;
    }
    if let Some((address, ci)) = db
        .query_row(
            "SELECT address,allowed_ci FROM configured_dp WHERE slot=1",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get(1)?)),
        )
        .optional()?
    {
        card.addresses
            .restore(&address, ci)
            .map_err(|_| "invalid stored SM-DP+ address")?;
    }

    card.free_ram_bytes = RAM_CAPACITY;
    Ok(card)
}

pub(super) fn apply_identity(card: &mut Card, id: &Identity) -> Result<(), Error> {
    for root in id.servers.verification_roots() {
        let kid = root
            .subject_key_id()
            .ok_or("missing CI key identifier")?
            .as_slice()
            .try_into()?;
        card.verification_ids.push(kid);
        if let Some(cn) = root
            .subject_name()
            .entries_by_nid(openssl::nid::Nid::COMMONNAME)
            .next()
        {
            card.addresses
                .verification_authorities
                .push((kid, cn.data().to_string()?));
        }
    }
    if id.eap.configured() {
        let mut bits = card.uicc_capabilities();
        bits[1] |= 0x04; // TCA eapClient(13)
        card.set_uicc_capabilities(bits)
            .map_err(|_| "invalid EAP capability")?;
    }
    card.push_registration = id.servers.signed_discovery();
    card.remote_profile_management = true;
    card.encrypted_device_change = true;
    for credential in id.signers.iter() {
        let signer = credential.id();
        if signer.v3 {
            card.signing_ids_v3.push(signer.ci);
        } else {
            card.signing_ids.push(signer.ci);
        }
    }
    Ok(())
}
