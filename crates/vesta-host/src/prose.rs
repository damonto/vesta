//! Persistent PC3ch report assembly (TS 31.111 §7.12, TS 24.334 §11.3).
use crate::storage::access::messaging as message_records;
mod upload;
use crate::storage::{fields, OptionalRecord, Store};
use crate::{backend::map_storage_error, storage::schema::expect_one};
use roxmltree::{Document, ParsingOptions};
pub(super) use upload::{confirm, next};
use vesta_card::{Result, Sw};

const NS: &str = "urn:3GPP:ns:ProSe:PC3ch:2014";
const MAX_REPORT: usize = 65535;
const MAX_REPORTS: usize = 256;

fn transaction_id(data: &[u8]) -> Option<u8> {
    let xml = std::str::from_utf8(data).ok()?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 10000,
            entity_resolver: None,
        },
    )
    .ok()?;
    let root = doc.root_element();
    if !root.has_tag_name((NS, "prose-pc3ch-message")) {
        return None;
    }
    let mut messages = root.children().filter(|n| n.is_element());
    let list = messages.next()?;
    if !list.has_tag_name((NS, "USAGE_INFORMATION_REPORT_LIST")) || messages.next().is_some() {
        return None;
    }
    let mut id = None;
    let mut identity = false;
    let mut reports = 0;
    for node in list
        .children()
        .filter(|n| n.is_element() && n.tag_name().namespace() == Some(NS))
    {
        match node.tag_name().name() {
            "transaction-ID" if id.is_none() && node.children().all(|n| !n.is_element()) => {
                id = Some(node.text()?.trim().parse::<u8>().ok()?);
            }
            "UE-identity" if id.is_some() && !identity => {
                for name in ["MCC", "MNC", "MSIN"] {
                    let mut fields = node.children().filter(|n| n.has_tag_name((NS, name)));
                    let field = fields.next()?;
                    let digits = field.text()?.trim();
                    if digits.is_empty()
                        || !digits.bytes().all(|b| b.is_ascii_digit())
                        || fields.next().is_some()
                        || field.children().any(|n| n.is_element())
                    {
                        return None;
                    }
                }
                identity = true;
            }
            "usage-information-report" if identity => {
                node.attribute("sequence-number")?
                    .trim()
                    .parse::<u32>()
                    .ok()?;
                reports += 1;
            }
            "transaction-ID" | "UE-identity" | "usage-information-report" => return None,
            _ => {}
        }
    }
    (reports > 0).then_some(id)?
}

/// Runs inside the APDU transaction. A malformed final fragment retires only the
/// incomplete assembly, so that the terminal can restart transmission.
pub(super) fn receive(
    db: &Store,
    iccid: &[u8; 10],
    aid: &[u8],
    server: &[u8],
    fragment: &[u8],
    last: bool,
    available: u32,
) -> Result<()> {
    let owner = fields![iccid, aid, server];
    let partial = map_storage_error(
        db.query_row(
            message_records::READ_CAT_PROSE_REPORTS_BY_TRANSACTION_ID_SERVER_ICCID_AID,
            owner,
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional(),
    )?;
    let (row_id, mut data) = match partial {
        Some((id, data)) => (Some(id), data),
        None => (None, Vec::new()),
    };
    let discard_partial = || -> Result<()> {
        if let Some(id) = row_id {
            map_storage_error(
                db.execute(
                    message_records::REMOVE_CAT_PROSE_REPORTS_BY_ID_TRANSACTION_ID,
                    [id],
                )
                .and_then(expect_one),
            )?;
        }
        Ok(())
    };
    if data.len() + fragment.len() > MAX_REPORT {
        discard_partial()?;
        return Err(Sw(0x6a84));
    }
    data.extend_from_slice(fragment);
    let mut transaction = None;
    if last {
        let Some(id) = transaction_id(&data) else {
            discard_partial()?;
            return Err(Sw::DATA);
        };
        // Recover a lost response when the terminal retransmits a complete report.
        let already_stored: bool = map_storage_error(db.query_row(
            message_records::HAS_CAT_PROSE_REPORTS,
            fields![iccid, aid, server, id, data],
            |row| row.get(0),
        ))?;
        if already_stored {
            return discard_partial();
        }
        transaction = Some(id);
    }
    if fragment.len() > available as usize {
        return Err(Sw(0x6a84));
    }
    if let Some(id) = row_id {
        map_storage_error(crate::storage::schema::execute_one(
            db,
            message_records::SET_CAT_PROSE_REPORTS_TRANSACTION_ID,
            fields![transaction, data, id],
        ))
    } else {
        let count: usize = map_storage_error(db.query_row(
            message_records::COUNT_CAT_PROSE_REPORTS,
            fields![iccid, aid],
            |r| r.get(0),
        ))?;
        if count >= MAX_REPORTS {
            return Err(Sw(0x6a84));
        }
        map_storage_error(crate::storage::schema::execute_one(
            db,
            message_records::INSERT_CAT_PROSE_REPORTS,
            fields![iccid, aid, server, transaction, data],
        ))?;
        Ok(())
    }
}
