//! PC3ch TLS 1.2 using the USIM's GBA_U bootstrap context (TS 33.222 §5.4.0.1).
use super::NS;
use crate::{aka::gba, backend::sql, crypto::tls_psk::Transport, scp::scp81::http::Decoder};
use roxmltree::{Document, ParsingOptions};
use rusqlite::{params, Connection, OptionalExtension};
use vesta_card::{CardProfile, ProseResponse, ProseUpload, Result, Scp81Client, Sw};
use vesta_scp::scp81::Tls;
use zeroize::Zeroizing;

const IDENTITY_PREFIX: &[u8] = b"3GPP-bootstrapping-uicc";
// TLS_PSK_WITH_AES_128_GCM_SHA256 per TS 33.220 Annex H.
const UA: &[u8] = &[1, 0, 1, 0, 0xa8];

/// TS 23.003 §§13.3 and 23.3 derive both names from the USIM home PLMN.
fn identities(profile: &CardProfile, aid: &[u8]) -> Option<(String, Zeroizing<String>)> {
    let image = &profile.image;
    let mnc_length = image.application_content(aid, 0x6fad)?.get(3)? & 15;
    let digits =
        crate::suci::imsi_digits(image.application_content(aid, 0x6f07)?, mnc_length).ok()?;
    let imsi = Zeroizing::new(
        digits
            .iter()
            .map(|d| char::from(b'0' + d))
            .collect::<String>(),
    );
    let mcc = &imsi[..3];
    let mnc = &imsi[3..3 + usize::from(mnc_length)];
    let plmn = format!("mnc{mnc:0>3}.mcc{mcc}");
    let host = format!("prose-function.{plmn}.pub.3gppnetwork.org");
    let impi = Zeroizing::new(format!("{}@ims.{plmn}.3gppnetwork.org", imsi.as_str()));
    Some((host, impi))
}

pub(crate) fn confirm(
    db: &Connection,
    iccid: &[u8; 10],
    aid: &[u8],
    server: &[u8],
    row: i64,
) -> Result<()> {
    sql(crate::storage::schema::execute_one(
        db,
        "DELETE FROM cat_prose_reports WHERE id=? AND iccid=? AND aid=? AND server=?
         AND transaction_id IS NOT NULL",
        params![row, iccid, aid, server],
    ))
}

pub(crate) fn next(
    db: &Connection,
    profile: &CardProfile,
    aid: &[u8],
    server: &[u8],
) -> Result<Option<ProseUpload>> {
    let job = sql(db.query_row(
        "SELECT id,transaction_id FROM cat_prose_reports LEFT JOIN cat_prose_attempts ON report=id
         WHERE iccid=? AND aid=? AND server=? AND transaction_id IS NOT NULL
         AND (retry_after IS NULL OR retry_after<=unixepoch()) ORDER BY id LIMIT 1",
        params![profile.wire_iccid(), aid, server],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, u8>(1)?)),
    ).optional())?;
    let Some((row, tid)) = job else {
        return Ok(None);
    };
    let Some((host, impi)) = identities(profile, aid) else {
        return Ok(None);
    };
    let naf = [host.as_bytes(), UA].concat();
    let key = match gba::native_naf_key(db, profile, aid, impi.as_bytes(), &naf) {
        Ok(Some(key)) => key,
        Ok(None) => return Ok(Some(ProseUpload::BootstrapRequired)),
        Err(Sw(0x6a81)) => return Ok(None),
        Err(sw) => return Err(sw),
    };
    let body = sql(db.query_row(
        "SELECT data FROM cat_prose_reports WHERE id=?",
        [row],
        |r| r.get(0),
    ))?;
    let client = Client::new(&host, key.btid, key.key, tid, body)?;
    sql(crate::storage::schema::execute_one(
        db,
        "INSERT INTO cat_prose_attempts(report,retry_after) VALUES(?,unixepoch()+60)
         ON CONFLICT(report) DO UPDATE SET retry_after=excluded.retry_after",
        [row],
    ))?;
    Ok(Some(ProseUpload::Ready {
        row,
        client: Box::new(client),
    }))
}

fn response(xml: &[u8], transaction: u8) -> Option<ProseResponse> {
    let parsed = std::str::from_utf8(xml).ok().and_then(|s| {
        Document::parse_with_options(
            s,
            ParsingOptions {
                allow_dtd: false,
                nodes_limit: 1024,
                entity_resolver: None,
            },
        )
        .ok()
    });
    fn child<'a, 's>(
        parent: roxmltree::Node<'a, 's>,
        name: &str,
    ) -> Option<roxmltree::Node<'a, 's>> {
        let mut matching = parent.children().filter(|n| n.has_tag_name((NS, name)));
        let first = matching.next()?;
        matching.next().is_none().then_some(first)
    }
    fn number(node: roxmltree::Node<'_, '_>) -> Option<u8> {
        if node.children().any(|n| n.is_element()) {
            return None;
        }
        node.text()?.trim().parse().ok()
    }

    let doc = parsed?;
    let root = doc.root_element();
    if !root.has_tag_name((NS, "prose-pc3ch-message")) {
        return None;
    }
    let list = child(root, "USAGE_INFORMATION_REPORT_LIST_RESPONSE")?;
    let mut outcomes = list.children().filter(|n| {
        n.has_tag_name((NS, "response-accept")) || n.has_tag_name((NS, "response-reject"))
    });
    let outcome = outcomes.next()?;
    if outcomes.next().is_some() || number(child(outcome, "transaction-ID")?) != Some(transaction) {
        return None;
    }
    if outcome.has_tag_name((NS, "response-accept")) {
        Some(ProseResponse::Accepted)
    } else if number(child(outcome, "cause-value")?) == Some(3) {
        Some(ProseResponse::InvalidMessageFormat)
    } else {
        None
    }
}

struct Client {
    stream: Transport,
    request: Option<Vec<u8>>,
    response: Decoder,
    transaction: u8,
    finished: bool,
    outcome: Option<ProseResponse>,
}

impl Client {
    fn new(
        host: &str,
        btid: Vec<u8>,
        key: Zeroizing<Vec<u8>>,
        transaction: u8,
        body: Vec<u8>,
    ) -> Result<Self> {
        let identity = [IDENTITY_PREFIX, b";", &btid].concat();
        let stream = Transport::prose(&identity, &key, host, IDENTITY_PREFIX)?;
        let mut request = format!(
            "POST / HTTP/1.1\r\nHost: {host}\r\n\
             Content-Type: application/3gpp-prose-pc3ch+xml\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        request.extend(body);
        Ok(Self {
            stream,
            request: Some(request),
            response: Decoder::default(),
            transaction,
            finished: false,
            outcome: None,
        })
    }
}

impl Scp81Client for Client {
    fn receive(&mut self, bytes: &[u8]) -> Result<()> {
        self.stream.input(bytes);
        if self.request.is_some() {
            if !self.stream.handshake()? {
                return Ok(());
            }
            self.stream
                .write(&self.request.take().ok_or(Sw::CONDITIONS)?)?;
        }
        let mut buf = [0; 4096];
        while let Some(count) = self.stream.read(&mut buf)? {
            if count == 0 {
                return Err(Sw::DATA);
            }
            if let Some(body) = self.response.prose_body(&buf[..count])? {
                self.outcome = response(&body, self.transaction);
                self.finished = true;
                let _ = self.stream.close();
                break;
            }
        }
        Ok(())
    }
    fn output(&self) -> &[u8] {
        self.stream.output()
    }
    fn sent(&mut self, count: usize) {
        self.stream.sent(count)
    }
    fn finished(&self) -> bool {
        self.finished
    }
    fn take_prose_response(&mut self) -> Option<ProseResponse> {
        self.outcome.take()
    }
    fn take_script(&mut self) -> Option<vesta_card::Scp81Script> {
        None
    }
    fn script_result(&mut self, _: &vesta_card::Scp81Delivery) -> Result<()> {
        Err(Sw::CONDITIONS)
    }
}
