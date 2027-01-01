//! GBA_U AUTHENTICATE, TS 31.102 §7.1, TS 31.103 §7.1 and TS 33.220 §5.3.
use crate::storage::access::credentials as credential_records;
pub(crate) mod local;

use super::{run_aka, Context};
use crate::der::{next, wrap, Result};
use crate::storage::{fields, OptionalRecord, Store};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use vesta_card::{CardProfile, Sw};
use zeroize::Zeroizing;

struct Files {
    directory: Vec<u8>,
    bootstrap: u16,
    list: u16,
    isim: bool,
}

impl Files {
    fn selected(profile: &CardProfile, aid: &[u8]) -> Result<Self> {
        let image = &profile.image;
        let isim = aid.starts_with(&[0xa0, 0, 0, 0, 0x87, 0x10, 4]);
        let (table, byte, mask, bootstrap, list) = if isim {
            (0x6f07, 0, 2, 0x6fd5, 0x6fd7)
        } else {
            (0x6f38, 8, 8, 0x6fd6, 0x6fda)
        };
        if !image
            .application_content(aid, table)
            .and_then(|t| t.get(byte))
            .is_some_and(|b| b & mask != 0)
        {
            return Err(Sw(0x6a81));
        }
        let directory = image.adf(aid).ok_or(Sw::CONDITIONS)?.path.clone();
        Ok(Self {
            directory,
            bootstrap,
            list,
            isim,
        })
    }
}

pub(super) fn lv<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (length, rest) = input.split_first().ok_or(Sw::LENGTH)?;
    let (value, rest) = rest
        .split_at_checked(usize::from(*length))
        .ok_or(Sw::LENGTH)?;
    *input = rest;
    Ok(value)
}

pub(crate) fn authenticate(
    db: &Store,
    profile: &mut CardProfile,
    aid: &[u8],
    command: &[u8],
) -> Result<Vec<u8>> {
    if command.len() > 255 {
        return Err(Sw::LENGTH);
    }
    let files = Files::selected(profile, aid)?;
    let (mode, body) = command.split_first().ok_or(Sw::LENGTH)?;
    match mode {
        0xdd => bootstrap(db, profile, aid, &files, body),
        0xde => derive(db, profile, aid, &files, body),
        _ => Err(Sw::DATA),
    }
}

fn bootstrap(
    db: &Store,
    profile: &mut CardProfile,
    aid: &[u8],
    files: &Files,
    command: &[u8],
) -> Result<Vec<u8>> {
    let image = &profile.image;
    let file = image
        .lookup(&files.directory, files.bootstrap)
        .ok_or(Sw::CONDITIONS)?;
    if file.descriptor.first().map(|b| b & 0x3f) != Some(1)
        || image
            .content(&files.directory, files.bootstrap)
            .is_none_or(|data| data.len() < 19)
    {
        return Err(Sw::CONDITIONS);
    }
    let mut key = Zeroizing::new([0; 32]);
    let response = run_aka(db, profile, aid, Context::Bootstrap(&mut key), command)?;
    if response.first() == Some(&0xdb) {
        let rand = &command[1..17];
        crate::storage::schema::execute_one(
            db,
            credential_records::SAVE_GBA_BOOTSTRAP,
            fields![profile.wire_iccid(), aid, rand, key.as_slice()],
        )
        .map_err(|e| db.card_error(e))?;
        let bp = profile
            .image
            .contents_mut(&files.directory, files.bootstrap)
            .ok_or_else(|| db.card_error("cannot update the selected GBA bootstrap file"))?;
        bp.fill(0xff);
        bp[0] = 16;
        bp[1..17].copy_from_slice(rand);
        bp[17..19].fill(0);
    }
    Ok(response)
}

// TS 33.220 Annex B: FC followed by each parameter and its two-octet length.
fn derive_key(key: &[u8; 32], first: &[u8], fields: &[&[u8]]) -> Result<Zeroizing<Vec<u8>>> {
    let mut input = vec![1];
    for field in core::iter::once(first).chain(fields.iter().copied()) {
        input.extend_from_slice(field);
        input.extend(
            u16::try_from(field.len())
                .map_err(|_| Sw::LENGTH)?
                .to_be_bytes(),
        );
    }
    hmac(key, &input)
}

pub(super) fn hmac(key: &[u8], input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).map_err(|_| Sw(0x6982))?;
    mac.update(input);
    Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
}

/// A UICC-resident HTTPS application uses Ks_int_NAF (TS 33.222 §5.4).
/// Revalidate EF.GBABP against the same USIM's authenticated bootstrap before every TLS attempt.
pub(crate) fn native_naf_key(
    db: &Store,
    profile: &CardProfile,
    aid: &[u8],
    impi: &[u8],
    naf: &[u8],
) -> Result<Option<NativeNafKey>> {
    let files = Files::selected(profile, aid)?;
    let tree = profile.image.file_tree();
    let Some(file) = tree.entry(&files.directory, files.bootstrap) else {
        return Ok(None);
    };
    if !matches!(file.life_cycle, 5 | 7) || tree.file_in_terminated_subtree(&files.directory, file)
    {
        return Ok(None);
    }
    let Some(mut bp) = tree.content(&files.directory, files.bootstrap) else {
        return Ok(None);
    };
    let (Ok(rand), Ok(btid), Ok(lifetime)) = (lv(&mut bp), lv(&mut bp), lv(&mut bp)) else {
        return Ok(None);
    };
    let Ok(expiry) = std::str::from_utf8(lifetime) else {
        return Ok(None);
    };
    if rand.len() != 16
        || btid.is_empty()
        || !btid.iter().all(u8::is_ascii_graphic)
        || btid.contains(&b';')
        || !expiry.ends_with('Z')
    {
        return Ok(None);
    }
    let Ok(expires) = expiry.parse::<x509_cert::der::DateTime>() else {
        return Ok(None);
    };
    let now = std::time::UNIX_EPOCH
        .elapsed()
        .map_err(|e| db.card_error(e))?;
    if expires.unix_duration() <= now {
        return Ok(None);
    }
    let ks = db
        .query_row(
            credential_records::GBA_BOOTSTRAP_KS,
            fields![profile.wire_iccid(), aid, rand],
            |row| row.get::<_, [u8; 32]>(0).map(Zeroizing::new),
        )
        .optional()
        .map_err(|e| db.card_error(e))?;
    let Some(ks) = ks else { return Ok(None) };
    Ok(Some(NativeNafKey {
        btid: btid.to_vec(),
        key: derive_key(&ks, b"gba-u", &[rand, impi, naf])?,
    }))
}

pub(crate) struct NativeNafKey {
    pub(crate) btid: Vec<u8>,
    pub(crate) key: Zeroizing<Vec<u8>>,
}

pub(super) fn naf_record_index(db: &Store, number: usize) -> Result<usize> {
    number
        .checked_sub(1)
        .ok_or_else(|| db.card_error("stored GBA NAF record number is zero"))
}

/// Reuse the NAF's current record, then a free record, then the least recently used.
fn record_index(
    db: &Store,
    iccid: &[u8; 10],
    aid: &[u8],
    data: &[u8],
    width: usize,
    naf: &[u8],
) -> Result<usize> {
    let records = data.chunks_exact(width);
    if let Some(existing) = records
        .clone()
        .position(|mut r| next(&mut r, 0x80).is_ok_and(|f| f.value == naf))
    {
        return Ok(existing);
    }
    if let Some(empty) = records.clone().position(|r| r.iter().all(|b| *b == 0xff)) {
        return Ok(empty);
    }
    // A personalized record without private key history is the oldest.
    let mut ages = vec![0i64; records.len()];
    let stmt = db.request(credential_records::READ_GBA_NAF_BY_ICCID_AID);
    let rows = stmt
        .query(fields![iccid, aid])
        .map_err(|e| db.card_error(e))?;
    for row in rows {
        let n: usize = row.get(0).map_err(|e| db.card_error(e))?;
        if let Some(age) = n.checked_sub(1).and_then(|i| ages.get_mut(i)) {
            *age = row.get(1).map_err(|e| db.card_error(e))?;
        }
    }
    ages.iter()
        .enumerate()
        .min_by_key(|(_, age)| *age)
        .map(|(index, _)| index)
        .ok_or(Sw::CONDITIONS)
}

fn derive(
    db: &Store,
    profile: &mut CardProfile,
    aid: &[u8],
    files: &Files,
    mut command: &[u8],
) -> Result<Vec<u8>> {
    let iccid = profile.wire_iccid();
    let naf = lv(&mut command)?;
    let impi = if files.isim {
        let mut ef = profile
            .image
            .application_content(aid, 0x6f02)
            .ok_or(Sw::CONDITIONS)?;
        next(&mut ef, 0x80)?.value
    } else {
        lv(&mut command)?
    };
    if !command.is_empty() || naf.is_empty() || impi.is_empty() {
        return Err(Sw::DATA);
    }
    let (rand, ks) = db
        .query_row(
            credential_records::READ_GBA_BOOTSTRAP,
            fields![iccid, aid],
            |r| {
                Ok((
                    r.get::<_, [u8; 16]>(0)?,
                    Zeroizing::new(r.get::<_, [u8; 32]>(1)?),
                ))
            },
        )
        .optional()
        .map_err(|e| db.card_error(e))?
        .ok_or(Sw::CONDITIONS)?;
    let mut bp = profile
        .image
        .content(&files.directory, files.bootstrap)
        .ok_or(Sw::CONDITIONS)?;
    if lv(&mut bp)? != rand {
        return Err(Sw::CONDITIONS);
    }
    let btid = lv(&mut bp)?;
    if btid.is_empty() {
        return Err(Sw::CONDITIONS);
    }
    let list = profile
        .image
        .lookup(&files.directory, files.list)
        .ok_or(Sw::CONDITIONS)?;
    let [kind, _, hi, lo] = list.descriptor.as_slice() else {
        return Err(Sw::CONDITIONS);
    };
    let width = usize::from(u16::from_be_bytes([*hi, *lo]));
    let data = profile
        .image
        .content(&files.directory, files.list)
        .ok_or(Sw::CONDITIONS)?;
    if kind & 0x3f != 2 || width == 0 || data.is_empty() || !data.len().is_multiple_of(width) {
        return Err(Sw::CONDITIONS);
    }
    let record = [wrap(0x80, naf), wrap(0x81, btid)].concat();
    if record.len() > width {
        return Err(Sw(0x6a84));
    }
    let index = record_index(db, &iccid, aid, data, width, naf)?;
    let external = derive_key(&ks, b"gba-me", &[&rand, impi, naf])?;
    let internal = derive_key(&ks, b"gba-u", &[&rand, impi, naf])?;
    db.execute(
        credential_records::REMOVE_GBA_NAF,
        fields![iccid, aid, naf, index + 1],
    )
    .map_err(|e| db.card_error(e))?;
    // EF.GBANL can be edited independently. A previous entry for this NAF
    // can occupy another slot and must be retired before installing its key.
    crate::storage::schema::execute_one(
        db,
        credential_records::INSERT_GBA_NAF,
        fields![iccid, aid, index + 1, naf, btid, internal.as_slice()],
    )
    .map_err(|e| db.card_error(e))?;
    let slot = profile
        .image
        .contents_mut(&files.directory, files.list)
        .and_then(|data| data.chunks_exact_mut(width).nth(index))
        .ok_or_else(|| db.card_error("cannot update the selected GBA NAF record"))?;
    slot.fill(0xff);
    slot[..record.len()].copy_from_slice(&record);
    Ok(wrap(0xdb, &external))
}
