//! TS 31.115 §6.4 and Annex A. A long PoR is sent in 160-octet USSD strings.
use crate::der::wrap;
use crate::storage::access::messaging as message_records;
use crate::storage::{fields, OptionalRecord, Store};
use vesta_card::{Result, Sw};

const PART_SIZE: usize = 156; // PFI and the three-octet CCF precede the data.
pub(crate) use vesta_scp::scp80::USSD_LIMIT as PACKET_LIMIT;

pub(crate) fn ensure_slot(db: &Store, iccid: &[u8; 10], aid: &[u8]) -> Result<()> {
    let busy: bool = db.card_result(db.query_row(
        message_records::HAS_SCP80_NAA_USSD_SUBMIT,
        fields![iccid, aid],
        |r| r.get(0),
    ))?;
    if busy {
        Err(Sw(0x9300))
    } else {
        Ok(())
    }
}

pub(crate) fn queue(db: &Store, iccid: &[u8; 10], aid: &[u8], packet: &[u8]) -> Result<()> {
    if !(1..=PACKET_LIMIT).contains(&packet.len()) {
        return Err(Sw::LENGTH);
    }
    ensure_slot(db, iccid, aid)?;
    if packet.len() < 160 {
        db.card_result(crate::storage::schema::execute_one(
            db,
            message_records::INSERT_SCP80_SHORT_USSD_SUBMIT,
            fields![iccid, aid, packet],
        ))?;
        return Ok(());
    }
    // Keep the last reference even after the terminal consumes the final part.
    let changed = db.card_result(db.execute(
        message_records::SAVE_SCP80_NAA_USSD_SUBMIT,
        fields![iccid, aid, packet],
    ))?;
    if changed == 0 {
        ensure_slot(db, iccid, aid)?;
        return Err(db.card_error("inconsistent message records"));
    }
    Ok(())
}

pub(crate) fn pending(db: &Store, iccid: &[u8; 10], aid: &[u8]) -> Result<Option<Vec<u8>>> {
    db.card_result(
        db.query_row(
            message_records::READ_SCP80_NAA_USSD_SUBMIT,
            fields![iccid, aid, PART_SIZE],
            |r| {
                let seq = r.get::<_, u8>(1)?;
                let total: u8 = r.get(2)?;
                let mut data = if total == 1 {
                    vec![0x96, 1] // No concatenation control field.
                } else {
                    vec![0x96, 5, r.get(0)?, total, seq]
                };
                data.extend(r.get::<_, Vec<u8>>(3)?);
                // The USSD segment counter reaches FF, while CAT command numbers wrap at FE.
                let number = vesta_profile::next_proactive_command_number(seq - 1);
                let mut fields = vec![0x81, 3, number, 0x12, 0, 0x82, 2, 0x81, 0x83];
                fields.extend(wrap(0x8a, &data));
                Ok(wrap(0xd0, &fields))
            },
        )
        .optional(),
    )
}

pub(crate) fn complete(db: &Store, iccid: &[u8; 10], aid: &[u8], performed: bool) -> Result<()> {
    if db.card_result(db.execute(
        message_records::REMOVE_SCP80_SHORT_USSD_SUBMIT,
        fields![iccid, aid],
    ))? == 1
    {
        return Ok(());
    }
    if performed
        && db.card_result(db.execute(
            message_records::SET_SCP80_NAA_USSD_SUBMIT_SEQ,
            fields![iccid, aid, PART_SIZE],
        ))? != 0
    {
        return Ok(());
    }
    let finished = db.card_result(db.execute(
        message_records::SET_SCP80_NAA_USSD_SUBMIT_PACKET,
        fields![iccid, aid, performed, PART_SIZE],
    ))?;
    if finished != 1 {
        return Err(db.card_error("inconsistent message records"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::testing::{Fault, Write};

    #[test]
    fn full_length_receipt_keeps_sequence_and_reference_across_attempts() {
        let db = Store::in_memory().unwrap();

        let iccid = [1; 10];
        let aid = vesta_profile::IMSI_USIM_PREFIX;
        db.seed_profile(&iccid, &iccid);
        let packet: Vec<_> = (0..PACKET_LIMIT).map(|i| i as u8).collect();
        queue(&db, &iccid, aid, &packet[..159]).unwrap();
        assert_eq!(ensure_slot(&db, &iccid, aid), Err(Sw(0x9300)));
        let single = pending(&db, &iccid, aid).unwrap().unwrap();
        assert!(single.ends_with(&[&[0x96, 1], &packet[..159]].concat()));
        complete(&db, &iccid, aid, true).unwrap();
        assert_eq!(
            queue(&db, &iccid, aid, &vec![0; PACKET_LIMIT + 1]),
            Err(Sw::LENGTH)
        );
        queue(&db, &iccid, aid, &packet).unwrap();
        assert_eq!(queue(&db, &iccid, aid, &packet), Err(Sw(0x9300)));
        let first = pending(&db, &iccid, aid).unwrap();
        db.fail_write(Fault::new(Write::Update, "scp80_naa_ussd_submit").changed("seq"));
        assert_eq!(complete(&db, &iccid, aid, true), Err(Sw(0x6581)));
        assert_eq!(pending(&db, &iccid, aid).unwrap(), first);
        db.clear_fault();
        for (index, part) in packet.chunks(PART_SIZE).enumerate() {
            let command = pending(&db, &iccid, aid).unwrap().unwrap();
            let mut body = crate::der::next(&mut command.as_slice(), 0xd0)
                .unwrap()
                .value;
            let seq = (index + 1) as u8;
            assert_eq!(
                crate::der::next(&mut body, 0x81).unwrap().value,
                [if seq == 255 { 1 } else { seq }, 0x12, 0]
            );
            assert_eq!(
                crate::der::next(&mut body, 0x82).unwrap().value,
                [0x81, 0x83]
            );
            let data = crate::der::next(&mut body, 0x8a).unwrap().value;
            assert_eq!(&data[..5], &[0x96, 5, 0, 255, seq]);
            assert_eq!(&data[5..], part);
            assert!(body.is_empty());
            complete(&db, &iccid, aid, true).unwrap();
        }
        assert_eq!(pending(&db, &iccid, aid).unwrap(), None);
        queue(&db, &iccid, aid, &packet[..160]).unwrap();
        let command = pending(&db, &iccid, aid).unwrap().unwrap();
        assert!(command.windows(5).any(|part| part == [0x96, 5, 1, 2, 1]));
        complete(&db, &iccid, aid, false).unwrap();
        assert_eq!(ensure_slot(&db, &iccid, aid), Ok(()));
    }
}
