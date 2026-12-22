//! TS 51.017 §6.3 on the generated native SIM order.
use super::{card_with, classic_select_len as select, native_lab_image, Card};

const MF: u16 = 0x3f00;
const GSM: u16 = 0x7f20;
const TELECOM: u16 = 0x7f10;
const ICCID: u16 = 0x2fe2;
const IMSI: u16 = 0x6f07;
const ADN: u16 = 0x6f3a;

fn request(card: &mut Card, fid: u16) -> Vec<u8> {
    let [hi, lo] = fid.to_be_bytes();
    card.transmit(&[0xa0, 0xa4, 0, 0, 2, hi, lo])
}

fn selected(card: &mut Card, ins: u8, length: u8) -> u16 {
    let info = card.transmit(&[0xa0, ins, 0, 0, length]);
    assert_eq!(info.len(), usize::from(length) + 2);
    assert_eq!(info.last_chunk(), Some(&[0x90, 0]));
    u16::from_be_bytes([info[4], info[5]])
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn methods_for_selecting_a_file() {
    let mut card = card_with(native_lab_image());
    card.reset_port();
    let len = select(&mut card, GSM);
    assert_eq!(selected(&mut card, 0xf2, len), GSM);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 0, 1]), [0x94, 0]);
    let len = select(&mut card, 0x6f05);
    assert_eq!(selected(&mut card, 0xc0, len), 0x6f05);
    assert_eq!(selected(&mut card, 0xf2, 22), GSM);

    // Represent the two sibling DFs and their EFs as specified by table 12.
    for (parent, last, valid) in [
        (MF, MF, &[MF, GSM, TELECOM, ICCID][..]),
        (MF, ICCID, &[MF, GSM, TELECOM, ICCID]),
        (MF, GSM, &[MF, GSM, TELECOM, IMSI]),
        (GSM, IMSI, &[MF, GSM, TELECOM, IMSI]),
        (MF, TELECOM, &[MF, GSM, TELECOM, ADN]),
        (TELECOM, ADN, &[MF, GSM, TELECOM, ADN]),
    ] {
        for &fid in valid {
            select(&mut card, MF);
            select(&mut card, parent);
            select(&mut card, last);
            let len = select(&mut card, fid);
            assert_eq!(selected(&mut card, 0xc0, len), fid);
        }
    }
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn nested_selection_keeps_the_classic_directory_and_hides_adf_installation_ids() {
    // TS 51.011 §§6.4.1, 6.5 and TS 51.017 §6.3.4.2 CR1–5.
    let image = native_lab_image();
    let adf_ids: Vec<_> = image
        .directories()
        .filter(|df| df.is_application())
        .map(|df| u16::from_be_bytes(df.path.as_slice().try_into().unwrap()))
        .collect();
    assert!(adf_ids.len() >= 2);
    let mut card = card_with(image);
    select(&mut card, MF);
    for fid in adf_ids {
        assert_eq!(request(&mut card, fid), [0x94, 4]);
    }
    // No active UICC ADF in the classic session; 7FFF is not a DF.GSM alias.
    assert_eq!(request(&mut card, 0x7fff), [0x94, 4]);
    select(&mut card, TELECOM);
    select(&mut card, 0x5f50); // DF.GRAPHICS
    select(&mut card, 0x4f20); // EF.IMG
    let read = [0xa0, 0xb2, 1, 4, 10];
    let record = card.transmit(&read);
    assert_eq!(record.last_chunk(), Some(&[0x90, 0]));
    for out_of_scope in [ADN, GSM, ICCID] {
        assert_eq!(request(&mut card, out_of_scope), [0x94, 4]);
        assert_eq!(selected(&mut card, 0xf2, 22), 0x5f50);
        assert_eq!(card.transmit(&read), record);
    }
    // Reselecting the current directory or its parent clears the selected EF.
    for df in [0x5f50, TELECOM, GSM, MF] {
        let len = select(&mut card, df);
        assert_eq!(selected(&mut card, 0xc0, len), df);
        assert_eq!(selected(&mut card, 0xf2, len), df);
        assert_eq!(card.transmit(&read), [0x94, 0]);
    }
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn operationally_reserved_file_ids() {
    let mut card = card_with(native_lab_image());
    card.reset_port();
    // TS 51.017 §6.3.5 CR1/2 define the reserved ranges; TS 51.011 §10.7
    // names the assigned files. Outside these ranges CR1/2 impose no restriction.
    for (parent, first, last, assigned) in [
        (MF, 0x2f10, 0x2f1f, &[][..]),
        (MF, 0x7f20, 0x7f2f, &[GSM, 0x7f21, 0x7f22, 0x7f23]),
        (
            GSM,
            0x6f20,
            0x6f4f,
            &[
                0x6f20, 0x6f2c, 0x6f30, 0x6f31, 0x6f32, 0x6f37, 0x6f38, 0x6f39, 0x6f3e, 0x6f3f,
                0x6f41, 0x6f45, 0x6f46, 0x6f48,
            ],
        ),
        (
            TELECOM,
            0x6f20,
            0x6f4f,
            &[
                ADN, 0x6f3b, 0x6f3c, 0x6f3d, 0x6f40, 0x6f42, 0x6f43, 0x6f44, 0x6f47, 0x6f49,
                0x6f4a, 0x6f4b, 0x6f4c, 0x6f4d, 0x6f4e, 0x6f4f,
            ],
        ),
    ] {
        for fid in first..=last {
            select(&mut card, parent);
            let response = request(&mut card, fid);
            match response.as_slice() {
                [0x9f, length] => {
                    assert!(assigned.contains(&fid), "reserved {parent:04X}/{fid:04X}");
                    assert_eq!(selected(&mut card, 0xc0, *length), fid);
                }
                [0x94, 4] => {}
                _ => panic!("SELECT {parent:04X}/{fid:04X}: {response:02X?}"),
            }
        }
    }
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn file_types_and_read_boundaries() {
    let image = native_lab_image();
    let mut card = card_with(native_lab_image());
    for (fid, kind) in [(MF, 1), (GSM, 2), (TELECOM, 2)] {
        card.reset_port();
        let len = select(&mut card, fid);
        let data = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
        assert_eq!(data.last_chunk(), Some(&[0x90, 0]));
        assert_eq!(data[4..6], fid.to_be_bytes());
        assert_eq!(data[6], kind);
    }
    // Native order files appearing in the TS 51.011 §10.7 diagram.
    for (path, fids) in [
        (&[][..], &[0x2fe2, 0x2f05][..]),
        (
            &[0x7f, 0x20],
            &[
                0x6f05, IMSI, 0x6f20, 0x6f31, 0x6f38, 0x6f74, 0x6f78, 0x6f7b, 0x6f7e, 0x6fad,
                0x6fae,
            ],
        ),
        (
            &[0x7f, 0x10],
            &[
                ADN, 0x6f3b, 0x6f3c, 0x6f40, 0x6f42, 0x6f43, 0x6f44, 0x6f47, 0x6f49, 0x6f4a,
                0x6f4b, 0x6f4c,
            ],
        ),
        (&[0x7f, 0x10, 0x5f, 0x50], &[0x4f20, 0x4f01]),
    ] {
        select(&mut card, MF);
        for &dir in path.as_chunks::<2>().0 {
            select(&mut card, u16::from_be_bytes(dir));
        }
        for &fid in fids {
            let len = select(&mut card, fid);
            let info = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
            assert_eq!(info.last_chunk(), Some(&[0x90, 0]));
            assert_eq!(info[4..6], fid.to_be_bytes());
            assert_eq!(info[6], 4);
            let bytes = image.content(path, fid).unwrap();
            assert_eq!(
                usize::from(u16::from_be_bytes([info[2], info[3]])),
                bytes.len()
            );
            match info[13] {
                0 => {
                    // Read the 512-byte graphics instance using successive short APDUs.
                    let mut offset = 0u16;
                    for chunk in bytes.chunks(255) {
                        let [hi, lo] = offset.to_be_bytes();
                        let data = card.transmit(&[0xa0, 0xb0, hi, lo, chunk.len() as u8]);
                        assert_eq!(
                            data.strip_suffix(&[0x90, 0]),
                            Some(chunk),
                            "{fid:04X} offset {offset}"
                        );
                        offset += chunk.len() as u16;
                    }
                    let tail = bytes.len().min(255);
                    let [hi, lo] = (offset - tail as u16 + 1).to_be_bytes();
                    let failure = card.transmit(&[0xa0, 0xb0, hi, lo, tail as u8]);
                    assert_eq!(
                        failure,
                        if tail == 1 { [0x6b, 0] } else { [0x67, 0] },
                        "{fid:04X}"
                    );
                }
                1 | 3 => {
                    let width = info[14];
                    let records = bytes.chunks_exact(usize::from(width));
                    assert!(records.remainder().is_empty());
                    let last = u8::try_from(records.len()).unwrap();
                    for n in [1, last] {
                        let data = card.transmit(&[0xa0, 0xb2, n, 4, width]);
                        assert_eq!(
                            data.strip_suffix(&[0x90, 0]),
                            records.clone().nth(usize::from(n - 1)),
                            "{fid:04X} record {n}, response {data:02X?}"
                        );
                    }
                    assert_eq!(
                        card.transmit(&[0xa0, 0xb2, last + 1, 4, width]),
                        [0x94, 2],
                        "{fid:04X}"
                    );
                }
                kind => panic!("unexpected structure {kind} in {fid:04X}"),
            }
        }
    }
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn telecom_files_match_ts_51011() {
    // TS 51.017 §6.7.4, using this order's record widths and ADM1.
    let mut card = card_with(native_lab_image());
    let mut enable = super::CLASSIC_VERIFY_CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), [0x90, 0]);
    card.reset_port();
    select(&mut card, TELECOM);
    for (fid, structure, width, read_update, lifecycle) in [
        (ADN, 1, 28, 0x11, 0x22),
        (0x6f3b, 1, 28, 0x12, 0x55),  // FDN
        (0x6f3c, 1, 176, 0x11, 0x55), // SMS
        (0x6f40, 1, 28, 0x11, 0x55),  // MSISDN
        (0x6f42, 1, 42, 0x11, 0x55),  // SMSP
        (0x6f43, 0, 0, 0x11, 0x55),   // SMSS
        (0x6f44, 3, 26, 0x11, 0x55),  // LND
        (0x6f47, 1, 30, 0x11, 0x55),  // SMSR
        (0x6f49, 1, 28, 0x15, 0x55),  // SDN
        (0x6f4a, 1, 13, 0x11, 0x55),  // EXT1
        (0x6f4b, 1, 13, 0x12, 0x55),  // EXT2
        (0x6f4c, 1, 13, 0x15, 0x55),  // EXT3
    ] {
        let len = select(&mut card, fid);
        let fci = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
        assert_eq!(fci.last_chunk(), Some(&[0x90, 0]));
        assert_eq!(fci[4..6], fid.to_be_bytes());
        assert_eq!(fci[6], 4);
        assert_eq!(fci[8..11], [read_update, 0xf0, lifecycle], "{fid:04X}");
        assert_eq!(fci[13..15], [structure, width], "{fid:04X}");
        let size = u16::from_be_bytes([fci[2], fci[3]]);
        if width == 0 {
            assert!(size >= 2);
        } else {
            assert!(size >= u16::from(width) && size.is_multiple_of(u16::from(width)));
        }
    }
    select(&mut card, 0x6f40);
    let mut update = vec![0xa0, 0xdc, 1, 4, 28];
    update.extend([0xff; 28]);
    assert_eq!(card.transmit(&update), [0x98, 4]);
    assert_eq!(card.transmit(&super::CLASSIC_VERIFY_CHV1), [0x90, 0]);
    assert_eq!(card.transmit(&update), [0x90, 0]);
    let read = card.transmit(&[0xa0, 0xb2, 1, 4, 28]);
    assert_eq!(read.strip_suffix(&[0x90, 0]), Some(&update[5..]));
}

#[test]
#[ignore = "requires the generated native DF.GSM order"]
fn mf_and_graphics_file_attributes() {
    // TS 51.011 §§10.1, 10.6 and TS 102 221 §§13.2–3.
    let mut card = card_with(native_lab_image());
    card.reset_port();
    for (fid, size, structure, width, access) in [
        (ICCID, 10u16, 0, 0, 0x0f),
        (0x2f05, 6, 0, 0, 0x01),
        (0x4f20, 10, 1, 10, 0x15),
        (0x4f01, 512, 0, 0, 0x15),
    ] {
        if fid == 0x4f20 {
            select(&mut card, TELECOM);
            select(&mut card, 0x5f50);
        }
        let len = select(&mut card, fid);
        let fci = card.transmit(&[0xa0, 0xc0, 0, 0, len]);
        assert_eq!(fci.last_chunk(), Some(&[0x90, 0]));
        assert_eq!(fci[2..4], size.to_be_bytes());
        assert_eq!(fci[4..6], fid.to_be_bytes());
        assert_eq!(fci[6], 4);
        assert_eq!(fci[8..11], [access, 0xf0, 0x55]);
        assert_eq!(fci[13..15], [structure, width]);
    }
}

#[test]
#[ignore = "requires a generated native DF.GSM order with ten SST bytes"]
fn fetch_image_and_colour_table_using_the_descriptor() {
    let mut card = card_with(super::lab_image("VESTA-NATIVE-GPRS.der"));
    let mut enable = super::CLASSIC_VERIFY_CHV1;
    enable[1] = 0x28;
    assert_eq!(card.transmit(&enable), [0x90, 0]);
    select(&mut card, GSM);
    let mut adm = vec![0, 0x20, 0, 10, 8];
    adm.extend([b'5'; 8]);
    assert_eq!(card.transmit(&adm), [0x90, 0]);
    select(&mut card, 0x6f38);
    // Add image service 39 to the subscription that already provides service 38.
    assert_eq!(card.transmit(&[0xa0, 0xd6, 0, 9, 1, 0x3c]), [0x90, 0]);
    select(&mut card, TELECOM);
    select(&mut card, 0x5f50);
    select(&mut card, 0x4f20);
    let descriptor = [1, 8, 1, 0x21, 0x4f, 1, 0, 254, 0, 7];
    let mut update = vec![0xa0, 0xdc, 1, 4, 10];
    update.extend(descriptor);
    assert_eq!(card.transmit(&update), [0x90, 0]);
    select(&mut card, 0x4f01);
    // Eight one-bit pixels. The two RGB entries are at absolute offset 272.
    assert_eq!(
        card.transmit(&[0xa0, 0xd6, 0, 254, 7, 8, 1, 1, 2, 1, 16, 0x55]),
        [0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0xa0, 0xd6, 1, 16, 6, 255, 0, 0, 0, 0, 255]),
        [0x90, 0]
    );

    card.reset_port();
    select(&mut card, GSM);
    select(&mut card, 0x6f38);
    assert_eq!(card.transmit(&super::CLASSIC_VERIFY_CHV1), [0x90, 0]);
    assert_eq!(card.transmit(&[0xa0, 0xb0, 0, 9, 1]), [0x3c, 0x90, 0]);
    select(&mut card, TELECOM);
    select(&mut card, 0x5f50);
    select(&mut card, 0x4f20);
    let record = card.transmit(&[0xa0, 0xb2, 1, 4, 10]);
    assert_eq!(record.strip_suffix(&[0x90, 0]), Some(descriptor.as_slice()));
    select(&mut card, u16::from_be_bytes([record[4], record[5]]));
    let size = u16::from_be_bytes([record[8], record[9]]);
    let read = card.transmit(&[0xa0, 0xb0, record[6], record[7], size.try_into().unwrap()]);
    let image = read.strip_suffix(&[0x90, 0]).unwrap();
    assert_eq!(image[..2], record[1..3]);
    assert_eq!(image[2..4], [1, 2]);
    assert_eq!(image[6], 0x55);
    let colours = card.transmit(&[0xa0, 0xb0, image[4], image[5], 3 * image[3]]);
    assert_eq!(colours, [255, 0, 0, 0, 0, 255, 0x90, 0]);
}
