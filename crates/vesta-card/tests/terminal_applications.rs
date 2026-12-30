//! ETSI TS 102 223 §§7.3, 7.8. Call control and terminal application envelopes.
mod common;
use common::card_with_usim;
use vesta_card::{Card, ISDR};

const VERIFY_TS48_ADM1: &[u8] = b"\x00\x20\x00\x0a\x0855555555";

#[test]
fn csim_six_incorrect_spcs_end_programming_until_physical_power_off() {
    let select = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let mut card = card_with_usim(|image, _| {
        let aid = image
            .application_aids()
            .find(|a| a.starts_with(&select[5..]))
            .unwrap();
        let path = image.adf(aid).unwrap().path.clone();
        image
            .contents_mut(&path, 0x6f33)
            .unwrap()
            .copy_from_slice(&[0x12, 0x34, 0x56]);
    });
    let start = |card: &mut Card| {
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x35]), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0]), [0x90, 0]);
    };
    start(&mut card);
    let verify = [0x80, 0xce, 0, 0, 5, 0, 3, 0x12, 0x34, 0x56, 2];
    let mut wrong = verify;
    wrong[9] = 0x57;
    let mut short = wrong;
    short[10] = 1;
    assert_eq!(card.transmit(&short), [0x6c, 2]);
    for _ in 0..5 {
        assert_eq!(card.transmit(&wrong), [0, 11, 0x90, 0]);
    }
    assert_eq!(card.transmit(&verify), [0, 0, 0x90, 0]);
    // The sixth mismatch on another channel belongs to the same CSIM session.
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    let mut other = select;
    other[0] = 1;
    assert_eq!(card.transmit(&other), [0x90, 0]);
    wrong[0] = 0x81;
    assert_eq!(card.transmit(&wrong), [0, 11, 0x90, 0]);
    assert_eq!(card.transmit(&verify), [0x69, 0x85]);
    card.reset_port();
    start(&mut card);
    assert_eq!(card.transmit(&verify), [0x69, 0x85]);
    card.power_off();
    card.power_on();
    start(&mut card);
    assert_eq!(card.transmit(&verify), [0, 0, 0x90, 0]);
}

#[test]
fn csim_spc_commit_rechecks_consent_and_the_bound_permanent_code() {
    let mut card = card_with_usim(|_, _| {});
    let select = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let file = |card: &mut Card, fid| {
        assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, fid]), [0x90, 0]);
    };
    assert_eq!(card.transmit(&select), [0x90, 0]);
    file(&mut card, 0x35);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0]), [0x90, 0]);
    let change = [0x80, 0xce, 0, 0, 5, 1, 3, 0x12, 0x34, 0x56, 2];
    let commit = [0x80, 0xcc, 0, 0, 1];
    assert_eq!(card.transmit(&change), [1, 0, 0x90, 0]);
    file(&mut card, 0x34);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0x10]), [0x90, 0]);
    assert_eq!(card.transmit(&commit), [1, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0]), [0x90, 0]);
    file(&mut card, 0x33);
    assert_eq!(card.transmit(VERIFY_TS48_ADM1), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 3, 0, 0, 1]), [0x90, 0]);
    assert_eq!(card.transmit(&commit), [0x69, 0x85]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 3]), [0, 0, 1, 0x90, 0]);
}

#[test]
fn csim_mmss_mode_rechecks_access_and_commits_the_last_valid_download() {
    let directory = [0x7f, 0x10, 0x5f, 0x3c];
    let select = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let mut card = card_with_usim(|image, _| {
        let aid = image
            .application_aids()
            .find(|a| a.starts_with(&select[5..]))
            .unwrap();
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f36).unwrap()[..3].copy_from_slice(&[1, 11, 1]);
        // A non-shareable EF with the standard MMSS ARR and initially only manual mode.
        let fcp = [
            0x82, 2, 1, 0x21, 0x83, 2, 0x4f, 0x22, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 2, 0x80, 1, 1,
            0x88, 1, 0x18,
        ];
        image
            .create_file(&directory, &fcp, 1024, |_| false, |_, _| true)
            .unwrap();
        image.contents_mut(&directory, 0x4f22).unwrap()[0] = 1;
    });
    let start = |card: &mut Card| {
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x35]), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0]), [0x90, 0]);
    };
    let query = [0x80, 0x54, 0, 6, 4, 1, 0, 0, 1, 0];
    let commit = [0x80, 0xcc, 0, 0, 1];
    let download = |mode| [0x80, 0x56, 0, 6, 3, 0, 1, mode, 5];
    start(&mut card);
    assert_eq!(card.transmit(&query), [1, 0, 1, 1, 0x90, 0]);
    assert_eq!(card.transmit(&download(2)), [0x69, 0x82]);
    assert_eq!(card.transmit(VERIFY_TS48_ADM1), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0x56, 0, 6, 3, 0, 1, 4, 4]), [0x6c, 5]);
    assert_eq!(card.transmit(&[0x80, 0x56, 0, 6, 3, 0, 2, 4, 5]), [0x67, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0x56, 0, 6, 2, 0, 0, 5]),
        [0, 2, 0, 0, 0, 0x90, 0]
    );
    assert_eq!(card.transmit(&download(4)), [0, 0, 0, 0, 0, 0x90, 0]);
    assert_eq!(card.transmit(&download(2)), [0, 0, 0, 0, 0, 0x90, 0]);
    assert_eq!(card.transmit(&download(8)), [0, 4, 0, 0, 0, 0x90, 0]);
    assert_eq!(card.transmit(&query), [1, 0, 1, 1, 0x90, 0]);

    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(
        card.transmit(&[1, 0xa4, 8, 12, 6, 0x7f, 0x10, 0x5f, 0x3c, 0x4f, 0x22]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&commit), [0x69, 0x85]);
    assert_eq!(card.transmit(&[1, 0xb0, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    assert_eq!(card.transmit(&commit), [0, 0x90, 0]);
    assert_eq!(card.transmit(&query), [1, 0, 1, 2, 0x90, 0]);
    assert_eq!(card.transmit(&download(7)), [0, 0, 0, 0, 0, 0x90, 0]);
    card.power_on();
    start(&mut card);
    assert_eq!(card.transmit(&commit), [0, 0x90, 0]);
    assert_eq!(card.transmit(&query), [1, 0, 1, 2, 0x90, 0]);
}

#[test]
fn csim_mmss_list_segments_require_file_access_and_expire_at_reset() {
    let select = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let mut card = card_with_usim(|image, _| {
        let aid = image
            .application_aids()
            .find(|a| a.starts_with(&select[5..]))
            .unwrap();
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f36).unwrap()[..3].copy_from_slice(&[1, 11, 1]);
    });
    let start = |card: &mut Card| {
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x35]), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0]), [0x90, 0]);
    };
    let header = [0x80, 0x56, 0, 6, 9, 1, 7, 0, 0, 0, 9, 1, 0, 2, 5];
    let body = [0x80, 0x56, 0, 6, 8, 1, 6, 0, 5, 1, 1, 0, 1, 5];
    let commit = [0x80, 0xcc, 0, 0, 1];
    let version = [0x80, 0x54, 0, 6, 4, 2, 0, 4, 1, 0];
    start(&mut card);
    assert_eq!(card.transmit(&header), [0x69, 0x82]);
    assert_eq!(card.transmit(VERIFY_TS48_ADM1), [0x90, 0]);
    assert_eq!(card.transmit(&header), [1, 0, 0, 0, 5, 0x90, 0]);
    assert_eq!(card.transmit(&commit), [1, 0x90, 0]);
    card.power_on();
    start(&mut card);
    assert_eq!(card.transmit(VERIFY_TS48_ADM1), [0x90, 0]);
    assert_eq!(card.transmit(&body), [1, 0, 0, 5, 4, 0x90, 0]);
    assert_eq!(card.transmit(&commit), [1, 0x90, 0]);
    assert_eq!(card.transmit(&header), [1, 0, 0, 0, 5, 0x90, 0]);
    // Withdraw and reinstate EF.OTA's MMSS revision between download and COMMIT.
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x36]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 2, 1, 0]), [0x90, 0]);
    assert_eq!(card.transmit(&commit), [0x6a, 0x81]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 2, 1, 1]), [0x90, 0]);
    assert_eq!(card.transmit(&version), [2, 0, 1, 1, 0x90, 0]);
    assert_eq!(card.transmit(&commit), [0, 0x90, 0]);
    assert_eq!(card.transmit(&version), [2, 0, 1, 2, 0x90, 0]);
}

#[test]
fn csim_commit_rejects_mmss_and_packet_updates_to_the_same_linked_ef() {
    // DF.MMSS/4F22 and the CSIM SIP status address the same byte through GFM.
    // The alias is selected by FID and has no short file identifier.
    let alias = [
        0xa1, 0x28, 0xa0, 5, 0x80, 0, 0x81, 1, 42, 0xa1, 0x1f, 0x30, 0x1d, 0x80, 4, 0x7f, 0x10,
        0x5f, 0x3c, 0x62, 0x15, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x4f, 0x22, 0x88, 0, 0x8b, 3, 0x2f,
        6, 2, 0xc7, 4, 0x7f, 0xc0, 0x6f, 0x4e,
    ];
    let select = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let mut card = common::card_with_usim_elements(&alias, |image, _| {
        let aid = image
            .application_aids()
            .find(|a| a.starts_with(&select[5..]))
            .unwrap();
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f36).unwrap()[..5].copy_from_slice(&[2, 6, 3, 11, 1]);
        image.contents_mut(&path, 0x6f4a).unwrap()[0] = 0x60;
        image.contents_mut(&path, 0x6f4e).unwrap()[0] = 0x10;
    });
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(VERIFY_TS48_ADM1), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x35]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0]), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0x56, 0, 6, 3, 0, 1, 4, 0]),
        [0, 0, 0, 0, 0, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0x80, 0x56, 0, 3, 3, 6, 1, 0x30, 2]),
        [6, 0, 0x90, 0]
    );
    assert_eq!(card.transmit(&[0x80, 0xcc, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x4e]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 1]), [0x10, 0x90, 0]);
}

#[test]
fn csim_roaming_configuration_returns_dimensions_and_bounded_segments() {
    let aid = [0xa0, 0, 0, 3, 0x43, 0x10, 2];
    for (revision, has_eprl) in [(1, true), (2, true), (3, false), (3, true)] {
        let mut card = card_with_usim(|image, _| {
            let csim = image
                .application_aids()
                .find(|a| a.starts_with(&aid))
                .unwrap();
            let path = image.adf(csim).unwrap().path.clone();
            image.contents_mut(&path, 0x6f36).unwrap()[..3].copy_from_slice(&[1, 2, revision]);
            if !has_eprl {
                image.delete_file(&path, 0x6f5a).unwrap();
            }
        });
        let query = |card: &mut Card, block, offset, max| {
            card.transmit(&[0x80, 0x54, 0, 1, 4, block, 0, offset, max, 0])
        };
        assert_eq!(
            card.transmit(&[&[0, 0xa4, 4, 13, 7][..], &aid].concat()),
            [0x90, 0]
        );
        assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x35]), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0]), [0x90, 0]);
        if revision == 2 {
            assert_eq!(query(&mut card, 0, 0, 0), [0x6a, 0x81]);
            continue;
        }
        let extended = has_eprl && revision == 3;
        let size = if extended { 129 } else { 18 };
        assert_eq!(
            query(&mut card, 1, 0, 2),
            [1, 0, 6, 0, 0, 0, 2, 0, size, 0x90, 0]
        );
        let last = query(&mut card, 1, size - 1, 8);
        assert_eq!(last[..7], [1, 0, 5, 1, 0, size - 1, 1]);
        assert_eq!(
            query(&mut card, 1, size, 8),
            [1, 2, 4, 0, 0, size, 0, 0x90, 0]
        );
        if extended {
            assert_eq!(query(&mut card, 0, 0, 0), [0, 0x23, 0, 0x90, 0]);
            assert_eq!(
                query(&mut card, 2, 0, 0),
                [2, 0, 11, 0, 129, 0, 129, 0, 0, 3, 3, 0, 0, 8, 0x90, 0]
            );
        } else {
            assert_eq!(
                query(&mut card, 0, 0, 0),
                [0, 0, 9, 0, 18, 0, 18, 0, 0, 0, 0x40, 1, 0x90, 0]
            );
            if revision == 1 {
                assert_eq!(query(&mut card, 2, 0, 0), [2, 7, 0, 0x90, 0]);
            } else {
                assert_eq!(
                    query(&mut card, 2, 0, 0),
                    [2, 0, 10, 0, 18, 0, 18, 0, 0, 1, 0, 0x40, 1, 0x90, 0]
                );
            }
            let request = [0x80, 0x56, 0, 1, 7, 1, 5, 0, 0, 4, 1, 0, 5];
            assert_eq!(card.transmit(&request), [1, 7, 0, 0, 0, 0x90, 0]);
        }
    }
}

#[test]
fn csim_operation_mode_rechecks_terminal_capabilities_at_commit() {
    let csim = [0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let mut card = card_with_usim(|image, _| {
        let aid = image
            .application_aids()
            .find(|aid| aid.starts_with(&csim))
            .unwrap();
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f36).unwrap()[..3].copy_from_slice(&[1, 6, 3]);
        image.contents_mut(&path, 0x6f32).unwrap()[1] |= 0x60;
        image.contents_mut(&path, 0x6f49).unwrap()[0] = 0xfc;
        image.contents_mut(&path, 0x6f32).unwrap()[0] |= 0x80;
        image
            .contents_mut(&path, 0x6f56)
            .unwrap()
            .copy_from_slice(&[3, 0x80, 0x80]);
    });
    let select = |card: &mut Card, fid| {
        assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, fid]), [0x90, 0])
    };
    let write =
        |card: &mut Card, byte| assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, byte]), [0x90, 0]);
    let download = |card: &mut Card, mode| card.transmit(&[0x80, 0x56, 0, 3, 3, 0, 1, mode, 2]);
    let commit = [0x80, 0xcc, 0, 0, 1];
    assert_eq!(
        card.transmit(&[&[0, 0xa4, 4, 13, 7][..], &csim].concat()),
        [0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0, 0x20, 0, 10, 8, b'5', b'5', b'5', b'5', b'5', b'5', b'5', b'5']),
        [0x90, 0]
    );
    select(&mut card, 0x35);
    write(&mut card, 0);
    select(&mut card, 0x48);
    write(&mut card, 2);
    assert_eq!(download(&mut card, 0x40), [0, 0x12, 0x90, 0]);
    assert_eq!(download(&mut card, 0x81), [0, 4, 0x90, 0]);
    assert_eq!(download(&mut card, 0x80), [0, 0, 0x90, 0]);
    let hrpd = [0x80, 0x56, 0, 3, 7, 11, 5, 3, b'a', b'@', b'b', 0x10, 2];
    assert_eq!(card.transmit(&hrpd), [11, 0, 0x90, 0]);
    let longer = [
        0x80, 0x56, 0, 3, 8, 11, 6, 4, b'x', b'a', b'@', b'b', 0x10, 2,
    ];
    assert_eq!(card.transmit(&longer), [11, 0x24, 0x90, 0]);
    write(&mut card, 1);
    assert_eq!(card.transmit(&commit), [1, 0x90, 0]);
    select(&mut card, 0x49);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 1]), [0xfc, 0x90, 0]);
    select(&mut card, 0x48);
    write(&mut card, 2);
    assert_eq!(card.transmit(&commit), [0, 0x90, 0]);
    select(&mut card, 0x49);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 1]), [0xfe, 0x90, 0]);
    assert_eq!(
        card.transmit(&[0x80, 0x54, 0, 3, 1, 12, 0]),
        [12, 5, 0, 3, b'a', b'@', b'b', 0x10, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&[0x80, 0x54, 0, 3, 1, 1, 0]),
        [1, 1, 0, 0x80, 0x90, 0]
    );
}

#[test]
fn csim_download_stages_both_status_files_for_one_commit() {
    let select = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let start = |card: &mut Card| {
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x35]), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0]), [0x90, 0]);
    };
    let download = |card: &mut Card, block: u8, data: &[u8]| {
        card.transmit(
            &[
                &[
                    0x80,
                    0x56,
                    0,
                    3,
                    2 + data.len() as u8,
                    block,
                    data.len() as u8,
                ][..],
                data,
                &[2],
            ]
            .concat(),
        )
    };
    let commit = [0x80, 0xcc, 0, 0, 1];
    let query = |card: &mut Card, block| card.transmit(&[0x80, 0x54, 0, 3, 1, block, 0]);
    for locked in [false, true] {
        let mut card = card_with_usim(|image, _| {
            let aid = image
                .application_aids()
                .find(|a| a.starts_with(&select[5..]))
                .unwrap();
            let path = image.adf(aid).unwrap().path.clone();
            image.contents_mut(&path, 0x6f36).unwrap()[..5].copy_from_slice(&[2, 6, 3, 3, 1]);
            image
                .contents_mut(&path, 0x6f33)
                .unwrap()
                .copy_from_slice(&[0, 0, u8::from(locked)]);
            image.contents_mut(&path, 0x6f32).unwrap()[1] |= 0x60;
            image.contents_mut(&path, 0x6f4a).unwrap()[0] = 0x60;
            image.contents_mut(&path, 0x6f4b).unwrap()[0] = 0x60;
            image.contents_mut(&path, 0x6f4e).unwrap()[0] = 0x10;
            let mip = image.content_id(&path, 0x6f4f).unwrap();
            image.files[mip].data = vec![0x20, 0xff, 0xff];
            image.files[mip].descriptor[0] &= !0x40;
        });
        start(&mut card);
        assert_eq!(download(&mut card, 6, &[0x20]), [6, 0, 0x90, 0]);
        assert_eq!(download(&mut card, 6, &[0x30]), [6, 0, 0x90, 0]);
        assert_eq!(download(&mut card, 6, &[0x60]), [6, 0x1d, 0x90, 0]);
        assert_eq!(download(&mut card, 7, &[0x23, 0x01, 0x40]), [7, 0, 0x90, 0]);
        assert_eq!(
            download(&mut card, 7, &[0x23, 0x61, 0x40]),
            [7, 0x1e, 0x90, 0]
        );
        assert_eq!(download(&mut card, 7, &[0x23]), [7, 2, 0x90, 0]);
        assert_eq!(download(&mut card, 9, &[0]), [0x69, 0x82]);
        assert_eq!(download(&mut card, 0xff, &[0]), [0xff, 7, 0x90, 0]);
        assert_eq!(card.transmit(&[0x80, 0x56, 0, 3, 3, 6, 2, 0, 2]), [0x67, 0]);
        if locked {
            assert_eq!(card.transmit(&commit), [10, 0x90, 0]);
            assert_eq!(card.transmit(VERIFY_TS48_ADM1), [0x90, 0]);
            assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x36]), [0x90, 0]);
            // Retire 3GPD while the programming lock is still active.
            assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 3, 1, 3, 1]), [0x90, 0]);
            assert_eq!(card.transmit(&commit), [10, 0x90, 0]);
            assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x4e]), [0x90, 0]);
            assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 1]), [0x10, 0x90, 0]);
            continue;
        }
        assert_eq!(query(&mut card, 6), [6, 1, 0, 0x10, 0x90, 0]);
        assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
        let mut second = select;
        second[0] = 1;
        assert_eq!(card.transmit(&second), [0x90, 0]);
        assert_eq!(card.transmit(&[1, 0xa4, 0, 12, 2, 0x6f, 0x4f]), [0x90, 0]);
        assert_eq!(card.transmit(&commit), [0x69, 0x85]);
        assert_eq!(query(&mut card, 6), [6, 1, 0, 0x10, 0x90, 0]);
        assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
        assert_eq!(card.transmit(&commit), [0, 0x90, 0]);
        assert_eq!(query(&mut card, 6), [6, 1, 0, 0x30, 0x90, 0]);
        assert_eq!(query(&mut card, 7), [7, 3, 0, 0x23, 1, 0x40, 0x90, 0]);
        assert_eq!(download(&mut card, 6, &[0x40]), [6, 0, 0x90, 0]);
        card.power_on();
        start(&mut card);
        assert_eq!(card.transmit(&commit), [0, 0x90, 0]);
        assert_eq!(query(&mut card, 6), [6, 1, 0, 0x30, 0x90, 0]);
    }
}

#[test]
fn writing_nam_lock_through_another_adf_ends_the_csim_session() {
    // GFM PE 42 links USIM 6FFE to CSIM 6F35. The alias uses USIM ARR record 10.
    // The alias is selected by FID and has no short file identifier.
    let alias = [
        0xa1, 0x26, 0xa0, 5, 0x80, 0, 0x81, 1, 42, 0xa1, 0x1d, 0x30, 0x1b, 0x80, 2, 0x7f, 0xd0,
        0x62, 0x15, 0x82, 2, 0x41, 0x21, 0x83, 2, 0x6f, 0xfe, 0x88, 0, 0x8b, 3, 0x6f, 6, 10, 0xc7,
        4, 0x7f, 0xc0, 0x6f, 0x35,
    ];
    let mut card = common::card_with_usim_elements(&alias, |_, _| {});
    let query = [0x80, 0x54, 0, 1, 4, 1, 0, 0, 4, 0];
    let write = [0, 0xd6, 0, 0, 1, 0];
    assert_eq!(
        card.transmit(&[0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x35]), [0x90, 0]);
    assert_eq!(card.transmit(&write), [0x90, 0]);
    let response = card.transmit(&query);
    assert_eq!(response[0..2], [1, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    assert_eq!(
        card.transmit(&[1, 0xa4, 4, 13, 7, 0xa0, 0, 0, 0, 0x87, 0x10, 2]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&[1, 0xa4, 0, 12, 2, 0x6f, 0xfe]), [0x90, 0]);
    let alias_write = [1, 0xd6, 0, 0, 1, 0];
    assert_eq!(card.transmit(&alias_write), [0x69, 0x82]);
    assert_eq!(card.transmit(&query), response);
    assert_eq!(
        card.transmit(&[1, 0x20, 0, 10, 8, b'5', b'5', b'5', b'5', b'5', b'5', b'5', b'5']),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&alias_write), [0x90, 0]);
    assert_eq!(card.transmit(&query), [0x69, 0x85]);
    assert_eq!(card.transmit(&write), [0x90, 0]);
    assert_eq!(card.transmit(&query), response);
}

#[test]
fn csim_public_configuration_requires_a_live_user_programming_session() {
    let select = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let nam = [0, 0xa4, 0, 12, 2, 0x6f, 0x35];
    let start = [0, 0xd6, 0, 0, 1, 0];
    let query = |card: &mut Card, block| card.transmit(&[0x80, 0x54, 0, 3, 1, block, 0]);
    for locked in [false, true] {
        let mut card = card_with_usim(|_, _| {});
        assert_eq!(card.transmit(&select), [0x90, 0]);
        assert_eq!(
            card.transmit(&[0, 0x20, 0, 10, 8, b'5', b'5', b'5', b'5', b'5', b'5', b'5', b'5']),
            [0x90, 0]
        );
        for (fid, data) in [
            (0x33, &[0, 0, u8::from(locked)][..]),
            (0x36, &[2, 6, 3, 3, 1]),
            (0x49, &[0xfd]),
            (0x4a, &[0x14, 0x88, 0x7f, 0xff]),
            (0x4b, &[0x14, 0x88, 0x7f, 0xff, 0xff]),
            (0x4e, &[0x2f]),
            (0x4f, &[0x30]),
            (0x56, &[1, 2, 0xff]),
        ] {
            assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, fid]), [0x90, 0]);
            let update = [&[0, 0xd6, 0, 0, data.len() as u8], data].concat();
            assert_eq!(card.transmit(&update), [0x90, 0], "CSIM EF 6F{fid:02X}");
        }
        for transport in [
            vesta_card::ApduTransport::T0,
            vesta_card::ApduTransport::T1 {
                ifsc: 32,
                ifsd: 32,
                nad: 0,
            },
        ] {
            card.power_on();
            card.set_transport(transport);
            assert_eq!(card.transmit(&select), [0x90, 0]);
            assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x48]), [0x90, 0]);
            assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0xfd]), [0x90, 0]);
            assert_eq!(card.transmit(&nam), [0x90, 0]);
            assert_eq!(query(&mut card, 2), [0x69, 0x85]);
            assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 2, 0, 0]), [0x67, 0]);
            assert_eq!(query(&mut card, 3), [0x69, 0x85]);
            assert_eq!(card.transmit(&start), [0x90, 0]);
            for block in [8, 9, 10, 13, 15] {
                // C.S0023-D §4.3.2.15 requires the card-level secure-mode
                // check before returning a configuration result to the ME.
                assert_eq!(query(&mut card, block), [0x69, 0x82]);
            }
            for (block, bytes) in [
                (0, &[0xa0][..]),
                (1, &[0x40]),
                (2, &[0x14, 0x88, 0x60, 0]),
                (3, &[0x14, 0x88, 0x40, 0x7e, 0]),
                (6, &[0x20]),
                (7, &[0x30]),
                (11, &[1, 0, 0x80]),
                (14, &[0]), // The default backend has no eHRPD MILENAGE service.
            ] {
                let expected = if locked {
                    vec![block, 0, 10, 0x90, 0]
                } else {
                    [&[block, bytes.len() as u8, 0], bytes, &[0x90, 0]].concat()
                };
                assert_eq!(query(&mut card, block), expected);
            }
            assert_eq!(
                query(&mut card, 0xff),
                [0xff, 0, if locked { 10 } else { 7 }, 0x90, 0]
            );
            assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 4]), [0x90, 0]);
            assert_eq!(query(&mut card, 2), [0x69, 0x85]);
            assert_eq!(card.transmit(&start), [0x90, 0]);
            assert_eq!(
                card.transmit(&[0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 0, 0x87, 0x10, 2]),
                [0x90, 0]
            );
            assert_eq!(card.transmit(&select), [0x90, 0]);
            assert_eq!(query(&mut card, 11), [0x69, 0x85]);
            assert_eq!(card.transmit(&nam), [0x90, 0]);
            assert_eq!(card.transmit(&start), [0x90, 0]);
        }
    }
}

#[test]
fn csim_configuration_observes_the_service_table_and_public_file_access() {
    let select = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let mut card = card_with_usim(|image, _| {
        let aid = image
            .application_aids()
            .find(|a| a.starts_with(&select[5..]))
            .unwrap();
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f36).unwrap()[..3].copy_from_slice(&[1, 6, 3]);
        let table = image.contents_mut(&path, 0x6f32).unwrap();
        table[0] |= 0x80;
        table[1] = table[1] & !0x20 | 0x40;
        let mip = image.content_id(&path, 0x6f4b).unwrap();
        image.files[mip].life_cycle = 4;
        let hrpd = image.content_id(&path, 0x6f56).unwrap();
        image.files[hrpd].arr = vec![0x6f, 6, 0xfe]; // Missing rule denies access.
        let status = image.content_id(&path, 0x6f4f).unwrap();
        image.files[status].data = vec![0x23, 0x45, 0x6f, 0xff];
        let user = image.content_id(&path, 0x6f4d).unwrap();
        image.files[user].data = vec![1, 0, 0xff];
        let user = image.content_id(&path, 0x6f57).unwrap();
        image.files[user].data = vec![5, 3, b'a', b'@', b'b', 0x1f, 0xff];
    });
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x35]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0]), [0x90, 0]);
    let request = |card: &mut Card, block| card.transmit(&[0x80, 0x54, 0, 3, 1, block, 0]);
    assert_eq!(request(&mut card, 2), [2, 0, 7, 0x90, 0]);
    assert_eq!(request(&mut card, 3), [0x69, 0x84]);
    assert_eq!(request(&mut card, 11), [0x69, 0x82]);
    assert_eq!(request(&mut card, 4), [4, 0, 7, 0x90, 0]);
    assert_eq!(request(&mut card, 5), [5, 1, 0, 0, 0x90, 0]);
    assert_eq!(
        request(&mut card, 12),
        [12, 5, 0, 3, b'a', b'@', b'b', 0x10, 0x90, 0]
    );
    assert_eq!(request(&mut card, 6), [6, 0, 7, 0x90, 0]);
    assert_eq!(request(&mut card, 7), [7, 3, 0, 0x23, 0x45, 0x60, 0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x4f]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0x2f]), [0x90, 0]);
    assert_eq!(request(&mut card, 7), [0x6a, 0x80]);
}

#[test]
fn csim_access_checks_exclusive_key_file_before_authentication() {
    const AID: &[u8] = &[0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let mut card = card_with_usim(|image, _| {
        let aid = image
            .application_aids()
            .find(|a| a.starts_with(AID))
            .unwrap();
        let path = &image.adf(aid).unwrap().path;
        let index = image.content_id(path, 0x6f6b).unwrap();
        image.files[index].descriptor[0] &= !0x40;
    });
    let mut select = vec![0, 0xa4, 4, 13, 7];
    select.extend(AID);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
    select[0] = 1;
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(card.transmit(&[1, 0xa4, 0, 12, 2, 0x6f, 0x6b]), [0x90, 0]);
    let request = [0, 0x88, 0, 0x81, 1, 0, 0];
    assert_eq!(card.transmit(&request), [0x69, 0x85]);
    assert_eq!(card.transmit(&[0, 0x70, 0x80, 1]), [0x90, 0]);
    // Once released, authentication reaches the default unsupported backend.
    assert_eq!(card.transmit(&request), [0x6a, 0x81]);
}

#[test]
fn csim_requires_confirmation_before_persisting_new_keys() {
    use vesta_card::{CardProfile, Sw};
    struct Aka;
    impl vesta_card::RspBackend for Aka {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>, Sw> {
            unreachable!()
        }
    }

    impl vesta_card::SecurityDomainBackend for Aka {}

    impl vesta_card::MessagingBackend for Aka {}

    impl vesta_card::CsimBackend for Aka {
        fn csim_access_aka(
            &mut self,
            _: &CardProfile,
            _: &[u8],
            data: &[u8],
        ) -> Result<Vec<u8>, Sw> {
            let [value] = data else {
                return Err(Sw::LENGTH);
            };
            if *value == 0 {
                return Err(Sw(0x9804));
            }
            Ok([&[0][..], &[*value; 32], &[1, 2]].concat())
        }
    }

    impl vesta_card::NetworkBackend for Aka {}

    impl vesta_card::CardBackend for Aka {}
    let mut card = card_with_usim(|_, _| {});
    let select = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let file = [0, 0xa4, 0, 12, 2, 0x6f, 0x6b];
    let confirm = [0x80, 0x5c, 0, 0];
    let read = [0, 0xb0, 0, 0, 32];
    for transport in [
        vesta_card::ApduTransport::T0,
        vesta_card::ApduTransport::T1 {
            ifsc: 32,
            ifsd: 32,
            nad: 0,
        },
    ] {
        card.power_on();
        card.set_transport(transport);
        let select_file = |card: &mut Card| {
            assert_eq!(card.transmit(&select), [0x90, 0]);
            assert_eq!(card.transmit(&file), [0x90, 0]);
        };
        select_file(&mut card);
        let old = card.transmit(&read);
        let authenticate =
            |card: &mut Card, byte| card.transmit_with(&[0, 0x88, 0, 0x81, 1, byte, 0], &mut Aka);
        let key = if old[0] == 1 { 2 } else { 1 };
        assert_eq!(authenticate(&mut card, key)[1..33], [key; 32]);
        assert_eq!(card.transmit(&read), old);
        card.power_on();
        card.set_transport(transport);
        select_file(&mut card);
        assert_eq!(card.transmit(&confirm), [0x69, 0x85]);
        assert_eq!(card.transmit(&read), old);
        authenticate(&mut card, key);
        authenticate(&mut card, 0);
        assert_eq!(card.transmit(&confirm), [0x69, 0x85]);
        authenticate(&mut card, key);
        // An EF selection in the same application retains the pending keys.
        assert_eq!(card.transmit(&file), [0x90, 0]);
        assert_eq!(card.transmit(&confirm), [0x90, 0]);
        assert_eq!(card.transmit(&confirm), [0x69, 0x85]);
        assert_eq!(card.transmit(&read), [&[key; 32][..], &[0x90, 0]].concat());
    }
}

#[test]
fn csim_selection_initializes_me_ip_capabilities_only_in_that_application() {
    const CSIM: &[u8] = &[0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let mut card = card_with_usim(|image, _| {
        let aid = image
            .application_aids()
            .find(|aid| aid.starts_with(CSIM))
            .unwrap();
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f48).unwrap()[0] = 7;
    });
    let caps = |card: &Card| {
        let image = &card.active_profile().unwrap().image;
        let aid = image
            .application_aids()
            .find(|a| a.starts_with(CSIM))
            .unwrap();
        image.application_content(aid, 0x6f48).unwrap()[0]
    };
    let select = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let usim = [0, 0xa4, 4, 13, 7, 0xa0, 0, 0, 0, 0x87, 0x10, 2];
    assert_eq!(card.transmit(&usim), [0x90, 0]);
    assert_eq!(caps(&card), 7);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(caps(&card), 0);
    assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x48]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 3]), [0x90, 0]);
    assert_eq!(card.transmit(&[0, 0xb0, 0, 0, 1]), [3, 0x90, 0]);
    card.power_on();
    assert_eq!(card.transmit(&select), [0x90, 0]);
    assert_eq!(caps(&card), 0);
}

fn terminal_card(basic: bool, extended: bool) -> Card {
    card_with_usim(|image, path| {
        let ust = image.contents_mut(path, 0x6f38).unwrap();
        ust[9] = (ust[9] & !0x10) | (u8::from(basic) << 4);
        ust[11] = (ust[11] & !0x20) | (u8::from(extended) << 5);
    })
}

fn envelope(fields: &[u8]) -> Vec<u8> {
    let mut apdu = vec![
        0x80,
        0xc2,
        0,
        0,
        (6 + fields.len()) as u8,
        0xdc,
        (4 + fields.len()) as u8,
        0x82,
        2,
        0x82,
        0x81,
    ];
    apdu.extend(fields);
    apdu
}

#[test]
fn envelope_uses_a_single_cat_tag_octet() {
    let mut card = terminal_card(true, false);
    // DF is a single ProSe Report tag. This terminal has not advertised ProSe.
    assert_eq!(card.transmit(&[0x80, 0xc2, 0, 0, 2, 0xdf, 0]), [0x69, 0x85]);
    for data in [[0xdf, 2, 0], [0xdf, 0, 0]] {
        let mut apdu = vec![0x80, 0xc2, 0, 0, 3];
        apdu.extend(data);
        assert_eq!(card.transmit(&apdu), [0x6a, 0x80]);
    }
}

#[test]
fn multiple_envelopes_publish_together_and_clear_on_reset() {
    let mut card = terminal_card(true, false);
    let mut select = vec![0, 0xa4, 4, 12, 16];
    select.extend(ISDR);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    let part = [0xf1, 5, 0x12, 0x34, 4, 6, b'B'];
    let last = [0x70, 0];
    assert_eq!(card.transmit(&envelope(&part)), [0x90, 0]);
    assert!(card.terminal_applications().is_empty());
    let mut final_part = vec![0x71, 4, 0, 1, 0, 8];
    final_part.extend(last);
    let mut command = envelope(&final_part);
    command.push(0); // Case 4 is permitted by TS 102 221 §11.2.2.
    assert_eq!(card.transmit(&command), [0x90, 0]);
    let apps = card.terminal_applications();
    assert_eq!(apps.len(), 2);
    assert_eq!(
        (apps[0].port, apps[0].transport, apps[0].application_type),
        (0x1234, 5, 6)
    );
    assert_eq!(
        (apps[0].name.as_slice(), apps[0].data_coding_scheme),
        (&b"B"[..], 4)
    );
    assert_eq!(card.transmit(&envelope(&part)), [0x90, 0]);
    assert_eq!(card.transmit(&[0x80, 0xc2, 0, 0, 2, 0xd3, 0]), [0x6a, 0x80]);
    assert_eq!(card.terminal_applications().len(), 2);
    assert_eq!(card.transmit(&envelope(&last)), [0x90, 0]);
    assert!(card.terminal_applications().is_empty());
    assert_eq!(card.transmit(&command), [0x90, 0]);
    card.power_on();
    assert!(card.terminal_applications().is_empty());
}

#[test]
fn an_interrupted_registry_update_never_publishes_its_prefix() {
    let mut card = terminal_card(true, false);
    let app = [0xf1, 4, 0, 53, 4, 2];
    let last = [0x70, 0];
    for (body, expected) in [
        (&[0xdf, 0][..], [0x69, 0x85]), // ProSe unavailable on this terminal
        (&[0xdc, 2, 0x82][..], [0x6a, 0x80]), // truncated continuation
    ] {
        let mut complete = app.to_vec();
        complete.extend(last);
        assert_eq!(card.transmit(&envelope(&complete)), [0x90, 0]);
        assert_eq!(card.transmit(&envelope(&app)), [0x90, 0]);
        let mut interruption = vec![0x80, 0xc2, 0, 0, body.len() as u8];
        interruption.extend(body);
        assert_eq!(card.transmit(&interruption), expected);
        assert_eq!(card.terminal_applications().len(), 1);
        assert_eq!(card.transmit(&envelope(&last)), [0x90, 0]);
        assert!(card.terminal_applications().is_empty());
    }
}

#[test]
fn extended_registry_uses_ust_and_rejects_invalid_required_data_atomically() {
    let mut card = terminal_card(true, true);
    let command = envelope(&[0xfa, 5, 4, 0, 53, 4, 2, 0xf0, 0]);
    assert_eq!(card.transmit(&command), [0x90, 0]);
    for fields in [
        &[0xf1, 4, 0, 1, 0, 1][..],
        &[0xfa, 5, 1, 0, 53, 4, 2],
        &[0xfa, 5, 5, 0, 53, 4, 0xe0],
        &[0xfa, 4, 5, 0, 53, 4],
        &[0xf8, 0],
    ] {
        assert_eq!(card.transmit(&envelope(fields)), [0x6a, 0x80]);
        assert_eq!(card.terminal_applications()[0].port, 53);
    }
    let mut disabled = terminal_card(false, true);
    assert_eq!(disabled.transmit(&command), [0x69, 0x85]);
}

fn dual_usim_card(second_service: bool) -> (Card, Vec<u8>, [u8; 8]) {
    let mut original = Vec::new();
    let second = [0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xee];
    let card = card_with_usim(|image, path| {
        original = image.directory(path).unwrap().application.clone();
        let ust = image.contents_mut(path, 0x6f38).unwrap();
        ust[9] |= 0x10;
        ust[11] &= !0x20;
        let mut fcp = vec![0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x40, 0x84, 8];
        fcp.extend(second);
        fcp.extend([
            0x8a, 1, 5, 0x8b, 3, 0x2f, 0x38, 1, 0x81, 2, 0, 1, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
        ]);
        image
            .create_file(&[], &fcp, 1024, |_| false, |_, _| true)
            .unwrap();
        let ust_fcp = [
            0x82, 2, 0x41, 0x21, 0x83, 2, 0x6f, 0x38, 0x8a, 1, 5, 0x8b, 3, 0x2f, 0x38, 1, 0x80, 2,
            0, 12,
        ];
        let path = image.adf(&second).unwrap().path.clone();
        image
            .create_file(&path, &ust_fcp, 1024, |_| false, |_, _| true)
            .unwrap();
        let ust = image.contents_mut(&path, 0x6f38).unwrap();
        ust.fill(0);
        ust[9] = u8::from(second_service) << 4;
    });
    (card, original, second)
}

fn select_usim(card: &mut Card, aid: &[u8]) {
    let mut command = vec![0, 0xa4, 4, 12, aid.len() as u8];
    command.extend(aid);
    assert_eq!(card.transmit(&command), [0x90, 0]);
}

#[test]
fn registry_uses_the_selected_usim_service_table() {
    let (mut card, first, second) = dual_usim_card(false);
    let last = envelope(&[0x70, 0]);
    assert_eq!(card.transmit(&last), [0x69, 0x85]);
    select_usim(&mut card, &first);
    assert_eq!(card.transmit(&last), [0x90, 0]);
    select_usim(&mut card, &second);
    assert_eq!(card.transmit(&last), [0x69, 0x85]);
}

#[test]
fn terminal_registry_continuation_cannot_mix_two_active_usims() {
    let (mut card, first, second) = dual_usim_card(true);
    let last = envelope(&[0x70, 0]);
    select_usim(&mut card, &first);
    assert_eq!(
        card.transmit(&envelope(&[0xf1, 4, 0, 80, 4, 6, 0x70, 0])),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&envelope(&[0xf1, 4, 0, 53, 4, 2])), [0x90, 0]);
    select_usim(&mut card, &second);
    assert_eq!(card.transmit(&last), [0x69, 0x85]);
    assert_eq!(card.terminal_applications()[0].port, 80);
    assert_eq!(card.transmit(&last), [0x90, 0]);
    assert!(card.terminal_applications().is_empty());
}

#[test]
fn deleting_the_active_profile_discards_its_terminal_registry_immediately() {
    let mut card = terminal_card(true, false);
    assert_eq!(
        card.transmit(&[0x80, 0xaa, 0, 0, 5, 0xa9, 3, 0x83, 1, 7]),
        [0x90, 0]
    );
    assert_eq!(
        card.transmit(&envelope(&[0xf1, 4, 0, 7, 0, 1, 0xf0, 0])),
        [0x90, 0],
    );
    assert_eq!(card.terminal_applications().len(), 1);
    let mut select = vec![0, 0xa4, 4, 12, 16];
    select.extend(ISDR);
    assert_eq!(card.transmit(&select), [0x90, 0]);
    // eUICCMemoryReset with deleteOperationalProfiles.
    let reply = card.transmit(&[0x80, 0xe2, 0x91, 0, 7, 0xbf, 0x34, 4, 0x82, 2, 7, 0x80, 0]);
    assert_eq!(reply, [0xbf, 0x34, 3, 0x80, 1, 0, 0x91, 11]);
    assert!(card.terminal_applications().is_empty());
}

fn voice_call(dialled: &[u8]) -> Vec<u8> {
    let mut apdu = vec![
        0x80,
        0xc2,
        0,
        0,
        0,
        0xd4,
        0,
        0x82,
        2,
        0x82,
        0x81,
        0x86,
        dialled.len() as u8,
    ];
    apdu.extend_from_slice(dialled);
    apdu[4] = (apdu.len() - 5) as u8;
    apdu[6] = (apdu.len() - 7) as u8;
    apdu.push(0);
    apdu
}

#[test]
fn voice_call_control_uses_the_current_usim_barred_number_list() {
    let mut card = card_with_usim(|image, path| {
        configure_bdn(image, path);
    });
    assert_eq!(
        card.transmit(&voice_call(&[0x91, 0x21, 0xf3])),
        [1, 0, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&voice_call(&[0x91, 0x21, 0xc3, 0xf7])),
        [1, 0, 0x90, 0]
    );
    assert_eq!(card.transmit(&voice_call(&[0x91, 0x21, 0x43])), [0x90, 0]);
    assert_eq!(
        card.transmit(&voice_call(&[0x91, 0xf1, 0x43])),
        [0x6a, 0x80]
    );
}

fn control_request(fields: &[u8]) -> Vec<u8> {
    let mut apdu = envelope(fields);
    apdu[5] = 0xd4;
    apdu.push(0);
    apdu
}

#[test]
fn supplementary_service_checks_the_bdn_control_string_and_ussd_preserves_the_dcs() {
    let mut card = card_with_usim(|image, path| {
        let size = configure_bdn(image, path);
        let record = &mut image.contents_mut(path, 0x6f4d).unwrap()[size - 15..size];
        // *21# in the EF.BDN supplementary-service control string.
        record[..4].copy_from_slice(&[3, 0x81, 0x2a, 0xb1]);
    });
    assert_eq!(
        card.transmit(&control_request(&[0x89, 3, 0x81, 0x2a, 0xb1])),
        [1, 0, 0x90, 0]
    );
    assert_eq!(
        card.transmit(&control_request(&[0x89, 3, 0x81, 0x3a, 0xb1])),
        [0x90, 0]
    );
    assert_eq!(
        card.transmit(&control_request(&[0x8a, 4, 0x44, 0xfe, 0, 0xff])),
        [0x90, 0]
    );
    for fields in [
        &[0x89, 1, 0x81][..],
        &[0x89, 2, 0x81, 0xe1],
        &[0x8a, 1, 0x0f],
        &[0x89, 3, 0x81, 0x2a, 0xb1, 0x0a, 2, 0x0f, 0x23],
        &[0x8a, 2, 0x0f, 0x23, 0x86, 2, 0x81, 0x21],
        &[0x88, 1, 0x80, 0x89, 2, 0x81, 0x21],
    ] {
        assert_eq!(card.transmit(&control_request(fields)), [0x6a, 0x80]);
    }
    let mut unavailable = card_with_usim(|image, path| {
        image.contents_mut(path, 0x6f38).unwrap()[3] &= !0x20;
    });
    assert_eq!(
        unavailable.transmit(&control_request(&[0x8a, 2, 0x0f, 0x23])),
        [0x69, 0x85]
    );
}

#[test]
fn packet_call_control_requires_the_service_for_the_requested_session() {
    let operations: &[(u8, usize, &[u8])] = &[
        (0xd2, 54, &[0x0a, 0x41, 5, 3, 3, 0, 0, 0, 2, 1, 0x21]),
        (0xfc, 87, &[2, 1, 0xd0, 0x11]),
        (
            0x8c,
            128,
            &[4, 3, b'i', b'm', b's', 0x2e, 1, 1, 0xc1, 0xff, 0xff],
        ),
    ];
    for &(tag, service, _) in operations {
        let mut card = card_with_usim(|image, path| {
            let ust = image.contents_mut(path, 0x6f38).unwrap();
            for s in [30, 54, 87, 128] {
                ust[(s - 1) / 8] &= !(1 << ((s - 1) % 8));
            }
            ust[(service - 1) / 8] |= 1 << ((service - 1) % 8);
        });
        for &(other, _, message) in operations {
            let mut data = vec![other, message.len() as u8];
            data.extend(message);
            let expected = if other == tag {
                [0x90, 0]
            } else {
                [0x69, 0x85]
            };
            assert_eq!(card.transmit(&control_request(&data)), expected);
        }
        for fields in [
            &[tag, 0][..],
            &[tag, 1, 1, 6, 2, 0x81, 0x21],
            &[9, 2, 0x81, 0x21, tag, 1, 1],
        ] {
            assert_eq!(card.transmit(&control_request(fields)), [0x6a, 0x80]);
        }
    }
}

fn ims_request(uri: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut fields = vec![0xb1, uri.len() as u8];
    fields.extend_from_slice(uri);
    fields.extend_from_slice(extra);
    control_request(&fields)
}

#[test]
fn ims_call_control_and_media_type_use_independent_service_bits() {
    for (usim, isim, usim_media, isim_media) in [
        (false, false, true, true),
        (true, false, false, false),
        (true, false, true, false),
        (false, true, false, true),
        (true, false, false, true),
    ] {
        let mut card = card_with_usim(|image, path| {
            let ust = image.contents_mut(path, 0x6f38).unwrap();
            ust[0] &= !0x20;
            ust[3] &= !0x20; // ordinary call control is independent
            ust[11] = (ust[11] & !0x10) | (u8::from(usim) << 4);
            ust[12] = (ust[12] & !0x40) | (u8::from(usim_media) << 6);
            let aid = image
                .application_aids()
                .find(|id| id.starts_with(&[0xa0, 0, 0, 0, 0x87, 0x10, 4]))
                .unwrap();
            let path = image.adf(aid).unwrap().path.clone();
            let ist = image.contents_mut(&path, 0x6f07).unwrap();
            ist[1] = (ist[1] & !9) | u8::from(isim) | (u8::from(isim_media) << 3);
        });
        for extra in [&[][..], &[0x73, 0], &[0xfe, 1, 3]] {
            let expected =
                if (usim || isim) && (extra.first() != Some(&0xfe) || usim_media || isim_media) {
                    [0x90, 0]
                } else {
                    [0x69, 0x85]
                };
            assert_eq!(
                card.transmit(&ims_request(b"sip:name@host", extra)),
                expected
            );
        }
        for extra in [
            &[0xfe, 0][..],
            &[0x7e, 1, 4],
            &[0x73, 1, 0],
            &[6, 2, 0x91, 0x21],
        ] {
            assert_eq!(
                card.transmit(&ims_request(b"tel:+123", extra)),
                [0x6a, 0x80]
            );
        }
        assert_eq!(card.transmit(&ims_request(b"tel:", &[])), [0x6a, 0x80]);
    }
}

#[test]
fn ims_call_control_enforces_bdn_for_uri_and_telephone_destinations() {
    let mut card = card_with_usim(|image, path| {
        configure_bdn(image, path);
        let ust = image.contents_mut(path, 0x6f38).unwrap();
        ust[11] |= 0x10;
        ust[12] |= 4; // service 99 permits EF.BDNURI
        if image.entry(path, 0x6fee).is_none() {
            let index = image.content_id(path, 0x6f4b).unwrap();
            image.files[index].fid = 0x6fee; // linear fixed test records
        }
        let bytes = image.contents_mut(path, 0x6fee).unwrap();
        bytes.fill(0xff);
        bytes[..11].copy_from_slice(b"\x80\x07sip:A@hID");
    });
    for (uri, extra, expected) in [
        (&b"SIP:A@H"[..], &[][..], &[1, 0, 0x90, 0][..]),
        (b"sip:a@h", &[], &[0x90, 0]),
        (b"tel:+1-(23)", &[], &[1, 0, 0x90, 0]),
        (b"tel:+456", &[], &[0x90, 0]),
        (b"sip:a@h", &[0xf3, 0], &[1, 0, 0x90, 0]),
    ] {
        assert_eq!(card.transmit(&ims_request(uri, extra)), expected);
    }
}

#[test]
fn ussd_control_enforces_the_network_payload_limit_with_ber_long_lengths() {
    let mut card = card_with_usim(|image, path| {
        image.contents_mut(path, 0x6f38).unwrap()[3] |= 0x20;
    });
    for (size, expected) in [(160u8, [0x90, 0]), (161, [0x6a, 0x80])] {
        let mut apdu = vec![
            0x80,
            0xc2,
            0,
            0,
            size + 11,
            0xd4,
            0x81,
            size + 8,
            0x82,
            2,
            0x82,
            0x81,
            0x8a,
            0x81,
            size + 1,
            0x44,
        ];
        apdu.resize(apdu.len() + usize::from(size), 0xff);
        assert_eq!(card.transmit(&apdu), expected);
    }
}

fn configure_bdn(image: &mut vesta_profile::InstalledProfile, path: &[u8]) -> usize {
    let ust = image.contents_mut(path, 0x6f38).unwrap();
    ust[0] |= 0x20;
    ust[3] |= 0x20;
    image.contents_mut(path, 0x6f56).expect("EF.EST")[0] |= 2;
    let size = image.entry(path, 0x6f4d).expect("EF.BDN").descriptor[3] as usize;
    let bdn = image.contents_mut(path, 0x6f4d).unwrap();
    bdn.fill(0xff);
    let tail = &mut bdn[size - 15..size];
    tail[..4].copy_from_slice(&[3, 0x91, 0x21, 0xfd]);

    size
}

// TS.48 supplies EF.EXT2 with the same linear-fixed geometry as EF.EXT4.
fn test_ext4<'a>(image: &'a mut vesta_profile::InstalledProfile, path: &[u8]) -> &'a mut [u8] {
    let index = image.content_id(path, 0x6f4b).expect("EF.EXT2");
    image.contents_mut(path, 0x6f38).unwrap()[0] |= 0x40; // service 7
    let extension = &mut image.files[index];
    assert_eq!(&extension.descriptor[2..], [0, 13]);
    extension.fid = 0x6f55;
    image.contents_mut(path, 0x6f55).unwrap()
}

#[test]
fn call_control_follows_ext4_and_leaves_get_response_on_the_basic_channel() {
    let mut card = card_with_usim(|image, path| {
        let size = configure_bdn(image, path);
        image.contents_mut(path, 0x6f4d).unwrap()[size - 2] = 2;
        let ext = test_ext4(image, path);
        ext[13..16].copy_from_slice(&[2, 1, 0x54]);
        ext[25] = 1;
        ext[..3].copy_from_slice(&[2, 1, 0xf6]);
        ext[12] = 0xff;
    });
    let mut call = voice_call(&[0x91, 0x21, 0x43, 0x65]);
    call.pop();
    assert_eq!(card.transmit(&call), [0x61, 2]);
    assert_eq!(card.transmit(&[0, 0xc0, 0, 0, 2]), [1, 0, 0x90, 0]);
    assert_eq!(card.transmit(&voice_call(&[0x91, 0x21, 0xf3])), [0x90, 0]);
}

#[test]
fn usim_issuer_cmi_applies_to_voice_ss_and_ims_telephone_calls() {
    use vesta_card::{GsmDiallingNumber, Result};

    struct Issuer {
        iccid: [u8; 10],
        operations: Vec<bool>,
    }
    impl vesta_card::RspBackend for Issuer {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>> {
            unreachable!()
        }
    }

    impl vesta_card::SecurityDomainBackend for Issuer {}

    impl vesta_card::MessagingBackend for Issuer {}

    impl vesta_card::CsimBackend for Issuer {}

    impl vesta_card::NetworkBackend for Issuer {
        fn matches_usim_bdn(
            &mut self,
            iccid: &[u8; 10],
            aid: &[u8],
            method: u8,
            ss: bool,
            stored: GsmDiallingNumber<'_>,
            requested: GsmDiallingNumber<'_>,
        ) -> Result<bool> {
            assert_eq!(iccid, &self.iccid);
            assert_eq!(
                aid,
                &[0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89]
            );
            assert_eq!(method, 0);
            assert_eq!((stored.ton_npi, stored.digits), (0x91, &[1, 2, 13][..]));
            assert_eq!(
                (requested.ton_npi, requested.digits),
                (0x91, &[4, 5, 6][..])
            );
            self.operations.push(ss);
            Ok(!ss)
        }
    }

    impl vesta_card::CardBackend for Issuer {}
    let mut card = card_with_usim(|image, path| {
        let size = configure_bdn(image, path);
        image.contents_mut(path, 0x6f4d).unwrap()[size - 1] = 2;
        image.contents_mut(path, 0x6f38).unwrap()[11] |= 0x10;
        let cmi = [
            0x82, 4, 0x42, 0x21, 0, 2, 0x83, 2, 0x6f, 0x58, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 1, 0x90,
            0, 0x80, 1, 4, 0x88, 0,
        ];
        if image.entry(path, 0x6f58).is_none() {
            image
                .create_file(path, &cmi, 128, |_| false, |_, _| true)
                .unwrap();
        }
        let size = usize::from(image.entry(path, 0x6f58).unwrap().descriptor[3]);
        let records = image.contents_mut(path, 0x6f58).unwrap();
        records.fill(0xff);
        records[2 * size - 1] = 0;
    });
    let mut issuer = Issuer {
        iccid: card.active_profile().unwrap().wire_iccid(),
        operations: Vec::new(),
    };
    let call = voice_call(&[0x91, 0x54, 0xf6]);
    assert_eq!(card.transmit(&call), [0x69, 0x85]);
    assert_eq!(card.transmit_with(&call, &mut issuer), [1, 0, 0x90, 0]);
    let ss = control_request(&[0x89, 3, 0x91, 0x54, 0xf6]);
    assert_eq!(card.transmit_with(&ss, &mut issuer), [0x90, 0]);
    assert_eq!(
        card.transmit_with(&ims_request(b"tel:+456", &[]), &mut issuer),
        [1, 0, 0x90, 0]
    );
    assert_eq!(issuer.operations, [false, true, false]);
}

#[test]
fn pin2_updates_to_est_change_voice_and_ims_barring_after_reset() {
    let mut aid = Vec::new();
    let mut card = card_with_usim(|image, path| {
        configure_bdn(image, path);
        aid = image.directory(path).unwrap().application.clone();
        // The ISIM supplies IMS communication control, the USIM supplies BDN.
        let ust = image.contents_mut(path, 0x6f38).unwrap();
        ust[11] &= !0x10; // UST 93
        ust[12] &= !4; // UST 99 is unavailable alongside an ISIM.
        let isim = image
            .application_aids()
            .find(|a| a.starts_with(vesta_profile::ISIM_PREFIX))
            .unwrap();
        let isim_path = image.adf(isim).unwrap().path.clone();
        image.contents_mut(&isim_path, 0x6f07).unwrap()[1] |= 1;
    });
    let call = voice_call(&[0x91, 0x21, 0xf3]);
    let ims = ims_request(b"tel:+123", &[]);
    for flags in [7, 5, 7] {
        card.reset_port();
        select_usim(&mut card, &aid);
        let write = [0, 0xd6, 0x85, 0, 1, flags]; // SFI 5 addresses EF.EST.
        assert_eq!(card.transmit(&write), [0x69, 0x82]);
        assert_eq!(
            card.transmit(b"\x00\x20\x00\x81\x089999\xff\xff\xff\xff"),
            [0x90, 0]
        );
        assert_eq!(card.transmit(&write), [0x90, 0]);
        card.reset_port();
        select_usim(&mut card, &aid);
        assert_eq!(card.transmit(&[0, 0xb0, 0x85, 0, 1]), [flags, 0x90, 0]);
        let expected: &[u8] = if flags & 2 == 0 {
            &[0x90, 0]
        } else {
            &[1, 0, 0x90, 0]
        };
        assert_eq!(card.transmit(&call), expected);
        assert_eq!(card.transmit(&ims), expected);
    }
}

#[test]
fn call_control_checks_service_activation_and_issuer_configuration() {
    let call = voice_call(&[0x91, 0x21, 0xf3]);
    for (configuration, expected) in [
        (0, [0x69, 0x85]),
        (1, [0x90, 0]),
        (2, [0x90, 0]),
        (3, [0x69, 0x85]),
        (4, [0x69, 0x85]),
    ] {
        let mut card = card_with_usim(|image, path| {
            let size = configure_bdn(image, path);
            match configuration {
                0 => image.contents_mut(path, 0x6f38).unwrap()[3] &= !0x20,
                1 => image.contents_mut(path, 0x6f38).unwrap()[0] &= !0x20,
                2 => image.contents_mut(path, 0x6f56).unwrap()[0] &= !2,
                3 => image.contents_mut(path, 0x6f4d).unwrap()[size - 1] = 1,
                4 => {
                    image.contents_mut(path, 0x6f4d).unwrap()[size - 2] = 1;
                    let ext = test_ext4(image, path);
                    ext[..3].copy_from_slice(&[2, 1, 0x43]);
                    ext[12] = 1;
                }
                _ => unreachable!(),
            }
        });
        assert_eq!(card.transmit(&call), expected);
    }
}

fn sms_control(fields: &[u8]) -> Vec<u8> {
    let mut command = envelope(fields);
    command[5] = 0xd5;
    command
}

#[test]
fn mo_sms_control_uses_ust_and_checks_both_destinations() {
    let mut card = card_with_usim(|image, path| {
        image.contents_mut(path, 0x6f38).unwrap()[3] |= 0x40;
    });
    let addresses = [0x86, 2, 0x91, 0x21, 0x86, 3, 0x81, 0x43, 0xf5];
    let mut fields = addresses.to_vec();
    fields.extend([0x13, 7, 0x00, 0xf1, 0x10, 0, 1, 0, 2]);
    assert_eq!(card.transmit(&sms_control(&fields)), [0x90, 0]);
    assert_eq!(card.transmit(&sms_control(&addresses[..4])), [0x6a, 0x80]);
    for (cell, tag, width) in [(9, 0xd6, 5), (11, 0x57, 6)] {
        let mut satellite = addresses.to_vec();
        satellite.extend([0x93, cell + 2 + width * 12]);
        satellite.extend(vec![0; usize::from(cell)]);
        satellite.extend([tag, width * 12]);
        satellite.extend(vec![0; usize::from(width) * 12]);
        assert_eq!(card.transmit(&sms_control(&satellite)), [0x90, 0]);
        satellite.pop();
        satellite[addresses.len() + 1] -= 1;
        assert_eq!(card.transmit(&sms_control(&satellite)), [0x6a, 0x80]);
    }
    fields[8] = 0x0f;
    assert_eq!(card.transmit(&sms_control(&fields)), [0x6a, 0x80]);
    let mut invalid = sms_control(&addresses);
    invalid[9] = 0x83;
    assert_eq!(card.transmit(&invalid), [0x6a, 0x80]);
    let mut fields = addresses.to_vec();
    fields.extend([0x78, 0]);
    assert_eq!(card.transmit(&sms_control(&fields)), [0x90, 0]);
    fields[9] |= 0x80;
    assert_eq!(card.transmit(&sms_control(&fields)), [0x6a, 0x80]);
    let mut disabled = card_with_usim(|image, path| {
        image.contents_mut(path, 0x6f38).unwrap()[3] &= !0x40;
    });
    assert_eq!(disabled.transmit(&sms_control(&addresses)), [0x69, 0x85]);
}

#[test]
fn mo_sms_control_accepts_uri_addresses_declared_by_the_profile() {
    let mut fields = vec![0xb1, 0x0b];
    fields.extend(b"sip:sc@test");
    fields.extend([0xb1, 8]);
    fields.extend(b"tel:+123");
    let mut card = card_with_usim(|image, path| {
        let ust = image.contents_mut(path, 0x6f38).unwrap();
        ust[3] |= 0x40;
        ust[13] |= 1;
    });
    assert_eq!(card.transmit(&sms_control(&fields)), [0x90, 0]);
    fields[17] = b' ';
    assert_eq!(card.transmit(&sms_control(&fields)), [0x6a, 0x80]);
}

#[test]
fn mo_sms_uri_capability_can_come_from_isim() {
    let request = sms_control(b"\xb1\x07tel:123\x86\x02\x91\x21");
    for allowed in [false, true] {
        let mut card = card_with_usim(|image, path| {
            let ust = image.contents_mut(path, 0x6f38).unwrap();
            ust[3] |= 0x40;
            ust[13] &= !1;
            let isim = image
                .application_aids()
                .find(|id| id.starts_with(&[0xa0, 0, 0, 0, 0x87, 0x10, 4]))
                .unwrap();
            let path = image.adf(isim).unwrap().path.clone();
            let ist = image.contents_mut(&path, 0x6f07).unwrap();
            ist[1] = (ist[1] & !0x20) | (u8::from(allowed) << 5);
        });
        assert_eq!(
            card.transmit(&request),
            if allowed { [0x90, 0] } else { [0x69, 0x85] }
        );
    }
}

#[derive(Default)]
struct BroadcastReceiver {
    deliveries: Vec<([u8; 10], Vec<u8>, [u8; 88])>,
    busy: bool,
}

impl vesta_card::RspBackend for BroadcastReceiver {
    fn exchange(&mut self, _: &[u8]) -> vesta_card::Result<Vec<u8>> {
        unreachable!()
    }
}

impl vesta_card::SecurityDomainBackend for BroadcastReceiver {}

impl vesta_card::MessagingBackend for BroadcastReceiver {
    fn deliver_cell_broadcast(
        &mut self,
        iccid: &[u8; 10],
        aid: &[u8],
        page: &[u8; 88],
    ) -> vesta_card::Result<()> {
        if self.busy {
            return Err(vesta_card::Sw(0x9300));
        }
        self.deliveries.push((*iccid, aid.to_vec(), *page));
        Ok(())
    }
}

impl vesta_card::CsimBackend for BroadcastReceiver {}

impl vesta_card::NetworkBackend for BroadcastReceiver {}

impl vesta_card::CardBackend for BroadcastReceiver {}

#[test]
fn cell_broadcast_validates_the_entire_envelope_before_delivery() {
    let mut card = card_with_usim(|_, _| {});
    let mut receiver = BroadcastReceiver::default();
    let mut apdu = vec![
        0x80, 0xc2, 0, 0, 96, 0xd2, 94, 0x82, 2, 0x83, 0x81, 0x8c, 88,
    ];
    apdu.extend(0..88);
    // TS 31.102 §4.2.8 assigns SPN to service 19 and SMS-CB download to 29.
    for spn in [false, true] {
        for download in [false, true] {
            let mut configured = card_with_usim(|image, path| {
                let ust = image.contents_mut(path, 0x6f38).unwrap();
                ust[2] = (ust[2] & !0x04) | (u8::from(spn) << 2);
                ust[3] = (ust[3] & !0x10) | (u8::from(download) << 4);
            });
            let mut sink = BroadcastReceiver::default();
            assert_eq!(
                configured.transmit_with(&apdu, &mut sink),
                if download { [0x90, 0] } else { [0x69, 0x85] }
            );
            assert_eq!(sink.deliveries.len(), usize::from(download));
        }
    }
    for (offset, invalid) in [(9, 0x82), (10, 0x83), (11, 0x8b), (12, 87)] {
        let mut bad = apdu.clone();
        bad[offset] = invalid;
        assert_eq!(card.transmit_with(&bad, &mut receiver), [0x6a, 0x80]);
    }
    apdu[4] += 2;
    apdu[6] += 2;
    apdu.extend([0xfe, 0]);
    assert_eq!(card.transmit_with(&apdu, &mut receiver), [0x6a, 0x80]);
    assert!(receiver.deliveries.is_empty());

    let tag = apdu.len() - 2;
    apdu[tag] &= 0x7f;
    receiver.busy = true;
    assert_eq!(card.transmit_with(&apdu, &mut receiver), [0x93, 0]);
    assert!(receiver.deliveries.is_empty());
    receiver.busy = false;
    assert_eq!(card.transmit_with(&apdu, &mut receiver), [0x90, 0]);
    assert_eq!(receiver.deliveries.len(), 1);
    let (iccid, aid, page) = &receiver.deliveries[0];
    assert_eq!(iccid, &card.profiles()[0].wire_iccid());
    assert_eq!(
        aid,
        &[0xa0, 0, 0, 0, 0x87, 0x10, 2, 0xff, 0x49, 0xff, 5, 0x89]
    );
    assert_eq!(page, &core::array::from_fn(|i| i as u8));
}

#[test]
fn native_sim_sms_envelopes_follow_their_sst_service_pairs() {
    #[derive(Default)]
    struct Receiver {
        sms: Vec<Vec<u8>>,
        broadcasts: Vec<Vec<u8>>,
    }

    impl vesta_card::RspBackend for Receiver {
        fn exchange(&mut self, _: &[u8]) -> vesta_card::Result<Vec<u8>> {
            unreachable!()
        }
    }

    impl vesta_card::SecurityDomainBackend for Receiver {}

    impl vesta_card::MessagingBackend for Receiver {
        fn receive_sms_envelope(
            &mut self,
            _: &[u8; 10],
            aid: &[u8],
            _: vesta_card::SmsPpDownload<'_>,
            _: Option<vesta_card::SmsPpReceiver<'_>>,
        ) -> vesta_card::Result<vesta_card::SmsPpOutcome> {
            self.sms.push(aid.to_vec());
            Ok(vesta_card::SmsPpOutcome::Reply(Vec::new()))
        }

        fn deliver_cell_broadcast(
            &mut self,
            _: &[u8; 10],
            aid: &[u8],
            _: &[u8; 88],
        ) -> vesta_card::Result<()> {
            self.broadcasts.push(aid.to_vec());
            Ok(())
        }
    }

    impl vesta_card::CsimBackend for Receiver {}

    impl vesta_card::NetworkBackend for Receiver {}

    impl vesta_card::CardBackend for Receiver {}

    let sms = [
        0xa0, 0xc2, 0, 0, 23, 0xd1, 21, 0x82, 2, 0x83, 0x81, 0x8b, 15, 0, 2, 0x91, 0x21, 0x7f,
        0xf6, 0x62, 0x21, 0x91, 0, 0, 0, 0, 1, 0,
    ];
    let mut cb = vec![
        0xa0, 0xc2, 0, 0, 96, 0xd2, 94, 0x82, 2, 0x83, 0x81, 0x8c, 88,
    ];
    cb.resize(101, 0);
    let addresses = [0x86, 2, 0x91, 0x21, 0x86, 2, 0x81, 0x43];
    let mut fields = addresses.to_vec();
    fields.extend([0x93, 7, 0, 0xf1, 0x10, 0, 1, 0, 2]);
    let mut outgoing = sms_control(&fields);
    outgoing[0] = 0xa0;
    for sst in [
        None,
        Some(0x05),
        Some(0x0a),
        Some(0x03),
        Some(0x0c),
        Some(0x0f),
    ] {
        let mut card = card_with_usim(|image, usim| {
            image.contents_mut(usim, 0x6f38).unwrap()[3] |= 0x58;
            let df = [
                0x82, 2, 0x78, 0x21, 0x83, 2, 0x7f, 0x20, 0x8a, 1, 5, 0xab, 5, 0x80, 1, 0x20, 0x90,
                0, 0x81, 2, 0, 0, 0xc6, 6, 0x90, 1, 0, 0x83, 1, 1,
            ];
            image
                .create_file(&[], &df, 128, |_| false, |_, _| true)
                .unwrap();
            if let Some(bits) = sst {
                let ef = [
                    0x82, 2, 0x41, 0x21, 0x83, 2, 0x6f, 0x38, 0x8a, 1, 5, 0x8b, 3, 0x2f, 6, 1,
                    0x80, 1, 10,
                ];
                image
                    .create_file(&[0x7f, 0x20], &ef, 128, |_| false, |_, _| true)
                    .unwrap();
                let table = image.contents_mut(&[0x7f, 0x20], 0x6f38).unwrap();
                table[6] = bits;
                table[9] = bits & 3;
            }
        });
        let mut receiver = Receiver::default();
        let mo_enabled = sst.unwrap_or(0) & 3 == 3;
        assert_eq!(
            card.transmit(&outgoing),
            if mo_enabled { [0x90, 0] } else { [0x6f, 0] }
        );
        if mo_enabled {
            let mut missing_location = sms_control(&addresses);
            missing_location[0] = 0xa0;
            assert_eq!(card.transmit(&missing_location), [0x6f, 0]);
        }
        for (apdu, mask) in [(sms.as_slice(), 0x0c), (cb.as_slice(), 0x03)] {
            let enabled = sst.unwrap_or(0) & mask == mask;
            assert_eq!(
                card.transmit_with(apdu, &mut receiver),
                if enabled { [0x90, 0] } else { [0x6f, 0] }
            );
            let recipients = if mask == 0x0c {
                &receiver.sms
            } else {
                &receiver.broadcasts
            };
            assert_eq!(recipients.len(), usize::from(enabled));
            assert!(recipients.iter().all(Vec::is_empty));
        }
    }
}

#[test]
fn csim_sms_acknowledgements_follow_each_envelope_and_transport() {
    use vesta_card::{ApduTransport, CdmaSmsDownload, Result, Sw};
    use vesta_profile::PostedEnvelope;

    struct Receiver(Option<Result<PostedEnvelope>>);

    impl vesta_card::RspBackend for Receiver {
        fn exchange(&mut self, _: &[u8]) -> Result<Vec<u8>> {
            unreachable!()
        }
    }

    impl vesta_card::SecurityDomainBackend for Receiver {}

    impl vesta_card::MessagingBackend for Receiver {
        fn receive_cdma_sms(
            &mut self,
            _: &[u8; 10],
            _: &[u8],
            _: CdmaSmsDownload,
            _: &[u8],
        ) -> Result<PostedEnvelope> {
            self.0.take().unwrap()
        }
    }

    impl vesta_card::CsimBackend for Receiver {}

    impl vesta_card::NetworkBackend for Receiver {}

    impl vesta_card::CardBackend for Receiver {}

    const CSIM: &[u8] = &[0xa0, 0, 0, 3, 0x43, 0x10, 2];
    let mut card = card_with_usim(|image, _| {
        let aid = image
            .application_aids()
            .find(|aid| aid.starts_with(CSIM))
            .unwrap();
        let path = image.adf(aid).unwrap().path.clone();
        image.contents_mut(&path, 0x6f32).unwrap()[1] |= 0x0c;
    });
    let mut select = vec![0, 0xa4, 4, 13, CSIM.len() as u8];
    select.extend(CSIM);
    assert_eq!(card.transmit(&select), [0x90, 0]);

    let pp = b"\x80\xc2\0\0\x18\xd1\x16\x82\x02\x83\x81\xc8\x10\x00\x00\x02\x10\x07\x02\x02\x00\x00\x08\x05\x00\x03\x50\x00\x00";
    let cb = b"\x80\xc2\0\0\x18\xd2\x16\x82\x02\x83\x81\xc8\x10\x01\x01\x02\x00\x20\x08\x09\x00\x03\x10\x00\x00\x01\x02\x00\x00";
    let deliver = |card: &mut Card, apdu: &[u8], reply| {
        let mut receiver = Receiver(Some(reply));
        let result = card.transmit_with(apdu, &mut receiver);
        assert!(
            receiver.0.is_none(),
            "ENVELOPE returned {result:02x?} before delivery"
        );
        result
    };
    let ack = |success, len| {
        Ok(PostedEnvelope {
            data: vec![0x5a; len],
            success,
        })
    };

    // T=0 delivers the warning on the command, then the acknowledgement on GET RESPONSE.
    for (success, status) in [(true, [0x61, 128]), (false, [0x62, 0])] {
        assert_eq!(deliver(&mut card, pp, ack(success, 128)), status);
        let mut expected = vec![0x5a; 128];
        expected.extend([0x90, 0]);
        assert_eq!(card.transmit(&[0x80, 0xc0, 0, 0, 128]), expected);
    }
    card.set_transport(ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    let mut pp_le = pp.to_vec();
    pp_le.push(0);
    assert_eq!(deliver(&mut card, &pp_le, ack(false, 1)), [0x5a, 0x62, 0]);
    assert_eq!(deliver(&mut card, &pp_le, ack(true, 129)), [0x6a, 0x80]);
    assert_eq!(deliver(&mut card, &pp_le, Err(Sw(0x9300))), [0x93, 0]);
    assert_eq!(deliver(&mut card, cb, ack(false, 0)), [0x62, 0]);
    assert_eq!(deliver(&mut card, cb, ack(true, 1)), [0x6a, 0x80]);
}

mod cat_tp_terminal {
    use super::Card;

    pub(super) fn fetch(card: &mut Card, kind: u8) -> Vec<u8> {
        let response = card.transmit(&[0x80, 0x12, 0, 0, 0]);
        assert!(response.ends_with(&[0x90, 0]), "{response:x?}");
        assert_eq!(response[5], kind);
        response[..response.len() - 2].to_vec()
    }

    pub(super) fn respond(card: &mut Card, command: &[u8], extra: &[u8]) -> Vec<u8> {
        let mut body = command[2..7].to_vec();
        body.extend([0x82, 2, 0x82, 0x81, 0x83, 1, 0]);
        body.extend(extra);
        let mut apdu = vec![0x80, 0x14, 0, 0, body.len() as u8];
        apdu.extend(body);
        let result = card.transmit(&apdu);
        assert!(
            matches!(result.as_slice(), [0x90, 0] | [0x91, _]),
            "{result:x?}"
        );
        result
    }

    pub(super) fn inject(card: &mut Card, data: &[u8], fragment: usize) {
        let event = [
            0x80,
            0xc2,
            0,
            0,
            16,
            0xd6,
            14,
            0x99,
            1,
            9,
            0x82,
            2,
            0x82,
            0x81,
            0xb8,
            2,
            0x83,
            0,
            0xb7,
            1,
            data.len() as u8,
        ];
        assert_eq!(card.transmit(&event)[0], 0x91);
        let chunks = data.chunks(fragment);
        let mut remaining = data.len();
        for part in chunks {
            let command = fetch(card, 0x42);
            assert_eq!(&command[11..], &[0xb7, 1, remaining as u8]);
            remaining -= part.len();
            let mut fields = vec![0xb6, part.len() as u8];
            fields.extend(part);
            fields.extend([0xb7, 2, remaining as u8, 0xcc]);
            respond(card, &command, &fields);
        }
    }
}

#[test]
fn cat_tp_client_exchanges_application_data_over_a_terminal_udp_channel() {
    use core::net::{IpAddr, Ipv4Addr};
    use vesta_card::CatTpEndpoint;

    use cat_tp_terminal::{fetch, inject, respond};

    let mut card = card_with_usim(|_, _| {});
    use std::sync::atomic::{AtomicU64, Ordering};
    static MICROS: AtomicU64 = AtomicU64::new(0);
    card.set_clock(|| MICROS.load(Ordering::Relaxed));
    let mut profile = [0u8; 17];
    profile[4] = 1;
    profile[5] = 0x0c;
    profile[11] = 0x0f;
    profile[12] = 0x20;
    profile[16] = 2;
    let mut apdu = vec![0x80, 0x10, 0, 0, 17];
    apdu.extend(profile);
    assert_eq!(card.transmit(&apdu), [0x90, 0]);
    let endpoint = CatTpEndpoint {
        address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8)),
        udp_port: 7000,
        local_cat_tp_port: 1,
        remote_cat_tp_port: 2,
    };
    let mut no_channels = apdu.clone();
    no_channels[5 + 12] &= 0x1f;
    assert_eq!(card.transmit(&no_channels), [0x90, 0]);
    assert!(card.open_cat_tp(endpoint, &[], 3, 2).is_err());
    assert_eq!(card.transmit(&apdu), [0x90, 0]);
    let dynamic = CatTpEndpoint {
        local_cat_tp_port: 0,
        ..endpoint
    };
    assert!(card.listen_cat_tp(dynamic, &[], 0, 2).is_err());
    card.open_cat_tp(dynamic, &[], u16::MAX, 2).unwrap();
    let list = fetch(&mut card, 5);
    respond(&mut card, &list, &[]);
    let channel = fetch(&mut card, 0x40);
    respond(
        &mut card,
        &channel,
        &[0xb8, 2, 0x83, 0, 0xb5, 1, 3, 0xb9, 2, 0, 128],
    );
    let syn = fetch(&mut card, 0x43);
    let local = u16::from_be_bytes([syn[17], syn[18]]);
    assert!(local >= 1024);
    assert_eq!(&syn[19..21], &endpoint.remote_cat_tp_port.to_be_bytes());
    card.reset_port();
    assert_eq!(card.transmit(&apdu), [0x90, 0]);
    // A malformed response ends the first proactive transaction. A fresh
    // application request must be able to negotiate the event list again.
    card.open_cat_tp(endpoint, &[], 3, 2).unwrap();
    fetch(&mut card, 5);
    assert_eq!(card.transmit(&[0x80, 0x14, 0, 0, 2, 0x83, 0]), [0x6a, 0x80]);
    // Reset the logical port while its terminal still holds OPEN CHANNEL.
    // The fresh session can negotiate the event list and open the bearer again.
    card.open_cat_tp(endpoint, &[], 3, 2).unwrap();
    let list = fetch(&mut card, 5);
    respond(&mut card, &list, &[]);
    fetch(&mut card, 0x40);
    card.reset_port();
    assert_eq!(card.transmit(&apdu), [0x90, 0]);
    let old_response = [
        0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x40, 1, 0x82, 2, 0x82, 0x81, 0x83, 1, 0x20,
    ];
    assert_eq!(card.transmit(&old_response), [0x69, 0x85]);
    card.open_cat_tp(endpoint, &[], 4, 2).unwrap();
    let list = fetch(&mut card, 5);
    assert_eq!(&list[11..], &[0x99, 2, 9, 10]);
    respond(&mut card, &list, &[]);
    let open = fetch(&mut card, 0x40);
    assert!(open.ends_with(&[0xbc, 3, 1, 0x1b, 0x58, 0xbe, 5, 0x21, 192, 0, 2, 8]));
    respond(
        &mut card,
        &open,
        &[0xb8, 3, 0x83, 0, 0xaa, 0xb5, 1, 3, 0xb9, 3, 0, 128, 0xbb],
    );
    let syn = fetch(&mut card, 0x43);
    assert_eq!(&syn[9..14], &[0x81, 0x23, 0xb6, 23, 0x80]);
    // The terminal spends longer than one RTO sending the datagram. The peer
    // still gets its full timeout after the successful TERMINAL RESPONSE.
    MICROS.store(4_000_000, Ordering::Relaxed);
    assert_eq!(respond(&mut card, &syn, &[0xb7, 2, 128, 0xcc]), [0x90, 0]);
    assert_eq!(card.cat_tp_connection_info(), None);
    // Peer SYN/ACK and data encoded by the independent pySim CAT-TP codec.
    inject(
        &mut card,
        &[
            0xc0, 0, 0, 23, 0, 2, 0, 1, 0, 0, 0, 99, 0, 4, 0, 1, 0x3e, 0xf1, 0, 100, 0, 40, 0,
        ],
        14,
    );
    let info = card.cat_tp_connection_info().unwrap();
    assert_eq!((info.max_send_sdu, info.max_receive_sdu), (40, 4096));
    assert_eq!(info.pending_sdu_len, None);
    let ack = fetch(&mut card, 0x43);
    assert_eq!(&ack[11..14], &[0xb6, 18, 0x40]);
    respond(&mut card, &ack, &[0xb7, 1, 128]);
    card.send_cat_tp(b"ping").unwrap();
    let data = fetch(&mut card, 0x43);
    assert!(data.ends_with(b"ping"));
    respond(&mut card, &data, &[0xb7, 1, 128]);
    inject(
        &mut card,
        &[
            0x40, 0, 0, 18, 0, 2, 0, 1, 0, 4, 0, 100, 0, 5, 0, 1, 0xe0, 0xa5, 0x70, 0x6f, 0x6e,
            0x67,
        ],
        32,
    );
    assert_eq!(
        card.cat_tp_connection_info().unwrap().pending_sdu_len,
        Some(4)
    );
    assert_eq!(card.take_cat_tp_sdu().as_deref(), Some(b"pong".as_slice()));
    assert_eq!(card.cat_tp_connection_info().unwrap().pending_sdu_len, None);
    card.close_cat_tp().unwrap();
    assert_eq!(card.cat_tp_connection_info(), None);
    let ack = fetch(&mut card, 0x43);
    respond(&mut card, &ack, &[0xb7, 1, 128]);
    let rst = fetch(&mut card, 0x43);
    assert_eq!(rst[13], 0x50);
    respond(&mut card, &rst, &[0xb7, 1, 128]);
    MICROS.store(6_000_000, Ordering::Relaxed);
    assert_eq!(card.transmit(&[0x80, 0xf2, 0, 0x0c, 0])[0], 0x91);
    let close = fetch(&mut card, 0x41);
    assert_eq!(&close[9..], &[0x81, 0x23]);
    let refused = [
        0x80, 0x14, 0, 0, 13, 0x81, 3, 1, 0x41, 0, 0x82, 2, 0x82, 0x81, 0x83, 2, 0x3a, 0,
    ];
    assert_eq!(card.transmit(&refused), [0x90, 0]);
    let link_down = [
        0x80, 0xc2, 0, 0, 13, 0xd6, 11, 0x99, 1, 10, 0x82, 2, 0x82, 0x81, 0xb8, 2, 3, 5,
    ];
    assert_eq!(card.transmit(&link_down), [0x90, 0]);
    assert!(card.open_cat_tp(endpoint, &[], 5, 2).is_err());
    assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 0]), [0x69, 0x85]);
    card.close_cat_tp().unwrap();
    assert_eq!(fetch(&mut card, 0x41), close);
    respond(&mut card, &close, &[]);
    let list = fetch(&mut card, 5);
    assert!(list.ends_with(&[0x99, 0]));
    respond(&mut card, &list, &[]);
    card.power_off();
    assert!(!card.cat_tp_is_open());
    assert!(card.take_cat_tp_sdu().is_none());
}

#[test]
fn launches_registered_udp_tcp_and_direct_applications_and_closes_the_channel() {
    use vesta_card::{Sw, TerminalLaunchResult};
    fn fetch(card: &mut Card, kind: u8, qualifier: u8, device: u8) -> (Vec<u8>, Vec<u8>) {
        let raw = card.transmit(&[0x80, 0x12, 0, 0, 0]);
        assert_eq!(raw.last_chunk(), Some(&[0x90, 0]));
        let offset = if raw[1] == 0x81 { 3 } else { 2 };
        let body = &raw[offset..raw.len() - 2];
        assert_eq!(&body[3..9], &[kind, qualifier, 0x82, 2, 0x81, device]);
        (body[..5].to_vec(), body[9..].to_vec())
    }
    fn reply(card: &mut Card, details: &[u8], code: &[u8], extra: &[u8]) -> Vec<u8> {
        let mut body = details.to_vec();
        body.extend([0x82, 2, 0x82, 0x81, 0x83, code.len() as u8]);
        body.extend(code);
        body.extend(extra);
        let mut apdu = vec![0x80, 0x14, 0, 0, body.len() as u8];
        apdu.extend(body);
        card.transmit(&apdu)
    }

    for (transport, mode) in [(4, 0x10), (5, 8), (6, 0x20)] {
        let mut card = terminal_card(true, true);
        let registry = [0xfa, 5, transport, 0x12, 0x34, 4, 6, 0x70, 0];
        assert_eq!(card.transmit(&envelope(&registry)), [0x90, 0]);
        let mut tp = vec![0x80, 0x10, 0, 0, 32];
        tp.resize(37, 0);
        tp[5 + 12] = 0x20;
        tp[5 + 11] = 0x0b;
        tp[5 + 16] = mode;
        assert_eq!(card.transmit(&tp), [0x90, 0]);
        assert_eq!(
            card.launch_terminal_application(transport, 0x1234, &[1]),
            Err(Sw::CONDITIONS)
        );
        if transport == 6 {
            assert_eq!(
                card.launch_terminal_application(transport, 0x1234, &[]),
                Err(Sw::CONDITIONS)
            );
        }
        tp[5 + 31] = 0x18;
        assert_eq!(card.transmit(&tp), [0x90, 0]);
        assert_eq!(
            card.launch_terminal_application(transport, 0x4321, &[]),
            Err(Sw::NOT_FOUND)
        );
        let status = if transport == 4 { 3 } else { 0x83 };
        for size in [0, 240, 241, 254 * 240] {
            let params: Vec<_> = (0..size).map(|i| i as u8).collect();
            let [hi, lo] = (size.max(1) as u16).to_be_bytes();
            let following = u8::from(size != 0);
            card.launch_terminal_application(transport, 0x1234, &params)
                .unwrap();
            let (cmd, fields) = fetch(&mut card, 0x40, following, 0x82);
            assert_eq!(fields, [0xb9, 2, hi, lo, 0xbc, 3, transport, 0x12, 0x34]);
            assert_eq!(
                reply(
                    &mut card,
                    &cmd,
                    &[0],
                    &[0xb8, 3, status, 0, 0xaa, 0xb9, 3, hi, lo, 0xbb]
                )[0],
                0x91
            );
            for (index, part) in params.chunks(240).enumerate() {
                let last = (index + 1) * 240 >= size;
                let (cmd, fields) = fetch(&mut card, 0x43, u8::from(last), 0x23);
                assert_eq!(cmd[2], ((index + 1) % 254 + 1) as u8);
                let header = if part.len() <= 127 {
                    vec![0xb6, part.len() as u8]
                } else {
                    vec![0xb6, 0x81, part.len() as u8]
                };
                assert_eq!(fields, [header.as_slice(), part].concat());
                let space = size.saturating_sub((index + 1) * 240).min(255) as u8;
                assert_eq!(
                    reply(&mut card, &cmd, &[0], &[0xb7, 2, space, 0xcc])[0],
                    0x91
                );
            }
            let (close, _) = fetch(&mut card, 0x41, 0, 0x23);
            assert_eq!(reply(&mut card, &close, &[0], &[]), [0x90, 0]);
            assert_eq!(
                card.take_terminal_launch_result(),
                Some(TerminalLaunchResult {
                    launch: Ok(vec![0]),
                    close: Some(Ok(vec![0]))
                })
            );
            assert!(card.take_terminal_launch_result().is_none());
        }
        card.launch_terminal_application(transport, 0x1234, &[7, 8])
            .unwrap();
        let (open, _) = fetch(&mut card, 0x40, 1, 0x82);
        assert_eq!(
            reply(&mut card, &open, &[0], &[0xb8, 2, status, 0, 0xb9, 2, 0, 1])[0],
            0x91
        );
        let (close, _) = fetch(&mut card, 0x41, 0, 0x23);
        assert_eq!(reply(&mut card, &close, &[0], &[]), [0x90, 0]);
        assert_eq!(
            card.take_terminal_launch_result().unwrap().launch,
            Err(Sw::LENGTH)
        );
        card.launch_terminal_application(transport, 0x1234, &[4])
            .unwrap();
        let (open, _) = fetch(&mut card, 0x40, 1, 0x82);
        assert_eq!(
            reply(&mut card, &open, &[0], &[0xb8, 2, status, 0, 0xb9, 2, 0, 1])[0],
            0x91
        );
        let (send, _) = fetch(&mut card, 0x43, 1, 0x23);
        assert_eq!(reply(&mut card, &send, &[0x3a, 0x12], &[])[0], 0x91);
        let (close, _) = fetch(&mut card, 0x41, 0, 0x23);
        assert_eq!(reply(&mut card, &close, &[0x3a, 3], &[]), [0x90, 0]);
        assert_eq!(
            card.take_terminal_launch_result(),
            Some(TerminalLaunchResult {
                launch: Ok(vec![0x3a, 0x12]),
                close: Some(Ok(vec![0x3a, 3])),
            })
        );
        assert_eq!(
            card.launch_terminal_application(transport, 0x1234, &[]),
            Err(Sw::CONDITIONS)
        );
        card.retry_terminal_application_close().unwrap();
        let (close, _) = fetch(&mut card, 0x41, 0, 0x23);
        assert_eq!(reply(&mut card, &close, &[0], &[]), [0x90, 0]);
        assert_eq!(
            card.take_terminal_launch_result(),
            Some(TerminalLaunchResult {
                launch: Ok(vec![0x3a, 0x12]),
                close: Some(Ok(vec![0])),
            })
        );
        assert_eq!(card.retry_terminal_application_close(), Err(Sw::CONDITIONS));
        tp[5 + 12] = 0;
        assert_eq!(card.transmit(&tp), [0x90, 0]);
        assert_eq!(
            card.launch_terminal_application(transport, 0x1234, &[]),
            Err(Sw::CONDITIONS)
        );
        tp[5 + 12] = 0x20;
        assert_eq!(card.transmit(&tp), [0x90, 0]);
        card.launch_terminal_application(transport, 0x1234, &[])
            .unwrap();
        let (open, _) = fetch(&mut card, 0x40, 0, 0x82);
        assert_eq!(reply(&mut card, &open, &[0x3a, 0x10], &[]), [0x90, 0]);
        assert_eq!(
            card.take_terminal_launch_result(),
            Some(TerminalLaunchResult {
                launch: Ok(vec![0x3a, 0x10]),
                close: None
            })
        );
    }
}

#[test]
fn suspended_cat_tp_script_is_exclusive_and_lost_with_its_association() {
    use cat_tp_terminal::{fetch, inject, respond};

    let mut card = card_with_usim(|_, _| {});
    card.set_clock(|| 0);
    let mut profile = [0; 17];
    profile[2] = 1;
    profile[4] = 1;
    profile[5] = 12;
    profile[11] = 15;
    profile[12] = 32;
    profile[16] = 2;
    let tp = [&[0x80, 0x10, 0, 0, 17][..], &profile].concat();
    assert_eq!(card.transmit(&tp), [0x90, 0]);
    let tar = [0xb0, 1, 0x20];
    let route = [0xbc, 3, 1, 0x12, 0x34, 0xbe, 5, 0x21, 192, 0, 2, 1];
    let done = || -> vesta_card::PushReceipt { Box::new(|_, _| Ok(())) };
    card.start_rfm_push(tar, 1, &route, [0; 4], done()).unwrap();
    let list = fetch(&mut card, 5);
    respond(&mut card, &list, &[]);
    let open = fetch(&mut card, 0x40);
    respond(
        &mut card,
        &open,
        &[0xb8, 2, 0x83, 0, 0xb5, 1, 3, 0xb9, 2, 0, 128],
    );
    card.start_rfm_push(tar, 2, &[0xbc, 3, 0, 4, 1], [0, 0, 0, 4], done())
        .unwrap();
    let syn = fetch(&mut card, 0x43);
    respond(&mut card, &syn, &[0xb7, 1, 128]);
    // A pySim SYN/ACK to port 1024 with initial sequence 99 and ACK 4.
    inject(
        &mut card,
        &[
            0xc0, 0, 0, 23, 4, 1, 4, 0, 0, 0, 0, 99, 0, 4, 0, 1, 0x36, 0xcb, 0, 100, 0, 80, 0,
        ],
        128,
    );
    let ack = fetch(&mut card, 0x43);
    respond(&mut card, &ack, &[0xb7, 1, 128]);
    assert!(card.cat_tp_is_open());

    let display = [
        0xaa, 15, 0x81, 13, 0x81, 3, 7, 0x21, 0, 0x82, 2, 0x81, 2, 0x8d, 2, 4, 65,
    ];
    let script = [0xaa, 6, 0x81, 1, 0x81, 0x81, 1, 0x82];
    card.execute_ota_script(tar, &display, 32).unwrap();
    assert!(card
        .suspend_cat_tp_rfm(tar, &script, |_| panic!("closed association resumed"))
        .unwrap());
    assert!(!card
        .suspend_cat_tp_rfm(tar, &script, |_| unreachable!())
        .unwrap());
    assert_eq!(card.send_cat_tp(b"other"), Err(vesta_card::Sw::CONDITIONS));
    let command = fetch(&mut card, 0x21);
    // The terminal reports that channel 3 lost its link while DISPLAY TEXT is outstanding.
    let status = [
        0x80, 0xc2, 0, 0, 13, 0xd6, 11, 0x99, 1, 10, 0x82, 2, 0x82, 0x81, 0xb8, 2, 3, 0,
    ];
    assert!(card.transmit(&status).ends_with(&[0x90, 0]));
    respond(&mut card, &command, &[]);
    let close = fetch(&mut card, 0x41);
    respond(&mut card, &close, &[]);
    assert!(!card.cat_tp_is_open());
    assert!(card.execute_ota_script(tar, &script, 32).is_ok());
}

#[test]
fn ecat_launch_tracks_each_client_through_send_close_retry_and_session_end() {
    use vesta_card::{Sw, TerminalLaunchResult};

    fn register(card: &mut Card, name: u8, id: u8) {
        let mut data = vec![
            0x80, 0xc2, 0, 0, 47, 0xd6, 45, 0x99, 1, 0x19, 0x82, 2, 0x82, 0x81, 0x8d, 2, 4, name,
            0x8e, 32,
        ];
        let mut profile = [0; 32];
        profile[11] = 0xb;
        profile[12] = 0x20;
        profile[16] = 8;
        profile[29] = 4;
        profile[31] = 8;
        data.extend(profile);
        data.push(0);
        assert_eq!(card.transmit(&data), [0x8f, 1, id, 0x90, 0]);
    }

    fn fetch(card: &mut Card, id: u8, command: u8, qualifier: u8) -> Vec<u8> {
        let raw = card.transmit(&[0x80, 0x12, 0, 0, 0]);
        assert_eq!(raw.last_chunk(), Some(&[0x90, 0]));
        assert!(raw.len() <= 257);
        let start = if raw[1] == 0x81 { 3 } else { 2 };
        let body = &raw[start..raw.len() - 2];
        assert_eq!(body[..9], [0x81, 3, 1, 0x72, 0, 0x82, 2, 0x81, id]);
        assert_eq!(body[12..14], [command, qualifier]);
        body[9..].to_vec()
    }

    fn respond(card: &mut Card, inner: &[u8], code: u8, extra: &[u8]) -> Vec<u8> {
        let mut data = vec![0x81, 3, 1, 0x72, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0];
        data.extend_from_slice(&inner[..5]);
        data.extend([0x82, 2, 0x82, 0x81, 0x83, 1, code]);
        data.extend(extra);
        let mut apdu = vec![0x80, 0x14, 0, 0, data.len() as u8];
        apdu.extend(data);
        card.transmit(&apdu)
    }

    let mut card = terminal_card(false, false);
    card.set_transport(vesta_card::ApduTransport::T1 {
        ifsc: 32,
        ifsd: 32,
        nad: 0,
    });
    let mut profile = vec![0x80, 0x10, 0, 0, 31];
    profile.resize(36, 0);
    profile[9] = 1;
    profile[35] = 0x80;
    assert_eq!(card.transmit(&profile), [0x91, 14]);
    assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 14])[5], 5);
    assert_eq!(
        card.transmit(&[0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 5, 0, 0x82, 2, 0x82, 0x81, 0x83, 1, 0]),
        [0x90, 0]
    );
    for (name, id) in [(b'A', 0x31), (b'B', 0x32)] {
        register(&mut card, name, id);
        assert_eq!(
            card.transmit(&[
                0x80, 0xc2, 0, 0, 19, 0xde, 17, 0x82, 2, id, 0x81, 0x90, 1, 0xdc, 0x82, 2, 0x82,
                0x81, 0xf1, 4, 0, id, 4, 2, 0
            ]),
            [0x90, 0]
        );
        // The extended envelope type still continues this client's registry update.
        assert_eq!(
            card.transmit(&[
                0x80, 0xc2, 0, 0, 16, 0xde, 14, 0x82, 2, id, 0x81, 0x90, 2, 0xdc, 0xaa, 0x82, 2,
                0x82, 0x81, 0x70, 0, 0
            ]),
            [0x90, 0]
        );
    }
    assert_eq!(
        card.launch_ecat_application(0x31, 0x32, &[]),
        Err(Sw::NOT_FOUND)
    );
    let params: Vec<_> = (0..240).collect();
    card.launch_ecat_application(0x31, 0x31, &params).unwrap();
    let open = fetch(&mut card, 0x31, 0x40, 1);
    assert_eq!(
        respond(&mut card, &open, 0, &[0xb8, 2, 0x83, 0, 0xb9, 2, 0, 240])[0],
        0x91
    );
    let send = fetch(&mut card, 0x31, 0x43, 0);
    assert_eq!(&send[12..], &params[..231]);
    assert_eq!(respond(&mut card, &send, 0, &[0xb7, 1, 9])[0], 0x91);
    let last = fetch(&mut card, 0x31, 0x43, 1);
    assert_eq!(&last[11..], &params[231..]);
    assert_eq!(respond(&mut card, &last, 0, &[0xb7, 1, 0])[0], 0x91);
    let close = fetch(&mut card, 0x31, 0x41, 0);
    assert_eq!(respond(&mut card, &close, 0x30, &[]), [0x90, 0]);
    assert!(card.take_terminal_launch_result().is_none());
    assert!(card.take_ecat_launch_result(0x32).is_none());
    assert_eq!(
        card.take_ecat_launch_result(0x31).unwrap().close,
        Some(Ok(vec![0x30]))
    );
    assert_eq!(
        card.launch_ecat_application(0x31, 0x31, &[]),
        Err(Sw::CONDITIONS)
    );
    // B can use the same numerical channel while A's failed CLOSE is outstanding.
    card.launch_ecat_application(0x32, 0x32, &[]).unwrap();
    let open = fetch(&mut card, 0x32, 0x40, 0);
    assert_eq!(
        respond(&mut card, &open, 0, &[0xb8, 2, 0x83, 0, 0xb9, 2, 0, 1])[0],
        0x91
    );
    let close = fetch(&mut card, 0x32, 0x41, 0);
    assert_eq!(respond(&mut card, &close, 0, &[]), [0x90, 0]);
    assert_eq!(
        card.take_ecat_launch_result(0x32),
        Some(TerminalLaunchResult {
            launch: Ok(vec![0]),
            close: Some(Ok(vec![0]))
        })
    );
    // Transport refusal has no inner response and does not allocate a channel.
    card.launch_ecat_application(0x32, 0x32, &[]).unwrap();
    fetch(&mut card, 0x32, 0x40, 0);
    assert_eq!(
        card.transmit(&[
            0x80, 0x14, 0, 0, 13, 0x81, 3, 1, 0x72, 0, 0x82, 2, 0x82, 0x81, 0x83, 2, 0x20, 1
        ]),
        [0x90, 0]
    );
    assert_eq!(
        card.take_ecat_launch_result(0x32),
        Some(TerminalLaunchResult {
            launch: Ok(vec![0x20, 1]),
            close: None
        })
    );

    // Forwarding succeeded, but the client supplied the wrong command details.
    card.launch_ecat_application(0x32, 0x32, &[]).unwrap();
    let mut wrong = fetch(&mut card, 0x32, 0x40, 0);
    wrong[2] += 1;
    assert_eq!(
        respond(&mut card, &wrong, 0, &[0xb8, 2, 0x83, 0, 0xb9, 2, 0, 1]),
        [0x6a, 0x80]
    );
    assert_eq!(
        card.take_ecat_launch_result(0x32),
        Some(TerminalLaunchResult {
            launch: Err(Sw::DATA),
            close: None
        })
    );
    card.retry_ecat_application_close(0x31).unwrap();
    let close = fetch(&mut card, 0x31, 0x41, 0);
    assert_eq!(
        card.transmit(&[0x80, 0xc2, 0, 0, 8, 0xde, 6, 0x82, 2, 0x31, 0x81, 0x90, 0, 0]),
        [0x90, 0]
    );
    register(&mut card, b'C', 0x33);
    assert_eq!(respond(&mut card, &close, 0, &[]), [0x90, 0]);
    register(&mut card, b'D', 0x31);
    assert!(card.take_ecat_launch_result(0x31).is_none());
    // A client that closes before FETCH has no outstanding reply. Its next
    // command is discarded, and its identity may be reused immediately.
    card.launch_ecat_application(0x32, 0x32, &[]).unwrap();
    assert_eq!(
        card.transmit(&[0x80, 0xc2, 0, 0, 8, 0xde, 6, 0x82, 2, 0x32, 0x81, 0x90, 0, 0]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&[0x80, 0x12, 0, 0, 0]), [0x69, 0x85]);
    register(&mut card, b'E', 0x32);
}

#[test]
fn csim_roaming_download_commits_only_a_complete_verified_list() {
    let aid = [0xa0, 0, 0, 3, 0x43, 0x10, 2];
    for (block, revision, fid, crc) in [(0, 1, 0x6f30, 0x8119u16), (1, 3, 0x6f5a, 0x79a4)] {
        let mut list = Vec::new();
        let mut card = card_with_usim(|image, _| {
            let csim = image
                .application_aids()
                .find(|a| a.starts_with(&aid))
                .unwrap();
            let path = image.adf(csim).unwrap().path.clone();
            list = image.content(&path, fid).unwrap().to_vec();
            image.contents_mut(&path, 0x6f36).unwrap()[..3].copy_from_slice(&[1, 2, revision]);
            image.contents_mut(&path, 0x6f33).unwrap().fill(0);
            image.contents_mut(&path, 0x6f4a).unwrap()[0] = 0x60;
        });
        let size = usize::from(u16::from_be_bytes([list[0], list[1]]));
        list.truncate(size);
        list[3] = 1;
        list[size - 2..].copy_from_slice(&crc.to_be_bytes());
        let download = |card: &mut Card, block, last, offset: u8, payload: &[u8]| {
            let n = payload.len() as u8;
            let mut command = vec![0x80, 0x56, 0, 1, n + 6, block, n + 4, last, 0, offset, n];
            command.extend_from_slice(payload);
            command.push(5);
            card.transmit(&command)
        };
        let query = [0x80, 0x54, 0, 1, 4, 1, 0, 3, 1, 0];
        let commit = [0x80, 0xcc, 0, 0, 1];
        assert_eq!(
            card.transmit(&[&[0, 0xa4, 4, 13, 7][..], &aid].concat()),
            [0x90, 0]
        );
        assert_eq!(
            card.transmit(&[0, 0x20, 0, 10, 8, b'5', b'5', b'5', b'5', b'5', b'5', b'5', b'5']),
            [0x90, 0]
        );
        assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x35]), [0x90, 0]);
        assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 1, 0]), [0x90, 0]);
        // Both TS.48 files are full. The byte at the reported capacity is outside the EF.
        assert_eq!(
            download(&mut card, block, 0, size as u8, &[0]),
            [block, 8, 0, size as u8, 1, 0x90, 0]
        );
        let end = (size - 2) as u8;
        assert_eq!(
            download(&mut card, block, 1, end, &list[size - 2..]),
            [block, 9, 0, end, 2, 0x90, 0]
        );
        assert_eq!(
            download(&mut card, block, 0, 4, &list[4..8]),
            [block, 0, 0, 4, 4, 0x90, 0]
        );
        if block == 1 {
            assert_eq!(
                download(&mut card, 0, 0, 0, &[0]),
                [0, 0x22, 0, 0, 0, 0x90, 0]
            );
        }
        assert_eq!(
            download(&mut card, block, 0, 4, &list[4..8]),
            [block, 0, 0, 4, 4, 0x90, 0]
        );
        assert_eq!(card.transmit(&commit), [1, 0x90, 0]);
        assert_eq!(
            download(&mut card, block, 0, 0, &list[..4]),
            [block, 0, 0, 0, 4, 0x90, 0]
        );
        let n = (size - 8) as u8;
        let mut corrupt = list[8..].to_vec();
        corrupt[usize::from(n) - 1] ^= 1;
        assert_eq!(
            download(&mut card, block, 1, 8, &corrupt),
            [block, 9, 0, 8, n, 0x90, 0]
        );
        if block == 1 {
            // CRC failure discards segment data. The block ID remains current.
            assert_eq!(
                download(&mut card, 0, 0, 0, &[0]),
                [0, 0x22, 0, 0, 0, 0x90, 0]
            );
        }
        assert_eq!(
            download(&mut card, block, 0, 4, &list[4..8]),
            [block, 0, 0, 4, 4, 0x90, 0]
        );
        assert_eq!(
            download(&mut card, block, 0, 0, &list[..4]),
            [block, 0, 0, 0, 4, 0x90, 0]
        );
        assert_eq!(
            download(&mut card, block, 1, 8, &list[8..]),
            [block, 0, 0, 8, n, 0x90, 0]
        );
        assert_eq!(card.transmit(&query), [1, 0, 5, 0, 0, 3, 1, 0, 0x90, 0]);
        assert_eq!(card.transmit(&commit), [0, 0x90, 0]);
        assert_eq!(card.transmit(&query), [1, 0, 5, 0, 0, 3, 1, 1, 0x90, 0]);
        if block == 1 {
            assert_eq!(
                download(&mut card, 0, 0, 0, &[0]),
                [0, 0x22, 0, 0, 0, 0x90, 0]
            );
        } else {
            // The remembered PRL block ID outlives its committed data.
            // A subsequent 3GPD-only commit no longer needs SSPR.
            assert_eq!(card.transmit(&[0, 0xa4, 0, 12, 2, 0x6f, 0x36]), [0x90, 0]);
            assert_eq!(card.transmit(&[0, 0xd6, 0, 0, 3, 1, 6, 3]), [0x90, 0]);
            assert_eq!(
                card.transmit(&[0x80, 0x56, 0, 3, 3, 6, 1, 0x20, 2]),
                [6, 0, 0x90, 0]
            );
            assert_eq!(card.transmit(&commit), [0, 0x90, 0]);
            assert_eq!(
                card.transmit(&[0x80, 0x54, 0, 3, 1, 6, 0]),
                [6, 1, 0, 0x20, 0x90, 0]
            );
        }
    }
}

#[test]
fn rel17_terminal_applications_callback_follows_validation() {
    let pe = include_bytes!("../../vesta-testkit/fixtures/javacard/terminal-capability.der");
    let mut card = common::card_with_usim_elements(pe, |image, path| {
        let ust = image.contents_mut(path, 0x6f38).unwrap();
        ust[9] |= 0x10;
        ust[11] &= !0x20;
    });
    assert_eq!(
        card.transmit(&[1, 0xa4, 4, 12, 7, 0xf0, 0x56, 0x45, 0x53, 0x54, 1, 1]),
        [0x90, 0]
    );
    assert_eq!(card.transmit(&envelope(&[0xf1, 1, 0])), [0x6a, 0x80]);
    assert_eq!(card.transmit(&envelope(&[0x70, 0])), [0x90, 0]);
    assert_eq!(
        card.transmit(&[0x81, 0x41, 0, 0, 7]),
        [0, 130, 0, 1, 0xdc, 0, 0, 0x90, 0]
    );
}
