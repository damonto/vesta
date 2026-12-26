//! Single-card TS.48 directory, switch and steady-state EF.ICCID reads.
use super::*;
use rusqlite::trace::{TraceEvent, TraceEventCodes};
use std::cell::Cell;
use std::time::Instant;

#[test]
#[ignore = "requires the TS.48 UPP in VESTA_TS48_DER"]
fn single_card_scale() {
    let package = std::fs::read(std::env::var_os("VESTA_TS48_DER").unwrap()).unwrap();
    let iccid = profile_image(&package).unwrap().iccid;
    let mut counts = Vec::new();
    // The release run crosses 64 KiB even with only the ICCID requested.
    // Keep the fixture suite lighter in debug builds.
    let sizes: &[u16] = if cfg!(debug_assertions) {
        &[1, 100, 1000]
    } else {
        &[1, 100, 1000, 5000]
    };
    for &size in sizes {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("card.db");
        let ids = seed(&path, &package, iccid, size);
        let last = ids.last().unwrap();
        let mut host = Host::open(&path, None).unwrap();
        open_isdr(&mut host);
        let request = [der::wrap(0x5a, last), der::wrap(0x90, b"Last")].concat();
        assert_eq!(
            command(&mut host, 0xbf29, &request),
            hex("bf29038001009000")
        );
        if size > 1 {
            let aid = vesta_card::isdp_aid(vesta_card::FIRST_ISDP_SLOT + size - 1).unwrap();
            assert_eq!(
                switch(&mut host, 0xbf31, &aid, false),
                hex("bf31038001009000")
            );
        }
        drop(host);

        let start = Instant::now();
        let mut host = Host::open(&path, None).unwrap();
        let elapsed = start.elapsed();
        let power_sql = count_statements(&mut host, |host| {
            assert_eq!(host.power_on(), vesta_card::ATR);
        });
        open_isdr_channel(&mut host);
        check_directory(&mut host, &ids);
        let selector = der::wrap(0xa0, &der::wrap(0x5a, last));
        let response = command(&mut host, 0xbf2d, &selector);
        let mut entry = response.strip_suffix(&[0x90, 0]).unwrap();
        for tag in [0xbf2d, 0xa0, 0xe3] {
            entry = der::single(entry, tag).unwrap();
        }
        assert_eq!(field(entry, 0x5a), last);
        assert_eq!(field(entry, 0x9f70), [1]);
        assert_eq!(field(entry, 0x90), b"Last");
        assert_eq!(host.transmit(&hex("00a4000c022fe2")), hex("9000"));
        let expected = [last.as_slice(), &[0x90, 0]].concat();
        counts.push((
            power_sql,
            measure_reads(&mut host, &expected, size, elapsed, power_sql),
        ));
        if size > 1 {
            let middle = ids.len() / 2;
            let target = der::wrap(0x5a, &ids[middle]);
            assert_eq!(command(&mut host, 0xbf33, &target), hex("bf33038001009000"));
            drop(host);
            let mut host = Host::open(&path, None).unwrap();
            open_isdr(&mut host);
            assert_eq!(host.card.active_profile().unwrap().wire_iccid(), *last);
            let mut survivors = ids;
            survivors.remove(middle);
            check_directory(&mut host, &survivors);
        }
    }
    assert_eq!(counts, vec![counts[0]; sizes.len()]);
}

fn check_directory(host: &mut Host, ids: &[[u8; 10]]) {
    let response = chained_command(host, 0xbf2d, &[0x5c, 1, 0x5a]);
    let mut entries = der::single(der::single(&response, 0xbf2d).unwrap(), 0xa0).unwrap();
    for id in ids {
        let entry = der::next(&mut entries, 0xe3).unwrap();
        assert_eq!(der::single(entry.value, 0x5a).unwrap(), id);
    }
    assert!(entries.is_empty());
}

fn seed(path: &Path, package: &[u8], iccid: [u8; 10], size: u16) -> Vec<[u8; 10]> {
    init(path, vesta_card::Eid::EXAMPLE.into_bytes()).unwrap();
    let mut db = Connection::open(path).unwrap();
    let tx = db.transaction().unwrap();
    let mut ids = Vec::new();
    for index in 0..size {
        let bcd = |n: u16| (((n / 10) << 4) | (n % 10)) as u8;
        let mut id = iccid;
        id[8] = bcd(index / 100);
        id[9] = bcd(index % 100);
        let upp = with_iccid(package, iccid, id);
        let aid = vesta_card::isdp_aid(vesta_card::FIRST_ISDP_SLOT + index).unwrap();
        insert_profile(&tx, &upp, 2, index == 0, &aid);
        ids.push(vesta_profile::swap_iccid_nibbles(id));
    }
    tx.commit().unwrap();
    ids
}

fn count_statements(host: &mut Host, run: impl FnOnce(&mut Host)) -> usize {
    thread_local! {
        static STATEMENTS: Cell<usize> = const { Cell::new(0) };
    }
    STATEMENTS.set(0);
    host.db
        .trace_v2(
            TraceEventCodes::SQLITE_TRACE_STMT,
            Some(|_: TraceEvent<'_>| STATEMENTS.set(STATEMENTS.get() + 1)),
        )
        .unwrap();
    run(host);
    host.db
        .trace_v2(TraceEventCodes::empty(), None::<fn(TraceEvent<'_>)>)
        .unwrap();
    let sql = STATEMENTS.get();
    assert!(sql > 0);

    sql
}

// Trace just the warm-up read. Keep statement counting out of the timed loop.
fn measure_reads(
    host: &mut Host,
    expected: &[u8],
    size: u16,
    elapsed: std::time::Duration,
    power_sql: usize,
) -> usize {
    let read = [0, 0xb0, 0, 0, 10];
    let sql = count_statements(host, |host| assert_eq!(host.transmit(&read), expected));
    let samples = if cfg!(debug_assertions) { 10 } else { 2000 };
    let mut timings = Vec::with_capacity(samples);
    let start = Instant::now();
    for _ in 0..samples {
        let before = Instant::now();
        let reply = host.transmit(&read);
        timings.push(before.elapsed());
        assert_eq!(reply, expected);
    }
    let rate = samples as f64 / start.elapsed().as_secs_f64();
    timings.sort_unstable();
    let us = |percent: usize| timings[(samples * percent).div_ceil(100) - 1].as_secs_f64() * 1e6;
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let rss = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .unwrap_or("unavailable")
        .trim();
    eprintln!("profiles={size} open={elapsed:?} rss={rss} sql/power={power_sql} sql/read={sql} samples={samples} reads/s={rate:.0} p50={:.2}us p95={:.2}us p99={:.2}us", us(50), us(95), us(99));

    sql
}
