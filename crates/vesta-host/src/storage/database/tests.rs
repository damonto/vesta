use super::*;
use crate::storage::packages::{self, StoredPackage, CHUNK_BYTES};
use std::fs;
use vesta_profile::ProfileSource;

#[test]
fn a_service_error_preserves_its_cause_and_blocks_a_checkpoint() {
    let store = Store::in_memory().unwrap();
    let mut tx = store.command_transaction().unwrap();
    tx.change(RECORDS, b"accepted", Some(b"durable")).unwrap();
    tx.checkpoint().unwrap();
    tx.change(RECORDS, b"marker", Some(b"pending")).unwrap();
    assert_eq!(
        tx.card_error("first storage failure"),
        vesta_card::Sw(0x6581)
    );
    assert!(tx.checkpoint().is_err());
    tx.card_error("later failure");
    assert_eq!(
        tx.finish_services().unwrap_err().to_string(),
        "first storage failure"
    );
    assert!(tx.commit().is_err());
    assert_eq!(store.get(RECORDS, b"marker").unwrap(), None);
    assert_eq!(
        store.get(RECORDS, b"accepted").unwrap().as_deref(),
        Some(b"durable".as_slice())
    );
}

#[test]
fn failed_checkpoint_keeps_later_writes_inside_the_failed_transaction() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("checkpoint.redb");
    let store = Store::create(&path).unwrap();
    let mut tx = store.transaction().unwrap();
    tx.change(RECORDS, b"before", Some(b"value")).unwrap();
    store.tests.fail_commit.set(true);
    assert!(tx.checkpoint().is_err());
    assert!(tx
        .atomic_write(|| tx.change(RECORDS, b"after", Some(b"value")))
        .is_err());
    assert!(store.transaction().is_err());
    assert!(tx.commit().is_err());
    store
        .atomic_write(|| store.change(RECORDS, b"next", Some(b"value")))
        .unwrap();
    drop(store);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(
        reopened.scan(RECORDS, b"").unwrap(),
        [(b"next".to_vec(), b"value".to_vec())]
    );
}

#[test]
fn local_rollback_preserves_prior_writes_and_the_next_commit() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vesta.redb");
    let store = Store::create(&path).unwrap();
    assert!(Store::open(&path).is_err());
    let tx = store.transaction().unwrap();
    store.change(RECORDS, b"before", Some(b"original")).unwrap();
    store
        .with_savepoint(
            || {
                store
                    .atomic_write(|| store.change(RECORDS, b"before", Some(b"first")))
                    .unwrap();
                store
                    .atomic_write(|| store.change(RECORDS, b"before", Some(b"second")))
                    .unwrap();
                store.change(INDEXES, b"new", Some(b"index")).unwrap();
            },
            |_| false,
        )
        .unwrap();
    assert_eq!(
        store.get(RECORDS, b"before").unwrap().as_deref(),
        Some(b"original".as_slice())
    );
    assert_eq!(store.get(INDEXES, b"new").unwrap(), None);
    store
        .atomic_write(|| store.change(RECORDS, b"after", Some(b"retained")))
        .unwrap();
    tx.commit().unwrap();
    let aborted = store.transaction().unwrap();
    store.change(RECORDS, b"after", None).unwrap();
    aborted.rollback().unwrap();
    drop(store);
    let reopened = Store::open(&path).unwrap();
    assert_eq!(
        reopened.scan(RECORDS, b"").unwrap(),
        [
            (b"after".to_vec(), b"retained".to_vec()),
            (b"before".to_vec(), b"original".to_vec())
        ]
    );
}

#[test]
fn failed_cascade_inside_a_transaction_preserves_profiles_indexes_and_packages() {
    use crate::storage::{
        access::profiles,
        testing::{Fault, Write},
    };
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("cascade.redb");
    let store = Store::create(&path).unwrap();
    let tx = store.transaction().unwrap();
    store.seed_profile(&[1; 10], &[1; 5]);
    store.seed_profile(&[2; 10], &[2; 5]);
    store.fail_write(Fault::new(Write::Delete, "profiles").field("iccid", [2; 10]));
    assert!(store.execute(profiles::REMOVE_PROFILES_BY_ALL, []).is_err());
    store.clear_fault();
    tx.commit().unwrap();
    drop(store);

    let reopened = Store::open(&path).unwrap();
    reopened.validate_records().unwrap();
    for index in [1, 2] {
        assert!(reopened
            .query_one(profiles::HAS_PROFILES_BY_ALL, [[index; 5]], |row| row
                .get::<_, bool>(0))
            .unwrap());
        let mut package = StoredPackage::open(&reopened, [index; 10], 1).unwrap();
        let mut byte = [255];
        package.read_exact_at(0, &mut byte).unwrap();
        assert_eq!(byte, [0]);
    }
}

#[test]
fn opening_an_invalid_card_leaves_its_contents_intact() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vesta.redb");
    let contents = b"not a card database";
    fs::write(&path, contents).unwrap();
    assert!(Store::inspect_format(&path).is_err());
    assert!(Store::open(&path).is_err());
    assert_eq!(fs::read(path).unwrap(), contents);
}

#[test]
fn unknown_and_out_of_order_migrations_are_rejected_before_opening_a_writer() {
    let directory = tempfile::tempdir().unwrap();
    let steps = [
        Migration {
            name: "repair-records",
            apply: |_| Ok(()),
        },
        Migration {
            name: "rebuild-index",
            apply: |_| Ok(()),
        },
    ];
    for (marker, expected) in [
        (
            "future-layout",
            "unknown Vesta card migration future-layout",
        ),
        (
            "rebuild-index",
            "missing prerequisite for Vesta card migration rebuild-index",
        ),
    ] {
        let path = directory.path().join(marker);
        let store = Store::create(&path).unwrap();
        let writer = store.database.begin_write().unwrap();
        writer
            .open_table(MIGRATIONS)
            .unwrap()
            .insert(marker, ())
            .unwrap();
        writer.commit().unwrap();
        drop(store);
        let original = fs::read(&path).unwrap();
        let error = Store::open_with_migrations(&path, &steps, |_| Ok(()))
            .err()
            .unwrap();
        assert_eq!(error.to_string(), expected);
        assert_eq!(fs::read(path).unwrap(), original);
    }
}

#[test]
fn immutable_package_reads_across_chunks_and_checks_length() {
    let store = Store::in_memory().unwrap();
    let iccid = [1; 10];
    let bytes: Vec<_> = (0..2 * CHUNK_BYTES + 1)
        .map(|offset| (offset % 251) as u8)
        .collect();
    let tx = store.transaction().unwrap();
    packages::save_bytes(&store, &iccid, &bytes).unwrap();
    tx.commit().unwrap();
    let mut source = StoredPackage::open(&store, iccid, bytes.len()).unwrap();
    let mut crossing = [0; 4];
    source
        .read_exact_at(CHUNK_BYTES - 1, &mut crossing)
        .unwrap();
    assert_eq!(crossing, bytes[CHUNK_BYTES - 1..CHUNK_BYTES + 3]);
    assert!(source.read_exact_at(usize::MAX, &mut crossing).is_err());
    assert!(source.read_exact_at(bytes.len(), &mut crossing).is_err());
    let tx = store.transaction().unwrap();
    assert!(packages::save_bytes(&store, &iccid, &bytes).is_err());
    packages::remove(&store, &iccid, bytes.len()).unwrap();
    tx.rollback().unwrap();
    let mut reloaded = StoredPackage::open(&store, iccid, bytes.len()).unwrap();
    let mut all = vec![0; bytes.len()];
    reloaded.read_exact_at(0, &mut all).unwrap();
    assert_eq!(all, bytes);
}

#[test]
fn interrupted_package_write_can_retry_inside_the_same_transaction() {
    struct TruncatedPackage;
    impl ProfileSource for TruncatedPackage {
        fn package_len(&self) -> usize {
            CHUNK_BYTES + 1
        }

        fn read_exact_at(
            &mut self,
            offset: usize,
            out: &mut [u8],
        ) -> Result<(), vesta_profile::Error> {
            if offset + out.len() > CHUNK_BYTES {
                return Err(vesta_profile::Error::Encoding);
            }
            out.fill(1);
            Ok(())
        }
    }

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("package.redb");
    let iccid = [2; 10];
    let store = Store::create(&path).unwrap();
    let tx = store.transaction().unwrap();
    packages::save_bytes(&tx, &[1; 10], &[7]).unwrap();
    let error = packages::save(&tx, &iccid, &mut TruncatedPackage).unwrap_err();
    assert!(error.to_string().contains("read Profile package"));
    assert!(tx.scan(PACKAGES, &iccid).unwrap().is_empty());
    let bytes = vec![2; CHUNK_BYTES + 1];
    packages::save_bytes(&tx, &iccid, &bytes).unwrap();
    tx.commit().unwrap();
    drop(store);

    let reopened = Store::open(&path).unwrap();
    for (owner, expected) in [([1; 10], &[7][..]), (iccid, bytes.as_slice())] {
        let mut package = StoredPackage::open(&reopened, owner, expected.len()).unwrap();
        let mut actual = vec![0; expected.len()];
        package.read_exact_at(0, &mut actual).unwrap();
        assert_eq!(actual, expected);
    }
}

#[test]
fn named_repair_and_completion_marker_commit_together_on_retry() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("repair.redb");
    let store = Store::create(&path).unwrap();
    let mut steps = [
        Migration {
            name: "seed-index",
            apply: |store| {
                assert!(store.get(INDEXES, b"seed")?.is_none());
                store.change(INDEXES, b"seed", Some(b"ready"))
            },
        },
        Migration {
            name: "repair-record",
            apply: |store| {
                store.change(RECORDS, b"profile", Some(b"incomplete"))?;
                Err("interrupted repair".into())
            },
        },
    ];
    assert!(store.migrate(&steps).is_err());
    drop(store);
    let store = Store::new(Handle::Owner(builder().open(&path).unwrap()));
    assert_eq!(store.get(RECORDS, b"profile").unwrap(), None);
    assert_eq!(
        pending_migrations(&store.database.begin_read().unwrap(), &steps)
            .unwrap()
            .iter()
            .map(|step| step.name)
            .collect::<Vec<_>>(),
        ["repair-record"]
    );
    steps[1].apply = |store| {
        assert!(store.get(RECORDS, b"profile")?.is_none());
        store.change(RECORDS, b"profile", Some(b"complete"))
    };
    store.migrate(&steps).unwrap();
    store.migrate(&steps).unwrap();
    assert_eq!(
        store.get(RECORDS, b"profile").unwrap().as_deref(),
        Some(&b"complete"[..])
    );
}

#[test]
fn open_validates_the_repaired_card_and_preserves_an_incompatible_current_card() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("compatibility.redb");
    drop(Store::create(&path).unwrap());
    let steps = [Migration {
        name: "restore-port-layout",
        apply: |store| store.change(RECORDS, b"ports", Some(&[2])),
    }];
    let require_single_port = |store: &Store| -> Result<()> {
        assert_eq!(store.get(RECORDS, b"ports")?.as_deref(), Some(&[2][..]));
        Err("unsupported port layout".into())
    };
    let error = Store::open_with_migrations(&path, &steps, require_single_port)
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "unsupported port layout");
    let original = fs::read(&path).unwrap();
    let error = Store::open_with_migrations(&path, &steps, require_single_port)
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "unsupported port layout");
    assert_eq!(fs::read(&path).unwrap(), original);
}
