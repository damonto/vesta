use super::*;
use crate::storage::packages::{self, StoredPackage, CHUNK_BYTES};
use std::fs;
use vesta_profile::ProfileSource;

#[test]
fn local_rollback_preserves_prior_writes_and_the_next_commit() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("card.db");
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
    let path = directory.path().join("cascade.db");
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
fn sqlite_family_and_its_sidecars_are_preserved() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("old.db");
    let wal = directory.path().join("old.db-wal");
    let shm = directory.path().join("old.db-shm");
    fs::write(&path, b"SQLite format 3\0test").unwrap();
    fs::write(&wal, b"WAL").unwrap();
    fs::write(&shm, b"SHM").unwrap();
    let error = Store::open(&path).err().unwrap().to_string();
    assert!(error.contains("matching older Vesta"));
    assert_eq!(fs::read(&path).unwrap(), b"SQLite format 3\0test");
    assert_eq!(fs::read(wal).unwrap(), b"WAL");
    assert_eq!(fs::read(shm).unwrap(), b"SHM");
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
    let path = directory.path().join("package.db");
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
    let path = directory.path().join("repair.db");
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
    let path = directory.path().join("compatibility.db");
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
