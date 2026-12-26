use std::{collections::BTreeMap, fs, io::Read, path::Path};
use vesta_profile::{
    interpret_with_session, restore_with_gp_records, ApduTransport, EntropyUnavailable, PeStatus,
};
use zeroize::Zeroizing;

fn entropy(out: &mut [u8]) -> Result<(), EntropyUnavailable> {
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(out))
        .map_err(|_| EntropyUnavailable)
}

#[test]
#[ignore = "run via vesta-testkit/tools/replay_profiles.py with private inputs"]
fn replay_queue_case() {
    let compare = std::env::var_os("QUEUE_MOCK_SCRATCH").is_some();
    vesta_profile::replay::trace_installers(compare, replay);
}

fn replay() {
    let input = std::env::var_os("QUEUE_DIR").unwrap();
    let path = Path::new(&input).join("upp.der");
    let upp = Zeroizing::new(fs::read(path).expect("read local UPP"));
    let transport = ApduTransport::default();
    let mut last = None;
    let image = interpret_with_session(
        &upp,
        vesta_profile::AppletSession {
            file_control: Some(&vesta_card::PersonalizationFileControl),
            ..transport.into()
        },
        entropy,
        |status| {
            if status != PeStatus::OK {
                eprintln!("QUEUE_PE {} {:?}", status.status, status.identification);
            }
            last = Some(status);
        },
    )
    .unwrap_or_else(|e| panic!("admission failed {e:?}, last PE {last:?}"));
    assert_eq!(last, Some(PeStatus::OK));
    assert!(!image.files.is_empty());
    let instances: BTreeMap<_, _> = image
        .applets
        .iter()
        .map(|app| {
            (
                app.aid().to_vec(),
                app.modified_fields().expect("missing instance snapshot"),
            )
        })
        .collect();
    assert_eq!(instances.len(), image.applets.len());
    let packages: BTreeMap<_, _> = image
        .modified_package_fields()
        .map(|(aid, data)| (aid.to_vec(), data))
        .collect();
    let restored = restore_with_gp_records(
        &upp,
        transport,
        entropy,
        &instances,
        &packages,
        image.pending_gp_records(),
    )
    .unwrap_or_else(|e| panic!("restore failed {e:?}"));
    assert!(image.iccid == restored.iccid);
    assert!(image.application_aids().eq(restored.application_aids()));
    assert!(image
        .load_files()
        .map(|p| (p.aid, p.modules, p.version))
        .eq(restored.load_files().map(|p| (p.aid, p.modules, p.version))));
    assert!(image
        .applets
        .iter()
        .map(|a| (a.aid(), a.package_aid()))
        .eq(restored.applets.iter().map(|a| (a.aid(), a.package_aid()))));
    assert_eq!(image.files.len(), restored.files.len());
    assert!(restored
        .applets
        .iter()
        .all(|a| a.modified_fields().is_none()));
    assert!(restored.modified_package_fields().next().is_none());
    eprintln!(
        "QUEUE_DONE {} {} {}",
        image.files.len(),
        image.load_files().count(),
        image.applets.len()
    );
}
