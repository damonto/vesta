use std::{path::Path, process::Command};
use vesta_card::{Card, CardProfile};

pub fn card_with_usim(setup: impl FnOnce(&mut vesta_profile::InstalledProfile, &[u8])) -> Card {
    card_with_usim_elements(&[], setup)
}

pub fn card_with_usim_elements(
    elements: &[u8],
    setup: impl FnOnce(&mut vesta_profile::InstalledProfile, &[u8]),
) -> Card {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip");
    let profile = Command::new("unzip")
        .arg("-p")
        .arg(archive)
        .arg("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der")
        .output()
        .unwrap();
    assert!(profile.status.success());
    let mut package = profile.stdout;
    let end = package.split_off(package.len() - 9);
    assert_eq!(end[0], 0xaa);
    package.extend(elements);
    package.extend(end);
    let mut image = vesta_profile::install(&package).unwrap();
    let usim = image
        .application_aids()
        .find(|a| a.starts_with(&[0xa0, 0, 0, 0, 0x87, 0x10, 2]))
        .unwrap();
    let path = image.adf(usim).unwrap().path.clone();
    setup(&mut image, &path);
    card_with_image(image)
}

pub fn card_with_image(image: vesta_profile::InstalledProfile) -> Card {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    card.add_profile(CardProfile {
        details: vesta_card::ProfileDetails {
            size: image.file_tree().file_growth(),
            ..Default::default()
        },
        image,
        enabled: true,
        class: 2,
        name: Some(String::new()),
        nickname: String::new(),
        provider: Some(String::new()),
        isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
    })
    .unwrap();
    card.power_on();
    card
}
