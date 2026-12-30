use super::{cmac, derive};
use crate::storage::access::registry as registry_records;
use crate::{restart_tests::database_with_upp, runtime::Host};
use vesta_ccid::ReaderCard;

#[test]
fn installed_applet_uses_associated_scp03_and_resets_its_session() {
    let fixture = std::process::Command::new("unzip")
        .args([
            "-p",
            "../vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip",
            "TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der",
        ])
        .output()
        .unwrap();
    assert!(fixture.status.success());
    let mut upp = fixture.stdout;
    let end = upp.split_off(upp.len() - 9);
    upp.extend(include_bytes!(
        "../../../../vesta-testkit/fixtures/security-domain.der"
    ));
    upp.extend(include_bytes!(
        "../../../../vesta-testkit/fixtures/javacard/gp-applet-channel.der"
    ));
    upp.extend(end);
    let path = database_with_upp("applet-channel", &upp, None);
    let mut host = Host::open(&path, None).unwrap();
    let select = [0, 0xa4, 4, 12, 7, 0xf0, 0x22, 0x12, 0x22, 8, 1, 1];
    let level = [0x80, 0x40, 0, 0, 1];
    host.power_on();
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(host.transmit(&level), [0, 0x90, 0]);
    for (command, expected) in [
        (&[0x80, 0x42, 0, 0][..], &[0x90, 0][..]),
        (&[0x80, 0x44, 0, 0, 3, 0x42, 0x90, 0, 1], &[0x42, 0x90, 0]),
        (&[0x80, 0x46, 0, 0, 1, 0], &[0x69, 0x85]),
        (&[0x80, 0x48, 0, 0, 1, 0], &[0x69, 0x85]),
        (
            &[0x80, 0x4a, 0, 0, 1, 0x77, 6],
            &[0x80, 0x4a, 0, 0, 1, 0x77, 0x90, 0],
        ),
        (&[0x80, 0x60, 0, 0], &[0x6d, 0]),
        (&[0x00, 0x60, 0, 0], &[0x6e, 0]),
    ] {
        assert_eq!(host.transmit(command), expected, "{command:02x?}");
    }
    let challenge = [0, 1, 2, 3, 4, 5, 6, 7];
    let mut init = vec![0x80, 0x50, 0x30, 0, 8];
    init.extend(challenge);
    init.push(0);
    let update = host.transmit(&init);
    assert_eq!(update.len(), 31, "{update:02x?}");
    assert_eq!(&update[29..], &[0x90, 0]);
    let info = [challenge.as_slice(), &update[13..21]].concat();
    let mac_key: Vec<_> = (16..32).collect();
    let mut mac = [0; 16];
    derive(&mac_key, 6, &mut mac, &info).unwrap();
    let mut proof = [0; 8];
    derive(&mac, 1, &mut proof, &info).unwrap();
    let mut auth = vec![0x84, 0x82, 1, 0, 16];
    auth.extend(proof);
    let tag = cmac(&mac, &[&[0; 16][..], &auth].concat()).unwrap();
    auth.extend(&tag[..8]);
    assert_eq!(host.transmit(&auth), [0x90, 0]);
    assert_eq!(host.transmit(&level), [0x81, 0x90, 0]);
    assert_eq!(host.transmit(&[0x80, 0x10, 0, 0, 1, 0]), [0x90, 0]);
    assert_eq!(host.transmit(&[0x80, 0x4c, 0, 0, 1]), [0x81, 0x90, 0]);
    let mut protected = vec![0x84, 0x4a, 0, 0, 9, 0x77];
    let tag = cmac(&mac, &[tag.as_slice(), &protected].concat()).unwrap();
    protected.extend(&tag[..8]);
    protected.push(6);
    assert_eq!(
        host.transmit(&protected),
        [0x80, 0x4a, 0, 0, 1, 0x77, 0x90, 0]
    );
    let mut encrypt = vec![0x80, 0x48, 0, 0, 16];
    encrypt.extend([0x42; 16]);
    encrypt.push(16);
    let encrypted = host.transmit(&encrypt);
    assert_eq!(encrypted.len(), 18);
    assert_ne!(&encrypted[..16], &[0x42; 16]);
    let mut decrypt = vec![0x80, 0x46, 0, 0, 16];
    decrypt.extend(&encrypted[..16]);
    decrypt.push(16);
    assert_eq!(
        host.transmit(&decrypt),
        [&[0x42; 16][..], &[0x90, 0]].concat()
    );
    host.power_on();
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(host.transmit(&level), [0, 0x90, 0]);
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert_eq!(host.transmit(&select), [0x90, 0]);
    assert_eq!(host.transmit(&level), [0, 0x90, 0]);
    drop(host);
    std::fs::remove_file(path).unwrap();
}

#[test]
#[ignore = "requires the controlled SCP80 parent from prepare-lab.py"]
fn ancestor_sms_delivers_a_chained_scp03_session_to_its_child() {
    use crate::der::wrap;

    // Add a separate SCP03 domain to the public SCP80 order. The two domains
    // use the fixture key material for distinct versions, 01 and 30.
    let lab = std::env::var_os("VESTA_TEST_LAB").unwrap();
    let mut upp =
        std::fs::read(std::path::Path::new(&lab).join("smdpp-data/upp/VESTA-RAM.der")).unwrap();
    let end = upp.split_off(upp.len() - 9);
    let mut child =
        include_bytes!("../../../../vesta-testkit/fixtures/security-domain.der").to_vec();
    let parent = [0xf0, 0x56, 0x45, 0x53, 0x54, 0xd0];
    let tar = [0xb2, 0x42, 1];
    child[9] = 118;
    child[38] = 0xd1;
    let options = wrap(
        0xea,
        &wrap(0x80, &[0, 0, 0, 0, 0, 0, 3, tar[0], tar[1], tar[2], 0]),
    );
    let association = wrap(0x4f, &parent);
    let extension_len = (association.len() + options.len()) as u8;
    child[2] += extension_len;
    child[11] += extension_len;
    child.splice(51..51, options);
    child.splice(39..39, association);
    upp.extend(child);
    upp.extend(end);
    let path = database_with_upp("chained-scp80-scp03", &upp, None);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();

    let mac_key: Vec<_> = (16..32).collect();
    let send = |host: &mut Host, counter: u8, chain: u8, command: &[u8]| {
        let script = wrap(0xaa, &[wrap(0x83, &[chain]), wrap(0x22, command)].concat());
        let mut packet = vec![0, (22 + script.len()) as u8, 21, 0x12, 1, 0x12, 0x12];
        packet.extend(tar);
        packet.extend([0, 0, 0, 0, counter, 0]);
        let checksum = cmac(&mac_key, &[packet.as_slice(), &script].concat()).unwrap();
        packet.extend(&checksum[..8]);
        packet.extend(script);
        let mut tpdu = vec![
            0x40, 2, 0x91, 0x21, 0x7f, 0xf6, 0x62, 0x21, 0x91, 0, 0, 0, 0,
        ];
        tpdu.extend([(packet.len() + 3) as u8, 2, 0x70, 0]);
        tpdu.extend(packet);
        let envelope = wrap(
            0xd1,
            &[wrap(0x82, &[0x83, 0x81]), wrap(0x8b, &tpdu)].concat(),
        );
        let mut apdu = vec![0x80, 0xc2, 0, 0, envelope.len() as u8];
        apdu.extend(envelope);
        apdu.push(0);
        let response = host.transmit(&apdu);
        assert!(response.ends_with(&[0x90, 0]), "{response:02x?}");
        host.response_delivered(&response);
        let pos = response
            .windows(3)
            .position(|p| p == [2, 0x71, 0])
            .expect("SMS-DELIVER-REPORT");
        let receipt = &response[pos..response.len() - 2];
        assert_eq!(&receipt[6..9], &tar);
        assert_eq!(&receipt[9..16], &[0, 0, 0, 0, counter, 0, 0]);
        receipt[16..].to_vec()
    };
    let challenge = [0, 1, 2, 3, 4, 5, 6, 7];
    let mut init = vec![0x80, 0x50, 0x30, 0, 8];
    init.extend(challenge);
    init.push(0);
    let reply = send(&mut host, 4, 1, &init);
    let update = reply
        .last_chunk::<31>()
        .expect("SCP03 initialization response");
    assert_eq!(&update[29..], &[0x90, 0]);
    let context = [challenge.as_slice(), &update[13..21]].concat();
    let mut mac = [0; 16];
    derive(&mac_key, 6, &mut mac, &context).unwrap();
    let mut proof = [0; 8];
    derive(&mac, 1, &mut proof, &context).unwrap();
    let mut auth = vec![0x84, 0x82, 1, 0, 16];
    auth.extend(proof);
    let chain = cmac(&mac, &[&[0; 16][..], &auth].concat()).unwrap();
    auth.extend(&chain[..8]);
    assert!(send(&mut host, 5, 2, &auth).ends_with(&[0x90, 0]));
    let mut get = vec![0x84, 0xca, 0, 0xd3, 8];
    let tag = cmac(&mac, &[chain.as_slice(), &get].concat()).unwrap();
    get.extend(&tag[..8]);
    get.push(0);
    assert!(send(&mut host, 6, 3, &get).ends_with(&[0xd3, 1, 0x81, 0x90, 0]));
    drop(host);
    let mut host = Host::open(&path, None).unwrap();
    host.power_on();
    assert!(send(&mut host, 7, 2, &get).ends_with(&[0x83, 1, 1]));
    let (sd, value): (Vec<u8>, u64) = host
        .db
        .query_row(registry_records::READ_SCP80_COUNTERS, [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(sd, parent);
    assert_eq!(value, 7);
    drop(host);
    std::fs::remove_file(path).unwrap();
}
