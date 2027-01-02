//! Exercise the socket as an LPA using the public SGP.26 peers. Only the
//! simulated SM-DP+ knows the binding key and constructs the test package.
use super::*;
use der::{next, put_length, single, wrap};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};
use vesta_host::{
    ec::{Curve, PrivateKey, SignatureEncoding},
    DownloadIdentity, OpenOptions, PeerPolicy, RSP_V3,
};
use vesta_scp::scp03::{cbc, cmac};

const TX: &[u8] = b"local-rsp";
const LIST: &[u8] = &[0xbf, 0x2d, 3, 0x5c, 1, 0x5a];
const RECEIPTS: &[u8] = &[0xbf, 0x2b, 0];

impl LocalClient {
    fn open(path: &Path) -> Self {
        let mut client = Self(UnixStream::connect(path).unwrap());
        client
            .0
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        assert_eq!(client.request(5, &[])[0] & 1, 1);
        let description = client.request(1, &[]);
        assert_eq!(&description[..2], [1, 1]);
        client.request(2, &description[2..18]);
        client
    }

    fn store(&mut self, segment: &[u8]) -> Vec<u8> {
        let blocks = segment.chunks(255);
        let last = blocks.len() - 1;
        let mut data = Vec::new();
        for (n, chunk) in blocks.enumerate() {
            let p1 = if n == last { 0x91 } else { 0x11 };
            let mut command = vec![0x81, 0xe2, p1, n as u8, chunk.len() as u8];
            command.extend(chunk);
            command.push(0);
            loop {
                let page = self.request(3, &command);
                let (body, sw) = page.split_at(page.len() - 2);
                data.extend_from_slice(body);
                match sw {
                    [0x90, 0] => break,
                    [0x61, le] => command = vec![0x81, 0xc0, 0, 0, *le],
                    _ => panic!("STORE DATA tag {:02X} returned {sw:02X?}", segment[0]),
                }
            }
        }
        data
    }

    fn authenticate(&mut self, lab: &Path, address: &str, cert: &str, key: &PrivateKey) -> Vec<u8> {
        let info = self.store(&[0xbf, 0x20, 0]);
        let mut fields = single(&info, 0xbf20).unwrap();
        next(&mut fields, 0x82).unwrap();
        next(&mut fields, 0xa9).unwrap();
        let signing = next(&mut fields, 0xaa).unwrap().value;
        let challenge = self.store(&[0xbf, 0x2e, 0]);
        let challenge = single(single(&challenge, 0xbf2e).unwrap(), 0x80).unwrap();
        let signed = wrap(
            0x30,
            &[
                wrap(0x80, TX),
                wrap(0x81, challenge),
                wrap(0x83, address.as_bytes()),
                wrap(0x84, &[1; 16]),
            ]
            .concat(),
        );
        let device = wrap(0xa1, &[wrap(0x80, &[1, 2, 3, 4]), wrap(0xa1, &[])].concat());
        let request = wrap(
            0xbf38,
            &[
                signed.as_slice(),
                &signature(key, &signed),
                signing,
                &fs::read(lab.join("identity").join(cert)).unwrap(),
                &wrap(0xa0, &device),
            ]
            .concat(),
        );
        let reply = self.store(&request);
        let mut response = single(single(&reply, 0xbf38).unwrap(), 0xa0).unwrap();
        next(&mut response, 0x30).unwrap();
        next(&mut response, 0x5f37).unwrap().raw.to_vec()
    }

    fn prepare(&mut self, lab: &Path, binding: &PrivateKey) -> Vec<u8> {
        let key = load_key(lab, "smdpp-data/certs/DPauth/SK_S_SM_DPauth_ECDSA_NIST.pem");
        let proof = self.authenticate(lab, "localhost", "dpauth.der", &key);
        let signed = wrap(0x30, &[wrap(0x80, TX), wrap(1, &[0])].concat());
        let request = wrap(
            0xbf21,
            &[
                signed.as_slice(),
                &signature(binding, &[signed.as_slice(), &proof].concat()),
                &fs::read(lab.join("identity/dppb.der")).unwrap(),
            ]
            .concat(),
        );
        let reply = self.store(&request);
        let mut response = single(single(&reply, 0xbf21).unwrap(), 0xa0).unwrap();
        let mut fields = next(&mut response, 0x30).unwrap().value;
        assert_eq!(next(&mut fields, 0x80).unwrap().value, TX);
        next(&mut fields, 0x5f49).unwrap().value.to_vec()
    }
}

fn load_key(lab: &Path, file: &str) -> PrivateKey {
    PrivateKey::from_pem(&fs::read(lab.join(file)).unwrap()).unwrap()
}

fn signature(key: &PrivateKey, message: &[u8]) -> Vec<u8> {
    wrap(
        0x5f37,
        &key.sign_prehash(&Sha256::digest(message), SignatureEncoding::Fixed)
            .unwrap(),
    )
}

// SGP.22 §2.6.4. Protect the fixture independently of the card's BSP receiver.
fn package(
    binding: &PrivateKey,
    card_point: &[u8],
    eid: [u8; 16],
    iccid: &[u8; 10],
    upp: &[u8],
) -> Vec<Vec<u8>> {
    let ephemeral = PrivateKey::generate(Curve::P256).unwrap();
    let crt = [wrap(0x80, &[0x88]), wrap(0x81, &[16]), wrap(0x84, &[1])].concat();
    let mut init = [
        wrap(0x82, &[1]),
        wrap(0x80, TX),
        wrap(0xa6, &crt),
        wrap(0x5f49, &ephemeral.public_point()),
    ]
    .concat();
    init.extend(signature(
        binding,
        &[init.as_slice(), &wrap(0x5f49, card_point)].concat(),
    ));
    let init = wrap(0xbf23, &init);
    let secret = ephemeral.agree(card_point).unwrap();
    let derive = |counter: u32| {
        Sha256::new()
            .chain_update(&*secret)
            .chain_update(counter.to_be_bytes())
            .chain_update([0x88, 16, 1, 1, 16])
            .chain_update(eid)
            .finalize()
    };
    let first = derive(1);
    let enc = &first[16..];
    let mac = &derive(2)[..16];
    let mut chain: [u8; 16] = first[..16].try_into().unwrap();
    let mut counter = 0u128;
    let mut protect = |tag, mut plain: Vec<u8>| {
        counter += 1;
        if tag != 0x88 {
            let mut iv = counter.to_be_bytes();
            cbc(enc, true, &[0; 16], &mut iv).unwrap();
            plain.push(0x80);
            plain.resize(plain.len().next_multiple_of(16), 0);
            cbc(enc, true, &iv, &mut plain).unwrap();
        }
        plain.extend([0; 8]);
        let mut field = wrap(tag, &plain);
        let mac_offset = field.len() - 8;
        let (data, authenticator) = field.split_at_mut(mac_offset);
        chain = cmac(mac, &[chain.as_slice(), data].concat()).unwrap();
        authenticator.copy_from_slice(&chain[..8]);
        field
    };
    let configure = wrap(0xa0, &protect(0x87, wrap(0xbf24, &[])));
    let metadata = wrap(
        0xbf25,
        &[
            wrap(0x5a, iccid),
            wrap(0x91, b"TCA"),
            wrap(0x92, b"Annex K"),
        ]
        .concat(),
    );
    let metadata = protect(0x88, metadata);
    let profile: Vec<_> = upp
        .chunks(224)
        .map(|chunk| protect(0x86, chunk.to_vec()))
        .collect();
    // SGP.22 §2.5.5. A1 and A3 are standalone headers. BF36 includes
    // InitialiseSecureChannel, with a declared length spanning all segments.
    let mut meta_header = vec![0xa1];
    put_length(&mut meta_header, metadata.len());
    let mut profile_header = vec![0xa3];
    put_length(&mut profile_header, profile.iter().map(Vec::len).sum());
    let mut segments = vec![
        vec![0xbf, 0x36],
        configure,
        meta_header,
        metadata,
        profile_header,
    ];
    segments.extend(profile);
    let length = init.len() + segments[1..].iter().map(Vec::len).sum::<usize>();
    put_length(&mut segments[0], length);
    segments[0].extend(init);
    segments
}

fn discovery(client: &mut LocalClient, lab: &Path) {
    let key = load_key(lab, "ds-test-key.pem");
    let proof = client.authenticate(lab, "ds.test.example", "dsauth.der", &key);
    if RSP_V3 {
        let signed = wrap(
            0x30,
            &[wrap(0x80, TX), wrap(0xa0, &wrap(0xa1, &[]))].concat(),
        );
        let sig = signature(&key, &[signed.as_slice(), &proof].concat());
        let verify = wrap(0xbf45, &[signed, sig].concat());
        assert_eq!(client.store(&verify), wrap(0xbf45, &wrap(0x80, &[])));
    }
    client.request(4, &[]);
}

fn assert_installed(receipt: &[u8]) {
    let mut outer = single(receipt, 0xbf37).unwrap();
    let mut fields = next(&mut outer, 0xbf27).unwrap().value;
    assert_eq!(single(outer, 0x5f37).unwrap().len(), 64);
    assert_eq!(next(&mut fields, 0x80).unwrap().value, TX);
    next(&mut fields, 0xbf2f).unwrap();
    next(&mut fields, 6).unwrap();
    assert_eq!(
        single(fields, 0xa2).unwrap(),
        parse_hex_octets("a01d4f10a0000005591010ffffffff890000100004093007a0053003800100").unwrap()
    );
}

#[test]
#[ignore = "requires the public SGP.26 laboratory from prepare-lab.py"]
fn discovery_cancel_disconnect_and_install_share_a_powered_modem() {
    let lab = PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
    let version = if RSP_V3 { 3 } else { 2 };
    let upp = fs::read(lab.join(format!("smdpp-data/upp/TCA-8.2.4.5-v{version}.der"))).unwrap();
    let iccid = vesta_profile::swap_iccid_nibbles(profile_iccid(&upp).unwrap());
    let inventory = wrap(0xbf2d, &wrap(0xa0, &wrap(0xe3, &wrap(0x5a, &iccid))));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("card.redb");
    let mut config = factory();
    config.eid = "89049032123451234512345678901235".parse().unwrap();
    let eid = config.eid.into_bytes();
    vesta_host::create_card(&path, &config).unwrap();
    let options = OpenOptions {
        identity: Some(DownloadIdentity {
            directory: lab.join("identity"),
            peer: PeerPolicy::SmdpAddress("localhost".into()),
            token: None,
        }),
    };
    let mut card = vesta_host::cli_support::into_reader(
        vesta_host::Card::open(&path, options.clone()).unwrap(),
    );
    let mut server = local::Server::listen(
        dir.path(),
        "/dev/null",
        1,
        LocalManagement { provisioning: true },
    )
    .unwrap();
    let socket = server.path().to_owned();
    let (remote, modem) = UnixStream::pair().unwrap();
    let stopped = AtomicBool::new(false);
    let receipts = std::thread::scope(|scope| {
        let task = scope.spawn(|| {
            let (mut peer, offer) = Peer::open(modem);
            peer.accept_and_power_up(&offer);
            assert_eq!(peer.exchange(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
            discovery(&mut LocalClient::open(&socket), &lab);

            let binding = load_key(&lab, "smdpp-data/certs/DPpb/SK_S_SM_DPpb_ECDSA_NIST.pem");
            let start = |client: &mut LocalClient| {
                let point = client.prepare(&lab, &binding);
                let mut segments = package(&binding, &point, eid, &iccid, &upp).into_iter();
                // Stop after the first protected profile fragment.
                for segment in segments.by_ref() {
                    assert!(client.store(&segment).is_empty());
                    if segment[0] == 0x86 {
                        break;
                    }
                }
                segments
            };
            let mut client = LocalClient::open(&socket);
            // Even with a signing identity, a virtual channel cannot run
            // memory reset, RPM or device-change commands via the RSP backend.
            for tag in [0x34, 0x3f, 0x44, 0x4b, 0x4d, 0x60, 0x62] {
                client.send(3, &[0x81, 0xe2, 0x91, 0, 3, 0xbf, tag, 0, 0]);
                client.receive(4);
            }
            if !RSP_V3 {
                client.send(3, &[0x81, 0xe2, 0x91, 0, 3, 0xbf, 0x45, 0, 0]);
                client.receive(4);
            }
            let _ = start(&mut client);
            let mut observer = LocalClient::open(&socket);
            observer.send(5, &[]);
            observer.receive(3);
            observer.send(3, &[0x81, 0xe2, 0x91, 0, 3, 0xbf, 0x2e, 0, 0]);
            observer.receive(3);
            assert_eq!(observer.store(LIST), wrap(0xbf2d, &[0xa0, 0]));
            let cancel = wrap(0xbf41, &[wrap(0x80, TX), wrap(0x81, &[0])].concat());
            let wrong = wrap(0xbf41, &[wrap(0x80, b"other"), wrap(0x81, &[0])].concat());
            assert_eq!(client.store(&wrong), wrap(0xbf41, &[0x81, 1, 5]));
            observer.send(5, &[]);
            observer.receive(3);
            let reply = client.store(&cancel);
            single(single(&reply, 0xbf41).unwrap(), 0xa0).unwrap();

            // A cancelled download releases its reservation without closing
            // the channel. A peer that disconnects mid-package does the same.
            assert_eq!(observer.request(5, &[]), [1]);
            let _ = start(&mut observer);
            drop(observer);
            assert_eq!(client.store(LIST), wrap(0xbf2d, &[0xa0, 0]));
            assert_eq!(client.store(RECEIPTS), wrap(0xbf2b, &[0xa0, 0]));

            // Knowing the previous owner's transaction ID does not authorize
            // another socket to cancel or continue its partially delivered BPP.
            let mut foreign = vec![0x81, 0xe2, 0x91, 0, cancel.len() as u8];
            foreign.extend(cancel);
            foreign.push(0);
            client.send(3, &foreign);
            client.receive(2);
            client.send(3, &[0x81, 0xe2, 0x91, 0, 2, 0x86, 0, 0]);
            client.receive(2);

            // A warm modem reset must revoke an incomplete download even
            // when the stale local client retains its open socket.
            let _ = start(&mut client);
            peer.indicate(0x27, &[1, 4, 0, 1, 0, 0, 0]);
            let reset = peer.request();
            peer.reply(&reset, OK);
            assert_eq!(peer.exchange(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
            client.send(5, &[]);
            client.receive(2);
            let mut fresh = LocalClient::open(&socket);
            assert_eq!(fresh.request(5, &[]), [1]);
            assert_eq!(fresh.store(LIST), wrap(0xbf2d, &[0xa0, 0]));
            assert_eq!(fresh.store(RECEIPTS), wrap(0xbf2b, &[0xa0, 0]));
            let mut segments = start(&mut fresh);
            assert_eq!(peer.exchange(&[0, 0x70, 0x80, 1, 0]), [0x90, 0]);
            let last = segments.next_back().unwrap();
            for segment in segments {
                assert!(fresh.store(&segment).is_empty());
            }
            let receipt = fresh.store(&last);
            assert_installed(&receipt);
            let receipts = wrap(0xbf2b, &wrap(0xa0, &receipt));
            assert_eq!(fresh.store(LIST), inventory);
            assert_eq!(fresh.store(RECEIPTS), receipts);
            assert_eq!(peer.exchange(&[0, 0x70, 0, 0, 1]), [1, 0x90, 0]);
            stopped.store(true, Ordering::Relaxed);
            peer.indicate(0x24, &[1, 4, 0, 1, 0, 0, 0]);
            peer.withdraw();
            receipts
        });
        let mut transport = Transport::attach(remote, "/dev/test").unwrap();
        let result = run(
            &mut transport,
            &mut card,
            Some(&mut server),
            &stopped,
            &mut 0,
            &mut Attempt::new("/dev/test", 1),
        );
        drop(transport);
        let receipts = task.join().unwrap();
        assert!(result.unwrap().is_none());
        receipts
    });
    drop(card);
    let mut reader =
        vesta_host::cli_support::into_reader(vesta_host::Card::open(&path, options).unwrap());
    reader.power_on();
    reader.set_protocol(vesta_ccid::Protocol::T0);
    assert_eq!(local::inspect_active(&mut reader), None);
    assert_eq!(local::inspect(&mut reader, LIST), inventory);
    assert_eq!(local::inspect(&mut reader, RECEIPTS), receipts);
    reader.power_off();
}
