#![cfg(target_os = "linux")]

mod common;

use common::vesta;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn init(path: &Path) {
    assert!(vesta()
        .arg("init")
        .arg(path)
        .arg("89049032123451234512345678901235")
        .args(["--certification-data", "1.3.6.1.4.1.32473/vpcd test", ""])
        .status()
        .unwrap()
        .success());
}

fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                return stream;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(error) => panic!("vpcd connection: {error}"),
        }
    }
}

fn send(stream: &mut TcpStream, payload: &[u8]) {
    stream
        .write_all(&(payload.len() as u16).to_be_bytes())
        .unwrap();
    stream.write_all(payload).unwrap();
}

fn receive(stream: &mut TcpStream) -> Vec<u8> {
    let mut length = [0; 2];
    stream.read_exact(&mut length).unwrap();
    let mut response = vec![0; u16::from_be_bytes(length) as usize];
    stream.read_exact(&mut response).unwrap();
    response
}

#[test]
fn client_reconnects_with_fresh_channels_and_exits_on_sigterm() {
    for protocol in ["t0", "t1"] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("vesta.redb");
        let contact = if protocol == "t0" {
            init(&path);
            vesta_host::Protocol::T0
        } else {
            let mut config =
                vesta_host::FactoryConfig::new("89049032123451234512345678901235").unwrap();
            config.certification_data = Some(("1.3.6.1.4.1.32473/vpcd test".into(), String::new()));
            vesta_host::create_card(&path, &config).unwrap();
            vesta_host::Protocol::T1
        };
        let sdk_response = {
            let mut card = vesta_host::Card::open(&path, Default::default()).unwrap();
            let mut session = card.power_on(contact).unwrap();
            session.transmit(&[0, 0x70, 0, 0, 1]).unwrap()
        };
        assert_eq!(sdk_response.as_bytes(), [1, 0x90, 0]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut server = Server(
            vesta()
                .arg("serve")
                .arg(&path)
                .args([
                    "--vpcd",
                    &format!("localhost:{}", address.port()),
                    "--vpcd-protocol",
                    protocol,
                ])
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut stream = accept(&listener);
        send(&mut stream, &[1]);
        send(&mut stream, &[0, 0x70, 0, 0, 1]);
        assert_eq!(receive(&mut stream), sdk_response.as_bytes());
        drop(stream);
        let mut stream = accept(&listener);
        send(&mut stream, &[4]);
        let atr = receive(&mut stream);
        assert_eq!(atr[3] & 15, u8::from(protocol == "t1"));
        send(&mut stream, &[1]);
        send(&mut stream, &[0, 0x70, 0, 0, 1]);
        assert_eq!(receive(&mut stream), sdk_response.as_bytes());
        assert!(Command::new("kill")
            .args(["-TERM", &server.0.id().to_string()])
            .status()
            .unwrap()
            .success());
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = server.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(Instant::now() < deadline, "vpcd did not stop");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn initial_connection_failure_exits_instead_of_retrying() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vesta.redb");
    init(&path);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let output = vesta()
        .arg("serve")
        .arg(&path)
        .args(["--vpcd", &address.to_string()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("vpcd on"));
    assert!(!stderr.contains("Reconnecting"));
}
