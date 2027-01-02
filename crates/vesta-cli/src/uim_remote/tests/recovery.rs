//! Exercise DMS and WDS over the same proxy protocol as the reader.
use super::{Peer, Progress::*, Transport, OK};
use crate::uim_remote::recovery::Recovery;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

#[test]
fn only_consecutive_denials_after_activation_trigger_recovery() {
    let mut recovery = Recovery::default();
    for progress in [Accepted, OfferDenied, OfferDenied, OfferDenied, Activated] {
        assert!(!recovery.record(progress));
    }
    for interruption in [Connecting, Accepted, Activated] {
        assert!(!recovery.record(OfferDenied));
        assert!(!recovery.record(OfferDenied));
        assert!(!recovery.record(interruption));
    }
    assert!(!recovery.record(OfferDenied));
    assert!(!recovery.record(OfferDenied));
    assert!(recovery.record(OfferDenied));
}

impl Peer {
    fn query(&mut self, service: u8, message: u8, value: &[u8]) {
        let request = self.request();
        assert_eq!(&request[4..6], &[service, 7]);
        assert_eq!(&request[9..], &[message, 0, 0, 0]);
        let mut stale = request.clone();
        stale[7] ^= 1;
        self.reply(&stale, &[2, 4, 0, 1, 0, 3, 0]);
        self.reply(&request, &[OK, &[1, value.len() as u8, 0], value].concat());
    }

    fn mode_request(&mut self, mode: u8) -> Vec<u8> {
        let request = self.request();
        assert_eq!(&request[4..6], &[2, 7]);
        assert_eq!(&request[9..], &[0x2e, 0, 4, 0, 1, 1, 0, mode]);
        request
    }

    fn set_mode(&mut self, mode: u8, result: &[u8]) {
        let request = self.mode_request(mode);
        self.reply(&request, result);
    }

    fn released(&mut self, service: u8) {
        assert_eq!(&self.request()[8..], &[0x23, 0, 5, 0, 1, 2, 0, service, 7]);
    }
}

const DENIED: &[u8] = &[2, 4, 0, 1, 0, 0x52, 0];

struct Proxy<'a> {
    peers: mpsc::Receiver<UnixStream>,
    stop: &'a AtomicBool,
    changed: &'a AtomicBool,
}

impl Proxy<'_> {
    fn accept(&self, service: u8) -> Peer {
        Peer::allocate(self.peers.recv().unwrap(), service)
    }

    fn packet_status(&self, status: u8) {
        let mut wds = self.accept(1);
        wds.query(1, 0x22, &[status]);
        wds.released(1);
    }

    fn idle(&self) -> Peer {
        self.packet_status(1);
        let mut dms = self.accept(2);
        dms.query(2, 0x2d, &[0]);
        dms
    }
}

fn try_reset(
    recovery: &mut Recovery,
    scenario: impl FnOnce(Proxy<'_>) + Send,
) -> std::io::Result<bool> {
    let stop = AtomicBool::new(false);
    let changed = AtomicBool::new(false);
    let (tx, peers) = mpsc::channel();
    let proxy = Proxy {
        peers,
        stop: &stop,
        changed: &changed,
    };
    std::thread::scope(|scope| {
        scope.spawn(move || scenario(proxy));
        recovery.reset_if_idle(
            &stop,
            || !changed.load(Ordering::Relaxed),
            move |service| {
                let (client, peer) = UnixStream::pair()?;
                tx.send(peer).unwrap();
                Transport::attach_service(client, "/dev/test", service)
            },
        )
    })
}

fn recover(scenario: impl FnOnce(Proxy<'_>) + Send) -> std::io::Result<bool> {
    let mut recovery = Recovery::default();
    recovery.record(Activated);
    let result = try_reset(&mut recovery, scenario);
    if !matches!(result, Ok(false)) {
        for _ in 0..6 {
            assert!(!recovery.record(OfferDenied));
        }
    }
    result
}

#[test]
fn reset_requires_positive_packet_and_mode_checks_without_querying_the_model() {
    assert!(!recover(|proxy| proxy.packet_status(2)).unwrap());
    assert!(!recover(|proxy| {
        proxy.packet_status(1);
        let mut dms = proxy.accept(2);
        dms.query(2, 0x2d, &[3]);
        dms.released(2);
    })
    .unwrap());
    assert!(recover(|proxy| {
        let mut dms = proxy.idle();
        dms.set_mode(3, OK);
        dms.set_mode(4, OK);
        dms.released(2);
    })
    .unwrap());
}

#[test]
fn failed_or_incomplete_queries_do_not_consume_the_reset_attempt() {
    let mut recovery = Recovery::default();
    recovery.record(Activated);
    for (service, message) in [(1, 0x22), (2, 0x2d)] {
        for reply in [DENIED, OK] {
            assert!(!recovery.record(OfferDenied));
            assert!(!recovery.record(OfferDenied));
            assert!(recovery.record(OfferDenied));
            try_reset(&mut recovery, |proxy| {
                if service == 2 {
                    proxy.packet_status(1);
                }
                let mut client = proxy.accept(service);
                let query = client.request();
                assert_eq!(&query[9..], &[message, 0, 0, 0]);
                client.reply(&query, reply);
                client.released(service);
            })
            .unwrap_err();
        }
    }
}

#[test]
fn stop_or_replacement_during_preflight_prevents_writes() {
    for stop in [true, false] {
        let reset = recover(|proxy| {
            proxy.packet_status(1);
            let mut dms = proxy.accept(2);
            let flag = if stop { proxy.stop } else { proxy.changed };
            flag.store(true, Ordering::Relaxed);
            dms.query(2, 0x2d, &[0]);
            dms.released(2);
        })
        .unwrap();
        assert!(!reset);
    }
}

#[test]
fn rejected_offline_never_causes_an_online_write() {
    recover(|proxy| {
        let mut dms = proxy.idle();
        dms.set_mode(3, DENIED);
        dms.released(2);
    })
    .unwrap_err();
}

#[test]
fn lost_offline_reply_rechecks_the_modem_without_replaying_the_write() {
    for mode in [0, 3] {
        recover(|proxy| {
            let mut dms = proxy.idle();
            dms.mode_request(3);
            drop(dms);
            let mut fresh = proxy.accept(2);
            fresh.query(2, 0x2d, &[mode]);
            if mode == 3 {
                fresh.set_mode(0, OK);
            }
            fresh.released(2);
        })
        .unwrap_err();
    }
}

#[test]
fn stop_or_rejected_reset_restores_online() {
    for stop in [true, false] {
        recover(|proxy| {
            let mut dms = proxy.idle();
            let offline = dms.mode_request(3);
            proxy.stop.store(stop, Ordering::Relaxed);
            dms.reply(&offline, OK);
            if !stop {
                dms.set_mode(4, DENIED);
            }
            dms.query(2, 0x2d, &[3]);
            dms.set_mode(0, OK);
            dms.released(2);
        })
        .unwrap_err();
    }
}

#[test]
fn lost_reset_reply_never_replays_reset_or_writes_to_a_replacement() {
    for changed in [false, true] {
        recover(|proxy| {
            let mut dms = proxy.idle();
            dms.set_mode(3, OK);
            dms.mode_request(4);
            drop(dms);
            let mut fresh = proxy.accept(2);
            proxy.changed.store(changed, Ordering::Relaxed);
            fresh.query(2, 0x2d, &[3]);
            if !changed {
                fresh.set_mode(0, OK);
            }
            fresh.released(2);
        })
        .unwrap_err();
    }
}
