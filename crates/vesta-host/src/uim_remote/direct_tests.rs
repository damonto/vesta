//! Drive transport selection through a real Unix listener and a Linux pseudo-terminal.
use super::transport::{Transport, TransportMode};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::{SocketAddr, UnixListener};
use std::{
    mem::MaybeUninit,
    path::PathBuf,
    ptr, thread,
    time::{Duration, Instant},
};

fn pseudo_modem() -> (File, File, PathBuf) {
    let (mut master, mut slave) = (-1, -1);
    // openpty initializes both descriptors on success. Each File owns one descriptor.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
            )
        },
        0
    );
    let master = unsafe { File::from_raw_fd(master) };
    let slave = unsafe { File::from_raw_fd(slave) };
    let mut settings = MaybeUninit::uninit();
    // Disable terminal echo and line processing so all QMUX octets pass unchanged.
    unsafe {
        assert_eq!(libc::tcgetattr(slave.as_raw_fd(), settings.as_mut_ptr()), 0);
        let mut settings = settings.assume_init();
        libc::cfmakeraw(&mut settings);
        assert_eq!(
            libc::tcsetattr(slave.as_raw_fd(), libc::TCSANOW, &settings),
            0
        );
    }
    let path = std::fs::read_link(format!("/proc/self/fd/{}", slave.as_raw_fd())).unwrap();
    (master, slave, path)
}

// Match the CTL request against the wire layout and mirror
// the transaction ID the host assigned to the request.
fn control_reply(
    peer: &mut (impl Read + Write),
    message: u16,
    request_body: &[u8],
    reply_body: &[u8],
) {
    let mut header = [0; 12];
    peer.read_exact(&mut header).unwrap();
    assert_eq!(
        &header[..7],
        &[1, (11 + request_body.len()) as u8, 0, 0, 0, 0, 0]
    );
    assert_eq!(&header[8..10], &message.to_le_bytes());
    assert_eq!(&header[10..], &(request_body.len() as u16).to_le_bytes());
    let mut body = vec![0; request_body.len()];
    peer.read_exact(&mut body).unwrap();
    assert_eq!(body, request_body);
    header[1..3].copy_from_slice(&((11 + reply_body.len()) as u16).to_le_bytes());
    header[3] = 0x80;
    header[6] = 1;
    header[10..].copy_from_slice(&(reply_body.len() as u16).to_le_bytes());
    peer.write_all(&header).unwrap();
    peer.write_all(reply_body).unwrap();
}

#[test]
fn absent_proxy_opens_device_and_synchronizes_before_allocating_cid() {
    let dir = tempfile::tempdir().unwrap();
    let missing = SocketAddr::from_pathname(dir.path().join("proxy")).unwrap();
    check_direct(&missing, TransportMode::Auto);
}

#[test]
fn direct_skips_a_listening_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("proxy")).unwrap();
    check_direct(&listener.local_addr().unwrap(), TransportMode::Direct);
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn proxy_does_not_try_the_device_when_the_socket_disappears() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("proxy")).unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let err = Transport::open_at(
        "/dev/nonexistent-test-modem",
        &address,
        TransportMode::Proxy,
    )
    .err()
    .unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
}

fn check_direct(address: &SocketAddr, mode: TransportMode) {
    let (mut master, slave, path) = pseudo_modem();
    let modem = thread::spawn(move || {
        control_reply(&mut master, 0x27, &[], &[2, 4, 0, 0, 0, 0, 0]);
        control_reply(
            &mut master,
            0x22,
            &[1, 1, 0, 0x32],
            &[2, 4, 0, 0, 0, 0, 0, 1, 2, 0, 0x32, 7],
        );
        // A slot-1 CONNECT indication uses the allocated service CID.
        master
            .write_all(&[
                1, 19, 0, 0x80, 0x32, 7, 4, 0, 0, 0x23, 0, 7, 0, 1, 4, 0, 1, 0, 0, 0,
            ])
            .unwrap();
        let mut release = [0; 17];
        master.read_exact(&mut release).unwrap();
        assert_eq!(&release[8..], &[0x23, 0, 5, 0, 1, 2, 0, 0x32, 7]);
    });
    let mut transport = Transport::open_at(path.to_str().unwrap(), address, mode).unwrap();
    drop(slave);
    assert_eq!(transport.mode(), TransportMode::Direct);
    let frame = transport
        .receive(Instant::now() + Duration::from_secs(5))
        .unwrap()
        .unwrap();
    assert_eq!((frame.message, frame.flags, frame.cid), (0x23, 4, 7));
    assert_eq!(frame.body, [1, 4, 0, 1, 0, 0, 0]);
    drop(transport);
    modem.join().unwrap();
}

#[test]
fn reachable_proxy_rejection_is_reported_without_falling_back() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("proxy")).unwrap();
    let address = listener.local_addr().unwrap();
    let device = "/dev/nonexistent-test-modem";
    let proxy = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut path = vec![1, device.len() as u8, 0];
        path.extend_from_slice(device.as_bytes());
        control_reply(&mut stream, 0xff00, &path, &[2, 4, 0, 1, 0, 3, 0]);
    });
    let err = Transport::open_at(device, &address, TransportMode::Auto)
        .err()
        .expect("proxy refused");
    proxy.join().unwrap();
    assert!(err.to_string().contains("0x0003"), "{err}");
}
