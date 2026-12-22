#!/usr/bin/env python3
"""Run a PC/SC client against Vesta with a private, unprivileged Linux pcscd."""
import argparse
import json
from contextlib import contextmanager, ExitStack, suppress
import ctypes
import os
from pathlib import Path
import plistlib
import signal
import sys
import shutil
import subprocess
import tempfile
import time


@contextmanager
def private_daemon(drivers, socket_dir, usb_node):
    socket_dir.mkdir()
    daemon = ['bwrap', '--die-with-parent', '--ro-bind', '/', '/',
              '--dev-bind', '/dev', '/dev']
    if not Path('/run/pcscd').is_dir():
        # A host without an active pcscd has no mount point in its read-only /run.
        daemon.extend(['--tmpfs', '/run'])
        if Path('/run/udev').is_dir():
            daemon.extend(['--ro-bind', '/run/udev', '/run/udev'])
    daemon.extend(['--bind', str(socket_dir), '/run/pcscd',
                   '--setenv', 'PCSCLITE_HP_DROPDIR', str(drivers)])
    if usb_node is not None:
        # libccid must only be able to open this import, even if another
        # identical virtual reader appears between enumeration and the APDU.
        visible = socket_dir.parent / (socket_dir.name + '-usb')
        (visible / usb_node.parent.name).mkdir(parents=True)
        (visible / usb_node.parent.name / usb_node.name).touch()
        daemon.extend(['--ro-bind', str(visible), '/dev/bus/usb',
                       '--dev-bind', str(usb_node), str(usb_node)])
    # bwrap writes the child's host PID before exec. Killing its launcher
    # would SIGKILL pcscd before libccid can finish its current USB transfer.
    with tempfile.TemporaryFile() as info:
        daemon.extend(['--info-fd', str(info.fileno()), 'pcscd', '--foreground', '--disable-polkit'])
        service = subprocess.Popen(daemon, stdout=sys.stderr, pass_fds=(info.fileno(),), start_new_session=True)
        try:
            sock = socket_dir / 'pcscd.comm'
            for _ in range(100):
                if service.poll() is not None:
                    raise SystemExit('isolated pcscd exited before creating its socket')
                if sock.exists():
                    break
                time.sleep(0.05)
            else:
                raise SystemExit('waiting for the isolated pcscd socket timed out')
            info.seek(0)
            daemon_fd = os.pidfd_open(json.load(info)['child-pid'])
            try:
                yield dict(os.environ, PCSCLITE_CSOCK_NAME=str(sock))
            finally:
                try:
                    with suppress(ProcessLookupError):
                        signal.pidfd_send_signal(daemon_fd, signal.SIGTERM)
                finally:
                    os.close(daemon_fd)
                service.wait(timeout=10)
        finally:
            if service.poll() is None:
                service.terminate()
            service.wait()


def reader_ready(env):
    if not shutil.which('pcsc_scan'):
        return True
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            probe = subprocess.run(['pcsc_scan', '-r'], env=env, capture_output=True, timeout=1)
            if probe.returncode == 0 and b'Vesta eUICC' in probe.stdout:
                return True
        except subprocess.TimeoutExpired:
            pass
        time.sleep(0.05)
    return False


def reselect_interface(node):
    # A daemon can release the interface with an unread SlotStatus. Re-select
    # alternate zero on this import to retire that response before discovery.
    usb = ctypes.CDLL('libusb-1.0.so.0')
    context = ctypes.c_void_p()
    handle = ctypes.c_void_p()

    def check(code):
        if code < 0:
            usb.libusb_error_name.restype = ctypes.c_char_p
            raise RuntimeError(f'CCID interface recovery on {node}: {usb.libusb_error_name(code).decode()}')

    with ExitStack() as cleanup:
        check(usb.libusb_init(ctypes.byref(context)))
        cleanup.callback(usb.libusb_exit, context)
        device = os.open(node, os.O_RDWR)
        cleanup.callback(os.close, device)
        descriptor = os.pread(device, 18, 0)
        if descriptor[:2] != bytes([18, 1]) or descriptor[8:12] != bytes.fromhex('09120100'):
            raise RuntimeError(f'{node} does not have the Vesta test VID/PID')
        check(usb.libusb_wrap_sys_device(context, ctypes.c_ssize_t(device), ctypes.byref(handle)))
        cleanup.callback(usb.libusb_close, handle)
        check(usb.libusb_claim_interface(handle, 0))
        cleanup.callback(usb.libusb_release_interface, handle, 0)
        check(usb.libusb_set_interface_alt_setting(handle, 0, 0))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bundle', type=Path,
                        default=Path('/usr/lib/pcsc/drivers/ifd-ccid.bundle'),
                        help='installed distribution libccid bundle')
    parser.add_argument('client', nargs=argparse.REMAINDER,
                        help='PC/SC client command and arguments, e.g. lpac chip info')
    args = parser.parse_args()
    if not args.client or os.geteuid() == 0:
        parser.error('run as the normal test user and supply a client command')
    usb_node = None
    if device := os.environ.get('VESTA_TEST_USB_DEVICE'):
        usb_node = Path(device)
        if (usb_node.parent.parent != Path('/dev/bus/usb') or not usb_node.name.isdecimal()
                or not usb_node.parent.name.isdecimal() or not usb_node.is_char_device()):
            parser.error('VESTA_TEST_USB_DEVICE must identify an enumerated Linux USB device node')
    # pcscd binds inside its private mount, but clients use the host pathname.
    # A deep TMPDIR can exceed the Linux sockaddr_un.sun_path limit.
    socket_root = os.environ.get('VESTA_PCSC_TMPDIR', '/tmp')
    with tempfile.TemporaryDirectory(prefix='vesta-pcsc-', dir=socket_root) as temp:
        base = Path(temp)
        source = args.bundle / 'Contents'
        drivers = base / 'drivers'
        target = drivers / 'ifd-ccid.bundle/Contents'
        target.mkdir(parents=True)
        with (source / 'Info.plist').open('rb') as f:
            cfg = plistlib.load(f)
        cfg.update(ifdVendorID=['0x1209'], ifdProductID=['0x0001'],
                   ifdFriendlyName=['Vesta eUICC'])
        with (target / 'Info.plist').open('wb') as f:
            plistlib.dump(cfg, f)
        (target / 'Linux').symlink_to((source / 'Linux').resolve(strict=True), target_is_directory=True)
        # Retry reader discovery before starting the client. A download, install,
        # or other state-changing client command must run exactly once.
        for attempt in range(2):
            if attempt and usb_node is not None:
                reselect_interface(usb_node)
                print(f'Reselected CCID interface on {usb_node} before retrying discovery', file=sys.stderr)
            with private_daemon(drivers, base / f'run-{attempt}', usb_node) as env:
                if reader_ready(env):
                    return subprocess.run(args.client, env=env).returncode
        raise SystemExit('isolated pcscd did not enumerate Vesta after two starts')


if __name__ == '__main__':
    raise SystemExit(main())
