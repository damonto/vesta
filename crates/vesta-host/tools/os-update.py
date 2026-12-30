#!/usr/bin/env python3
"""Manage signed Vesta Linux simulator releases in a private local directory."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def version(info):
    fields = info['firmwareVersion']
    if (not isinstance(fields, list) or len(fields) != 3 or
            any(type(x) is not int or not 0 <= x <= 255 for x in fields)):
        raise ValueError('firmwareVersion must contain three octets')
    return fields


def verify(store, package, verifier):
    manifest = (package / 'release.json').read_bytes()
    digest = subprocess.check_output([verifier, 'release-signature', 'verify', store / 'eum.pem',
                                      package / 'release.sig', package / 'vesta'], input=manifest).decode('ascii').strip()
    info = json.loads(manifest)
    version(info)
    if (info['product'] != 'vesta-linux' or info['rspVersion'] != '3.1.0' or
            type(info['databaseFormat']) is not int or info['databaseFormat'] <= 0 or
            not isinstance(info['eum'], str) or not info['eum'].strip() or
            info['serviceImpact'] != 'unavailableDuringRestart' or info['rebootRequired'] is not True):
        raise ValueError('unsupported simulator release metadata')
    if digest != info['sha256']:
        raise ValueError('release image does not match signed digest')
    return info


def init(store, key, verifier):
    # Pin exactly the public key accepted by the local administrator.
    public = subprocess.check_output([verifier, 'release-signature', 'public-key', key])
    store.mkdir(mode=0o700)
    with (store / 'eum.pem').open('xb') as out:
        out.write(public)
        out.flush()
        os.fsync(out.fileno())
    sync_dir(store)
    sync_dir(store.parent)


def current(store, verifier):
    link = store / 'active'
    if not link.is_symlink():
        if link.exists():
            raise ValueError('invalid active release pointer')
        return None
    release = link.resolve(strict=True)
    if release.parent != store:
        raise ValueError('release outside OS store')
    info = verify(store, release, verifier)
    if (release / 'firmware.version').read_text() != '.'.join(map(str, version(info))):
        raise ValueError('installed firmware version differs from signed manifest')
    return info


def apply(store, package, verifier):
    previous = current(store, verifier)
    # Stage all received bytes before verification and activation. Each directory
    # has a unique name so a retry can proceed after an interrupted update.
    staged = Path(tempfile.mkdtemp(prefix='release-', dir=store))
    published = False
    try:
        for name in ('release.json', 'release.sig', 'vesta'):
            with (package / name).open('rb') as src, (staged / name).open('xb') as dst:
                shutil.copyfileobj(src, dst)
                if name == 'vesta':
                    os.fchmod(dst.fileno(), 0o700)
                dst.flush()
                os.fsync(dst.fileno())
        info = verify(store, staged, verifier)
        reported = subprocess.check_output([staged / 'vesta', '--version'], text=True).strip()
        if not reported.endswith(f"(SGP.22 {info['rspVersion']})"):
            raise ValueError('candidate RSP edition differs from the signed manifest')
        if previous:
            if version(info) <= version(previous):
                raise ValueError('release version must increase')
            if any(info[field] != previous[field] for field in ('eum', 'databaseFormat')):
                raise ValueError('EUM or card database format mismatch')
        # Exercise the actual candidate executable without opening a user's card.
        with tempfile.TemporaryDirectory(dir=store) as work:
            db = Path(work) / 'card.db'
            subprocess.run([staged / 'vesta', 'init', db, '89049032123451234512345678901235',
                            '--certification-data', '1.3.6.1.4.1.32473/Update test', ''], check=True)
            with sqlite3.connect(db) as card:
                if card.execute('PRAGMA user_version').fetchone() != (info['databaseFormat'],):
                    raise ValueError('candidate database format differs from the signed manifest')
        with (staged / 'firmware.version').open('x') as out:
            out.write('.'.join(map(str, version(info))))
            out.flush()
            os.fsync(out.fileno())
        sync_dir(staged)
        sync_dir(store)
        # The pointer and version floor change in a single same-filesystem rename.
        pointer = staged / 'next'
        pointer.symlink_to(staged.name)
        os.replace(pointer, store / 'active')
        published = True
        sync_dir(store)
        return info
    finally:
        if not published:
            shutil.rmtree(staged)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verifier', required=True, type=Path, help='trusted installed Vesta executable')
    parser.add_argument('store', type=Path)
    actions = parser.add_subparsers(dest='action', required=True)
    actions.add_parser('init').add_argument('public_key', type=Path)
    for name in ('inspect', 'apply'):
        actions.add_parser(name).add_argument('package', type=Path)
    actions.add_parser('status')
    actions.add_parser('serve').add_argument('arguments', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    store = args.store.resolve()
    verifier = args.verifier.resolve(strict=True)
    if args.action == 'init':
        init(store, args.public_key, verifier)
        return
    stat = store.stat()
    if stat.st_uid != os.geteuid() or stat.st_mode & 0o077:
        raise ValueError('OS store must be private to the current user')
    # Directory flock survives exec so a running managed reader excludes updates.
    lock = os.open(store, os.O_RDONLY | os.O_DIRECTORY)
    try:
        mode = fcntl.LOCK_EX if args.action == 'apply' else fcntl.LOCK_SH
        fcntl.flock(lock, mode | fcntl.LOCK_NB)
        if args.action == 'inspect':
            info = verify(store, args.package, verifier)
        elif args.action == 'apply':
            info = apply(store, args.package, verifier)
        else:
            info = current(store, verifier)
            if info is None:
                raise ValueError('no active release')
        if args.action == 'serve':
            image = (store / 'active/vesta').resolve(strict=True)
            os.set_inheritable(lock, True)
            env = dict(os.environ, VESTA_OS_STORE=str(store))
            os.execve(image, [str(image), 'serve', *args.arguments], env)
        print(json.dumps(info, sort_keys=True))
    finally:
        os.close(lock)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
