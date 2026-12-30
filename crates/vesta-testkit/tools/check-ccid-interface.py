#!/usr/bin/env python3
"""Check CCID interface reselection on a fresh Vesta card through Linux USB/IP."""
import argparse
from pathlib import Path
import runpy
import sys
import tempfile

from lab_card import init_command

tools = Path(__file__).resolve().parent
linux = runpy.run_path(str(tools / 'check-linux.py'))
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--vesta', default='vesta')
parser.add_argument('--port', default=3269, type=int)
args = parser.parse_args()
with tempfile.TemporaryDirectory(prefix='vesta-ccid-interface-') as directory:
    probe = Path(directory) / 'probe'
    db = Path(directory) / 'vesta.redb'
    linux['run']('cc', '-std=c11', '-Wall', '-Wextra', '-Werror',
                 tools / 'ccid-interface.c', '-o', probe)
    linux['run'](*init_command(args.vesta, db, linux['EID']))
    with linux['mounted_exporter'](args.port, [args.vesta, 'serve', db, '--listen-address',
                                             f'127.0.0.1:{args.port}']) as node:
        linux['run'](probe, node)
        linux['run'](sys.executable, linux['PCSC'], 'pcsc_scan', '-r')
