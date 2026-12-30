"""RustCrypto operations for disposable laboratory credentials."""
from functools import cache
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


@cache
def executable():
    root = Path(__file__).resolve().parents[3]
    messages = subprocess.check_output(
        ["cargo", "build", "--locked", "--example", "fixture-crypto", "-p", "vesta-host",
         "--message-format=json-render-diagnostics"], cwd=root, text=True)
    for message in map(json.loads, messages.splitlines()):
        if (message["reason"] == "compiler-artifact" and message["target"]["name"] == "fixture-crypto"
                and message.get("executable")):
            return message["executable"]
    raise RuntimeError("Cargo did not report the fixture-crypto executable")


def run(action, *args, data=b""):
    return subprocess.check_output([executable(), action, *map(str, args)], input=data)


def ec_key(path, parameter=0):
    with TemporaryDirectory(dir=path.parent) as temp:
        key = Path(temp) / "key.pem"
        point = run("ec-key", parameter, key)
        key.replace(path)
    return point


def issue(template, key, subject, issuer, signer, destination, *options):
    destination.write_bytes(run("issue", key, issuer, signer, subject, *options, data=template))
