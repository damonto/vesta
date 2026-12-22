#!/usr/bin/env python3
"""Run lpac over PC/SC, using a certificate-verifying ES9+ HTTPS transport."""
import argparse
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
from urllib.parse import urlsplit


def exchange(request, authority, context, port=None, *, loopback=False):
    url = urlsplit(request["url"])
    if (url.scheme != "https" or url.netloc != authority or url.username
            or url.fragment or url.query or not url.path.startswith("/gsma/rsp2/es9plus/")):
        raise ValueError("unexpected ES9+ destination")
    headers = {}
    for line in request["headers"]:
        name, value = line.split(":", 1)
        headers[name.strip()] = value.strip()
    body = bytes.fromhex(request["tx"])
    conn = http.client.HTTPSConnection(url.hostname, port or url.port, timeout=30, context=context)
    if loopback:
        # Route the TCP connection locally while retaining the RSP name for TLS verification.
        conn._create_connection = lambda addr, timeout, source: socket.create_connection(
            ("127.0.0.1", port), timeout, source)
    try:
        conn.request("POST", url.path, body, headers)
        response = conn.getresponse()
        data = response.read(16 * 1024 * 1024 + 1)
        if len(data) > 16 * 1024 * 1024:
            raise ValueError("ES9+ response exceeds test limit")
        return {"rcode": response.status, "rx": data.hex()}
    finally:
        conn.close()


def run_client(command, exchange_packet):
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, env=dict(os.environ, LPAC_APDU="pcsc", LPAC_HTTP="stdio")) as proc:
        try:
            for line in proc.stdout:
                packet = json.loads(line)
                if packet["type"] == "http":
                    result = exchange_packet(packet["payload"])
                    proc.stdin.write(json.dumps({"type": "http", "payload": result}) + "\n")
                    proc.stdin.flush()
                else:
                    print(line, end="", flush=True)
            return proc.wait()
        finally:
            if proc.poll() is None:
                proc.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--server", required=True, help="TLS host or host:port")
    parser.add_argument("--loopback-port", type=int, help="local SM-DP+ TCP port; verify TLS against --server")
    parser.add_argument("command", nargs="+", help="lpac executable and arguments")
    args = parser.parse_args()
    context = ssl.create_default_context(cafile=args.ca)
    return run_client(args.command, lambda packet: exchange(packet, args.server, context, args.loopback_port,
                                                                loopback=args.loopback_port is not None))


if __name__ == "__main__":
    sys.exit(main())
