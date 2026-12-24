"""Create a one-run TLS CA, loopback leaf and full issuer CRL for the CLI."""

import ssl
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


@contextmanager
def local_tls(directory):
    class DistributionPoint(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(crl)

    with ThreadingHTTPServer(("127.0.0.1", 0), DistributionPoint) as http:
        now = datetime.now(timezone.utc)
        issuer = ec.generate_private_key(ec.SECP256R1())
        leaf = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Vesta temporary TLS CA")])
        ski = x509.SubjectKeyIdentifier.from_public_key(issuer.public_key())
        aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)

        def cert(subject, key):
            return (
                x509.CertificateBuilder()
                .issuer_name(name)
                .subject_name(subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(days=1))
            )

        ca = (
            cert(name, issuer)
            .add_extension(x509.BasicConstraints(True, 0), True)
            .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
            .add_extension(ski, False)
            .sign(issuer, hashes.SHA256())
        )
        point = x509.DistributionPoint(
            [x509.UniformResourceIdentifier(f"http://127.0.0.1:{http.server_port}/root.crl")],
            None,
            None,
            None,
        )
        server = (
            cert(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]), leaf)
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("dp.vesta.test"), x509.DNSName("ds.vesta.test")]),
                False,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), True)
            .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf.public_key()), False)
            .add_extension(x509.CRLDistributionPoints([point]), False)
            .add_extension(aki, False)
            .sign(issuer, hashes.SHA256())
        )
        crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(name)
            .last_update(now - timedelta(minutes=1))
            .next_update(now + timedelta(days=1))
            .add_extension(aki, False)
            .add_extension(x509.CRLNumber(1), False)
            .sign(issuer, hashes.SHA256())
            .public_bytes(serialization.Encoding.DER)
        )
        for filename, certificate in [("ca.pem", ca), ("tls.pem", server)]:
            (directory / filename).write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        (directory / "key.pem").write_bytes(
            leaf.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / "tls.pem", directory / "key.pem")
        Thread(target=http.serve_forever, daemon=True).start()
        try:
            yield context
        finally:
            http.shutdown()


@contextmanager
def proxy_to_peer(destination):
    import select
    import socket

    class Router(BaseHTTPRequestHandler):
        def do_CONNECT(self):
            if self.path not in ("dp.vesta.test:443", "ds.vesta.test:443"):
                return self.send_error(403)
            with socket.create_connection(("127.0.0.1", destination)) as upstream:
                self.send_response(200)
                self.end_headers()
                while True:
                    ready, _, _ = select.select([self.connection, upstream], [], [], 30)
                    if not ready:
                        return
                    for reader in ready:
                        data = reader.recv(65536)
                        if not data:
                            return
                        (upstream if reader is self.connection else self.connection).sendall(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Router) as router:
        Thread(target=router.serve_forever, daemon=True).start()
        try:
            yield f"http://127.0.0.1:{router.server_port}"
        finally:
            router.shutdown()
