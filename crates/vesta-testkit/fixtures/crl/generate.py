"""Regenerate public CRL test vectors from the SGP.26 Variant O test CI."""
from datetime import datetime, timezone
from pathlib import Path
from zipfile import ZipFile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

dest = Path(__file__).resolve().parent
archive = dest.parent / "standards/SGP.26_v3.0.2-2026_files_v2.zip"
with ZipFile(archive) as z:
    def read(name):
        suffix = "/Valid Test Cases/Variant O/" + name
        [member] = [n for n in z.namelist() if n.endswith(suffix)]
        return z.read(member)

    ci = x509.load_der_x509_certificate(read("CI/CERT_CI_SIG_NIST.der"))
    dp = x509.load_der_x509_certificate(read("SM-DP+/SM_DPauth/CERT_S_SM_DPauth_VARO_SIG_NIST.der"))
    key = serialization.load_pem_private_key(read("CI/SK_CI_SIG_NIST.pem"), password=None)

encoding = serialization.Encoding.DER
(dest / "ci.der").write_bytes(ci.public_bytes(encoding))
(dest / "dp.der").write_bytes(dp.public_bytes(encoding))
kid = ci.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
uri = "http://ci.test.example.com/CRL-1.crl"


def issue(name, start=2026, stop=2040, *, revoked=False, url=uri, ca_only=False, aki=kid):
    def jan1(year):
        return datetime(year, 1, 1, tzinfo=timezone.utc)

    builder = (x509.CertificateRevocationListBuilder()
               .issuer_name(ci.subject)
               .last_update(jan1(start))
               .next_update(jan1(stop))
               .add_extension(x509.AuthorityKeyIdentifier(aki, None, None), critical=True)
               .add_extension(x509.CRLNumber(1), critical=False)
               .add_extension(x509.IssuingDistributionPoint(
                   [x509.UniformResourceIdentifier(url)], None, False, ca_only, None, False, False),
                              critical=True))
    if revoked:
        entry = (x509.RevokedCertificateBuilder()
                 .serial_number(dp.serial_number)
                 .revocation_date(jan1(start))
                 .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False)
                 .build())
        builder = builder.add_revoked_certificate(entry)
    (dest / f"{name}.crl").write_bytes(builder.sign(key, hashes.SHA256()).public_bytes(encoding))


issue("good")
issue("revoked", start=2027, revoked=True)
issue("other-scope", url=uri + ".other")
issue("ca-only", ca_only=True)
issue("wrong-key-id", start=2035, aki=bytes(len(kid)))
issue("expired", start=2024, stop=2025)
issue("after-cert-expiry", start=2035)
