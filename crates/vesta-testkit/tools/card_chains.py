"""SGP.26 card-signing laboratories with correctly ordered constrained RDNs."""
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

import fixture_crypto


def prepare_card_chains(lab, archive):
    with ZipFile(archive) as fixtures, TemporaryDirectory(dir=lab) as temp:
        work = Path(temp)
        base = next(n for n in fixtures.namelist() if n.endswith("/Valid Test Cases/Variants A_B_C/"))

        def read(name):
            return fixtures.read(base + name)

        def issue(key, subject, issuer, issuer_key, template, destination):
            (work / "key.pem").write_bytes(key)
            (work / "issuer-key.pem").write_bytes(issuer_key)
            fixture_crypto.issue(template, work / "key.pem", subject, issuer, work / "issuer-key.pem",
                                 destination, "--days", 365)

        def issue_crl(destination, cert, key, url, ca_only, date):
            (work / "ca.der").write_bytes(cert)
            (work / "ca-key.pem").write_bytes(key)
            options = ["--ca-only"] if ca_only else []
            destination.write_bytes(fixture_crypto.run("crl", work / "ca.der", work / "ca-key.pem", date, url, *options))

        for variant in "ABC":
            prefix = f"Variant {variant}/"
            card = lab / f"variant-{variant.lower()}-card"
            identity = card / "identity"
            identity.mkdir(parents=True)
            (identity / "ds-address").hardlink_to(lab / "identity/ds-address")
            for service, role in [("DP", "auth"), ("DP", "pb"), ("DS", "auth")]:
                entity = "SM-DP+" if service == "DP" else "SM-DS"
                files = prefix + f"{entity}/SM_{service}{role}/"
                (identity / f"{service.lower()}{role}.der").write_bytes(
                    read(files + f"CERT_S_SM_{service}{role}_VAR{variant}_SIG_NIST.der"))
                key = "ds-test-key.pem" if service == "DS" else f"dp-{role}-key.pem"
                (card / key).write_bytes(read(files + f"SK_S_SM_{service}{role}_SIG_NIST.pem"))
            for service, entity in [("DP", "SM-DP+"), ("DS", "SM-DS")]:
                if variant in "AC":
                    (identity / f"{service.lower()}-subca.der").write_bytes(read(
                        prefix + f"{entity}/SM_{service}SubCA/CERT_SM_{service}SubCA_VAR{variant}_SIG_NIST.der"))
                if variant in "BC":
                    (identity / f"{service.lower()}-ci-subca.der").write_bytes(read("CI_subCA/CERT_CISubCA_SIG_NIST.der"))
            upp = card / "smdpp-data/upp"
            upp.mkdir(parents=True)
            (upp / "VESTA.der").hardlink_to(lab / "smdpp-data/upp/VESTA.der")
            (identity / "ci.der").write_bytes(read("CI/CERT_CI_SIG_NIST.der"))
            if variant in "BC":
                (identity / "ci-subca.der").write_bytes(read("CI_subCA/CERT_CISubCA_SIG_NIST.der"))
            issuer = identity / "eum.der"
            issuer.write_bytes(read(prefix + f"EUM/CERT_EUM_VAR{variant}_SIG_NIST.der"))
            issuer_key = read(prefix + "EUM/SK_EUM_SIG_NIST.pem")
            if variant in "AC":
                sub_key = read(prefix + "EUM_SUB_CA/SK_EUMSubCA_SIG_NIST.pem")
                sub = identity / "eum-subca.der"
                issue(sub_key, "CN=Lab EUM SubCA,O=RSP Test EUM", issuer, issuer_key,
                      read(prefix + f"EUM_SUB_CA/CERT_EUMSubCA_VAR{variant}_SIG_NIST.der"), sub)
                issuer, issuer_key = sub, sub_key
            key = read(prefix + "EUICC/SK_EUICC_SIG_NIST.pem")
            (identity / "euicc-key.pem").write_bytes(key)
            issue(key, "CN=Lab eUICC,serialNumber=89049032123451234512345678901235,O=RSP Test EUM",
                  issuer, issuer_key, read(prefix + f"EUICC/CERT_EUICC_VAR{variant}_SIG_NIST.der"), identity / "euicc.der")

            # Each stapled list covers the chain presented by this server.
            # For B the CI SubCA signs the leaf directly; for C it signs the service SubCA.
            issuers = [("root", "CI/", "CERT_CI_SIG_NIST.der", "SK_CI_SIG_NIST.pem",
                        "ci", True, "2026-01-01T00:00:00Z")]
            if variant in "BC":
                issuers.append(("ci-subca", "CI_subCA/", "CERT_CISubCA_SIG_NIST.der", "SK_CISubCA_SIG_NIST.pem",
                                "ci", variant == "C", "2026-02-01T00:00:00Z"))
            if variant in "AC":
                for service, entity in [("DP", "SM-DP+"), ("DS", "SM-DS")]:
                    issuers.append((service.lower(), prefix + f"{entity}/SM_{service}SubCA/",
                                    f"CERT_SM_{service}SubCA_VAR{variant}_SIG_NIST.der",
                                    f"SK_SM_{service}SubCA_SIG_NIST.pem", f"sm{service.lower()}",
                                    False, "2026-03-01T00:00:00Z"))
            for name, path, cert, key, host, ca_only, date in issuers:
                issue_crl(card / f"{name}.crl", read(path + cert), read(path + key),
                          f"http://{host}.test.example.com/CRL-1.crl", ca_only, date)
