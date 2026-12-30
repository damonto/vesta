"""Run the production Go CLI against an isolated SGP.26 peer and Linux PC/SC."""

import argparse
import json
import os
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import traceback
from base64 import b64decode, b64encode
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from euicc_peer_tls import local_tls, proxy_to_peer
from pySim.esim import rsp
from pySim.esim.x509_cert import CertAndPrivkey, oid

from lab_card import init_command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("vesta", "euicc", "pysim", "lab"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--port", type=int, default=3287)
    args = parser.parse_args()
    args.vesta, args.euicc, args.lab = args.vesta.resolve(), args.euicc.resolve(), args.lab.resolve()
    tools = Path(__file__).resolve().parent
    sys.path.insert(0, str(tools))
    harness = runpy.run_path(str(tools / "check-linux.py"))
    r = runpy.run_path(str(tools / "check-rpm.py"))
    args.pysim = args.pysim.resolve()
    os.chdir(args.lab)
    peer = runpy.run_path(str(args.pysim / "osmo-smdpp.py"))
    peer_helpers = runpy.run_path(str(tools / "smdpp-ppr2.py"))
    peer_helpers["configure_session_store"](rsp, peer["ApiError"])
    tlv = r["tlv"]
    certs = args.lab / "smdpp-data/certs"
    dp = peer["SmDppHttpServer"](
        "dp.vesta.test", str(certs / "CertificateIssuer"), str(certs), in_memory=True
    )
    ds = CertAndPrivkey(oid.id_rspRole_ds_auth_v2)
    ds.cert_from_der_file(args.lab / "identity/dsauth.der")
    ds.privkey_from_pem_file(args.lab / "ds-test-key.pem")
    b64 = lambda value: b64encode(value).decode()
    crl = (tools.parent / "fixtures/crl/good.crl").read_bytes()
    sessions = {}
    role = "download"
    transfer = runpy.run_path(str(tools / "check-device-transfer.py"))
    dc_peer = runpy.run_path(str(tools / "check-request-to-dp.py"))
    Order = dc_peer["Order"]
    Order.authenticate.__globals__["ADDRESS"] = "dp.vesta.test"
    iccid = "89000123456789012341"
    from pySim.esim.es8p import ProfileMetadata

    original = ProfileMetadata.gen_store_metadata_request

    def metadata(profile):
        encoded = original(profile)
        if profile.profile_name == "VESTA":
            values = rsp.asn1_v3.decode("StoreMetadataRequest", encoded)
            values["rpmConfiguration"] = dict(
                r["rpm_config"](args.lab, False), pollingAddress="dp.vesta.test"
            )
            return rsp.asn1_v3.encode("StoreMetadataRequest", values)
        if profile.profile_name not in ("SOURCE", "STORED"):
            return encoded
        values = rsp.asn1_v3.decode("StoreMetadataRequest", encoded)
        values["deviceChangeConfiguration"] = (
            "requestToDp",
            dict(
                smdpAddressForDc="dp.vesta.test",
                allowedCiPKId=r["ci_id"](args.lab),
                eidRequired=None,
                tacRequired=None,
            ),
        )
        if profile.profile_name == "STORED":
            values["deviceChangeConfiguration"] = (
                "usingStoredAc",
                dict(activationCodeForDc="1$dp.vesta.test$VESTA", deleteOldProfile=None),
            )
        return rsp.asn1_v3.encode("StoreMetadataRequest", values)

    ProfileMetadata.gen_store_metadata_request = metadata
    delivered = []
    reject_notification = False
    polling = False
    polling_profile = False
    poll_id = os.urandom(12)

    def post(method, req):
        nonlocal role, polling
        if role == "transfer" and method == "checkProgress":
            assert req["dcSessionId"] == poll_id.hex().upper()
            polling = False
            return {}
        if role in ("transfer", "recover") and method == "confirmDeviceChange":
            return dict(transactionId=order.tx.hex().upper(), **order.confirm(req))
        if role in ("transfer", "recover") and method == "authenticateClient":
            if role == "transfer" and polling:
                wire = b64decode(req["authenticateServerResponse"])
                _, record = rsp.asn1_v3.decode("AuthenticateServerResponse", wire)
                order.authenticate(req)
                fields = dict(
                    transactionId=order.tx,
                    requestSpecificData=("retryData", dict(retryDelay=0, dcSessionId=poll_id)),
                )
                signed = rsp.asn1_v3.encode("SmdpSigned6", fields)
                sig = dp.dp_auth.ecdsa_sign(signed + tlv(0x5F37, record["euiccSignature1"]))
                return dict(
                    transactionId=order.tx.hex().upper(),
                    smdpSigned6=b64(signed),
                    smdpSignature6=b64(tlv(0x5F37, sig)),
                )
            answer = order.authenticate(req)
            if role == "recover":
                role = "reinstall"
            else:
                message = rsp.asn1_v3.encode(
                    "LocalisedTextMessage", dict(message="Confirm the move to the target device.")
                )
                answer["serviceProviderMessageForDc"] = b64(message)
            return dict(transactionId=order.tx.hex().upper(), **answer)
        if method == "initiateAuthentication":
            info = rsp.asn1_v3.decode("EUICCInfo1", b64decode(req["euiccInfo1"]))
            assert req["smdpAddress"] == ("ds.vesta.test" if role == "ds" else "dp.vesta.test") and b64decode(
                req["lpaRspCapability"]
            ) == bytes.fromhex("850202c4")
            tx, challenge = os.urandom(16), os.urandom(16)
            if role in ("transfer", "recover"):
                order.start_session()
                tx, challenge = order.tx, order.challenge
            cert = ds if role == "ds" else dp.dp_auth
            kid = cert.get_authority_key_identifier().key_identifier
            assert kid in info["euiccCiPKIdListForSigning"] and kid in info["euiccCiPKIdListForVerification"]
            signed = rsp.asn1_v3.encode(
                "ServerSigned1",
                dict(
                    transactionId=tx,
                    serverAddress=req["smdpAddress"],
                    euiccChallenge=b64decode(req["euiccChallenge"]),
                    serverChallenge=challenge,
                    sessionContext=dict(serverSvn=bytes([3, 1, 0]), crlStaplingV3Used=True),
                    serverRspCapability=(bytes([0xC0]), 2),
                ),
            )
            txid = tx.hex().upper()
            sessions[txid] = (role, challenge)
            dp.rss[txid] = rsp.RspSessionState(txid, challenge, kid)
            return dict(
                transactionId=txid,
                serverSigned1=b64(signed),
                serverSignature1=b64(tlv(0x5F37, cert.ecdsa_sign(signed))),
                euiccCiPKIdToBeUsed=b64(tlv(4, kid)),
                serverCertificate=b64(cert.get_cert_as_der()),
                crlList=b64(tlv(0xA2, crl)),
            )
        if method == "authenticateClient" and role in ("rpm", "ds"):
            tx = req["transactionId"]
            wire = b64decode(req["authenticateServerResponse"])
            kind, record = rsp.asn1_v3.decode("AuthenticateServerResponse", wire)
            assert kind == "authenticateResponseOk"
            card = r["certificate"](args.lab / "identity", "euicc.der")
            assert rsp.asn1_v3.encode("Certificate", record["euiccCertificate"]) == card.public_bytes(
                serialization.Encoding.DER
            )
            data, signature = record["euiccSigned1"], record["euiccSignature1"]
            assert (
                sessions[tx] == (role, data["serverChallenge"])
                and data["transactionId"] == bytes.fromhex(tx)
                and data["serverAddress"] == ("ds.vesta.test" if role == "ds" else "dp.vesta.test")
            )
            assert dp._ecdsa_verify(card, signature, rsp.extract_euiccSigned1(wire))
            if role == "ds":
                _, context = data["ctxParams1"]
                if context.get("matchingId") == "CASCADE":
                    records = [dict(eventId="REMOTE", rspServerAddress="dp.vesta.test", eventType=2)]
                else:
                    records = [
                        dict(eventId="VESTA", rspServerAddress="dp.vesta.test", eventType=1),
                        dict(eventId="CASCADE", rspServerAddress="ds.vesta.test", eventType=2),
                    ]
                entries = dict(eventEntries=records)
                signed = rsp.asn1_v3.encode(
                    "SmdsSigned2",
                    dict(transactionId=bytes.fromhex(tx), requestSpecificData=("eventList", entries)),
                )
                return dict(
                    transactionId=tx,
                    smdsSigned2=b64(signed),
                    smdsSignature2=b64(tlv(0x5F37, ds.ecdsa_sign(signed + tlv(0x5F37, signature)))),
                )
            _, context = data["ctxParams1"]
            if polling_profile:
                assert context["iccid"] == r["ICCID"]
            commands = [
                dict(
                    rpmCommandDetails=(
                        "listProfileInfo",
                        dict(searchCriteria=("profileOwnerOid", "1.2.3"), tagList=bytes.fromhex("5a92")),
                    )
                )
            ]
            if context.get("matchingId") == "RPM":
                commands.append(
                    dict(
                        rpmCommandDetails=(
                            "updateMetadata",
                            dict(iccid=r["ICCID"], updateMetadataRequest=dict(profileName="Vesta updated")),
                        )
                    )
                )
            signed = rsp.asn1_v3.encode(
                "SmdpSigned3", dict(transactionId=bytes.fromhex(tx), rpmPackage=commands)
            )
            proof = tlv(0x5F37, dp.dp_auth.ecdsa_sign(signed + tlv(0x5F37, signature)))
            sessions[tx] = proof
            return dict(transactionId=tx, smdpSigned3=b64(signed), smdpSignature3=b64(proof))
        if role == "rpm" and method == "handleNotification":
            raw = b64decode(req["pendingNotification"])
            body, _ = r["field"](raw, 0xA1)
            data, rest = r["field"](body, 0xA0)
            signature, end = r["field"](rest, 0x81)
            tx, _ = r["field"](data, 0x80)
            assert not end and dp._ecdsa_verify(
                r["certificate"](args.lab / "identity", "euicc.der"),
                signature,
                tlv(0xA0, data) + sessions.pop(tx.hex().upper()),
            )
            delivered.append(role)
            return None
        assert method in ("authenticateClient", "getBoundProfilePackage", "handleNotification")
        fn = getattr(dp, method).__wrapped__
        result = fn(dp, SimpleNamespace(setResponseCode=lambda code: None), req)
        if method == "authenticateClient" and role == "download":
            signed2 = rsp.asn1_v3.decode("SmdpSigned2", b64decode(result["smdpSigned2"]))
            signed2["rpmPending"] = None
            encoded = rsp.asn1_v3.encode("SmdpSigned2", signed2)
            _, auth = rsp.asn1_v3.decode(
                "AuthenticateServerResponse", b64decode(req["authenticateServerResponse"])
            )
            signature = tlv(0x5F37, dp.dp_pb.ecdsa_sign(encoded + tlv(0x5F37, auth["euiccSignature1"])))
            session = dp.rss[req["transactionId"]]
            session.smdpSignature2_do = signature
            dp.rss[req["transactionId"]] = session
            result.update(smdpSigned2=b64(encoded), smdpSignature2=b64(signature))
        if method == "handleNotification":
            delivered.append(role)
            if role == "download":
                role = "rpm"
        return result

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            try:
                assert self.headers["X-Admin-Protocol"] == "gsma/rsp/v2.1.0"
                if reject_notification and self.path.endswith("/handleNotification"):
                    return self.send_error(503)
                result = post(
                    self.path.rsplit("/", 1)[1],
                    json.loads(self.rfile.read(int(self.headers["Content-Length"]))),
                )
                self.send_response(200 if result is not None else 204)
                self.send_header("X-Admin-Protocol", "gsma/rsp/v2.1.0")
                self.send_header("Content-Type", "application/json;charset=UTF-8")
                self.end_headers()
                if result is not None:
                    peer["build_resp_header"](result)
                    self.wfile.write(json.dumps(result).encode())
            except Exception:
                traceback.print_exc()
                self.send_error(500)

    with tempfile.TemporaryDirectory(prefix="euicc-auth-") as tmp:
        tmp = Path(tmp)

        old_id = transfer["OLD_EID"]
        source = transfer["old_identity"](args.lab, tmp)
        dp.upp_dir = str(tmp / "upp")
        Path(dp.upp_dir).mkdir()
        for name, fixture in [
            ("VESTA", "VESTA"),
            ("SOURCE", "VESTA"),
            ("BAD", "VESTA-MISSING-PIN"),
            ("STORED", "VESTA"),
        ]:
            shutil.copyfile(args.lab / "smdpp-data/upp" / f"{fixture}.der", Path(dp.upp_dir) / f"{name}.der")
        order = Order(
            args.lab, source, old_id, harness["EID"], iccid, "1$dp.vesta.test$BAD", "dp.vesta.test", True
        )
        db = tmp / "vesta.redb"
        subprocess.run(init_command(args.vesta, db, harness["EID"]), check=True)

        def cli(*command, interactive=False):
            env = dict(
                os.environ,
                NO_PROXY="localhost,127.0.0.1",
                HTTPS_PROXY=proxy,
                XDG_STATE_HOME=str(tmp / "state"),
            )
            rsp_options = (
                []
                if command[:2]
                in (
                    ("profile", "list"),
                    ("profile", "enable"),
                    ("profile", "disable"),
                    ("card", "set-default"),
                )
                else ["--identity", "12345678", "--test-ci", str(tmp / "ca.pem")]
            )
            args_cli = [str(args.euicc), "--driver", "ccid", *rsp_options, *command]
            if interactive:
                args_cli = ["script", "-qec", shlex.join(args_cli), "/dev/null"]
            return subprocess.check_output(
                [sys.executable, harness["PCSC"], *args_cli], env=env, text=True, input="y\ny\n", timeout=60
            )

        with (
            local_tls(tmp) as tls,
            ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server,
            proxy_to_peer(server.server_port) as proxy,
        ):
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            Thread(target=server.serve_forever, daemon=True).start()
            try:
                with harness["mounted"](args, db, args.lab / "identity", "dp.vesta.test"):
                    print(
                        cli("profile", "download", "--activation-code", "1$dp.vesta.test$VESTA"), flush=True
                    )
                    assert delivered == ["download", "rpm"]
                    cli("card", "set-default", "dp.vesta.test")
                    print(cli("rpm", "run", "--default"), flush=True)
                    print(cli("rpm", "run", "--activation-code", "1$dp.vesta.test$RPM"), flush=True)
                    assert delivered == ["download", "rpm", "rpm", "rpm"]
                    [updated] = json.loads(cli("profile", "list", "--json"))
                    assert updated["name"] == "Vesta updated", updated
                    polling_profile = True
                    assert "card result 0" in cli("profile", "update", iccid)
                    polling_profile = False

                ds_identity = tmp / "ds"
                shutil.copytree(args.lab / "identity", ds_identity)
                (ds_identity / "ds-address").write_text("ds.vesta.test\n")
                with harness["mounted"](args, db, ds_identity, "dp.vesta.test"):
                    assert len(json.loads(cli("profile", "list", "--json"))) == 1
                    role = "ds"
                    events = json.loads(cli("discovery", "list", "ds.vesta.test", "--json"))
                    assert [e["eventId"] for e in events] == ["VESTA", "CASCADE"], events
                    nested = events[1]
                    args_event = (
                        nested["rspServerAddress"],
                        nested["eventId"],
                        nested["sourceOid"],
                        str(nested["eventType"]),
                    )
                    assert "REMOTE" in cli("discovery", "process", *args_event)
                    role = "rpm"
                    assert "card result 0" in cli(
                        "discovery", "process", "dp.vesta.test", "REMOTE", nested["sourceOid"], "2"
                    )
                    cli("profile", "enable", iccid)
                    assert json.loads(cli("profile", "list", "--json"))[0]["state"] == "enabled"
                    cli("profile", "disable", iccid)
                    assert json.loads(cli("profile", "list", "--json"))[0]["state"] == "disabled"
                old = tmp / "source.redb"
                new = tmp / "target.redb"
                subprocess.run(init_command(args.vesta, old, old_id), check=True)
                subprocess.run(init_command(args.vesta, new, harness["EID"]), check=True)
                mount = harness["mounted"]
                with mount(args, old, source, "dp.vesta.test"):
                    role = "source"
                    cli("profile", "download", "--activation-code", "1$dp.vesta.test$SOURCE")
                    cli("profile", "enable", iccid)
                    role = "transfer"
                    polling = True
                    text = cli(
                        "profile",
                        "transfer",
                        "--target-eid",
                        harness["EID"],
                        "--target-tac",
                        "01234567",
                        iccid,
                        interactive=True,
                    )
                    assert "Confirm the move to the target device." in text, text
                    assert ("LPA:" + order.activation) in text, text
                with mount(args, old, source, "dp.vesta.test"):
                    assert not json.loads(cli("profile", "list", "--json"))
                with mount(args, new, args.lab / "identity", "dp.vesta.test"):
                    role = "target"
                    try:
                        cli("profile", "download", "--activation-code", order.activation)
                    except subprocess.CalledProcessError:
                        pass
                    else:
                        raise AssertionError("expected permanent installation failure")
                    assert delivered[-1] == "target"
                with mount(args, new, args.lab / "identity", "dp.vesta.test"):
                    assert not json.loads(cli("profile", "list", "--json"))
                with mount(args, old, source, "dp.vesta.test"):
                    role = "recover"
                    order.recovery_code = "1$dp.vesta.test$SOURCE"
                    cli("profile", "recover", iccid)
                    assert delivered[-1] == "reinstall"
                with mount(args, old, source, "dp.vesta.test"):
                    [restored] = json.loads(cli("profile", "list", "--json"))
                    assert restored["iccid"] == iccid
                    assert not list((tmp / "state").rglob("*.json"))
                stored = tmp / "stored.redb"
                subprocess.run(init_command(args.vesta, stored, old_id), check=True)
                with mount(args, stored, source, "dp.vesta.test"):
                    role = "stored"
                    cli("profile", "download", "--activation-code", "1$dp.vesta.test$STORED")
                    reject_notification = True
                    try:
                        cli("profile", "transfer", iccid, interactive=True)
                    except subprocess.CalledProcessError as err:
                        assert "LPA:" not in err.output, err.output
                    else:
                        raise AssertionError("released activation code before notification acknowledgement")
                    reject_notification = False
                with mount(args, stored, source, "dp.vesta.test"):
                    assert not json.loads(cli("profile", "list", "--json"))
                    text = cli("profile", "transfer", iccid, interactive=True)
                    assert "LPA:1$dp.vesta.test$VESTA" in text, text
                with mount(args, new, args.lab / "identity", "dp.vesta.test"):
                    cli("profile", "download", "--activation-code", "1$dp.vesta.test$VESTA")
                with mount(args, new, args.lab / "identity", "dp.vesta.test"):
                    [installed] = json.loads(cli("profile", "list", "--json"))
                    assert installed["iccid"] == iccid
                print(
                    "Verified stored-code transfer, withheld and retried deletion notification, and destination installation."
                )
                print(
                    "Verified device change, failed destination installation and original-card recovery after restart."
                )
            finally:
                server.shutdown()


if __name__ == "__main__":
    main()
