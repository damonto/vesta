#!/usr/bin/env python3
"""Run osmo-smdpp with TS.48 policy metadata and TCA template test orders."""
import json
import os
from pathlib import Path
import runpy
import sys

from sgp23_fixtures import profile_icon


def configure_session_store(rsp, api_error):
    """Match binary installation transaction IDs to osmo-smdpp's stored hex IDs."""
    bindings = Path("target-eids.json")
    target_eids = json.loads(bindings.read_text()) if bindings.exists() else {}

    class SessionStore(rsp.RspSessionStore):
        def __setitem__(self, key, session):
            # osmo-smdpp publishes the MatchingID after checking the card
            # certificate, signature and server challenge in AuthenticateClient.
            target = target_eids.get(getattr(session, "matchingId", None))
            if target is not None and target != session.eid:
                # End the rejected transaction before returning its ES9+ error.
                super().__delitem__(key)
                print("Replacement order refused for another authenticated EID", flush=True)
                raise api_error("8.1.1", "3.8", "EID does not match the replacement order")
            super().__setitem__(key, session)

        def stored_key(self, key):
            # Retain exact matches, including sessions written by other versions.
            if key in self or not isinstance(key, str) or not key.isascii():
                return key
            return key.upper()

        def get(self, key, default=None):
            try:
                return self[self.stored_key(key)]
            except KeyError:
                return default

        def __delitem__(self, key):
            key = self.stored_key(key)
            super().__delitem__(key)
            # handleNotification closes the session only after verifying euiccSignPIR.
            print(f"Closed SM-DP+ session {key}", flush=True)

    rsp.RspSessionStore = SessionStore


def configure_template_orders():
    """Read the ICCID from the original header of each published TCA test order."""
    from osmocom.tlv import bertlv_parse_one_rawtag
    from pySim.esim import saip

    fixtures = Path(__file__).resolve().parents[1] / "fixtures/tca"
    decode = saip.ProfileElementSequence.from_der
    headers = {}
    for path in fixtures.glob("8.2.*.der"):
        package = path.read_bytes()
        # authenticateClient only needs the ICCID. Building the entire pySim
        # file tree here requires templates even for a card-side rejection test.
        # getBoundProfilePackage reads and binds the original bytes separately.
        tag, _, _, rest = bertlv_parse_one_rawtag(package)
        if tag != 0xa0 or not rest:
            raise ValueError(f"missing Profile Header in {path.name}")
        headers[package] = package[:len(package) - len(rest)]
    if headers:
        def metadata(raw):
            return decode(headers.get(raw, raw))

        saip.ProfileElementSequence.from_der = staticmethod(metadata)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: smdpp-ppr2.py /path/to/osmo-smdpp.py")
    script = Path(sys.argv[1]).resolve(strict=True)
    sys.path.insert(0, str(script.parent))
    port = int(os.environ.get("VESTA_TEST_PORT", "18443"))
    server_name = os.environ.get("VESTA_TEST_DP_ADDRESS", f"127.0.0.1:{port}")
    sys.argv = [str(script), "-H", "127.0.0.1", "-p", str(port),
                "--smdp-address", server_name]
    service = runpy.run_path(str(script))
    configure_template_orders()
    from pySim.esim import rsp
    from pySim.esim.es8p import ProfileMetadata
    configure_session_store(rsp, service["ApiError"])
    generate = ProfileMetadata.gen_store_metadata_request

    aliases = Path("recovery-metadata.json")
    recovery_metadata = json.loads(aliases.read_text()) if aliases.exists() else {}

    def metadata(profile):
        if profile.profile_name in recovery_metadata:
            profile.profile_name = recovery_metadata[profile.profile_name]
        encoded = generate(profile)
        if profile.profile_name == "VESTA-NOTIF-LIFECYCLE":
            fields = rsp.asn1_v3.decode("StoreMetadataRequest", encoded)
            return rsp.asn1_v3.encode("StoreMetadataRequest", {
                "iccid": fields["iccid"], "serviceProviderName": "SP Name 1",
                "profileName": "Operational Profile Name 1",
                "notificationConfigurationInfo": [
                    {"profileManagementOperation": (bytes([0x70]), 4), "notificationAddress": recipient}
                    for recipient in (server_name, "testsmdpplus2.example.com")
                ],
            })
        if profile.profile_name in ("VESTA-NOTIF-ALL", "VESTA-NOTIF-NO-INSTALL", "VESTA-NOTIF-OTHER",
                                    "VESTA-NOTIF-SECOND", "VESTA-NOTIF-RPM", "VESTA-NOTIF-RPM-OTHER"):
            order = profile.profile_name
            number = 2 if order == "VESTA-NOTIF-SECOND" else 1
            recipient = "testsmdpplus2.example.com" if order.endswith("-OTHER") else server_name
            fields = {
                "iccid": rsp.asn1_v3.decode("StoreMetadataRequest", encoded)["iccid"],
                "serviceProviderName": f"SP Name {number}",
                "profileName": f"Operational Profile Name {number}",
                "profileOwner": {"mccMnc": bytes.fromhex("92f928" if number == 2 else "92f918")},
            }
            if order in ("VESTA-NOTIF-RPM", "VESTA-NOTIF-RPM-OTHER"):
                events = (bytes([0x0e]), 7)
                fields["rpmConfiguration"] = {
                    "managingDpList": [{"managingDpOid": "2.999.10", "rpmType": (bytes([0xf8]), 5)}],
                    "pollingAddress": server_name, "profileOwnerOid": "2.888.9",
                }
            else:
                icon = Path(f"profile_O{number}.png")
                fields.update(iconType=1, icon=profile_icon(icon.parent if icon.exists() else None, number))
                events = {
                    "VESTA-NOTIF-ALL": (bytes([0xf0]), 4),
                    "VESTA-NOTIF-OTHER": (bytes([0x80]), 1),
                }.get(order, (bytes([0x70]), 4))
            fields["notificationConfigurationInfo"] = [
                {"profileManagementOperation": events, "notificationAddress": recipient}
            ]
            return rsp.asn1_v3.encode("StoreMetadataRequest", fields)
        if profile.profile_name in ("VESTA-INFO-1", "VESTA-INFO-2", "VESTA-INFO-3", "VESTA-INFO-4"):
            number = int(profile.profile_name[-1])
            fields = rsp.asn1_v3.decode("StoreMetadataRequest", encoded)
            fields.update(serviceProviderName=f"SP Name {number}", profileName=f"Operational Profile Name {number}",
                          profileOwner={"mccMnc": bytes.fromhex(("92f918", "92f928", "92f928", "92f948")[number - 1])},
                          iconType=1, icon=Path(f"profile_O{number}.png").read_bytes())
            if number != 3:
                fields["notificationConfigurationInfo"] = [{"profileManagementOperation": (b"\xf0", 4),
                    "notificationAddress": f"testsmdpplus{number}.example.com"}]
            else:
                fields.pop("notificationConfigurationInfo", None)
                fields["profilePolicyRules"] = (b"\x20", 3)
            if number == 4:
                fields["profilePolicyRules"] = (bytes([0x40]), 2)
            return rsp.asn1_v3.encode("StoreMetadataRequest", fields)
        if profile.profile_name in ("VESTA-RAT-3", "VESTA-RAT-4"):
            number = int(profile.profile_name[-1])
            fields = rsp.asn1_v3.decode("StoreMetadataRequest", encoded)
            fields.update(serviceProviderName=f"SP Name {number}", profileName=f"Operational Profile Name {number}",
                          profileOwner={"mccMnc": bytes.fromhex("92f948" if number == 4 else "92f928")},
                          profilePolicyRules=(bytes([0x40]), 2) if number == 4 else (bytes([0x20]), 3))
            if number == 4:
                fields["notificationConfigurationInfo"] = [{"profileManagementOperation": (bytes([0xf0]), 4),
                                                           "notificationAddress": "testsmdpplus4.example.com"}]
            else:
                fields.pop("notificationConfigurationInfo", None)
            return rsp.asn1_v3.encode("StoreMetadataRequest", fields)
        if profile.profile_name == "VESTA-PCMP":
            fields = rsp.asn1_v3.decode("StoreMetadataRequest", encoded)
            fields["lprConfiguration"] = {"pcmpAddress": "localhost", "dpiEnable": "/pcm/enable",
                                          "triggerLprOnEnableProfile": None}
            return rsp.asn1_v3.encode("StoreMetadataRequest", fields)
        prefix = "VESTA-TRANSFER-"
        if profile.profile_name.startswith(prefix) and profile.profile_name[len(prefix):].isdecimal():
            fields = rsp.asn1_v3.decode("StoreMetadataRequest", encoded)
            configuration = json.loads(Path("source-configuration.json").read_text())[profile.profile_name[len(prefix):]]
            if "smdpAddressForDc" in configuration:
                configuration["allowedCiPKId"] = bytes.fromhex(configuration["allowedCiPKId"])
                fields["deviceChangeConfiguration"] = ("requestToDp", configuration)
            else:
                fields["deviceChangeConfiguration"] = ("usingStoredAc", configuration)
            return rsp.asn1_v3.encode("StoreMetadataRequest", fields)
        if profile.profile_name != "VESTA-PPR2":
            return encoded
        fields = rsp.asn1.decode("StoreMetadataRequest", encoded)
        # EF.AD specifies a two-digit MNC. EF.UST enables GID1 and GID2.
        fields["profileOwner"] = dict(mccMnc=bytes.fromhex("00F110"),
                                      gid1=b"\xff\xff", gid2=b"\xff\xff")
        fields["profilePolicyRules"] = (bytes([0x20]), 3)
        return rsp.asn1.encode("StoreMetadataRequest", fields)

    ProfileMetadata.gen_store_metadata_request = metadata
    if any(Path(name).exists() for name in ("profile_O1.png", "profile_O2.png")):
        from pySim.esim.es8p import BoundProfilePackage
        from unittest.mock import patch

        bind = BoundProfilePackage.encode
        encode = rsp.asn1.encode

        def with_configure_isdp(package, session, key):
            if session.matchingId != "VESTA-INFO-1" and not (session.matchingId or "").startswith("VESTA-NOTIF-"):
                return bind(package, session, key)

            def configured(kind, fields, *args, **kwargs):
                if kind == "ConfigureISDPRequest":
                    # Annex D CONF_ISDP_PROF1 and CONF_ISDP_PROF2 both use OID 2.999.10.
                    return bytes.fromhex("bf2407b805060388370a")
                return encode(kind, fields, *args, **kwargs)

            with patch.object(rsp.asn1, "encode", configured):
                return bind(package, session, key)

        BoundProfilePackage.encode = with_configure_isdp
    service["main"](sys.argv)


if __name__ == "__main__":
    main()
