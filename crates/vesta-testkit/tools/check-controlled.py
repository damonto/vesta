#!/usr/bin/env python3
"""Verify a controlled or public sysmocom TS.48 order through a mounted Linux Vesta CCID device."""
import argparse
from dap_curves import CURVES
from tca_file_traces import TCA_FILE_TRACES, sequences as file_sequences, trace_steps
import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import sys

TOOLS = Path(__file__).resolve().parent
PCSC = TOOLS.parents[1] / "vesta-ccid/tools/pcsc-client.py"
EID = "89049032123451234512345678901235"
LAB_SERVER = f"127.0.0.1:{int(os.environ.get('VESTA_TEST_PORT', '18443'))}"
TCA_WARNINGS = {
    "8.2.9.3-v3": {"status": 1, "identification": 151},
    "8.2.11.15-v2": {"status": 9, "identification": 532},
    "8.2.11.15-v3": {"status": 9, "identification": 532},
}


# TCA v3.3.1.2 §8.2.5 publishes both package versions for cases 1–11,
# and only v3 for the four IoT cases. Case 9 must abort installation.
TCA_PIN_CASES = {f"8.2.5.{case}-v{version}": case
                 for version in (2, 3) for case in range(1, 12 if version == 2 else 16) if case != 9}


# TCA §8.2.4 covers AKA credentials and the CSIM packet-data credentials.
TCA_AKA_CASES = {f"8.2.4.{case}-v{version}": case
                 for version in (2, 3) for case in range(1, 21)}
# The published optional CSIM and second RFM PEs both use identification 132.
# Keep the raw orders for their signed refusal and run the network vectors on
# separately named copies with a unique RFM identification.
TCA_DUPLICATE_CSIM_IDS = {f"8.2.4.{case}-v3" for case in (13, 14, 15, 20)}
TCA_SIGNED_REFUSALS = {
    **{f"8.2.2.{case}-v{version}": {"status": 8, "offset": 55}
       for case in (2, 3) for version in (2, 3)},
    **{f"8.2.1.{case}-v{version}": {"status": status, "identification": pe_id, "offset": offset}
       for case, status, pe_id, offset in ((2, 3, 512, 20), (3, 5, 121, 11), (4, 3, 131, 10))
       for version in (2, 3)},
    **{f"8.2.7.{case}-v{version}-over-capacity": {"status": 4, "identification": pe_id, "offset": offset}
       for case, pe_id, offset in ((2, 122, 11), (8, 127, 9)) for version in (2, 3)},
    **{f"8.2.7.12-v{version}": {"status": 10, "offset": 43} for version in (2, 3)},
    **{f"8.2.7.14-v{version}-bad-hash": {"status": 3, "identification": 1212, "offset": 12} for version in (2, 3)},
    **{f"8.2.7.1-v{version}-default-domain": {"status": 6, "identification": 121, "offset": 11} for version in (2, 3)},
    **{f"8.2.7.4-v{version}": {"status": 8, "identification": 124, "offset": 11} for version in (2, 3)},
    **{f"8.2.7.7-v{version}": {"status": 6, "identification": 123, "offset": 11} for version in (2, 3)},
    **{f"8.2.6.2-v{version}-duplicate-key": {"status": 3, "identification": 101, "offset": 118} for version in (2, 3)},
    **{case: {"status": 3, "identification": 132, "offset": 2} for case in TCA_DUPLICATE_CSIM_IDS},
    **{f"8.2.6.3-v{version}": {"status": 3, "identification": 103, "offset": 123} for version in (2, 3)},
}
TCA_AKA_CASES.update({case + "-unique-id": TCA_AKA_CASES[case] for case in TCA_DUPLICATE_CSIM_IDS})


# NAI-based profiles (cases 4–6) are published only for Package v3.
TCA_SUCI_CASES = {f"8.2.12.{case}-v{version}": case
                  for version in (2, 3) for case in range(1, 9) if version == 3 or case not in (4, 5, 6)}


TCA_RFM_CASES = {f"8.2.8.{case}-v{version}": case for version in (2, 3) for case in range(1, 5)}

def tca_denials(version):
    cases = {
        "version": ("VESTA-HEADER-VERSION", {"status": 31, "offset": 2}),
        "template": (f"VESTA-HEADER-TEMPLATE-{version}", {"status": 9, "offset": 45}),
        "unknown": (f"VESTA-GFM-UNKNOWN-{version}", {"status": 6, "identification": 245, "offset": 92}),
        "duplicate-gsm": (f"VESTA-DUPLICATE-GSM-{version}", {"status": 3, "identification": 12345, "offset": 10}),
        "missing-graphics": (f"VESTA-MISSING-GRAPHICS-{version}", {"status": 3, "identification": 231 if version == 2 else 235, "offset": 12}),
        "pin-status": (f"TCA-8.2.5.9-v{version}", {"status": 11, "identification": 82, "offset": 9}),
        "nonstandard": (f"TCA-8.2.9.2-v{version}", {"status": 1, "identification": 152, "offset": 0}),
        "mf": (f"TCA-8.2.11.12-v{version}", {"status": 9, "identification": 2110, "offset": 12}),
        "usim": (f"TCA-8.2.11.14-v{version}", {"status": 9, "identification": 5131, "offset": 11}),
    }
    if version == 3:
        cases["optional-mf"] = ("TCA-8.2.11.13-v3", {"status": 9, "identification": 2111, "offset": 10})
    return cases


ORDERS = {
    **{f"controlled-tca-{case}": (LAB_SERVER, f"TCA-{case}", "89019990001234567893")
       for case in (*TCA_SIGNED_REFUSALS, *TCA_WARNINGS, *TCA_PIN_CASES, *TCA_AKA_CASES, *TCA_RFM_CASES, *TCA_SUCI_CASES, *TCA_FILE_TRACES)
       if not case.startswith("8.2.3.9-")},  # Uses the VESTA-DF-LINK orders below.
    **{f"controlled-tca-{case}-v{version}": (LAB_SERVER, f"TCA-{case}-v{version}", "89019990001234567893")
       for case in ("8.2.2.1", "8.2.2.4", "8.2.2.5", "8.2.7.2", "8.2.7.8", "8.2.7.9", "8.2.7.10", "8.2.7.11", "8.2.7.14", "8.2.7.16", "8.2.7.17", "8.2.6.1", "8.2.6.2", "8.2.6.4", "8.2.6.5", "8.2.6.8", "8.2.6.9", "8.2.6.12", "8.2.6.13", "8.2.6.15", "8.2.6.16", "8.2.6.18", "8.2.6.22", "8.2.7.1", "8.2.7.3", "8.2.7.5", "8.2.7.6") for version in (2, 3)},
    "controlled-tca-8.2.6.5-v3-tls13": (LAB_SERVER, "TCA-8.2.6.5-v3-tls13", "89019990001234567893"),
    "controlled-tca-8.2.7.11-v3-reserved": (LAB_SERVER, "TCA-8.2.7.11-v3-reserved", "89019990001234567893"),
    "controlled-tca-8.2.6.17-v3": (LAB_SERVER, "TCA-8.2.6.17-v3", "89019990001234567893"),
    "controlled-tca-8.2.6.14-v3": (LAB_SERVER, "TCA-8.2.6.14-v3", "89019990001234567893"),
    "controlled-tca-8.2.6.14-v3-optional-dns": (LAB_SERVER, "TCA-8.2.6.14-v3-optional-dns", "89019990001234567893"),
    "controlled-tca-df-link-2": (LAB_SERVER, "VESTA-DF-LINK-2", "89019990001234567893"),
    "controlled-tca-df-link-3": (LAB_SERVER, "VESTA-DF-LINK-3", "89019990001234567893"),
    "controlled-umpc": (LAB_SERVER, "VESTA-OTA-RFM", "89000123456789012341"),
    "controlled-rfm-early": (LAB_SERVER, "VESTA-OTA-RFM", "89000123456789012341"),
    "controlled-saip32-templates": (LAB_SERVER, "VESTA-SAIP32-TEMPLATES", "89000123456789012341"),
    "controlled-memory-reset": (LAB_SERVER, "VESTA", "89000123456789012341"),
    "controlled-saip32": (LAB_SERVER, "VESTA-SAIP32", "89000123456789012341"),
    "controlled-public-owner": (LAB_SERVER, "VESTA-PUBLIC-OWNER", "89000123456789012341"),
    "controlled-sms-event": (LAB_SERVER, "VESTA-SMS-EVENT", "89000123456789012341"),
    "controlled-ram-record": (LAB_SERVER, "VESTA-RAM-RECORD", "89000123456789012341"),
    "controlled-ram-key-factory-move": (LAB_SERVER, "VESTA-RAM-KEY", "89000123456789012341"),
    "controlled-ram-key-scp03-move": (LAB_SERVER, "VESTA-RAM-KEY", "89000123456789012341"),
    "controlled-ram-key-move": (LAB_SERVER, "VESTA-RAM-KEY", "89000123456789012341"),
    "controlled-amendment-parameters": (LAB_SERVER, "TCA-8.2.6.14-v3-optional-dns", "89019990001234567893"),
    "controlled-install-parameters": (LAB_SERVER, "VESTA-C9-PARAMETERS", "89019990001234567893"),
    "controlled-domain-grant-update": (LAB_SERVER, "TCA-8.2.6.22-v3", "89019990001234567893"),
    "controlled-native-ssd-lifecycle": (LAB_SERVER, "TCA-8.2.6.15-v2", "89019990001234567893"),
    "controlled-ram-extended-key": (LAB_SERVER, "VESTA-RAM-EXTENDED-KEY", "89000123456789012341"),
    "controlled-ram-key": (LAB_SERVER, "VESTA-RAM-KEY", "89000123456789012341"),
    "controlled-ram-ara": (LAB_SERVER, "VESTA-RAM-ARA", "89000123456789012341"),
    "controlled-ram-metadata": (LAB_SERVER, "VESTA-RAM-METADATA", "89000123456789012341"),
    "controlled-ara-delete": (LAB_SERVER, "VESTA-ARA-DELETE", "89000123456789012341"),
    "controlled-library-load": (LAB_SERVER, "VESTA-LIBRARY-LOAD", "89000123456789012341"),
    "controlled-uninstall": (LAB_SERVER, "VESTA-UNINSTALL", "89000123456789012341"),
    "controlled-ara-suspend": (LAB_SERVER, "VESTA-ARA-DELETE", "89000123456789012341"),
    "controlled-ram-content": (LAB_SERVER, "VESTA-RAM-CONTENT", "89000123456789012341"),
    "controlled-cattp-ram": (LAB_SERVER, "VESTA-RAM", "89000123456789012341"),
    "controlled-ram": (LAB_SERVER, "VESTA-RAM", "89000123456789012341"),
    "controlled-ota-rfm": (LAB_SERVER, "VESTA-OTA-RFM", "89000123456789012341"),
    "controlled-csim-ussd": (LAB_SERVER, "VESTA-OTA-RFM", "89000123456789012341"),
    "controlled-csim-sms": (LAB_SERVER, "VESTA-MULTIPLE-CSIM", "89000123456789012341"),
    "controlled-sms-pp": (LAB_SERVER, "VESTA", "89000123456789012341"),
    "controlled-isim-sms": (LAB_SERVER, "VESTA-MULTIPLE-ISIM", "89000123456789012341"),
    "controlled-formatted-sms": (LAB_SERVER, "VESTA-FORMATTED-BROADCAST", "89000123456789012341"),
    "controlled-formatted-ussd": (LAB_SERVER, "VESTA-FORMATTED-USSD", "89000123456789012341"),
    "controlled-formatted-broadcast": (LAB_SERVER, "VESTA-FORMATTED-BROADCAST", "89000123456789012341"),
    "controlled-broadcast-event": (LAB_SERVER, "VESTA-BROADCAST-EVENT", "89000123456789012341"),
    "controlled-iot": (LAB_SERVER, "VESTA-IOT", "89019990001234567893"),
    "controlled-usim33": (LAB_SERVER, "VESTA-USIM33", "89000123456789012341"),
    "controlled-snpn-prose": (LAB_SERVER, "VESTA-SNPN-PROSE", "89000123456789012341"),
    "controlled-df5gs-v2": (LAB_SERVER, "VESTA-DF5GS-V2", "89000123456789012341"),
    "controlled-df5gs-v3": (LAB_SERVER, "VESTA-DF5GS-V3", "89000123456789012341"),
    "controlled-tca-csim-1": (LAB_SERVER, "VESTA-TCA-CSIM-1", "89000123456789012341"),
    "controlled-multiple-csim": (LAB_SERVER, "VESTA-MULTIPLE-CSIM", "89000123456789012341"),
    "controlled-multiple-usim": (LAB_SERVER, "VESTA-MULTIPLE-USIM", "89000123456789012341"),
    "controlled-mixed-supi": (LAB_SERVER, "VESTA-MIXED-SUPI", "89019990001234567893"),
    "controlled-terminal-suspend": (LAB_SERVER, "VESTA-MIXED-SUPI", "89019990001234567893"),
    "controlled-multiple-isim": (LAB_SERVER, "VESTA-MULTIPLE-ISIM", "89000123456789012341"),
    "controlled-tca-csim-2": (LAB_SERVER, "VESTA-TCA-CSIM-2", "89000123456789012341"),
    "controlled-csim-uak": (LAB_SERVER, "VESTA-CSIM-ACCESS", "89000123456789012341"),
    "controlled-csim-access": (LAB_SERVER, "VESTA-CSIM-ACCESS", "89000123456789012341"),
    "controlled-csim-root": (LAB_SERVER, "VESTA-CSIM-ROOT", "89000123456789012341"),
    "controlled-csim-enhanced": (LAB_SERVER, "VESTA-CSIM-ENHANCED", "89000123456789012341"),
    "controlled-csim-ehrpd": (LAB_SERVER, "VESTA-CSIM-EHRPD", "89000123456789012341"),
    "controlled-csim-combined": (LAB_SERVER, "VESTA-CSIM-COMBINED", "89000123456789012341"),
    "controlled-csim-bcmcs": (LAB_SERVER, "VESTA-CSIM-BCMCS", "89000123456789012341"),
    "controlled-csim-service": (LAB_SERVER, "VESTA-CSIM-SERVICE", "89000123456789012341"),
    "controlled-csim-service-factory": (LAB_SERVER, "VESTA-CSIM-SERVICE", "89000123456789012341"),
    "controlled-csim-secure": (LAB_SERVER, "VESTA-CSIM-SECURE", "89000123456789012341"),
    "controlled-csim-cave": (LAB_SERVER, "VESTA-CSIM-CAVE", "89000123456789012341"),
    "controlled-csim-chap": (LAB_SERVER, "VESTA-CSIM-CHAP", "89000123456789012341"),
    "controlled-csim-mmss": (LAB_SERVER, "VESTA-CSIM-MMSS", "89000123456789012341"),
    "controlled-csim-system-tag": (LAB_SERVER, "VESTA", "89000123456789012341"),
    "controlled-csim-mms": (LAB_SERVER, "VESTA", "89000123456789012341"),
    "controlled-csim-puzl": (LAB_SERVER, "VESTA-CSIM-PUZL", "89000123456789012341"),
    "controlled-csim-spc": (LAB_SERVER, "VESTA", "89000123456789012341"),
    "controlled-csim-nam": (LAB_SERVER, "VESTA", "89000123456789012341"),
    "controlled-csim": (LAB_SERVER, "VESTA", "89000123456789012341"),
    "controlled-mms-transfer": (LAB_SERVER, "VESTA-MMS-TRANSFER", "89000123456789012341"),
    "controlled-mms": (LAB_SERVER, "VESTA-MMS", "89000123456789012341"),
    "controlled-cell-broadcast": (LAB_SERVER, "VESTA-CELL-BROADCAST", "89000123456789012341"),
    "controlled-call-control": (LAB_SERVER, "VESTA-CALL-CONTROL", "89000123456789012341"),
    "controlled-profile-dap": (LAB_SERVER, "VESTA-PROFILE-DAP", "89000123456789012341"),
    "controlled-registry-extradition": (LAB_SERVER, "VESTA-EXTRADITE", "89000123456789012341"),
    "controlled-ara-transfer": (LAB_SERVER, "VESTA-RFM-TRANSFER", "89000123456789012341"),
    "controlled-rfm-ram-transfer": (LAB_SERVER, "VESTA-RFM-TRANSFER", "89000123456789012341"),
    "controlled-rfm-transfer": (LAB_SERVER, "VESTA-RFM-TRANSFER", "89000123456789012341"),
    "controlled-issuer-transfer": (LAB_SERVER, "VESTA-ISSUER-TRANSFER", "89000123456789012341"),
    "controlled-extradition": (LAB_SERVER, "VESTA-EXTRADITE", "89000123456789012341"),
    "controlled-cross-load": (LAB_SERVER, "VESTA-CROSS-LOAD", "89000123456789012341"),
    "controlled-ciphered-load-aes": (LAB_SERVER, "VESTA-CIPHERED-LOAD-AES", "89000123456789012341"),
    "controlled-ciphered-load-tdes": (LAB_SERVER, "VESTA-CIPHERED-LOAD-TDES", "89000123456789012341"),
    **{f"controlled-delegated-{scheme}": (LAB_SERVER, f"VESTA-DELEGATED-{scheme.upper()}", "89000123456789012341")
       for scheme in ("tdes", "aes", "rsa1024", "rsa2048", "p256")},
    "controlled-load-dap-rsa1024": (LAB_SERVER, "VESTA-LOAD-DAP-RSA1024", "89000123456789012341"),
    "controlled-load-dap-rsa2048": (LAB_SERVER, "VESTA-LOAD-DAP-RSA2048", "89000123456789012341"),
    **{f"controlled-load-dap-{name}": (LAB_SERVER, f"VESTA-LOAD-DAP-{name.upper()}", "89000123456789012341")
       for name in CURVES},
    "controlled-load-dap-aes": (LAB_SERVER, "VESTA-LOAD-DAP-AES", "89000123456789012341"),
    "controlled-load-dap-tdes": (LAB_SERVER, "VESTA-LOAD-DAP-TDES", "89000123456789012341"),
    "controlled-dap-aes": (LAB_SERVER, "VESTA-DAP-AES", "89000123456789012341"),
    "controlled-dap-tdes": (LAB_SERVER, "VESTA-DAP-TDES", "89000123456789012341"),
    "controlled-domain-file-view": (LAB_SERVER, "VESTA-DOMAIN-FILE-VIEW", "89000123456789012341"),
    "controlled-domain-toolkit": (LAB_SERVER, "VESTA-DOMAIN-LOAD", "89000123456789012341"),
    "controlled-domain-lock": (LAB_SERVER, "VESTA-DOMAIN-LOCK", "89000123456789012341"),
    "controlled-domain-lifecycle": (LAB_SERVER, "VESTA-DOMAIN-LIFECYCLE", "89000123456789012341"),
    "controlled-initial-ssd-keys": (LAB_SERVER, "VESTA-DOMAIN-LOCK", "89000123456789012341"),
    "controlled-domain-load": (LAB_SERVER, "VESTA-DOMAIN-LOAD", "89000123456789012341"),
    "controlled-combined-install": (LAB_SERVER, "VESTA-DOMAIN-LOAD", "89000123456789012341"),
    "controlled-combined-delegated": (LAB_SERVER, "VESTA-DELEGATED-AES", "89000123456789012341"),
    "controlled-domain-app": (LAB_SERVER, "VESTA-DOMAIN-APP", "89000123456789012341"),
    "controlled-domain-owner": (LAB_SERVER, "VESTA-DOMAIN-OWNER", "89000123456789012341"),
    "controlled-gp-delegated": (LAB_SERVER, "VESTA-GP-DELEGATED", "89000123456789012341"),
    "controlled-domain-responses": (LAB_SERVER, "VESTA-DOMAIN-RESPONSES", "89000123456789012341"),
    **{f"controlled-domain-s16-{bits}": (LAB_SERVER, f"VESTA-DOMAIN-S16-{bits}", "89000123456789012341")
       for bits in (128, 192, 256)},
    "controlled-domain-192": (LAB_SERVER, "VESTA-DOMAIN-192", "89000123456789012341"),
    "controlled-domain-256": (LAB_SERVER, "VESTA-DOMAIN-256", "89000123456789012341"),
    "controlled-domain-key-move": (LAB_SERVER, "VESTA-DOMAIN", "89000123456789012341"),
    "controlled-domain": (LAB_SERVER, "VESTA-DOMAIN", "89000123456789012341"),
    "controlled-domain-rsa-info": (LAB_SERVER, "VESTA-DOMAIN-RSA-INFO", "89000123456789012341"),
    "controlled-suci-registry": (LAB_SERVER, "VESTA-SUCI-REGISTRY", "89000123456789012341"),
    "controlled-suci-a": (LAB_SERVER, "VESTA-SUCI-A", "89000123456789012341"),
    "controlled-suci-nai": (LAB_SERVER, "VESTA-SUCI-NAI", "89000123456789012341"),
    "controlled-suci-b": (LAB_SERVER, "VESTA-SUCI-B", "89000123456789012341"),
    "controlled-gba": (LAB_SERVER, "VESTA-GBA", "89000123456789012341"),
    "controlled-prose-upload": (LAB_SERVER, "VESTA-PROSE-GBA", "89000123456789012341"),
    "controlled-gba-applet": (LAB_SERVER, "VESTA-GBA-APPLET", "89000123456789012341"),
    "controlled-gba-suspend": (LAB_SERVER, "VESTA-GBA", "89000123456789012341"),
    "controlled-mbms": (LAB_SERVER, "VESTA-MBMS", "89000123456789012341"),
    "controlled-mbms-suspend": (LAB_SERVER, "VESTA-MBMS", "89000123456789012341"),
    "controlled-voice-groups": (LAB_SERVER, "VESTA", "89000123456789012341"),
    "controlled-suci": (LAB_SERVER, "VESTA-SUCI", "89000123456789012341"),
    "controlled-rmi-inherited": (LAB_SERVER, "VESTA-RMI-INHERITED", "89000123456789012341"),
    "controlled-nested-library": (LAB_SERVER, "VESTA-NESTED-LIBRARY", "89000123456789012341"),
    "controlled-scalar-helper-library": (LAB_SERVER, "VESTA-SCALAR-HELPER-LIBRARY", "89000123456789012341"),
    "controlled-scalar-field-methods": (LAB_SERVER, "VESTA-SCALAR-FIELD-METHODS", "89000123456789012341"),
    "controlled-scalar-field-library": (LAB_SERVER, "VESTA-SCALAR-FIELD-LIBRARY", "89000123456789012341"),
    "controlled-scalar-library": (LAB_SERVER, "VESTA-SCALAR-LIBRARY", "89000123456789012341"),
    "controlled-rmi-library-inherited": (LAB_SERVER, "VESTA-RMI-LIBRARY-INHERITED", "89000123456789012341"),
    "controlled-rmi-library": (LAB_SERVER, "VESTA-RMI-LIBRARY", "89000123456789012341"),
    "controlled-rmi-import": (LAB_SERVER, "VESTA-RMI-IMPORT", "89000123456789012341"),
    "controlled-rmi-applet": (LAB_SERVER, "VESTA-RMI-APPLET", "89000123456789012341"),
    "controlled-rmi-subclass": (LAB_SERVER, "VESTA-RMI-SUBCLASS", "89000123456789012341"),
    "controlled-rmi-supplementary": (LAB_SERVER, "VESTA-RMI-SUPPLEMENTARY", "89000123456789012341"),
    "controlled-rmi-unicode": (LAB_SERVER, "VESTA-RMI-UNICODE", "89000123456789012341"),
    "controlled-rmi-wide": (LAB_SERVER, "VESTA-RMI-WIDE", "89000123456789012341"),
    "controlled-rmi-service": (LAB_SERVER, "VESTA-RMI-SERVICE", "89000123456789012341"),
    "controlled-remote-exception": (LAB_SERVER, "VESTA-REMOTE-EXCEPTION", "89000123456789012341"),
    "controlled-basic-service": (LAB_SERVER, "VESTA-BASIC-SERVICE", "89000123456789012341"),
    "controlled-csf-service": (LAB_SERVER, "VESTA-CSF-SERVICE", "89000123456789012341"),
    "controlled-dispatcher": (LAB_SERVER, "VESTA-DISPATCHER", "89000123456789012341"),
    "controlled-service-interfaces": (LAB_SERVER, "VESTA-SERVICE-INTERFACES", "89000123456789012341"),
    "controlled-service-exception": (LAB_SERVER, "VESTA-SERVICE-EXCEPTION", "89000123456789012341"),
    "controlled-string": (LAB_SERVER, "VESTA-STRING", "89000123456789012341"),
    "controlled-cla": (LAB_SERVER, "VESTA-CLA", "89000123456789012341"),
    "controlled-reference-graph": (LAB_SERVER, "VESTA-REFERENCE-GRAPH", "89000123456789012341"),
    "controlled-object-fields": (LAB_SERVER, "VESTA-OBJECT-FIELDS", "89000123456789012341"),
    "controlled-constructors": (LAB_SERVER, "VESTA-CONSTRUCTORS", "89000123456789012341"),
    "controlled-resources": (LAB_SERVER, "VESTA-RESOURCES", "89000123456789012341"),
    "controlled-gp-online": (LAB_SERVER, "VESTA-GP-ONLINE", "89000123456789012341"),
    "controlled-gp-personalization": (LAB_SERVER, "VESTA-GP-PERSONALIZATION", "89000123456789012341"),
    "controlled-gp-state": (LAB_SERVER, "VESTA-GP-STATE", "89000123456789012341"),
    "controlled-exclusive": (LAB_SERVER, "VESTA-EXCLUSIVE", "89000123456789012341"),
    "controlled-owner-pin": (LAB_SERVER, "VESTA-OWNER-PIN", "89000123456789012341"),
    "controlled-checksum": (LAB_SERVER, "VESTA-CHECKSUM", "89000123456789012341"),
    "controlled-array-logic": (LAB_SERVER, "VESTA-ARRAY-LOGIC", "89000123456789012341"),
    "controlled-ber-tag": (LAB_SERVER, "VESTA-BER-TAG", "89000123456789012341"),
    "controlled-static-aid": (LAB_SERVER, "VESTA-STATIC-AID", "89000123456789012341"),
    "controlled-des-mac": (LAB_SERVER, "VESTA-DES-MAC", "89000123456789012341"),
    "controlled-cmac": (LAB_SERVER, "VESTA-CMAC", "89000123456789012341"),
    "controlled-cipher": (LAB_SERVER, "VESTA-CIPHER", "89000123456789012341"),
    "controlled-siblings-inherited": (LAB_SERVER, "VESTA-SIBLINGS-INHERITED", "89000123456789012341"),
    "controlled-siblings": (LAB_SERVER, "VESTA-SIBLINGS", "89000123456789012341"),
    "controlled-duration": (LAB_SERVER, "VESTA-DURATION", "89000123456789012341"),
    "controlled-peer-identity": (LAB_SERVER, "VESTA-PEER-IDENTITY", "89000123456789012341"),
    "controlled-wide-counter": (LAB_SERVER, "VESTA-WIDE-COUNTER", "89000123456789012341"),
    "controlled-counter-client": (LAB_SERVER, "VESTA-COUNTER-CLIENT", "89000123456789012341"),
    "controlled-stored-counter": (LAB_SERVER, "VESTA-STORED-COUNTER", "89000123456789012341"),
    "controlled-imported-counter": (LAB_SERVER, "VESTA-IMPORTED-COUNTER", "89000123456789012341"),
    "controlled-toolkit-shareable": (LAB_SERVER, "VESTA-TOOLKIT-SHAREABLE", "89000123456789012341"),
    "controlled-counter": (LAB_SERVER, "VESTA-COUNTER", "89000123456789012341"),
    "controlled-hmac-key": (LAB_SERVER, "VESTA-HMAC-KEY", "89000123456789012341"),
    "controlled-aes-key": (LAB_SERVER, "VESTA-AES-KEY", "89000123456789012341"),
    "controlled-bcd": (LAB_SERVER, "VESTA-BCD", "89000123456789012341"),
    "controlled-ppr2": (LAB_SERVER, "VESTA-PPR2", "89000123456789012341"),
    "controlled": (LAB_SERVER, "VESTA", "89000123456789012341"),
    "controlled-extended": (LAB_SERVER, "VESTA-EXTENDED", "89000123456789012341"),
    "controlled-multi": (LAB_SERVER, "VESTA-MULTI", "89000123456789012341"),
    "controlled-pcmp": (LAB_SERVER, "VESTA-PCMP", "89000123456789012341"),
    "controlled-jc": (LAB_SERVER, "VESTA-JC", "89000123456789012341"),
    "controlled-adf-aid": (LAB_SERVER, "VESTA-ADF-AID", "89000123456789012341"),
    "controlled-structure-file-view": (LAB_SERVER, "VESTA-STRUCTURE-FILE-VIEW", "89000123456789012341"),
    "controlled-admin-file-view": (LAB_SERVER, "VESTA-ADMIN-FILE-VIEW", "89000123456789012341"),
    "controlled-adf-view": (LAB_SERVER, "VESTA-ADF-VIEW", "89000123456789012341"),
    "controlled-gfm-admin-create": (LAB_SERVER, "VESTA-GFM-ADMIN", "89000123456789012341"),
    "controlled-applet-adf-delete": (LAB_SERVER, "VESTA-TERMINATION", "89000123456789012341"),
    "controlled-adf-lifecycle": (LAB_SERVER, "VESTA-ADF-LIFECYCLE", "89000123456789012341"),
    "controlled-inline-rules": (LAB_SERVER, "VESTA-TERMINATION", "89000123456789012341"),
    "controlled-file-termination": (LAB_SERVER, "VESTA-TERMINATION", "89000123456789012341"),
    "controlled-file-view": (LAB_SERVER, "VESTA-FILE-VIEW", "89000123456789012341"),
    "controlled-priority": (LAB_SERVER, "VESTA-PRIORITY", "89000123456789012341"),
    "controlled-atr-event": (LAB_SERVER, "VESTA-ATR-EVENT", "89000123456789012341"),
    "controlled-receiver": (LAB_SERVER, "VESTA-RECEIVER", "89000123456789012341"),
    "controlled-file-event": (LAB_SERVER, "VESTA-FILE-EVENT", "89000123456789012341"),
    "controlled-call-event": (LAB_SERVER, "VESTA-CALL-EVENT", "89000123456789012341"),
    "controlled-csim-control": (LAB_SERVER, "VESTA-CALL-EVENT", "89000123456789012341"),
    "controlled-service": (LAB_SERVER, "VESTA-SERVICE", "89000123456789012341"),
    "controlled-bip": (LAB_SERVER, "VESTA-BIP", "89000123456789012341"),
    "controlled-timer": (LAB_SERVER, "VESTA-TIMER", "89000123456789012341"),
    "controlled-envelope": (LAB_SERVER, "VESTA-ENVELOPE", "89000123456789012341"),
    "controlled-geographical-location": (LAB_SERVER, "VESTA-GEOGRAPHICAL-LOCATION", "89000123456789012341"),
    "controlled-available": (LAB_SERVER, "VESTA-AVAILABLE", "89000123456789012341"),
    "controlled-proactive": (LAB_SERVER, "VESTA-PROACTIVE", "89000123456789012341"),
    "controlled-menu": (LAB_SERVER, "VESTA-MENU", "89000123456789012341"),
    "controlled-ecat-menu-suspend": (LAB_SERVER, "VESTA-MENU", "89000123456789012341"),
    "controlled-isdr-suspend": (LAB_SERVER, "VESTA-MENU", "89000123456789012341"),
    "controlled-polling": (LAB_SERVER, "VESTA-POLLING", "89000123456789012341"),
    "controlled-activity-events": (LAB_SERVER, "VESTA-ACTIVITY-EVENTS", "89000123456789012341"),
    "controlled-ecat-suspend": (LAB_SERVER, "VESTA-ACTIVITY-EVENTS", "89000123456789012341"),
    "controlled-registry": (LAB_SERVER, "VESTA-REGISTRY", "89000123456789012341"),
    "controlled-handler": (LAB_SERVER, "VESTA-HANDLER", "89000123456789012341"),
    "controlled-sim-sms-download": (LAB_SERVER, "VESTA-SIM-SMS-DOWNLOAD", "89000123456789012341"),
    "controlled-native-sim": (LAB_SERVER, "VESTA-NATIVE-SIM", "89000123456789012341"),
    "controlled-sim-file-view": (LAB_SERVER, "VESTA-SIM-FILE-VIEW", "89000123456789012341"),
    "controlled-sim-selection": (LAB_SERVER, "VESTA-SIM-SELECTION", "89000123456789012341"),
    "controlled-sim-proactive": (LAB_SERVER, "VESTA-SIM-PROACTIVE", "89000123456789012341"),
    "controlled-sim-envelope": (LAB_SERVER, "VESTA-SIM-ENVELOPE", "89000123456789012341"),
    "controlled-sim-terminal-profile": (LAB_SERVER, "VESTA-SIM-TERMINAL-PROFILE", "89000123456789012341"),
    "controlled-terminal-profile": (LAB_SERVER, "VESTA-TERMINAL-PROFILE", "89000123456789012341"),
    "controlled-uicc-system": (LAB_SERVER, "VESTA-UICC-SYSTEM", "89000123456789012341"),
    "controlled-global-arrays": (LAB_SERVER, "VESTA-GLOBAL-ARRAYS", "89000123456789012341"),
    "controlled-interface": (LAB_SERVER, "VESTA-INTERFACE", "89000123456789012341"),
    "controlled-interface-child": (LAB_SERVER, "VESTA-INTERFACE-CHILD", "89000123456789012341"),
    "controlled-derived-applet": (LAB_SERVER, "VESTA-DERIVED-APPLET", "89000123456789012341"),
    "controlled-abstract-helpers": (LAB_SERVER, "VESTA-ABSTRACT-HELPERS", "89000123456789012341"),
    "controlled-inherited-helpers": (LAB_SERVER, "VESTA-INHERITED-HELPERS", "89000123456789012341"),
    "controlled-random": (LAB_SERVER, "VESTA-RANDOM", "89000123456789012341"),
    "controlled-helper-objects": (LAB_SERVER, "VESTA-HELPER-OBJECTS", "89000123456789012341"),
    "controlled-helper-wide": (LAB_SERVER, "VESTA-HELPER-WIDE", "89000123456789012341"),
    "controlled-helper": (LAB_SERVER, "VESTA-HELPER", "89000123456789012341"),
    "controlled-digest": (LAB_SERVER, "VESTA-DIGEST", "89000123456789012341"),
    "controlled-digest-fields": (LAB_SERVER, "VESTA-DIGEST-FIELDS", "89000123456789012341"),
    "controlled-boolean": (LAB_SERVER, "VESTA-BOOLEAN", "89000123456789012341"),
    "controlled-statics-stripped": (LAB_SERVER, "VESTA-STATICS-STRIPPED", "89000123456789012341"),
    "controlled-word-stack": (LAB_SERVER, "VESTA-WORD-STACK", "89000123456789012341"),
    "controlled-int-array": (LAB_SERVER, "VESTA-INT-ARRAY", "89000123456789012341"),
    "controlled-instance-int": (LAB_SERVER, "VESTA-INSTANCE-INT", "89000123456789012341"),
    "controlled-instance-int-stripped": (LAB_SERVER, "VESTA-INSTANCE-INT-STRIPPED", "89000123456789012341"),
    "controlled-static-int": (LAB_SERVER, "VESTA-STATIC-INT", "89000123456789012341"),
    "controlled-static-int-stripped": (LAB_SERVER, "VESTA-STATIC-INT-STRIPPED", "89000123456789012341"),
    "controlled-statics": (LAB_SERVER, "VESTA-STATICS", "89000123456789012341"),
    "controlled-array": (LAB_SERVER, "VESTA-ARRAY", "89000123456789012341"),
    "controlled-lifecycle": (LAB_SERVER, "VESTA-LIFECYCLE", "89000123456789012341"),
    "controlled-ssd-private-quota": (LAB_SERVER, "VESTA-SSD-PRIVATE-QUOTA", "89000123456789012341"),
    "controlled-ssd-ram-quota": (LAB_SERVER, "VESTA-SSD-RAM-QUOTA", "89000123456789012341"),
    "controlled-ara-grant": (LAB_SERVER, "VESTA-ARA-GRANT", "89000123456789012341"),
    "controlled-ara-quota": (LAB_SERVER, "VESTA-ARA-QUOTA", "89000123456789012341"),
    "controlled-ara": (LAB_SERVER, "VESTA-ARA", "89000123456789012341"),
    "sysmocom": ("smdpp.test.rsp.sysmocom.de", "TS48v2_SAIP2.1_NoBERTLV", "89000123456789012358"),
}
FILE_CHECKS = [
    ("00A4000C023F00", "9000"),
    ("00A4000C022FE2", "9000"),
    ("00B000000A", None),
    ("00A4040C06A00000008710", "9000"),
    ("00A4040E06A00000008710", "9000"),
    ("80F2000100", "840CA0000000871004FF49FF05899000"),
    ("00A4040F06A00000008710", "9000"),
    ("00A4040D06A00000008710", "9000"),
    ("80F2000100", "840CA0000000871002FF49FF05899000"),
    ("00A4040C0CA0000000871002FF49FF0589", "9000"),
    ("00A4000C026F07", "9000"),
    ("00B0000009", "0809101010325406369000"),
    ("00A4000C026FAD", "9000"),
    ("00B0000004", "800000029000"),
    ("00A4000C026FB7", "9000"),
    ("00B201040E", "11F2FF4575726F20456D6572FF009000"),
    ("00A4044C0CA0000000871002FF49FF0589", "9000"),
    ("80F2000100", "6A82"),
    ("00A4000C022FE2", "9000"),
    ("00B000000A", None),
]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def client(command, stdin=None):
    return subprocess.run([sys.executable, PCSC, *command], check=True, text=True,
                          stdout=subprocess.PIPE, input=stdin,
                          env=dict(os.environ, LPAC_APDU="pcsc")).stdout


def lpac(args, *command, https=False):
    cmd = [args.lpac, *command]
    if https:
        cmd = [sys.executable, TOOLS / "lpac-https.py", "--ca", args.ca,
               "--server", args.server, "--", *cmd]
    messages = [json.loads(line) for line in client(cmd).splitlines()]
    replies = [msg["payload"] for msg in messages if msg["type"] == "lpa"]
    require(len(replies) == 1 and replies[0]["code"] == 0,
            "lpac failed during " + " ".join(command[:2]))
    return replies[0]["data"]


def check_state(args, expected):
    profiles = lpac(args, "profile", "list")
    require([(p["iccid"], p["profileState"]) for p in profiles] == [(args.iccid, expected)],
            f"expected only the {expected} TS.48 Profile")


def notification_bytes(args, seq):
    import base64

    dump = [m for line in client([args.lpac, "notification", "dump", str(seq)]).splitlines()
            if (m := json.loads(line))["type"] == "notification"]
    require(len(dump) == 1, "missing signed notification")
    return base64.b64decode(dump[0]["pendingNotification"])


def installation_receipt(args, seq):
    from pySim.esim import rsp

    kind, result = rsp.asn1.decode("PendingNotification", notification_bytes(args, seq))
    require(kind == "profileInstallationResult", "unexpected notification kind")
    return result


def deliver_installation(args, seq):
    if args.peer_log:
        result = installation_receipt(args, seq)
        tx = result["profileInstallationResultData"]["transactionId"].hex().upper()
        marker = f"Closed SM-DP+ session {tx}".encode()
        offset = args.peer_log.stat().st_size
    lpac(args, "notification", "process", "-r", str(seq), https=True)
    if args.peer_log:
        # A previous cancellation or a receipt from another order cannot satisfy this check.
        with args.peer_log.open("rb") as log:
            log.seek(offset)
            require(any(line.rstrip().endswith(marker) for line in log),
                    "SM-DP+ did not close the installation session during notification delivery")


def verify_notification_signer(args, seq, installation):
    verify_signed_notification(notification_bytes(args, seq), args.signing_identity, installation)


def verify_signed_notification(notification, directory, installation):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from osmocom.tlv import bertlv_parse_one_rawtag, bertlv_encode_len

    outer, _, fields, rest = bertlv_parse_one_rawtag(notification)
    require(outer == (0xbf37 if installation else 0x30) and not rest, "unexpected notification envelope")
    tag, _, _, remaining = bertlv_parse_one_rawtag(fields)
    require(tag == (0xbf27 if installation else 0xbf2f), "unexpected signed object")
    signed = fields[:len(fields) - len(remaining)]
    tag, _, raw, certs = bertlv_parse_one_rawtag(remaining)
    require(tag == 0x5f37 and len(raw) == 64, "invalid notification signature encoding")
    leaf = (directory / 'euicc.der').read_bytes()
    if installation:
        require(not certs, "unexpected trailing installation fields")
    else:
        issuers = [(directory / name).read_bytes() for name in ('eum-subca.der', 'eum.der', 'ci-subca.der')
                   if (directory / name).exists()]
        expected = leaf + issuers[0]
        if len(issuers) > 1:
            extra = b''.join(issuers[1:])
            expected += b'\xa1' + bertlv_encode_len(len(extra)) + extra
        require(certs == expected, "management notification used a different certificate chain")
    signature = utils.encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))
    x509.load_der_x509_certificate(leaf).public_key().verify(signature, signed, ec.ECDSA(hashes.SHA256()))


def check_nickname(args, enabled):
    from pySim.esim.rsp import asn1_v3
    from pySim.utils import enc_iccid

    iccid = bytes.fromhex(enc_iccid(args.iccid))
    channel = 1
    commands = ['0070000001', '01a4040c10a0000005591010ffffffff8900000100']
    checks = []

    def exchange(operation, request, response_type, expected):
        data = asn1_v3.encode(operation, request)
        commands.append((bytes([0x80 | channel, 0xe2, 0x91, 0, len(data)]) + data + bytes(1)).hex())
        checks.append((response_type, expected))

    def read(name):
        expected = {'profileState': int(enabled)}
        if name:
            expected['profileNickname'] = name
        exchange('ProfileInfoListRequest', {'searchCriteria': ('iccid', iccid), 'tagList': bytes.fromhex('9f7090')},
                 'ProfileInfoListResponse', ('profileInfoListOk', [expected]))

    def write(name, target=iccid):
        exchange('SetNicknameRequest', {'iccid': target, 'profileNickname': name},
                 'SetNicknameResponse', {'setNicknameResult': int(target != iccid)})

    retained = '通信'
    read(retained if enabled else '')
    for name in ('', 'Home', '旅行', '', ''):
        write(name)
        read(name)
    write('Missing', bytes(10))
    read('')
    if not enabled:
        write(retained)
        read(retained)
    opened, selected, *replies = exchange_sequence(commands)
    require(opened == bytes([channel, 0x90, 0]) and selected == bytes.fromhex('9000'), 'nickname channel selection')
    for (kind, expected), reply in zip(checks, replies, strict=True):
        require(reply[-2:] == bytes.fromhex('9000'), f'{kind} returned {reply[-2:].hex()}')
        result = asn1_v3.decode(kind, reply[:-2])
        require(result == expected, f'{kind}: expected {expected}, got {result}')


def check_memory_reset(args):
    # SGP.23-1 §4.2.24.2.1, SEP. Use this order's disposable operational Profile.
    from pySim.esim.rsp import asn1_v3

    def store(typ, value):
        body = asn1_v3.encode(typ, value)
        return (bytes([0x81, 0xe2, 0x91, 0, len(body)]) + body + bytes(1)).hex()

    select = [("0070000001", "019000"), ("01a4040c10a0000005591010ffffffff8900000100", "9000")]
    def reset(bits, width):
        return store("EuiccMemoryResetRequest", {"resetOptions": (bytes([bits]), width)})

    if args.phase == "install":
        set_user = store("SetDefaultDpAddressRequest", {"defaultDpAddress": "user.example"})
        check_sequence(select + [("81e2910004bf81010000", "6a88"),
                                 ("81e2910004bf81010100", "6a80"),
                                 (set_user, "bf3f038001009000")])
    elif args.phase == "reopen":
        read = store("EuiccConfiguredDataRequest", {})
        opened, selected, before, result, after = exchange_sequence(
            [command for command, _ in select] + [read, reset(0x20, 3), read])
        require(opened.hex() == "019000" and selected.hex() == "9000", "memory reset ISD-R selection")
        require(result.hex() == "bf34038001019000", "address reset result")
        configs = []
        for response, name in ((before, "user.example"), (after, "factory.example")):
            require(response[-2:].hex() == "9000", "configured address query failed")
            config = asn1_v3.decode("EuiccConfiguredDataResponse", response[:-2])
            require(config.pop("defaultDpAddress") == name, "unexpected default SM-DP+")
            expected_ci = config["ciList"][0]["ciPKId"] if name == "factory.example" else None
            require(config.pop("allowedCiPKId", None) == expected_ci, "unexpected default SM-DP+ CI")
            configs.append(config)
        require(configs[0] == configs[1], "address reset changed unrelated discovery configuration")
        check_state(args, "enabled")
        check_sequence(select + [(reset(0x80, 1), "bf3403800100910b"),
                                 ("801200000b", "d0098103010104820281829000")])
    else:
        require(lpac(args, "profile", "list") == [], "memory reset retained an operational Profile")
        notices = lpac(args, "notification", "list")
        require(any(n["profileManagementOperation"] == "delete" and n["iccid"] == args.iccid
                    and n["notificationAddress"] == args.server for n in notices),
                "missing delete notification after memory reset")
        check_sequence(select + [(reset(0x80, 1), "bf34038001019000")])


def check_profile_directory(profiles):
    """Cross-check ES10c.GetProfilesInfo criteria and tag lists against the installed profiles."""
    from pySim.esim.rsp import asn1_v3
    from pySim.utils import enc_iccid

    commands = ["0070000001", "01a4040c10a0000005591010ffffffff8900000100"]
    expected = []
    directory = []
    for profile in profiles:
        row = {"iccid": bytes.fromhex(enc_iccid(profile["iccid"])), "isdpAid": bytes.fromhex(profile["isdpAid"]),
               "profileState": 0, "profileClass": 2, "profileName": profile["profileName"],
               "serviceProviderName": profile["serviceProviderName"]}
        if profile["profileNickname"]:
            row["profileNickname"] = profile["profileNickname"]
        directory.append(row)

    def query(tags, fields, criterion=None):
        request = {"tagList": bytes.fromhex(tags)}
        if criterion is not None:
            request["searchCriteria"] = criterion
        body = asn1_v3.encode("ProfileInfoListRequest", request)
        commands.append((bytes([0x81, 0xe2, 0x91, 0, len(body)]) + body + bytes(1)).hex())
        expected.append([{key: row[key] for key in fields if key in row}
                         for row in directory if criterion is None or row[criterion[0]] == criterion[1]])

    query("5a", ["iccid"])
    query("4f", ["isdpAid"])
    query("9f7090", ["profileState", "profileNickname"])
    query("929195", ["profileName", "serviceProviderName", "profileClass"])
    query("5a9f70", ["iccid", "profileState"], ("profileClass", 2))
    query("5a", ["iccid"], ("profileClass", 0))
    for row in directory:
        query("5a9f7090", ["iccid", "profileState", "profileNickname"], ("isdpAid", row["isdpAid"]))
        query("4f95", ["isdpAid", "profileClass"], ("iccid", row["iccid"]))
    query("4f", ["isdpAid"], ("iccid", bytes(10)))
    query("5a", ["iccid"], ("isdpAid", bytes.fromhex("f011223344")))

    # Compare complete records, including absent fields, independent of profile order.
    def records(rows):
        return sorted(asn1_v3.encode("ProfileInfo", row) for row in rows)

    for protocol in ("T=0", "T=1"):
        opened, selected, *replies = exchange_sequence(commands, protocol)
        require(opened.hex() == "019000" and selected.hex() == "9000", f"{protocol} GetProfilesInfo selection")
        for request, reply, rows in zip(commands[2:], replies, expected, strict=True):
            require(reply[-2:].hex() == "9000", f"{protocol} GetProfilesInfo returned {reply[-2:].hex()}")
            kind, response = asn1_v3.decode("ProfileInfoListResponse", reply[:-2])
            require(kind == "profileInfoListOk" and records(response) == records(rows),
                    f"{protocol} GetProfilesInfo criteria or returned fields differ for {request}")
    print(f"Verified ES10c.GetProfilesInfo on T=0 and T=1 with {len(directory)} installed profiles")


def check_disabled_memory_reset(args):
    from osmocom.tlv import bertlv_parse_one_rawtag
    from pySim.esim.rsp import asn1_v3

    second = "89000123456789012358"
    for matching_id in (args.matching_id, "VESTA-RESET-SECOND"):
        lpac(args, "profile", "download", "-s", args.server, "-m", matching_id, https=True)
    lpac(args, "profile", "nickname", second, "Secondary")
    profiles = lpac(args, "profile", "list")
    require({(p["iccid"], p["profileState"]) for p in profiles} ==
            {(second, "disabled"), (args.iccid, "disabled")}, "expected both disabled Profiles")
    require(next(p for p in profiles if p["iccid"] == second)["profileNickname"] == "Secondary",
            "second Profile nickname missing")
    if args.phase == "after-reset":
        check_profile_directory(profiles)
    for notice in lpac(args, "notification", "list"):
        lpac(args, "notification", "remove", str(notice["seqNumber"]))
    require(not lpac(args, "notification", "list"), "pending notifications before reset")
    select = ["0070000001", "01a4040c10a0000005591010ffffffff8900000100"]
    info = "81e2910003bf220000"
    # SGP.23-1 §4.2.24.2.1 #01 and #04 start with the same two disabled Profiles.
    combined = args.phase == "combined-reset"
    read_config = "81e2910003bf3c0000"
    set_user = "81e2910011bf3f0e800c757365722e6578616d706c6500"
    reset = "81e2910007bf3404820205a000" if combined else "81e2910007bf34048202078000"
    opened, selected, factory, set_result, user, before, result, after, final = exchange_sequence(
        select + [read_config, set_user, read_config, info, reset, info, read_config])
    require(set_result.hex() == "bf3f038001009000", "failed to set the user SM-DP+")
    require(all(r[-2:].hex() == "9000" for r in (factory, user, final)), "configured data read failed")
    saved = asn1_v3.decode("EuiccConfiguredDataResponse", factory[:-2])
    changed = asn1_v3.decode("EuiccConfiguredDataResponse", user[:-2])
    require(saved["defaultDpAddress"] == "factory.example" and saved["allowedCiPKId"] == saved["ciList"][0]["ciPKId"],
            "factory address or allowed CI missing")
    require(changed["defaultDpAddress"] == "user.example" and "allowedCiPKId" not in changed,
            "user address or allowed CI incorrect")
    require(final == (factory if combined else user), "unexpected discovery configuration after reset")
    require(opened.hex() == "019000" and selected.hex() == "9000" and result.hex() == "bf34038001009000",
            "reset of disabled Profiles did not complete normally")

    def free_space(response):
        require(response[-2:].hex() == "9000", "GetEUICCInfo2 failed")
        resources = asn1_v3.decode("EUICCInfo2", response[:-2])["extCardResource"]
        while resources:
            tag, _, value, resources = bertlv_parse_one_rawtag(resources)
            if tag == 0x82:
                return int.from_bytes(value, "big")
        raise ValueError("missing available non-volatile memory in EUICCInfo2")

    require(free_space(after) > free_space(before), "free NVM did not increase after reset")
    require(not lpac(args, "profile", "list"), "disabled Profiles remained after reset")
    if args.phase == "after-reset":
        check_profile_directory([])
    notices = lpac(args, "notification", "list")
    require(sorted((n["profileManagementOperation"], n["iccid"], n["notificationAddress"]) for n in notices)
            == [("delete", i, args.server) for i in sorted((args.iccid, second))],
            "expected a separate deletion notification for each disabled Profile")
    print("Verified two disabled Profile deletions, memory recovery and both notifications")

    if not combined:
        # Restore the factory configuration for #04 on the next cold mount.
        check_sequence([(select[0], "019000"), (select[1], "9000"),
                        ("81e2910007bf34048202052000", "bf34038001019000"),
                        ("81e2910007bf34048202052000", "bf34038001019000")])

def install(args):
    require(lpac(args, "profile", "list") == [], "install requires an empty lab card")
    if args.order == "controlled-umpc":
        check_umpc(False)
    if args.order == "controlled-pcmp":
        # This device declares its PCM capability in the signed DeviceInfo.
        result = json.loads(client([sys.executable, TOOLS / "check-pcmp.py", "download",
                                    args.ca, "--server", args.server]))
    else:
        result = lpac(args, "profile", "download", "-s", args.server, "-m", args.matching_id, https=True)
    check_state(args, "disabled")
    if args.order == "controlled":
        check_nickname(args, False)
    if args.order == "controlled-ppr2":
        check_policy(args.iccid)
    seq = result["seqNumber"]
    if args.signing_identity:
        verify_notification_signer(args, seq, installation=True)
    notices = lpac(args, "notification", "list")
    require(any(n["seqNumber"] == seq and n["profileManagementOperation"] == "install"
                and n["iccid"] == args.iccid and n["notificationAddress"] == args.server for n in notices),
            "missing installation notification for the lab order")
    warning = TCA_WARNINGS.get(args.matching_id.removeprefix("TCA-"))
    if (warning or args.order in ("controlled-interface", "controlled-iot", "controlled-mixed-supi", "controlled-gba", "controlled-gba-applet", "controlled-mbms", "controlled-gba-suspend", "controlled-mbms-suspend")
            or args.order in ("controlled-amendment-parameters", "controlled-install-parameters", "controlled-domain-grant-update")
            or args.order.startswith(("controlled-tca-df-link-", "controlled-tca-8.2."))):
        from pySim.esim import saip
        kind, result = installation_receipt(args, seq)["profileInstallationResultData"]["finalResult"]
        require(kind == "successResult", "missing successful installation receipt")
        status = saip.asn1.decode("EUICCResponse", result["simaResponse"])
        expected = [warning, {"status": 0}] if warning else [{"status": 0}]
        require(status == {"peStatus": expected}, f"unexpected interpreter result {status}")
    deliver_installation(args, seq)
    require(all(n["seqNumber"] != seq for n in lpac(args, "notification", "list")),
            "delivered installation notification still queued")
    lpac(args, "profile", "enable", args.iccid, "0")
    check_state(args, "enabled")
    print(f"Installed and enabled {args.iccid}, delivered and removed notification {seq}")


def reopen(args):
    check_state(args, "enabled")
    if args.signing_identity:
        enabled = [n for n in lpac(args, "notification", "list")
                   if n["profileManagementOperation"] == "enable" and n["iccid"] == args.iccid]
        require(enabled, "missing management notification after reopen")
        for notice in enabled:
            verify_notification_signer(args, notice["seqNumber"], installation=False)
    output = client([args.euicc_go_reader])
    require(f"EID={EID} profiles=1 " in output and f"ICCID={args.iccid} state=enabled " in output,
            "euicc-go returned a different EID, Profile count or Profile state")
    mf_only = (args.order in ("controlled-iot", "controlled-adf-lifecycle", "controlled-mixed-supi", "controlled-suci-nai",
                             "controlled-native-ssd-lifecycle", "controlled-domain-grant-update", "controlled-amendment-parameters",
                             "controlled-install-parameters")
               or args.order.startswith("controlled-tca-"))
    file_checks = FILE_CHECKS[:3] if mf_only else FILE_CHECKS
    if args.order == "controlled-multiple-usim":
        # The second match for the common RID is the additional USIM.
        file_checks = [(cmd, "840CA0000000871002FF49FF058A9000"
                        if response == "840CA0000000871004FF49FF05899000" else response)
                       for cmd, response in file_checks]
    wire_iccid = "".join(args.iccid[i:i+2][::-1] for i in range(0, len(args.iccid), 2))
    check_sequence([(cmd, response or wire_iccid + "9000") for cmd, response in file_checks])
    print(f"Reopened {EID}, euicc-go confirmed {args.iccid} enabled, all file checks passed")


def exchange_sequence(commands, protocol="T=1", *, reset=False):
    failure = None
    try:
        script = ("reset\n" if reset else "") + "\n".join(commands) + "\n"
        output = client(["scriptor", "-u", "-p", protocol], stdin=script)
        if reset:
            require("< OK:" in output, "PC/SC card reset failed")
    except subprocess.CalledProcessError as exc:
        failure = exc
        output = exc.stdout or ""
    replies = re.findall(r"^< ([A-Fa-f0-9\s]+?):", output, re.MULTILINE)
    if failure is not None or len(replies) != len(commands):
        # scriptor prints the command before Transmit. Report only its header,
        # since a batch can also contain a PIN or personalization data.
        headers = re.findall(r"^> ((?:[A-Fa-f0-9]{2}[ \t]*){4})", output, re.MULTILINE)
        location = (f"last command logged #{len(headers)} header {''.join(headers[-1].split()).upper()}"
                    if headers else "no command logged")
        reason = f"exit {failure.returncode}" if failure is not None else "incomplete transcript"
        raise RuntimeError(f"scriptor {protocol} ({reason}): {len(replies)}/{len(commands)} APDU responses, "
                           f"{location}") from failure
    return [bytes.fromhex(raw) for raw in replies]


def check_sequence(sequence, protocol="T=1", *, reset=False, exchange=exchange_sequence):
    replies = exchange([command for command, _ in sequence], protocol, reset=reset)
    for index, ((command, expected_hex), reply) in enumerate(zip(sequence, replies, strict=True), 1):
        expected = bytes.fromhex(expected_hex)
        if reply != expected:
            # Command and response bodies may contain PINs or key material.
            header = bytes.fromhex(command)[:4].hex()
            actual_sw = reply[-2:].hex() if len(reply) >= 2 else "missing"
            raise ValueError(f"{protocol} command #{index} header {header}: expected {len(expected)} bytes "
                             f"with SW {expected[-2:].hex()}, got {len(reply)} bytes with SW {actual_sw}")


def check_native_sim(install):
    from pySim.ts_51_011 import CardProfileSIM

    protocol = "T=0"
    commands = ["a0c0000016", "a0a40000027f2000", "a0a40000026f0500", "a0f2000016",
                "a0b0000004", "a0a40000026f7900", "a0b2010402",
                "a0a4000002123400", "a0b2020402"]
    commands.extend(["a0f2000000", "a0f20000000000"])
    replies = exchange_sequence(commands, protocol, reset=True)
    for command, response in zip(commands, replies):
        expected = "9404" if command == "a0a4000002123400" else "9000"
        require(response[-2:].hex() == expected, f"{command} returned {response.hex()}")
    mf, gsm, language, status, record = [
        CardProfileSIM.decode_select_response(replies[i][:-2].hex()) for i in (0, 1, 2, 3, 5)
    ]
    require(mf["file_id"] == "3f00" and gsm == status and gsm["file_id"] == "7f20"
            and gsm["num_direct_child_ef"] == 13 and gsm["num_direct_child_df"] == 0,
            "classic MF/DF SELECT and STATUS")
    require(replies[-2] == replies[-1] == replies[3], "classic STATUS with maximum short and extended Le")
    require(replies[1][18] == (0x83 if install else 0x82), "persistent CHV1 retry count")
    require(language["file_id"] == "6f05" and language["file_size"] == 4
            and language["access_conditions"] == "01f055"
            and record["file_descriptor"]["record_len"] == 2, "classic EF headers")
    require(replies[4][:-2].hex() == ("01030402" if install else "00030402")
            and replies[6].hex() == "01029000" and replies[8].hex() == "03049000",
            "classic transparent and linear-fixed file reads")
    check_sequence([("a0a40000027f20", "9f16"), ("a0a40000026f79", "9f0f"),
                    ("a0a20010010301", "029000"), ("a0a20012010501", "039000"),
                    ("a0a20013010401", "9404"), ("a0a200030103", "9000"),
                    ("a0b2040402", "9402"), ("a0dc040402aabb", "9402"),
                    ("a0b2000402", "03049000")], protocol, reset=True)
    # Selecting the cyclic test EF starts at the newest record, including after cold remount.
    newest = "000011" if install else "000044"
    previous = "000033" if install else "000022"
    cyclic = [("a0a40000027f20", "9f16"), ("a0a40000026fef", "9f0f")]
    check_sequence(cyclic + [("a0b2000403", newest + "9000"),
                             ("a0b2000303", previous + "9000"),
                             ("a0a40000026fef", "9f0f"), ("a0b2000403", newest + "9000")],
                   protocol, reset=True)
    if install:
        check_sequence(cyclic + [("a0dc000303000044", "9000"),
                                 ("a0a40000026fef", "9f0f"), ("a0b2000403", "0000449000")],
                       protocol, reset=True)
    # TS.48's global PIN1 is initially disabled. Enable it, clear verification
    # with a reset, then verify that access and retry counters are shared.
    pin = "0830303030ffffffff"
    select = [("a0a40000027f20", "9f16"), ("a0a40000026f05", "9f0f")]
    check_sequence(select + [("a0280001" + pin, "9000")], protocol, reset=True)
    check_sequence(select + [("a0d60000020003", "9804"), ("a0c0000001", "6f00"),
                             ("a0c0000101", "6b00"), ("a0c0000001ff", "6700"),
                             ("a0200001" + pin, "9000"),
                             ("a0d60000020003", "9000"), ("a0b0000004", "000304029000"),
                             ("a0260001" + pin, "9000")],
                   protocol, reset=True)
    if install:
        check_sequence(select + [("a02800010831313131ffffffff", "9804")], protocol, reset=True)
    command = "a088000010" + "00" * 16
    check_sequence([("a0a40000023f00", "9f16"), (command, "9408"),
                    ("a0a40000027f20", "9f16"), ("a088010010" + "00" * 16, "6b00"),
                    ("a08800000f" + "00" * 15, "6700")], protocol, reset=True)
    if install:
        check_sequence(select + [(command, "9804")], protocol, reset=True)
    else:
        for transport in ("T=0", "T=1"):
            for rand in ("00" * 16, "a1" + "00" * 15):
                native = exchange_sequence(["a0a40000027f2000", "a088000010" + rand + "0c"],
                                           transport, reset=True)[1]
                usim = exchange_sequence(["00a4040c0ca0000000871002ff49ff0589", "008800801110" + rand + "0e"],
                                         transport, reset=True)[1]
                require(len(usim) == 16 and usim[0] == 4 and usim[5] == 8
                        and usim[-2:] == bytes.fromhex("9000") and native == usim[1:5] + usim[6:],
                        f"{transport} classic SRES and Kc differ from the bound USIM")
                if rand.startswith("00"):
                    require(native[:-2] == bytes(12), "unexpected TS.48 zero challenge response")
        check_sequence(select + [(command, "9f0c"), ("a0c000000c", "00" * 12 + "9000")], protocol, reset=True)
        check_sequence(select + [("a0280001" + pin, "9000")], protocol, reset=True)
        check_sequence(select + [(command, "9804"), ("a0200001" + pin, "9000"),
                                 (command, "9f0c"), ("a0260001" + pin, "9000")], protocol, reset=True)
        print("Verified cold-restored native GSM authentication against the USIM over PC/SC T=0 and T=1")
    print("Verified classic DF.GSM SELECT, STATUS, SEEK, CHV1 retries, file updates and pySim FCI decoding")


def check_umpc(enabled):
    # TS.48 provisions 3C 3C 00 00 00. The factory value sets the current,
    # additional information and RFU bytes; only the timeout can increase.
    value = "1e3c010000" if enabled else "1e0a010000"
    for protocol in ("T=0", "T=1"):
        if enabled:
            selected, iccid, endpoints, reread = exchange_sequence([
                "00a4080c022fe2", "00b000000a", "007300a000", "00b000000a",
            ], protocol)
            require(selected == bytes.fromhex("9000") and len(iccid) == 12
                    and iccid.endswith(bytes.fromhex("9000")) and reread == iccid,
                    "endpoint discovery changed the selected EF")
            require(endpoints == bytes.fromhex("730c810a") + iccid,
                    "endpoint discovery did not return the enabled ICCID")
            check_sequence([
                ("0075000000", "9863"), ("0075410000", "9863"),
                ("00758200", "9863"), ("0075c40103800100", "9863"),
                ("0075000100", "6a86"), ("0075040003810100", "6a80"),
            ], protocol)
            print(f"{protocol} endpoint discovery matched EF.ICCID", flush=True)
        else:
            check_sequence([("007300a00e", "6985")], protocol)
            open_channel = "0070000001"
            check_sequence([
                ("81aa000004a9028100", "6881"),
                (open_channel, "019000"), (open_channel, "029000"), (open_channel, "039000"),
                (open_channel, "6a81"), ("81aa000004a9028100", "9000"),
                (open_channel, "049000"), ("c0aa000004a9028100", "9000"),
            ], protocol)
            selected, status = exchange_sequence(["00a40004023f0000", "80f2000000"], protocol)
            require(selected == status and selected.endswith(bytes.fromhex("9000"))
                    and bytes.fromhex("ab0580017f9700") in selected,
                    "default MF management rule missing from SELECT or STATUS")
        check_sequence([
            ("00a4000c023f00", "9000"),
            *([] if enabled else [("00b0000001", "6986"), ("00b0810001", "6a82"),
                                  ("00b201fc01", "6a86")]),
            ("00b0880005", value + "9000"),
            ("00b0870005", "54412d48419000"),
            ("00a4080c022f07", "9000"),
            ("00b0000302", "48419000"),
            ("00d60000025443", "6982"),
            ("00a4080c022f08", "9000"),
            ("00b0000005", value + "9000"),
            ("00b0000101", value[2:4] + "9000"),
            ("00b0000501", "6b00"),
            # PC/SC retries T=0 with the length returned in 6C02.
            ("00b0000303", value[6:] + ("9000" if protocol == "T=0" else "6282")),
            ("00d600010101", "6982"),
            ("00b2014401", "6981"),
            ("00a201440100", "6981"),
            # A T=1 case-3 RETRIEVE DATA lacks Le. Check that error separately.
            *([("80cb00880180", "6700")] if protocol == "T=1" else []),
            ("80cb0088018000", "6981"),
            ("00b0000005", value + "9000"),
        ], protocol)
        if enabled:
            terminal = bytearray(31)
            terminal[4] = 1      # SET UP EVENT LIST
            terminal[30] = 0x80  # Profile Container
            check_sequence([
                ("801000001f" + terminal.hex(), "910e"),
                ("801200000e", "d00c8103010500820281829901199000"),
                ("801400000c810301050082028281830100", "9000"),
                ("80c2000010d60e990119820282818d0204418e010100", "8f01319000"),
                ("80c2000008de0682023181900000", "9000"),
                ("80c2000008de0682023181900000", "6985"),
            ], protocol)


def sms_envelope(ud, ims_route=None):
    from osmocom.tlv import bertlv_encode_len
    address = bytes.fromhex("40029121")
    fields = bytes.fromhex("82028381")
    if ims_route:
        center, sender = ims_route
        fields += bytes([0xb1]) + bertlv_encode_len(len(center)) + center
        address = bytes.fromhex("c00f9100000000000000f0")
    tpdu = address + bytes.fromhex("7ff662219100000000") + bytes([len(ud)]) + ud
    fields += bytes([0x8b]) + bertlv_encode_len(len(tpdu)) + tpdu
    if ims_route:
        fields += bytes([0xb1]) + bertlv_encode_len(len(sender)) + sender
    body = b"\xd1" + bertlv_encode_len(len(fields)) + fields
    return (bytes.fromhex("80c20000") + bytes([len(body)]) + body + bytes(1)).hex()


def joined_sms_receipt(*replies):
    from osmocom.tlv import bertlv_parse_one_rawtag
    from pySim.sms import SMS_SUBMIT

    parts = []
    for reply in replies:
        tag, _, fields, rest = bertlv_parse_one_rawtag(reply[:-2])
        require(tag == 0xd0 and not rest and reply[-2:] == bytes.fromhex("9000")
                and fields.startswith(bytes.fromhex("810301130082028183")), "segmented SEND SHORT MESSAGE")
        tag, _, tpdu, rest = bertlv_parse_one_rawtag(fields[9:])
        sms = SMS_SUBMIT.from_bytes(tpdu)
        require(tag == 0x8b and not rest and sms.tp_da.digits == "12" and sms.tp_udhi
                and sms.tp_pid == 0 and sms.tp_dcs == 4 and sms.tp_udl == len(sms.tp_ud),
                "segmented SMS-SUBMIT transport fields")
        parts.append(sms.tp_ud)
    if len(parts) == 1:
        return parts[0]
    first, last = parts
    require(len(first) == 140 and first[:3] == bytes([8,8,4]) and first[5:9] == bytes([2,1,0x71,0])
            and last[:3] == bytes([6,8,4]) and last[3:5] == first[3:5] and last[5:7] == bytes([2,2]),
            "16-bit concatenation reference and RPI placement")
    return bytes.fromhex("027100") + first[9:] + last[7:]


def tca_sms_commands(packet, counter):
    # The first concatenated SMS carries the command-packet IE. This leaves
    # 132 octets in segment one and 134 in each subsequent segment.
    if len(packet) <= 137:
        return [sms_envelope(bytes.fromhex("027000") + packet)]
    parts = [packet[:132]] + [packet[i:i+134] for i in range(132, len(packet), 134)]
    commands = []
    for number, part in enumerate(parts, 1):
        header = bytes([0, 3, counter & 0xff, len(parts), number])
        if number == 1:
            header += bytes.fromhex("7000")
        commands.append(sms_envelope(bytes([len(header)]) + header + part))
    return commands


def tca_secured_data(tar_hex, counter, packet_data, protocol, submit_parts=0, *, setup_menu=False,
                     key_owner_tar=None, response_format="compact", exchange=exchange_sequence):
    """Exchange an SCP80 packet using the published keys of the target's owner."""
    from pySim.ota import OtaDialectSms, OtaKeyset, SPI

    key = bytes.fromhex("11223344556677881122334455667788" if (key_owner_tar or tar_hex) in ("b00003", "6c7565")
                        else "11223344556677889910111213141516")
    keys = OtaKeyset("aes_cbc", 1, key, "aes_cmac", 1, key)
    keys.cntr = counter
    tar = bytes.fromhex(tar_hex)
    spi = SPI.parse(bytes.fromhex("1e39" if submit_parts else "1e19"))
    codec = OtaDialectSms()
    packet = codec.encode_cmd(keys, tar, spi, packet_data)
    *prefix, command = tca_sms_commands(packet, counter)
    if prefix:
        check_sequence([(part, "9000") for part in prefix], protocol, exchange=exchange)
    if submit_parts:
        fetch = "8012000000"
        confirm = "801400000c810301130082028281830100"
        terminal, *replies, done = exchange(
            ["801000000400000002", command, *([fetch, confirm] * submit_parts)], protocol)
        require(terminal == done == bytes.fromhex("9000"), "SCP80 response transport status")
        for pending, fetched in zip(replies[::2], replies[1::2], strict=True):
            require(pending == bytes([0x91, len(fetched) - 2]), "missing proactive SCP80 response")
        response = joined_sms_receipt(*replies[1::2])
    else:
        if setup_menu:
            ready, menu, done, reply = exchange([
                "801000000408000020", "8012000000", "801400000c810301250082028281830100", command,
            ], protocol)
            require(ready == bytes([0x91, len(menu) - 2]) and done == menu[-2:] == bytes.fromhex("9000"),
                    "SET UP MENU transaction failed")
            for item, label in [(2, b"entry 1"), (3, b"entry 2"), (5, b"entry 3")]:
                require(bytes([0x8f, 1 + len(label), item]) + label in menu[:-2], "unexpected menu entry")
        else:
            reply, = exchange([command], protocol)
        require(reply[-2:] == bytes.fromhex("9000"), f"SMS-PP status {reply[-2:].hex()}")
        response = reply[:-2]
    receipt, _ = codec.decode_resp(keys, spi, response, remote_format=response_format)
    require(receipt.tar == tar and int.from_bytes(receipt.cntr, "big") == counter
            and int(receipt.response_status) == 0, "incorrect SCP80 proof of receipt")
    return receipt.secured_data


def tca_rfm(tar_hex, counter, commands, status=0x9000, protocol="T=1", *, submit_parts=0, setup_menu=False, key_owner_tar=None,
            exchange=exchange_sequence):
    data = tca_secured_data(tar_hex, counter, bytes.fromhex("".join(commands)), protocol, submit_parts,
                            setup_menu=setup_menu, key_owner_tar=key_owner_tar, exchange=exchange)
    header = bytes([len(commands)]) + status.to_bytes(2, "big")
    require(data[:3] == header, f"RFM expected {header.hex()}, got {data[:3].hex()}")
    return data[3:]


def check_tca_counter(phase):
    from pySim.ota import OtaDialectSms, OtaKeyset, SPI

    spi = SPI.parse(bytes.fromhex("1a21"))
    tar = bytes.fromhex("b20100")
    key = bytes.fromhex("11223344556677889910111213141516")
    keys = OtaKeyset("implicit", 0, b"", "aes_cmac", 1, key)
    codec = OtaDialectSms()
    protocol = "T=1" if phase == "install" else "T=0"
    first = 1 if phase == "install" else 2
    for counter, status in ((first + 1, 3), (first, 0)):
        keys.cntr = counter
        packet = codec.encode_cmd(keys, tar, spi, bytes.fromhex("80ca006600"))
        # pySim revisions differ on including CPL for unciphered SMS commands.
        if int.from_bytes(packet[:2], "big") != len(packet) - 2:
            packet = len(packet).to_bytes(2, "big") + packet
        require(packet[3:7] == bytes.fromhex("1a210012"), "unexpected command security parameters")
        command = sms_envelope(bytes.fromhex("027000") + packet)
        ready, pending, fetched, done = exchange_sequence([
            "801000000400000002", command, "8012000000", "801400000c810301130082028281830100",
        ], protocol)
        require(ready == done == bytes.fromhex("9000")
                and pending == bytes([0x91, len(fetched) - 2]), "missing counter status receipt")
        result, _ = codec.decode_resp(keys, spi, joined_sms_receipt(fetched), remote_format="compact")
        require(result.tar == tar and int.from_bytes(result.cntr, "big") == counter
                and int(result.response_status) == status, "incorrect counter status")
        if status == 0:
            require(result.secured_data.startswith(bytes.fromhex("01900066")), "GET DATA 0066 failed")
    print(f"Verified TCA §8.2.6.9 counters {first + 1} and {first} over {protocol}")


def check_tca_domain(case, phase, exchange=exchange_sequence):
    issuer = "a000000151000000"
    child = "a00000055910100102736456616c7565"
    tar = "b20100"
    status = "80f28002024f00"
    issuer_record = "e3174f08" + issuer + "9f70010fc50382dc00ea028000"
    if case in (1, 17):
        checks = [([status, "00c0000000"], issuer_record)]
    elif case == 2:
        checks = [(["80ca00e000"], None),
                  ([status, "00c0000000"], issuer_record)]
    elif case in (4, 18):
        checks = [(["80ca004200"], "4206010203040506"), (["80ca004500"], "4506060504030201")]
        if case == 18:
            checks.append((["80ca006600"], "6630732e06072a864886fc6b01600b06092a864886fc6b020202"
                           "630906072a864886fc6b03640b06092a864886fc6b048000"))
    elif case == 22:
        tar = "6c7565"
        checks = [(["80f24002164f10" + child + "5c028f90", "00c0000000"],
                   "e3088f02100090021000")]
    elif case == 8:
        tar = "6c7565"  # Self-associated SSD-3 addresses its child SSD-4.
        child = "a00000055910100102736456616c7566"
        checks = [(["80f24002124f10" + child, "00c0000000"],
                   "e31f4f10" + child + "9f70010fc503808000ea028000")]
    else:
        checks = [(["80f24002124f10" + child, "00c0000000"],
                   "e31f4f10" + child + "9f700107c503808000ea028000")]
    protocol = "T=1" if phase == "install" else "T=0"
    counter = 1 if phase == "install" else 1 + len(checks)
    for offset, (commands, expected) in enumerate(checks):
        result = tca_rfm(tar, counter + offset, commands, protocol=protocol, exchange=exchange)
        if commands[0].startswith("80f2"):
            check_registry_entry(result, expected, projected=case == 22)
        elif commands[0] == "80ca00e000":
            check_domain_key_information(result)
        else:
            require(result == bytes.fromhex(expected), "incorrect personalized domain data")
    print(f"Verified TCA §8.2.6.{case} security domain data over {protocol}")


def check_domain_grant_update(phase):
    child = "a00000055910100102736456616c7565"
    protocol = "T=1" if phase == "install" else "T=0"

    def update(counter, parameters, status):
        system = bytes.fromhex(parameters)
        data = bytes.fromhex("000010" + child + "00") + bytes([len(system)]) + system + bytes(1)
        apdu = "80e64000" + bytes([len(data)]).hex() + data.hex()
        sequence = [apdu, "00c0000000"] if status == 0x9000 else [apdu]
        tca_rfm("b20100", counter, sequence, status, protocol)

    if phase == "install":
        update(1, "ef088202200083021100", 0x9000)
        update(2, "ef088202010083020001", 0x6a84)
        update(3, "ef06820400100001", 0x6a84)
    query = ["80f24002164f10" + child + "5c028f90", "00c0000000"]
    entry = tca_rfm("6c7565", 1 if phase == "install" else 2, query, protocol=protocol)
    check_registry_entry(entry, "e3088f02110090022000", projected=True)
    print(f"Verified registry-update grant amounts and failed resize rollback over {protocol}")


def check_tca_ssd_install(case, phase, *, lifecycle=False, install_parameters=False):
    child = "a00000055910100102736456616c7565"
    install_data = bytes.fromhex(
        "07a000000151535008a00000015153504110" + child + "0380800034"
        "c907810280008201f0ea29800f01000101000002020112036c756500"
        "c308ed2c7aabf9991364810c00010008a69db5fd76b2a0aa00")
    get_status = "80f24002124f10" + child
    get_response = "00c0000000"
    tar = "b20100"
    protocol = "T=1" if phase == "install" else "T=0"

    def install_command(data, mode=12):
        return "80e6" + bytes([mode, 0, len(data)]).hex() + data.hex()

    if install_parameters:
        from itertools import count
        counters = count(1 if phase == "install" else 6)
        for tag, expected in (("85", "85078b052503001000"), ("f4", "f405d603016100")):
            answer = tca_rfm(tar, next(counters), ["80ca00" + tag + "00"], protocol=protocol)
            require(answer.hex() == expected, f"incorrect issuer C9 parameters {answer.hex()}")
        if phase == "install":
            for force, status in ((2, 0x6a80), (1, 0x9000)):
                data = install_data.replace(bytes.fromhex("34c907"), bytes.fromhex("39c90c"))
                data = data.replace(bytes.fromhex("8201f0ea"), bytes.fromhex(f"8201f0f403d001{force:02x}ea"))
                command = [install_command(data)]
                if status == 0x9000:
                    command.append(get_response)
                tca_rfm(tar, next(counters), command, status, protocol)
        entry = tca_rfm(tar, next(counters), [get_status, get_response], protocol=protocol)
        require(entry == bytes.fromhex("e31f4f10" + child + "9f700107c503808000ea028000"),
                "missing native SSD after INSTALL with C9 parameters")
        check_sequence([("00a4040c10" + child, "9000"), ("80ca00f400", "6982")], protocol)
        print(f"Verified issuer C9 parameters and native SSD installation over {protocol}")
        return

    if lifecycle:
        if phase == "install":
            operations = [install_command(install_data, 4),
                          "80e6080017000010" + child + "01000000",
                          "80e40000124f10" + child]
            for counter, operation in enumerate(operations, start=1):
                confirmation = tca_rfm(tar, counter, [operation, get_response], protocol=protocol)
                require(confirmation == bytes(1), "incorrect lifecycle confirmation")
        tca_rfm(tar, 4 if phase == "install" else 5, [get_status], 0x6a88, protocol)
        if phase == "reopen":
            tca_rfm(tar, 6, [install_command(install_data), get_response], protocol=protocol)
            check_sequence([("00a4040c10" + child, "9000")], protocol)
        print(f"Verified native SSD lifecycle and registry over {protocol}")
        return

    if case == 15:
        if phase == "install":
            confirmation = tca_rfm(tar, 1, [install_command(install_data), get_response], protocol=protocol)
            require(confirmation == bytes(1), "incorrect INSTALL confirmation")
        # Steps 6/7 address the empty SSD; the MNO-SD owns the initial keyset and counter.
        counter = 2 if phase == "install" else 6
        entry = tca_rfm("6c7565", counter, [get_status, get_response], protocol=protocol, key_owner_tar=tar)
        expected = bytes.fromhex("e31f4f10" + child + "9f700107c503808000ea028000")
        require(entry == expected, f"unexpected native SSD registry entry {entry.hex()}")
        apdu = bytes.fromhex(get_status + "00")
        item = bytes([0x22, len(apdu)]) + apdu
        reply = bytes([0x23, len(expected) + 2]) + expected + bytes.fromhex("9000")
        if phase == "install":
            script = bytes([0xaa, len(item)]) + item
            response = bytes([0xab, len(reply) + 3, 0x80, 1, 1]) + reply
        else:
            script = bytes.fromhex("ae80") + item + bytes(2)
            response = bytes.fromhex("af80") + reply + bytes(2)
        expanded = tca_secured_data("6c7565", counter + 1, script, protocol,
                                    key_owner_tar=tar, response_format="expanded")
        require(expanded == response, f"incorrect expanded GET STATUS response {expanded.hex()}")
        projected = "80f240021b4f10" + child + "9f7001075c039f70c5"
        entry = tca_rfm("6c7565", counter + 2, [projected, get_response], protocol=protocol, key_owner_tar=tar)
        require(entry == bytes.fromhex("e3099f700107c503808000"), f"incorrect SSD projection {entry.hex()}")
        legacy = "80f24000124f10" + child
        entry = tca_rfm("6c7565", counter + 3, [legacy, get_response], protocol=protocol, key_owner_tar=tar)
        require(entry == bytes.fromhex("10" + child + "0780"), f"incorrect SSD legacy entry {entry.hex()}")
        check_sequence([("00a4040c10" + child, "9000")], protocol)
        print(f"Verified compact, expanded, projected and legacy GET STATUS at SSD TAR 6c7565, state 07, privileges 808000 over {protocol}")
    elif phase == "install":
        for i, (original, invalid) in enumerate([("a69db5fd", "b69db5fd"), ("ed2c7aab", "fd2c7aab")]):
            bad_data = install_data.replace(bytes.fromhex(original), bytes.fromhex(invalid))
            require(bad_data != install_data, "expected published DAP substitution")
            result = tca_secured_data(tar, 2 * i + 1, bytes.fromhex(install_command(bad_data)), protocol)
            require(len(result) == 3 and result[0] == 1 and result[1] >> 4 == 6
                    and result[1] != 0x61, f"wrong response to bad DAP {result.hex()}")
            tca_rfm(tar, 2 * i + 2, [get_status], 0x6a88, protocol)
    else:
        tca_rfm(tar, 5, [get_status], 0x6a88, protocol)
    print(f"Verified TCA §8.2.6.{case} native SSD installation or rejection over {protocol}")


def available_card_memory(protocol):
    from osmocom.tlv import bertlv_parse_one_rawtag
    from pySim.esim.rsp import asn1_v3

    *_, result = exchange_sequence([
        "0070000001", "01a4040c10a0000005591010ffffffff8900000100",
        "81e2910003bf220000"], protocol)
    require(result[-2:] == bytes.fromhex("9000"), "GetEUICCInfo2 failed")
    fields = asn1_v3.decode("EUICCInfo2", result[:-2])["extCardResource"]
    values = {}
    while fields:
        tag, _, value, fields = bertlv_parse_one_rawtag(fields)
        values[tag] = int.from_bytes(value, "big")
    return values[0x82], values[0x83]


def check_instance_reservation(phase):
    protocol = "T=1" if phase == "install" else "T=0"
    before, ram = available_card_memory(protocol)
    require(ram == 1024 * 1024 - 512, f"wrong available RAM after reservation: {ram}")
    if phase == "reopen":
        # Delete through the SSD that owns the instance, confirm the registry
        # entry disappears, then read the issuer's resource counters again.
        aid = "a00000055910100113223301"
        tca_rfm("6c7565", 1, ["80e400000e4f0c" + aid, "00c0000000"], protocol=protocol)
        tca_rfm("6c7565", 2, ["80f240020e4f0c" + aid], 0x6a88, protocol)
        after, ram = available_card_memory(protocol)
        require(ram == 1024 * 1024 and before < after <= before + 512,
                f"wrong post-deletion resource counters: NVM {before}->{after}, RAM {ram}")
    print(f"Verified instance resource counters over {protocol}")


def check_tca_recognition(protocol, exchange=exchange_sequence):
    from osmocom.tlv import bertlv_parse_one_rawtag

    def children(raw, expected_tag):
        while raw:
            tag, _, value, raw = bertlv_parse_one_rawtag(raw)
            if tag == expected_tag:
                yield value

    for aid in ("a000000151000000", "a00000055910100102736456616c7565"):
        selected, reply = exchange([f"00a4040c{len(aid)//2:02x}{aid}", "80ca006600"], protocol)
        require(selected == bytes.fromhex("9000") and reply.endswith(bytes.fromhex("9000")),
                "security domain selection or GET DATA failed")
        tag, _, body, rest = bertlv_parse_one_rawtag(reply[:-2])
        require(tag == 0x66 and not rest, "expected one recognition data object")
        # §8.2.6.12 permits other supported SCPs in any order.
        options = {oid for recognition in children(body, 0x73)
                   for scp in children(recognition, 0x64) for oid in children(scp, 0x06)}
        # X.690 encodes OID arc 128 as 81 00. The TCA MNO-SD-4 and SSD-6
        # personalization records supply the literal 80 00 instead.
        scp80 = bytes.fromhex("2a864886fc6b04810000")
        fixture_value = bytes.fromhex("2a864886fc6b048000")
        require(scp80 in options or fixture_value in options, "missing SCP80 option 00")


def template_fields(raw, expected_tag):
    from osmocom.tlv import bertlv_parse_one_rawtag

    tag, length, body, rest = bertlv_parse_one_rawtag(raw)
    require(tag == expected_tag and length == len(body) and not rest, f"expected one complete {expected_tag:X} template")
    values = {}
    while body:
        tag, length, data, body = bertlv_parse_one_rawtag(body)
        require(length == len(data), f"truncated {tag:X} field")
        values.setdefault(tag, []).append(data)
    return values


def check_domain_key_information(response):
    # TCA §8.2.6.2 step 5 names the key identifier, version and type.
    # GP §11.3.3.1.1 permits either basic or extended key information.
    found = set()
    for key in template_fields(response, 0xe0).get(0xc0, []):
        require(len(key) >= 4, "truncated key information")
        if key[1] == 1 and key[0] in (1, 2, 3):
            require(key[0] not in found, "duplicate key identifier and version")
            if key[2] == 0xff:
                require(len(key) >= 8 and key[3] == 0x88, "expected extended AES key information")
            else:
                require(key[2] == 0x88, "expected AES key information")
            found.add(key[0])
    require(found == {1, 2, 3}, "missing personalized key information")


def check_registry_entry(response, expected, *, exact_scp=False, projected=False):
    actual = template_fields(response, 0xe3)
    expected_fields = template_fields(bytes.fromhex(expected), 0xe3)
    if projected:
        # GP §11.4.3.1: only listed tags are returned on a card supporting tag lists.
        require(actual.keys() == expected_fields.keys(), "incorrect projected GET STATUS fields")
    for tag, values in expected_fields.items():
        received = actual.get(tag, [])
        if tag == 0x9f70:
            # §§8.2.6–7 exclude the optional contactless activation byte.
            require(len(received) == 1 and len(received[0]) in (1, 2) and received[0][:1] == values[0],
                    "registry life cycle state")
        elif tag == 0xea and not exact_scp:
            require(len(received) == 1, "missing SCP registry data")
        elif tag in (0x8f, 0x90):
            # §8.2.6.22 permits both widths for cumulative memory grants.
            require(len(received) == 1 and len(received[0]) in (2, 4)
                    and int.from_bytes(received[0], "big") == int.from_bytes(values[0], "big"),
                    f"incorrect memory grant {tag:X}")
        elif tag == 0x84:
            require(received[:1] == values, "first executable module AID")
        else:
            require(received == values, f"missing or incorrect registry field {tag:X}")


def check_tca_application(case, phase, exchange=exchange_sequence):
    instances = {
        1: ["a00000055910100111223301"],
        14: ["a00000055910100111223301"],
        2: ["a00000055910100211223301"],
        8: ["a00000055910100211223301"],
        3: ["a00000055910100113223301"],
        11: ["a00000055910100113223301"],
        5: ["a00000055910100544556601", "a00000055910100544556602"],
    }
    tar = "6c7565" if case in (3, 9, 11) else "b20100"
    queries = [("80f240020e4f0c" + aid, "e31b4f0c" + aid + "9f700107c503000000ea028000")
               for aid in instances.get(case, [])]
    if case in (16, 17):
        aid = "a00000055910100411223301" if case == 16 else "a00000055910100311223301"
        queries.append(("80f240020e4f0c" + aid, "e3244f0c" + aid + "9f700107c503000000ea0b8009010201020301030501"))
    if case == 9:
        aid = instances[3][0]
        queries.append(("80f24002154f0c" + aid + "5c054f9f70c5cf",
                        "e31a4f0c" + aid + "9f700107c503000000cf0141"))
    if case == 10:
        package = "a000000559101001"
        queries.append(("80f210020a4f08" + package, "e31b4f08" + package + "9f700101840b" + package + "112233"))
    if case == 1:
        package = "a000000559101001"
        queries.append(("80f220020a4f08" + package, "e30e4f08" + package + "9f700101"))
    protocol = "T=1" if phase == "install" else "T=0"
    counter = 1 if phase == "install" else 1 + len(queries)
    for offset, (query, expected) in enumerate(queries):
        response = tca_rfm(tar, counter + offset, [query, "00c0000000"], protocol=protocol, setup_menu=case in (16, 17),
                           exchange=exchange)
        check_registry_entry(response, expected, exact_scp=case in (16, 17))
    if case == 6:
        counter = 1 if phase == "install" else 3
        aid = "a00000055910100211223306"
        entry = tca_rfm("b20100", counter, ["80f240020e4f0c" + aid, "00c0000000"], protocol=protocol,
                        exchange=exchange)
        check_registry_entry(entry, "e31b4f0c" + aid + "9f700107c503000000ea028000")
        response = tca_secured_data("112233", counter + 1, bytes.fromhex("80ca009200"), protocol, exchange=exchange)
        require(response == bytes.fromhex("920411223344"), "Applet2 GET DATA response")
        print(f"Verified TCA §8.2.7.6 GET STATUS and personalized GET DATA through SCP80 over {protocol}")
    print(f"Verified TCA §8.2.7.{case} application registry over {protocol}")


def check_amendment_parameters(phase):
    """GP Amendment B §§3.8 and 3.11, using authenticated compact RAM commands."""
    from itertools import count

    protocol = "T=1" if phase == "install" else "T=0"
    counters = count(1 if phase == "install" else 21)

    def run(commands, expected="", status=0x9000):
        data = tca_rfm("b20100", next(counters), commands, status, protocol)
        require(data.hex() == expected, f"unexpected response to {commands}, got {data.hex()}")

    def store(fields, status=0x9000):
        run(["80e29000" + f"{len(bytes.fromhex(fields)):02x}" + fields], status=status)

    # An unprotected terminal cannot read, replace, or erase either parameter set.
    check_sequence([("00a4040c08a000000151000000", "9000"),
                    ("80ca008500", "6982"), ("80e29000028500", "6982"),
                    ("80ca00f400", "6982"), ("80e2900002f400", "6982")], protocol)

    retry = "8a0700012503002000"
    timeout = "8b052503001000"
    updated = "8b052503003000"
    session = "8510" + retry + timeout
    # The DNS name "a." is encoded as one label and a root terminator.
    dns = "f408d00100d603016100"
    if phase == "install":
        # A partial update must start from the parameters included in the UPP.
        store("f503d00101")
        run(["80ca00f5035c01d6", "00c0000000"], "f515d613036f74610474657374043367707003636f6d00")
        run(["80ca00f5035c01d0", "00c0000000"], "f503d00101")
        # A complete deletion must also hide those provisioned defaults.
        store("8500f400")
        run(["80ca008500"], status=0x6a88)
        run(["80ca00f400"], status=0x6a88)
        # Split one TLV value over two consecutive STORE DATA commands.
        run(["80e2100007" + session[:14], "80e290010b" + session[14:]])
        store(dns)
        run(["80ca008500"], session)
        run(["80ca00f400"], dns)
        # Updating one sub-TLV keeps the sibling field. Removing a second
        # sub-TLV shadows the original value after a cold mount.
        store("a507" + updated)
        run(["80ca00a5035c018a", "00c0000000"], "a509" + retry)
        store("f503d00101")
        run(["80ca00f5035c01d6", "00c0000000"], "f505d603016100")
        store("a5028a00")
        run(["80ca00a5035c018a"], status=0x6a88)
        # The invalid DNS subfield must roll back the preceding valid change.
        store("a507" + timeout + "f502de00", 0x6a80)
        run(["80ca008500"], "8507" + updated)
        run(["80ca00f400"], "f408d00101d603016100")
        store("f400")
    else:
        run(["80ca008500"], "8507" + updated)
        run(["80ca00f400"], status=0x6a88)
        store("f505d603016200")
        run(["80ca00f400"], "f405d603016200")
        store("f502d600")
        run(["80ca00f400"], status=0x6a88)
        store("8500")
        run(["80ca008500"], status=0x6a88)
    print(f"Verified protected administration and DNS parameter writes, deletion and recovery over {protocol}")


def tca_administration_objects(case_id, package):
    from pySim.esim.saip import ProfileElementSequence
    sd = ProfileElementSequence.from_der(package).get_pes_for_type("securityDomain")[0].decoded
    # Every DGI in these published scenarios contains exactly one parameter set.
    objects = [dgi[3:] for dgi in sd["sdPersoData"]]
    tags = [0x85, 0xf4] if case_id.startswith("8.2.6.14-") else [0x85]
    require([obj[0] for obj in objects] == tags, "incomplete TCA administration fixture")
    return objects


def check_tca_administration_object(obj, counter, protocol, exchange=exchange_sequence):
    tag = obj[0]
    result = tca_rfm("b20100", counter, [f"80ca00{tag:02x}00"], protocol=protocol,
                     submit_parts=2 if tag == 0x85 else 1, exchange=exchange)
    require(result == obj, f"unexpected administration object {tag:02x}")


def check_tca_administration(case_id, phase):
    from osmocom.tlv import bertlv_parse_one_rawtag
    package = (TOOLS.parent / "fixtures/tca" / (case_id + ".der")).read_bytes()
    objects = tca_administration_objects(case_id, package)
    protocol = "T=1" if phase == "install" else "T=0"
    # Each object is read as a whole, by one field, with an absent/unknown
    # selector, and with a malformed Tag List.
    scp81 = case_id.startswith("8.2.6.5-")
    dns = case_id.endswith("optional-dns") or case_id == "8.2.6.14-v3"
    counter = 1 if phase == "install" else 1 + 4 * len(objects) + 4 * int(scp81 or dns)
    for obj in objects:
        tag = obj[0]
        command = f"80ca00{tag:02x}00"
        select = ("00a4040c08a000000151000000", "9000")
        selector, field = (0xa5, 0x85) if tag == 0x85 else (0xf5, 0xd6)
        request = f"80ca00{selector:02x}035c01{field:02x}"
        check_sequence([select, (command, "6982"), (request + "00", "6982")], protocol)
        check_tca_administration_object(obj, counter, protocol)
        _, _, fields, _ = bertlv_parse_one_rawtag(obj)
        while fields:
            current, _, value, fields = bertlv_parse_one_rawtag(fields)
            if current == field:
                break
        require(current == field, "missing TCA subparameter")
        expected = bytes([selector, len(value) + 2, field, len(value)]) + value
        result = tca_rfm("b20100", counter + 1, [request, "00c0000000"], protocol=protocol)
        require(result == expected, f"unexpected administration subparameter {field:02x}")
        missing = "80ca00a5035c0186" if tag == 0x85 else "80ca00f5035c0186"
        tca_rfm("b20100", counter + 2, [missing], 0x6a88 if tag == 0x85 else 0x6a80, protocol)
        tca_rfm("b20100", counter + 3, [f"80ca00{selector:02x}045c02{field:02x}{field:02x}"], 0x6a80, protocol)
        counter += 4
    print(f"Verified authenticated administration parameters over {protocol} for {case_id}")
    if scp81 or dns:
        from osmocom.tlv import bertlv_encode_len

        def tlv(tag, value):
            return bytes([tag]) + bertlv_encode_len(len(value)) + value

        def store(fields):
            patch = tlv(0xa5, fields)
            cmd = bytes.fromhex("80e29000") + bytes([len(patch)]) + patch
            tca_rfm("b20100", counter, [cmd.hex()], protocol=protocol)

        configure = tlv(0x8a, bytes.fromhex("0001a503000010"))
        restore = tlv(0x8a, b"")
        if dns:
            session = bertlv_parse_one_rawtag(objects[0])[2]
            _, _, connection, _ = bertlv_parse_one_rawtag(session)
            # Remove the direct RAS address to exercise GP B §3.7 DNS resolution.
            base = bytes.fromhex("3e05217f000001")
            require(connection.endswith(base), "expected the published loopback RAS")
            configure += tlv(0x84, connection[:-len(base)])
            restore += tlv(0x84, connection)
        store(configure)
        counter += 1
        print(client([sys.executable, TOOLS / "check-scp81.py", TOOLS.parent / "fixtures/tca" / (case_id + ".der"),
                      protocol, str(counter)]), end="")
        counter += 2
        store(restore)


def check_tca_rfm(case, phase, exchange=exchange_sequence):
    # The MNO-SD's counter is shared across both of its TARs in case 3.
    counter = 1 if phase == "install" else (2 if case == 4 else 3)
    protocol = "T=1" if phase == "install" else "T=0"
    imsi, directory = "00a4000c026f07", "00a4000c022f00"
    if case == 1:
        tca_rfm("b00000", counter, [directory], 0x6a82, protocol, exchange=exchange)
        data = tca_rfm("b00000", counter + 1, [imsi, "00b0000009"], protocol=protocol, exchange=exchange)
        require(data == bytes.fromhex("082943019134876765"), "unexpected EF.IMSI")
    elif case == 2:
        tca_rfm("b00002", counter, [imsi], 0x6a82, protocol, exchange=exchange)
        tca_rfm("b00002", counter + 1, [directory], protocol=protocol, exchange=exchange)
    elif case == 3:
        tca_rfm("b00000", counter, [imsi], protocol=protocol, exchange=exchange)
        tca_rfm("b00002", counter + 1, [directory], protocol=protocol, exchange=exchange)
    else:
        tca_rfm("b00003", counter, [directory], protocol=protocol, exchange=exchange)


def check_tca_pin_rfm(case, exchange=exchange_sequence):
    from osmocom.tlv import bertlv_parse_one_rawtag

    if case == 4:
        check_sequence([("00200001083131313131313131", sw) for sw in ("63c2", "63c1", "63c0", "6983")], exchange=exchange)
        files = ["00a4000c027fa0", "00a4000c026f01"]
        require(tca_rfm("b00002", 1, [*files, "00d6000006998877665544"], exchange=exchange) == b"", "RFM update data")
        require(tca_rfm("b00002", 2, [*files, "00b0000006"], exchange=exchange) == bytes.fromhex("998877665544"), "RFM read-back")
        return

    def check_status(counter, enabled):
        raw = tca_rfm("b00000", counter, ["00a4000c023f00", "00a40004027fff", "00c0000000"], exchange=exchange)
        tag, _, fcp, rest = bertlv_parse_one_rawtag(raw)
        require(tag == 0x62 and not rest, "expected one SELECT FCP")
        while fcp:
            tag, _, value, fcp = bertlv_parse_one_rawtag(fcp)
            if tag == 0xc6:
                break
        require(tag == 0xc6, "missing PIN Status Template DO")
        tag, _, bitmap, fields = bertlv_parse_one_rawtag(value)
        require(tag == 0x90 and len(bitmap) == 1, "expected a one-byte PS_DO")
        refs = []
        while fields:
            tag, _, value, fields = bertlv_parse_one_rawtag(fields)
            if tag == 0x83:
                require(len(value) == 1, "invalid PIN key reference")
                refs.append(value[0])
        require(sorted(refs) == [1, 10, 129], f"unexpected PIN key references {refs}")
        actual = {ref for i, ref in enumerate(refs) if bitmap[0] & (0x80 >> i)}
        require(actual == enabled, f"unexpected enabled PIN references {actual}")

    check_status(1, {10} if case == 2 else {1, 10, 129})
    if case == 7:
        select_usim = ("00a4040c10a0000000871002ff33ff018900000100", "9000")
        check_sequence([select_usim, ("00260001083132333435363738", "9000")], exchange=exchange)
        check_status(2, {10, 129})
        check_sequence([select_usim, ("00260081083131313131313131", "6985")], exchange=exchange)
        check_status(3, {10, 129})


def check_tca_pin(case, phase):
    fixtures = TOOLS.parent / "fixtures/tca"
    if phase == "install":
        if case in (1, 2, 4, 7):
            check_tca_pin_rfm(case)
        else:
            check_trace(fixtures / f"pin-{case}.apdus")
    elif case == 14:
        check_trace(fixtures / "pin-14-reopen.apdus", "T=0")


def check_ota_rfm(phase):
    from pySim.ota import OtaDialectSms, OtaKeyset, SPI, encode_expanded_cmd
    codec = OtaDialectSms()
    keys = OtaKeyset("aes_cbc", 1, bytes(range(16)), "aes_cmac", 1, bytes(range(16, 32)))
    select = bytes.fromhex("00a4000c022f71")
    read = bytes.fromhex("00b0000002")

    def chain_script(kind, apdus):
        from osmocom.tlv import bertlv_encode_len, bertlv_parse_one_rawtag
        _, _, commands, rest = bertlv_parse_one_rawtag(encode_expanded_cmd(apdus))
        require(not rest, "expanded command has trailing bytes")
        body = bytes([0x83, 1, kind]) + commands
        return bytes([0xaa]) + bertlv_encode_len(len(body)) + body

    def protected(counter, script, target=1, flags=0x1e, submit=False, ims_route=None):
        spi = SPI.parse(bytes([flags, (0x19 if flags & 4 else 9) | (0x20 if submit else 0)]))
        keys.cntr = counter
        tar = target if isinstance(target, bytes) else bytes([0xb0, 0xff, target])
        packet = codec.encode_cmd(keys, tar, spi, script)
        # Some pySim releases omit CPL from unciphered SMS packets after computing their CC.
        if not spi.ciphering and int.from_bytes(packet[:2], "big") != len(packet) - 2:
            packet = len(packet).to_bytes(2, "big") + packet
        return sms_envelope(bytes.fromhex("027000") + packet, ims_route), spi, tar

    def verify(reply, spi, tar, counter, status, expected, response_format, sw=b"\x90\x00"):
        require(reply[-2:] == sw, "RFM envelope status " + reply[-2:].hex())
        receipt, _ = codec.decode_resp(keys, spi, reply[:-2], remote_format=response_format)
        require(int(receipt.response_status) == status and receipt.tar == tar
                and int.from_bytes(receipt.cntr, "big") == counter
                and receipt.secured_data == expected, "unexpected authenticated RFM receipt")

    def request(counter, script, target=1, status=0, expected=b"", flags=0x1e, response_format="compact"):
        command, spi, tar = protected(counter, script, target, flags)
        reply, = exchange_sequence([command])
        verify(reply, spi, tar, counter, status, expected, response_format)

    if phase == "delegated-delete":
        from Cryptodome.Cipher import AES
        from Cryptodome.Hash import CMAC
        from delegated_management import ACTOR, AUTHORITY, IMAGE, PROVIDER, RECEIPT_KEY, TOKEN_ID, TOKEN_KEY

        def lv(value):
            return bytes([len(value)]) + value

        rfm = ACTOR + bytes([1])
        target = bytes([0x4f]) + lv(rfm)
        reference = bytes([0xb6]) + lv(bytes([0x93]) + lv(TOKEN_ID))
        signed = target + reference
        token = CMAC.new(TOKEN_KEY, bytes(2) + lv(signed), ciphermod=AES).digest()
        body = signed + bytes([0x9e]) + lv(token)
        command = bytes.fromhex("80e40000") + lv(body)
        counter = 7
        data = lv(counter.to_bytes(2, "big")) + lv(PROVIDER + IMAGE) + lv(TOKEN_ID)
        signature = CMAC.new(RECEIPT_KEY, data + lv(rfm), ciphermod=AES).digest()
        confirmation = lv(lv(signature) + data)
        request(4, command + bytes.fromhex("00c0000000"), bytes.fromhex("c00003"),
                expected=bytes.fromhex("029000") + confirmation)
        check_sequence([("00a4040c" + lv(AUTHORITY).hex(), "9000"), ("80ca00c200", "c20200089000")])
        print("Verified delegated DELETE receipt and GP counter through SCP80 SMS proof of receipt")
        return

    if phase == "uninstall":
        delete = bytes.fromhex("80e400000a4f08f056455354570101")
        # The dedicated RAM domain's provisioned counter starts at three.
        request(4, delete + bytes.fromhex("00c0000000"), bytes.fromhex("c00003"),
                expected=bytes.fromhex("02900000"))
        check_sequence([("00a4040c08f056455354570101", "6a82"),
                        ("00a4040c08f056455354570102", "9000"), ("8042000005", "04000000089000")])
        return

    def verify_submit(fetched, spi, tar, counter, expected, response_format="compact"):
        from osmocom.tlv import bertlv_parse_one_rawtag
        tag, _, fields, rest = bertlv_parse_one_rawtag(fetched[:-2])
        require(tag == 0xd0 and not rest and fetched[-2:] == bytes.fromhex("9000")
                and fields.startswith(bytes.fromhex("810301130082028183")), "SMS-SUBMIT command")
        tag, _, sms, rest = bertlv_parse_one_rawtag(fields[9:])
        require(tag == 0x8b and not rest and sms[:7] == bytes.fromhex("41000291210004")
                and len(sms[8:]) == sms[7], "SMS-SUBMIT TPDU addressing and length")
        verify(sms[8:] + bytes.fromhex("9000"), spi, tar, counter, 0, expected, response_format)

    def check_proactive_action(counter, target, fields, terminal, record=None):
        from osmocom.tlv import bertlv_encode_len
        value = fields if record is None else bytes([record])
        action = b"\x81" + bertlv_encode_len(len(value)) + value
        script = b"\xaa" + bertlv_encode_len(len(action)) + action
        command, spi, tar = protected(counter, script, target)
        # Echo the fetched command details in the terminal response.
        response = fields[:5] + bytes.fromhex("82028281830100")
        profile, notice, fetched, done = exchange_sequence([
            (bytes.fromhex("80100000") + bytes([len(terminal)]) + terminal).hex(), command,
            "8012000000", (bytes.fromhex("80140000") + bytes([len(response)]) + response).hex()])
        ok = bytes.fromhex("9000")
        expected = b"\xd0" + bertlv_encode_len(len(fields)) + fields
        require(profile == done == ok and fetched == expected + ok
                and notice[-2:] == bytes([0x91, len(expected)]), "unexpected proactive action exchange")
        verify(notice[:-2] + ok, spi, tar, counter, 0, bytes.fromhex("ab03800101"), "expanded")

    def broadcast(counter, script, serial, por=0, tar=bytes.fromhex("b0ff01"), spi1=0x1e):
        keys.cntr = counter
        packet = codec.encode_cmd(keys, tar, SPI.parse(bytes([spi1, por])), script)
        if not spi1 & 4 and int.from_bytes(packet[:2], "big") != len(packet) - 2:
            packet = len(packet).to_bytes(2, "big") + packet
        chunks = [packet[start:start + 82] for start in range(0, len(packet), 82)]
        return [(bytes.fromhex("80c2000060d25e820283818c58") + serial.to_bytes(2, "big")
                 + bytes.fromhex("108044") + bytes([(number << 4) | len(chunks)])
                 + chunk.ljust(82, bytes(1))).hex() for number, chunk in enumerate(chunks, 1)]

    if phase == "ara-transfer":
        # The old owner's active RAM personalization ends at extradition.
        client_aid = bytes.fromhex("f056455354cd")
        begin = bytes.fromhex("80e620000c000006") + client_aid + bytes(3)
        move = bytes.fromhex("80e610001206f056455354d10006") + client_aid + bytes(3)
        read_policy = bytes.fromhex("80e2910002f300")
        request(4, begin + move + read_policy, bytes.fromhex("c00003"),
                expected=bytes.fromhex("036985"))
        return

    if phase.startswith(("rfm-transfer-", "rfm-ram-transfer-")):
        def manage(step):
            print(client([sys.executable, TOOLS / "check-security-domain.py", "--rfm-transfer", step]), end="")
        if phase.endswith("-install"):
            request(4, chain_script(0x11, [select, bytes.fromhex("00d6000002abcd"), read]),
                    expected=bytes.fromhex("ab098001042304abcd9000"), response_format="expanded")
            manage("busy")
            request(5, chain_script(3, [read]), target=2, expected=bytes.fromhex("ab098001022304abcd9000"),
                    response_format="expanded")
            if phase.startswith("rfm-ram-transfer-"):
                move = bytes.fromhex("80e610001306f056455354d10007f056455354d001000000")
                request(6, move + bytes.fromhex("00c0000000"), bytes.fromhex("c00003"),
                        expected=bytes.fromhex("02900000"))
                manage("moved")
            else:
                manage("move")
        old, _, _ = protected(6, select + read)
        check_sequence([(old, "6982")])
        keys = OtaKeyset("aes_cbc", 1, bytes(range(64, 80)), "aes_cmac", 1, bytes(range(80, 96)))
        counter = 4 if phase.endswith("-install") else 5
        request(counter, select + read, target=2, expected=bytes.fromhex("029000abcd"))
        if phase.endswith("-reopen"):
            manage("delete")
        print("Verified migrated RFM TAR aliases, file contents and owner-specific SCP80 counters")
        return

    if phase in ("formatted-sms-install", "formatted-sms-reopen"):
        first, peer, absent = ("00a4040c07f05645535401" + n for n in ("01", "02", "03"))
        tar, alias, other = (bytes.fromhex("b1ff" + n) for n in ("01", "02", "03"))
        query = "8041000008"
        initial = "00000000000000009000"
        # The TPDU has a 14-byte prefix and a 3-byte CPI UDH. For an AES
        # command the application bytes start at 17 + 24.
        delivered = "00010029005a00599000"
        payload = bytes(range(90))
        spi = SPI.parse(bytes.fromhex("1e19"))
        keys.cntr = 4
        packet = codec.encode_cmd(keys, tar, spi, payload)
        one = sms_envelope(bytes.fromhex("0700031102017000") + packet[:60])
        two = sms_envelope(bytes.fromhex("050003110202") + packet[60:])
        keys.cntr = 6
        record_packet = codec.encode_cmd(keys, other, SPI.parse(bytes.fromhex("1e00")), b"Ab")
        def sms_record(header, part):
            ud = bytes.fromhex(header) + part
            return (bytes.fromhex("03029132400291217ff662219100000000")
                    + bytes([len(ud)]) + ud).ljust(176, bytes([0xff]))
        record_two = sms_record("050003110202", record_packet[26:])
        record_one = sms_record("0700031102017000", record_packet[:26])
        select_sms = [("00a4040c0ca0000000871002ff49ff0589", "9000"), ("00a4000c026f3c", "9000")]
        if phase == "formatted-sms-install":
            weak, weak_spi, _ = protected(4, b"x", tar, flags=0x1a)
            check_sequence([(absent, "9000"), ("80420000", "6f12"),
                            (peer, "9000"), ("80420000", "9000"),
                            (first, "9000"), ("80420100", "9000")])
            reply, = exchange_sequence([weak])
            verify(reply, weak_spi, tar, 4, 10, b"", "compact")
            bad = bytearray.fromhex(one)
            bad[-2] ^= 1
            check_sequence([(two, "9000"), (bad.hex(), "6982"),
                            (two, "9000"), (one, "9300"), (first, "9000"), ("80420000", "9000")])
            reply, = exchange_sequence([one])
            verify(reply, spi, tar, 4, 0, bytes.fromhex("050159"), "compact")
            check_sequence([(first, "9000"), (query, delivered), (peer, "9000"), (query, initial)])
            check_sequence([*select_sms, ("00dc0204b0" + record_two.hex(), "9000"),
                            ("00b20204b0", record_two.hex() + "9000")])

        else:
            check_sequence([(first, "9000"), (query, delivered), (two, "9000")], "T=0")
            reply, = exchange_sequence([one])
            verify(reply, spi, tar, 4, 2, b"", "compact")
            command, spi, _ = protected(5, bytes(1), alias)
            reply, = exchange_sequence([command])
            verify(reply, spi, alias, 5, 0, bytes.fromhex("050100"), "compact", bytes.fromhex("6200"))
            check_sequence([*select_sms, ("00dc0104b0" + record_one.hex(), "9000"),
                            ("00b20104b0", record_one.hex() + "9000"), (peer, "9000"),
                            (query, "00010029000241629000"), ("8043000002", "01039000")], "T=0")
            command, spi, _ = protected(7, bytes(1), other, submit=True)
            profile, pending, fetched, confirmed = exchange_sequence([
                "801000000400000002", command, "8012000000", "801400000c810301130082028281830100"])
            require(profile == confirmed == bytes.fromhex("9000")
                    and pending == bytes([0x91, len(fetched) - 2]), "Toolkit SMS-SUBMIT scheduling")
            verify_submit(fetched, spi, other, 7, bytes.fromhex("050100"))
            explicit, _, _ = protected(8, b"x", tar)
            ignored, spi, _ = protected(9, b"y", tar)
            check_sequence([(first, "9000"), ("80420200", "9000"), (explicit, "6f34"),
                            ("80420300", "9000")])
            reply, = exchange_sequence([ignored])
            verify(reply, spi, tar, 9, 0, b"", "compact")
        return

    if phase in ("formatted-cb-install", "formatted-cb-reopen"):
        select = lambda n: "00a4040c07f05645535401" + n
        first, peer, absent = (select(n) for n in ("01", "02", "03"))
        tar, alias, other = (bytes.fromhex("b1ff" + n) for n in ("01", "02", "03"))
        query = "8041000008"
        payload = bytes(range(90))
        one, two = broadcast(4, payload, 1, tar=tar)
        initial = "00000000000000009000"
        delivered = "0001001e005a00599000"
        if phase == "formatted-cb-install":
            weak, = broadcast(4, b"x", 2, tar=tar, spi1=0x1a)
            bad = bytearray.fromhex(one)
            bad[35] ^= 1
            check_sequence([(absent, "9000"), ("80400000", "6f12"), (peer, "9000"),
                            ("80400000", "9000"), (first, "9000"), ("80400100", "9000"),
                            (weak, "9000"), (query, initial), (two, "9000"),
                            (bad.hex(), "6982"), (two, "9000"), (one, "9300"),
                            ("80400000", "9000"), (one, "9000"), (query, delivered),
                            (peer, "9000"), (query, initial)])
        else:
            zero, = broadcast(5, b"", 3, tar=alias)
            second, = broadcast(6, b"Ab", 4, tar=other)
            check_sequence([(first, "9000"), (query, delivered), (two, "9000"), (one, "9000"),
                            (query, delivered), (zero, "9000"), (query, "00020020000000009000"),
                            (second, "9000"), (query, "00020020000000009000"),
                            (peer, "9000"), (query, "0001001e000241629000")], "T=0")
        return

    if phase in ("ram-record-install", "ram-record-reopen"):
        counter = 4 if phase == "ram-record-install" else 5
        request(counter, bytes.fromhex("aa03810101"), bytes.fromhex("c00003"),
                expected=bytes.fromhex("ab06800101900102"), response_format="expanded")
        display = bytes.fromhex("8103072100820281028d0404524d41")
        check_proactive_action(counter, bytes.fromhex("c00004"), display, bytes.fromhex("000001"), record=1)
        if phase == "ram-record-reopen":
            # TS 31.111 §6.6.13: each steering mode has its own terminal
            # capability and list encoding. Use the independent issuer domain.
            for counter, qualifier, networks, capability in [
                (6, 7, "f20500f1104000", 0x08), (7, 8, "f90300f110", 0x80)
            ]:
                fields = bytes.fromhex(f"81030101{qualifier:02x}82028182{networks}")
                check_proactive_action(counter, bytes.fromhex("c00003"), fields,
                                       bytes(29) + bytes([capability]))
            files = bytes.fromhex("920b023f002fe23f007fff6f07")
            check_proactive_action(8, bytes.fromhex("c00003"),
                                   bytes.fromhex("810301010182028182") + files,
                                   bytes.fromhex("000080"))
            # A cellular REFRESH can also carry connected-mode criteria. Byte
            # 36 bit 5 is independent of ordinary steering in byte 30 bit 4.
            terminal = bytearray(36)
            terminal[29] = 8
            terminal[35] = 0x10
            steering = bytes.fromhex("810301010782028182f20500f1104000")
            # Two NAS rules, SST 1 and match-all; no outer NAS length in F3.
            rules = bytes.fromhex("f3090003010201000201ff")
            issuer_tar = bytes.fromhex("c00003")
            check_proactive_action(9, issuer_tar, steering + rules, terminal)
            check_proactive_action(10, issuer_tar, steering + bytes.fromhex("7300"), terminal)
            terminal[35] = 0
            action = steering + rules
            script = bytes([0xaa, len(action) + 2, 0x81, len(action)]) + action
            command, spi, tar = protected(11, script, issuer_tar)
            profile, notice, fetched = exchange_sequence([
                (bytes.fromhex("80100000") + bytes([len(terminal)]) + terminal).hex(),
                command, "8012000000"])
            require(profile == bytes.fromhex("9000") and fetched == bytes.fromhex("6985"),
                    "unexpected SOR-CMCI REFRESH without negotiated parameter support")
            verify(notice, spi, tar, 11, 0, bytes.fromhex("ab03800101"), "expanded")
            # With no RFM instance installed, both bearers must still deliver to
            # the addressed RAM domain. A fresh envelope checks its shared counter.
            resources = bytes.fromhex("80caff2100")
            page, = broadcast(12, resources, 1, tar=issuer_tar)
            check_sequence([(page, "9000")])
            request(12, resources, issuer_tar, status=2)
            keys.cntr = 13
            packet = codec.encode_cmd(keys, issuer_tar, SPI.parse(bytes.fromhex("1e00")), resources)
            ud = bytes.fromhex("027000") + packet
            record = (bytes.fromhex("03029132400291217ff662219100000000")
                      + bytes([len(ud)]) + ud).ljust(176, bytes([0xff]))
            check_sequence([("00a4040c0ca0000000871002ff49ff0589", "9000"),
                            ("00a4000c026f3c", "9000"), ("00dc0104b0" + record.hex(), "9000")])
            request(13, resources, issuer_tar, status=2)
            # Queue record 1, lock the executing SSD, then try the record again.
            lock = bytes.fromhex("80f0408306f056455354d2")
            body = bytes.fromhex("810101") + bytes([0x22, len(lock)]) + lock + bytes.fromhex("810101")
            command, spi, tar = protected(6, bytes([0xaa, len(body)]) + body, bytes.fromhex("c00004"))
            profile, reply, fetched = exchange_sequence(["8010000003000001", command, "8012000000"])
            require(profile == bytes.fromhex("9000") and fetched == bytes.fromhex("6985"),
                    "locked SSD retained a proactive action")
            verify(reply, spi, tar, 6, 0, bytes.fromhex("ab06800103900102"), "expanded")
            check_sequence([("00a4040c06f056455354d2", "6985")])
        print("Verified EF.RMA record access and fetched DISPLAY TEXT: " + phase)
        return

    if phase in ("ram-ara-install", "ram-ara-reopen"):
        policy = (TOOLS.parent / "fixtures/ara-policy.ber").read_bytes()
        updated = policy[:-1] + bytes([3])
        select_ara = "00a4040c09a00000015141434c00"
        begin = bytes.fromhex("80e620000f000009a00000015141434c00000000")
        record = bytes([0xf0, len(updated) - 3]) + updated[3:]
        write = begin + bytes.fromhex("80e2100006") + record[:6]
        write += bytes([0x80, 0xe2, 0x90, 1, len(record) - 6]) + record[6:]
        ok = bytes.fromhex("9000")

        def read_policy(expected):
            selected, rules, refresh = exchange_sequence([select_ara, "80caff4000", "80cadf2000"])
            require(selected == ok and rules == expected + ok, "unexpected ARA-M access rules")
            require(len(refresh) == 13 and refresh[:3] == bytes.fromhex("df2008") and refresh[-2:] == ok,
                    "invalid ARA-M refresh tag")
            return refresh[3:-2]

        installing = phase == "ram-ara-install"
        previous = read_policy(policy if installing else updated)
        if installing:
            request(4, write, bytes(3), expected=bytes.fromhex("039000"))
            require(read_policy(updated) != previous, "RAM rule update did not change the refresh tag")
        else:
            request(4, write, bytes(3), status=2)
            read = begin + bytes.fromhex("80e2910002f30000c0000000")
            request(5, read, bytes(3), expected=bytes.fromhex("039000") + updated)
            require(read_policy(updated) == previous, "replay or read changed the ARA-M refresh tag")
        print("Verified authenticated RAM ARA-M personalization and direct rule readback: " + phase)
        return

    if phase in ("ara-delete-install", "ara-delete-reopen", "ara-delete-absent"):
        select_ara = "00a4040c09a00000015141434c00"
        if phase == "ara-delete-install":
            policy = (TOOLS.parent / "fixtures/ara-policy.ber").read_bytes()
            check_sequence([(select_ara, "9000"), ("80caff4000", policy.hex() + "9000")])
            return
        if phase == "ara-delete-reopen":
            print(client([sys.executable, TOOLS / "check-security-domain.py", "--ara-delete"]), end="")
        else:
            delete = bytes.fromhex("80e400000b4f09a00000015141434c0000c0000000")
            request(4, delete, bytes.fromhex("c00003"), expected=bytes.fromhex("016a88"))
        check_sequence([(select_ara, "6a82")])
        return

    if phase.startswith("ram-key-"):
        from Cryptodome.Cipher import AES
        from pySim.global_platform import compute_kcv_aes
        from runpy import run_path
        ram = bytes.fromhex("c00003")
        domain_tool = TOOLS / "check-security-domain.py"
        fixture = run_path(str(domain_tool))["ram_test_keys"]
        ota_dek = bytes(range(48, 64))
        static_dek = bytes(range(32, 48))

        def put_keys(counter, p1, version, dek, *, components=None, first=1, corrupt_last=False):
            # TS 102 226 §8.2.1.5.1 requires an explicit clear length even for AES-128.
            fields = bytearray([version])
            confirmation = bytearray([version])
            components = components or fixture(version)
            for slot, key in enumerate(components, start=first):
                wrapped = AES.new(dek, AES.MODE_CBC, bytes(16)).encrypt(key)
                check = compute_kcv_aes(key)[:3]
                value = bytes([len(key)]) + wrapped
                if 1 <= version <= 15 and slot == 2:
                    value += bytes([8])  # TS 102 226 §8.2.1.5.1, OTA MAC length
                fields.extend(bytes([0x88, len(value)]) + value + bytes([3]) + check)
                confirmation.extend(check)
            if corrupt_last:
                fields[-1] ^= 1
            p2 = first | (0x80 if len(components) > 1 else 0)
            command = bytes([0x80, 0xd8, p1, p2, len(fields)]) + fields
            expected = bytes.fromhex("016982") if corrupt_last else bytes.fromhex("029000") + confirmation
            request(counter, command + bytes.fromhex("00c0000000"), ram, expected=expected)

        transport = [bytes([octet]) * 16 for octet in (0x71, 0x72, 0x73)]
        added = [bytes([octet]) * 16 for octet in (0x81, 0x82, 0x83)]
        partial = [bytes([octet]) * 16 for octet in (0x91, 0x92, 0x93)]
        if phase.startswith("ram-key-scp03-move-"):
            if phase.endswith("-install"):
                rotated = [bytes(b ^ 0xa5 for b in key) for key in run_path(str(domain_tool))["fixture_keys"](16)]
                put_keys(4, 0x30, 0x3c, static_dek, components=rotated, corrupt_last=True)
                put_keys(5, 0x30, 0x3c, static_dek, components=rotated[:2])
                put_keys(6, 0x30, 0x3c, static_dek, components=rotated[2:], first=3)
            print(client([sys.executable, domain_tool, "--move-keys", "ram-readback"]), end="")
            return
        if phase.startswith("ram-key-factory-move-"):
            query = bytes.fromhex("80ca00d300")
            if phase.endswith("-install"):
                put_keys(4, 1, 4, ota_dek, components=partial)
            old, _, _ = protected(5, query, ram)
            check_sequence([(old, "6982")])
            keys = OtaKeyset("aes_cbc", 4, partial[0], "aes_cmac", 4, partial[1])
            counter = 5 if phase.endswith("-install") else 6
            request(counter - 1, query, ram, status=2)
            request(counter, query, ram, expected=bytes.fromhex("019000d30100"))
            entries = exchange_sequence(["00a4040c06f056455354d0", "80ca00e000"])[1]
            from osmocom.tlv import bertlv_parse_one_rawtag
            tag, _, body, trailing = bertlv_parse_one_rawtag(entries[:-2])
            require(entries[-2:] == bytes.fromhex("9000") and tag == 0xe0 and not trailing, "bad inventory")
            managed = []
            while body:
                tag, _, record, body = bertlv_parse_one_rawtag(body)
                require(tag == 0xc0 and len(record) >= 4, "malformed key record")
                if record[1] in (1, 4):
                    managed.append(record)
            require(sorted(managed) == [bytes([slot, 4, 0x88, 16]) for slot in (1, 2, 3)],
                    "unexpected migrated factory slot inventory")
            print(f"Verified factory KVN 1 retirement, KVN 4 inventory and counter during {phase}")
            return
        if phase.startswith("ram-key-move-"):
            query = bytes.fromhex("80ca00d300")
            success = bytes.fromhex("019000d30100")
            if phase.endswith("-install"):
                put_keys(4, 0, 2, ota_dek, components=added)
                keys = OtaKeyset("aes_cbc", 2, added[0], "aes_cmac", 2, added[1])
                request(1, query, ram, expected=success)
                put_keys(2, 2, 4, added[2], components=partial, corrupt_last=True)
                put_keys(3, 2, 4, added[2], components=partial)
            keys = OtaKeyset("aes_cbc", 2, added[0], "aes_cmac", 2, added[1])
            old, _, _ = protected(4, query, ram)
            check_sequence([(old, "6982")])
            keys = OtaKeyset("aes_cbc", 4, partial[0], "aes_cmac", 4, partial[1])
            counter = 4 if phase.endswith("-install") else 5
            request(counter - 1, query, ram, status=2)
            request(counter, query, ram, expected=success)
            print(f"Verified retired KVN 2, replacement KVN 4 and counter continuity during {phase}")
            return
        if phase == "ram-key-install":
            # Creating a new version uses the SCP80 DEK. Replacing existing
            # keys uses their SCP03 DEK even though the outer packet is identical.
            put_keys(4, 0, 0x31, ota_dek)
            put_keys(5, 0x30, 0x30, static_dek, corrupt_last=True)
            print(client([sys.executable, domain_tool, "--ram-key-state", "initial"]), end="")
            put_keys(6, 0x30, 0x30, static_dek)
            put_keys(7, 1, 1, ota_dek, components=transport, corrupt_last=True)
            # The receipt for the rotation itself still uses the incoming packet keys.
            put_keys(8, 1, 1, ota_dek, components=transport)
            keys = OtaKeyset("aes_cbc", 1, transport[0], "aes_cmac", 1, transport[1])
            put_keys(9, 0, 2, transport[2], components=added)
            put_keys(10, 0, 3, transport[2], components=partial[2:], first=3)
            put_keys(11, 0, 0x34, transport[2], components=[partial[2]], first=3)
            put_keys(12, 0x34, 0x34, partial[2], components=[added[2]], first=3)
        else:
            keys = OtaKeyset("aes_cbc", 1, transport[0], "aes_cmac", 1, transport[1])
            request(12, bytes.fromhex("80ca00e000"), ram, status=2)
            # Both the replaced DEK and the newly created DEK must survive remount.
            put_keys(13, 0x30, 0x30, fixture(0x30)[2])
            put_keys(14, 0x31, 0x31, fixture(0x31)[2])
            put_keys(15, 0, 0x32, transport[2])
            put_keys(16, 0, 0x34, added[2], components=partial[:2])
            keys = OtaKeyset("aes_cbc", 2, added[0], "aes_cmac", 2, added[1])
            query = bytes.fromhex("80ca00d300")
            request(1, query, ram, expected=bytes.fromhex("019000d30100"))
            request(1, query, ram, status=2)
            # Use the new transport DEK on a fresh SCP03 version.
            put_keys(2, 0, 0x33, added[2])
            put_keys(3, 0, 3, partial[2], components=partial[:2])
            keys = OtaKeyset("aes_cbc", 3, partial[0], "aes_cmac", 3, partial[1])
            request(1, query, ram, expected=bytes.fromhex("019000d30100"))
        print(client([sys.executable, domain_tool, "--ram-key-state", "updated"]), end="")
        return

    if phase in ("ram-metadata-install", "ram-metadata-reopen"):
        from runpy import run_path
        begin = run_path(str(TOOLS / "check-security-domain.py"))["INSTALL_PROFILE_METADATA"][:-1]
        isdr = "00a4040c10a0000005591010ffffffff8900000100"
        query = "80e2910006bf2d035c019200"
        if phase == "ram-metadata-install":
            update = bytes.fromhex("80e2100004bf2a049280e2900103024f4b")
            request(4, begin + update, bytes(3), expected=bytes.fromhex("039000"))
        check_sequence([(isdr, "9000"), (query, "bf2d08a006e30492024f4b9000")])
        # SGP.23-1 §4.2.2.2.6. Keep the same transport session from the
        # terminal capability exchange through the LPA's metadata read.
        address = b"hri.example"
        value = bytes([0x9b, len(address)]) + address
        setting = phase == "ram-metadata-install"
        fields = value if setting else bytes.fromhex("5c019b")
        update = bytes.fromhex("bf2a") + bytes([len(fields)]) + fields
        counter = 5 if setting else 6
        command, spi, tar = protected(counter, begin + bytes.fromhex("80e29000")
                                      + bytes([len(update)]) + update, bytes(3), submit=True)
        terminal = bytearray(35)
        terminal[2:4] = bytes.fromhex("8002")  # REFRESH and SEND SHORT MESSAGE
        terminal[34] = 8  # Application Update
        refresh = bytes.fromhex("d025810301010a82028182af10") + bytes.fromhex(isdr[10:]) + bytes.fromhex(
            "bb08bf4a05a0035c019b")
        query_hri = "81e2910007bf2d045c02929b00"

        def metadata_response(hri):
            data = bytes.fromhex("92024f4b") + hri
            return (bytes.fromhex("bf2d") + bytes([len(data) + 4, 0xa0, len(data) + 2, 0xe3, len(data)])
                    + data + bytes.fromhex("9000"))

        if not setting:
            check_sequence([(isdr, "9000"), ("80" + query_hri[2:], metadata_response(value).hex())])
        replies = exchange_sequence([
            "80aa000005a903830117", "8010000023" + terminal.hex(), command, "8012000000",
            "801400000c810301130082028281830100", "8012000000", "801400000c810301010a82028281830100",
            "0070000001", "01" + isdr[2:], query_hri])
        ok = bytes.fromhex("9000")
        capability, profile, notice, fetched, next_notice, alert, done, channel, selected, metadata = replies
        require(capability == profile == done == selected == ok and channel == bytes.fromhex("019000"),
                "HRI terminal initialization, REFRESH confirmation or ISD-R selection failed")
        require(notice == bytes([0x91, len(fetched) - 2]) and next_notice == bytes([0x91, len(refresh)]),
                "expected SMS receipt before Application Update, got " + notice.hex() + "/" + next_notice.hex())
        verify_submit(fetched, spi, tar, counter, bytes.fromhex("029000"))
        require(alert == refresh + ok and metadata == metadata_response(value if setting else b""),
                "HRI alert or GetProfilesInfo mismatch: " + alert.hex() + "/" + metadata.hex())
        print("Verified issuer RAM Profile name, HRI metadata and SMS receipt before REFRESH: " + phase)
        return

    if phase in ("ram-content-install", "ram-content-reopen"):
        from hashlib import sha256
        from osmocom.tlv import bertlv_parse_one_rawtag
        from runpy import run_path
        package = bytes.fromhex("f056455354")
        module = package + bytes([1])
        instance = module + bytes([1])
        ram = bytes.fromhex("c00003")
        select_app = "00a4040c07" + instance.hex()
        def lv(data):
            return bytes([len(data)]) + data

        def gp(ins, p1, p2, data):
            return bytes([0x80, ins, p1, p2]) + lv(data)

        block = run_path(str(TOOLS / "check-security-domain.py"))["load_block"](package, "echo")
        digest = sha256(bertlv_parse_one_rawtag(block)[2]).digest()
        prepare = gp(0xe6, 2, 0, lv(package) + bytes(1) + lv(digest) + bytes(2))
        chunks = [block[start:start + 64] for start in range(0, len(block), 64)]
        load = [gp(0xe8, 0x80 if index + 1 == len(chunks) else 0, index, part)
                for index, part in enumerate(chunks)]
        delete = gp(0xe4, 0, 0, bytes([0x4f]) + lv(package))
        install = gp(0xe6, 12, 0, lv(package) + lv(module) + lv(instance)
                     + bytes.fromhex("010002c90000"))
        get_response = bytes.fromhex("00c0000000")
        if phase == "ram-content-reopen":
            check_sequence([(select_app, "9000"), ("8045000001", "569000")])
            # Each of the compact and expanded installations uses one prepare,
            # one command per load block, and one final DELETE or INSTALL.
            counter = 6 + 2 * (2 + len(load))
            target = bytes([0x4f]) + lv(instance)
            remove_instance = gp(0xe4, 0, 0, target)
            first = gp(0xe4, 0x80, 0, target[:1])
            last = gp(0xe4, 0, 0, target[1:])
            query = gp(0xf2, 0x40, 2, target + bytes.fromhex("5c014f"))
            confirmed = bytes.fromhex("02900000")
            # Separate authenticated packets share a volatile GP command chain.
            intermediate = bytes.fromhex("019000")
            steps = [(first, intermediate), (query + get_response, bytes.fromhex("016985")),
                     (query + get_response, bytes.fromhex("029000e3") + lv(target)),
                     (last + get_response, bytes.fromhex("016a80")), (first, intermediate),
                     (last[:-1], bytes.fromhex("016700")), (last + get_response, bytes.fromhex("016a80")),
                     (first, intermediate), (last + get_response, confirmed)]
            packets = [protected(n, command, ram)
                       for n, (command, _) in enumerate(steps, counter)]
            replies = exchange_sequence([packet for packet, _, _ in packets])
            for n, ((_, spi, tar), reply, (_, expected)) in enumerate(zip(packets, replies, steps), counter):
                verify(reply, spi, tar, n, 0, expected, "compact")
            counter += len(steps)
            check_sequence([(select_app, "6a82")])
            first_install = gp(0xe6, 0x8c, 0, install[5:6])
            last_install = gp(0xe6, 0x0c, 0, install[6:])
            request(counter, first_install + last_install + get_response, ram,
                    expected=bytes.fromhex("03900000"))
            check_sequence([(select_app, "9000"), ("8045000001", "099000")])
            request(counter + 1, remove_instance + get_response, ram, expected=confirmed)
            request(counter + 2, delete + get_response, ram, expected=confirmed)
            rfm = bytes.fromhex("f056455354d001")
            target = bytes([0x4f]) + lv(rfm)
            request(counter + 3, gp(0xe4, 0, 0, target) + get_response, ram, expected=confirmed)
            query = gp(0xf2, 0x40, 2, target + bytes.fromhex("5c014f"))
            request(counter + 4, query + get_response, ram, expected=bytes.fromhex("016a88"))
            print("Verified GP instance removal, AID reuse, final package removal and native RFM deletion")
            return
        # Keep one PC/SC connection so all compact command sessions share a card
        # power cycle. A separate connection below proves the instance is usable.
        # A fresh PC/SC card session cannot resume the previous volatile LOAD.
        request(4, prepare + get_response, ram, expected=bytes.fromhex("02900000"))
        request(5, load[0] + get_response, ram, expected=bytes.fromhex("016985"))
        compact = [(command + get_response, bytes.fromhex("02900000"), "compact")
                   for command in [prepare, *load, delete]]
        expanded = []
        commands = [prepare, *load, install]
        for i, command in enumerate(commands):
            kind = 1 if i == 0 else 3 if i + 1 == len(commands) else 2
            script = chain_script(kind, [command + bytes(1)])
            expanded.append((script, bytes.fromhex("ab088001022303009000"), "expanded"))
        cases = compact + expanded
        packets = [protected(counter, script, ram)
                   for counter, (script, _, _) in enumerate(cases, 6)]
        replies = exchange_sequence([packet for packet, _, _ in packets])
        for counter, ((_, spi, tar), reply, (_, expected, coding)) in enumerate(zip(packets, replies, cases), 6):
            verify(reply, spi, tar, counter, 0, expected, coding)
        check_sequence([(select_app, "9000"), ("8045000001", "099000"), ("80445600", "9000")])
        print("Verified compact RAM loading and deletion, chained expanded RAM installation and applet execution")
        return

    if phase == "cattp-ram-reopen":
        request(7, bytes.fromhex("80caff2100"), bytes.fromhex("c00003"), status=2)
        print("Verified the SSD CAT-TP counter through an SMS receipt after cold restart")
        return

    if phase in ("ram-install", "ram-reopen"):
        ram = bytes.fromhex("c00003")
        resources = bytes.fromhex("80caff2100")
        # Independently compare the RAM result to a terminal query at the SSD.
        _, direct = exchange_sequence(["00a4040c06f056455354d0", resources.hex()])
        require(direct.startswith(bytes.fromhex("ff21")) and direct[-2:] == bytes.fromhex("9000"),
                "unexpected Extended Card Resources")
        read_result = bytes.fromhex("019000") + direct[:-2]
        lock = bytes.fromhex("80f0408007f056455354d001")
        unlock = bytes.fromhex("80f0400007f056455354d001")
        if phase == "ram-install":
            request(4, resources, ram, flags=0x1a, status=10)
            request(4, resources, ram, expected=read_result)
            query = bytes.fromhex("80f240020c4f07f056455354d0015c014f00")
            tagged = bytes.fromhex("e3094f07f056455354d001")
            expected = bytes.fromhex("ab12800101230d") + tagged + bytes.fromhex("9000")
            request(5, encode_expanded_cmd([query]), ram, expected=expected, response_format="expanded")
            # A different RFM instance belongs to the MNO-SD.
            request(6, bytes.fromhex("80f0408009a00000055910100001"), ram,
                    expected=bytes.fromhex("016982"))
            request(7, lock, ram, expected=bytes.fromhex("019000"))
        else:
            request(7, resources, ram, status=2)
            locked, _, _ = protected(8, select + read)
            check_sequence([(locked, "6985")])
            request(8, resources, ram, expected=read_result)
            request(9, encode_expanded_cmd([unlock]), ram,
                    expected=bytes.fromhex("ab0780010123029000"), response_format="expanded")
            # The RFM TAR shares this domain's counter and retains its original EF.
            request(9, select + read, status=2)
            request(10, select + read, expected=bytes.fromhex("0290001234"))
            request(11, bytes.fromhex("80e602000a05f05645535400000000"), ram,
                    expected=bytes.fromhex("016982"))
            page, = broadcast(12, lock, 1, tar=ram)
            check_sequence([(page, "9000")])
            locked, _, _ = protected(13, select + read)
            check_sequence([(locked, "6985")])
            print(client([sys.executable, TOOLS / "check-ussd-rfm.py", "ram-unlock"]), end="")
            request(13, select + read, status=2)
            request(14, select + read, expected=bytes.fromhex("0290001234"))
            display = bytes.fromhex("8103072100820281028d040452414d")
            check_proactive_action(15, ram, display, bytes.fromhex("000001"))
            # The early PoR counts its marker. The following DISPLAY TEXT must
            # become available only after the terminal confirms SMS delivery.
            body = bytes.fromhex("810182") + bytes([0x81, len(display)]) + display
            command, spi, tar = protected(16, bytes([0xaa, len(body)]) + body, ram, submit=True)
            reset = "81e2910007bf34048202078000"
            opened, selected, profile, notice, busy, sms, outstanding, following, action, done = exchange_sequence([
                "0070000001", "01a4040c10a0000005591010ffffffff8900000100",
                "801000000400000102", command, reset, "8012000000", reset, "801400000c810301130082028281830100",
                "8012000000", "801400000c810307210082028281830100"])
            require(opened.hex() == "019000" and selected.hex() == "9000", "reset command channel selection")
            require(busy[:-2].hex() == "bf3403800105" and busy[-2:] in (bytes.fromhex("9000"), notice)
                    and outstanding.hex() == "bf34038001059000", "expected catBusy before and after FETCH")
            require(profile == done == bytes.fromhex("9000") and notice == bytes([0x91, len(sms) - 2])
                    and following == bytes([0x91, len(action) - 2]), "unexpected early PoR sequence")
            verify_submit(sms, spi, tar, 16, bytes.fromhex("ab03800101"), "expanded")
            require(action == bytes([0xd0, len(display)]) + display + bytes.fromhex("9000"),
                    "missing post-receipt action")
            for counter, protocol in ((17, "T=0"), (18, "T=1")):
                command, spi, tar = protected(counter, bytes([0xaa, len(body)]) + body, ram)
                profile, report, shown, done = exchange_sequence([
                    "8010000003000001", command, f"80120000{len(display) + 2:02x}",
                    "801400000c810307210082028281830100"], protocol)
                require(profile == done == bytes.fromhex("9000") and shown == action,
                        f"direct early PoR continuation failed with {protocol}")
                verify(report, spi, tar, counter, 0, bytes.fromhex("ab03800101"), "expanded")
            # Both sides of the marker may have actions waiting for FETCH.
            tone = bytes.fromhex("810308200082028103")
            body = bytes([0x81, len(display)]) + display + bytes.fromhex("810182") + bytes([0x81, len(tone)]) + tone
            packet, spi, tar = protected(19, bytes([0xaa, len(body)]) + body, ram)
            profile, report, first, more, second, done = exchange_sequence([
                "8010000003000011", packet, "8012000000", "801400000c810307210082028281830100",
                "8012000000", "801400000c810308200082028281830100"])
            require(profile == done == bytes.fromhex("9000") and first == action and more == bytes([0x91, len(tone) + 2])
                    and second == bytes([0xd0, len(tone)]) + tone + bytes.fromhex("9000"),
                    "proactive actions crossed the early response marker out of sequence")
            verify(report, spi, tar, 19, 0, bytes.fromhex("ab03800102"), "expanded", bytes([0x91, len(display) + 2]))
            print("Verified authenticated RAM early SMS receipt before DISPLAY TEXT")
        print("Verified authenticated RAM information retrieval and shared domain policy: " + phase)
        return

    if phase == "umpc":
        select_umpc = bytes.fromhex("00a4000c022f08")
        request(4, select_umpc + bytes.fromhex("00d600010101"), expected=bytes.fromhex("026982"))
        return

    if phase in ("rfm-early-install", "rfm-early-reopen"):
        installing = phase == "rfm-early-install"
        expected_before = bytes.fromhex("12349000" if installing else "11119000")
        new = bytes.fromhex("1111" if installing else "2222")
        counter = 4 if installing else 5
        write = bytes.fromhex("00d6000002") + new
        body = bytes([0x22, len(select)]) + select + bytes.fromhex("810182") + bytes([0x22, len(write)]) + write
        command, spi, tar = protected(counter, bytes([0xaa, len(body)]) + body, submit=installing)
        expected = bytes.fromhex("ab03800102")
        if installing:
            profile, selected, before, notice, fetched, waiting, done, after = exchange_sequence([
                "801000000400000002", select.hex(), read.hex(), command, "8012000000", read.hex(),
                "801400000c810301130082028281830100", read.hex()])
            require(profile == selected == done == bytes.fromhex("9000") and notice == bytes([0x91, len(fetched) - 2]),
                    "RFM early SMS-SUBMIT exchange")
            verify_submit(fetched, spi, tar, counter, expected, "expanded")
            require(waiting[:2] == expected_before[:2], "RFM write preceded SMS terminal response")
        else:
            selected, before, report, after = exchange_sequence([select.hex(), read.hex(), command, read.hex()], "T=0")
            require(selected == bytes.fromhex("9000"), "RFM early report file selection")
            verify(report, spi, tar, counter, 0, expected, "expanded")
        require(before == expected_before and after == new + bytes.fromhex("9000"), "RFM early response file contents")
        return

    if phase == "after-cattp":
        request(32, select + read, status=2)
        request(33, select + read, status=2)
        check_sequence([(select.hex(), "9000"), (read.hex(), "CA7E9000")])
        print("Verified CAT-TP file update and cross-bearer replay counter after cold restart")
        # SGP.22 §3.8.2: an enabled profile alerts the LPA on its own port.
        fields = bytes.fromhex("810301010a82028182af10a0000005591010ffffffff8900000100bb07bf4a04a1028100")
        check_proactive_action(34, 1, fields, bytes(34) + bytes([8]))
        print("Verified pending operation alert for the root SM-DS through FETCH and TERMINAL RESPONSE")
        first, last = broadcast(35, select * 12 + bytes.fromhex("00d6000002bc01"), 1)
        damaged = bytearray.fromhex(last)
        damaged[-82] ^= 1
        check_sequence([(damaged.hex(), "9000"), (first, "6982"),
                        (last, "9000"), (last, "9000")])
        return

    if phase == "after-broadcast-page":
        first, last = broadcast(35, select * 12 + bytes.fromhex("00d6000002bc01"), 1)
        single, = broadcast(37, select + bytes.fromhex("00d6000002bc02"), 2)
        unsupported, = broadcast(37, select + read, 3, por=0x19)
        check_sequence([(first, "9000")])
        request(35, select + read, status=2)
        request(36, select + read, expected=bytes.fromhex("029000bc01"))
        check_sequence([(unsupported, "6a81"), (single, "9000"),
                        (first, "9000"), (last, "9000")])
        request(38, select + read, expected=bytes.fromhex("029000bc02"))
        print("Verified single and out-of-order multi-page secured CBS and replay across SMS and CBS")
        print(client([sys.executable, TOOLS / "check-ussd-rfm.py", "stage"]), end="")
        return

    if phase == "after-ussd-parts":
        print(client([sys.executable, TOOLS / "check-ussd-rfm.py", "finish"]), end="")
        request(42, select + read, status=2)
        request(43, select + read, expected=bytes.fromhex("029000dd42"))
        # Keep the same PC/SC session open from DISPLAY TEXT through its
        # terminal response. Deliver the protected CBS before FETCH.
        display = bytes.fromhex("8103072100820281028d020441")
        action = bytes([0x81, len(display)]) + display
        command, spi, tar = protected(44, bytes([0xaa, len(action)]) + action)
        write = bytes.fromhex("00d6000002dd45")
        body = bytes.fromhex("810181") + bytes([0x22, len(select)]) + select + bytes([0x22, len(write)]) + write
        page, = broadcast(45, bytes([0xaa, len(body)]) + body, 3)
        reply = exchange_sequence(["8010000003000001", select.hex(), command, page,
                                   "8012000000", read.hex(), "801400000c810307210082028281830100", read.hex()])
        ok = bytes.fromhex("9000")
        pending = bytes([0x91, len(display) + 2])
        require(reply[:2] == [ok, ok], "suspended CBS selection")
        verify(reply[2], spi, tar, 44, 0, bytes.fromhex("ab03800101"), "expanded", sw=pending)
        require(reply[3:] == [pending, bytes([0xd0, len(display)]) + display + ok,
                              bytes.fromhex("dd429000"), ok, bytes.fromhex("dd459000")],
                "CBS script did not wait for proactive session completion")
        print("Verified suspended broadcast script resumes after DISPLAY TEXT")
        # This time request the final response by SMS-SUBMIT. An early marker
        # after SELECT delays the write until the terminal confirms the SMS.
        display_cmd, _, _ = protected(46, bytes([0xaa, len(action)]) + action)
        write = bytes.fromhex("00d6000002dd47")
        body = bytes.fromhex("810181") + bytes([0x22, len(select)]) + select + bytes.fromhex("810182") + bytes([0x22, len(write)]) + write
        delayed, spi, tar = protected(47, bytes([0xaa, len(body)]) + body, submit=True)
        replies = exchange_sequence(["801000000400000102", select.hex(), display_cmd, delayed, "8012000000",
                                     read.hex(), "801400000c810307210082028281830100", "8012000000",
                                     read.hex(), "801400000c810301130082028281830100", read.hex()])
        require(replies[3] == pending and replies[5] == replies[8] == bytes.fromhex("dd459000")
                and replies[6] == bytes([0x91, len(replies[7]) - 2])
                and replies[9:] == [ok, bytes.fromhex("dd479000")], "suspended SMS tail timing")
        verify_submit(replies[7], spi, tar, 47, bytes.fromhex("ab03800103"), "expanded")
        # Closing the PC/SC session resets this card. The persisted fallback
        # must survive and the script's pending write must never run.
        display_cmd, _, _ = protected(48, bytes([0xaa, len(action)]) + action)
        body = bytes.fromhex("810181") + bytes([0x22, len(select)]) + select + bytes.fromhex("220700d6000002dead")
        delayed, spi, tar = protected(49, bytes([0xaa, len(body)]) + body, submit=True)
        replies = exchange_sequence(["801000000400000102", display_cmd, delayed])
        require(replies[-1] == pending, "suspended SMS reservation")
        profile, fetched, confirmed, selected, data = exchange_sequence([
            "801000000400000002", "8012000000", "801400000c810301130082028281830100", select.hex(), read.hex()])
        require(profile == bytes([0x91, len(fetched) - 2]) and confirmed == selected == ok
                and data == bytes.fromhex("dd479000"), "suspended SMS reset cleanup")
        verify_submit(fetched, spi, tar, 49, bytes.fromhex("ab06800101810101"), "expanded")
        print("Verified suspended SMS completion, early response and reset fallback")
        print(client([sys.executable, TOOLS / "check-cattp-rfm.py", "suspension"]), end="")
        request(55, select + read, status=2)
        check_sequence([(select.hex(), "9000"), (read.hex(), "AABB9000")])
        # The MF and its child directories use the card-wide memory pool (TS 102 222 §6.10).
        for counter, (fid, mode, status) in enumerate([
            (0x3f00, 0, "6985"), (0x7f73, 0, "6985"), (0x3f00, 1, "6b00"),
        ], start=56):
            resize = f"80d4{mode:02x}000a62088302{fid:04x}81020010"
            check_sequence([("00a4000c023f00", "9000"), (resize, status)])
            request(counter, bytes.fromhex("00a4000c023f00" + resize),
                    expected=bytes.fromhex("02" + status))
        # A pending DISPLAY TEXT defers the synchronous SMS-DELIVER-REPORT.
        display_cmd, _, _ = protected(59, bytes([0xaa, len(action)]) + action)
        write = bytes.fromhex("00d6000002dd60")
        body = bytes.fromhex("810181") + bytes([0x22, len(select)]) + select + bytes([0x22, len(write)]) + write
        delayed, spi, tar = protected(60, bytes([0xaa, len(body)]) + body)
        replies = exchange_sequence(["801000000400000102", select.hex(), display_cmd, delayed, "8012000000",
                                     read.hex(), "801400000c810307210082028281830100", "8012000000",
                                     "801400000c810301130082028281830100", read.hex()])
        verify(replies[3], spi, tar, 60, 8, b"", "compact", sw=pending)
        verify_submit(replies[7], spi, tar, 60, bytes.fromhex("ab0780010323029000"), "expanded")
        require(replies[5] == bytes.fromhex("aabb9000") and replies[8:] == [ok, bytes.fromhex("dd609000")],
                "deferred SMS-DELIVER-REPORT write timing")
        for phase in ("deferred", "deferred-reopen"):
            print(client([sys.executable, TOOLS / "check-ussd-rfm.py", phase]), end="")
        print("Verified SMS-DELIVER-REPORT more-time response and final SMS-SUBMIT")
        print("Verified terminal and signed RFM directory RESIZE responses through PC/SC")
        return

    if phase == "install":
        request(4, select + read, flags=0x1a, status=10)
        request(5, select + read, status=3)
        request(4, bytes.fromhex("00a4000c00") + select + read, expected=bytes.fromhex("0390001234"))
        request(4, select + read, target=2, status=2)
        request(5, chain_script(0x11, [select, bytes.fromhex("00d6000002abcd"), read]),
                expected=bytes.fromhex("ab098001042304abcd9000"), response_format="expanded")
    else:
        request(5, select + read, status=2)
        # Resume the saved selection through the second TAR after the host reopened its database.
        request(6, chain_script(3, [read]), target=2,
                expected=bytes.fromhex("ab098001022304abcd9000"), response_format="expanded")
        # Definite responses omit the intermediate case-3 SELECT. Indefinite
        # responses carry every R-APDU and terminate with an end-of-contents marker.
        for counter, coding, expected in [
                (7, "definite", "ab098001022304abcd9000"),
                (8, "indefinite", "af80230290002304abcd90000000")]:
            request(counter, encode_expanded_cmd([select, read], coding),
                    expected=bytes.fromhex(expected), response_format="expanded")

    # 314-byte command with counter 9 and 40 APDUs. Only segment 1 carries
    # the command packet IE. Segment 2 and its duplicate precede card removal.
    packet = bytes.fromhex((TOOLS.parent / "fixtures/ota-rfm-multipart.hex").read_text())
    commands = [
        sms_envelope(bytes.fromhex("0700034203017000") + packet[:132]),
        sms_envelope(bytes.fromhex("050003420302") + packet[132:266]),
        sms_envelope(bytes.fromhex("050003420303") + packet[266:]),
    ]
    if phase == "install":
        check_sequence([(commands[1], "9000"), (commands[1], "9000")])
    else:
        check_sequence([(commands[2], "9000")])
        reply, = exchange_sequence([commands[0]])
        require(reply[-2:] == bytes.fromhex("9000"), "multipart envelope status")
        receipt, _ = codec.decode_resp(keys, SPI.parse(bytes.fromhex("1619")), reply[:-2])
        require(int(receipt.response_status) == 0 and receipt.tar == bytes.fromhex("b0ff01")
                and int.from_bytes(receipt.cntr, "big") == 9
                and receipt.secured_data == bytes.fromhex("28900089ab"), "multipart RFM receipt")

        # Deliver the next protected update through the USIM's EF.SMS and
        # read back the original TPDU. A fresh ENVELOPE checks the write.
        keys.cntr = 10
        record_packet = codec.encode_cmd(keys, bytes.fromhex("b0ff01"), SPI.parse(bytes.fromhex("1e00")),
                                         select + bytes.fromhex("00d6000002d00d"))
        ud = bytes.fromhex("027000") + record_packet
        record = (bytes.fromhex("03029132400291217ff662219100000000")
                  + bytes([len(ud)]) + ud).ljust(176, b"\xff")
        check_sequence([("00a4040c0ca0000000871002ff49ff0589", "9000"), ("00a4000c026f3c", "9000"),
                        ("00dc0104b0" + record.hex(), "9000"), ("00b20104b0", record.hex() + "9000")])
        request(11, select + read, expected=bytes.fromhex("029000d00d"))
        ber = bytes.fromhex("00a4000c022f72")
        put = bytes.fromhex("80db0080058103010203")
        get = bytes.fromhex("80cb0080018100")
        request(12, encode_expanded_cmd([ber, put, get]),
                expected=bytes.fromhex("ab0c800103230781030102039000"), response_format="expanded")

        cyclic = bytes.fromhex("00a4000c022f73")
        increase = bytes.fromhex("80320000010500")
        search = bytes.fromhex("00a20104010500")
        request(13, encode_expanded_cmd([cyclic, increase, search]),
                expected=bytes.fromhex("ab1080010323060000050590002303019000"), response_format="expanded")
        directory = bytes.fromhex("00a4000c027f73")
        fcp = bytes.fromhex("621e82044221000283024f018a0105ab0a80014390008401d490008001048800")
        create = bytes.fromhex("00e00000") + bytes([len(fcp)]) + fcp
        delete = bytes.fromhex("00e40000024f01")
        # Shrink the RFM application's selected linear fixed EF to one record.
        # Reading the current record must still succeed before deleting the EF.
        next_record = bytes.fromhex("00b2000202")
        shrink = bytes.fromhex("80d4000009620783024f01800102")
        current_record = bytes.fromhex("00b2000402")
        request(14, encode_expanded_cmd([directory, create, next_record, shrink, current_record, delete]),
                expected=bytes.fromhex("ab138001062304ffff90002304ffff900023029000"),
                response_format="expanded")
        # CREATE leaves the child DF current. Delete it by FID, reselect the
        # parent and confirm that both the DF and the earlier EF disappeared.
        child_fcp = bytes.fromhex("621e8202782183025f748a0105ab05800146900081020000c606900180830101")
        create_child = bytes.fromhex("00e00000") + bytes([len(child_fcp)]) + child_fcp
        delete_child = bytes.fromhex("00e40000025f74")
        request(15, directory + create_child + delete_child + bytes.fromhex("00a4000c024f01"),
                expected=bytes.fromhex("046a82"))
        check_sequence([(directory.hex(), "9000"), ("00a4000c025f74", "6a82")])

        # Keep one PC/SC connection throughout the volatile script chain.
        segments = [(16, 1, select, "ab0780010223029000"),
                    (17, 2, read, "ab098001022304d00d9000"),
                    (18, 3, read, "ab098001022304d00d9000"),
                    (19, 3, read, "ab06800101830101")]
        batch = []
        for counter, kind, command, expected in segments:
            apdu, spi, tar = protected(counter, chain_script(kind, [command]))
            batch.append((apdu, spi, tar, counter, bytes.fromhex(expected)))
        replies = exchange_sequence([row[0] for row in batch])
        for reply, (_, spi, tar, counter, expected) in zip(replies, batch, strict=True):
            verify(reply, spi, tar, counter, 0, expected, "expanded")

        # The public TS.48 PIN1 starts disabled in this disposable order.
        original = (b"0" * 4).ljust(8, bytes([0xff]))
        replacement = b"13572468"
        for counter, ins, data in [(20, 0x28, original), (21, 0x20, original),
                                   (22, 0x24, original + replacement), (23, 0x26, replacement)]:
            apdu = bytes([0, ins, 0, 1, len(data)]) + data
            request(counter, apdu, expected=bytes.fromhex("019000"))
        request(24, bytes.fromhex("002c000100"), expected=bytes.fromhex("0163ca"))

        # The ME advertises SEND SHORT MESSAGE, fetches the binary SMS-SUBMIT,
        # and reports success. Verify the OTA response independently with pySim.
        command, spi, tar = protected(25, select + read, submit=True)
        profile, pending, fetched, confirmed = exchange_sequence([
            "801000000400000002", command, "8012000000", "801400000c810301130082028281830100"])
        require(profile == confirmed == bytes.fromhex("9000") and pending == bytes([0x91, len(fetched) - 2]),
                "proactive SMS-SUBMIT scheduling")
        verify_submit(fetched, spi, tar, 25, bytes.fromhex("029000d00d"))
        from osmocom.tlv import bertlv_parse_one_rawtag

        # Six case-4 SELECTs fit in one MT SMS. Their six FCPs exceed one MO SMS.
        from osmocom.tlv import bertlv_encode_len
        select_fcp = bytes.fromhex("00a40004022f7100")
        command, spi, tar = protected(26, encode_expanded_cmd([select_fcp] * 6))
        fetch = "8012000000"
        confirm = "801400000c810301130082028281830100"
        profile, fcp, notice, first, next_part, last, done = exchange_sequence([
            "801000000400000002", select_fcp.hex(), command, fetch, confirm, fetch, confirm])
        require(profile == done == fcp[-2:] == bytes.fromhex("9000"), "long PoR APDU status")
        require(notice[-2:] == bytes([0x91, len(first) - 2]) and
                next_part == bytes([0x91, len(last) - 2]), "long PoR proactive status")
        notice_receipt, _ = codec.decode_resp(keys, spi, notice[:-2])
        require(int(notice_receipt.response_status) == 11 and notice_receipt.tar == tar
                and int.from_bytes(notice_receipt.cntr, "big") == 26
                and not notice_receipt.secured_data, "oversized PoR notification")
        report, _ = codec.decode_resp(keys, spi, joined_sms_receipt(first, last), remote_format="expanded")
        body = bytes.fromhex("800106") + (b"\x23" + bertlv_encode_len(len(fcp)) + fcp) * 6
        require(int(report.response_status) == 0 and report.tar == tar and int.from_bytes(report.cntr, "big") == 26
                and report.secured_data == b"\xab" + bertlv_encode_len(len(body)) + body,
                "reassembled authenticated RFM file controls")
        request(27, ber + put + get[:-1] + bytes.fromhex("00c0000000"),
                expected=bytes.fromhex("0490008103010203"))

        display = bytes.fromhex("8103072100820281028d020441")
        tone = bytes.fromhex("810308200082028103")
        def action(tag, data):
            return bytes([tag, len(data)]) + data
        def performed(details):
            response = details[:5] + bytes.fromhex("82028281830100")
            return (bytes.fromhex("80140000") + bytes([len(response)]) + response).hex()
        actions = action(0x81, display) + action(0x82, tone) + action(0x22, read)
        command, spi, tar = protected(28, action(0xaa, actions))
        profile, notice, first, ready, second, done = exchange_sequence([
            "8010000003000011", command, fetch, performed(display), fetch, performed(tone)])
        require(profile == done == bytes.fromhex("9000")
                and notice[-2:] == bytes([0x91, len(first) - 2])
                and ready == bytes([0x91, len(second) - 2]), "RFM action scheduling")
        require(first == action(0xd0, display) + done and second == action(0xd0, tone) + done,
                "RFM immediate display and error tone")
        receipt, _ = codec.decode_resp(keys, spi, notice[:-2], remote_format="expanded")
        require(int(receipt.response_status) == 0 and receipt.tar == tar
                and int.from_bytes(receipt.cntr, "big") == 28
                and receipt.secured_data == bytes.fromhex("ab0780010323026986"), "RFM action receipt")

        from pySim.sms import SMS_SUBMIT
        center, sender = b"sip:sc@example.test", b"sip:manager@example.test"
        command, spi, tar = protected(29, select + read, submit=True, ims_route=(center, sender))
        ims_profile = bytearray(34)
        ims_profile[3] = 2   # SEND SHORT MESSAGE
        ims_profile[33] = 1  # SMS over IMS with a URI
        profile, notice, fetched, done = exchange_sequence([
            "8010000022" + ims_profile.hex(), command, fetch, confirm])
        require(profile == done == fetched[-2:] == bytes.fromhex("9000")
                and notice == bytes([0x91, len(fetched) - 2]), "IMS receipt scheduling")
        tag, _, fields, rest = bertlv_parse_one_rawtag(fetched[:-2])
        require(tag == 0xd0 and not rest and fields.startswith(bytes.fromhex("810301130082028183")),
                "IMS SEND SHORT MESSAGE")
        tag, _, service_center, fields = bertlv_parse_one_rawtag(fields[9:])
        require(tag == 0xb1 and service_center == center, "IMS reply-path service center")
        tag, _, tpdu, fields = bertlv_parse_one_rawtag(fields)
        require(tag == 0x8b and tpdu.startswith(bytes.fromhex("41000f9100000000000000f00004")),
                "IMS SMS-SUBMIT dummy TP-DA")
        tag, _, destination, rest = bertlv_parse_one_rawtag(fields)
        require(tag == 0xb1 and not rest and destination == sender, "IMS receipt destination")
        receipt, _ = codec.decode_resp(keys, spi, SMS_SUBMIT.from_bytes(tpdu).tp_ud)
        require(int(receipt.response_status) == 0 and receipt.tar == tar
                and int.from_bytes(receipt.cntr, "big") == 29
                and receipt.secured_data == bytes.fromhex("029000d00d"), "IMS authenticated receipt")


def check_df5gs(version, phase):
    from osmocom.tlv import bertlv_parse_one_rawtag

    usim = "00a4040c0ca0000000871002ff49ff0589"
    select_df = "00a4000c025fc0"
    length, count = (57, 1) if version == 2 else (62, 2)
    original = bytes.fromhex("018020") + b"5G:mnc001.mcc001.3gppnetwork.org"
    updated = original.replace(b"mnc001", b"mnc002")
    fids = (0x4f03, 0x4f04, 0x4f0b, 0x4f0c)
    selected, directory, *responses = exchange_sequence(
        [usim, select_df] + [f"00a4000402{fid:04x}00" for fid in fids])
    require(selected == directory == bytes.fromhex("9000"), "could not select USIM/DF.5GS")
    for fid, response in zip(fids, responses):
        require(response[-2:] == bytes.fromhex("9000"), f"EF {fid:04x} selection failed")
        tag, _, fields, rest = bertlv_parse_one_rawtag(response[:-2])
        require(tag == 0x62 and not rest, f"EF {fid:04x} FCP missing")
        fcp = {}
        while fields:
            tag, _, value, fields = bertlv_parse_one_rawtag(fields)
            require(tag not in fcp, f"duplicate FCP field {tag:02x}")
            fcp[tag] = value
        require(fcp[0x83] == fid.to_bytes(2, "big"), f"wrong EF {fid:04x} identifier")
        file_type = fcp[0x82][0] & 0x3f
        size = int.from_bytes(fcp[0x80], "big")
        if fid in (0x4f03, 0x4f04):
            require(file_type == 2 and fcp[0x82][2:] == bytes([0, length, count])
                    and size == length * count, f"EF {fid:04x} NSC record geometry")
        elif fid == 0x4f0b:
            require(file_type == 0x39 and not fcp.get(0x88), "EF.URSP structure or SFI")
        else:
            require(file_type == 1 and size == len(original) and fcp[0x88] == bytes([12 << 3]),
                    "EF.TN3GPPSNN structure or SFI")

    sequence = [(usim, "9000"), ("00a4000c026f38", "9000"),
                ("00b0001001", ("49" if version == 2 else "c9") + "9000"), (select_df, "9000")]
    for fid in fids[:2]:
        sequence.append((f"00a4000c02{fid:04x}", "9000"))
        sequence.extend((f"00b2{n:02x}04{length:02x}", "ff" * length + "9000")
                        for n in range(1, count + 1))
        sequence.append((f"00b2{count + 1:02x}04{length:02x}", "6a83"))
    read = f"00b08c00{len(original):02x}"
    sequence.append((read, (original if phase == "install" else updated).hex() + "9000"))
    if phase == "install":
        sequence.extend([("0020000A083535353535353535", "9000"),
                         (f"00d68c00{len(updated):02x}" + updated.hex(), "9000"),
                         (read, updated.hex() + "9000")])
    check_sequence(sequence)


def check_voice_groups(phase):
    # Expected A8_V values use independent PyCryptodome CMAC over the five wire octets.
    cold = phase != "install"
    random = "fedcba9870" if cold else "1234567890"
    def auth(reference, slot, nonce=random):
        return f"008800820d04{reference:08x}01{slot:02x}05{nonce}12"

    # TS.48 contains group 12 in both subscriptions. The call area and the
    # acknowledgement/priority flags differ between the two Vservice_Id values.
    vgcs = (90123412 << 5) | 0x1f
    vbs = (99123012 << 5) | 0x05
    first = "eaf07b28763c62997761f994f2ffc5c1" if cold else "9a5982e09c423c7867b8e4fb8cd26457"
    second = "d29e65db9e3559d3a7558c437d2f656f" if cold else "648f3339cfcbbe5f562ae7a3f29e21b0"
    broadcast = "ae4cef19d5cee35f965fd64adb763325" if cold else "cf9ad0d8f6bfb16c882d4c51f4b45349"
    if phase == "rotated":
        second = "097419f9a66186f380f64233cea7ce5c"
    check_sequence([
        ("00a4040c0ca0000000871002ff49ff0589", "9000"),
        ("00a4000c026fd4", "9000"), ("00b0000002", "01039000"),
        (auth(vgcs, 1), "db10" + first + "9000"),
        (auth(vgcs, 2), "db10" + second + "9000"),
        (auth(vbs, 1), "6a88" if phase == "rotated" else "db10" + broadcast + "9000"),
        (auth(vbs, 2), "6a88"), (auth((123 << 5) | 0x10, 1), "6a88"),
        (auth(vgcs, 3), "6a80"), (auth(vgcs, 1, "1234567891"), "6a80"),
        ("00a4040c0ca0000000871004ff49ff0589", "9000"), (auth(vgcs, 1), "9864"),
    ], protocol="T=0" if cold else "T=1")


def check_csim_wlan(phase):
    select = ("00a4040c10a0000003431002f310ffff89020000ff", "9000")
    # RFC 5448 Appendix C, case 1. The terminal receives the unmodified AKA keys.
    challenge = "2181e92b6c0ee0e12ebceba8d92a99dfa510bb52e91c747ac3ab2a5c23d15ee351d500"
    request = "00880082" + challenge
    replay = "01c2920fe2489f5b7a8925819b614b9000"
    if phase == "install":
        check_sequence([select, ("00880081" + challenge, "9804"),
                        (request, "005349fbe098649f948f5d2e973a81c00f"
                                  "9744871ad32bf9bbd1dd5ce54e3e2e5a0828d7b0f2a2ec3de59000"),
                        ("805c0000", "6985"), (request, replay)])
    else:
        check_sequence([select, (request, replay)], "T=0")


def check_csim_mmss(phase):
    select = ("00a4040c10a0000003431002f310ffff89020000ff", "9000")
    adm = ("0020000a083535353535353535", "9000")
    mode_query = "80540006040100000100"
    if phase == "install":
        check_sequence([select, adm, ("00a4000c026f36", "9000"),
                        ("00d6000003010b01", "9000")])
    mode = "01" if phase == "install" else "04"
    location = bytes.fromhex("00090100" + mode + "01010001")
    system = bytes.fromhex("000f0100010101030708020c003e00" if phase == "install"
                           else "000b010004010101071000")

    def query(block, data):
        return (f"8054000604{block:02x}00001200",
                f"{block:02x}00{len(data):02x}{data.hex()}9000")

    def segment(block, offset, data, result=0):
        parameters = bytes([block, len(data) + 2]) + offset.to_bytes(2, "big") + data
        return (f"80560006{len(parameters):02x}{parameters.hex()}05",
                f"{block:02x}{result:02x}{offset:04x}{len(data):02x}9000")

    for protocol, new_mode in (("T=0", "02"), ("T=1", "04")):
        new_location = bytes.fromhex("00090100" + new_mode + "01010001")
        new_system = bytes.fromhex("000b0100" + new_mode + "010101071000")
        check_sequence([
            select, ("00a4000c026f35", "9000"), ("00d600000100", "9000"),
            (mode_query, "010001" + mode + "9000"), query(2, location), query(3, system), adm,
            ("80560006030001" + new_mode + "05", "00000000009000"),
            ("805600060300018005", "00040000009000"),
            # Interleave the two lists and retry after COMMIT encounters the MLPL gap.
            segment(1, 6, new_location[6:]), segment(2, 4, new_system[4:]),
            segment(2, 0, new_system[:5]), ("80cc000001", "019000"),
            segment(1, 0, new_location[:7]), segment(2, 10, bytes([1]), 4),
            (mode_query, "010001" + mode + "9000"), query(2, location), query(3, system),
            ("80cc000001", "009000"),
            (mode_query, "010001" + new_mode + "9000"), query(2, new_location), query(3, new_system),
            ("00a4080c067f105f3c4f22", "9000"), ("00b0000001", new_mode + "9000"),
            ("00a4000c024f21", "9000"), ("00b0000012", new_system.hex() + "ff" * 7 + "9000"),
        ], protocol)
        mode, location, system = new_mode, new_location, new_system


def check_csim(phase):
    # TS.48 EF.DIR record 3 advertises the CSIM ADF. FID 6F38 has
    # different meanings under USIM (UST) and CSIM (ESN_MEID_ME).
    aid = "a0000003431002f310ffff89020000ff"
    directory_record = "61184f10" + aid + "50044353494d" + "ff" * 7
    for protocol in ("T=0", "T=1"):
        check_sequence([
            ("00a4000c023f00", "9000"), ("00a4000c022f00", "9000"),
            ("00a2010410" + aid + "00", "039000"),
            ("00b2000421", directory_record + "9000"),
            ("00a4040c0ca0000000871002ff49ff0589", "9000"), ("00a4000c026fad", "9000"),
            ("00b0000203", "0002" + ("9000" if protocol == "T=0" else "6282")),
        ], protocol)
    check_sequence([
        ("00a4000c023f00", "9000"), ("00a4000c022f00", "9000"),
        ("00b2030404", directory_record[:8] + "611d"),
        ("00c000001d", directory_record[8:] + "9000"),
    ], "T=0")
    meid = "0701020304050607"
    store_meid = "81de010008" + meid + "01"
    equipment = []
    if phase == "install":
        equipment.append(("81de0000081456341200ffffff01", "119000"))
    equipment.extend([
        (store_meid, "319000" if phase == "install" else "309000"),
        (store_meid, "309000"),
        ("01b0000008", meid + "9000"),
    ])
    mdn = "0a21436587a9ffffff0a00"
    updated = "0a2143658709ffffff0a00"
    check_sequence([
        ("00a4000c023f00", "9000"), ("00a4000c022f00", "9000"),
        ("00b2030421", directory_record + "9000"),
        ("00a4040c0ca0000000871002ff49ff0589", "9000"),
        ("00a4000c026f38", "9000"), ("00b0000004", "9effbf1d9000"),
        ("0070000001", "019000"), ("01a4040c10" + aid, "9000"),
        ("01a4000c026f38", "9000"),
        ("01b0000004", ("00000000" if phase == "install" else meid[:8]) + "9000"),
        *equipment,
        ("00b0000004", "9effbf1d9000"),
        ("01a4000c026f48", "9000"), ("01b0000001", "009000"),
        ("01d600000103", "9000"), ("01b0000001", "039000"),
        ("01a4040c10" + aid, "9000"), ("01a4000c026f48", "9000"), ("01b0000001", "009000"),
        ("01a4000c026f35", "9000"),
        ("01b0000001", ("00" if phase == "install" else "04") + "9000"),
        ("01d600000107", "9000"), ("01b0000001", "049000"),
        ("01a4000c026f32", "9000"), ("0120000a083535353535353535", "9000"),
        ("01b000000a", "f8f2009c0300000000009000"),
        ("01a4000c026f28", "9000"), ("01b2010405", "e803ae08009000"),
        ("01b2020405", "e803ae08019000"),
        ("01a4000c026f44", "9000"),
        ("01b201040b", (mdn if phase == "install" else updated) + "9000"),
    ] + ([("01dc01040b" + updated, "9000"), ("01b201040b", updated + "9000")]
         if phase == "install" else []) + [("00708001", "9000")])

    select = ("00a4040c10" + aid, "9000")
    query = lambda block: f"8054000301{block:02x}00"
    blocks = [(2, "6f4a", "64886000"), (3, "6f4b", "6488404200"),
              (6, "6f4e", "20"), (7, "6f4f", "30"), (11, "6f56", "488080")]
    if phase == "install":
        # Personalize the 3GPD and Service Programming Lock feature pairs.
        updates = [("6f36", "04060303010b010203"), ("6f33", "000000"), ("6f49", "01")]
        updates += [(fid, data) for _, fid, data in blocks]
        # The card strips the EF length and storage padding from user profiles.
        updates += [("6f4c", "06100361406210"), ("6f4d", "0100"),
                    ("6f57", "050361406210")]
        seq = [select, ("0020000a083535353535353535", "9000")]
        for fid, data in updates:
            seq.extend([("00a4000c02" + fid, "9000"),
                        (f"00d60000{len(data) // 2:02x}" + data, "9000")])
        check_sequence(seq)
    # T=1 sees the T=0 commit, and cold enumeration sees the install commit.
    mobile = "00" if phase == "install" else "a8310036140620000000080000001000000018c000000a86000000c6"
    mode = "40"
    nai = "614062" if phase == "install" else "634062"
    status = {6: "20", 7: "30"} if phase == "install" else {6: "50", 7: "40"}
    for protocol in ("T=0", "T=1"):
        seq = [select, (query(2), "6985"), ("00a4000c026f35", "9000"),
               ("00d600000100", "9000"), (query(0), "000100009000"),
               ("00a4000c026f48", "9000"), ("00d600000105", "9000"),
               ("80540006040100000100", "0107009000"),  # optional EF.MMSSMODE absent
               ("805600060300010405", "00070000009000"),
               ("80540006040200000400", "020004000901009000"),
               ("80540006040200070800", "02000200019000"),
               ("80540006040300000300", "030003000f019000"),
               ("805400060403000f0100", "0302009000"),
               ("80540001040000000000", "0023009000"),
               # TS.48 declares 8192 octets in EF.MAXPRL but allocates 129 to EF.EPRL.
               ("80540001040200000000", "02000b00810081000003030000089000"),
               ("80540001040100000400", "01000800000004008100009000"),
               ("80540001040100810100", "010204000081009000"),
               (query(0), "000100a09000"), (query(1), "010100" + mode + "9000"),
               (query(4), "0406001003" + nai + "109000"),
               (query(5), f"05{len(mobile)//2:02x}00{mobile}9000"),
               (query(12), "0c050003" + nai + "109000"),
               ("00a4000c026f35", "9000")]
        for block, _, data in blocks:
            data = status.get(block, data)
            seq.append((query(block), f"{block:02x}{len(data) // 2:02x}00{data}9000"))
        target = {6: "10", 7: "20"} if protocol == "T=0" else {6: "50", 7: "40"}
        for block, data in target.items():
            seq.extend([(f"8056000303{block:02x}01{data}02", f"{block:02x}009000"),
                        (query(block), f"{block:02x}0100{status[block]}9000")])
        new_mode, new_nai = ("00", "624062") if protocol == "T=0" else ("40", "634062")
        new_mobile = ("00" if protocol == "T=0" else
                      "a8310036140620000000080000001000000018c000000a86000000c6")
        mobile_size = len(new_mobile) // 2
        seq.extend([("0020000a083535353535353535", "9000"),
                    ("805600030801061003" + new_nai + "1002", "01009000"),
                    (f"80560003{mobile_size+2:02x}02{mobile_size:02x}{new_mobile}02", "02009000"),
                    ("80560003030001" + new_mode + "02", "00009000"),
                    ("80560003070b0503" + new_nai + "1002", "0b009000"),
                    (query(1), "010100" + mode + "9000"),
                    (query(12), "0c050003" + nai + "109000"),
                    ("80cc000001", "009000"),
                    (query(1), "010100" + new_mode + "9000"),
                    (query(12), "0c050003" + new_nai + "109000")])
        # Standard PRL, with list identifier 1 and its independently calculated CRC.
        prl = "001200010000400121000280005000008119"
        old = "0000" if phase == "install" and protocol == "T=0" else "0001"
        seq.extend([("00a4000c026f30", "9000"), ("00b0000202", old + "9000"),
                    ("805600010e000c00000008" + prl[:16] + "05", "00000000089000"),
                    ("80cc000001", "019000"),
                    ("8056000110000e0100080a" + prl[16:] + "05", "000000080a9000"),
                    ("00b0000202", old + "9000"), ("80cc000001", "009000"),
                    ("00b0000012", prl + "9000"), ("00a4000c026f35", "9000")])
        mode, nai, mobile = new_mode, new_nai, new_mobile
        seq.extend([(query(4), "0406001003" + nai + "109000"),
                    (query(5), f"05{mobile_size:02x}00{mobile}9000")])
        status = target
        for block, data in status.items():
            seq.append((query(block), f"{block:02x}0100{data}9000"))
        seq.extend([(query(9), "6982"), (query(0xff), "ff00079000"),
                    ("00d600000104", "9000"), (query(2), "6985")])
        check_sequence(seq, protocol)


def check_applet_adf_delete(phase):
    first = ("01A4040C07F0564553540101", "9000")
    second = ("01A4040C07F0564553540102", "9000")
    acquire = ("8146000005F076657374", "9000")
    select_root = "81417FFF"
    target = "00A4040C05F076657374"
    fields = "8202782183027F408405F0766573748A01058B032F380181020001C606900100830101"
    size = len(fields) // 2
    create = (f"00E00000{size + 2:02X}62{size:02X}{fields}", "9000")
    admin = ("0020000A083535353535353535", "9000")
    if phase == "install":
        check_sequence([
            admin, create, (target, "9000"), ("00A4000C023F00", "9000"),
            second, acquire, first, acquire, ("81430002027FFF", "6F03"),
            ("00A4040C0CA0000000871002FF49FF0589", "9000"),
            ("81430001027FFF", "9000"), (select_root, "9000"), second, (select_root, "9000"),
            ("81430000027FFF", "9000"), (select_root, "6F03"), (target, "6A82"),
        ])
    else:
        check_sequence([
            (target, "6A82"), admin, create, first, (select_root, "6F03"), acquire,
            (select_root, "9000"), second, (select_root, "6F03"), acquire, (select_root, "9000"),
            (target, "9000"), ("00E60000", "9000"), ("00A4040C0CA0000000871002FF49FF0589", "9000"),
            ("81430002027FFF", "9000"), (target, "6A82"),
        ])


def check_adf_lifecycle(phase):
    usim = "A0000000871002FF49FF0589"
    isim = "A0000000871004FF49FF0589"
    select_usim = "00A4040C0C" + usim
    select_applet = ("01A4040C07F0564553540101", "9000")
    open_view = ("8140000C0C" + usim, "9000")
    read_view = "8145000001"
    select_imsi = ("81446F07", "9000")

    def create(fields):
        size = len(fields) // 2
        return f"00E00000{size + 2:02X}62{size:02X}" + fields

    create_adf = create("8202782183027FD0840C" + usim + "8A01058B032F060181020001C606900100830101")
    create_arr = create("82044221001083026F068A01058B036F06018001108800A512C2108001019000800102A40683010A950108")
    create_imsi = create("8202412183026F078A01058B036F06018001018800")
    short_adf = create("8202782183027F408401F08A01058B032F060181020001C606900100830101")
    create_object = create("8202792183024F738A0105AB0580017F90008001088800A50686010C840101")
    if phase == "install":
        check_sequence([
            ("0020000A083535353535353535", "9000"), (create_adf.replace("7FD0", "7F40"), "6A8A"),
            select_applet, open_view, select_imsi, (read_view, "089000"),
            ("00A4040C0C" + isim, "9000"),
            ("0070000001", "029000"), ("02" + select_usim[2:], "9000"),
            ("02A4000C023F00", "9000"), ("00A4000C023F00", "9000"),
            ("00E40000027FD0", "6900"), ("00708002", "9000"), (select_usim, "9000"),
            ("00E40000027FFF", "9000"), (select_usim, "6A82"), (read_view, "6F03"),
            (create_adf, "9000"), ("00A4000C026F07", "6A82"),
            (create_arr, "9000"), (create_imsi, "9000"), ("00D600000142", "9000"), (read_view, "6F03"),
            ("00A4000C023F00", "9000"), (short_adf, "9000"),
            (create_object, "9000"), ("80DB008003810201", "63F1"),
        ])
    else:
        check_sequence([
            ("00A4040D06A00000008710", "9000"), ("80F2000100", "840C" + isim + "9000"),
            ("00200081", "63C3"), select_applet, (read_view, "6F03"),
            (select_usim, "9000"), ("00200081", "6A88"),
            ("00A4000C026F07", "9000"), ("00B0000001", "429000"),
            open_view, select_imsi, (read_view, "429000"),
            ("00A4040C01F0", "9000"), ("00A4000C024F73", "9000"), ("80CB0080015C00", "5C009000"),
        ])
    print(f"Verified terminal ADF administration and named FileView identity during {phase}")


def check_file_termination(phase):
    def create(fid, sfi="8800"):
        fcp = f"820241218302{fid:04X}8A01058B032F3801800104{sfi}"
        size = len(fcp) // 2
        return f"00E00000{size + 2:02X}62{size:02X}" + fcp

    def create_df(fid):
        fcp = bytes.fromhex(f"820278218302{fid:04X}8A01058B032F380181020000C606900100830101")
        return (bytes([0, 0xe0, 0, 0, len(fcp) + 2, 0x62, len(fcp)]) + fcp).hex()

    adm = ("0020000A083535353535353535", "9000")
    mf = ("00A4000C023F00", "9000")
    df = "00A4000C027F78"
    usim = "00A4040C0CA0000000871002FF49FF0589"
    if phase == "install":
        check_sequence([
            ("00FE0000", "6982"), ("00A4000C027F79", "9000"), ("00E60000", "6982"),
            mf, adm, (create(0x2f67, ""), "6A89"), (create(0x2f68, "880140"), "6A89"),
            (create(0x2f67), "9000"), ("00D600000401020304", "9000"),
            (create(0x2f70), "9000"), ("0070000001", "019000"),
            ("01A4000C022F70", "9000"), ("00E80000", "9000"),
            ("01B0000004", "6900"), ("01A4000C022F70", "6285"), ("00440000", "6900"),
            (usim, "9000"), mf, ("80D400000A620883027FFF81020010", "6985"),
            (df, "9000"), (create(0x4f70), "9000"),
            ("01A4040C07F0564553540101", "9000"), ("81400000", "9000"),
            ("81417F78", "9000"), ("81414F70", "9000"), ("8144000404", "FFFFFFFF9000"),
            ("0070000001", "029000"), ("02A4080C047F7B4F70", "9000"), ("00E60000", "9000"),
            ("02B0000004", "6900"), ("8144000404", "6F0B"), (df, "6285"), mf,
            ("00A4080C047F784F70", "6900"),
        ])
        # A native SIM on the basic channel shares file lifecycle with the UICC channels.
        check_sequence([
            mf, adm, (create_df(0x7f20), "9000"), mf, (create_df(0x7f72), "9000"),
            ("A0A40000027F72", "9F16"), ("0070000001", "019000"),
            ("01A4000C027F72", "9000"), ("01E60000", "9000"), ("A0F2000016", "9810"),
            ("A0A40000023F00", "9F16"), ("00E40000027F72", "9000"), ("00E40000027F20", "9000"),
        ], protocol="T=0", reset=True)
    elif phase == "reopen":
        check_sequence([
            ("00A4000C022F67", "9000"), ("00B0000004", "010203049000"),
            ("00B0870005", "54412D48419000"), ("00B0880005", "1E3C0100009000"),
            ("00A4000C022F70", "6285"), ("00B0000004", "6900"),
            ("00E40000022F70", "9000"), (df, "6285"),
            ("00E40000024F70", "6900"), mf, ("00E40000027F7B", "9000"),
            (df, "6285"), ("00E40000027F78", "9000"), (df, "6A82"),
            adm, (create(0x2f70), "9000"), ("00B0000004", "FFFFFFFF9000"),
            (usim, "9000"), ("00E60000", "9000"), (usim, "6285"), ("00A4000C026F07", "6900"),
        ])
        check_sequence([adm, ("00FE0000", "9000"), ("80F2000C00", "9000"), (mf[0], "6900")],
                       protocol="T=0")
    else:
        mf_fcp, status, select, channel, select_isdr = exchange_sequence([
            "80F2000000", "80F2000C00", mf[0], "0070000001", "00A4040C10A0000005591010FFFFFFFF8900000100",
        ])
        require(mf_fcp.startswith(b"\x62") and b"\x8a\x01\x0c" in mf_fcp and mf_fcp.endswith(b"\x90\x00"),
                "status of the terminated card must identify the MF in termination state")
        require(status == bytes.fromhex("9000") and select == channel == select_isdr == bytes.fromhex("6900"),
                "terminated card allowed use after remount")
    print(f"Verified irreversible UICC lifecycle transitions through PC/SC ({phase})")


def check_gba_local(phase, select, naf, internal, applet=None):
    import hmac

    def tlv(tag, value):
        size = len(value)
        length = bytes([size]) if size < 128 else bytes([0x81, size])
        return bytes([tag]) + length + value

    def block(p1, data):
        return (bytes([0, 0x89, p1, 0x86, len(data)]) + data).hex()

    # Independent NAF Key Centre calculation, TS 33.110 §4.5.2 and Annex A.
    iccid = bytes.fromhex("98001032547698103214")
    terminal = bytes.fromhex("01234567890123456789")
    terminal_app = b"terminal.example.gba.application"
    card_app = applet or bytes.fromhex(select)[5:]
    rand = bytes(range(16))
    limit = bytes.fromhex("00000002000000100000000000000008")
    fields = (terminal, iccid, terminal_app, card_app, rand, limit)
    seed = b"".join(p + len(p).to_bytes(2, "big") for p in (b"bti", *fields))
    local = hmac.digest(internal, b"\x01" + seed, "sha256")
    mac = hmac.digest(local, naf + b"".join(fields), "sha256")[:16]
    confirm = hmac.digest(local, b"verification successful", "sha256")[:16]
    identifier = tlv(0xa0, b"".join(tlv(t, p) for t, p in enumerate(
        (naf, terminal, terminal_app, card_app, rand), start=0x83)))
    probe = block(0x80, tlv(0x73, tlv(0x80, b"\x02") + identifier))
    status = tlv(0x80, b"\xdb")
    available = (tlv(0x73, status) + bytes.fromhex("9000")).hex()
    request = tlv(0x73, tlv(0x80, b"\x01") + tlv(0x81, limit) + tlv(0x82, mac) + identifier)
    response = tlv(0x73, status + tlv(0x82, confirm))
    corrupted = request.replace(tlv(0x82, mac), tlv(0x82, bytes([mac[0] ^ 1]) + mac[1:]))
    commands = [(select, "9000"), ("00A4000C026FDD", "9000"),
                ("00B2010420", tlv(0x80, b"naf.example").ljust(32, b"\xff").hex() + "9000"),
                (probe, "62f3"), ("0089a08605", "6a88" if phase == "install" else available),
                (block(0x80, corrupted), "62f3"), ("0089a08617", "9862")]
    if phase == "install":
        # Split the BER length itself; repeat both an input and an output block.
        commands += [(block(0x80, request[:1]), "63f1"), (block(0x40, request[:1]), "63f1"),
                     (block(0, request[1:]), "62f3"), (block(0x40, request[1:]), "62f3"),
                     ("0089a08606", response[:6].hex() + "62f1"),
                     ("0089608606", response[:6].hex() + "62f1"),
                     ("0089208611", response[6:].hex() + "9000"),
                     ("0089608611", response[6:].hex() + "9000")]
    commands += [(probe, "62f3"), ("0089a08605", available)]
    protocol = "T=1" if phase == "install" else "T=0"
    check_sequence(commands, protocol=protocol)

    # TS 102 484 §7.2. The supplementary logical channel selects the endpoint.
    def manage(procedure, segment, body):
        return (bytes([1, 0x73, procedure, segment, len(body)]) + body).hex()

    opened = ["0070000001", (bytes([1, 0xa4, 4, 12, len(card_app)]) + card_app).hex()]
    if phase == "install":
        request = tlv(0x73, tlv(0x87, b"\x01") + tlv(0x83, terminal) + tlv(0x84, terminal_app)
                      + tlv(0x85, iccid) + tlv(0x86, card_app))
        replies = exchange_sequence(opened + [manage(1, 0x80, request[:1]),
                                    manage(1, 0, request[1:]), manage(1, 0x40, request[1:]),
                                    "017301a017", "0173016017"], protocol)
        require(replies[:5] == [bytes.fromhex(v) for v in ("019000", "9000", "63f1", "62f3", "62f3")]
                and replies[5] == replies[6] and len(replies[5]) == 25
                and replies[5].startswith(bytes.fromhex("73158701818810"))
                and replies[5].endswith(bytes.fromhex("9000")), "Master SA setup or block retry failed")
        # The returned identifier is public. Reopen the device before terminating.
        msa = replies[5][7:23]
        master = hmac.digest(local, msa, "sha256")
        for wire_protocol in ("T=1", "T=0"):
            client([sys.executable, TOOLS / "check-gba-channel.py", wire_protocol],
                   stdin=json.dumps(dict(aid=card_app.hex(), msa=msa.hex(), master=master.hex(), applet=bool(applet))))
            print(f"{wire_protocol} authenticated six AES/3DES Connection SA suites and encrypted APDUs", flush=True)
        end_mac = hmac.digest(master, msa, "sha256")[:16]
        def terminate(mac):
            return manage(4, 0x80, tlv(0x73, tlv(0x88, msa + mac)))
        check_sequence([(opened[0], "019000"), (opened[1], "9000"),
                        (terminate(bytes(16)), "9862"), (terminate(end_mac), "9000"),
                        (terminate(end_mac), "9000")], protocol="T=0")
        print("Verified GBA Master SA setup, response retry and authenticated termination", flush=True)


def check_gba(phase, applet=False):
    import hashlib
    import hmac

    rand = bytes(16)
    ck = bytes(range(1, 16)) + bytes([0])
    ik = bytes(range(2, 16)) + bytes([0, 1])
    autn = bytes.fromhex("03040506062880000001020305258607")
    mask = hashlib.sha256(ik).digest()
    tag = bytes(a ^ b for a, b in zip(autn[8:], mask))
    naf = b"naf.example" + bytes.fromhex("0100000002")
    for app, bp, nl, impi in (
        ("02", "6FD6", "6FDA", b"test@ims.example"),
        ("04", "6FD5", "6FD7", b"001010123456789@test.3gpp.com"),
    ):
        if applet and app != "02":
            continue
        seed = b"".join(p + len(p).to_bytes(2, "big") for p in (b"gba-me", rand, impi, naf))
        external = hmac.digest(ck + ik, bytes([1]) + seed, "sha256")
        challenge = "0088008423DD10" + rand.hex() + "10" + autn[:8].hex() + tag.hex() + "00"
        body = bytes([0xde, len(naf)]) + naf
        if app == "02":
            body += bytes([len(impi)]) + impi
        derive = "00880084" + bytes([len(body)]).hex() + body.hex() + "00"
        commands = [("00A4040C0CA00000008710" + app + "FF49FF0589", "9000")]
        if app == "02":
            commands.append(("00A4000C026FD7", "9000"))
        if phase == "install":
            commands += [
                (derive, "6985"),
                (challenge[:-4] + ("%02x" % (tag[-1] ^ 1)) + "00", "9862"),
                (challenge, "DB10000102030405060708090A0B0C0D0E0E9000"),
                ("00A4000C02" + bp, "9000"), ("00B0000013", "10" + rand.hex() + "00009000"),
                ("00D60011050362746900", "9000"),
            ]
        encoded_record = bytes([0x80, len(naf)]) + naf + bytes.fromhex("8103627469")
        commands += [(derive, "DB20" + external.hex() + "9000"),
                     ("00A4000C02" + nl, "9000"),
                     ("00B2010464", encoded_record.ljust(100, bytes([255])).hex() + "9000")]
        check_sequence(commands)
        seed = b"".join(p + len(p).to_bytes(2, "big") for p in (b"gba-u", rand, impi, naf))
        internal = hmac.digest(ck + ik, bytes([1]) + seed, "sha256")
        check_gba_local(phase, commands[0][0], naf, internal, bytes.fromhex("f0564553540101") if applet else None)


def read_suci(aid="A0000000871002FF49FF0589", protocol="T=1", verify_pin=False):
    commands = [f"00A4040C{len(aid) // 2:02X}{aid}"]
    if verify_pin:
        commands.append("00200001083132333435363738")
    *setup, first, second = exchange_sequence([*commands, "8078000100", "8078000100"], protocol)
    require(all(reply == bytes.fromhex("9000") for reply in setup), "USIM selection or PIN verification failed")
    return first, second


def check_suci_ecies(scheme, replies, identifier, key_id, network=None):
    import hmac
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, x25519
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF

    # Model the SIDF with the published home network test keys (TS 33.501 C.4).
    if scheme == 1:
        home = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(
            "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d"))
        public_size = 32
    else:
        home = ec.derive_private_key(
            0xF1AB1074477EBCC7F554EA1C5FC368B1616730155E0041AC447D6301975FECDA, ec.SECP256R1())
        public_size = 33
    from osmocom.tlv import bertlv_encode_len, bertlv_parse_one_rawtag

    ephemeral_keys = []
    for reply in replies:
        require(reply.endswith(bytes.fromhex("9000")), f"GET IDENTITY returned {reply[-2:].hex()}")
        tag_id, _, value, rest = bertlv_parse_one_rawtag(reply[:-2])
        require(tag_id == 0xa1 and not rest and reply[:-2] == b"\xa1" + bertlv_encode_len(len(value)) + value,
                "unexpected mobile identity encoding")
        if network is None:
            require(value[:1] == b"\x11", "unexpected NSI mobile identity")
            prefix = f"type1.rid0.schid{scheme}.hnkey{key_id}.ecckey".encode()
            match = re.fullmatch(re.escape(prefix) + rb"([a-f0-9]+)[.]cip([a-f0-9]+)[.]mac([a-f0-9]{16})@example[.]com",
                                 bytes(value[1:]))
            require(match is not None, "unexpected NSI NAI")
            ephemeral, ciphertext, tag = (bytes.fromhex(field.decode()) for field in match.groups())
            require(len(ephemeral) == public_size and len(ciphertext) == len(identifier), "unexpected NSI field size")
        else:
            prefix = bytes([1]) + network + bytes([scheme, key_id])
            require(len(value) == len(prefix) + public_size + len(identifier) + 8 and value.startswith(prefix),
                    "unexpected IMSI-based SUCI fields")
            ephemeral = value[len(prefix):len(prefix) + public_size]
            ciphertext, tag = value[len(prefix) + public_size:-8], value[-8:]
        ephemeral_keys.append(ephemeral)
        if scheme == 1:
            shared = home.exchange(x25519.X25519PublicKey.from_public_bytes(ephemeral))
        else:
            require(ephemeral[0] in (2, 3), "expected a compressed P-256 ephemeral public key")
            shared = home.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(home.curve, ephemeral))
        keys = X963KDF(algorithm=hashes.SHA256(), length=64, sharedinfo=ephemeral).derive(shared)
        expected = hmac.digest(keys[32:], ciphertext, "sha256")[:8]
        require(hmac.compare_digest(expected, tag), "invalid SUCI MAC")
        decryptor = Cipher(algorithms.AES(keys[:16]), modes.CTR(keys[16:32])).decryptor()
        plaintext = decryptor.update(ciphertext) + decryptor.finalize()
        require(plaintext == identifier, "incorrect deconcealed identifier")
    require(ephemeral_keys[0] != ephemeral_keys[1], "repeated ephemeral SUCI key")


def check_tca_suci(case, protocol):
    nai = case in (4, 5, 6)
    aid = "A000000087100BFF33FF018900000100" if nai else "A0000000871002FF33FF018900000100"
    replies = read_suci(aid, protocol, verify_pin=True)
    network = bytes.fromhex("32F401F0FF")
    msin = bytes.fromhex("9134876765")
    if case in (1, 2, 4, 5):
        scheme = 1 if case in (1, 4) else 2
        check_suci_ecies(scheme, replies, b"user17" if nai else msin, 1, None if nai else network)
    elif nai:
        value = b"\x11type1.rid0.schid0.useriduser17@example.com"
        expected = bytes([0xa1, len(value)]) + value + bytes.fromhex("9000")
        require(all(reply == expected for reply in replies), "incorrect null-scheme NAI")
    else:
        prefix = bytes.fromhex("A10D01") + network + b"\x00"
        suffix = msin + bytes.fromhex("9000")
        # Cases 7 and 8 leave the fallback home network key identifier unspecified.
        for reply in replies:
            require(len(reply) == len(prefix) + 1 + len(suffix) and reply.startswith(prefix) and reply.endswith(suffix),
                    "incorrect null-scheme IMSI identity")
            if case == 3:
                require(reply[len(prefix)] == 0, "expected null-scheme key identifier zero")


def check_policy(iccid):
    # DeleteProfile addresses a disabled Profile. A refusal here can only be
    # counted as policy enforcement if the card reports disallowedByPolicy (3).
    wire_iccid = "".join(iccid[i:i+2][::-1] for i in range(0, len(iccid), 2))
    rat = (TOOLS.parent / "fixtures/ts48-ppr2-rat.der").read_bytes()
    check_sequence([
        ("00A4040C10A0000005591010FFFFFFFF8900000100", "9000"),
        ("80E2910003BF430000", rat.hex() + "9000"),
        ("80E2910006BF2D035C019900", "bf2d08a006e304990205209000"),
        ("80E291000FBF330C5A0A" + wire_iccid + "00", "bf33038001039000"),
    ])
    print("Verified GetRAT, ProfileInfo PPR2 and DeleteProfile policy refusal through PC/SC")


def deny_installation(args):
    """Read the failed installation receipt from the card and verify its signature."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from pySim.esim import rsp

    policy = args.order == "controlled-ppr2"
    tca_status = None
    if policy:
        matching_id = args.matching_id
    elif args.matching_id.removeprefix("TCA-") in TCA_SIGNED_REFUSALS:
        matching_id = args.matching_id
        tca_status = TCA_SIGNED_REFUSALS[matching_id.removeprefix("TCA-")]
    elif args.order in ("controlled-tca-df-link-2", "controlled-tca-df-link-3"):
        matching_id, tca_status = tca_denials(int(args.order[-1]))[args.tca_case]
    elif args.order == "controlled-interface":
        matching_id = "VESTA-UNSUPPORTED-LIBRARY"
    elif args.order == "controlled-domain":
        matching_id = "VESTA-CARD-LOCK"
    elif args.order == "controlled":
        matching_id = "VESTA-INVALID-AKA" if args.invalid_aka else "VESTA-MISSING-PIN"
    else:
        raise ValueError("unsupported denial scenario")
    if not args.reopen:
        require(lpac(args, "profile", "list") == [], "deny requires an empty card")
        check_sequence([("00A4040C10A0000005591010FFFFFFFF8900000100", "9000"),
                        ("80E2910003BF430000", "bf4302a0009000")])
        try:
            lpac(args, "profile", "download", "-s", args.server, "-m", matching_id, https=True)
        except subprocess.CalledProcessError as exc:
            errors = [m["payload"] for line in exc.stdout.splitlines()
                      if (m := json.loads(line))["type"] == "lpa"]
            require(len(errors) == 1 and errors[0]["code"] != 0, "expected lpac download failure")
        else:
            raise ValueError("lpac installed a Profile expected to fail")
    require(lpac(args, "profile", "list") == [], "failed installation published a Profile")
    notices = lpac(args, "notification", "list")
    require(len(notices) == 1 and notices[0]["iccid"] == args.iccid and
            notices[0]["profileManagementOperation"] == "install", "missing failure notification")
    seq = notices[0]["seqNumber"]
    result = installation_receipt(args, seq)
    data = result["profileInstallationResultData"]
    if policy:
        expected = {"bppCommandId": 2, "errorReason": 15}
    else:
        from pySim.esim import saip
        statuses = [tca_status or {
            "VESTA-MISSING-PIN": {"status": 11, "identification": 8, "offset": 11},
            "VESTA-CARD-LOCK": {"status": 3, "identification": 111, "offset": 41},
            "VESTA-INVALID-AKA": {"status": 3, "identification": 11, "offset": 9},
            "VESTA-UNSUPPORTED-LIBRARY": {"status": 8, "offset": 144},
        }[matching_id]]
        status = saip.asn1.encode("EUICCResponse", {"peStatus": statuses,
                                                    "profileInstallationAborted": None})
        reason = 10 if statuses[0]["status"] == 4 else 12
        expected = {"bppCommandId": 5, "errorReason": reason, "simaResponse": status}
    require(data["finalResult"] == ("errorResult", expected),
            f"unexpected installation result {data['finalResult']}")
    meta = data["notificationMetadata"]
    wire_iccid = bytes.fromhex("".join(args.iccid[i:i+2][::-1] for i in range(0, len(args.iccid), 2)))
    require(meta["iccid"] == wire_iccid and meta["seqNumber"] == seq and
            meta["notificationAddress"] == args.server, "incorrect signed notification metadata")
    # SGP.22 EnableProfile returns iccidOrAidNotFound (1), including after reboot.
    check_sequence([("00A4040C10A0000005591010FFFFFFFF8900000100", "9000"),
                    ("80E2910014BF3111A00C5A0A" + wire_iccid.hex() + "81010000", "bf31038001019000")])
    sig = result["euiccSignPIR"]
    require(len(sig) == 64, "expected NIST P-256 eUICC signature")
    der_sig = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    pub = x509.load_der_x509_certificate(args.euicc_cert.read_bytes()).public_key()
    pub.verify(der_sig, rsp.asn1.encode("ProfileInstallationResultData", data), ec.ECDSA(hashes.SHA256()))
    if args.reopen:
        deliver_installation(args, seq)
        require(lpac(args, "notification", "list") == [], "failure notification was not removed after delivery")
    if policy:
        print("Verified empty RAT rejected StoreMetadata with signed pprNotAllowed (15), no Profile installed")
    else:
        print(f"Verified signed LoadProfileElements rejection for {matching_id}, PEStatus {statuses}, no Profile installed")


def mms_notification(path):
    # MM1_notification.REQ (WSP encoding), with a variable Content-Location.
    return (bytes.fromhex("8c82987431008d918a808e020400880381013c83")
            + b"https://mmsc.example/" + path + b"\x00")


def check_mms(phase):
    def tlv(tag, value):
        length = len(value)
        header = bytes([tag, length]) if length < 128 else bytes([tag, 0x81, length])
        return header + value

    def envelope(fragment, last=False):
        fields = bytes.fromhex("82028381") + tlv(0xef, fragment)
        if last:
            fields += bytes.fromhex("f000")
        body = tlv(0xdb, fields)
        return (bytes.fromhex("80c20000") + bytes([len(body)]) + body).hex()

    message = mms_notification(b"m" * 245)
    if phase == "install":
        check_sequence([(envelope(mms_notification(b"one"), True), "9000"),
                        (envelope(message[:224]), "9000"),
                        ("80c200000cdb0a82028381ef0178f00100", "6a80"),
                        ("80c200000bdb0982028281ef0178f000", "6a80")])
    else:
        check_sequence([(envelope(message[224:], True), "9000")])


def check_toolkit_shareable(phase):
    server = "F0564553610101"
    client = "F05645536A0101"
    previous, updated = ("00009000", "00019000") if phase == "install" else ("00019000", "00029000")
    profile_download = "8010000003010001"
    fetch = "801200000f"
    display_text = "D00D8103012100820281028D0204419000"
    terminal_response = "801400000C810301210082028281830100"
    read_result = "8141000002"
    select_server = "A4040C07" + server
    sequence = [("01A4040C07" + client, "9000"), (read_result, previous)]
    if phase == "install":
        sequence.append(("8140000007" + server, "9000"))
    sequence.extend([
        ("00" + select_server, "9000"), ("8040000002", previous),
        (profile_download, "910F"), (fetch, display_text), (terminal_response, "9000"),
        (read_result, updated), ("8040000002", updated),
        # Move the non-MultiSelectable server after FETCH and before the callback resumes.
        (profile_download, "910F"), (fetch, display_text), ("00A4000C023F00", "9000"),
        ("0070000001", "029000"), ("02" + select_server, "9000"), (terminal_response, "9000"),
        (read_result, updated), ("8240000002", updated),
        # A fresh callback cannot obtain the interface while its server is selected on channel 2.
        (profile_download, "9000"), (fetch, "6985"), ("00708002", "9000"),
    ])
    check_sequence(sequence, "T=1" if phase == "install" else "T=0")
    print(f"Verified Toolkit Shareable lookup and resume across basic and supplementary channels ({phase})")


def check_geographical_location(install):
    protocol = "T=1" if install else "T=0"
    select = "00a4040c07f0564553e50101"
    arm = "80400000"
    state = "8041000006"
    profile = "801000001e" + "00" * 29 + "20"
    fetch = "8012000013"
    request = "d011810301160082028182f6068181010101079000"
    tr = "801400000c810301160082028281830100"
    gad = "0980c00000c00000800c0401010203"
    fields = "82028281f70f" + gad
    report = "80c2000017dd15" + fields
    result = "802d0000805a0000fffffff401010203" + gad + "9000"
    prior = 0 if install else 3
    last_size = 0 if install else 15

    def status(calls, stage, reason, size):
        return f"{calls:02x}{stage:02x}{reason:04x}{size:04x}9000"

    sequence = [
        (select, "9000"), (state, status(prior, 0 if install else 7, 0 if install else 5, last_size)),
        (arm, "9000"), ("801000000100", "9000"), (state, status(prior, 3, 3, last_size)),
        (arm, "9000"), (profile, "9113"), (fetch, request),
        ("801400000d81030116008202828183022000", "9000"), (state, status(prior, 3, 2, last_size)),
        (arm, "9000"), (profile, "9113"), (fetch, request), (tr, "9000"),
        (state, status(prior, 2, 0, last_size)), (arm, "9000"), (profile, "9000"),
        (state, status(prior, 3, 6, last_size)),
        ("80c2000016dd1482028281f70e" + gad[:-2], "6a80"),
        ("80c2000018dd1682028281f710" + gad + "aa", "9000"), (report, "6985"),
        (state, status(prior + 1, 4, 6, 16)), ("8042000020", result[:-4] + "aa9000"),
        (arm, "9000"), (profile, "9113"), (fetch, request), (tr, "9000"),
        ("80c2000005dd03820182", "6a80"), ("80c2000007dd0582038281aa", "9000"),
        (state, status(prior + 2, 4, 5, 0)),
    ]
    # A second package supplies the first applet's Shareable listener. Delay its report
    # during MORE TIME, then suspend inside the callback and read the same temporary object.
    more_time = ("801200000b", "d0098103010200820281829000")
    complete_more_time = ("801400000c810301020082028281830100", "9000")
    sequence.extend([
        ("00a4040c07f0564553e60101", "9000"), ("8040000007f0564553e50101", "9000"),
        (profile, "9113"), (fetch, "d011810301160082028182f6068180000101079000"), (tr, "9000"),
        (select, "9000"), ("80430000", "9000"), ("80440000", "9000"), (profile, "910b"),
        (report, "9300"), more_time, complete_more_time, (report, "910b"),
        more_time, complete_more_time, (state, status(prior + 3, 7, 5, 15)),
        ("804200001f", result), (report, "6985"),
    ])
    check_sequence(sequence, protocol)
    print(f"Verified class n and GeoLocationInfo applet callbacks over {protocol}")
    print(f"Verified cross-package listener, busy retry and temporary object lifetime over {protocol}")


def check_applet_trace(filename, protocol="T=1"):
    check_trace(TOOLS.parent / "fixtures/javacard" / filename, protocol)


def check_trace(path, protocol="T=1"):
    check_sequence(trace_steps(path), protocol)


def check_record_widths(phase):
    # TS 102 221 §§8.2.2.2–3 permit one more byte in linear than in cyclic records.
    def create(fid, descriptor, width):
        fields = f"8204{descriptor:02x}2100{width:02x}8302{fid}8a01058b032f3801800200{width:02x}8800"
        length = len(fields) // 2
        return f"00e00000{length + 2:02x}62{length:02x}{fields}"

    sequence = [("00a4080c027f78", "9000")]
    if phase == "install":
        sequence.extend([
            (create("4f74", 0x46, 255), "6a80"), ("00a4000c024f74", "6a82"),
            (create("4f74", 0x46, 254), "9000"), (create("4f75", 0x42, 255), "9000"),
        ])
    for fid, width in [("4f74", 254), ("4f75", 255)]:
        sequence.extend([("00a4000c02" + fid, "9000"),
                         (f"00b20104{width:02x}", "ff" * width + "9000")])
    check_sequence(sequence, "T=1" if phase == "install" else "T=0")


def check_extended_apdu(phase):
    # ISO 7816-4 case 2S/2E all-zero Le requests the complete EF.DIR record.
    mf, directory, short, extended, correction = exchange_sequence([
        "00a4000c023f00", "00a4000c022f00", "00b2010400", "00b20104000000", "00b20104000100",
    ], "T=1")
    require(mf == directory == short[-2:] == bytes.fromhex("9000") and short[:1] == b"\x61",
            "missing first EF.DIR application template")
    require(short == extended and correction == bytes([0x6c, len(short) - 2]),
            "incorrect native READ RECORD response for extended Le")
    select = "01A4040C07F0564553540101"
    data = bytes(range(256)) * 2 + bytes(1)
    command = bytes.fromhex("81300000000201") + data + bytes.fromhex("0007")
    receipt = "020107ff0001029000"
    max_input = bytes.fromhex("81300100007fff") + bytes(32767) + bytes.fromhex("0007")
    pattern = bytes((i // 128) & 255 for i in range(32767))
    t1 = [(select, "9000"), (command.hex(), receipt), ("81310000000201", pattern[:513].hex() + "9000"),
          (max_input.hex(), "7fff07000001029000"), ("81310000007fff", pattern.hex() + "9000"),
          ("81320000000000", "7fff9000")]
    for mode, expected in enumerate([1, 0, 0, 2]):
        t1.append((f"8133{mode:02x}0001", f"{expected:02x}9000"))

    for mode, result in enumerate(["010080", "020180", "03027f"]):
        t1.append((f"8134{mode:02x}7f03", result + "9000"))

    for mode, result in enumerate([1, 1, 0, 1, 0, 1, 0, 2, 0]):
        t1.append((f"8135{mode:02x}0001", f"{result:02x}9000"))

    own = "f0564553540101"
    peer = "f0564553540102"
    t1.extend([("8136000007", own + "9000"), ("8136010003", "5401019000"),
               ("8136020001", "019000"), ("8136050001", "019000"),
               ("8136060001", "019000")])
    remote_peer = "f056455354020101"
    active_query = "8136070008" + remote_peer + "01"
    t1.extend([(active_query, "009000"), ("02a4040c08" + remote_peer, "9000"),
               (active_query, "019000"), ("00708002", "9000"), (active_query, "009000")])
    if phase == "install":
        t1.extend([("8136040007", "6a88"), ("8136030007" + peer + "01", "019000")])
    t1.extend([("8136040007", peer + "9000"), ("01a4040c07" + peer, "9000"),
               ("8136000007", peer + "9000"), ("8136040007", "6a88")])

    t0 = [(select, "9000"), ("8132000000", "7fff9000"), ("8136000001AB07", own + "9000"),
          ("81360000000001AB0007", own + "9000")]
    for offset in range(0, len(command), 255):
        chunk = command[offset:offset + 255]
        t0.append((f"01c20000{len(chunk):02x}" + chunk.hex(),
                   "9000" if offset + len(chunk) < len(command) else "6107"))
    t0.append(("01c0000007", receipt))
    # The last ENVELOPE carries only Le. Mark preceding fragments so the
    # receiver can distinguish a complete case 3E from this case 4E prefix.
    body = command[:-2]
    for offset in range(0, len(body), 255):
        chunk = body[offset:offset + 255]
        t0.append((f"11c20000{len(chunk):02x}" + chunk.hex(), "9000"))
    t0.extend([("01c20000020007", "6107"), ("01c0000007", receipt)])
    # A chained sender may put the complete case 4E APDU in data fragments
    # and terminate the transfer with a separate empty ENVELOPE TPDU.
    for offset in range(0, len(command), 255):
        chunk = command[offset:offset + 255]
        t0.append((f"11c20000{len(chunk):02x}" + chunk.hex(), "9000"))
    t0.extend([("01c20000", "6107"), ("01c0000007", receipt)])
    # The default T=0 ENVELOPE class targets the basic channel.
    t0.extend([("00708001", "9000"), ("00" + select[2:], "9000"),
               ("8036000001AB07", own + "9000"), ("80" + command.hex()[2:], receipt),
               ("80" + max_input.hex()[2:], "7fff07000001029000"),
               ("80310000007fff", pattern.hex() + "9000")])
    for protocol, sequence in [("T=1", t1), ("T=0", t0)]:
        output = client(["scriptor", "-p", protocol], stdin="\n".join(c for c, _ in sequence) + "\n")
        replies = [bytes.fromhex(raw) for raw in re.findall(r"^< ([A-Fa-f0-9\s]+?):", output, re.MULTILINE)]
        require(len(replies) == len(sequence), f"missing extended APDU response on {protocol}")
        for (cmd, expected), reply in zip(sequence, replies):
            require(reply == bytes.fromhex(expected), f"extended APDU mismatch on {protocol}, INS {cmd[2:4]}")
    print("Verified extended T=1 input and output, marker casts, AID lookup and saved peer, T=0 ENVELOPE and GET RESPONSE")


def check_persistent_array(phase):
    sequence = [("01A4040C07F0564553540101", "9000")]
    if phase == "install":
        sequence.extend([
            ("8160000004", "112233449000"),
            ("81610000047F80A5FE", "9000"),
            ("8162EE00", "9000"),
            ("8160000004", "7F80A5FE9000"),
            ("81631900", "9000"),
            ("8160000004", "1980A5FE9000"),
            ("81645500", "9000"),
        ])
    sequence.extend([("81660000", "9000"), ("81670000", "9000"), ("81680000", "9000"),
                     ("816A0000", "9000"), ("816A0000", "9000"), ("816A0000", "9000")])
    sequence.append(("8165000008", "1980A5FE5580A5FE9000"))
    if phase == "reopen":
        sequence.extend([
            ("8169690004", "5569A5FE9000"),
            ("8169800004", "5580A5FE9000"),
            ("81636600", "9000"),
            ("8165000008", "1980A5FE6680A5FE9000"),
            ("81635500", "9000"),
            ("8165000008", "1980A5FE5580A5FE9000"),
        ])
    if phase == "install":
        sequence.extend([("816B0000", "9000"), ("816E0000", "9000"),
                         ("816DA5C3", "9000"), ("816C000004", "0102A5C39000"),
                         ("01A4040C07F0564553540101", "9000"),
                         ("816C000004", "0102A5009000")])
    else:
        sequence.append(("816C000004", "010200009000"))
    # Eight bytes in the persistent byte arrays and two transient bytes.
    words = ("8171000006", "80010001FFF09000")
    if phase == "install":
        sequence.extend([("816F000002", "7FFF9000"), ("81700000", "9000")])
    sequence.extend([words, ("81720000", "9000"), ("81740000", "9000"), words,
                     ("8175000008", "7FFF7FFF7FFF7FFF9000")])
    output = client(["scriptor", "-p", "T=1"], stdin="\n".join(cmd for cmd, _ in sequence) + "\n")
    replies = [line[2:].split(":", 1)[0].replace(" ", "").upper()
               for line in output.splitlines() if line.startswith("< ")]
    require(replies == [expected for _, expected in sequence], f"Persistent array responses: {replies}")
    print(f"Verified persistent array contents and field references through PC/SC ({phase})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lpac", default="lpac", help="path to the lpac executable")
    parser.add_argument("--signing-identity", type=Path, help="verify the installation and enable notifications against this card chain")
    parser.add_argument("--peer-log", type=Path, help="require the lab SM-DP+ to close this transaction during installation notification delivery")
    parser.add_argument("--order", choices=ORDERS, default="controlled")
    commands = parser.add_subparsers(dest="phase", required=True)
    deny = commands.add_parser("deny", help="verify the signed installation rejection for this order on an empty card")
    deny.add_argument("--tca-case", choices=tuple(tca_denials(3)), default="unknown",
                      help="TCA negative case for the v2 or v3 file system order")
    deny.add_argument("--reopen", action="store_true", help="verify and deliver the queued failure on the restarted card")
    deny.add_argument("--invalid-aka", action="store_true", help="use the malformed TUAK parameter order")
    deny.add_argument("--ca", required=True)
    deny.add_argument("--euicc-cert", type=Path, required=True, help="SGP.26 eUICC DER certificate")
    commands.add_parser("install").add_argument("--ca", required=True, help="local SM-DP+ TLS CA")
    commands.add_parser("reopen", help="run after restarting and attaching the same card").add_argument(
        "--euicc-go-reader", required=True, help="built euicc-go-reader.go executable")
    commands.add_parser("terminated", help="check the termination fixture after its final restart")
    commands.add_parser("after-reset", help="verify SEP memory reset on a fresh mount").add_argument("--ca", required=True)
    commands.add_parser("combined-reset", help="reset operational Profiles and discovery configuration together").add_argument("--ca", required=True)
    args = parser.parse_args()
    if args.order == "controlled-terminal-suspend":
        # check-linux drives this fixture's additional cold mounts outside the LPA phases.
        args.order = "controlled-mixed-supi"
    args.server, args.matching_id, args.iccid = ORDERS[args.order]
    if args.phase in ("after-reset", "combined-reset"):
        require(args.order == "controlled-memory-reset", "reset phase requires the memory reset order")
        if args.phase == "after-reset":
            check_memory_reset(args)
        check_disabled_memory_reset(args)
        return
    if args.phase == "terminated":
        require(args.order == "controlled-file-termination", "terminated phase requires the termination order")
        check_file_termination(args.phase)
        return
    multiple_naa = args.order in ("controlled-multiple-isim", "controlled-multiple-usim", "controlled-multiple-csim")
    if multiple_naa and args.phase == "reopen":
        # The common file checks select the first USIM and ISIM. Check the
        # saved application history before any client changes that history.
        name = args.order.removeprefix("controlled-")
        check_trace(TOOLS.parent / "fixtures/tca" / (name + "-reopen.apdus"))
    info = lpac(args, "chip", "info")
    require(info["eidValue"] == EID, "unexpected card EID")
    if args.order.startswith("controlled-tca-df-link-") or args.order == "controlled-saip32":
        capability = "berTlvFileSupport" if args.order == "controlled-saip32" else "dfLinkSupport"
        require(capability in info["EUICCInfo2"]["uiccCapability"], f"missing {capability} in EUICCInfo2")
    if args.order.startswith("controlled-tca-8.2.2.1-") or args.order == "controlled-cattp-ram":
        require("catTp" in info["EUICCInfo2"]["uiccCapability"], "missing CAT-TP in EUICCInfo2")
    if args.phase == "deny":
        if args.order.startswith("controlled-tca-df-link-") and args.tca_case not in tca_denials(int(args.order[-1])):
            parser.error(f"{args.tca_case} has no v{args.order[-1]} package")
        deny_installation(args)
        return
    if args.phase == "install":
        install(args)
    else:
        reopen(args)
        if args.order == "controlled":
            check_nickname(args, True)
        if args.order == "controlled-ara":
            subprocess.run([sys.executable, TOOLS / "check-ara.py",
                            TOOLS.parent / "fixtures/ara-policy.ber", "--page-size", "12"], check=True)

    case_id = args.matching_id.removeprefix("TCA-")
    if args.order == "controlled-ssd-private-quota":
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--private-quota", args.phase]), end="")
    if args.order in ("controlled-ssd-private-quota", "controlled-ssd-ram-quota"):
        protocol = "T=1" if args.phase == "install" else "T=0"
        _, ram = available_card_memory(protocol)
        require(ram == 1024 * 1024 - 1024, f"incorrect SSD private RAM reservation: {ram}")
        print(f"Verified 1024-byte SSD RAM reservation over {protocol}")
    elif args.order == "controlled-tca-8.2.7.11-v3-reserved":
        check_instance_reservation(args.phase)
    elif args.order == "controlled-amendment-parameters":
        check_amendment_parameters(args.phase)
    elif args.order == "controlled-install-parameters":
        check_tca_ssd_install(15, args.phase, install_parameters=True)
    elif case_id in ("8.2.6.5-v2", "8.2.6.5-v3", "8.2.6.5-v3-tls13", "8.2.6.14-v3", "8.2.6.14-v3-optional-dns"):
        check_tca_administration(case_id, args.phase)
    if case_id in ("8.2.6.9-v2", "8.2.6.9-v3"):
        check_tca_counter(args.phase)
    ssd_case = re.fullmatch(r"8\.2\.6\.(15|16)-v[23]", case_id)
    if ssd_case:
        check_tca_ssd_install(int(ssd_case[1]), args.phase, lifecycle=args.order == "controlled-native-ssd-lifecycle")
    domain_case = re.fullmatch(r"8\.2\.6\.(1|2|4|8|13|17|18|22)-v[23]", case_id)
    if args.order == "controlled-domain-grant-update":
        check_domain_grant_update(args.phase)
    elif domain_case:
        check_tca_domain(int(domain_case[1]), args.phase)
    application_case = re.fullmatch(r"8\.2\.7\.(1|2|3|5|6|8|9|10|11|14|16|17)-v[23]", case_id)
    if case_id in ("8.2.2.4-v2", "8.2.2.4-v3"):
        # The published Header-16 package has the same application as §8.2.7.1.
        check_tca_application(1, args.phase)
    elif application_case:
        check_tca_application(int(application_case[1]), args.phase)
    if case_id in ("8.2.6.12-v2", "8.2.6.12-v3"):
        protocol = "T=1" if args.phase == "install" else "T=0"
        check_tca_recognition(protocol)
        print(f"Verified TCA issuer and supplementary SD recognition objects over {protocol}")

    if case_id in TCA_FILE_TRACES:
        protocol = "T=1" if args.phase == "install" else "T=0"
        for group in file_sequences(case_id):
            check_sequence(group, protocol)

    if suci_case := TCA_SUCI_CASES.get(case_id):
        check_tca_suci(suci_case, "T=1" if args.phase == "install" else "T=0")

    if args.order == "controlled-mixed-supi":
        check_trace(TOOLS.parent / "fixtures/tca/mixed-supi.apdus", "T=1" if args.phase == "install" else "T=0")

    if rfm_case := TCA_RFM_CASES.get(case_id):
        check_tca_rfm(rfm_case, args.phase)

    if aka_case := TCA_AKA_CASES.get(case_id):
        fixtures = TOOLS.parent / "fixtures/tca"
        if args.phase == "install":
            check_trace(fixtures / f"aka-{aka_case}.apdus")
        elif aka_case in (13, 14, 15, 20):
            check_trace(fixtures / f"aka-{aka_case}.apdus", "T=0")
        elif aka_case in (5, 7, 8):
            check_trace(fixtures / f"aka-{aka_case}-reopen.apdus", "T=0")
            if aka_case == 8:
                lpac(args, "profile", "disable", args.iccid, "0")
                lpac(args, "profile", "enable", args.iccid, "0")
                check_trace(fixtures / "aka-8-reenable.apdus", "T=0")

    if pin_case := TCA_PIN_CASES.get(case_id):
        check_tca_pin(pin_case, args.phase)

    if args.order == "controlled-memory-reset":
        check_memory_reset(args)
    if args.order == "controlled-umpc":
        check_umpc(True)
        if args.phase == "reopen":
            check_ota_rfm("umpc")
            check_umpc(True)
            lpac(args, "profile", "disable", args.iccid, "0")
            check_umpc(False)

    if args.order in ("controlled", "controlled-public-owner"):
        public = args.order == "controlled-public-owner"
        commands = []
        if public:
            commands.append(("00A4040C0CA0000000871002FF49FF0589", "9000"))
            # TS 102 221 tables 11.11 and 11.12 reserve record SFI 31.
            commands.extend((command, "6A86") for command in
                            ("00B201FC03", "00DC01FC03010203", "00A201FC01DD01"))
            for fid, content in (("6F07", "080910101032540636"), ("6FAD", "80000002"),
                                 ("6F38", "9EFFBF"), ("6F3E", "4A01"), ("6F3F", "6202")):
                commands.extend([("00A4000C02" + fid, "9000"),
                                 (f"00B00000{len(content) // 2:02X}", content + "9000")])
        commands.extend([("00A4000C023F00", "9000"), ("80AA000005A903830107", "9000"),
                         ("00A4040C10A0000005591010FFFFFFFF8900000100", "9000"),
                         ("80E2910006BF2D035C01B700", "BF2D13A011E30FB70D800300F11081024A01820262029000"
                          if public else "BF2D04A002E3009000")])
        check_sequence(commands)
        print("Verified GetProfilesInfo profileOwner against the USIM file access rules")

    if args.order == "controlled":
        select_usim = ("00a4040c0ca0000000871002ff49ff0589", "9000")
        if args.phase == "install":
            check_sequence([select_usim, ("80329c000143", "6700"),
                            ("80329c00014303", "6c04"), ("80329c00014304", "000043439000")])
        else:
            check_sequence([select_usim, ("00b201e403", "0000439000"),
                            ("80329c00010104", "000044019000")], protocol="T=0")
        check_sequence([("00a4040c10a0000005591010ffffffff8900000100", "9000"),
                        ("80e2910008bf2805810307008000", "bf2802a0009000"),
                        ("80e291000abf2b07a005810307008000", "bf2b02a0009000"),
                        ("80e2910007bf28048102002000", "6a80")])

    if args.order == "controlled-ppr2" and args.phase == "reopen":
        lpac(args, "profile", "disable", args.iccid, "0")
        check_policy(args.iccid)
        check_state(args, "disabled")
        lpac(args, "profile", "enable", args.iccid, "0")
        check_state(args, "enabled")

    if args.order == "controlled-exclusive":
        # DF 7F70 holds EF 4F10. MF/2F71 is a second name for the same EF.
        check_sequence([
            ("00A4000C023F00", "9000"), ("0070000001", "019000"),
            ("00A4000C027F70", "9000"), ("0070000001", "6985"),
            ("01A4000C027F70", "6985"), ("00B0900004", "554943439000"),
            ("01B0910004", "6985"), ("01A4000C022F71", "6985"),
            ("00A4000C023F00", "9000"), ("01B0910004", "554943439000"),
            ("00A4080C047F704F10", "6985"), ("00708001", "9000"),
            ("00A4080C047F704F10", "9000"), ("00B0000004", "554943439000")
        ])
        print("Verified exclusive directory, EF aliases, SFI and channel release through PC/SC")

    if args.order == "controlled-owner-pin":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("8144000002", "02009000"),
                            ("81420000043132333401", "019000"), ("814b000002", "03029000"),
                            ("814e0000040000000002", "6a02")])
        check_applet_trace("owner-pin.apdus")
        print("Verified OwnerPIN checks, retry counter, unblock and transaction behavior through PC/SC")

    if args.order == "controlled-checksum":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("8141000001", "029000"),
                            ("8146000004", "ffffffff9000")])
        check_applet_trace("checksum.apdus")
        print("Verified Java Card Checksum algorithms, transactions and object lifetime through PC/SC")

    if args.order == "controlled-gp-online":
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--online-personalization", args.phase]), end="")

    if args.order == "controlled-gp-personalization":
        check_sequence([("01A4040C07F0564553DA0101", "9000"), ("8140000001", "459000")],
                       "T=1" if args.phase == "install" else "T=0")
        print(f"Verified GP Personalization callback state during {args.phase}")

    if args.order == "controlled-gp-state":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540105", "6985"),
                            ("01A4040C07F0564553540101", "9000"),
                            ("8140000002", "17179000"), ("8141070002", "01079000")])
        check_applet_trace("gp-state.apdus")
        if args.phase == "install":
            check_applet_trace("gp-lock.apdus")
        print("Verified GP application registry state and blocked selection through PC/SC")

    if args.order == "controlled-inline-rules":
        def create(fid, rule, life_cycle=5):
            fields = f"820241218302{fid}8a01{life_cycle:02x}{rule}8001018800"
            size = len(fields) // 2
            return f"00e00000{size + 2:02x}62{size:02x}{fields}"

        sequence = [("00a4000c023f00", "9000")]
        compact = "8c0303ff00"
        expanded = "ab108001019000800102a40683010a950108"
        if args.phase == "install":
            sequence.extend([("0020000a083535353535353535", "9000"),
                             (create("2f74", "8c051b00000000", 3), "9000"),
                             ("00b0000001", "6984"), ("00440000", "9000"),
                             ("00d600000157", "9000"), ("00040000", "9000"),
                             (create("2f72", compact), "9000"), (create("2f73", expanded), "9000"),
                             ("00d600000142", "9000")])
        for fid, rule, data in [("2f72", compact, "ff"), ("2f73", expanded, "42")]:
            fields = f"820241218302{fid}8a0105{rule}800200018800"
            sequence.append(("00a4000402" + fid + "00", f"62{len(fields) // 2:02x}{fields}9000"))
            sequence.append(("00b0000001", data + "9000"))
            if fid == "2f72" or args.phase == "reopen":
                sequence.append(("00d600000101", "6982"))
        if args.phase == "reopen":
            sequence.extend([("0020000a083535353535353535", "9000"), ("00d600000143", "9000"),
                             ("00b0000001", "439000"), ("00a4000c022f74", "6283"),
                             ("00b0000001", "6984"), ("00440000", "9000"), ("00b0000001", "579000")])
        check_sequence(sequence)
        if args.phase == "install":
            fields = "8202412183022f748a01048c051b00000000800200018800"
            expected = f"62{len(fields) // 2:02x}{fields}6283"
            for protocol in ("T=0", "T=1"):
                check_sequence([("00a4000c023f00", "9000"), ("00a40004022f7400", expected)], protocol)

    if args.order == "controlled-sms-event":
        select = ("01a4040c07f0564553540101", "9000")
        query = "814100000b"
        single = "80c2000017d115820283818b0f000291217ff6622191000000000143"

        def part(seq, value):
            # A 134-octet payload per segment exercises extended BER lengths
            # and a reconstructed TP-UD whose length exceeds one octet.
            tpdu = "400291217ff6622191000000008c0500030702" + seq + value * 134
            return "80c20000a4d181a1820283818b819a" + tpdu

        # Write through the USIM file interface on channel 0 and inspect the
        # applet on channel 1. Record padding is outside the SMS TPDU.
        def sms_record(number, status, sca, tpdu):
            body = (status + "02" + sca + tpdu).ljust(352, "f")
            return (f"00dc{number:02x}04b0" + body, "9000")

        files = [("00a4040c0ca0000000871002ff49ff0589", "9000"),
                 ("00a4000c026f3c", "9000")]
        update_query = "8143000007"
        plain_tpdu = "000291217ff6622191000000000155"
        # Distinct transport and record streams use the same 8-bit reference.
        record_segment = "400291217ff662219100000000070500030702"
        first_record = sms_record(1, "03", "9132", plain_tpdu)
        second_part = sms_record(2, "03", "9143", record_segment + "025a")
        conflicting_part = sms_record(1, "03", "9143", record_segment + "0263")
        last_arrival = sms_record(3, "01", "9165", record_segment + "014b")

        if args.phase == "install":
            check_sequence([select, ("81400000", "9000"), (single + "00", "0501019000"),
                            (query, "000d0001000e00014343019000"), ("81440000", "9000"),
                            ("80c200000ad908820283818a02f64100", "0501419000"),
                            ("80c200000ad908820283818a02960100", "6a80"),
                            (part("02", "42"), "9000"),
                            ("81400100", "9000"), (part("01", "41"), "9300"),
                            ("81420000", "9000"), *files, first_record,
                            (update_query, "010391320589019000"),
                            (query, "000d0001000e00015555019000"),
                            second_part, conflicting_part,
                            ("00b20104b0", conflicting_part[0][10:] + "9000"),
                            (update_query, "010391320589019000")])
        else:
            check_sequence([select, ("81400000", "9000"), (part("01", "41") + "00", "0501029000"),
                            (query, "000d010c000e010c4142029000"),
                            ("80c200000bd909820283818a0396004200", "0501429000"),
                            ("80c200000ad908820283818a02f60000", "0501006200"),
                            ("80c200000ad908820282818a02f64100", "6a80"), *files,
                            ("00b20204b0", second_part[0][10:] + "9000"),
                            last_arrival, (update_query, "030191650589029000"),
                            (query, "000d0002000e00024b5a029000"),
                            ("00b20304b0", last_arrival[0][10:] + "9000"),
                            # A stored mobile-originated message is not an MT delivery.
                            sms_record(3, "07", "9165", plain_tpdu),
                            (update_query, "030191650589029000"),
                            # A zero-length message has a valid one-past-end user data offset.
                            ("80c2000016d114820283818b0e000291217ff6622191000000000000", "0501039000"),
                            (query, "000d0000000e00000000039000"),
                            # The application port IE survives reassembly. The message
                            # offset skips the seven retained UDH octets.
                            sms_record(1, "03", "9132", "400291217ff6622191000000000d"
                                       "0b000307020205041581158055"),
                            (update_query, "030191650589029000"),
                            sms_record(2, "01", "9176", "400291217ff6622191000000000d"
                                       "0b050415811580000307020154"),
                            (update_query, "020191760589039000"),
                            (query, "000d0009001500025455039000")])

    if args.order == "controlled-ram-record":
        check_ota_rfm("ram-record-" + args.phase)

    if args.order == "controlled-ram-key-scp03-move":
        check_ota_rfm("ram-key-scp03-move-" + args.phase)

    if args.order == "controlled-ram-key-factory-move":
        check_ota_rfm("ram-key-factory-move-" + args.phase)

    if args.order == "controlled-ram-key-move":
        check_ota_rfm("ram-key-move-" + args.phase)

    if args.order in ("controlled-ram-key", "controlled-ram-extended-key"):
        check_ota_rfm("ram-key-" + args.phase)

    if args.order == "controlled-ram-ara":
        check_ota_rfm("ram-ara-" + args.phase)

    if args.order == "controlled-ram-metadata":
        check_ota_rfm("ram-metadata-" + args.phase)

    if args.order == "controlled-ara-delete":
        check_ota_rfm("ara-delete-" + args.phase)

    if args.order == "controlled-library-load":
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--library-load", args.phase]), end="")

    if args.order == "controlled-uninstall":
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--uninstall", args.phase]), end="")
        if args.phase == "reopen":
            check_ota_rfm("uninstall")

    if args.order == "controlled-ram-content":
        check_ota_rfm("ram-content-" + args.phase)

    if args.order == "controlled-cattp-ram":
        if args.phase == "reopen":
            check_ota_rfm("cattp-ram-reopen")
        print(client([sys.executable, TOOLS / "check-cattp-rfm.py", "ram-" + args.phase]), end="")

    if args.order == "controlled-ram":
        check_ota_rfm("ram-" + args.phase)

    if args.order == "controlled-formatted-sms":
        check_ota_rfm("formatted-sms-" + args.phase)

    if args.order == "controlled-formatted-ussd":
        print(client([sys.executable, TOOLS / "check-ussd-rfm.py", "toolkit-" + args.phase]), end="")

    if args.order == "controlled-csim-ussd":
        print(client([sys.executable, TOOLS / "check-ussd-rfm.py", "csim-" + args.phase]), end="")

    if args.order in ("controlled-csim-sms", "controlled-isim-sms"):
        trace = args.order.removeprefix("controlled-") + "-download" + ("-reopen" if args.phase == "reopen" else "")
        check_trace(TOOLS.parent / "fixtures/tca" / (trace + ".apdus"),
                    "T=0" if args.phase == "reopen" else "T=1")

    if args.order == "controlled-formatted-broadcast":
        check_ota_rfm("formatted-cb-" + args.phase)

    if args.order == "controlled-ota-rfm":
        check_ota_rfm(args.phase)
        if args.phase == "reopen":
            print(client([sys.executable, TOOLS / "check-cattp-rfm.py"]), end="")
    if args.order == "controlled-rfm-early":
        check_ota_rfm("rfm-early-" + args.phase)

    if args.order == "controlled-sms-pp":
        marker = "01" if args.phase == "install" else "02"
        tpdu = "000291217ff66221910000000001" + marker
        envelope = "80c2000017d115820283818b0f" + tpdu
        check_sequence([
            (envelope, "9000"),
            (envelope.replace("82028381", "82028281"), "6a80"),
            (envelope[:-4] + "02" + marker, "6a80"),
            ("80c2000019d117820283818b11400291217ff66221910000000003027000", "6a80"),
        ])

        # Deliver part two first, then retry it. Complete the group after a cold reopen.
        segment = "80c200001dd11b820283818b15400291217ff662219100000000070500030702"
        # UCS2 with a 16-bit reference and GSM default alphabet with one fill bit.
        wide = "80c200001fd11d820283818b17400291217f1a6221910000000009060804000702"
        packed = "80c200001dd11b820283818b15400291217ff262219100000000080500030802"
        if args.phase == "install":
            check_sequence([(segment + "0242", "9000"), (segment + "0242", "9000"),
                            (segment + "0263", "6a80"), (wide + "0203a4", "9000"),
                            (wide + "0103a9", "9000"), (packed + "0288", "9000")])
        else:
            check_sequence([(segment + "0141", "9000"), (packed + "0186", "9000")])
            # Single GSM 7-bit SMS with a national-language single-shift IE.
            language = "400291217ff26221910000000006032401010802"
            check_sequence([("80c200001cd11a820283818b14" + language, "9000")])

    if args.order == "controlled-broadcast-event":
        first = "01a4040c07f0564553540101"
        peer = "01a4040c07f0564553540102"
        query = "8141000006"
        def page(pp, octet, mid="1000"):
            return "80c2000060d25e820283818c580001" + mid + "44" + pp + octet * 82

        if args.phase == "install":
            check_sequence([(first, "9000"), ("81430000", "9000"),
                            ("81400100", "9000"), (page("22", "42"), "9000"),
                            (page("22", "42"), "9000"), (page("22", "43"), "6a80"),
                            (page("12", "41"), "9300"), (query, "0000000000009000")])
        else:
            check_sequence([(first, "9000"), ("81400000", "9000"), (peer, "9000"),
                            ("81400000", "9000"), (page("12", "41"), "9000"),
                            (query, "0100aa1241429000"), (first, "9000"), (query, "0100aa1241429000"),
                            ("8142000004", "000600a49000"),
                            # Secured CBS: CPL 0x4343 exceeds this single page.
                            (page("11", "43", "1080"), "6a80"), (query, "0100aa1241429000")])
            # DCS group 9 indicates an SMS-style User Data Header (TS 23.038 §5).
            header_page = "80c2000060d25e820283818c58000210009411050003010101" + "47" * 76
            check_sequence([("0070000001", "019000"), (first, "9000"), (header_page, "9000"), (query, "0200581147479000"),
                            ("8142000004", "000c004c9000")])

    if args.order.startswith("controlled-tca-df-link-"):
        for protocol in ("T=0", "T=1"):
            check_trace(TOOLS.parent / "fixtures/tca/df-link.apdus", protocol)
        print(f"Verified both DF paths, FCP and contents of all three EFs during {args.phase}")

    if args.order == "controlled-saip32-templates":
        # The retained MF default uses SFI 5 and TS.48's MF.ARR record 1.
        sequence = [("00a4080c022f05", "9000"), ("00b0850002", "6982")]
        for app, payload in (("02", "a1"), ("04", "b2")):
            sequence.extend([(f"00a4040c0ca00000008710{app}ff49ff0589", "9000"),
                             ("00a4000c026ff7", "9000"), ("00b0000001", "009000"),
                             ("00a4000c026ffe", "9000"), ("80cb0080018100", "8101" + payload + "9000")])
        # TS.48 DF.TELECOM has no EF.ARR record 2 for the template default.
        sequence.extend([("00a4080c067f105f3d4f01", "9000"), ("00b0000001", "6982")])
        check_sequence(sequence)

    if args.order == "controlled-saip32":
        for fid in (0x2f34, 0x2f35):
            select = (f"00A4080C02{fid:04X}", "9000")
            value = bytes(range(9 if fid == 0x2f34 else 24))
            obj = bytes([0x81, len(value)]) + value
            if args.phase == "install":
                check_sequence([select, ("80CB0080018000", "80030102039000"),
                                ("80DB00800180", "9000"),
                                (f"80DB0080{len(obj):02x}" + obj.hex(), "9000")])
                if fid == 0x2f34:
                    check_sequence([select, ("80DB0080038201FF", "6A84"),
                                    ("80CB0080018100", obj.hex() + "9000")])
            else:
                check_sequence([select, ("80CB0080018100", obj.hex() + "9000")])

        # TS 102 221 Annex L.2.1: the CCID reader retries the final T=0
        # RETRIEVE DATA TPDU with Le=64 after the card returns 6C40.
        value = bytes(range(256)) + bytes(range(60))
        obj = bytes.fromhex("8282013c") + value
        sequence = [("00a4080c022f35", "9000")]
        if args.phase == "install":
            sequence.extend([("80db0080ff" + obj[:255].hex(), "63f1"),
                             ("80db000041" + obj[255:].hex(), "9000")])
        sequence.extend([("80cb0080018200", obj[:256].hex() + "62f1"),
                         ("80cb000000", obj[256:].hex() + "9000"),
                         ("80cb004040", obj[256:].hex() + "9000"),
                         ("80cb000000", "6a86")])
        check_sequence(sequence, protocol="T=0")

    if args.order == "controlled-iot":
        aid = "a0000000871002ff33ff018900000100"
        # EF.DIR and the default USIM AID are derived from the header PIX.
        sequence = [("00a4000c023f00", "9000"), ("00a4000c022f00", "9000"),
                    ("00b2010414", "61124f10" + aid + "9000"),
                    ("00a4040c10" + aid, "9000")]
        if args.phase == "install":
            sequence += [("002000010831313131ffffffff", "6985"),
                         ("002800010831313131ffffffff", "9000")]
        else:
            sequence += [("00b0870009", "6982"), ("002000010831313131ffffffff", "9000")]
        sequence += [("002000810831313131ffffffff", "9000"),
                     ("0020000a0831313131ffffffff", "6983"),
                     ("00b0870009", "0829430191348767659000"), ("00b0860002", "00019000"),
                     ("00a4000c026f46", "9000"), ("00b0000004", "025443419000"),
                     ("00a4000c026f7b", "9000")]
        if args.phase == "install":
            sequence += [("00b0000003", "ffffff9000"), ("00d600000321f354", "9000")]
        sequence += [("00b0000003", "21f3549000"), ("00a4000c025fc0", "9000"),
                     ("00b08a0004", "f0ff00009000"),
                     ("00b0810014", "ffffffffffffffffffffffffff42f618000000019000")]
        check_sequence(sequence)

    if args.order == "controlled-usim33":
        sequence = [("00a4040c0ca0000000871002ff49ff0589", "9000"),
                    ("0020000a083535353535353535", "9000"), ("00a4000c026f01", "9000"),
                    ("00b0000001", "fe9000"), ("00a4000c025fc0", "9000"),
                    ("00b08a0004", "f0ff00009000")]
        for sfi, length in ((13, 2), (14, 20), (15, 7), (16, 2), (17, 1), (21, 1), (22, 1)):
            expected = "00" if sfi == 17 else "ff" * length
            sequence.append((f"00b0{0x80 + sfi:02x}00{length:02x}", expected + "9000"))
        check_sequence(sequence)

    if args.order == "controlled-snpn-prose":
        usim = ("00a4040c0ca0000000871002ff49ff0589", "9000")
        adm = ("0020000a083535353535353535", "9000")
        sequence = [usim, adm, ("00a4000c026f38", "9000"), ("00b0001101", "449000"),
                    ("00a4000c025fe0", "9000"), ("00a4000c024f01", "9000"),
                    ("00b0000001", "009000"), usim, ("00a4000c025ff0", "9000")]
        sequence.append(("00b0810001", "1f9000" if args.phase == "install" else "0f9000"))
        sequence.extend(trace_steps(TOOLS.parent / "fixtures/5g-prose-policy.apdus"))
        if args.phase == "install":
            sequence.append(("00d68100010f", "9000"))
        check_sequence(sequence)

    if args.order in ("controlled-df5gs-v2", "controlled-df5gs-v3"):
        check_df5gs(int(args.order[-1]), args.phase)

    if args.order in ("controlled-tca-csim-1", "controlled-tca-csim-2"):
        select = "00a4040c10a0000003431002ff33ff018900000100"
        selected, sp, st, est = exchange_sequence([
            select, "00a40004026f3700", "00a40004026f3200", "00a40004026f7500",
        ])
        require(selected.hex() == "9000", "TCA CSIM ADF selection")
        for response, fid in [(sp, "6f37"), (st, "6f32"), (est, "6f75")]:
            require(response.startswith(b"\x62") and response.endswith(bytes.fromhex("9000"))
                    and bytes.fromhex("8302" + fid) in response, "TCA CSIM FCP " + fid)
        rule = "02" if args.order.endswith("-1") else "05"
        require(bytes.fromhex("8b036f06" + rule) in sp, "wrong TCA EF.SP access rule")

    if multiple_naa and args.phase == "install":
        name = args.order.removeprefix("controlled-")
        check_trace(TOOLS.parent / "fixtures/tca" / (name + ".apdus"))

    if args.order == "controlled-csim-access":
        select = ("00a4040c10a0000003431002f310ffff89020000ff", "9000")
        request = "008800812123553cbe9637a89d218ae64dae47bf351055f328b43577b9b94a9ffac354dfafb3"
        keys = "b40ba9a3c58b2a05bbf0d987b21bf8cbf769bcd751044604127672711c6d3441"
        expected = "00" + keys + "08a54211d5e3ba50bf9000"
        select_keys = ("00a4000c026f6b", "9000")
        read_keys = ("00b0000020", keys + "9000")
        confirm = "805c0000"
        umac = "805e0000040001020301"
        if args.phase == "install":
            replies = exchange_sequence([select[0], select_keys[0], read_keys[0], confirm,
                                         request[:-2] + "b200", request + "00", read_keys[0],
                                         umac, confirm, read_keys[0], confirm])
            old = replies[2].hex()
            require(len(old) == 68 and old.endswith("9000") and old != keys + "9000",
                    "unexpected initial EF.3GCIK")
            require([r.hex() for r in replies] == ["9000", "9000", old, "6985", "9804",
                                                   expected, old, "009000", "9000",
                                                   keys + "9000", "6985"],
                    "CSIM confirmed-key lifecycle or UMAC indicator")
        else:
            check_sequence([select, (confirm, "6985"), select_keys, read_keys])
        # TS 35.208 set 1 with the resynchronization AMF of 0000.
        check_sequence([select, (request + "00", "01ba853f3c123ccf44e93596e355c69000")])

    if args.order == "controlled-csim-chap":
        select = ("00a4040c10a0000003431002f310ffff89020000ff", "9000")
        challenge = bytes(range(16))
        for protocol in ("T=1", "T=0"):
            sequence = [select]
            for option, index, secret in [(4, b"", b"HRPD test"), (0, b"\x03", b"first NAI"),
                                          (0, b"\x07", b"second NAI")]:
                data = b"\x2a" + index + challenge
                value = hashlib.md5(data[:1] + secret + challenge).hexdigest() + "9000"
                command = bytes([0x80, 0x80, option, 0, len(data)]) + data
                if protocol == "T=0":
                    sequence.extend([(command.hex(), "6110"), ("00c0000010", value)])
                else:
                    sequence.append((command.hex() + "10", value))
            check_sequence(sequence, protocol)

        registration = bytes(range(32))
        header = bytes.fromhex("2401001200000001")
        rrq = registration + header
        ha = hashlib.md5(b"MN-HA test" + registration + b"MN-HA test").hexdigest()
        aaa = hashlib.md5(challenge[:1] + b"MN-AAA test" + hashlib.md5(rrq).digest() + challenge).hexdigest()
        check_sequence([select, ("8080020208" + header.hex(), "9834"),
                        ("808001001105" + registration[:16].hex(), "9000"),
                        ("8080010310" + registration[16:].hex() + "10", ha + "9000"),
                        ("8080020020" + registration.hex(), "9000"),
                        ("8080020308" + header.hex(), "9000"),
                        ("808003001105" + challenge.hex() + "10", aaa + "9000"),
                        ("808003001105" + challenge.hex() + "10", "9834")])

    if args.order == "controlled-csim":
        check_csim(args.phase)

    if args.order in ("controlled-csim-spc", "controlled-csim-nam"):
        traces = TOOLS.parent / "fixtures/tca"
        prefix = args.order.removeprefix("controlled-")
        set_trace = traces / f"{prefix}-set.apdus"
        clear_trace = traces / f"{prefix}-clear.apdus"
        if args.phase == "install":
            check_trace(set_trace, "T=0")
            check_trace(clear_trace, "T=1")
            check_trace(set_trace, "T=1")
        else:
            check_trace(clear_trace, "T=0")

    if args.order == "controlled-csim-mmss":
        check_csim_mmss(args.phase)

    if args.order in ("controlled-csim-system-tag", "controlled-csim-mms", "controlled-csim-puzl"):
        suffix = "set" if args.phase == "install" else "reopen"
        filename = f"{args.order.removeprefix('controlled-')}-{suffix}.apdus"
        check_trace(TOOLS.parent / "fixtures/tca" / filename, "T=1" if args.phase == "install" else "T=0")

    if args.order == "controlled-mms-transfer":
        check_applet_trace("mms-transfer.apdus" if args.phase == "install" else "mms-transfer-reopen.apdus")

    if args.order == "controlled-mms":
        check_mms(args.phase)

    if args.order == "controlled-cell-broadcast":
        serial = "0001" if args.phase == "install" else "0002"
        page = serial + "10004411" + "ac" * 82
        check_sequence([
            ("00a4040c0ca0000000871002ff49ff0589", "9000"),
            ("00a4000c026f48", "9000"), ("00b0000002", "10009000"),
            ("80c2000060d25e820283818c58" + page, "9000"),
            ("80c2000060d25e820282818c58" + page, "6a80"),
            ("80c2000009d207820283818c01ac", "6a80"),
        ])

    if args.order == "controlled-call-control":
        check_sequence([
            ("80c2000018d41682028281b10d7369703a6e616d654074657374fe0103", "9000"),
            ("80c2000010d40e82028281b10874656c3a2b313233", "9000"),
            ("80c200000cd40a82028281b10474656c3a", "6a80"),
            ("80c2000018d41682028281b10d7369703a6e616d654074657374fe0104", "6a80"),
            ("80c2000013d41182028281d20b0a41050303000000020121", "9000"),  # PDP
            ("80c200000cd40a82028281fc040201d011", "9000"),                # PDN
            ("80c2000013d411820282818c0b0403696d732e0101c1ffff", "9000"),  # PDU
            ("80c200000bd409820282818903812ab1", "9000"),    # SS *21#
            ("80c200000cd40a820282818a0444fe00ff", "9000"),  # USSD with 8-bit DCS
            ("80c2000009d407820282818a010f", "6a80"),        # missing USSD-String
            ("80c200000fd40d820282818903812ab18a020f23", "6a80"),
        ])

    if args.order in ("controlled-scalar-field-library", "controlled-scalar-field-methods"):
        if args.phase == "install":
            check_applet_trace("scalar-field-library.apdus")
        else:
            # Inspect the saved words before either instance changes them.
            check_sequence([("01A4040C07F0564553540102", "9000"), ("8140000006", "1237010303059000"),
                            ("81410200", "9000"), ("01A4040C07F0564553540101", "9000"),
                            ("8140000006", "1239010403069000")], protocol="T=0")

    if args.order in ("controlled-scalar-library", "controlled-scalar-helper-library", "controlled-nested-library"):
        check_applet_trace("scalar-library.apdus", "T=1" if args.phase == "install" else "T=0")

    if args.order in ("controlled-rmi-inherited", "controlled-rmi-library", "controlled-rmi-library-inherited"):
        check_applet_trace("rmi-import.apdus", "T=1" if args.phase == "install" else "T=0")

    if args.order in ("controlled-rmi-supplementary", "controlled-rmi-unicode", "controlled-rmi-wide", "controlled-rmi-service", "controlled-rmi-subclass", "controlled-rmi-applet", "controlled-rmi-import", "controlled-remote-exception"):
        check_applet_trace(args.order.removeprefix("controlled-") + ".apdus", "T=1" if args.phase == "install" else "T=0")

    if args.order == "controlled-basic-service":
        check_applet_trace("basic-service.apdus", "T=1" if args.phase == "install" else "T=0")

    if args.order == "controlled-csf-service":
        check_applet_trace("csf-service.apdus", "T=1" if args.phase == "install" else "T=0")

    if args.order == "controlled-dispatcher":
        check_applet_trace("dispatcher.apdus" if args.phase == "install" else "dispatcher-reopen.apdus",
                           "T=1" if args.phase == "install" else "T=0")

    if args.order == "controlled-service-interfaces":
        check_applet_trace("service-interfaces.apdus", "T=1" if args.phase == "install" else "T=0")

    if args.order == "controlled-service-exception":
        check_applet_trace("service-exception.apdus" if args.phase == "install" else "service-exception-reopen.apdus")

    if args.order == "controlled-string":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"),
                            ("81560000010004", "766573749000")])
        check_applet_trace("string.apdus")

    if args.order == "controlled-cla":
        check_applet_trace("cla.apdus")

    if args.order == "controlled-reference-graph":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("8141000001", "b69000"),
                            ("8144000001", "009000")])
        check_applet_trace("reference-graph.apdus")

    if args.order == "controlled-object-fields":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("8145000001", "a59000"),
                            ("8147000001", "029000")])
        check_applet_trace("object-fields.apdus")

    if args.order == "controlled-constructors":
        check_applet_trace("constructors.apdus")
        print("Verified constructor dispatch and field values of three applet instances through PC/SC")

    if args.order == "controlled-resources":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("8143000003", "6573749000"),
                            ("814400FF01", "539000")])
        check_applet_trace("resources.apdus")
        print("Verified package resource lookup, read-only views and IOException through PC/SC")

    if args.order == "controlled-array-logic":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("814a000000", "8002800280029000")])
        check_applet_trace("array-logic.apdus")
        print("Verified ArrayLogic repacking, fill, compare, find and rollback through PC/SC")

    if args.order == "controlled-ber-tag":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("8144000004", "ff81ff7f9000"), ("814d000007", "02010300ff01019000"),
                            ("815200000b", "9f810002abcd00020006019000"),
                            ("8159000006", "0101000600089000")])
        check_applet_trace("ber-tag.apdus")

    if args.order == "controlled-cipher":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"),
                            ("81140000106bc1bee22e409f96e93d7e117393172a10", "3ad77bb40d7a3660a89ecaf32466ef979000"),
                            ("81140100103ad77bb40d7a3660a89ecaf32466ef9710", "6bc1bee22e409f96e93d7e117393172a9000"),
                            ("81140400080123456789abcdef08", "691747fd88b6d2289000")])
        else:
            check_applet_trace("cipher.apdus")

    if args.order == "controlled-siblings-inherited":
        sequence = [("01A4040C07F0564553540201", "9000")]
        if args.phase == "install":
            sequence.append(("8140000704", "010100079000"))
        sequence.extend([("8141000004", "010100079000"), ("01A4040C07F0564553540101", "9000"),
                         ("8141000004", "010000079000")])
        check_sequence(sequence)

    if args.order == "controlled-siblings":
        if args.phase == "install":
            check_applet_trace("siblings.apdus")
        else:
            check_sequence([("01A4040C07F0564553540101", "9000"), ("8141000004", "0101007E9000"),
                            ("01A4040C07F0564553540201", "9000"), ("8141000005", "021201007E9000")])
    if args.order == "controlled-duration":
        if args.phase == "install":
            check_applet_trace("duration.apdus")
        else:
            check_sequence([("01A4040C07F0564553540101", "9000"),
                            ("8111020202", "00809000"),
                            ("8118000008", "00000000000000009000"),
                            ("81160000", "9000"), ("8117000001", "019000")])

    if args.order == "controlled-peer-identity":
        if args.phase != "install":
            check_sequence([("01A4040C07F0564553690101", "9000"),
                            ("81400A000EF0564553680101F056455368010200", "12349000")], "T=0")
        check_applet_trace("peer-identity.apdus")

    if args.order == "controlled-toolkit-shareable":
        check_toolkit_shareable(args.phase)

    if args.order == "controlled-word-stack":
        check_sequence([("01A4040C07F0564553540101", "9000"), ("81400000", "6A21")],
                       "T=1" if args.phase == "install" else "T=0")

    if args.order == "controlled-int-array":
        stored = "00000000" if args.phase == "install" else "80010003"
        check_sequence([("01A4040C07F0564553540101", "9000"),
                        ("814000000C", "80000001" + stored + "000000009000"),
                        ("8142000004123456780C", "80000001" + stored + "123456789000"),
                        ("8141000004800100030C", "8000000180010003800100039000"),
                        ("814001000C", "1234567800000000000000009000"),
                        ("814300000C", "8000000112345678123456789000")],
                       "T=1" if args.phase == "install" else "T=0")

    if args.order == "controlled-wide-counter":
        expected = "00030005" if args.phase == "install" else "0006000a"
        check_sequence([("01A4040C07F0564553B50101", "9000"),
                        ("8140FB0007F0564553B4010104", expected + "9000"),
                        ("8140FB0107F0564553B4010104", expected + "9000")])

    if args.order == "controlled-counter-client":
        expected = "0009" if args.phase == "install" else "0012"
        check_sequence([("01A4040C07F0564553640101", "9000"),
                        ("8140090007F056455361010102", expected + "9000"),
                        ("8140090107F056455361010102", expected + "9000"),
                        ("01A4040C07F0564553610101", "9000"), ("8140000002", expected + "9000")])

    if args.order == "controlled-imported-counter":
        select_client = ("01A4040C07F0564553670101", "9000")
        original = ("8140000107F0564553660101", "9000")
        alternate = ("8140000107F05645536A0101", "9000")
        increment = "8141030002"
        if args.phase == "install":
            check_sequence([("01A4040C07F05645536A0101", "9000"), ("8140060002", "00079000"),
                            select_client, original, (increment, "00039000"), alternate, (increment, "00069000")])
        else:
            # The saved reference calls the override again. Rebinding to the
            # original server must retain its independent persistent counter.
            check_sequence([select_client, (increment, "000c9000"), original, (increment, "00069000")])

    if args.order == "controlled-stored-counter":
        select = ("01A4040C07F0564553670101", "9000")
        if args.phase == "install":
            check_sequence([select, ("8140000007F0564553660101", "9000"), ("8141010002", "6a88"),
                            ("8140000107F0564553660101", "9000"), ("8141010002", "00019000"),
                            ("0070000001", "029000"), ("02A4040C07F0564553660101", "9000"),
                            ("8141010002", "6982"), ("00708002", "9000"),
                            ("8141010002", "00029000")])
        else:
            check_sequence([select, ("8141010002", "00039000")])

    if args.order == "controlled-counter":
        if args.phase == "install":
            check_applet_trace("counter.apdus")
        else:
            check_sequence([("01A4040C07F0564553540101", "9000"),
                            ("8130000008", "ffffffffffffffff9000"),
                            ("8130010001", "009000"), ("8130020002", "00009000")])

    if args.order == "controlled-static-aid":
        writer = ("01A4040C07F0564553540101", "9000")
        reader = ("01A4040C07F0564553540102", "9000")
        create = ("8140123407", "9000")
        check = "8142123407"
        same = (check, "010181401234079000")
        equal = (check, "000181401234079000")
        if args.phase == "install":
            check_sequence([writer, create, reader, ("8141123407", "9000"), same,
                            writer, create, same, reader, equal])
        else:
            check_sequence([reader, equal, writer, same, reader, ("8143123407", "9000"), same,
                            writer, equal])

    if args.order == "controlled-des-mac":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"),
                            ("8115000008566573746153494d00", "2b258b316786e8259000")])
        check_applet_trace("des-mac.apdus")

    if args.order == "controlled-cmac":
        if args.phase == "install":
            check_applet_trace("cmac.apdus")
        else:
            # The AES-256 key and signing mode survive reset. Pending input is cleared.
            check_sequence([("01A4040C07F0564553540101", "9000"),
                            ("8113000000", "028962f61b7bf89efc6b551f4667d9839000")])

    if args.order == "controlled-hmac-key":
        if args.phase == "install":
            check_applet_trace("hmac-key.apdus")
        else:
            check_sequence([("01A4040C07F0564553540101", "9000"),
                            ("8111000004", "030123459000"), ("8111010000", "6f02"),
                            ("812300000362636400", "b40122fca7b13106cd72975b8ee6cb62b5b7978d161cc7bb3e141badba4099279000")])

    if args.order == "controlled-aes-key":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"),
                            ("8111000010", "404142434445464748494a4b4c4d4e4f9000"),
                            ("8111010000", "6f02"), ("8111020000", "6f02"),
                            ("811b000008", "00010203040506079000"),
                            ("811b010000", "6f02"), ("811b020000", "6f02")])
        check_applet_trace("aes-key.apdus")

    if args.order == "controlled-bcd":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("811d000002", "ab549000"),
                            ("81250301010003", "0007999000"), ("81220002020100", "6984")])
        check_applet_trace("bcd.apdus")
        print("Verified BCDUtil, ParityBit, BigNumber persistence and SensitiveResult assertions through PC/SC")

    if args.order == "controlled-multi":
        check_applet_trace("multi.apdus")
        print("Verified MultiSelectable callbacks, channel inheritance and package transient memory through PC/SC")

    if args.order == "controlled-adf-aid":
        usim = "A0000000871002FF49FF0589"
        sequence = [("01A4040C07F0564553540101", "9000")]
        if args.phase == "install":
            sequence.append(("8147000C0C" + usim, "9000"))
        else:
            sequence.append(("8145000001", "089000"))
        sequence.extend([("814900000C", usim + "9000"), ("81480000", "9000"),
                         ("81446F07", "9000"), ("81443F00", "6F04"), ("8145000001", "089000")])
        check_sequence(sequence)

    if args.order == "controlled-structure-file-view":
        check_record_widths(args.phase)
        if args.phase == "install":
            check_trace(TOOLS.parent / "fixtures/tca/delete-df-by-fid.apdus", "T=1")
            check_trace(TOOLS.parent / "fixtures/tca/create-fid-neighbours.apdus", "T=1")
            check_trace(TOOLS.parent / "fixtures/tca/factory-fid-neighbours.apdus", "T=1")
        else:
            check_trace(TOOLS.parent / "fixtures/tca/delete-df-by-fid-reopen.apdus", "T=0")
            check_trace(TOOLS.parent / "fixtures/tca/create-fid-neighbours-reopen.apdus", "T=0")
            check_trace(TOOLS.parent / "fixtures/tca/factory-fid-neighbours-reopen.apdus", "T=0")
        def create(fid, transaction=0):
            fcp = f"820241218302{fid:04X}8A01058B032F3801800200048800A509C2025AA5DF810101DB"
            return f"814200{transaction:02X}{len(fcp) // 2:02X}" + fcp
        select = ("01A4040C07F0564553540101", "9000")
        parent = ("00A4000C027F78", "9000")
        peer = ("01A4040C07F0564553540102", "9000")
        child = ("00A4000C024F71", "9000")
        remove = "81430000024F71"
        if args.phase == "install":
            check_sequence([
                select, ("81400000", "9000"), ("81417F79", "9000"), (create(0x4f71, 2), "6F03"),
                ("81417F78", "9000"), parent, (create(0x4f71, 1), "9000"),
                (child[0], "6A82"), (create(0x4f71), "9000"), child, ("00B0000004", "5AA55AA59000"),
                ("00D6000101B7", "9000"), ("81430001024F71", "9000"),
                ("00B0000004", "5AB75AA59000"), (create(0x4f72), "9000"),
                ("81430000024F72", "9000"), ("81414F71", "9000"),
                peer, ("81400000", "9000"), ("81417F78", "9000"), ("81414F71", "9000"),
                ("8144000404", "5AB75AA59000"),
                select, ("8147000007F0564553540102", "9000"), ("8147010007F0564553540102", "9000"),
                peer, ("8148000002", "00009000"), ("8144000404", "5AB75AA59000"),
            ])
        else:
            check_sequence([
                select, ("8144000404", "5AB75AA59000"), parent, ("00A4000C024F72", "6A82"),
                child, ("00B0000004", "5AB75AA59000"), (remove, "9000"), ("00B0000004", "6986"),
                (child[0], "6A82"), (create(0x4f71), "9000"), ("00B0000004", "6986"),
                child, ("00B0000004", "5AA55AA59000"),
                peer, ("8144000404", "6F01"),
            ])

        ber_create = "8202792183024F738A01058B032F3804800200808800A5068601FF840101"
        ber_select = "00A4080C047F784F73"
        if args.phase == "install":
            check_sequence([
                ("00A4080C027F78", "9000"),
                (f"00E00000{len(ber_create) // 2 + 2:02X}62{len(ber_create) // 2:02X}{ber_create}", "9000"),
                ("80D400000E620C83024F73800104A50386010C", "9000"),
                ("80DB0080058006010203", "63F1"), ("80DB000003040506", "9000"),
                ("80DB008003810201", "63F1"),
            ])
        else:
            check_sequence([
                (ber_select, "9000"), ("80CB0080015C00", "5C01809000"),
                ("80CB0080018000", "80060102030405069000"),
                ("80D401000B620983024F73A503860107", "6985"),
                ("80D400000B620983024F73A503860107", "9000"),
                ("80CB0080015C00", "5C009000"),
            ])

    if args.order == "controlled-admin-file-view":
        usim = "A0000000871002FF49FF0589"
        sequence = [("01A4040C07F0564553540101", "9000")]
        # The first APDUs after reopening use the applet's persisted ADF context
        # and the resized file overlays before a new administrative operation.
        if args.phase == "reopen":
            sequence.extend([("8144000101", "089000"), ("00A4000C022F31", "9000"),
                             ("00B000000B", "0001020304050607AABBAA9000"),
                             ("00A4000C022F33", "9000"), ("00B2030404", "AABBCCCC9000")])
        sequence.extend([
            ("81400000", "9000"),
            ("814800000783022F31800108", "9000"),
            ("814800000D83022F3180010BA504C202AABB", "9000"),
            ("814800010783022F31800103", "9000"),
            ("8144000B0B", "0001020304050607AABBAA9000"),
            ("814800020783022FE2800103", "6F03"),
            ("8147000001", "009000"),
            ("814800000783022F33800108", "9000"),
            ("814800000E83022F33800110A505C103AABBCC", "9000"),
            # The ordinary FileView holds record four while a separate instance resizes the EF.
            ("01A4040C07F0564553540102", "9000"), ("81492F33", "9000"),
            ("814A000301", "AA9000"), ("01A4040C07F0564553540101", "9000"),
            ("814800010783022F33800108", "9000"),
            ("01A4040C07F0564553540102", "9000"), ("814A000401", "AA9000"),
            ("01A4040C07F0564553540101", "9000"), ("814800000783022F33800108", "9000"),
            ("814800000E83022F33800110A505C103AABBCC", "9000"),
            ("01A4040C07F0564553540102", "9000"), ("814A000401", "6F09"),
            ("814A000201", "009000"), ("01A4040C07F0564553540101", "9000"),
            ("00A4000C022F33", "9000"), ("00B2000304", "AABBCCCC9000"),
            ("814800010783022F33800108", "9000"), ("00B2000404", "AABBCCCC9000"),
            ("814800000783022F33800108", "9000"),
            ("814800000E83022F33800110A505C103AABBCC", "9000"),
            ("00B2000404", "6A83"), ("00B2040404", "AABBCCCC9000"),
            ("00A4000C022F32", "9000"), ("814800020783022F32800103", "6D03"),
            ("00A4000C022FE2", "9000"), ("814800020783022F32800103", "9000"),
        ])
        sequence.extend([
            ("8146000001", "6985"), ("81400000", "9000"),
            ("81432FE2", "9000"), ("8144000101", "989000"),
            ("814100000C" + usim, "9000"), ("81436F07", "9000"),
            ("8144000101", "089000"), ("81433F00", "6F04"),
            ("814200000C" + usim, "9000"), ("81436F07", "9000"),
            ("01A4040C07F0564553540102", "9000"),
            ("81400000", "6985"), ("8146000001", "989000"),
            ("01A4040C07F0564553540103", "9000"),
            ("81400000", "9000"), ("81432FE2", "6F03"),
        ])
        if args.phase == "install":
            check_sequence([
                ("01A4040C07F0564553540101", "9000"), ("81400000", "9000"),
                ("00A4000C022F34", "9000"), ("80CB0080018000", "80030102039000"),
                ("814800010983022F34A503860104", "9000"), ("80CB0080018000", "80030102039000"),
                ("814800000983022F34A503860104", "9000"), ("80CB0080018000", "6A88"),
            ])
        else:
            check_sequence([("00A4000C022F34", "9000"), ("80CB0080015C00", "5C009000")])
        check_sequence(sequence)
        if args.phase == "reopen":
            check_sequence([
                ("01A4040C07F0564553540101", "9000"), ("81400000", "9000"), ("81432F32", "9000"),
                ("01A4040C07F0564553540102", "9000"), ("81492F32", "6F0E"),
                ("01A4040C07F0564553540101", "9000"), ("8144000101", "009000"), ("81433F00", "9000"),
                ("01A4040C07F0564553540102", "9000"), ("81492F32", "9000"),
            ])

    if args.order == "controlled-adf-view":
        usim = "A0000000871002FF49FF0589"
        isim = "A0000000871004FF49FF0589"
        sequence = [("01A4040C07F0564553540101", "9000")]
        if args.phase == "reopen":
            sequence.append(("8145000001", "089000"))
        sequence.extend([("8140000C0C" + isim, "6985"), ("81410000", "6985"),
                         ("81420000", "6E10"), ("81430000", "6E10"),
                         ("8140000C0C" + usim, "9000"), ("81447FFF", "9000"),
                         ("81446F07", "9000"), ("81443F00", "6F04"), ("81442FE2", "6F04"),
                         ("8145000001", "089000"), ("01A4040C07F0564553540102", "9000"),
                         ("8140000C0C" + usim, "6985")])
        check_sequence(sequence)

    if args.order == "controlled-gfm-admin-create":
        trace = "gfm-admin-create" if args.phase == "install" else "gfm-admin-create-reopen"
        check_trace(TOOLS.parent / f"fixtures/tca/{trace}.apdus", "T=1" if args.phase == "install" else "T=0")

    if args.order == "controlled-applet-adf-delete":
        check_applet_adf_delete(args.phase)

    if args.order == "controlled-adf-lifecycle":
        check_adf_lifecycle(args.phase)

    if args.order == "controlled-file-termination":
        check_file_termination(args.phase)

    if args.order in ("controlled-adf-view", "controlled-adf-aid"):
        adf_select = "00A404040C" + usim + "00"
        terminal_adf, terminal_ef, selected, app_adf, app_ef, status = exchange_sequence([
            adf_select, "00A40004026F0700", "01A4040C07F0564553540101",
            "814A7FFF00", "814A6F0700", "814B000000",
        ])
        ok = bytes.fromhex("9000")
        require(selected == ok and terminal_adf.startswith(b"\x62") and terminal_adf.endswith(ok)
                and bytes.fromhex("840C" + usim) in terminal_adf and terminal_ef.startswith(b"\x62")
                and terminal_ef.endswith(ok) and terminal_adf == app_adf == status and terminal_ef == app_ef,
                "named ADF FCP mismatch")
        check_sequence([
            ("01A4040C07F0564553540101", "9000"), ("81444F70", "9000"), ("8145000001", "089000"),
            ("81444F71", "6F04"), ("8145000001", "089000"), ("81446F07", "9000"),
        ])
        print(f"Verified named ADF link and rejection of a link into MF during {args.phase}")

    if args.order == "controlled-file-view":
        iccid = "".join(args.iccid[i:i+2][::-1] for i in range(0, len(args.iccid), 2))
        select_view = ("01A4040C07F0564553540101", "9000")
        read = ("8140000A0A", iccid + "9000")
        sequence = [select_view]
        if args.phase == "install":
            sequence += [("8140000A0A", "6F01"), ("81412FE2", "9000")]
        sequence += [read, ("8146000002", "55669000"), ("8140010A0A", "6F07"),
                     ("01A4040C07F0564553540102", "9000"), ("8140000A0A", "6982"),
                     select_view, read]
        # TS.48 EF.DIR starts with the application template 61 14.
        sequence += [("81412F00", "9000"), ("8147000402", "6F09"),
                     ("8147010402", "61149000"), ("8147000402", "6F09"),
                     ("8147000202", "61149000"), ("8147000402", "61149000"),
                     ("8148010405000001611401", "019000"),
                     ("81480106040C61011401", "019000"),
                     ("8148010405000000611400", "9000"),
                     ("8147000402", "61149000"), ("81412FE2", "9000")]
        check_sequence(sequence)
        mf, ef, selected, app_ef, app_mf, prefix, invalid, aborted, null, still_selected, installed_mf = exchange_sequence([
            "00A40004023F0000", "00A40004022FE200", select_view[0], "814A2FE200",
            "814B007800", "814B000101", "814C3F00", "814E2F00", "814F3F00", read[0], "814D000000",
        ])
        ok = bytes.fromhex("9000")
        require(selected == invalid == aborted == null == ok and mf.startswith(b"\x62") and ef.startswith(b"\x62")
                and mf.endswith(ok) and ef.endswith(ok) and app_ef == ef and installed_mf == app_mf == mf
                and prefix == b"\x62" + ok and still_selected == bytes.fromhex(read[1]),
                "FileView FCP, truncation, or selection after invalid output range")

        # The disposable transparent EF is shared by a terminal on channel 0
        # and the applet on channel 1. Check the previous phase before writing.
        initial = "0001020304050607" if args.phase == "install" else "00A1B2C3D4050607"
        read_scratch = "00B0000008"
        check_sequence([
            ("00A4000C023F00", "9000"), ("00A4000C022F31", "9000"), (read_scratch, initial + "9000"),
            select_view, ("81412F31", "9000"), ("8150010002A1B2", "9000"),
            ("8150010103778899", "9000"),
            (read_scratch, "00A1B2" + initial[6:] + "9000"),
            ("8150030202C3D4", "9000"), (read_scratch, "00A1B2C3D40506079000"),
            ("81500700025566", "6F07"), (read_scratch, "00A1B2C3D40506079000"),
            ("00D60007015A", "9000"), ("8140070101", "5A9000"), ("00D600070107", "9000"),
            ("81412FE2", "9000"), ("8150000001AA", "6F03"), read,
        ])
        print(f"Verified FileView binary writes, rollback, cross-channel readback and permissions during {args.phase}")

        alias = [select_view, ("00A4000C023F00", "9000"), ("00A4000C022F31", "9000"),
                 ("81412F35", "9000")]
        if args.phase == "reopen":
            alias += [("8140000808", "6F06"), ("81540002", "9000")]
        alias += [("8140000808", "00A1B2C3D40506079000"), ("8150070001CC", "6F03"),
                  ("81412F36", "9000"), ("8150070101CC", "9000"), (read_scratch, "00A1B2C3D40506079000"),
                  ("8150070201CC", "9000"), (read_scratch, "00A1B2C3D40506CC9000"),
                  ("81412F35", "9000"), ("8140070101", "CC9000"), ("00D600070107", "9000"),
                  ("81530001", "9000"), ("8140070101", "079000"),
                  ("81530002", "9000"), ("8140070101", "6F06"),
                  (read_scratch, "00A1B2C3D40506079000"), ("81412FE2", "9000")]
        check_sequence(alias)
        src, linked, _, app_linked, _ = exchange_sequence([
            "00A40004022F3100", "00A40004022F3500", select_view[0], "814A2F3500", "81412FE2"])
        require(linked[-2:] == bytes.fromhex("6283") and app_linked[-2:] == ok
                and linked[:-2] == app_linked[:-2] and linked[:-2] != src[:-2] and bytes.fromhex("83022F35") in linked
                and bytes.fromhex("8B032F3002") in linked and bytes.fromhex("8A0104") in linked,
                "linked EF FCP, ARR and lifecycle")
        print(f"Verified shared EF contents, alias permissions, lifecycle and rollback during {args.phase}")

        check_sequence([
            select_view, ("00A4000C023F00", "9000"), ("00A4000C027F70", "9000"),
            ("00A4000C024F01", "9000"), ("81417F71", "9000"), ("81414F01", "9000"),
            ("8140000202", "44469000"), ("815001010199", "9000"), ("00B0000002", "44469000"),
            ("815001020199", "9000"), ("00B0000002", "44999000"),
            ("00D600010146", "9000"), ("8140000202", "44469000"), ("81413F00", "9000"),
            ("81412FE2", "9000"), read,
        ])
        # Compare applet writes to READ RECORD on a separately selected terminal channel.
        linear = [select_view, ("00A4000C023F00", "9000"), ("00A4000C022F32", "9000"),
                  ("81412F32", "9000")]
        if args.phase == "install":
            linear += [
                ("00B2020404", "202122239000"), ("8147000402", "6F09"),
                ("81510204040001AABB", "9000"), ("8147000402", "6F09"),
                ("8151000203010155", "9000"), ("8147000402", "6F09"),
                ("00B2010404", "101112139000"),
                ("81510002030203FE", "9000"), ("8147000402", "10119000"),
                ("81510002040003EEEE", "6F08"), ("8147000402", "10119000"),
            ]
        linear += [("00B2010404", "101112FE9000"), ("00B2020404", "20AABB239000"),
                   ("00B2030404", "303132339000"),
                   ("00DC03040430BEEF33", "9000"), ("8147031402", "BEEF9000"),
                   ("00DC03040430313233", "9000")]
        check_sequence(linear)

        cyclic = [select_view, ("00A4000C023F00", "9000"), ("00A4000C022F33", "9000"),
                  ("81412F33", "9000")]
        if args.phase == "install":
            cyclic += [
                ("8147000202", "10119000"), ("8147000202", "20219000"),
                ("81510104030000EE", "6F02"), ("81510002030000EE", "6F02"),
                ("81510003040003EEEE", "6F08"), ("8147000402", "20219000"),
                ("81510003040101ABCD", "9000"), ("8147000402", "20219000"),
                ("00B2010404", "101112139000"), ("00B2030404", "303132339000"),
                ("81510003040201ABCD", "9000"), ("8147000402", "30AB9000"),
            ]
        cyclic += [("00B2010404", "30ABCD339000"), ("00B2020404", "101112139000"),
                   ("00B2030404", "202122239000"), ("81412FE2", "9000"), read]
        check_sequence(cyclic)
        print(f"Verified FileView partial linear and cyclic record updates and transaction rollback during {args.phase}")

        counter = [select_view, ("00A4000C023F00", "9000"),
                   ("00A4000C022F34", "9000" if args.phase == "install" else "6283"),
                   ("81412F34", "9000")]
        if args.phase == "install":
            counter += [
                # Invalid output range and a 128-byte increment must preserve the counter.
                ("81560000", "9000"), ("8152002081" + "00" * 129, "6F02"),
                ("00B2010404", "101112139000"), ("8147000402", "6F09"),
                # Aborting restores the physical record order and an undefined applet pointer.
                ("815200200201ED", "9000"), ("8147000402", "6F09"),
                ("00B2010404", "101112139000"), ("00B2030404", "303132339000"),
                # Low-byte carry, nonzero output offset and overflow with no state change.
                ("815200200202ED04", "101113009000"), ("8147002402", "13009000"),
                ("8147000202", "10119000"),
                ("815200200500FFFFFFFF04", "6F0C"), ("8147002402", "12139000"),
                ("00B2010404", "101113009000"), ("00B2030404", "202122239000"),
                # Zero-length increment copies the latest record, independent of the pointer.
                ("81520020010004", "101113009000"), ("8147002402", "13009000"),
                ("00B2030404", "101112139000"),
                ("80320000010205", "10111302029000"),
            ]
        else:
            # The install phase left this EF deactivated. Recover it via the applet.
            counter += [("00B2010404", "6984"), ("81540000", "9000")]
        counter += [("00B2010404", "101113029000"), ("00B2020404", "101113009000"),
                    ("00B2030404", "101113009000")]
        if args.phase == "install":
            counter += [("81530002", "9000"), ("00B2010404", "6984")]
        check_sequence(counter)

        # Both endpoints retain their own EF selection while sharing its life cycle.
        check_sequence([
            select_view, ("00A4000C023F00", "9000"), ("00A4000C022F31", "9000"),
            ("81412F31", "9000"), ("81530001", "9000"), (read_scratch, "00A1B2C3D40506079000"),
            ("81530002", "9000"), ("81530000", "9000"), (read_scratch, "6984"),
            ("8140000808", "6F06"), ("81540001", "9000"), (read_scratch, "6984"),
            ("81540002", "9000"), ("81540000", "9000"), (read_scratch, "00A1B2C3D40506079000"),
            ("81412FE2", "9000"), ("81530000", "6F03"), read,
        ])
        print(f"Verified FileView INCREASE, activation, deactivation and transaction rollback during {args.phase}")

    if args.order == "controlled-priority":
        sequence = [("01A4040C07F0564553540101", "9000")]
        if args.phase == "reopen":
            sequence.append(("8140000002", "02139000"))
        sequence.extend([("81410000", "9000"), ("8010000001FF", "9000"), ("8140000002", "02139000")])
        check_sequence(sequence)

    if args.order == "controlled-atr-event":
        select = "01A4040C07F0564553540101"
        if args.phase == "install":
            check_sequence([(select, "9000"), ("81417B00", "9000"), ("81440000", "9000")])
        # The first command of the Linux device is TERMINAL CAPABILITY. Issue
        # a warm reset in this same PC/SC connection, then deliver event 1.
        commands = [select, "8140000006", "81419300", "reset", select, "8010000001FF", "8140000006", "81417B00"]
        output = client(["scriptor", "-p", "T=1"], stdin="\n".join(commands) + "\n")
        require("< OK:" in output, "PC/SC warm reset failed")
        replies = [bytes.fromhex(raw) for raw in re.findall(r"^< ([A-Fa-f0-9\s]+?):", output, re.MULTILINE)]
        require(len(replies) == 7 and replies[0] == bytes.fromhex("9000")
                and replies[1][3:] == bytes.fromhex("7B01019000")
                and replies[2:5] == [bytes.fromhex("9000")] * 3
                and replies[5] == bytes.fromhex("7F01029301019000") and replies[6] == bytes.fromhex("9000"),
                f"unexpected ATR event history or marker: {replies}")

    if args.order == "controlled-receiver":
        # The only reference to this helper is the CAT runtime's cached receiver.
        prior = "000000" if args.phase == "install" else "010001"
        after = "010001" if args.phase == "install" else "010002"
        check_sequence([("01A4040C07F0564553540101", "9000"), ("8140000003", prior + "9000"),
                        ("8010000001FF", "9000"), ("8140000003", after + "9000")])

    if args.order == "controlled-activity-events":
        check_applet_trace("activity-events.apdus" if args.phase == "install" else "activity-events-reopen.apdus")
        if args.phase == "reopen":
            check_applet_trace("ecat-events.apdus")

    if args.order == "controlled-file-event":
        check_applet_trace("file-event.apdus" if args.phase == "install" else "file-event-reopen.apdus")

    if args.order == "controlled-call-event":
        check_applet_trace("call-event.apdus" if args.phase == "install" else "call-event-reopen.apdus")

    if args.order == "controlled-csim-control":
        if args.phase == "install":
            check_applet_trace("csim-control.apdus")
        else:
            check_applet_trace("csim-control-reopen.apdus", protocol="T=0")

    if args.order == "controlled-service":
        check_applet_trace("service.apdus" if args.phase == "install" else "service-reopen.apdus")

    if args.order == "controlled-bip":
        check_applet_trace("bip.apdus" if args.phase == "install" else "bip-reopen.apdus")

    if args.order == "controlled-timer":
        if args.phase == "install":
            files = ("timer.apdus", "ecat-timer-start.apdus", "ecat-timer-expire.apdus")
            check_sequence([step for name in files for step in
                            trace_steps(TOOLS.parent / "fixtures/javacard" / name)], "T=1")
        else:
            check_applet_trace("timer-reopen.apdus")

    if args.order == "controlled-envelope":
        if args.phase == "install":
            check_applet_trace("envelope.apdus")
        else:
            check_applet_trace("envelope-reopen.apdus", protocol="T=0")

    if args.order == "controlled-geographical-location":
        check_geographical_location(args.phase == "install")

    if args.order == "controlled-available":
        check_applet_trace("available.apdus" if args.phase == "install" else "available-reopen.apdus")

    if args.order in ("controlled-proactive", "controlled-sim-proactive"):
        check_applet_trace("proactive.apdus" if args.phase == "install" else "proactive-reopen.apdus",
                           "T=1" if args.phase == "install" or args.order == "controlled-proactive" else "T=0")

    if args.order == "controlled-menu":
        check_applet_trace("menu.apdus" if args.phase == "install" else "menu-reopen.apdus")

    if args.order == "controlled-polling":
        check_applet_trace("polling.apdus" if args.phase == "install" else "polling-reopen.apdus")

    if args.order == "controlled-registry":
        if args.phase == "install":
            check_applet_trace("registry.apdus")
        else:
            check_sequence([("01A4040C07F0564553540101", "9000"),
                            ("8140000005", "02010112339000"), ("801000000234AB", "9000"),
                            ("8140000005", "030101AB349000")])

    if args.order == "controlled-handler":
        check_applet_trace("handler.apdus" if args.phase == "install" else "handler-reopen.apdus")

    if args.order == "controlled-sim-sms-download":
        envelope = "a0c2000017d115820283818b0f000291217ff66221910000000001"
        check_sequence([
            ("a01000000103", "9000"),
            (envelope + "00", "6f00"),
            ("a01000000113", "9000"),
            (envelope + "00", "9e03"),
            ("a0c0000003", "0501009000"),
            (envelope + "0000", "0501009e03"),
            (envelope + "4300", "0501439000"),
        ], "T=0", reset=True)
        print("Verified GSM SMS download acknowledgement and error over T=0")

    if args.order == "controlled-native-sim":
        check_native_sim(args.phase == "install")

    if args.order == "controlled-sim-file-view":
        select = "01a4040c07f0564553540101"
        if args.phase == "install":
            writes = [
                ("81402f31", "9000"), ("8148abcd", "9000"),
                ("8141000002", "abcd9000"), ("814b0000", "9000"),
                ("8141000002", "6f06"),
                ("81402f32", "9000"), ("8149cdef", "9000"),
                ("814d000002", "cdef9000"),
                ("81402f37", "9000"), ("8143000002", "00009000"),
                ("814a000003", "0001009000"),
            ]
        else:
            writes = [
                ("81402f31", "9000"), ("8141000002", "6f06"),
                ("814c0000", "9000"), ("8141000002", "abcd9000"),
                ("81402f32", "9000"), ("814d000002", "cdef9000"),
                ("81402f37", "9000"), ("8143000002", "00019000"),
                ("814a000003", "0001019000"),
            ]
        check_sequence([
            (select, "9000"),
            ("8141000002", "6f01"),
            ("81470000", "6f08"),
            ("81442fe207", "0000000a2fe2049000"),
            ("8145000003", "3f00019000"),
            ("8144ffff07", "6f04"),
            ("8141000002", "98009000"),
            ("81402f00", "9000"),
            ("8142000001", "019000"),
            ("8143000002", "61149000"),
            ("801000000101", "9000"),
            ("8146000001", "019000"),
            ("801000000101", "9000"),
            ("8146000001", "019000"),
            ("8142030001", "6f0b"),
            ("8143000002", "61149000"),
            *writes,
            ("01a4040c07f0564553540102", "9000"),
            ("81402fe2", "6f03"),
            (select, "9000"),
            ("8141000002", "6f01"),
        ], "T=1" if args.phase == "install" else "T=0")
        print(f"Verified SIMView binary and record updates, INCREASE, invalidation, rehabilitation, SEEK and per-instance grants during {args.phase}")

    if args.order == "controlled-sim-selection":
        base = 0 if args.phase == "install" else 3
        protocol = "T=1" if args.phase == "install" else "T=0"
        select = "00A4040C0CA00000000900010001890101"
        read = "A040000002"
        sequence = [
            # The first command after PC/SC reset starts a GSM session.
            ("A01000000101", "9000"),
            (read, f"{base+1:02x}{base+1:02x}9000"),
            (select, "9000"),
            # UICC TERMINAL PROFILE is addressed to the CAT runtime.
            ("801000000101", "9000"),
            (read, f"{base+2:02x}{base+1:02x}9000"),
            (read, f"{base+2:02x}{base+1:02x}9000"),
            (select, "9000"),
            # GSM TERMINAL PROFILE triggers first-command before profile download.
            ("A01000000101", "9000"),
            (read, f"{base+3:02x}{base+3:02x}9000"),
        ]
        if protocol == "T=0":
            count = f"{base+3:02x}"
            sequence.extend([
                ("A04000000100", "9f02"),
                ("A0C0000001", f"{count}9000"),
                ("A0C0000001", "6f00"),
                ("A0400000010002", f"{count}{count}9000"),
                ("A040000000", f"{count}{count}9000"),
                ("A040000001", f"{count}9000"),
                ("A040000003", "6700"),
            ])
        check_sequence(sequence, protocol, reset=True)
        print(f"Verified GSM selection event and TERMINAL PROFILE event order over {protocol}")

    if args.order == "controlled-sim-envelope":
        protocol = "T=1" if args.phase == "install" else "T=0"
        check_sequence([*trace_steps(TOOLS.parent / "fixtures/javacard/sim-envelope.apdus"),
                        ("8140000001", "029000" if args.phase == "install" else "049000")], protocol)

    if args.order == "controlled-sim-terminal-profile":
        check_applet_trace("sim-terminal-profile.apdus", "T=1" if args.phase == "install" else "T=0")

    if args.order == "controlled-terminal-profile":
        check_sequence([
            ("80AA000005A903830100", "9000"),
            ("00A4040C10A0000005591010FFFFFFFF8900000100", "9000"),
            ("80E2910003BF3C0000", "6985"),
            ("80E2910003BF2E0000", "6985"),
            ("80E2910006BF3E035C015A00", "6985"),
            ("80AA000005A903830107", "9000"),
            ("80E2910006BF3E035C015A00", "BF3E125A10" + EID + "9000"),
        ])
        check_applet_trace("terminal-profile.apdus")

    if args.order == "controlled-profile-dap":
        check_sequence([("01A4040C07F0564553540102", "9000"), ("8145000001", "099000")])
        print(f"Verified packaged applet with DAP fields and a configured MNO key during {args.phase}")

    if args.order == "controlled-uicc-system":
        check_applet_trace("uicc-system.apdus")

    if args.order == "controlled-global-arrays":
        check_applet_trace("global-arrays.apdus")

    if args.order == "controlled-gp-delegated":
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--delegated", args.phase]), end="")
        if args.phase == "reopen":
            check_ota_rfm("delegated-delete")

    if args.order == "controlled-domain-responses":
        for protocol in ("T=0", "T=1"):
            print(client([sys.executable, TOOLS / "check-security-domain.py", "--responses", protocol]), end="")

    if args.order.startswith("controlled-domain-s16-"):
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--s16", "--key-bits",
                      args.order.rsplit("-", 1)[1], "--replace-keys", args.phase]), end="")

    if args.order == "controlled-initial-ssd-keys":
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--initial-keys", args.phase]), end="")

    if args.order == "controlled-domain-key-move":
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--move-keys", args.phase]), end="")

    if args.order in ("controlled-rfm-transfer", "controlled-rfm-ram-transfer"):
        check_ota_rfm(args.order.removeprefix("controlled-") + "-" + args.phase)

    if args.order == "controlled-issuer-transfer":
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--issuer-transfer", args.phase]), end="")

    if args.order in ("controlled-extradition", "controlled-registry-extradition"):
        options = ["--registry-update"] if args.order == "controlled-registry-extradition" else []
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--extradition", args.phase, *options]), end="")
    if args.order.startswith("controlled-delegated-"):
        scheme = args.order.rsplit("-", 1)[1]
        options = ["--delegated-signature", scheme, args.phase]
        if scheme in ("rsa1024", "rsa2048", "p256"):
            keys = args.signing_identity.parent if args.signing_identity else Path.cwd()
            options += ["--dap-signing-key", keys / f"dap-{scheme}.pem"]
        print(client([sys.executable, TOOLS / "check-security-domain.py", *options]), end="")

    if args.order == "controlled-cross-load":
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--cross-load", args.phase]), end="")

    if args.order in ("controlled-combined-install", "controlled-combined-delegated"):
        print(client([sys.executable, TOOLS / "check-security-domain.py", "--combined",
                      args.order.rsplit("-", 1)[1], args.phase]), end="")

    if args.order.startswith("controlled-load-dap-") or args.order in ("controlled-domain", "controlled-domain-rsa-info", "controlled-domain-192", "controlled-domain-256", "controlled-domain-owner", "controlled-domain-app",
                      "controlled-domain-lock", "controlled-domain-lifecycle", "controlled-domain-load", "controlled-domain-toolkit", "controlled-domain-file-view",
                      "controlled-dap-aes", "controlled-dap-tdes",
                      "controlled-ciphered-load-aes", "controlled-ciphered-load-tdes"):
        options = ["--owner", "--metadata-phase", args.phase] if args.order == "controlled-domain-owner" else []
        if args.order in ("controlled-domain", "controlled-domain-192", "controlled-domain-256"):
            options = ["--replace-keys", args.phase]
            if args.order != "controlled-domain":
                options.extend(["--key-bits", args.order.rsplit("-", 1)[1]])
        if args.order == "controlled-domain-app":
            options = ["--associated-app", args.phase]
        if args.order == "controlled-domain-rsa-info":
            options = ["--rsa-info"]
        if args.order.startswith("controlled-ciphered-load-"):
            options = ["--dynamic", args.phase, "--load-dap", args.order.rsplit("-", 1)[1], "--ciphered-load"]
        if args.order.startswith("controlled-load-dap-"):
            options = ["--dynamic", args.phase, "--load-dap", args.order.rsplit("-", 1)[1]]
            scheme = args.order.rsplit("-", 1)[1]
            if scheme in CURVES or scheme in ("rsa1024", "rsa2048"):
                options.extend(["--dap-signing-key", (args.signing_identity.parent if args.signing_identity else Path.cwd()) / f"dap-{scheme}.pem"])
        if args.order.startswith("controlled-dap-"):
            options = ["--dynamic", args.phase, "--dap", args.order.rsplit("-", 1)[1]]
        if args.order == "controlled-domain-lock":
            options = ["--lock-phase", args.phase]
        if args.order == "controlled-domain-lifecycle":
            options = ["--dynamic", args.phase, "--personalize"]
        if args.order == "controlled-domain-load":
            options = ["--dynamic", args.phase]
        if args.order == "controlled-domain-file-view":
            options = ["--dynamic", args.phase, "--dynamic-applet", "file-view"]
        if args.order == "controlled-domain-toolkit":
            options = ["--dynamic", args.phase, "--dynamic-applet", "terminal-profile"]
        print(client([sys.executable, TOOLS / "check-security-domain.py", *options]), end="")

    if args.order in ("controlled-suci-a", "controlled-suci-b"):
        check_suci_ecies(1 if args.order == "controlled-suci-a" else 2, read_suci(), bytes.fromhex("1032540636"),
                         27, bytes.fromhex("00F110F0FF"))

    if args.order == "controlled-suci-nai":
        nai_aid = "A000000087100BFF49FF0589"
        check_sequence([(f"00A4040C0C{nai_aid}", "9000"), ("00A4000C026F07", "6A82"),
                        ("00A4000C026FAD", "9000"), ("00B0000301", "009000")])
        if args.phase == "install":
            commands = [(f"00A4040C0C{nai_aid}", "9000"), ("0020000A083535353535353535", "9000"),
                        ("00A4000C025FC0", "9000"), ("00A4000C024F09", "9000")]
            for tag, user, realm, fmt, nai_type in [
                    (0x81, "QzQ5NUZBMzM4RTVCQzc4RA==", "5gc.mnc012.mcc345.3gppnetwork.org", 0x31, 2),
                    (0x82, "00-00-5E-00-53-00", "operator.com", 0x21, 3),
                    (0x80, "usér17", "example.com", 0x11, 1)]:
                address = f"{user}@{realm}".encode()
                field = (bytes([tag, len(address)]) + address).ljust(96, bytes([255]))
                commands.append(("00D6000060" + field.hex(), "9000"))
                if tag != 0x80:
                    out = bytes([fmt]) + f"type{nai_type}.rid0.schid0.userid{user}@{realm}".encode()
                    commands.append(("8078000100", (bytes([0xa1, len(out)]) + out).hex() + "9000"))
            check_sequence(commands)
        check_suci_ecies(1, read_suci(aid=nai_aid), "usér17".encode(), 27)

    if args.order == "controlled-prose-upload":
        print(client([sys.executable, TOOLS / "check-prose.py", args.phase]), end="")

    if args.order in ("controlled-gba", "controlled-gba-applet", "controlled-gba-suspend"):
        check_gba(args.phase, applet=args.order == "controlled-gba-applet")

    if args.order == "controlled-suci-registry":
        app = ("00A4040C07F0564553E10101", "9000")
        other = ("00A4040C07F0564553E10102", "9000")
        usim = ("00A4040C0CA0000000871002FF49FF0589", "9000")
        nai = b"\x01type0.rid0.schid0.userid12@5gc-nswo.mnc001.mcc001.3gppnetwork.org"
        nswo = ("8078000200", (bytes([0xa1, len(nai)]) + nai).hex() + "9000")
        registered = ("8078000100", "A1090100F110F0FF0000219000")
        native = ("8078000100", "A10D0100F110F0FF000010325406369000")
        if args.phase == "install":
            check_sequence([usim, native, app, ("80400000", "9000"), other,
                            ("80400000", "6a02"), ("80410000", "6a03"), usim, registered, nswo])
        else:
            check_sequence([usim, registered, nswo, app, ("80420100", "9000"), usim,
                            ("8078000100", "6f00"), app, ("80410000", "9000"), usim, native])

    if args.order == "controlled-suci":
        check_sequence([("00A4040C0CA0000000871002FF49FF0589", "9000"),
                        ("8078000100", "A10D0100F110F0FF000010325406369000"),
                        ("8078000200", "6985")])

    if args.order == "controlled-random":
        if args.phase == "install":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("81420000", "9000")])
        check_applet_trace("random.apdus")
        select, first, second = exchange_sequence(["01A4040C07F0564553540101", "8144000011", "8144000011"])
        require(select == bytes.fromhex("9000"), "random applet select failed")
        require(all(len(r) == 19 and r[0] == 17 and r[-2:] == bytes.fromhex("9000")
                    for r in (first, second)), "invalid nextBytes result or offset")
        require(first != second, "platform returned duplicate 128-bit samples")

    if args.order == "controlled-interface":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("8140000002", "00069000"),
                            ("81440000", "9000"), ("8140000002", "ffff9000"),
                            ("8140010002", "00009000")])
        check_applet_trace("interface.apdus")
        previous = "0005" if args.phase == "reopen" else "0000"
        updated = "000a" if args.phase == "reopen" else "0005"
        check_sequence([("01A4040C07F0564553610101", "9000"),
                        ("81410000", "9000"),
                        ("8142000007F0564553540101", "9000"),
                        ("8142000005F099999999", "9000"), ("81430000", "9000"),
                        ("8140000002", previous + "9000"), ("8140050002", updated + "9000")])
        # The server belongs to the same CAP and owns a separate persistent counter.
        peer_previous, peer_updated = ("000c", "0018") if args.phase == "reopen" else ("0000", "000c")
        check_sequence([("01A4040C07F0564553610102", "9000"), ("8140000002", peer_previous + "9000"),
                        ("01A4040C07F0564553610101", "9000"),
                        ("81440C0007F056455361010202", peer_updated + "9000"),
                        ("81440C0107F056455361010202", peer_updated + "9000"),
                        ("01A4040C07F0564553610102", "9000"), ("8140000002", peer_updated + "9000")])

    if args.order == "controlled-interface-child":
        check_applet_trace("interface-child.apdus")

    if args.order == "controlled-derived-applet":
        initial, updated = ("0123", "0128") if args.phase == "install" else ("0128", "012d")
        check_sequence([("01A4040C07F0564553540101", "9000"), ("8140000002", initial + "9000"),
                        ("8141000002", updated + "9000"),
                        ("81400000000101", updated + "9000")])

    if args.order == "controlled-abstract-helpers":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("8141000004", "00D2002F9000"),
                            ("8142000004", "01AE002C9000")])
        check_applet_trace("abstract-helpers.apdus")

    if args.order == "controlled-inherited-helpers":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"),
                            ("8141000006", "1235010200059000")])
        check_applet_trace("inherited-helpers.apdus")

    if args.order == "controlled-helper-objects":
        if args.phase == "reopen":
            check_sequence([("01A4040C07F0564553540101", "9000"), ("8141000004", "123345699000")])
        check_applet_trace("helper-objects.apdus")

    if args.order == "controlled-helper-wide":
        first, second = ("1234", "1234") if args.phase == "install" else ("12ab", "7654")
        check_sequence([("01A4040C07F0564553540101", "9000"), ("8140000002", first + "9000"),
                        ("01A4040C07F0564553540102", "9000"), ("8140000002", second + "9000")])
        check_applet_trace("helper-wide.apdus")
        print(f"Verified 16-bit class offsets and independent instance fields through PC/SC ({args.phase})")

    if args.order == "controlled-helper":
        expected = "12349000" if args.phase == "install" else "fedc9000"
        check_sequence([("01A4040C07F0564553540101", "9000"), ("8140000002", expected)])
        check_applet_trace("helper.apdus")
        print(f"Verified calls to the package's helper class and shared field through PC/SC ({args.phase})")

    if args.order == "controlled-digest-fields":
        select = "01A4040C07F0564553540101"
        status = "0104209000" if args.phase == "install" else "0004209000"
        check_sequence([(select, "9000"), ("8160000003", status),
                        ("8162000020", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8559000")])
        check_applet_trace("digest-fields.apdus")
        print(f"Verified Java Card digest fields and instance isolation through PC/SC ({args.phase})")

    if args.order == "controlled-digest":
        check_applet_trace("digest.apdus")
        print(f"Verified Java Card digest algorithms through PC/SC ({args.phase})")

    if args.order in ("controlled-instance-int", "controlled-instance-int-stripped"):
        first = ("01A4040C07F0564553540101", "9000")
        second = ("01A4040C07F0564553540102", "9000")
        initial = ("8140000008", "80010002000000009000")
        saved = ("8140000008", "00028001800100029000")
        if args.phase == "install":
            check_sequence([first, initial, ("8142000002", "01069000"), ("81410000", "9000"),
                            saved, ("8142000002", "05079000"), ("81410100", "9000"), saved,
                            second, initial], "T=1")
        else:
            check_sequence([second, initial, first, saved, ("8142000002", "05079000")], "T=0")

    if args.order in ("controlled-static-int", "controlled-static-int-stripped"):
        first = ("01A4040C07F0564553540101", "9000")
        second = ("01A4040C07F0564553540102", "9000")
        read = "8140000008"
        saved = (read, "00028001800100029000")
        if args.phase == "install":
            check_sequence([first, (read, "80010002000000009000"),
                            ("81410000", "9000"), second, saved,
                            ("81410100", "9000"), first, saved], "T=1")
        else:
            check_sequence([second, saved, ("81410000", "9000"), first,
                            (read, "80010002000280019000")], "T=0")

    if args.order in ("controlled-statics", "controlled-statics-stripped"):
        first = ("01A4040C07F0564553540101", "9000")
        second = ("01A4040C07F0564553540102", "9000")
        read = "8145000007"
        if args.phase == "install":
            check_sequence([
                first, (read, "8001FFDB0102019000"),
                second, (read, "8001FFDB0102029000"), ("814673D1", "9000"),
                first, (read, "73D1FFD10002019000"), ("81477E01", "9000"),
                second, (read, "73D1FFD10002029000"), ("81481234", "6984"),
                first, (read, "73D1FFD10002019000"),
            ])
        else:
            check_sequence([
                second, (read, "73D1FFD10002029000"),
                first, (read, "73D1FFD10002019000"), ("81461234", "9000"),
                second, (read, "123400340102029000"),
            ])
        if args.order == "controlled-statics":
            first_ref = ("01A4040C08F056455354020101", "9000")
            second_ref = ("01A4040C08F056455354020102", "9000")
            read_ref = "8141000009"
            saved = (read_ref, "01F0564553540201029000")
            if args.phase == "install":
                check_sequence([first_ref, (read_ref, "009000"), second_ref, ("81400000", "9000"),
                                first_ref, saved, ("81420000", "9000"), second_ref, saved])
            else:
                check_sequence([first_ref, saved, second_ref, saved, ("81430000", "9000"),
                                first_ref, (read_ref, "009000")])
        print(f"Verified package static fields through PC/SC ({args.phase})")

    if args.order == "controlled-boolean":
        select = ("01A4040C07F0564553540101", "9000")
        read = "8143000007"
        if args.phase == "install":
            check_sequence([select, ("81400000", "9000"), ("81440000", "9000"),
                            ("81410000", "9000"), (read, "020000010101029000"),
                            ("81420000", "9000"), select, (read, "020001010001029000")])
        else:
            check_sequence([select, ("81440000", "9000"), (read, "020001000001029000")])
        print(f"Verified boolean arrays through PC/SC ({args.phase})")

    if args.order == "controlled-array":
        check_persistent_array(args.phase)

    if args.order == "controlled-extended":
        check_extended_apdu(args.phase)

    if args.order == "controlled-lifecycle":
        select = "01A4040C07F0564553540101"
        read = "8110000002"
        count = 0 if args.phase == "install" else 2
        transport = "8115000006"
        sequence = [(select, "9000"), (transport, "01002000fe009000"),
                    ("8119234505", "81192345059000"), ("8119234500", "81192345009000"),
                    ("8119234502AABB05", "81192345029000"),
                    ("811B000002", "03009000"), ("811A000002", "04059000"), ("811A010002", "04059000"),
                    ("8118000003", "556281"), ("8118010003", "5500006281"),
                    ("8116000002", "00029000"), ("8116010002", "6a01"),
                    ("81160200FD", "6a03"), ("8117000001", "009000"),
                    ("8114A50004", "04a5a5a59000"), (read, f"{count:02x}009000"),
                    (select, "9000"), (read, f"{count+1:02x}019000"),
                    ("00708001", "9000"), (select, "9000"),
                    (read, f"{count+2:02x}009000"), ("8113000003", "0001019000"),
                    ("8112000001", f"{count:02x}9000"),
                    ("8111000001", f"{count+1:02x}9000"),
                    ("8111010001", "6a80"),
                    ("8112000001", f"{count+2:02x}9000")]
        output = client(["scriptor", "-p", "T=1"], stdin="\n".join(cmd for cmd, _ in sequence) + "\n")
        replies = [line[2:].split(":", 1)[0].replace(" ", "").lower()
                   for line in output.splitlines() if line.startswith("< ")]
        require(replies == [response for _, response in sequence], f"Lifecycle responses: {replies}")
        output = client(["scriptor", "-p", "T=0"], stdin=f"{select}\n{transport}\n8119234505\n9116000001AA02\n8118010004\n01C0000003\n")
        replies = [bytes.fromhex(raw).hex() for raw in
                   re.findall(r"^< ([A-Fa-f0-9\s]+?):", output, re.MULTILINE)]
        # APDU-level CCID collects 61xx on the same logical channel. An extra
        # GET RESPONSE sees an empty pending buffer after the warning is delivered.
        require(replies == ["9000", "0000010102009000", "81192345059000", "01009000", "5500006281", "6985"],
                f"T=0 transport response: {replies}")
        print("Verified deselect callback, transaction rollback and finally cleanup through PC/SC")

    if args.order == "controlled-jc":
        commands = ["01A4041807F0564553540101","01A4040107F0564553540101","8142FE0501","8143000000","814600000301020303","8148AA000301020304"]
        expected = ["9000","6d00","039000","6d00","0102039000","aa0102039000"]
        # Secure-messaging SELECT is an ordinary applet command. Chained
        # commands and proprietary SM also retain their original CLA.
        commands.extend(["0DA4040C07F0564553540101", "9142FE0501", "8542FE0501",
                         "0D708001", "8142FE0501"])
        expected.extend(["6d00", "039000", "039000", "6882", "039000"])
        commands.extend(["814D000001AC06", "814D010001AC06", "814D020001AC06", "814D030001AC06"])
        expected.extend(["0002000304059000", "6f00", "6f00", "6f00"])
        commands.extend(["814E070002", "814E070102", "814E200002", "814E030002"])
        expected.extend(["001c9000", "6a80", "6f00", "00069000"])
        commands.extend(["8150000001", "8150010001", "8150020001", "8150030001",
                         "8150000101", "8150020101", "8150010101"])
        expected.extend(["009000", "019000", "029000", "039000", "6f00", "6f00", "509000"])
        commands.extend(["8150000201", "8150010201", "8150030201",
                         "8150030301", "8150000301", "8150030401"])
        expected.extend(["009000", "009000", "019000", "009000", "6f00", "019000"])
        commands.extend(["8151010002", "8151020002", "8151020102", "8151030002", "8151030102", "8151000002"])
        expected.extend(["6a809000", "67009000", "6700", "43219000", "6f00", "12349000"])
        commands.extend(["8155000002", "8155010002", "8155020002", "8155030002"])
        expected.extend(["00019000", "00039000", "00029000", "007e9000"])
        commands.extend(["8154000004", "8154010004", "8154020004"])
        expected.extend(["000101009000", "000200009000", "000200009000"])
        for operation, boundary, response in [
            (0, 0, "3131"), (1, 0, "0162"),
            (0, 1, "4131"), (1, 1, "4131"),
            (0, 2, "4131"), (1, 2, "4131"),
            (0, 3, "4231"), (1, 3, "4231"), (2, 3, "4231"),
        ]:
            commands.append(f"8153{operation:02x}{boundary:02x}02")
            expected.append(response + "9000")
        commands.extend(["8152000002", "8152000102", "8152050002", "8152050102"])
        expected.extend(["51529000", "51529000", "00039000", "00029000"])
        commands.extend(["8150000501", "8150010501", "8150020501"])
        expected.extend(["009000", "019000", "7e9000"])
        commands.append("814C7F0002")
        expected.append("807f9000")
        commands.append("814B000002")
        expected.append("01059000")
        commands.append("814A0000047F80800008")
        expected.append("8080007f808000019000")
        for operation, x, y, response in [
            (0, 0x4000, 2, "80009000"),
            (1, 0x8000, 0xffff, "80009000"),
            (1, 1, 0, "6f00"),
            (4, 1, 16, "00009000"),
            (6, 0xffff, 31, "00019000"),
            (16, 0x7fff, 0, "80009000"),
            (96, 0xfe00, 0, "00009000"),
            (17, 0, 0, "6a86"),
        ]:
            commands.append(f"8149{operation:02x}0004{x:04x}{y:04x}02")
            expected.append(response)
        if args.phase == "install":
            commands.extend(["814F000003", "814F7F0103", "814F800103"])
            expected.extend(["0000009000", "007f009000", "ff80019000"])
            commands.extend(["81445501", "8145000001", "81445500", "8145000001", "81440900"])
            expected.extend(["6f00", "099000", "9000", "559000", "9000"])
            commands.extend(["8145000001","8147330201","8145000001","8147330301","8145000001","81477B0101"])
            expected.extend(["099000","009000","099000","6a80","099000","009000"])
        commands.append("814F000003")
        expected.append("ff80019000")
        commands.extend(["8145000001","00708001"])
        expected.extend(["7b9000","9000"])
        result = subprocess.run([sys.executable, PCSC, "scriptor", "-p", "T=1"],
                                input="\n".join(commands)+"\n",text=True,stdout=subprocess.PIPE,check=True)
        replies = [line[2:].split(":")[0].replace(" ", "").lower()
                   for line in result.stdout.splitlines() if line.startswith("< ")]
        require(replies == expected, f"Java Card responses: {replies}")
        print("Verified Java Card selection, arithmetic, ISOException and saved field through PC/SC")


if __name__ == "__main__":
    main()
