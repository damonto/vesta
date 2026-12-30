#!/usr/bin/env python3
"""Create a private osmo-smdpp working directory using the repository's test fixtures."""
import argparse
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from sgp23_fixtures import prepare_notification_orders
from dap_curves import CURVES
from delegated_management import delegated_profile
from card_chains import prepare_card_chains

ROOT = Path(__file__).resolve().parents[3]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path, help="new lab directory")
args = parser.parse_args()
os.umask(0o077)
lab = args.directory.resolve()
lab.mkdir(mode=0o700)
identity = lab / "identity"
identity.mkdir()
data = lab / "smdpp-data"
certs = data / "certs"
upp = data / "upp"
upp.mkdir(parents=True)
for sub in ["CertificateIssuer", "DPauth", "DPpb", "DPtls"]:
    (certs / sub).mkdir(parents=True)

archive = ROOT / "crates/vesta-testkit/fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip"
with ZipFile(archive) as z:
    def fixture(name, variant="O"):
        suffix = f"/Valid Test Cases/Variant {variant}/{name}"
        [member] = [n for n in z.namelist() if n.endswith(suffix)]
        return z.read(member)

    for dest, source in {
        "dsauth.der": "SM-DS/SM_DSauth/CERT_S_SM_DSauth_VARO_SIG_NIST.der",
        "ci.der": "CI/CERT_CI_SIG_NIST.der",
        "eum.der": "EUM/CERT_EUM_SIG_NIST.der",
        "euicc.der": "eUICC/CERT_EUICC_SIG_NIST.der",
        "euicc-key.pem": "eUICC/SK_EUICC_SIG_NIST.pem",
    }.items():
        (identity / dest).write_bytes(fixture(source))

    (identity / "ds-address").write_text("ds.test.example\n")
    (lab / "ds-test-key.pem").write_bytes(fixture("SM-DS/SM_DSauth/SK_S_SM_DSauth_SIG_NIST.pem"))
    (certs / "CertificateIssuer" / "test.der").write_bytes((identity / "ci.der").read_bytes())
    for role in ["auth", "pb"]:
        prefix = f"SM-DP+/SM_DP{role}/"
        leaf = fixture(prefix + f"CERT_S_SM_DP{role}_VARO_SIG_NIST.der")
        (identity / f"dp{role}.der").write_bytes(leaf)
        dp = certs / f"DP{role}"
        (dp / f"CERT_S_SM_DP{role}_ECDSA_NIST.der").write_bytes(leaf)
        key = fixture(prefix + f"SK_S_SM_DP{role}_SIG_NIST.pem")
        (dp / f"SK_S_SM_DP{role}_ECDSA_NIST.pem").write_bytes(key)

    # SGP.22 §2.6.1 permits different CIs and curves for the two peers.
    # Keep the signed NIST card chain and change only the server credentials.
    split = lab / "brainpool-server"
    split_identity = split / "identity"
    split_identity.mkdir(parents=True)
    for name in ["ci.der", "eum.der", "euicc.der", "euicc-key.pem"]:
        (split_identity / name).hardlink_to(identity / name)
    (split_identity / "server-ci.der").write_bytes(fixture("CI/CERT_CI_SIG_BRP.der"))
    (split_identity / "ds-address").hardlink_to(identity / "ds-address")
    (split_identity / "dsauth.der").write_bytes(
        fixture("SM-DS/SM_DSauth/CERT_S_SM_DSauth_VARO_SIG_BRP.der")
    )
    (split / "ds-test-key.pem").write_bytes(fixture("SM-DS/SM_DSauth/SK_S_SM_DSauth_SIG_BRP.pem"))
    for role in ["auth", "pb"]:
        prefix = f"SM-DP+/SM_DP{role}/"
        (split_identity / f"dp{role}.der").write_bytes(
            fixture(prefix + f"CERT_S_SM_DP{role}_VARO_SIG_BRP.der")
        )
        (split / f"dp-{role}-key.pem").write_bytes(fixture(prefix + f"SK_S_SM_DP{role}_SIG_BRP.pem"))

    ov3 = lab / "ov3-card"
    ov3_identity = ov3 / "identity"
    ov3_identity.mkdir(parents=True)
    for name, source in [("ci.der", "CI/CERT_CI_SIG_NIST.der"),
                         ("eum.der", "EUM/CERT_EUM_SIG_NIST.der"),
                         ("euicc-key.pem", "eUICC/SK_EUICC_SIG_NIST.pem")]:
        (ov3_identity / name).write_bytes(fixture(source, "Ov3"))
    (ov3_identity / "server-ci.der").hardlink_to(identity / "ci.der")
    for name in ("ds-address", "dsauth.der"):
        (ov3_identity / name).hardlink_to(identity / name)
    (ov3 / "ds-test-key.pem").hardlink_to(lab / "ds-test-key.pem")
    for role in ("auth", "pb"):
        (ov3_identity / f"dp{role}.der").hardlink_to(identity / f"dp{role}.der")
        (ov3 / f"dp-{role}-key.pem").hardlink_to(certs / f"DP{role}" / f"SK_S_SM_DP{role}_ECDSA_NIST.pem")

    # SGP.26 lists C first in the Ov3 leaf, but the EUM permits a directoryName
    # subtree beginning with O. Issue a lab leaf for the same eUICC key and EID.
    with TemporaryDirectory(dir=ov3) as temp:
        issuer_key = Path(temp) / "eum.pem"
        issuer_key.write_bytes(fixture("EUM/SK_EUM_SIG_NIST.pem", "Ov3"))
        extensions = Path(temp) / "euicc.cnf"
        extensions.write_bytes(fixture("eUICC/eUICC-ext.cnf", "Ov3"))
        request = subprocess.run(["openssl", "req", "-new", "-sha256", "-key", ov3_identity / "euicc-key.pem",
                                  "-subj", "/O=RSP Test EUM/C=ES/serialNumber=89049032123451234512345678901235/CN=Test eUICC"],
                                 stdout=subprocess.PIPE, check=True)
        subprocess.run(["openssl", "x509", "-req", "-sha256", "-CAform", "DER", "-CA", ov3_identity / "eum.der",
                        "-CAkey", issuer_key, "-days", "7", "-extfile", extensions, "-outform", "DER",
                        "-out", ov3_identity / "euicc.der"], input=request.stdout, check=True)

    # Three independent authorities: Ov3 card, Brainpool SM-DP+, and NIST SM-DS.
    independent = lab / "independent-ds"
    independent_identity = independent / "identity"
    independent_identity.mkdir(parents=True)
    for source, names in [
        (ov3_identity, ("ci.der", "eum.der", "euicc.der", "euicc-key.pem")),
        (split_identity, ("dpauth.der", "dppb.der", "server-ci.der")),
        (identity, ("dsauth.der", "ds-address")),
    ]:
        for name in names:
            (independent_identity / name).hardlink_to(source / name)
    (independent_identity / "ds-ci.der").hardlink_to(identity / "ci.der")
    (independent / "ds-test-key.pem").hardlink_to(lab / "ds-test-key.pem")
    for role in ("auth", "pb"):
        name = f"dp-{role}-key.pem"
        (independent / name).hardlink_to(split / name)

with ZipFile(ROOT / "crates/vesta-testkit/fixtures/standards/GSMA_TS48_eSIM_GTP_Profile_Package-v2.0.zip") as z:
    ber_profile = z.read("TS48 V2 eSIM_GTP_SAIP2.3_BERTLV.rename2der")
    suci = z.read("TS48 V2 eSIM_GTP_SAIP2.3_NoBERTLV.rename2der")
    (upp / "VESTA.der").write_bytes(z.read("TS48 V2 eSIM_GTP_SAIP2.1_NoBERTLV.rename2der"))

for scenario in [split, ov3, independent]:
    scenario_upp = scenario / "smdpp-data/upp"
    scenario_upp.mkdir(parents=True)
    (scenario_upp / "VESTA.der").hardlink_to(upp / "VESTA.der")

published_ust = bytes.fromhex("9effbf1dff3e0083410310010400406e01")
published_ist = bytes.fromhex("a1128202412183026f078b036f0601800107a500830701000000000000")
# Preserve TS.48 URI support in the installed ISIM (IST 11). TS 31.102
# §4.2.8 forbids advertising UST 99 in this application combination.
ist = published_ist[:-6] + bytes([published_ist[-6] | 4]) + published_ist[-5:]


def with_services(table, *services):
    result = bytearray(table)
    for service in services:
        byte, bit = divmod(service - 1, 8)
        result[byte] |= 1 << bit
    return bytes(result)


def personalize_ts48(package, source, corrected):
    # The fixed inputs encode EF.UST as a single File fill of 17 bytes.
    prefix = bytes.fromhex("83026f388b036f0604800111a5008311")
    field = prefix + source
    if package.count(field) != 1 or package.count(published_ist) != 1:
        raise ValueError("unexpected TS.48 UST or IST")
    return package.replace(field, prefix + corrected).replace(published_ist, ist)


ust = published_ust[:12] + bytes([published_ust[12] & ~4]) + published_ust[13:]
ber_ust = with_services(ust, 132)
base = personalize_ts48((upp / "VESTA.der").read_bytes(), published_ust, ust)
suci = personalize_ts48(suci, published_ust, ust)
ber_profile = personalize_ts48(ber_profile, with_services(published_ust, 132), ber_ust)
# Enable UST service 125 in the derived SUCI calculation orders.
saip_header = bytes.fromhex("a005800081010e810667810f01020ea210a10e83025fd08b036f060dc60381010a")
descriptor = bytes.fromhex("a1178202412183024f018b036f060d8001768800a503c00140")
original = b"\xbd\x3c" + saip_header + b"\xa3\x19" + descriptor
if suci.count(ust) != 1 or suci.count(original) != 1:
    raise ValueError("unexpected TS.48 UST or DF.SAIP")
suci = suci.replace(ust, ust[:15] + bytes([ust[15] | 0x10]) + ust[16:])


def tlv(tag, content):
    length = len(content)
    size = length.to_bytes(max(1, (length.bit_length() + 7) // 8), "big")
    if length >= 128:
        size = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + size + content


def der_elements(package):
    # All top-level profile element tags in these fixture packages fit in two bytes.
    while package:
        tag_size = 2 if package[0] & 31 == 31 else 1
        header = tag_size + 1
        size = package[tag_size]
        if size >= 128:
            width = size & 0x7f
            size = int.from_bytes(package[header:header + width], "big")
            header += width
        element, package = package[:header + size], package[header + size:]
        yield element, element[header:]


def profile_elements(package):
    for element, body in der_elements(package):
        yield element, body[:7]


def without_profile_elements(package, excluded):
    prefix = bytes.fromhex("a00580008101")
    return b"".join(element for element, pe_header in profile_elements(package)
                    if not (pe_header.startswith(prefix) and pe_header[-1] in excluded))


def mf_admin_mask(package, mask):
    arr_fcp = bytes.fromhex("a11882044221002e83022f068b032f0602800202b2a503c001408316")
    adm = bytes.fromhex("a40683010a9501088401d4")
    rule = arr_fcp + bytes.fromhex("80015b") + adm
    if package.count(rule) != 1:
        raise ValueError("unexpected TS.48 MF rule")
    return package.replace(rule, arr_fcp + bytes([0x80, 1, mask]) + adm)


def milenage_test_set_one(header):
    # TS 35.208 set 1, with the sequence array initialized before its challenge.
    params = (tlv(0x80, bytes([1])) + tlv(0x81, bytes([1]))
              + tlv(0x82, bytes.fromhex("465b5ce8b199b49faa5f0a2ee238a6bc"))
              + tlv(0x83, bytes.fromhex("cd63cb71954a9f4e48a5994e37a02baf")))
    previous = ((0xff9bb4d0b607 >> 5) - 1).to_bytes(6, "big")
    return tlv(0xa4, header + tlv(0xa1, tlv(0xa1, params)) + tlv(0xa5, tlv(4, previous) * 32))


# TS 31.102 §4.4.11.8: a USIM that calculates SUCI shall not expose
# EF.SUCI_Calc_Info to the ME. Omit that optional PE-DF-5GS member.
suci_elements = []
for element, body in der_elements(suci):
    if element[0] == 0xbc:
        members = [field for field, _ in der_elements(body)]
        if sum(field[0] == 0xa9 for field in members) != 1:
            raise ValueError("unexpected TS.48 ME SUCI calculation file")
        element = tlv(0xbc, b"".join(field for field in members if field[0] != 0xa9))
    suci_elements.append(element)
suci = b"".join(suci_elements)

# Personalize the ME calculation file in lab orders with the TS 33.501
# C.4.3.1 public test key. TS 31.102 §4.4.11.8 numbers key entries from 1.
profile_a_public = bytes.fromhex("5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650")
me_calc_info = tlv(0xa0, bytes([1, 1])) + tlv(0xa1, tlv(0x80, bytes([27])) + tlv(0x81, profile_a_public))


def replace_ts48_file_data(package, parents, old, new):
    # Match the exact file encoding and rebuild enclosing lengths.
    if package.count(old) != 1:
        raise ValueError("unexpected TS.48 file encoding")
    if not parents:
        return package.replace(old, new)
    result = []
    for raw, content in der_elements(package):
        if old in content:
            if raw[0] != parents[0]:
                raise ValueError("unexpected TS.48 enclosing tag")
            raw = tlv(raw[0], replace_ts48_file_data(content, parents[1:], old, new))
        result.append(raw)
    return b"".join(result)


def personalize_csim_pin2(package):
    # C.S0065-C §7.1.1.2 allows disabling PIN2 in the CSIM application.
    # The three TS.48 source packages carry the same local reference in
    # different applications. Only change the PINCodes PE following PE-CSIM.
    result = []
    csim = False
    updated = 0
    for raw, body in der_elements(package):
        if raw[0] == 0xb9:
            csim = True
        elif csim and raw[0] == 0xa2:
            local_pin = bytes.fromhex("80020081810839393939ffffffff82020081830103")
            raw = replace_ts48_file_data(raw, [0xa2, 0xa1, 0xa0, 0x30],
                                         local_pin, local_pin[:-1] + bytes([7]))
            updated += 1
            csim = False
        elif raw[0] != 0xba:
            csim = False
        result.append(raw)
    if updated != 1:
        raise ValueError("unexpected TS.48 CSIM PINCodes")
    return b"".join(result)


base = personalize_csim_pin2(base)
suci = personalize_csim_pin2(suci)
ber_profile = personalize_csim_pin2(ber_profile)

calc_attributes = bytes.fromhex("8202412183024f078b036f0604800176a503c00140")
gfm_create = tlv(0x62, calc_attributes)
template_create = tlv(0xa1, calc_attributes)
base = replace_ts48_file_data(base, [0xa1, 0xa1, 0x30], gfm_create, gfm_create + tlv(0x81, me_calc_info))
ber_profile = replace_ts48_file_data(ber_profile, [0xbc, 0xa9], template_create, template_create + tlv(0x83, me_calc_info))

# TS 31.102 §5.3.40.2: these subscriptions advertise eCall (UST 89),
# SDN (UST 4), and leave FDN disabled. Populate the last two of the five
# SDN records with the fictional test and reconfiguration numbers.
sdn_fcp = bytes.fromhex("a11682044221001c83026f498b036f060a80018c8800a500")
def ecall_records(record_size):
    records = bytearray()
    for label, number in [(b"eCall test", "2120550501f1"), (b"eCall cfg", "2120550501f2")]:
        bcd = bytes.fromhex(number)
        records.extend(label.ljust(record_size - 14, bytes([0xff])))
        records.extend(bytes([1 + len(bcd), 0x91]) + bcd.ljust(10, bytes([0xff])) + bytes([0xff, 0xff]))
    return records


sdn_fill = sdn_fcp + tlv(0x82, bytes([3 * 28])) + tlv(0x83, ecall_records(28))
base = replace_ts48_file_data(base, [0xb4, 0xab], sdn_fcp, sdn_fill)
ber_profile = replace_ts48_file_data(ber_profile, [0xb4, 0xab], sdn_fcp, sdn_fill)
suci = replace_ts48_file_data(suci, [0xb4, 0xab], sdn_fcp, sdn_fill)

# TS 31.103 §4.2.8: the published IST advertises P-CSCF discovery. Give
# the derived orders three addresses, in descending priority by record.
pcscf_create = bytes.fromhex("a11982044221002083026f098b036f06018001608800a503c00140")
pcscf_blank = pcscf_create + tlv(0x83, bytes([0xff]))
pcscf_records = b"".join(tlv(0x80, bytes([kind]) + address).ljust(32, bytes([0xff]))
                         for kind, address in enumerate((b"pcscf.example.test", bytes([192, 0, 2, 1]),
                                                         bytes.fromhex("20010db8000000000000000000000001"))))
pcscf_data = pcscf_create + tlv(0x83, pcscf_records)
base = replace_ts48_file_data(base, [0xb6, 0xa2], pcscf_blank, pcscf_data)
suci = replace_ts48_file_data(suci, [0xb6, 0xa2], pcscf_blank, pcscf_data)
ber_profile = replace_ts48_file_data(ber_profile, [0xb6, 0xa2], pcscf_blank, pcscf_data)

# TS 31.122 §7.1.4 procedure 3: IMSI-based applications do not expose
# EF.SUPI_NAI. The two SAIP base revisions encode it as a GFM or template file.
nai_attrs = bytes.fromhex("8202412183024f098b036f0604800114a503c00140")
nai_file = tlv(0xab, tlv(0xa1, nai_attrs))
base = replace_ts48_file_data(base, [0xa1, 0xa1, 0x30], tlv(0x62, nai_attrs), b"")
ber_profile = replace_ts48_file_data(ber_profile, [0xbc], nai_file, b"")
suci = replace_ts48_file_data(suci, [0xbc], nai_file, b"")

# TS 31.102 §4.5.9 and TS 31.103 §4.4.1: only SMS-over-IP orders
# use the shared SMS centre address. Keep its issued record for those orders.
sms_over_ip_base = base
[telecom] = [body for pe, body in der_elements(base) if pe[0] == 0xb2]
[psismsc] = [field for field, _ in der_elements(telecom) if field[0] == 0xa8]
base = replace_ts48_file_data(base, [0xb2], psismsc, b"")
suci = replace_ts48_file_data(suci, [0xb2], psismsc, b"")
ber_profile = replace_ts48_file_data(ber_profile, [0xb2], psismsc, b"")

# Published home network test keys from TS 33.501 C.4.3.1 and C.4.4.1.
for order, scheme, public in [
    ("VESTA-SUCI", 0, b""),
    ("VESTA-SUCI-A", 1, profile_a_public),
    ("VESTA-SUCI-B", 2, bytes.fromhex("0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd1"
                                     "5a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4")),
]:
    config = tlv(0xa0, bytes([scheme, int(bool(public))]))
    if public:
        config += tlv(0xa1, bytes.fromhex("80011b") + tlv(0x81, public))
    ef = tlv(0xa3, descriptor + tlv(0x83, config))
    (upp / (order + ".der")).write_bytes(suci.replace(original, tlv(0xbd, saip_header + ef)))

# Service 130 selects EF.SUPI_NAI. Reserve enough bytes for a full GLI or GCI
# and its realm; the terminal personalizes the field with the fixture ADM.
nai_package = (upp / "VESTA-SUCI-A.der").read_bytes()
suci_ust = ust[:15] + bytes([ust[15] | 0x10]) + ust[16:]
if nai_package.count(suci_ust) != 1 or nai_file in nai_package:
    raise ValueError("unexpected SUCI fixture service table or NAI file")
nai_package = nai_package.replace(suci_ust, suci_ust[:-1] + bytes([suci_ust[-1] | 2]))
nai_fcp = nai_file[2:].replace(bytes.fromhex("800114"), bytes.fromhex("800160"))
initial_nai = tlv(0x80, b"user17@example.com").ljust(96, b"\xff")
nai_field = tlv(0xab, nai_fcp + tlv(0x83, initial_nai))
# Annex N of TS 31.102 assigns a distinct PIX to the non-IMSI USIM.
# Update EF.DIR, the ADF and its RFM access-domain reference together.
original_aid = bytes.fromhex("a0000000871002ff49ff0589")
nai_aid = bytes.fromhex("a000000087100bff49ff0589")
if nai_package.count(original_aid) != 3:
    raise ValueError("unexpected USIM references in the NAI order")
nai_order = []
for element, body in der_elements(nai_package.replace(original_aid, nai_aid)):
    if element[0] == 0xb3:
        fields = []
        for field, value in der_elements(body):
            if field[0] == 0xa3:
                field = tlv(0xa3, tlv(0x80, b""))  # omit EF.IMSI
            elif field[0] == 0xb5:
                # EF.AD byte 4: the MNC length is zero for non-IMSI SUPIs.
                if not value.endswith(bytes.fromhex("830480000002")):
                    raise ValueError("unexpected EF.AD in the NAI order")
                field = tlv(0xb5, value[:-1] + bytes(1))
            fields.append(field)
        element = tlv(0xb3, b"".join(fields))
    elif element[0] == 0xbc:
        fields = [field for field, _ in der_elements(body)]
        after_opl, = [i + 1 for i, field in enumerate(fields) if field[0] == 0xaa]
        fields.insert(after_opl, nai_field)
        element = tlv(0xbc, b"".join(fields))
    nai_order.append(element)
(upp / "VESTA-SUCI-NAI.der").write_bytes(b"".join(nai_order))

# The published fixture ends with PE-End (id 29). The additional order
# instantiates the simulator's preloaded ARA-M with a synthetic test rule.
# Duplicate the application's own template, optional files, PIN and AKA PEs.
# TS.48 leaves the fourth 33-byte EF.DIR record available.
def multiple_naa(flavour, first_id, aid, adf_fid, service):
    output = []
    duplicate_group = []
    # Include PE-GSM-ACCESS in each USIM group (UST 27).
    group_size = 5 if flavour == "USIM" else 4
    second_aid = aid[:-1] + bytes([0x8a])
    for element, body in der_elements(base):
        if element[0] == 0xa0:
            element = tlv(0xa0, b"".join(
                tlv(0xa5, value.replace(bytes.fromhex("9100"), bytes([service, 0, 0x91, 0])))
                if field[0] == 0xa5 else field for field, value in der_elements(body)))
        elif element[0] == 0xb0:
            entry = tlv(0x61, tlv(0x4f, second_aid) + tlv(0x50, (flavour + "2").encode()))
            element = tlv(0xb0, b"".join(
                tlv(0xa5, value + tlv(0x82, bytes([7])) + tlv(0x83, entry))
                if field[0] == 0xa5 else field for field, value in der_elements(body)))
        elif body.startswith(bytes.fromhex("a00580008101")) and first_id <= body[6] < first_id + group_size:
            duplicate = body[:6] + bytes([41 + body[6] - first_id]) + body[7:]
            if body[6] == first_id:
                original = tlv(0x83, adf_fid.to_bytes(2, "big")) + tlv(0x84, aid)
                replacement = tlv(0x83, (adf_fid + 1).to_bytes(2, "big")) + tlv(0x84, second_aid)
                if duplicate.count(original) != 1:
                    raise ValueError(f"unexpected TS.48 {flavour} ADF")
                duplicate = duplicate.replace(original, replacement)
                if flavour == "ISIM":
                    duplicate = duplicate.replace(b"001010123456789@test", b"001010123456780@test")
                elif flavour == "USIM":
                    duplicate = duplicate.replace(bytes.fromhex("8309080910101032540636"),
                                                  bytes.fromhex("8309080910101032540637"))
            elif element[0] == 0xa2:
                duplicate = duplicate.replace(b"9999", b"8888")
            if element[0] == 0xa4:
                element = milenage_test_set_one(next(der_elements(body))[0])
                duplicate_group.append(milenage_test_set_one(next(der_elements(duplicate))[0]))
            else:
                duplicate_group.append(tlv(element[0], duplicate))
        elif flavour == "USIM" and element[0] == 0xa1 and body.startswith(bytes.fromhex("a0058000810116")):
            # PE 22 creates DF.5GS and its contents via GFM. Give the second
            # USIM its own directory and data, including its ME calculation EF.
            (header, _), (_, commands) = der_elements(body)
            (sequence, operations), = der_elements(commands)
            groups = []
            for op, value in der_elements(operations):
                if op[0] == 0x80:
                    groups.append((value, []))
                else:
                    groups[-1][1].append(op)
            adf = adf_fid.to_bytes(2, "big")
            second_adf = (adf_fid + 1).to_bytes(2, "big")
            df = bytes.fromhex("5fc0")
            copies = []
            for path, ops in groups:
                if path == adf and ops[0][0] == 0x62:
                    (_, attributes), = der_elements(ops[0])
                    if tlv(0x83, df) not in [raw for raw, _ in der_elements(attributes)]:
                        continue
                elif path != adf + df:
                    continue
                copies.append(tlv(0x80, second_adf + path[2:]) + b"".join(ops))
            if len(copies) != 2:
                raise ValueError("unexpected TS.48 DF.5GS creation sequence")
            element = tlv(0xa1, header + tlv(0xa1, sequence + tlv(0x30, b"".join(copies))))
        output.append(element)
        if len(duplicate_group) == group_size:
            output.extend(duplicate_group)
            duplicate_group.clear()
    return b"".join(output)


for flavour, first_id, application, fid, service in [
    ("ISIM", 17, "a0000000871004ff49ff0589", 0x7fb0, 0x8e),
    ("CSIM", 13, "a0000003431002f310ffff89020000ff", 0x7fc0, 0x8f),
    ("USIM", 8, "a0000000871002ff49ff0589", 0x7fd0, 0x8d),
]:
    (upp / f"VESTA-MULTIPLE-{flavour}.der").write_bytes(
        multiple_naa(flavour, first_id, bytes.fromhex(application), fid, service))

# Give each operational order a distinct Profile Header ICCID and EF.ICCID.
def with_iccid(package, old, new):
    def ef_iccid(digits):
        return "".join(b + a for a, b in zip(digits[::2], digits[1::2]))

    for before, after in ((old, new), (ef_iccid(old), ef_iccid(new))):
        encoded = bytes.fromhex(before)
        if package.count(encoded) != 1:
            raise ValueError("unexpected TS.48 ICCID encoding")
        package = package.replace(encoded, bytes.fromhex(after))
    return package


prepare_notification_orders(upp)

for order, iccid in (("VESTA-RESET-SECOND", "89000123456789012358"),
                     ("VESTA-TRANSFER-REPLACEMENT", "89000123456789012366")):
    (upp / f"{order}.der").write_bytes(with_iccid(base, "89000123456789012341", iccid))

# C.S0016-D §§4.5.7.7, 4.5.7.10 use MSB-first bit fields.
def chap_bits(secret):
    return f"{len(secret):05b}" + "".join(f"{byte:08b}" for byte in secret)


def pack_bits(bits):
    padded = bits + "0" * (-len(bits) % 8)
    return int(padded, 2).to_bytes(len(padded) // 8, "big")


packet_profile = []
for element, body in der_elements(base):
    if element[0] == 0xa5:
        fields = []
        for field, _ in der_elements(body):
            if field[0] == 0x83:
                field = tlv(0x83, pack_bits(chap_bits(b"HRPD test")))
            elif field[0] == 0x84:
                entries = "0010" + "0011" + chap_bits(b"first NAI") + "0111" + chap_bits(b"second NAI")
                field = tlv(0x84, pack_bits(entries))
            elif field[0] == 0x85:
                entries = "0001" + "0101" + chap_bits(b"MN-AAA test") + chap_bits(b"MN-HA test")
                field = tlv(0x85, pack_bits(entries))
            fields.append(field)
        element = tlv(0xa5, b"".join(fields))
    packet_profile.append(element)
(upp / "VESTA-CSIM-CHAP.der").write_bytes(b"".join(packet_profile))

# S.S0053-0 v2.0 §3.1. Begin with the eight-byte EF.RUIMID form and
# an A-key with no SSD. The network peer performs the first SSD update.
cave_profile = []
for element, body in der_elements(base):
    if element[0] == 0xa0:
        element = tlv(0xa0, b"".join(
            tlv(0xa5, value.replace(bytes.fromhex("83009100"), bytes.fromhex("830086009100")))
            if field[0] == 0xa5 else field for field, value in der_elements(body)))
    elif element[0] == 0xb9:
        replacements = {
            0xa5: ("008d03cb11033480de03", "008d037129793480de03"),  # EF.IMSI_M, IMSI_S1
            0xb3: ("0480000000000000", "04ec965ad7000000"),  # EF.RUIMID, ESN little endian
            0xb8: ("0500020201020303010401000000000000",
                   "0600020201020303010401010200000000"),  # EF.OTA, Key Exchange revision 2
        }
        fields = []
        for field, value in der_elements(body):
            if change := replacements.get(field[0]):
                old, new = (tlv(0x83, bytes.fromhex(item)) for item in change)
                if value.count(old) != 1:
                    raise ValueError("unexpected TS.48 CSIM identity or OTA capabilities")
                field = tlv(field[0], value.replace(old, new))
            fields.append(field)
        element = tlv(0xb9, b"".join(fields))
    elif element[0] == 0xa5:
        header, _ = next(der_elements(body))
        element = tlv(0xa5, header + tlv(0x81, bytes.fromhex("c442f56be9e17158")))
    cave_profile.append(element)
(upp / "VESTA-CSIM-CAVE.der").write_bytes(b"".join(cave_profile))

# TS 35.208 set 1. Initialize the sequence array one step before the
# published challenge so the normal freshness checks apply throughout.
csim_access = []
for element, body in der_elements(base):
    if element[0] == 0xa5:
        element = milenage_test_set_one(next(der_elements(body))[0])
    csim_access.append(element)
(upp / "VESTA-CSIM-ACCESS.der").write_bytes(b"".join(csim_access))

# The CSIM maps its K and initial sequence parameters to
# the preceding USIM (SAIP mapping option 2), with a separate replay array.
# The ISIM starts with the same test vector but owns its credentials.
def root_profile(package, original_ota, *revisions):
    for element, body in der_elements(package):
        if element[0] == 0xb9:
            old = tlv(0x83, bytes.fromhex(original_ota))
            features = (bytes([5 + len(revisions)]) + bytes.fromhex("00020201020303010401")
                        + b"".join(bytes([1, rev]) for rev in revisions)).ljust(17, b"\0")
            if body.count(old) != 1:
                raise ValueError("unexpected TS.48 CSIM OTA capabilities")
            element = tlv(0xb9, body.replace(old, tlv(0x83, features)))
        elif element[0] == 0xa5:
            header, _ = next(der_elements(body))
            if 3 in revisions:
                yield element  # Both CAVE and 3G Access AKA will use the results.
                header = tlv(0xa0, bytes.fromhex("8000810129"))
            source = bytes.fromhex("a0000000871002ff49ff0589")
            mapping = tlv(0xa0, tlv(0x80, b"\x02") + tlv(0x81, source))
            element = tlv(0xa4, header + tlv(0xa1, mapping))
        elif element[0] == 0xa4:
            element = milenage_test_set_one(next(der_elements(body))[0])
        yield element


(upp / "VESTA-CSIM-ROOT.der").write_bytes(b"".join(
    root_profile(base, "0500020201020303010401000000000000", 4)))
(upp / "VESTA-CSIM-ENHANCED.der").write_bytes(b"".join(
    root_profile(base, "0500020201020303010401000000000000", 5)))
(upp / "VESTA-CSIM-COMBINED.der").write_bytes(b"".join(
    root_profile(b"".join(cave_profile), "0600020201020303010401010200000000", 3)))
(upp / "VESTA-CSIM-SERVICE.der").write_bytes(b"".join(
    root_profile(base, "0500020201020303010401000000000000", 4, 6)))

# C.S0065-C §§5.2.62–63: two records per EF, each holding a three-octet
# flow ID, one-octet BAK ID, four-octet expiry and their length octets.
bcmcs_profile = []
for element, body in der_elements((upp / "VESTA-CSIM-SERVICE.der").read_bytes()):
    if element[0] == 0xb9:
        old = tlv(0x83, bytes.fromhex("f8f2009c030000000000"))
        assert body.count(old) == 1
        element = tlv(0xb9, body.replace(old, tlv(0x83, bytes.fromhex("f8f2029c030000000000"))))
    elif element[0] == 0xba:
        fields = []
        for field, _ in der_elements(body):
            if field.startswith(bytes.fromhex("bf21")):  # Insert before EF.MMSN.
                for index, kind, fid in [(31, 0x42, 0x6f63), (32, 0x46, 0x6f64)]:
                    fcp = (tlv(0x82, bytes([kind, 0x21, 0, 11])) + tlv(0x83, fid.to_bytes(2, "big"))
                           + tlv(0x8b, bytes.fromhex("6f0604")) + tlv(0x80, bytes([22])))
                    fields.append(bytes([0xbf]) + tlv(index, tlv(0xa1, fcp)))
            fields.append(field)
        element = tlv(0xba, b"".join(fields))
    bcmcs_profile.append(element)
(upp / "VESTA-CSIM-BCMCS.der").write_bytes(b"".join(bcmcs_profile))

# Independent subscriptions let the network verify all three roots after a
# single commit. CSIM owns 3G Access, USIM consumes eHRPD and ISIM consumes IMS.
ehrpd_profile = []
for element, body in der_elements(base):
    if element[0] == 0xb9:
        original = tlv(0x83, bytes.fromhex("0500020201020303010401000000000000"))
        features = bytes.fromhex("08 0002 0104 0106 0107 0108 0301 0603 0702")
        if body.count(original) != 1:
            raise ValueError("unexpected TS.48 CSIM OTA capabilities")
        element = tlv(0xb9, body.replace(original, tlv(0x83, features)))
    elif element[0] in (0xa4, 0xa5):
        element = milenage_test_set_one(next(der_elements(body))[0])
    ehrpd_profile.append(element)
(upp / "VESTA-CSIM-EHRPD.der").write_bytes(b"".join(ehrpd_profile))

# A CSIM with both permanent input keys for C.S0016-D §3.3.8.
secure_profile = []
for element, body in der_elements((upp / "VESTA-CSIM-COMBINED.der").read_bytes()):
    if element[0] == 0xb9:
        old = tlv(0x83, bytes.fromhex("0600020201020303010401010300000000"))
        if body.count(old) != 1:
            raise ValueError("missing CSIM OTA features for secure mode")
        features = bytes.fromhex("0800020103020103010401060307010702")
        element = tlv(0xb9, body.replace(old, tlv(0x83, features)))
    elif element[0] == 0xa5:
        element = tlv(0xa5, body + tlv(0x82, bytes.fromhex("cc3812949f4dcd0d31050234580e63b4")))
    secure_profile.append(element)
(upp / "VESTA-CSIM-SECURE.der").write_bytes(b"".join(secure_profile))

# C.S0074-B §3.1.3. Add the optional TELECOM EF.MMSSMODE to this order only.
# The standard PIN/ADM permissions are in TS.48's MF ARR record 2.
mode_fcp = tlv(0xa1, bytes.fromhex("8202412183024f228b032f0602800101880118"))
mode_file = b"\xbf" + tlv(0x27, mode_fcp + tlv(0x83, b"\x01"))
(upp / "VESTA-CSIM-MMSS.der").write_bytes(b"".join(
    tlv(0xb2, body + mode_file) if pe[0] == 0xb2 else pe
    for pe, body in der_elements(base)))

# The TS.48 optional CSIM PE omits EF.PUZL and EF.MAXPUZL. Insert
# template fields 20 and 21 before EF.HRPDCAP. They have the same READ PIN /
# UPDATE ADM rules as EF.HOME_TAG (TS.48 CSIM ARR record 5).
puzl_file = tlv(0xb4, tlv(0xa1, bytes.fromhex("8202412183026f538b036f0605800140")))
max_puzl = tlv(0xb5, tlv(0xa1, bytes.fromhex("8202412183026f548b036f0605800105"))
               + tlv(0x83, bytes.fromhex("0000400040")))  # 64 octets, four zones
puzl_profile = []
for pe, body in der_elements(base):
    if pe[0] == 0xba:
        fields = [part for part, _ in der_elements(body)]
        at = next(i for i, part in enumerate(fields) if part[0] == 0xb6)
        fields[at:at] = [puzl_file, max_puzl]
        pe = tlv(0xba, b"".join(fields))
    puzl_profile.append(pe)
(upp / "VESTA-CSIM-PUZL.der").write_bytes(b"".join(puzl_profile))

# TS.48 USIM EF.ARR record 7 allows READ without a PIN.
public_owner = base
for fid, record in ((0x6f07, 10), (0x6f38, 4), (0x6f3e, 4), (0x6f3f, 4)):
    ref = bytes.fromhex("820241218302") + fid.to_bytes(2, "big") + bytes.fromhex("8b036f06")
    original = ref + bytes([record])
    if public_owner.count(original) != 1:
        raise ValueError(f"unexpected TS.48 USIM access rule for {fid:04x}")
    public_owner = public_owner.replace(original, ref + bytes([7]))
    if fid in (0x6f3e, 0x6f3f):
        header = ref + bytes.fromhex("078001028800a5008302")
        if public_owner.count(header + bytes.fromhex("ffff")) != 1:
            raise ValueError(f"unexpected TS.48 USIM GID for {fid:04x}")
        gid = bytes.fromhex("4a01" if fid == 0x6f3e else "6202")
        public_owner = public_owner.replace(header + bytes.fromhex("ffff"), header + gid)
(upp / "VESTA-PUBLIC-OWNER.der").write_bytes(public_owner)

# The TCA file-only vectors reference global and local PINs. Supply the TS.48
# PUKs and matching PIN definitions in their MF and CSIM installation scopes.
credentials = {header[-1]: pe for pe, header in profile_elements(base)
               if header.startswith(bytes.fromhex("a00580008101")) and header[-1] in (2, 5, 15)}
for version in (1, 2):
    reference = ROOT / f"crates/vesta-testkit/fixtures/tca/csim-v{version}.der"
    elements = []
    for element, _ in profile_elements(reference.read_bytes()):
        elements.append(element)
        if element[0] == 0xb0:  # PE-MF
            elements.extend([credentials[5], credentials[2]])
        if element[0] == 0xba:  # PE-OPT-CSIM
            elements.append(credentials[15])
    (upp / f"VESTA-TCA-CSIM-{version}.der").write_bytes(b"".join(elements))

if base.count(ust) != 1:
    raise ValueError("unexpected TS.48 call control service table")
call_services = bytearray(ust)
for service in (30, 31, 54, 87, 93, 103, 128):
    bit = service - 1
    call_services[bit // 8] |= 1 << (bit % 8)
if ber_profile.count(ber_ust) != 1:
    raise ValueError("unexpected MMS fixture service table")
# The DER elements use the TCA PE-5GS-by-Template-1-v2/v3 vectors,
# augmented with EF.SUCI_Calc_Info (118 bytes), EF.URSP (64 bytes) and
# EF.TN3GPPSNN (template defaults). Replace the old DF.5GS in USIM scope.
elements = [pe for pe, _ in profile_elements(ber_profile)]
[old_5gs] = [pe for pe in elements if pe[0] == 0xbc]
header = elements[0]
oid_prefix = bytes.fromhex("67810f0102")
old_oids = [oid_prefix + bytes([n]) for n in (1, 3, 4, 5, 7, 8, 9, 10, 11, 13, 14)]
old_list = tlv(0xa6, b"".join(tlv(6, oid) for oid in old_oids))
if header != tlv(0xa0, header[3:]) or not header.endswith(old_list):
    raise ValueError("unexpected TS.48 mandatory template list")
# TS.48 also creates EF.URSP at the end of GFM PE 24. Its template entry
# replaces this one operation, leaving the other GFM paths intact.
create_ursp = bytes.fromhex("80047fd05fc062168202792183024f0b8b036f060480020400a503c00140")
[old_gfm] = [pe for pe in elements if pe.endswith(create_ursp)]
[(gfm_header, _), (_, commands)] = list(der_elements(next(der_elements(old_gfm))[1]))
[(_, operations)] = list(der_elements(commands))
new_gfm = tlv(0xa1, gfm_header + tlv(0xa1, tlv(0x30, operations[:-len(create_ursp)])))
def ts48_5gs_access(field):
    # Map TS 31.102 §4.4.11 operations to records in this USIM's EF.ARR.
    [(raw, operations)] = der_elements(field)
    tag = raw[0]
    if not 0xa3 <= tag <= 0xb5:
        return raw
    # 4F01–4F05 permit PIN updates. 4F08 permits public reads.
    record = 6 if tag <= 0xa7 else 8 if tag == 0xaa else 4
    actions = list(der_elements(operations))
    attrs = []
    if actions and actions[0][0][0] == 0xa1:
        attrs = [item for item, _ in der_elements(actions.pop(0)[1])]
    ref = tlv(0x8b, bytes([0x6f, 0x06, record]))
    before = [item for item in attrs if item[0] in (0x82, 0x83)]
    after = [item for item in attrs if item[0] not in (0x82, 0x83, 0x8b)]
    fcp = tlv(0xa1, b"".join(before + [ref] + after))
    return tlv(tag, fcp + b"".join(item for item, _ in actions))


for version in (2, 3):
    reference = ROOT / f"crates/vesta-testkit/fixtures/tca/df5gs-v{version}.der"
    new_list = tlv(0xa6, b"".join(tlv(6, oid + bytes([version]) if oid[-1] == 13 else oid)
                                 for oid in old_oids))
    new_header = tlv(0xa0, header[3:-len(old_list)] + new_list)
    # These orders retain the IMSI-based TS.48 subscription.
    fields = []
    for field, value in der_elements(next(der_elements(reference.read_bytes()))[1]):
        if field[0] == 0xab:  # EF.SUPI_NAI applies to non-IMSI subscriptions
            continue
        if field[0] == 0xa2:
            first, *fills = der_elements(value)
            fcp = bytes.fromhex("83025fc0") + first[1]
            field = tlv(field[0], tlv(0xa1, fcp) + b"".join(raw for raw, _ in fills))
        elif field[0] == 0xa9:  # EF.SUCI_Calc_Info for ME calculation
            field = tlv(0xa9, value + tlv(0x83, me_calc_info))
        elif field[0] == 0xae:  # EF.TN3GPPSNN, TS 31.102 §4.4.11.13
            name_list = bytes([1]) + tlv(0x80, b"5G:mnc001.mcc001.3gppnetwork.org")
            attrs = tlv(0x80, bytes([len(name_list)]))
            field = tlv(0xae, tlv(0xa1, attrs) + tlv(0x83, name_list))
        fields.append(ts48_5gs_access(field))
    replacements = {old_gfm: new_gfm, old_5gs: tlv(0xbc, b"".join(fields))}
    package = new_header + b"".join(replacements.get(pe, pe) for pe in elements[1:])
    # Services 129, 132 and 135. Service 136 selects two v3 NSC records.
    services = ber_ust[:-1] + bytes([0x49 if version == 2 else 0xc9])
    (upp / f"VESTA-DF5GS-V{version}.der").write_bytes(package.replace(ber_ust, services))

mms_services = ber_ust[:8] + bytes([ber_ust[8] | 4]) + ber_ust[9:]
mms_profile = ber_profile.replace(ber_ust, mms_services)
(upp / "VESTA-MMS.der").write_bytes(mms_profile)
(upp / "VESTA-CALL-CONTROL.der").write_bytes(base.replace(ust, call_services))
# In the optional USIM PE, initialise EF.CBMID with the test broadcast MID.
opt_header = bytes.fromhex("a0058000810109810667810f010205")
cbmid = bytes.fromhex("a1128202412183026f488b036f0604800108a500")
start = base.index(opt_header) - 4
if base[start:start + 2] != bytes.fromhex("b482"):
    raise ValueError("unexpected optional USIM PE length")
finish = start + 4 + int.from_bytes(base[start + 2:start + 4], "big")
content = base[start + 4:finish]
if content.count(tlv(0xaa, cbmid)) != 1:
    raise ValueError("unexpected TS.48 EF.CBMID")
content = content.replace(tlv(0xaa, cbmid), tlv(0xaa, cbmid + tlv(0x83, bytes.fromhex("1000"))))
(upp / "VESTA-CELL-BROADCAST.der").write_bytes(base[:start] + tlv(0xb4, content) + base[finish:])
# Consumer policy is carried in the authenticated StoreMetadata. A legacy
# M2M POL in the Profile Header must not override or suppress that PPR2.
header, body = next(der_elements(base))
fields = b"".join(field + (tlv(0x84, bytes(2)) if field[0] == 0x83 else b"")
                  for field, _ in der_elements(body))
(upp / "VESTA-PPR2.der").write_bytes(tlv(0xa0, fields) + base[len(header):])
end = bytes.fromhex("aa07a005800081011d")
# Exercise a v3.2 GFM file whose initial TLV spans two fill commands.
# A second BER EF has no maximum, so SET DATA can grow past its reservation.
header_end = 3 + base[2]
header = base[3:header_end]
if not header.startswith(bytes.fromhex("800102810101")) or not base.endswith(end):
    raise ValueError("unexpected TS.48 Profile Header or End")
header = bytes.fromhex("800103810102") + header[6:]
arr = tlv(0x62, bytes.fromhex("82044221000583022F308B032F060A8001058800"))
ops = tlv(0x80, b"") + arr + tlv(0x81, bytes.fromhex("8001039000"))
for fid in (0x2f34, 0x2f35):
    fields = bytes.fromhex("82027921") + tlv(0x83, fid.to_bytes(2, "big"))
    fields += bytes.fromhex("8B032F30018001028800")
    if fid == 0x2f34:
        fields += tlv(0xa5, bytes.fromhex("86010C"))
    ops += tlv(0x62, fields) + tlv(0x81, bytes.fromhex("8003")) + tlv(0x81, bytes.fromhex("010203"))
gfm = tlv(0xa1, bytes.fromhex("a005800081012B") + tlv(0xa1, tlv(0x30, ops)))
(upp / "VESTA-SAIP32.der").write_bytes(tlv(0xa0, header) + base[header_end:-len(end)] + gfm + end)
# TS 31.102 §§4.6.5.2–5: the VST selects XML or binary policy coding.
# Each GFM file below uses the TS.48 MF.ARR record for PIN read / ADM management.
def v2x_policy_orders(template):
    def length16(data):
        return len(data).to_bytes(2, "big") + data

    expiration = (4102444800).to_bytes(5, "big")  # UTC 2100-01-01
    # TS 24.588 figures 5.3.1.3–5: one authorized PLMN, both PC5 RATs.
    authorized = length16(bytes.fromhex("00f110c0"))
    pc5 = tlv(0xa0, expiration + bytes([0]) + tlv(0x80, authorized))
    # Figures 5.4.1.12 and 5.4.1.17–20: service 36 (CAM), one route,
    # precedence 1, SSC mode 1. Each length counts only its contents.
    services = length16((36).to_bytes(4, "big"))
    route = length16(bytes([1]) + length16(bytes([1, 1])))
    rules = length16(length16(services + length16(route)))
    uu = tlv(0xa0, expiration + bytes([0x80]) + tlv(0x80, rules))
    xml = (ROOT / "crates/vesta-testkit/fixtures/v2x/config.xml").read_bytes()
    config = tlv(0x80, xml)

    path = tlv(0x80, bytes.fromhex("7f105f3e"))
    original = path + bytes.fromhex("62158202412183024f018b032f060a800102a503c0014081020000")
    def create(fid, kind, data, sfi):
        attrs = tlv(0x82, bytes([kind, 0x21])) + tlv(0x83, fid.to_bytes(2, "big"))
        size = len(data).to_bytes(max(1, (len(data).bit_length() + 7) // 8), "big")
        attrs += bytes.fromhex("8b032f0608") + tlv(0x80, size) + tlv(0x88, sfi)
        return path + tlv(0x62, attrs) + tlv(0x81, data)

    for mask in (1, 2, 4, 6):
        files = create(0x4f01, 0x41, bytes([int(mask != 1), mask]), bytes([8]))
        if mask & 1:
            files += create(0x4f02, 0x79, config, bytes([16]))
        if mask & 2:
            files += create(0x4f03, 0x41, pc5, b"")
        if mask & 4:
            files += create(0x4f04, 0x41, uu, b"")
        result = replace_ts48_file_data(template, [0xa1, 0xa1, 0x30], original, files)
        (upp / f"VESTA-V2X-{mask}.der").write_bytes(result)


v2x_policy_orders((upp / "VESTA-SAIP32.der").read_bytes())
# TS 51.011 §10.3 mandatory Phase 2 files, plus two lab record files.
# Each EF.ARR record groups operations with the same access condition.
always = bytes.fromhex("9000")
chv1 = bytes.fromhex("a406830101950108")
adm1 = bytes.fromhex("a40683010a950108")
gsm_rules = (
    ((0x19, always), (2, chv1)),               # Lab records
    ((1, always), (2, chv1), (0x18, adm1)),    # LP
    ((0x11, chv1), (0x0a, adm1)),              # IMSI
    ((3, chv1), (0x18, adm1)),                 # Kc, BCCH, FPLMN
    ((1, chv1), (0x1a, adm1)),                 # HPPLMN, SST, ACC
    ((0x13, chv1), (8, adm1)),                 # LOCI
    ((1, always), (0x1a, adm1)),               # AD, Phase
)
rules = b"".join(b"".join(bytes([0x80, 1, mask]) + condition for mask, condition in rule)
                 .ljust(32, b"\xff") for rule in gsm_rules)
arr = tlv(0x62, bytes.fromhex("82044221002083022f758b032f060a") +
          tlv(0x80, bytes([len(rules)])) + bytes.fromhex("8800"))
directory = tlv(0x62, bytes.fromhex("8202782183027f208b032f7501c6020181"))
def native_gsm_ef(descriptor, fid, content, rule_number, arr_fid=0x2f75):
    data = bytes.fromhex(content)
    fields = tlv(0x82, bytes.fromhex(descriptor)) + tlv(0x83, bytes.fromhex(fid))
    fields += tlv(0x8b, arr_fid.to_bytes(2, "big") + bytes([rule_number]))
    fields += tlv(0x80, bytes([len(data)])) + bytes.fromhex("8800")
    return tlv(0x62, fields) + tlv(0x81, data)

def native_gsm_files(sst, additional=(), subdirectory_ops=b"", *, phase="02"):
    ops = tlv(0x80, b"") + arr + tlv(0x81, rules) + directory
    ops += tlv(0x80, bytes.fromhex("7f20"))
    for descriptor, fid, content, rule_number in (
        ("4121", "6f05", "01030402", 2),  # English, French, Spanish, Italian (TS 23.038)
        ("4121", "6f07", "080910101032540636", 3),  # Same subscription as the bound TS.48 USIM
        ("4121", "6f20", "ffffffffffffffff07", 4),  # No key available
        ("4121", "6f31", "0a", 5),
        ("4121", "6f38", sst, 5),
        ("4121", "6f74", "00" * 16, 4),
        ("4121", "6f78", "0001", 5),
        ("4121", "6f7b", "ff" * 12, 4),
        ("4121", "6f7e", "ffffffffffffff0000ff01", 6),  # Not updated
        ("4121", "6fad", "00000002", 7),
        ("4121", "6fae", phase, 7),
        ("42210002", "6f79", "010203040506", 1),
        ("46210003", "6fef", "000011000022000033", 1),
        *additional,
    ):
        ops += native_gsm_ef(descriptor, fid, content, rule_number)
    ops += subdirectory_ops
    return tlv(0xa1, bytes.fromhex("a005800081012b") + tlv(0xa1, tlv(0x30, ops)))

gsm_files = native_gsm_files("0300")
# TS 51.011 §7.3 scopes a satisfied CHV to both DF.GSM and DF.TELECOM.
# Reference the existing local PIN instead of creating a second retry counter.
gsm_pin_codes = tlv(0xa2, bytes.fromhex("a005800081012ca10481027f10"))
# In DF.TELECOM TS 51.011 §10.5.5 permits CHV1 updates to EF.MSISDN.
# Personalize only the linked entry. The USIM source keeps its original ARR.
msisdn_link = bytes.fromhex("83026f408b032f06088800c7047fd06f40")
classic_msisdn_link = bytes.fromhex("83026f408b032f060b8800c7047fd06f40")
if base.count(msisdn_link) != 1:
    raise ValueError("unexpected TS.48 DF.TELECOM EF.MSISDN link")
native_base = base[:-len(end)].replace(msisdn_link, classic_msisdn_link)
(upp / "VESTA-NATIVE-SIM.der").write_bytes(native_base + gsm_files + gsm_pin_codes + end)
# TS 51.011 §§10.3.7, 10.3.19 and 10.5.13/16. The BDN entry
# bars international number 12 using the default method in CMI record 1.
bdn_files = tlv(0x80, bytes.fromhex("7f10"))
bdn_files += native_gsm_ef("4221000f", "6f4d", "029121" + "ff" * 11 + "01", 13, 0x2f06)
bdn_files += native_gsm_ef("42210001", "6f58", "ff", 5)
bdn = native_gsm_files("030000000000c030", subdirectory_ops=bdn_files, phase="03")
(upp / "VESTA-NATIVE-BDN.der").write_bytes(native_base + bdn + gsm_pin_codes + end)
# TS 51.011 §§10.3.32–33. Service 38 occupies bits 3–4 of SST byte ten.
gprs = native_gsm_files("03" + "00" * 8 + "0c", (
    ("4121", "6f52", "ff" * 8 + "07", 4),
    ("4121", "6f53", "ff" * 7 + "00f1100000ff01", 4),
))
(upp / "VESTA-NATIVE-GPRS.der").write_bytes(native_base + gprs + gsm_pin_codes + end)
# TS 51.011 §§10.3.13, 10.3.26 and 10.3.28. Provision services 14, 25 and 30.
broadcast = native_gsm_files("0300000c0000030c", (
    ("4121", "6f45", "00190020ffff", 4),
    ("4121", "6f48", "1001ffff", 5),
    ("4121", "6f50", "0021003000310031ffffffff", 4),
))
(upp / "VESTA-NATIVE-CB.der").write_bytes(native_base + broadcast + gsm_pin_codes + end)
# TS 51.011 §10.4.1. SLL points to the first of two linked LSA descriptor records.
solsa_dir = tlv(0x62, bytes.fromhex("8202782183025f708b032f7501c6020181"))
solsa_ops = tlv(0x80, bytes.fromhex("7f20")) + solsa_dir + tlv(0x80, bytes.fromhex("7f205f70"))
solsa_ops += native_gsm_ef("4121", "4f30", "014c5341", 5)
solsa_ops += native_gsm_ef("4221000e", "4f31", "484f4d450000ff0100f1104f0101", 4)
solsa_ops += native_gsm_ef("42210006", "4f01", "04010203ff020a12345678ff", 5)
solsa = native_gsm_files("03" + "00" * 8 + "c0", subdirectory_ops=solsa_ops)
(upp / "VESTA-NATIVE-SOLSA.der").write_bytes(native_base + solsa + gsm_pin_codes + end)
# TS 51.011 §§10.3.41–42. The second PNN record is selected by the first OPL record.
network_names = native_gsm_files("03" + "00" * 11 + "f0", (
    ("4221000a", "6fc5", "4303900048ffffffffff43039000564503900052", 7),
    ("42210008", "6fc6", "00f1100001fffe0200f1200000fffe00", 7),
))
(upp / "VESTA-NATIVE-PNN.der").write_bytes(native_base + network_names + gsm_pin_codes + end)
# TS 51.011 §§10.3.20–25. Group status masks cover 50 IDs; unused bits in byte 7 are one.
voice_groups = native_gsm_files("03" + "00" * 4 + "ff", (
    ("4121", "6fb1", "2143658789674523", 5),
    ("4121", "6fb2", "010000000000fc", 5),
    ("4121", "6fb3", "10325476ffffffff", 5),
    ("4121", "6fb4", "010000000000fc", 5),
    ("4121", "6fb5", "1c0c", 5),
    ("4121", "6fb6", "0c", 4),
))
(upp / "VESTA-NATIVE-GROUPS.der").write_bytes(native_base + voice_groups + gsm_pin_codes + end)
# TCA v3.3.1.2 ProfileElements, PE-SNPN-by-Template-1 and PE-5G-PROSE-by-Template-1.
# Keep the published PEs intact and enable UST services 139 and 143.
template_dir = ROOT / "crates/vesta-testkit/fixtures/tca"
for package in template_dir.glob("8.2.*.der"):
    (upp / ("TCA-" + package.name)).write_bytes(package.read_bytes())

def personalize_usim_services(body, *services):
    # PE-USIM / ef-ust contains an optional descriptor and a single fillFileContent.
    fields = []
    fills = 0
    for field, value in der_elements(body):
        if field[0] == 0xa8:
            parts = []
            for part, data in der_elements(value):
                if part[0] == 0x83:
                    part = tlv(0x83, with_services(data, *services))
                    fills += 1
                parts.append(part)
            field = tlv(0xa8, b"".join(parts))
        fields.append(field)
    if fills != 1:
        raise ValueError("expected one EF.UST fill in the USIM template")
    return b"".join(fields)


# Supply the Amendment B install parameters in C9 of the published MNO-SD.
c9_profile = []
c9_configured = False
for element, body in der_elements((template_dir / "8.2.6.15-v2.der").read_bytes()):
    if element[0] == 0xa6 and not c9_configured:
        fields = []
        for entry, value in der_elements(body):
            if entry[0] == 0xa1:
                instance = []
                for parameter, data in der_elements(value):
                    if parameter[0] == 0xc9:
                        parameter = tlv(0xc9, data + bytes.fromhex("a5078b052503001000f505d603016100"))
                        c9_configured = True
                    instance.append(parameter)
                entry = tlv(0xa1, b"".join(instance))
            fields.append(entry)
        element = tlv(0xa6, b"".join(fields))
    elif element[0] == 0xb3:
        element = tlv(0xb3, personalize_usim_services(body, 33))
    c9_profile.append(element)
assert c9_configured
(upp / "VESTA-C9-PARAMETERS.der").write_bytes(b"".join(c9_profile))

# A separately provisioned SSD owns this instance and may delete it using
# Authorized Management. The published SSD has no management privilege.
original = (upp / "TCA-8.2.7.11-v3.der").read_bytes()
ssd = bytes.fromhex("4f10a00000055910100102736456616c75658203808000")
quotas = bytes.fromhex("ef08c7020200c8020200")
assert original.count(ssd) == original.count(quotas) == 1
(upp / "TCA-8.2.7.11-v3-reserved.der").write_bytes(
    original.replace(ssd, ssd[:-2] + bytes.fromhex("c000"))
            .replace(quotas, bytes.fromhex("ef08d7020200d8020200")))

# These cases use the same eleven published elements as §8.2.5.1.
for version in (2, 3):
    # §8.2.11.11 uses the same PEs as .9 with both GBA and MBMS supported.
    (upp / f"TCA-8.2.11.11-v{version}.der").hardlink_to(upp / f"TCA-8.2.11.9-v{version}.der")
    # §8.2.7.9 changes the GET STATUS tag list for the same PE set as §8.2.7.3.
    (upp / f"TCA-8.2.7.9-v{version}.der").hardlink_to(upp / f"TCA-8.2.7.3-v{version}.der")
    # §8.2.6.15 and §8.2.6.16 use identical PEs and different INSTALL commands.
    (upp / f"TCA-8.2.6.16-v{version}.der").hardlink_to(upp / f"TCA-8.2.6.15-v{version}.der")
    # Exercise Profile Header service admission independently of the Annex K matrix.
    service_base = (template_dir / f"8.2.2.4-v{version}.der").read_bytes()
    services = bytes.fromhex("a50481008b00")
    header, _ = next(der_elements(service_base))
    assert header[0] == 0xa0 and header.count(services) == 1
    for label, tag in (("constructed", 0xab), ("private", 0xcb), ("multos", 0x8c), ("eap", 0x8a)):
        adjusted = header.replace(services, services[:4] + bytes([tag, 0]))
        (upp / f"TCA-8.2.2.4-v{version}-{label}.der").write_bytes(adjusted + service_base[len(header):])
    # The Linux card has 64 MiB of RAM. The published minimum fits.
    # Request one byte more than capacity in separately named refusal orders.
    for case in (2, 8):
        name = f"TCA-8.2.7.{case}-v{version}"
        package = (upp / f"{name}.der").read_bytes()
        minimum = bytes.fromhex("c704000fffff")
        assert package.count(minimum) == 1
        (upp / f"{name}-over-capacity.der").write_bytes(
            package.replace(minimum, bytes.fromhex("c70404000001")))
    hashed = (template_dir / f"8.2.7.14-v{version}.der").read_bytes()
    digest = bytes.fromhex("D6349C09E6A7C93D81F6E2D439D466774747E9A0")
    assert hashed.count(digest) == 1
    (upp / f"TCA-8.2.7.14-v{version}-bad-hash.der").write_bytes(
        hashed.replace(digest, bytes([digest[0] ^ 1]) + digest[1:]))
    base_domain = (template_dir / f"8.2.5.1-v{version}.der").read_bytes()
    for case in (1, 2, 9):
        (upp / f"TCA-8.2.6.{case}-v{version}.der").write_bytes(base_domain)

    # Derived negative case for TCA RQ8.1.6.22. Keep the second key record
    # intact except for its identifier, which now duplicates slot (1, 1).
    original = bytes.fromhex("820102830101")
    duplicate = base_domain.replace(original, bytes.fromhex("820101830101"), 1)
    assert duplicate != base_domain
    (upp / f"TCA-8.2.6.2-v{version}-duplicate-key.der").write_bytes(duplicate)

    # In §8.2.7.1 the applet implicitly belongs to the MNO-SD. Change only
    # that domain's lifeCycleState from PERSONALIZED to SELECTABLE.
    application = (template_dir / f"8.2.7.1-v{version}.der").read_bytes()
    state = bytes.fromhex("820382dc0083010f")
    assert application.count(state) == 1
    (upp / f"TCA-8.2.7.1-v{version}-default-domain.der").write_bytes(
        application.replace(state, state[:-1] + bytes([7])))

# A second GSM-ACCESS directory with an unused PE ID and FID still violates
# the per-USIM cardinality in TCA §8.3.4.4.4.
extra_gsm = tlv(0xb8, bytes.fromhex("a006800081023039810667810f010207a209a10783025f42c60101"))
for version in (2, 3):
    source = (template_dir / f"8.2.3.15-v{version}.der").read_bytes()
    elements = [raw + (extra_gsm if raw[0] == 0xb8 else b"") for raw, _ in der_elements(source)]
    (upp / f"VESTA-DUPLICATE-GSM-{version}.der").write_bytes(b"".join(elements))
    # Remove DF.GRAPHICS but keep its EFs in both TELECOM template revisions.
    telecom_order = []
    for element, body in der_elements(source):
        if element[0] == 0xb2:
            fields = [field for field, _ in der_elements(body) if field[0] != 0xa9]
            element = tlv(0xb2, b"".join(fields))
        telecom_order.append(element)
    (upp / f"VESTA-MISSING-GRAPHICS-{version}.der").write_bytes(b"".join(telecom_order))

# TCA v3.3.1.2 reuses PE ID 132 in PE-OPT-CSIM-by-Template-2-v2 and
# PE-RFM-2. SAIP §8.1.3 requires distinct IDs. Leave each published order
# available verbatim and change only PE-RFM-2's identifier in its companion.
for case in (13, 14, 15, 20):
    name = f"TCA-8.2.4.{case}-v3"
    package = (upp / (name + ".der")).read_bytes()
    header = bytes.fromhex("a006800081020084")
    corrected = []
    for element, body in der_elements(package):
        if element[0] == 0xa7 and body.startswith(header):
            element = tlv(0xa7, header[:-1] + bytes([0x85]) + body[len(header):])
        corrected.append(element)
    result = b"".join(corrected)
    if len(result) != len(package) or sum(a != b for a, b in zip(result, package)) != 1:
        raise ValueError(f"expected one duplicate RFM identifier in {name}")
    (upp / (name + "-unique-id.der")).write_bytes(result)


def mixed_supi_profile():
    # TCA §8.2.12.3 and .6 supply independent Null Scheme USIMs. Keep the
    # same account PIN and make both identities selectable on a single card.
    imsi = (template_dir / "8.2.12.3-v3.der").read_bytes()
    nai = (template_dir / "8.2.12.6-v3.der").read_bytes()
    nai_group = []
    for element, body in der_elements(nai):
        if element[0] == 0xb0:
            directory = next(v for field, v in der_elements(body) if field[0] == 0xa5)
            nai_record = next(field for field, _ in der_elements(directory) if field[0] == 0x83)
        elif element[0] == 0xb3 or nai_group and element[0] in (0xb4, 0xa2, 0xbc, 0xbd, 0xa4):
            header, _ = next(der_elements(body))
            # Allocate unique PE identifications and a separate ADF FID.
            identifier = (0x6000 + len(nai_group)).to_bytes(2, "big")
            new_header = tlv(0xa0, tlv(0x80, b"") + tlv(0x81, identifier))
            if element[0] == 0xa4:
                # The primary USIM already sets the Profile-wide authCounterMax.
                nai_group.append(milenage_test_set_one(new_header))
                continue
            fields = body[len(header):]
            if element[0] == 0xb3:
                old = bytes.fromhex("83027ff18410")
                if fields.count(old) != 1:
                    raise ValueError("unexpected non-IMSI USIM file descriptor")
                fields = personalize_usim_services(fields, 33).replace(old, bytes.fromhex("83027ff28410"))
            nai_group.append(tlv(element[0], new_header + fields))
    if [element[0] for element in nai_group] != [0xb3, 0xb4, 0xa2, 0xbc, 0xbd, 0xa4]:
        raise ValueError("incomplete non-IMSI USIM group")
    output = []
    for element, body in der_elements(imsi):
        if element[0] == 0xa0:
            element = tlv(0xa0, b"".join(
                tlv(0xa5, v.replace(b"\x95\0", b"\x8d\0\x95\0")) if f[0] == 0xa5 else f
                for f, v in der_elements(body)))
        elif element[0] == 0xb0:
            element = tlv(0xb0, b"".join(
                tlv(0xa5, v + nai_record) if f[0] == 0xa5 else f for f, v in der_elements(body)))
        elif element[0] == 0xb2:
            # TS 31.102 §4.4.2.14: this phonebook defines one set of linked files.
            # The source PE allocates 48 bytes but provisions one 16-byte PBR record.
            pbr_record = bytes.fromhex("a808c0024f58c6024f90aa04c2024f38")
            pbr_descriptor = bytes.fromhex("a1098204422100108001")
            def pbr(size):
                return tlv(0xb0, pbr_descriptor + bytes([size]) + tlv(0x83, pbr_record))
            if body.count(pbr(48)) != 1:
                raise ValueError("unexpected mixed subscription phonebook reference file")
            body = body.replace(pbr(48), pbr(16))
            # Neither USIM subscribes to SMS over IP (TS 31.102 §4.5.9).
            element = tlv(0xb2, b"".join(
                field for field, _ in der_elements(body) if field[0] != 0xa8))
        elif element[0] == 0xb3:
            # Only the IMSI USIM offers terminal applications (UST service 77).
            element = tlv(0xb3, personalize_usim_services(body, 33, 77))
        elif element[0] == 0xbc:
            # TS 31.122 §7.1 procedure 3: the IMSI subscription has no EF.SUPI_NAI.
            # The TCA input provisions a blank record for a different test purpose.
            element = tlv(0xbc, b"".join(
                field for field, _ in der_elements(body) if field[0] != 0xab))
        elif element[0] == 0xa6:
            output.extend(nai_group)
        output.append(element)
    return b"".join(output)


(upp / "VESTA-MIXED-SUPI.der").write_bytes(mixed_supi_profile())
# TCA v3.3.1.2 §§8.2.3.9 and 8.2.11.1–4, original v2 and v3 packages.
(upp / "VESTA-HEADER-VERSION.der").write_bytes((template_dir / "header-version.der").read_bytes())
for version in (2, 3):
    (upp / f"VESTA-DF-LINK-{version}.der").write_bytes((template_dir / f"df-link-v{version}.der").read_bytes())
    (upp / f"VESTA-HEADER-TEMPLATE-{version}.der").write_bytes((template_dir / f"header-template-v{version}.der").read_bytes())
    (upp / f"VESTA-GFM-UNKNOWN-{version}.der").write_bytes((template_dir / f"gfm-unknown-v{version}.der").read_bytes())
# TCA interoperable profile test v3.3.1.2 §8.2.13.2, all seven published PEs.
(upp / "VESTA-IOT.der").write_bytes((template_dir / "iot-5gs.der").read_bytes())
def configured_5g_prose(template):
    # TS 31.102 §4.4.13 maps the TS 24.555 §§5.3–5.7 fields into BER-TLV.
    # The length inside a 24.555 field is a two-octet length, independent of BER.
    def sized(data):
        return len(data).to_bytes(2, "big") + data

    def policy(*items):
        return tlv(0xa0, validity + b"".join(tlv(tag, value) for tag, value in items))

    validity = tlv(0x85, (4102444800).to_bytes(5, "big"))  # 2100-01-01 UTC
    plmns = sized(bytes.fromhex("00f110"))  # MCC 001, MNC 01
    identifiers = sized(bytes(17))  # Default identifier, table 5.3.2.14
    destination = bytes.fromhex("010203")
    discovery = policy((0x80, sized(sized(b"\x00" + plmns))),  # Open, Model A, announcing
                       (0x81, sized(b"\x00")), (0x86, bytes.fromhex("010201")),
                       (0x82, identifiers), (0x83, sized(sized(identifiers + destination))))
    communication = policy((0x80, sized(plmns)))

    # TS 24.555 figures 5.5.2.5–11a and 5.6.2.5–11a. Two NR parameter
    # lists (discovery and communication) use the same triangular area.
    area = sized(bytes.fromhex("000000000000 000100000000 000000000100"))
    # TS 38.331 UPER: SL-PreconfigurationNR with sl-OffsetDFN=1,
    # SL-DRX-GC-BC-QoS with 1 ms on-duration, 0 ms inactivity, 10 ms cycle.
    radio = sized(sized(area + sized(bytes.fromhex("00800000")) + b"\x80"))
    outside = sized(radio + radio + sized(bytes.fromhex("200000")))
    # Layer 2 RSC 0x10 with user-plane discovery security. Table 5.5.2.15
    # specifies a zero timer when control-plane parameters are absent.
    rsc = sized(bytes.fromhex("000010"))
    security_policy = sized(sized(identifiers + bytes.fromhex("2222") + sized(area)))
    rsc_info = sized(sized(rsc + bytes(5) + b"\x02" + security_policy))
    relay = policy((0x80, sized(sized(b"") + plmns)), (0x81, outside),
                   (0x8a, sized(destination)), (0x8e, bytes.fromhex("010203040501")),
                   (0x8b, rsc_info), (0x8c, sized(sized(bytes([9, 21, 100]) + rsc))))
    remote = policy((0x80, sized(b"\x00" + plmns)), (0x81, outside),
                    (0x8f, sized(destination)), (0x8e, bytes.fromhex("010203040502")),
                    (0x8b, rsc_info))
    # Collect every 60 minutes, report in 10 minutes, count transmitted
    # bytes without location. IPv6 documentation address 2001:db8::1.
    reporting = policy((0x94, bytes.fromhex("00003c")), (0x95, bytes.fromhex("00000a")),
                       (0x96, bytes.fromhex("0802")),
                       (0x97, bytes.fromhex("20010db8000000000000000000000001")))

    contents = dict(zip(range(0xa3, 0xa9), (b"\x1f", discovery, communication, relay, remote, reporting)))
    [(element, body)] = der_elements(template)
    assert element[:2] == bytes.fromhex("bf1f")
    fields = []
    for field, operations in der_elements(body):
        tag = field[0]
        if tag in contents:
            data = contents.pop(tag)
            [(fill, default)] = der_elements(operations)
            assert fill[0] == 0x83 and (default == data or default == b"\xff" * len(default))
            file_size = len(data).to_bytes((len(data).bit_length() + 7) // 8, "big")
            # TS.48 USIM EF.ARR record 10: READ PIN; UPDATE, ACTIVATE, DEACTIVATE ADM.
            access_rule = tlv(0x8b, bytes.fromhex("6f060a"))
            field = tlv(tag, tlv(0xa1, access_rule + tlv(0x80, file_size)) + tlv(0x83, data))
        fields.append(field)
    assert not contents
    return b"\xbf" + tlv(0x1f, b"".join(fields))


template_package = []
for element, body in der_elements(base):
    if element[0] == 0xa0:
        template_header = []
        for field, value in der_elements(body):
            if field[0] in (0x80, 0x81):
                field = tlv(field[0], bytes([3]))
            elif field[0] == 0xa6:
                field = tlv(0xa6, value + b"".join(tlv(6, oid_prefix + bytes([n])) for n in (15, 16)))
            template_header.append(field)
        element = tlv(0xa0, b"".join(template_header))
    elif element[0] == 0xb3:
        fields = []
        for field, value in der_elements(body):
            if field[0] == 0xa8:  # EF.UST
                [(fcp, attributes), (fill, table)] = der_elements(value)
                if table != ust or not fcp.startswith(bytes([0xa1])) or fill[0] != 0x83:
                    raise ValueError("unexpected TS.48 EF.UST")
                attributes = b"".join(tlv(0x80, bytes([18])) if attr[0] == 0x80 else attr
                                      for attr, _ in der_elements(attributes))
                field = tlv(0xa8, tlv(0xa1, attributes) + tlv(0x83, table + bytes([0x44])))
            fields.append(field)
        element = tlv(0xb3, b"".join(fields))
    template_package.append(element)
    if element[0] == 0xb8:
        # TS 31.102 §4.4.12.2: public READ and administrative writes.
        snpn = (template_dir / "df-snpn.der").read_bytes()
        pws = tlv(0x83, bytes([0]))
        attrs = tlv(0xa1, bytes.fromhex("8b036f0608"))
        template_package.append(replace_ts48_file_data(snpn, [0xbe], tlv(0xa3, pws),
                                                      tlv(0xa3, attrs + pws)))
        template_package.append(configured_5g_prose((template_dir / "df-5gprose.der").read_bytes()))
(upp / "VESTA-SNPN-PROSE.der").write_bytes(b"".join(template_package))
# TCA v3.3.1.2 §6.14.5.2.15 and §6.14.5.5.7, including the published
# full file contents. Omit the old GFM definitions for DF.5GS and the
# optional CSIM links that depend on TS.48-specific USIM record geometry.
package = []
for element, body in der_elements(without_profile_elements(b"".join(template_package), (14, 22, 23))):
    if element[0] == 0xa0:
        fields = []
        for field, value in der_elements(body):
            if field[0] == 0xa6:
                revisions = {oid_prefix + bytes([5]): 3, oid_prefix + bytes([13]): 4}
                field = tlv(0xa6, b"".join(tlv(6, oid + bytes([revisions[oid]])) if oid in revisions else raw
                                           for raw, oid in der_elements(value)))
            fields.append(field)
        element = tlv(0xa0, b"".join(fields))
    elif element[0] == 0xb9:
        # PE 14 supplied the optional CSIM files. Only voice call control
        # (service 13) in the original CST does not need those files.
        original = bytes.fromhex("f8f2009c030000000000")
        table = bytes.fromhex("00100000000000000000")
        element = replace_ts48_file_data(element, [0xb9, 0xb4], tlv(0x83, original), tlv(0x83, table))
    elif element[0] == 0xb3:
        # The v4 NSC files each contain two records (TS 31.102 §§4.4.11.4–5).
        # In this IMSI subscription the SNPN NID is supplied separately (service 146).
        table = ust + bytes([0x44])
        fields = []
        for field, value in der_elements(body):
            if field[0] == 0xa8:
                [(fcp, attrs), (fill, old_table)] = der_elements(value)
                if fcp[0] != 0xa1 or fill[0] != 0x83 or old_table != table:
                    raise ValueError("unexpected USIM33 service table")
                table = with_services(table + bytes([0]), 136, 146)
                size = tlv(0x80, bytes([len(table)]))
                attrs = b"".join(size if item[0] == 0x80 else item for item, _ in der_elements(attrs))
                field = tlv(0xa8, tlv(0xa1, attrs) + tlv(0x83, table))
            fields.append(field)
        element = tlv(0xb3, b"".join(fields))
    elif element[0] == 0xb4:
        # Some pySim releases use different template names for these ASN.1
        # fields. Give the server the published descriptor and FID explicitly.
        raw = (template_dir / "opt-usim-v3.der").read_bytes()
        defaults = {
            bytes.fromhex("a3"): ("4121", "6f37"),        # EF.ACMmax
            bytes.fromhex("bf49"): ("42210012", "6ff0"),  # EF.IAL
            bytes.fromhex("bf4f"): ("4121", "6ff6"),     # EF.ePDGSelectionEm
            bytes.fromhex("bf53"): ("4221000b", "6ffa"),  # EF.3GPPPSDataOffServiceList
            bytes.fromhex("bf56"): ("7921", "6ffe"),     # EF.MuDMiDConfigData
        }
        fields = []
        for field, operations in der_elements(next(der_elements(raw))[1]):
            tag = field[:2] if field[0] == 0xbf else field[:1]
            if tag == bytes([0xab]):  # EF.SDN, ten 24-byte records in OPT-USIM v3.
                assert not operations
                field = tlv(0xab, tlv(0x83, bytes([0xff]) * (8 * 24) + ecall_records(24)))
            elif tag in defaults:
                descriptor, fid = map(bytes.fromhex, defaults[tag])
                actions = list(der_elements(operations))
                attrs = list(der_elements(actions.pop(0)[1])) if actions else []
                if attrs and attrs[0][0][0] == 0x82:
                    if attrs.pop(0)[1] != descriptor:
                        raise ValueError("unexpected OPT-USIM template descriptor")
                fcp = tlv(0x82, descriptor) + tlv(0x83, fid) + b"".join(attr for attr, _ in attrs)
                operations = tlv(0xa1, fcp) + b"".join(action for action, _ in actions)
                field = tag[:-1] + tlv(tag[-1], operations)
            fields.append(field)
        element = tlv(0xb4, b"".join(fields))
    package.append(element)
    if element[0] == 0xb8:
        # This TS.48 USIM advertises ME calculation. Supply the optional
        # EF omitted from the standalone TCA template, before the OPL5G field.
        (_, contents), = der_elements((template_dir / "df5gs-v4.der").read_bytes())
        fields = [ts48_5gs_access(field) for field, _ in der_elements(contents) if field[0] != 0xab]
        position, = [i for i, field in enumerate(fields) if field[0] == 0xaa]
        fields.insert(position, tlv(0xa9, tlv(0xa1, calc_attributes) + tlv(0x83, me_calc_info)))
        package.append(tlv(0xbc, b"".join(fields)))
# TCA v3.3.1 PE-DF-SNPN contains only EF.PWS_SNPN. Create EF.NID by GFM.
# TS 31.102 §4.4.12.3: self-assigned test NID with digits 123456789A.
nid_fcp = bytes.fromhex("82044221000683024f028b036f0608800106880110")
nid = tlv(0x80, bytes.fromhex("7fd05fe0")) + tlv(0x62, nid_fcp) + tlv(0x81, bytes.fromhex("0121436587a9"))
package.insert(-1, tlv(0xa1, bytes.fromhex("a0058000810171") + tlv(0xa1, tlv(0x30, nid))))
(upp / "VESTA-USIM33.der").write_bytes(b"".join(package))
# TS 31.102 §§4.4.11.18, 20–21. Personalize the eDRX, satellite search and
# SNPN settings in a derivative of the original USIM33 test configuration.
usim33 = b"".join(package)
usim33_ust = with_services(ust + bytes([0x44, 0]), 136, 146)
policy_order = replace_ts48_file_data(usim33, [0xb3, 0xa8], tlv(0x83, usim33_ust),
                                     tlv(0x83, with_services(usim33_ust, 141, 144, 145)))
# 03 03 enables both NG-RAN RAT bits and selects a 20.48 s NR eDRX cycle
# (TS 24.008 table 10.5.5.32, NR connected to 5GCN).
for field, setting in ((0xb2, bytes([3, 3])), (0xb4, bytes([2])), (0xb5, bytes([0]))):
    attrs = tlv(0xa1, bytes.fromhex("8b036f0604"))
    old = tlv(field, attrs + tlv(0x83, bytes([0xff]) * len(setting)))
    new = tlv(field, attrs + tlv(0x83, setting))
    policy_order = replace_ts48_file_data(policy_order, [0xbc], old, new)
(upp / "VESTA-USIM33-5GS-SETTINGS.der").write_bytes(policy_order)

# TS 31.102 §§4.4.11.14–15: CAG range on the home PLMN and an
# individual CAG ID on another PLMN. All IDs are four-octet integers.
network_order = replace_ts48_file_data(usim33, [0xb3, 0xa8], tlv(0x83, usim33_ust),
                                       tlv(0x83, with_services(usim33_ust, 137, 138)))
cag_entries = bytes.fromhex("0c 00f110 03 00000010 00000020 08 42f618 00 01020304")
cag_list = len(cag_entries).to_bytes(2, "big") + cag_entries
# TS 24.501 §9.11.3.51: an MMTEL voice rule (30 seconds) and a match-all
# rule (1 minute). The tag 80 value begins at the first NAS rule length.
sor_cmci = tlv(0x80, bytes.fromhex("0002 0f 05 0002 21 ff"))
access = bytes.fromhex("8b036f0604")
for tag, old_size, old_size_field, value in [
    (0xaf, 2, b"", cag_list),
    (0xb0, 20, tlv(0x80, bytes([20])), sor_cmci),
]:
    old = tlv(tag, tlv(0xa1, access + old_size_field) + tlv(0x83, bytes([0xff]) * old_size))
    new = tlv(tag, tlv(0xa1, access + tlv(0x80, bytes([len(value)]))) + tlv(0x83, value))
    network_order = replace_ts48_file_data(network_order, [0xbc], old, new)
(upp / "VESTA-USIM33-CAG-SOR.der").write_bytes(network_order)

# TS 31.102 §4.4.11.17. EF.DRI carries both wait ranges, AOL=false and
# an HPLMN-ordered list of 001-01 and 246-81. TS 24.501 §9.11.3.84
# uses GPRS timers: 2–10 s for disaster roaming, 1–3 min for return.
dri_order = replace_ts48_file_data(usim33, [0xb3, 0xa8], tlv(0x83, usim33_ust),
                                  tlv(0x83, with_services(usim33_ust, 140)))
dri_data = bytes.fromhex("01 f0 01 05 21 23 00 80 06 00f110 42f618")
dri_access = bytes.fromhex("8b036f0604")
dri_original = tlv(0xb1, tlv(0xa1, dri_access) + tlv(0x83, bytes([0xff]) * 7))
dri_attrs = dri_access + tlv(0x80, bytes([len(dri_data)]))
dri_updated = tlv(0xb1, tlv(0xa1, dri_attrs) + tlv(0x83, dri_data))
(upp / "VESTA-USIM33-DRI.der").write_bytes(
    replace_ts48_file_data(dri_order, [0xbc], dri_original, dri_updated))

# SAIP v3.2 Annex A templates on the same TS.48 USIM and ISIM. Supply
# distinct data at the same FID in each ADF to verify the selected scope.
versions = {0xb2: 3, 0xb3: 4, 0xb4: 5, 0xb6: 9}
package = []
for encoded, content in der_elements((upp / "VESTA-SAIP32.der").read_bytes()):
    tag = encoded[0]
    if tag == 0xa0:
        fields = []
        for field, value in der_elements(content):
            if field[0] == 0xa6:
                versioned = {oid_prefix + bytes([n]) for n in versions.values()}
                field = tlv(0xa6, b"".join(tlv(6, oid + bytes([2])) if oid in versioned else raw
                                           for raw, oid in der_elements(value)))
            fields.append(field)
        encoded = tlv(tag, b"".join(fields))
    elif tag == 0xb0:
        # TCA §8.3.2: MF EF.PL retains its template defaults despite doNotCreate.
        encoded = tlv(tag, b"".join(tlv(0xa3, bytes.fromhex("8000")) if field[0] == 0xa3 else field
                                    for field, _ in der_elements(content)))
    elif tag in versions:
        oid = oid_prefix + bytes([versions[tag]])
        if content.count(tlv(0x81, oid)) != 1:
            raise ValueError("unexpected TS.48 file template OID")
        content = content.replace(tlv(0x81, oid), tlv(0x81, oid + bytes([2])))
        if tag == 0xb2:
            # TS 31.102 §4.6.4.1: XML coding 00 followed by at least one service byte.
            content += bytes.fromhex("bf2805a103c60101bf2909a10380010283020000")
        if tag == 0xb4:
            content += bytes.fromhex("bf5000bf5612a10b8202792183026ffe80010283038101a1")
        if tag == 0xb6:
            content += tlv(0xab, b"") + tlv(0xaf, bytes.fromhex("a10b8202792183026ffe80010283038101b2"))
        encoded = tlv(tag, content)
    package.append(encoded)
(upp / "VESTA-SAIP32-TEMPLATES.der").write_bytes(b"".join(package))
# TS 31.103 §4.5 and TS 31.102 §4.6.4. A shared DF.MCS with no nested
# services needs a readable MST and has no configuration data objects.
mcs_package = []
for encoded, content in der_elements(b"".join(package)):
    if encoded[0] == 0xb2:
        default_mst = bytes.fromhex("bf2909a10380010283020000")
        if content.count(default_mst) != 1:
            raise ValueError("missing template MCS service table")
        # Explicit MF.ARR record 8 grants READ to PIN and administration to ADM1.
        content = content.replace(default_mst, bytes.fromhex("bf290ea1088b032f060880010283020000"))
        encoded = tlv(0xb2, content)
    elif encoded[0] == 0xb5:
        if content.count(ist) != 1:
            raise ValueError("unexpected ISIM service table")
        encoded = tlv(0xb5, content.replace(ist, ist[:-6] + bytes([ist[-6] | 0x40]) + ist[-5:]))
    mcs_package.append(encoded)
(upp / "VESTA-ISIM-MCS.der").write_bytes(b"".join(mcs_package))
# TS 31.102 §4.6.4. Personalize the same eleven XML objects for each
# combination of USIM and ISIM advertising the shared DF.TELECOM service.
mcs_fixtures = ROOT / "crates/vesta-testkit/fixtures/mcs"
mcs_objects = b"".join(tlv(tag, (mcs_fixtures / f"{tag:02x}.xml").read_bytes())
                       for tag in range(0x80, 0x8b))
mcs_arr = bytes.fromhex("8b032f0608")
mcs_table = bytes([0xbf]) + tlv(0x29, tlv(0xa1, mcs_arr + tlv(0x80, b"\x03"))
                          + tlv(0x83, bytes.fromhex("00ff07")))
mcs_config = bytes([0xbf]) + tlv(0x2a, tlv(0xa1, mcs_arr + tlv(0x80, len(mcs_objects).to_bytes(2, "big")))
                           + tlv(0x83, mcs_objects))
for name, usim_mcs, isim_mcs in (("USIM", True, False), ("ISIM", False, True), ("SHARED", True, True)):
    order = []
    for field, value in der_elements(b"".join(package)):
        if field[0] == 0xb2:
            if not value.endswith(default_mst):
                raise ValueError("unexpected end of PE-TELECOM")
            field = tlv(0xb2, value[:-len(default_mst)] + mcs_table + mcs_config)
        elif field[0] == 0xb3 and usim_mcs:
            if value.count(ust) != 1:
                raise ValueError("unexpected MCS USIM service table")
            field = tlv(0xb3, value.replace(ust, with_services(ust, 109)))
        elif field[0] == 0xb5 and isim_mcs:
            if value.count(ist) != 1:
                raise ValueError("unexpected MCS ISIM service table")
            field = tlv(0xb5, value.replace(ist, ist[:-7] + with_services(ist[-7:], 15)))
        order.append(field)
    (upp / f"VESTA-{name}-MCS-CONFIG.der").write_bytes(b"".join(order))
ber_end = bytes.fromhex("aa07a005800081011f")
if not ber_profile.endswith(ber_end):
    raise ValueError("unexpected TS.48 BER-TLV profile end")
mms_applet = (ROOT / "crates/vesta-testkit/fixtures/javacard/mms.der").read_bytes()
(upp / "VESTA-MMS-TRANSFER.der").write_bytes(mms_profile[:-len(ber_end)] + mms_applet + ber_end)
file_applet = (ROOT / "crates/vesta-testkit/fixtures/javacard/file-event.der").read_bytes()
(upp / "VESTA-FILE-EVENT.der").write_bytes(ber_profile[:-len(ber_end)] + file_applet + ber_end)
# GBA_U on both NAAs. The published ISIM already has EF.GBABP and EF.GBANL.
if base.count(ist) != 1:
    raise ValueError("unexpected TS.48 IST")
# TS 31.103 §§4.2.7 and 5.2.10. Advertise ISIM Digest for the
# subscription paired with the test issuer credential provider.
digest_ist = ist[:-7] + with_services(ist[-7:], 3)
(upp / "VESTA-ISIM-DIGEST.der").write_bytes(base.replace(ist, digest_ist))
# TS 31.103 §4.2.20: one WWSF URI record, advertised by IST service 20.
if ber_profile.count(ist) != 1 or ber_profile.count(ber_ust) != 1:
    raise ValueError("unexpected TS.48 BER-TLV service tables")
webrtc = ber_profile.replace(ist, ist[:-5] + bytes([0x08]) + ist[-4:])
uri = tlv(0x80, b"sip:wwsf1.example.test")
web_fcp = bytes.fromhex("8204422100") + bytes([len(uri)]) + bytes.fromhex("83026ffa8b036f0601")
web_files = tlv(0x80, bytes.fromhex("7fb0"))
web_files += tlv(0x62, web_fcp + tlv(0x80, bytes([len(uri)])) + tlv(0x88, b"")) + tlv(0x81, uri)
web_gfm = tlv(0xa1, bytes.fromhex("a00381012a") + tlv(0xa1, tlv(0x30, web_files)))
(upp / "VESTA-ISIM-WEBRTC.der").write_bytes(webrtc[:-len(ber_end)] + web_gfm + ber_end)

# TS 31.103 §§4.2.12–15, 4.4.1. Personalize all combinations of IST 6–8.
for mask in range(8):
    storage, reports, over_ip = (bool(mask & bit) for bit in (1, 2, 4))
    # Align the USIM requirement for the shared DF.TELECOM/PSISMSC with
    # the ISIM order. TS.48 already sets UST 12 (TS 31.102 §4.5.9).
    sms_ust = with_services(ust, 91) if over_ip else ust
    source = sms_over_ip_base if over_ip else base
    sms_base = source.replace(ust, sms_ust).replace(ist, ist[:-7] + bytes([1 | mask << 5]) + ist[-6:])
    sms_package = []
    for element, body in der_elements(sms_base):
        if element[0] == 0xb6 and over_ip:
            fields = []
            for field, _ in der_elements(body):
                if field[0] == 0xa7:
                    # In this ISIM EF.ARR record 2 grants PIN read/update,
                    # ADM activation/deactivation. Override the template rule.
                    for number, required in ((3, storage), (4, True), (5, storage), (6, reports)):
                        if required:
                            attrs = bytes.fromhex("8b036f0602")
                            # TS 31.103 §4.2.14 requires record identifier 00
                            # for an unused report in the TS.48-derived order.
                            if number == 6:
                                attrs += bytes.fromhex("a504c10200ff")
                            fields.append(tlv(0xa0 + number, tlv(0xa1, attrs)))
                fields.append(field)
            element = tlv(0xb6, b"".join(fields))
        sms_package.append(element)
    (upp / f"VESTA-ISIM-SMS-{mask}.der").write_bytes(b"".join(sms_package))

gba_ust = with_services(ust, 68, 76)
gba = base.replace(ust, gba_ust)
gba = gba.replace(ist, ist[:-7] + bytes([ist[-7] | 0x0a]) + ist[-6:])
# Require both GBA contexts in the Profile Header.
service_list = bytes.fromhex("a5088100820083009100")
required_gba = bytes.fromhex("a50c810082008300870088009100")
header_end = 3 + gba[2]
header = gba[3:header_end]
if gba[:2] != bytes.fromhex("a081") or header.count(service_list) != 1:
    raise ValueError("unexpected TS.48 Profile Header")
gba = tlv(0xa0, header.replace(service_list, required_gba)) + gba[header_end:]
# These FID-addressed GBA and MBMS files have no assigned SFI in the template.
files = tlv(0x80, bytes.fromhex("7fd0"))
for fcp in ("8202412183026fd68b036f0602800164", "82044221006483026fda8b036f06048001c8",
            "82044221001083026fd78b036f0604800110"):
    files += tlv(0x62, bytes.fromhex(fcp + "8800"))
# Both applications authorize the same NAF Key Centre through their own EF.NAFKCA.
def naf_key_centre(arr_record):
    # TS 31.102 §4.2.87 / TS 31.103 §4.2.11: READ PIN, UPDATE/ACTIVATE/DEACTIVATE ADM.
    fields = bytes.fromhex("82044221002083026fdd") + tlv(0x8b, bytes([0x6f, 6, arr_record]))
    return (tlv(0x62, fields + bytes.fromhex("8001208800"))
            + tlv(0x81, tlv(0x80, b"naf.example").ljust(32, bytes([255]))))

# Reuse each application's service-table rule in its own EF.ARR.
files += naf_key_centre(4)
isim_files = tlv(0x80, bytes.fromhex("7fb0")) + naf_key_centre(1)
gfm = tlv(0xa1, bytes.fromhex("a00381012a") + tlv(0xa1, tlv(0x30, files) + tlv(0x30, isim_files)))
(upp / "VESTA-GBA.der").write_bytes(gba[:-len(end)] + gfm + end)
# Provision TS 31.102 service 101 and DF.ProSe for the PC3ch order.
prose_gba = gba.replace(gba_ust, gba_ust[:12] + bytes([gba_ust[12] | 0x10]) + gba_ust[13:])
prose_files = bytes.fromhex("80027fd062108202782183025f908b036f0601c60101")
prose_config = tlv(0x80, b"192.0.2.1") + bytes.fromhex("81030000018203000001")
for fid, value in [(0x10, bytes.fromhex("8001")), (0x11, prose_config)]:
    fcp = bytes.fromhex("8202412183024f") + bytes([fid]) + bytes.fromhex("8b036f06048001") + bytes([len(value)])
    prose_files += tlv(0x62, fcp) + tlv(0x81, value)
prose_pe = tlv(0xa1, bytes.fromhex("a0058000810163") + tlv(0xa1, tlv(0x30, prose_files)))
(upp / "VESTA-PROSE-GBA.der").write_bytes(prose_gba[:-len(end)] + gfm + prose_pe + end)

applet = (ROOT / "crates/vesta-testkit/fixtures/javacard/cla.der").read_bytes()
# The CAP fixture and GBA file management element both use PE ID 42.
if applet[4:11] != bytes.fromhex("a005800081012a"):
    raise ValueError("unexpected CLA fixture header")
applet = applet[:10] + bytes([43]) + applet[11:]
(upp / "VESTA-GBA-APPLET.der").write_bytes(gba[:-len(end)] + gfm + applet + end)
# TS 31.102 services 68 and 69. Two 20-byte MSK records hold distinct key
# domains/groups, and each 96-byte MUK record holds one BM-SC's identifiers.
mbms_ust = with_services(ust, 68, 69)
mbms = base.replace(ust, mbms_ust)
header_end = 3 + mbms[2]
mbms = tlv(0xa0, mbms[3:header_end].replace(service_list, bytes.fromhex("a50c810082008300870089009100"))) + mbms[header_end:]
mbms_files = tlv(0x80, bytes.fromhex("7fd0"))
for fcp in ("8202412183026fd68b036f0602800164",
            "82044221006483026fda8b036f06048001c8",
            "82044221001483026fd78b036f0604800128",
            "82044221006083026fd88b036f06048001c0"):
    mbms_files += tlv(0x62, bytes.fromhex(fcp + "8800"))
mbms_gfm = tlv(0xa1, bytes.fromhex("a00381012a") + tlv(0xa1, tlv(0x30, mbms_files)))
(upp / "VESTA-MBMS.der").write_bytes(mbms[:-len(end)] + mbms_gfm + end)
# TS.48 USIM PE 8 references its local PIN in PE 10.
pin_header = bytes.fromhex("a222a005800081010a")
if base.count(pin_header) != 1 or not base.endswith(end):
    raise ValueError("unexpected TS.48 USIM PIN definition")
offset = base.index(pin_header)
(upp / "VESTA-MISSING-PIN.der").write_bytes(
    base[:offset] + base[offset + 36:])
# Keep the ASN.1 valid for independent SM-DP+ implementations. TUAK requires
# 32 octets of TOPc, while the USIM test algorithm in PE 11 supplies 16.
aka_header = bytes.fromhex("a435a005800081010ba12ca12a800103")
if base.count(aka_header) != 1:
    raise ValueError("unexpected TS.48 USIM AKA parameters")
(upp / "VESTA-INVALID-AKA.der").write_bytes(base.replace(aka_header, aka_header[:-1] + b"\x02"))
if not base.endswith(end):
    raise ValueError("unexpected TS.48 fixture ending")
ara_commands = (ROOT / "crates/vesta-testkit/fixtures/ara-store-data.der").read_bytes()
(upp / "VESTA-ARA.der").write_bytes(base[:-len(end)] + ara_commands + end)
# Keep the original 38-byte rule and reserve space for part of a second rule.
[(_, ara_body)] = der_elements(ara_commands)
[(ara_header, _), (_, instances)] = der_elements(ara_body)
[(_, fields)] = der_elements(instances)
quota = tlv(0xef, bytes.fromhex("c7020020 c802004c d7020010 d8020040"))
quota_instance = b"".join(field + (quota if field[0] == 0xc9 else b"")
                         for field, _ in der_elements(fields))
quota_pe = tlv(0xa8, ara_header + tlv(0xa2, tlv(0x30, quota_instance)))
(upp / "VESTA-ARA-QUOTA.der").write_bytes(base[:-len(end)] + quota_pe + end)


# Disposable SSD, KVN 30, fixture ENC/MAC/DEK bytes 00..2F.
domain = (ROOT / "crates/vesta-testkit/fixtures/security-domain.der").read_bytes()
(upp / "VESTA-DOMAIN.der").write_bytes(base[:-len(end)] + domain + end)

[(_, domain_body)] = der_elements(domain)
ram = tlv(0xef, bytes.fromhex("c7020800 d7020400"))
ram_domain = tlv(0xa6, b"".join(tlv(0xa1, value + ram) if field[0] == 0xa1 else field
                               for field, value in der_elements(domain_body)))
(upp / "VESTA-SSD-RAM-QUOTA.der").write_bytes(base[:-len(end)] + ram_domain + end)

# Charge the ARA-M to an explicit SSD with both RAM and NVM grants.
grants = tlv(0xef, bytes.fromhex("82020200 83020200"))
grant_domain = tlv(0xa6, b"".join(tlv(0xa1, value + grants) if field[0] == 0xa1 else field
                                 for field, value in der_elements(domain_body)))
owner = tlv(0x4f, bytes.fromhex("f056455354d0"))
owned = b"".join((owner if field[0] == 0x82 else b"") + field for field, _ in der_elements(quota_instance))
owned_pe = tlv(0xa8, ara_header + tlv(0xa2, tlv(0x30, owned)))
(upp / "VESTA-ARA-GRANT.der").write_bytes(base[:-len(end)] + grant_domain + owned_pe + end)

# The private NVM quota includes the encoded SSD fields after the PE header.
def ssd_private_profile(source, max_growth, reserved_growth):
    [(_, fields)] = der_elements(source)
    [(header, _), (_, instance), (keys, _)] = der_elements(fields)

    def encode(limit, reserve):
        private = tlv(0xef, bytes.fromhex("c7020800 d7020400") +
                      tlv(0xc8, limit.to_bytes(2, "big")) + tlv(0xd8, reserve.to_bytes(2, "big")))
        return tlv(0xa1, b"".join(field + (private if field[0] == 0xc9 else b"")
                                 for field, _ in der_elements(instance)))

    prepaid = len(encode(0, 0)) + len(keys)
    return tlv(0xa6, header + encode(prepaid + max_growth, prepaid + reserved_growth) + keys)


ssd_private = ssd_private_profile(domain, 88, 64)
(upp / "VESTA-SSD-PRIVATE-QUOTA.der").write_bytes(base[:-len(end)] + ssd_private + end)

# The dynamic-loading order contains the management SD and no Java Card package.
# Reuse the disposable fixture's SCP03 key list, with Authorized Management
# (byte two, bit seven) explicitly granted to this SSD only.
domain_ids = (tlv(0x4f, bytes.fromhex("a0000001515350"))
              + tlv(0x4f, bytes.fromhex("a000000151535041"))
              + tlv(0x4f, bytes.fromhex("f056455354d0")))
def scp03_configuration(incoming=None, outgoing=None):
    protocols = bytes.fromhex("81020300")
    if incoming is not None:
        protocols += tlv(0x82, incoming)
    if outgoing is not None:
        protocols += tlv(0x87, outgoing)
    return tlv(0x83, bytes([15])) + tlv(0xc9, protocols)


configuration = scp03_configuration()
header = tlv(0xa0, bytes.fromhex("800081016f"))
original_fields = header + tlv(0xa1, domain_ids + tlv(0x82, bytes([0x80])) + configuration)
key_offset = domain.index(original_fields) + len(original_fields)
keys = domain[key_offset:]
if domain != tlv(0xa6, original_fields + keys) or keys[:1] != bytes([0xa2]):
    raise ValueError("unexpected test security domain format")
def write_s16_profile(bits, key_objects):
    parameters = tlv(0x83, bytes([15])) + tlv(0xc9, bytes.fromhex("81020301"))
    sd = tlv(0xa6, header + tlv(0xa1, domain_ids + tlv(0x82, bytes([0x80])) + parameters) + key_objects)
    (upp / f"VESTA-DOMAIN-S16-{bits}.der").write_bytes(base[:-len(end)] + sd + end)


write_s16_profile(128, keys)
# Each supplementary domain advertises its own random-challenge response mode.
response_domains = bytearray()
for index, option in enumerate((0x20, 0x60, 0x21, 0x61)):
    ids = domain_ids[:-1] + bytes([0xd0 + index])
    parameters = tlv(0x83, bytes([15])) + tlv(0xc9, tlv(0x81, bytes([3, option])))
    install = tlv(0xa1, ids + tlv(0x82, bytes.fromhex("800400")) + parameters)
    pe_header = tlv(0xa0, bytes.fromhex("80008101") + bytes([0x6f + index]))
    response_domains.extend(tlv(0xa6, pe_header + install + keys))
# Extra registry entries make a GET STATUS page fill its 256-byte
# plaintext window, so its R-MAC must travel in a later GET RESPONSE.
for index in range(13):
    aid = bytes.fromhex("f056455355") + bytes(8) + bytes([index])
    ids = domain_ids[:-8] + tlv(0x4f, aid)
    install = tlv(0xa1, ids + tlv(0x82, bytes([0x80])) + configuration)
    pe_header = tlv(0xa0, bytes.fromhex("80008101") + bytes([0x73 + index]))
    response_domains.extend(tlv(0xa6, pe_header + install))
(upp / "VESTA-DOMAIN-RESPONSES.der").write_bytes(base[:-len(end)] + response_domains + end)
# A valid SSD encoding with the eUICC-prohibited Card Lock privilege.
locked_sd = tlv(0xa6, header + tlv(0xa1, domain_ids + tlv(0x82, bytes([0x90])) + configuration) + keys)
(upp / "VESTA-CARD-LOCK.der").write_bytes(base[:-len(end)] + locked_sd + end)
# Synthetic public components exercise the E0 directory without any RSA operation.
if keys != tlv(0xa2, keys[2:]):
    raise ValueError("expected short-form A2 in the bundled SSD fixture")
rsa_parts = b"".join(tlv(0x30, tlv(0x80, bytes([kind])) + tlv(0x86, value))
                     for kind, value in [(0xa0, bytes.fromhex("010001")), (0xa1, bytes([0xa5]) * 256)])
rsa_public = tlv(0x30, bytes.fromhex("950182820104830120") + tlv(0x30, rsa_parts))
rsa_domain = tlv(0xa6, original_fields + tlv(0xa2, keys[2:] + rsa_public))
(upp / "VESTA-DOMAIN-RSA-INFO.der").write_bytes(base[:-len(end)] + rsa_domain + end)
# Independent pySim fixtures for the other two SCP03 key lengths.
for width, version in ((24, 0x31), (32, 0x32)):
    records = bytearray()
    for slot, usage in enumerate((0x18, 0x14, 0x48)):
        key = bytes(16 * slot + i % 16 for i in range(width))
        component = tlv(0x30, tlv(0x80, bytes([0x88])) + tlv(0x86, key))
        records.extend(tlv(0x30, tlv(0x95, bytes([usage])) + tlv(0x82, bytes([1 + slot]))
                           + tlv(0x83, bytes([version])) + tlv(0x30, component)))
    write_s16_profile(width * 8, tlv(0xa2, records))
    wide_domain = tlv(0xa6, original_fields + tlv(0xa2, records))
    (upp / f"VESTA-DOMAIN-{width * 8}.der").write_bytes(base[:-len(end)] + wide_domain + end)
sd_data = bytes.fromhex("420312345645034142435f500b") + b"vesta.local"
# The discretionary sibling in Card Data must not be included in SELECT FCI.
sd_data += tlv(0x66, bytes.fromhex("5301ee730906072a864886fc6b01"))
personalization = tlv(0xa3, tlv(4, bytes([0, 0x70, len(sd_data)]) + sd_data))
manager = tlv(0xa6, header + tlv(0xa1, domain_ids + tlv(0x82, bytes.fromhex("804000"))
                                  + configuration) + keys + personalization)
(upp / "VESTA-DOMAIN-LOAD.der").write_bytes(base[:-len(end)] + manager + end)
trusted_manager = tlv(0xa6, header + tlv(0xa1, domain_ids + tlv(0x82, bytes.fromhex("80c000"))
                                          + configuration) + keys + personalization)
(upp / "VESTA-GP-ONLINE.der").write_bytes(base[:-len(end)] + trusted_manager + end)

# GP UICC Configuration §6. The Authorized Management domain owns the token
# and receipt keys. Its child uses its own SCP03 keys for delegated requests.
def write_delegated_profile(scheme, token_components):
    symmetric_type = 0x88 if scheme == "aes" else 0x80
    receipt_component = tlv(0x30, tlv(0x80, bytes([symmetric_type])) + tlv(0x86, bytes(range(32, 48))))
    records = keys[2:] + tlv(0x30, bytes.fromhex("950181820101830170") + tlv(0x30, token_components))
    records += tlv(0x30, bytes.fromhex("950144820101830171") + tlv(0x30, receipt_component))
    authority = tlv(0xa6, header + tlv(0xa1, domain_ids + tlv(0x82, bytes.fromhex("806080")) + configuration)
                    + tlv(0xa2, records) + personalization)
    actor = domain_ids[:-1] + bytes([0xd1]) + tlv(0x4f, bytes.fromhex("f056455354d0"))
    child = tlv(0xa6, tlv(0xa0, bytes.fromhex("8000810170"))
                + tlv(0xa1, actor + tlv(0x82, bytes.fromhex("a00000")) + configuration) + keys)
    (upp / f"VESTA-DELEGATED-{scheme.upper()}.der").write_bytes(base[:-len(end)] + authority + child + end)


for name, kind in (("tdes", 0x80), ("aes", 0x88)):
    write_delegated_profile(name, tlv(0x30, tlv(0x80, bytes([kind])) + tlv(0x86, bytes(range(16)))))

# GP UICC Configuration KVN 73 / KID 01 belongs to the Load File DAP verifier.
for kind, width, name in ((0x88, 32, "AES"), (0x80, 16, "TDES")):
    component = tlv(0x30, tlv(0x80, bytes([kind])) + tlv(0x86, bytes(range(width))) + tlv(0x87, bytes([4])))
    dap = tlv(0x30, bytes.fromhex("950184820101830173") + tlv(0x30, component))
    mandated = b""
    if name == "AES":
        # A distinct personalized domain mandates its own DAP for every package.
        ids = domain_ids[:-1] + bytes([0xd1])
        extra_header = tlv(0xa0, bytes.fromhex("8000810170"))
        extra_component = tlv(0x30, tlv(0x80, bytes([0x88])) + tlv(0x86, bytes(range(64, 80))))
        extra_key = tlv(0x30, bytes.fromhex("950184820101830173") + tlv(0x30, extra_component))
        mandated = tlv(0xa6, extra_header + tlv(0xa1, ids + tlv(0x82, bytes([0xc1])) + configuration)
                        + tlv(0xa2, extra_key))
    for ciphered in (False, True):
        key_list = keys[2:] + dap
        privilege = bytes.fromhex("c04040" if ciphered else "c04000")
        if ciphered:
            size = 24 if kind == 0x88 else 16
            component = tlv(0x30, tlv(0x80, bytes([kind])) + tlv(0x86, bytes(range(32, 32 + size))) + tlv(0x87, bytes([4])))
            key_list += tlv(0x30, bytes.fromhex("950148820101830175") + tlv(0x30, component))
        verifier = tlv(0xa6, header + tlv(0xa1, domain_ids + tlv(0x82, privilege) + configuration)
                      + tlv(0xa2, key_list) + personalization)
        order = "CIPHERED-LOAD" if ciphered else "LOAD-DAP"
        (upp / f"VESTA-{order}-{name}.der").write_bytes(base[:-len(end)] + verifier + mandated + end)
        if ciphered and name == "TDES":
            parent_aid = bytes.fromhex("f056455354d0")
            child_ids = domain_ids[:-1] + bytes([0xd2]) + tlv(0x4f, parent_aid)
            child = tlv(0xa6, tlv(0xa0, bytes.fromhex("8000810171"))
                        + tlv(0xa1, child_ids + tlv(0x82, privilege) + scp03_configuration(bytes([0, 0x80])))
                        + tlv(0xa2, key_list))
            # An equally privileged sibling accepts applications only.
            sibling_ids = domain_ids[:-1] + bytes([0xd3]) + tlv(0x4f, parent_aid)
            sibling = tlv(0xa6, tlv(0xa0, bytes.fromhex("8000810172"))
                          + tlv(0xa1, sibling_ids + tlv(0x82, privilege) + scp03_configuration(bytes([0x80, 0])))
                          + tlv(0xa2, key_list))
            (upp / "VESTA-CROSS-LOAD.der").write_bytes(base[:-len(end)] + manager + child + sibling + end)

# Keep each DAP signing key in the lab. Only its public components enter the UPP.
for name in ("rsa1024", "rsa2048", *CURVES):
    path = lab / f"dap-{name}.pem"
    if name in CURVES:
        curve = CURVES[name]
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{curve.openssl_name}",
                        "-out", path], check=True)
        public = subprocess.check_output(["openssl", "pkey", "-in", path, "-pubout", "-outform", "DER"])
        (_, spki), = der_elements(public)
        _, (bits, point) = der_elements(spki)
        if bits[0] != 3 or len(point) != 2 + 2 * ((curve.bits + 7) // 8) or point[:2] != bytes([0, 4]):
            raise ValueError(f"unexpected {name} SubjectPublicKeyInfo")
        parts = [(0xb0, point[1:]), (0xf0, bytes([curve.reference]))]
    else:
        width = int(name[3:])
        subprocess.run(["openssl", "genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt",
                        f"rsa_keygen_bits:{width}", "-out", path], check=True)
        public = subprocess.check_output(["openssl", "rsa", "-in", path, "-RSAPublicKey_out",
                                          "-outform", "DER"], stderr=subprocess.DEVNULL)
        (_, body), = der_elements(public)
        (_, modulus), (_, exponent) = der_elements(body)
        parts = [(0xa0, exponent), (0xa1, modulus.lstrip(bytes(1)))]
    components = b"".join(tlv(0x30, tlv(0x80, bytes([tag])) + tlv(0x86, value)) for tag, value in parts)
    if name in ("rsa1024", "rsa2048", "p256"):
        write_delegated_profile(name, components)
    dap = tlv(0x30, bytes.fromhex("950184820101830173") + tlv(0x30, components))
    verifier = tlv(0xa6, header + tlv(0xa1, domain_ids + tlv(0x82, bytes.fromhex("c04000")) + configuration)
                   + tlv(0xa2, keys[2:] + dap) + personalization)
    (upp / f"VESTA-LOAD-DAP-{name.upper()}.der").write_bytes(base[:-len(end)] + verifier + end)

# Public test keys for a dedicated SCP80 SSD and a shared-file-system RFM.
ota_keys = bytearray()
for index in (1, 2):
    material = bytes(range(16 * (index - 1), 16 * index))
    component = tlv(0x30, tlv(0x80, bytes([0x88])) + tlv(0x86, material))
    ota_keys += tlv(0x30, bytes.fromhex("950100") + tlv(0x82, bytes([index]))
                    + bytes.fromhex("83010185050000000003") + tlv(0x30, component))
ota_sd = tlv(0xa6, header + tlv(0xa1, domain_ids + bytes.fromhex("82018083010fc90481028000"))
             + tlv(0xa2, ota_keys))
ota_rfm = tlv(0xa7, bytes.fromhex("a00580008101704f07f056455354d0014f06f056455354d0")
              + bytes.fromhex("a00a0403b0ff010403b0ff02810116040100040100"))
ota_files = bytes.fromhex("8000621482044221000a83022f708b032f060a80010a8800810a80017f90008401329000")
ota_files += bytes.fromhex("62128202412183022f718b032f7001800102880081021234")
ota_files += tlv(0x62, bytes.fromhex("8202792183022f728b032f70018001088800"))
ota_files += tlv(0x62, bytes.fromhex("82044621000383022f738b032f70018001068800")) + tlv(0x81, bytes(6))
ota_files += tlv(0x62, bytes.fromhex("8202782183027f738b032f7001c60101"))
ota_gfm = tlv(0xa1, bytes.fromhex("a0058000810171") + tlv(0xa1, tlv(0x30, ota_files)))
# USIM services 70 and 113 enable USSD downloads and SMS-PP IMS addresses.
ota_services = bytearray(ust)
ota_services[8] |= 0x20
ota_services[14] |= 1
ota_base = base.replace(ust, ota_services)
(upp / "VESTA-OTA-RFM.der").write_bytes(ota_base[:-len(end)] + ota_sd + ota_rfm + ota_gfm + end)

# SSD RAM policy on a separate TAR, with ciphering and counter required.
ram_options = tlv(0xea, tlv(0x80, bytes.fromhex("010000000002011603c0000300")))
ram_sd = tlv(0xa6, header + tlv(0xa1, domain_ids + bytes.fromhex("82018083010fc90481028000")
                                + ram_options) + tlv(0xa2, ota_keys))
(upp / "VESTA-RAM.der").write_bytes(ota_base[:-len(end)] + ram_sd + ota_rfm + ota_gfm + end)

# A dual-protocol SSD with distinct OTA and terminal DEKs. RAM key creation
# uses the incoming command's version; replacement uses the destination DEK.
ota_dek = tlv(0x30, tlv(0x80, bytes([0x88])) + tlv(0x86, bytes(range(48, 64))))
ota_dek = tlv(0x30, bytes.fromhex("950100820103830101") + tlv(0x30, ota_dek))
ram_key_sd = tlv(0xa6, header + tlv(0xa1, domain_ids + bytes.fromhex("82018083010f")
                                    + tlv(0xc9, bytes.fromhex("8102030081028000")) + ram_options)
                 + tlv(0xa2, ota_keys + ota_dek + keys[2:]))
(upp / "VESTA-RAM-KEY.der").write_bytes(ota_base[:-len(end)] + ram_key_sd + ota_rfm + ota_gfm + end)
ram_key_quota = ssd_private_profile(ram_key_sd, 49, 32)
(upp / "VESTA-RAM-KEY-QUOTA.der").write_bytes(ota_base[:-len(end)] + ram_key_quota + ota_rfm + ota_gfm + end)

# GP §11.1.8 extended types. SAIP §8.6.3 assigns macLength only to AES KID.
extended_records = bytearray()
for _, record in der_elements(ota_keys + ota_dek + keys[2:]):
    *attributes, (_, components) = der_elements(record)
    (_, component), = der_elements(components)
    (_, kind), (material, _) = der_elements(component)
    attrs = {raw[0]: value for raw, value in attributes}
    kid = (attrs[0x83], attrs[0x82]) == (bytes([1]), bytes([2]))
    length = b"" if kid else tlv(0x87, bytes([0, 255]))
    extended = tlv(0x30, tlv(0x80, bytes([255]) + kind) + material + length)
    extended_records.extend(tlv(0x30, b"".join(raw for raw, _ in attributes) + tlv(0x30, extended)))
(_, ram_fields), = der_elements(ram_key_sd)
ram_header, ram_instance, _ = der_elements(ram_fields)
extended_sd = tlv(0xa6, ram_header[0] + ram_instance[0] + tlv(0xa2, extended_records))
(upp / "VESTA-RAM-EXTENDED-KEY.der").write_bytes(ota_base[:-len(end)] + extended_sd + ota_rfm + ota_gfm + end)

# Two RAM domains address the same EF.RMA record. Only the second has ADM1 read access.
record_aid = bytes.fromhex("f056455354d2")
record_ids = domain_ids[:-len(record_aid)] + record_aid
record_policy = bytes.fromhex("010000000002011603c0000400")
record_options = tlv(0xea, tlv(0x80, record_policy) + tlv(0x81, bytes.fromhex("00040200010000")))
record_sd = tlv(0xa6, bytes.fromhex("a0058000810172") + tlv(0xa1, record_ids
                + bytes.fromhex("82018083010fc90481028000") + record_options) + tlv(0xa2, ota_keys))
action = bytes.fromhex("8103072100820281028d0404524d41")
adm1 = bytes.fromhex("800101a40683010a950108")
record_files = tlv(0x80, bytes.fromhex("7f10"))
record_files += tlv(0x62, bytes.fromhex("82044221000b83026fee8b032f060a80010b8800")) + tlv(0x81, adm1)
record_files += tlv(0x62, bytes.fromhex("82044221001483026f538b036fee018001148800"))
record_files += tlv(0x81, (bytes([len(action)]) + action).ljust(20, bytes([0xff])))
record_gfm = tlv(0xa1, bytes.fromhex("a0058000810173") + tlv(0xa1, tlv(0x30, record_files)))
# Exercise RAM bearers independently of the four TS.48 RFM instances.
ram_only = without_profile_elements(ota_base[:-len(end)], {25, 26, 27, 28})
assert all(element[0] != 0xa7 for element, _ in der_elements(ram_only))
(upp / "VESTA-RAM-RECORD.der").write_bytes(ram_only + ram_sd + record_sd + record_gfm + end)

ram_manager = tlv(0xa6, header + tlv(0xa1, domain_ids + bytes.fromhex("820380400083010fc90481028000")
                                     + ram_options) + tlv(0xa2, ota_keys))
(upp / "VESTA-RAM-CONTENT.der").write_bytes(ota_base[:-len(end)] + ram_manager + ota_rfm + ota_gfm + end)
(upp / "VESTA-GP-DELEGATED.der").write_bytes(delegated_profile(
    ota_base[:-len(end)], end, domain_ids, keys[2:], ram_options, ota_keys, ota_rfm, tlv))


# Exercise the same management keyset and privileges starting in SELECTABLE.
selectable = tlv(0x83, bytes([7])) + tlv(0xc9, bytes.fromhex("81020300"))
selectable_manager = tlv(0xa6, header + tlv(0xa1, domain_ids + tlv(0x82, bytes.fromhex("804000"))
                                             + selectable) + keys + personalization)
(upp / "VESTA-DOMAIN-LIFECYCLE.der").write_bytes(base[:-len(end)] + selectable_manager + end)

# TCA §8.6.2 gives the first SD ownership of default-associated applets.
# Insert the S8 test SD before the published SCP80 SD, and install Echo.
domain_marker = bytes.fromhex("a6820165a0058000810118a1484f07a0000001515350")
if base.count(domain_marker) != 1:
    raise ValueError("unexpected TS.48 security domain")
# Personalize the TS.48 MNO-SD, while the authenticated installer remains a distinct SSD.
start = base.index(domain_marker)
size = int.from_bytes(base[start + 2:start + 4], "big")
mno_body = base[start + 4:start + 4 + size]
key_start = 7 + 74  # Published PE header and instance TLVs.
if mno_body[key_start:key_start + 3] != bytes.fromhex("A281D8"):
    raise ValueError("unexpected TS.48 MNO-SD key list")
original_keys = mno_body[key_start + 3:key_start + 3 + 216]
# The metadata order uses the issuer's existing RAM TARs with known lab SCP80 keys.
metadata_issuer = tlv(0xa6, mno_body[:key_start] + tlv(0xa2, ota_keys)
                      + mno_body[key_start + 3 + len(original_keys):])
issuer_profile = base[:start] + metadata_issuer + base[start + 4 + size:]
(upp / "VESTA-RAM-METADATA.der").write_bytes(issuer_profile)
(upp / "VESTA-RAM-ARA.der").write_bytes(issuer_profile[:-len(end)] + ara_commands + end)
for kind, name in ((0x88, "AES"), (0x80, "TDES")):
    component = tlv(0x80, bytes([kind])) + tlv(0x86, bytes(range(24)))
    if kind == 0x88:
        component += tlv(0x87, bytes([4]))
    dap_key = tlv(0x30, bytes.fromhex("950114820102830111") + tlv(0x30, tlv(0x30, component)))
    new_mno = tlv(0xa6, mno_body[:key_start] + tlv(0xa2, original_keys + dap_key)
                  + mno_body[key_start + 3 + len(original_keys):])
    keyed = base[:start] + new_mno + base[start + 4 + size:-len(end)]
    (upp / f"VESTA-DAP-{name}.der").write_bytes(keyed + manager + end)
    if name == "AES":
        # TCA 8.6.3 excludes PE-Application from online parameter verification.
        echo_pe = (ROOT / "crates/vesta-testkit/fixtures/javacard/echo.der").read_bytes()
        ids = b"".join(tlv(0x4f, bytes.fromhex(a)) for a in ("F056455354", "F05645535401", "F0564553540102"))
        toolkit = tlv(0x80, bytes.fromhex("2000000000000000")) + tlv(0xc3, bytes.fromhex("AABBCCDD"))
        grant = tlv(0x81, bytes.fromhex("0004020000040411223344"))
        params = tlv(0x30, ids + bytes.fromhex("820100C900") + tlv(0xea, toolkit + grant))
        signed_pe = tlv(0xa8, bytes.fromhex("A005800081012B") + tlv(0xa2, params))
        (upp / "VESTA-PROFILE-DAP.der").write_bytes(keyed + echo_pe + signed_pe + end)
# GP Annex H.4 capability template in the owner domain's DGI 0070.
capabilities = bytes.fromhex("a00980010381010082010181038040008203000000830102870100")
capability_object = tlv(0x67, capabilities)
owner_data = tlv(0xa3, tlv(4, bytes([0, 0x70, len(capability_object)]) + capability_object))
# SAIP processData: TCA SSD IIN command and CIN split across two STORE DATA blocks.
owner_commands = b"".join(tlv(4, bytes.fromhex(cmd)) for cmd in (
    "80e29000084206010203040506",
    "80e208000700700845060605",
    "80e288010404030201",
))
owner_instance = domain_ids + tlv(0x82, bytes([0x80])) + configuration + tlv(0x30, owner_commands)
owner_domain = tlv(0xa6, header + tlv(0xa1, owner_instance) + keys + owner_data)
owner = base.replace(domain_marker, owner_domain + domain_marker)
# A distinct KVN and key width allow PC/SC to authenticate parent and child independently.
lock_child = (upp / "VESTA-DOMAIN-192.der").read_bytes()[len(base) - len(end):-len(end)]
child_key_offset = lock_child.index(original_fields) + len(original_fields)
child_keys = lock_child[child_key_offset:]
if lock_child != tlv(0xa6, original_fields + child_keys):
    raise ValueError("unexpected child security domain")
echo = (ROOT / "crates/vesta-testkit/fixtures/javacard/echo.der").read_bytes()
# Additional instances make the registry exceed one short APDU response.
package = bytes.fromhex("f056455354")
applet_class = package + bytes([1])
extra_apps = bytearray()
for suffix in range(2, 17):
    app = tlv(0x4f, package) + tlv(0x4f, applet_class) + tlv(0x4f, applet_class + bytes([suffix]))
    instance_fields = tlv(0x30, app + tlv(0x82, bytes([0])) + tlv(0xc9, b""))
    pe_header = tlv(0xa0, bytes([0x80, 0, 0x81, 1, 64 + suffix]))
    extra_apps.extend(tlv(0xa8, pe_header + tlv(0xa2, instance_fields)))
(upp / "VESTA-DOMAIN-OWNER.der").write_bytes(owner[:-len(end)] + echo + extra_apps + end)

associated_echo = (ROOT / "crates/vesta-testkit/fixtures/javacard/associated-echo.der").read_bytes()
# The child SSD owns both the load file and its Echo instance.
child_echo = associated_echo.replace(bytes.fromhex("f056455354d0"), bytes.fromhex("f056455354d1"))
# Both actors may perform Authorized Management. The parent can restrict its
# child over one channel while the child attempts a management operation on another.
manager_privileges = tlv(0x82, bytes.fromhex("804000"))
lock_parent = tlv(0xa6, header + tlv(0xa1, domain_ids + manager_privileges + configuration) + keys + owner_data)
lock_child = tlv(0xa6, tlv(0xa0, bytes.fromhex("8000810170")) + tlv(
    0xa1, domain_ids[:-1] + bytes([0xd1]) + manager_privileges + configuration) + child_keys)
lock_owner = base.replace(domain_marker, lock_parent + domain_marker)
uninstall_manager = tlv(0xa6, header + tlv(0xa1, domain_ids + manager_privileges
                        + bytes.fromhex("83010f") + tlv(0xc9, bytes.fromhex("8102030081028000")) + ram_options)
                        + tlv(0xa2, ota_keys + keys[2:]))
uninstall_base = ota_base.replace(domain_marker, uninstall_manager + domain_marker)
uninstall_pe = (ROOT / "crates/vesta-testkit/fixtures/javacard/uninstall.der").read_bytes()
observer_pe = (ROOT / "crates/vesta-testkit/fixtures/javacard/extended.der").read_bytes()
(upp / "VESTA-LIBRARY-LOAD.der").write_bytes(uninstall_base)
(upp / "VESTA-UNINSTALL.der").write_bytes(uninstall_base[:-len(end)] + lock_child + observer_pe + uninstall_pe + end)
(upp / "VESTA-DOMAIN-LOCK.der").write_bytes(lock_owner[:-len(end)] + lock_child + child_echo + end)
recipient = tlv(0xa6, tlv(0xa0, bytes.fromhex("8000810170")) + tlv(
    0xa1, domain_ids[:-1] + bytes([0xd1]) + manager_privileges + scp03_configuration(bytes([0x80]))) + child_keys)
# Dedicated SCP80 owners for one RFM instance. Both accept terminal SCP03 management.
def rfm_manager(pe_id, ids, configuration, scp_keys, transport, ram=b""):
    sd_header = tlv(0xa0, bytes([0x80, 0, 0x81, 1, pe_id]))
    sd_config = tlv(0x83, bytes([15])) + tlv(0xc9, bytes.fromhex("8102030081028000") + configuration)
    [(_, slots)] = der_elements(scp_keys)
    return tlv(0xa6, sd_header + tlv(0xa1, ids + manager_privileges + sd_config + ram)
               + tlv(0xa2, slots + transport))

rfm_parent = bytes.fromhex("f056455354d0")
rfm_child_ids = domain_ids[:-1] + bytes([0xd1]) + tlv(0x4f, rfm_parent)
rotated_transport = bytes(ota_keys)
for start in (0, 16):
    rotated_transport = rotated_transport.replace(bytes(range(start, start + 16)), bytes(range(start + 64, start + 80)))
rfm_source = rfm_manager(111, domain_ids, b"", keys, ota_keys, ram_options)
rfm_destination = rfm_manager(114, rfm_child_ids, tlv(0x82, bytes([0x80])), child_keys, rotated_transport)
(upp / "VESTA-RFM-TRANSFER.der").write_bytes(
    ota_base[:-len(end)] + rfm_source + rfm_destination + ota_rfm + ota_gfm + end)

# With no incoming policy the second directly associated SSD refuses both types.
closed_child = tlv(0xa6, tlv(0xa0, bytes.fromhex("8000810172")) + tlv(
    0xa1, domain_ids[:-1] + bytes([0xd3]) + manager_privileges + configuration) + child_keys)
(upp / "VESTA-EXTRADITE.der").write_bytes(lock_owner[:-len(end)] + recipient + closed_child + associated_echo + end)
# Source D1 is in the issuer hierarchy, destination D2 heads its own hierarchy.
def transfer_domain(revision, suffix, parent_suffix, incoming, outgoing):
    domain_aid = bytes.fromhex("f056455354") + bytes([suffix])
    ids = domain_ids[:-1] + bytes([suffix])
    if parent_suffix is not None:
        ids += tlv(0x4f, domain_aid[:-1] + bytes([parent_suffix]))
    return tlv(0xa6, tlv(0xa0, bytes([0x80, 0, 0x81, 1, revision]))
               + tlv(0xa1, ids + manager_privileges + scp03_configuration(incoming, outgoing))
               + child_keys)

source_domain = transfer_domain(112, 0xd1, None, bytes([0x80]), bytes([0x20, 0]))
destination_domain = transfer_domain(113, 0xd2, 0xd2, bytes([0x20, 0xf0]), bytes([0x20]))
sibling_domain = transfer_domain(114, 0xd3, 0xd2, bytes([0xc0]), None)
(upp / "VESTA-ISSUER-TRANSFER.der").write_bytes(
    lock_owner[:-len(end)] + source_domain + destination_domain + sibling_domain + child_echo + end)
# Give the native ARA-M instance its own PE id and the same explicit SSD.
ara_aid = bytes.fromhex("a00000015141434c00")
ara_ids = tlv(0x4f, ara_aid[:8]) + tlv(0x4f, ara_aid) * 2
policy = (ROOT / "crates/vesta-testkit/fixtures/ara-policy.ber").read_bytes()
ara_body = ara_ids + tlv(0x4f, bytes.fromhex("f056455354d0")) + bytes.fromhex("820100c900")
if policy[:2] != bytes.fromhex("ff40") or policy[2] != len(policy) - 3:
    raise ValueError("unexpected ARA policy fixture")
rule_object = tlv(0xf0, policy[3:])
rule_command = bytes.fromhex("80e29000") + bytes([len(rule_object)]) + rule_object
ara_body += bytes.fromhex("ef03cf0142") + tlv(0x30, tlv(4, rule_command))
associated_ara = tlv(0xa8, tlv(0xa0, bytes.fromhex("8000810163")) + tlv(0xa2, tlv(0x30, ara_body)))
ara_manager = tlv(0xa6, header + tlv(0xa1, domain_ids + bytes.fromhex("820380400083010f")
                  + tlv(0xc9, bytes.fromhex("8102030081028000")) + ram_options)
                  + tlv(0xa2, ota_keys + keys[2:]))
(upp / "VESTA-ARA-DELETE.der").write_bytes(ota_base[:-len(end)] + ara_manager + associated_ara + end)
# SAIP ApplicationSystemParameters.CF preassigns high-numbered contact channels.
implicit_domain = tlv(0xa6, header + tlv(0xa1, domain_ids + tlv(0x82, bytes([0x80])) +
                                          configuration + bytes.fromhex("ef03cf0152")) + keys)
[(_, echo_fields)] = der_elements(associated_echo)
[(echo_header, _), (echo_load, _), (_, instances)] = der_elements(echo_fields)
[(_, instance)] = der_elements(instances)
implicit_echo = tlv(0xa8, echo_header + echo_load + tlv(0xa2, tlv(0x30, instance + bytes.fromhex("ef03cf0153"))))
(upp / "VESTA-DOMAIN-APP.der").write_bytes(base[:-len(end)] + implicit_domain + implicit_echo + associated_ara + end)

exclusive_files = (ROOT / "crates/vesta-testkit/fixtures/exclusive-files.der").read_bytes()
(upp / "VESTA-EXCLUSIVE.der").write_bytes(base[:-len(end)] + exclusive_files + end)

for fixture, order in [
    ("nested-library.der", "VESTA-NESTED-LIBRARY"),
    ("scalar-helper-library.der", "VESTA-SCALAR-HELPER-LIBRARY"),
    ("scalar-field-methods.der", "VESTA-SCALAR-FIELD-METHODS"),
    ("scalar-field-library.der", "VESTA-SCALAR-FIELD-LIBRARY"),
    ("scalar-library.der", "VESTA-SCALAR-LIBRARY"),
    ("rmi-inherited.der", "VESTA-RMI-INHERITED"),
    ("rmi-library-inherited.der", "VESTA-RMI-LIBRARY-INHERITED"),
    ("rmi-library.der", "VESTA-RMI-LIBRARY"),
    ("rmi-import.der", "VESTA-RMI-IMPORT"),
    ("rmi-applet.der", "VESTA-RMI-APPLET"),
    ("rmi-subclass.der", "VESTA-RMI-SUBCLASS"),
    ("rmi-unicode.der", "VESTA-RMI-SUPPLEMENTARY"),
    ("rmi-unicode.der", "VESTA-RMI-UNICODE"),
    ("rmi-wide.der", "VESTA-RMI-WIDE"),
    ("rmi-service.der", "VESTA-RMI-SERVICE"),
    ("remote-exception.der", "VESTA-REMOTE-EXCEPTION"),
    ("basic-service.der", "VESTA-BASIC-SERVICE"),
    ("csf-service.der", "VESTA-CSF-SERVICE"),
    ("dispatcher.der", "VESTA-DISPATCHER"),
    ("service-interfaces.der", "VESTA-SERVICE-INTERFACES"),
    ("service-exception.der", "VESTA-SERVICE-EXCEPTION"),
    ("string.der", "VESTA-STRING"),
    ("cla.der", "VESTA-CLA"),
    ("reference-graph.der", "VESTA-REFERENCE-GRAPH"),
    ("object-fields.der", "VESTA-OBJECT-FIELDS"),
    ("constructors.der", "VESTA-CONSTRUCTORS"),
    ("resources.der", "VESTA-RESOURCES"),
    ("gp-personalization.der", "VESTA-GP-PERSONALIZATION"),
    ("gp-state.der", "VESTA-GP-STATE"),
    ("owner-pin.der", "VESTA-OWNER-PIN"),
    ("checksum.der", "VESTA-CHECKSUM"),
    ("array-logic.der", "VESTA-ARRAY-LOGIC"),
    ("interface-child.der", "VESTA-INTERFACE-CHILD"),
    ("ber-tag.der", "VESTA-BER-TAG"),
    ("static-allocated-aid.der", "VESTA-STATIC-AID"),
    ("des-mac.der", "VESTA-DES-MAC"),
    ("cmac.der", "VESTA-CMAC"),
    ("cipher.der", "VESTA-CIPHER"),
    ("siblings-inherited.der", "VESTA-SIBLINGS-INHERITED"),
    ("siblings.der", "VESTA-SIBLINGS"),
    ("duration.der", "VESTA-DURATION"),
    ("counter.der", "VESTA-COUNTER"),
    ("wide-counter-server.der", "VESTA-WIDE-COUNTER"),
    ("shareable.der", "VESTA-COUNTER-CLIENT"),
    ("shareable.der", "VESTA-TOOLKIT-SHAREABLE"),
    ("applet-counter.der", "VESTA-STORED-COUNTER"),
    ("applet-counter.der", "VESTA-IMPORTED-COUNTER"),
    ("identity-server.der", "VESTA-PEER-IDENTITY"),
    ("hmac-key.der", "VESTA-HMAC-KEY"),
    ("aes-key.der", "VESTA-AES-KEY"),
    ("bcd.der", "VESTA-BCD"),
    ("echo.der", "VESTA-PCMP"),
    ("echo.der", "VESTA-JC"),
    ("helper.der", "VESTA-HELPER"),
    ("admin-file-view.der", "VESTA-ADMIN-FILE-VIEW"),
    ("structure-file-view.der", "VESTA-STRUCTURE-FILE-VIEW"),
    ("adf-view.der", "VESTA-ADF-VIEW"),
    ("adf-view.der", "VESTA-ADF-AID"),
    ("file-view.der", "VESTA-FILE-VIEW"),
    ("priority.der", "VESTA-PRIORITY"),
    ("atr-event.der", "VESTA-ATR-EVENT"),
    ("timer.der", "VESTA-TIMER"),
    ("call-event.der", "VESTA-CALL-EVENT"),
    ("sms-event.der", "VESTA-SMS-EVENT"),
    ("formatted-ussd.der", "VESTA-FORMATTED-USSD"),
    ("formatted-broadcast.der", "VESTA-FORMATTED-BROADCAST"),
    ("broadcast-event.der", "VESTA-BROADCAST-EVENT"),
    ("service.der", "VESTA-SERVICE"),
    ("bip.der", "VESTA-BIP"),
    ("envelope.der", "VESTA-ENVELOPE"),
    ("geographical-location.der", "VESTA-GEOGRAPHICAL-LOCATION"),
    ("available.der", "VESTA-AVAILABLE"),
    ("proactive.der", "VESTA-PROACTIVE"),
    ("menu.der", "VESTA-MENU"),
    ("polling.der", "VESTA-POLLING"),
    ("terminal-capability.der", "VESTA-TERMINAL-CAPABILITY"),
    ("suspension.der", "VESTA-SUSPENSION"),
    ("activity-events.der", "VESTA-ACTIVITY-EVENTS"),
    ("receiver.der", "VESTA-RECEIVER"),
    ("registry.der", "VESTA-REGISTRY"),
    ("handler.der", "VESTA-HANDLER"),
    ("sim-sms-download.der", "VESTA-SIM-SMS-DOWNLOAD"),
    ("suci-registry.der", "VESTA-SUCI-REGISTRY"),
    ("sim-file-view.der", "VESTA-SIM-FILE-VIEW"),
    ("sim-selection.der", "VESTA-SIM-SELECTION"),
    ("sim-proactive.der", "VESTA-SIM-PROACTIVE"),
    ("sim-envelope.der", "VESTA-SIM-ENVELOPE"),
    ("sim-terminal-profile.der", "VESTA-SIM-TERMINAL-PROFILE"),
    ("terminal-profile.der", "VESTA-TERMINAL-PROFILE"),
    ("uicc-system.der", "VESTA-UICC-SYSTEM"),
    ("global-arrays.der", "VESTA-GLOBAL-ARRAYS"),
    ("interface.der", "VESTA-INTERFACE"),
    ("derived-applet.der", "VESTA-DERIVED-APPLET"),
    ("abstract-helpers.der", "VESTA-ABSTRACT-HELPERS"),
    ("inherited-helpers.der", "VESTA-INHERITED-HELPERS"),
    ("random.der", "VESTA-RANDOM"),
    ("helper-objects.der", "VESTA-HELPER-OBJECTS"),
    ("helper-wide.der", "VESTA-HELPER-WIDE"),
    ("digest.der", "VESTA-DIGEST"),
    ("digest-fields.der", "VESTA-DIGEST-FIELDS"),
    ("extended.der", "VESTA-EXTENDED"),
    ("multi.der", "VESTA-MULTI"),
    ("lifecycle.der", "VESTA-LIFECYCLE"),
    ("persistent-array.der", "VESTA-ARRAY"),
    ("boolean-array.der", "VESTA-BOOLEAN"),
    ("word-stack.der", "VESTA-WORD-STACK"),
    ("int-array.der", "VESTA-INT-ARRAY"),
    ("instance-int.der", "VESTA-INSTANCE-INT"),
    ("instance-int-stripped.der", "VESTA-INSTANCE-INT-STRIPPED"),
    ("static-int.der", "VESTA-STATIC-INT"),
    ("static-int-stripped.der", "VESTA-STATIC-INT-STRIPPED"),
    ("static-fields.der", "VESTA-STATICS"),
    ("static-fields-stripped.der", "VESTA-STATICS-STRIPPED"),
]:
    applet = (ROOT / "crates/vesta-testkit/fixtures/javacard" / fixture).read_bytes()
    if order == "VESTA-RMI-SUPPLEMENTARY":
        # Converter 3.1 cannot read supplementary identifiers from a class file.
        # Substitute equal-length CAP names and the JCRE 8.3.3 method identifier.
        for old, new in [
            ("vesta/étude".encode(), "vesta/𐐀de".encode()),
            ("Écho".encode(), "𐐀I".encode()),
            ("Réponse".encode(), "𐐀Impl".encode()),
            (bytes.fromhex("D7C5"), bytes.fromhex("D073")),  # répond(S)S -> 𐐀plus(S)S
        ]:
            assert len(old) == len(new) and applet.count(old) == 1
            applet = applet.replace(old, new)
    if order == "VESTA-WIDE-COUNTER":
        applet += (ROOT / "crates/vesta-testkit/fixtures/javacard/wide-counter-client.der").read_bytes()
    if order == "VESTA-COUNTER-CLIENT":
        applet += (ROOT / "crates/vesta-testkit/fixtures/javacard/counter-client.der").read_bytes()
    if order == "VESTA-GEOGRAPHICAL-LOCATION":
        applet += (ROOT / "crates/vesta-testkit/fixtures/javacard/geographical-location-client.der").read_bytes()
    if order == "VESTA-TOOLKIT-SHAREABLE":
        applet += (ROOT / "crates/vesta-testkit/fixtures/javacard/suspended-counter-client.der").read_bytes()
    if order == "VESTA-PEER-IDENTITY":
        applet += (ROOT / "crates/vesta-testkit/fixtures/javacard/identity-client.der").read_bytes()
    if order == "VESTA-IMPORTED-COUNTER":
        applet += (ROOT / "crates/vesta-testkit/fixtures/javacard/alternate-counter.der").read_bytes()
    if order in ("VESTA-STORED-COUNTER", "VESTA-IMPORTED-COUNTER"):
        applet += (ROOT / "crates/vesta-testkit/fixtures/javacard/stored-counter-client.der").read_bytes()
    if order == "VESTA-EXTENDED":
        applet += (ROOT / "crates/vesta-testkit/fixtures/javacard/active-peer.der").read_bytes()
    profile = base.replace(ust, call_services) if order == "VESTA-CALL-EVENT" else base
    if order == "VESTA-SUCI-REGISTRY":
        profile = (upp / "VESTA-SUCI.der").read_bytes()
        # Extend the TS.48 service table by one octet for 5G NSWO (service 142).
        fcp = bytes.fromhex("8202412183026f388b036f0604800111a500")
        before = tlv(0xa8, tlv(0xa1, fcp) + tlv(0x83, suci_ust))
        after = tlv(0xa8, tlv(0xa1, fcp.replace(bytes.fromhex("800111"), bytes.fromhex("800112"))) +
                    tlv(0x83, suci_ust + bytes([0x20])))
        if profile.count(before) != 1:
            raise ValueError("unexpected SUCI registry fixture UST")
        elements = []
        for pe, body in der_elements(profile):
            if before in body:
                pe = tlv(pe[0], body.replace(before, after))
            if pe[0] == 0xa0:
                fields = []
                for field, value in der_elements(body):
                    if field[0] == 0xa5:
                        field = tlv(0xa5, value + tlv(0x98, b""))
                    fields.append(field)
                pe = tlv(0xa0, b"".join(fields))
            elements.append(pe)
        # TS 31.102 §4.4.11.19, EF.5GNSWO_CONF under DF.5GS.
        attrs = bytes.fromhex("8202412183024f118b036f0604800101880188")
        operation = tlv(0x80, bytes.fromhex("7fd05fc0")) + tlv(0x62, attrs) + tlv(0x81, bytes([1]))
        elements.insert(-1, tlv(0xa1, bytes.fromhex("a0058000810171") + tlv(0xa1, tlv(0x30, operation))))
        elements.insert(-1, applet)
        (upp / (order + ".der")).write_bytes(b"".join(elements))
        continue
    if order == "VESTA-SMS-EVENT":
        services = bytearray(ust)
        services[8] |= 0x20  # UST service 70, data download via USSD
        profile = base.replace(ust, services)
    if order == "VESTA-ACTIVITY-EVENTS":
        # TS 31.102 §4.2.8: advertise IMS URI support in the present ISIM
        # (IST 11). Media type and disconnect cause use UST 103 and 104.
        profile = base.replace(ust, with_services(ust, 103, 104))
    if order in ("VESTA-FORMATTED-BROADCAST", "VESTA-FORMATTED-USSD"):
        profile = (upp / "VESTA-OTA-RFM.der").read_bytes()
    if order == "VESTA-BROADCAST-EVENT":
        profile = (upp / "VESTA-CELL-BROADCAST.der").read_bytes()
    if order == "VESTA-STRUCTURE-FILE-VIEW":
        # The fourth private rule also grants RESIZE by instruction byte.
        arr = tlv(0x62, bytes.fromhex("82044221000A83022F388B032F060A8001288800"))
        rules = ("80017F9000", "80017F9700", "8001039000", "80017F90008401D49000")
        create = arr + tlv(0x81, b"".join(bytes.fromhex(rule).ljust(10, b"\xff") for rule in rules))
        for fid, rule in ((0x7f78, 1), (0x7f79, 2)):
            fields = bytes.fromhex("82027821") + tlv(0x83, fid.to_bytes(2, "big"))
            fields += tlv(0x8b, bytes((0x2f, 0x38, rule))) + bytes.fromhex("C60101")
            create += tlv(0x80, b"") + tlv(0x62, fields)
        gfm = tlv(0xa1, bytes.fromhex("a005800081012B") + tlv(0xa1, tlv(0x30, tlv(0x80, b"") + create)))
        profile = base[:-len(end)] + gfm + end
        for name, links in (
            ("VESTA-TERMINATION", ((0x7f7b, 1, 0x7f78),)),
            ("VESTA-GFM-ADMIN", ((0x7f7b, 1, 0x7f78), (0x7f7c, 2, 0x7f78), (0x7f7d, 1, 0x7f79))),
        ):
            commands = create
            for alias, rule, target in links:
                fields = bytes.fromhex("82027821") + tlv(0x83, alias.to_bytes(2, "big"))
                fields += tlv(0x8b, bytes((0x2f, 0x38, rule))) + tlv(0xc7, target.to_bytes(2, "big"))
                commands += tlv(0x80, b"") + tlv(0x62, fields)
            linked_gfm = tlv(0xa1, bytes.fromhex("a005800081012B") + tlv(
                0xa1, tlv(0x30, tlv(0x80, b"") + commands)))
            (upp / (name + ".der")).write_bytes(mf_admin_mask(base[:-len(end)], 0x7f) + linked_gfm + applet + end)
    if order == "VESTA-ADMIN-FILE-VIEW":
        # Keep the raw EF rule read-only and allow SET DATA on the BER-TLV EF.
        arr = tlv(0x62, bytes.fromhex("82044221000A83022F308B032F060A8001148800"))
        create = tlv(0x80, b"") + arr + tlv(0x81, bytes.fromhex("80010190008401D4900080010390008401D49000"))
        for fid, descriptor in ((0x2f31, "4121"), (0x2f32, "0121"), (0x2f33, "42210004")):
            fields = tlv(0x82, bytes.fromhex(descriptor)) + tlv(0x83, fid.to_bytes(2, "big"))
            create += tlv(0x62, fields + bytes.fromhex("8B032F30018001088800"))
            create += tlv(0x81, bytes(range(8)))
        create += tlv(0x62, bytes.fromhex("8202792183022F348B032F30028001088800"))
        create += tlv(0x81, bytes.fromhex("8003010203"))
        gfm = tlv(0xa1, bytes.fromhex("a005800081012B") + tlv(0xa1, tlv(0x30, create)))
        profile = base[:-len(end)] + gfm + end
    if order in ("VESTA-FILE-VIEW", "VESTA-SIM-FILE-VIEW"):
        # Private test EFs and ARR. Leave all published TS.48 file policies intact.
        arr = tlv(0x62, bytes.fromhex("82044221000A83022F308B032F060A8001148800"))
        scratch = tlv(0x62, bytes.fromhex("8202412183022F318B032F30018001088800"))
        create = (tlv(0x80, b"") + arr + tlv(0x81, bytes.fromhex("80011B900084013290008001199000FFFFFFFFFF"))
                  + scratch + tlv(0x81, bytes.fromhex("0001020304050607")))
        # Linear fixed and cyclic files with three distinct four-byte records.
        for descriptor, fid in ((0x42, 0x2f32), (0x46, 0x2f33), (0x46, 0x2f34)):
            fcp = (tlv(0x82, bytes([descriptor, 0x21, 0, 4])) + tlv(0x83, fid.to_bytes(2, "big"))
                   + tlv(0x8b, bytes.fromhex("2F3001")) + tlv(0x80, bytes([12])) + tlv(0x88, b""))
            create += tlv(0x62, fcp) + tlv(0x81, bytes.fromhex("101112132021222330313233"))
        if order == "VESTA-SIM-FILE-VIEW":
            # Exercise a cyclic record with the same width as EF.ACM.
            create += tlv(0x62, bytes.fromhex("82044621000383022F378B032F30018001068800"))
            create += tlv(0x81, bytes.fromhex("0000FF000020"))
        # Same shared bytes, distinct FIDs, access rules and lifecycle states.
        for fid, rule in ((0x2f35, 2), (0x2f36, 1)):
            fcp = (tlv(0x82, bytes.fromhex("4121")) + tlv(0x83, fid.to_bytes(2, "big"))
                   + tlv(0x8b, bytes([0x2f, 0x30, rule])) + tlv(0xc7, bytes.fromhex("2F31")))
            create += tlv(0x62, fcp)
        # A DF link exposes its target's children under the linked path.
        create += tlv(0x62, bytes.fromhex("8202782183027F708B032F3001C60101"))
        create += tlv(0x62, bytes.fromhex("8202412183024F018B032F30018001028800")) + tlv(0x81, b"DF")
        create += tlv(0x80, b"") + tlv(0x62, bytes.fromhex("8202782183027F718B032F3002C7027F70"))
        gfm = tlv(0xa1, bytes.fromhex("a005800081012B") + tlv(0xa1, tlv(0x30, create)))
        profile = base[:-len(end)] + gfm + end
        if order == "VESTA-FILE-VIEW":
            (upp / "VESTA-DOMAIN-FILE-VIEW.der").write_bytes(profile[:-len(end)] + manager + end)
    if order in ("VESTA-ADF-VIEW", "VESTA-ADF-AID"):
        # The published TS.48 UPP names the USIM by temporary FID 7FD0.
        create = tlv(0x80, bytes.fromhex("7FD0"))
        for fid, source in ((0x4f70, "7FD06F07"), (0x4f71, "2FE2")):
            fcp = (tlv(0x82, bytes.fromhex("4121")) + tlv(0x83, fid.to_bytes(2, "big"))
                   + tlv(0x8b, bytes.fromhex("6F0602")) + tlv(0x88, b"") + tlv(0xc7, bytes.fromhex(source)))
            create += tlv(0x62, fcp)
        gfm = tlv(0xa1, bytes.fromhex("a005800081012B") + tlv(0xa1, tlv(0x30, create)))
        profile = base[:-len(end)] + gfm + end
    if order == "VESTA-ADF-VIEW":
        # Give the lab ADM1 the MF CREATE DF bit. ISIM shares the USIM local PIN.
        isim_pin = bytes.fromhex("a222a0058000810113a119a017301580020081810839393939ffffffff82020081830103")
        shared_pin = bytes.fromhex("a20da0058000810113a10481027fd0")
        if profile.count(isim_pin) != 1:
            raise ValueError("unexpected TS.48 ISIM PINCodes PE")
        # Remove the CSIM, its RFM instance (28) and aliases into the USIM under test.
        lifecycle = without_profile_elements(profile[:-len(end)], {13, 14, 15, 16, 23, 28})
        lifecycle = mf_admin_mask(lifecycle, 0x5f).replace(isim_pin, shared_pin)
        (upp / "VESTA-ADF-LIFECYCLE.der").write_bytes(lifecycle + applet + end)
    if order == "VESTA-INTERFACE":
        # TCA Consumer Profile-Header-16 requires framework 1.4 and java.lang 1.0.
        if base[:2] != bytes.fromhex("a081"):
            raise ValueError("unexpected published TS.48 header")
        header_end = 3 + base[2]
        libraries = bytes.fromhex("a81e300d8007a000000062010181020104300d8007a000000062000181020100")
        profile = tlv(0xa0, base[3:header_end] + libraries) + base[header_end:]
        unsupported = libraries.replace(bytes.fromhex("81020104"), bytes.fromhex("81020904"))
        (upp / "VESTA-UNSUPPORTED-LIBRARY.der").write_bytes(
            tlv(0xa0, base[3:header_end] + unsupported) + base[header_end:])
        applet += (ROOT / "crates/vesta-testkit/fixtures/javacard/shareable.der").read_bytes()
    if order == "VESTA-STATICS":
        applet += (ROOT / "crates/vesta-testkit/fixtures/javacard/static-references.der").read_bytes()
    if order == "VESTA-RESOURCES":
        applet += (ROOT / "crates/vesta-testkit/fixtures/javacard/resources-peer.der").read_bytes()
    (upp / (order + ".der")).write_bytes(profile[:-len(end)] + applet + end)

tls = certs / "DPtls"
subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                "ec_paramgen_curve:P-256", "-nodes", "-days", "7", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "-keyout", str(tls / "SK_S_SM_DP_TLS_NIST.pem"),
                "-out", str(tls / "CERT_S_SM_DP_TLS_NIST.pem")], check=True)
subprocess.run(["openssl", "genpkey", "-genparam", "-algorithm", "DH", "-pkeyopt",
                "group:ffdhe2048", "-out", str(certs / "dhparam2048.pem")], check=True)
prepare_card_chains(lab, archive)

# A single Variant O card has Variant C primary servers and separate Variant O
# peers. Stock osmo-smdpp can download to this card using the additional SM-DP+.
peers = lab / "multiple-servers/identity"
peers.mkdir(parents=True)
for name in ("ci.der", "eum.der", "euicc.der", "euicc-key.pem"):
    (peers / name).hardlink_to(identity / name)
primary = lab / "variant-c-card/identity"
(peers / "server-ci.der").hardlink_to(primary / "ci.der")
(peers / "ds-address").write_text("primary.ds.test\n")
for name in ("dpauth.der", "dppb.der", "dp-subca.der", "dp-ci-subca.der",
             "dsauth.der", "ds-subca.der", "ds-ci-subca.der"):
    (peers / name).hardlink_to(primary / name)
for kind, address, root_name, leaves in [
    ("smdp", f"127.0.0.1:{int(os.environ.get('VESTA_TEST_PORT', '18443'))}", "server-ci.der", ("dpauth.der", "dppb.der")),
    ("smds", "ds.test.example", "ds-ci.der", ("dsauth.der",)),
]:
    peer = peers / kind / address
    peer.mkdir(parents=True)
    (peer / root_name).hardlink_to(identity / "ci.der")
    for name in leaves:
        (peer / name).hardlink_to(identity / name)
# The same EID can also present different card signatures: C is preferred and
# O is selectable by an independent legacy SM-DP+.
signers = lab / "multiple-signers/identity"
legacy = signers / "signing/variant-o"
legacy.mkdir(parents=True)
for name in ("ci.der", "eum.der", "euicc.der", "euicc-key.pem"):
    (legacy / name).hardlink_to(identity / name)
    (signers / name).hardlink_to(primary / name)
for name in ("eum-subca.der", "ci-subca.der"):
    (signers / name).hardlink_to(primary / name)
for name in ("dpauth.der", "dppb.der", "dsauth.der", "ds-address"):
    (signers / name).hardlink_to(identity / name)
(signers / "server-ci.der").hardlink_to(identity / "ci.der")
print(f"Lab: {lab}\nEID: 89049032123451234512345678901235\nMatching ID: VESTA")
