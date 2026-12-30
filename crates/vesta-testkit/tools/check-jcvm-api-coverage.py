#!/usr/bin/env python3
"""Check the SGP.22 Java Card API inventory and direct CAP witnesses, offline."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
import subprocess
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[3]
REFS = ROOT / "crates/vesta-testkit/fixtures/standards"
FIXTURES = (
    ROOT / "crates/vesta-testkit/fixtures/javacard",
    ROOT / "crates/vesta-profile/tests/fixtures",
)
REPORT = ROOT / "docs/design/jcvm-api-coverage.md"
ORACLE_SPEC = "java_card_kit-classic-3_0_5-ga-spec-doc-b33-03_jun_2015.zip"
# api_export_files_3.0.5 shipped with the Classic development kit.
ORACLE_EXPORTS = {
    "java.lang": "23cbf141de946c30b2568700a0507a52f407401b9375cb80bd76a15c67a3a4ca",
    "java.io": "15536008b4ff3c960ac91081b0ec3f1d43c11a0dd2cb608ffe914eb44c7074be",
    "javacard.framework": "92e75a80f77eb0e311faaa978a66b43323c60c346b6f0b2b8145c02ed6e20f0b",
    "javacard.security": "713fe697d4956efeb479120cf035f4cc3495f71a7852414df28e69cbba34d314",
    "javacardx.crypto": "ccdae960411a89259a2ee0bf3f34d75ec8df70a3dd29b33ec7dfc5a6e4954de7",
}
UICC = {"uicc.access", "uicc.system", "uicc.toolkit"}
ETSI = {
    "etsi-ts-102241-v17.0.0-annexes.zip": UICC,
    "etsi-ts-131130-v9.4.0-annexes.zip": {"uicc.usim.access", "uicc.usim.toolkit"},
}
GP = "org.globalplatform"
PACKAGES = set(ORACLE_EXPORTS).union(*ETSI.values(), {GP})


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        end = self.pos + size
        if end > len(self.data):
            raise ValueError(f"truncated input at offset {self.pos}")
        data = self.data[self.pos:end]
        self.pos = end
        return data

    def integer(self, size=1):
        return int.from_bytes(self.take(size), "big")

    def done(self):
        return self.pos == len(self.data)


def signature(name, descriptor):
    args, end, result = descriptor[1:].partition(")")
    if not descriptor.startswith("(") or not end or not result:
        raise ValueError(f"invalid method descriptor {descriptor}")
    parts = []
    words = 1  # invokeinterface includes the receiver
    while args:
        array = len(args) - len(args.lstrip("["))
        args = args[array:]
        if args.startswith("L"):
            name_type, sep, args = args[1:].partition(";")
            if not sep:
                raise ValueError(f"invalid reference in {descriptor}")
            name_type = name_type.replace("/", ".").replace("$", ".")
        else:
            name_type = {"Z": "boolean", "B": "byte", "S": "short", "I": "int"}[args[0]]
            args = args[1:]
        parts.append(name_type + "[]" * array)
        words += 2 if name_type == "int" and not array else 1
    return f"{name}({', '.join(parts)})", words


def export_methods(data, package):
    """JCVM chapter 5. Return declaration-to-CAP-call mappings from an EXP file."""
    r = Reader(data)
    if r.integer(4) != 0x00FACADE:
        raise ValueError(f"invalid export for {package}")
    minor, major = r.take(2)
    if (major, minor) not in {(2, 1), (2, 2), (2, 3)}:
        raise ValueError(f"unsupported export format {major}.{minor}")
    pool = []
    for _ in range(r.integer(2)):
        tag = r.integer()
        if tag == 1:
            value = r.take(r.integer(2)).decode("utf8")
        elif tag == 3:
            value = r.integer(4)
        elif tag == 7:
            value = r.integer(2)
        elif tag == 13:
            r.take(4)  # flags, name index, minor version
            value = (r.integer(), r.take(r.integer()))  # package major version and AID
        else:
            raise ValueError(f"unknown export constant tag {tag}")
        pool.append(value)
    package_major, aid = pool[r.integer(2)]
    if minor >= 3:
        r.take(2 * r.integer())
    methods = {}
    for _ in range(r.integer()):
        token, flags = r.integer(), r.integer(2)
        class_name = pool[pool[r.integer(2)]].replace("/", ".").replace("$", ".")
        cls = class_name.removeprefix(package + ".")
        r.take(2 * r.integer(2))  # superclasses
        r.take(2 * r.integer())  # interfaces
        for _ in range(r.integer(2)):
            r.take(7)  # token, access flags, name and descriptor
            for _ in range(r.integer(2)):
                r.take(2)
                r.take(r.integer(4))
        for _ in range(r.integer(2)):
            member, access = r.integer(), r.integer(2)
            name, desc = pool[r.integer(2)], pool[r.integer(2)]
            sig, words = signature(cls.rsplit(".", 1)[-1] if name == "<init>" else name, desc)
            if name == "<init>":
                kind = "constructor"
            elif access & 0x0008:
                kind = "static"
            elif flags & 0x0200:
                kind = "interface"
            else:
                kind = "virtual"
            methods[cls, sig] = (aid, package_major, token, kind, member,
                                 words if kind == "interface" else 0)
        if minor >= 3:
            r.take(1)  # trailing field of the version 2.3 class record
    if not r.done():
        raise ValueError(f"trailing export data for {package}")
    return methods


def javadoc(archive, directory, packages):
    classes = {}
    for name in archive.namelist():
        path = name.partition(directory)[2] if directory else name
        if not path.endswith(".html"):
            continue
        parent, _, cls = path[:-5].rpartition("/")
        package = parent.replace("/", ".")
        if package in packages and cls[:1].isupper():
            html = archive.read(name).decode("latin1")
            anchors = re.findall(r'<a\s+(?:name|id)="([^"]+\([^"]*\))"', html, re.I)
            # Modern Javadoc uses <init> and omits spaces after commas.
            anchors = [re.sub(r",\s*", ", ", s.replace("&lt;init&gt;", cls)) for s in anchors]
            if len(anchors) != len(set(anchors)):
                raise ValueError(f"duplicate method anchor in {name}")
            classes[package, cls] = set(anchors)
    return classes


def annex(archive, suffix):
    member, = [name for name in archive.namelist() if name.endswith(suffix)]
    return ZipFile(BytesIO(archive.read(member)))


def etsi_exports(outer, packages):
    with annex(outer, "Export_Files.zip") as archive:
        for package in packages:
            path = Path(*package.split("."))
            suffix = f"/{path.as_posix()}/javacard/{path.name}.exp"
            name, = [n for n in archive.namelist() if ("/" + n).endswith(suffix)]
            yield package, export_methods(archive.read(name), package)


def inventory(sdk):
    with ZipFile(REFS / ORACLE_SPEC) as archive:
        classes = javadoc(archive, "/api_classic/", ORACLE_EXPORTS)
    exports = {}
    for package, digest in ORACLE_EXPORTS.items():
        directory = Path(*package.split("."))
        data = (sdk / directory / "javacard" / (directory.name + ".exp")).read_bytes()
        if sha256(data).hexdigest() != digest:
            raise ValueError(f"unexpected 3.0.5 export checksum for {package}")
        exports[package] = export_methods(data, package)
    for filename, packages in ETSI.items():
        with ZipFile(REFS / filename) as outer:
            with annex(outer, "HTML.zip") as html:
                directory = "/javadoc/" if any("/javadoc/" in n for n in html.namelist()) else ""
                classes.update(javadoc(html, directory, packages))
            exports.update(etsi_exports(outer, packages))
    with ZipFile(REFS / "etsi-ts-102241-v9.2.0-annexes.zip") as earlier:
        for package, methods in etsi_exports(earlier, UICC):
            changed = methods.items() - exports[package].items()
            if changed:
                raise ValueError(f"Release 9 call mappings changed in {package}: {sorted(changed)}")
    jar = REFS / "gpapi-globalplatform-1.6.jar"
    with ZipFile(jar) as archive:
        exports[GP] = export_methods(archive.read("org/globalplatform/javacard/globalplatform.exp"), GP)
        for member in archive.namelist():
            if not member.endswith(".class"):
                continue
            name = member[:-6].replace("/", ".")
            cls = name.removeprefix(GP + ".")
            dump = subprocess.check_output(
                ["javap", "-protected", "-s", "-classpath", str(jar), name], text=True)
            methods = re.findall(r"\n  [^\n]*?([\w.$]+)\([^\n]*\)[^\n]*;\n    descriptor: ([^\n]+)", dump)
            classes[GP, cls] = {signature(n.rsplit(".", 1)[-1], desc)[0] for n, desc in methods}
    return classes, exports


def load_blocks(data):
    r = Reader(data)
    while not r.done():
        tag = r.integer()
        if tag & 0x1f == 0x1f:
            while r.integer() & 0x80:
                pass
        size = r.integer()
        if size & 0x80:
            width = size & 0x7f
            if not width:
                raise ValueError("indefinite DER length")
            size = r.integer(width)
        value = r.take(size)
        if tag == 0xc4 and value[3:7] == bytes.fromhex("decaffed"):
            yield value
        elif tag & 0x20:
            yield from load_blocks(value)


def cap_calls(block):
    """JCVM §§6.8–6.11. Only count relocated wide invoke operands."""
    r = Reader(block)
    components = {}
    while not r.done():
        tag = r.integer()
        components[tag] = r.take(r.integer(4 if tag == 13 else 2))
    imports = Reader(components.get(4, b"\0"))
    packages = []
    for _ in range(imports.integer()):
        _, major = imports.take(2)
        packages.append((imports.take(imports.integer()), major))
    pool = Reader(components.get(5, b"\0\0"))
    constants = [pool.take(4) for _ in range(pool.integer(2))]
    method = components.get(7, b"\0")
    first_method = 1 + 8 * method[0]  # exclude relocated exception-table entries
    loc = Reader(components.get(9, b"\0\0\0\0"))
    loc.take(loc.integer(2))  # invokes never have a one-byte constant-pool index
    pos = 0
    for delta in loc.take(loc.integer(2)):
        pos += delta
        if delta == 255 or pos < first_method:
            continue
        if pos + 2 > len(method):
            raise ValueError(f"invalid method reference at {pos}")
        index = int.from_bytes(method[pos:pos + 2], "big")
        tag, package, cls, token = constants[index]
        if not package & 0x80:
            continue
        opcode = method[pos - 1]
        if tag == 1 and pos >= first_method + 2 and method[pos - 2] == 0x8e:
            # nargs and method token both participate in the eventual export match.
            yield (*packages[package & 0x7f], cls, "interface", method[pos + 2], opcode)
        elif (tag, opcode) in {(3, 0x8b), (4, 0x8c)}:
            yield (*packages[package & 0x7f], cls, "virtual", token, 0)
        elif tag == 6 and opcode in (0x8c, 0x8d):
            kind = "constructor" if opcode == 0x8c else "static"
            yield (*packages[package & 0x7f], cls, kind, token, 0)
    if not all(reader.done() for reader in (imports, pool, loc)):
        raise ValueError("trailing CAP component data")


def check(sdk):
    classes, exports = inventory(sdk)
    hits = defaultdict(set)
    fixtures = sorted(path for root in FIXTURES for path in root.rglob("*.der"))
    for path in fixtures:
        try:
            blocks = list(load_blocks(path.read_bytes()))
            if not blocks:
                raise ValueError("no CAP load block")
            for block in blocks:
                for call in cap_calls(block):
                    hits[call].add(path)
        except (IndexError, ValueError) as e:
            raise ValueError(f"{path}: {e}") from e

    errors = []
    seen = set()
    documented_classes = set()
    all_methods = {(pkg, cls, sig) for (pkg, cls), sigs in classes.items() for sig in sigs}
    totals = Counter(pkg for pkg, cls, sig in all_methods if hits[exports[pkg][cls, sig]])
    report = REPORT.read_text()
    package = None
    for line in report.splitlines():
        if line.startswith("## "):
            package = line[3:]
        if package not in PACKAGES or not line.startswith("| "):
            continue
        cls, method, witness = (cell.strip() for cell in line.strip("|").split("|"))
        if cls == "Declaring class" or cls == "---":
            continue
        documented_classes.add((package, cls))
        if method == "No declared methods or constructors":
            if classes[package, cls]:
                errors.append(f"{package}.{cls}: declared methods missing")
            continue
        sig = method.strip(chr(96))
        key = (package, cls, sig)
        if sig not in classes[package, cls] or key in seen:
            errors.append(f"{package}.{cls}.{sig}: unexpected or repeated declaration")
            continue
        seen.add(key)
        paths = hits[exports[package][cls, sig]]
        if witness == "No direct call" and paths:
            errors.append(f"{package}.{cls}.{sig}: found in {min(paths).relative_to(ROOT)}")
        elif witness != "No direct call":
            link = re.fullmatch(r"\[([^]]+)\]\(([^)]+)\)", witness)
            if (not link or Path(link[2]).name != link[1]
                    or (REPORT.parent / link[2]).resolve() not in paths):
                errors.append(f"{package}.{cls}.{sig}: invalid witness {witness}")

    for key in sorted(all_methods - seen):
        errors.append("missing declaration: " + ".".join(key))
    if documented_classes != classes.keys():
        errors.append(f"class inventory differs: {documented_classes ^ classes.keys()}")
    for pkg in sorted(PACKAGES):
        members = [sigs for (p, _), sigs in classes.items() if p == pkg]
        expected = f"| {pkg} | {len(members)} | {sum(map(len, members))} | {totals[pkg]} |"
        if expected not in report.splitlines():
            errors.append("expected summary: " + expected)
    covered = sum(totals.values())
    summary = f"| **Total** | **{len(classes)}** | **{len(all_methods)}** | **{covered}** |"
    if summary not in report.splitlines():
        errors.append("expected total: " + summary)
    if f"{len(fixtures)} DER fixtures" not in report:
        errors.append(f"scanned {len(fixtures)} DER fixtures; check documented count")
    if errors:
        raise ValueError("\n".join(errors))
    print(f"{len(fixtures)} DER files, {len(classes)} classes and interfaces, "
          f"{covered}/{len(all_methods)} declarations with direct CAP calls")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle-exports", type=Path, required=True,
                        help="Java Card development kit api_export_files_3.0.5 directory")
    args = parser.parse_args()
    try:
        check(args.oracle_exports)
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
