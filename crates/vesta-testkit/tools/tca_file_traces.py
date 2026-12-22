"""File APDU sequences shared by the mounted-card and host Annex K checks."""
import argparse
from pathlib import Path

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures/tca"

# These orders also exercise the common mandatory file templates.
TCA_TEMPLATE_CASES = {
    f"8.2.3.{case}-v{version}" for case in (2, 3, 4, 11, 21) for version in (2, 3)
}


def file_traces():
    traces = {}
    table = FIXTURES / "file-traces.tsv"
    for row in table.read_text().splitlines()[1:]:
        case, v2, v3 = row.split("\t")
        for version, trace in ((2, v2), (3, v3)):
            if trace != "-":
                traces[f"{case}-v{version}"] = trace
    return traces


TCA_FILE_TRACES = file_traces()


def trace_steps(path):
    return [line.split() for line in path.read_text().splitlines() if line and not line.startswith("#")]


def mbms_omitted_files(case_id):
    # TCA §8.2.11.11 step 5. PE-OPT-USIM-by-Template-6 names nine of the EFs
    # in the §9.5.2 template. Its successor uses the same nine in revision 2.
    omitted = """
        6F2C 6F32 6F37 6F39 6F3E 6F3F 6F41 6F45 6F47 6F48 6F49 6F4B 6F4C
        6F4D 6F4F 6F50 6F55 6F57 6F58 6F60 6F61 6F62 6F80 6F81 6F82 6F83
        6FB1 6FB2 6FB3 6FB4 6FB5 6FB6 6FC3 6FC5 6FC6 6FC7 6FC8 6FC9 6FCA
        6FCB 6FCC 6FCD 6FCE 6FCF 6FD0 6FD1 6FD2 6FD3 6FD4 6FD5 6FD9 6FDB
        6FDC 6FDE 6FDF 6FE2 6FE6 6FE7 6FE8 6FEC 6FED 6FEE 6FEF 6FF0 6FF1
    """.split()
    if case_id.endswith("-v3"):
        omitted.extend("6FF3 6FF4 6FF5 6FF6 6FF7 6FF8 6FF9 6FFA 6FFC 6FFD 6FFE".split())
    sequence = [("00A4040C10A0000000871002FF33FF018900000100", "9000")]
    sequence.extend((f"00A4000C02{fid}", "6A82") for fid in omitted)
    return sequence


def template_files(case_id):
    number, version = case_id.removeprefix("8.2.3.").split("-")
    aids = ["A0000000871002FF33FF018900000100"]
    second_record = "FF" * 38
    if number == "21":
        aids.append("A0000000871002000000000000000200")
        second_record = "61184F10" + aids[1] + "50045553494D" + "FF" * 12
    elif number == "11":
        second_record = "61184F10A0000000871004FF33FF01890000010050044953494D" + "FF" * 12

    def steps(name, **fields):
        return [(command.format(**fields), reply.format(**fields))
                for command, reply in trace_steps(FIXTURES / f"{name}.apdus")]

    sequence = steps("template-mf-cd", second_dir_record=second_record)
    sequence.extend(steps("template-telecom"))
    if number == "4":
        sequence.extend(steps(f"template-telecom-ber-{version}"))
    ust_size = "11" if number in ("3", "11") and version == "v3" else "0F"
    for aid in aids:
        sequence.extend(steps("template-usim", aid=aid, ust_size=ust_size))
    if number == "11":
        sequence.extend(steps("template-isim", smsr_status="FF" if version == "v2" else "00"))
        if version == "v3":
            sequence.extend((f"00a4000c02{fid}", "6a82") for fid in ("6ff7", "6ff8", "6ffc", "6ffa", "6ffe"))
    return sequence


def sequences(case_id):
    if case_id in TCA_TEMPLATE_CASES:
        yield template_files(case_id)
    yield trace_steps(FIXTURES / TCA_FILE_TRACES[case_id])
    if case_id.startswith("8.2.3.10-"):
        # SAIP §9.7.1 changes the EF.SP access rule in template revision 2.
        rule = "02" if case_id.endswith("-v2") else "05"
        yield [
            ("00a4040c10a0000003431002ff33ff018900000100", "9000"),
            ("00200001083132333435363738", "9000"),
            ("00a40004026f3700", "62168202412183026f378a01058b036f06" + rule + "8002000188009000"),
            ("00b0000001", "019000"),
        ]
    if case_id.startswith("8.2.11.11-"):
        yield mbms_omitted_files(case_id)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=TCA_FILE_TRACES)
    for group in sequences(parser.parse_args().case):
        for command, expected in group:
            print(command, expected)
