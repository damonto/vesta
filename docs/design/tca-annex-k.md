# TCA Annex K applicability

SGP.23-1 v3.1.3 Annex K selects TCA Test Specification v3.3.1.2. Vesta advertises Profile Package base version 2.3.1 and additional version 3.3.1. The matrix below identifies the procedures applicable to each version. The [installation results](#reproduce-the-installation-checks) show which orders installed or were rejected, including the original 3.3.1 CSIM inputs with repeated diagnostic labels. [Card capability fields](profile-download.md#capability-negotiation-and-installation-policy)

Of 155 Table 2 rows for the 2.3.1 base, 102 apply to the Linux card configuration, 21 have unmet conditions, 31 target other versions and one is VOID. Versions 3.1, 3.2 and 3.3.1 have 110, 112 and 127 applicable cases respectively. The base manifest includes the twelve compatible v2 cases required by O_PP_V2.

Combine the clause and suffix to identify a case. For example, the first case in the table is §8.2.1.1. A cross marks an unmet Table 3 condition, and a dash marks a version to which the case does not apply. The card accepts the C7 limit 000FFFFF, so the two C004 controls exercise behavior outside O_MEMORY_LIMIT. The contact interface meets C027. SCP03, SCP80 and SCP81 are available in this SSD configuration. The device-record column describes historical evidence for that row.

| Clause | Case suffix | 2.3.1 | 3.1 | 3.2 | 3.3.1 | 3.x compatible v2 | Device record |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 8.2.1 | 1 | VOID | VOID | VOID | VOID | VOID | VOID |
| 8.2.1 | 2 | C006 | C006 | C006 | C006 | — | manifest v2/v3 |
| 8.2.1 | 3 | C007 | C007 | C007 | C007 | — | manifest v2/v3 |
| 8.2.1 | 4 | C008 | C008 | C008 | C008 | — | manifest v2/v3 |
| 8.2.2 | 1 | C029× | C029× | C029× | C029× | — | negative control |
| 8.2.2 | 2–4 | C044 | C044 | C044 | C044 | — | manifest v2/v3 |
| 8.2.2 | 5 | C009 | C009 | C009 | C009 | — | manifest v2/v3 |
| 8.2.3 | 1, 15–16, 25–26 | C009 | C009 | C009 | C009 | — | manifest v2/v3 |
| 8.2.3 | 2–3, 12–13, 19–20 | C009 | C009 | C009 | C009 | C058 | manifest v2/v3 |
| 8.2.3 | 4 | C012 | C012 | C012 | C012 | C059 | manifest v2/v3 |
| 8.2.3 | 5 | C003× | C003× | C003× | C003× | — | condition unmet |
| 8.2.3 | 6, 18 | C013× | C013× | C013× | C013× | — | condition unmet |
| 8.2.3 | 7 | C015× | C015× | C015× | C015× | — | condition unmet |
| 8.2.3 | 9 | C016 | C016 | C016 | C016 | — | manifest df-link-2/3 |
| 8.2.3 | 10 | C018 | C018 | C018 | C018 | C060 | manifest v2/v3 |
| 8.2.3 | 11 | C020 | C020 | C020 | C020 | C061 | manifest v2/v3 |
| 8.2.3 | 14 | C022× | C022× | C022× | C022× | — | condition unmet |
| 8.2.3 | 17 | C036 | C036 | C036 | C036 | — | manifest v2/v3 |
| 8.2.3 | 21 | C051 | C051 | C051 | C051 | C062 | manifest v2/v3 |
| 8.2.3 | 22 | — | C064 | C064 | C064 | — | manifest v3 |
| 8.2.3 | 23, 29 | — | C012 | C012 | C012 | — | manifest v3 |
| 8.2.3 | 24 | — | C009 | C009 | C009 | — | manifest v3 |
| 8.2.3 | 27 | C048 | — | — | — | C063 | manifest v2 |
| 8.2.3 | 28, 30 | — | C056 | C056 | C056 | — | manifest v3 |
| 8.2.3 | 31 | C068 | C069 | C069 | C069 | C083 | manifest v2/v3 |
| 8.2.3 | 32 | — | — | — | C056 | — | manifest v3 |
| 8.2.3 | 33 | — | — | — | C012 | — | manifest v3 |
| 8.2.4 | 1, 9–11, 17 | C009 | C009 | C009 | C009 | — | manifest v2/v3 |
| 8.2.4 | 2 | C021 | C021 | C021 | C021 | — | manifest v2/v3 |
| 8.2.4 | 3, 12 | C025 | C025 | C025 | C025 | — | manifest v2/v3 |
| 8.2.4 | 4, 6 | C026 | C026 | C026 | C026 | — | manifest v2/v3 |
| 8.2.4 | 5, 7 | C028 | C028 | C028 | C028 | — | manifest v2/v3 |
| 8.2.4 | 8 | C037 | C037 | C037 | C037 | — | manifest v2/v3 |
| 8.2.4 | 13–15, 20 | C033 | C033 | C033 | C033 | — | manifest v2/v3, original v3 labels preserved |
| 8.2.4 | 16, 18 | C020 | C020 | C020 | C020 | — | manifest v2/v3 |
| 8.2.4 | 19 | C051 | C051 | C051 | C051 | — | manifest v2/v3 |
| 8.2.5 | 1–8, 10–11 | C009 | C009 | C009 | C009 | — | manifest v2/v3 |
| 8.2.5 | 9 | C031 | C031 | C031 | C031 | — | PIN rejection recorded |
| 8.2.5 | 12–15 | — | — | — | C074 | — | manifest v3 |
| 8.2.6 | 1–4, 8–9, 12–13 | C009 | C009 | C009 | C009 | — | manifest v2/v3 |
| 8.2.6 | 5 | C082 | C082 | C082 | C082 | — | manifest v2/v3 |
| 8.2.6 | 10 | C039× | C039× | C039× | C039× | — | condition unmet |
| 8.2.6 | 11 | C057× | C057× | C057× | C057× | — | condition unmet |
| 8.2.6 | 14 | — | — | C066 | C066 | — | manifest v3 |
| 8.2.6 | 15–16 | C067 | C067 | C009 | C009 | — | manifest v2/v3 |
| 8.2.6 | 17 | — | — | C009 | C009 | — | manifest v3 |
| 8.2.6 | 18 | C070 | C070 | C009 | C009 | — | manifest v2/v3 |
| 8.2.6 | 19 | — | — | C071× | C071× | — | condition unmet |
| 8.2.6 | 20 | — | — | C072× | C072× | — | condition unmet |
| 8.2.6 | 21 | — | — | C073× | C073× | — | condition unmet |
| 8.2.6 | 22 | C077 | C077 | C077 | C077 | — | manifest v2/v3 |
| 8.2.7 | 1, 3–7, 10, 16–17 | C044 | C044 | C044 | C044 | — | manifest v2/v3 |
| 8.2.7 | 2, 8 | C004× | C004× | C004× | C004× | — | memory-limit regression |
| 8.2.7 | 9 | C014 | C014 | C014 | C014 | — | manifest v2/v3 |
| 8.2.7 | 11 | C023 | C023 | C023 | C023 | — | manifest v2/v3 |
| 8.2.7 | 12 | C027 | C027 | C027 | C027 | — | manifest v2/v3 |
| 8.2.7 | 13 | C065× | C065× | C065× | C065× | — | condition unmet |
| 8.2.7 | 14 | C005 | C005 | C005 | C005 | — | manifest v2/v3 |
| 8.2.7 | 15 | C080× | C080× | C080× | C080× | — | condition unmet |
| 8.2.7 | 18 | C078× | C078× | C078× | C078× | — | condition unmet |
| 8.2.7 | 19 | C079× | C079× | C079× | C079× | — | condition unmet |
| 8.2.7 | 20 | C081× | C081× | C081× | C081× | — | condition unmet |
| 8.2.8 | 1–4 | C009 | C009 | C009 | C009 | — | manifest v2/v3 |
| 8.2.9 | 1 | C009 | — | — | — | — | v2 targeted rerun |
| 8.2.9 | 2 | C009 | C009 | C009 | C009 | — | NonStandard rejection recorded |
| 8.2.9 | 3 | — | C009 | C009 | C009 | — | manifest v3 |
| 8.2.11 | 1 | C009 | C009 | C009 | C009 | — | Header major version rejected |
| 8.2.11 | 2 | C009 | C009 | C009 | C009 | — | Header template rejected |
| 8.2.11 | 3 | C030 | C030 | C009 | C009 | — | Header template offset |
| 8.2.11 | 4 | C009 | C009 | C009 | C009 | — | GFM parameters rejected |
| 8.2.11 | 5, 8 | C052× | C052× | C052× | C052× | — | condition unmet |
| 8.2.11 | 6, 9 | C053× | C053× | C053× | C053× | — | negative control |
| 8.2.11 | 7, 10 | C054× | C054× | C054× | C054× | — | condition unmet |
| 8.2.11 | 11 | C055 | C055 | C055 | C055 | — | v2/v3 optional USIM files |
| 8.2.11 | 12 | C009 | C009 | C009 | C009 | — | MF template rejected |
| 8.2.11 | 13 | — | — | — | C009 | — | v3 optional MF template rejected |
| 8.2.11 | 14 | C009 | C009 | C009 | C009 | — | USIM template rejected |
| 8.2.11 | 15 | C009 | C009 | C009 | C009 | — | manifest v2/v3 |
| 8.2.12 | 1, 7 | C046 | C046 | C046 | C046 | — | manifest v2/v3 |
| 8.2.12 | 2, 8 | C047 | C047 | C047 | C047 | — | manifest v2/v3 |
| 8.2.12 | 3 | C048 | C048 | C048 | C048 | — | manifest v2/v3 |
| 8.2.12 | 4 | — | C046 | C046 | C046 | — | manifest v3 |
| 8.2.12 | 5 | — | C047 | C047 | C047 | — | manifest v3 |
| 8.2.12 | 6 | — | C048 | C048 | C048 | — | manifest v3 |
| 8.2.13 | 1, 4–9 | — | — | — | C074 | — | manifest v3 |
| 8.2.13 | 2 | — | — | — | C075 | — | manifest v3 |
| 8.2.13 | 3 | — | — | — | C076× | — | condition unmet |

## Reproduce the installation checks

The [host regression](../../crates/vesta-host/src/rsp/bpp_failures/annex_k.rs) starts at installation with an authenticated session and a fresh database for each order. It checks the input SHA-256, verifies the signed installation result and compares the result bytes with the manifest. After reopening, it checks the Profile count, stored package for successful installs and queued receipt for every outcome. Cases with a [file trace](../../crates/vesta-testkit/fixtures/tca/file-traces.tsv) also exercise file APDUs after activation.

| Inputs | Installed | Rejected | Comparison with the test procedure |
| --- | ---: | ---: | --- |
| [2.3.1 applicable orders](annex-k-installation.tsv) | 85 | 17 | All 102 match |
| Two C004 capacity controls in the same manifest | 2 | 0 | Outside applicability |
| [3.3.1 orders](annex-k-v3.tsv) | 109 | 18 | All 127 match |
| [Derived v3 CSIM controls](annex-k-csim-controls.tsv) | 4 | 0 | Separate diagnostic inputs |

In §§8.2.4.13–15 and 8.2.4.20 the published v3 packages assign identifier 132 to both `PE-OPT-CSIM-by-Template-2-v2` and `PE-RFM-2`. [TCA Profile Package v3.3.1](https://trustedconnectivityalliance.org/wp-content/uploads/2023/04/eUICC-Technical-Specification-v3.3.1.zip) §8.1.3 requires the sender to provide unique identifiers, but §7.2 leaves the handling of incorrectly defined packages unspecified, and §8.11 does not require detection and rejection of every format error. Vesta uses a separate internal element identity for object ownership and retains the original wire label for error reporting. Repeated labels therefore no longer cause rejection or alias unrelated objects. Actual file, application and domain conflicts remain errors.

The v3 manifest requires the published success result for all four unchanged originals. The host regression asserts that local and published installation expectations agree on every row. The independent unique-ID controls remain diagnostic inputs; they do not substitute for the originals. The non-ignored `tca_csim_original_packages_authenticate_after_reopen` host test also executes the published authentication APDUs for all four v2 and v3 originals, then repeats them after reopening. Installation coverage and these subsequent APDUs do not constitute full TCA certification.

For §8.2.3.32, the [v3 file trace](../../crates/vesta-testkit/fixtures/tca/8.2.3.32-v3.apdus) expects SFI 1 (`88 01 08`) when selecting EF.PWS_SNPN under DF.SNPN, following the template in §9.5.13.

From the repository root, use the [public fixture setup](../development/testing.md#run-all-tests-with-public-fixtures) to create `$lab_parent/lab`. Run both targeted tests without a reader.

```sh
VESTA_TEST_LAB="$lab_parent/lab" cargo test --locked -p vesta-host rsp::bpp_failures::annex_k:: -- --ignored
```

The [fixture checker](../../crates/vesta-testkit/tools/check-tca-csim-fixtures.py) can independently rebuild the two manifests' inputs from the published test tables with `--matrix --v2` and `--matrix`. This requires Ghostscript and pycrate with `pycrate_asn1compile.py` on PATH. Pass `--lab "$lab_parent/lab"` to compare the prepared orders byte for byte. Omit both matrix and version flags to check the four v3 CSIM originals and their controls.

The separate [download checker](../../crates/vesta-testkit/tools/check-annex-k-download.py) exercises an external SM-DP+ and software USB/IP reader. Build the host with the fixture-tools feature for its offline package digest and class checks. It selects the base manifest by default, the additional version with `--v3` and the four controls with `--csim-controls`. Use `--require-procedure` for an acceptance run that exits nonzero on any `PROCEDURE-MISMATCH`. A historical loopback ES9+ and USB/IP run on build `3ac5aae5` verified the signed rejection of all four original CSIM orders and the signed acceptance of all four controls. The 32 post-install authentication checks on the controls passed. That historical run predates duplicate-label support; it is not evidence of current original-package acceptance over USB/IP. The counts for the full matrices above come from the host regression.
