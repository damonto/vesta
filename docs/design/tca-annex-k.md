# TCA Annex K applicability

SGP.23-1 v3.1.3 Annex K uses TCA Test Specification v3.3.1.2. Vesta [advertises](profile-download.md#capability-negotiation-and-installation-policy) Profile Package versions 2.3.1 and 3.3.1. The [applicability matrix](#applicability-by-package-version) maps the cases to each version for the Linux card configuration.

## Reproduce the installation checks

The [host tests](../../crates/vesta-host/src/rsp/bpp_failures/annex_k.rs) start with an authenticated session and a fresh database per package. They verify the package digest and signed installation result, then reopen the database to check the profile count, stored package and queued receipt. Cases with [file traces](../../crates/vesta-testkit/fixtures/tca/file-traces.tsv) also exercise APDUs after activation.

| Package set | Expected to install | Expected rejection | Scope |
| --- | ---: | ---: | --- |
| [2.3.1](annex-k-installation.tsv) | 85 | 17 | 102 applicable cases, including 12 required by `O_PP_V2` |
| [3.3.1](annex-k-v3.tsv) | 109 | 18 | 127 applicable cases |
| [2.3.1 capacity controls](annex-k-installation.tsv) | 2 | 0 | The configured card does not meet C004 |
| [3.3.1 CSIM controls](annex-k-csim-controls.tsv) | 4 | 0 | Derived packages with distinct identifiers |

From the repository root, [prepare the public fixtures](../development/testing.md#run-all-tests-with-public-fixtures) and point `VESTA_TEST_LAB` at the resulting lab directory. Both tests run without a reader.

```sh
VESTA_TEST_LAB="$lab_parent/lab" cargo test --locked -p vesta-host rsp::bpp_failures::annex_k:: -- --ignored
```

Expect two passing tests. A rejection passes only when the signed result matches the manifest. The [release check](../../crates/vesta-testkit/tools/conformance/adapters.py) also compares `expected_installation` and `procedure_installation` for every 3.3.1 case.

### CSIM identifiers

In §§8.2.4.13–15 and 8.2.4.20 the original 3.3.1 packages assign identifier 132 to both `PE-OPT-CSIM-by-Template-2-v2` and `PE-RFM-2`. [TCA Profile Package v3.3.1](https://trustedconnectivityalliance.org/wp-content/uploads/2023/04/eUICC-Technical-Specification-v3.3.1.zip) §8.1.3 requires unique identifiers from the sender. Sections 7.2 and 8.11 leave room for the receiver to accept these packages.

Vesta tracks element ownership separately and preserves the encoded identifier for diagnostics. Conflicts between files, applications or domains still fail installation. The tests require all four original packages to install successfully and track the controls separately. The [CSIM authentication test](../../crates/vesta-host/src/restart_tests/network_apps.rs) checks the published APDUs before and after reopening for both package versions.

### Independent checks

- To rebuild the published inputs, run the [fixture checker](../../crates/vesta-testkit/tools/check-tca-csim-fixtures.py) with `--matrix --v2` for 2.3.1 or `--matrix` for 3.3.1. Add `--lab "$lab_parent/lab"` to compare the prepared packages byte for byte. This requires Ghostscript and pycrate with `pycrate_asn1compile.py` on `PATH`.
- For end-to-end downloads, use the [download checker](../../crates/vesta-testkit/tools/check-annex-k-download.py) with a [fixture-enabled host](../development/testing.md), an external SM-DP+ and the software USB/IP reader. The default selects 2.3.1. Use `--v3` for 3.3.1 or `--csim-controls` for the four derived inputs. Add `--require-procedure` to fail on a procedure mismatch. The host tests above cover the installation stage only.

## Applicability by package version

Of the 155 rows in Table 2, 102 apply to the Linux configuration for version 2.3.1, 110 for 3.1, 112 for 3.2 and 127 for 3.3.1. The card accepts C7 limit `000FFFFF`, which excludes C004. Its contact interface meets C027, and the SSD configuration enables SCP03, SCP80 and SCP81.

Append the suffix to the clause to find the case, for example §8.2.1.1. Each C-number identifies a Table 3 condition. A trailing × marks an unmet condition. A dash means that the case does not apply to that version. The final column lists v2 cases required for compatible 3.x configurations.

| Clause | Case suffix | 2.3.1 | 3.1 | 3.2 | 3.3.1 | 3.x compatible v2 |
| --- | --- | --- | --- | --- | --- | --- |
| 8.2.1 | 1 | VOID | VOID | VOID | VOID | VOID |
| 8.2.1 | 2 | C006 | C006 | C006 | C006 | — |
| 8.2.1 | 3 | C007 | C007 | C007 | C007 | — |
| 8.2.1 | 4 | C008 | C008 | C008 | C008 | — |
| 8.2.2 | 1 | C029× | C029× | C029× | C029× | — |
| 8.2.2 | 2–4 | C044 | C044 | C044 | C044 | — |
| 8.2.2 | 5 | C009 | C009 | C009 | C009 | — |
| 8.2.3 | 1, 15–16, 25–26 | C009 | C009 | C009 | C009 | — |
| 8.2.3 | 2–3, 12–13, 19–20 | C009 | C009 | C009 | C009 | C058 |
| 8.2.3 | 4 | C012 | C012 | C012 | C012 | C059 |
| 8.2.3 | 5 | C003× | C003× | C003× | C003× | — |
| 8.2.3 | 6, 18 | C013× | C013× | C013× | C013× | — |
| 8.2.3 | 7 | C015× | C015× | C015× | C015× | — |
| 8.2.3 | 9 | C016 | C016 | C016 | C016 | — |
| 8.2.3 | 10 | C018 | C018 | C018 | C018 | C060 |
| 8.2.3 | 11 | C020 | C020 | C020 | C020 | C061 |
| 8.2.3 | 14 | C022× | C022× | C022× | C022× | — |
| 8.2.3 | 17 | C036 | C036 | C036 | C036 | — |
| 8.2.3 | 21 | C051 | C051 | C051 | C051 | C062 |
| 8.2.3 | 22 | — | C064 | C064 | C064 | — |
| 8.2.3 | 23, 29 | — | C012 | C012 | C012 | — |
| 8.2.3 | 24 | — | C009 | C009 | C009 | — |
| 8.2.3 | 27 | C048 | — | — | — | C063 |
| 8.2.3 | 28, 30 | — | C056 | C056 | C056 | — |
| 8.2.3 | 31 | C068 | C069 | C069 | C069 | C083 |
| 8.2.3 | 32 | — | — | — | C056 | — |
| 8.2.3 | 33 | — | — | — | C012 | — |
| 8.2.4 | 1, 9–11, 17 | C009 | C009 | C009 | C009 | — |
| 8.2.4 | 2 | C021 | C021 | C021 | C021 | — |
| 8.2.4 | 3, 12 | C025 | C025 | C025 | C025 | — |
| 8.2.4 | 4, 6 | C026 | C026 | C026 | C026 | — |
| 8.2.4 | 5, 7 | C028 | C028 | C028 | C028 | — |
| 8.2.4 | 8 | C037 | C037 | C037 | C037 | — |
| 8.2.4 | 13–15, 20 | C033 | C033 | C033 | C033 | — |
| 8.2.4 | 16, 18 | C020 | C020 | C020 | C020 | — |
| 8.2.4 | 19 | C051 | C051 | C051 | C051 | — |
| 8.2.5 | 1–8, 10–11 | C009 | C009 | C009 | C009 | — |
| 8.2.5 | 9 | C031 | C031 | C031 | C031 | — |
| 8.2.5 | 12–15 | — | — | — | C074 | — |
| 8.2.6 | 1–4, 8–9, 12–13 | C009 | C009 | C009 | C009 | — |
| 8.2.6 | 5 | C082 | C082 | C082 | C082 | — |
| 8.2.6 | 10 | C039× | C039× | C039× | C039× | — |
| 8.2.6 | 11 | C057× | C057× | C057× | C057× | — |
| 8.2.6 | 14 | — | — | C066 | C066 | — |
| 8.2.6 | 15–16 | C067 | C067 | C009 | C009 | — |
| 8.2.6 | 17 | — | — | C009 | C009 | — |
| 8.2.6 | 18 | C070 | C070 | C009 | C009 | — |
| 8.2.6 | 19 | — | — | C071× | C071× | — |
| 8.2.6 | 20 | — | — | C072× | C072× | — |
| 8.2.6 | 21 | — | — | C073× | C073× | — |
| 8.2.6 | 22 | C077 | C077 | C077 | C077 | — |
| 8.2.7 | 1, 3–7, 10, 16–17 | C044 | C044 | C044 | C044 | — |
| 8.2.7 | 2, 8 | C004× | C004× | C004× | C004× | — |
| 8.2.7 | 9 | C014 | C014 | C014 | C014 | — |
| 8.2.7 | 11 | C023 | C023 | C023 | C023 | — |
| 8.2.7 | 12 | C027 | C027 | C027 | C027 | — |
| 8.2.7 | 13 | C065× | C065× | C065× | C065× | — |
| 8.2.7 | 14 | C005 | C005 | C005 | C005 | — |
| 8.2.7 | 15 | C080× | C080× | C080× | C080× | — |
| 8.2.7 | 18 | C078× | C078× | C078× | C078× | — |
| 8.2.7 | 19 | C079× | C079× | C079× | C079× | — |
| 8.2.7 | 20 | C081× | C081× | C081× | C081× | — |
| 8.2.8 | 1–4 | C009 | C009 | C009 | C009 | — |
| 8.2.9 | 1 | C009 | — | — | — | — |
| 8.2.9 | 2 | C009 | C009 | C009 | C009 | — |
| 8.2.9 | 3 | — | C009 | C009 | C009 | — |
| 8.2.11 | 1 | C009 | C009 | C009 | C009 | — |
| 8.2.11 | 2 | C009 | C009 | C009 | C009 | — |
| 8.2.11 | 3 | C030 | C030 | C009 | C009 | — |
| 8.2.11 | 4 | C009 | C009 | C009 | C009 | — |
| 8.2.11 | 5, 8 | C052× | C052× | C052× | C052× | — |
| 8.2.11 | 6, 9 | C053× | C053× | C053× | C053× | — |
| 8.2.11 | 7, 10 | C054× | C054× | C054× | C054× | — |
| 8.2.11 | 11 | C055 | C055 | C055 | C055 | — |
| 8.2.11 | 12 | C009 | C009 | C009 | C009 | — |
| 8.2.11 | 13 | — | — | — | C009 | — |
| 8.2.11 | 14 | C009 | C009 | C009 | C009 | — |
| 8.2.11 | 15 | C009 | C009 | C009 | C009 | — |
| 8.2.12 | 1, 7 | C046 | C046 | C046 | C046 | — |
| 8.2.12 | 2, 8 | C047 | C047 | C047 | C047 | — |
| 8.2.12 | 3 | C048 | C048 | C048 | C048 | — |
| 8.2.12 | 4 | — | C046 | C046 | C046 | — |
| 8.2.12 | 5 | — | C047 | C047 | C047 | — |
| 8.2.12 | 6 | — | C048 | C048 | C048 | — |
| 8.2.13 | 1, 4–9 | — | — | — | C074 | — |
| 8.2.13 | 2 | — | — | — | C075 | — |
| 8.2.13 | 3 | — | — | — | C076× | — |
