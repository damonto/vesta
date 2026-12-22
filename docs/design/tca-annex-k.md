# TCA Annex K applicability

SGP.23-1 v3.1.3 Annex K selects TCA Test Specification v3.3.1.2. For the 2.3.1 base version, 102 of 155 Table 2 rows apply to the Linux card configuration, 21 conditions are false, 31 rows target other versions and one is VOID. The 3.1, 3.2 and 3.3.1 columns have 110, 112 and 127 applicable cases respectively. A 3.x implementation declaring O_PP_V2 also needs the twelve compatible v2 cases.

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
| 8.2.4 | 13–15, 20 | C033 | C033 | C033 | C033 | — | manifest v2, differences in v3 source package |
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

The [base manifest](annex-k-installation.tsv) includes the two C004 capacity controls alongside the 102 applicable orders. The [v3 manifest](annex-k-v3.tsv) lists 127 orders. The recorded run installed 85 of the applicable base orders and rejected 17 as expected.

Rebuild the original order inputs and check their hashes using the fixture checker. After preparing the lab, supply its directory to compare the generated orders. The download checker exercises the signed result, notification delivery, post-install files and recovery. [Fixture checker](../../crates/vesta-testkit/tools/check-tca-csim-fixtures.py) · [Download checker](../../crates/vesta-testkit/tools/check-annex-k-download.py)
