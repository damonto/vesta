# Standards fixtures

These files are inputs to the test suite. The [lab preparation script](../../tools/prepare-lab.py) extracts test profiles and identities. Other tools compare published sequences, DER encodings and Java Card API declarations with Vesta's test results.

To check the copies against the [pinned hashes](SHA256SUMS), run this command **from this directory**. Expect one `OK` line per file.

```sh
sha256sum -c SHA256SUMS
```

Use the [public fixture instructions](../../../../docs/development/testing.md#run-all-tests-with-public-fixtures) to create a disposable test lab. SGP.26 identities are shared test credentials.

| Input | Consumer | Source |
| --- | --- | --- |
| TS.48 v2.0 Profile Package | Card and Profile tests extract the published SAIP packages. Lab preparation uses the same archive. | [GSMA pinned package](https://github.com/GSMATerminals/Generic-eUICC-Test-Profile-for-Device-Testing-Public/blob/78fed8b5f2d8c3e097e692d9e6effd47e906c5ea/GSMA_TS48_eSIM_GTP_Profile_Package%20v2.0.zip) |
| TS.48 v7.0 Profile Package, distributed with TS.48 v7.1 | [Native application and file tests](../../tests/ts48_v7.rs) and [host restart tests](../../../vesta-host/src/restart_tests/ts48_v7.rs) exercise all four unmodified SAIP 2.3 variants. | [GSMA TS.48 v7.1 companion package](https://www.gsma.com/get-involved/working-groups/gsma_resources/ts-48-generic-euicc-test-profile-for-device-testing/) |
| SGP.26 v3.0.2 companion archive, 2026 v2 | Host tests, lab preparation and independent clients use the public test identities. | [GSMA companion archive](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.26_v3.0.2-2026_files_v2.zip) |
| SGP.23-1 v3.1.3, Markdown transcription | The [applicability checker](../../tools/check-sgp23-applicability.py) and [sequence planner](../../tools/check-sgp23-sequences.py) read this transcription as test data. | [GSMA specification](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.23-1-eUICC-v3.1.3.pdf) |
| TCA v3.3.1.2 test specification and two ASN.1 modules | The [fixture checker](../../tools/check-tca-csim-fixtures.py) reconstructs the v2 and v3 Annex K orders and validates their DER encodings. | [Test package](https://trustedconnectivityalliance.org/wp-content/uploads/2025/01/eUICC-Interop-Profile-Test-Specification-v3.3.1.2.zip) · [v2.3.1 module source](https://trustedconnectivityalliance.org/wp-content/uploads/2020/06/SIMalliance-eUICC-Profile-Package-Interoperable-Format-Technical-Specification-v2.3.1-and-ASN-Module.zip) · [v3.3.1 module source](https://trustedconnectivityalliance.org/wp-content/uploads/2023/04/eUICC-Technical-Specification-v3.3.1.zip) |
| Java Card Classic 3.0.5 specification archive, build 33 | The [API coverage checker](../../tools/check-jcvm-api-coverage.py) reads the Javadoc for the Java Card packages. Supply the matching SDK export directory separately. | [Oracle Classic 3.0.5 API](https://docs.oracle.com/cd/E59935_01/api/overview-summary.html) |
| ETSI TS 102 241 v9.2.0 annexes | Earlier UICC exports for checking backward compatibility. | [Release 9 annexes](https://www.etsi.org/deliver/etsi_ts/102200_102299/102241/09.02.00_60/ts_102241v090200p0.zip) |
| ETSI TS 102 241 v17.0.0 and TS 131 130 v9.4.0 annexes | The API checker reads the UICC and USIM Javadoc and export files. | [TS 102 241 annexes](https://www.etsi.org/deliver/etsi_ts/102200_102299/102241/17.00.00_60/ts_102241v170000p0.zip) · [TS 131 130 annexes](https://www.etsi.org/deliver/etsi_ts/131100_131199/131130/09.04.00_60/ts_131130v090400p0.zip) |
| GlobalPlatform Card API 1.6 JAR | The API checker inspects the class declarations and the matching export file. | [GlobalPlatform catalogue](https://globalplatform.org/specs-library/globalplatform-card-api-org-globalplatform/) · [Pinned release mirror](https://github.com/OpenJavaCard/globalplatform-exports/tree/13284a6afc8f6ed6905059172645c1e0e175953a/org.globalplatform-1.6) |

`GSMA_TS48_eSIM_GTP_Profile_Package-v7.0.zip` is the byte-for-byte nested archive
`TS48 V7.0 eSIM_GTP_SAIP2.3.zip` from the supplied GSMA v7.1 companion download.
Only the outer filename has been normalized. GSMA identifies v7.1 as an Annex F
editorial update; the Profile data remains v7.0. The four variants combine
`BERTLV_SUCI` or `NoBERTLV` with and without RAM/RFM. They contain native
USIM/ISIM/CSIM applications and EF-TEST, but no Java Card CAP. Annex C describes
an optional test applet; these fixtures do not implement that applet.

These regressions cover offline installation, native application/file access,
EF-TEST permissions and persistence, activation, and failed-write recovery.
They check BER-TLV presence and RFM configuration differences; they do not
constitute complete BER-TLV, SUCI, RFM, online download or device certification tests.

Run the four-variant regressions from the repository root:

```sh
cargo test --locked -p vesta-testkit --test ts48_v7
cargo test --locked -p vesta-host restart_tests::ts48_v7
cargo test --locked -p vesta-testkit --test ts48_v7 --no-default-features --features rsp-v3
cargo test --locked -p vesta-host --no-default-features --features rsp-v3 restart_tests::ts48_v7
```
