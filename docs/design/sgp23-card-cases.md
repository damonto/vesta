# SGP.23-1 card test index

Table 5 of SGP.23-1 v3.1.3 identifies 118 distinct card interface and procedure cases. Combine the clause and final number with `.2.` between them. For example, 4.2.13 and 8 identify §4.2.13.2.8. This index locates the implementation for each case. Reproducing a case also requires its sequence, certificate variant, configuration and applicable conditions.

The [port applicability matrix](sgp23-port-applicability.tsv) covers 189 rows across SEP, MEP-A1, MEP-A2 and MEP-B. Each column assumes that the card declares only that mode. M indicates a satisfied condition, N/A an excluded case, and a C-number an additional option to evaluate using Table 6. Use the [Annex K matrix](tca-annex-k.md) for Profile Package cases. Run the following from the repository root to compare all 756 cells and the 118 indexed cases against the archived edition.

```sh
python3 crates/vesta-testkit/tools/check-sgp23-applicability.py
```

| Clause | Final numbers | Interface or procedure | Implementation and evidence |
| --- | --- | --- | --- |
| 4.2.1 | 1 | ATR and ISD-R selection | [ATR](../../crates/vesta-card/src/lib.rs) · [file selection](../../crates/vesta-card/src/files.rs) · [registry AID selection](../../crates/vesta-card/src/security_domain.rs) |
| 4.2.2 | 1–8 | UpdateMetadata | [metadata.rs](../../crates/vesta-card/src/metadata.rs) |
| 4.2.3 | 1 | InitialiseSecureChannel | [download.rs](../../crates/vesta-rsp/src/download.rs) |
| 4.2.4 | 1 | ConfigureISDP | [download.rs](../../crates/vesta-rsp/src/download.rs) |
| 4.2.5 | 1–3 | StoreMetadata | [metadata.rs](../../crates/vesta-rsp/src/download/metadata.rs) · [admission](../../crates/vesta-rsp/src/policy.rs) |
| 4.2.6 | 1 | ReplaceSessionKeys | [download.rs](../../crates/vesta-rsp/src/download.rs) |
| 4.2.7 | 1 | LoadProfileElements | [rsp/installation.rs](../../crates/vesta-host/src/rsp/installation.rs) |
| 4.2.8 | 1 | GetEuiccConfiguredData | [addresses.rs](../../crates/vesta-card/src/addresses.rs) |
| 4.2.9 | 1 | SetDefaultDpAddress | [addresses.rs](../../crates/vesta-card/src/addresses.rs) |
| 4.2.10 | 1–4 | PrepareDownload | [rsp/authentication.rs](../../crates/vesta-host/src/rsp/authentication.rs) |
| 4.2.11 | 1–4 | LoadBoundProfilePackage | [rsp/delivery.rs](../../crates/vesta-host/src/rsp/delivery.rs) · [download.rs](../../crates/vesta-rsp/src/download.rs) |
| 4.2.12 | 1 | GetEUICCChallenge | [rsp.rs](../../crates/vesta-host/src/rsp.rs) |
| 4.2.13 | 1, 2, 3, 4, 8, 9 | GetEUICCInfo | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.14 | 1–2 | ListNotification | [rsp/notifications.rs](../../crates/vesta-host/src/rsp/notifications.rs) · [notification.rs](../../crates/vesta-rsp/src/notification.rs) |
| 4.2.15 | 1 | RetrieveNotificationsList | [rsp/notifications.rs](../../crates/vesta-host/src/rsp/notifications.rs) · [notification.rs](../../crates/vesta-rsp/src/notification.rs) |
| 4.2.16 | 1 | RemoveNotificationFromList | [rsp/notifications.rs](../../crates/vesta-host/src/rsp/notifications.rs) · [notification.rs](../../crates/vesta-rsp/src/notification.rs) |
| 4.2.18 | 1, 2, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14 | AuthenticateServer | [rsp/authentication.rs](../../crates/vesta-host/src/rsp/authentication.rs) · [authentication.rs](../../crates/vesta-rsp/src/authentication.rs) |
| 4.2.19 | 1–4 | CancelSession | [rsp.rs](../../crates/vesta-host/src/rsp.rs) · [session.rs](../../crates/vesta-rsp/src/session.rs) |
| 4.2.20 | 1–8 | GetProfilesInfo | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.21 | 1–13 | EnableProfile | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.22 | 1–10 | DisableProfile | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.23 | 1–4 | DeleteProfile | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.24 | 1–8 | eUICCMemoryReset | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.25 | 1 | GetEID | [card implementation](../../crates/vesta-card/src/es10.rs) · [single-port sequences #01 and #02](../../crates/vesta-host/src/restart_tests/sgp23_apdu.rs) |
| 4.2.26 | 1 | SetNickname | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.27 | 1 | GetRAT | [policy.rs](../../crates/vesta-card/src/policy.rs) |
| 4.2.28 | 1–10 | LoadRPMPackage | [rsp/rpm.rs](../../crates/vesta-host/src/rsp/rpm.rs) · [rpm.rs](../../crates/vesta-rsp/src/rpm.rs) |
| 5.2.1 | 1–2 | download retry | [rsp/delivery.rs](../../crates/vesta-host/src/rsp/delivery.rs) |
| 5.2.2 | 1 | disallowed PPR | [policy.rs](../../crates/vesta-card/src/policy.rs) |
| 5.2.3 | 1 | RAT and profile queries | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 5.2.4 | 1 | factory files | [factory_files.rs](../../crates/vesta-card/src/factory_files.rs) |
| 5.2.5 | 1 | Profile and component deletion. All four port modes checked free nonvolatile space before installation, after installation and after deletion. | [host storage accounting](../../crates/vesta-host/src/runtime/resources.rs) · [test client](../../crates/vesta-testkit/tools/check-profile-release.py) |
| 5.2.6 | 1 | SEP, MEP-A1 and MEP-B installation and switching with two SM-DP+ identities over USB/IP CCID. Checks cover signatures, notification sequence numbers and active ICCIDs. | [test client](../../crates/vesta-testkit/tools/check-switch-notifications.py) |
| 5.2.7 | 1 | Profile disabling and application management | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 5.2.8 | 1 | lifecycle notifications | [card notifications](../../crates/vesta-host/src/rsp/notifications.rs) · [notification checks](../../crates/vesta-testkit/tools/check-list-notification.py) |

## Interpretation and coverage

C351 in Table 6 uses `NOT_O_E_MEP`, which the checker reads as `NOT O_E_MEP`. Section 4.2.13.2.3 is mandatory in Table 5 but VOID in the procedure. The FRP cases cite C003, which Table 6 omits. These entries need clarification. SGP.22 v3.1 §5.7.12 deprecates LoadCRL, and Annex M clears its capability bit.

The address suite checks six queries and updates. GetEID tests compare the 16-byte EID and the response to unsupported tag 6B. Lifecycle tests reopen the card after installation, switching and deletion. [Address tests](../../crates/vesta-card/tests/sgp23_addresses.rs) · [GetEID tests](../../crates/vesta-host/src/restart_tests/sgp23_apdu.rs) · [Profile queries](../../crates/vesta-testkit/tools/check-profiles-info.py) · [deletion checks](../../crates/vesta-testkit/tools/check-delete-profile.py)

## Sequence reports

The [sequence index](sgp23-sequences.tsv) records the last numbered sequence in each case from [SGP.23-1 v3.1.3 §§4.2 and 5.2](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.23-1-eUICC-v3.1.3.pdf#page=37). Numbering starts at 1. Of the 672 numbered sequences, 16 are VOID and 3 are reserved for future study (FFS). Six whole cases have no numbered sequences. Their rows use the clause alone and retain the Table 5 condition even when the procedure is VOID or FFS.

### SGP.22 precedence

The default runner and release suite use the SGP.23-1 v3.1.3 procedures. Where a test expectation conflicts with SGP.22 v3.1, the technical requirement in SGP.22 takes precedence. The [RPM checks](../../crates/vesta-testkit/tools/sgp22_rpm.py) select the applicable assertion by mode and sequence **before** execution. Each affected row records the governing sections in `sgp22_clauses`. A blank cell uses the SGP.23 expectation. Both `result` and `effective_result` reflect the selected check. A failed assertion, missing check, reader error or invalid signature still blocks release.

Use `--strict-sgp23` with a separate report path to reproduce the original expectations and TSV layout. Compare by binary SHA-256, mode and sequence. A default pass establishes the project’s SGP.22 interpretation for these fixtures. It does not establish a literal SGP.23 pass or formal certification.

### Historical strict SGP.23 run

All four modes used the same Linux `vesta` binary built with Cargo's dev profile (SHA-256 `3ac5aae58a4be45877a3f1cd43b363f3d0171642b83c3d18d69e6d6ba095b793`). The client connected directly to the loopback USB/IP reader exported by `vesta serve`. Each of the 2,712 rows records one sequence or whole case in one mode. Each mode ran its standalone sequences against fresh databases and its download batches on both NIST and Brainpool curves. [Sequence results](sgp23-usbip-results.tsv) · [Runner](../../crates/vesta-testkit/tools/check-sgp23-sequences.py)

| Mode | M passed | Conditional passed | Conditional failed | Conditional not run | N/A | VOID | FFS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SEP | 228 | 204 | 4 | 25 | 192 | 21 | 4 |
| MEP-A1 | 196 | 156 | 3 | 21 | 277 | 21 | 4 |
| MEP-A2 | 179 | 152 | 3 | 10 | 309 | 21 | 4 |
| MEP-B | 188 | 165 | 2 | 19 | 279 | 21 | 4 |
| **Total** | **791** | **677** | **12** | **75** | **1,057** | **84** | **16** |

The 12 failed combinations span five sequences. Strict comparison retains the SGP.23 expected results for each.

| Sequence | Modes | Expected and observed result |
| --- | --- | --- |
| §4.2.28.2.4 #08 | SEP | The ICCID matches, but both requested fields are absent. The harness interprets the Annex C argument `{}` as an empty list. Vesta returns one empty ProfileInfo (`E3 00`), consistent with omitting absent fields under SGP.22 §5.7.15. The Annex C notation needs clarification. |
| §4.2.28.2.4 #12 | SEP | During a pending REFRESH the test requests only the ICCID and expects a signed `profileChangeOngoing` result with `91xx`. Vesta rejects the APDU with `6985`. SGP.22 §5.7.2 permits rejecting other ES10 commands during REFRESH, and §5.7.15 describes a query for Profile state. |
| §4.2.28.2.7 #07 | All four | The package expects the second Profile’s Enable command to return `commandError` (7). SEP reports `noEsimPortAvailable` (10). The MEP setups have an available port and return a proactive status. Compare SGP.22 §§3.7.3.1 and 5.7.16 and SGP.23 §4.2.28.2.1 #05. |
| §4.2.28.2.9 #02 | All four | With the reference enterprise Profile already enabled, the test expects `commandError` (7) and `91xx` for Enable. SEP returns code 10 with `9000`. The MEP modes return success on a free port. |
| §4.2.28.2.10 #01 | MEP-A1, MEP-A2 | The SMS receipt is pending on the Profile port. The dedicated ISD-R port receives the RPM request and returns Enable success (0). The sequence expects a busy result (5) and FETCH of the SMS receipt. SEP and MEP-B pass this sequence. |

All 791 executable mandatory rows passed. The MEP-A2 reader initially failed to bind its loopback port for §4.2.20.2.1 #06. Repeating that sequence with the same binary and a fresh database passed. The TSV includes the retry. The 75 conditional rows recorded as `NOT_RUN` require other option settings under Table 6. Of these, 55 require a CAT-busy option to be clear, 12 require one-time key reuse, four require an embedded LPA and four require a non-enterprise eUICC. All executable C309 and C317 rows passed. The report gives VOID and FFS precedence over Table 5. The run used [generated PNGs](../../crates/vesta-testkit/tools/sgp23_fixtures.py) and the [sample JPEG](../../crates/vesta-testkit/fixtures/rsp/metadata.jpg). Use `--icons DIR` to supply the Annex H files.

### Evaluate the Vesta lab options

The [v3 lab declaration](../../crates/vesta-testkit/tools/conformance/sgp23-vesta-v3.json) covers the Table 6 inputs used by this suite. It describes the configurations exercised across the public fixtures. Individual sequences select a port mode, credentials and terminal capabilities, including the integrated TRE configuration for §4.2.13.2.9. This is a coverage plan across samples. It cannot replace the supplier's Table 4 declaration for each physical sample.

The [shared table evaluator](../../crates/vesta-testkit/tools/sgp23_applicability.py) derives MEP and its submode from each mode column. MEP-B without REFRESH applies only in B. For C304 it reads Table 6's `O_E_CAT_BUSY` as Table 4's `O_E_CATBUSY`. Other options cover the [signing variants](../../crates/vesta-testkit/tools/check-authenticated-info.py), [NAI, DeviceInfo extensions, package versions and fresh keys](../../crates/vesta-testkit/tools/check-cancel-session.py), and the card features exercised below. Unknown keys, duplicate keys, mode overrides and non-boolean values are rejected.

With `--options`, the first six columns retain the mode-only plan and actual observations. The additional `effective_applicability` and `effective_result` columns resolve conditions for this declaration. The option file does not reconfigure the binary or skip assigned checks. A false condition changes an unrun row to N/A in the effective column only. Observed failures and errors remain visible and fail the run. VOID and FFS retain precedence. Any unresolved executable condition fails the command. With `--require-mandatory`, an unrun applicable sequence also fails it.

| Lab choice | Conditions excluded from this sample set | Unrun rows | Coverage in this configuration |
| --- | --- | ---: | --- |
| CAT busy during switching | C033, C333, C335 | 28 | C032, C332, C334 |
| CAT busy without REFRESH | C037, C329, C331, C337 | 13 | C036, C336, C330, C338 |
| CAT busy during memory reset | C039, C326, C340, C342 | 14 | C038, C324, C339, C341 |
| Fresh keys on retry | C019 | 12 | C020 |
| Device LPA | C325 | 4 | C006 |
| Enterprise support | C356 | 4 | C309 |

The resulting plan has 1,480 mandatory rows, 1,132 N/A, 84 VOID and 16 FFS. The 75 newly excluded rows receive no pass credit. If a sample changes, rerun with its own declaration and add the corresponding procedures before claiming coverage.

### Run the sequences over USB/IP

Run these commands from the workspace root with Python 3.11 or newer and assertions enabled. Generate a plan without connecting a reader or installing pySim. The report path must be new.

```sh
work=$(mktemp -d)
python3 crates/vesta-testkit/tools/test_sgp23_sequences.py
python3 crates/vesta-testkit/tools/check-sgp23-sequences.py --report "$work/plan.tsv"
```

To execute the [automated subset](../../crates/vesta-testkit/tools/sgp23_sequences.py), use Linux with pySim including RSP v3 support, its osmo-smdpp dependencies, cryptography and pyscard installed. The recorded run used pySim revision `aa5048dd4e9370f1524099bf750d372ac9b601b5`. Prepare the [public fixtures](../development/testing.md#run-all-tests-with-public-fixtures) in an isolated directory. The client connects directly to the loopback USB/IP CCID reader, so it needs local sockets and no kernel USB/IP attachment. The runner records the binary SHA-256 in the TSV and rejects a changed digest at the end.

```sh
work=$(mktemp -d)
cargo build --locked -p vesta-host --no-default-features --features rsp-v3
python3 crates/vesta-testkit/tools/prepare-lab.py "$work/lab"
python3 crates/vesta-testkit/tools/check-sgp23-sequences.py \
    --options crates/vesta-testkit/tools/conformance/sgp23-vesta-v3.json \
    --lab "$work/lab" --vesta target/debug/vesta --report "$work/run.tsv" --require-mandatory
```

Use `--mode SEP MEP-A1` to limit the run. The default includes all four modes. Each standalone sequence starts with a fresh card. The [download tests](../../crates/vesta-testkit/tools/check-cancel-session.py) share one card per mode and curve. They cover secure channel initialization, metadata, session keys, Profile elements, cancellation and signed receipts. The PrepareDownload retry in §5.2.1.2.2 uses two authenticated transactions with distinct confirmation codes and checks that the second response carries a fresh one-time public key. A sequence that passes on both curves counts once and has `NIST,BRP` in `download_curves`. A failed batch contributes no results for its curve and makes the command exit nonzero. Check the log for batch failures even if another curve passed the same sequence.

### Reproduce the RPM differences

Run the [additional controls](../../crates/vesta-testkit/tools/check-rpm-controls.py) against the same v3 executable and public lab. This command exercises the same SGP.22 checks as the runner and adds variants with different tag lists, port occupancy, reference state and SMS status. It prints diagnostics only. The release suite executes its checks directly.

```sh
python3 crates/vesta-testkit/tools/check-rpm-controls.py --lab "$work/lab" --vesta target/debug/vesta
```

| §4.2.28 case | Control and observation | SGP.22 v3.1 decision for this configuration |
| --- | --- | --- |
| .2.4 #08 | With BD and 9F1F requested, an unknown ICCID yields zero objects and a matching ICCID yields one empty object. Adding 5A returns only the ICCID. | §5.7.15 requires a record per match. Omit missing fields and retain the empty record. |
| .2.4 #12 | During local REFRESH, a separate BF44 returns 6985 for 5A, 9F70 and the default query. In one signed package after Enable, 5A succeeds and the other two return 11. | §5.7.2 permits a bare 6985. If accepted, §5.7.15 requires the signed response to reflect the requested fields. 5A alone requests no state. |
| .2.7 #07 | SEP returns 10 followed by a successful list. MEP returns 0 then 11. Both return the PCMP address and terminate with code 5 before Delete. Enabling Profile 3 on the remaining MEP port changes the result for Profile 2 to 10. | §§3.7.3.1 and 5.7.16 require an available port. Check the chosen port, ordered results and termination after ContactPCMP under §2.10. |
| .2.9 #02 | A disabled reference Profile yields 6. An enabled one yields 10 on SEP and 0 on MEP. Both MEP Profiles remain enabled on separate ports after restart. | §5.7.16 applies the priority restriction while the reference Profile is disabled. Otherwise check port availability and preserve the enabled reference Profile. |
| .2.10 #01 | With SMS pending on port 1, A1/A2 accept Enable via port 0, preserve the SMS receipt and request port 2. SEP and B return 5 with the SMS on the command port. Without SMS, SEP returns 10 and all MEP modes succeed. | §5.7.16 checks the target port. In A1/A2 the pending SMS is on neither the command nor the target port. Verify delivery and both assignments. |

The [RPM client](../../crates/vesta-testkit/tools/sgp23_rpm_package.py) checks the full DER envelope, verifies the signature against the request and compares the signed result with the expected fields. Switch controls verify the LSI request where applicable, fetch REFRESH, restart the reader on the same database and compare Profile states and EF.ICCID. See [SGP.22 v3.1 §§3.7.3.1 and 5.7.16](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf#page=345) and [SGP.23-1 v3.1.3 §4.2.28](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.23-1-eUICC-v3.1.3.pdf#page=521).

### Coverage and interpretation

Use the result TSV to identify the mode, curve and sequence before investigating an outcome.

| Procedure | Observations and clients |
| --- | --- |
| Authentication and download | Tests cover SM-DP+ variants O/A/B/C and SM-DS O, enterprise metadata, cancellation and signed receipts. Applicable downloads use NIST and Brainpool curves. [Download checks](../../crates/vesta-testkit/tools/check-cancel-session.py) |
| Profile lifecycle | Port allocation, pending REFRESH and CAT-busy checks compare the reported state with EF.ICCID and proactive responses. Deletion and nickname cases reopen the database. [Port checks](../../crates/vesta-testkit/tools/sgp23_ports.py) · [SEP checks](../../crates/vesta-testkit/tools/sgp23_sep.py) · [DeleteProfile](../../crates/vesta-testkit/tools/check-delete-profile.py) |
| Notifications | Filtered retrieval is compared with the verified signed envelopes and original receipts. Dual-recipient checks reopen the card before acknowledging either recipient. [Local notifications](../../crates/vesta-testkit/tools/check-list-notification.py) · [RPM notifications](../../crates/vesta-testkit/tools/sgp23_rpm_notifications.py) |
| Remote Profile management | The client checks authorization, policy, signed results, port state after REFRESH and execution following a failed command. [Switches](../../crates/vesta-testkit/tools/sgp23_rpm.py) · [Multiple commands](../../crates/vesta-testkit/tools/sgp23_rpm_multi.py) · [Enterprise](../../crates/vesta-testkit/tools/sgp23_rpm_enterprise.py) · [CAT-busy](../../crates/vesta-testkit/tools/sgp23_rpm_busy.py) |

`PASS` and `FAIL` describe one sequence in one mode. `ERROR` records a system or subprocess error. For `NOT_RUN`, consult the Table 6 condition and runner configuration. Failures and errors yield a nonzero exit status. Add `--require-mandatory` to also reject a run with an untested executable mandatory sequence. These measurements cover direct USB/IP. See [Linux interoperability](interoperability.md) for independent PC/SC runs.
