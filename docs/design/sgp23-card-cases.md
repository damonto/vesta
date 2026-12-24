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
| 4.2.3 | 1 | InitialiseSecureChannel | [download.rs](../../crates/vesta-host/src/download.rs) |
| 4.2.4 | 1 | ConfigureISDP | [download.rs](../../crates/vesta-host/src/download.rs) |
| 4.2.5 | 1–3 | StoreMetadata | [download.rs](../../crates/vesta-host/src/download.rs) |
| 4.2.6 | 1 | ReplaceSessionKeys | [download.rs](../../crates/vesta-host/src/download.rs) |
| 4.2.7 | 1 | LoadProfileElements | [rsp.rs](../../crates/vesta-host/src/rsp.rs) |
| 4.2.8 | 1 | GetEuiccConfiguredData | [addresses.rs](../../crates/vesta-card/src/addresses.rs) |
| 4.2.9 | 1 | SetDefaultDpAddress | [addresses.rs](../../crates/vesta-card/src/addresses.rs) |
| 4.2.10 | 1–4 | PrepareDownload | [rsp.rs](../../crates/vesta-host/src/rsp.rs) |
| 4.2.11 | 1–4 | LoadBoundProfilePackage | [rsp.rs](../../crates/vesta-host/src/rsp.rs) |
| 4.2.12 | 1 | GetEUICCChallenge | [rsp.rs](../../crates/vesta-host/src/rsp.rs) |
| 4.2.13 | 1, 2, 3, 4, 8, 9 | GetEUICCInfo | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.14 | 1–2 | ListNotification | [rsp.rs](../../crates/vesta-host/src/rsp.rs) |
| 4.2.15 | 1 | RetrieveNotificationsList | [rsp.rs](../../crates/vesta-host/src/rsp.rs) |
| 4.2.16 | 1 | RemoveNotificationFromList | [rsp.rs](../../crates/vesta-host/src/rsp.rs) |
| 4.2.18 | 1, 2, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14 | AuthenticateServer | [rsp.rs](../../crates/vesta-host/src/rsp.rs) |
| 4.2.19 | 1–4 | CancelSession | [rsp.rs](../../crates/vesta-host/src/rsp.rs) |
| 4.2.20 | 1–8 | GetProfilesInfo | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.21 | 1–13 | EnableProfile | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.22 | 1–10 | DisableProfile | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.23 | 1–4 | DeleteProfile | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.24 | 1–8 | eUICCMemoryReset | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.25 | 1 | GetEID | [card implementation](../../crates/vesta-card/src/es10.rs) · [single-port sequences #01 and #02](../../crates/vesta-host/src/restart_tests/sgp23_apdu.rs) |
| 4.2.26 | 1 | SetNickname | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 4.2.27 | 1 | GetRAT | [policy.rs](../../crates/vesta-card/src/policy.rs) |
| 4.2.28 | 1–10 | LoadRPMPackage | [rsp/rpm.rs](../../crates/vesta-host/src/rsp/rpm.rs) |
| 5.2.1 | 1–2 | download retry | [rsp.rs](../../crates/vesta-host/src/rsp.rs) |
| 5.2.2 | 1 | disallowed PPR | [policy.rs](../../crates/vesta-card/src/policy.rs) |
| 5.2.3 | 1 | RAT and profile queries | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 5.2.4 | 1 | factory files | [factory_files.rs](../../crates/vesta-card/src/factory_files.rs) |
| 5.2.5 | 1 | Profile and component deletion. All four port modes checked free nonvolatile space before installation, after installation and after deletion. | [host storage accounting](../../crates/vesta-host/src/host.rs) · [test client](../../crates/vesta-testkit/tools/check-profile-release.py) |
| 5.2.6 | 1 | SEP, MEP-A1 and MEP-B installation and switching with two SM-DP+ identities over USB/IP CCID. Checks cover signatures, notification sequence numbers and active ICCIDs. | [test client](../../crates/vesta-testkit/tools/check-switch-notifications.py) |
| 5.2.7 | 1 | Profile disabling and application management | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 5.2.8 | 1 | lifecycle notifications | [card notifications](../../crates/vesta-host/src/rsp.rs) · [notification checks](../../crates/vesta-testkit/tools/check-list-notification.py) |

## Interpretation and coverage

C351 in Table 6 uses `NOT_O_E_MEP`, which the checker reads as `NOT O_E_MEP`. Section 4.2.13.2.3 is mandatory in Table 5 but VOID in the procedure. The FRP cases cite C003, which Table 6 omits. These entries need clarification. SGP.22 v3.1 §5.7.12 deprecates LoadCRL, and Annex M clears its capability bit.

The address suite checks six queries and updates. GetEID tests compare the 16-byte EID and the response to unsupported tag 6B. Lifecycle tests reopen the card after installation, switching and deletion. [Address tests](../../crates/vesta-card/tests/sgp23_addresses.rs) · [GetEID tests](../../crates/vesta-host/src/restart_tests/sgp23_apdu.rs) · [Profile queries](../../crates/vesta-testkit/tools/check-profiles-info.py) · [deletion checks](../../crates/vesta-testkit/tools/check-delete-profile.py)

## Sequence reports

The [sequence index](sgp23-sequences.tsv) records the last numbered sequence in each case from [SGP.23-1 v3.1.3 §§4.2 and 5.2](../references/gsma/SGP.23-1-v3.1.3.pdf#page=37). Numbering starts at 1. Of the 672 numbered sequences, 16 are VOID and 3 are reserved for future study (FFS). Six whole cases have no numbered sequences. Their rows use the clause alone and retain the Table 5 condition even when the procedure is VOID or FFS.

All four modes used the same Linux `vesta` binary built with Cargo's dev profile (SHA-256 `3ac5aae58a4be45877a3f1cd43b363f3d0171642b83c3d18d69e6d6ba095b793`). The client connected directly to the loopback USB/IP reader exported by `vesta serve`. Each of the 2,712 rows records one sequence or whole case in one mode. Each mode ran its standalone sequences against fresh databases and its download batches on both NIST and Brainpool curves. [Sequence results](sgp23-usbip-results.tsv) · [Runner](../../crates/vesta-testkit/tools/check-sgp23-sequences.py)

| Mode | M passed | Conditional passed | Conditional failed | Conditional not run | N/A | VOID | FFS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SEP | 228 | 204 | 4 | 25 | 192 | 21 | 4 |
| MEP-A1 | 196 | 156 | 3 | 21 | 277 | 21 | 4 |
| MEP-A2 | 179 | 152 | 3 | 10 | 309 | 21 | 4 |
| MEP-B | 188 | 165 | 2 | 19 | 279 | 21 | 4 |
| **Total** | **791** | **677** | **12** | **75** | **1,057** | **84** | **16** |

The 12 failed combinations span five sequences. The runner retains the SGP.23 expected results for each.

| Sequence | Modes | Expected and observed result |
| --- | --- | --- |
| §4.2.28.2.4 #08 | SEP | The ICCID matches, but both requested fields are absent. The harness interprets the Annex C argument `{}` as an empty list. Vesta returns one empty ProfileInfo (`E3 00`), consistent with omitting absent fields under SGP.22 §5.7.15. The Annex C notation needs clarification. |
| §4.2.28.2.4 #12 | SEP | During a pending REFRESH the test requests only the ICCID and expects a signed `profileChangeOngoing` result with `91xx`. Vesta rejects the APDU with `6985`. SGP.22 §5.7.2 permits rejecting other ES10 commands during REFRESH, and §5.7.15 describes a query for Profile state. |
| §4.2.28.2.7 #07 | All four | The package expects the second Profile’s Enable command to return `commandError` (7). SEP reports `noEsimPortAvailable` (10). The MEP setups have an available port and return a proactive status. Compare SGP.22 §§3.7.3.1 and 5.7.16 and SGP.23 §4.2.28.2.1 #05. |
| §4.2.28.2.9 #02 | All four | With the reference enterprise Profile already enabled, the test expects `commandError` (7) and `91xx` for Enable. SEP returns code 10 with `9000`. The MEP modes return success on a free port. |
| §4.2.28.2.10 #01 | MEP-A1, MEP-A2 | The SMS receipt is pending on the Profile port. The dedicated ISD-R port receives the RPM request and returns Enable success (0). The sequence expects a busy result (5) and FETCH of the SMS receipt. SEP and MEP-B pass this sequence. |

All 791 executable mandatory rows passed. The MEP-A2 reader initially failed to bind its loopback port for §4.2.20.2.1 #06. Repeating that sequence with the same binary and a fresh database passed. The TSV includes the retry. The 75 conditional rows recorded as `NOT_RUN` require other option settings under Table 6. Of these, 55 require a CAT-busy option to be clear, 12 require one-time key reuse, four require an embedded LPA and four require a non-enterprise eUICC. All executable C309 and C317 rows passed. The report gives VOID and FFS precedence over Table 5. The run used [generated PNGs](../../crates/vesta-testkit/tools/sgp23_fixtures.py) and the [sample JPEG](../../crates/vesta-testkit/fixtures/rsp/metadata.jpg). Use `--icons DIR` to supply the Annex H files.

### Run the sequences over USB/IP

Run these commands from the workspace root with Python 3.11 or newer and assertions enabled. Generate a plan without connecting a reader or installing pySim. The report path must be new.

```sh
work=$(mktemp -d)
python3 crates/vesta-testkit/tools/test_sgp23_sequences.py
python3 crates/vesta-testkit/tools/check-sgp23-sequences.py --report "$work/plan.tsv"
```

To execute the [automated subset](../../crates/vesta-testkit/tools/sgp23_sequences.py), use Linux with pySim including RSP v3 support, its osmo-smdpp dependencies, cryptography and pyscard installed. The recorded run used pySim revision `aa5048dd4e9370f1524099bf750d372ac9b601b5`. Prepare the [public fixtures](../../README.md#run-all-tests-with-public-fixtures) in an isolated directory. The client connects directly to the loopback USB/IP CCID reader, so it needs local sockets and no kernel USB/IP attachment. The runner records the binary SHA-256 in the TSV and rejects a changed digest at the end.

```sh
work=$(mktemp -d)
cargo build --locked -p vesta-host
python3 crates/vesta-testkit/tools/prepare-lab.py "$work/lab"
python3 crates/vesta-testkit/tools/check-sgp23-sequences.py \
    --lab "$work/lab" --vesta target/debug/vesta --report "$work/run.tsv" --require-mandatory
```

Use `--mode SEP MEP-A1` to limit the run. The default includes all four modes. Each standalone sequence starts with a fresh card. The [download tests](../../crates/vesta-testkit/tools/check-cancel-session.py) share one card per mode and curve. They cover secure channel initialization, metadata, session keys, Profile elements, cancellation and signed receipts. The PrepareDownload retry in §5.2.1.2.2 uses two authenticated transactions with distinct confirmation codes and checks that the second response carries a fresh one-time public key. A sequence that passes on both curves counts once and has `NIST,BRP` in `download_curves`. A failed batch contributes no results for its curve and makes the command exit nonzero. Check the log for batch failures even if another curve passed the same sequence.

### Coverage and interpretation

The suite covers addresses, challenge, EID, EUICCInfo before and after authentication, SM-DP+ chain variants O/A/B/C, SM-DS O, empty-card queries and resets, the SEP default RAT, memory release and switching notifications where applicable. For §§4.2.18.2.13–14 the eUICC uses Variant O throughout. The other authentication sequences use matching card and server variants. In §§4.2.18.2.10–12, each mode checks eight error responses per certificate variant (A, B and C) using the SGP.26 fixtures and the matching trusted CI. The enterprise procedures cover the four ES6 metadata updates on every mode, including transfer of the reference rule. StoreMetadata runs all applicable enterprise downloads on both NIST and Brainpool, reserving the PPR1 setup for SEP.

The [port tests](../../crates/vesta-testkit/tools/sgp23_ports.py) check ATR and ISD-R selection, profile listings during pending REFRESH, port allocation and attempts to enable a Profile already active on another port. They read EF.ICCID on the Profile ports to verify the result. During CAT-busy tests they queue SMS receipts on the affected ports and check each FETCH and TERMINAL RESPONSE after the switch is rejected. Separate tests cover [single-port switching and policy](../../crates/vesta-testkit/tools/sgp23_sep.py), [metadata updates](../../crates/vesta-testkit/tools/sgp23_update.py), [memory resets](../../crates/vesta-testkit/tools/sgp23_reset.py) and [application access after disabling a Profile](../../crates/vesta-testkit/tools/sgp23_app_mgmt.py).

The [notification checks](../../crates/vesta-testkit/tools/check-list-notification.py) cover all 43 local sequences in §§4.2.14.2.1, 4.2.15.2.1 and 4.2.16.2.1 across all four modes. Retrieval checks compare filtered results with verified signed envelopes and the original download receipts. The dual-recipient test in §5.2.8.2.1 reopens the card after each change and verifies both signed notifications before acknowledging them. The [RPM notification cases](../../crates/vesta-testkit/tools/sgp23_rpm_notifications.py) check all eight mode/sequence combinations in §4.2.14.2.2, including remote-enable and RPR notifications addressed to different servers.

The [remote Profile management tests](../../crates/vesta-testkit/tools/sgp23_rpm.py) cover enable, disable and delete in §§4.2.28.2.1–3. The 79 sequence and mode combinations include manager and CI authorization, policy checks, transaction and signature errors, and requests outside an authenticated session. After a successful switch, the tests complete REFRESH, reinitialize the ports and check EF.ICCID on the target port.

A further 55 RPM combinations cover [metadata updates](../../crates/vesta-testkit/tools/sgp23_rpm_metadata.py), [ContactPCMP](../../crates/vesta-testkit/tools/sgp23_rpm_contact.py) and [multiple commands in one package](../../crates/vesta-testkit/tools/sgp23_rpm_multi.py) in §§4.2.28.2.5–7. The tests compare signed command results with an independent ES10c Profile listing. The multiple-command cases check that `continueOnFailure` determines whether the card executes the commands following an error.

The [signed Profile queries](../../crates/vesta-testkit/tools/sgp23_rpm_list.py) exercise 14 SEP cases with ICCID and owner-OID filters, tagged metadata, manager authorization and CI restrictions. The [enterprise cases](../../crates/vesta-testkit/tools/sgp23_rpm_enterprise.py) cover 48 combinations. Setup installs a non-reference Profile and sets the reference bit through an authorized signed update. In #05 MEP-A2 keeps both Profiles enabled on separate ports while the reference rule transfers. The [CAT-busy cases](../../crates/vesta-testkit/tools/sgp23_rpm_busy.py) queue an SMS proof of receipt during an authenticated session and verify the signed rejection, FETCH, TERMINAL RESPONSE and final directory on SEP and MEP-B.

The runner also executes all sequences in §4.2.20.2.1 (GetProfilesInfo), §4.2.23 (DeleteProfile) and §4.2.26 (SetNickname) for the applicable modes. It installs signed operational packages on each populated card. The listing checks select individual tag sets and search criteria. Deletion covers unknown identifiers, enabled profiles and PPR2, with Case 3 status words on SEP and Case 4 responses on all modes. Deletion and nickname checks reopen the database to verify persistence.

Review both the applicability and result columns. `PASS` and `FAIL` describe the selected sequence and mode only. `ERROR` indicates a system or subprocess error. `NOT_RUN` includes sequences tested separately by other tools. A C-number still requires the corresponding Table 6 option decision. The command exits nonzero for failures and errors. The example uses `--require-mandatory` to also fail if any executable M sequence remains untested. This report does not establish full SGP.23 conformance or PC/SC interoperability.
