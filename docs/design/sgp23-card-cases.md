# SGP.23-1 card test index

Use the [case index](#card-interfaces-and-procedures) to find the implementation of each of the 118 card cases in SGP.23-1 v3.1.3 Table 5. The [sequence runner](../../crates/vesta-testkit/tools/check-sgp23-sequences.py) checks a specific binary over USB/IP. For Profile Package tests, see [TCA Annex K](tca-annex-k.md).

## Run the sequences over USB/IP

Run from the repository root with Python 3.11 or later and assertions enabled. Use a new report path for each invocation. These checks validate the case index and create a plan without pySim or a reader.

```sh
work=$(mktemp -d)
python3 crates/vesta-testkit/tools/check-sgp23-applicability.py
python3 crates/vesta-testkit/tools/test_sgp23_sequences.py
python3 crates/vesta-testkit/tools/check-sgp23-sequences.py --report "$work/plan.tsv"
```

To execute the [automated cases](../../crates/vesta-testkit/tools/sgp23_sequences.py), use Linux with Cargo, the [public fixture prerequisites](../development/testing.md#run-all-tests-with-public-fixtures), pySim with RSP v3 support and its osmo-smdpp dependencies, `cryptography` and `pyscard`. The client connects directly to the loopback USB/IP reader. No kernel attachment is required.

```sh
work=$(mktemp -d)
cargo build --locked -p vesta-cli --no-default-features --features rsp-v3 --target-dir target/rsp-v3
python3 crates/vesta-testkit/tools/prepare-lab.py "$work/lab"
python3 crates/vesta-testkit/tools/check-sgp23-sequences.py \
    --options crates/vesta-testkit/tools/conformance/sgp23-vesta-v3.json \
    --lab "$work/lab" --vesta target/rsp-v3/debug/vesta --report "$work/run.tsv" --require-mandatory
```

The default runs SEP, MEP-A1, MEP-A2 and MEP-B. To narrow the run, add `--mode SEP MEP-A1`. Use `--icons DIR` for Annex H image files in place of the [default fixtures](../../crates/vesta-testkit/tools/sgp23_fixtures.py).

With all four modes and the supplied options, expect zero pending mandatory sequences, zero unresolved executable conditions and all 12 [SGP.22 precedence checks](#sgp22-precedence) to pass. Require a zero exit status as well. Each standalone sequence starts with a fresh card. [Download batches](../../crates/vesta-testkit/tools/check-cancel-session.py) share a card per mode and curve. A failed batch contributes no results for its curve and fails the command even if another curve passed the same sequence.

## Sequence reports

Use the binary SHA-256, port mode and sequence to compare reports. The [sequence index](sgp23-sequences.tsv) lists 672 numbered sequences and six whole cases without numbered sequences. Across four modes this gives 2,712 report rows. The runner verifies that the executable stays unchanged during execution.

| TSV field | Interpretation |
| --- | --- |
| `applicability` | The [port matrix](sgp23-port-applicability.tsv) marks mandatory rows `M`, excluded rows `N/A` and conditional rows with a Table 6 code. |
| `result` | `PASS` or `FAIL` records a check. `ERROR` indicates a system or subprocess error. `NOT_RUN` means no check ran. `VOID` and `FFS` (for future study) take precedence over Table 5. |
| `download_curves` | `NIST,BRP` means both NIST and Brainpool batches passed. Each sequence counts once per mode. |
| `effective_applicability`, `effective_result` | With `--options`, these columns resolve conditions for the declared configuration. |
| `sgp22_clauses` | Governing SGP.22 clauses for the selected assertion. An empty cell uses SGP.23. Strict mode omits this column. |

The [archived strict run](sgp23-usbip-results.tsv) passed all 791 executable mandatory rows and 677 conditional rows. Twelve conditional rows failed across the five RPM sequences below. Another 75 conditional rows did not run. These results describe one Linux binary and the direct USB/IP connection. See [reader interoperability](interoperability.md) for PC/SC coverage.

### SGP.22 precedence

Where [SGP.23-1 v3.1.3 §4.2.28](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.23-1-eUICC-v3.1.3.pdf#page=521) conflicts with [SGP.22 v3.1](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf#page=345), the default runner and release suite apply the SGP.22 technical requirement. The [RPM client](../../crates/vesta-testkit/tools/sgp22_rpm.py) selects the check by sequence and mode before sending commands. Missing checks, failed assertions and invalid signatures fail the run.

| Sequence and modes | Strict SGP.23 expectation | Default SGP.22 check |
| --- | --- | --- |
| 4.2.28.2.4/08 · SEP | The client reads Annex C `{}` as an empty list. | §5.7.15 keeps one empty ProfileInfo (`E3 00`) for a matching ICCID when both requested fields are absent. An unknown ICCID returns no records. |
| 4.2.28.2.4/12 · SEP | An ICCID query during REFRESH returns signed `profileChangeOngoing` and `91xx`. | §§5.7.2 and 5.7.15 permit rejection with `6985`. If accepted, the response depends on whether the query requests profile state. |
| 4.2.28.2.7/07 · All | Enabling a second profile returns `commandError` (7). | §§2.10, 3.7.3.1, 5.7.15 and 5.7.16 check port availability and command order. SEP returns `noEsimPortAvailable` (10). MEP uses the free port. Processing stops after ContactPCMP. |
| 4.2.28.2.9/02 · All | Enable returns `commandError` (7) and `91xx` with the reference profile enabled. | §§3.7.3.1 and 5.7.16 keep the reference profile enabled. SEP returns 10. MEP enables the second profile on a free port. |
| 4.2.28.2.10/01 · MEP-A1 and MEP-A2 | A pending SMS receipt returns busy (5) and triggers FETCH. | §§3.7.3.1 and 5.7.16 allow Enable on port 2 via port 0 while the receipt stays on port 1. |

For literal SGP.23 comparison, rerun with `--strict-sgp23` and a different `--report` path. A default pass establishes the project's SGP.22 interpretation for these fixtures. It does not establish strict SGP.23 conformance or certification.

### Evaluate the Vesta lab options

The [v3 options](../../crates/vesta-testkit/tools/conformance/sgp23-vesta-v3.json) describe the public fixtures across configurations. They cover CAT-busy behavior, fresh keys on retry, a device LPA and enterprise support. The resulting plan contains **1,480 mandatory**, 1,132 inapplicable, 84 VOID and 16 FFS rows. The 75 unrun conditional rows excluded by this declaration receive no pass credit.

`--options` changes how the runner interprets results. It leaves the binary configuration and assigned checks unchanged. Only an unrun row can change from `NOT_RUN` to `N/A`. Failures, errors and unresolved executable conditions fail the run. Add `--require-mandatory` to fail on any pending mandatory sequence.

The [Table 6 evaluator](../../crates/vesta-testkit/tools/sgp23_applicability.py) derives MEP options from the selected mode. It reads C304's `O_E_CAT_BUSY` as `O_E_CATBUSY` and C351's `NOT_O_E_MEP` as `NOT O_E_MEP`. Table 6 omits C003. The procedure marks §4.2.13.2.3 VOID despite its mandatory Table 5 entry.

### Reproduce the RPM differences

Use the same v3 binary and lab as the USB/IP run. The [diagnostic client](../../crates/vesta-testkit/tools/check-rpm-controls.py) varies tag lists, port occupancy, reference profile state and pending SMS delivery. It prints results separately from the release report.

```sh
python3 crates/vesta-testkit/tools/check-rpm-controls.py --lab "$work/lab" --vesta target/rsp-v3/debug/vesta
```

## Card interfaces and procedures

Combine each clause and final number with `.2.` to locate the procedure. For example, 4.2.13 and 8 identify §4.2.13.2.8. The [applicability checker](../../crates/vesta-testkit/tools/check-sgp23-applicability.py) compares these 118 cases and all 756 port cells with the [archived edition](../../crates/vesta-testkit/fixtures/standards/SGP.23-1-v3.1.3.md).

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
| 5.2.1 | 1–2 | Download retry | [rsp/delivery.rs](../../crates/vesta-host/src/rsp/delivery.rs) |
| 5.2.2 | 1 | Disallowed PPR | [policy.rs](../../crates/vesta-card/src/policy.rs) |
| 5.2.3 | 1 | RAT and profile queries | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 5.2.4 | 1 | Factory files | [factory_files.rs](../../crates/vesta-card/src/factory_files.rs) |
| 5.2.5 | 1 | Profile deletion and storage recovery | [host storage accounting](../../crates/vesta-host/src/runtime/resources.rs) · [test client](../../crates/vesta-testkit/tools/check-profile-release.py) |
| 5.2.6 | 1 | Profile switching and notifications with two SM-DP+ identities | [test client](../../crates/vesta-testkit/tools/check-switch-notifications.py) |
| 5.2.7 | 1 | Profile disabling and application management | [es10.rs](../../crates/vesta-card/src/es10.rs) |
| 5.2.8 | 1 | Lifecycle notifications | [card notifications](../../crates/vesta-host/src/rsp/notifications.rs) · [notification checks](../../crates/vesta-testkit/tools/check-list-notification.py) |
