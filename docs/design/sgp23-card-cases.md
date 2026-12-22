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

The address suite checks six queries and updates. GetEID tests compare the 16-byte EID and the response to unsupported tag 6B. Lifecycle tests reopen the card after installation, switching and deletion. A full independent, sequence-by-sequence result on a single build remains outstanding. [Address tests](../../crates/vesta-card/tests/sgp23_addresses.rs) · [GetEID tests](../../crates/vesta-host/src/restart_tests/sgp23_apdu.rs) · [Profile queries](../../crates/vesta-testkit/tools/check-profiles-info.py) · [deletion checks](../../crates/vesta-testkit/tools/check-delete-profile.py)
