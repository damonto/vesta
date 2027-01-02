# vesta-profile

`vesta-profile` builds an in-memory `InstalledProfile` from an unprotected SAIP Profile Package (UPP). It creates the file tree, personalizes applications and links Java Card CAPs using `core` and `alloc`. During an [RSP download](../../docs/design/profile-download.md), the host checks EF.ICCID against the SM-DP+ metadata, applies policy and persists the result.

## Choose an entry point

| Input | API |
| --- | --- |
| DER bytes in memory | [`vesta_profile::install`](src/saip.rs) uses the default applet session. Use `interpret_with_session` to supply a specific installation context. |
| Authenticated package in staging storage | [`interpret_stream`](src/stream.rs) buffers one encoded Profile Element at a time. Keep the source stable and set `ProfileSource::element_limit` to your buffer budget. Discard the staged package on failure. |
| Committed package after a restart | [`relink_profile`](src/recovery.rs) or `relink_profile_stream` reconstructs the package without rerunning applet installers. Follow the [recovery steps](#recovery) before serving commands. |

## Package acceptance

The [interpreter](src/saip.rs) requires a valid header and a single final End element. It checks required services, templates and libraries. Senders should assign unique element identifiers. Vesta uses the original identifiers for diagnostics and the elements' positions for ownership. Repeating an identifier alone does not cause rejection. Conflicting files, applications or domains still fail installation. See the [Annex K cases](../../docs/design/tca-annex-k.md#reproduce-the-installation-checks).

| Input | Installer behavior |
| --- | --- |
| Unknown element | Reject a mandated element. Validate the bounds of an optional element before skipping it. |
| Unsupported template | Reject MF, DF.CD, DF.TELECOM or base IoT. Report a warning for other unsupported optional templates. |
| [File templates and Generic File Management](src/tree/placement.rs) | Create and personalize DFs and EFs. A linked file shares its target's contents and retains its own FID, SFI and access rules. |
| Security domains, RAM and RFM | Validate TARs and access domains. An RFM instance without an explicit TAR uses bytes 13–15 of its AID. |
| PINs and network credentials | Create records scoped to the profile or application. See [SIM application coverage](../../docs/design/sim-coverage.md) for runtime support. |
| [PE-Application](src/application/installation.rs) | Personalize native [ARA-M](../../docs/design/ara-m.md) or install a supported [Java Card CAP](../../docs/design/java-card.md) under the supplied instance AID. |

## Edition-dependent file defaults

File control parameters in the package can override these [template defaults](src/templates.rs).

| Template | Effect |
| --- | --- |
| CSIM and optional CSIM | SAIP 2.x accepts both editions. Edition 2 changes the default EF.ARR records for EF.SP and EF.MAXPUZL. |
| DF.5GS | Edition 2 creates 57-byte NAS security context records. Edition 3 uses 62 bytes and defaults to two records. Edition 4 also sets the EF.Routing_Indicator default to `F0FF0000`. |
| Optional USIM, DF.SNPN and DF.5G_ProSe | Optional USIM edition 3 uses eight-byte EF.OPL records and can create a one-byte EF.eAKA. SAIP 3.x supports the SNPN and 5G ProSe directories under USIM. |
| IoT Minimal | PE-IoT supplies MF and USIM defaults. The header initializes EF.ICCID. RID and PIX form the USIM AID in EF.DIR. PE-OPT-IoT creates optional USIM, 5GS and SAIP files. |

## Recovery

Relink the original UPP, restore the saved file layout and pass the committed GlobalPlatform journal and complete VM snapshots to [`InstalledProfile::restore_applet_state`](src/recovery.rs). This preserves objects and secrets created during installation. See [host recovery](../vesta-host/src/storage/profiles.rs) for the persistent implementation.

SGP.22 §3.4.3 reserves MF/EF.ENV-CLASSES (`2F07`) for the eUICC. Installation ignores package edits to this file and recovery rejects stored overrides. The same FID under another directory follows ordinary personalization rules.

## Test the installer

Install Info-ZIP `unzip` for the archived TS.48 packages. From the workspace root, run `cargo test --locked -p vesta-profile`. See the [TS.48 file tests](tests/ts48.rs), [TCA response tests](tests/tca_responses.rs) and [host restart tests](../vesta-host/src/restart_tests/profile_templates.rs) for expected results.
