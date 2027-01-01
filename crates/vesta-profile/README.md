# vesta-profile

`vesta_profile::install` takes the DER bytes of an unprotected SAIP Profile Package and returns an in-memory `InstalledProfile`. The crate builds the file tree, personalizes applications and links supported Java Card CAPs. It uses `core` and `alloc`. During an RSP download the host checks the installed EF.ICCID against the SM-DP+ metadata, applies ES8+.StoreMetadata policy and persists the profile. [SAIP interpreter](src/saip.rs) · [Download procedure](../../docs/design/profile-download.md)

For a staged package, use [interpret_stream](src/stream.rs) with a bounded Profile Element buffer. Recover with `relink_profile_stream` and apply saved file and VM state before serving commands. [Linux recovery](../vesta-host/src/storage/profiles.rs)

`InstalledFile::descriptor` stores the EF descriptor inline. Read it as a slice with `as_slice()`. A basic descriptor contains two bytes and a record descriptor contains four. The [file initializer](src/tree/definition.rs) resolves `FileDescriptor::Inherited` against the target before publishing a linked EF. The current record count is computed by SELECT.

Follow [file placement](src/tree/placement.rs) for directory and template handling. For Java Card applications, start with [instance registration](src/application/installation.rs). Both installation and recovery [link the load files and allocate applet state](src/application/installation/link.rs). Only the [live installer](src/application/installation/installer.rs) runs constructors and personalization callbacks. [CAP linking](src/cap/link.rs) · [VM entry points](src/jcvm/entrypoints.rs)

## Package acceptance

A package needs a valid header, unique Profile Element identifiers and exactly one End element in the final position. The installer checks the services, file templates and applet libraries that the package requires. SAIP 2.x and 3.x encode the minor version as a UInt8. To decide whether a specific package will install, check its required elements and templates alongside the version. [Annex K installation results](../../docs/design/tca-annex-k.md)

| Input | Installer behavior |
| --- | --- |
| Unknown Profile Element | Reject a mandated element. Check the bounds of an optional element before skipping it. |
| Unsupported file template | Abort on MF, DF.CD, DF.TELECOM or base IoT. Report a warning for other unsupported optional templates. |
| File templates and Generic File Management | Create and personalize DFs and EFs. Each linked file has its own FID, SFI and access rules and shares its target's contents. |
| Security domains, RAM and RFM | Validate TARs and access domains. An RFM instance with no explicit TAR uses bytes 13–15 of its AID. CAT-TP limits belong to the MNO-SD. |
| PINs and network credentials | Create profile- and application-specific records. Runtime coverage varies by service, including USIM MBMS. [SIM application coverage](../../docs/design/sim-coverage.md) |
| PE-Application | Personalize the built-in ARA-M or install a supported compact CAP under the supplied instance AID. [Access rules](../../docs/design/ara-m.md) · [Java Card runtime](../../docs/design/java-card.md) |

## Edition-dependent file defaults

An instance FCP can override template defaults. The following differences affect what a terminal reads after installation. [Templates](src/templates.rs) · [File tests](tests/ts48.rs) · [Cold reopen tests](../vesta-host/src/restart_tests/profile_templates.rs)

| Template | Effect |
| --- | --- |
| CSIM and optional CSIM | SAIP 2.x accepts both editions. Edition 2 changes the default EF.ARR records for EF.SP and EF.MAXPUZL. |
| DF.5GS | Edition 2 creates 57-byte NAS security context records. Edition 3 uses 62 bytes and defaults to two records. Edition 4 retains this layout and changes the EF.Routing_Indicator default to `F0FF0000`. |
| Optional USIM, DF.SNPN and DF.5G_ProSe | Optional USIM edition 3 uses eight-byte EF.OPL records and can create a one-byte EF.eAKA. SAIP 3.x supports the SNPN and 5G ProSe directories under USIM. |
| IoT Minimal Profile | PE-IoT supplies MF and USIM defaults. The header initializes EF.ICCID. RID and PIX form the USIM AID in EF.DIR. PE-OPT-IoT creates optional USIM, 5GS and SAIP files. |

## Recovery

On reopen, the host relinks the original package and restores the saved file layout. It replays the committed GlobalPlatform journal, restores VM snapshots and applies saved file contents. Relinking skips applet installers so that secrets and objects created at install time survive a restart. SGP.22 §3.4.3 reserves MF/EF.ENV-CLASSES (`2F07`) for the eUICC. Installation ignores package edits to this file and recovery rejects stored overrides. The same FID under another directory follows ordinary personalization rules. [Recovery implementation](src/recovery.rs) · [Factory file tests](../vesta-host/src/restart_tests/factory_config.rs)

## Test the installer

Install Info-ZIP `unzip` so the tests can read the four archived TS.48 v2 packages. Run from the workspace root.

```sh
cargo test --locked -p vesta-profile
```

For individual acceptance and rejection cases, see the [TCA response tests](tests/tca_responses.rs) and their [fixtures](../vesta-testkit/fixtures/tca).
