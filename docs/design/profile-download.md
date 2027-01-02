# Profile download and activation

The Local Profile Assistant (LPA) connects to the SM-DP+ over ES9+ and delivers protected ES8+ messages to the card over ES10. Installation adds a profile to the directory. Activation is a separate operation. See the [Linux walkthrough](../download.md) for a complete example.

## Follow a download

| Stage | Exchange | What to check |
| --- | --- | --- |
| Identify | Select ISD-R, read the EID and call GetProfilesInfo | The EID matches the signing certificate. Record the current profile list. |
| Authenticate | GetEUICCChallenge, GetEUICCInfo1, InitiateAuthentication, AuthenticateServer and AuthenticateClient | Both peers validate the signed session data. The server returns order metadata. |
| Prepare | PrepareDownload and GetBoundProfilePackage | After consent and any required confirmation code, the server returns a bound profile package (BPP) for this card. |
| Install | LoadBoundProfilePackage via STORE DATA | Check the signed installation result and the new directory entry. An APDU success status alone does not establish installation success. |
| Deliver | Retrieve the receipt and call HandleNotification | Remove the notification by sequence number after the server acknowledges it. |
| Enable | EnableProfile and any required REFRESH exchange | Check the enabled port, select the application and read EF.ICCID. Repeat after reopening the card. |

The card processes the BPP in order through InitialiseSecureChannel, ConfigureISDP, StoreMetadata, optional ReplaceSessionKeys and LoadProfileElements. A failed installation leaves no partial directory entry. See the [delivery handler](../../crates/vesta-host/src/rsp/delivery.rs) and [installer](../../crates/vesta-host/src/rsp/installation.rs).

## Capability negotiation and installation policy

The [RSP edition](rsp-editions.md) determines the protocol messages. Both editions report base profile package version 2.3.1 and additional version 3.3.1. Both enable Java Card by default. When `javacard(14)` is set, [EUICCInfo2](../../crates/vesta-card/src/es10/info.rs) includes ETSI TS 102 241 version 17.0.0. The signed AuthenticateServer response uses the same encoding. See [Java Card support](java-card.md) and [Annex K installation coverage](tca-annex-k.md).

### Server and terminal capabilities

In v3, EUICCInfo1 and EUICCInfo2 advertise the same RSP capabilities. Support for a protocol does not authorize a server. The [configured credentials and trust policy](../configuration.md#download-identities) determine which peers can authenticate. Push registration requires a configured SM-DS or trust in presented chains under configured roots.

The card signs the supplied `ctxParams1` but takes installation permissions from the first octet of TERMINAL CAPABILITY tag `83` on the command port. Tag `84` can coexist with it and grants no LPA permissions. See the [terminal capability tests](../../crates/vesta-card/tests/transport.rs).

| Missing bit | Result |
| --- | --- |
| `0x20` | Enterprise Rules trigger `enterpriseRulesNotAllowed`. Other enterprise policy checks also apply. |
| `0x80` | An LPA Proxy configuration triggers `lprNotSupported`. |

### Profile compatibility

- **Proprietary BF76 metadata.** [`Bf76Metadata::parse`](../../crates/vesta-card/src/metadata.rs) accepts [Android carrier privilege records](https://source.android.com/docs/core/connect/esim-overview) or the issuer-specific tags `80`, `81` and `82` in order, with lengths of 1, 1 and 3 bytes. The issuer fields grant no permissions. [StoreMetadata](../../crates/vesta-rsp/src/download/metadata.rs) and [recovery](../../crates/vesta-host/src/storage/profiles.rs) use the same parser. [GetProfilesInfo](../../crates/vesta-card/src/es10/list.rs) returns the original bytes only when a local LPA requests BF76.
- **Encoding errors.** The [profile interpreter](../../crates/vesta-profile/README.md) reports the profile element and offset. A correctly framed but unknown trailing component returns status 6 (`invalid-parameter`). Malformed or truncated extensions return status 5 (`invalid-request-format`). See [element diagnostics](../../crates/vesta-profile/tests/pe_identity.rs).
- **Legacy SAIP v2 files.** Generic File Management accepts two-byte `efFileSize` values with a leading zero. An explicit EF.ARR record-zero reference resolves to no rule, denying operations that depend on it. SAIP v3 rejects both encodings. See [TS.48 tests](../../crates/vesta-profile/tests/ts48.rs).
- **SCP11 and S16.** Vesta accepts the header services `scp11ac`, `scp11c-authorization-mechanism` and `s16mode`. Under [GlobalPlatform Amendment F v1.3](../references/supporting/sgp22-normative-references.md), BF20 controls SCP11c. SCP11c rejects PUT KEY. The later SCP11a BF20 option and ELF upgrade are outside this implementation. See [registry tests](../../crates/vesta-card/src/security_domain/registry_tests.rs).
- **Enhanced AKA.** EF.eAKA selects enhanced resynchronisation per USIM. For Milenage, Vesta follows MSB-first numbering in [TS 35.249 §§5.1.2 and 8.2.2](https://www.etsi.org/deliver/etsi_ts/135200_135299/135249/19.01.00_60/ts_135249v190100p.pdf). This differs from the printed §11.1 vectors, which toggle the two low bits. The [regression tests](../../crates/vesta-aka/src/algorithm.rs) preserve the distinction.

## Download limits and recovery

The [interpreter](../../crates/vesta-profile/src/stream.rs) accepts up to 8 MiB per unprotected profile package (UPP). StoreMetadata has a separate 8 MiB limit. A package also has to fit the available card capacity. Above 64 KiB, [staging](../../crates/vesta-host/src/rsp/stage.rs) uses a temporary file containing plaintext. Use a private temporary filesystem.

After an interruption, check the [committed card state](architecture.md#transactions-and-recovery) before retrying. Reset discards command fragments and authentication sessions. Installed profiles and pending receipts survive. If only receipt delivery failed, retry the queued notification. To investigate installer failures with plaintext inputs, use [offline replay](../development/testing.md#replay-local-profiles-offline).
