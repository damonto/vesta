# Architecture

Vesta exposes the same persistent card through the [Rust SDK](../../crates/vesta-host/README.md) and the [CLI reader adapters](../reader.md). For a download, the Local Profile Assistant (LPA) connects to the SM-DP+ over ES9+ and sends card commands through the reader. The host provides the card's storage, credentials and platform services.

| Component | Responsibility |
| --- | --- |
| `vesta-cli` | Card administration and connections over USB/IP, vpcd or Qualcomm Remote UIM |
| [`vesta-ccid`](../../crates/vesta-ccid/README.md) | USB descriptors, slot activation, protocol negotiation and APDU transport |
| [`vesta-host`](../../crates/vesta-host/README.md) | In-process sessions, factory settings, identities, backend services, redb transactions and recovery |
| [`vesta-card`](card-api.md) | Power, ports, logical channels, APDU dispatch, profile switching and toolkit state |
| [`vesta-profile`](../../crates/vesta-profile/README.md) | Profile installation, files, security domains and Java Card applets |
| `vesta-aka` | Network authentication, sequence numbers and SUCI encoding |
| `vesta-scp` | BSP, SCP03, SCP11 access rules, SCP80 and optional SCP81 |
| [`vesta-rsp`](profile-download.md) | Authentication, download admission and delivery, remote profile management (RPM), device change and notifications |

The card and protocol crates use `core` and `alloc`. See the [contributor guide](../../CONTRIBUTING.md#where-to-make-changes) for source entry points.

The [host runtime](../../crates/vesta-host/src/runtime.rs) supplies monotonic time and entropy through `vesta_profile::CardClock` and `vesta_profile::EntropySource`. The [card signer](../../crates/vesta-host/src/identity/card_signers.rs) uses a PEM key or a PKCS#11 token. [BSP](../../crates/vesta-scp/src/bsp.rs) accepts software or hardware keys through `vesta_scp::bsp::AesKey`.

## Trace an APDU

1. The [CCID reader](../../crates/vesta-ccid/src/lib.rs) validates the slot, activation and protocol before forwarding commands through `ReaderCard`. The SDK and vpcd adapter share its `T0Transport` for T=0 exchanges.
2. The [host reader adapter](../../crates/vesta-host/src/runtime/reader.rs) routes the command to the selected port. The [card dispatcher](../../crates/vesta-card/src/dispatch.rs) checks the logical channel and selected application. The active profile supplies files, network applications and applets.
3. The card calls [`CardBackend`](../../crates/vesta-card/src/backend.rs) for credentials, randomness and persistent services. The host commits related writes before returning response bytes and the two-byte status word.
4. The [response handler](../../crates/vesta-card/src/dispatch/response.rs) can leave data, a final status or a suspended T=0 applet call on the [channel](../../crates/vesta-card/src/dispatch/continuation.rs). GET RESPONSE continues that exchange without repeating the command.

Command execution and response delivery can fail independently. `Session::transmit` handles both in one call. External transports keep a [`PendingResponse`](../../crates/vesta-ccid/src/delivery.rs) until the final write or modem acknowledgement. A failed write abandons delivery and leaves committed state intact. A retransmission can reuse cached bytes without confirming delivery twice.

## eSIM ports and profile assignment

A card has one port by default. RSP v3 also supports multiple enabled profiles (MEP). All ports share the EID, profile directory and notification queue. Each port has its own channels, pending REFRESH, termination state and record of any operational profile displaced by a test profile.

| Mode | Port assignment |
| --- | --- |
| MEP-A1 | Port 0 is reserved for management. The LPA chooses a profile port. |
| MEP-A2 | Port 0 is reserved for management. The card allocates a profile port. |
| MEP-B | Management and profile traffic can share a port. |

[MANAGE LSI](../../crates/vesta-card/src/lsi.rs) selects the logical secure element for subsequent commands. A targeted reset clears one logical element's session. A physical reset affects every port. Two ports may use the same channel number, but only one channel can select ISD-R at a time. Under T=0, send GET RESPONSE immediately on the originating channel and logical interface. An intervening command discards the pending data.

## Transactions and recovery

The [runtime](../../crates/vesta-host/src/runtime/transaction.rs) serializes commands for a card. It clears change markers only after the [storage transaction](../../crates/vesta-host/src/storage.rs) commits. A storage failure rolls back pending writes and requires reopening the card. An applet can return an error such as `6581` and still commit its changes. Use the SDK's host error to distinguish these cases.

| Operation | What survives interruption |
| --- | --- |
| Profile switch | The host commits the port assignment and notifications together. A deferred switch records what the next reset must complete. |
| [Memory reset](../../crates/vesta-host/src/runtime/memory_reset.rs) | The host saves a reset marker before deleting profiles. |
| [RPM](../../crates/vesta-host/src/rsp/rpm.rs) | The host saves an interruption result before executing the package. The final transaction replaces it. |

[Startup recovery](../../crates/vesta-host/src/runtime/recovery.rs) relinks each original package and restores file changes, committed GlobalPlatform operations and VM snapshots without rerunning applet installers. The [database adapter](../../crates/vesta-host/src/storage/database.rs) applies named layout repairs before recovery. Each repair commits its changes and completion marker together. Reopening skips completed repairs, retries interrupted steps and rejects unknown markers.

## Large profile directories

The host accounts for 256 MiB of nonvolatile storage and 64 MiB of simulated card RAM. Actual process memory and database size depend on the installed content. Each unprotected package is limited to 8 MiB. [Download staging](../../crates/vesta-host/src/rsp/stage.rs) moves packages larger than 64 KiB to an anonymous temporary file. [Storage](../../crates/vesta-host/src/storage/packages.rs) keeps each original package in 64 KiB chunks so metadata changes can leave the package untouched.

The [profile directory](../../crates/vesta-card/src/directory.rs) indexes ICCIDs, ISD-P slots and active ports. For large directories, filter GetProfilesInfo by ICCID or ISD-P AID, request only the tags you need and follow GET RESPONSE to the final status. An unfiltered query builds the entire response in memory. The BF2D value is limited to 16,777,215 bytes. Clients may impose smaller limits.

Startup validates every profile. Enabled profiles stay resident. For disabled profiles, the host keeps [recovery inputs](../../crates/vesta-host/src/storage/profiles/image.rs) and reconstructs the file tree and VM on first use. A reconstructed profile stays resident until the card closes. See the [single-card benchmark](../development/testing.md#measure-a-single-card-with-5000-profiles) for reopening and query measurements.

## Software cryptography

The host uses RustCrypto for symmetric cryptography, RSA, ECDSA, [NIST and Brainpool curves](../../crates/vesta-host/src/ec.rs) and [certificate validation](../../crates/vesta-host/src/identity/path.rs). X25519 uses Dalek.

The [external-PSK TLS client](../../crates/vesta-host/src/crypto/tls_psk.rs) supports TLS 1.2 with AES-128-CBC or TLS 1.3 with AES-128-GCM or AES-128-CCM for SCP81. ProSe uses TLS 1.2 with AES-128-GCM and checks the GBA identity hint. See the [independent TLS fixtures](../../crates/vesta-testkit/fixtures/tls-psk/README.md).
