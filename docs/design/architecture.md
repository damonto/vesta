# Architecture

An external local profile assistant (LPA) connects to the SM-DP+ over ES9+. On Linux it reaches Vesta through PC/SC using either the system CCID driver and an imported USB/IP device, or vpcd and a direct TCP connection. The reader and card communicate through Rust interfaces.

| Component | Input | Responsibility |
| --- | --- | --- |
| `vesta-ccid` | CCID frames | Reader descriptors, activation, parameter negotiation and APDU transport through `ReaderCard` |
| `vesta-card` | Reader events and command APDUs | Card state, channels, dispatch, DER, ARA rule edits and SMS-PP encoding and reassembly |
| `vesta-profile` | Profile Elements, CAP components and applet calls | Installed files, application objects and Java Card execution |
| `vesta-platform` | Platform callbacks and signing handles | Entropy, monotonic clock, ECDSA signing and BSP AES key operations |
| `vesta-aka` | Network authentication requests and Profile credentials | AKA, Milenage, TUAK, SQN windows and SUCI formatting |
| `vesta-scp` | Protected messages and session state | BSP, SCP03, SCP11 access rules, SCP80 and optional SCP81 over a TLS adapter |
| `vesta-rsp` | DER and ES10b segments | Authentication, download admission, staged delivery, RPM, device change, notifications and CRL processing |
| `vesta-host` | In-process APDU sessions and requests for `CardBackend` services | Factory configuration, identities, host services, redb transactions and recovery |
| `vesta-cli` | Command-line arguments, USB/IP, vpcd and QMI | Personalisation, administration, reader connections and response delivery |

The host supplies the card implementation to each reader. An embedded Rust application receives a response and its delivery result in one call to `Session::transmit`. External readers hold a `PendingResponse` until the last write succeeds or the modem acknowledges the last segment. Delivery consumes the pending response. A transport failure abandons it, and a cached retransmission can reuse the bytes without confirming delivery again. [Response delivery](../../crates/vesta-ccid/src/delivery.rs) · [Host SDK](../../crates/vesta-host/README.md) · [USB/IP](../../crates/vesta-cli/src/usbip.rs) · [Remote UIM](../../crates/vesta-cli/src/uim_remote.rs)

The CLI's vpcd adapter connects outward to one local or remote reader. It translates framed control messages into `ReaderCard` callbacks and fixes T=0 or T=1 at startup because vpcd does not forward protocol negotiation. T=0 uses the same APDU conversion as CCID. A failed frame write abandons delivery and disconnects. The command's transaction stays committed. ATR polling uses the cached activation ATR or a read-only cold preview. [vpcd adapter](../../crates/vesta-cli/src/vpcd.rs) · [vpcd operation](../reader.md#connect-through-vpcd)

## Trace an APDU

1. The reader decodes the CCID frame and checks the slot, power state, protocol and sequence number. It passes a command APDU to the card through `ReaderCard`. [Reader interface](../../crates/vesta-ccid/src/lib.rs)
2. The [card](../../crates/vesta-card/src/dispatch.rs) resolves the logical SE, [checks the channel and application](../../crates/vesta-card/src/dispatch/routing.rs) and [executes the command](../../crates/vesta-card/src/dispatch/execute.rs). The card owns channel selection, pending responses, terminal capabilities and CAT state.
3. The installed Profile supplies the file system, security domains, network applications and applets. The installer interprets Profile Elements in package order and validates CAP components before linking executable packages. [Profile implementation](../../crates/vesta-profile/src/)
4. Operations requiring credentials, randomness or persistent writes call the appropriate `CardBackend` interface. The host serializes commands for a card and commits related changes in one redb transaction. The response ends with a two-byte APDU status word. USB errors, CCID errors and RSP procedure results have separate representations. [Backend interfaces](../../crates/vesta-card/src/backend.rs)

The [response handler](../../crates/vesta-card/src/dispatch/response.rs) chooses how much data to send immediately. The [channel continuation](../../crates/vesta-card/src/dispatch/continuation.rs) can hold unread bytes with their final status, a suspended T=0 applet call or a status word alone. GET RESPONSE can therefore collect a warning without repeating the original command. If the terminal interrupts a T=0 exchange, the channel records the loss for the next GET RESPONSE. [Transport tests](../../crates/vesta-card/tests/transport.rs)

## Software cryptography

The host uses RustCrypto for symmetric cryptography, RSA, ECDSA, and the NIST and Brainpool curves. For Brainpool P512r1 and P512t1, Vesta supplies the RFC 5639 domain parameters to RustCrypto's field and point arithmetic. X25519 uses Dalek. SGP.22 certificate and CRL checks use RustCrypto's X.509 and DER types. [Named curves](../../crates/vesta-host/src/ec.rs) · [Brainpool parameters](../../crates/vesta-host/src/ec/brainpool512.rs) · [Certificate paths](../../crates/vesta-host/src/identity/path.rs)

Vesta implements the external-PSK TLS client used by SCP81 and ProSe. SCP81 negotiates TLS 1.2 with AES-128-CBC or TLS 1.3 with AES-128-GCM or AES-128-CCM. ProSe uses TLS 1.2 with AES-128-GCM and checks the GBA identity hint. The regression tests replay authenticated records from an independent server. [TLS client](../../crates/vesta-host/src/crypto/tls_psk.rs) · [Interoperability fixtures](../../crates/vesta-testkit/fixtures/tls-psk/README.md)

## eSIM ports and Profile assignment

A single-port card is the default. MEP-B supports multiple Profile ports. MEP-A1 lets the LPA choose the Profile port and MEP-A2 lets the card allocate it. The A modes reserve port 0 for management. Ports share the EID, Profile directory and notification queue. Each port tracks its own logical channels, pending REFRESH, termination state and the operational ICCID displaced by a test Profile.

MANAGE LSI selects the logical SE for subsequent commands. A targeted reset clears that logical SE's session, while a physical reset affects the whole card. Two ports can use the same logical channel number. Under T=0, GET RESPONSE must immediately follow the originating command on the same channel and LSI. An intervening command discards the pending data. Only one channel can select ISD-R at a time. [LSI routing](../../crates/vesta-card/src/lsi.rs)

## Transactions and recovery

The [reader adapter](../../crates/vesta-host/src/runtime/reader.rs) translates power, transport and response events. The [runtime](../../crates/vesta-host/src/runtime/transaction.rs) opens a transaction and lends the [host backend](../../crates/vesta-host/src/backend.rs) to the card for one command. The backend handles services such as [messaging](../../crates/vesta-host/src/messaging.rs) and [secure channels](../../crates/vesta-host/src/scp.rs). The [RSP session](../../crates/vesta-host/src/rsp.rs) keeps download state across commands.

Storage releases old port assignments before saving changed Profiles, PINs and deletions. The runtime clears change markers after a successful commit. A failed storage operation records its original error for the host, rolls back the command's pending writes and requires the host to reopen the card. An applet can return the same status word, such as `6581`, and still commit its changes. [Command transaction](../../crates/vesta-host/src/runtime/transaction.rs) · [Storage](../../crates/vesta-host/src/storage.rs) · [Applet restart tests](../../crates/vesta-host/src/restart_tests/java_card.rs)

The host commits a Profile switch together with port assignment and the resulting notifications. If REFRESH defers a switch, the committed state records what the next reset must complete. An accepted memory reset checkpoints its marker before deletion begins. An RPM command checkpoints its interruption result before executing the package. Each operation replaces that record when its final transaction commits. [Memory reset](../../crates/vesta-host/src/runtime/memory_reset.rs) · [RPM](../../crates/vesta-host/src/rsp/rpm.rs) · [Startup recovery](../../crates/vesta-host/src/runtime/recovery.rs)

The host calls domain storage operations for profile metadata, port assignments, journals and snapshots. The storage module owns key encoding, owner relationships and indexes. It stores each original UPP separately in 64 KiB chunks keyed by ICCID and offset. Recovery streams those chunks through the same profile reader as installation. Updating a nickname or a port writes metadata alone.

The database adapter owns the exclusive card handle and the transaction for each command. A fresh redb card records the `vesta.card.redb` family and the `create-card` marker. To change the stored layout, append a named repair to `MIGRATION_STEPS`. The repair reads the previous representation and updates affected records and indexes before normal card recovery. Its edits and completion marker commit in one transaction. Reopening skips completed steps, retries an interrupted step and rejects unknown markers. [Card storage](../../crates/vesta-host/src/storage.rs) · [Open and migration](../../crates/vesta-host/src/storage/database.rs)

## Large Profile directories

The host accounts for 256 MiB of nonvolatile storage and 64 MiB of simulated card RAM. Actual process RSS and redb file size depend on the installed files, applications and runtime state. Each UPP is limited to 8 MiB. Downloads stay in memory through 64 KiB and spill to an anonymous temporary file above that threshold. [Download staging](profile-download.md)

The [directory](../../crates/vesta-card/src/directory.rs) keeps each Profile aligned with its PIN state in installation order and indexes ICCIDs, ISD-P slots and active ports. GetProfilesInfo can select one ICCID or ISD-P AID directly. For large lists, request only the required tags and follow GET RESPONSE until the final status. Unfiltered requests build the full response in memory. The local BF2D value must fit in three length octets (16,777,215 bytes). Clients may impose smaller limits.

The host checks active Profiles and entries touched by each transaction, including disabled Profiles targeted by management commands. An applet can change persistent state through a shared reference. Accessing an entry through `Card::profiles()` registers that Profile for a VM change check if it has applets. Deletion compacts the directory and rebuilds its indexes. [Profile directory](../../crates/vesta-card/src/directory.rs)

Reopening validates every UPP, file overlay, GlobalPlatform journal and VM snapshot. Enabled Profiles stay resident. For a disabled Profile the host keeps immutable recovery inputs and releases the expanded file tree and VM. Directory lookups and memory accounting use cached metadata. When a Profile has no explicit owner, the directory caches the result of checking publicly readable USIM files for tag `B7`. Enabling the Profile or accessing its files or applets reconstructs the runtime without executing an installer. Subsequent owner queries reflect the current files and their access rules. A materialized Profile stays resident until the host closes. Startup still scales with the number of installed Profiles. [Stored image](../../crates/vesta-host/src/storage/profiles/image.rs) · [Profile residency](../../crates/vesta-profile/src/residency.rs) · [Single-card benchmark](../development/testing.md#measure-a-single-card-with-5000-profiles)

## Linux validation

The protocol libraries use `core` and `alloc`. Linux supplies the runtime, redb storage and reader integration. [Linux interoperability](interoperability.md)
