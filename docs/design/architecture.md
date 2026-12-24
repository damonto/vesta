# Architecture

An external local profile assistant (LPA) connects to the SM-DP+ over ES9+. On Linux it reaches Vesta through PC/SC, the system CCID driver and an imported USB/IP device. The workspace divides responsibility at two Rust interfaces.

| Component | Input | Responsibility |
| --- | --- | --- |
| `vesta-ccid` | USB/IP transfers and CCID frames | Reader descriptors, power events and APDU transport through `ReaderCard` |
| `vesta-card` | Reader events and command APDUs | Card state, ports, logical channels and command dispatch |
| `vesta-profile` | Profile Elements, CAP components and applet calls | Installed files, application objects and Java Card execution |
| `vesta-host` | CLI configuration and requests for `CardBackend` services | Test identities, host services, SQLite transactions and reopening |

The host supplies the card implementation to the reader. Card and Profile tests can exercise the same command handlers without attaching a USB device.

## Trace an APDU

1. The reader decodes the CCID frame and checks the slot, power state, protocol and sequence number. It passes a command APDU to the card through `ReaderCard`. [Reader interface](../../crates/vesta-ccid/src/lib.rs)
2. The card resolves the logical SE and channel, checks the selected application and dispatches the command. The card owns channel selection, pending responses, terminal capabilities and CAT state. [Command dispatch](../../crates/vesta-card/src/dispatch.rs)
3. The installed Profile supplies the file system, security domains, network applications and applets. The installer interprets Profile Elements in package order and validates CAP components before linking executable packages. [Profile implementation](../../crates/vesta-profile/src/)
4. Operations requiring credentials, randomness or persistent writes call the appropriate `CardBackend` interface. The host serializes commands for a card and commits related changes in one SQLite transaction. The response ends with a two-byte APDU status word. USB errors, CCID errors and RSP procedure results have separate representations. [Backend interfaces](../../crates/vesta-card/src/backend.rs)

## eSIM ports and Profile assignment

A single-port card is the default. MEP-B supports multiple Profile ports. MEP-A1 lets the LPA choose the Profile port and MEP-A2 lets the card allocate it. The A modes reserve port 0 for management. Ports share the EID, Profile directory and notification queue. Each port tracks its own logical channels, pending REFRESH, termination state and the operational ICCID displaced by a test Profile.

MANAGE LSI selects the logical SE for subsequent commands. A targeted reset clears that logical SE's session, while a physical reset affects the whole card. Two ports can use the same logical channel number. Under T=0, GET RESPONSE must immediately follow the originating command on the same channel and LSI. An intervening command discards the pending data. Only one channel can select ISD-R at a time. [LSI routing](../../crates/vesta-card/src/lsi.rs)

## Transactions and recovery

The host commits a Profile switch together with port assignment and the resulting notifications. If REFRESH defers a switch, the committed state records what the next reset must complete. Reopening a database validates factory configuration, reconstructs installed Profiles and reapplies committed GlobalPlatform records and VM snapshots. Repeating an applet installer could allocate objects twice or repeat external effects. [Factory configuration](../../crates/vesta-host/src/host/configuration.rs) · [Profile recovery](../../crates/vesta-profile/src/recovery.rs)

The host accepts only the database format declared in the schema. Opening an incompatible database fails and preserves the file. Restart tests use temporary databases to exercise successful commits, rollback and recovery. [Database schema](../../crates/vesta-host/src/schema.rs) · [Restart tests](../../crates/vesta-host/src/restart_tests/)

## Portability and validation

The card and Profile crates use `core` and `alloc`. The embedded build checks that they compile for a Cortex-M0 target without default features. Actual SE deployment still requires a supported loader and measurements of stack, peak RAM, signature latency, NVM writes and power-loss behavior on the selected chip. Linux is the host with recorded end-to-end PC/SC runs. Native reader enumeration on Windows and macOS remains a separate acceptance step. [Linux interoperability](interoperability.md)
