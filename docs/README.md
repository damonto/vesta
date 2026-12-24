# Vesta documentation

Vesta is a Rust consumer eUICC emulator. An independent LPA can use the virtual USB CCID reader to authenticate to a test SM-DP+, install a Profile and deliver the installation result. Linux is the host with recorded PC/SC interoperability. Start with the [workspace README](../README.md) for build commands, card creation and fixture preparation.

| Task | Guide |
| --- | --- |
| Trace a command from the reader to the card and host database | [Architecture](design/architecture.md) |
| Drive power, reset, channels and Profile switching | [Card interface](design/card-api.md) |
| Configure a protected eCAT client and exercise its APDU exchanges | [eCAT sessions](design/ecat.md) |
| Follow mutual authentication, installation, notification and activation | [Profile download](design/profile-download.md) |
| Reproduce a Linux download or inspect a public test order | [Linux interoperability](design/interoperability.md) · [TS.48 Profiles](standards.md#ts48-test-profiles) |
| Inspect an installed applet or access rule | [Java Card runtime](design/java-card.md) · [ARA-M](design/ara-m.md) |
| Locate the implementation and tests for a protocol requirement | [SGP.23 card tests](design/sgp23-card-cases.md) · [SIM applications](design/sim-coverage.md) |
| Determine which Profile Package, VM or API cases a run exercised | [Annex K](design/tca-annex-k.md) · [VM opcode index](design/jcvm-3.0.5-opcodes.md) · [Java Card method inventory](design/jcvm-api-coverage.md) |
| Identify the relevant standards and editions | [Standards and editions](standards.md) |

For the operational limits of each platform, see the [interoperability results](design/interoperability.md). Full SGP.23 sequence coverage on one frozen build and formal Java Card TCK acceptance remain outstanding.

## Acceptance sequence

1. Enumerate the reader, verify driver binding and read the EID from an independent LPA. Reset and read the EID again. Check that the previous supplemental channels have closed.
2. On a fresh single-port card, download a known test Profile. Correlate the transaction and signed installation result across the card, LPA and server. Confirm notification delivery and removal.
3. Enable the Profile, perform any required REFRESH, then select the installed application and read its known files. Reopen the same database and repeat the queries. Exercise disable and delete under the applicable policy.
4. Record optional capabilities, port modes, certificate variants and failure paths with their own expected results. A new physical SE or desktop adapter also needs measurements and validation on that target.
