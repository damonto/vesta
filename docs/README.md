# Vesta documentation

New to Vesta? Start with the [quick start](../README.md#quick-start).

## Use Vesta

| Task | Guide |
| --- | --- |
| Install a release, build from source or capture debug logs | [Run Vesta](running.md) |
| Create, open and drive a card from Rust | [In-process SDK](../crates/vesta-host/README.md) |
| Attach the reader and connect an LPA | [USB/IP reader setup](reader.md) |
| Connect to a local or remote vpcd reader | [vpcd setup](reader.md#connect-through-vpcd) |
| Offer a card to a Qualcomm modem | [Native Remote UIM](reader.md#offer-the-card-to-a-qualcomm-modem) |
| Manage Profiles while a modem uses the card | [Remote UIM Unix socket](reader.md#manage-profiles-over-a-unix-socket) |
| Set card options, download credentials or server trust | [Card configuration](configuration.md) |
| Download and enable a test profile | [Controlled download walkthrough](design/interoperability.md#controlled-download) |
| Configure access rules, eCAT or simulator updates | [Access rules](design/ara-m.md) · [eCAT](design/ecat.md) · [OS updates](design/os-update.md) |

## Develop and test

- [Contributing](../CONTRIBUTING.md): code entry points, implementation conventions and required checks.
- [Testing](development/testing.md): public fixtures, functional test framework and single-card benchmarks.
- [CI and releases](development/releases.md): automated checks and publishing builds.

## Implementation and coverage

| Topic | References |
| --- | --- |
| Architecture and card behavior | [Architecture](design/architecture.md) · [Card interface](design/card-api.md) |
| Remote UIM and ES10 | [Unix socket design and protocol](design/uim-remote-unix-socket.md) |
| Profile installation and RSP | [Profile download](design/profile-download.md) · [RSP editions](design/rsp-editions.md) · [Profile crate](../crates/vesta-profile/README.md) |
| Java Card | [Runtime](design/java-card.md) · [Opcode coverage](design/jcvm-3.0.5-opcodes.md) · [API coverage](design/jcvm-api-coverage.md) |
| Protocol and application coverage | [Interoperability results](design/interoperability.md#recorded-results) · [SGP.23](design/sgp23-card-cases.md) · [Annex K](design/tca-annex-k.md) · [SIM applications](design/sim-coverage.md) |
| Specifications and test data | [Standards and editions](standards.md) · [Public test identity](references/gsma/README.md#ccid-test-identity) |
