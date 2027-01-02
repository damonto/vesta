# Vesta documentation

Start with the [quick start](../README.md#quick-start) to open an empty card over USB/IP. For a test download, use the [Linux walkthrough](download.md) from the start so the card EID matches its credentials.

## Set up and operate a card

| Task | Guide |
| --- | --- |
| Install Vesta, choose an RSP edition or create a database | [Run Vesta](running.md) |
| Connect an LPA through PC/SC | [USB/IP](reader.md#attach-the-reader) · [vpcd](reader.md#connect-through-vpcd) |
| Serve a Qualcomm modem on Linux | [Remote UIM](reader.md#offer-the-card-to-a-qualcomm-modem) · [Local profile management](reader.md#manage-profiles-over-a-unix-socket) |
| Configure the card or download credentials | [Factory options](configuration.md) · [Signing credentials and server trust](configuration.md#download-identities) |
| Install, enable and verify a profile | [Download a test profile](download.md) |
| Back up a card, upgrade Vesta or collect logs | [Card files and upgrades](running.md#card-files-and-upgrades) · [Debug logging](running.md#debug-logging) |
| Configure optional services | [Access rules](design/ara-m.md) · [eCAT](design/ecat.md) · [OS updates](design/os-update.md) |

## Integrate Vesta

- [Rust SDK](../crates/vesta-host/README.md) for in-process sessions and APDU exchange
- [CCID reader interface](../crates/vesta-ccid/README.md) for reader integrations
- [Remote UIM Unix socket protocol](design/uim-remote-unix-socket.md) for local management clients
- [Reader interoperability](design/interoperability.md) for tested platforms and limitations

## Develop and test

- [Contributing](../CONTRIBUTING.md) covers crate entry points, conventions and required checks.
- [Testing](development/testing.md) covers fixtures, reader tests, offline replay and benchmarks. The [functional test suites](design/test-framework.md) produce CI reports.
- [CI and releases](development/releases.md) covers packaging and publishing.

## Protocol and implementation references

| Topic | References |
| --- | --- |
| Card and persistence | [Architecture](design/architecture.md) · [Card interface](design/card-api.md) |
| Remote provisioning | [RSP editions](design/rsp-editions.md) · [Download and installation](design/profile-download.md) · [Profile interpreter](../crates/vesta-profile/README.md) |
| Java Card | [Runtime](design/java-card.md) · [Opcodes](design/jcvm-3.0.5-opcodes.md) · [API coverage](design/jcvm-api-coverage.md) |
| Coverage | [SGP.23 card cases](design/sgp23-card-cases.md) · [TCA Annex K](design/tca-annex-k.md) · [SIM applications](design/sim-coverage.md) |
| Specifications and test data | [Standards](standards.md) · [Test identity](references/gsma/README.md#ccid-test-identity) · [TS.48 profiles](references/ts48/README.md) |
