# Vesta documentation

Start with the [Linux quickstart](../README.md#build-and-run) to build Vesta and create a card. Use the guides below when you need to configure a test, trace a command or interpret a result.

## Run a lab

| Task | Guide |
| --- | --- |
| Connect a Linux client to the reader | [USB/IP attachment and PC/SC setup](../crates/vesta-ccid/README.md) |
| Personalize a card or configure download credentials | [Card and server configuration](configuration.md) · [Public test identity](references/gsma/README.md#ccid-test-identity) |
| Install, enable and reopen a test profile using an independent LPA | [Linux interoperability walkthroughs and results](design/interoperability.md) |
| Load access rules or configure a secured eCAT session | [ARA-M access rules](design/ara-m.md) · [eCAT sessions](design/ecat.md) |
| Install an EUM-signed simulator release | [Linux OS update manager](design/os-update.md) |

## Understand the implementation

| Question | Guide |
| --- | --- |
| How does a terminal command reach the card and its persistent state? | [Architecture](design/architecture.md) · [Crate entry points](../CONTRIBUTING.md#where-to-make-changes) |
| What happens on power-up, reset or profile switching? | [Card interface](design/card-api.md) |
| How does the card authenticate a server and install a profile? | [Profile download](design/profile-download.md) |
| How are CAP packages installed and applets executed? | [Profile crate](../crates/vesta-profile/README.md) · [Java Card runtime](design/java-card.md) |

## Check coverage against a specification

- [Standards and editions](standards.md) identifies the project baselines and test profiles.
- [SGP.23 card sequences](design/sgp23-card-cases.md) and [Annex K installation results](design/tca-annex-k.md) describe the cases exercised and known discrepancies.
- [SIM application coverage](design/sim-coverage.md) maps subscription services to their implementations and tests.
- [VM opcodes](design/jcvm-3.0.5-opcodes.md) and the [Java Card API inventory](design/jcvm-api-coverage.md) provide instruction- and method-level coverage.

For the checks required when changing the implementation, see the [contributor guide](../CONTRIBUTING.md#verification).
