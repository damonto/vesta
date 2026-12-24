# Standards and test profiles

Vesta targets consumer remote SIM provisioning as described by SGP.21 and SGP.22 v3.1. The documents below identify the editions used to implement and test each interface. Follow the publisher links in each index for the specification text.

| Area | Editions and evidence |
| --- | --- |
| RSP architecture, messages and certificates | [GSMA editions and test identities](references/gsma/README.md) · [SGP.22 numbered references](references/supporting/sgp22-normative-references.md) |
| Reader, UICC files, profile installation and Java Card | [Supporting specifications](references/supporting/README.md) · [GlobalPlatform amendments and API versions](references/supporting/globalplatform/README.md) |
| Card sequence applicability | [SGP.23-1 results by port mode](design/sgp23-card-cases.md) |
| Profile package installation | [TCA Annex K fixture versions and outcomes](design/tca-annex-k.md) |

## TS.48 test profiles

Use the [TS.48 guide](references/ts48/README.md) to match an offline package or public download order to its expected ICCID. The [fixture inventory](../crates/vesta-testkit/fixtures/standards/README.md) records the sources and checksums of the inputs used by the tests.
