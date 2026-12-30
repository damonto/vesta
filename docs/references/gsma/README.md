# GSMA consumer RSP specifications

Start with SGP.21 for the consumer RSP architecture and SGP.22 for message formats and procedures. For a test case, match the SGP.23 edition to its target: card, device or server. [GSMA specification catalogue](https://www.gsma.com/solutions-and-impact/technologies/esim/esim-specification/)

| Edition | Use | Publisher |
| --- | --- | --- |
| SGP.02-v4.3 | ISD-R, ECASD and ISD-P AIDs (§2.2.3 and Annex H). | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/02/SGP.02-v4.3.docx) |
| SGP.21-v3.1 | Consumer RSP roles, architecture and state. | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.21-V3.1.pdf) |
| SGP.22-v2.5 | Default card interface, information and message structures (§§4–5). | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/05/SGP.22-v2.5.pdf) |
| SGP.22-v3.1 | Download procedure (§3.1.3), interfaces and message structures (§5). | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf) |
| SGP.23-1-v3.1.3 | Card-side test inputs, expected results and applicability. | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.23-1-eUICC-v3.1.3.pdf) |
| SGP.23-1-v3.1.3-Annex-K | Baseline and additional package versions and the applicable TCA tests (§K.1). | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.23-1-v3.1.3_Annex-K-2025_03_21.pdf) |
| SGP.23-2-v3.1 | Device-side LPA tests and failure handling. | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.23-2-V3.1.pdf) |
| SGP.23-3-v3.1 | Expected behavior of the SM-DP+ and other server components. | [GSMA](https://www.gsma.com/esim/wp-content/uploads/2023/12/SGP.23-3-v3.1.pdf) |
| AN-2025-07 v1.0 | Remote application management credentials, test certificates, preinstalled Profiles, bytecode verification and delivery integrity. | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/07/AN-2025-07-v1.0-Preventing-misuse-of-an-eUICC-Profile-and-installation-of-malicious-Java-Card-Application.docx) |
| SGP.24-v3.2.1 | Site, product security and functional compliance requirements (§§4.1–4.3). | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/07/SGP.24-V3.2.1.pdf) |
| SGP.25-v2.1 | Consumer and IoT eUICC protection profile and the EUICCInfo2 ppVersion field. | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/02/SGP.25-eUICC-for-Consumer-and-IoT-Devices-Protection-Profile-v2.1-2.pdf) |
| SGP.26-v3.0.2 | Test identities, certificates and associated test data. | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.26-3.0.2.pdf) |
| SGP.29-v1.0 | EID definition and allocation. | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2020/07/SGP.29-1.0.pdf) |

## Test artifacts and edition notes

SGP.24 Annex C v3.2.2 lists the applicable Consumer eUICC packages in Table C.1. The July 2025 edition pairs SGP.23-1 v3.1.3 with the GlobalPlatform test suite v1.7.0 and the TCA test specification v3.3.1.2 with suite v1.4.0.1. [SGP.24 Annex C](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/07/Annex-C-eSIM-Certification-Applicability-V3.2.2.pdf)

SGP.23-1 Annex H references the separate archive `SGP.23_AnnexH_Icons.zip`. Tests comparing icon bytes need the corresponding card edition, including O10. [SGP.23-1 release](https://www.gsma.com/solutions-and-impact/technologies/esim/gsma_resources/sgp-23-1-v3-1-3/)

The SGP.26 companion archive supplies public test identities. Vesta generates its lab CRLs separately. Record the certificate variant, validity dates, test clock and fixture digest when reproducing a run. [SGP.26 companion archive](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.26_v3.0.2-2026_files_v2.zip) · [TS.48 Profiles](../ts48/README.md)

Use the publisher's source to check ASN.1, field ordering, figures and applicability tables. [SGP.22 Word edition](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.docx) · [Normative references](../supporting/sgp22-normative-references.md)

## CCID test identity

The [Variant O NIST test identity](sgp26-test-identity/) contains the eUICC, EUM and CI certificates, the public laboratory signing key for the eUICC, and both SM-DP+ certificate pins from the SGP.26 companion archive. Use these credentials only with a test server configured for the matching GSMA test certificates.

From the repository root, create a new test card with the EID from the eUICC certificate. Replace `localhost:18443` with the address of your test SM-DP+.

```sh
target/debug/vesta init sgp26-card.redb 89049032123451234512345678901235
target/debug/vesta serve sgp26-card.redb \
  --listen-address 127.0.0.1:3240 \
  --identity-dir docs/references/gsma/sgp26-test-identity \
  --smdp-address localhost:18443
```
