# Standards and test Profiles

The local archive includes [GSMA specifications](references/gsma/README.md), [supporting standards](references/supporting/README.md) and [TS.48 test Profiles](references/ts48/README.md).

## Consumer eUICC

| Edition | Use | Publisher |
| --- | --- | --- |
| SGP.21-v3.1 | Consumer RSP roles, architecture and state. | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.21-V3.1.pdf) |
| SGP.22-v3.1 | Download procedure (§3.1.3), interfaces and message structures (§5). | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf) |
| SGP.23-1-v3.1.3 | Card-side test inputs, expected results and applicability. | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.23-1-eUICC-v3.1.3.pdf) |
| SGP.23-1-v3.1.3-Annex-K | Baseline and additional package versions and the applicable TCA tests (§K.1). | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.23-1-v3.1.3_Annex-K-2025_03_21.pdf) |
| SGP.26-v3.0.2 | Test identities, certificates and associated test data. | [GSMA](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.26-3.0.2.pdf) |

## Reader, Profile installer and applet runtime

- [Oracle 3.0.5 API](https://docs.oracle.com/cd/E59935_01/api/overview-summary.html)
- [Oracle RE](https://docs.oracle.com/cd/E59935_01/JCCRE.pdf)
- [Oracle VM](https://docs.oracle.com/cd/E59935_01/JCVMS.pdf)
- [USB Device Class Specification for CCID 1.1](https://www.usb.org/sites/default/files/DWG_Smart-Card_CCID_Rev110.pdf)
- [ETSI TS 102 221 v17.4.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/17.04.00_60/ts_102221v170400p.pdf)
- [ETSI TS 102 223 v17.7.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102223/17.07.00_60/ts_102223v170700p.pdf)
- [ETSI TS 102 226 v17.2.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102226/17.02.00_60/ts_102226v170200p.pdf)
- [SIMalliance eUICC Profile Package Interoperable Format Technical Specification v2.3.1 and ASN Module](https://trustedconnectivityalliance.org/wp-content/uploads/2020/06/SIMalliance-eUICC-Profile-Package-Interoperable-Format-Technical-Specification-v2.3.1-and-ASN-Module.zip)
- [eUICC Profile Package v3.2](https://trustedconnectivityalliance.org/wp-content/uploads/2021/07/eUICC-Profile-Package-v3.2.zip)
- [eUICC-Technical-Specification-v3.3.1.zip](https://trustedconnectivityalliance.org/wp-content/uploads/2023/04/eUICC-Technical-Specification-v3.3.1.zip)
- [eUICC Interop Profile Test Specification v3.3.1.2](https://trustedconnectivityalliance.org/wp-content/uploads/2025/01/eUICC-Interop-Profile-Test-Specification-v3.3.1.2.zip)
- [GlobalPlatform Card Specification v2.3](https://globalplatform.org/wp-content/uploads/2018/03/GPC_Specification_v2.3.pdf)

Public inputs used by the regression suite and coverage checkers are pinned in the [testkit fixture directory](../crates/vesta-testkit/fixtures/standards/).

## TS.48 test Profiles

The recorded sysmocom order used activation code `1$smdpp.test.rsp.sysmocom.de$TS48v2_SAIP2.1_NoBERTLV`. Use a fresh card and compare the server metadata, Profile directory and decoded EF.ICCID. [Public test service](https://test.rsp.sysmocom.de/) · [Linux procedure](design/interoperability.md)

### Google comparison orders

These values identify the published online orders. The recorded Vesta attempt for SAIP2.1_NoBERTLV stopped during CI negotiation. The server rejected the proposed SGP.26 Variant O NIST CI before receiving a Matching ID. [Google test Profiles](https://source.android.com/docs/core/connect/esim-test-profiles)

| Profile | Online ICCID | Activation code |
| --- | --- | --- |
| SAIP2.1_NoBERTLV | `89000123456789032341` | `1$prod.smdp-plus.rsp.goog$3TD6-8L82-HUE1-LVN6` |
| SAIP2.1_BERTLV_v2 | `89000123456789022341` | `1$prod.smdp-plus.rsp.goog$052X-UFXS-CQIY-PNGL` |
| SAIP2.3_NoBERTLV | `89000123456789052341` | `1$prod.smdp-plus.rsp.goog$9RS2-4AT0-MPKU-HKUO` |
| SAIP2.3_BERTLV | `89000123456789042341` | `1$prod.smdp-plus.rsp.goog$15YQ-Q0XO-9BN6-KSX2` |

### Offline fixtures

The TS.48 v2.0 archive contains four DER packages, four text descriptions and file structure tables. Its SHA-256 digest is `6cbfac4e8a0b563449e16e7d187a2c11d2989e96e423e36be8fb909af61e1929`. All four offline descriptions use EF.ICCID bytes `98001032547698103214`, which decode to `89000123456789012341`. Use the corresponding online order's ICCID when checking a remote download. [Pinned GSMA archive](https://github.com/GSMATerminals/Generic-eUICC-Test-Profile-for-Device-Testing-Public/blob/78fed8b5f2d8c3e097e692d9e6effd47e906c5ea/GSMA_TS48_eSIM_GTP_Profile_Package%20v2.0.zip)
