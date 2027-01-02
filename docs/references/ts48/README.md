# TS.48 test profiles

Check the ICCID against the source of the profile. Identically named packages can have different ICCIDs. After activation, compare the server metadata and profile directory with the decoded EF.ICCID.

| Source | Matching ID | Expected ICCID |
| --- | --- | --- |
| [Local SM-DP+ walkthrough](../../download.md) | `VESTA` | `89000123456789012341` |
| [sysmocom test service](https://test.rsp.sysmocom.de/) | `TS48v2_SAIP2.1_NoBERTLV` | `89000123456789012358` |

The sysmocom activation code is `1$smdpp.test.rsp.sysmocom.de$TS48v2_SAIP2.1_NoBERTLV`. Use a fresh card and [configure trust](../../configuration.md#download-identities) for that service.

## Google test orders

These are [published Google test orders](https://source.android.com/docs/core/connect/esim-test-profiles). Vesta has no verified download with these orders. During authentication for SAIP2.1_NoBERTLV, the server rejected the SGP.26 Variant O NIST CI before receiving a matching ID.

| Profile | Online ICCID | Activation code |
| --- | --- | --- |
| SAIP2.1_NoBERTLV | `89000123456789032341` | `1$prod.smdp-plus.rsp.goog$3TD6-8L82-HUE1-LVN6` |
| SAIP2.1_BERTLV_v2 | `89000123456789022341` | `1$prod.smdp-plus.rsp.goog$052X-UFXS-CQIY-PNGL` |
| SAIP2.3_NoBERTLV | `89000123456789052341` | `1$prod.smdp-plus.rsp.goog$9RS2-4AT0-MPKU-HKUO` |
| SAIP2.3_BERTLV | `89000123456789042341` | `1$prod.smdp-plus.rsp.goog$15YQ-Q0XO-9BN6-KSX2` |

## Offline fixtures

The TS.48 v2.0 archive contains four DER packages, four text descriptions and file structure tables. Its SHA-256 digest is `6cbfac4e8a0b563449e16e7d187a2c11d2989e96e423e36be8fb909af61e1929`. All four offline descriptions use EF.ICCID bytes `98001032547698103214`, which decode to `89000123456789012341`. Use the corresponding online order's ICCID when checking a remote download. [Pinned GSMA archive](https://github.com/GSMATerminals/Generic-eUICC-Test-Profile-for-Device-Testing-Public/blob/78fed8b5f2d8c3e097e692d9e6effd47e906c5ea/GSMA_TS48_eSIM_GTP_Profile_Package%20v2.0.zip)

The Cargo tests read the copy listed in the [testkit fixture inventory](../../../crates/vesta-testkit/fixtures/standards/README.md).
