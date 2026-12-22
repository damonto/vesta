# SIM application coverage

An enabled Profile may expose native DF.GSM and separate USIM, ISIM and CSIM applications. File and command availability depends on the application, its service table, the selected channel and access conditions. The Profile Package interpreter and a terminal issuing APDUs exercise different boundaries. Report which one a test reached.

| Application | What to exercise | Regression entry point |
| --- | --- | --- |
| Classic SIM | Navigate DF.GSM and DF.TELECOM, read and update records, verify CHV state, invalidate and rehabilitate files, and exercise the classic Toolkit envelope and response rules. | [Classic navigation](../../crates/vesta-card/tests/pin_status/classic_navigation.rs) · [Network files](../../crates/vesta-card/tests/classic_network_efs.rs) |
| USIM | Select each USIM AID independently. Use EF.UST and EF.EST to determine the expected files, access conditions and supported services. Test PIN and ADM updates, cold reset and shared access rules. | [5GS services](../../crates/vesta-card/tests/pin_status/usim_5gs_services.rs) · [Dialling files](../../crates/vesta-card/tests/usim_dialling.rs) |
| ISIM | Select each ISIM AID and compare EF.IST with its provisioned files. For example, SMS-PP delivery depends on IST service 8 for the selected ISIM. | [ISIM files](../../crates/vesta-card/tests/isim_files.rs) · [SMS](../../crates/vesta-card/tests/isim_sms.rs) |
| CSIM | Read the service table and check negotiated application operations, segmented downloads and application isolation when sharing a Profile with a USIM. | [NAM procedures](../../crates/vesta-card/tests/csim_nam.rs) |

## Recorded fixture checks

One 523-order snapshot produced 460 USIM applications that the card could load. Checking 14 mandatory EFs on each gave 6,440 FID, structure, SFI and length checks. The same snapshot contained 57 rejected orders and 12 orders without a USIM. The VESTA subset included 257 card-loadable USIMs and 11,600 conditional file selections. A separate installation-only scan covered 258 USIMs and 252 ISIMs.

USIM cell-broadcast checks covered EF.CBMI, EF.CBMID and EF.CBMIR. TS 31.102 associates cell-broadcast download with service 29. The terminal filters pages using EF.CBMID and sends the matching page to the UICC in an ENVELOPE. TS.48 tests check the stored identifiers and ranges, access conditions, deactivation and reset.

Issuer-specific services need separate fixtures. For example, an operator-defined barred-number comparison needs that issuer's comparison rules, and ISIM HTTP Digest needs a provisioned backend for an application declaring IST service 3. [Card interface](card-api.md) · [Linux interoperability](interoperability.md)
