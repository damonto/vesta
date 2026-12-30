# SIM application coverage

An enabled Profile can expose native DF.GSM and separate USIM, ISIM and CSIM applications. To check a terminal operation, select the application on the intended channel, inspect its service table and satisfy the file's access conditions. An installation check establishes which files the Profile contains. APDU tests exercise the terminal's access to them.

| Application | What to exercise | Regression entry point |
| --- | --- | --- |
| Classic SIM | Navigate DF.GSM and DF.TELECOM, read and update records, verify CHV state, invalidate and rehabilitate files, and exercise the classic Toolkit envelope and response rules. | [Classic navigation](../../crates/vesta-card/tests/pin_status/classic_navigation.rs) · [Network files](../../crates/vesta-card/tests/classic_network_efs.rs) |
| USIM | Select each USIM AID independently. Use EF.UST and EF.EST to determine the expected files, access conditions and supported services. Test PIN and ADM updates, cold reset and shared access rules. | [5GS services](../../crates/vesta-card/tests/pin_status/usim_5gs_services.rs) · [Dialling files](../../crates/vesta-card/tests/usim_dialling.rs) |
| ISIM | Select each ISIM AID and compare EF.IST with its provisioned files. For example, SMS-PP delivery depends on IST service 8 for the selected ISIM. | [ISIM files](../../crates/vesta-card/tests/isim_files.rs) · [SMS](../../crates/vesta-card/tests/isim_sms.rs) |
| CSIM | Read the service table and check negotiated application operations, segmented downloads and application isolation when sharing a Profile with a USIM. | [NAM procedures](../../crates/vesta-card/tests/csim_nam.rs) |

## Directory PIN status in SAIP v2

Some v2 packages encode the complete C6 status template in place of the key list. Vesta validates the template and builds the status bitmap from the current PIN state on SELECT.

A second v2 compatibility case covers a USIM list copied to both DF.TELECOM and a generic DF under MF. When the list consists of local PIN2 (`81`) followed by the MF list including PIN1 (`01`), Vesta omits the copied PIN2 from those directory templates if they have no local PIN context. The USIM must have its own PIN definition, and the two copies under MF must belong to distinct physical directories. Links inherit the target’s list and cannot establish a second copy. Access rules and verification state remain scoped to the original directories under [ETSI TS 102 221 §9.4.3](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/18.04.00_60/ts_102221v180400p.pdf#page=75). The [PIN status tests](../../crates/vesta-card/tests/pin_status.rs) check that VERIFY returns `6A88` outside the USIM and SAIP v3 still rejects the missing definition.

## Linked elementary files in SAIP v2

Some older encoders include `proprietaryEFInfo` (`A5`) before `linkPath` (`C7`). Vesta accepts an empty `A5` or a single one-byte `C0` field with only the two high bits available. The linked EF inherits both flags from its backing file. A reversed pair, duplicate fields and reserved flag bits fail admission. SAIP v3 rejects `A5` on a linked EF. [Generic file tests](../../crates/vesta-profile/tests/ts48.rs)

## USIM identity for 5G NSWO

GET IDENTITY in the 5G NSWO context (`80 78 00 02 00`) requires the selected USIM, its PIN access conditions and EF.UST services 124, 125 and 142. Service 130 selects a non-IMSI SUPI. [TS 31.102 §§5.3.48 and 7.5](https://www.etsi.org/deliver/etsi_ts/131100_131199/131102/17.18.00_60/ts_131102v171800p.pdf) and [TS 33.501 §S.3.2, step 3](https://www.3gpp.org/ftp/Specs/archive/33_series/33.501/33501-h90.zip) allow both subscription types.

For an IMSI the [shared calculator](../../crates/vesta-aka/src/suci.rs) builds the `5gc-nswo` realm using the MCC and MNC. For a network specific identifier it preserves the configured NAI realm, including any SNPN identity, following [TS 23.003 §§28.7.3 and 28.7.12](https://www.3gpp.org/ftp/Specs/archive/23_series/23.003/23003-hb0.zip). A registered calculator supplies the complete non-IMSI SUCI TLV. The [APDU and reopen test](../../crates/vesta-host/src/restart_tests/profile_templates.rs) derives a service 142 control from TCA §8.2.12.6 and checks both identity contexts. The test ends at the card response, before WLAN authentication.

## Recorded fixture checks

One 523-order snapshot produced 460 USIM applications that the card could load. Checking 14 mandatory EFs on each gave 6,440 FID, structure, SFI and length checks. The same snapshot contained 57 rejected orders and 12 orders without a USIM. The VESTA subset included 257 card-loadable USIMs and 11,600 conditional file selections. A separate installation-only scan covered 258 USIMs and 252 ISIMs.

USIM cell-broadcast checks covered EF.CBMI, EF.CBMID and EF.CBMIR. TS 31.102 associates cell-broadcast download with service 29. The terminal filters pages using EF.CBMID and sends the matching page to the UICC in an ENVELOPE. TS.48 tests check the stored identifiers and ranges, access conditions, deactivation and reset.

## Optional Linux identity files

The host reads these files from `vesta serve --identity-dir` each time it opens the card.

| File | Service |
| --- | --- |
| `bdn.tsv` | [Issuer-defined barred dialling comparisons](#barred-dialling-numbers) |
| `isim-digest.tsv` | [ISIM HTTP Digest](#isim-http-digest) |
| `eap-md5.tsv` | [EAP-MD5 test credentials](#eap-md5) |
| `eap-sim.tsv` | [EAP-SIM permanent identity](#eap-sim) |

## Barred dialling numbers

[TS 31.102 §4.2.46](https://www.etsi.org/deliver/etsi_ts/131100_131199/131102/17.18.00_60/ts_131102v171800p.pdf) and [TS 51.011 §10.5.16](https://www.3gpp.org/ftp/Specs/archive/51_series/51.011/51011-4f0.zip) leave explicit EF.CMI comparison methods to the issuer. For the [Linux provider](../../crates/vesta-host/src/identity/bdn.rs), place a file named `bdn.tsv` in the directory passed to `vesta serve --identity-dir`. Use one tab-separated row per method with no header. Give the 19- or 20-digit ICCID, `gsm` for classic SIM or the full USIM AID in hexadecimal, the two-digit hexadecimal method identifier (`00` through `FE`), the call comparison and the supplementary service comparison. Duplicate ICCID, application and method combinations or malformed rows prevent opening the identity.

```text
89000123456789012341	gsm	42	prefix	exact
89000123456789012341	a0000000871002ff49ff0589	42	exact	prefix
```

Both comparisons require matching TON/NPI and ignore digits starting with the DTMF separator (`C`). A stored `D` matches one decimal digit. With `exact` the lengths must match. With `prefix` the requested number can have additional digits. For example, when +12 references method `42` in the first row, the card bars calls to +123 and permits supplementary service requests for +123.

The [card](../../crates/vesta-card/src/cat/call_control.rs) handles the default method itself. A referenced EF.CMI value of `FF` selects the default for classic SIM and denotes an empty field on USIM. An unconfigured explicit method returns `6F00` on classic SIM or `6985` on USIM. [APDU and restart test](../../crates/vesta-host/src/restart_tests/network_apps.rs)

## ISIM HTTP Digest

For a non-3GPP access test, put `isim-digest.tsv` in the directory passed to `vesta serve --identity-dir`. Keep the file private to the service account. Use one tab-separated row per subscription and realm, with no header. The six fields are the 19- or 20-digit ICCID, full ISIM AID in hexadecimal, realm, request method, request URI and the 32 hexadecimal digits of MD5(`username:realm:password`). Treat this last value as a password. Duplicate ICCID, AID and realm combinations or malformed entries prevent opening the identity.

The following row uses the public [RFC 2617 §3.5 example credentials](https://www.rfc-editor.org/rfc/rfc2617.html#section-3.5) with the `VESTA-ISIM-DIGEST.der` lab Profile.

```text
89000123456789012341	a0000000871004ff49ff0589	testrealm@host.com	GET	/dir/index.html	939e7578ed9e3c518a452acee763bce9
```

The terminal supplies the realm, nonce and client nonce in AUTHENTICATE as specified in [TS 31.103 §§5.2.10 and 7.1.2.2](https://www.3gpp.org/ftp/Specs/archive/31_series/31.103/31103-h00.zip). The [Linux provider](../../crates/vesta-host/src/identity/isim_digest.rs) uses the configured method and URI for the first request of a new nonce with [MD5-sess and qop=auth](https://www.rfc-editor.org/rfc/rfc2617.html#section-3.2.2.1), nonce count `00000001`. It returns the response as 32 lowercase ASCII hex digits and the session H(A1) as 16 octets. Subsequent HTTP requests using the same nonce are outside this provider's scope.

The card checks IST service 3 and the application PIN. A missing credential returns `9864`. The host reloads the file on each open. The file lives outside the card database, so remove its row when retiring a subscription. [APDU and restart test](../../crates/vesta-host/src/restart_tests/network_apps.rs)

## EAP-MD5

The [Linux test provider](../../crates/vesta-host/src/identity/eap.rs) handles Identity, Notification and MD5-Challenge with AUTHENTICATE (`88` or `89`). Use only disposable lab credentials. [RFC 3748 §5.4](https://www.rfc-editor.org/rfc/rfc3748.html#section-5.4) defines a one-way method without key derivation or replay protection. The provider supplies no MSK or EMSK.

Configure `eap-md5.tsv` in the identity directory, private to the service account. Each tab-separated row contains a decimal ICCID, full hexadecimal AID, hexadecimal DF.EAP FID, hexadecimal P2 key reference (`00` or `81` through `9F`), UTF-8 identity of 1–234 bytes and a nonempty test secret encoded as hexadecimal octets. The file has no header. Duplicate keys or malformed rows prevent opening the identity. The following example matches the [TS.48 test extension](../../crates/vesta-host/src/restart_tests/network_apps.rs).

```text
89000123456789012341	a0000000871002ff49ff0589	6d34	00	lab@example.org	736563726574
```

The Profile must map type 4 to the selected DF in EF.DIR and include EF.EAPSTATUS. After application selection and PIN verification, the [card](../../crates/vesta-card/src/dispatch/eap.rs) tracks the exchange per port, AID and DF. READ BINARY reports status `00` before authentication, `01` during the exchange, `02` on success and `03` after failure. Optional EF.CurID exposes the permanent identity after success when it fits. Application reselection, reset and Profile switches discard the volatile exchange. Suspension is unavailable while the state is retained. The host reads credentials on each open.

EF.DIR and the EAP packet may use either a one-byte method type or its expanded IETF form. For example, `04` and `FE 00 00 00 00 00 00 04` select the same method. Listing both for one application is a duplicate. Nonzero vendor IDs remain distinct. The card passes the original packet to the backend and checks the response against the selected method. Expanded Nak uses its own list format as specified in [RFC 3748 §§5.3 and 5.7](https://www.rfc-editor.org/rfc/rfc3748.html#section-5.7).

For INS `89`, send the EAP packet in BER object `53`. The [block transport](../../crates/vesta-card/src/naa/authentication.rs) returns `63F1` for an incomplete request and `62F3` for a complete one. The first response request starts authentication. Further blocks use `62F1` until the last response returns `9000`. Retransmission of a response block uses cached bytes. The [APDU tests](../../crates/vesta-card/tests/eap.rs) use a stub for long packets and verify that selecting the application again clears the transfer.

Unconfigured methods return `6A81`. Ignored packets return `6200`, and an accepted Failure packet returns `9862`. For EAP-MD5 and EAP-SIM, admission checks the credentials against EF.ICCID, the application AID and DF. Mandatory EAP-SIM also requires a USIM with GSM access (UST service 38) and AKA parameters. Reopening an installed Profile skips the external credential check. Removing the credentials leaves the Profile installed and authentication returns `6A81`. See [ETSI TS 102 310 §§5–7](https://www.etsi.org/deliver/etsi_ts/102300_102399/102310/09.01.00_60/ts_102310v090100p.pdf) and [RFC 1994 §4.1](https://www.rfc-editor.org/rfc/rfc1994.html#section-4.1).

## EAP-AKA

Linux advertises `eapClient(13)` by default. For a Profile that requires EAP, the [interpreter](../../crates/vesta-profile/src/eap.rs) checks every EF.DIR method and DF binding at PE-End, including directories created through Generic File Management. Each DF must have a usable EF.EAPSTATUS. Each PE-EAP must match an advertised DF. A missing or unsupported binding returns status 10 at the mandatory service in the Profile Header.

For method 23, select the IMSI-based USIM and its DF.EAP, satisfy the application PIN requirements and use AUTHENTICATE with P2 `00` or `81`. The permanent identity starts with `0` followed by the IMSI and the WLAN realm. EF.AD selects the MNC length. A two-digit MNC has a leading zero in the realm. The client uses the selected USIM's existing UMTS authentication backend and sequence state without a separate credential file.

The permanent-identity client supports full authentication, identity checkcodes, synchronization failure, retransmission and protected result indications. It exposes session keys after EAP-Success through EF.EAPKEYS under the same file access conditions as EAP-SIM. Reselecting the application or changing its USIM identity ends the session and discards its queued responses on every logical channel. Pseudonyms and fast EAP-AKA re-authentication are outside this implementation. [RFC 4187 client](../../crates/vesta-card/src/dispatch/eap/sim/aka.rs) · [APDU tests](../../crates/vesta-card/tests/eap.rs) · [TS.48 restart test](../../crates/vesta-host/src/restart_tests/network_apps.rs) · [RFC 4187 §§4–10](https://www.rfc-editor.org/rfc/rfc4187#section-4)

With no active EAP-SIM or EAP-AKA exchange, EF.EAPSTATUS reads as `00` and EF.CurID reads as `FF` throughout. EF.EAPKEYS returns its personalized contents, including keys supplied by the Profile. During an exchange it reads as `FF` until successful authentication makes the derived keys available. [ETSI TS 102 310 §§7.1, 7.2 and 7.5](https://www.etsi.org/deliver/etsi_ts/102300_102399/102310/09.01.00_60/ts_102310v090100p.pdf) · [TCA EAP template trace](../../crates/vesta-testkit/fixtures/tca/eap-template.apdus)

## EAP-SIM

Configure a permanent identity in `eap-sim.tsv` for the selected USIM and DF.EAP. The five tab-separated fields are ICCID, AID, DF.EAP FID, key reference and the permanent identity (the digit 1 followed by the IMSI and an optional realm). The GSM credentials come from the USIM. [Identity format](https://www.rfc-editor.org/rfc/rfc4186#section-4.2.1.6)

```text
89000123456789012341	a0000000871002ff49ff0589	6d34	00	1244070100000001@eapsim.foo
```

EF.DIR selects method 18. The client negotiates version 1, supplies a fresh nonce, verifies the server MAC and responds using two or three distinct GSM triplets. Retransmitted requests reuse the previous response. The client handles protected result indications when requested. After EAP-Success the Linux host commits the pseudonym and next fast re-authentication identity supplied in authenticated encrypted attributes. The binding includes the ICCID, AID, DF.EAP, key reference and configured permanent identity. A subsequent exchange can use the saved identity after a process restart. The card verifies the fast re-authentication counter and derives new session keys from the server nonce. [RFC 4186 §§4–10](https://www.rfc-editor.org/rfc/rfc4186#section-4)

After EAP-Success, EF.EAPKEYS (4F01) exposes the 64-byte MSK and EMSK with tags 80 and 81, subject to the EF's access conditions. A 132-byte EF can hold both keys. Application reselection, Profile switching and reset clear the exchange and keys. The card test exercises the Appendix A exchange including segmented AUTHENTICATE, retransmission, EAP-Success and READ BINARY. [APDU test](../../crates/vesta-card/tests/eap.rs)

The independent Linux peer exercises a TS.48 USIM through USB/IP and CCID across five host process starts. It verifies protected success, compares the full and fast MSK and EMSK byte-for-byte, checks retransmission and stale-counter handling, then selects the saved pseudonym after reopening. Run the check with the pySim environment and public fixtures used for the download tests. [Linux peer](../../crates/vesta-testkit/tools/check-eap-sim.py) · [Host regression](../../crates/vesta-host/src/restart_tests/network_apps.rs)

```sh
python crates/vesta-testkit/tools/check-eap-sim.py --vesta target/debug/vesta --lab "$VESTA_TEST_LAB"
```
