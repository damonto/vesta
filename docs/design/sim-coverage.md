# SIM application coverage

Select the application on the intended channel, check its service table and satisfy the file's access conditions. An installed file can still be inaccessible to a terminal.

| Application | What to check | Tests |
| --- | --- | --- |
| Classic SIM | DF.GSM and DF.TELECOM navigation, record updates, CHV state, invalidation and rehabilitation | [Navigation](../../crates/vesta-card/tests/pin_status/classic_navigation.rs) · [Network files](../../crates/vesta-card/tests/classic_network_efs.rs) |
| USIM | EF.UST and EF.EST for each AID, PIN and ADM updates, shared access rules and cold reset | [5GS services](../../crates/vesta-card/tests/pin_status/usim_5gs_services.rs) · [Dialling files](../../crates/vesta-card/tests/usim_dialling.rs) |
| ISIM | EF.IST for each AID, including service 3 for HTTP Digest and service 8 for SMS-PP delivery | [ISIM files](../../crates/vesta-card/tests/isim_files.rs) · [SMS](../../crates/vesta-card/tests/isim_sms.rs) |
| CSIM | Service table, negotiated operations, segmented downloads and isolation from a USIM on the same profile | [NAM procedures](../../crates/vesta-card/tests/csim_nam.rs) |

## Optional Linux identity files

Place the files below in the directory passed to `vesta serve --identity-dir`. Keep the directory private to the service account and use disposable test credentials. The host reads the files each time it opens the identity. Remove a subscription's rows when retiring it. They live outside the card database.

Use UTF-8 with **literal tabs**, one row per binding, no header and no blank lines. Start each row with a 19- or 20-digit decimal ICCID and the full application AID in hexadecimal, or `gsm` where indicated. Malformed rows and duplicate bindings prevent the identity from opening.

| File | Unique binding within the file |
| --- | --- |
| [`bdn.tsv`](#barred-dialling-numbers) | ICCID, application and method |
| [`isim-digest.tsv`](#isim-http-digest) | ICCID, ISIM AID and realm |
| [`eap-md5.tsv`](#eap-md5) | ICCID, AID, DF.EAP file ID and key reference |
| [`eap-sim.tsv`](#eap-sim) | ICCID, USIM AID, DF.EAP file ID and key reference |

[EAP-AKA](#eap-aka) uses the selected USIM's credentials without a separate file. The [host tests](../../crates/vesta-host/src/restart_tests/network_apps.rs) cover APDU behavior and reopening.

## Barred dialling numbers

Each `bdn.tsv` row contains the ICCID, `gsm` or a USIM AID, the two-digit hexadecimal method ID (`00`–`FE`), the call comparison and the supplementary service comparison.

```text
89000123456789012341	gsm	42	prefix	exact
89000123456789012341	a0000000871002ff49ff0589	42	exact	prefix
```

Both [comparison methods](../../crates/vesta-host/src/identity/bdn.rs) require matching TON/NPI and ignore digits from the DTMF separator (`C`) onward. A stored `D` matches one decimal digit. With `exact`, lengths must match. With `prefix`, the requested number may have trailing digits. For example, the first rule applied to a stored +12 bars calls to +123 and permits supplementary service requests for +123.

The [card](../../crates/vesta-card/src/cat/call_control.rs) handles the default method. EF.CMI value `FF` selects the default on classic SIM and denotes an empty field on USIM. An unconfigured explicit method returns `6F00` on classic SIM or `6985` on USIM.

## ISIM HTTP Digest

Each `isim-digest.tsv` row contains the ICCID, ISIM AID, realm, request method, request URI and the 32 hexadecimal digits of MD5(`username:realm:password`). Treat this last field as a password. The example uses [public RFC 2617 credentials](https://www.rfc-editor.org/rfc/rfc2617.html#section-3.5).

```text
89000123456789012341	a0000000871004ff49ff0589	testrealm@host.com	GET	/dir/index.html	939e7578ed9e3c518a452acee763bce9
```

Enable IST service 3 and satisfy the application PIN requirements. The terminal supplies the realm, nonce and client nonce in AUTHENTICATE. A missing credential returns `9864`.

The [provider](../../crates/vesta-host/src/identity/isim_digest.rs) handles only the first request for a new nonce with the configured method and URI, `MD5-sess`, `qop=auth` and nonce count `00000001`. It returns the response as 32 lowercase ASCII hex digits and the session H(A1) as 16 octets.

## EAP authentication

The Linux card advertises `eapClient(13)`. For a profile that requires EAP, the [installer](../../crates/vesta-profile/src/eap.rs) checks every EF.DIR method and DF.EAP binding, including directories created by Generic File Management. Each directory needs a usable EF.EAPSTATUS. A missing or unsupported binding returns status 10 at the mandatory service in the profile header.

- Configure EAP-MD5 and EAP-SIM credentials before installing a profile that requires them. Reopening an installed profile skips this check. Removing its credentials leaves the profile installed and causes authentication to return `6A81`.
- In both [credential files](../../crates/vesta-host/src/identity/eap.rs), encode the two-byte DF.EAP file ID and one-byte P2 key reference (`00` or `81`–`9F`) in hexadecimal. Identities cannot include whitespace or control characters.
- Select the application and DF.EAP, satisfy the PIN requirements and send AUTHENTICATE (`88` or `89`). EF.DIR accepts compact and expanded IETF method types. Listing both forms of the same method for an application counts as a duplicate.

### Status and session keys

Read EF.EAPSTATUS to distinguish idle (`00`), in progress (`01`), success (`02`) and failure (`03`). An ignored packet returns `6200` and an accepted Failure packet returns `9862`. For segmented AUTHENTICATE (`89`), wrap the packet in BER object `53`. The [transport](../../crates/vesta-card/src/naa/authentication.rs) reports `63F1` for an incomplete request and `62F3` when ready. Request another response block on `62F1`. The last block returns `9000`.

For EAP-SIM and EAP-AKA, EF.EAPKEYS returns its personalized contents while idle and `FF` during authentication. After EAP-Success, a 132-byte file can hold both 64-byte keys, the MSK (tag `80`) and EMSK (tag `81`), subject to file access conditions. Reselection, reset and profile switching clear the volatile exchange and derived keys. See the [card implementation](../../crates/vesta-card/src/dispatch/eap.rs), [APDU tests](../../crates/vesta-card/tests/eap.rs) and [ETSI TS 102 310 §§5–7](https://www.etsi.org/deliver/etsi_ts/102300_102399/102310/09.01.00_60/ts_102310v090100p.pdf).

## EAP-MD5

Map method 4 to the selected DF.EAP. Each `eap-md5.tsv` row contains the ICCID, AID, DF.EAP file ID, key reference, UTF-8 identity (1–234 bytes) and a nonempty hexadecimal test secret.

```text
89000123456789012341	a0000000871002ff49ff0589	6d34	00	lab@example.org	736563726574
```

The provider handles Identity, Notification and MD5-Challenge. Use this method only for tests. [EAP-MD5](https://www.rfc-editor.org/rfc/rfc3748.html#section-5.4) provides one-way authentication without replay protection or session keys.

## EAP-SIM

Map method 18 to the selected DF.EAP. Mandatory EAP-SIM requires a USIM with GSM access (UST service 38) and AKA parameters. Each `eap-sim.tsv` row contains the ICCID, USIM AID, DF.EAP file ID, key reference and permanent identity. Start the identity with `1`, followed by the 5–15 digit IMSI and an optional `@realm`. The entire identity must fit in 208 bytes.

```text
89000123456789012341	a0000000871002ff49ff0589	6d34	00	1244070100000001@eapsim.foo
```

The client uses the USIM's GSM credentials for [EAP-SIM full authentication](https://www.rfc-editor.org/rfc/rfc4186#section-4). After EAP-Success, the host saves the pseudonym and fast re-authentication identity supplied by the server. Reuse after restart requires the same subscription, USIM, DF.EAP, key reference and permanent identity.

The [independent USB/IP peer](../../crates/vesta-testkit/tools/check-eap-sim.py) checks full and fast authentication, protected success, key export, retransmission, stale counters and saved identities after reopening.

## EAP-AKA

Map method 23 to the selected IMSI-based USIM and use P2 `00` or `81`. The [permanent identity](https://www.rfc-editor.org/rfc/rfc4187#section-4) starts with `0`, followed by the IMSI and WLAN realm. EF.AD selects the MNC length. The realm pads a two-digit MNC with a leading zero.

The [client](../../crates/vesta-card/src/dispatch/eap/sim/aka.rs) uses the USIM's UMTS authentication backend and sequence state. It supports full authentication, identity checkcodes, synchronization failure, retransmission and protected results. Pseudonyms and fast EAP-AKA re-authentication are unsupported. Changing the USIM identity clears the session and queued responses on every channel.

## USIM identity for 5G NSWO

[GET IDENTITY](https://www.etsi.org/deliver/etsi_ts/131100_131199/131102/17.18.00_60/ts_131102v171800p.pdf) in the 5G NSWO context (`80 78 00 02 00`) requires the selected USIM, PIN access and EF.UST services 124, 125 and 142. Service 130 selects a non-IMSI SUPI.

For an IMSI, the [calculator](../../crates/vesta-aka/src/suci.rs) builds the `5gc-nswo` realm from the MCC and MNC. For a network-specific identifier, it preserves the configured NAI realm, including any SNPN identity. A registered calculator supplies the complete non-IMSI SUCI TLV. The [APDU and reopen test](../../crates/vesta-host/src/restart_tests/profile_templates.rs) covers both card responses. WLAN authentication is outside its scope.

## Directory PIN status in SAIP v2

Vesta accepts a complete C6 status template in place of the key list and rebuilds the bitmap from live PIN state on SELECT.

A v2 package can copy the USIM list of local PIN2 (`81`) followed by the MF list including PIN1 (`01`) to DF.TELECOM and another physical DF under MF. If the USIM defines its own PIN and the two directories lack local PIN context, Vesta omits the copied PIN2 in their templates. A link to the same directory does not count as a second copy. The [PIN tests](../../crates/vesta-card/tests/pin_status.rs) check that VERIFY returns `6A88` outside the USIM and v3 rejects the missing definition.

## Linked elementary files in SAIP v2

Vesta accepts `proprietaryEFInfo` (`A5`) before `linkPath` (`C7`) if `A5` is empty or contains a single one-byte `C0` field with the lower six bits clear. The linked EF inherits both flags from its backing file. Reversed order, duplicates and reserved bits fail admission. SAIP v3 rejects `A5` on a linked EF. See the [generic file tests](../../crates/vesta-profile/tests/ts48.rs).
