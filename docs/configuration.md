# Configure a card

`vesta init DB EID` stores factory settings in a new database. `vesta serve DB` opens that database with the [reader](reader.md) and credentials you supply for this run. Run `vesta init --help` or `vesta serve --help` for the options available in your build.

## Personalize a new card

By default the card has a single port and no profiles. Add these options to the [initialization command](running.md#initialize-a-card) as needed.

| Option | Effect |
| --- | --- |
| `--factory-test-profile TEST.der` | Preinstall an unprotected DER test profile in the disabled state. Repeat for additional profiles with distinct ICCIDs. Use `vesta inspect TEST.der` to check the ICCID. |
| `--rat GetRatResponse.der` | Load a complete Rules Authorisation Table (BF43 DER). The default empty table allows profiles without profile policy rules. |
| `--removable` | Create a removable card with a discrete tamper-resistant element (TRE). Requires `--root-ds` and a single port. |
| `--discrete-tre`, `--integrated-tre LABEL` or `--integrated-tre-remote-memory LABEL` | Choose one TRE type. The integrated options take a platform label. |
| `--factory-umpc HEX` | Set the five bytes of EF.UMPC, for example `1e0a010000`. Use `1e0a020000` for SUSPEND UICC on a single-port card. Without this option, the card uses the enabled profile's file when available. |
| `--factory-env-classes TA-HA` | Set EF.ENV-CLASSES and the corresponding temperature and humidity flags. |

### Multiple enabled profiles

With `rsp-v3`, use one of the following options to set **2–32 total ports** on a non-removable card. The terminal selects logical interfaces through the same CCID slot.

| Option | Port assignment |
| --- | --- |
| `--mep-b-ports COUNT` | All ports can host profiles. |
| `--mep-a1-ports COUNT` | Port 0 is reserved for ISD-R. The LPA selects the profile port. |
| `--mep-a2-ports COUNT` | Port 0 is reserved for ISD-R. The card assigns the profile port. |

### Certification and discovery

**SGP.22 v3.1 requires `--certification-data PLATFORM_LABEL DISCOVERY_BASE_URL`.** For v2.5, supply it when the platform has a Digital Letter of Approval (DLOA). Use the label in the registrar and pass an empty URL (`''` in a POSIX shell) to use only the default registrar. See the [initialization example](running.md#initialize-a-card).

| Option | Value and behavior |
| --- | --- |
| `--pp-version HEX` | Three-byte Protection Profile version, for example `010000`. Defaults to `FFFFFF` (Field-Test). |
| `--sas-accreditation-number NUMBER` | EUM's SAS-UP accreditation number, up to 64 Unicode characters. Defaults to an empty string. |
| `--additional-euicc-info HEX` | Up to 32 bytes of EUM data. In v3, an empty string includes an empty field in EUICCInfo2. Omitting the option omits the field. |
| `--root-ds FQDN [FQDN ...]` | Root SM-DS addresses. V2 reports a single root. |
| `--default-dp FQDN` | Factory SM-DP+ address. Optionally add `--default-dp-ci HEX` with a 20-byte CI public key identifier (40 hex digits). |

Changes to the default SM-DP+ address made by the LPA survive restarts. The `resetDefaultSmdpAddress` option of eUICCMemoryReset restores the factory address and CI identifier together. Configuring an address does not establish trust in that server.

### GBA local keys

Set `--gba-local-key-slots COUNT` to allow 1–255 keys per USIM or ISIM (default 8). Repeat `--gba-local-key-rule TERMINAL_ID TERMINAL_APP_ID UICC_APP_ID` to authorize specific combinations. Each identifier is hexadecimal. A single `-` matches any identifier in that position.

For example, `--gba-local-key-rule - 706c6174666f726d 706c6174666f726d` allows any terminal using `platform` for both application IDs. Without rules, derivation depends on the current application's EF.NAFKCA and the authenticated Key Centre. See the [card interface](design/card-api.md).

## Download identities

Without signing credentials, you can read the EID and manage local profiles. EUICCInfo1 and EUICCInfo2 return `6985`. To enable downloads, use the EID in the eUICC certificate and pass `--identity-dir DIR` with **one** server policy each time you run `serve`.

| Policy | When to use it |
| --- | --- |
| `--smdp-address ADDRESS` | Select a configured SM-DP+. A test address may include an HTTPS port. See the [public test identity example](references/gsma/README.md#ccid-test-identity). |
| `--trusted-ci` | Accept servers under configured certificate issuers (CIs). Use a dedicated identity directory with a root at `rsp-roots/<name>/ci.der` for each authorized CI. Omit all server-specific files and directories. |

Keep the directory private to the service account. The card needs `ci.der`, `eum.der`, `euicc.der` and the matching `euicc-key.pem`, or a [token](#use-a-token-or-multiple-signing-credentials) in place of the PEM key. RSP v2 requires a Variant O signing credential. If you have only v3 credentials, use an `rsp-v3` build.

### Provision multiple servers

With `--smdp-address`, put the primary server's files at the top level. Additional servers use the directories below. Addresses must be unique within each role.

| Role | Additional server directory | Pinned certificates | Service identifier for leaf rotation | Optional root |
| --- | --- | --- | --- | --- |
| SM-DP+ | `smdp/<address>/` | `dpauth.der` and `dppb.der` | `dp-oid.der` | `server-ci.der` |
| SM-DS | `smds/<address>/` | `dsauth.der` | `ds-oid.der` | `ds-ci.der` |

For a top-level SM-DS, also supply its address in `ds-address`. The primary SM-DP+ defaults to the card's CI. Other services default to the primary SM-DP+ root. Include intermediate certificates as needed. To allow leaf rotation, use a complete DER-encoded ASN.1 OBJECT IDENTIFIER for the service in place of its pins.

### Use a token or multiple signing credentials

For PKCS#11, add `--pkcs11 MODULE SERIAL KEY_ID PIN_FILE` to the identity options. Use the absolute path to a trusted provider, the token serial number and the hexadecimal CKA_ID of a unique, sensitive, non-extractable EC signing key matching the eUICC certificate. Restrict the PIN file to the service account. **Every byte counts, including a trailing newline.**

For several signing credentials with the same EID, keep the preferred set at the top level. Add each extra set under `signing/<name>/` with its own card certificate chain and either `euicc-key.pem` or `pkcs11-key-id` (hexadecimal CKA_ID on the same token). Keep the credentials used at installation available for later management notifications.

## Subscription services

The host reads [optional issuer settings](design/sim-coverage.md#optional-linux-identity-files) from the identity directory each time the card opens.

| File | Service |
| --- | --- |
| `bdn.tsv` | [Barred dialling number comparisons](design/sim-coverage.md#barred-dialling-numbers) for classic SIM and USIM |
| `isim-digest.tsv` | [ISIM service 3 HTTP Digest](design/sim-coverage.md#isim-http-digest) for the first request with a new nonce and a configured method and URI |
| `eap-sim.tsv` | [EAP-SIM full and fast authentication](design/sim-coverage.md#eap-sim) with a USIM, DF and permanent identity |
| `eap-md5.tsv` | [EAP-MD5 test credentials](design/sim-coverage.md#eap-md5) for a specific subscription, application, DF and key reference |
