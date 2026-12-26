# Configure a Linux test card

Choose factory settings with `vesta init DB EID`. Supply credentials and reader options each time you start `vesta serve`. See `target/debug/vesta init --help` and `target/debug/vesta serve --help` for the complete option lists.

## Download identities

For remote provisioning, pass `--identity-dir DIR --smdp-address ADDRESS` to `serve`. Use an EID that matches the eUICC certificate. Without signing credentials you can read the EID and manage local profiles. EUICCInfo1 and EUICCInfo2 return `6985` in that configuration. [Start a card with the public test identity](references/gsma/README.md#ccid-test-identity)

The default v2 download encoding requires a Variant O signing credential. Build with `--no-default-features --features rsp-v3` for a card provisioned exclusively with v3 signing credentials.

The identity directory holds the card's signing credentials in `ci.der`, `eum.der`, `euicc.der`, and `euicc-key.pem`. The host uses `ci.der` to validate the EUM certificate chain. Pin the SM-DP+ leaf certificates with `dpauth.der` and `dppb.der`, or identify a service allowed to rotate its leaf certificates with `dp-oid.der`.

If the SM-DP+ uses a different root, supply `server-ci.der`. The SM-DS uses the SM-DP+ root by default. Supply `ds-ci.der` to override it. EUICCInfo1, EUICCInfo2, and GetEuiccConfiguredData expose the server verification roots to the LPA, listing the SM-DP+ root first and each key identifier once. [Host identity implementation](../crates/vesta-host/src/identity.rs)

### Provision multiple servers

Place each SM-DP+ server's `dpauth.der` and `dppb.der` under `smdp/<address>/` and each SM-DS server's `dsauth.der` under `smds/<address>/`. To enable certificate rotation, place `dp-oid.der` or `ds-oid.der` in the corresponding service directory. Each file holds one complete DER-encoded ASN.1 OBJECT IDENTIFIER. Each directory may include a role-specific root and intermediate certificates. The default root is the primary SM-DP+ root. Authentication selects the server by role and address. Addresses must be unique within each role. A lab SM-DP+ address may include an HTTPS port. [Profile download and authentication](design/profile-download.md)

To trust new SM-DP+ and SM-DS services by certificate issuer (CI), start Vesta with `vesta serve DB --listen-address 127.0.0.1:3240 --identity-dir IDENTITY_DIR --trusted-ci`. Use a dedicated identity directory containing the card signing credentials and a root certificate at `rsp-roots/<name>/ci.der` for each authorized CI. The card verifies certificate usage, the path in issuer order as supplied in the request, and the service signature. It retains the service OID and issuer path for the session. [Interoperability tests](design/interoperability.md)

### Use a token or multiple signing credentials

On Linux, add `--pkcs11 MODULE SERIAL KEY_ID PIN_FILE` to the `serve` identity options to sign with a token. Supply the absolute path to a trusted PKCS#11 module, the token serial number, and the hexadecimal CKA_ID. Restrict the PIN file to the service account. Its contents are the raw PIN bytes, including any trailing newline. The host opens a read-only session, locates a unique sensitive, non-extractable EC signing key by ID, and checks its signature on a random challenge against the eUICC certificate. The identity directory then needs only certificates and configuration. [PKCS#11 implementation](../crates/vesta-host/src/identity/token.rs)

To use several sets of signing credentials for one EID, keep the preferred credentials at the top level. Place additional sets under `signing/<name>/`, each with `euicc.der`, `eum.der`, `ci.der`, and any intermediate certificates required by the chain. For PEM keys, each directory supplies its own `euicc-key.pem`. For PKCS#11, the command-line KEY_ID selects the preferred key and each additional directory's `pkcs11-key-id` contains the hexadecimal CKA_ID of its key on the same token. Management notifications for a downloaded profile use the credentials selected at installation. [Credential selection and restart behavior](design/profile-download.md)

## Subscription services

The host reads optional issuer settings from the identity directory on each open. Keep these files private to the service account.

| File | Test functionality |
| --- | --- |
| `bdn.tsv` | [Barred dialling number comparisons](design/sim-coverage.md#barred-dialling-numbers) for classic SIM and USIM |
| `isim-digest.tsv` | [ISIM service 3 HTTP Digest](design/sim-coverage.md#isim-http-digest) for the first request with a new nonce and a configured method and URI |
| `eap-sim.tsv` | [EAP-SIM full and fast authentication](design/sim-coverage.md#eap-sim) with a USIM, DF and permanent identity |
| `eap-md5.tsv` | [EAP-MD5 test credentials](design/sim-coverage.md#eap-md5) for a specific subscription, application, DF and key reference |

## Personalize a new card

Use a fresh database path. After an incompatible format change, preserve the original database and initialize a new one. [Database schema](../crates/vesta-host/src/storage/schema.rs)

| Option | Effect |
| --- | --- |
| `--mep-b-ports COUNT`, `--mep-a1-ports COUNT`, or `--mep-a2-ports COUNT` | With `rsp-v3`, create a card with 2–32 total ports. The default is one port. MEP-A1 and MEP-A2 reserve port 0 for ISD-R. The LPA selects the target profile port for A1 and the card allocates it for A2. The terminal negotiates and selects an LSI through the same CCID slot and enables profiles per port. [Linux multi-port check](../crates/vesta-testkit/tools/check-mep.py) |
| `--rat GetRatResponse.der` | Set the factory Rules Authorisation Table (RAT) from a complete BF43 DER object. The default empty table allows installation of profiles without profile policy rules (PPRs). [Profile policy authorization](design/profile-download.md) |
| `--factory-umpc 1e0a010000` | Set the five bytes of EF.UMPC under the MF (2F08, SFI 8). This example advertises 30 mA maximum current, a ten-second timeout, and high idle current with the clock stopped. An empty card returns the factory value. An enabled profile on the current port can extend the timeout in the second byte. Without this option the terminal reads EF.UMPC from the enabled profile when available. [Card file interface](design/card-api.md) |
| `--factory-umpc 1e0a020000` | Advertise SUSPEND UICC on a single-port Linux card. A one-time token restores native USIM and Java Card applet sessions after power-up. Tests cover cold reattachment from T=1 to T=0 and back, including logical channels, file selection, record pointers, PIN state, and transient applet arrays. [Suspension and recovery](design/interoperability.md) |
| `--factory-env-classes TA-HA` | Personalize the environmental classes. The terminal reads `TA-HA` from EF.ENV-CLASSES under the MF (2F07, SFI 7) and the temperature and humidity flags from the MF's FCP. [ETSI TS 102 671 §5](https://www.etsi.org/deliver/etsi_ts/102600_102699/102671/17.00.00_60/ts_102671v170000p.pdf#page=10) |
| `--gba-local-key-slots 8` | Set the number of local keys each USIM or ISIM can store (1–255, default 8). |
| `--gba-local-key-rule TERMINAL_ID TERMINAL_APP_ID UICC_APP_ID` | Repeat to authorize terminal and application combinations. Each argument is hexadecimal. A single `-` matches any identifier in that position. For example, `--gba-local-key-rule - 706c6174666f726d 706c6174666f726d` allows any terminal using `platform` for both application IDs. Without rules, derivation depends on the current application's EF.NAFKCA and the authenticated Key Centre. [GBA card interface](design/card-api.md) |
| `--factory-test-profile TEST.der` | Preinstall an unprotected DER Profile Package. Repeat for additional profiles with distinct ICCIDs. The host validates PIN personalization and test authentication parameters, then commits the profiles and installation state with the new card. Factory test profiles start disabled. [Profile management and recovery](design/card-api.md) |

### Certification and discovery

- `--certification-data '1.3.6.1.4.1.32473/Lab eUICC v1' 'https://registrar.example/platform'` sets the platform label and DLOA registrar discovery address reported in EUICCInfo2 by the `rsp-v3` build. Pass `''` for the second argument to use only the default registrar. The defaults are a sample platform label and an empty address. [SGP.22 §4.3](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf) · [GlobalPlatform DLOA §§7.1.1–7.1.2](https://globalplatform.org/wp-content/uploads/2015/12/GPC_DigitalLetterOfApproval_v1.0.pdf#page=44)
- `--pp-version 010000` sets the three Protection Profile version bytes in EUICCInfo2. The emulator defaults to `FFFFFF` (Field-Test). The signing certificate does not specify the version. Changing identities leaves this factory setting intact.
- `--sas-accreditation-number NUMBER` writes the EUM's SAS-UP accreditation number to EUICCInfo2 for LPA queries and mutual authentication. It accepts up to 64 Unicode characters and defaults to an empty string.
- `--additional-euicc-info HEX` supplies up to 32 bytes of EUM personalization data as two hexadecimal digits per byte. With `rsp-v3`, an empty string returns a zero-length `additionalEuiccInfo` in EUICCInfo2. Omitting the option omits the field. [SGP.22 §4.3](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf)
- `--default-dp FQDN` sets the factory default SM-DP+. Optionally set its CI public key identifier with `--default-dp-ci HEX` (20 bytes, 40 hexadecimal digits). Changes the LPA makes to the address survive ordinary resets and host restarts. The `resetDefaultSmdpAddress` bit of eUICCMemoryReset restores the factory address and CI identifier together. [SGP.22 §§5.7.3–4 and 5.7.19](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf)
- `--root-ds FQDN [FQDN ...]` provisions Root SM-DS addresses. For a removable card, use `vesta init card.db EID --removable --root-ds root.example`. This form factor requires at least one valid root address, a single port, and a discrete TRE. The optional `ds-address` and `dsauth.der` in the identity directory specify a lab SM-DS address and signing certificate for mutual authentication and ES10a.VerifySmdsResponse.
