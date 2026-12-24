# Vesta

Vesta is a consumer eUICC emulator written in Rust. An external Local Profile Assistant (LPA) handles ES9+ over HTTPS and sends ES10 APDUs to the emulated card. On Linux, Vesta exports a single-slot CCID reader over USB/IP for use with the kernel's virtual USB host controller and PC/SC.

Linux interoperability tests cover downloading, installing, and enabling profiles over CCID with a controlled osmo-smdpp server and a public sysmocom order. The ISD-R SELECT response advertises a minimum specification version number (SVN) of 2.1.0. With a download identity, ES10b EUICCInfo1 and EUICCInfo2 report a minimum of 2.1.0 and a maximum of 3.1.0. Without a signing identity these two queries return `6985`. GetEID and local Profile management remain available. Windows and macOS support is deferred. [Interoperability results and reproduction steps](docs/design/interoperability.md)

EUICCInfo2 advertises SAIP 2.3.1 as the base Profile Package version and 3.3.1 as an additional version. The card uses TERMINAL CAPABILITY on the command port for enterprise and LPA Proxy installation checks. [Capability negotiation and installation policy](docs/design/profile-download.md#capability-negotiation-and-installation-policy) · [Annex K results and four CSIM fixture discrepancies](docs/design/tca-annex-k.md#reproduce-the-installation-checks)

The [SGP.23-1 sequence report](docs/design/sgp23-card-cases.md#sequence-reports) covers SEP, MEP-A1, MEP-A2 and MEP-B over a software reader. It distinguishes mandatory checks from those that depend on additional options. Full SGP.22 v3.1 conformance remains unverified. The Linux USIM supports enhanced AKA resynchronisation for Milenage and TUAK when enabled in EF.eAKA. Linux Security Domains implement SCP11a/c, with S8 and S16, and enforce SCP11c certificate authorizations. [Protocol coverage](docs/design/profile-download.md#scp11-and-s16) The card API and [Linux `serve --ecat-endpoint FILE`](docs/design/ecat.md#linux-reader) support secured eCAT with a pre-shared key, AES-CMAC and optional AES-CBC encryption.

## Build and run

On a Linux host with Rust, a C compiler, pkg-config, and the OpenSSL development libraries, run the following from the repository root.

```sh
cargo build --locked --workspace
cargo test --locked --workspace
target/debug/vesta init card.db 89049032123451234512345678901235
target/debug/vesta serve card.db --listen-address 127.0.0.1:3240
```

Use `vesta --help` for a list of commands by purpose. Use `vesta init --help` for factory options or `vesta serve --help` for reader and identity options.

Supply a 32-digit EID when creating a card. For download tests, the EID must match the eUICC certificate. Pass the identity directory with `--identity-dir` and the expected server address with `--smdp-address`. See the [GSMA test identity example](docs/references/gsma/README.md#ccid-test-identity). Bind the USB/IP export to loopback. The SQLite database contains decrypted test profiles and should be protected like the other test credentials. [Linux USB/IP attachment and PC/SC setup](crates/vesta-ccid/README.md)

The host accepts only the current database format. To create a card after a format change, keep the original file and run `vesta init` with a new path. [Database format version](crates/vesta-host/src/schema.rs)

The [Linux OS update manager](docs/design/os-update.md) installs verified, EUM-signed simulator binaries into an isolated release store and reports the active firmware version through ES10.

## Configure identities and servers

The identity directory holds the card's signing credentials in `ci.der`, `eum.der`, `euicc.der`, and `euicc-key.pem`. The host uses `ci.der` to validate the EUM certificate chain. Pin the SM-DP+ leaf certificates with `dpauth.der` and `dppb.der`, or identify a service allowed to rotate its leaf certificates with `dp-oid.der`.

If the SM-DP+ uses a different root, supply `server-ci.der`. The SM-DS uses the SM-DP+ root by default. Supply `ds-ci.der` to override it. EUICCInfo1, EUICCInfo2, and GetEuiccConfiguredData expose the server verification roots to the LPA, listing the SM-DP+ root first and each key identifier once. [Host identity implementation](crates/vesta-host/src/identity.rs)

The host reads optional issuer settings from the identity directory on each open. Keep these files private to the service account.

| File | Test functionality |
| --- | --- |
| `bdn.tsv` | [Barred dialling number comparisons](docs/design/sim-coverage.md#barred-dialling-numbers) for classic SIM and USIM |
| `isim-digest.tsv` | [ISIM service 3 HTTP Digest](docs/design/sim-coverage.md#isim-http-digest) for the first request with a new nonce and a configured method and URI |
| `eap-sim.tsv` | [EAP-SIM full and fast authentication](docs/design/sim-coverage.md#eap-sim) with a USIM, DF and permanent identity |
| `eap-md5.tsv` | [EAP-MD5 test credentials](docs/design/sim-coverage.md#eap-md5) for a specific subscription, application, DF and key reference |

The [5G NSWO identity check](docs/design/sim-coverage.md#usim-identity-for-5g-nswo) covers IMSI and network-specific identifiers through the USIM GET IDENTITY response. WLAN authentication requires a separate test.

### Provision multiple servers

Place each SM-DP+ server's `dpauth.der` and `dppb.der` under `smdp/<address>/` and each SM-DS server's `dsauth.der` under `smds/<address>/`. To enable certificate rotation, place `dp-oid.der` or `ds-oid.der` in the corresponding service directory. Each file holds one complete DER-encoded ASN.1 OBJECT IDENTIFIER. Each directory may include a role-specific root and intermediate certificates. The default root is the primary SM-DP+ root. Authentication selects the server by role and address. Addresses must be unique within each role. A lab SM-DP+ address may include an HTTPS port. [Profile download and authentication](docs/design/profile-download.md)

To trust new SM-DP+ and SM-DS services by certificate issuer (CI), start Vesta with `vesta serve DB --listen-address 127.0.0.1:3240 --identity-dir IDENTITY_DIR --trusted-ci`. Use a dedicated identity directory containing the card signing credentials and a root certificate at `rsp-roots/<name>/ci.der` for each authorized CI. The card verifies certificate usage, the path in issuer order as supplied in the request, and the service signature. It retains the service OID and issuer path for the session. [Interoperability tests](docs/design/interoperability.md)

### Use a token or multiple signing credentials

On Linux, add `--pkcs11 MODULE SERIAL KEY_ID PIN_FILE` to the `serve` identity options to sign with a token. Supply the absolute path to a trusted PKCS#11 module, the token serial number, and the hexadecimal CKA_ID. Restrict the PIN file to the service account. Its contents are the raw PIN bytes, including any trailing newline. The host opens a read-only session, locates a unique sensitive, non-extractable EC signing key by ID, and checks its signature on a random challenge against the eUICC certificate. The identity directory then needs only certificates and configuration. [PKCS#11 implementation](crates/vesta-host/src/identity/token.rs)

To use several sets of signing credentials for one EID, keep the preferred credentials at the top level. Place additional sets under `signing/<name>/`, each with `euicc.der`, `eum.der`, `ci.der`, and any intermediate certificates required by the chain. For PEM keys, each directory supplies its own `euicc-key.pem`. For PKCS#11, the command-line KEY_ID selects the preferred key and each additional directory's `pkcs11-key-id` contains the hexadecimal CKA_ID of its key on the same token. Management notifications for a downloaded profile use the credentials selected at installation. [Credential selection and restart behavior](docs/design/profile-download.md)

## Personalize a new card

Pass the following options after the EID in `vesta init DB EID`.

| Option | Effect |
| --- | --- |
| `--mep-b-ports COUNT`, `--mep-a1-ports COUNT`, or `--mep-a2-ports COUNT` | Create a card with 2–32 total ports. The default is one port. MEP-A1 and MEP-A2 reserve port 0 for ISD-R. The LPA selects the target profile port for A1 and the card allocates it for A2. The terminal negotiates and selects an LSI through the same CCID slot and enables profiles per port. [Linux multi-port check](crates/vesta-testkit/tools/check-mep.py) |
| `--rat GetRatResponse.der` | Set the factory Rules Authorisation Table (RAT) from a complete BF43 DER object. The default empty table allows installation of profiles without profile policy rules (PPRs). [Profile policy authorization](docs/design/profile-download.md) |
| `--factory-umpc 1e0a010000` | Set the five bytes of EF.UMPC under the MF (2F08, SFI 8). This example advertises 30 mA maximum current, a ten-second timeout, and high idle current with the clock stopped. An empty card returns the factory value. An enabled profile on the current port can extend the timeout in the second byte. Without this option the terminal reads EF.UMPC from the enabled profile when available. [Card file interface](docs/design/card-api.md) |
| `--factory-umpc 1e0a020000` | Advertise SUSPEND UICC on a single-port Linux card. A one-time token restores native USIM and Java Card applet sessions after power-up. Tests cover cold reattachment from T=1 to T=0 and back, including logical channels, file selection, record pointers, PIN state, and transient applet arrays. [Suspension and recovery](docs/design/interoperability.md) |
| `--factory-env-classes TA-HA` | Personalize the environmental classes. The terminal reads `TA-HA` from EF.ENV-CLASSES under the MF (2F07, SFI 7) and the temperature and humidity flags from the MF's FCP. [ETSI TS 102 671 §5](https://www.etsi.org/deliver/etsi_ts/102600_102699/102671/17.00.00_60/ts_102671v170000p.pdf#page=10) |
| `--gba-local-key-slots 8` | Set the number of local keys each USIM or ISIM can store (1–255, default 8). |
| `--gba-local-key-rule TERMINAL_ID TERMINAL_APP_ID UICC_APP_ID` | Repeat to authorize terminal and application combinations. Each argument is hexadecimal. A single `-` matches any identifier in that position. For example, `--gba-local-key-rule - 706c6174666f726d 706c6174666f726d` allows any terminal using `platform` for both application IDs. Without rules, derivation depends on the current application's EF.NAFKCA and the authenticated Key Centre. [GBA card interface](docs/design/card-api.md) |
| `--factory-test-profile TEST.der` | Preinstall an unprotected DER Profile Package. Repeat for additional profiles with distinct ICCIDs. The host validates PIN personalization and test authentication parameters, then commits the profiles and installation state with the new card. Factory test profiles start disabled. [Profile management and recovery](docs/design/card-api.md) |

### Certification and discovery

- `--certification-data '1.3.6.1.4.1.32473/Lab eUICC v1' 'https://registrar.example/platform'` sets the EUICCInfo2 platform label and DLOA registrar discovery address. Pass `''` for the second argument to use only the default registrar. The defaults are a sample platform label and an empty address. [SGP.22 §4.3](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf) · [GlobalPlatform DLOA §§7.1.1–7.1.2](https://globalplatform.org/wp-content/uploads/2015/12/GPC_DigitalLetterOfApproval_v1.0.pdf#page=44)
- `--sas-accreditation-number NUMBER` writes the EUM's SAS-UP accreditation number to EUICCInfo2 for LPA queries and mutual authentication. It accepts up to 64 Unicode characters and defaults to an empty string.
- `--additional-euicc-info HEX` supplies up to 32 bytes of EUM personalization data as two hexadecimal digits per byte. An empty string returns a zero-length `additionalEuiccInfo` in EUICCInfo2. Omitting the option omits the field. [SGP.22 §4.3](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf)
- `--default-dp FQDN` sets the factory default SM-DP+. Optionally set its CI public key identifier with `--default-dp-ci HEX` (20 bytes, 40 hexadecimal digits). Changes the LPA makes to the address survive ordinary resets and host restarts. The `resetDefaultSmdpAddress` bit of eUICCMemoryReset restores the factory address and CI identifier together. [SGP.22 §§5.7.3–4 and 5.7.19](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf)
- `--root-ds FQDN [FQDN ...]` provisions Root SM-DS addresses. For a removable card, use `vesta init card.db EID --removable --root-ds root.example`. This form factor requires at least one valid root address, a single port, and a discrete TRE. The optional `ds-address` and `dsauth.der` in the identity directory specify a lab SM-DS address and signing certificate for mutual authentication and ES10a.VerifySmdsResponse.

## Java Card Classic

The `VESTA-JC` order installs a profile with a compact CAP. Select the instance AID to run its applet. Linux CCID tests cover APDU input and output, channel lifecycle, recovery of persistent fields and boolean, byte, and short arrays after restart, and event-driven clearing of transient arrays.

| Controlled orders | Behavior exercised |
| --- | --- |
| `VESTA-UICC-SYSTEM`, `VESTA-TERMINAL-PROFILE` | Both applets are compiled against ETSI Release 9 export files. The first accesses the UICC global array and throws, catches, and updates UICCException reason codes. The second uses TerminalProfile to read terminal capability bits during installation and APDU processing. [UICC API and tests](docs/design/java-card.md) |
| `VESTA-DIGEST`, `VESTA-DIGEST-FIELDS` | SHA-1, MD5, RIPEMD-160, SHA-2, SHA-3, and SM3 digests. Two applet instances retain separate digest objects in fields across APDUs. After reset the fields still reference those objects, and each digest starts with an empty message. [Java Card coverage and examples](docs/design/java-card.md) |
| `VESTA-CMAC`, `VESTA-HMAC-KEY` | Multipart signing and verification through the Java Card Signature API. AES-CMAC accepts 128-, 192-, and 256-bit keys. After reattachment a Signature initialized with a persistent key can process a fresh message. [AES-CMAC vectors](crates/vesta-testkit/fixtures/javacard/cmac.apdus) · [HMAC vectors](crates/vesta-testkit/fixtures/javacard/hmac-key.apdus) |

A separate [InitializedMessageDigest applet](docs/design/java-card.md#resume-a-sha-2-digest) exercises SHA-224, SHA-256, SHA-384 and SHA-512 with an intermediate state.

Other controlled orders exercise OwnerPIN retry counts, ArrayLogic repacking and transactions, and GlobalPlatform lifecycle and self-locking across instances in one package. The Linux acceptance workflow installs orders with lpac, restarts Vesta, then uses euicc-go to check enablement and run the orders' APDUs. [Linux acceptance workflow](docs/design/interoperability.md)

## ARA-M access rules

Use `vesta ara-card-import DB RULES.ber` to serve one ARA-M policy on every port, including on a card with no profiles. The terminal reads these rules over the CCID reader. For profile-specific rules, use the `VESTA-ARA` order or `vesta ara-import DB ICCID RULES.ber`. [ARA-M configuration, OMAPI example and Linux checks](docs/design/ara-m.md)

## Run all tests with public fixtures

From the repository root, create an isolated lab directory. Fixture preparation requires Python 3 and the OpenSSL CLI. The offline profile tests also require unzip. The following tests run without a virtual reader. For downloads using an external LPA, see the [end-to-end instructions](docs/design/interoperability.md).

```sh
lab_parent=$(mktemp -d)
python3 crates/vesta-testkit/tools/prepare-lab.py "$lab_parent/lab"
VESTA_TEST_LAB="$lab_parent/lab" \
VESTA_TS48_DER="$lab_parent/lab/smdpp-data/upp/VESTA.der" \
    cargo test --locked --workspace --all-features -- --include-ignored
```

## Workspace

| Crate | Responsibilities |
| --- | --- |
| `vesta-card` | Power and reset, logical channels, APDUs, ISD-R, profile management, and file access |
| `vesta-profile` | SAIP profile installation, CAP linking, Java Card execution, and snapshot recovery |
| `vesta-ccid` | USB descriptors, CCID messages, slot state, and USB/IP |
| `vesta-host` | Identity and cryptographic services, BPP reception, SQLite transactions, and CLI |
| `vesta-testkit` | Cross-crate tests, protocol fixtures, and interoperability tools |

[Design and specifications](docs/README.md) · [Interoperability results](docs/design/interoperability.md)
