# Download, installation and activation

The reference scenario starts with an empty single-port card, an external LPA, a released test order and known USIM files. The LPA owns the ES9+ connection to the SM-DP+. It carries protected ES8+ messages to the eUICC through ES10 and the system reader. Installation and activation are separate operations.

| Step | Exchange | Observable result |
| --- | --- | --- |
| Identify | Power on, select ISD-R, read the EID and card capabilities | The ATR and EID match the configured card. GetProfilesInfo reports an empty directory. |
| Authenticate | GetEUICCChallenge and GetEUICCInfo1, ES9+.InitiateAuthentication, ES10b.AuthenticateServer and ES9+.AuthenticateClient | Each peer validates the signed data for the session. The SM-DP+ returns order metadata and download parameters. |
| Prepare | The LPA obtains user consent and any required confirmation code, calls PrepareDownload and submits the result to GetBoundProfilePackage | The server returns a package bound to this eUICC. |
| Install | The LPA sends the BPP in order using LoadBoundProfilePackage and STORE DATA | The card processes InitialiseSecureChannel, ConfigureISDP, StoreMetadata, optional ReplaceSessionKeys and LoadProfileElements. The new Profile appears in the directory after successful installation. |
| Deliver the result | The LPA retrieves the signed installation result and calls HandleNotification | After successful delivery, the LPA removes the queued notification by sequence number. |
| Activate | GetProfilesInfo, EnableProfile and the applicable REFRESH exchange | The terminal can select the target application and read the expected files. After a cold reopen the ICCID, port and activation state agree. |

## Capability negotiation and installation policy

[SGP.22 v3.1](../references/gsma/SGP.22-v3.1.md) §4.3 and Annex M distinguish the RSP version from the Profile Package versions. The [card](../../crates/vesta-card/src/es10.rs) reports RSP `lowestSvn` 2.1.0 and `highestSvn` 3.1.0. In EUICCInfo2, `baseProfilePackageVersion` stays at 2.3.1 for existing servers. The single entry in `additionalProfilePackageVersions` is 3.3.1 (`AF 05 04 03 03 03 01`). See the [Annex K installation results](tca-annex-k.md#reproduce-the-installation-checks) for coverage and exceptions.

The [Linux configuration](../../crates/vesta-host/src/host/configuration.rs) sets `UICCCapability` to `7F BA FF FF` by default or `7F BE FF FF` with configured [EAP-MD5](sim-coverage.md#eap-md5) or [EAP-SIM](sim-coverage.md#eap-sim) credentials, in ASN.1 bit order, excluding the DER unused-bit count. Under the TCA 3.3.1 definition, bit 31 advertises IoT Minimal. Bit 30 advertises enhanced AKA. EF.eAKA selects enhanced resynchronisation per USIM using [TS 35.249 §§8–9](https://www.etsi.org/deliver/etsi_ts/135200_135299/135249/19.01.00_60/ts_135249v190100p.pdf).

For Milenage, the simulator follows the MSB-first bit numbering in §§5.1.2 and 8.2.2. The [Milenage regression](../../crates/vesta-host/src/aka/algorithm.rs) checks that convention for all six §11.1 inputs. For test set 1, those clauses yield `A2C9AB4819C2`. The printed result `4EDD7FBDC382` corresponds to toggling the two least significant bits of the first octet. An independent OpenSSL calculation reproduced all six published §11.1 results with the low-bit convention. All six §11.2 TUAK vectors match, including the 256-bit MAC and double-iteration cases. [TS 35.249 v19.1.0](https://www.etsi.org/deliver/etsi_ts/135200_135299/135249/19.01.00_60/ts_135249v190100p.pdf)

### SCP11 and S16

The acceptance target is the GP certificate format and the one-byte implementation option in Amendment F v1.3, the edition cited by SGP.22. BF20 controls SCP11c commands. The separately specified Amendment H ELF upgrade command is unavailable, including when the certificate lists an ELF upgrade prefix in `EF.8F`. [Normative reference and editions](../references/supporting/sgp22-normative-references.md) · [GP Amendment H](https://globalplatform.org/specs-library/globalplatform-technology-executable-load-file-upgrade-amendment-h-v1-1/)

The Linux card accepts Profile Header services `scp11ac`, `scp11c-authorization-mechanism` and `s16mode` (tags `9A`–`9C`, capability bits 27–29). The independent USB/IP client uses a P-256 certificate chain and checks handshake receipts and protected responses for S8 and S16 with AES-128, AES-192 and AES-256. It verifies that BF20 permits the listed STORE DATA tag and rejects an unlisted tag. Replacing the allowlist invalidates the persistent OCE binding after restart, and the card rejects a repeated counter. [SCP11 client](../../crates/vesta-testkit/tools/check-scp11.py) · [SCP03 tests](../../crates/vesta-host/src/scp03.rs)

The transaction test installs two applets in separate SCP11c transactions. After restart, only the committed applet can be selected. The cumulative DELETE test checks the Global Delete privilege and the certificate's `8E` prefix before removing a root domain and its child. The self-deletion test creates a domain over SCP11c, provisions its own SCP03 keys and reopens the database. A second logical channel selecting that domain blocks self-deletion with `6985`. Once the channel closes, DELETE returns a bare `9000` and the domain stays absent after restart. A domain created by SAIP cannot self-delete. Run the client with the public fixtures and pySim using `python3 crates/vesta-testkit/tools/check-scp11.py --vesta target/debug/vesta --lab "$VESTA_TEST_LAB"`. [Amendment F second public review, Annex B](https://globalplatform.org/wp-content/uploads/2021/06/GPC_2.3_F_SCP11_v1.2.1.5_Public_Review_2.pdf#page=59)

The selected SD and its associated applet apply Key Access Conditions `00`, `01`, and `02` to the agreement key and the data-encryption key separately. A provisioned AES Key-DEK uses KID `12` (SCP11a) or `16` (SCP11c) with the agreement key’s KVN. Without that slot, the caller uses the negotiated S-DEK. The applet test compares encryption and decryption with pySim, checks the two directional usage qualifiers, and checks that a denied operation leaves the session active. [USB/IP applet test](../../crates/vesta-testkit/tools/check-scp11.py)

For SCP11a, PUT KEY P1 selects the SCP03 key version to replace. The SD requires owner authentication and unwraps the new component with its authorized DEK. A non-owner needs a management token for delegated content operations under GPCS §9.1.3.2. SCP11c rejects PUT KEY under §4.6. The separate SCP11a BF20 option in the second options byte was introduced in v1.4. [Amendment F release history](https://globalplatform.org/specs-library/secure-channel-protocol-11-amendment-f/) · [USB/IP key replacement test](../../crates/vesta-testkit/tools/check-scp11.py)

Security Domains accept a CA-KLOC identifier of 1–16 bytes for a provisioned named-curve EC public key (KID `10` or `20`–`2F`). The issuer can set the association through SAIP `ApplicationInstance.processData` or authenticated BER-TLV STORE DATA. GET DATA (`80 CA 00 83`) takes `A6 {42 identifier}` and returns `83 {KID KVN}`. Replacing the identifier for a key retires its previous name. A Linux USB/IP test used pySim SCP03 to provision and replace the identifier, then reopened the card to verify the new association. [GP Amendment F v1.2 §§6.3 and 6.9](https://globalplatform.org/wp-content/uploads/2017/09/GPC_2_3_F_SCP11_v1.2_PublicRelease.pdf#page=35) · [APDU regression](../../crates/vesta-card/src/security_domain/registry_tests.rs)

### RSP capabilities

EUICCInfo1 and EUICCInfo2 carry the same `euiccRspCapability` for a given card state. Bits 15–18 and 20–23 stay set even when the configured server list contains only a pinned Variant O SM-DP+. They describe protocol support. The [server trust policy](../../crates/vesta-host/src/identity/servers.rs) still controls which peers can authenticate. Linux sets bit 24 (push service registration) when the identity has an SM-DS peer or accepts presented chains under its configured roots.

During AuthenticateServer, the [RSP handler](../../crates/vesta-host/src/rsp.rs) signs the received `ctxParams1` encoding as part of `euiccSigned1` (§5.7.13). It checks the Device Change ICCID when required. It does not cache `DeviceInfo` capability flags for installation. The card reads the two installation flags from the first octet of TERMINAL CAPABILITY tag `83` on the command port (§3.4.2, Table 7).

| Mask | Installation check when the bit is clear |
| --- | --- |
| `0x20` | Reject Enterprise Rules with `enterpriseRulesNotAllowed`. Other enterprise policy checks still apply. |
| `0x80` | Reject a Profile carrying an LPA Proxy configuration with `lprNotSupported`. |

## Fault and recovery cases

Use a controlled SM-DP+ to correlate the order, transaction identifier and installation result. Distinguish an error in the reader transfer from a card status word or a signed RSP failure carried in a successful APDU response.

- Exercise invalid authentication data, an expired certificate, a mismatched transaction and an interrupted BPP. Record the error at the stage where the card detects it.
- On a Profile Element failure, verify the installation result and confirm that existing Profiles and files survive. A failed install must leave no partially installed directory entry.
- Reset the card at a transaction boundary. Check that committed Profiles and notifications survive and that stale APDU fragments and authentication sessions cannot resume.
- Retry delivery of an outstanding notification. Verify the sequence number and remove it only after successful acknowledgment.
- Exercise accepted and rejected REFRESH responses separately. Check both the reported directory state and the files that the terminal can actually read after the switch.

The Linux test procedures cover both a controlled server and a public test order. [Interoperability](interoperability.md) · [Restart tests](../../crates/vesta-host/src/restart_tests/)
