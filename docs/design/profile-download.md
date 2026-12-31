# Download, installation and activation

Start with an empty single-port card and a test order containing known USIM files. The local profile assistant (LPA) connects to the SM-DP+ over ES9+ and delivers the protected ES8+ messages to Vesta over ES10. Check installation by reading the Profile directory. Check activation separately by selecting the installed USIM and reading its files. [Linux download procedure](interoperability.md#controlled-download)

| Step | Exchange | Observable result |
| --- | --- | --- |
| Identify | Power on, select ISD-R, read the EID and card capabilities | The ATR and EID match the configured card. GetProfilesInfo reports an empty directory. |
| Authenticate | GetEUICCChallenge and GetEUICCInfo1, ES9+.InitiateAuthentication, ES10b.AuthenticateServer and ES9+.AuthenticateClient | Each peer validates the signed data for the session. The SM-DP+ returns order metadata and download parameters. |
| Prepare | The LPA obtains user consent and any required confirmation code, calls PrepareDownload and submits the result to GetBoundProfilePackage | The server returns a package bound to this eUICC. |
| Install | The LPA sends the BPP in order using LoadBoundProfilePackage and STORE DATA | The card processes InitialiseSecureChannel, ConfigureISDP, StoreMetadata, optional ReplaceSessionKeys and LoadProfileElements. The new Profile appears in the directory after successful installation. |
| Deliver the result | The LPA retrieves the signed installation result and calls HandleNotification | After successful delivery, the LPA removes the queued notification by sequence number. |
| Activate | GetProfilesInfo, EnableProfile and the applicable REFRESH exchange | The terminal can select the target application and read the expected files. After a cold reopen the ICCID, port and activation state agree. |

## Replay local Profiles offline

Use the [replay tool](../../crates/vesta-testkit/tools/replay_profiles.py) with a [public test lab](../development/testing.md#run-all-tests-with-public-fixtures) and cached Cargo dependencies. Supply a directory containing one or more sets of `upp.der`, `metadata.der` and `configure-isdp.der`. The tool also reads these files from ZIP archives. It deduplicates identical extracted copies by path and checks for new or changed captures after each batch. Keep the inputs and temporary filesystem private.

```sh
python3 crates/vesta-testkit/tools/replay_profiles.py --dry-run .vesta-repro
VESTA_TEST_LAB="$lab_parent/lab" python3 crates/vesta-testkit/tools/replay_profiles.py .vesta-repro
```

Replay uses the same [installer context](java-card.md#load-and-execute-an-applet) as a live installation. The tool builds two tests from the working tree with the opt-in Cargo feature `local-replay` and a temporary target directory. Each test runs in a separate process for each input and RSP edition. The tests start with a UPP and exclude live download, BPP decryption and network registration.

- The [card test](../../crates/vesta-card/tests/queue_card_replay.rs) interprets the UPP and restores its snapshots.
- The [host test](../../crates/vesta-host/src/rsp/bpp_failures/replay.rs) verifies the signed installation result, reopens redb, enables the Profile and reads EF.ICCID after another restart. On signed rejection it checks for an empty Profile directory after reopening.

A strict pass requires matching file, package and applet counts on all four targets and exactly one normal return from each installer per test. `REGISTERED_EXCEPTION` means the applet registered and then raised an exception. Java Card can complete installation in this case, even if part of the applet's initialization never ran.

The `installation_verified` field records completion and recovery for one target. The `installation verified X/N` summary also requires matching inventories on all four targets. These checks do not establish complete applet functionality. Missing inputs, malformed traces, rejected Profiles and registered exceptions all produce a nonzero exit status.

Save a reusable baseline with `--report`, then compare the same local corpus after a change:

```sh
VESTA_TEST_LAB="$lab_parent/lab" python3 crates/vesta-testkit/tools/replay_profiles.py \
  .vesta-repro --report /tmp/vesta-baseline.json
VESTA_TEST_LAB="$lab_parent/lab" python3 crates/vesta-testkit/tools/replay_profiles.py \
  .vesta-repro --baseline /tmp/vesta-baseline.json --report /tmp/vesta-current.json
python3 -B -m unittest discover -s crates/vesta-testkit/tools -p 'test_replay*.py'
```

Reports record the schema version, source commit and dirty flag, test binary SHA-256 hashes, input hashes and sizes, and strict results for all four targets. A missing target has the state `MISSING_INPUT`. Reports retain an empty `comparisons` object for schema compatibility. Only strict results count when comparing against older reports.

The relative path determines the case ID. The input revision covers all three framed parts, including missing markers. Keep the directory layout stable. Renaming a case produces one added case and one missing case. The tool can compare different builds.

Only unchanged input revisions qualify as `IMPROVED` or `REGRESSION`. An absent case that returns with the same inputs is a `RESTORED_CASE`. Missing cases, changed inputs and changed inventories cause a nonzero exit status. Existing strict failures also keep the exit status nonzero when the baseline has no new regressions.

Before replay, baseline validation rejects invalid strict states, impossible state and inventory combinations, and inconsistent passing inventories. Observations come from structured replay records. A generic rejection leaves the root cause undetermined.

Reports omit raw paths, Profile contents and raw process output, but their hashes can still correlate private captures. The tool writes reports with owner-only permissions and replaces them atomically after a completed run. An interrupted run leaves the previous report unchanged. Use distinct baseline and current paths, and keep reports outside the input directory so discovery cannot mistake report directories for samples. Replay requires the existing plaintext UPP inputs. It cannot recover missing Profile data from a protected package.

An installer that returns with an open transaction triggers rollback and an implicit exception. Successful registration can survive that exception. Strict replay requires normal completion as well as registration. [Java Card RE §§3.1 and 7.6.2](https://docs.oracle.com/cd/E59935_01/JCCRE.pdf#page=61)

The diagnostic `CAP=helper_type_mismatch` means the verifier found an object whose class cannot be assigned to the required helper type. A mandatory application that fails verification prevents installation. The diagnostic is local to the replay process. The signed installation result carries the protocol status.

## Capability negotiation and installation policy

[SGP.22 v3.1](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf) §4.3 and Annex M distinguish the RSP version from the Profile Package versions. The default build uses the [SGP.22 v2.5](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/05/SGP.22-v2.5.pdf) download encoding and reports SVN 2.5.0. EUICCInfo1 contains the SVN and the two legacy CI key identifier lists. EUICCInfo2 carries the v2 RSP capabilities. With the `rsp-v3` feature, the [card](../../crates/vesta-card/src/es10.rs) reports RSP `lowestSvn` 2.1.0 and `highestSvn` 3.1.0. Both builds report base Profile Package version 2.3.1 and additional version 3.3.1 (`AF 05 04 03 03 03 01`). See the [Annex K installation results](tca-annex-k.md#reproduce-the-installation-checks) for coverage and exceptions.

Both editions enable Java Card by default and include `ts102241Version` (`86 03 11 00 00`) in EUICCInfo2. The signed AuthenticateServer response contains the same bytes as GetEUICCInfo2. EUICCInfo1 omits the field. Clearing `javacard(14)` in [UICCCapability](../../crates/vesta-testkit/fixtures/standards/profile-package-v3.3.1.asn) also suppresses the version in [both encodings of EUICCInfo2](../../crates/vesta-card/src/es10/info.rs).

[SGP.22 v2.5 §5.7.8](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/05/SGP.22-v2.5.pdf#page=188) and [v3.1 §4.3](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf#page=219) define the optional field as the highest supported ETSI TS 102 241 version. Cards without the corresponding Java Card support must omit it. The [SGP.23-1 v3.1.3 test parameter](../../crates/vesta-testkit/fixtures/standards/SGP.23-1-v3.1.3.md#L16296) `IUT_TS102241_VERSION` specifies 17.0.0 or higher when present.

Vesta implements the UICC packages in SGP.22 Table 2 against [ETSI TS 102 241 v17.0.0 Annex C](https://www.etsi.org/deliver/etsi_ts/102200_102299/102241/17.00.00_60/ts_102241v170000p.pdf#page=33). The [CAP linker](../../crates/vesta-profile/src/cap.rs) accepts `uicc.access` through 1.2, `uicc.system` through 1.2 and `uicc.toolkit` through 1.12. Java Card Classic remains at 3.0.5. See the [Release 17 applet tests](java-card.md#release-17-uicc-api) for runtime coverage and limitations.

The [Linux configuration](../../crates/vesta-host/src/runtime/configuration.rs) sets `UICCCapability` to `7F BE FF FF` in ASN.1 bit order, excluding the DER unused-bit count. Bit 13 advertises the built-in [EAP-AKA client](sim-coverage.md#eap-aka). Under the TCA 3.3.1 definition, bit 31 advertises IoT Minimal. Bit 30 advertises enhanced AKA. EF.eAKA selects enhanced resynchronisation per USIM using [TS 35.249 §§8–9](https://www.etsi.org/deliver/etsi_ts/135200_135299/135249/19.01.00_60/ts_135249v190100p.pdf).

For Milenage, the simulator follows the MSB-first bit numbering in §§5.1.2 and 8.2.2. The [Milenage regression](../../crates/vesta-aka/src/algorithm.rs) checks that convention for all six §11.1 inputs. For test set 1, those clauses yield `A2C9AB4819C2`. The printed result `4EDD7FBDC382` corresponds to toggling the two least significant bits of the first octet. An independent OpenSSL calculation reproduced all six published §11.1 results with the low-bit convention. All six §11.2 TUAK vectors match, including the 256-bit MAC and double-iteration cases. [TS 35.249 v19.1.0](https://www.etsi.org/deliver/etsi_ts/135200_135299/135249/19.01.00_60/ts_135249v190100p.pdf)

For trailing context-specific extensions in PIN, PUK, AKA, CDMA, Security Domain, RFM and Application elements, the interpreter reports the PE identification and the offset of the extension. An unknown component with valid framing yields status 6 (`invalid-parameter`). A malformed identifier or truncated value, including one inside a constructed extension, yields status 5 (`invalid-request-format`). The same checks cover nested OPEN and CAT-TP personalization and the mandatory service list. [Application instance validation](../../crates/vesta-profile/src/application/instance.rs) checks the common field order, AID lengths and every `processData` block before installation. Applets and Security Domains use their respective GP life cycle codes. After successful preflight, load admission errors refer to the load block. OPEN accepts the optional restriction (tag `D9`) followed by an optional contactless parameter string (tag `04`). The interpreter checks the string's framing and leaves its contents opaque. [SAIP v3.3.1 §§7.3 and 8.11](https://trustedconnectivityalliance.org/wp-content/uploads/2023/04/eUICC-Technical-Specification-v3.3.1.zip) · [PE diagnostics](../../crates/vesta-profile/tests/pe_identity.rs)

SAIP v3.3.1 §8.3.2 requires the shortest encoding for `efFileSize`. For legacy SAIP v2 packages only, Generic File Management also accepts a two-byte size with a leading zero. The [file size tests](../../crates/vesta-profile/tests/ts48.rs) check both versions for empty values, extra padding and overflow above 65535. They also verify that v2 rejects partial records and writes past the end of the file.

Some SAIP v2 USIM and ISIM templates specify `8B 03 2F 06 00` for the application directory. Vesta preserves this explicit reference to record zero of MF EF.ARR. It resolves to no rule, so operations that require access through this reference are denied. The [TS.48 regression](../../crates/vesta-profile/tests/ts48.rs) also checks that SAIP v3 rejects the same encoding.

### SCP11 and S16

The Linux card accepts Profile Header services `scp11ac`, `scp11c-authorization-mechanism` and `s16mode` (tags `9A`–`9C`, capability bits 27–29). SGP.22 cites GP Amendment F v1.3, which specifies the GP certificate format and a one-byte implementation option. BF20 controls SCP11c commands in this edition. The SCP11a BF20 option appeared in v1.4. ELF upgrade is outside the simulator's command set. [Edition notes](../references/supporting/sgp22-normative-references.md) · [Amendment F](https://globalplatform.org/specs-library/secure-channel-protocol-11-amendment-f/)

| Capability | What the regression checks |
| --- | --- |
| Secure messaging | A P-256 peer verifies receipts and protected responses for S8 and S16 with AES-128, AES-192 and AES-256. Replacing the SCP11c allowlist invalidates the old OCE binding after restart. |
| Content management | Only a committed applet survives restart. Cumulative deletion requires Global Delete privilege and the certificate prefix. An open selection on a second channel blocks self-deletion with `6985`. |
| Key use and replacement | The applet exercises independent access conditions for agreement and data-encryption keys. SCP11a PUT KEY uses owner authentication and the authorized DEK. SCP11c rejects PUT KEY. |
| CA-KLOC association | SAIP or authenticated STORE DATA associates a 1–16 byte identifier with an EC key. GET DATA (`80 CA 00 83`) resolves the identifier to its KID and KVN. The regression checks replacement and reopening. |

With the public fixtures and pySim available, run the independent USB/IP client from the repository root. [SCP11 client](../../crates/vesta-testkit/tools/check-scp11.py) · [Registry APDU tests](../../crates/vesta-card/src/security_domain/registry_tests.rs)

```sh
python3 crates/vesta-testkit/tools/check-scp11.py --vesta target/debug/vesta --lab "$VESTA_TEST_LAB"
```

### RSP capabilities

With `rsp-v3`, EUICCInfo1 and EUICCInfo2 carry the same `euiccRspCapability` for a given card state. Bits 15–18 and 20–23 stay set even when the configured server list contains only a pinned Variant O SM-DP+. They describe protocol support. The [server trust policy](../../crates/vesta-host/src/identity/servers.rs) still controls which peers can authenticate. Linux sets bit 24 (push service registration) when the identity has an SM-DS peer or accepts presented chains under its configured roots.

During AuthenticateServer, the [RSP handler](../../crates/vesta-rsp/src/authentication.rs) signs the received `ctxParams1` encoding as part of `euiccSigned1` (§5.7.13). It checks the Device Change ICCID when required. It does not cache `DeviceInfo` capability flags for installation. The card reads the two installation flags from the first octet of TERMINAL CAPABILITY tag `83` on the command port (§3.4.2, Table 7). A terminal may include SGP.32 tag `84` in the same template. The card accepts this field independently without granting any LPA interfaces through it. [ETSI TS 102 221 §11.1.19.2.4](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/18.04.00_60/ts_102221v180400p.pdf#page=120) · [Terminal capability tests](../../crates/vesta-card/tests/transport.rs)

| Mask | Installation check when the bit is clear |
| --- | --- |
| `0x20` | Reject Enterprise Rules with `enterpriseRulesNotAllowed`. Other enterprise policy checks still apply. |
| `0x80` | Reject a Profile carrying an LPA Proxy configuration with `lprNotSupported`. |

## Linux download staging

The [Linux download stage](../../crates/vesta-host/src/rsp/stage.rs) keeps authenticated UPPs up to 64 KiB in memory and parses them directly. Larger packages spill to an anonymous file in the system temporary directory. The [installer](../../crates/vesta-host/src/rsp/installation.rs) reads one Profile Element at a time and copies a successful UPP into redb in 64 KiB chunks within the APDU transaction. Use a private, trusted temporary filesystem because the file holds plaintext and closing it does not guarantee erasure.

The [SAIP interpreter](../../crates/vesta-profile/src/stream.rs) accepts up to 8 MiB per UPP. The [delivery handler](../../crates/vesta-host/src/rsp/delivery.rs) separately limits authenticated StoreMetadata to 8 MiB. Both limits stay fixed as card capacity increases. Installation also checks the available space on the card.

## Fault and recovery cases

Use a controlled SM-DP+ to correlate the order, transaction identifier and installation result. Distinguish an error in the reader transfer from a card status word or a signed RSP failure carried in a successful APDU response.

- Exercise invalid authentication data, an expired certificate, a mismatched transaction and an interrupted BPP. Record the error at the stage where the card detects it.
- On a Profile Element failure, verify the installation result and confirm that existing Profiles and files survive. A failed install must leave no partially installed directory entry.
- Reset the card at a transaction boundary. Check that committed Profiles and notifications survive and that stale APDU fragments and authentication sessions cannot resume.
- Retry delivery of an outstanding notification. Verify the sequence number and remove it only after successful acknowledgment.
- Exercise accepted and rejected REFRESH responses separately. Check both the reported directory state and the files that the terminal can actually read after the switch.

The Linux test procedures cover both a controlled server and a public test order. [Interoperability](interoperability.md) · [Restart tests](../../crates/vesta-host/src/restart_tests/)
