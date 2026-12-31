# Testing Vesta

For required checks before contributing, see [Verification](../../CONTRIBUTING.md#verification). Run the commands below from the repository root.

The external Linux, MEP, RPM, wide-notification and Annex K download checkers inspect stopped cards with a fixture-enabled host. Build their test executable with `cargo build --locked -p vesta-cli --features fixture-tools`. For v3, add `--no-default-features --features rsp-v3`. The fixture commands and write-failure switches are compiled only with this feature.

## Functional test framework

Run `python3 crates/vesta-testkit/tools/check-conformance.py --tier quick --output .tmp/conformance-quick` for public fixture checks, generated CAP lifecycle combinations and applet regressions. The [framework guide](../design/test-framework.md) describes full and release tiers, coverage, prerequisites and JSON/JUnit reports. Use a new output directory for each run.

## Run all tests with public fixtures

For routine development, run `cargo test --locked --workspace`. To include fixture-dependent tests, create an isolated lab directory from the repository root. Fixture preparation requires Python 3.10 or newer and Cargo. The script builds a RustCrypto helper to generate lab keys, certificates and CRLs. The peer uses the standard ffdhe2048 parameters from RFC 7919 Appendix A.1. The offline profile tests also require unzip. The following tests run without a virtual reader. For downloads using an external LPA, see the [end-to-end instructions](../design/interoperability.md).

The ordinary tests replay independent TLS-PSK server flights and verify GlobalPlatform DAP signatures over `Vesta GP Load File DAP test`. Each DAP vector records the curve reference or RSA modulus size, public point or modulus, and signature in hex. The RSA public exponent is 65537. Optional live peer tests use the TLS backend supplied by the external peer, including Python's `ssl` module for the Python servers. [TLS records](../../crates/vesta-testkit/fixtures/tls-psk/README.md) · [DAP vectors](../../crates/vesta-testkit/fixtures/gp-dap.txt)

Run `cargo test --locked -p vesta-cli` for the USB/IP, vpcd and Remote UIM adapters. On Linux the vpcd tests exercise frame writes, deadlines, reconnect and SIGTERM over loopback TCP. The QMI tests use Unix sockets and pseudo-terminals to simulate a proxy and modem. For an end-to-end vpcd check, use the independent vpcd driver and an LPA. [PC/SC procedure](../design/interoperability.md#vpcd-through-pcsc)

```sh
lab_parent=$(mktemp -d)
python3 crates/vesta-testkit/tools/prepare-lab.py "$lab_parent/lab"
VESTA_TEST_LAB="$lab_parent/lab" \
VESTA_TS48_DER="$lab_parent/lab/smdpp-data/upp/VESTA.der" \
    cargo test --locked --workspace -- --include-ignored
VESTA_TEST_LAB="$lab_parent/lab" \
VESTA_TS48_DER="$lab_parent/lab/smdpp-data/upp/VESTA.der" \
    cargo test --locked --workspace --no-default-features --features rsp-v3 -- --include-ignored
```

The SDK identity-sharing test uses the lab's PEM key by default. To exercise a token holding the matching eUICC key, set `VESTA_TEST_PKCS11_MODULE`, `VESTA_TEST_PKCS11_SERIAL`, `VESTA_TEST_PKCS11_KEY_ID` and `VESTA_TEST_PKCS11_PIN_FILE` to the same four values accepted by `vesta serve --pkcs11`. With `VESTA_TEST_LAB` set, run `cargo test --locked -p vesta-host --test sdk two_cards_share_a_download_identity_across_reopen -- --ignored`.

## Measure a single card with 5,000 Profiles

After preparing the public fixtures above, run the [directory and APDU benchmark](../../crates/vesta-host/src/restart_tests/scale.rs).

```sh
VESTA_TS48_DER="$lab_parent/lab/smdpp-data/upp/VESTA.der" \
    cargo test --release --locked -p vesta-host single_card_scale -- --ignored --nocapture
```

The release benchmark seeds a redb card with 1, 100, 1,000 and 5,000 TS.48 packages with unique ICCIDs and ISD-P AIDs. The debug fixture suite stops at 1,000. To preload your own test packages on one card, repeat [`--factory-test-profile`](../configuration.md) for each distinct ICCID when running `vesta init`.

The test renames the last Profile, switches to it when possible and checks the selection through ES10c after reopening the card. It reads the ICCIDs in installation order using GET RESPONSE. At 5,000 entries the list exceeds 64 KiB. For each directory with multiple entries, it deletes a middle entry and checks the list again after restart.

At each size, the test reports database reopen time and Linux process RSS. It checks that the storage operation counts for first power-on and for a single read stay constant as the directory grows. The release build measures throughput and latency percentiles over 2,000 in-process READ BINARY commands against EF.ICCID. Timings exclude provisioning, USB/IP and PC/SC. [Capacity and query limits](../design/architecture.md#large-profile-directories)
