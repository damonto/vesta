# Testing Vesta

Run commands from the repository root. Start with the [required workspace checks](../../CONTRIBUTING.md#verification). Use the [functional test suites](../design/test-framework.md) to select quick, full or release checks and generate JSON and JUnit reports.

## Run all tests with public fixtures

Use Python 3.10 or later, Cargo and `unzip`. The [fixture script](../../crates/vesta-testkit/tools/prepare-lab.py) creates a new directory with test identities, certificates and profile packages from the [pinned inputs](../../crates/vesta-testkit/fixtures/standards/README.md). Keep these credentials isolated from real services.

```sh
lab_parent=$(mktemp -d)
export VESTA_TEST_LAB="$lab_parent/lab"
export VESTA_TS48_DER="$VESTA_TEST_LAB/smdpp-data/upp/VESTA.der"
python3 crates/vesta-testkit/tools/prepare-lab.py "$VESTA_TEST_LAB"
```

Keep these variables set for the remaining examples. Run both editions with fixture-dependent tests included.

```sh
cargo test --locked --workspace -- --include-ignored
cargo test --locked --workspace --no-default-features --features rsp-v3 -- --include-ignored
```

The SDK identity-sharing test uses the lab's PEM key by default. To test a token with the matching eUICC key, set `VESTA_TEST_PKCS11_MODULE`, `VESTA_TEST_PKCS11_SERIAL`, `VESTA_TEST_PKCS11_KEY_ID` and `VESTA_TEST_PKCS11_PIN_FILE` to the values accepted by [`serve --pkcs11`](../configuration.md#use-a-token-or-multiple-signing-credentials).

```sh
cargo test --locked -p vesta-host --test sdk two_cards_share_a_download_identity_across_reopen -- --ignored
```

## Reader integration tests

Run `cargo test --locked -p vesta-cli` for the reader adapters. For a manual end-to-end check, use the [Linux download guide](../download.md) or the [native desktop probe](../../crates/vesta-testkit/tools/native-probes.md). Record the [layers verified](../design/interoperability.md#verify-a-reader-change).

The Linux, MEP, RPM, wide-notification and Annex K download checkers use a fixture-enabled build to inspect stopped cards. This feature also enables storage fault injection. Use a separate binary for these tests. To select v3, add `--no-default-features --features rsp-v3`.

```sh
cargo build --locked --release -p vesta-cli --features fixture-tools --target-dir target/fixtures
```

### Reopen a card with a second client

Prepare the public fixtures above and [start osmo-smdpp](../download.md#start-the-server) with `lab` set to the same directory. Install lpac, `scriptor` and the [private PC/SC driver prerequisites](../reader.md#use-a-private-driver-match), load `vhci_hcd` and [build the Go reader](../reader.md#check-with-an-independent-client). Run as a regular user with sudo access for USB/IP and device ACLs. The harness handles attachment.

```sh
python3 crates/vesta-testkit/tools/check-linux.py \
  --vesta "$PWD/target/fixtures/release/vesta" --lab "$VESTA_TEST_LAB" \
  --lpac lpac --euicc-go-reader "$PWD/target/euicc-go-reader" controlled
```

The [harness](../../crates/vesta-testkit/tools/check-linux.py) creates a fresh database, installs and enables the profile through lpac, restarts Vesta and checks the enabled ICCID with euicc-go. It prints the directory containing the database. For policy checks, start the [PPR2 wrapper](../../crates/vesta-testkit/tools/smdpp-ppr2.py) instead of the plain server and replace `controlled` with `--deny-ppr2 controlled-ppr2`.

```sh
wrapper="$PWD/crates/vesta-testkit/tools/smdpp-ppr2.py"
(cd "$VESTA_TEST_LAB" && python3 "$wrapper" /path/to/osmo-smdpp.py)
```

### Check SGP.22 v3.1

Use the [v3 source build](../running.md#build-from-source) and a checkout of [euicc-go](https://github.com/damonto/euicc-go) in `../euicc-go`. Set `PYSIM` to the absolute path of a pySim checkout with the osmo-smdpp dependencies installed. The first check covers card information and port assignment. The second runs local peers for download, discovery, RPM and device change.

```sh
go -C ../euicc-go build -o "$lab_parent/euicc" ./cmd/euicc
python3 crates/vesta-testkit/tools/check-euicc-go-v3.py \
  --euicc "$lab_parent/euicc" --vesta "$PWD/target/rsp-v3/debug/vesta" \
  --identity "$VESTA_TEST_LAB/ov3-card/identity" --test-profile "$VESTA_TS48_DER"
PYTHONPATH="$PYSIM" python3 crates/vesta-testkit/tools/check-euicc-peer.py \
  --euicc "$lab_parent/euicc" --vesta "$PWD/target/rsp-v3/debug/vesta" \
  --lab "$VESTA_TEST_LAB" --pysim "$PYSIM"
```

## Replay local profiles offline

Use [offline replay](../../crates/vesta-testkit/tools/replay_profiles.py) to check installation and recovery from plaintext packages. It skips network download and BPP decryption. Prepare the public fixtures and cache Cargo dependencies first. Place each set of `upp.der`, `metadata.der` and `configure-isdp.der` in a separate directory or ZIP under `.vesta-repro`.

```sh
python3 crates/vesta-testkit/tools/replay_profiles.py --dry-run .vesta-repro
python3 crates/vesta-testkit/tools/replay_profiles.py .vesta-repro --report "$lab_parent/baseline.json"
```

To compare a later build, keep the inputs and directory layout unchanged. Keep reports private and outside the input tree. They include hashes that can identify captures.

```sh
python3 crates/vesta-testkit/tools/replay_profiles.py .vesta-repro \
  --baseline "$lab_parent/baseline.json" --report "$lab_parent/current.json"
```

A strict pass requires matching file, package and applet inventories on card and host for both editions, with normal completion of each installer. `REGISTERED_EXCEPTION` means an applet registered but raised an exception before normal completion. Installation can succeed in that case while strict replay fails. Missing inputs, changed inventories and existing strict failures also produce a nonzero exit status.

## Measure a single card with 5,000 profiles

After preparing the public fixtures, run the [directory benchmark](../../crates/vesta-host/src/restart_tests/scale.rs).

```sh
cargo test --release --locked -p vesta-host single_card_scale -- --ignored --nocapture
```

The release benchmark measures reopening, Linux process memory and in-process EF.ICCID reads for 1, 100, 1,000 and 5,000 profiles. It also checks directory order and persistence across changes. Timings exclude provisioning, USB/IP and PC/SC. See [capacity and query limits](../design/architecture.md#large-profile-directories).
