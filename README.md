# Vesta

Vesta is a consumer eUICC emulator written in Rust. It lets you use a Local Profile Assistant (LPA) to download, install and manage test eSIM profiles on Linux. Vesta presents the card as a USB smart-card reader over USB/IP and stores its state in SQLite. The LPA talks to the SM-DP+ server over HTTPS and sends ES10 commands to the card through PC/SC.

See the [single-card architecture](docs/design/architecture.md#large-profile-directories) for scaling limits and the [crate guide](CONTRIBUTING.md#where-to-make-changes) for implementation entry points.

## Download a build

[GitHub Releases](https://github.com/damonto/vesta/releases) provide Linux binaries for x86_64 (`x86_64-unknown-linux-gnu`) and ARM64 (`aarch64-unknown-linux-gnu`). Each architecture has separate `rsp-v2` (SGP.22 v2.1) and `rsp-v3` (SGP.22 v3.1) archives. Choose the edition required by your LPA and test environment; `./vesta --version` reports it.

Builds use `ubuntu-latest` for x86_64 and the corresponding explicit ARM64 image (`ubuntu-26.04-arm` currently; update it when latest migrates). See the [runner image list](https://github.com/actions/runner-images/blob/main/README.md). Binaries dynamically link glibc and OpenSSL; runtime requirements follow the build image, so Ubuntu 22.04 compatibility is not guaranteed. Install compatible glibc, GCC runtime and OpenSSL libraries for your distribution. `BUILD-INFO.txt` records the build OS and dynamic dependencies. USB/IP and PC/SC setup is described in the [Linux reader guide](crates/vesta-ccid/README.md). Token-backed signing additionally requires your PKCS#11 provider.

Download an archive and `SHA256SUMS` from the same Release. For example, for version `v0.1.0`, x86_64 and RSP v2:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf vesta-v0.1.0-x86_64-unknown-linux-gnu-rsp-v2.tar.gz
cd vesta-v0.1.0-x86_64-unknown-linux-gnu-rsp-v2
./vesta --version
./vesta init card.db 89049032123451234512345678901235
```

Each archive contains `vesta`, `README.md`, `LICENSE` and `BUILD-INFO.txt`, which records the source commit, package version, Rust/Cargo versions, target, RSP edition, build OS and dynamic libraries. Development builds are available for 14 days under artifacts in the [CI workflow](https://github.com/damonto/vesta/actions/workflows/ci.yml), with the checked-out commit SHA in their names.

## CI and releases

The [CI workflow](.github/workflows/ci.yml) runs on branch pushes, pull requests, manual dispatch and published Releases, including prereleases. It checks formatting, then runs workspace Clippy and ordinary tests natively on both architectures for both RSP editions before building and smoke-testing all four release archives. Fixture-dependent ignored tests, hardware interoperability and embedded checks remain separate from this workflow. The Rust toolchain version is defined in the workflow’s `RUSTUP_TOOLCHAIN` setting. Dependency caches are separated by build OS, architecture and RSP edition, with Rust and Cargo inputs included automatically; only default-branch runs save caches for reuse. GitHub Actions use version tags, which Dependabot checks weekly.

To publish, set `[workspace.package].version` in `Cargo.toml`, update `Cargo.lock` as needed, and commit the changes. Create a tag matching that version, optionally prefixed with `v` (for example `v0.1.0`), then publish a GitHub Release for that tag. A tag push alone does not publish binaries. CI builds the release event's commit and rejects a tag that differs from the package version. After every check succeeds, the upload job attaches four archives and `SHA256SUMS` to that Release; rerunning the workflow replaces assets of the same names. Only that job receives repository write permission.

## Build and run

From the repository root on Linux, build with Rust and Cargo, a C compiler, pkg-config and the OpenSSL development libraries.

```sh
cargo build --locked --workspace
target/debug/vesta init card.db 89049032123451234512345678901235
target/debug/vesta serve card.db --listen-address 127.0.0.1:3240
```

By default, `serve` reports the listening address and reader attachment and detachment on stderr. Add `--debug` to trace USB/IP transfers, CCID frames, APDU commands and status words, database transactions, profile installation and individual Java Card instructions. Use the CCID sequence and transfer ID to match a queued command to its response and elapsed time. File-access logs show the selected path and rule decision. Download logs show the BPP phase and remaining bytes. SQLite logs show executed statements with bound values, statement timings and transaction boundaries. Debug logs include full, unredacted payloads and can contain PINs and profile contents. During PrepareDownload, the replay record also includes the ephemeral private key and associated certificates. This example saves the trace to `vesta.log`.

```sh
target/debug/vesta serve card.db --listen-address 127.0.0.1:3240 --debug 2>vesta.log
```

The default feature is `rsp-v2` (SGP.22 v2.1). Select exactly one RSP edition per binary. Build v3.1 in a separate target directory to keep both executables. [Card protocol differences](docs/design/rsp-editions.md)

```sh
cargo build --locked -p vesta-host --no-default-features --features rsp-v3 --target-dir target/rsp-v3
```

Run `target/debug/vesta --version` or `target/rsp-v3/debug/vesta --version` to check the compiled edition.

Use a new database path for `init` and a 32-digit EID. Keep `serve` running. In another terminal, run `usbip list -r 127.0.0.1` and look for bus ID `1-1`. Follow the [Linux reader guide](crates/vesta-ccid/README.md) to attach it and query the card through PC/SC. A fresh card has the EID you supplied and an empty profile list.

To try a download, create a card whose EID matches the test certificate and start the reader with a signing identity. The [controlled download walkthrough](docs/design/interoperability.md#controlled-download) covers the card, test server and LPA. The database and anonymous download staging files contain decrypted test profiles. Use a trusted temporary filesystem. Keep it and the identity directory private.

## What has been tested

Recorded Linux runs cover installation and enablement with osmo-smdpp and a public sysmocom test order. After restarting Vesta, an independent client could read the enabled profile. The software sequence runner also exercises single-port and multiple-enabled-profile modes. Full SGP.22 v3.1 conformance, Java Card TCK acceptance and native Windows or macOS reader operation remain unverified. [Interoperability results](docs/design/interoperability.md) · [SGP.23 card coverage](docs/design/sgp23-card-cases.md)

## Run all tests with public fixtures

For routine development, run `cargo test --locked --workspace`. To include fixture-dependent tests, create an isolated lab directory from the repository root. Fixture preparation requires Python 3.10 or newer and the OpenSSL CLI. The offline profile tests also require unzip. The following tests run without a virtual reader. For downloads using an external LPA, see the [end-to-end instructions](docs/design/interoperability.md).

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

## Measure a single card with 5,000 Profiles

After preparing the public fixtures above, run the [directory and APDU benchmark](crates/vesta-host/src/restart_tests/scale.rs).

```sh
VESTA_TS48_DER="$lab_parent/lab/smdpp-data/upp/VESTA.der" \
    cargo test --release --locked -p vesta-host single_card_scale -- --ignored --nocapture
```

The release benchmark seeds SQLite with 1, 100, 1,000 and 5,000 TS.48 packages with unique ICCIDs and ISD-P AIDs. The debug fixture suite stops at 1,000. To preload your own test packages on one card, repeat [`--factory-test-profile`](docs/configuration.md) for each distinct ICCID when running `vesta init`.

The test renames the last Profile, switches to it when possible and checks the selection through ES10c after reopening the card. It reads the ICCIDs in installation order using GET RESPONSE. At 5,000 entries the list exceeds 64 KiB. For each directory with multiple entries, it deletes a middle entry and checks the list again after restart.

At each size, the test reports database reopen time and Linux process RSS. It checks that the SQL statement counts for first power-on and for a single read stay constant as the directory grows. The release build measures throughput and latency percentiles over 2,000 in-process READ BINARY commands against EF.ICCID. Timings exclude provisioning, USB/IP and PC/SC. [Capacity and query limits](docs/design/architecture.md#large-profile-directories)

## Documentation

- [Configure a card](docs/configuration.md) for multiple ports, test identities, server trust or token-backed signing.
- [Browse the documentation](docs/README.md) for protocol behavior, coverage reports and standards.
- [Contribute to Vesta](CONTRIBUTING.md) for crate entry points, implementation conventions and required checks.
