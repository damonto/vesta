# Run Vesta on Linux

Choose a release binary or build from source, then connect your LPA through the virtual reader.

## Download a build

[GitHub Releases](https://github.com/damonto/vesta/releases) provide Linux binaries for x86_64 (`x86_64-unknown-linux-gnu`) and ARM64 (`aarch64-unknown-linux-gnu`). Each architecture has separate `rsp-v2` (SGP.22 v2.1) and `rsp-v3` (SGP.22 v3.1) archives. Choose the edition required by your LPA and test environment; `./vesta --version` reports it.

Install compatible glibc, GCC runtime and OpenSSL libraries for your distribution. Check the archive’s `BUILD-INFO.txt` for its build OS and dynamic dependencies; compatibility with older distributions is not guaranteed. USB/IP and PC/SC setup is described in the [Linux reader guide](reader.md). Token-backed signing additionally requires your PKCS#11 provider.

Download an archive and `SHA256SUMS` from the same Release. For example, for version `v0.1.0`, x86_64 and RSP v2:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf vesta-v0.1.0-x86_64-unknown-linux-gnu-rsp-v2.tar.gz
cd vesta-v0.1.0-x86_64-unknown-linux-gnu-rsp-v2
./vesta --version
./vesta init card.db 89049032123451234512345678901235
./vesta serve card.db --listen-address 127.0.0.1:3240
```

Each archive contains `vesta`, `README.md`, `LICENSE` and `BUILD-INFO.txt`. Leave `serve` running and follow the [reader setup](reader.md) to connect an LPA. Development builds are available for 14 days under artifacts in the [CI workflow](https://github.com/damonto/vesta/actions/workflows/ci.yml), with the checked-out commit SHA in their names.

## Build from source

From the repository root on Linux, build with Rust and Cargo, a C compiler, pkg-config and the OpenSSL development libraries.

```sh
cargo build --locked --workspace
target/debug/vesta init card.db 89049032123451234512345678901235
target/debug/vesta serve card.db --listen-address 127.0.0.1:3240
```

The default feature is `rsp-v2` (SGP.22 v2.1). Select exactly one RSP edition per binary. Build v3.1 in a separate target directory to keep both executables. [Card protocol differences](design/rsp-editions.md)

```sh
cargo build --locked -p vesta-host --no-default-features --features rsp-v3 --target-dir target/rsp-v3
```

Run `target/debug/vesta --version` or `target/rsp-v3/debug/vesta --version` to check the compiled edition.

When using a release archive, replace `target/debug/vesta` with `./vesta` in source-based examples.

Use a new database path for `init` and a 32-digit EID. Keep `serve` running. In another terminal, run `usbip list -r 127.0.0.1` and look for bus ID `1-1`. Follow the [Linux reader guide](reader.md) to attach it and query the card through PC/SC. A fresh card has the EID you supplied and an empty profile list.

To try a download, create a card whose EID matches the test certificate and start the reader with a signing identity. The [controlled download walkthrough](design/interoperability.md#controlled-download) covers the card, test server and LPA. The database and anonymous download staging files contain decrypted test profiles. Use a trusted temporary filesystem. Keep it and the identity directory private.

## Debug logging

By default, `serve` reports the listening address and reader connections on stderr. Add `--debug` to capture protocol traffic, database operations and Java Card execution. Debug logs are unredacted: they can contain PINs, profile contents and the ephemeral private key and certificates used for download replay. Keep the log private. [Download diagnostics and replay](design/profile-download.md#replay-local-profiles-offline)

Save a trace to `vesta.log`:

```sh
target/debug/vesta serve card.db --listen-address 127.0.0.1:3240 --debug 2>vesta.log
```
