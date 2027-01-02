# Run Vesta

[Download a build](#download-a-build) or [build from source](#build-from-source), then [initialize a card](#initialize-a-card). Each executable supports one edition of the GSMA remote SIM provisioning (RSP) protocol.

## Download a build

Choose `rsp-v2` for SGP.22 v2.5 or `rsp-v3` for SGP.22 v3.1. Download the archive and `SHA256SUMS` from the same [GitHub release](https://github.com/damonto/vesta/releases).

| Platform | Target in archive name | Archive |
| --- | --- | --- |
| Linux x86_64 | `x86_64-unknown-linux-gnu` | `.tar.gz` |
| Linux ARM64 | `aarch64-unknown-linux-gnu` | `.tar.gz` |
| Windows x64 | `x86_64-pc-windows-msvc` | `.zip` |
| macOS 15 or later on Apple Silicon | `aarch64-apple-darwin` | `.tar.gz` |

Verify the checksum before extracting. On Linux, run the following in the download directory, substituting the release name and target you downloaded. Check for `OK` beside your archive.

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf vesta-v0.1.0-x86_64-unknown-linux-gnu-rsp-v2.tar.gz
cd vesta-v0.1.0-x86_64-unknown-linux-gnu-rsp-v2
```

On macOS use `shasum -a 256 ARCHIVE`. On Windows use `Get-FileHash -Algorithm SHA256 ARCHIVE` in PowerShell. Replace `ARCHIVE` with the downloaded filename, compare the result with `SHA256SUMS`, then extract and enter the directory.

Run `./vesta --version` to confirm the edition. Look for `SGP.22 2.5.0` or `SGP.22 3.1.0`. On Windows use `.\vesta.exe` in place of `./vesta`. The archive's `BUILD-INFO.txt` lists the build environment and runtime dependencies, including glibc and the GCC runtime on Linux.

## Build from source

Use a Rust toolchain with Cargo and a native linker. Run the command for your edition from the repository root. Separate output directories let you keep both binaries.

**SGP.22 v2.5** is the default.

```sh
cargo build --locked -p vesta-cli
target/debug/vesta --version
```

**SGP.22 v3.1** requires disabling the default feature.

```sh
cargo build --locked -p vesta-cli --no-default-features --features rsp-v3 --target-dir target/rsp-v3
target/rsp-v3/debug/vesta --version
```

Use the corresponding binary path in place of `./vesta` below. See [desktop builds and cross-compilation](development/releases.md#build-a-desktop-release-locally) for platform prerequisites.

## Initialize a card

Use a private directory and a new database path. If you plan to download profiles, choose the 32-digit EID from your eUICC certificate. Set [factory options](configuration.md) at this step.

For **v2.5**, create a card with the example test EID.

```sh
./vesta init vesta.redb 89049032123451234512345678901235
```

For **v3.1**, supply [certification data](configuration.md#certification-and-discovery). The example uses a test label and the default registrar. Substitute your platform's Digital Letter of Approval (DLOA) label and discovery URL.

```sh
./vesta init vesta.redb 89049032123451234512345678901235 \
  --certification-data '1.3.6.1.4.1.32473/Package test' ''
```

## Start or reopen the card

```sh
./vesta serve vesta.redb --listen-address 127.0.0.1:3240
```

Wait for `USB/IP listening on 127.0.0.1:3240`, then [attach the reader](reader.md#attach-the-reader) in another terminal. You can read the EID and list local profiles. For downloads, include the [identity options](configuration.md#download-identities) each time you start Vesta.

[Detach the reader](reader.md#detach) before stopping Vesta. Restart with the same database and options. Use the same RSP edition as before. A v3 build requires certification data on the card, and a v2 build cannot open a multi-port card.

## Card files and upgrades

The database and temporary download files can contain decrypted profiles. Restrict access to the database, the temporary filesystem and the identity directory.

Stop Vesta before copying the database or running `./vesta database-format vesta.redb`. Both editions report `vesta.card.redb`. Back up the database and any identity directory before upgrading. Opening a card applies pending storage repairs automatically. An older binary rejects unknown repairs, so keep the pre-upgrade backup for rollback.

## Debug logging

By default, Vesta logs the listening address and reader connections to stderr. Use `--debug` only when you need a detailed trace. **Debug logs can contain PINs, certificates, private keys and profile contents.** Save them in a private directory and exclude them from public bug reports.

```sh
./vesta serve vesta.redb --listen-address 127.0.0.1:3240 --debug 2>vesta.log
```
