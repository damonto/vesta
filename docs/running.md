# Run Vesta

Choose a release binary or build from source, then connect your LPA through the virtual reader.

## Download a build

Choose the archive from [GitHub Releases](https://github.com/damonto/vesta/releases) that matches your platform and the RSP edition your LPA requires. Each target has an `rsp-v2` (SGP.22 v2.5) and an `rsp-v3` (SGP.22 v3.1) build.

| Platform | Target in archive name | Archive |
| --- | --- | --- |
| Linux x86_64 / ARM64 | `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` | `.tar.gz` |
| Windows x64 | `x86_64-pc-windows-msvc` | `.zip` |
| macOS 15 or later on Apple Silicon | `aarch64-apple-darwin` | `.tar.gz` |

Vesta uses RustCrypto for software cryptography on all release targets. On Linux, install compatible glibc and GCC runtime libraries. Check the archive’s `BUILD-INFO.txt` for the build environment and dependencies. Token-backed signing additionally requires your PKCS#11 provider.

Download an archive and `SHA256SUMS` from the same Release. For example, for version `v0.1.0`, x86_64 and RSP v2:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf vesta-v0.1.0-x86_64-unknown-linux-gnu-rsp-v2.tar.gz
cd vesta-v0.1.0-x86_64-unknown-linux-gnu-rsp-v2
./vesta --version
./vesta init vesta.redb 89049032123451234512345678901235
./vesta serve vesta.redb --listen-address 127.0.0.1:3240
```

On Windows use `Get-FileHash -Algorithm SHA256` to compare the downloaded archive with its entry in `SHA256SUMS`, extract the ZIP and run these commands in PowerShell from the extracted directory. Use a private directory on NTFS for the card database.

```powershell
.\vesta.exe init vesta.redb 89049032123451234512345678901235
.\vesta.exe serve vesta.redb --listen-address 127.0.0.1:3240
```

On Apple Silicon, compare `shasum -a 256 <archive>` with the archive's entry in `SHA256SUMS`. Extract the tarball and run `./vesta --version` from the extracted directory. Use a private directory on APFS for the card database.

Each archive contains the executable, `README.md`, `LICENSE` and `BUILD-INFO.txt`. Leave `serve` running and follow the [reader setup](reader.md) to connect an LPA. Development builds are available for 14 days under artifacts in the [CI workflow](https://github.com/damonto/vesta/actions/workflows/ci.yml), with the checked-out commit SHA in their names.

## Build from source

For Windows or macOS, see [native desktop builds](development/releases.md#build-a-desktop-release-locally). For cross builds, follow the [Linux cross-compilation guide](development/releases.md#cross-compile-from-linux). The card database uses redb, a pure Rust dependency. Run the build from the repository root.

```sh
cargo build --locked --workspace
target/debug/vesta init vesta.redb 89049032123451234512345678901235
target/debug/vesta serve vesta.redb --listen-address 127.0.0.1:3240
```

The default feature is `rsp-v2` (SGP.22 v2.5). Select exactly one RSP edition per binary. Build v3.1 in a separate target directory to keep both executables. When initializing a v3.1 database, pass `--certification-data PLATFORM_LABEL DISCOVERY_BASE_URL` with the platform's DLOA information. [Factory configuration](configuration.md) · [Card protocol differences](design/rsp-editions.md)

```sh
cargo build --locked -p vesta-host --no-default-features --features rsp-v3 --target-dir target/rsp-v3
```

Run `target/debug/vesta --version` or `target/rsp-v3/debug/vesta --version` to check the compiled edition.

When using a release archive, replace `target/debug/vesta` with `./vesta` in source-based examples.

Use a new database path for `init` and a 32-digit EID. Keep `serve` running. Use your [platform’s USB/IP client](reader.md#attach-the-reader) to list and attach bus ID `1-1`, then query the card through PC/SC. A fresh card has the EID you supplied and an empty profile list.

To try a download, create a card whose EID matches the test certificate and start the reader with a signing identity. The [controlled download walkthrough](design/interoperability.md#controlled-download) covers the card, test server and LPA. The database and anonymous download staging files contain decrypted test profiles. Use a trusted temporary filesystem. Keep it and the identity directory private.

## Card files and upgrades

Vesta stores a card’s profiles and persistent state in a single redb file, `vesta.redb` in these examples. Stop the reader before copying the file for a backup or running `vesta database-format vesta.redb`. Both RSP editions report `vesta.card.redb`. If the card uses signing credentials, also back up the directory passed to `--identity-dir`. [Download identities](configuration.md#download-identities)

Opening a card applies pending redb layout repairs. Back up the card before upgrading. An older binary rejects a card with an unfamiliar repair.

## Debug logging

By default, `serve` reports the listening address and reader connections on stderr. Add `--debug` to capture protocol traffic, database operations and Java Card execution. The `PrepareDownload replay` entry includes the session's PKCS#8 private key in `ephemeral-key.pem` and its public key in `ephemeral-otpk.bin`. Debug logs can also contain PINs, profile contents and certificates. Keep the log private. [Download diagnostics and replay](design/profile-download.md#replay-local-profiles-offline)

Save a trace to `vesta.log`:

```sh
target/debug/vesta serve vesta.redb --listen-address 127.0.0.1:3240 --debug 2>vesta.log
```
