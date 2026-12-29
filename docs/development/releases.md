# CI and releases

The [CI workflow](../../.github/workflows/ci.yml) runs on branch pushes, pull requests, manual dispatch and published Releases. It builds both RSP editions for Linux x86_64 and ARM64, Windows x64 and macOS ARM64. Each target builds and tests on its own OS and architecture. Windows uses MSVC on `windows-latest`. macOS uses Apple Silicon on `macos-latest`.

Each target runs workspace Clippy and ordinary tests. Native runners unpack the release archives, check the version, create a card, reopen it with `serve` and request the USB/IP device list over loopback. See the [interoperability record](../design/interoperability.md) for PC/SC and LPA results.

## Build a desktop release locally

On Windows x64, use the MSVC Rust toolchain, Visual Studio C++ Build Tools with the Windows SDK, and native Windows Perl. On Apple Silicon, use the ARM64 Rust toolchain, Xcode Command Line Tools and Perl. From the repository root, run:

```sh
cargo build -j 1 --locked --release -p vesta-host --features vendored-openssl
```

The executable is `target/release/vesta.exe` on Windows or `target/release/vesta` on macOS. To build RSP v3, use `--no-default-features --features rsp-v3,vendored-openssl`.

## Cross-compile from Linux

Install the target Rust standard libraries with `rustup target add x86_64-pc-windows-gnu aarch64-apple-darwin`. The Windows and macOS builds compile bundled SQLite and statically link OpenSSL. Install Perl and make on the build machine. The examples limit Cargo to one build job.

For an optional Windows GNU build from Linux, install the MinGW-w64 x86_64 C compiler and binutils, then run:

```sh
cargo build -j 1 --locked --release -p vesta-host --target x86_64-pc-windows-gnu --features vendored-openssl
```

For macOS ARM64, supply an extracted macOS SDK and install Clang, LLD (including `ld64.lld`), `llvm-ar` and `llvm-ranlib`. Run from the repository root with the absolute path to your SDK:

```sh
export SDKROOT=/path/to/MacOSX.sdk
export MACOSX_DEPLOYMENT_TARGET=11.0
export CC_aarch64_apple_darwin="$PWD/.github/scripts/darwin-cc.sh"
export AR_aarch64_apple_darwin=llvm-ar
export RANLIB_aarch64_apple_darwin=llvm-ranlib
export CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER="$CC_aarch64_apple_darwin"
cargo build -j 1 --locked --release -p vesta-host --target aarch64-apple-darwin --features vendored-openssl
```

The executables appear under `target/<target>/release/`. To build v3, replace `--features vendored-openssl` with `--no-default-features --features rsp-v3,vendored-openssl`. Package or copy the first edition before building the second in the same directory.

## Publish a release

1. Set `[workspace.package].version` in `Cargo.toml`, update `Cargo.lock` as needed, and commit the changes.
2. Create a tag matching that version, optionally prefixed with `v` (for example `v0.1.0`).
3. Publish a GitHub Release for that tag.

After all eight packages pass their native tests, the release job uploads the eight archives and `SHA256SUMS`. Rerunning the workflow for the same release replaces the corresponding assets. Only the release upload job receives repository write permission.
