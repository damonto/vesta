# CI and releases

CI runs on branch pushes, pull requests, manual dispatch and published releases. It builds and tests both RSP editions natively on Linux x86_64, Linux ARM64, Windows x64 (MSVC) and Apple Silicon. [CI workflow](../../.github/workflows/ci.yml)

Each build job checks the SDK and workspace with Clippy, runs workspace tests, then builds and packages the release binary. Before upload, it unpacks the archive, checks the version, creates a card, reopens it with `serve` and requests the USB/IP device list over loopback. [PC/SC and LPA results](../design/interoperability.md)

The Apple Silicon jobs use `macos-latest` with `MACOSX_DEPLOYMENT_TARGET=15.0`. Before running the unpacked binary, the smoke test checks the target in `BUILD-INFO.txt` and verifies that the archive contains an ARM64 Mach-O executable with a minimum macOS version of 15.0.

## Build a desktop release locally

On Windows x64, use the MSVC Rust toolchain and Visual Studio C++ Build Tools with the Windows SDK. On Apple Silicon, use the ARM64 Rust toolchain and Xcode Command Line Tools, and run `export MACOSX_DEPLOYMENT_TARGET=15.0` to match the release packages. Run the build from the repository root.

```sh
cargo build -j 1 --locked --release -p vesta-cli
```

The executable is `target/release/vesta.exe` on Windows or `target/release/vesta` on macOS. To build RSP v3, use `--no-default-features --features rsp-v3`.

## Cross-compile from Linux

For an optional Windows GNU build from Linux, install the MinGW-w64 x86_64 C compiler and binutils, then run the build from the repository root.

```sh
rustup target add x86_64-pc-windows-gnu
cargo build -j 1 --locked --release -p vesta-cli --target x86_64-pc-windows-gnu
```

For an optional Apple Silicon build from Linux, put Zig 0.17.1 on `PATH` and run the commands below from the repository root. `cargo-zigbuild` uses Zig and bundled macOS library stubs to link Vesta. To package and inspect the archive on Linux, install `file` and `llvm-otool`. [Zig downloads](https://ziglang.org/download/) · [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)

```sh
rustup target add aarch64-apple-darwin
cargo install --locked --version 0.25.1 cargo-zigbuild
export MACOSX_DEPLOYMENT_TARGET=15.0
cargo zigbuild -j 1 --locked --release -p vesta-cli --bin vesta --target aarch64-apple-darwin
```

The executables appear under `target/<target>/release/`. To build v3, add `--no-default-features --features rsp-v3`. Package or copy the first edition before building the second in the same directory.

To inspect a packaged Apple Silicon build on Linux without running it, use `python3 .github/scripts/smoke-package.py "$archive" "$edition" "$version" --inspect-macos 15.0`.

## Publish a release

1. Set `[workspace.package].version` in `Cargo.toml`, update `Cargo.lock` as needed, and commit the changes.
2. Create a tag matching that version, optionally prefixed with `v` (for example `v0.1.0`).
3. Publish a GitHub Release for that tag.

The release job waits for all native builds, verifies that all eight archives are present, then uploads them and `SHA256SUMS`. Rerunning the workflow for the same release replaces the corresponding assets. Only the release upload job receives repository write permission.
