# CI and releases

CI runs on branch pushes, pull requests, manual dispatch and published releases. Linux x86_64, Linux ARM64 and Windows x64 (MSVC) each build and test both RSP editions on a native runner. An Ubuntu x86_64 runner uses Zig to cross-compile both editions for Apple Silicon with a macOS 15.0 deployment target. [CI workflow](../../.github/workflows/ci.yml)

Native runners run workspace Clippy and tests, then build and package the release binary. Before upload, each runner unpacks the archive, checks the version, creates a card, reopens it with `serve` and requests the USB/IP device list over loopback. [PC/SC and LPA results](../design/interoperability.md)

For Apple Silicon, CI runs Clippy for the target and checks the linked libraries before packaging. On Ubuntu, `python3 .github/scripts/smoke-package.py "$archive" "$edition" "$version" --inspect-macos 15.0` checks the archive contents, declared version and RSP edition, and verifies that `vesta` is an ARM64 Mach-O executable with mode `0755` and a macOS 15.0 deployment target. On an Apple Silicon Mac running macOS 15 or later, omit `--inspect-macos 15.0` to run the native smoke test.

## Build a desktop release locally

On Windows x64, use the MSVC Rust toolchain and Visual Studio C++ Build Tools with the Windows SDK. On Apple Silicon, use the ARM64 Rust toolchain and Xcode Command Line Tools, and run `export MACOSX_DEPLOYMENT_TARGET=15.0` to match the release packages. Run the build from the repository root.

```sh
cargo build -j 1 --locked --release -p vesta-host
```

The executable is `target/release/vesta.exe` on Windows or `target/release/vesta` on macOS. To build RSP v3, use `--no-default-features --features rsp-v3`.

## Cross-compile from Linux

For an optional Windows GNU build from Linux, install the MinGW-w64 x86_64 C compiler and binutils, then run the build from the repository root.

```sh
rustup target add x86_64-pc-windows-gnu
cargo build -j 1 --locked --release -p vesta-host --target x86_64-pc-windows-gnu
```

For Apple Silicon, put Zig 0.17.1 on `PATH` and run the commands below from the repository root. `cargo-zigbuild` uses Zig and bundled macOS library stubs to link Vesta. To package and inspect the archive on Linux, install `file`, `llvm-otool` and `llvm-readobj`. [Zig downloads](https://ziglang.org/download/) · [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)

```sh
rustup target add aarch64-apple-darwin
cargo install --locked --version 0.25.1 cargo-zigbuild
export MACOSX_DEPLOYMENT_TARGET=15.0
cargo zigbuild -j 1 --locked --release -p vesta-host --bin vesta --target aarch64-apple-darwin
```

The executables appear under `target/<target>/release/`. To build v3, add `--no-default-features --features rsp-v3`. Package or copy the first edition before building the second in the same directory.

## Publish a release

1. Set `[workspace.package].version` in `Cargo.toml`, update `Cargo.lock` as needed, and commit the changes.
2. Create a tag matching that version, optionally prefixed with `v` (for example `v0.1.0`).
3. Publish a GitHub Release for that tag.

The release job waits for the native and macOS cross builds, verifies that all eight archives are present, then uploads them and `SHA256SUMS`. Rerunning the workflow for the same release replaces the corresponding assets. Only the release upload job receives repository write permission.
