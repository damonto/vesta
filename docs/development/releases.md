# CI and releases

The [CI workflow](../../.github/workflows/ci.yml) runs on pushes to branches, pull requests, manual dispatch and published releases. It checks formatting, then builds both RSP editions on each [release platform](../running.md#download-a-build).

Each native job runs Clippy on the SDK and workspace, runs workspace tests and [packages the executable](../../.github/scripts/package.py). The [archive smoke test](../../.github/scripts/smoke-package.py) checks the version, initializes a card, reopens it and queries the USB/IP device list over loopback. On Apple Silicon it also verifies the ARM64 executable and macOS 15.0 deployment target. See [reader interoperability](../design/interoperability.md) for PC/SC and LPA coverage.

Development archives are available as workflow artifacts for 14 days. Their filenames contain the commit SHA.

## Build a desktop release locally

On Windows x64, use the MSVC Rust toolchain and Visual Studio C++ Build Tools with the Windows SDK. On Apple Silicon, use the ARM64 Rust toolchain and Xcode Command Line Tools, and run `export MACOSX_DEPLOYMENT_TARGET=15.0` to match the release packages. Run the build from the repository root.

```sh
cargo build -j 1 --locked --release -p vesta-cli
```

The executable is `target/release/vesta.exe` on Windows or `target/release/vesta` on macOS. To build RSP v3, use `--no-default-features --features rsp-v3`.

## Cross-compile from Linux

Run from the repository root. For a Windows GNU build, install the MinGW-w64 x86_64 C compiler and binutils. Published Windows archives use MSVC.

```sh
rustup target add x86_64-pc-windows-gnu
cargo build -j 1 --locked --release -p vesta-cli --target x86_64-pc-windows-gnu
```

For Apple Silicon, put Zig 0.17.1 on `PATH`. To package and inspect the archive on Linux, install `file` and `llvm-otool`. [Zig downloads](https://ziglang.org/download/) · [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild)

```sh
rustup target add aarch64-apple-darwin
cargo install --locked --version 0.25.1 cargo-zigbuild
export MACOSX_DEPLOYMENT_TARGET=15.0
cargo zigbuild -j 1 --locked --release -p vesta-cli --bin vesta --target aarch64-apple-darwin
```

The executables appear under `target/<target>/release/`. To build v3, add `--no-default-features --features rsp-v3`. Package or copy the first edition before building the second in the same directory.

To inspect an Apple Silicon archive on Linux, supply the archive path, edition and Cargo version without the tag prefix.

```sh
python3 .github/scripts/smoke-package.py "$archive" rsp-v2 0.1.0 --inspect-macos 15.0
```

## Publish a release

1. Set `[workspace.package].version` in `Cargo.toml`, update `Cargo.lock` as needed, and commit the changes.
2. Create a tag matching that version, optionally prefixed with `v` (for example `v0.1.0`).
3. Publish a GitHub Release for that tag.

The release job waits for all native builds, verifies that all eight archives are present, then uploads them and `SHA256SUMS`. Rerunning the workflow for the same release replaces the corresponding assets. Only the release upload job receives repository write permission.
