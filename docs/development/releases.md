# CI and releases

The [CI workflow](../../.github/workflows/ci.yml) runs on branch pushes, pull requests, manual dispatch and published Releases, including prereleases. It checks formatting, then runs workspace Clippy and ordinary tests natively on both architectures for both RSP editions before building and smoke-testing all four release archives. Fixture-dependent ignored tests, hardware interoperability and embedded checks remain separate from this workflow. The Rust toolchain version is defined in the workflow’s `RUSTUP_TOOLCHAIN` setting.

The workflow defines the build images and Rust toolchain. Release binaries dynamically link system libraries; inspect `BUILD-INFO.txt` in each archive for the build environment and dependencies. Keep the ARM64 image aligned with the x86_64 image when updating runners.

## Publish a release

1. Set `[workspace.package].version` in `Cargo.toml`, update `Cargo.lock` as needed, and commit the changes.
2. Create a tag matching that version, optionally prefixed with `v` (for example `v0.1.0`).
3. Publish a GitHub Release for that tag.

A tag push alone does not publish binaries. CI builds the release event's commit and rejects a tag that differs from the package version. After every check succeeds, the upload job attaches four archives and `SHA256SUMS` to that Release; rerunning the workflow replaces assets of the same names. Only that job receives repository write permission.
