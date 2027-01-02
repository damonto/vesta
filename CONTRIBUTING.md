# Contributing to Vesta

Use the [architecture guide](docs/design/architecture.md#trace-an-apdu) to trace a command from the reader to the card and host. Find the relevant crate below, then review the [implementation conventions](#implementation-conventions) and [verification steps](#verification).

## Where to make changes

| Behavior | Entry point |
| --- | --- |
| Power-up, reset, logical channels, APDU status words, and profile switching | Start with [command dispatch](crates/vesta-card/src/dispatch.rs) in `vesta-card` to locate the card-side module. |
| SAIP installation, CAP validation and linking, Java Card execution, and snapshot recovery | In `vesta-profile`, distinguish [SAIP interpretation](crates/vesta-profile/src/saip.rs), [CAP linking](crates/vesta-profile/src/cap/link.rs), [VM execution](crates/vesta-profile/src/jcvm/execute.rs), and [installed profile recovery](crates/vesta-profile/src/recovery.rs). |
| USB descriptors, CCID frames and T=0 transport | Keep the reader in `vesta-ccid` independent of the card implementation. Use the [ReaderCard interface](crates/vesta-ccid/src/lib.rs). |
| External reader connections | The CLI runs the [USB/IP exporter](crates/vesta-cli/src/usbip.rs), [vpcd client](crates/vesta-cli/src/vpcd.rs) and [Qualcomm Remote UIM service](crates/vesta-cli/src/uim_remote.rs). |
| AKA, SQN windows, test Profile credentials and SUCI encoding | Start in [vesta-aka](crates/vesta-aka/src/lib.rs). Keep credential access and durable counter updates in the [host backend](crates/vesta-host/src/aka.rs). |
| BSP, SCP03, SCP11 rules, SCP80 and optional SCP81 | Use [vesta-scp](crates/vesta-scp/src/lib.rs) for protocol logic. The [BSP module](crates/vesta-scp/src/bsp.rs) defines the `AesKey` interface and its software implementation. |
| ES10b authentication, BPP ordering, admission, RPM and device change | Start with [portable RSP](crates/vesta-rsp/src/lib.rs) and follow the [host adapter](crates/vesta-host/src/rsp.rs). |
| Profile registration, removal, PIN alignment and indexed lookups | Keep changes to installation order and indexes in the [directory](crates/vesta-card/src/directory.rs). Check the [ES10 listing](crates/vesta-card/src/es10/list.rs) and [switching](crates/vesta-card/src/switching.rs) paths. |
| Host reader and card services | Follow [reader callbacks](crates/vesta-host/src/runtime/reader.rs) into the [transaction](crates/vesta-host/src/runtime/transaction.rs). Implement card services in the [backend](crates/vesta-host/src/backend.rs). |
| Card storage and reopening | Pair [incremental writes](crates/vesta-host/src/storage.rs) with [recovery](crates/vesta-host/src/runtime/recovery.rs). Keep commit decisions in the runtime. |
| Embedding a card in Rust | Start with the [public SDK](crates/vesta-host/README.md) and its [physical session](crates/vesta-host/src/sdk.rs). |
| Host CLI, identity and factory settings | Validate factory settings in the [configuration code](crates/vesta-host/src/runtime/configuration.rs) shared by the SDK and the [standalone CLI](crates/vesta-cli/src/cli.rs). |
| Cross-crate behavior, protocol fixtures, and independent client tools | Put cross-component cases in the [vesta-testkit test suite](crates/vesta-testkit/tests/). Reuse [public test vectors](crates/vesta-testkit/fixtures/) where possible. |

## Implementation conventions

- Keep `vesta-card`, `vesta-profile`, `vesta-aka`, `vesta-scp` and `vesta-rsp` buildable with `no_std`. Use `core` and `alloc` on the card. Access host capabilities through the corresponding [CardBackend interfaces](crates/vesta-card/src/backend.rs). Maintain shared dependency versions in the [workspace manifest](Cargo.toml) and enable only the features each crate requires.
- Organize private modules by protocol responsibility and state ownership. Start with private or `pub(super)` visibility. Expose an API when another crate needs it. Breaking changes are allowed. Remove obsolete entry points and update workspace callers, tests, and affected documentation together.
- When an SGP.23 test expectation conflicts with the corresponding SGP.22 technical requirement, follow SGP.22. Preserve the original vector for strict comparison, cite the applicable clause and test the actual response and resulting state. See [RPM expectations](docs/design/sgp23-card-cases.md#sgp22-precedence).
- When changing APDU, TLV, profile, or CAP parsing, check the relevant specification clauses, length boundaries, and error mappings. Assert the response bytes, status words, or installation outcomes the caller observes. Preserve the protocol versions and encoding variants the standard permits.
- Keep redb behind the [storage boundary](crates/vesta-host/src/storage/database.rs). Give each redb layout repair a stable name, append it in dependency order, and commit its edits and completion marker together. Test reopens, retries, and rejection of unknown markers.
- When changing persistent state, check writes, commit failures, and reopening. Group related writes from one APDU in a single host transaction. Rebuild from the committed GlobalPlatform journal and VM snapshots so that recovery does not repeat installer side effects. Exercise commit and rollback with temporary databases in the [host restart tests](crates/vesta-host/src/restart_tests/).

## Verification

Run commands from the repository root. During development, start with the affected crate or test, for example `cargo test --locked -p vesta-testkit --test ccid`. Put private regression cases in the module's `#[cfg(test)]` block and public API cases in the crate's `tests/` directory.

For Rust changes, run the workspace checks.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked --workspace --all-targets --no-default-features --features rsp-v3 -- -D warnings
cargo test --locked --workspace
cargo test --locked --workspace --no-default-features --features rsp-v3
```

Additional checks depend on the change.

- For installation, persistence, or cross-component behavior, create an isolated lab directory using the [public fixture instructions](docs/development/testing.md#run-all-tests-with-public-fixtures). Set `VESTA_TEST_LAB` and `VESTA_TS48_DER`, then run `cargo test --locked --workspace -- --include-ignored`. Repeat with `--no-default-features --features rsp-v3` before the test argument separator. Report which tests ran and which were skipped.
- For the card kernel, profile implementation, or their dependencies, check the embedded target on nightly with `rust-src` installed. Run `cargo +nightly check --locked -Zbuild-std=core,alloc --target thumbv6m-none-eabi -p vesta-card -p vesta-profile -p vesta-aka -p vesta-scp -p vesta-rsp --no-default-features --features rsp-v2,vesta-scp/scp81` and repeat with `rsp-v3,vesta-scp/scp81`.
- For public API or rustdoc changes, run `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps`. Repeat for the v3 edition. For Markdown-only changes, verify the affected paths, anchors, and commands.
- For changes affecting a reader connection, follow the [reader verification procedure](docs/design/interoperability.md#verify-a-reader-change) and report which layers you verified.

## Documentation conventions

Write for one reader and task at a time. Keep the README focused on the project's purpose, a first run and links to the next steps.

- Put setup and operation in user guides under `docs/`. Include prerequisites, commands, expected results and relevant limitations.
- Put test procedures and release maintenance in `docs/development/`. Keep required contributor checks in this guide.
- Put protocol behavior, implementation decisions and coverage evidence in `docs/design/`; keep crate interfaces and source entry points in crate READMEs or rustdoc.
- Give each procedure one home and link to it. When moving content, update incoming links and heading anchors. Add new guides to the documentation index.
- Document changes in the page that owns the behavior. Keep change history in commits and releases rather than appending implementation notes to the README or configuration tables.
