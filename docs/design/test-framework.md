# Functional conformance test framework

The framework runs public, reproducible tests by behavior rather than operator name. Its entry point is [check-conformance.py](../../crates/vesta-testkit/tools/check-conformance.py); the versioned [catalog](../../crates/vesta-testkit/tools/conformance/suites.json) declares requirements, commands, editions, prerequisites and test matrices. Results describe the selected checks, not formal certification or universal Profile compatibility.

## Run a plan or a suite

Run from the repository root with Python 3.10 or newer, Cargo and unzip. The public fixture archives are already in the repository. A plan does not build or execute tests:

```sh
python3 crates/vesta-testkit/tools/check-conformance.py --tier quick --plan
python3 crates/vesta-testkit/tools/check-conformance.py --tier quick --output .tmp/conformance-quick
```

Choose a **new output directory** for each run. Both RSP editions run by default where a suite has protocol-dependent behavior. Profile-only suites run once because the profile crate has no RSP edition feature. `--edition 2` restricts protocol-dependent suites to v2.

| Tier | Checks |
| --- | --- |
| `quick` | Framework self-tests, pinned fixture integrity, generated CAP lifecycle combinations, Profile interpretation and compiled applet semantics |
| `full` | Quick checks, card lifecycle, regular workspace tests, public-lab workspace tests, Annex K installation, formatting and Clippy |
| `release` | Full checks, embedded builds, rustdoc, published-procedure discrepancy gate and independent SGP.23 USB/IP execution |

Prepare a fresh public lab before full runs. The preparation command is the same one used by the existing test suite; it creates test identities and public test packages.

```sh
python3 crates/vesta-testkit/tools/prepare-lab.py .tmp/conformance-lab
python3 crates/vesta-testkit/tools/check-conformance.py --tier full --lab .tmp/conformance-lab --output .tmp/conformance-full
```

Missing prerequisites produce a nonpassing result. `--suite` selects named suites directly, including optional suites, independently of tier. Repeat it to select several suites:

```sh
python3 crates/vesta-testkit/tools/check-conformance.py --suite generated-cap-lifecycle --edition 2 --output .tmp/conformance-cap
python3 crates/vesta-testkit/tools/check-conformance.py --suite annex-k-installation --lab .tmp/conformance-lab --output .tmp/conformance-annex-k
```

The release USB/IP adapter needs the independent client dependencies described in the [SGP.23 runner instructions](sgp23-card-cases.md#run-the-sequences-over-usbip) and a v3 executable. Supply its absolute path as `VESTA_SGP23_BINARY`. The framework never fetches dependencies or contacts an operator automatically.

```sh
cargo build --locked -p vesta-host --no-default-features --features rsp-v3 --target-dir target/conformance-v3
VESTA_SGP23_BINARY="$PWD/target/conformance-v3/debug/vesta" python3 crates/vesta-testkit/tools/check-conformance.py --tier release --lab .tmp/conformance-lab --output .tmp/conformance-release
```

The separate [Annex K procedure gate](tca-annex-k.md#reproduce-the-installation-checks) compares published and local expectations and fails on any difference. Its result reflects the current inventory; it does not execute the installation checks. Passing the existing installation regression does not waive that gate. The SGP.23 adapter fingerprints the v3 binary and the [Vesta lab options](../../crates/vesta-testkit/tools/conformance/sgp23-vesta-v3.json). It requires zero pending mandatory sequences, zero unresolved executable conditions and all 12 [SGP.22 precedence checks](sgp23-card-cases.md#sgp22-precedence) to pass. A failed sequence or download batch still fails the suite. See [option evaluation](sgp23-card-cases.md#evaluate-the-vesta-lab-options) for the raw and effective TSV columns.

Private operator inputs are optional supplementary evidence. This suite runs the existing strict replay, without isolated scratch comparisons:

```sh
VESTA_OPERATOR_CORPUS="$PWD/.vesta-repro" python3 crates/vesta-testkit/tools/check-conformance.py --suite operator-replay --lab .tmp/conformance-lab --output .tmp/conformance-operators
```

## Results and CI

Every run writes `report.json`, `junit.xml`, `summary.md` and a log per executed case. Reports are refreshed after each case so interrupted runs retain evidence. The exit status is zero only when all selected cases pass and the source remains stable. Missing executables or declared inputs are `BLOCKED`; unsuccessful commands are `FAIL`; expired deadlines are `TIMEOUT`; unexecuted cases are `NOT_RUN`. Unselected requirements remain visible.

The top-level status applies to the selected run. Requirement status also accounts for the catalog's declared suites and editions: selecting only v2 can pass the run while leaving a dual-edition requirement `INCOMPLETE`. JSON records `selected_status` and the omitted suite/edition pairs in `unselected`. Each report file is replaced atomically. Runner exceptions, interruptions and unavailable final provenance retain the completed results and prevent a successful overall run; timeouts retain any completed Rust test counts.

Passing cases do not make the run pass until final provenance has been checked and `completed` is true. During final validation the reports remain nonpassing, including a pending finalization entry in JUnit. This prevents an interrupted final check from leaving an apparently successful report.

Rust suites require executed test summaries and a minimum passing count. A successful command that ran zero tests fails. Ignored tests are rejected unless a suite explicitly permits them; the regular workspace regression permits them, while the public-lab regression does not. These are separate coverage claims. Generic commands can require output markers in addition to a successful exit code. Framework self-tests reject skipped or empty test discovery through their output contract.

Reports capture the manifest digest, Git revision, dirty-source fingerprint, declared input digests, command arguments and timings. Changes during a run invalidate its stable-source claim. Logs and output directories are local artifacts; private replay logs can contain sensitive Profile data. Use a private artifact store for those runs.

CI can execute the same commands and archive all four report types, even after a nonzero exit. Use `quick` for a small integration gate, `full` for scheduled or merge checks with a public lab, and `release` before making a release acceptance claim. Do not interpret a green filtered run as a complete release run. This framework does not assume a particular hosted CI provider.

## Add behavior coverage

The [matrix planner](../../crates/vesta-testkit/tools/conformance/matrix.py) creates deterministic finite covering arrays. A matrix maps factor names to nonempty string value lists. `strength` specifies the interaction size. Each constraint is a forbidden conjunction; for example `{"transport":"t0","extended":"yes"}` excludes exactly rows containing both assignments. Constraints must describe genuine applicability restrictions, never hide a failing supported combination.

The report distinguishes planned interaction coverage from interactions exercised by passing cases. Only feasible combinations count in the denominator; excluded values remain explicit. The planner limits model size and rejects invalid or completely excluded models. It does not promise the smallest possible covering array.

To add a suite:

1. Define an observable requirement and its independent expected result. Cite the applicable specification or the self-owned fixture's source behavior.
2. Add a deterministic test or adapter that checks the result, including persistent state when relevant. Add its input files to `inputs` where practical.
3. Declare the suite's command as an argv list, requirements, editions, tiers, timeout and prerequisite environment. Commands run without a shell. Manifests are trusted repository code, not an untrusted upload format.
4. For a matrix, bind every factor through environment or argv placeholders. Test unknown and incomplete factor settings. Choose complete coverage for small models, and constrained pairwise or higher-order coverage for larger ones.
5. Add runner tests if introducing a new evidence format. Run the framework self-tests and the new suite before adding it to a wider tier.

Available substitutions include `{root}`, `{python}`, `{edition}`, `{report_dir}`, `{lab}`, matrix factor names, and explicitly required environment names. The catalog is executable policy: lowering a minimum test count, allowing ignored tests or removing a requirement needs the same review as weakening a test assertion.

The catalog is validated before any command runs, including unselected suites. Duplicate or malformed editions, unknown placeholders, reserved-name collisions and unbound matrix factors are errors. Every matrix factor must appear in the command or environment; listing it only as an input does not exercise a different execution. Edition `0` denotes one protocol-independent run and cannot be mixed with `2` or `3`.

`VESTA_TEST_LAB` and `VESTA_TS48_DER` are configured through `--lab` or inherited environment, and cannot be suite environment assignments or matrix factor names. This prevents a command-line lab override from silently replacing a matrix binding.

Implementation responsibilities are separated into [catalog validation](../../crates/vesta-testkit/tools/conformance/manifest.py), [execution](../../crates/vesta-testkit/tools/conformance/runner.py), [reporting](../../crates/vesta-testkit/tools/conformance/reports.py), the matrix planner and fixture adapters. They use the Python standard library. Run the framework's own regression suite with:

```sh
python3 -m unittest discover -s crates/vesta-testkit/tools -p 'test_conformance*.py' -v
```

The generated lifecycle test uses four public compiled programs (`static-fields`, `static-int`, `static-arrays`, `helper`), Descriptor present/stripped, T=0/T=1 and transaction commit/abort. The catalog runs all 32 combinations in each RSP edition, with no exclusions. Each case checks source-defined APDU expectations, two instances, independent Profile state, mutation, two snapshot recoveries and subsequent behavior. The small model uses complete four-factor coverage; larger models can use lower-strength covering arrays.

The ordinary Rust test runs the same 32 combinations without selectors. For a stripped CAP, the linker checks the first method after the exception handlers even when the method has no callers. It also uses the static image to recover the type of an array assigned to an instance field. The tests verify the preserved executable components and instance parameters, and reject an alias whose array type conflicts with the bytecode.

This finite matrix is an initial executable model, not a claim to cover every valid Java Card program. Extend it with new language structures and platform contexts as support grows.

## Scope boundaries

Independent expected APDU values, existing standard manifests and equivalent representation checks provide complementary evidence. Equivalent paths can share an implementation error, so agreement alone is insufficient. Formal Java Card TCK acceptance, reference-card comparison across all platform APIs, real operator network registration, and unsupported language structures remain outside this framework's current measured coverage. Keep these limits explicit rather than turning missing evidence into passing counts.
