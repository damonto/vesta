# Functional test suites

Use [check-conformance.py](../../crates/vesta-testkit/tools/check-conformance.py) to run a set of checks from the [suite catalog](../../crates/vesta-testkit/tools/conformance/suites.json) and collect reports for CI. For the checks required before contributing, see [Verification](../../CONTRIBUTING.md#verification).

## Run a plan or a suite

Run from the root of a Git checkout with Python 3.10 or later, Cargo and `unzip`. Choose a new output directory for each run. The first command prints a JSON plan without building or running tests. The second executes it.

```sh
python3 crates/vesta-testkit/tools/check-conformance.py --tier quick --plan
python3 crates/vesta-testkit/tools/check-conformance.py --tier quick --output .tmp/conformance-quick
```

| Tier | What it runs | Additional prerequisites |
| --- | --- | --- |
| `quick` | Runner self-tests, fixture integrity, CAP lifecycle combinations, profile interpretation and applet behavior | None |
| `full` | Quick checks plus card lifecycle, workspace tests with and without public fixtures, Annex K installation, formatting and linting | [Public fixtures](../development/testing.md#run-all-tests-with-public-fixtures), rustfmt and Clippy |
| `release` | Full checks plus embedded builds, rustdoc, published Annex K expectations and SGP.23 over USB/IP | Nightly Rust with `rust-src`, the [Linux SGP.23 client environment](sgp23-card-cases.md#run-the-sequences-over-usbip) and an RSP v3 executable |

The runner selects both RSP editions by default. Use `--edition 2` or `--edition 3` to narrow edition-specific checks. Independent checks run once. To select individual suites, repeat `--suite` with names from the catalog. This replaces the tier selection.

```sh
python3 crates/vesta-testkit/tools/check-conformance.py --suite generated-cap-lifecycle --edition 2 --output .tmp/conformance-cap
```

### Full and release runs

Prepare the lab once. Pass its directory to `--lab` to set `VESTA_TEST_LAB` and `VESTA_TS48_DER` for the tests.

```sh
python3 crates/vesta-testkit/tools/prepare-lab.py .tmp/conformance-lab
python3 crates/vesta-testkit/tools/check-conformance.py --tier full --lab .tmp/conformance-lab --output .tmp/conformance-full
```

For a release run, build the v3 executable separately and supply its absolute path. Use Python 3.11 or later with assertions enabled.

```sh
cargo build --locked -p vesta-cli --no-default-features --features rsp-v3 --target-dir target/sgp23
VESTA_SGP23_BINARY="$PWD/target/sgp23/debug/vesta" \
    python3 crates/vesta-testkit/tools/check-conformance.py --tier release --lab .tmp/conformance-lab --output .tmp/conformance-release
```

### Interpret release checks

- The [Annex K check](tca-annex-k.md#reproduce-the-installation-checks) compares the local and published installation expectations recorded in the v3 manifest. The full tier runs the installation tests themselves.
- The SGP.23 client must exercise every mandatory sequence under the [Vesta lab options](sgp23-card-cases.md#evaluate-the-vesta-lab-options), resolve all executable conditions and pass all 12 [SGP.22 precedence checks](sgp23-card-cases.md#sgp22-precedence). A failed download batch also fails the suite.

## Results and CI

Archive `summary.md`, `report.json`, `junit.xml` and `logs/` even when the command fails. Reports update after each case. For the optional `operator-replay` suite, set `VESTA_OPERATOR_CORPUS` to the path of the private corpus and pass `--lab`. Restrict access to its reports and logs because they can contain profile data.

| Status | What to check |
| --- | --- |
| `BLOCKED` | Supply the missing executable, input or environment variable listed in the report. |
| `FAIL` | Inspect the case log, required output, input digests and test counts. Rust suites must meet their minimum passing count. Only the regular workspace suite permits ignored tests. |
| `TIMEOUT` | Check the last completed step and the suite timeout. |
| `NOT_RUN` | Check for an interruption or runner error. |

A successful run requires a zero exit status and a report with `completed` set to `true`. Changing the source during execution invalidates the run. A filtered run can pass while a requirement remains `INCOMPLETE`. Check `selected_status` and `unselected` in the JSON report before claiming coverage across editions. The suites measure behavior on the selected inputs. They do not establish formal certification or operator network compatibility.

## Add behavior coverage

1. Define the observable result and its source, such as a specification clause or fixture behavior. Check persisted state after reopening when relevant.
2. Add the suite to the [catalog](../../crates/vesta-testkit/tools/conformance/suites.json). Declare the requirements, tiers, editions, timeout, inputs and prerequisites. Use edition `0` alone for an independent check.
3. Supply the command as an argument list. The runner executes it directly. Use only trusted manifests. Set a minimum test count for Rust suites or specify the expected command output.
4. For a [matrix](../../crates/vesta-testkit/tools/conformance/matrix.py), bind every factor to a command argument or environment variable. Set `strength` to the number of factors to cover together. Exclude only combinations that cannot apply. The report counts planned combinations separately from those that passed.
5. Check the plan, run the framework tests below and run the new suite with `--suite` before adding it to a tier.

```sh
python3 -m unittest discover -s crates/vesta-testkit/tools -p 'test_conformance*.py' -v
```

The [manifest validator](../../crates/vesta-testkit/tools/conformance/manifest.py) checks all suites, including unselected ones. Available substitutions include `{root}`, `{python}`, `{edition}`, `{report_dir}`, `{lab}`, matrix factors and required environment names. Reserve `VESTA_TEST_LAB` and `VESTA_TS48_DER` for `--lab` or the inherited environment.
