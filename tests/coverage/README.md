# GAS unit coverage

Run this from the coverage branch to measure either checkout with the same
tools. The runner does not read a saved baseline. Use clean checkouts and the
same Linux environment for comparisons:

```sh
python3 tests/coverage/measure.py --istanbul "$TOOLS" --checkout "$BASE"
python3 tests/coverage/measure.py --istanbul "$TOOLS" --checkout "$CANDIDATE"
```

For the original baseline, `$BASE` is a checkout of `a86240fa`. Omit
`--checkout` to measure the checkout that contains the script.

Prerequisites: Node 22.15+ (tested with 22.23.3) and `npm ci` in each
checkout's `stack/`; `npm install --prefix "$TOOLS" istanbul-lib-instrument@6.0.3`
in a separate tools directory; Python 3.11+ with `pytest` and `pytest-cov`;
and Rust with `llvm-tools-preview` and `cargo-llvm-cov` (tested with rustc
1.100.1 and cargo-llvm-cov 0.9.4). The default Rust toolchain is `stable`;
use `--rust-toolchain` to select an installed version and run
`cargo fetch --locked` in its workspace beforehand if needed (the runner
builds offline). Rust branch instrumentation is unstable.

Combined coverage is `(covered executable lines + covered branch outcomes) /
(all executable lines + all branch outcomes)`. The scope is six `stack/`
JavaScript components and the separate sandbox client, four Rust crates'
Linux `src/` files, and the Python `logdates` package. Unloaded JavaScript is
instrumented at zero hits; Rust inline test items are excluded in a scratch
copy. Go, shell, C, PowerShell, and other Python and JavaScript sources are
outside the measurement.

## Exclusions

One rule, for JavaScript and Rust alike: a file in scope counts in full unless
it is test support, which is either

1. a test file, fixture or test double, matched by name in `measure-js.mjs`
   (`*.test.js`, `test/`, `testing/`, `fixtures/`, `test_support.*`,
   `test_fixtures.*`, `delegate_testing.*`, `admission/fixtures.*`,
   `admission/conformance.*`) or, in Rust, a crate's `tests/` directory, a
   `tests.rs` or `*_tests.rs` module, or an inline `#[cfg(test)]` item; or
2. a file nothing a user or an installed service runs reaches: every caller
   outside its own tests is a test, or an e2e, smoke or probe script. The e2e
   scripts include the `e2e` mode of `gas.ps1`, the `*_e2e.*` and `smoke.sh`
   scripts, and `halo_harness_ab.sh`; a file only they run is excluded. A
   caller that a user or an installer runs keeps the whole file counted, even
   if its other callers are e2e scripts. Those callers are an installed
   service, an installer, `run_vm_gateway.sh`, and any other `gas` or
   `gas.ps1` command (`claude -Prompt` runs `terminal_task.mjs`, so it counts;
   `e2e` runs `isolation_check.mjs`, so that does not).

Files of the second kind are listed one by one in `exclusions.json`, each with
the caller that justifies it; both runners read that list, and `measure.py`
prints it with each run. A file is added only with that evidence in the PR. A
file not in the list counts, so a doubtful case is measured, not excluded.
Their tests still run; they just do not add to the product's coverage.

Each run saves fresh counters, per-file reports, and test logs under
`artifacts/unit-coverage-*/`. `coverage.json` records per-area counts and test
exit codes. Failing tests remain a nonzero exit even when a report is produced.
Different environments can change which tests run or skip; compare the test
logs as well as the percentages. No CI floor is enforced.
