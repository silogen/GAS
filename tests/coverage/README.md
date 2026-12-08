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
Linux `src/` files, and the Python `logdates` package. Test files and fixtures
are excluded, as is `stack/platforms/halo/smoke_client.mjs`: its tests still
run, but testing the HALO smoke harness does not add to platform coverage.
Unloaded JavaScript is instrumented at zero hits; Rust inline test items are
excluded in a scratch copy. Go, shell, C, PowerShell, and other Python and
JavaScript sources are outside the measurement.

Each run saves fresh counters, per-file reports, and test logs under
`artifacts/unit-coverage-*/`. `coverage.json` records per-area counts and test
exit codes. Failing tests remain a nonzero exit even when a report is produced.
Different environments can change which tests run or skip; compare the test
logs as well as the percentages. No CI floor is enforced.
