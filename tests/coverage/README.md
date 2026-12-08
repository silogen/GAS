# GAS coverage baseline

`baseline.json` is a historical snapshot from the Linux VM, not an input to
live coverage measurement. Every pair is `[covered, total]`. To recalculate
the percentages in that snapshot:

```sh
python3 tests/coverage/summarize.py
```

Combined coverage is `(covered executable lines + covered branch outcomes) /
(all executable lines + all branch outcomes)`. We use the source's coverage
counts, not physical line counts, and do not average the separate percentages.
Test files and test-only helpers are excluded; executable source that the tests
never reach contributes zero hits, not zero lines or branches.

## What was measured

- **JavaScript:** Existing Node 22.23.3 test suites, instrumented with Istanbul
  6.0.3. The six `stack/` component directories shown in the data are a
  breakdown of one npm package; the sandbox client is a separate package.
  The source inventory included files never loaded by the tests, with zero
  hits. This does not measure other JavaScript files under `stack/`.
- **Rust:** Four Linux Cargo crates, measured with LLVM line and branch coverage
  on rustc 1.100.1. Test-only modules and helpers were excluded from
  instrumentation. These exploratory runs used the compiler's unstable branch
  instrumentation, not CI's pinned Rust 1.98.1.
- **Python:** `logdates`, measured with `pytest-cov` in branch mode and source
  restricted to the `logdates` package.

Go, shell, C, PowerShell and other Python scripts were outside this baseline.
Only `stack/platforms` has a live rerun command here; the other areas still
show their historical readings. No CI floor is enforced.

## Rerun the platforms measurement

Use Linux, Node 22.15 or newer in the 22.x series, and `stack/` dependencies
from `npm ci`. Install `istanbul-lib-instrument@6.0.3` in a separate npm
directory, then pass that directory to the runner:

```sh
node tests/coverage/measure-platforms.mjs /path/to/istanbul-install
```

The runner instruments the full `platforms` source inventory, runs the test
suite, and saves raw counters and `coverage.json` under
`artifacts/platforms-coverage-*/`. The report includes separate line and
branch counts and the test exit status. Test failures remain failures.
To reproduce the baseline, run the same script from this branch with a
second argument pointing to a checkout of `a86240fa` with dependencies installed.

`platforms` was the only measured area below 30% (113/480, 23.5%). With the
new smoke-client tests it reached 204/480 (42.5%) on the same VM. Both new
tests passed; the broader run had one pre-existing installer failure (`gh`
unavailable) and one pre-existing health-check skip.
