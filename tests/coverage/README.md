# GAS coverage baseline

`baseline.json` records the Linux VM measurements at `a86240fa`, before adding
the HALO smoke-client tests. Every pair is `[covered, total]`. To calculate the
percentages from the recorded counts:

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

Go, shell, C, PowerShell and other Python scripts are outside this baseline.
The calculator summarizes captured counts; it does not collect coverage or
enforce a CI floor. Coverage describes execution, not whether assertions pass.

## First milestone: at least 30% in the measured scope

The only area below 30% at baseline was `stack/platforms` (113/480, 23.5%).
The platforms suite with the two new HALO smoke-client tests covered 204/480
(42.5%) with the same denominator. `remeasured` stores that result separately
from the baseline. The other areas retain their original readings; the lowest
remaining score in the measured scope is `axis-channel` at 37.5%.

Both new tests passed on Linux with Node 22. The platforms rerun reported
73 passed, 1 pre-existing installer failure (`gh` unavailable on the VM),
and 1 pre-existing health-check skip. No CI workflow or threshold was changed.
