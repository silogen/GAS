# Working on this repository through GAS

This is sympy. The sandbox has no network.

- Install packages with the `install_packages` tool into `.venv`: the whole `requirements.lock` (`lockfile`). Never run pip directly.
- Run tests with sympy's own runner: `.venv/bin/python bin/test <test file>`.
- Before a push, run `export <files>` for the files you changed: a push sends what was exported.
- A push waits for an approver.
