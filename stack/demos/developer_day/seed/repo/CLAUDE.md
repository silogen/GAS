# logdates

A small library: dates read out of log lines (`parse_date`), and how old they are (`age_label`).

- Code is in `logdates/`, tests in `tests/` (standard-library `unittest`, no pytest).
- Run the tests from the repository root: `python3 -m unittest discover -s tests -v`. Once `.venv` exists, use `.venv/bin/python` instead of `python3`.
- Keep a change to what the task asks. A test that fails because of an open issue is fixed with that issue, not as part of another change.
- New dependencies go in `pyproject.toml`'s `dependencies`; `requirements.lock` holds the approved, hash-pinned set.

## Working on GAS

This repository is developed through GAS, so the sandbox has no network.

- Install packages with the `install_packages` tool into `.venv`: by name, or the whole `requirements.lock` (`lockfile`). Never run pip directly.
- A push waits for an approver.
