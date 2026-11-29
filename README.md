# GAS end-to-end results

This branch holds the write-ups and evidence of the end-to-end rounds on
release packages, and an optional toolkit that scripts some of the journeys.
It is never merged into `main`.

What to fix, and its status, is in one results issue, [#273](https://github.com/silogen/GAS/issues/273). Its table
links to the report each finding was written up in. Each round adds a
comment to it and updates the table.

| Round | Package | Report |
|---|---|---|
| 2026-11-27 | `b315cda19f07` | [report](2026-11-27/report.md) |

- `<round>/report.md`: what was tested, each finding with steps to
  reproduce, the code behind it, a suggested fix and test.
- `<round>/evidence/`: the runs' results tables, ledger summaries and
  terminal screens, with no keys or tokens.
- `tools/`: scripts that install a desk in a throwaway VM and run journeys
  J3 to J11 against it (`tools/README.md`). The `gas-developer-e2e` skill on
  `main` is enough without them.

## A new round

When a new release package is out:

1. **Set up** a desk from the package as the README and `stack/SETUP.md`
   say (`tools/env/`, or a clean machine). Each step you had to change is a
   finding or a deviation.
2. **Retest every open row** of the results issue: its steps are in the
   report the row links to (or `tools/run.sh --desk desk.env`, whose
   `known-failures.yaml` marks the known ones). Then run the rest of the
   journeys in the skill.
3. **Write it up** in a new directory `<date>/report.md`, with
   `<date>/evidence/`, and add a row to the table above. Head the report with
   the package's `.gas-ref`, the skill's `main` commit, and the desk.
4. **Update the issue:**
   - A row that no longer reproduces: Status "does not reproduce on
     `<package>`", with the evidence.
   - A row that still happens: Last seen gets the new package.
   - A new finding: a new row, with the next number in its journey (after
     J10-6 comes J10-7), so IDs stay unique across rounds, and a link to the
     new report.
   - Sort the open rows again: those that are part of an issue the next
     release waits on, those whose fix is ready, and the rest, which do not
     hold the release.
   - A comment with the round's package, desk, what ran and the counts.
5. A row moves to "Fixed" at the end of the issue once its fix is on
   `main` and a later package shows it fixed. The issue stays open; it is the
   place the next round updates.
