# Agent lifecycle

The agent lifecycle state machine (`start` / `ready` / `drain` / `suspend` /
`teardown`) lives in the importable package **`packages/uad_lifecycle/`**.

This directory is a **pointer only** and contains no Python modules, because
hyphenated directory names under `packages/` cannot be imported as Python
packages (finding `F6`).

- Contract implementation: [`packages/uad_lifecycle/`](../../uad_lifecycle/)
- Planning doc: [`docs/planning/e03/lifecycle.md`](../../../../docs/planning/e03/lifecycle.md)
- Synthetic fixture: [`tests/fixtures/planning/e03/lifecycle.json`](../../../../tests/fixtures/planning/e03/lifecycle.json)

Import it from the source tree with:

```bash
PYTHONPATH=packages python3 -B -c 'import uad_lifecycle'
```
