# Common collector interface

The common collector interface (probe / collect / cancel / health) lives in
the importable package **`packages/uad_collector_interface/`**.

This directory is a **pointer only** and contains no Python modules, because
hyphenated directory names under `packages/` cannot be imported as Python
packages (finding `F6`).

- Contract implementation: [`packages/uad_collector_interface/`](../../uad_collector_interface/)
- Planning doc: [`docs/planning/e03/interface.md`](../../../../docs/planning/e03/interface.md)
- Synthetic fixture: [`tests/fixtures/planning/e03/interface.json`](../../../../tests/fixtures/planning/e03/interface.json)

Import it from the source tree with:

```bash
PYTHONPATH=packages python3 -B -c 'import uad_collector_interface'
```
