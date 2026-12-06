# Platform abstraction

The platform abstraction contract (OS identity + read-only service adapters,
typed normalized errors, no elevation or shell fallback) lives in the
importable package **`packages/uad_platform/`**.

This directory is a **pointer only** and contains no Python modules, because
hyphenated directory names under `packages/` cannot be imported as Python
packages (finding `F6`).

- Contract implementation: [`packages/uad_platform/`](../../uad_platform/)
- Planning doc: [`docs/planning/e03/platform.md`](../../../../docs/planning/e03/platform.md)
- Synthetic fixture: [`tests/fixtures/planning/e03/platform.json`](../../../../tests/fixtures/planning/e03/platform.json)

Import it from the source tree with:

```bash
PYTHONPATH=packages python3 -B -c 'import uad_platform'
```
