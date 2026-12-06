# Local observation buffering

The local observation buffering contract (bounded queue, stable observation
IDs, atomic journal writes, invalid-record quarantine, minimized raw storage,
payload-free logging) lives in the importable package
**`packages/uad_buffer/`**.

This directory is a **pointer only** and contains no Python modules, because
hyphenated directory names under `packages/` cannot be imported as Python
packages (finding `F6`).

- Contract implementation: [`packages/uad_buffer/`](../../uad_buffer/)
- Planning doc: [`docs/planning/e03/buffer.md`](../../../../docs/planning/e03/buffer.md)
- Synthetic fixture: [`tests/fixtures/planning/e03/buffer.json`](../../../../tests/fixtures/planning/e03/buffer.json)

Import it from the source tree with:

```bash
PYTHONPATH=packages python3 -B -c 'import uad_buffer'
```
