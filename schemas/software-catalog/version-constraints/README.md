# Software Version Constraints (UAD-E10-WP12-T01, #721)

Validates and evaluates version constraints using the ecosystem comparators in
`package-identifiers/versions.py`.

- The exact input syntax is retained; parsing is pure (no `eval`/`exec`).
- Invalid/unknown operators are reported explicitly (`unknown_operators`).
- Each term records its pinned operator + version and the candidate's
  prerelease status.
- Unsupported ecosystems are refused; tenant/device/installation/serial keys
  are refused at any depth.

## Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/version-constraints/
```
