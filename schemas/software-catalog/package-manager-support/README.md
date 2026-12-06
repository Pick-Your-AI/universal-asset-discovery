# Package Manager Support (UAD-E10-WP10-T01, #719)

Supported read-only package-manager inventory/source interfaces:

| Manager | OS | Formats |
| --- | --- | --- |
| `dpkg` | linux | `dpkg-status` |
| `rpm` | linux | `rpm-qa` |
| `winget` | windows | `winget-list` |
| `brew` | macos | `brew-list` |

- An unrecognized manager or an unsupported OS yields an explicit refusal.
- This contract never triggers install/update/remove or production discovery.
- tenant / device / installation / serial / user keys are refused at any depth.

## Verification

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/package-manager-support/
```
