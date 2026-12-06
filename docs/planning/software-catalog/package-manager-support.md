# Package Manager Support (`UAD-E10-WP10-T01`)

Status: Versioned contract `1.0.0` — implementation in [`schemas/software-catalog/package-manager-support/`](../../../schemas/software-catalog/package-manager-support/).

## 1. Purpose

Define the supported read-only package-manager inventory/source interfaces and
record OS/edition/permission and error status by a pinned snapshot. This
contract never triggers an install/update/remove or a production discovery.

## 2. Supported managers

| Manager | OS | Formats |
| --- | --- | --- |
| `dpkg` | linux | `dpkg-status` |
| `rpm` | linux | `rpm-qa` |
| `winget` | windows | `winget-list` |
| `brew` | macos | `brew-list` |

## 3. Inventory record

`record_inventory` records:

| Field | Meaning |
| --- | --- |
| `manager` / `os` / `edition` | Interface identity |
| `permission` | Always `read_only` |
| `status` | `ok` / `partial` / `unavailable` / `permission_denied` |
| `snapshot` | Pinned snapshot id |
| `formats` / `packages` | Recorded inventory |
| `claim_origin` | `submitted` / `observed` / `inferred` |
| `evidence` | Source lineage |

## 4. Explicit refusal

- Unrecognized manager → `unknown_manager`.
- Unsupported OS for the manager → `unsupported_os`.
- A mutation action (`install`, `update`, `remove`, …) → `mutation_forbidden`.

## 5. Boundary

tenant / device / installation / serial / user keys are refused at any depth.

## 6. Synthetic verification

The fixture [`tests/fixtures/uad/software-catalog/package-manager-support.json`](../../../tests/fixtures/uad/software-catalog/package-manager-support.json)
covers dpkg/RPM reads, WinGet and Homebrew recorded metadata, an unavailable
executable, a partial list, denied permission, an unknown manager and an
unsupported OS, verified by
[`test_package_manager_support.py`](../../../schemas/software-catalog/package-manager-support/test_package_manager_support.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q schemas/software-catalog/
```

## 7. Dependencies

- **#718 (UAD-E10-WP09-T01)** — the upstream source interface this contract
  records.
