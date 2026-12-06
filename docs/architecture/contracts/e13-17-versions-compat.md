# API Contract Version Compatibility (`UAD-E13-WP17-T01`)

Status: Versioned contract `1.0.0` — implementation in [`services/api/versions/compat/`](../../../../services/api/versions/compat/).

## 1. Purpose

Define compatibility rules for additive fields and version sunset, so versioned
clients negotiate a known contract and breaking versions get an explicit
migration/error.

## 2. Negotiation

`negotiate(client_version)`:

- `known` → `{"status": "ok", "negotiated_version": <version>}`.
- `sunset` (breaking, e.g. `0.9.0`) → `{"status": "sunset", "migration": {...}}`.
- `unknown` → `{"status": "unknown", "error": "unknown_version"}`.

## 3. Additive fields vs enum extension

`validate_payload(payload, client_version)`:

- **Additive fields** introduced by a newer version are ignored by older
  clients (`ignored_additive_fields`) — backward-compatible.
- **Enum extension** (a new enum value in a newer version) is reported as an
  explicit incompatibility (`unknown_enum`) for older clients.

## 4. Migration

`migrate_payload(payload, from_version)` applies the declared field map for a
sunset version (e.g. `0.9.0` `name` → `1.0.0` `device_name`).

## 5. Module loading

`versions_compat.py` is a flat module (no `__init__.py`) loaded via `sys.path`
/ `importlib` (with `sys.modules[spec.name] = module` before `exec_module`), so
a full-repo `pytest -q services/api/` never collides on a bare `compat` module
name.

## 6. Synthetic verification

The fixture [`services/api/versions/compat/versions-compat-fixtures.json`](../../../../services/api/versions/compat/versions-compat-fixtures.json)
covers golden prior and current payloads, unknown negotiation, additive fields,
an enum extension, and a sunset migration, verified by
[`test_api_versions_compat.py`](../../../../services/api/versions/compat/test_api_versions_compat.py):

```bash
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q services/api/versions/compat/ services/api/
```

## 7. Dependencies

No required blocking issue.
