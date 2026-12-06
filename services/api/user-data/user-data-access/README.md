# user-data-access

Versioned contract for scoped access to tenant `user_data` device records (#519, `UAD-E07-WP14-T01`). Spec: [`docs/planning/tenant-device/user-data-access.md`](../../../../docs/planning/tenant-device/user-data-access.md).

- `user_data_access.py`: `UserDataAccess.list_devices` and `get_device` share one visibility function, evaluated at an injected server clock (never a caller-supplied time). `projected_fields`, `view_columns` and `view_sql` give the app and database projections from the same tables. `run_case` runs a fixture case.
- `test_user_data_access.py`: runs every case in `tests/fixtures/uad/tenant-device/user-data-access.json`, plus the list/detail agreement, no-leak, view-contract and negative-control checks.

Standard library only (Python 3.12+). There is no `__init__.py` here, as in `consent-management/`. Modules are loaded with `importlib` under unique names, registered in `sys.modules` before `exec_module`.

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q services/api/user-data/user-data-access/
```

The data is synthetic only. These tests check contract mechanics and claim no policy or legal compliance.
