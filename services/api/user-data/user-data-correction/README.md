# user-data-correction

Authorized user_data corrections (UAD-E07-WP16-T01, #521). Flat layout — zero `__init__.py` files under `services/api/user-data/`.

- **Contract module**: [user_data_correction.py](user_data_correction.py)
- **Tests**: [test_user_data_correction.py](test_user_data_correction.py)
- **Fixture**: [tests/fixtures/uad/tenant-device/user-data-correction.json](../../../../tests/fixtures/uad/tenant-device/user-data-correction.json)
- **Planning spec**: [docs/planning/tenant-device/user-data-correction.md](../../../../docs/planning/tenant-device/user-data-correction.md)

Rules: reversible, authorized, append-only corrections with actor, reason and evidence; originals are never overwritten; concurrent edits fail with `stale_version`; cross-tenant and unknown records give one identical refusal; rollback preserves the correction evidence; shared catalog records are never touched.
