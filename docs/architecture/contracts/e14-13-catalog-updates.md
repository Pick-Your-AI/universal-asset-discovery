# E14-13: Controlled Catalog Update Staging & Provenance-Preserving Promotions

Contract for `UAD-E14-WP13-T01` ([#1026](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1026)). Defines staged, provenance-preserving catalog updates: assertions land in staging tables with explicit provenance, are promoted only after approval and verification, and conflicting claims fail closed while staying source-tagged. Implementation: `database/catalog/updates/catalog_updates.sql` (target PostgreSQL 16), rollback `catalog_updates_rollback.sql`, verifier `verify_db_catalog_updates.py`, test suite `test_db_catalog_updates.py`, synthetic scenarios `fixtures/update-cases.json`.

## 1. Path mapping

The work-item deliverable path `db/catalog/updates/` **maps to `database/catalog/updates/`**. The repository convention forbids a top-level `db/` directory (enforced by the advisory pre-flight audit); all database artifacts live under `database/`. Tests assert that no top-level `db/` path exists.

## 2. Model

Per catalog schema (`hardware_catalog`, `software_catalog`):

| Object | Purpose |
| --- | --- |
| `staged_updates` | assertions awaiting promotion: `target` (`product`), `target_id`, versioned `assertion` (jsonb), `assertion_version`, `provenance`, `verification_state` (`verified` / `unverified` / `unknown`), `update_state` (`staged` → `approved` → `applied`, or `rejected`) |
| `applied_updates` | append-only promotion history: update id, target, assertion, version, provenance, applied time — **never rewritten** (trigger-refused UPDATE/DELETE) |
| `approve_update(uuid)` | moves a staged assertion to `approved` (records `approved_at`) |
| `apply_update(uuid)` | promotes an approved, verified assertion to the live catalog in one transaction |

### Provenance (required on every assertion)

```json
{
  "source_id": "string",
  "source_record_id": "string",
  "rights_basis": "cleared | synthetic",
  "evidence_checksum": "sha256:<64 hex>"
}
```

A CHECK enforces all four fields plus the `rights_basis` enumeration. Hardware product promotions append a `catalog_update` entry to the product's `evidence` array (per #1016); every promotion is recorded in `applied_updates` in the same transaction.

## 3. Promotion rules (fail-closed)

1. **Approval required**: applying a non-`approved` update fails (`23514`, "not approved") and the catalog is unchanged.
2. **Verification required**: applying an unverified update fails (`23514`, "not verified").
3. **Assertion keys are scoped**: hardware products accept `title`; software products accept `product_name`, `publisher`, `family`. Any other assertion key is refused (`unsupported assertion key`).
4. **Conflicts fail closed**: an assertion for the same subject and `assertion_version` whose canonical content differs from another `staged`/`approved`/`applied` claim refuses promotion (`23505`, `catalog_update_conflict`, naming the competing source records). **Conflicting claims remain source-tagged** — both rows survive with their provenance; nothing is silently merged or overwritten.
5. **No unit data**: assertions carrying `serial_number`, `device_id`, `tenant_id`, `raw_payload` or `raw_value` at any depth are rejected by CHECK at staging time.
6. **Isolation from user_data**: staging tables carry no tenant/device/unit columns, have no cross-schema foreign keys, and the DDL never references `user_data`.

Promotion, evidence append and history insert happen in a single transaction — atomic commit or full rollback.

## 4. Access

- `uad_hw_catalog_writer` / `uad_sw_catalog_writer`: INSERT/UPDATE on their `staged_updates`, SELECT on `applied_updates`, EXECUTE on `approve_update`/`apply_update` (revoked from PUBLIC).
- `uad_catalog_reader`, `uad_tenant_reader`: SELECT on `applied_updates`.

## 5. Synthetic scenarios (`fixtures/update-cases.json`)

| Case | Expectation |
| --- | --- |
| `upd-01-apply-product-title` | approved + verified → applied; product title and evidence updated |
| `upd-02-conflicting-claim` | same subject+version, different title → `conflict`; competing source named; claim stays `approved`/source-tagged |
| `upd-03-rejected-not-approved` | apply without approval → refused; catalog unchanged |
| `upd-04-rejected-unverified` | approved but unverified → refused; catalog unchanged |
| `upd-05-software-product-name` | software promotion → applied; product name updated |

The live verifier replays the scenario set twice on a disposable scratch database (with rollback and reseed in between) and asserts identical outcomes — the fixture is reproducible.

## 6. Verification

Static (always run, no SQL):

```sh
PYTHONPATH=packages pytest -p no:cacheprovider -q database/catalog/updates/
```

Live (PostgreSQL 16+, only when `UAD_TEST_PG_CONTAINER` or `UAD_TEST_PG_DSN` is set; otherwise skipped, never reported as passed):

```sh
python3 database/catalog/updates/verify_db_catalog_updates.py --live
```

The live run also asserts post-commit isolation: no forbidden columns in the staging tables and no cross-schema foreign keys from them.
