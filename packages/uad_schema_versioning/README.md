# uad_schema_versioning: schema versioning (UAD-E02-WP12-T01, #255)

Status: proposed contract, version 1.0.0. Standard library only, Python 3.12+. Builds on the observation envelope (#251), whose `schema_version` values (`1.0.0`, `2.0.0`) this contract generalizes.

Work-item path `packages/common-contracts/schema-versioning` maps to this package. See [docs/planning/e02/schema-versions.md](../../docs/planning/e02/schema-versions.md).

## Schema identifiers and registry

- Identifier: `<family>@<major>.<minor>.<patch>` (SemVer 2.0.0 core; no pre-release or build parts; no leading zeros).
- Each registered version declares its fields (type, required or optional), defaults for optional fields it added, a **writer window** (when writers may emit it) and a **reader window** (when readers accept it).
- Converters between majors are declared, and use only `rename` and `default` steps.

## Compatibility when version V is read by reader R (same family)

| Case | Result |
|---|---|
| same major, V older than R | optional fields added since V get their declared defaults |
| same major, V newer than R (even unregistered) | fields R does not know are kept in `unknown_fields`, never dropped |
| different major, declared converter | converted (`rename`, `default`) |
| different major, no converter | rejected `incompatible_version` |
| V unregistered and not newer than R | rejected `unknown_version` |
| V outside its reader window | rejected `outside_reader_window` |
| field type does not match | rejected `type_mismatch`; nothing is coerced |
| required field missing | rejected `missing_required_field` |
| malformed identifier | rejected `malformed_schema_id` |

Writers are checked with `check_write()`: unknown versions and versions outside their writer window are refused.

## Conversion log

Every applied default, rename and preserved field is logged (`op`, field, value or source version). The log is capped at `MAX_LOG_ENTRIES` (16); a conversion that needs more is rejected, never truncated. A converted record carries `converted_from`.

## Queues never lose envelopes

`process_queue()` reads each queued envelope's `payload`. Rejected envelopes are parked unchanged with their reason; nothing is dropped, and parked envelopes can be replayed once the registry learns their version.

## Rollback and forward compatibility (N-1, N, N+1)

- **Writers roll back from N to N-1:** a reader at N reads N-1 and fills declared defaults.
- **Readers roll back from N to N-1** while writers emit N: the N-1 reader keeps N's extra fields in `unknown_fields`, so they survive and can be written back.
- **Writers move to N+1 (minor) before readers:** readers at N keep the new fields in `unknown_fields`.
- **Next major:** readers without a converter park those envelopes; after the registry gains the converter, the parked envelopes are replayed.
- The real envelope v1 → v2 change has no converter, because v2 needs a `tenant_id` that v1 records do not have; v1 envelopes are parked rather than given an invented tenant.

## Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q packages/uad_schema_versioning/
PYTHONPATH=packages python3 -B -c 'from uad_schema_versioning import run_fixture; print(run_fixture("tests/fixtures/planning/e02/schema-versions.json") or "OK")'
```

Synthetic and in memory. No durable queue or database.
