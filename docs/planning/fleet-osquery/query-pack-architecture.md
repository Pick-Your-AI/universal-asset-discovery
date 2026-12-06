# osquery query pack architecture

Status: versioned contract for `UAD-E09-WP05-T01` ([#652](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/652)). Parent `UAD-E09-WP05` ([#631](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/631)); depends on `UAD-E09-WP04-T01` ([#651](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/651)).

Every pack is a signed, versioned set of read-only osquery queries. Each query declares a reviewable purpose, a recorded fixture, stability, sensitivity, consent owner, retention purpose, interval, snapshot mode and row budget. Unknown tables, columns, platforms and fields are denied by default.

Pinned upstream: osquery **5.14.1**, `osquery/config/packs.cpp` and `osquery/core/system.cpp` (`checkPlatform`), read 2026-12-06 UTC. osquery is licensed `Apache-2.0 OR GPL-2.0-only` at the repository level; no upstream source is copied into this adapter and no license route is selected (`third-party/notices/upstream-review.md`).

Implementation: `collectors/osquery/query-pack-architecture/query_pack_architecture.py`. Fixture: `tests/fixtures/uad/fleet-osquery/query-pack-architecture.json`. Tests: `collectors/osquery/query-pack-architecture/test_osquery_query_packs.py`.

## 1. Boundary

- The pack architecture is a control-plane format: UAD signs, verifies and lints the pack; osquery consumes only the approved inner pack body over authenticated transport.
- The adapter never runs osquery, opens a socket or executes SQL. The SQL policy is the one delivered for #651 (`collectors/osquery/osquery-integration/osquery_policy.py`), loaded with importlib under a unique module name.
- Only `SELECT` statements over allowlisted tables and columns are accepted. There is no command, script, extension, shell or write surface in a pack.

## 2. Signed pack envelope

```json
{
  "schema_version": "1.0.0",
  "pack": { "name": "uad-osquery-inventory", "uad": {}, "platform": "darwin", "queries": {} },
  "signature": { "algorithm": "hmac-sha256", "key_id": "uad-synthetic-pack-key-1", "value": "<64 lowercase hex>" }
}
```

- The signature is HMAC-SHA256 over the canonical JSON of `pack` (sorted keys, compact separators, ASCII).
- `key_id` must be in the caller's trusted key set; the secret is supplied in memory and is at least 32 bytes.
- Missing, malformed, tampered or untrusted signatures fail closed. Canonicalization is order-independent.
- The envelope is a UAD format, not an osquery-native one; osquery ignores unknown pack-level members.

## 3. Pack structure

| Field | Required | Rule |
| --- | --- | --- |
| `name` | yes | kebab-case; unique across a manifest |
| `uad.revision` | yes | semver pack revision |
| `uad.description` | yes | non-empty review description |
| `platform` | yes | exact token(s), section 4 |
| `version` | no | minimum osquery version; must not exceed the 5.14.1 pin |
| `description` | no | non-empty |
| `shard` | no | must be absent or 0; sharding is rejected |
| `discovery` | no | must be absent or empty; discovery SQL is not supported |
| `queries` | yes | non-empty object, at most 50 queries |

osquery silently skips a pack query when its shard is below the machine shard, when its platform does not match, or when its required version is above the running version. UAD rejects those cases instead of inheriting a silent coverage gap.

## 4. Query structure

| Field | Required | Rule |
| --- | --- | --- |
| `query` | yes | one bounded `SELECT`, at most 4096 characters, section 6 |
| `interval` | yes | integer, 300..86400 seconds, section 5 |
| `snapshot` | yes | explicit boolean |
| `removed` | yes | must be exactly `false`; osquery defaults it to `true` |
| `platform` | no | exact token(s), must be a subset of the pack platform |
| `version` | no | minimum osquery version; must not exceed the pin |
| `shard` | no | must be absent or 0 |
| `denylist` | no | boolean |
| `description` | no | non-empty |
| `uad.purpose` | yes | one line, at least 10 characters |
| `uad.fixture` | yes | kebab-case id of a recorded result in the fixture |
| `uad.stability` | yes | `stable` or `experimental` |
| `uad.sensitivity` | yes | `inventory`, `identifier` or `security` |
| `uad.consent_owner` | yes | `none`, `tenant` or `device-owner` |
| `uad.retention_purpose` | yes | `inventory`, `audit` or `privacy` |
| `uad.row_budget` | yes | 1..1000 rows per run |

## 5. Interval and snapshot bounds

| Bound | Value | Basis |
| --- | --- | --- |
| Minimum interval | 300 s | UAD collection budget |
| Maximum interval | 86400 s | UAD freshness budget |
| Minimum snapshot interval | 600 s | snapshots return full state on every run |
| osquery default interval | 3600 s | `packs.cpp` `schedule_default_interval` |
| osquery maximum interval | 604800 s | `packs.cpp` `kMaxQueryInterval` |
| Row budget | 1..1000 | matches `MAX_ROWS` in the #651 adapter |

A query with a missing, non-integer, zero or out-of-range interval is rejected. osquery's own parser merely logs and skips an invalid pack query; UAD rejects the whole pack.

## 6. SQL policy

The #651 policy enforces: exactly one statement; `SELECT` only; no comments, `UNION`/`INTERSECT`/`EXCEPT`, joins, subqueries, `PRAGMA`, `ATTACH`, `DETACH`, DML, DDL, `VACUUM`, `LOAD_EXTENSION`, `INTO` or `OUTFILE`; bare allowlisted columns only (no `*`, functions, aliases or expressions); no `WHERE`, `ORDER BY` or `GROUP BY`; an optional `LIMIT` within the ceiling; and an allowlisted table with explicit columns. Restricted columns (serials, app environment, Windows identifying numbers) are rejected, never collected.

The query platform must be supported by the queried table on **every** declared OS: a query on `apps` with platform `posix` or `any` is rejected because `apps` is macOS-only.

## 7. Platform scope

osquery's `checkPlatform` uses substring matching: a token like `not-linux` still matches Linux. UAD therefore requires exact tokens from this table, then checks table availability per OS:

| Token | Operating systems |
| --- | --- |
| `darwin` | macOS |
| `linux` | Linux |
| `windows` | Windows |
| `posix` | Linux, macOS |
| `any` | Linux, macOS, Windows |

An omitted platform means all operating systems, so it is accepted only for tables available on all three. Mobile platforms have no osquery runtime and are not part of this pack architecture.

## 8. Fail-closed dispositions

Signature issues: `signature_missing`, `signature_invalid`, `signature_key_untrusted`, `signature_algorithm`, `signature_schema`.

Pack/query structure: `pack_schema`, `pack_name`, `pack_uad`, `pack_platform`, `pack_field_unknown`, `pack_field_missing`, `pack_shard`, `discovery_unsupported`, `query_count`, `query_schema`, `query_name`, `query_length`, `query_interval`, `query_snapshot_interval`, `query_removed_enabled`, `query_shard_enabled`, `query_platform`, `query_platform_scope`, `query_version`, `query_denylist`, `query_uad`, `query_uad_field`, `query_stability`, `query_sensitivity`, `query_consent_owner`, `query_retention`, `query_row_budget`, `fixture_missing`, `duplicate_pack_name`.

Collection refusals: `rejected_query_shape`, `rejected_restricted_column`, `not_collected` (deferred/privileged table), `unsupported_for_os`, `not_yet_verified`.

A pack with any issue is invalid; the linter reports all issues rather than the first.

## 9. Fixture replay cases

Each case patches the base pack and is then signed according to its scenario (`valid`, `tampered`, `wrong-key`, `untrusted-key`, `missing`). Expected outcomes are exact.

<!-- BEGIN CASE TABLE -->
| case | signing | expected | reason |
|---|---|---|---|
| `valid-pack` | valid | valid |  |
| `unsigned-pack` | missing | invalid | signature_missing |
| `wrong-key-signature` | wrong-key | invalid | signature_invalid |
| `untrusted-key-id` | untrusted-key | invalid | signature_key_untrusted |
| `tampered-after-signing` | tampered | invalid | signature_invalid |
| `mutating-sql` | valid | invalid | rejected_query_shape |
| `wildcard-projection` | valid | invalid | rejected_query_shape |
| `secret-like-column` | valid | invalid | rejected_restricted_column |
| `restricted-serial` | valid | invalid | rejected_restricted_column |
| `unapproved-table` | valid | invalid | rejected_query_shape |
| `invalid-platform-token` | valid | invalid | query_platform |
| `platform-table-mismatch` | valid | invalid | unsupported_for_os |
| `query-platform-outside-pack` | valid | invalid | query_platform_scope |
| `interval-too-low` | valid | invalid | query_interval |
| `interval-too-high` | valid | invalid | query_interval |
| `snapshot-too-frequent` | valid | invalid | query_snapshot_interval |
| `disabled-query` | valid | invalid | query_removed_enabled |
| `sharded-query` | valid | invalid | query_shard_enabled |
| `version-above-pin` | valid | invalid | query_version |
| `missing-purpose` | valid | invalid | query_uad_field |
| `invalid-stability` | valid | invalid | query_stability |
| `missing-recorded-fixture` | valid | invalid | fixture_missing |
| `row-budget-too-high` | valid | invalid | query_row_budget |
| `denylist-not-boolean` | valid | invalid | query_denylist |
| `interval-not-integer` | valid | invalid | query_interval |
| `multi-statement` | valid | invalid | rejected_query_shape |
| `sql-comment` | valid | invalid | rejected_query_shape |
<!-- END CASE TABLE -->

## 10. Query plan for the approved base pack

<!-- BEGIN QUERY TABLE -->
| query | table | columns | OS | interval | snapshot | stability | sensitivity | consent owner | retention | row budget | fixture |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `system_info` | `system_info` | `hostname`, `cpu_brand`, `physical_memory` | macos | 3600 | true | stable | inventory | none | inventory | 100 | `system-info-macos` |
| `apps` | `apps` | `name`, `bundle_identifier`, `bundle_version` | macos | 7200 | true | stable | inventory | none | inventory | 100 | `apps-macos` |
| `pci_devices` | `pci_devices` | `pci_slot`, `vendor_id`, `model_id` | macos | 3600 | true | experimental | inventory | none | inventory | 100 | `pci-devices-macos` |
<!-- END QUERY TABLE -->

## 11. Recorded results

Each `uad.fixture` names a recorded result in the fixture document. The tests require the recorded query to be the pack query verbatim, replay it through the #651 adapter (`accepted`), and require the returned row count to stay within the query's `uad.row_budget`. Recorded results are synthetic `EXAMPLE-*` rows.

## 12. Privacy and collections

- Observations are `user_data`: pack outputs describe individual devices. Shared `hardware_catalog` / `software_catalog` admission receives only product identity, never device or tenant identifiers.
- No secrets are collected: restricted columns are rejected by the SQL policy before a pack is accepted.
- The fixture is labeled synthetic and contains no real host, user or tenant record.

## 13. Executable contract and tests

```text
PYTHONPATH=packages pytest -p no:cacheprovider -q collectors/osquery/query-pack-architecture/
```

The suite covers the valid base pack, every fixture case (signature, structure, platform, interval, snapshot, disabled/sharded queries, mutating and unapproved SQL, restricted columns, metadata, fixture linkage), canonical JSON order independence, duplicate pack names, bounds, patch semantics, no I/O or process execution during linting, and document/fixture sync. The #651 integration modules are loaded under unique names so a full-repository pytest run cannot collide.

## 14. Deferred

- osquery runtime replay on a host (no osquery runtime was used).
- Discovery queries and sharding, which are rejected in this version.
- `WHERE`-style filters, which the #651 policy rejects.
- Mobile platform packs (no osquery runtime).
- Declarative Device Management.
- `project/platform-matrix.yaml` remains `not-yet-verified`; this pack contract does not upgrade it.

## 15. References

- osquery 5.14.1: https://github.com/osquery/osquery/tree/5.14.1
- Pack source: https://github.com/osquery/osquery/blob/5.14.1/osquery/config/packs.cpp
- Platform check: https://github.com/osquery/osquery/blob/5.14.1/osquery/core/system.cpp
- Schema: https://osquery.io/schema/
- #651 integration: `docs/planning/fleet-osquery/osquery-integration.md`
- Repository: `docs/architecture/three-collections.md`, `docs/architecture/security.md`, `docs/adrs/0002-passive-source-contract.md`.
