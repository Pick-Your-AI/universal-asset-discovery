# osquery integration

Status: versioned adapter contract, pinned to upstream sources and replayed
only against synthetic recorded results. No osquery runtime is executed, no
host is scanned, no privilege is requested and no production endpoint is
contacted. This work is Phase 2 and depends on the Fleet-side assessment
delivered for #606; the Phase 1 passive-inventory gate remains owned upstream.

## 1. Scope and pins

| Item | Pin | Evidence |
| --- | --- | --- |
| osquery | `5.14.1` | [specs tree](https://github.com/osquery/osquery/tree/5.14.1/specs), [schema](https://osquery.io/schema/) |
| License expression | `Apache-2.0 OR GPL-2.0-only` | `third-party/notices/upstream-review.md` |
| Adapter location | `collectors/osquery/osquery-integration` | This deliverable |
| Fixture | `tests/fixtures/uad/fleet-osquery/osquery-integration.json` | This deliverable |

No upstream osquery source is copied into the adapter. `specs/...` paths below
are references into the pinned upstream tree.

## 2. Read-only boundary and inputs

The adapter accepts two recorded input forms and never produces them itself:

- **`recorded-log`** - an osqueryd result-log shape: `{"columns": {...}}`,
  `{"snapshot": [...]}` or a synthetic `{"status": 0, "rows": [...]}` record. A
  non-zero `status` carries the runtime message that produced a refusal.
- **`sandbox-json`** - the `osqueryi --json` array-of-objects snapshot taken
  inside an isolated sandbox.

The adapter never starts osquery, never loads an extension, never opens a
shell, never sends a distributed query and never executes arbitrary SQL. It
has no socket or file access while replaying: the only file read is
`load_fixture`, and the test suite patches `open` and `socket` during
`collect` to prove no extra open call happens.

Authorized inventory tables are allowlisted with an explicit column set. The
column allowlist is the only path by which a value leaves the adapter; columns
outside it are dropped and recorded, and restricted columns (serials, app
environment, Windows identifying numbers and uninstall strings) are never
emitted.

## 3. Capability surface

Generated from `osquery_policy.capabilities()`:

<!-- BEGIN CAPABILITY TABLE -->
| table | spec path (5.14.1) | platforms | permission | allowed columns | restricted columns |
|---|---|---|---|---|---|
| `system_info` | `specs/system_info.table` | linux, macos, windows | unprivileged | `board_model`, `board_vendor`, `board_version`, `computer_name`, `cpu_brand`, `cpu_logical_cores`, `cpu_microcode`, `cpu_physical_cores`, `cpu_sockets`, `cpu_subtype`, `cpu_type`, `hardware_model`, `hardware_vendor`, `hardware_version`, `hostname`, `local_hostname`, `physical_memory`, `uuid` | `board_serial`, `hardware_serial` |
| `cpu_info` | `specs/cpu_info.table` | linux, macos, windows | unprivileged | `address_width`, `device_id`, `logical_processors`, `manufacturer`, `max_clock_speed`, `model`, `number_of_cores`, `processor_type`, `socket_designation` | none |
| `pci_devices` | `specs/posix/pci_devices.table` | linux, macos | unprivileged | `driver`, `model`, `model_id`, `pci_class`, `pci_class_id`, `pci_slot`, `pci_subclass`, `pci_subclass_id`, `subsystem_model`, `subsystem_model_id`, `subsystem_vendor`, `subsystem_vendor_id`, `vendor`, `vendor_id` | none |
| `deb_packages` | `specs/linux/deb_packages.table` | linux | unprivileged | `arch`, `name`, `revision`, `size`, `source`, `status`, `version` | none |
| `rpm_packages` | `specs/linux/rpm_packages.table` | linux | unprivileged | `arch`, `epoch`, `install_time`, `name`, `release`, `size`, `source`, `vendor`, `version` | none |
| `apps` | `specs/darwin/apps.table` | macos | unprivileged | `bundle_executable`, `bundle_identifier`, `bundle_name`, `bundle_package_type`, `bundle_short_version`, `bundle_version`, `category`, `development_region`, `display_name`, `minimum_system_version`, `name`, `path` | `environment` |
| `programs` | `specs/windows/programs.table` | windows | unprivileged | `install_date`, `install_location`, `install_source`, `language`, `name`, `publisher`, `version` | `identifying_number`, `uninstall_string` |
<!-- END CAPABILITY TABLE -->

Platform availability comes from the 5.14.1 spec files and the platform lists
in `specs/CMakeLists.txt`:

- `system_info` is a platform-independent spec (CMake L64) with implementations
  for darwin, linux and windows; upstream's README lists Linux, macOS and
  Windows.
- `cpu_info` is built for Linux, macOS and Windows (L87).
- `pci_devices` lives at `specs/posix/pci_devices.table` and is built for
  **Linux and macOS** (L238), not Linux only.
- `deb_packages` is Linux-only and behind `OSQUERY_BUILD_DPKG` (L333-337);
  `rpm_packages` is Linux-only (L185); `apps` is macOS-only (L94); `programs`
  is Windows-only (L290).
- FreeBSD has no evidence at 5.14.1 (no `freebsd` paths in the tree), so it
  stays `not-yet-verified`. iOS, iPadOS and Android have no osquery runtime and
  are out of scope for this adapter.

## 4. Query policy

`osquery_policy.evaluate_query` is a conservative lexical gate around an
already-approved pack. It is not a SQL parser: anything it cannot prove safe is
rejected.

- Exactly one statement, `SELECT` only; a single trailing `;` is allowed.
- No SQL comments (`--`, `/*`, `*/`), no `UNION`/`INTERSECT`/`EXCEPT`, no
  `JOIN`, no subquery, no `PRAGMA`, `ATTACH`, `DETACH`, `INSERT`, `UPDATE`,
  `DELETE`, `DROP`, `ALTER`, `CREATE`, `REPLACE`, `VACUUM`, `LOAD_EXTENSION`,
  `INTO` or `OUTFILE`.
- Projection is a comma-separated list of bare column names (optionally
  table-qualified). No `*`, functions, aliases, expressions, `WHERE`,
  `ORDER BY` or `GROUP BY`.
- Optional `LIMIT n` with `1 <= n <= 1000`; results are capped at 1000 rows.
- The table must be in the allowlist. Deferred privileged tables are reported
  as `not_collected`.
- The OS gate runs before replay: a known runtime OS that the table does not
  support is `unsupported_for_os`; any other OS is `not-yet-verified`.
- Restricted columns are `rejected_restricted_column`; other unlisted columns
  are `rejected_query_shape`.

## 5. Input contract

`osquery_adapter.validate_fixture` enforces this shape. Unknown fields,
unpinned versions, duplicate case ids, a selected license route, a capability
mismatch and missing replay categories fail closed with `IntegrationError`.

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `osquery` | object | exactly `{pin: "5.14.1", schema_url: "https://osquery.io/schema/"}` |
| `license` | object | `{expression: "Apache-2.0 OR GPL-2.0-only", selected_route: null, vendored_upstream_source: false}` |
| `capabilities` | object | must equal `osquery_policy.capabilities()` for the read-only, statement, row, limit and table fields |
| `cases` | array | non-empty; unique kebab-case `id` |
| `cases[].kind` | string | `recorded-log` or `sandbox-json` |
| `cases[].os` | string or null | host OS used for the gate; null means no gate |
| `cases[].query` | string | candidate statement, evaluated before replay |
| `cases[].recorded` | any | recorded payload; never executed |
| `cases[].expected` | object | exactly `disposition`, `table`, `columns`, `dropped_columns`, `rows` |
| `cases[].tags` | array | controlled tags; must cover allowed, table-absent, permission-denied and disallowed-shape |

## 6. Replay cases

Generated from the fixture:

<!-- BEGIN CASE TABLE -->
| case | kind | OS | query | expected |
|---|---|---|---|---|
| `allowed-system-info` | recorded-log | macos | `SELECT hostname, uuid, cpu_brand, physical_memory FROM system_info;` | accepted |
| `allowed-deb-packages` | sandbox-json | linux | `SELECT name, version, arch FROM deb_packages;` | accepted |
| `allowed-pci-devices` | recorded-log | macos | `SELECT pci_slot, vendor, model, vendor_id, model_id FROM pci_devices;` | accepted |
| `empty-result` | recorded-log | linux | `SELECT name, version FROM rpm_packages;` | accepted_empty |
| `table-absent` | recorded-log | linux | `SELECT name, version FROM deb_packages;` | unsupported_for_os |
| `permission-denied` | recorded-log | macos | `SELECT name, bundle_identifier FROM apps;` | os_permission_limited |
| `disallowed-write` | recorded-log | macos | `DELETE FROM system_info;` | rejected_query_shape |
| `disallowed-star` | recorded-log | linux | `SELECT * FROM system_info;` | rejected_query_shape |
| `disallowed-union` | recorded-log | linux | `SELECT hostname FROM system_info UNION SELECT name FROM apps;` | rejected_query_shape |
| `disallowed-multi-statement` | recorded-log | linux | `SELECT hostname FROM system_info; SELECT name FROM apps;` | rejected_query_shape |
| `disallowed-comment` | recorded-log | linux | `SELECT hostname FROM system_info -- trailing` | rejected_query_shape |
| `disallowed-pragma` | recorded-log | linux | `PRAGMA table_info(system_info);` | rejected_query_shape |
| `disallowed-unlisted-table` | recorded-log | linux | `SELECT name FROM osquery_info;` | rejected_query_shape |
| `disallowed-restricted-column` | recorded-log | linux | `SELECT hardware_serial FROM system_info;` | rejected_restricted_column |
| `disallowed-where` | recorded-log | linux | `SELECT hostname FROM system_info WHERE hostname LIKE '%';` | rejected_query_shape |
| `disallowed-limit` | recorded-log | linux | `SELECT hostname FROM system_info LIMIT 5000;` | rejected_query_shape |
| `privileged-deferred` | recorded-log | linux | `SELECT pid, name FROM processes;` | not_collected |
| `restricted-column-dropped` | recorded-log | linux | `SELECT hostname, cpu_brand FROM system_info;` | accepted_partial |
| `malformed-recorded` | recorded-log | linux | `SELECT hostname FROM system_info;` | rejected_unexpected_result |
| `unknown-os` | recorded-log | freebsd | `SELECT hostname FROM system_info;` | not-yet-verified |
| `unsupported-os` | recorded-log | macos | `SELECT name, version FROM rpm_packages;` | unsupported_for_os |
| `allowed-limit` | recorded-log | linux | `SELECT hostname FROM system_info LIMIT 100;` | accepted |
<!-- END CASE TABLE -->

## 7. Expected output and observation envelope

`collect` returns a `CollectionResult` with `case_id`, `disposition`, `table`,
`columns`, projected `rows`, `dropped_columns` and a human-readable `detail`.
The fixture's `expected` block is the exact golden output for each case.

`build_observation` wraps one collected row in `schemas/observations/v1.json`:
the caller supplies the source, device and observation UUIDs plus timestamps and
collector version; `source_record_id` is `osquery:<table>:<row digest>`;
`catalog_id` and `match_confidence` are null; `quality.state` is `observed` or
`partial`. Restricted columns are absent from both `raw_value` and
`normalized_value`.

## 8. Failure and permission semantics

| Disposition | Meaning | Behavior |
| --- | --- | --- |
| `accepted` | Allowlisted table, columns and OS | Emit projected rows |
| `accepted_empty` | Query succeeded with zero rows | Valid data; never infer uninstalled |
| `accepted_partial` | Rows returned but some data was dropped or capped | Emit only allowlisted columns; record the reason |
| `not_collected` | Privileged or deferred table | Do not query, do not represent as empty |
| `unsupported_for_os` | Table absent for that OS or build option | Do not retry; no rows |
| `not-yet-verified` | OS without pinned evidence | Do not claim support |
| `os_permission_limited` | TCC / Full Disk Access / privilege denial | Do not retry blindly; preserve the message |
| `retryable_runtime_error` | Timeout or deadline | Bounded retry only |
| `rejected_query_shape` | Statement outside the policy | Fail closed; never send |
| `rejected_restricted_column` | Serial or other restricted column | Fail closed; never collect |
| `rejected_unexpected_result` | Unrecognized payload or schema change | Fail closed; inspect the raw record |

Exact runtime error strings are not verified in this environment (no osquery
runtime is used); matching is heuristic and the raw message is preserved in
`detail`.

## 9. License notice separation

osquery is `Apache-2.0 OR GPL-2.0-only` at the repository level. This adapter
is independently authored and vendors no upstream source, so no route is
selected (`SELECTED_LICENSE_ROUTE = None`) and the Apache-2.0 and GPL-2.0-only
notice obligations stay separate. `collectors/osquery/osquery-integration/NOTICE.md`
records the separation; selecting a route is a release gate before any
upstream import, link, modification or redistribution
(`third-party/notices/upstream-review.md`, `docs/adrs/0003-open-decisions.md`).

## 10. Platform, privilege and deferred work

- `project/platform-matrix.yaml` remains authoritative: every platform is
  `not-yet-verified` with `evidence: null`. This adapter does not upgrade it.
- Privileged or non-inventory tables (`processes`, `listening_ports`, `alf`,
  `suid_bin`) are deferred and represented as `not_collected`.
- Column-level platform differences are not modelled: only the base schema of
  each table is allowlisted, so Darwin/Windows extended `cpu_info` columns are
  deferred.
- Not assessed: live sandbox execution, osquery daemon configuration, pack
  scheduling and cadence, rate limits, mobile platforms and Fleet-side
  distributed queries (see #606 and the Fleet integration work).

## 11. Fixture digest and reproducibility

<!-- BEGIN FIXTURE DIGEST -->
sha256: 025171b8c41b405bfacd4b04aa63593b4b53ed86a28d3dd303eae1df84844021
<!-- END FIXTURE DIGEST -->

Reproduce with:

```text
git diff --check main...HEAD
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q collectors/osquery/osquery-integration/
python3 /tmp/uad-preflight-audit.py <worktree> main
```

## 12. References

- osquery 5.14.1: https://github.com/osquery/osquery/tree/5.14.1
- osquery schema: https://osquery.io/schema/
- Repository contracts: `docs/architecture/three-collections.md`,
  `docs/source-integrations/osquery.md`, `schemas/observations/v1.json`,
  `docs/adrs/0002-passive-source-contract.md`.
- Dependency: #606 (Fleet/osquery architecture assessment).
