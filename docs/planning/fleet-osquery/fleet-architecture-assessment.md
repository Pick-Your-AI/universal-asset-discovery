# Fleet and osquery architecture assessment

Status: assessment only, pinned to upstream sources. No live Fleet endpoint was
contacted, no host was scanned, and no query, write or elevated privilege was
used. Every record in this document and its fixture is synthetic metadata; no
real device, user or tenant record is published.

This document is the specification named by UAD-E09-WP01-T01. It records what
the pinned Fleet and osquery sources document, what this collector may read, and
what remains unverified. It does not upgrade any platform status in
`project/platform-matrix.yaml`: that matrix marks every platform
`not-yet-verified` with `evidence: null`, and only a replay can change it.

## 1. Pins and primary evidence

| Source | Pin | Primary evidence | Terms |
| --- | --- | --- | --- |
| Fleet | `fleet-v4.62.0` | [fleet-v4.62.0 tree](https://github.com/fleetdm/fleet/tree/fleet-v4.62.0) — REST reference `docs/REST API/rest-api.md`; [fleetdm.com/docs/api/rest-api](https://fleetdm.com/docs/api/rest-api) | MIT portions, CC BY-SA 4.0 documentation and separate `ee/` terms; see `third-party/notices/upstream-review.md` |
| osquery | `5.14.1` | [5.14.1 specs tree](https://github.com/osquery/osquery/tree/5.14.1/specs) — [schema](https://osquery.io/schema/) | Apache-2.0 or GPL-2.0-only; see `third-party/notices/upstream-review.md` |

The pins are exact. A version bump invalidates every capability claim below
until it is replayed against the new pin.

## 2. Observer read-only API boundary

The Fleet adapter consumes only the documented REST API:

- **Transport and identity.** HTTPS only, with `Authorization: Bearer <token>`
  (`rest-api.md` L40-48). The token belongs to an API-only user
  (`api_only: true`, `rest-api.md` L11052) whose role is **Observer**.
- **Reads permitted.** Observer can read hosts (`server/authz/policy.rego`
  L242-258 and L283-297), labels (L332-343), software inventory (L631-644) and
  teams (L89-101, Premium).
- **Writes prohibited.** Observer cannot write hosts: global write is limited
  to admin, maintainer and gitops (`policy.rego` L269-276), team write to team
  admins and maintainers (L299-306). Script execution, live queries, lock,
  unlock, wipe and MDM commands are therefore permanently out of scope, and no
  endpoint in this assessment is assumed live.
- **No side channels.** No direct MySQL or Redis access and no coupling to
  Fleet's internal Go packages. The adapter reads the versioned REST contract
  only.
- **Fail closed.** A request that is not `GET /api/v1/fleet/*` is refused
  locally before it is sent. `collectors/fleet/assessment.py` implements this as
  `observer_request_allowed` / `assert_observer_request`, and the fixture marks
  every write endpoint `prohibited` / `prohibited_write` (ADR 0002).

## 3. Deployment options

| Management profile | What it is | What it can read | Limits |
| --- | --- | --- | --- |
| `observer-api-token` | API-only Fleet user with the Observer role | Hosts, software, labels, teams (Premium) | Read-only; no query execution; team scope follows the user's roles |
| `fleet-enrolled-agent` | `fleetd` (Orbit + osqueryd) enrolled in Fleet | Host detail and distributed query results through Fleet | Needs enrollment secret/installer; MDM data only when Fleet MDM is configured |
| `osquery-agent` | Plain `osqueryd` with approved, versioned query packs and a read-only log tail | The tables listed in section 7 | No Fleet host metadata beyond what Fleet ingests; pack content must be reviewed |
| `osquery-local-shell` | `osqueryi` on a host | Diagnostic reads only | Not a collection path: no central provenance, no schedule, no tenant scope |
| Fleet MDM | Host enrolled in Fleet's MDM | Host MDM fields via `GET /hosts/{id}/mdm` | Pinned docs say Windows and macOS; macOS needs the macadmins extension bundled in `fleetd` |

Edition distinctions are per row, not global: `team_id` filters and
`GET /api/v1/fleet/teams` are documented as Fleet Premium; on Fleet Free the
teams surface returns `402 Payment Required` (verified in
`server/service/teams.go` L47-53 and `server/fleet/errors.go` L314-324).
`GET /software/titles` is marked experimental upstream. Edition gating of Fleet
MDM configuration was not assessed.

## 4. Capability and deployment-options table

Columns: surface, operation, edition, pin, host OS, management profile,
permission, support status, disposition and evidence. Rows are generated from
the fixture by `assessment.render_table`; the test suite fails if this block and
the fixture drift apart.

<!-- BEGIN GENERATED ASSESSMENT TABLE -->
| id | surface | operation | edition | pin | OS | management profile | permission | support status | disposition | evidence |
|---|---|---|---|---|---|---|---|---|---|---|
| `fleet-hosts-list` | rest-api | `GET /api/v1/fleet/hosts` | free + premium | fleet-v4.62.0 | any | observer-api-token | observer | supported | accepted | upstream-doc: docs/REST API/rest-api.md L2178-2240 (List hosts)<br>upstream-source: server/authz/policy.rego L242-258 (observer can list hosts) |
| `fleet-hosts-list-team-filter` | rest-api | `GET /api/v1/fleet/hosts` | premium | fleet-v4.62.0 | any | observer-api-token | observer | supported-with-gates | accepted | upstream-doc: docs/REST API/rest-api.md L2194 (team_id is Available in Fleet Premium) |
| `fleet-hosts-count` | rest-api | `GET /api/v1/fleet/hosts/count` | free + premium | fleet-v4.62.0 | any | observer-api-token | observer | supported | accepted | upstream-doc: docs/REST API/rest-api.md L2422-2460 (hosts/count)<br>upstream-source: server/authz/policy.rego L242-258 (observer can list hosts) |
| `fleet-host-detail` | rest-api | `GET /api/v1/fleet/hosts/{id}` | free + premium | fleet-v4.62.0 | any | observer-api-token | observer | supported | accepted | upstream-doc: docs/REST API/rest-api.md L2611-2680 (Get host)<br>upstream-source: server/authz/policy.rego L283-297 (observer can read hosts) |
| `fleet-software-titles` | rest-api | `GET /api/v1/fleet/software/titles` | free + premium | fleet-v4.62.0 | any | observer-api-token | observer | supported-with-gates | accepted | upstream-doc: docs/REST API/rest-api.md L8734-8800 (List software titles; marked experimental)<br>upstream-source: server/authz/policy.rego L631-644 (observer can read software inventory) |
| `fleet-software-versions` | rest-api | `GET /api/v1/fleet/software/versions` | free + premium | fleet-v4.62.0 | any | observer-api-token | observer | supported | accepted | upstream-doc: docs/REST API/rest-api.md L8868-8945 (List software versions)<br>upstream-source: server/authz/policy.rego L631-644 (observer can read software inventory) |
| `fleet-labels-list` | rest-api | `GET /api/v1/fleet/labels` | free + premium | fleet-v4.62.0 | any | observer-api-token | observer | supported | accepted | upstream-doc: docs/REST API/rest-api.md L4829-4885 (List labels)<br>upstream-source: server/authz/policy.rego L332-343 (observer can read labels) |
| `fleet-labels-hosts` | rest-api | `GET /api/v1/fleet/labels/{id}/hosts` | free + premium | fleet-v4.62.0 | any | observer-api-token | observer | supported | accepted | upstream-doc: docs/REST API/rest-api.md L4929-4965 (List hosts in a label)<br>upstream-source: server/authz/policy.rego L332-343 (observer can read labels) |
| `fleet-teams-list-premium` | rest-api | `GET /api/v1/fleet/teams` | premium | fleet-v4.62.0 | any | observer-api-token | observer | supported-with-gates | accepted | upstream-doc: docs/REST API/rest-api.md L10098-10140 (List teams; Available in Fleet Premium)<br>upstream-source: server/authz/policy.rego L89-101 (observer can read teams) |
| `fleet-teams-list-free` | rest-api | `GET /api/v1/fleet/teams` | free | fleet-v4.62.0 | any | observer-api-token | observer | unsupported | rejected_edition_gated | upstream-doc: docs/REST API/rest-api.md L10098 (List teams; Available in Fleet Premium)<br>upstream-source: server/service/teams.go L47-53 (ListTeams returns ErrMissingLicense on Free)<br>upstream-source: server/fleet/errors.go L314-324 (licenseError -> 402 Payment Required) |
| `fleet-host-mdm` | rest-api | `GET /api/v1/fleet/hosts/{id}/mdm` | free + premium | fleet-v4.62.0 | macos, windows | observer-api-token | observer | supported-with-gates | accepted | upstream-doc: docs/REST API/rest-api.md L3629-3660 (Get host's MDM information; currently supports Windows and MacOS)<br>upstream-source: server/service/hosts.go L1737-1760 (MDMData: host list and read authorization, no license check) |
| `fleet-scripts-run` | rest-api | `POST /api/v1/fleet/scripts/run` | n/a | fleet-v4.62.0 | any | none | none | prohibited | prohibited_write | upstream-doc: docs/REST API/rest-api.md L8422-8455 (Run script)<br>project-doc: docs/adrs/0002-passive-source-contract.md (write commands fail closed) |
| `fleet-queries-run` | rest-api | `POST /api/v1/fleet/queries/{id}/run` | n/a | fleet-v4.62.0 | any | none | none | prohibited | prohibited_write | upstream-doc: docs/REST API/rest-api.md L7849-7900 (Run live query; replaced GET /queries/run in 4.43.0)<br>project-doc: docs/adrs/0002-passive-source-contract.md (write commands fail closed) |
| `fleet-host-lock` | rest-api | `POST /api/v1/fleet/hosts/{id}/lock` | n/a | fleet-v4.62.0 | any | none | none | prohibited | prohibited_write | upstream-doc: docs/REST API/rest-api.md L4193-4230 (Lock host)<br>project-doc: docs/adrs/0002-passive-source-contract.md (write commands fail closed) |
| `osquery-system-info` | osquery-table | `system_info` | n/a | 5.14.1 | linux, macos, windows | osquery-agent | unprivileged | supported | accepted | upstream-source: specs/system_info.table (5.14.1)<br>upstream-source: specs/CMakeLists.txt L64 (platform-independent spec)<br>upstream-source: osquery/tables/system/{darwin,linux,windows}/system_info.cpp (implementations at 5.14.1)<br>upstream-doc: README.md L11 (Available for Linux, macOS, and Windows) |
| `osquery-cpu-info` | osquery-table | `cpu_info` | n/a | 5.14.1 | linux, macos, windows | osquery-agent | unprivileged | supported | accepted | upstream-source: specs/cpu_info.table (5.14.1)<br>upstream-source: specs/CMakeLists.txt L87 (cpu_info.table:linux,macos,windows) |
| `osquery-pci-devices` | osquery-table | `pci_devices` | n/a | 5.14.1 | linux, macos | osquery-agent | unprivileged | supported | accepted | upstream-source: specs/posix/pci_devices.table (5.14.1)<br>upstream-source: specs/CMakeLists.txt L238 (posix/pci_devices.table:linux,macos)<br>upstream-source: osquery/tables/system/{darwin,linux}/pci_devices.cpp (implementations at 5.14.1) |
| `osquery-deb-packages` | osquery-table | `deb_packages` | n/a | 5.14.1 | linux | osquery-agent | unprivileged | supported-with-gates | accepted | upstream-source: specs/linux/deb_packages.table (5.14.1)<br>upstream-source: specs/CMakeLists.txt L333-337 (linux/deb_packages.table:linux behind OSQUERY_BUILD_DPKG) |
| `osquery-rpm-packages` | osquery-table | `rpm_packages` | n/a | 5.14.1 | linux | osquery-agent | unprivileged | supported-with-gates | accepted | upstream-source: specs/linux/rpm_packages.table (5.14.1)<br>upstream-source: specs/CMakeLists.txt L185 (linux/rpm_packages.table:linux) |
| `osquery-apps` | osquery-table | `apps` | n/a | 5.14.1 | macos | osquery-agent | unprivileged | supported-with-gates | accepted | upstream-source: specs/darwin/apps.table (5.14.1)<br>upstream-source: specs/CMakeLists.txt L94 (darwin/apps.table:macos)<br>upstream-source: osquery/tables/system/darwin/apps.mm (implementation at 5.14.1) |
| `osquery-programs` | osquery-table | `programs` | n/a | 5.14.1 | windows | osquery-agent | unprivileged | supported-with-gates | accepted | upstream-source: specs/windows/programs.table (5.14.1)<br>upstream-source: specs/CMakeLists.txt L290 (windows/programs.table:windows)<br>upstream-source: osquery/tables/system/windows/programs.cpp (implementation at 5.14.1) |
| `osquery-system-info-freebsd` | osquery-table | `system_info` | n/a | 5.14.1 | freebsd | osquery-agent | unprivileged | not-yet-verified | not-yet-verified | upstream-source: osquery 5.14.1 source tree: no freebsd paths; README.md L11 lists Linux, macOS and Windows |
<!-- END GENERATED ASSESSMENT TABLE -->

## 5. Input contract and expected output

Input: `tests/fixtures/uad/fleet-osquery/fleet-architecture-assessment.json`, a
synthetic document validated by `assessment.load_assessment` /
`assessment.validate_document`. Unknown keys, duplicate ids, unpinned versions,
unsupported vocabulary values and claims without evidence fail closed with
`AssessmentError`.

| Field | Type | Rule |
| --- | --- | --- |
| `schema_version` | string | exactly `1.0.0` |
| `pins` | object | exactly `{"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}` |
| `capability_rows` | array | non-empty; unique `id` |
| `inventory_fields` | array | non-empty; unique `id`; osquery sources must name an assessed table |
| `id` | string | kebab-case, starting with a letter |
| `source` / `surface` | string | `fleet`/`rest-api` or `osquery`/`osquery-table` |
| `operation` | string | `<METHOD> /api/v1/fleet/<path>` or an osquery table name |
| `edition` | array | `free`, `premium` or `n/a`; osquery rows are `n/a` |
| `pinned_version` | string | must equal the pin for the row's source |
| `os` | array | `any` alone, or concrete operating systems |
| `management_profile` | string | one of the deployment profiles above |
| `permission` | string | Observer REST rows use `observer`; osquery rows use `unprivileged`, `root` or `system` |
| `support_status` | string | `supported`, `supported-with-gates`, `not-yet-verified`, `unknown`, `unsupported` or `prohibited` |
| `disposition` | string | one of the dispositions in section 8; unverified rows stay `not-yet-verified` |
| `gates` | array | documented conditions such as `edition:premium`, `os:macos`, `experimental`, `mdm-required` |
| `spec_path` | string | required for osquery rows: `specs/<path>.table` |
| `evidence` | array | non-empty `{kind, ref, url?}`; `url` must be HTTPS |
| `notes` | array | optional non-empty strings |
| `error_dispositions` | array | `{http_status, disposition, behavior}`; the disposition must match `classify_http_status` |

One synthetic example row (validated verbatim against the fixture):

<!-- BEGIN EXAMPLE ROW -->
```json
{
  "id": "fleet-host-mdm",
  "source": "fleet",
  "surface": "rest-api",
  "operation": "GET /api/v1/fleet/hosts/{id}/mdm",
  "edition": [
    "free",
    "premium"
  ],
  "pinned_version": "fleet-v4.62.0",
  "os": [
    "macos",
    "windows"
  ],
  "management_profile": "observer-api-token",
  "permission": "observer",
  "support_status": "supported-with-gates",
  "disposition": "accepted",
  "gates": [
    "os:macos",
    "os:windows",
    "mdm-required"
  ],
  "evidence": [
    {
      "kind": "upstream-doc",
      "ref": "docs/REST API/rest-api.md L3629-3660 (Get host's MDM information; currently supports Windows and MacOS)"
    },
    {
      "kind": "upstream-source",
      "ref": "server/service/hosts.go L1737-1760 (MDMData: host list and read authorization, no license check)"
    }
  ],
  "notes": [
    "macOS requires the macadmins osquery extension bundled in Fleet's agent (fleetd).",
    "Returns null when the host exists but is not enrolled in an MDM.",
    "Edition gating of Fleet MDM configuration is outside this row and was not assessed."
  ]
}
```
<!-- END EXAMPLE ROW -->

Expected output: `assessment.summarize` returns JSON-serializable counts, and
`assessment.render_table` returns the table in section 4. The summary for this
fixture is embedded here and compared by the tests:

<!-- BEGIN SUMMARY -->
```json
{
  "rows": 22,
  "pins": {
    "fleet": "fleet-v4.62.0",
    "osquery": "5.14.1"
  },
  "inventory_fields": 16,
  "by_source": {
    "fleet": 14,
    "osquery": 8
  },
  "by_support_status": {
    "not-yet-verified": 1,
    "prohibited": 3,
    "supported": 9,
    "supported-with-gates": 8,
    "unsupported": 1
  },
  "by_disposition": {
    "accepted": 17,
    "not-yet-verified": 1,
    "prohibited_write": 3,
    "rejected_edition_gated": 1
  },
  "by_edition": {
    "free": 9,
    "n/a": 11,
    "premium": 10
  },
  "by_catalog_target": {
    "hardware_catalog": 5,
    "none": 6,
    "software_catalog": 5
  }
}
```
<!-- END SUMMARY -->

## 6. Proposed inventory fields

Each proposed field names its source fields and the permission needed to read
them. Observations stay in `user_data`; `catalog_target` says only where a
normalized product identity may be resolved. A `restricted` field never
resolves into a catalog (serials remain unit-specific). Rows are generated from
the fixture by `assessment.render_inventory_table`:

<!-- BEGIN GENERATED INVENTORY TABLE -->
| field | sources | catalog target | status |
|---|---|---|---|
| `device-uuid` | fleet: host.uuid (observer)<br>osquery: system_info.uuid (unprivileged) | none | documented |
| `hostname` | fleet: host.hostname (observer)<br>osquery: system_info.hostname (unprivileged) | none | documented |
| `os-version` | fleet: host.os_version (observer) | none | documented |
| `cpu` | fleet: host.cpu_brand (observer)<br>osquery: system_info.cpu_brand (unprivileged)<br>osquery: cpu_info.manufacturer (unprivileged)<br>osquery: cpu_info.model (unprivileged) | hardware_catalog | documented |
| `cpu-cores` | fleet: host.cpu_physical_cores (observer)<br>fleet: host.cpu_logical_cores (observer)<br>osquery: system_info.cpu_physical_cores (unprivileged)<br>osquery: system_info.cpu_logical_cores (unprivileged)<br>osquery: cpu_info.logical_processors (unprivileged) | hardware_catalog | documented |
| `memory-bytes` | fleet: host.memory (observer)<br>osquery: system_info.physical_memory (unprivileged) | hardware_catalog | documented |
| `hardware-vendor-model` | fleet: host.hardware_vendor (observer)<br>fleet: host.hardware_model (observer)<br>osquery: system_info.hardware_vendor (unprivileged)<br>osquery: system_info.hardware_model (unprivileged) | hardware_catalog | documented |
| `hardware-serial` | fleet: host.hardware_serial (observer)<br>osquery: system_info.hardware_serial (unprivileged) | none | restricted |
| `pci-devices` | osquery: pci_devices.vendor_id (unprivileged)<br>osquery: pci_devices.model_id (unprivileged)<br>osquery: pci_devices.pci_class (unprivileged) | hardware_catalog | documented |
| `deb-packages` | osquery: deb_packages.name (unprivileged)<br>osquery: deb_packages.version (unprivileged)<br>osquery: deb_packages.arch (unprivileged) | software_catalog | documented |
| `rpm-packages` | osquery: rpm_packages.name (unprivileged)<br>osquery: rpm_packages.version (unprivileged)<br>osquery: rpm_packages.arch (unprivileged) | software_catalog | documented |
| `macos-apps` | osquery: apps.name (unprivileged)<br>osquery: apps.bundle_identifier (unprivileged)<br>osquery: apps.bundle_version (unprivileged) | software_catalog | documented |
| `windows-programs` | osquery: programs.name (unprivileged)<br>osquery: programs.version (unprivileged)<br>osquery: programs.publisher (unprivileged) | software_catalog | documented |
| `fleet-software` | fleet: host.software[] (observer)<br>fleet: software.versions[] (observer) | software_catalog | documented |
| `mdm-enrollment` | fleet: host.mdm.enrollment_status (observer)<br>fleet: host.mdm.server_url (observer) | none | documented |
| `disk-space-encryption` | fleet: host.gigs_disk_space_available (observer)<br>fleet: host.disk_encryption_enabled (observer) | none | documented |
<!-- END GENERATED INVENTORY TABLE -->

## 7. osquery table metadata at the pin

Availability comes from the 5.14.1 spec files and the platform lists in
`specs/CMakeLists.txt`. The project matrix remains `not-yet-verified` for every
platform until a replay.

| Table | Spec path | Built OSes | Evidence |
| --- | --- | --- | --- |
| `system_info` | `specs/system_info.table` | Linux, macOS, Windows | CMake L64 (platform-independent); implementations in `osquery/tables/system/{darwin,linux,windows}`; README L11 |
| `cpu_info` | `specs/cpu_info.table` | Linux, macOS, Windows | CMake L87 |
| `pci_devices` | `specs/posix/pci_devices.table` | Linux, macOS | CMake L238; implementations in `osquery/tables/system/{darwin,linux}` |
| `deb_packages` | `specs/linux/deb_packages.table` | Linux (dpkg) | CMake L333-337, behind `OSQUERY_BUILD_DPKG` |
| `rpm_packages` | `specs/linux/rpm_packages.table` | Linux (RPM) | CMake L185 |
| `apps` | `specs/darwin/apps.table` | macOS | CMake L94; implementation `apps.mm` |
| `programs` | `specs/windows/programs.table` | Windows | CMake L290; implementation `programs.cpp` |

Corrections to the M2 research brief, made from the pinned sources:

1. `pci_devices` lives at `specs/posix/pci_devices.table` and is built for Linux
   **and macOS**, not Linux only. On other operating systems it is absent.
2. FreeBSD is **not** evidenced at 5.14.1: the source tree has no `freebsd`
   paths and the README lists Linux, macOS and Windows. The FreeBSD row stays
   `not-yet-verified` rather than supported.
3. The live-query endpoint in 4.62.0 is `POST /api/v1/fleet/queries/{id}/run`;
   `GET /api/v1/fleet/queries/run` was replaced in 4.43.0 and remains prohibited.

osquery dispositions: rows returned are `accepted`; an empty result is
`accepted_empty` and never evidence that software is uninstalled; a table
missing on that OS is `unsupported_for_os`; a TCC/permission denial is
`os_permission_limited` (for example macOS `apps` without Full Disk Access).
Exact runtime error strings were not verified in this assessment (no osquery
runtime was used); they are preserved raw and remain `not-yet-verified`.

## 8. HTTP error and status semantics

| HTTP | Disposition | Behavior |
| --- | --- | --- |
| 200 | `accepted` / `accepted_empty` / `accepted_partial` | Advance page or cursor. Empty is valid data, not absence. A partial body must carry explicit missing reasons. |
| 400, 422 | `rejected_invalid_request` | Fail closed; fix the request; do not retry unchanged. |
| 401 | `rejected_auth` | Fail closed and audit; no retry without credential rotation (`rest-api.md` L107). |
| 402 | `rejected_edition_gated` | Mark the surface unavailable for this edition; do not retry (`server/fleet/errors.go` L314-324). |
| 403 | `rejected_permission` | Fail closed for that surface; Observer is outside the scope (`server/authz/errors.go`). |
| 404 | `unknown_target` | Record unknown; never infer that a host or software was removed. |
| 429 | `retryable_rate_limited` | Honor `retry-after` with bounded jittered backoff (`rest-api.md` L134; `ratelimit.go` L137). |
| 5xx | `retryable_upstream_error` | Bounded backoff; preserve the raw error (`transport_error.go` L181-182). |
| anything else | `rejected_unexpected_status` | Fail closed; a new status needs a reviewed disposition. |

A 200 is not a completeness signal. Host pages are bounded by `page`/`per_page`
with `GET /hosts/count` as the total; software responses expose
`meta.has_next_results`. The adapter must finish pagination before claiming a
complete inventory.

## 9. Status, gaps and deferred work

- No Fleet or osquery runtime was replayed for this assessment. Support status is
  upstream capability at the pin, not project verification.
- `project/platform-matrix.yaml` stays authoritative: every platform remains
  `not-yet-verified` with `evidence: null`.
- Not assessed: edition gating of Fleet MDM configuration; Android, iOS and
  iPadOS (no osquery runtime, separate collectors); Windows Server exclusions;
  rate-limit values; Fleet Free behavior for Premium-only filters; team-scoped
  Observer denials (403 is expected from `authz`, not replayed).
- Inventory-field mapping to `user_data`, `hardware_catalog` and
  `software_catalog` is recorded per row in notes and must be confirmed by the
  later integration issues.

## 10. References

- Fleet REST API: https://fleetdm.com/docs/api/rest-api and
  https://github.com/fleetdm/fleet/blob/fleet-v4.62.0/docs/REST%20API/rest-api.md
- Fleet authorization policy: https://github.com/fleetdm/fleet/blob/fleet-v4.62.0/server/authz/policy.rego
- Fleet release: https://github.com/fleetdm/fleet/releases/tag/fleet-v4.62.0
- osquery specs: https://github.com/osquery/osquery/tree/5.14.1/specs
- osquery schema: https://osquery.io/schema/
- Repository contracts: `docs/adrs/0002-passive-source-contract.md`,
  `docs/source-integrations/fleet.md`, `docs/source-integrations/osquery.md`,
  `schemas/observations/v1.json`.
