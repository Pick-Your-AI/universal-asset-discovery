# E01 Fleet Research: Approved Inventory Read Contract

- **Issue:** [#215](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/215) (`UAD-E01-WP10-T01`), role `PRODUCT_MANAGER`
- **Source:** [fleetdm.com/docs/api/rest-api](https://fleetdm.com/docs/api/rest-api), read at the pinned tag below
- **Test suite:** `docs/planning/e01/test_e01_fleet_research.py`
- **Fixture:** `tests/fixtures/planning/e01/fleet-research.json`
- **Builds on:** [Fleet architecture assessment](../fleet-osquery/fleet-architecture-assessment.md) (same pin; its capability rows, inventory fields and error dispositions are reused, not repeated)
- **Grounding:** [three collections](../../architecture/three-collections.md), [ADR 0002](../../adrs/0002-passive-source-contract.md)

Status: draft contract, research only. No live Fleet endpoint was queried and nothing was enrolled. The contract maps the Fleet REST inventory to deployment, version, role and team scope, and drafts the status, pagination and auth rules for approved inventory reads.

## 1. Scope

In scope: read-only inventory reads with an API-only, read-only token; their status, pagination and auth rules; mapping into `user_data`.

Out of scope (refused by the contract, see section 3): live queries, scripts, host actions, enrollment and enrollment secrets, and any write. Building the adapter, choosing production page sizes and replaying a live Fleet server are follow-up work.

## 2. Pins and primary evidence

| Source | Pin | sha256 of the file read |
| --- | --- | --- |
| `fleetdm/fleet` tag `fleet-v4.62.0` | commit `0105dc68e6d702a911db54f99206d0dfff8f0d3f` | — |
| `docs/REST API/rest-api.md` (11 821 lines) | same commit | `a4d541338c4223fff987b96379a87c1e69f6690edf0ad9bdf29236d2fa732d53` |
| `server/service/hosts.go` | same commit | `864fa5aefe5c2e456c731b5896fc9ad5d1af9a195fe77c98cb18a7980355b267` |
| `server/datastore/mysql/mysql.go` | same commit | `04a9a8eb1936d3146d6ce27b8c0f23cf76a6556a9ef64bb7035013ce2ccba502` |
| `server/service/handler.go` | same commit | `e746cb5813fd7244694e53955bd95426ab0b039b9c62001f48bce42bf44e0e2d` |
| `server/fleet/errors.go` | same commit | `c8da4fb11e729f0cc1835bf3c91f92479a10ea4f972173d202c16188f33ee475` |
| `server/authz/errors.go` | same commit | `7456ce9b1cc2ac38f94177684d0e4c6f351e755523de65abcdfbde0483285250` |

Line numbers below (`L…`) refer to these files at this commit; unprefixed numbers are `rest-api.md`. A version bump invalidates every claim until it is replayed against the new pin.

## 3. Approved reads

| Operation | Purpose | Evidence |
| --- | --- | --- |
| `GET /api/v1/fleet/me` | preflight: token roles and team scope | L296-329 (`global_role`, `teams[]`) |
| `GET /api/v1/fleet/version` | deployment identity: server version, revision, build date | L2087-2117 |
| `GET /api/v1/fleet/hosts` | host inventory, paged | L2178-2419; assessment row `fleet-hosts-list` |
| `GET /api/v1/fleet/hosts/count` | total for the page bound (same filters) | L2420-2481; assessment row `fleet-hosts-count` |
| `GET /api/v1/fleet/software/versions` | software inventory, paged with `meta` | L8864-8943; assessment row `fleet-software-versions` |
| `GET /api/v1/fleet/teams` | team names (Fleet Premium) | L10098-10202; assessment rows `fleet-teams-list-premium` / `-free` |

Everything else is refused before a request is made (`rejected_not_approved`). Being a `GET` is not enough: `GET /api/v1/fleet/spec/enroll_secret` (L1891) returns enrollment secrets and is refused, like `POST /api/v1/fleet/queries/:id/run` (L7883), `POST /api/v1/fleet/scripts/run` (L8422), `POST /api/v1/fleet/hosts/:id/lock` (L4193) and `POST /api/v1/fleet/enrollment_profiles/automatic` (L5485).

## 4. Mapping to deployment, version, role and team scope

All mapped records are unit-specific and go to `user_data`; nothing here is written to a catalog.

| Target | Fleet field | Rule |
| --- | --- | --- |
| Deployment | `version`, `revision`, `build_date` from `/version` | recorded with the configured source id of the Fleet instance |
| Token role | `global_role` or `teams[].role` from `/me` | recorded as `global:<role>` or `team:<id>:<role>` |
| Team scope | `/me`: global role → all teams; otherwise the listed team ids | decides which `team_id` reads are made (section 8) |
| Host identity | `id` (source record id), `uuid` | `uuid` maps to the platform device UUID (assessment field `device-uuid`) |
| Host versions | `platform`, `platform_like`, `os_version`, `osquery_version`, `build`, `code_name` | host record L2262-2301 |
| Host team | `team_id`, `team_name` | `null` means "No team" (L2194: `team_id=0` filters to No team) |
| Host freshness | `status`, `seen_time`, `detail_updated_at` | as reported |

**Omitted fields stay omitted.** Each projected field carries `field_status`: `present`, `empty` (`""`), `null`, or `omitted` (key absent). Nothing is filled in or defaulted.

**Not read:** `hostname`, `computer_name`, `display_name`, `hardware_serial`, `primary_ip`, `primary_mac` and the rest of the host record are dropped by the projection. The assessment marks `hardware_serial` `restricted`; hostname and addresses are not needed for deployment, version, role or team mapping. The fixture seeds sentinel values in these fields and the test checks that none reaches the output. The `query` filter (it searches serials and addresses, L2192) is never used.

## 5. Auth contract

- `Authorization: Bearer <token>` on every request (L39-52). The token belongs to an API-only user (assessment section 2) and is read from the secret store at run time; it is never in fixtures, logs or reader output.
- **Preflight:** `GET /me` first. The token is approved only if every role is read-only: `observer` or `observer_plus` (global or per team). A token with `admin`, `maintainer`, `gitops` or no role is refused (`token_role_not_read_only`) before any inventory read. Least privilege: Observer is the assessment's profile; `observer_plus` is accepted because it adds no write.
- A `401` from `/me` (L105-121) stops the run (`rejected_auth`); no inventory read is attempted.

## 6. Status contract

Dispositions reuse the assessment's names (its section 8); this contract adds two outcomes that need no request.

| HTTP / case | Disposition | Behavior |
| --- | --- | --- |
| 200 with rows | `accepted` | continue paging until termination (section 7) |
| 200 without rows at the end | `accepted_empty` | valid data, not absence |
| 401 | `rejected_auth` | stop; no retry without credential rotation |
| 402 | `rejected_edition_gated` | Fleet Free teams list (`licenseError`, `errors.go` L315-324); mark unavailable, continue other reads |
| 403 | `rejected_permission` | `authz.Forbidden` (`authz/errors.go` L44); stop that read, no retry |
| 429 | `retryable_rate_limited` → `accepted_partial` | wait the `retry-after` seconds (header, L132-150), at most 3 retries and at most 300 s per wait; a longer stated wait or a fourth 429 ends the read as `accepted_partial` with reason `retry_after_over_cap` or `rate_limited` |
| 500-504 | `retryable_upstream_error` → `accepted_partial` | backoff 1, 2, 4 s, then `accepted_partial` (`upstream_error`) |
| anything else | `rejected_unexpected_status` | fail closed |
| team outside the token scope | `outside_token_scope` | not requested (section 8) |
| operation not approved | `rejected_not_approved` | not requested (section 3) |

`accepted_partial` keeps the rows already read and its reason; it is never presented as a complete inventory. The wait values recorded are the stated `retry-after` values; the runtime adds jitter.

## 7. Pagination and cursor termination

The cursor is page-based: `page` (from 0), a fixed `per_page`, `order_key=id`, `order_direction=asc` (L2186-2190). The `after` parameter is not used; the reference itself says to use `page` instead (L2189).

| Read | Ends when | Bound |
| --- | --- | --- |
| `GET /api/v1/fleet/hosts` | a page returns fewer than `per_page` rows, or none | the response has no `meta` at this pin (L2252-2390); at most `ceil(count / per_page) + 1` pages, with `count` from `GET /api/v1/fleet/hosts/count` under the same filters |
| `GET /api/v1/fleet/software/versions` | `meta.has_next_results` is `false` (L8937-8940), even on a full page | 1000 pages |
| `GET /api/v1/fleet/teams` | `meta.has_next_results` if present, otherwise a short page | 1000 pages |

Exceeding the bound ends the read as `accepted_partial` with reason `max_pages`. A record id seen on an earlier page (rows moving between pages) is dropped and listed in `duplicates`.

## 8. Team scope and restricted teams

`ListHosts` checks only that the user may list hosts (`hosts.go` L172-175) and passes `fleet.TeamFilter{User, IncludeObserver: true}` to the datastore (L181). `whereFilterHostsByTeams` (`mysql.go` L791-847) then limits rows by role: global admin, maintainer, observer-plus and (with observers included) observer see every team; other users see only their teams; and a `team_id` the user may not see becomes `FALSE`.

**Consequence: a team the token cannot see answers `200` with an empty list, not `403`.** On the wire this is the same as a team with no hosts. The contract therefore takes the team scope from `/me` and never requests a team outside it; such a read is `outside_token_scope`, never "zero hosts". This corrects the assessment's open note that a team-scoped Observer denial is "expected from `authz`" (assessment section 9).

`team_id` filters are Fleet Premium (L2194); the teams list on Fleet Free returns `402` (assessment row `fleet-teams-list-free`).

## 9. Rate limiting at the pin

`handler.go` applies server rate limits to login (10 per minute, burst 9; L992-997), forgot-password (10 per hour, burst 9; L986-990) and the Fleet Desktop device endpoints (720 per hour, burst 100; L253, L805-843). The authenticated inventory reads in section 3 have no server limit at this pin. A `429` on them can still come from a proxy or a later version, so section 6 applies to every read. This closes the assessment's open note on rate-limit values for this pin.

## 10. Fixture cases

| Scenario | Disposition |
| --- | --- |
| `global_observer_pages_and_omitted_fields` | 3 hosts in pages of 2 end on a short page; host 2's omitted team and OS fields stay `omitted`, its empty `osquery_version` stays `empty`; sentinel names, serials and addresses never reach the output |
| `exact_multiple_ends_on_empty_page` | 4 hosts in pages of 2 end on the empty third page |
| `software_versions_meta_cursor` | ends on `has_next_results: false` on a full page; the third page in the fixture is never requested |
| `restricted_team_token` | team-2 Observer: team 3 is `outside_token_scope` and not requested; team 2 is read |
| `rate_limited_then_ok` | one `429` with `retry-after: 2`, then complete |
| `rate_limited_exhausted_and_over_cap` | a fourth `429` gives `accepted_partial` (`rate_limited`) with rows kept; `retry-after: 900` gives `accepted_partial` (`retry_after_over_cap`) at once |
| `edition_gated_and_forbidden` | `402` teams → `rejected_edition_gated`; `403` → `rejected_permission`; hosts still read |
| `auth_failed` | `401` on `/me` → `rejected_auth`, no inventory request |
| `write_token_refused` | global admin token → `token_role_not_read_only`, no inventory request |
| `not_approved_operations_refused` | live query, script, lock, enrollment profile and enroll-secret read refused without a request |
| `page_drift_and_runaway` | a repeated id is dropped and reported; full pages past `ceil(count / per_page) + 1` end as `accepted_partial` (`max_pages`) |

The test replays each scenario through a minimal stdlib model of this contract, checks the approved operations against the assessment's accepted rows at the same pin, blocks sockets, and runs negative controls (unscoped team reads, no retry, no wait cap, first-page stop, ignoring `has_next_results`, copying unprojected fields) that must fail the fixture.

## 11. Decisions for review

1. Accept `observer_plus` as well as `observer` for inventory tokens (neither can write).
2. Drop hostname and network addresses from this read projection; collecting them would be a separate `user_data` field decision.
3. Wait cap 300 s and 3 retries for `429`; backoff 1, 2, 4 s for 5xx. Production values are open.
4. Page bound `ceil(count / per_page) + 1` for hosts and 1000 pages for other lists.

## 12. Verification

```sh
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/planning/e01/
```

Synthetic and offline. These checks do not show policy or legal compliance.
