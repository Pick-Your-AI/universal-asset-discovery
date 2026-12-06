# E13-15 history as-of and observed-window reads

Status: accepted initial contract for `UAD-E13-WP15-T01` ([#974](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/974)); subtasks ST01 (#1027, fixtures) and ST02 (#1028, checks).

Builds on, unchanged:
- **#1021 observation history** ([e14-08-history-records.md](e14-08-history-records.md), `database/history/records/history_records.sql`): valid time `observed_at`, transaction time `ingested_at`, append-only revisions, and the stable order. `user_data.observation_history_as_of(tenant, device, valid_at, known_at)` is the production backing of the record selection.
- **[E13-01](e13-01-architecture-contracts.md):** the private plane, the request context, authorization and problem documents.

Implementation: `services/api/history/as-of/history_as_of.py`. Tests: `test_api_history_as_of.py`. Fixture: `history-as-of-fixtures.json` (synthetic).

## Path mapping

ST01 names `tests/fixtures/uad/e13/history/as-of/` and ST02 names `tests/contracts/uad/e13/history/as-of/`; neither exists. As assigned, both live next to the code:

| Work item path | Repository path |
|---|---|
| `tests/fixtures/uad/e13/history/as-of/` | `services/api/history/as-of/history-as-of-fixtures.json` |
| `tests/contracts/uad/e13/history/as-of/` | `services/api/history/as-of/test_api_history_as_of.py` |

`services/api/history/` has no `__init__.py`. The module is loaded under a unique name, registered in `sys.modules` before `exec_module`.

## 1. Time semantics

| Term | Meaning |
|---|---|
| `valid_at` | the instant whose state is reconstructed (observed time, `observed_at`) |
| `known_at` | the transaction time used: only evidence with `ingested_at <= known_at` counts. **Default: `known_at = valid_at`**, what was known at that time |
| evidence timestamps | every returned value carries `observed_at` and `ingested_at` (UTC, `Z`) and `late` (`ingested_at > valid_at`) |
| window | `[start, end)` in UTC: start inclusive, end exclusive; a record is `late_for_window` when ingested at or after `end`; the window's `known_at` defaults to the server clock; every known revision observed in the window is returned with `is_current` and `superseded_by` (like #1021's `observation_history_ordered`), so a row corrected elsewhere never vanishes |

**Instants.**
- **Valid instants only.** An impossible date or offset (for example `2026-02-30`, `+25:00`) is refused (`<name>_invalid`). An offset that converts past year 9999 is refused (`<name>_out_of_range`).
- **Explicit offset required.** Every input instant needs `Z` or `+hh:mm`. Naive values, date-only values, epoch numbers, lowercase `t`/`z` and zone names are refused (`<name>_not_explicit_offset`). Instants are compared in UTC and every output instant is UTC.
- **Range.** Instants before 1970-01-01T00:00:00Z or after 9999-12-31T23:59:59Z are refused (`<name>_out_of_range`).
- **No future.** `valid_at`, `known_at` and window bounds may not be later than the server clock (`<name>_in_future`).
- **Window limits.** A window is at most 366 days and returns at most 1,000 rows (provisional).

## 2. Late ingestion never changes history silently

**Record selection** (#1021):
- for each `(source_id, source_record_id, attribute)`, take the latest revision ingested by `known_at`;
- of those, keep the ones observed by `valid_at`. An unknown `observed_at` is never assumed to be before `valid_at`; such records are counted in `unknown_observed_time` and never placed in history;
- per attribute, the answer is the record last in the #1021 stable order: `(observed_at, ingested_at, source_id, source_record_id, attribute, revision)`.

**What the response shows:**
1. **The default is fixed.** With the default `known_at = valid_at`, nothing ingested later can change the answer. A test drops every later row and compares the answers.
2. **Later evidence is listed.** Evidence ingested after `known_at` is never applied silently if it bears on the answer. It appears in `later_evidence`, with its observed and ingested times. It bears on the answer if it is:
   - observed by `valid_at`; or
   - a later revision of a source record already known, **whatever its new observed time**. A correction that moves a value past `valid_at`, or retracts it, is listed (`h7b`, `h8b`).
3. **Changes are marked.** With a `known_at` later than `valid_at`, an attribute whose answer differs from the answer known at `valid_at` has `changed_since_valid_at: true`.
   - It carries that earlier answer as `known_at_valid_at`.
   - It carries `changed_by`: the late records, ingested after `valid_at`, that caused the change, with their evidence timestamps.
   - A retraction can leave `current` null (`gpu.model` in `asof-known-now-shows-late-evidence-and-change`). A move can make an older record current again, which is not itself late (`tz.probe` becomes `h6`, changed by `h7b`).
4. **Records at the same observed time** are ordered by the #1021 stable order, so a later ingestion wins only once it is known. It is then shown as late, with the earlier answer beside it (`same-observation-time-*`).
   - Known records of the same attribute and instant with a different value are listed in `same_instant_disagreement`.
   - History reports the #1021 order. It does not apply the #903 current-view policy ([e12-11-matching-conflicts.md](e12-11-matching-conflicts.md)), which owns how such conflicts are resolved for the current view.

## 3. Authorization and tenancy

- **Private plane.** Reads are on the private plane, authorized with E13-01 `boundaries.authorize` on `GET /api/v1/tenants/{tenant_id}/observations`: `tenant:read`, interactive users only. The principal's tenant must equal the context tenant (403 `UAD_AUTH_TENANT_MISMATCH`).
- **Unseen devices.** Another tenant's device and an unknown device give the same 404 `UAD_RESOURCE_NOT_FOUND`.
- **Tenant first.** Rows are filtered to the context tenant and device before any time logic.

## 4. Responses

| Read | 200 document |
|---|---|
| as-of | `{contract_version, device_id, valid_at, known_at, known_at_defaulted, attributes: [{attribute, current, same_instant_disagreement, changed_since_valid_at, known_at_valid_at?, changed_by?}], later_evidence, unknown_observed_time}` |
| window | `{contract_version, device_id, window: {start, end}, known_at, known_at_defaulted, count, truncated, items: [evidence + attribute + late_for_window + is_current + superseded_by]}` |

An evidence object is `{history_id, value, observed_at, ingested_at, source_id, source_record_id, revision}`, plus `late` on as-of reads. Refusals are E13-01 RFC 9457 problem documents, with `details.reason` for time refusals.

## 5. Fixture (ST01)

Tenant A device, server clock `2026-03-10T00:00:00Z`. Rows follow the #1021 shape:

| Row | Attribute | Value | Observed | Ingested | Revision |
|---|---|---|---|---|---|
| `h1` | os.version | `"6.1"` | 2026-03-01T10:00:00Z | 2026-03-01T10:00:05Z | 1 |
| `h1b` | os.version | `"6.1.1"` | 2026-03-01T10:00:00Z | 2026-03-03T08:00:00Z | 2 |
| `h2` | os.version | `"6.2"` | 2026-03-01T12:00:00Z | 2026-03-01T12:00:02Z | 1 |
| `h3` | os.version | `"6.2-hotfix"` | 2026-03-01T12:00:00Z | 2026-03-05T09:00:00Z | 1 |
| `h4` | cpu.cores | `8` | 2026-03-01T11:00:00Z | 2026-03-04T08:00:00Z | 1 |
| `h5` | cpu.cores | `4` | unknown | 2026-03-01T13:00:00Z | 1 |
| `h6` | tz.probe | `"before-utc-midnight"` | 2026-02-28T23:30:00Z | 2026-02-28T23:30:01Z | 1 |
| `h7` | tz.probe | `"late-evening"` | 2026-03-01T23:30:00Z | 2026-03-01T23:30:01Z | 1 |
| `h7b` | tz.probe | `"moved"` | 2026-03-02T05:00:00Z | 2026-03-06T00:00:00Z | 2 |
| `h8` | gpu.model | `"Example GPU"` | 2026-03-01T15:00:00Z | 2026-03-01T15:00:01Z | 1 |
| `h8b` | gpu.model | `"Example GPU (moved)"` | 2026-03-03T00:00:00Z | 2026-03-07T00:00:00Z | 2 |
| `hB1` | os.version | `"tenant-b"` | 2026-03-01T12:00:00Z | 2026-03-01T12:00:01Z | 1 |

**What the rows exercise:**
- `h3` has `h2`'s observed time and was ingested four days late.
- `h1b` corrects `h1`.
- `h4` arrives three days late.
- `h5` has no observed time.
- `h6` and `h7` sit just before UTC midnight.
- `h7b` and `h8b` are late corrections that move the observed time of `h7` and `h8` past 2026-03-02. `h8b` leaves `gpu.model` with no value at 2026-03-02.
- `hB1` belongs to tenant B.

The expected results were written by hand from sections 1 and 2, not from running the code.

| Case | Read | Request | Expected |
|---|---|---|---|
| `asof-default-known-at-is-valid-at` | as_of | valid_at `2026-03-02T00:00:00Z` | gpu.model = h8; os.version = h2; tz.probe = h7; later evidence h1b, h4, h3, h7b, h8b; known_at 2026-03-02T00:00:00Z |
| `asof-known-now-shows-late-evidence-and-change` | as_of | valid_at `2026-03-02T00:00:00Z`, known_at `2026-03-10T00:00:00Z` | cpu.cores = h4 late, changed from nothing by h4; gpu.model = none, changed from h8 by h8b; os.version = h3 late, changed from h2 by h1b, h3, disagrees at same instant with h2; tz.probe = h6, changed from h7 by h7b; no later evidence; known_at 2026-03-10T00:00:00Z |
| `same-observation-time-before-late-ingestion` | as_of | valid_at `2026-03-02T00:00:00Z`, known_at `2026-03-04T12:00:00Z` | cpu.cores = h4 late, changed from nothing by h4; gpu.model = h8; os.version = h2; tz.probe = h7; later evidence h3, h7b, h8b; known_at 2026-03-04T12:00:00Z |
| `same-observation-time-after-late-ingestion` | as_of | valid_at `2026-03-02T00:00:00Z`, known_at `2026-03-05T09:00:00Z` | cpu.cores = h4 late, changed from nothing by h4; gpu.model = h8; os.version = h3 late, changed from h2 by h1b, h3, disagrees at same instant with h2; tz.probe = h7; later evidence h7b, h8b; known_at 2026-03-05T09:00:00Z |
| `correction-not-applied-by-default` | as_of | valid_at `2026-03-01T11:00:00Z` | os.version = h1; tz.probe = h6; later evidence h1b, h4; known_at 2026-03-01T11:00:00Z |
| `correction-shown-with-evidence-when-known-now` | as_of | valid_at `2026-03-01T11:00:00Z`, known_at `2026-03-10T00:00:00Z` | cpu.cores = h4 late, changed from nothing by h4; os.version = h1b late, changed from h1 by h1b; tz.probe = h6; no later evidence; known_at 2026-03-10T00:00:00Z |
| `late-correction-moving-observed-time-is-shown` | as_of | valid_at `2026-03-02T00:00:00Z`, known_at `2026-03-06T00:00:00Z` | cpu.cores = h4 late, changed from nothing by h4; gpu.model = h8; os.version = h3 late, changed from h2 by h1b, h3, disagrees at same instant with h2; tz.probe = h6, changed from h7 by h7b; later evidence h8b; known_at 2026-03-06T00:00:00Z |
| `timezone-offset-input-normalized-to-utc` | as_of | valid_at `2026-03-02T01:00:00+01:00` | gpu.model = h8; os.version = h2; tz.probe = h7; later evidence h1b, h4, h3, h7b, h8b; known_at 2026-03-02T00:00:00Z |
| `timezone-boundary-one-minute-before` | as_of | valid_at `2026-03-01T18:29:00-05:00` | gpu.model = h8; os.version = h2; tz.probe = h6; later evidence h1b, h4, h3, h8b; known_at 2026-03-01T23:29:00Z |
| `timezone-boundary-at-the-instant` | as_of | valid_at `2026-03-01T18:30:00-05:00` | gpu.model = h8; os.version = h2; tz.probe = h6; later evidence h1b, h4, h3, h7, h8b; known_at 2026-03-01T23:30:00Z |
| `window-utc-range` | window | start `2026-03-01T00:00:00Z`, end `2026-03-02T00:00:00Z` | h1 (superseded), h1b late, h4 late, h2, h3 late, h8 (superseded), h7 (superseded); window 2026-03-01T00:00:00Z to 2026-03-02T00:00:00Z; known_at 2026-03-10T00:00:00Z |
| `window-timezone-boundary-plus-one` | window | start `2026-03-01T00:00:00+01:00`, end `2026-03-02T00:00:00+01:00` | h6, h1 (superseded), h1b late, h4 late, h2, h3 late, h8 (superseded); window 2026-02-28T23:00:00Z to 2026-03-01T23:00:00Z; known_at 2026-03-10T00:00:00Z |
| `window-known-at-valid-end` | window | known_at `2026-03-02T00:00:00Z`, start `2026-03-01T00:00:00Z`, end `2026-03-02T00:00:00Z` | h1, h2, h8, h7; window 2026-03-01T00:00:00Z to 2026-03-02T00:00:00Z; known_at 2026-03-02T00:00:00Z |
| `window-start-inclusive-end-exclusive` | window | start `2026-02-28T23:30:00Z`, end `2026-03-01T10:00:00Z` | h6; window 2026-02-28T23:30:00Z to 2026-03-01T10:00:00Z; known_at 2026-03-10T00:00:00Z |
| `naive-timestamp-refused` | as_of | valid_at `2026-03-02T00:00:00` | 400 `UAD_REQ_INVALID_FORMAT` (`valid_at_not_explicit_offset`) |
| `zone-name-refused` | as_of | valid_at `2026-03-02T00:00:00[Europe/Oslo]` | 400 `UAD_REQ_INVALID_FORMAT` (`valid_at_not_explicit_offset`) |
| `date-only-refused` | window | start `2026-03-01`, end `2026-03-02T00:00:00Z` | 400 `UAD_REQ_INVALID_FORMAT` (`start_not_explicit_offset`) |
| `valid-at-in-future-refused` | as_of | valid_at `2026-03-11T00:00:00Z` | 400 `UAD_REQ_INVALID_FORMAT` (`valid_at_in_future`) |
| `known-at-in-future-refused` | as_of | valid_at `2026-03-02T00:00:00Z`, known_at `2026-04-01T00:00:00Z` | 400 `UAD_REQ_INVALID_FORMAT` (`known_at_in_future`) |
| `before-1970-refused` | as_of | valid_at `1969-12-31T23:59:59Z` | 400 `UAD_REQ_INVALID_FORMAT` (`valid_at_out_of_range`) |
| `impossible-date-refused` | as_of | valid_at `2026-02-30T00:00:00Z` | 400 `UAD_REQ_INVALID_FORMAT` (`valid_at_invalid`) |
| `impossible-offset-refused` | window | start `2026-03-01T00:00:00+25:00`, end `2026-03-02T00:00:00Z` | 400 `UAD_REQ_INVALID_FORMAT` (`start_invalid`) |
| `offset-past-year-9999-refused` | as_of | valid_at `9999-12-31T23:59:59-01:00` | 400 `UAD_REQ_INVALID_FORMAT` (`valid_at_out_of_range`) |
| `missing-valid-at-refused` | as_of | valid_at missing | 400 `UAD_REQ_INVALID_FORMAT` (`valid_at_required`) |
| `window-reversed-refused` | window | start `2026-03-02T00:00:00Z`, end `2026-03-01T00:00:00Z` | 400 `UAD_REQ_INVALID_FORMAT` (`window_empty_or_reversed`) |
| `window-empty-refused` | window | start `2026-03-01T00:00:00Z`, end `2026-03-01T01:00:00+01:00` | 400 `UAD_REQ_INVALID_FORMAT` (`window_empty_or_reversed`) |
| `window-too-long-refused` | window | start `2025-01-01T00:00:00Z`, end `2026-03-01T00:00:00Z` | 400 `UAD_REQ_INVALID_FORMAT` (`window_too_long`) |
| `tenant-b-asks-tenant-a-device` | as_of | valid_at `2026-03-02T00:00:00Z` | 404 `UAD_RESOURCE_NOT_FOUND` |
| `unknown-device-same-response` | as_of | valid_at `2026-03-02T00:00:00Z` | 404 `UAD_RESOURCE_NOT_FOUND` |
| `tenant-b-reads-own-device` | as_of | valid_at `2026-03-02T00:00:00Z` | os.version = hB1; no later evidence; known_at 2026-03-02T00:00:00Z |
| `tenant-mismatch-refused` | as_of | valid_at `2026-03-02T00:00:00Z` | 403 `UAD_AUTH_TENANT_MISMATCH` |
| `collector-refused` | as_of | valid_at `2026-03-02T00:00:00Z` | 403 `UAD_AUTH_FORBIDDEN` |
| `missing-scope-refused` | window | start `2026-03-01T00:00:00Z`, end `2026-03-02T00:00:00Z` | 403 `UAD_AUTH_FORBIDDEN` |

## 6. Negative controls

Each mutation removes one rule from a copy of the module, and the test shows the named case then fails:
- the default `known_at = valid_at`;
- the `known_at` filter;
- the explicit-offset rule;
- the exclusive window end;
- the no-future rule;
- the tenant device check;
- latest-revision selection;
- the `later_evidence` list;
- listing a later revision whatever its observed time;
- returning superseded revisions in windows;
- the guard on impossible dates.

## 7. Acceptance traceability

| Requirement | Evidence |
|---|---|
| Late ingestion does not change historical reconstructed truth without showing the evidence timestamp | `asof-default-known-at-is-valid-at`, `asof-known-now-shows-late-evidence-and-change`, `correction-not-applied-by-default`, `correction-shown-with-evidence-when-known-now`; `test_default_reconstruction_is_unchanged_by_any_later_ingestion`; `test_a_changed_answer_always_carries_the_earlier_answer`; `test_every_value_shows_its_evidence_timestamps` |
| Late correction that moves or retracts a value | `late-correction-moving-observed-time-is-shown`, `asof-known-now-shows-late-evidence-and-change` (`gpu.model` retracted, `tz.probe` moved), `window-utc-range` (superseded rows kept) |
| Same observation time ingested late | `same-observation-time-before-late-ingestion`, `same-observation-time-after-late-ingestion` |
| Timezone boundary | `timezone-offset-input-normalized-to-utc`, `timezone-boundary-one-minute-before`, `timezone-boundary-at-the-instant`, `window-timezone-boundary-plus-one`; the offset tests |
| UTC range | `window-utc-range`, `window-known-at-valid-end`, `window-start-inclusive-end-exclusive`, `before-1970-refused`, `impossible-date-refused`, `impossible-offset-refused`, `offset-past-year-9999-refused`, `window-too-long-refused` |

## 8. Open items

- **Production backing.** The reference reader works over in-memory rows. Production calls `user_data.observation_history_as_of` and the ordered view of #1021, under forced RLS; per-attribute selection then runs in the API layer, as here.
- **Routes.** No history route is in the E13-01 route table yet; reads authorize on the observations route.
- **Per-role scoping.** Any interactive principal with `tenant:read` can read every device's history in the tenant, with every attribute value. The member and field scoping of the user data access contract (#519, on `main`) is not applied yet.
- **Pagination.** Window reads truncate at 1,000 rows. Cursor pagination is an open item.
- **Partitioned history.** Monthly partitioned history (#1022) is not switched over yet.
