# Security Advisory References Specification (`UAD-E10-WP21-T01`)

- **Issue**: `#730` (`UAD-E10-WP21-T01`), Parent `#709` (`UAD-E10-WP21`), Subtask `#751` (`UAD-E10-WP21-T01-ST01`)
- **Role**: `SOFTWARE_CATALOG_ENGINEER`
- **Contract Directory**: [`schemas/software-catalog/security-advisory-references/`](../../../schemas/software-catalog/security-advisory-references/README.md) — zero `__init__.py` (flat unique basenames)
- **Synthetic Fixture**: [`tests/fixtures/uad/software-catalog/security-advisory-references.json`](../../../tests/fixtures/uad/software-catalog/security-advisory-references.json)
- **Dependencies**: #718 (identity model), #721 (version constraints; comparator reused via importlib with `sys.modules[spec.name]` registered before exec_module).
- **Primary evidence format**: OSV schema (ossf.github.io/osv-schema), pinned revision `1.6.2`.

## Core Invariants

1. **Pinned OSV schema revision**: records carrying any other schema revision refuse (`unsupported_osv_schema`). Fixtures are synthetic OSV-style records.
2. **Exact ecosystem package version ranges**: range events (introduced, fixed, last_affected) translate to #721 constraint terms and evaluate with the ecosystem comparator. Range types other than SEMVER/ECOSYSTEM refuse (`unsupported_range_type`) — an unsupported comparator is never guessed.
3. **No live probing or reproduction**: only ingest, withdraw, update and match operations exist; probe/reproduce/scan refuse with `unknown_operation`.
4. **No inference for unknown or inapplicable**: an unknown advisory refuses (`unknown_advisory`); an inapplicable package returns status `inapplicable` without any affected or safe claim.
5. **Historic preservation**: withdrawn or updated references keep the prior record in `history`; status changes explicitly.
6. **Distinct claim origins**: `submitted`, `observed` and `inferred`.
7. **No device installations**: tenant, device, installation, serial and user keys are refused at any depth.

## Input Contract

`AdvisoryReferenceStore.apply(operation)` accepts:

- `ingest`: `{advisory_id, aliases?, source, ecosystem, package_name, schema_version, evidence_timestamp, ranges: [{type, events: {introduced?, fixed?, last_affected?}}]}`
- `withdraw`: `{advisory_id}` — status becomes `withdrawn`, history preserved
- `update`: `{advisory_id, replacement: {ranges, evidence_timestamp?, aliases?}}` — status becomes `updated`, history preserved
- `match`: `{advisory_id, candidate: {ecosystem, package_name, version}}`

Match statuses: `affected` (with matched_range and evidence_timestamp), `outside_recorded_ranges`, `inapplicable`, `withdrawn`, `range_comparator_unsupported`.

Refusals: `invalid_shape`, `invalid_source`, `unsupported_osv_schema`, `unsupported_range_type`, `forbidden_keys_found`, `duplicate_advisory`, `unknown_advisory`, `unknown_operation`.

## Expected Output Shape

- **Ingest/withdraw/update**: `{disposition: "accepted", reason: "ok", advisory: <record incl. history>}`.
- **Match**: `{disposition: "accepted", reason: "ok", status: <status>, advisory_id, [aliases, evidence_timestamp, matched_range]}`.
- **Refused**: `{disposition: "refused", reason: <refusal_code>[, keys]}`.

## Fixture Case Evidence and Dispositions

| Case ID | Input Summary | Key Expected Result |
| --- | --- | --- |
| `SAR-001` | OSV-style ingest | accepted, active, history of one |
| `SAR-002` | candidate inside range | `affected`, matched range 0 |
| `SAR-003` | candidate at/after fix | `outside_recorded_ranges` |
| `SAR-004` | two disjoint ranges | gap `outside_recorded_ranges`; second range `affected` |
| `SAR-005` | aliases carried | ingest and match carry aliases |
| `SAR-006` | withdrawal | status `withdrawn`, history preserved, match `withdrawn` |
| `SAR-007` | update with new ranges | status `updated`, history preserved, match against new range |
| `SAR-008` | different package / ecosystem | `inapplicable`, no affected or safe claim |
| `SAR-009` | GIT range type | `unsupported_range_type` |
| `SAR-010` | unpinned schema revision | `unsupported_osv_schema` |
| `SAR-011` | device key nested | `forbidden_keys_found` |
| `SAR-012` | guessed source | `invalid_source` |
| `SAR-013` | unknown advisory match | `unknown_advisory` |
| `SAR-014` | probe/reproduce ops | `unknown_operation` |
| `SAR-015` | last_affected event | `affected`, evidence timestamp carried |

## Traceability to Acceptance Criteria

| Criterion | Artifact Evidence | Verification |
| --- | --- | --- |
| Unknown or inapplicable package does not become affected or safe by inference; withdrawn or updated references preserve historic record | `SAR-006`..`SAR-008`, `SAR-013`; dedicated tests `test_unknown_or_inapplicable_never_inferred`, `test_withdrawal_and_update_preserve_historic_record` | `pytest -q schemas/software-catalog/` |
| Spec names the exact input contract, expected output shape and evidence/disposition per case | Sections above; 15-row evidence table | Reviewer diff against the fixture |
| Implementation passes the named fixture cases | 15 fixture cases replayed | `test_fixture_cases_replay` |
| Testing requirement: disjoint ranges, aliases, withdrawals, unsupported version comparator | `SAR-004`, `SAR-005`, `SAR-006`, `SAR-009`; `test_osv_schema_revision_pinned`; `test_no_live_probing_or_reproduction` | `pytest -q schemas/software-catalog/` |
