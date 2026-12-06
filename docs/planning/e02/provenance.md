# E02 planning: source provenance (#253, UAD-E02-WP11-T01)

Dependency: [UAD-E02-WP10-T01](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/251) (observation envelope).

## Path mapping

| Work-item path | Delivered at | Why |
|---|---|---|
| `packages/provenance/source-provenance` | [`packages/uad_provenance/`](../../../packages/uad_provenance/README.md) | Python cannot import a folder with a hyphen in its name. The work-item folder keeps only a pointer README, no code. |

Import with `PYTHONPATH=packages`: `from uad_provenance import ProvenanceStore`.

## Scope

Bind claims to immutable source-specific match IDs, parser version and permission context; keep allowed raw originals apart from sanitized projections. Out of scope: real object storage and encryption (decision 3A work), parsers themselves (collector issues), retention and deletion.

## Acceptance criteria and evidence

| Criterion | Evidence |
|---|---|
| Source URI or device-local origin | README "Origin"; case `origin-rules` |
| Lineage digests | README "Projection" and "Trace"; `test_lineage_and_match_id`; case `negative-tampered-projection-detected` |
| Private blob access | README "Private blob access"; cases `negative-cross-tenant-evidence-rejected`, `negative-role-not-allowed`, `raw-not-retained-keeps-digest-only` |
| Field redaction | `test_projection_holds_no_redacted_value_or_raw_bytes`; case `negative-redacted-field-cannot-be-claimed` |
| The contract passes the named fixture cases | `tests/fixtures/planning/e02/provenance.json`, 8 cases; `test_every_case_behaves_as_declared` |
| Testing requirement: trace a normalized GPU record to its raw hash and reject inaccessible evidence across tenants | cases `trace-gpu-record-to-raw-hash`, `negative-cross-tenant-evidence-rejected` |

## Decisions for review

1. The match ID includes the raw digest, so a changed source record gets a new match ID; a re-parse keeps it.
2. Cross-tenant access gives the same error as a missing record, so existence does not leak.
3. A source that forbids raw retention keeps only the digest; trace still works, bytes are never released.
4. Claims on redacted fields are refused rather than returning a placeholder.

## Follow-up

- Real private blob storage with encryption and access audit (3A).
- Persisting projections and claims in `user_data`.
- Retention and deletion across raw, projections and derived copies.
