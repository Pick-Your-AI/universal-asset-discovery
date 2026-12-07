# uad_hardware_revision_confidence — Revision confidence contract

Deterministic confidence scoring and qualification contract for hardware revision matches (`UAD-E08-WP23-T01`, `#601`). Python 3.12+, standard library only.

## Rules and Thresholds

| Threshold | Value | Semantics |
| --- | --- | --- |
| `verified_min` | `0.90` | Exact revision identifier + independent verified provenance + non-unverified license state |
| `qualified_min` | `0.70` | Minimum confidence to qualify a revision match (`provisional` when unverified) |
| `unverified_max` | `0.85` | Ceiling for unproven specs or `unverified` license states |
| `contradiction_cap` | `0.00` | Cap when contradicting evidence or tied provenance sources disagree |
| `weak_model_only_cap` | `0.00` | Weak model-only facts (name-only / alias-only) never qualify a revision |
| `unknown_cap` | `0.00` | Missing or uncertain revision granularity stays `unknown_revision` while model confidence may stay `1.0` |

## Boundaries

- `hardware_catalog` stores models, revisions, and provenance only — unit serials, device UUIDs, and user/tenant keys are refused (`forbidden_unit_or_tenant_identifier`).
- Unapproved raw source bytes are refused (`unapproved_source_bytes`) and never published.
- Scopes (`board`, `stepping`, `silicon`) are evaluated independently.

The work-item path [`packages/hardware-matching/revision-confidence/`](../hardware-matching/revision-confidence/README.md) holds a pointer README only; this underscored package is the importable implementation.
