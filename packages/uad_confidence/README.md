# uad_confidence — Confidence and verification contract

Canonical confidence model for UAD (UAD-E02-WP16-T01, #284). Python 3.12+, standard library only.

Confidence is represented with evidence tiers and verification state, never an invented probability:

| tier | verification state | calibration owner | derivation |
| --- | --- | --- | --- |
| `unknown` | `unknown` | agent | no evidence at all; never derived upward |
| `evidence_backed` | `unverified` | agent | one or more observations, no public specification |
| `public_spec` | `unverified` | data_architect | public specification citation without independent confirmation |
| `verified` | `verified` | data_architect | public specification plus independent confirmation from a distinct source |

Key rules:

- Source and field granularity: assessment happens per field; the same source reporting the same field counts once; fields never influence each other.
- Two dependent reports do not count as independent: a confirmation from the same source as the specification, or one listing the specification entry in `derived_from`, cannot promote a field to `verified`.
- Unverified claims stay distinct from verified facts: claims carry `claim_origin` and are reported as unverified claims; they never influence the tier.
- Derivation is deterministic: identical inputs give identical assessments.

Sibling contracts this model aligns with: source provenance (#253), catalog identity resolution (#278), retry deduplication (#280).

The pointer location `packages/common-contracts/confidence-and-verification/README.md` names this package as the importable implementation.
