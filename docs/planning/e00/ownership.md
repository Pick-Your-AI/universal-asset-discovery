# Contribution and Ownership Conventions (UAD-E00-WP12-T01, #172)

One writer per path, owner/team review and release signoffs, scratch-only contributor workflow and cross-epic contract handoff. This document is machine-checked by `test_e00_ownership.py`.

<!-- ownership-manifest
user_data|writer-user-data|reviewers-user-data|signoff-user-data|fallback-user-data
hardware_catalog|writer-hardware-catalog|reviewers-hardware-catalog|signoff-hardware-catalog|fallback-hardware-catalog
software_catalog|writer-software-catalog|reviewers-software-catalog|signoff-software-catalog|fallback-software-catalog
planning-e00|writer-e00|reviewers-e00|signoff-e00|fallback-e00
-->

## Responsibility map

| Scope | Writer | Reviewer team | Release signoff | Fallback |
| --- | --- | --- | --- | --- |
| user_data | `writer-user-data` | `reviewers-user-data` | `signoff-user-data` | `fallback-user-data` |
| hardware_catalog | `writer-hardware-catalog` | `reviewers-hardware-catalog` | `signoff-hardware-catalog` | `fallback-hardware-catalog` |
| software_catalog | `writer-software-catalog` | `reviewers-software-catalog` | `signoff-software-catalog` | `fallback-software-catalog` |
| planning-e00 | `writer-e00` | `reviewers-e00` | `signoff-e00` | `fallback-e00` |

## Gates

1. Exactly one writer per path. A competing writer is refused with `competing_writer`; ownership never changes silently.
2. Reviews come from the owner/team only. A failed review refuses with `failed_review` and never clears ownership; release signoff stays unset.
3. Ownership clears only through an explicit release signoff by the signoff actor after an accepted review. Neither a write nor a rejection takes or clears ownership silently.
4. Contributors work in `scratch/` only; a direct write to an owned path refuses with `scratch_only_violation`.
5. Cross-epic contract handoff transfers ownership through an explicit transfer with both the outgoing and incoming writer; an incomplete handoff refuses with `handoff_incomplete`.
6. When a required owner is unavailable, the recorded fallback actor acts with the owner's authority for the scope. Every scope carries a fallback.
