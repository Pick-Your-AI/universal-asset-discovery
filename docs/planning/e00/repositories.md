# E00 Repositories: Private Repository Bootstrap

- **Issue:** [#152](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/152) (`UAD-E00-WP02-T01`)
- **Opens:** E00 foundation (parent `UAD-E00-WP02` #45)
- **Contract:** idempotent private-repo bootstrap from an approved template; offline-replayable
- **Test suite:** `docs/planning/e00/test_e00_repositories.py`
- **Boundary:** synthetic inputs only. No live network or GitHub API calls, no tokens or secrets committed. The planner is read-only; apply is a separate owner-approved operation.

## 1. Purpose

Design an idempotent private-repository bootstrap from an approved template,
with default branch and ruleset readback. The planner compares desired and
observed repository identity, visibility and settings, reuses an existing
matching repository, and stops on mismatches — before a separate
owner-approved apply.

## 2. Desired repository model

| Field | Meaning |
| --- | --- |
| `owner` | Organization (e.g. `Pick-Your-AI`) |
| `name` | Repository name |
| `template` | Approved private template |
| `default_branch` | Expected default branch |
| `ruleset` | Expected ruleset (readback) |
| `visibility` | Always `private` |

## 3. Decision table

| Observed state | Decision | Operations |
| --- | --- | --- |
| No repository | `create` | `create_repo`, `set_default_branch`, `apply_ruleset` |
| Matching (private, correct branch + ruleset) | `reuse` | none (idempotent — a second dry-run is empty) |
| Same name under another owner | `block` (`name_collision`) | none |
| Existing but `public` | `block` (`public_visibility`) | none |
| Private but branch/ruleset differ | `block` (`settings_mismatch`) | none |

Two hard rules:

- **The planner never creates.** `dry_run` only reads; `apply` is a separate
  operation that requires owner approval.
- **Public visibility and name collision always block.** A public repository or
  a same-name repository owned by someone else is never reused or overwritten.

## 4. Plan output shape

```text
repo_plan
  decision: create | reuse | block
  operations: [create_repo, set_default_branch, apply_ruleset] | []
  reason: name_collision | public_visibility | settings_mismatch | ""
  observed: {owner, name, visibility, default_branch, ruleset}
```

## 5. Relation to the three collections

This contract governs repository bootstrap metadata only. It does not touch the
data plane: PostgreSQL separation of `user_data`, `hardware_catalog`, and
`software_catalog` and all passive-discovery boundaries follow the
[three collections](../../architecture/three-collections.md) contract
unchanged.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
