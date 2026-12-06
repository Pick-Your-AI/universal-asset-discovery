# E00 Automated GitHub Provisioning

- **Issue:** [#168](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/168) (`UAD-E00-WP10-T01`)
- **Opens:** E00 foundation (parent `UAD-E00-WP10` #53) — completes E00 (13/13)
- **Contract:** plan/apply separation, permission preflight, bounded retries and immutable action receipts; dry-run CRUD plan against mocks with owner-only exact plan review and reconciliation after partial responses
- **Test suite:** `docs/planning/e00/test_e00_provisioning.py`
- **Boundary:** synthetic inputs only. No live network or GitHub API calls, no tokens or secrets committed. Item planners never write; only the reviewed apply step mutates mock state.

## 1. Purpose

Separate the planner (computes a dry-run CRUD plan from the desired state of [manifest.md](manifest.md)) from the applier (executes the owner-reviewed plan with bounded retries). Every applied action produces an immutable receipt. Item planners hold no write permissions and perform no project or issue writes; reconciliation after partial responses re-plans from the observed state, so the second plan is empty once the state converges.

## 2. Plan/apply separation

- **Plan (dry run).** `plan(desired, observed)` computes `create`/`update`/`delete`/`none` actions per resource against the mock's current state. Planning performs zero writes — the mock write log is untouched by the planner.
- **Owner-only exact review.** The plan is hashed (action ids + targets + kinds). Apply runs only when the reviewer is `owner` and approves the exact plan hash; any other reviewer or hash is refused (`plan_not_approved`).
- **Apply.** Each action is applied with bounded retries (max 3 attempts, recorded backoff — never slept in tests); `403` fails permanently, rate limits and lost responses retry; an action that already succeeded is never written twice.
- **Receipts.** One immutable receipt per applied action (`action_id`, `kind`, `resource`, `target`, `outcome`, `attempt_count`, `written_at`). Receipts never change after reconciliation.
- **Reconcile.** After apply, `reconcile(desired, observed)` re-plans from the post-apply state: the second plan contains only the still-missing diff (empty when converged; the failed actions otherwise).

## 3. Permission preflight

- Item planners must hold read-only permissions: a planner with any write permission is refused (`planner_must_not_hold_write_permissions`).
- The apply actor must hold the required write permissions for the plan's resources; otherwise apply is refused (`apply_actor_missing_permissions`).

## 4. Hard rules

- **No project or issue writes by item planners.** Only the owner-reviewed apply step writes; the planner's op log contains no writes.
- **Second plan is empty** once the state matches the desired state.
- **403, rate limit and lost response do not repeat writes blindly.** `403` → one attempt, permanent failure receipt, no retry. Rate limit / lost response → bounded retries with backoff, and the mock records exactly one write per action id (idempotent).

## 5. Shapes

```text
action: {action_id, kind: create|update|delete, resource, target, payload, planned_by}
receipt: {action_id, kind, resource, target, outcome: ok|failed, reason?, attempt_count, written_at}
plan_review: {plan_hash, reviewer, disposition: approved|refused}
```

## 6. Relation to the three collections

This contract governs GitHub project/repo provisioning metadata only. It does not touch the data plane: PostgreSQL separation of `user_data`, `hardware_catalog`, and `software_catalog` and all passive-discovery boundaries follow the [three collections](../../architecture/three-collections.md) contract unchanged.

## 7. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
