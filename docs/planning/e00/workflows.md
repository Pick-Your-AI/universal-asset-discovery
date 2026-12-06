# E00 Workflows: Project Workflow Configuration

- **Issue:** [#160](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/160) (`UAD-E00-WP06-T01`)
- **Opens:** E00 foundation (parent `UAD-E00-WP06` #49)
- **Contract:** explicit intake, blocked/unblocked and terminal transitions with owner-only decisions; offline-replayable
- **Test suite:** `docs/planning/e00/test_e00_workflows.py`
- **Boundary:** synthetic inputs only. No live network or GitHub API calls, no tokens or secrets committed. This contract defines transitions; it never mutates GitHub state and automation never writes back to itself.

## 1. Purpose

Specify the Project V2 status workflow over the stable option keys from [project-fields.md](project-fields.md) (`status::todo`, `status::ready`, `status::in_progress`, `status::blocked`, `status::done`): explicit intake, blocked/unblocked and terminal transitions, with owner-only decisions, a transition matrix of allowed actors and required evidence, and a manual fallback whenever the Project V2 automation cannot express an action.

## 2. Transition matrix

| From | To | Allowed actors | Required evidence | Notes |
| --- | --- | --- | --- | --- |
| `status::todo` | `status::ready` | `owner` | `owner_approval` | **intake**; owner-only decision |
| `status::ready` | `status::in_progress` | `owner`, `central_writer`, `automation` | `work_assignment` | automation may apply, never emit-and-apply |
| `status::in_progress` | `status::blocked` | `owner`, `central_writer` | `dependency_record` | blocked |
| `status::blocked` | `status::in_progress` | `owner`, `central_writer` | `dependency_resolved` | unblocked |
| `status::ready` | `status::done` | `owner` | `verification_record` | **terminal**; owner-only decision |
| `status::in_progress` | `status::done` | `owner` | `verification_record` | **terminal**; owner-only decision |
| `status::done` | any | (none) | (none) | already closed: no outgoing transition |
| any other pair | — | — | — | `invalid_transition` |

## 3. Hard rules

- **Owner-only decisions**: intake (`todo → ready`) and both terminal transitions (`→ done`) require the `owner` actor; any other actor is refused (`actor_not_allowed`).
- **Blocked/unblocked**: `owner` or `central_writer` with a dependency record (`dependency_record` / `dependency_resolved`); missing evidence is refused (`evidence_missing`).
- **Automation never writes back to itself**: an event whose actor and emitter are both `automation` is refused (`automation_self_write`). Automation applies events authored by humans only.
- **Duplicate events** are idempotent: an already-applied `event_id` is ignored (`duplicate_ignored`).
- **Already-closed issues**: any event against `status::done` is refused (`already_closed`).
- **Manual fallback**: when the Project V2 automation cannot express the action (`automation_supported: false`), the event is recorded as a manual task for the owner (`manual_fallback`) and the status never changes silently.

## 4. Event and outcome shapes

```text
workflow_event
  event_id: <stable id>
  from_status: status::todo | status::ready | status::in_progress | status::blocked | status::done
  to_status: <same set>
  actor: owner | central_writer | automation
  emitted_by: owner | central_writer | automation
  evidence: [owner_approval | work_assignment | dependency_record | dependency_resolved | verification_record]
  automation_supported: true | false

outcome: applied | duplicate_ignored | invalid_transition | already_closed |
         stale_state | actor_not_allowed | evidence_missing |
         automation_self_write | manual_fallback
```

## 5. Relation to the three collections

This contract governs project workflow metadata only. It does not touch the data plane: PostgreSQL separation of `user_data`, `hardware_catalog`, and `software_catalog` and all passive-discovery boundaries follow the [three collections](../../architecture/three-collections.md) contract unchanged.

## 6. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
