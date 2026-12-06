# E00 Preflight: GitHub Organization and Repository Checks

- **Issue:** [#150](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/150) (`UAD-E00-WP01-T01`)
- **Opens:** E00 foundation (parent `UAD-E00-WP01` #44)
- **Contract:** read-only organization and repository preflight, offline-replayable
- **Test suite:** `docs/planning/e00/test_e00_preflight.py`
- **Boundary:** synthetic inputs only. No live network or GitHub API calls, no tokens or secrets committed. All checks are read-only; creation is never attempted by this contract.

## 1. Purpose

Before any repository or organization mutation is authorized, the preflight records six policy facts and runs read-only checks under two fixture sessions (viewer and owner). It emits a signed-off policy checklist. Any cell that cannot be resolved stays explicit as `unresolved`, and the checklist cannot be signed off while unresolved cells remain.

The six recorded facts:

1. **Organization policy** — the org must exist and enforce two-factor authentication for members.
2. **Visibility** — the repository's policy target visibility is recorded; the observed value must match the target before anything proceeds.
3. **Repository name availability** — a name check distinguishing `404` (available) from `403` (permission denied) from `200` (exists).
4. **Collaborator roles** — the sanctioned role matrix (admin / maintain / write / triage / read) recorded against the owner fixture.
5. **Signing requirements** — protected main branch with required signed commits; no admin bypass.
6. **Sanctioned Project owner** — the owner role under the organization project is the only party that may approve creation.

## 2. Read-only check inventory

| # | Check | Session | HTTP semantics recorded |
| --- | --- | --- | --- |
| 1 | `GET /orgs/{org}` | viewer | 200 ok · 403 permission denied · 404 not found |
| 2 | `GET /orgs/{org}` (2FA policy) | owner | 200 ok · 403 permission denied |
| 3 | `GET /repos/{org}/{name}` | viewer | 200 exists (visibility recorded) · 404 name available · 403 permission denied |
| 4 | `GET /repos/{org}/{name}` | owner | same as #3; owner-side 404 is the only state that permits creation |
| 5 | `GET /repos/{org}/{name}/collaborators` | owner | 200 role matrix · 403 permission denied |
| 6 | `GET /repos/{org}/{name}/branches/main/protection` | owner | 200 signing on · 404 no protection yet (unresolved, not an error) |

Every check is `GET`-shaped and observation-only. The op log records each call; any create operation in the log is a contract violation.

## 3. Decision table

| Observed state | Checklist cells | Decision |
| --- | --- | --- |
| Org 200 + 2FA on + name check 404 (owner) + roles matrix ok + signing on + visibility matches target | all resolved | `create_allowed`, signed off |
| Any check returns 403 | cell `permission_denied` (distinct from `404`) | `blocked` — creation never attempted |
| Name check returns 200 (repo exists, any visibility) | cell `repo_exists` with observed visibility | `blocked` — creation never attempted |
| Org or repo check returns 404 outside the name-availability slot | cell `org_not_found` / unresolved | `blocked` — creation never attempted |
| Any check times out, errors, or is skipped | that cell `unresolved` (explicit) | `pending_resolution`, not signed off |

Two hard rules:

- **Permission denied and existing-private-repo fixtures never trigger creation.** A `403` anywhere blocks the run with reason `permission_denied_distinct_from_404`. An existing repository (including a private one) blocks with reason `repo_exists`.
- **404 and 403 are never conflated.** `404` means "does not exist" (name availability), `403` means "exists but you cannot see it". The checklist carries both cells; a permission-denied cell can never be resolved to "available".

## 4. Policy checklist output shape

```text
preflight_checklist
  org: <Pick-Your-AI>
  repo_name: <universal-asset-discovery>
  cells:
    org_exists: resolved
    org_policy_2fa: resolved
    visibility_target: resolved
    visibility_observed: resolved
    name_availability: resolved
    collaborator_roles: resolved
    signing_required: resolved
    project_owner_sanction: resolved
    unresolved: []            # explicit; non-empty => signed_off=false
  decision: create_allowed | blocked | pending_resolution
  signed_off: true | false
```

`signed_off` is `true` only when `unresolved` is empty and every required cell is `resolved`.

## 5. Manifest baseline

The contract records the repository identity from `project/manifest.yaml`. This block is machine-checked by the test suite against the live manifest.

<!-- BEGIN manifest-baseline -->
| Field | Value |
| --- | --- |
| repository | Pick-Your-AI/universal-asset-discovery |
| project_title | Universal Asset & Computational Discovery |
| project_url | https://github.com/orgs/Pick-Your-AI/projects/17 |
| project_number | 17 |
| provisioning_state | verified |
| planned_issue_count | 1508 |
<!-- END manifest-baseline -->

## 6. Relation to the three collections

This preflight governs repository and organization state only. It does not touch the data plane: PostgreSQL separation of `user_data`, `hardware_catalog`, and `software_catalog` and all passive-discovery boundaries follow the [three collections](../../architecture/three-collections.md) contract unchanged.

## 7. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
