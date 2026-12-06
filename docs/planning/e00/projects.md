# E00 Projects: Project V2 Creation

- **Issue:** [#154](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/154) (`UAD-E00-WP03-T01`)
- **Opens:** E00 foundation (parent `UAD-E00-WP03` #46)
- **Contract:** Project V2 owner, minimal access and stable project ID/URL receipt; offline-replayable
- **Test suite:** `docs/planning/e00/test_e00_projects.py`
- **Boundary:** synthetic inputs only. No live network or GitHub API calls, no tokens or secrets committed. The resolver is read-only; creation is never attempted by this contract. Linking issues is separate and reserved for the central writer.

## 1. Purpose

Specify how a Project V2 is resolved or previewed, who owns it, what access the acting token needs, and what stable receipt is returned. The contract resolves an exact existing project; when none exists it previews one private organization project with an explicit owner and **no automatic intake**. Creation may only be executed by the central writer after this contract's resolution record is accepted.

## 2. Project V2 model

1. **Owner** — exactly one explicit organization (e.g. `Pick-Your-AI`). This program never creates user-owned projects.
2. **Minimal access** — the acting token needs `projects: write` on the organization for creation and read access to the organization's projects for resolution. Issue-linking scope is not part of this contract.
3. **Stable receipt** — on resolution (or future creation), the receipt records the project's global node ID (`PVT_kwDO…`, immutable) and the canonical URL `https://github.com/orgs/<owner>/projects/<number>` verbatim, never synthesized.

## 3. Resolution rules and decision table

Resolution is by exact `(owner, title)` match against the organization's projects:

| Observed state | Decision | Receipt |
| --- | --- | --- |
| Exactly one match, non-private | `resolved_existing` | the matched project's ID, number and URL; no create |
| Exactly one match, private | `preview_private` | ID/URL recorded as a read-only preview; no automatic intake |
| Zero matches | `missing_project` | preview `{owner, title, visibility: private, intake: none}`; creation is never attempted here |
| Same title under two or more owners | `ambiguous_title` | explicit error listing the candidate owners; no guessing, no selection |
| Acting token is read-only | `read_only_token` | resolution (read) still works; any mutation is refused |

Two hard rules:

- **The resolver never creates.** Every operation it issues is read-shaped; a `create_project` entry in the op log is a contract violation.
- **Issue linking is reserved.** `link_issue` is not implemented by this contract and raises `reserved_for_central_writer` — the central writer owns item intake and issue linking end to end.

## 4. Receipt output shape

```text
project_receipt
  owner: <organization>
  title: <project title>
  state: resolved_existing | preview_private | missing_project | ambiguous_title
  project_id: <global node id>      # stable; empty when missing/ambiguous
  project_number: <int>              # empty when missing/ambiguous
  project_url: https://github.com/orgs/<owner>/projects/<number>
  preview: {owner, title, visibility, intake} | {owners: [...]}
  issue_linking: reserved            # never performed by this contract
```

## 5. Manifest baseline

The contract records the live project identity from `project/manifest.yaml`. This block is machine-checked by the test suite against the live manifest.

<!-- BEGIN manifest-baseline -->
| Field | Value |
| --- | --- |
| repository | Pick-Your-AI/universal-asset-discovery |
| project_title | Universal Asset & Computational Discovery |
| project_id | PVT_kwDOFHg4Xc4Burj6 |
| project_url | https://github.com/orgs/Pick-Your-AI/projects/17 |
| project_number | 17 |
| provisioning_state | verified |
<!-- END manifest-baseline -->

## 6. Relation to the three collections

This contract governs project tracking metadata only. It does not touch the data plane: PostgreSQL separation of `user_data`, `hardware_catalog`, and `software_catalog` and all passive-discovery boundaries follow the [three collections](../../architecture/three-collections.md) contract unchanged.

## 7. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
