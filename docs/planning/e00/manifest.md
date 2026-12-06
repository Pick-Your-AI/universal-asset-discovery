# E00 Project Manifest: Inputs, Expected Outputs and Owner Gates

- **Issue:** [#166](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/166) (`UAD-E00-WP09-T01`)
- **Opens:** E00 foundation (parent `UAD-E00-WP09` #52)
- **Contract:** machine-readable desired state with schema version, repo/project IDs, planned metadata and explicit approvals; never stores secrets; validates against a schema and renders a human-readable planned-versus-observed diff
- **Test suite:** `docs/planning/e00/test_e00_manifest.py`
- **Boundary:** synthetic inputs only. No live network or GitHub API calls, no tokens or secrets committed. The validator is read-only; no state is ever applied.

## 1. Purpose

Define the machine-readable desired state for the project — repo and project IDs, planned metadata, and explicit approvals — with a schema version. The manifest is validated against a fixed schema, and a planned-versus-observed diff is rendered in human-readable lines. Secrets never appear in a manifest.

## 2. Manifest shape

<!-- BEGIN shape -->
```text
manifest
  schema_version: "1.0.0"
  repo: "Pick-Your-AI/universal-asset-discovery"
  project_id: "<global node id>"
  live_mode: false | true        # explicit; never defaulted
  planned: {stable_key: value}   # stable keys, unique, no secrets
  approvals: [approval]          # explicit, at least one per manifest
```
<!-- END shape -->

## 3. Validation gates

<!-- BEGIN gates -->
- Duplicate stable keys in `planned` -> rejected (`duplicate_stable_key`).
- `repo` differs from the declared repository -> rejected (`wrong_repo`).
- `live_mode` missing -> rejected (`explicit_live_mode_required`); live mode is never a default.
- A value that matches a secret marker -> rejected (`secret_marker`).
- Empty `approvals` -> rejected (`approvals_required`).
- Unknown top-level keys -> rejected (`unknown_key`).
<!-- END gates -->

## 4. Diff rendering

<!-- BEGIN diff -->
Each planned stable key is compared against the observed state and rendered as one human-readable line:

```text
key=title: planned="..." observed="..." -> match | drift
```
A planned key missing from the observed state renders `observed="<missing>"` with disposition `drift`; extra observed keys are listed under `observed_only`.
<!-- END diff -->

## 5. Verification

```text
PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q docs/planning/e00/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py . main
```
