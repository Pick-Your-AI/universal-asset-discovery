# Unprivileged Change Validation Jobs

- **Issue:** [UAD-E17-WP02-T01 (#1279)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1279) · child [UAD-E17-WP02-T01-ST01 (#1302)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1302)
- **Parent:** [UAD-E17-WP02 (#1258)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1258)
- **Role:** `DEVOPS_ENGINEER`
- **Evaluator module:** [e17_wp02_unprivileged_change_validation_jobs.py](../../infrastructure/unprivileged-change-validation-jobs/e17_wp02_unprivileged_change_validation_jobs.py)
- **Reference workflow spec:** [validate-routing.yaml](../../infrastructure/unprivileged-change-validation-jobs/validate-routing.yaml)
- **Event snapshots:** [event-snapshots.json](../../infrastructure/unprivileged-change-validation-jobs/event-snapshots.json)
- **Contract tests:** [test_e17_wp02_unprivileged_change_validation_jobs.py](../../tests/contracts/test_e17_wp02_unprivileged_change_validation_jobs.py)

## 1. Permission and Trigger Boundaries

All change-validation jobs in [`.github/workflows/validate.yml`](../../.github/workflows/validate.yml) and [`validate-routing.yaml`](../../infrastructure/unprivileged-change-validation-jobs/validate-routing.yaml) are strictly unprivileged:

- **Read-only permissions:** Top-level and per-job `permissions` are pinned to `contents: read`. Any `write`, `write-all`, `read-all`, `id-token: write`, or `packages: write` grant fails validation closed.
- **No credentials on pull requests:** No secret expressions, deployment tokens, or signing keys are exposed to pull-request or branch validation jobs.
- **GitHub-owned SHA-pinned actions only:** Only `actions/checkout` and `actions/setup-python` pinned to immutable 40-hex commit SHAs are permitted.
- **Trusted publication reserved:** Release and package publication jobs are excluded from PR and change-validation workflows and reserved for `.github/workflows/release-publish.yml`, which requires separate approval and verified tag provenance.
- **Untrusted events fail closed:** `pull_request`, `pull_request_target`, `fork_pr`, `docs_only`, and `untrusted_tag` never enable release jobs or write permissions.

## 2. Path-Based Validation Routing

`route_changed_paths` maps changed repository paths across the five validation lanes (`lint`, `build`, `unit`, `contracts`, `integration`):

| Change case | Example paths | `lint` | `build` | `unit` | `contracts` | `integration` | `release-publish` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `docs-only` | `docs/release/*.md`, `README.md` | `run` | `skip` (`docs_only_no_code_or_schema_change`) | `skip` | `skip` | `skip` | `skip` (reserved) |
| `shared-schema` | `schemas/observations/v1.json`, `schemas/user-data/*`, `packages/common-contracts/*` | `run` | `run` (all components) | `run` (all consumers) | `run` (all consumers) | `run` (all consumers) | `skip` (reserved) |
| `collector` | `collectors/osquery/*`, `collectors/boinc/*`, `collectors/foldingathome/*` | `run` | `run` (`collector`; skips `api`, `dashboard`, `ingest`) | `run` | `run` | `run` | `skip` (reserved) |
| `ci-infra` | `.github/workflows/*`, `infrastructure/*`, `scripts/*` | `run` | `run` (all components) | `run` (all consumers) | `run` (all consumers) | `run` (all consumers) | `skip` (reserved) |

## 3. Run, Skip, and Failure Summary Reporting

`simulate_validation_run` emits a structured report and Markdown summary naming every job disposition under `run`, `skip`, and `failure` alongside permission (`contents: read`), credential (`credentials_allowed=False`), and release-boundary state. Skipped jobs always state an explicit reason; failed jobs set `overall_status = "failed"` and `exit_code = 1`.

## 4. Architectural Constraints

- PostgreSQL collections (`user_data`, `hardware_catalog`, `software_catalog`) remain separated; unit-specific records remain in `user_data`.
- Source payload lineage and explicit unverified fields are checked whenever shared schemas or collectors change.
- Changes to `collectors/boinc/*` or `collectors/foldingathome/*` require passive-discovery / compute-opt-in checks (`compute_opt_in_check_required = True`).
- All offline tests and snapshots use synthetic fixtures only; live hosted GitHub Actions runner execution is out of scope for offline verification.

## 5. ST01 Trigger and Permission Boundary Matrix (`UAD-E17-WP02-T01-ST01`)

- **Sub-issue:** [#1302](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1302)
- **ST01 fixture block:** `st01_trigger_and_permission_boundaries` in [`event-snapshots.json`](../../infrastructure/unprivileged-change-validation-jobs/event-snapshots.json)
- **ST01 contract test suite:** [`test_e17_wp02_st01_ci_trigger_and_permission_boundaries.py`](../../tests/contracts/test_e17_wp02_st01_ci_trigger_and_permission_boundaries.py)

The ST01 verification suite exercises the three snapshotted event decisions (`pr`, `trusted_tag`, `docs_only`), additive positive build-matrix cases across all three PostgreSQL collections (`user_data`, `hardware_catalog`, `software_catalog`), and fail-closed negative controls for untrusted triggers, fork tag spoofing, write/credential escalations, unpinned or third-party actions, and path traversal without modifying `.github/workflows/validate.yml` or running hosted GitHub Actions jobs.
