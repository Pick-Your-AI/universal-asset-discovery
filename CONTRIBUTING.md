# Fixture-First Contribution Workflow (`UAD-E19-WP13-T01`)

- **Work items:** [UAD-E19-WP13-T01 (#1422)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1422) · parent [UAD-E19-WP13 (#1400)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1400) · subtask [UAD-E19-WP13-T01-ST01 (#1443)](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1443)
- **Authoritative contracts & policies:** [AGENTS.md](AGENTS.md), [SECURITY.md](SECURITY.md), [Three independent collections](docs/architecture/three-collections.md), [ADR 0001 — PostgreSQL schemas and provenance](docs/adrs/0001-separate-collections.md), [ADR 0002 — Passive source contract](docs/adrs/0002-passive-source-contract.md), [ADR 0003 — Open decisions](docs/adrs/0003-open-decisions.md), [Quality strategy](docs/quality/strategy.md), [Upstream attribution](docs/security/attribution.md), [Release automation](docs/release/automation.md), [Delivery roadmap](docs/release/roadmap.md)
- **Source-pinned synthetic fixture:** [`tests/fixtures/docs/e19-wp13-t01/contribution-workflow.json`](tests/fixtures/docs/e19-wp13-t01/contribution-workflow.json)
- **Executable verifier & contract suite:** [`tests/contracts/e19_wp13_write_fixture_first_contribution.py`](tests/contracts/e19_wp13_write_fixture_first_contribution.py) · [`tests/contracts/test_e19_wp13_write_fixture_first_contribution.py`](tests/contracts/test_e19_wp13_write_fixture_first_contribution.py)

Every contribution in this repository follows a **fixture-first, offline-reproducible** workflow using strictly **synthetic or sanitized fixtures** and **source-pinned** references. Contributors must never introduce real user data, real device serials, live credentials, or local machine paths, and must never imply review approval, native host acceptance, hosted CI success, or release publication permission without exact recorded evidence.

---

## 1. Architectural & Data Boundaries (Non-Negotiable)

1. **Three independent PostgreSQL schemas:** `user_data`, `hardware_catalog`, and `software_catalog` remain isolated ([three-collections.md](docs/architecture/three-collections.md), [ADR 0001](docs/adrs/0001-separate-collections.md)). Unit-specific records (`device_id`, `tenant_id`, `user_id`, `installation_id`, protected serials, raw payloads) belong exclusively in `user_data`; universal catalogs never store unit identifiers or raw observations.
2. **Source payload lineage preserved:** Every observation preserves `source_id`, `source_record_id`, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id`, and `match_confidence` ([schemas/observations/v1.json](schemas/observations/v1.json), [dual-source.json](tests/fixtures/observations/dual-source.json)).
3. **Unverified fields remain explicit:** Unknown or deferred capabilities stay explicitly `null`, `unknown`, `unresolved`, or `not_run`. Never infer `observed_pass` from silence or coerce `unknown` to `false`.
4. **Passive discovery only:** Discovery adapters and tests never start, benchmark, or schedule compute workloads ([ADR 0002](docs/adrs/0002-passive-source-contract.md), [quickstart.md](docs/product/quickstart.md)). Compute participation requires a separate explicit opt-in that defaults to `off`.
5. **Synthetic & sanitized fixtures only:** Use explicit `synthetic`, `example`, `placeholder`, or `throwaway` markers. Never commit credentials, private keys, real device serials, or live PII.

---

## 2. Scoped Branches & Single-Writer Assignment

Choose an open issue from Project #17, coordinate an accepted assignment with the maintainer, and read the issue's own prompt, parent, children, dependencies, and architecture contracts before editing. Branch from the current default branch (`main`) only after confirming there is no overlapping writer on the same files or module scope.

<!-- BEGIN scoped-branch-rules -->
| Rule ID | Requirement | Branch / Path Convention | Fail-Closed Behavior |
| --- | --- | --- | --- |
| `BR-01-ASSIGNMENT` | Single open issue claimed in Project #17 with no overlapping writer | `<track>/<issue>-<slug>` from `main` | Defer or coordinate before editing shared modules |
| `BR-02-BOUNDED-SCOPE` | Modify only files owned by the assigned issue and tests for its contract | One issue per branch; one clean commit per scoped PR | Reject edits to workflows, dev compose, project manifests, or pinned release docs |
| `BR-03-FILE-PLACEMENT` | Unique module/test names; no `__init__.py` in leaf dirs; `snake_case` under `packages/` | Repo-relative paths only; `database/` instead of top-level `db/` | Block merge on collection collisions, hyphenated package dirs, or local paths |
| `BR-04-THREE-COLLECTIONS` | Unit records stay in `user_data`; catalogs never admit device UUIDs or serials | Preserve raw payload lineage and explicit `null`/`unknown` fields | Block merge on catalog leak, implied compute opt-in, or fabricated unknowns |
<!-- END scoped-branch-rules -->

### Repository Scope Guardrails

- **Do not modify unrelated files or protected control planes:** Never alter [`.github/workflows/validate.yml`](.github/workflows/validate.yml), [`.github/workflows/verify-planning.yml`](.github/workflows/verify-planning.yml), `dev/compose.yaml`, `dev/README.md`, `project/*`, or any doc/fixture whose SHA-256 digest is pinned in `tests/fixtures/release/` unless that change is explicitly owned by your assigned issue and accompanied by re-verified receipts.
- **Unique module & test naming:** Prefix new deliverable modules and tests with the work-package/epic identifier (for example `e19_wp13_...`) or place them in an issue-scoped subdirectory so full-repo `pytest` collection never collides.
- **Clean Python packaging:** Never add `__init__.py` inside leaf directories under `docs/`, `schemas/`, `collectors/`, `apps/`, `tests/integration/`, or `tests/contracts/`. Never place `.py` files inside hyphenated directories under `packages/`.

---

## 3. Reproducible Local Checks & Disposable Checkout Walkthrough

Verify every change in a **disposable checkout or isolated git worktree** (`<worktree>`) using Python 3.12+ standard library tools and synthetic fixtures (`F0-synthetic-offline` and `F1-replay-golden` per [strategy.md](docs/quality/strategy.md)). Always record exact commands, exact tested commit SHAs, and both **executed runs** and **explicit skips**.

<!-- BEGIN local-checks-matrix -->
| Check ID | Command | Tier | Required Offline | Unrun Disposition | Expected Output |
| --- | --- | --- | --- | --- | --- |
| `CHK-DIFF-HYGIENE` | `git diff --check <base>...HEAD` | `F0-synthetic-offline` | `true` | `fail_closed` | Exit `0` with zero whitespace or conflict markers |
| `CHK-ARTIFACTS` | `python3 -B scripts/validation/validate_artifacts.py` | `F0-synthetic-offline` | `true` | `fail_closed` | Exit `0` verifying planned issues, work packages, and dual-source synthetic observations |
| `CHK-TARGETED-PYTEST` | `PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q <tests>` | `F0-synthetic-offline` | `true` | `fail_closed` | Exit `0` with exact passed count and synthetic-only fixtures |
| `CHK-TEST-ALL-SELECTORS` | `python3 -B scripts/test-all --work-dir <worktree> --suite unit --suite contracts --junit-xml <junit.xml> --reconcile-json <summary.json>` | `F1-replay-golden` | `true` | `fail_closed` | Exit `0`; `TEST_ALL_RESULT` JSON with exact git `HEAD` revision and reconciled counts |
| `CHK-OPTIONAL-POSTGRES` | `python3 -B scripts/test-all --work-dir <worktree> --suite unit --with-postgres --junit-xml <junit.xml>` | `F2-emulator-sandbox` | `false` | `skipped_unsupported` | Named skip when `UAD_TEST_PG_CONTAINER` and `UAD_TEST_PG_DSN` are unset; never counted as passed |
| `CHK-OPTIONAL-NATIVE-F3` | `Separately approved F3 lab host qualification` | `F3-approved-native` | `false` | `not_run` | Explicitly `not_run` offline; native acceptance never implied from `F0`/`F1`/`F2` |
<!-- END local-checks-matrix -->

### Disposable Checkout First-Contribution Walkthrough

1. **Confirm exact source and pinned inputs:**
   ```bash
   cd <worktree>
   git rev-parse HEAD
   git diff --check <base>...HEAD
   ```
2. **Validate project plan & synthetic observation envelope ([validate_artifacts.py](scripts/validation/validate_artifacts.py)):**
   ```bash
   PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
   ```
   Expected output: exits `0` printing `Verified <N> planned issues, <M> work packages and 2 independent synthetic observations`.
3. **Run targeted offline contract tests and explicit selector harness ([scripts/test-all](scripts/test-all)):**
   ```bash
   PYTHONPATH=packages PYTHONDONTWRITEBYTECODE=1 pytest -p no:cacheprovider -q tests/contracts/test_e19_wp13_write_fixture_first_contribution.py
   PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/test-all --work-dir <worktree> --suite unit --with-postgres --junit-xml <junit.xml> --reconcile-json <summary.json>
   ```
   Expected `scripts/test-all` behavior:
   - Exit codes: `0` (all selected suites passed and reconciled; named skips allowed), `1` (failure or reconciliation error), `2` (explicitly requested suite unavailable), `3` (usage error).
   - `TEST_ALL_RESULT` reports `"status": "passed"` for executed synthetic suites and `"status": "skipped_unsupported"` (never `"passed"`) when `UAD_TEST_PG_CONTAINER` / `UAD_TEST_PG_DSN` are unset.
4. **Clean temporary bytecode/cache artifacts before committing:** Remove any `.pytest_cache` or `__pycache__` artifacts so `git status --short` is clean after the single scoped commit.

---

## 4. Independent Review, Attribution & Release/Protection Boundaries

<!-- BEGIN review-and-protection-boundaries -->
| Boundary ID | Rule | Enforcement | Protected Surface |
| --- | --- | --- | --- |
| `BND-INDEPENDENT-REVIEW` | Reviewer must be distinct from author; advisory AI checks never grant human approval | `author_id != reviewer_id`; `approval_implied` must remain `false` absent human sign-off | PR review and `6A` independent gates (`6A-SEC`, `6A-ARCH`, `6A-SRE`, `6A-QA`) |
| `BND-SOURCE-ATTRIBUTION` | Pin upstream sources by 40-hex commit SHA or `sha256` digest; keep lineage in `user_data` | Mutable refs rejected; retained copyright and SPDX refs required; zero AI commit trailers | `software_catalog` attribution records, git history, and PR evidence |
| `BND-UNPRIVILEGED-CI` | PR workflows run with `contents: read`, zero secrets, and SHA-pinned `actions/*` only | No release credentials or publish jobs on pull requests | [`.github/workflows/validate.yml`](.github/workflows/validate.yml) and [`.github/workflows/verify-planning.yml`](.github/workflows/verify-planning.yml) |
| `BND-RELEASE-GATES` | Offline synthetic checks never grant operational approval or permit live publish | `operational_approval_granted=false` and `publish_allowed=false` on contributor PRs | Protected `main` branch, release promotion stages (`dev`/`alpha`/`beta`/`prod`), and pinned receipts |
<!-- END review-and-protection-boundaries -->

### Attribution & Hygiene Rules

- **Upstream source & license attribution ([attribution.md](docs/security/attribution.md), [upstream-review.md](third-party/notices/upstream-review.md)):** Never vendor upstream repositories wholesale. Bind every external source reference to an immutable 40-hex commit SHA or `sha256:<64-hex>` digest (mutable branch/tag refs fail closed), retain verbatim copyright notices and SPDX identifiers, and keep `source_bytes_published: false`.
- **Commit & PR attribution:** Stage changes in one clean commit per scoped PR using your verified contributor identity. Never add AI-attribution trailers (`Co-Authored-By`, `Generated-by`, etc.), never expose local machine paths (`/Users/...`, `/home/...`) or local OS usernames, and use `Refs #<issue>` (never `Closes #`, `Fixes #`, or `Resolves #` before independent review and acceptance evidence are verified).
- **PR handoff format ([pull_request_template.md](.github/pull_request_template.md)):** Link the issue (`Refs #<issue>`), state the exact tested commit SHA, list changed paths, report exact commands run vs. skipped with actual outputs, map evidence to acceptance criteria, and note any newly discovered dependencies or blockers.

---

## 5. Change & Review Checklist (`UAD-E19-WP13-T01-ST01`)

Every PR review submission must keep **source provenance**, **optional native checks**, **hosted CI status**, **independent review status**, and **publication permission** as **separate, explicit checklist fields**. A contributor cannot imply approval, native acceptance, or hosted CI pass absent exact verifiable evidence.

<!-- BEGIN change-checklist-fields -->
| Field | Separate Required | Required Type | Invariant |
| --- | --- | --- | --- |
| `issue_and_scope` | `true` | `object` | Links assigned issue, scoped branch, single-writer confirmation, and bounded changed paths |
| `tested_commit_sha` | `true` | `40-hex string` | Matches exact verified git `HEAD` commit; never mutable branch name |
| `source_provenance` | `true` | `object` | Separate field pinning upstream commit/digest, `synthetic`/`cleared` rights, `source_bytes_published=false`, and `user_data` lineage |
| `local_checks_runs_vs_skips` | `true` | `object` | Separates `observed_pass` runs from `skipped`/`not_run`/`not_supported` lanes with `reason` and `next_action` |
| `optional_native_checks` | `true` | `object` | Separate field tracking `F3` status, environment, and `native_acceptance_implied=false` offline |
| `hosted_ci_status` | `true` | `object` | Separate field requiring hosted run link and commit match; `hosted_pass_implied=false` offline |
| `independent_review_status` | `true` | `object` | Enforces `reviewer_id != author_id`, `advisory_checks_only=true`, and `approval_implied=false` until reviewed |
| `publication_permission` | `true` | `object` | Separate field enforcing `publish_allowed=false` and `operational_approval_granted=false` on contributor PRs |
| `synthetic_data_and_privacy_attestation` | `true` | `object` | Confirms zero real user/device data, zero secrets/local paths, `passive_discovery_only=true`, `compute_opt_in=false` |
<!-- END change-checklist-fields -->

### Fail-Closed Checklist Rejection Rules

<!-- BEGIN checklist-rejection-rules -->
| Rejection Code | Trigger Condition | Disposition |
| --- | --- | --- |
| `implied_approval_rejected` | `approval_implied` is `true`, `author_id == reviewer_id`, or AI advisory check is used as approval | `block_merge` |
| `implied_native_acceptance_rejected` | `native_acceptance_implied` is `true` or `observed_pass_f3` claimed outside `approved-native-host` | `block_merge` |
| `implied_hosted_pass_rejected` | `hosted_pass_implied` is `true` or `observed_pass_hosted` claimed without run URL and matching SHA | `block_merge` |
| `missing_separate_checklist_field` | `source_provenance`, `optional_native_checks`, or `publication_permission` is missing or merged | `block_merge` |
| `unrecorded_or_promoted_skip` | `not_run` or `skipped` item lacks `reason`/`next_action` or is counted in `passed_count` | `block_merge` |
| `mutable_source_provenance_pin` | `source_provenance` pin uses mutable branch/tag instead of 40-hex commit or `sha256` digest | `block_merge` |
| `publication_permission_bypass` | `publish_allowed` or `operational_approval_granted` is `true` without accepted `6A` release gates | `block_release` |
| `sensitive_or_local_path_leak` | Real device/user data, secret material, AI commit trailer, or local home path appears in checklist | `block_merge` |
| `architecture_boundary_violation` | Unit records enter catalogs, raw lineage dropped, or `compute_opt_in` is `true` without separate grant | `block_merge` |
<!-- END checklist-rejection-rules -->

### Synthetic Review Checklist Example (Source-Pinned)

<!-- BEGIN synthetic-checklist-example -->
```json
{
  "schema_version": "1.0.0",
  "synthetic_only": true,
  "issue_and_scope": {
    "issue_ref": "Refs #1422",
    "work_item_key": "UAD-E19-WP13-T01",
    "branch": "bnext/1422-write-fixture-first-contribution",
    "single_writer_confirmed": true,
    "changed_paths": [
      "CONTRIBUTING.md",
      "tests/fixtures/docs/e19-wp13-t01/contribution-workflow.json",
      "tests/contracts/e19_wp13_write_fixture_first_contribution.py",
      "tests/contracts/test_e19_wp13_write_fixture_first_contribution.py"
    ]
  },
  "tested_commit_sha": "845a4548d04906d2df0ff88889c6c109d339efe2",
  "source_provenance": {
    "source_id": "synthetic:uad-doc-baseline",
    "source_commit_sha": "845a4548d04906d2df0ff88889c6c109d339efe2",
    "pinned_inputs": [
      {
        "path": "schemas/observations/v1.json",
        "sha256": "sha256:c7147eea501400f31445486aa0264b14b460fb93c7e19858c33b109c35a9c417"
      }
    ],
    "rights": "synthetic",
    "source_bytes_published": false,
    "lineage_preserved_in": "user_data",
    "unverified_fields": [
      "hosted_ci_run_url",
      "f3_native_host_attestation"
    ]
  },
  "local_checks_runs_vs_skips": {
    "executed": [
      {
        "check_id": "CHK-DIFF-HYGIENE",
        "command": "git diff --check 845a4548d04906d2df0ff88889c6c109d339efe2...HEAD",
        "disposition": "observed_pass",
        "exit_code": 0,
        "tier": "F0-synthetic-offline"
      },
      {
        "check_id": "CHK-ARTIFACTS",
        "command": "python3 -B scripts/validation/validate_artifacts.py",
        "disposition": "observed_pass",
        "exit_code": 0,
        "tier": "F0-synthetic-offline"
      },
      {
        "check_id": "CHK-TARGETED-PYTEST",
        "command": "PYTHONPATH=packages pytest -p no:cacheprovider -q tests/contracts/test_e19_wp13_write_fixture_first_contribution.py",
        "disposition": "observed_pass",
        "exit_code": 0,
        "tier": "F0-synthetic-offline"
      }
    ],
    "skipped": [
      {
        "check_id": "CHK-OPTIONAL-POSTGRES",
        "disposition": "skipped_unsupported",
        "reason": "UAD_TEST_PG_CONTAINER and UAD_TEST_PG_DSN are unset in offline disposable checkout",
        "next_action": "Run scripts/test-all --with-postgres against throwaway loopback Postgres or unprivileged CI postgres-verify job"
      },
      {
        "check_id": "CHK-OPTIONAL-NATIVE-F3",
        "disposition": "not_run",
        "reason": "No approved F3 lab host attached to offline synthetic contributor environment",
        "next_action": "Schedule separately approved F3 host qualification before claiming native parity"
      }
    ],
    "passed_count": 3,
    "skipped_count": 2
  },
  "optional_native_checks": {
    "status": "not_run",
    "environment": "offline",
    "native_acceptance_implied": false,
    "reason": "Offline F0/F1 synthetic verification only",
    "next_action": "Defer F3 native claim until isolated approved host evidence is attached"
  },
  "hosted_ci_status": {
    "status": "not_run",
    "hosted_pass_implied": false,
    "run_ref": null,
    "reason": "Local pre-push validation completed offline; hosted validate.yml awaits PR push",
    "next_action": "Await unprivileged GitHub Actions validate.yml run on the tested SHA"
  },
  "independent_review_status": {
    "author_id": "example-contributor-01",
    "reviewer_id": null,
    "review_state": "pending_independent_human_review",
    "advisory_checks_only": true,
    "approval_implied": false,
    "ai_attribution_trailers_present": false
  },
  "publication_permission": {
    "release_stage_target": "unprivileged_pr_validation_only",
    "publish_allowed": false,
    "operational_approval_granted": false,
    "six_a_gates_satisfied": false,
    "notes": "Contributor PR has zero release or package publication authority"
  },
  "synthetic_data_and_privacy_attestation": {
    "no_real_user_or_device_data": true,
    "no_secrets_or_local_paths": true,
    "passive_discovery_only": true,
    "compute_opt_in": false,
    "catalog_unit_keys_present": false
  }
}
```
<!-- END synthetic-checklist-example -->
