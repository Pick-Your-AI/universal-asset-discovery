# Opt-In Passive Collector Rollout

- **Work item:** [`UAD-E17-WP10-T01`](../../prompts/work-items/UAD-E17-WP10-T01.md) ([#1287](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1287)) · parent [`UAD-E17-WP10`](../../prompts/work-items/UAD-E17-WP10.md) ([#1266](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1266)) · subtask [`UAD-E17-WP10-T01-ST01`](../../prompts/work-items/UAD-E17-WP10-T01-ST01.md) ([#1310](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/1310))
- **Deliverable:** [`deploy/collector/manifest.yaml`](../../deploy/collector/manifest.yaml)
- **Rollout verifier & dry-run engine:** [`deploy/collector/e17_wp10_an_opt_in_passive_collector_rollout.py`](../../deploy/collector/e17_wp10_an_opt_in_passive_collector_rollout.py)
- **Contract tests:** [`tests/contracts/test_e17_wp10_an_opt_in_passive_collector_rollout.py`](../../tests/contracts/test_e17_wp10_an_opt_in_passive_collector_rollout.py)

## 1. Phased Rollout Waves and Separate Gates

Passive collector rollout introduces adapters in three gated waves (`automatic_rollout: false`, `implicit_enablement_allowed: false`):

| Wave | Sources | Gate Status | Separate Approval |
| --- | --- | --- | --- |
| Wave 1 | `boinc`, `foldingathome` | `opt_in_eligible` | No (requires explicit tenant/device opt-in; default disabled) |
| Wave 2 | `fleet`, `osquery` | `gated_separate_approval` | Yes (`e17-wp10-wave2-fleet-osquery-gate`, prerequisite: Wave 1) |
| Wave 3 | `apple-mdm`, `android`, `network` | `gated_separate_approval` | Yes (`e17-wp10-wave3-later-adapters-gate`, prerequisites: Waves 1 & 2) |

Passive discovery never authorizes compute participation (`passive_discovery_only: true`, `separate_compute_opt_in_required: true`, `compute_participation_default: false`).

## 2. Per-Platform Packaging of Permissions and Enablement

Each platform entry in `deploy/collector/manifest.yaml` packages `source_permissions` and `enablement` as separate objects:

- `source_permissions` defines least-privilege, read-only surfaces, forbidden mutating/compute operations, and redacted fields only for platforms where the adapter is supported.
- `enablement` tracks `default_enabled: false`, `opt_in_required: true`, `rollout_wave`, and `eligible_for_opt_in` independently of permissions.
- Any platform absent from `platforms` resolves fail-closed to `platform_unknown`; unsupported source/platform combinations resolve fail-closed to `platform_unsupported`.

## 3. Lifecycle Safety, Distinct Statuses, and No Repeated Prompts

- **Lifecycle actions (`install`, `pause`, `upgrade`, `revoke`):** Never launch jobs (`launch_jobs: false`), never execute subprocesses (`subprocess_exec: false`), never start compute (`starts_compute: false`), and never re-prompt on upgrade or pause. Upgrades preserve prior consent, pause, and revocation states.
- **Distinct fail-closed statuses:** `allowed`, `tenant_disabled`, `consent_unavailable`, `consent_revoked`, `paused`, `source_unavailable`, `adapter_gated`, `source_not_permitted_for_canary`, `platform_unsupported`, `platform_unknown`, `compute_opt_in_blocked`, and `invalid_collection_boundary`.
- **No repeated prompts:** Unavailable sources, disabled tenants, paused collectors, and revoked consent never emit prompts; missing/pending consent can prompt at most once per eligibility cycle (`max_prompts_per_eligibility_cycle: 1`) and suppresses subsequent prompts (`repeated_prompts_allowed: false`).

## 4. Three-Collection Isolation and Canary Verification

Per [`docs/architecture/three-collections.md`](../architecture/three-collections.md), tenant enablement, device registrations, canary scopes, consent records, and source observations remain strictly inside `user_data`. `hardware_catalog` and `software_catalog` are rejected for unit-level rollout or observation records. All observations preserve source lineage fields and explicit `unknown_fields`.

```sh
python3 -B deploy/collector/e17_wp10_an_opt_in_passive_collector_rollout.py --check-manifest --json
python3 -B deploy/collector/e17_wp10_an_opt_in_passive_collector_rollout.py --dry-run --json
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp10_an_opt_in_passive_collector_rollout.py
```

## 5. ST01 Phased Rollout and Revocation Verification (#1310)

- **Synthetic scenario fixtures:** [`phased-rollout-and-revocation-cases.json`](../../tests/fixtures/release/e17-wp10-st01/phased-rollout-and-revocation-cases.json)
- **ST01 contract tests:** [`test_e17_wp10_st01_phased_rollout_and_revocation.py`](../../tests/contracts/test_e17_wp10_st01_phased_rollout_and_revocation.py)

All `UAD-E17-WP10-T01-ST01` (`#1310`) synthetic cases verify fail-closed canary scoping and revocation without launching jobs, invoking subprocesses, or performing network I/O:

- **Canary source scoping:** Each canary device receives only its explicitly permitted Wave 1 source (`allowed`, `transmission_attempts == 1`); unpermitted Wave 1 sources fail closed with `source_not_permitted_for_canary` and `read_attempts == 0`; Wave 2 (`fleet`, `osquery`) and Wave 3 (`apple-mdm`, `android`, `network`) adapters fail closed with `adapter_gated`.
- **Disabled tenant & consent revocation:** Disabled tenants (including tenants disabled mid-rollout) receive `tenant_disabled` with `read_attempts == 0`, `transmission_attempts == 0`, and `prompt_emitted == false`. Revoked consent fails closed with `consent_revoked` and persists across collector upgrades without re-prompting.
- **Source-unavailable variants:** Absent source directories, missing markers, empty markers, invalid JSON markers, and unknown source IDs all fail closed with `source_unavailable`, `transmission_attempts == 0`, and `prompt_emitted == false`.
- **Rollout dry-run:** Exercises one allowed canary device (`boinc`) and three blocked source/consent combinations (`tenant_disabled`, `consent_unavailable`, `source_unavailable`).

```sh
PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q tests/contracts/test_e17_wp10_st01_phased_rollout_and_revocation.py tests/contracts/test_e17_wp10_an_opt_in_passive_collector_rollout.py
```
