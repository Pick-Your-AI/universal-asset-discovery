# E01 Product Vision and Scope

- **Issue:** [#176](https://github.com/Pick-Your-AI/universal-asset-discovery/issues/176) (`UAD-E01-WP01-T01`)
- **Opens:** E01 product definition
- **Product:** Universal Asset & Computational Discovery — `Pick-Your-AI/universal-asset-discovery`
- **Test suite:** `docs/planning/e01/test_e01_vision.py`
- **Grounding:** [three collections](../../architecture/three-collections.md), [ADR 0001](../../adrs/0001-separate-collections.md), [ADR 0002](../../adrs/0002-passive-source-contract.md), [ADR 0003](../../adrs/0003-open-decisions.md)

## 1. Product charter

Universal Asset & Computational Discovery is **user-controlled asset discovery and catalog referencing**. A user enrolls their own devices; the product passively observes pre-existing inventory, normalizes it into provenance-carrying observations, and resolves them against the universal hardware and software catalogs. The user — not the operator — controls what is collected, for which purpose, and for how long.

The product is **not fleet administration**: it does not remotely control, configure, remediate, or police devices. It is **not compute scheduling**: discovery never starts, benchmarks, attaches, or manages workloads. Compute participation, where offered, is a separate, explicitly consented capability with its own action path.

## 2. Measurable trust boundaries

Every boundary below is observable and verifiable in the repository contracts:

1. **Zero workload starts during inventory.** Passive adapters perform read-only observation; the acceptance suites assert no compute command exists on the passive path.
2. **Provenance is preserved.** Every observation carries the canonical envelope (`source_id`, `source_record_id`, `device_id` where applicable, `observed_at`, `ingested_at`, `collector_version`, `schema_version`, `raw_value`, `normalized_value`, `catalog_id` where matched, `match_confidence`, data-quality metadata). Normalization and deduplication never destroy raw evidence or source provenance.
3. **Catalog writers see no units.** Universal catalog writers never receive physical serial numbers, user or device IDs, or raw observation payloads; unit-specific records stay in `user_data`.
4. **Tenant isolation.** User data access is tenant-scoped and fails closed on missing context.
5. **Opt-in is explicit and reversible.** Workload participation requires recorded informed consent, a configurable resource ceiling, pause and immediate revocation controls, and fails closed when policy cannot be read.

## 3. Deployment boundaries

Rollout is constrained to **four phases**:

1. **Alpha** — local lab, synthetic data only (`dev/compose.yaml`), loopback services, zero production data or approval (proposed decision 1A).
2. **Beta** — first real-device pilots restricted to opt-in, organization-managed test devices; no BYOD in initial cohorts (proposed decision 2A).
3. **Production-readiness** — retention schedules, security and deletion drills, upgrade/rollback evidence, and independent privacy, security, and licensing reviews.
4. **Production** — one accountable release owner plus independent human operational and privacy/security/licensing sign-offs bound to the exact artifact digest; automated checks are advisory only (proposed decision 6A).

## 4. Scope boundaries

In scope:

- Passive discovery of pre-existing inventory (BOINC, Folding@home, fleet, osquery).
- Catalog referencing: normalization, matching, and resolution against `hardware_catalog` and `software_catalog`.
- Consent, retention, correction, export, deletion, and audit history for user data.
- Provenance-first ingestion with append-only raw envelopes.

Out of scope (excluded, not deferred):

- **Fleet administration**: remote command execution, configuration enforcement, remediation, or device policing.
- **Compute scheduling as discovery**: starting, benchmarking, attaching, or managing workloads on the passive path.
- **Global device IDs**: device UUIDs are platform-generated, tenant-scoped identifiers. There is no cross-tenant global device identity.
- **Live user or device data in planning fixtures**: all fixtures are synthetic or sanitized.

## 5. Non-goals

- **Global device IDs.** This is an explicit non-goal: the product never issues or requires global device IDs. A device UUID identifies a device only within its tenant and collection context; it is never a global identifier, and it never crosses the catalog boundary.
- Fleet administration and compute scheduling are non-goals of the discovery product (see §4).
- Work owned by adjacent issues (E02+), live data, and unrelated interface changes are non-goals of this charter.

## 6. User journeys

**Passive-only journey (in scope).** A user enrolls a device, consents to passive inventory, and the collector reads pre-existing BOINC or Folding@home state. The journey emits observations with provenance; it performs zero write operations against the workload and no workload starts.

**Compute request journey (out of scope).** A request such as "start folding for project X" or "run a benchmark" is refused at the scope gate with `scope_excluded_compute_scheduling`. No compute action path is reachable from the discovery product without the separate opt-in capability, and even that capability is excluded from this charter's deliverable scope.

## 7. Verification

```text
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=packages pytest -p no:cacheprovider -q docs/planning/e01/
PYTHONDONTWRITEBYTECODE=1 python3 -B scripts/validation/validate_artifacts.py
git diff --check main...HEAD
python3 /tmp/uad-preflight-audit.py <worktree> main
```
