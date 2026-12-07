#!/usr/bin/env python3
"""Offline repeatable staged rollout verifier (UAD-E19-WP10-T01, #1419).

Verifies ``docs/runbooks/deploy.md`` and its synthetic rollout/dry-run fixtures
against repository migration, overlay-validation, and three-collection contracts
(including subtask UAD-E19-WP10-T01-ST01, #1440).

100% offline, Python 3.12+ standard library only, synthetic fixtures only.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNBOOK_REL_PATH = "docs/runbooks/deploy.md"
FIXTURES_REL_DIR = "tests/fixtures/release/e19-wp10"
MIGRATE_PATH = REPO_ROOT / "database" / "migrate" / "releases" / "migrate.py"
SYNTHETIC_RELEASES_DIR = REPO_ROOT / "database" / "migrate" / "releases" / "synthetic"
OVERLAY_VALIDATOR_PATH = (
    REPO_ROOT
    / "infrastructure"
    / "validate-environment-overlays-at-startup"
    / "e17_wp07_validate_environment_overlays_at_startup.py"
)

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ISOLATED_TARGET_RE = re.compile(r"^uad_restore_test_[a-z0-9_]+$")
SCRATCH_NAMESPACE_RE = re.compile(r"^uad-(?:staging-fixture|scratch-[a-z0-9-]+)$")
SCRATCH_DB_RE = re.compile(r"^(?:uad_dev|uad_staging_scratch_[a-z0-9_]+|uad_restore_test_[a-z0-9_]+)$")
IMAGE_WITH_DIGEST_RE = re.compile(r"^[a-z0-9][a-z0-9._:/-]+@sha256:[0-9a-f]{64}$")

DISPOSABLE_ENVIRONMENTS = frozenset({"staging_disposable", "local_lab_synthetic"})
FORBIDDEN_ENVIRONMENTS = frozenset({"production", "prod", "live"})
FORBIDDEN_BRANCHES = frozenset({"main", "master"})
DISPOSITIONS = frozenset({"observed_pass", "expected_fail_blocked", "not_run", "not_supported"})
RECOVERY_CHOICES = frozenset(
    {"app_rollback_only", "db_roll_forward", "app_rollback_and_db_restore"}
)
THREE_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")

REQUIRED_STAGES = (
    "env_and_branch_guard",
    "config_and_artifact_preflight",
    "recovery_baseline_lock",
    "database_preflight_and_expand",
    "staged_service_rollout",
    "synthetic_smoke_and_receipt",
)
OPTIONAL_FINAL_STAGE = "contract_gate_optional"
ALL_STAGES = (*REQUIRED_STAGES, OPTIONAL_FINAL_STAGE)

REQUIRED_SMOKE_CHECKS = (
    "smoke-schema-readers",
    "smoke-api-compat",
    "smoke-envelope-lineage",
    "smoke-passive-only",
    "smoke-three-collections",
)

REQUIRED_STOP_POINTS = (
    "STOP-ENV-NOT-SCRATCH",
    "STOP-MISSING-ROLLBACK-CHOICE",
    "STOP-ARTIFACT-DIGEST-MISMATCH",
    "STOP-CONFIG-INVALID",
    "STOP-SCHEMA-MISMATCH",
    "STOP-LEDGER-DRIFT",
    "STOP-SMOKE-FAILED",
    "STOP-MISSING-HUMAN-APPROVAL",
)

REQUIRED_SELECTOR_NAMES = (
    "environment",
    "namespace",
    "git_branch",
    "overlay_path",
    "secret_refs",
    "database_target",
    "endpoint_hosts",
    "collector_cohort",
    "operational_approval",
)

REQUIRED_PINNED_INPUTS = (
    "docs/architecture/three-collections.md",
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "config/overlays/staging.json",
    "config/overlays/dev.json",
    "deploy/images/image-manifest.json",
    "deploy/api/rollout.yaml",
    "deploy/dashboard/rollout.yaml",
    "deploy/collector/manifest.yaml",
    "deploy/postgres/access_matrix.json",
    "database/migrate/releases/synthetic/readers.json",
    "services/api/versions/compat/versions_compat.py",
)


def _load_module(name: str, path: Path) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_MIGRATE = _load_module("uad_synthetic_migrate", MIGRATE_PATH)
_OVERLAY = _load_module("uad_overlay_validator", OVERLAY_VALIDATOR_PATH)


def sha256_file(path: Path) -> str:
    """Return ``sha256:<64-hex>`` digest for a file."""
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_RE.fullmatch(value))


def _is_commit_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(COMMIT_SHA_RE.fullmatch(value))


def _is_floating_image_ref(value: Any) -> bool:
    if not isinstance(value, str):
        return True
    lower = value.strip().lower()
    return ":latest" in lower or "@sha256:" not in lower


def extract_marked_block(markdown_text: str, marker: str) -> str:
    """Extract text between ``<!-- BEGIN <marker> -->`` and ``<!-- END <marker> -->``."""
    pattern = re.compile(
        rf"<!--\s*BEGIN\s+{re.escape(marker)}\s*-->(.*?)<!--\s*END\s+{re.escape(marker)}\s*-->",
        re.DOTALL,
    )
    match = pattern.search(markdown_text)
    return match.group(1).strip() if match else ""


def parse_markdown_table(block: str) -> list[list[str]]:
    """Parse pipe-delimited markdown table rows, skipping header and separator."""
    rows: list[list[str]] = []
    lines = [ln.strip() for ln in block.splitlines() if ln.strip().startswith("|")]
    for idx, line in enumerate(lines):
        if idx in (0, 1):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        rows.append(cells)
    return rows


def verify_runbook_parity(repo_root: Path = REPO_ROOT) -> list[str]:
    """Verify ``docs/runbooks/deploy.md`` exists, links resolve, and tables match repo."""
    findings: list[str] = []
    runbook_path = repo_root / RUNBOOK_REL_PATH
    if not runbook_path.is_file():
        return [f"missing_runbook:{RUNBOOK_REL_PATH}"]

    text = runbook_path.read_text(encoding="utf-8")
    for term in (
        "UAD-E19-WP10-T01",
        "UAD-E19-WP10-T01-ST01",
        "UAD-E19-WP10",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "passive_discovery_only: true",
        "compute_opt_in_default: false",
        "operational_approval_granted: false",
        "last_compatible_image",
        "last_compatible_migration",
        "migration_recovery_choice",
        "uad-staging-fixture",
        "lock_timeout = '5s'",
        "uad_migrator",
        "uad_app_reader",
        "uad_backup_reader",
        *REQUIRED_STAGES,
        *REQUIRED_SMOKE_CHECKS,
        *REQUIRED_STOP_POINTS,
    ):
        if term not in text:
            findings.append(f"runbook_missing_term:{term}")

    # Verify all relative markdown links resolve inside repo_root.
    for match in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", text):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://", "#")):
            continue
        resolved = (runbook_path.parent / target).resolve()
        if not resolved.exists():
            findings.append(f"broken_relative_link:{target}")
        elif not str(resolved).startswith(str(repo_root.resolve())):
            findings.append(f"link_escapes_repo:{target}")

    # Verify pinned-migrations table matches live migrate.load() checksums.
    mig_block = extract_marked_block(text, "pinned-migrations")
    mig_rows = parse_markdown_table(mig_block)
    if not mig_rows:
        findings.append("missing_table:pinned-migrations")
    else:
        releases, _ = _MIGRATE.load(repo_root / "database" / "migrate" / "releases" / "synthetic")
        expected_by_id = {r.id: f"sha256:{r.checksum}" for r in releases}
        seen_ids: set[str] = set()
        for row in mig_rows:
            if len(row) < 6:
                findings.append(f"malformed_migration_row:{row}")
                continue
            rid = row[0].strip("`")
            checksum_cell = row[5].strip("`")
            seen_ids.add(rid)
            if rid not in expected_by_id:
                findings.append(f"unknown_migration_row:{rid}")
            elif checksum_cell != expected_by_id[rid]:
                findings.append(f"migration_checksum_mismatch:{rid}:{checksum_cell}")
        if seen_ids != set(expected_by_id):
            findings.append(f"migration_set_mismatch:{sorted(seen_ids)}!={sorted(expected_by_id)}")

    # Verify environment-markers table covers all required selectors.
    env_block = extract_marked_block(text, "environment-markers")
    env_rows = parse_markdown_table(env_block)
    seen_selectors = {row[0].strip("`") for row in env_rows if row}
    missing_selectors = set(REQUIRED_SELECTOR_NAMES) - seen_selectors
    if missing_selectors:
        findings.append(f"missing_environment_markers:{sorted(missing_selectors)}")

    # Verify rollback-stop-points table covers all required stops.
    stop_block = extract_marked_block(text, "rollback-stop-points")
    stop_rows = parse_markdown_table(stop_block)
    seen_stops = {row[0].strip("`") for row in stop_rows if row}
    missing_stops = set(REQUIRED_STOP_POINTS) - seen_stops
    if missing_stops:
        findings.append(f"missing_stop_points:{sorted(missing_stops)}")

    return findings


def verify_pinned_inputs(
    input_digests: dict[str, Any], repo_root: Path = REPO_ROOT
) -> list[str]:
    """Verify ``input_digests`` covers required files and matches on-disk SHA-256."""
    findings: list[str] = []
    if not isinstance(input_digests, dict):
        return ["invalid_input_digests_type"]
    for rel_path in REQUIRED_PINNED_INPUTS:
        if rel_path not in input_digests:
            findings.append(f"missing_pinned_input:{rel_path}")
    for rel_path, expected in input_digests.items():
        if not _is_sha256(expected):
            findings.append(f"malformed_pinned_digest:{rel_path}:{expected!r}")
            continue
        disk_path = repo_root / rel_path
        if not disk_path.is_file():
            findings.append(f"missing_pinned_file:{rel_path}")
            continue
        actual = sha256_file(disk_path)
        if actual != expected:
            findings.append(f"pinned_digest_mismatch:{rel_path}:{actual}!={expected}")
    return findings


def _check_scratch_scope(facts: dict[str, Any]) -> tuple[str, str] | None:
    """Return ``(stop_id, reason)`` if any selector targets production or leaks PII."""
    env = str(facts.get("environment", "")).strip()
    branch = str(facts.get("branch_name", "")).strip()
    namespace = str(facts.get("namespace", "")).strip()
    overlay_rel = str(facts.get("overlay_path", "")).strip()
    db_target = str(facts.get("database_target", "")).strip()
    secret_refs = facts.get("secret_refs") or []

    if env in FORBIDDEN_ENVIRONMENTS or env not in DISPOSABLE_ENVIRONMENTS:
        return ("STOP-ENV-NOT-SCRATCH", f"environment {env!r} is not disposable/scratch")
    if branch in FORBIDDEN_BRANCHES or not branch:
        return ("STOP-ENV-NOT-SCRATCH", f"branch {branch!r} is forbidden for staged exercise")
    if not SCRATCH_NAMESPACE_RE.fullmatch(namespace):
        return ("STOP-ENV-NOT-SCRATCH", f"namespace {namespace!r} does not resolve to scratch")
    if overlay_rel == "config/overlays/production.json" or "production" in overlay_rel:
        return ("STOP-ENV-NOT-SCRATCH", f"production overlay {overlay_rel!r} is forbidden")
    if not SCRATCH_DB_RE.fullmatch(db_target):
        return ("STOP-ENV-NOT-SCRATCH", f"database_target {db_target!r} is not scratch")
    if any("secretref://production/" in str(ref) for ref in secret_refs):
        return ("STOP-ENV-NOT-SCRATCH", "production secretref:// scheme is forbidden")
    if facts.get("contains_real_pii_or_serials") is not False:
        return ("STOP-ENV-NOT-SCRATCH", "real PII or serials are prohibited")
    if facts.get("operational_approval_granted") is not False:
        return ("STOP-ENV-NOT-SCRATCH", "synthetic rollout must not grant operational approval")
    if facts.get("implicit_approval_allowed") is not False:
        return ("STOP-ENV-NOT-SCRATCH", "implicit approval is forbidden")
    return None


def _check_config_and_artifacts(
    facts: dict[str, Any], repo_root: Path
) -> tuple[str, str] | None:
    """Validate overlay JSON and candidate pinned artifact digests."""
    overlay_rel = str(facts.get("overlay_path", "")).strip()
    overlay_path = repo_root / overlay_rel
    if not overlay_rel or not overlay_path.is_file():
        return ("STOP-CONFIG-INVALID", f"overlay file missing: {overlay_rel!r}")
    overlay_result = _OVERLAY.validate_overlay_file(
        overlay_path,
        schema_path=repo_root / "config" / "environment.schema.json",
    )
    if not overlay_result.valid:
        codes = ",".join(issue.code for issue in overlay_result.issues)
        return ("STOP-CONFIG-INVALID", f"overlay validation failed: {codes}")

    source = facts.get("source") or {}
    if not _is_commit_sha(source.get("commit_sha")):
        return ("STOP-ARTIFACT-DIGEST-MISMATCH", "missing or invalid 40-hex source.commit_sha")

    if facts.get("archive_verified") is not True:
        return ("STOP-ARTIFACT-DIGEST-MISMATCH", "pre-unpack archive verification failed")

    candidates = facts.get("candidates") or {}
    for comp in ("api", "dashboard", "collector"):
        entry = candidates.get(comp) or {}
        if _is_floating_image_ref(entry.get("image_ref")):
            return (
                "STOP-ARTIFACT-DIGEST-MISMATCH",
                f"floating or unpinned image_ref for {comp}: {entry.get('image_ref')!r}",
            )
        if not _is_sha256(entry.get("digest")):
            return ("STOP-ARTIFACT-DIGEST-MISMATCH", f"missing/invalid sha256 digest for {comp}")

    if verify_pinned_inputs(facts.get("input_digests", {}), repo_root=repo_root):
        return ("STOP-ARTIFACT-DIGEST-MISMATCH", "pinned repository input digest mismatch")

    return None


def _check_recovery_baseline(facts: dict[str, Any]) -> tuple[str, str] | None:
    """Verify exact previous image, previous migration, and recovery choice are explicit."""
    anchor = facts.get("rollback_anchor") or {}
    if not anchor.get("previous_release_id"):
        return ("STOP-MISSING-ROLLBACK-CHOICE", "missing previous_release_id")
    if not IMAGE_WITH_DIGEST_RE.fullmatch(str(anchor.get("last_compatible_image", ""))):
        return ("STOP-MISSING-ROLLBACK-CHOICE", "last_compatible_image must include @sha256:<64-hex>")
    if not anchor.get("last_compatible_migration"):
        return ("STOP-MISSING-ROLLBACK-CHOICE", "missing last_compatible_migration")
    if not _is_sha256(anchor.get("last_compatible_migration_digest")):
        return ("STOP-MISSING-ROLLBACK-CHOICE", "missing/invalid last_compatible_migration_digest")
    if anchor.get("migration_recovery_choice") not in RECOVERY_CHOICES:
        return (
            "STOP-MISSING-ROLLBACK-CHOICE",
            f"invalid migration_recovery_choice: {anchor.get('migration_recovery_choice')!r}",
        )
    backup = anchor.get("backup") or {}
    if backup.get("verified") is not True or not _is_sha256(backup.get("backup_digest")):
        return ("STOP-MISSING-ROLLBACK-CHOICE", "unverified pre-promotion backup digest")
    rp = anchor.get("recovery_point") or {}
    if rp.get("verified") is not True or not rp.get("recovery_point_id") or not rp.get("lsn"):
        return ("STOP-MISSING-ROLLBACK-CHOICE", "unverified pre-promotion recovery_point")
    if not ISOLATED_TARGET_RE.fullmatch(str(anchor.get("isolated_restore_target", ""))):
        return ("STOP-MISSING-ROLLBACK-CHOICE", "isolated_restore_target must match uad_restore_test_*")
    return None


def _check_migration_and_readiness(
    facts: dict[str, Any], repo_root: Path
) -> tuple[str, str, list[dict[str, str]]] | None:
    """Run offline migration planning against synthetic releases and check readiness."""
    releases_dir = repo_root / "database" / "migrate" / "releases" / "synthetic"
    releases, _ = _MIGRATE.load(releases_dir)
    release_by_id = {r.id: r for r in releases}

    mig = facts.get("migration_preflight") or {}
    applied_ids = mig.get("applied_ids", ["0001"])
    direction = mig.get("direction", "up")
    target_id = str(mig.get("target_id", "0002"))
    active_readers = {int(r) for r in mig.get("active_readers", [1])}
    approvals = tuple(mig.get("approvals", ()))
    ledger_tampered = bool(mig.get("ledger_tampered", False))

    applied: list[tuple[str, str]] = []
    for rid in applied_ids:
        if rid not in release_by_id:
            return ("STOP-LEDGER-DRIFT", f"unknown applied release id {rid!r}", [])
        digest = "0" * 64 if ledger_tampered and rid == applied_ids[-1] else release_by_id[rid].checksum
        applied.append((rid, digest))

    recorded_digests: list[dict[str, str]] = []
    try:
        if direction == "down":
            steps = _MIGRATE.plan_rollback(releases, applied, active_readers, target_id, approvals=approvals)
        else:
            steps = _MIGRATE.plan_upgrade(releases, applied, active_readers, target=target_id, approvals=approvals)
    except _MIGRATE.DriftError as exc:
        return ("STOP-LEDGER-DRIFT", str(exc), [])
    except _MIGRATE.GateError as exc:
        msg = str(exc)
        if "approve with" in msg:
            return ("STOP-MISSING-HUMAN-APPROVAL", msg, [])
        return ("STOP-SCHEMA-MISMATCH", msg, [])

    for step in steps:
        recorded_digests.append(
            {
                "release_id": step.release.id,
                "release_name": step.release.name,
                "action": step.action,
                "phase": step.release.phase,
                "checksum": f"sha256:{step.release.checksum}",
            }
        )

    # Check expected migration digest claim if present.
    expected_target_checksum = mig.get("expected_target_checksum")
    if expected_target_checksum and target_id in release_by_id:
        actual_target_checksum = f"sha256:{release_by_id[target_id].checksum}"
        if expected_target_checksum != actual_target_checksum:
            return (
                "STOP-LEDGER-DRIFT",
                f"migration digest mismatch for {target_id}: {expected_target_checksum} != {actual_target_checksum}",
                recorded_digests,
            )

    # Check /readyz schema compatibility window.
    readiness = facts.get("readiness") or {}
    if readiness.get("readiness_status") != 200 or readiness.get("readiness_reason") != "ok":
        return (
            "STOP-SCHEMA-MISMATCH",
            f"/readyz blocked: status={readiness.get('readiness_status')} reason={readiness.get('readiness_reason')}",
            recorded_digests,
        )
    if readiness.get("candidate_traffic_before_ready", 0) != 0:
        return ("STOP-SCHEMA-MISMATCH", "unready candidate received traffic", recorded_digests)

    return None


def _check_smoke_and_invariants(facts: dict[str, Any]) -> tuple[str, str] | None:
    """Verify all five smoke checks and architectural invariants."""
    smoke = facts.get("smoke_checks") or {}
    for check_name in REQUIRED_SMOKE_CHECKS:
        if smoke.get(check_name) is not True:
            return ("STOP-SMOKE-FAILED", f"smoke check failed or missing: {check_name}")

    inv = facts.get("architectural_invariants") or {}
    if inv.get("three_collections_separated") is not True:
        return ("STOP-SMOKE-FAILED", "three_collections_separated invariant violated")
    if inv.get("unit_records_in_user_data_only") is not True:
        return ("STOP-SMOKE-FAILED", "unit_records_in_user_data_only invariant violated")
    if inv.get("source_payload_lineage_preserved") is not True:
        return ("STOP-SMOKE-FAILED", "source_payload_lineage_preserved invariant violated")
    if inv.get("unverified_fields_explicit") is not True:
        return ("STOP-SMOKE-FAILED", "unverified_fields_explicit invariant violated")
    if inv.get("passive_discovery_only") is not True:
        return ("STOP-SMOKE-FAILED", "passive_discovery_only invariant violated")
    if inv.get("compute_opt_in_default") is not False:
        return ("STOP-SMOKE-FAILED", "compute_opt_in_default must remain false")
    return None


def evaluate_staged_rollout(
    facts: dict[str, Any], repo_root: Path = REPO_ROOT
) -> dict[str, Any]:
    """Evaluate a staged rollout run deterministically and fail closed on any gate."""
    def _blocked(
        stop_id: str,
        reason: str,
        disposition: str = "expected_fail_blocked",
        recorded_migrations: list[dict[str, str]] | None = None,
    ) -> dict[str, Any]:
        return {
            "promoted": False,
            "state_mutated": False,
            "disposition": disposition,
            "stop_id": stop_id,
            "reason": reason,
            "recorded_image_digests": {
                comp: (facts.get("candidates") or {}).get(comp, {}).get("digest")
                for comp in ("api", "dashboard", "collector")
                if (facts.get("candidates") or {}).get(comp)
            },
            "recorded_migration_digests": recorded_migrations or [],
            "recovery_choice": (facts.get("rollback_anchor") or {}).get("migration_recovery_choice"),
            "last_compatible_image": (facts.get("rollback_anchor") or {}).get("last_compatible_image"),
            "last_compatible_migration": (facts.get("rollback_anchor") or {}).get("last_compatible_migration"),
        }

    scope_err = _check_scratch_scope(facts)
    if scope_err is not None:
        return _blocked(scope_err[0], scope_err[1], disposition="not_supported")

    cfg_err = _check_config_and_artifacts(facts, repo_root)
    if cfg_err is not None:
        return _blocked(cfg_err[0], cfg_err[1])

    rec_err = _check_recovery_baseline(facts)
    if rec_err is not None:
        return _blocked(rec_err[0], rec_err[1])

    mig_err = _check_migration_and_readiness(facts, repo_root)
    if mig_err is not None:
        return _blocked(mig_err[0], mig_err[1], recorded_migrations=mig_err[2])

    smoke_err = _check_smoke_and_invariants(facts)
    if smoke_err is not None:
        return _blocked(smoke_err[0], smoke_err[1])

    releases, _ = _MIGRATE.load(repo_root / "database" / "migrate" / "releases" / "synthetic")
    target_id = str((facts.get("migration_preflight") or {}).get("target_id", "0002"))
    mig_steps = [
        {
            "release_id": r.id,
            "release_name": r.name,
            "phase": r.phase,
            "checksum": f"sha256:{r.checksum}",
        }
        for r in releases
        if r.id <= target_id
    ]
    return {
        "promoted": True,
        "state_mutated": True,
        "disposition": "observed_pass",
        "stop_id": None,
        "reason": "all_staged_rollout_gates_passed_in_disposable_scratch",
        "recorded_image_digests": {
            comp: facts["candidates"][comp]["digest"]
            for comp in ("api", "dashboard", "collector")
        },
        "recorded_migration_digests": mig_steps,
        "recovery_choice": facts["rollback_anchor"]["migration_recovery_choice"],
        "last_compatible_image": facts["rollback_anchor"]["last_compatible_image"],
        "last_compatible_migration": facts["rollback_anchor"]["last_compatible_migration"],
    }


def dry_run_environment_markers(payload: dict[str, Any]) -> dict[str, Any]:
    """Dry-run fixture namespace selectors and assert every selector resolves to scratch."""
    findings: list[str] = []
    namespace = str(payload.get("fixture_namespace", "")).strip()
    if not SCRATCH_NAMESPACE_RE.fullmatch(namespace):
        findings.append(f"fixture_namespace_not_scratch:{namespace!r}")

    selectors = payload.get("selectors")
    if not isinstance(selectors, list) or not selectors:
        return {
            "valid": False,
            "fixture_namespace": namespace,
            "all_resolved_to_scratch": False,
            "production_targeted": True,
            "findings": ["missing_or_empty_selectors"],
            "checked_selectors": [],
        }

    seen: set[str] = set()
    checked: list[dict[str, Any]] = []
    for entry in selectors:
        name = str(entry.get("selector", "")).strip()
        seen.add(name)
        resolved = entry.get("resolved_value")
        target_class = entry.get("target_class")
        prod_forbidden = entry.get("forbidden_production_targets") or []

        if target_class != "scratch":
            findings.append(f"selector_not_scratch:{name}:{target_class!r}")
        if entry.get("production_targeted") is not False:
            findings.append(f"selector_targeted_production:{name}")
        if not prod_forbidden:
            findings.append(f"missing_forbidden_production_targets:{name}")

        # Validate concrete scratch values per selector type.
        if name == "environment" and resolved not in DISPOSABLE_ENVIRONMENTS:
            findings.append(f"invalid_scratch_environment:{resolved!r}")
        elif name == "namespace" and not SCRATCH_NAMESPACE_RE.fullmatch(str(resolved)):
            findings.append(f"invalid_scratch_namespace:{resolved!r}")
        elif name == "git_branch" and (not resolved or str(resolved) in FORBIDDEN_BRANCHES):
            findings.append(f"invalid_scratch_branch:{resolved!r}")
        elif name == "overlay_path" and resolved not in (
            "config/overlays/staging.json",
            "config/overlays/dev.json",
        ):
            findings.append(f"invalid_scratch_overlay:{resolved!r}")
        elif name == "secret_refs":
            if not isinstance(resolved, list) or not resolved or any(
                not str(r).startswith(("secretref://staging/", "secretref://local-test/"))
                for r in resolved
            ):
                findings.append(f"invalid_scratch_secret_refs:{resolved!r}")
        elif name == "database_target" and not SCRATCH_DB_RE.fullmatch(str(resolved)):
            findings.append(f"invalid_scratch_database_target:{resolved!r}")
        elif name == "endpoint_hosts":
            if not isinstance(resolved, list) or not resolved or any(
                ".prod." in str(h) or (
                    str(h) != "127.0.0.1" and not str(h).endswith(".staging.uad.example")
                )
                for h in resolved
            ):
                findings.append(f"invalid_scratch_endpoint_hosts:{resolved!r}")
        elif name == "collector_cohort" and "synthetic" not in str(resolved):
            findings.append(f"invalid_scratch_collector_cohort:{resolved!r}")
        elif name == "operational_approval":
            if not isinstance(resolved, dict) or (
                resolved.get("operational_approval_granted") is not False
                or resolved.get("implicit_approval_allowed") is not False
            ):
                findings.append(f"invalid_operational_approval_marker:{resolved!r}")

        checked.append(
            {
                "selector": name,
                "target_class": target_class,
                "production_targeted": False if not findings else entry.get("production_targeted"),
            }
        )

    missing = set(REQUIRED_SELECTOR_NAMES) - seen
    if missing:
        findings.append(f"missing_required_selectors:{sorted(missing)}")

    return {
        "valid": not findings,
        "fixture_namespace": namespace,
        "all_resolved_to_scratch": not findings,
        "production_targeted": False if not findings else True,
        "checked_selectors": checked,
        "findings": findings,
    }


def verify_receipt(
    receipt: dict[str, Any], repo_root: Path = REPO_ROOT
) -> dict[str, Any]:
    """Verify a clean or incompatible-migration rollout receipt fail-closed."""
    findings: list[str] = []

    if receipt.get("work_item") != "UAD-E19-WP10-T01":
        findings.append(f"unexpected_work_item:{receipt.get('work_item')!r}")
    if receipt.get("parent_work_item") != "UAD-E19-WP10":
        findings.append(f"unexpected_parent_work_item:{receipt.get('parent_work_item')!r}")
    if receipt.get("subtask_work_item") != "UAD-E19-WP10-T01-ST01":
        findings.append(f"unexpected_subtask_work_item:{receipt.get('subtask_work_item')!r}")
    if receipt.get("runbook_ref") != RUNBOOK_REL_PATH:
        findings.append(f"unexpected_runbook_ref:{receipt.get('runbook_ref')!r}")
    if receipt.get("synthetic_only") is not True:
        findings.append("synthetic_only_must_be_true")

    # Verify ordered stages.
    stages = receipt.get("stages") or []
    stage_names = [s.get("stage") for s in stages]
    expected_prefix = list(REQUIRED_STAGES)
    if stage_names[: len(expected_prefix)] != expected_prefix:
        findings.append(f"invalid_stage_order:{stage_names}")
    for idx, entry in enumerate(stages):
        if entry.get("order_index") != idx:
            findings.append(f"stage_order_index_mismatch:{entry}")

    # Evaluate core rollout gates against the verifier engine.
    evaluated = evaluate_staged_rollout(receipt, repo_root=repo_root)

    expected_outcome = receipt.get("overall_outcome")
    if expected_outcome == "clean_rollout_verified_no_operational_approval":
        if evaluated["promoted"] is not True or evaluated["disposition"] != "observed_pass":
            findings.append(f"clean_receipt_did_not_pass:{evaluated}")
    elif expected_outcome == "blocked_incompatible_migration_fail_closed":
        if (
            evaluated["promoted"] is not False
            or evaluated["state_mutated"] is not False
            or evaluated["disposition"] != "expected_fail_blocked"
            or evaluated["stop_id"] != "STOP-SCHEMA-MISMATCH"
        ):
            findings.append(f"blocked_receipt_did_not_block:{evaluated}")
    else:
        findings.append(f"unknown_overall_outcome:{expected_outcome!r}")

    # Verify receipt recorded digests match evaluated digests.
    recorded = receipt.get("recorded_digests") or {}
    if recorded.get("images") != evaluated["recorded_image_digests"]:
        findings.append("recorded_image_digests_mismatch")
    if not recorded.get("migrations"):
        findings.append("missing_recorded_migration_digests")
    else:
        releases, _ = _MIGRATE.load(repo_root / "database" / "migrate" / "releases" / "synthetic")
        by_id = {r.id: f"sha256:{r.checksum}" for r in releases}
        for item in recorded["migrations"]:
            rid = str(item.get("release_id", ""))
            if rid not in by_id or item.get("checksum") != by_id[rid]:
                findings.append(f"recorded_migration_digest_mismatch:{item}")

    # Verify checks & non_covered_cases.
    checks = receipt.get("checks") or []
    if not checks:
        findings.append("empty_checks")
    for chk in checks:
        exp = chk.get("expected_disposition")
        act = chk.get("actual_disposition")
        if exp not in DISPOSITIONS or act not in DISPOSITIONS:
            findings.append(f"invalid_disposition:{chk.get('id')}")
        elif exp != act:
            findings.append(f"disposition_mismatch:{chk.get('id')}:{exp}!={act}")
        if act == "expected_fail_blocked" and chk.get("state_mutated") is not False:
            findings.append(f"blocked_check_mutated_state:{chk.get('id')}")

    non_covered = receipt.get("non_covered_cases") or []
    non_covered_ids = {c.get("id") for c in non_covered}
    for chk in checks:
        if chk.get("actual_disposition") in ("not_run", "not_supported"):
            if chk.get("id") not in non_covered_ids:
                findings.append(f"missing_from_non_covered_cases:{chk.get('id')}")

    return {
        "valid": not findings,
        "receipt_id": receipt.get("receipt_id"),
        "overall_outcome": expected_outcome,
        "evaluated": evaluated,
        "findings": findings,
    }


def verify_all(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Run runbook parity, receipts, environment marker dry-run, and rollout cases."""
    fixtures_dir = repo_root / FIXTURES_REL_DIR
    runbook_findings = verify_runbook_parity(repo_root)

    clean = json.loads((fixtures_dir / "clean-rollout-receipt.json").read_text(encoding="utf-8"))
    blocked = json.loads(
        (fixtures_dir / "incompatible-migration-receipt.json").read_text(encoding="utf-8")
    )
    markers = json.loads(
        (fixtures_dir / "environment-markers-dry-run.json").read_text(encoding="utf-8")
    )
    cases_doc = json.loads((fixtures_dir / "rollout-cases.json").read_text(encoding="utf-8"))

    clean_res = verify_receipt(clean, repo_root=repo_root)
    blocked_res = verify_receipt(blocked, repo_root=repo_root)
    markers_res = dry_run_environment_markers(markers)

    case_results: list[dict[str, Any]] = []
    case_findings: list[str] = []
    for case in cases_doc.get("cases", []):
        res = evaluate_staged_rollout(case["input"], repo_root=repo_root)
        exp = case["expected"]
        ok = (
            res["promoted"] == exp["promoted"]
            and res["state_mutated"] == exp["state_mutated"]
            and res["disposition"] == exp["disposition"]
            and res["stop_id"] == exp["stop_id"]
        )
        if not ok:
            case_findings.append(f"case_mismatch:{case['id']}:got={res}:exp={exp}")
        case_results.append({"id": case["id"], "passed": ok, "result": res})

    all_ok = (
        not runbook_findings
        and clean_res["valid"]
        and blocked_res["valid"]
        and markers_res["valid"]
        and not case_findings
    )
    return {
        "valid": all_ok,
        "runbook_findings": runbook_findings,
        "clean_receipt": clean_res,
        "blocked_receipt": blocked_res,
        "environment_markers": markers_res,
        "cases": case_results,
        "case_findings": case_findings,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify UAD-E19-WP10 repeatable staged rollout.")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--verify-receipt", type=Path, help="Verify a rollout receipt JSON file")
    group.add_argument("--dry-run-env-markers", type=Path, help="Dry-run environment markers fixture")
    group.add_argument("--verify-all", action="store_true", help="Verify runbook, receipts, and cases")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    args = ap.parse_args(argv)

    if args.verify_receipt is not None:
        data = json.loads(args.verify_receipt.read_text(encoding="utf-8"))
        report = verify_receipt(data)
    elif args.dry_run_env_markers is not None:
        data = json.loads(args.dry_run_env_markers.read_text(encoding="utf-8"))
        report = dry_run_environment_markers(data)
    else:
        report = verify_all()

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if report["valid"] else "FAIL"
        print(f"{status}: {json.dumps(report, sort_keys=True)}")
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())
