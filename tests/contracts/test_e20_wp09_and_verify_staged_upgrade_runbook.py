"""Contract tests for the staged upgrade runbook (UAD-E20-WP09-T01, #1476).

Covers UAD-E20-WP09-T01, ST01 (#1501), and ST02 (#1502):
- Independent comparison of docs/release/upgrade.md rules against the synthetic
  receipt at tests/fixtures/release/e20-wp09/receipt.json, including unknown and
  rejected cases;
- Disposable N-1 -> expand -> partial rollout -> N ordered upgrade and
  rollback checks using database/migrate/releases/migrate.py and
  services/api/versions/compat/versions_compat.py;
- Stale client window enforcement (N-1 supported only inside the declared
  expand window; N-2 sunset and unknown versions rejected; N-1 blocked once
  contract closes the window);
- Bounded retry budget enforcement, digest preflight verification, negative
  controls, passive-discovery / three-collections invariants, and refusal to
  grant operational approval from synthetic evidence.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
RUNBOOK_PATH = ROOT / "docs" / "release" / "upgrade.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp09" / "receipt.json"
MIGRATE_PATH = ROOT / "database" / "migrate" / "releases" / "migrate.py"
SYNTHETIC_RELEASES_PATH = ROOT / "database" / "migrate" / "releases" / "synthetic"
VERSIONS_COMPAT_PATH = ROOT / "services" / "api" / "versions" / "compat" / "versions_compat.py"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK_TEXT: str = RUNBOOK_PATH.read_text(encoding="utf-8")

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
VALID_DISPOSITIONS = frozenset({"observed_pass", "expected_fail_blocked", "not_run", "not_supported"})

REQUIRED_INPUT_PATHS = (
    "schemas/observations/v1.json",
    "database/migrate/releases/synthetic/readers.json",
    "database/migrate/releases/synthetic/0001_device_labels/manifest.json",
    "database/migrate/releases/synthetic/0002_display_name_expand/manifest.json",
    "database/migrate/releases/synthetic/0003_drop_label_contract/manifest.json",
    "services/api/versions/compat/versions_compat.py",
)

REQUIRED_NEGATIVE_CONTROLS = (
    "neg-stale-client-outside-window",
    "neg-unknown-version-rejected",
    "neg-contract-during-partial-rollout",
    "neg-digest-mismatch",
    "neg-retry-budget-exhausted",
)


def _load_module(name: str, path: Path) -> Any:
    """Load a sibling repository module cleanly with sys.modules registration."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


migrate_mod = _load_module("e20_wp09_migrate", MIGRATE_PATH)
compat_mod = _load_module("e20_wp09_versions_compat", VERSIONS_COMPAT_PATH)


def sha256_of(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def evaluate_upgrade_receipt(receipt: dict[str, Any], runbook_text: str) -> dict[str, Any]:
    """Independently verify a staged-upgrade receipt against runbook policy.

    Pure function: never mutates the receipt or live state, and never grants
    operational approval.
    """
    violations: list[str] = []
    if not isinstance(receipt, dict):
        return {
            "decision": "rejected",
            "violations": ["invalid_receipt"],
            "operational_approval_granted": False,
        }

    if receipt.get("operational_approval_granted") is not False:
        violations.append("operational_approval_not_permitted")
    if receipt.get("implicit_deploy_allowed") is not False:
        violations.append("implicit_deploy_not_permitted")
    if receipt.get("evidence_mode") != "disposable_synthetic_only":
        violations.append("invalid_evidence_mode")
    if receipt.get("owner") != "RELEASE_MANAGER":
        violations.append("missing_or_invalid_owner")

    commit_sha = (receipt.get("source") or {}).get("commit_sha")
    if not commit_sha or not COMMIT_SHA_RE.fullmatch(str(commit_sha)):
        violations.append("invalid_source_commit_sha")

    # Re-verify pinned input digests against real repo files.
    input_digests = receipt.get("input_digests") or {}
    for rel_path in REQUIRED_INPUT_PATHS:
        recorded = input_digests.get(rel_path)
        if recorded is None:
            violations.append(f"missing_input_digest:{rel_path}")
            continue
        target = ROOT / rel_path
        if not target.is_file():
            violations.append(f"missing_input_file:{rel_path}")
            continue
        if not SHA256_RE.fullmatch(str(recorded)) or sha256_of(target) != recorded:
            violations.append(f"digest_mismatch:{rel_path}")

    # Re-verify release checksums against database/migrate/releases/synthetic.
    releases, _ = migrate_mod.load(SYNTHETIC_RELEASES_PATH)
    release_by_name = {r.name: f"sha256:{r.checksum}" for r in releases}
    artifact_hashes = receipt.get("artifact_hashes") or {}
    for r in releases:
        key = f"release_{r.name}"
        if artifact_hashes.get(key) != release_by_name[r.name]:
            violations.append(f"release_checksum_mismatch:{r.name}")

    # Verify version transition structure.
    vt = receipt.get("version_transition") or {}
    before = vt.get("before") or {}
    intermediate = vt.get("intermediate_expand") or {}
    after = vt.get("after") or {}
    if before.get("schema_release") != "0001_device_labels" or before.get("db_readers") != [1]:
        violations.append("invalid_before_transition")
    if intermediate.get("schema_release") != "0002_display_name_expand" or intermediate.get("db_readers") != [1, 2]:
        violations.append("invalid_intermediate_transition")
    if after.get("schema_release") != "0003_drop_label_contract" or after.get("db_readers") != [2]:
        violations.append("invalid_after_transition")

    # Verify architectural & schema readiness invariants.
    sr = receipt.get("schema_readiness") or {}
    if sr.get("three_collections") != ["user_data", "hardware_catalog", "software_catalog"]:
        violations.append("invalid_three_collections")
    if sr.get("unit_records_schema") != "user_data":
        violations.append("unit_records_outside_user_data")
    for flag in (
        "preserve_source_lineage",
        "unverified_fields_explicit",
        "passive_discovery_only",
        "compute_requires_separate_opt_in",
    ):
        if sr.get(flag) is not True:
            violations.append(f"schema_readiness_flag_false:{flag}")
    if sr.get("migrator_role") != "uad_migrator" or sr.get("app_reader_role") != "uad_app_reader":
        violations.append("invalid_role_separation")

    # Verify preflight flags.
    preflight = receipt.get("preflight") or {}
    for flag in (
        "verify_source_sha",
        "verify_input_digests",
        "verify_release_checksums",
        "verify_migration_static_rules",
        "verify_dry_run_rollback",
        "verify_compatibility_window",
    ):
        if preflight.get(flag) is not True:
            violations.append(f"preflight_incomplete:{flag}")

    # Verify bounded retry policy.
    retry = receipt.get("bounded_retry") or {}
    if (
        not isinstance(retry.get("max_attempts"), int)
        or retry["max_attempts"] < 1
        or not isinstance(retry.get("initial_delay_seconds"), int)
        or retry["initial_delay_seconds"] <= 0
        or not isinstance(retry.get("max_delay_seconds"), int)
        or retry["max_delay_seconds"] < retry["initial_delay_seconds"]
        or not isinstance(retry.get("max_total_wait_seconds"), int)
        or retry["max_total_wait_seconds"] <= 0
        or retry.get("on_exhaustion") != "abort_and_rollback_to_checkpoint"
    ):
        violations.append("invalid_bounded_retry_policy")

    # Verify rollback point.
    rbp = receipt.get("rollback_point") or {}
    if rbp.get("safe_rollback_release_id") != "0002":
        violations.append("invalid_rollback_checkpoint")
    if rbp.get("contract_release_id") != "0003":
        violations.append("invalid_contract_release_id")

    # Verify smoke checks.
    smoke_checks = receipt.get("smoke_checks") or []
    if not smoke_checks:
        violations.append("missing_smoke_checks")
    for smoke in smoke_checks:
        if smoke.get("expected_outcome") != "pass" or smoke.get("actual_outcome") != "pass":
            violations.append(f"smoke_check_failed:{smoke.get('id')}")

    # Verify checks & dispositions.
    checks = receipt.get("checks") or []
    by_id: dict[str, dict[str, Any]] = {}
    non_covered = receipt.get("non_covered_cases") or []
    if not non_covered:
        violations.append("missing_non_covered_cases")

    for check in checks:
        cid = str(check.get("id", ""))
        by_id[cid] = check
        kind = check.get("kind")
        expected_disp = check.get("expected_disposition")
        actual_disp = check.get("actual_disposition")
        if expected_disp not in VALID_DISPOSITIONS or actual_disp not in VALID_DISPOSITIONS:
            violations.append(f"unknown_disposition:{cid}")
            continue
        if check.get("state_mutated") is not False:
            violations.append(f"unexpected_state_mutation:{cid}")
        if check.get("expected_outcome") != check.get("actual_outcome"):
            violations.append(f"outcome_mismatch:{cid}")

        if kind == "positive":
            if actual_disp != "observed_pass":
                violations.append(f"positive_not_observed_pass:{cid}")
        elif kind == "negative_control":
            if actual_disp != "expected_fail_blocked" or not check.get("failure_reason"):
                violations.append(f"negative_control_failed:{cid}")
        elif kind == "out_of_scope":
            if actual_disp != "not_supported":
                violations.append(f"out_of_scope_unexpected_disposition:{cid}")
        elif kind == "deferred_infra":
            if actual_disp != "not_run":
                violations.append(f"deferred_infra_unexpected_disposition:{cid}")
        else:
            violations.append(f"unknown_check_kind:{cid}")

        if actual_disp == "not_supported" and kind != "out_of_scope":
            violations.append(f"not_supported_undocumented:{cid}")

    for required_neg in REQUIRED_NEGATIVE_CONTROLS:
        if required_neg not in by_id:
            violations.append(f"missing_negative_control:{required_neg}")

    # Independently check runbook markdown reflects the key parameters and dispositions.
    for required_token in (
        "observed_pass",
        "expected_fail_blocked",
        "not_run",
        "not_supported",
        "RELEASE_MANAGER",
        "0001_device_labels",
        "0002_display_name_expand",
        "0003_drop_label_contract",
        "uad_migrator",
        "uad_app_reader",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "max_attempts",
        "abort_and_rollback_to_checkpoint",
        "non_covered_cases",
        str(commit_sha or ""),
    ):
        if required_token and required_token not in runbook_text:
            violations.append(f"runbook_missing:{required_token}")

    decision = (
        "rejected"
        if violations
        else "disposable_synthetic_runbook_verified_no_operational_approval"
    )
    return {
        "decision": decision,
        "violations": violations,
        "operational_approval_granted": False,
    }


def evaluate_client_support(client_version: str, rollout_stage: str) -> dict[str, Any]:
    """Check whether a client version is supported in the declared rollout stage."""
    neg = compat_mod.negotiate(client_version)
    if neg["status"] == "unknown":
        return {"supported": False, "reason": "UNKNOWN_VERSION_REJECTED", "negotiation": neg}
    if neg["status"] == "sunset":
        return {"supported": False, "reason": "STALE_CLIENT_OUTSIDE_WINDOW", "negotiation": neg}

    if rollout_stage == "partial_rollout":
        if client_version in ("1.0.0", "1.1.0"):
            return {"supported": True, "reason": "WITHIN_EXPAND_WINDOW", "negotiation": neg}
    elif rollout_stage == "post_contract":
        if client_version == "1.1.0":
            return {"supported": True, "reason": "CURRENT_N_SUPPORTED", "negotiation": neg}
        if client_version == "1.0.0":
            return {"supported": False, "reason": "STALE_CLIENT_OUTSIDE_WINDOW", "negotiation": neg}
    return {"supported": False, "reason": "UNSUPPORTED_ROLLOUT_STAGE", "negotiation": neg}


def execute_bounded_retry(probe_outcomes: list[str], policy: dict[str, Any]) -> dict[str, Any]:
    """Execute bounded retries with capped exponential backoff."""
    max_attempts = int(policy["max_attempts"])
    delay = int(policy["initial_delay_seconds"])
    backoff = int(policy["backoff_factor"])
    max_delay = int(policy["max_delay_seconds"])
    max_total_wait = int(policy["max_total_wait_seconds"])

    total_wait = 0
    attempts = 0
    for outcome in probe_outcomes:
        if attempts >= max_attempts:
            return {
                "status": "aborted_and_rolled_back",
                "reason": "RETRY_BUDGET_EXHAUSTED",
                "attempts": attempts,
                "total_wait_seconds": total_wait,
            }
        attempts += 1
        if outcome == "ok":
            return {
                "status": "ok",
                "reason": None,
                "attempts": attempts,
                "total_wait_seconds": total_wait,
            }
        if attempts < max_attempts:
            step_wait = min(delay, max_delay)
            if total_wait + step_wait > max_total_wait:
                return {
                    "status": "aborted_and_rolled_back",
                    "reason": "RETRY_BUDGET_EXHAUSTED",
                    "attempts": attempts,
                    "total_wait_seconds": total_wait,
                }
            total_wait += step_wait
            delay = min(delay * backoff, max_delay)

    return {
        "status": "aborted_and_rolled_back",
        "reason": "RETRY_BUDGET_EXHAUSTED",
        "attempts": attempts,
        "total_wait_seconds": total_wait,
    }


# --- 1. Independent runbook vs receipt verification ------------------------

def test_runbook_and_receipt_independently_agree() -> None:
    result = evaluate_upgrade_receipt(copy.deepcopy(RECEIPT), RUNBOOK_TEXT)
    assert result["decision"] == RECEIPT["overall_decision"], result["violations"]
    assert result["violations"] == []
    assert result["operational_approval_granted"] is False
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_deploy_allowed"] is False


def test_receipt_input_digests_and_release_checksums_match_repo() -> None:
    for rel_path, digest in RECEIPT["input_digests"].items():
        assert SHA256_RE.fullmatch(digest)
        assert sha256_of(ROOT / rel_path) == digest, rel_path

    releases, _ = migrate_mod.load(SYNTHETIC_RELEASES_PATH)
    for rel in releases:
        assert RECEIPT["artifact_hashes"][f"release_{rel.name}"] == f"sha256:{rel.checksum}"


def test_runbook_documents_all_required_sections_and_dispositions() -> None:
    for heading in (
        "## 1. Evidence disposition states and decision rule",
        "## 2. Exact before/after versions, compatibility window, and digests",
        "## 3. Architectural & schema readiness invariants",
        "## 4. Ordered staged upgrade procedure",
        "## 5. Observed outcomes & explicit non-covered cases",
    ):
        assert heading in RUNBOOK_TEXT

    for digest in RECEIPT["input_digests"].values():
        assert digest in RUNBOOK_TEXT
    for digest in RECEIPT["artifact_hashes"].values():
        assert digest in RUNBOOK_TEXT


# --- 2. Disposable N-1 to N ordered upgrade & partial rollout --------------

def test_disposable_n_minus_1_to_n_ordered_upgrade_and_dry_run() -> None:
    releases, readers = migrate_mod.load(SYNTHETIC_RELEASES_PATH)
    r1, r2, r3 = releases
    applied_n_minus_1 = [(r1.id, r1.checksum)]

    # Step A: Expand N-1 (0001) -> 0002 while reader 1 is active.
    expand_steps = migrate_mod.plan_upgrade(releases, applied_n_minus_1, active_readers={1}, target="0002")
    assert [(s.action, s.release.id) for s in expand_steps] == [("up", "0002")]
    dry_run_sql = migrate_mod.render_dry_run(expand_steps, readers, releases)
    assert dry_run_sql.startswith("BEGIN;\n")
    assert dry_run_sql.endswith("ROLLBACK;\n")
    assert "SET LOCAL lock_timeout = '5s';" in dry_run_sql
    assert "SET LOCAL ROLE uad_migrator;" in dry_run_sql
    assert "SET LOCAL ROLE uad_app_reader;" in dry_run_sql

    # Step B: Partial rollout ({1, 2} active) blocks destructive contract 0003.
    applied_expand = [(r1.id, r1.checksum), (r2.id, r2.checksum)]
    approval_token = migrate_mod.Step(r3, "up").token
    with pytest.raises(migrate_mod.GateError, match=r"breaks deployed readers \[1\]"):
        migrate_mod.plan_upgrade(releases, applied_expand, active_readers={1, 2}, approvals=[approval_token])

    # Step C: Once all N-1 clients drain ({2} active), contract 0003 requires approval and succeeds.
    with pytest.raises(migrate_mod.GateError, match="approve with up:0003:"):
        migrate_mod.plan_upgrade(releases, applied_expand, active_readers={2})
    contract_steps = migrate_mod.plan_upgrade(
        releases, applied_expand, active_readers={2}, approvals=[approval_token]
    )
    assert [(s.action, s.release.id) for s in contract_steps] == [("up", "0003")]


def test_rollback_checkpoint_and_window_safety() -> None:
    releases, _ = migrate_mod.load(SYNTHETIC_RELEASES_PATH)
    r1, r2, r3 = releases
    applied_all = [(r1.id, r1.checksum), (r2.id, r2.checksum), (r3.id, r3.checksum)]

    # Rolling back from 0003 -> checkpoint 0002 succeeds when reader 2 is active.
    rollback_to_0002 = migrate_mod.plan_rollback(releases, applied_all, active_readers={2}, target="0002")
    assert [(s.action, s.release.id) for s in rollback_to_0002] == [("down", "0003")]

    # Rolling back past checkpoint 0002 -> 0001 while reader 2 is active is blocked.
    with pytest.raises(migrate_mod.GateError, match=r"breaks deployed readers \[2\]"):
        migrate_mod.plan_rollback(releases, applied_all[:2], active_readers={2}, target="0001")


# --- 3. Stale client window & API compatibility ----------------------------

def test_partial_rollout_supports_n_minus_1_and_n_only_within_window() -> None:
    # Within partial rollout expand window: 1.0.0 (N-1) and 1.1.0 (N) both pass.
    assert evaluate_client_support("1.0.0", "partial_rollout")["supported"] is True
    assert evaluate_client_support("1.1.0", "partial_rollout")["supported"] is True

    # Additive field in 1.1.0 is backward-compatible with 1.0.0; enum extension is rejected.
    additive = compat_mod.validate_payload(
        {"device_id": "test-dev-1", "device_name": "synthetic-host", "device_label": "lab"},
        "1.0.0",
    )
    assert additive == {"status": "ok", "ignored_additive_fields": ["device_label"]}
    enum_ext = compat_mod.validate_payload(
        {"device_id": "test-dev-1", "device_name": "synthetic-host", "status": "deleted"},
        "1.0.0",
    )
    assert enum_ext["status"] == "incompatible" and enum_ext["reason"] == "unknown_enum"

    # Sunset (0.9.0) and unknown (9.9.9) are rejected even during partial rollout.
    sunset = evaluate_client_support("0.9.0", "partial_rollout")
    assert sunset["supported"] is False and sunset["reason"] == "STALE_CLIENT_OUTSIDE_WINDOW"
    unknown = evaluate_client_support("9.9.9", "partial_rollout")
    assert unknown["supported"] is False and unknown["reason"] == "UNKNOWN_VERSION_REJECTED"

    # Post-contract: stale N-1 (1.0.0) is outside the closed window and blocked.
    stale_after = evaluate_client_support("1.0.0", "post_contract")
    assert stale_after["supported"] is False and stale_after["reason"] == "STALE_CLIENT_OUTSIDE_WINDOW"
    assert evaluate_client_support("1.1.0", "post_contract")["supported"] is True


# --- 4. Bounded retry boundary cases ---------------------------------------

def test_bounded_retry_succeeds_at_boundary_and_aborts_on_exhaustion() -> None:
    policy = RECEIPT["bounded_retry"]

    # Boundary: succeeds on the final allowed attempt (attempt 3 of 3).
    ok_res = execute_bounded_retry(["transient_error", "transient_error", "ok"], policy)
    assert ok_res == {"status": "ok", "reason": None, "attempts": 3, "total_wait_seconds": 6}

    # Exceeds max_attempts (3 failures) -> aborts and triggers rollback.
    exhausted = execute_bounded_retry(
        ["transient_error", "transient_error", "transient_error", "ok"], policy
    )
    assert exhausted["status"] == "aborted_and_rolled_back"
    assert exhausted["reason"] == "RETRY_BUDGET_EXHAUSTED"
    assert exhausted["attempts"] == 3

    # Total wait cap enforcement when initial_delay would exceed max_total_wait_seconds.
    tight_cap = {**policy, "max_attempts": 5, "initial_delay_seconds": 10, "max_total_wait_seconds": 12}
    capped = execute_bounded_retry(["transient_error", "transient_error", "transient_error"], tight_cap)
    assert capped["status"] == "aborted_and_rolled_back"
    assert capped["reason"] == "RETRY_BUDGET_EXHAUSTED"
    assert capped["total_wait_seconds"] <= 12


# --- 5. Negative controls & rejected receipt cases -------------------------

def test_negative_controls_are_all_recorded_and_blocked() -> None:
    by_id = {c["id"]: c for c in RECEIPT["checks"]}
    for neg_id in REQUIRED_NEGATIVE_CONTROLS:
        entry = by_id[neg_id]
        assert entry["kind"] == "negative_control"
        assert entry["expected_disposition"] == "expected_fail_blocked"
        assert entry["actual_disposition"] == "expected_fail_blocked"
        assert entry["state_mutated"] is False
        assert entry["failure_reason"]


def test_failed_negative_control_or_unknown_disposition_blocks_receipt() -> None:
    # Failed negative control blocks the receipt.
    bad_neg = copy.deepcopy(RECEIPT)
    bad_neg["checks"][3]["actual_disposition"] = "observed_pass"
    res = evaluate_upgrade_receipt(bad_neg, RUNBOOK_TEXT)
    assert res["decision"] == "rejected"
    assert "negative_control_failed:neg-stale-client-outside-window" in res["violations"]

    # Unknown disposition rejects the receipt.
    unknown_disp = copy.deepcopy(RECEIPT)
    unknown_disp["checks"][0]["actual_disposition"] = "mystery_state"
    res_unknown = evaluate_upgrade_receipt(unknown_disp, RUNBOOK_TEXT)
    assert res_unknown["decision"] == "rejected"
    assert "unknown_disposition:pos-n-minus-1-to-n-ordered-upgrade" in res_unknown["violations"]

    # Positive check marked not_run rejects the receipt.
    not_run_pos = copy.deepcopy(RECEIPT)
    not_run_pos["checks"][1]["actual_disposition"] = "not_run"
    res_not_run = evaluate_upgrade_receipt(not_run_pos, RUNBOOK_TEXT)
    assert res_not_run["decision"] == "rejected"
    assert "positive_not_observed_pass:pos-partial-rollout-window" in res_not_run["violations"]

    # Undocumented not_supported on a non-out_of_scope check rejects the receipt.
    undoc = copy.deepcopy(RECEIPT)
    undoc["checks"].append(
        {
            "id": "extra-hidden-skip",
            "kind": "positive",
            "expected_disposition": "not_supported",
            "actual_disposition": "not_supported",
            "expected_outcome": "skip",
            "actual_outcome": "skip",
            "state_mutated": False,
        }
    )
    res_undoc = evaluate_upgrade_receipt(undoc, RUNBOOK_TEXT)
    assert res_undoc["decision"] == "rejected"
    assert "not_supported_undocumented:extra-hidden-skip" in res_undoc["violations"]


def test_digest_mismatch_and_operational_approval_are_refused() -> None:
    tampered_digest = copy.deepcopy(RECEIPT)
    tampered_digest["input_digests"]["schemas/observations/v1.json"] = "sha256:" + "ab" * 32
    res_digest = evaluate_upgrade_receipt(tampered_digest, RUNBOOK_TEXT)
    assert res_digest["decision"] == "rejected"
    assert "digest_mismatch:schemas/observations/v1.json" in res_digest["violations"]

    approved = copy.deepcopy(RECEIPT)
    approved["operational_approval_granted"] = True
    res_approved = evaluate_upgrade_receipt(approved, RUNBOOK_TEXT)
    assert res_approved["decision"] == "rejected"
    assert "operational_approval_not_permitted" in res_approved["violations"]


# --- 6. Architectural invariants: three collections, lineage, passive ------

def test_synthetic_observation_preserves_lineage_and_unverified_fields() -> None:
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    synthetic_observation = {
        "source_id": "00000000-0000-4000-8000-000000000001",
        "source_record_id": "synthetic-upgrade-smoke-001",
        "device_id": "00000000-0000-4000-8000-000000000002",
        "observation_id": "00000000-0000-4000-8000-000000000003",
        "observed_at": "2026-12-06T21:58:00Z",
        "ingested_at": "2026-12-06T21:58:05Z",
        "collector_version": "1.1.0",
        "schema_version": "1.0.0",
        "raw_value": {"label": "synthetic-lab-node", "compute_opt_in": False},
        "normalized_value": {"display_name": "synthetic-lab-node", "compute_opt_in": False},
        "catalog_id": None,
        "match_confidence": None,
        "quality": {"state": "observed", "reasons": ["synthetic_upgrade_smoke"]},
    }
    assert set(schema["required"]) <= synthetic_observation.keys()
    assert synthetic_observation["catalog_id"] is None
    assert synthetic_observation["match_confidence"] is None
    assert synthetic_observation["raw_value"]["compute_opt_in"] is False


def test_receipt_evaluation_never_mutates_inputs() -> None:
    snapshot = copy.deepcopy(RECEIPT)
    evaluate_upgrade_receipt(snapshot, RUNBOOK_TEXT)
    assert snapshot == RECEIPT
