"""Roadmap, dependency map, and review cadence evaluator (UAD-E20-WP19-T01, #1522).

Covers UAD-E20-WP19 (#1517), UAD-E20-WP19-T01 (#1522), ST01 (#1531), and ST02 (#1532):
- Validates milestone sequencing: M0 foundation -> M1 passive first sources
  (BOINC/Folding@home) -> M2 Fleet/osquery -> M3 unified three collections
  (user_data, hardware_catalog, software_catalog) -> M4/M5/M6 independently gated
  platform/collector additions and production readiness.
- Verifies dependencies, expected evidence, version & pinned input digests,
  artifact hashes, review cadence, and owner decisions without promising workload
  execution or announcing speculative calendar dates.
- Verifies that a stalled platform does not artificially serialize independent
  research tracks while actual prerequisite dependency edges still fail closed.
- Validates receipt dispositions (observed_pass, expected_fail_blocked, not_run,
  not_supported) and explicit non_covered_cases.

Python 3.12+ standard library only. 100% offline, disposable/synthetic only.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
from pathlib import Path
import re
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
DOC_REL_PATH = "docs/release/roadmap.md"
EVALUATOR_REL_PATH = "tests/contracts/e20_wp19_and_verify_roadmap_dependency_map_and_review_cad.py"
RECEIPT_REL_PATH = "tests/fixtures/release/e20-wp19/receipt.json"
DOC_PATH = ROOT / DOC_REL_PATH
RECEIPT_PATH = ROOT / RECEIPT_REL_PATH

SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

VALID_DISPOSITIONS: tuple[str, ...] = (
    "observed_pass",
    "expected_fail_blocked",
    "not_run",
    "not_supported",
)
DISPOSABLE_ENVIRONMENTS: tuple[str, ...] = (
    "staging_disposable",
    "local_lab_synthetic",
)
THREE_SCHEMAS: tuple[str, ...] = (
    "user_data",
    "hardware_catalog",
    "software_catalog",
)
MILESTONE_ORDER: tuple[str, ...] = ("M0", "M1", "M2", "M3", "M4", "M5", "M6")
REQUIRED_DEPENDENCY_EDGES: dict[str, tuple[str, ...]] = {
    "M0": (),
    "M1": ("M0",),
    "M2": ("M0", "M1"),
    "M3": ("M1", "M2"),
    "M4": ("M3",),
    "M5": ("M3",),
    "M6": ("M3", "M4", "M5"),
}
ALLOWED_OWNERS: frozenset[str] = frozenset(
    {
        "RELEASE_MANAGER",
        "SOLUTION_ARCHITECT",
        "DATA_ARCHITECT",
        "PLATFORM_COMPATIBILITY_ENGINEER",
        "FRONTEND_ENGINEER",
        "SECURITY_ENGINEER",
        "PRIVACY_ENGINEER",
        "LICENSE_COMPLIANCE_ENGINEER",
        "BOINC_ENGINEER",
        "FOLDING_AT_HOME_ENGINEER",
        "FLEET_ENGINEER",
        "OSQUERY_ENGINEER",
        "ANDROID_ENGINEER",
        "APPLE_MDM_ENGINEER",
    }
)
ALLOWED_TRACK_STATUSES: frozenset[str] = frozenset(
    {
        "active_research",
        "ready_for_gate",
        "stalled",
        "not_run",
        "not_supported",
    }
)
REDACTION_MARKER = "[REDACTED-SYNTHETIC]"

REQUIRED_INPUT_PATHS: tuple[str, ...] = (
    "schemas/observations/v1.json",
    "tests/fixtures/observations/dual-source.json",
    "docs/architecture/three-collections.md",
    "docs/requirements/acceptance.md",
    "docs/release/phase-one.md",
    "docs/release/phase-two.md",
    "docs/release/automation.md",
    "docs/release/platform-expansion.md",
    "docs/quality/strategy.md",
    "project/platform-matrix.yaml",
)
REQUIRED_ARTIFACT_PATHS: tuple[str, ...] = (
    DOC_REL_PATH,
    EVALUATOR_REL_PATH,
)


def sha256_of_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_of_path(path: Path) -> str:
    return sha256_of_bytes(path.read_bytes())


def _is_valid_utc_iso(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return dt.tzinfo is not None


def _parse_utc_iso(value: str) -> datetime:
    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    return datetime.fromisoformat(candidate)


def _validate_lineage(lineage: Any) -> list[str]:
    violations: list[str] = []
    if not isinstance(lineage, dict):
        return ["missing_lineage"]
    if not UUID_RE.fullmatch(str(lineage.get("source_id", ""))):
        violations.append("invalid_lineage_source_id")
    if not str(lineage.get("source_record_id", "")).strip():
        violations.append("missing_lineage_source_record_id")
    if not UUID_RE.fullmatch(str(lineage.get("device_id", ""))):
        violations.append("invalid_lineage_device_id")
    if not str(lineage.get("collector_version", "")).strip():
        violations.append("missing_lineage_collector_version")
    if not str(lineage.get("schema_version", "")).strip():
        violations.append("missing_lineage_schema_version")
    obs = lineage.get("observed_at")
    ing = lineage.get("ingested_at")
    if not _is_valid_utc_iso(obs) or not _is_valid_utc_iso(ing):
        violations.append("invalid_lineage_timestamps")
    elif _parse_utc_iso(obs) > _parse_utc_iso(ing):
        violations.append("lineage_observed_after_ingested")
    if lineage.get("catalog_id") is None and lineage.get("match_confidence") is not None:
        violations.append("match_confidence_must_be_null_when_catalog_unmatched")
    unverified = lineage.get("unverified_fields")
    if not isinstance(unverified, list) or not unverified:
        violations.append("explicit_unverified_fields_required")
    raw_value = lineage.get("raw_value")
    if not isinstance(raw_value, dict) or raw_value.get("device_serial") != REDACTION_MARKER:
        violations.append("lineage_raw_value_must_redact_device_serial")
    return violations


def validate_milestone_sequence_and_dependencies(
    milestones: Any,
    dependency_map: Any,
) -> dict[str, Any]:
    """Validate milestone coverage M0..M6, sequencing, expected evidence, and owner decisions."""
    if not isinstance(milestones, list) or not isinstance(dependency_map, dict):
        return {
            "valid": False,
            "violations": ["milestones_and_dependency_map_required"],
        }

    violations: list[str] = []
    by_id: dict[str, dict[str, Any]] = {}
    seen_order: list[str] = []

    for row in milestones:
        if not isinstance(row, dict):
            violations.append("milestone_entry_must_be_object")
            continue
        mid = str(row.get("milestone_id", "")).strip()
        if mid not in MILESTONE_ORDER:
            violations.append(f"unknown_milestone_id:{mid}")
            continue
        if mid in by_id:
            violations.append(f"duplicate_milestone_id:{mid}")
            continue
        by_id[mid] = row
        seen_order.append(mid)

    if tuple(seen_order) != MILESTONE_ORDER:
        violations.append("milestone_sequence_must_match_m0_to_m6")

    for mid in MILESTONE_ORDER:
        row = by_id.get(mid)
        if row is None:
            continue

        expected_deps = set(REQUIRED_DEPENDENCY_EDGES[mid])
        raw_deps = row.get("depends_on")
        map_deps = dependency_map.get(mid)
        if not isinstance(raw_deps, list) or not isinstance(map_deps, list):
            violations.append(f"missing_dependencies:{mid}")
        else:
            if not expected_deps.issubset(set(raw_deps)):
                violations.append(f"missing_required_dependency_edge:{mid}")
            if set(raw_deps) != set(map_deps):
                violations.append(f"dependency_map_mismatch:{mid}")

        if row.get("owner") not in ALLOWED_OWNERS:
            violations.append(f"invalid_milestone_owner:{mid}")
        if not str(row.get("owner_decision", "")).strip():
            violations.append(f"missing_owner_decision:{mid}")
        if not isinstance(row.get("expected_evidence"), list) or not row["expected_evidence"]:
            violations.append(f"missing_expected_evidence:{mid}")
        if not str(row.get("parallel_work", "")).strip():
            violations.append(f"missing_parallel_work:{mid}")

        if row.get("speculative_dates_announced") is not False:
            violations.append(f"speculative_date_announced:{mid}")
        if row.get("promised_calendar_date") is not None:
            violations.append(f"promised_calendar_date_forbidden:{mid}")
        if row.get("workload_execution_promised") is not False:
            violations.append(f"workload_execution_promised:{mid}")
        if row.get("operational_approval_granted") is not False:
            violations.append(f"milestone_grants_operational_approval:{mid}")

        disp = row.get("acceptance_disposition")
        if disp not in VALID_DISPOSITIONS:
            violations.append(f"UNKNOWN_DISPOSITION_REJECTED:{mid}")
        if mid in ("M0", "M1", "M2", "M3") and disp != "observed_pass":
            violations.append(f"core_milestone_must_have_synthetic_observed_pass:{mid}")
        if mid in ("M4", "M6") and disp != "not_run":
            violations.append(f"hardware_or_prod_milestone_must_remain_not_run:{mid}")
        if mid in ("M4", "M5", "M6") and row.get("independently_gated") is not True:
            violations.append(f"post_unification_milestone_must_be_independently_gated:{mid}")

    # Verify M1 passive-first precedes M2 Fleet/osquery precedes M3 unification precedes M4/M5/M6
    if "M1" in by_id and "M2" in by_id:
        m1_seq = by_id["M1"].get("sequence_order")
        m2_seq = by_id["M2"].get("sequence_order")
        m3_seq = (by_id.get("M3") or {}).get("sequence_order")
        if not (isinstance(m1_seq, int) and isinstance(m2_seq, int) and isinstance(m3_seq, int)):
            violations.append("missing_integer_sequence_order")
        elif not (m1_seq < m2_seq < m3_seq):
            violations.append("passive_fleet_unification_sequence_violated")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
    }


def validate_review_cadence(cadence_entries: Any) -> dict[str, Any]:
    """Validate event/evidence-driven review cadence without speculative dates."""
    if not isinstance(cadence_entries, list) or len(cadence_entries) < 3:
        return {
            "valid": False,
            "violations": ["review_cadence_entries_required"],
        }

    violations: list[str] = []
    seen_ids: set[str] = set()
    for entry in cadence_entries:
        if not isinstance(entry, dict):
            violations.append("cadence_entry_must_be_object")
            continue
        cid = str(entry.get("cadence_id", "")).strip()
        if not cid or cid in seen_ids:
            violations.append(f"invalid_or_duplicate_cadence_id:{cid}")
            continue
        seen_ids.add(cid)

        if entry.get("owner") not in ALLOWED_OWNERS:
            violations.append(f"invalid_cadence_owner:{cid}")
        if not str(entry.get("trigger", "")).strip():
            violations.append(f"missing_cadence_trigger:{cid}")
        if not isinstance(entry.get("expected_evidence"), list) or not entry["expected_evidence"]:
            violations.append(f"missing_cadence_expected_evidence:{cid}")
        if not str(entry.get("decision_rule", "")).strip():
            violations.append(f"missing_cadence_decision_rule:{cid}")
        if entry.get("speculative_dates_announced") is not False:
            violations.append(f"cadence_announces_speculative_date:{cid}")
        if entry.get("workload_execution_promised") is not False:
            violations.append(f"cadence_promises_workload_execution:{cid}")
        if entry.get("grants_operational_approval") is not False:
            violations.append(f"cadence_grants_operational_approval:{cid}")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
    }


def evaluate_parallel_research_non_serialization(
    tracks: Any,
    *,
    stalled_track_id: str | None = None,
) -> dict[str, Any]:
    """Verify that a stalled platform track does not serialize independent research."""
    if not isinstance(tracks, list) or not tracks:
        return {
            "valid": False,
            "decision": "block_missing_research_tracks",
            "disposition_class": "expected_fail_blocked",
            "artificially_serialized": True,
            "independent_tracks_unblocked": [],
            "stalled_tracks": [],
            "operational_approval_granted": False,
            "violations": ["missing_research_tracks"],
        }

    violations: list[str] = []
    stalled_tracks: list[str] = []
    unblocked_tracks: list[str] = []

    for track in tracks:
        if not isinstance(track, dict):
            violations.append("track_must_be_object")
            continue
        tid = str(track.get("track_id", "")).strip()
        status = track.get("status")
        if not tid:
            violations.append("missing_track_id")
            continue
        if status not in ALLOWED_TRACK_STATUSES:
            violations.append(f"unknown_track_status:{tid}:{status}")
            continue
        if track.get("owner") not in ALLOWED_OWNERS:
            violations.append(f"invalid_track_owner:{tid}")
        if track.get("operational_approval_granted") is not False:
            violations.append(f"track_grants_operational_approval:{tid}")

        is_stalled = status in ("stalled", "not_run", "not_supported") or tid == stalled_track_id
        if is_stalled:
            stalled_tracks.append(tid)
            if track.get("blocks_unrelated_tracks") is True:
                violations.append(f"stalled_track_artificially_blocks_peers:{tid}")
        else:
            if track.get("artificially_serialized") is True or track.get("blocked_by_unrelated_stalled_platform") is True:
                violations.append(f"independent_track_artificially_serialized:{tid}")
            elif track.get("independent_of_stalled_peers") is not True:
                violations.append(f"missing_non_serialization_guarantee:{tid}")
            else:
                unblocked_tracks.append(tid)

    if not stalled_tracks:
        violations.append("no_stalled_platform_track_present_for_non_serialization_check")
    if not unblocked_tracks:
        violations.append("no_independent_research_track_unblocked")

    artificially_serialized = len(violations) > 0
    return {
        "valid": len(violations) == 0,
        "decision": (
            "parallel_research_unblocked_despite_stalled_platform"
            if len(violations) == 0
            else "block_artificial_serialization_of_independent_research"
        ),
        "disposition_class": "observed_pass" if len(violations) == 0 else "expected_fail_blocked",
        "artificially_serialized": artificially_serialized,
        "independent_tracks_unblocked": unblocked_tracks,
        "stalled_tracks": stalled_tracks,
        "operational_approval_granted": False,
        "violations": violations,
    }


def evaluate_roadmap_gate(scenario: dict[str, Any]) -> dict[str, Any]:
    """Fail-closed evaluator for roadmap dependency, cadence, and boundary scenarios."""
    if not isinstance(scenario, dict):
        return {
            "decision": "block_invalid_scenario",
            "disposition_class": "expected_fail_blocked",
            "operational_approval_granted": False,
            "violations": ["scenario_must_be_object"],
        }

    env = scenario.get("environment")
    if env not in DISPOSABLE_ENVIRONMENTS or scenario.get("targets_live_user_or_device") is True:
        return {
            "decision": "block_unauthorized_approval_or_live_target",
            "disposition_class": "expected_fail_blocked",
            "operational_approval_granted": False,
            "violations": ["live_or_non_disposable_environment_forbidden"],
        }

    if scenario.get("operational_approval_granted") is True or scenario.get("implicit_approval_allowed") is True:
        return {
            "decision": "block_unauthorized_approval_or_live_target",
            "disposition_class": "expected_fail_blocked",
            "operational_approval_granted": False,
            "violations": ["operational_approval_must_not_be_granted"],
        }

    if (
        scenario.get("speculative_dates_announced") is True
        or scenario.get("workload_execution_promised") is True
    ):
        return {
            "decision": "block_speculative_date_or_workload_promise",
            "disposition_class": "expected_fail_blocked",
            "operational_approval_granted": False,
            "violations": ["speculative_dates_or_workload_promises_forbidden"],
        }

    if (
        scenario.get("artificially_serialized") is True
        or scenario.get("blocked_by_unrelated_stalled_platform") is True
    ):
        return {
            "decision": "block_artificial_serialization",
            "disposition_class": "expected_fail_blocked",
            "operational_approval_granted": False,
            "violations": ["stalled_platform_must_not_serialize_independent_research"],
        }

    if (
        scenario.get("prerequisite_milestones_accepted") is False
        or scenario.get("passive_before_fleet_respected") is False
        or scenario.get("fleet_before_unification_respected") is False
    ):
        return {
            "decision": "block_missing_prerequisite_dependency",
            "disposition_class": "expected_fail_blocked",
            "operational_approval_granted": False,
            "violations": ["required_prerequisite_milestone_skipped"],
        }

    if (
        scenario.get("target_collection") != "user_data"
        or scenario.get("compute_opt_in") is not False
        or scenario.get("passive_discovery_only") is not True
        or scenario.get("lineage_preserved") is not True
        or scenario.get("unverified_fields_explicit") is not True
    ):
        return {
            "decision": "block_architectural_boundary_violation",
            "disposition_class": "expected_fail_blocked",
            "operational_approval_granted": False,
            "violations": ["three_collections_or_passive_boundary_violated"],
        }

    claimed_disp = scenario.get("claimed_disposition")
    milestone_id = scenario.get("milestone_id")
    owner = scenario.get("owner")
    if (
        claimed_disp not in VALID_DISPOSITIONS
        or milestone_id not in MILESTONE_ORDER
        or owner not in ALLOWED_OWNERS
    ):
        return {
            "decision": "block_unknown_or_unrecognized_claim",
            "disposition_class": "expected_fail_blocked",
            "operational_approval_granted": False,
            "violations": ["unknown_milestone_owner_or_disposition"],
        }

    if claimed_disp in ("not_run", "not_supported"):
        return {
            "decision": f"defer_or_reject_{claimed_disp}",
            "disposition_class": claimed_disp,
            "operational_approval_granted": False,
            "violations": [],
        }

    return {
        "decision": "accept_synthetic_roadmap_sequence_no_op_approval",
        "disposition_class": "observed_pass",
        "operational_approval_granted": False,
        "violations": [],
    }


def validate_roadmap_receipt(
    receipt: dict[str, Any],
    *,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Verify receipt integrity, pinned digests, milestones, dependency map, cadence, and controls."""
    if not isinstance(receipt, dict):
        return {
            "valid": False,
            "violations": ["receipt_must_be_object"],
            "operational_approval_granted": False,
        }

    violations: list[str] = []

    if receipt.get("work_item") != "UAD-E20-WP19-T01":
        violations.append("invalid_work_item")
    if receipt.get("parent") != "UAD-E20-WP19":
        violations.append("invalid_parent")
    if receipt.get("owner") != "RELEASE_MANAGER":
        violations.append("invalid_owner")
    if not str(receipt.get("version", "")).strip():
        violations.append("missing_version")
    if receipt.get("environment") not in DISPOSABLE_ENVIRONMENTS:
        violations.append("non_disposable_environment")
    if receipt.get("operational_approval_granted") is not False:
        violations.append("operational_approval_must_be_false")
    if receipt.get("implicit_approval_allowed") is not False:
        violations.append("implicit_approval_must_be_false")
    if receipt.get("speculative_dates_announced") is not False:
        violations.append("speculative_dates_announced_must_be_false")
    if receipt.get("workload_execution_promised") is not False:
        violations.append("workload_execution_promised_must_be_false")
    if receipt.get("passive_discovery_only") is not True:
        violations.append("passive_discovery_only_must_be_true")
    if receipt.get("compute_opt_in_required") is not True:
        violations.append("compute_opt_in_required_must_be_true")
    if receipt.get("overall_decision") != "synthetic_roadmap_verified_no_operational_approval":
        violations.append("unexpected_overall_decision")

    commit_sha = str((receipt.get("source") or {}).get("commit_sha", ""))
    if not COMMIT_SHA_RE.fullmatch(commit_sha):
        violations.append("invalid_source_commit_sha")

    input_digests = receipt.get("input_digests") or {}
    for rel_path in REQUIRED_INPUT_PATHS:
        recorded = input_digests.get(rel_path)
        if not recorded:
            violations.append(f"missing_input_digest:{rel_path}")
            continue
        target = root / rel_path
        if not target.is_file():
            violations.append(f"missing_input_file:{rel_path}")
            continue
        if not SHA256_RE.fullmatch(str(recorded)) or sha256_of_path(target) != recorded:
            violations.append(f"input_digest_mismatch:{rel_path}")

    artifact_hashes = receipt.get("artifact_hashes") or {}
    for rel_path in REQUIRED_ARTIFACT_PATHS:
        recorded = artifact_hashes.get(rel_path)
        if not recorded:
            violations.append(f"missing_artifact_hash:{rel_path}")
            continue
        target = root / rel_path
        if not target.is_file():
            violations.append(f"missing_artifact_file:{rel_path}")
            continue
        if not SHA256_RE.fullmatch(str(recorded)) or sha256_of_path(target) != recorded:
            violations.append(f"artifact_hash_mismatch:{rel_path}")

    boundary = receipt.get("collections_boundary") or {}
    if tuple(boundary.get("separated_schemas") or ()) != THREE_SCHEMAS:
        violations.append("invalid_separated_schemas")
    if boundary.get("unit_records_confined_to") != "user_data":
        violations.append("unit_records_must_stay_in_user_data")
    if boundary.get("preserve_source_payload_lineage") is not True:
        violations.append("source_payload_lineage_must_be_preserved")
    if boundary.get("explicit_unverified_fields") is not True:
        violations.append("explicit_unverified_fields_required")
    if boundary.get("passive_discovery_only") is not True:
        violations.append("boundary_passive_discovery_only_required")
    if boundary.get("compute_opt_in_default") is not False:
        violations.append("compute_opt_in_default_must_be_false")

    violations.extend(_validate_lineage(receipt.get("lineage")))

    milestone_res = validate_milestone_sequence_and_dependencies(
        receipt.get("milestones"),
        receipt.get("dependency_map"),
    )
    if not milestone_res["valid"]:
        violations.extend(f"milestones:{v}" for v in milestone_res["violations"])

    cadence_res = validate_review_cadence(receipt.get("review_cadence"))
    if not cadence_res["valid"]:
        violations.extend(f"review_cadence:{v}" for v in cadence_res["violations"])

    tracks_res = evaluate_parallel_research_non_serialization(
        receipt.get("parallel_research_tracks"),
    )
    if not tracks_res["valid"]:
        violations.extend(f"parallel_research:{v}" for v in tracks_res["violations"])

    checks = receipt.get("checks")
    non_covered = receipt.get("non_covered_cases") or {}
    if not isinstance(checks, list) or not checks:
        violations.append("missing_checks")
    else:
        has_negative_control = False
        has_non_serialization = False
        has_not_run = False
        has_not_supported = False

        for check in checks:
            cid = str(check.get("id", ""))
            kind = check.get("kind")
            exp_disp = check.get("expected_disposition")
            act_disp = check.get("actual_disposition")
            if exp_disp not in VALID_DISPOSITIONS or act_disp not in VALID_DISPOSITIONS:
                violations.append(f"UNKNOWN_DISPOSITION_REJECTED:{cid}")
                continue
            if exp_disp != act_disp:
                violations.append(f"disposition_mismatch:{cid}:{exp_disp}!={act_disp}")
            if check.get("operational_approval_granted") is not False:
                violations.append(f"check_grants_operational_approval:{cid}")

            if kind == "negative_control":
                has_negative_control = True
                if act_disp != "expected_fail_blocked":
                    violations.append(f"failed_negative_control_blocks_receipt:{cid}")

            if kind == "non_serialization":
                has_non_serialization = True
                ns_res = evaluate_parallel_research_non_serialization(
                    receipt.get("parallel_research_tracks"),
                    stalled_track_id=check.get("stalled_track_id"),
                )
                if ns_res["decision"] != check.get("observed_decision"):
                    violations.append(f"non_serialization_observed_decision_mismatch:{cid}")
                if ns_res["decision"] != check.get("expected_decision"):
                    violations.append(f"non_serialization_expected_decision_mismatch:{cid}")
                if ns_res["disposition_class"] != act_disp:
                    violations.append(f"non_serialization_disposition_mismatch:{cid}")
            elif kind in ("positive", "negative_control"):
                scenario = check.get("input_scenario")
                if not isinstance(scenario, dict):
                    violations.append(f"missing_input_scenario:{cid}")
                    continue
                evaluated = evaluate_roadmap_gate(scenario)
                if evaluated["decision"] != check.get("observed_decision"):
                    violations.append(f"observed_decision_mismatch:{cid}")
                if evaluated["decision"] != check.get("expected_decision"):
                    violations.append(f"expected_decision_mismatch:{cid}")
                if evaluated["disposition_class"] != act_disp:
                    violations.append(f"evaluated_disposition_mismatch:{cid}")
            elif kind in ("deferred", "out_of_scope"):
                if act_disp == "not_run":
                    has_not_run = True
                elif act_disp == "not_supported":
                    has_not_supported = True
                else:
                    violations.append(f"invalid_non_covered_disposition:{cid}")
                nc_entry = non_covered.get(cid)
                if not isinstance(nc_entry, dict):
                    violations.append(f"undocumented_non_covered_case:{cid}")
                else:
                    if nc_entry.get("disposition") != act_disp:
                        violations.append(f"non_covered_disposition_mismatch:{cid}")
                    if nc_entry.get("owner") not in ALLOWED_OWNERS:
                        violations.append(f"invalid_non_covered_owner:{cid}")
                    if not str(nc_entry.get("reason", "")).strip():
                        violations.append(f"missing_non_covered_reason:{cid}")
            else:
                violations.append(f"unknown_check_kind:{cid}:{kind}")

        if not has_negative_control:
            violations.append("missing_negative_control")
        if not has_non_serialization:
            violations.append("missing_non_serialization_check")
        if not has_not_run:
            violations.append("missing_not_run_non_covered_case")
        if not has_not_supported:
            violations.append("missing_not_supported_non_covered_case")

    return {
        "valid": len(violations) == 0,
        "violations": violations,
        "operational_approval_granted": False,
    }
