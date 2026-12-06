"""Version compatibility matrix and release receipt evaluator (UAD-E20-WP08-T01, #1475).

Evaluates release, API, collector, fixture, and schema version tracks
independently against a published compatibility matrix and retirement windows,
refusing breaking, unknown, retired, and unsupported pairings fail-closed.

Python 3.12+ standard library only. 100% offline, synthetic evidence only;
never grants operational approval or mutates live release state.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
from pathlib import Path
import re
from typing import Any

TRACKS = ("release", "api", "collector", "fixture", "schema")
CORE_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
RELEASE_SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
UNKNOWN_TOKENS = frozenset({"", "unknown", "?", "none", "null"})
VALID_DISPOSITIONS = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)
VALID_COLLECTIONS = frozenset({"user_data", "hardware_catalog", "software_catalog"})
EXPECTED_UPGRADE_SEQUENCE = ["schema", "api", "collector", "fixture", "release", "schema"]


def sha256_of(path: Path) -> str:
    """Return 'sha256:<hex>' digest of a file."""
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def parse_semver(value: Any, *, allow_prerelease: bool = False) -> tuple[int, int, int] | None:
    """Parse strict MAJOR.MINOR.PATCH (optionally prerelease+build for release track).

    Returns None for unknown/empty/malformed values instead of guessing.
    """
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    if cleaned.lower() in UNKNOWN_TOKENS:
        return None
    pattern = RELEASE_SEMVER_RE if allow_prerelease else CORE_SEMVER_RE
    match = pattern.fullmatch(cleaned)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def _parse_iso(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def _in_retirement_window(entry: dict[str, Any], at: str) -> str | None:
    """Half-open [introduced_at, retired_at) window check. Returns None if valid."""
    current = _parse_iso(at)
    introduced = entry.get("introduced_at")
    if introduced and current < _parse_iso(introduced):
        return "before_introduced_window"
    retired = entry.get("retired_at")
    if retired and current >= _parse_iso(retired):
        return "retired_version"
    return None


def _track_entry(version_tracks: dict[str, Any], track: str, version: str) -> dict[str, Any] | None:
    track_spec = version_tracks.get(track) or {}
    for entry in track_spec.get("supported_versions") or []:
        if entry.get("version") == version:
            return entry
    return None


def _check_single_track(
    version_tracks: dict[str, Any],
    track: str,
    version: Any,
    at: str,
) -> tuple[str, str | None, dict[str, Any] | None]:
    """Check one track's version against registry and retirement window.

    Returns (status, reason, entry).
    status is one of: 'ok', 'unknown', 'retired', 'not_yet_active'.
    """
    allow_pre = track == "release"
    if parse_semver(version, allow_prerelease=allow_pre) is None:
        return "unknown", f"unknown_version:{track}@{version!r}", None
    entry = _track_entry(version_tracks, track, str(version).strip())
    if entry is None:
        return "unknown", f"unknown_version:{track}@{version}", None
    window_err = _in_retirement_window(entry, at)
    if window_err == "retired_version" or entry.get("status") == "sunset":
        return "retired", f"retired_version:{track}@{version}", entry
    if window_err == "before_introduced_window":
        return "not_yet_active", f"before_introduced_window:{track}@{version}", entry
    return "ok", None, entry


def _evaluate_same_track_delta(
    version_tracks: dict[str, Any],
    matrix: dict[str, Any],
    track: str,
    source_ver: str,
    target_ver: str,
    record: dict[str, Any],
    at: str,
) -> tuple[str, str | None]:
    """Evaluate reader/writer compatibility between source_ver and target_ver on one track."""
    status, reason, src_entry = _check_single_track(version_tracks, track, source_ver, at)
    if status != "ok":
        return f"refuse_{status}", reason
    t_status, t_reason, tgt_entry = _check_single_track(version_tracks, track, target_ver, at)
    if t_status != "ok":
        return f"refuse_{t_status}", t_reason

    src_tup = parse_semver(source_ver, allow_prerelease=(track == "release"))
    tgt_tup = parse_semver(target_ver, allow_prerelease=(track == "release"))
    assert src_tup is not None and tgt_tup is not None

    if src_tup[0] != tgt_tup[0]:
        converters = (matrix.get("major_converters") or {}).get(track) or []
        has_conv = any(
            c.get("from_major") == src_tup[0] and c.get("to_major") == tgt_tup[0]
            for c in converters
        )
        if not has_conv:
            return "refuse_breaking", "incompatible_major_version"

    if track == "api" and record.get("api_change") == "enum_extension":
        field = record.get("api_enum_field")
        val = record.get("api_enum_value")
        allowed = (src_entry or {}).get("allowed_enums", {}).get(field, [])
        if val not in allowed:
            return "refuse_breaking", "breaking_enum_extension"

    if tgt_tup == src_tup:
        return "exact_match", None
    return "compatible_additive", None


def evaluate_compatibility(
    receipt_or_matrix: dict[str, Any],
    record: dict[str, Any],
    *,
    at: str | None = None,
) -> dict[str, Any]:
    """Evaluate a multi-track version record against the compatibility matrix.

    Pure and fail-closed: unknown, malformed, retired, breaking, or unsupported
    pairings are refused and never grant operational approval.
    """
    version_tracks = receipt_or_matrix.get("version_tracks") or {}
    matrix = receipt_or_matrix.get("compatibility_matrix") or {}
    eval_at = at or receipt_or_matrix.get("evaluated_at") or "2026-06-15T00:00:00+00:00"

    reasons: list[str] = []
    track_outcomes: dict[str, str] = {}
    classification_priority: list[str] = []

    # Check explicit collection separation if collections are specified.
    if "collections" in record:
        cols = set(record["collections"] or [])
        if not cols or not cols.issubset(VALID_COLLECTIONS):
            return {
                "compatible": False,
                "classification": "refuse_unsupported_pairing",
                "disposition": "expected_fail_blocked",
                "reasons": ["invalid_collection_scope"],
                "track_outcomes": {},
                "operational_approval_granted": False,
            }
        if record.get("unit_record_target") and record["unit_record_target"] != "user_data":
            return {
                "compatible": False,
                "classification": "refuse_unsupported_pairing",
                "disposition": "expected_fail_blocked",
                "reasons": ["unit_records_must_remain_in_user_data"],
                "track_outcomes": {},
                "operational_approval_granted": False,
            }

    # Check every track present in the record independently.
    for track in TRACKS:
        if track not in record:
            continue
        ver = record[track]
        target_key = f"{track}_target"
        if target_key in record:
            cls, reason = _evaluate_same_track_delta(
                version_tracks, matrix, track, str(ver), str(record[target_key]), record, eval_at
            )
            track_outcomes[track] = cls
            classification_priority.append(cls)
            if reason:
                reasons.append(reason)
        else:
            status, reason, _entry = _check_single_track(version_tracks, track, ver, eval_at)
            if status == "ok":
                track_outcomes[track] = "exact_match"
                classification_priority.append("exact_match")
            elif status == "retired":
                track_outcomes[track] = "refuse_retired"
                classification_priority.append("refuse_retired")
                if reason:
                    reasons.append(reason)
            elif status == "not_yet_active":
                track_outcomes[track] = "refuse_unsupported_pairing"
                classification_priority.append("refuse_unsupported_pairing")
                if reason:
                    reasons.append(reason)
            else:
                track_outcomes[track] = "refuse_unknown"
                classification_priority.append("refuse_unknown")
                if reason:
                    reasons.append(reason)

    # Check cross-track pairings only when the involved tracks passed individual parsing.
    pairings = matrix.get("pairings") or {}
    pairing_checks = (
        ("release_to_api", "release", "api"),
        ("api_to_schema", "api", "schema"),
        ("collector_to_schema", "collector", "schema"),
        ("fixture_to_schema", "fixture", "schema"),
    )
    for pairing_name, lhs_track, rhs_track in pairing_checks:
        if lhs_track in record and rhs_track in record:
            if track_outcomes.get(lhs_track, "").startswith("refuse_") or track_outcomes.get(
                rhs_track, ""
            ).startswith("refuse_"):
                continue
            lhs_ver = str(record[lhs_track])
            rhs_ver = str(record[rhs_track])
            allowed_rhs = (pairings.get(pairing_name) or {}).get(lhs_ver)
            if allowed_rhs is None or rhs_ver not in allowed_rhs:
                classification_priority.append("refuse_unsupported_pairing")
                reasons.append(f"unsupported_pairing:{pairing_name}")

    # Determine overall classification (strictest refusal wins).
    refusal_order = (
        "refuse_unknown",
        "refuse_retired",
        "refuse_breaking",
        "refuse_unsupported_pairing",
    )
    overall = "exact_match"
    for refusal in refusal_order:
        if refusal in classification_priority:
            overall = refusal
            break
    else:
        if "compatible_additive" in classification_priority:
            overall = "compatible_additive"

    compatible = overall in ("exact_match", "compatible_additive")
    return {
        "compatible": compatible,
        "classification": overall,
        "disposition": "observed_pass" if compatible else "expected_fail_blocked",
        "reasons": reasons,
        "track_outcomes": track_outcomes,
        "operational_approval_granted": False,
    }


def evaluate_matrix_batch(
    receipt_or_matrix: dict[str, Any],
    records: list[dict[str, Any]],
    *,
    at: str | None = None,
) -> list[dict[str, Any]]:
    """Evaluate a list of version records against the compatibility matrix."""
    return [evaluate_compatibility(receipt_or_matrix, rec, at=at) for rec in records]


def verify_release_receipt(receipt: dict[str, Any], *, root: Path) -> dict[str, Any]:
    """Verify the entire WP08 versioning receipt against repo files and controls."""
    violations: list[str] = []
    if not isinstance(receipt, dict):
        return {"valid": False, "violations": ["invalid_receipt"]}

    if receipt.get("operational_approval_granted") is not False:
        violations.append("operational_approval_must_be_false")
    if receipt.get("implicit_deploy_allowed") is not False:
        violations.append("implicit_deploy_must_be_false")
    if receipt.get("passive_discovery_only") is not True:
        violations.append("passive_discovery_only_required")
    if receipt.get("compute_opt_in_required") is not True:
        violations.append("compute_opt_in_required")
    if not receipt.get("owner"):
        violations.append("missing_owner")

    commit_sha = (receipt.get("source") or {}).get("commit_sha")
    if not commit_sha or not COMMIT_SHA_RE.fullmatch(str(commit_sha)):
        violations.append("invalid_source_commit_sha")

    # Verify all pinned input digests against real repo files.
    input_digests = receipt.get("input_digests") or {}
    if not input_digests:
        violations.append("missing_input_digests")
    for rel_path, expected_digest in input_digests.items():
        if not SHA256_RE.fullmatch(str(expected_digest)):
            violations.append(f"invalid_digest_format:{rel_path}")
            continue
        target = root / rel_path
        if not target.is_file():
            violations.append(f"missing_input_file:{rel_path}")
            continue
        if sha256_of(target) != expected_digest:
            violations.append(f"digest_mismatch:{rel_path}")

    # Verify three-collections separation metadata.
    cb = receipt.get("collections_boundary") or {}
    if set(cb.get("separated_schemas") or []) != VALID_COLLECTIONS:
        violations.append("invalid_collections_boundary")
    if cb.get("unit_records_confined_to") != "user_data":
        violations.append("unit_records_not_confined_to_user_data")

    # Verify all 5 independent tracks declare supported_versions, changes, retirement windows.
    tracks = receipt.get("version_tracks") or {}
    for track in TRACKS:
        spec = tracks.get(track)
        if not isinstance(spec, dict):
            violations.append(f"missing_track:{track}")
            continue
        versions = spec.get("supported_versions") or []
        if not versions:
            violations.append(f"empty_supported_versions:{track}")
        for entry in versions:
            if not entry.get("public_contract_changes"):
                violations.append(f"missing_contract_changes:{track}@{entry.get('version')}")
            if "introduced_at" not in entry or "retired_at" not in entry:
                violations.append(f"missing_retirement_window:{track}@{entry.get('version')}")

    # Verify upgrade order covers the expected expand -> api -> collector -> fixture -> release -> contract sequence.
    upgrade_order = receipt.get("upgrade_order") or []
    observed_sequence = [step.get("track") for step in upgrade_order]
    if observed_sequence != EXPECTED_UPGRADE_SEQUENCE:
        violations.append("invalid_upgrade_order")
    for idx, step in enumerate(upgrade_order, 1):
        if step.get("step") != idx or not step.get("rollback_rule"):
            violations.append(f"invalid_upgrade_step:{idx}")

    # Verify controls and re-execute matrix controls.
    non_covered = "\n".join(receipt.get("non_covered_cases") or [])
    if not non_covered.strip():
        violations.append("missing_non_covered_cases")

    controls = receipt.get("controls") or []
    if not controls:
        violations.append("missing_controls")
    for ctrl in controls:
        cid = str(ctrl.get("id", ""))
        kind = ctrl.get("kind")
        exp = ctrl.get("expected_disposition")
        act = ctrl.get("actual_disposition")
        if exp not in VALID_DISPOSITIONS or act not in VALID_DISPOSITIONS:
            violations.append(f"invalid_disposition:{cid}")
            continue
        if act != exp:
            violations.append(f"disposition_mismatch:{cid}")
        if kind == "positive" and act != "observed_pass":
            violations.append(f"positive_control_not_passed:{cid}")
        if kind == "negative_control" and act != "expected_fail_blocked":
            violations.append(f"negative_control_not_blocked:{cid}")
        if act in ("not_supported", "not_run") and cid not in non_covered:
            violations.append(f"undocumented_non_covered_control:{cid}")

        if "input" in ctrl:
            result = evaluate_compatibility(receipt, ctrl["input"])
            if result["disposition"] != act:
                violations.append(f"matrix_disposition_mismatch:{cid}")
            if "expected_classification" in ctrl and result["classification"] != ctrl["expected_classification"]:
                violations.append(f"matrix_classification_mismatch:{cid}")
            if "failure_reason" in ctrl:
                expected_reason = ctrl["failure_reason"]
                if not any(
                    r == expected_reason or r.startswith(f"{expected_reason}:")
                    for r in result["reasons"]
                ):
                    violations.append(f"matrix_reason_mismatch:{cid}")

    return {
        "valid": not violations,
        "violations": violations,
        "operational_approval_granted": False,
    }


def evaluate_operational_approval(receipt: dict[str, Any], *, root: Path) -> dict[str, Any]:
    """Fail-closed operational approval gate: synthetic receipts never grant approval."""
    base = verify_release_receipt(receipt, root=root)
    reasons = list(base["violations"])
    if receipt.get("evidence_kind") == "synthetic_disposable_only":
        reasons.append("synthetic_evidence_only")
    for ctrl in receipt.get("controls") or []:
        if ctrl.get("actual_disposition") in ("not_run", "not_supported"):
            reasons.append(f"incomplete_for_ops:{ctrl.get('id')}")
    if receipt.get("non_covered_cases"):
        reasons.append("non_covered_cases_present")
    return {
        "approved": False,
        "reasons": reasons,
    }
