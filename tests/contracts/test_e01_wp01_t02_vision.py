"""Contract tests for E01 product vision acceptance evidence (UAD-E01-WP01-T02, #177).

Covers UAD-E01-WP01-T02 (#177) and UAD-E01-WP01-T02-ST01 (#206):
- Validates tests/fixtures/planning/e01/vision.json structure: separate
  input (with preconditions), expected, and observed blocks with zero
  credentials, zero live operations, and synthetic-only placeholders.
- Replays every positive, negative, and boundary journey case through the
  parent contract module (docs/planning/e01/test_e01_vision.py) and
  verifies parity between replayed decisions, expected outcomes, and
  recorded observed outcomes.
- Verifies three-collection boundary rules (unit-specific records stay in
  user_data; catalog writers never see unit keys), provenance-first
  normalization with explicit unverified fields, passive-default / separate
  compute opt-in and tenant isolation fail-closed rules, explicit non-goal
  for global device IDs, and unsupported platform / denied permission
  diagnostics.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "vision.json"
VISION_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "vision.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PARENT_CONTRACT_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_vision.py"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP01-T02.md"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
ALLOWED_DECISIONS = frozenset({"allowed", "denied"})
SUPPORTED_ALPHA_PLATFORMS = frozenset({"linux", "darwin", "windows"})
SYNTHETIC_VALUE_MARKERS = ("synthetic", "example", "placeholder", "fake", "test")

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
)

FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
    }
)


def _load_parent_contract() -> Any:
    """Load the parent E01 WP01 T01 module with sys.modules registration first."""
    module_name = "uad_e01_wp01_t01_vision"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_CONTRACT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_CONTRACT = _load_parent_contract()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _walk_items(obj: Any) -> list[tuple[str, Any]]:
    """Collect all (key, value) pairs recursively for hygiene checks."""
    items: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            items.append((str(key).lower(), value))
            items.extend(_walk_items(value))
    elif isinstance(obj, list):
        for elem in obj:
            items.extend(_walk_items(elem))
    return items


def _evaluate_governance_case(inp: dict[str, Any]) -> tuple[str, str, list[str], list[str]]:
    """Evaluate charter governance boundaries (tenant, opt-in, global ID, platform/perms)."""
    unsupported_platforms: list[str] = []
    denied_permissions: list[str] = []

    platform = inp.get("platform")
    if platform is not None and platform not in SUPPORTED_ALPHA_PLATFORMS:
        unsupported_platforms.append(platform)
    if inp.get("collector_permission") == "denied":
        denied_permissions.append("endpoint_read_permission_denied")
    if unsupported_platforms or denied_permissions:
        return "denied", "unsupported_platform_or_permission_denied", unsupported_platforms, denied_permissions

    if inp.get("operation") == "read_user_data" and not inp.get("tenant_id"):
        return "denied", "missing_tenant_context_fail_closed", [], ["tenant_context_required"]

    if inp.get("consent_compute_participation") and not inp.get("policy_readable", True):
        return "denied", "unreadable_policy_fails_closed", [], ["compute_policy_unreadable"]

    if inp.get("requested_identifier_scope") == "global_cross_tenant_device_id":
        return "denied", "non_goal_global_device_id_excluded", [], ["cross_tenant_device_identity_forbidden"]

    return "allowed", "governance_checks_passed", [], []


def test_fixture_metadata_and_separate_sections() -> None:
    """Fixture declares synthetic bounds and keeps input/expected/observed distinct."""
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "planning.e01.vision.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["issue"] == "UAD-E01-WP01-T02"
    assert fixture["subtask"] == "UAD-E01-WP01-T02-ST01"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["live_operations"] is False

    boundaries = fixture["charter_boundaries"]
    assert boundaries["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundaries["deployment_phases"] == ["Alpha", "Beta", "Production-readiness", "Production"]
    assert set(boundaries["read_only_operations"]) == PARENT_CONTRACT.READ_OPS
    assert set(boundaries["compute_operations"]) == PARENT_CONTRACT.COMPUTE_OPS
    assert set(boundaries["forbidden_catalog_unit_keys"]) == PARENT_CONTRACT.FORBIDDEN_UNIT_KEYS
    assert set(boundaries["canonical_envelope_keys"]) == PARENT_CONTRACT.ENVELOPE_KEYS
    assert "global_device_ids" in boundaries["non_goals"]

    all_sections = (
        fixture["cases"]
        + fixture["collection_boundary_cases"]
        + fixture["provenance_cases"]
        + fixture["governance_boundary_cases"]
    )
    case_ids = [case["case_id"] for case in all_sections]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in vision.json"

    for case in all_sections:
        assert case["kind"] in ALLOWED_KINDS, case["case_id"]
        assert set(("case_id", "kind", "description", "input", "expected", "observed")) <= case.keys()
        preconditions = case["input"]["preconditions"]
        assert preconditions["live_operations"] is False, case["case_id"]
        assert preconditions["synthetic_only"] is True, case["case_id"]
        assert case["observed"]["status_note"] == "synthetic_offline_replay_only_not_live_pass"


def test_fixture_covers_positive_negative_and_boundary_journeys() -> None:
    """Fixture exercises passive-only positive, compute/fleet negative, and boundary journeys."""
    cases = _load_fixture()["cases"]
    kinds = {case["kind"] for case in cases}
    assert kinds == ALLOWED_KINDS

    positive = [c for c in cases if c["kind"] == "positive"]
    assert len(positive) >= 2
    for case in positive:
        assert case["expected"]["decision"] == "allowed"
        assert case["expected"]["workload_started"] is False
        assert case["input"]["preconditions"]["consent_passive_inventory"] is True
        assert case["input"]["preconditions"]["consent_compute_participation"] is False

    compute_denied = [
        c
        for c in cases
        if c["kind"] == "negative" and c["expected"]["reason"] == "scope_excluded_compute_scheduling"
    ]
    assert len(compute_denied) >= 2
    assert any("start folding" in c["input"]["journey"].get("request_text", "") for c in compute_denied)
    assert any("run a benchmark" in c["input"]["journey"].get("request_text", "") for c in compute_denied)

    assert any(
        c["kind"] == "negative" and c["expected"]["reason"] == "scope_excluded_fleet_administration"
        for c in cases
    )
    assert any(
        c["kind"] == "boundary" and c["expected"]["reason"] == "passive_path_carries_compute_command"
        for c in cases
    )
    assert any(
        c["kind"] == "boundary"
        and c["expected"]["reason"] == "unknown_journey_kind"
        and c["expected"]["unsupported_platforms"]
        and c["expected"]["denied_permissions"]
        for c in cases
    )


def test_replay_journey_cases_through_parent_scope_gate() -> None:
    """Every journey case replays cleanly through decide_scope and matches expected & observed."""
    cases = _load_fixture()["cases"]
    for case in cases:
        case_id = case["case_id"]
        journey = case["input"]["journey"]
        expected = case["expected"]
        observed = case["observed"]

        decision, reason = PARENT_CONTRACT.decide_scope(journey)
        assert decision in ALLOWED_DECISIONS, case_id
        assert decision == expected["decision"] == observed["decision"], case_id
        assert reason == expected["reason"] == observed["reason"], case_id
        assert journey["op_log"] == observed["op_log"], case_id
        assert expected["workload_started"] is False, case_id
        assert observed["workload_started"] is False, case_id

        if decision == "allowed":
            assert all(op in PARENT_CONTRACT.READ_OPS for op in journey["op_log"]), case_id
            assert not any(op in PARENT_CONTRACT.COMPUTE_OPS for op in journey["op_log"]), case_id
        else:
            assert expected["denied_permissions"], case_id


def test_collection_boundary_and_provenance_cases() -> None:
    """Three-collection separation and provenance-first normalization match parent contract."""
    fixture = _load_fixture()

    for case in fixture["collection_boundary_cases"]:
        case_id = case["case_id"]
        record = case["input"]["record"]
        expected = case["expected"]
        observed = case["observed"]

        allowed = sorted(PARENT_CONTRACT.allowed_collection_for_record(record))
        assert allowed == expected["allowed_collections"] == observed["allowed_collections"], case_id
        catalog_blocked = allowed == ["user_data"]
        assert catalog_blocked is expected["catalog_write_blocked"] is observed["catalog_write_blocked"], case_id

    for case in fixture["provenance_cases"]:
        case_id = case["case_id"]
        obs = case["input"]["observation"]
        expected = case["expected"]
        observed = case["observed"]

        assert PARENT_CONTRACT.ENVELOPE_KEYS <= set(obs.keys()), case_id
        normalized = PARENT_CONTRACT.normalize_observation(obs)
        assert normalized["raw_value"] == obs["raw_value"] == observed["raw_value"], case_id
        assert normalized["source_record_id"] == expected["source_record_id"] == observed["source_record_id"], case_id
        assert normalized["catalog_id"] is expected["catalog_id"] is observed["catalog_id"], case_id
        assert normalized["match_confidence"] is expected["match_confidence"] is observed["match_confidence"], case_id
        assert normalized["unverified_fields"] == expected["unverified_fields"] == observed["unverified_fields"], case_id


def test_governance_and_unsupported_platform_or_permission_cases() -> None:
    """Tenant isolation, policy fail-closed, global ID non-goal, and unsupported platform/perms deny cleanly."""
    cases = _load_fixture()["governance_boundary_cases"]
    expected_reasons = {
        "missing_tenant_context_fail_closed",
        "unreadable_policy_fails_closed",
        "non_goal_global_device_id_excluded",
        "unsupported_platform_or_permission_denied",
    }
    assert {c["expected"]["reason"] for c in cases} == expected_reasons

    for case in cases:
        case_id = case["case_id"]
        decision, reason, unsupported_platforms, denied_permissions = _evaluate_governance_case(case["input"])
        expected = case["expected"]
        observed = case["observed"]

        assert decision == expected["decision"] == observed["decision"] == "denied", case_id
        assert reason == expected["reason"] == observed["reason"], case_id
        assert denied_permissions == expected["denied_permissions"] == observed["denied_permissions"], case_id
        if "unsupported_platforms" in expected:
            assert unsupported_platforms == expected["unsupported_platforms"] == observed["unsupported_platforms"], case_id
        if "live_pass" in expected:
            assert expected["live_pass"] is False and observed["live_pass"] is False, case_id


def test_fixture_commits_no_secrets_or_real_telemetry_and_aligns_with_docs() -> None:
    """Fixture commits zero secrets or real identifiers and aligns with charter & work item."""
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    fixture = json.loads(raw)
    for key, value in _walk_items(fixture):
        assert key not in FORBIDDEN_CREDENTIAL_KEYS, f"forbidden key in fixture: {key}"
        if key in {"serial_number", "unit_serial", "device_id", "device_uuid", "tenant_id"} and value is not None:
            lowered = str(value).lower()
            assert any(marker in lowered for marker in SYNTHETIC_VALUE_MARKERS), (key, value)

    vision_doc = VISION_DOC_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    work_item = WORK_ITEM_PATH.read_text(encoding="utf-8")

    assert "tests/fixtures/planning/e01/vision.json" in work_item
    for phrase in (
        "scope_excluded_compute_scheduling",
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "Global device IDs",
    ):
        assert phrase in vision_doc, phrase
    assert "PostgreSQL" in three_collections
    assert "never destroy raw evidence" in three_collections
