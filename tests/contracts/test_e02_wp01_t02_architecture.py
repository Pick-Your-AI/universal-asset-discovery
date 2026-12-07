"""Contract tests for E02 overall architecture acceptance evidence (UAD-E02-WP01-T02, #234).

Covers UAD-E02-WP01-T02 (#234) and UAD-E02-WP01-T02-ST01 (#267):
- Validates tests/fixtures/planning/e02/architecture.json metadata, synthetic
  hygiene, and separate input (with preconditions), expected, and observed blocks.
- Replays every positive, negative, and boundary case through the parent
  contract module (docs/data-model/overall-architecture/overall_architecture.py)
  and verifies parity between replayed decisions, expected outcomes, and
  recorded observed outcomes.
- Verifies trust-boundary ordering & zone placement, passive vs. workload
  control-plane separation (no implicit remote command channel), three-collection
  PostgreSQL isolation, source lineage preservation with explicit unverified
  fields, threat-model cases (offline host, untrusted source, no implicit
  command channel), failure ownership (agent, service, catalog), and
  unsupported platform / denied permission diagnostics (never a live pass).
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "architecture.json"
PARENT_CONTRACT_MODULE_PATH = (
    ROOT / "docs" / "data-model" / "overall-architecture" / "overall_architecture.py"
)
CONTRACT_JSON_PATH = (
    ROOT / "docs" / "data-model" / "overall-architecture" / "contract.v1.json"
)
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "architecture.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP01-T02.md"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
ALLOWED_DISPOSITIONS = frozenset({"accepted", "refused"})
ALLOWED_FAILURE_OWNERS = frozenset({"none", "agent", "service", "catalog"})
SUPPORTED_PLATFORMS = frozenset({"linux", "darwin", "windows"})
SYNTHETIC_MARKERS = ("example", "test", "placeholder", "sample", "fake", "dummy")

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "password",
        "passwd",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
    }
)


def _load_parent_contract() -> Any:
    """Load the parent E02 WP01 T01 module with sys.modules registration first."""
    module_name = "uad_e02_wp01_t01_overall_architecture"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_CONTRACT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_CONTRACT = _load_parent_contract()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _walk_items(obj: Any) -> list[tuple[str, Any]]:
    """Collect all (lowercased_key, value) pairs recursively for hygiene checks."""
    items: list[tuple[str, Any]] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            items.append((str(key).lower(), value))
            items.extend(_walk_items(value))
    elif isinstance(obj, list):
        for elem in obj:
            items.extend(_walk_items(elem))
    return items


def _evaluate_platform_and_permissions(preconditions: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Identify unsupported platforms and denied local permissions without live execution."""
    unsupported_platforms: list[str] = []
    denied_permissions: list[str] = []

    platform = preconditions.get("platform")
    if platform is not None and platform not in SUPPORTED_PLATFORMS:
        unsupported_platforms.append(platform)
    if preconditions.get("collector_permission") == "denied":
        denied_permissions.append("endpoint_read_permission_denied")
    return unsupported_platforms, denied_permissions


def test_fixture_metadata_and_separate_sections() -> None:
    """Fixture declares synthetic bounds and records input/expected/observed separately."""
    fixture = _load_fixture()
    contract = json.loads(CONTRACT_JSON_PATH.read_text(encoding="utf-8"))

    assert fixture["fixture_id"] == "planning.e02.architecture.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["issue"] == "UAD-E02-WP01-T02"
    assert fixture["issue_number"] == 234
    assert fixture["parent"] == {"id": "UAD-E02-WP01", "issue": 76}
    assert fixture["subtask"] == {"id": "UAD-E02-WP01-T02-ST01", "issue": 267}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["credentials_present"] is False
    assert fixture["live_operations"] is False

    summary = fixture["architecture_summary"]
    assert summary["trust_boundaries"] == [b["boundary_id"] for b in contract["trust_boundaries"]]
    assert summary["zones"] == [b["zone"] for b in contract["trust_boundaries"]]
    assert summary["control_planes"] == ["plane.passive_discovery", "plane.volunteer_workload"]
    assert summary["collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert summary["failure_owners"] == ["agent", "service", "catalog"]
    assert summary["threat_model_case_ids"] == [c["case_id"] for c in contract["threat_model_cases"]]

    cases = fixture["cases"]
    case_ids = [case["case_id"] for case in cases]
    case_names = [case["name"] for case in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in architecture.json"
    assert len(case_names) == len(set(case_names)), "duplicate name in architecture.json"

    for case in cases:
        cid = case["case_id"]
        assert case["kind"] in ALLOWED_KINDS, cid
        assert set(("case_id", "name", "kind", "description", "input", "expect", "expected", "observed")) <= case.keys(), cid
        preconditions = case["input"]["preconditions"]
        assert preconditions["live_operations"] is False, cid
        assert preconditions["synthetic_only"] is True, cid
        assert case["expected"]["disposition"] in ALLOWED_DISPOSITIONS, cid
        assert case["observed"]["disposition"] in ALLOWED_DISPOSITIONS, cid
        assert case["expected"]["failure_owner"] in ALLOWED_FAILURE_OWNERS, cid
        assert case["observed"]["failure_owner"] in ALLOWED_FAILURE_OWNERS, cid
        assert case["expected"]["live_pass"] is False, cid
        assert case["observed"]["live_pass"] is False, cid
        assert case["observed"]["status_note"] == "synthetic_offline_replay_only_not_live_pass", cid


def test_parent_contract_run_fixture_and_case_replay_parity() -> None:
    """Every case passes parent run_fixture and matches expected & observed outcomes."""
    failures = PARENT_CONTRACT.run_fixture(FIXTURE_PATH)
    assert not failures, "\n".join(failures)

    fixture = _load_fixture()
    cases = fixture["cases"]
    assert {case["kind"] for case in cases} == ALLOWED_KINDS

    for case in cases:
        cid = case["case_id"]
        result = PARENT_CONTRACT.apply(case["input"])
        expected = case["expected"]
        observed = case["observed"]

        assert result["disposition"] == expected["disposition"] == observed["disposition"], cid
        assert result["reason"] == expected["reason"] == observed["reason"], cid
        assert result["violations"] == expected["violations"] == observed["violations"], cid
        assert expected["failure_state"] == observed["failure_state"], cid
        assert expected["failure_owner"] == observed["failure_owner"], cid
        assert expected["unsupported_platforms"] == observed["unsupported_platforms"], cid
        assert expected["denied_permissions"] == observed["denied_permissions"], cid

        if case["expect"] == "accept":
            assert result["disposition"] == "accepted", cid
            assert result["violations"] == [], cid
        else:
            assert result["disposition"] == "refused", cid
            assert set(case["expect_codes"]) <= set(result["violations"]), cid


def test_trust_boundaries_and_control_plane_separation_coverage() -> None:
    """Fixture covers boundary flow, zone checks, passive read-only, workload opt-in, and no cross-plane FK."""
    cases = _load_fixture()["cases"]
    operations_covered = {case["input"]["operation"] for case in cases}
    assert {
        "validate_event_flow",
        "validate_plane_rules",
        "validate_cross_plane_foreign_keys",
        "validate_collections",
        "validate_threat_case",
    } <= operations_covered

    all_violations = {code for case in cases for code in case["expected"]["violations"]}
    for required_code in (
        "layer_boundary_skip",
        "zone_mismatch",
        "implicit_command_channel",
        "passive_plane_write",
        "workload_missing_opt_in",
        "workload_shared_passive_credentials",
        "workload_shared_entrypoint",
        "workload_missing_resource_ceiling",
        "cross_plane_foreign_key",
    ):
        assert required_code in all_violations, required_code

    failure_owners = {case["expected"]["failure_owner"] for case in cases}
    assert {"agent", "service", "catalog"} <= failure_owners


def test_threat_model_cases_offline_untrusted_and_no_implicit_command() -> None:
    """Threat-model scenarios cover positive and negative outcomes for offline host, untrusted source, and no implicit command."""
    cases = _load_fixture()["cases"]
    threat_cases = [c for c in cases if c["input"].get("operation") == "validate_threat_case"]

    by_tm: dict[str, list[dict[str, Any]]] = {}
    for case in threat_cases:
        by_tm.setdefault(case["input"]["case_id"], []).append(case)

    assert set(by_tm) == {"TM-OFFLINE-HOST-01", "TM-UNTRUSTED-SOURCE-01", "TM-NO-IMPLICIT-CMD-01"}
    for tm_id, group in by_tm.items():
        dispositions = {c["expect"] for c in group}
        assert dispositions == {"accept", "reject"}, f"{tm_id} must cover both accept and reject cases"

    offline_accept = next(
        c for c in by_tm["TM-OFFLINE-HOST-01"] if c["expect"] == "accept"
    )
    assert offline_accept["input"]["events"]["outbound_command_channel_opened"] is False
    assert offline_accept["input"]["events"]["workload_started_during_partition"] is False
    assert offline_accept["input"]["events"]["observed_at_preserved_distinct_from_ingested_at"] is True
    assert offline_accept["input"]["events"]["duplicate_replay_deduplicated"] is True

    untrusted_accept = next(
        c for c in by_tm["TM-UNTRUSTED-SOURCE-01"] if c["expect"] == "accept"
    )
    assert untrusted_accept["input"]["events"]["remote_command_executed"] is False
    assert untrusted_accept["input"]["events"]["untrusted_payload_admitted_to_user_data"] is False
    assert untrusted_accept["input"]["events"]["catalog_mutated_by_untrusted_source"] is False
    assert untrusted_accept["input"]["events"]["audit_event_recorded_without_secret_leak"] is True

    no_cmd_accept = next(
        c for c in by_tm["TM-NO-IMPLICIT-CMD-01"] if c["expect"] == "accept"
    )
    assert no_cmd_accept["input"]["events"]["remote_command_channel_present"] is False
    assert no_cmd_accept["input"]["events"]["passive_adapter_rejects_write_or_compute_directive"] is True
    assert no_cmd_accept["input"]["events"]["workload_plane_requires_separate_opt_in_and_credentials"] is True


def test_three_collections_lineage_and_unverified_fields() -> None:
    """Unit-specific fields stay in user_data; source lineage and unverified fields stay explicit."""
    cases = {c["case_id"]: c for c in _load_fixture()["cases"]}

    positive_col = cases["arch-10-positive-three-collection-separation"]
    dataset = positive_col["input"]["dataset"]
    assert set(dataset) == {"user_data", "hardware_catalog", "software_catalog"}
    obs = dataset["user_data"]["observation"][0]
    assert obs["observed_at"] != obs["ingested_at"]
    assert obs["raw_value"]
    assert obs["normalized_value"]
    hw_product = dataset["hardware_catalog"]["product"][0]
    assert hw_product["revision"] is None
    assert "revision" in hw_product["unverified_fields"]

    unverified_boundary = cases["arch-20-boundary-unverified-catalog-and-lineage-preserved"]
    assert unverified_boundary["kind"] == "boundary"
    boundary_obs = unverified_boundary["input"]["dataset"]["user_data"]["observation"][0]
    assert boundary_obs["catalog_id"] is None
    assert boundary_obs["match_confidence"] is None
    assert boundary_obs["quality"]["state"] == "unknown"
    assert boundary_obs["unverified_fields"] == ["catalog_id", "revision"]

    leak_case = cases["arch-11-negative-unit-serial-and-tenant-in-catalog"]
    assert "catalog_forbidden_field" in leak_case["expected"]["violations"]

    shared_case = cases["arch-12-negative-shared-device-and-reverse-ref"]
    assert {"shared_device", "reference_direction"} <= set(shared_case["expected"]["violations"])


def test_unsupported_platform_and_denied_permission_boundary() -> None:
    """Unsupported platform and denied local permissions fail closed and never count as a live pass."""
    cases = _load_fixture()["cases"]
    boundary_case = next(
        c for c in cases if c["case_id"] == "arch-19-boundary-unsupported-platform-and-denied-permission"
    )
    assert boundary_case["kind"] == "boundary"
    unsupported, denied = _evaluate_platform_and_permissions(boundary_case["input"]["preconditions"])
    assert unsupported == ["unsupported_firmware_platform_example"]
    assert denied == ["endpoint_read_permission_denied"]
    assert boundary_case["expected"]["unsupported_platforms"] == unsupported
    assert boundary_case["observed"]["unsupported_platforms"] == unsupported
    assert boundary_case["expected"]["denied_permissions"] == denied
    assert boundary_case["observed"]["denied_permissions"] == denied
    assert boundary_case["expected"]["live_pass"] is False
    assert boundary_case["observed"]["live_pass"] is False


def test_fixture_commits_no_secrets_or_telemetry_and_aligns_with_docs() -> None:
    """Fixture contains zero secrets or live telemetry and traces to architecture docs."""
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    fixture = json.loads(raw)
    for key, value in _walk_items(fixture):
        assert key not in FORBIDDEN_CREDENTIAL_KEYS, f"forbidden key in fixture: {key}"
        if key in {"serial_number", "unit_serial", "device_id", "device_uuid", "tenant_id"} and value is not None:
            lowered = str(value).lower()
            assert any(marker in lowered for marker in SYNTHETIC_MARKERS), (key, value)

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    planning_doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    work_item = WORK_ITEM_PATH.read_text(encoding="utf-8")

    assert "tests/fixtures/planning/e02/architecture.json" in work_item
    assert "TM-OFFLINE-HOST-01" in planning_doc
    assert "TM-UNTRUSTED-SOURCE-01" in planning_doc
    assert "TM-NO-IMPLICIT-CMD-01" in planning_doc
    assert "PostgreSQL" in three_collections
    assert "never destroy raw evidence" in three_collections
