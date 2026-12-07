"""Offline contract tests for UAD-E02-WP06-T02 (#244) and UAD-E02-WP06-T02-ST01 (#272).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/device-id.json` against the canonical device
identity contract (`packages/uad_identity/device_identity.py` and
`docs/planning/e02/device-id.md`):
- Preserved T01 contract metadata, synthetic secret, and all 7 core scenarios
- Shared-host multi-tenant isolation: two users on one host in distinct tenants
  never conflate device UUIDs or opaque HMAC scoped tokens; cross-tenant lookup
  and merge raise UnknownDevice; raw local IDs are never stored
- Reset retires UUID permanently: resolve returns None, rotation raises
  IdentityError, and re-enrollment issues a new distinct UUID
- UUID collision handling: duplicate candidate UUIDs across tenants are skipped
  and logged (`uuid_collision_rejected`), and 8 consecutive collisions raise
  UuidExhausted without partial enrollment
- Credential rotation, reinstall merge-candidate recording (no auto-merge),
  evidence-backed merge/undo, and same-tenant SourceConflict refusal
- Architectural boundaries: zero hardware-fingerprinting parameters, unit records
  isolated to `user_data` (never `hardware_catalog` or `software_catalog`),
  explicit unverified fields, preserved source lineage, and separate compute
  opt-in gate
- Unsupported platform and denied enrollment permission boundary cases
  explicitly refused with `live_pass=False` and zero telemetry/credentials

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import inspect
import json
import re
import sys
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "device-id.json"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "device-id.md"
MODULE_PATH = ROOT / "packages" / "uad_identity" / "device_identity.py"
PARENT_TEST_PATH = ROOT / "packages" / "uad_identity" / "tests" / "test_device_identity.py"

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "AIza",
)

_PLACEHOLDER_MARKERS = (
    "synthetic",
    "example",
    "placeholder",
    "fake",
    "test",
)


def _load_identity_module() -> Any:
    """Load the parent T01 device_identity module with sys.modules registered pre-exec."""
    mod_name = "e02_wp06_t01_device_identity"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


di = _load_identity_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _scenario(fixture: dict[str, Any], name: str) -> dict[str, Any]:
    return next(s for s in fixture["scenarios"] if s["name"] == name)


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


def _walk_strings(node: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(node, dict):
        for val in node.values():
            strings.extend(_walk_strings(val))
    elif isinstance(node, list):
        for item in node:
            strings.extend(_walk_strings(item))
    elif isinstance(node, str):
        strings.append(node)
    return strings


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unexpected_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["contract"] == "uad.device-identity"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert fixture["fixture_id"] == "device-id.v1"
    assert fixture["work_item"] == "UAD-E02-WP06-T02"
    assert fixture["issue"] == 244
    assert fixture["parent"] == {"id": "UAD-E02-WP06", "issue": 81}
    assert fixture["subtask"] == {"id": "UAD-E02-WP06-T02-ST01", "issue": 272}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["live_operations"] is False

    secret = fixture["synthetic_server_secret"]
    assert any(marker in secret.lower() for marker in _PLACEHOLDER_MARKERS)

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["hardware_fingerprinting_allowed"] is False
    assert pre["max_uuid_attempts"] == di.DeviceRegistry.MAX_UUID_ATTEMPTS == 8

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported["live_endpoint_telemetry"] == "unsupported_offline_only"
    assert "plan9" in unsupported["unsupported_platform"]
    assert "permission_denied" in unsupported["denied_enrollment_permission"]
    assert "UnknownDevice" in unsupported["cross_tenant_device_lookup_or_merge"]
    assert "UuidExhausted" in unsupported["uuid_collision_exhaustion"]
    assert "SourceConflict" in unsupported["same_tenant_source_conflict"]
    assert "separate_opt_in" in unsupported["compute_participation_without_separate_opt_in"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|passwd|api_key|client_secret)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )
    for text_val in _walk_strings(fixture):
        assert "http://" not in text_val.lower(), text_val
        assert "https://" not in text_val.lower(), text_val


# ------------------------------------------------------------------ T01 preservation & doc sync


def test_t01_scenarios_and_doc_references_preserved() -> None:
    fixture = _load_fixture()
    names = [s["name"] for s in fixture["scenarios"]]
    assert names == [
        "shared-host-two-users-two-tenants",
        "rotation-keeps-uuid",
        "reinstall-records-candidate-then-merge-correction",
        "reset-retires-uuid",
        "uuid-collision-retried",
        "uuid-collision-exhausted",
        "source-conflict-in-one-tenant",
    ]

    assert di.run_fixture(FIXTURE_PATH) == []

    secret = fixture["synthetic_server_secret"].encode("utf-8")
    for scenario in fixture["scenarios"]:
        assert di.run_scenario(scenario, secret) == [], scenario["name"]

    doc = DOC_PATH.read_text(encoding="utf-8")
    for required_name in (
        "shared-host-two-users-two-tenants",
        "reset-retires-uuid",
        "uuid-collision-retried",
        "uuid-collision-exhausted",
    ):
        assert required_name in doc, required_name


# ------------------------------------------------------------------ T02 positive, negative & boundary replay


def test_did_001_shared_host_two_users_never_conflate_across_tenants() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "DID-001-SHARED-HOST-TWO-USERS-TWO-TENANTS")
    secret = fixture["synthetic_server_secret"].encode("utf-8")
    inp = case["input"]

    assert di.run_scenario(_scenario(fixture, case["scenario_ref"]), secret) == []

    registry = di.DeviceRegistry(secret)
    device_a = registry.enroll(inp["tenant_a"], inp["enrollment_a"], "2026-01-01T00:00:00Z")
    device_b = registry.enroll(inp["tenant_b"], inp["enrollment_b"], "2026-01-01T00:00:00Z")
    assert device_a != device_b
    uuid.UUID(device_a)
    uuid.UUID(device_b)

    token_a = registry.bind_source(
        inp["tenant_a"], device_a, inp["source_id"], inp["local_id"], "2026-01-01T00:00:00Z"
    )
    token_b = registry.bind_source(
        inp["tenant_b"], device_b, inp["source_id"], inp["local_id"], "2026-01-01T00:00:00Z"
    )
    assert token_a != token_b
    assert case["expected"]["distinct_scoped_tokens"] is True

    # Raw source-local ID must never be stored in registry state or events.
    raw_state = repr(vars(registry)) + repr(registry.events)
    assert inp["local_id"] not in raw_state
    assert case["expected"]["raw_local_id_stored"] is False

    assert registry.resolve(inp["tenant_a"], inp["source_id"], inp["local_id"]) == device_a
    assert registry.resolve(inp["tenant_b"], inp["source_id"], inp["local_id"]) == device_b

    # Cross-tenant lookup and cross-tenant merge must both fail with UnknownDevice.
    try:
        registry.lookup(inp["tenant_b"], device_a)
    except di.UnknownDevice:
        pass
    else:
        raise AssertionError("cross-tenant lookup unexpectedly succeeded")

    try:
        registry.merge(
            inp["tenant_a"],
            device_a,
            device_b,
            "2026-01-02T00:00:00Z",
            inp["cross_tenant_merge_actor"],
            {"reason": "attempted cross-tenant merge"},
        )
    except di.UnknownDevice:
        pass
    else:
        raise AssertionError("cross-tenant merge unexpectedly succeeded")

    assert case["failure_state"]["cross_tenant_rejected"] is True
    assert case["failure_state"]["conflation_occurred"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_did_002_reset_retires_uuid_permanently() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "DID-002-RESET-RETIRES-UUID")
    secret = fixture["synthetic_server_secret"].encode("utf-8")
    inp = case["input"]

    assert di.run_scenario(_scenario(fixture, case["scenario_ref"]), secret) == []

    registry = di.DeviceRegistry(secret)
    before = registry.enroll(inp["tenant"], inp["initial_enrollment"], "2026-01-01T00:00:00Z")
    registry.bind_source(
        inp["tenant"], before, inp["source_id"], inp["local_id"], "2026-01-01T00:00:00Z"
    )
    registry.retire(inp["tenant"], before, "2026-01-02T00:00:00Z", inp["retire_reason"])

    assert registry.lookup(inp["tenant"], before)["status"] == case["expected"]["retired_status"]
    assert registry.resolve(inp["tenant"], inp["source_id"], inp["local_id"]) is None

    try:
        registry.rotate_credential(inp["tenant"], before, "2026-01-02T00:00:00Z")
    except di.IdentityError:
        pass
    else:
        raise AssertionError("rotating a retired device must fail")

    after = registry.enroll(inp["tenant"], inp["re_enrollment"], "2026-01-03T00:00:00Z")
    registry.bind_source(
        inp["tenant"], after, inp["source_id"], inp["local_id"], "2026-01-03T00:00:00Z"
    )
    assert after != before
    assert registry.resolve(inp["tenant"], inp["source_id"], inp["local_id"]) == after
    assert case["failure_state"]["old_uuid_reissued"] is False
    assert case["observed_outcome"]["live_pass"] is False


def test_did_003_and_did_004_uuid_collision_retry_and_exhaustion() -> None:
    fixture = _load_fixture()
    secret = fixture["synthetic_server_secret"].encode("utf-8")

    c3 = _boundary_case(fixture, "DID-003-UUID-COLLISION-RETRIED")
    assert di.run_scenario(_scenario(fixture, c3["scenario_ref"]), secret) == []
    seq3 = iter(c3["input"]["uuid_sequence"])
    reg3 = di.DeviceRegistry(secret, lambda: next(seq3))
    first = reg3.enroll(c3["input"]["tenant_a"], "enr-1", "2026-01-01T00:00:00Z")
    second = reg3.enroll(c3["input"]["tenant_b"], "enr-2", "2026-01-01T00:00:00Z")
    assert first == c3["expected"]["first_uuid"]
    assert second == c3["expected"]["second_uuid"]
    assert first != second
    collisions3 = [e for e in reg3.events if e.kind == "uuid_collision_rejected"]
    assert len(collisions3) == c3["expected"]["collision_events_logged"] == 1
    assert c3["failure_state"]["duplicate_uuid_issued"] is False

    c4 = _boundary_case(fixture, "DID-004-UUID-COLLISION-EXHAUSTED")
    assert di.run_scenario(_scenario(fixture, c4["scenario_ref"]), secret) == []
    repeated = c4["input"]["repeated_uuid"]
    seq4 = iter([repeated] * (di.DeviceRegistry.MAX_UUID_ATTEMPTS + 1))
    reg4 = di.DeviceRegistry(secret, lambda: next(seq4))
    enrolled_first = reg4.enroll(
        c4["input"]["tenant"], c4["input"]["first_enrollment"], "2026-01-01T00:00:00Z"
    )
    assert enrolled_first == c4["expected"]["first_uuid"]
    try:
        reg4.enroll(c4["input"]["tenant"], c4["input"]["second_enrollment"], "2026-01-01T00:00:00Z")
    except di.UuidExhausted:
        pass
    else:
        raise AssertionError("exhausted UUID collisions must raise UuidExhausted")
    collisions4 = [e for e in reg4.events if e.kind == "uuid_collision_rejected"]
    assert len(collisions4) == c4["expected"]["collision_events_logged"] == 8
    enrolled_events = [e for e in reg4.events if e.kind == "enrolled"]
    assert len(enrolled_events) == c4["expected"]["enrolled_devices_after_failure"] == 1
    assert c4["failure_state"]["partial_device_created"] is False


def test_did_005_and_did_006_lifecycle_merge_evidence_and_source_conflict() -> None:
    fixture = _load_fixture()
    secret = fixture["synthetic_server_secret"].encode("utf-8")

    c5 = _boundary_case(fixture, "DID-005-ROTATION-REINSTALL-MERGE-UNDO")
    assert di.run_scenario(_scenario(fixture, c5["scenario_ref"]), secret) == []
    inp5 = c5["input"]
    reg5 = di.DeviceRegistry(secret)
    old = reg5.enroll(inp5["tenant"], "enr-1", "2026-01-01T00:00:00Z")
    reg5.bind_source(inp5["tenant"], old, inp5["source_id"], inp5["local_id"], "2026-01-01T00:00:00Z")
    gen = reg5.rotate_credential(inp5["tenant"], old, "2026-01-02T00:00:00Z")
    assert gen == 2
    assert reg5.lookup(inp5["tenant"], old)["canonical_device_id"] == old

    new, candidate = reg5.reinstall(
        inp5["tenant"], "enr-2", "2026-01-02T00:00:00Z", inp5["source_id"], inp5["local_id"]
    )
    assert new != old
    assert candidate == old
    assert reg5.lookup(inp5["tenant"], new)["canonical_device_id"] == new
    assert any(e.kind == "merge_candidate" and e.device_id == new for e in reg5.events)

    reg5.merge(
        inp5["tenant"], old, new, "2026-01-03T00:00:00Z", inp5["actor"], inp5["evidence"]
    )
    assert reg5.lookup(inp5["tenant"], new)["canonical_device_id"] == old
    reg5.undo_merge(
        inp5["tenant"], new, "2026-01-03T00:00:00Z", inp5["actor"], {"reason": "undo synthetic"}
    )
    assert reg5.lookup(inp5["tenant"], new)["canonical_device_id"] == new

    try:
        reg5.merge(
            inp5["tenant"],
            old,
            new,
            "2026-01-03T00:00:00Z",
            inp5["invalid_merge_actor"],
            inp5["invalid_merge_evidence"],
        )
    except di.IdentityError:
        pass
    else:
        raise AssertionError("evidenceless merge must raise IdentityError")

    c6 = _boundary_case(fixture, "DID-006-SAME-TENANT-SOURCE-CONFLICT")
    assert di.run_scenario(_scenario(fixture, c6["scenario_ref"]), secret) == []
    inp6 = c6["input"]
    reg6 = di.DeviceRegistry(secret)
    d1 = reg6.enroll(inp6["tenant"], "enr-1", "2026-01-01T00:00:00Z")
    d2 = reg6.enroll(inp6["tenant"], "enr-2", "2026-01-01T00:00:00Z")
    reg6.bind_source(inp6["tenant"], d1, inp6["source_id"], inp6["local_id"], "2026-01-01T00:00:00Z")
    try:
        reg6.bind_source(inp6["tenant"], d2, inp6["source_id"], inp6["local_id"], "2026-01-01T00:00:00Z")
    except di.SourceConflict:
        pass
    else:
        raise AssertionError("duplicate source binding in same tenant must raise SourceConflict")
    assert reg6.resolve(inp6["tenant"], inp6["source_id"], inp6["local_id"]) == d1


def test_did_007_architectural_boundaries_no_fingerprinting_and_compute_opt_in() -> None:
    fixture = _load_fixture()
    c7 = _boundary_case(fixture, "DID-007-ARCHITECTURAL-BOUNDARIES-NO-FINGERPRINTING")
    inp = c7["input"]

    banned = tuple(inp["banned_hardware_params"])
    for name, member in inspect.getmembers(di.DeviceRegistry, inspect.isfunction):
        for param in inspect.signature(member).parameters:
            assert not any(word in param.lower() for word in banned), (name, param)

    assert inp["target_schema"] == "user_data"
    assert inp["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert inp["unit_keys_in_catalog"] == []
    assert inp["raw_payload_lineage_preserved"] is True
    assert inp["unverified_fields"] == {"catalog_id": None, "match_confidence": None}
    assert inp["passive_discovery_enabled"] is True
    assert inp["compute_opt_in"] is False

    assert c7["expected"]["unit_records_isolated_to_user_data"] is True
    assert c7["expected"]["catalog_unit_keys_count"] == 0
    assert c7["expected"]["hardware_attribute_params_count"] == 0
    assert c7["expected"]["unverified_fields_explicit"] is True
    assert c7["expected"]["compute_workload_allowed"] is False
    assert c7["failure_state"]["compute_rejected"] is True
    assert c7["failure_state"]["reason"] == "compute_opt_in_required"
    assert c7["observed_outcome"]["live_pass"] is False


def test_did_008_unsupported_platform_and_permission_denied_refused() -> None:
    fixture = _load_fixture()
    c8 = _boundary_case(fixture, "DID-008-UNSUPPORTED-PLATFORM-AND-PERMISSION-DENIED")

    platform_probe = c8["input"]["platform_probe"]
    assert platform_probe["platform"] not in platform_probe["supported_platforms"]
    perm_probe = c8["input"]["permission_probe"]
    assert perm_probe["enrollment_permission"] == "denied"

    assert c8["expected"]["platform_status"] == "unsupported"
    assert c8["expected"]["platform_failure_state"] == "unsupported_platform"
    assert c8["expected"]["permission_status"] == "inaccessible"
    assert c8["expected"]["permission_failure_state"] == "permission_denied"
    assert c8["expected"]["actions_executed"] == []
    assert c8["expected"]["live_pass"] is False

    assert c8["failure_state"]["rejected"] is True
    assert c8["failure_state"]["not_a_live_pass"] is True
    assert c8["failure_state"]["mutation_applied"] is False

    obs = c8["observed_outcome"]
    assert obs["actions_executed"] == []
    assert obs["mutation_applied"] is False
    assert obs["live_pass"] is False
    assert obs["telemetry_present"] is False
    assert obs["credentials_present"] is False


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_input_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E02-WP06-T02"
    assert ev["issue"] == 244
    assert ev["subtask"] == {"id": "UAD-E02-WP06-T02-ST01", "issue": 272}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["hardware_fingerprinting_allowed"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert set(ev["three_collections_separation"]) == {
        "user_data",
        "hardware_catalog",
        "software_catalog",
    }

    scenario_names = [s["name"] for s in fixture["scenarios"]]
    scen_obs = ev["scenario_observations"]
    assert [o["name"] for o in scen_obs] == scenario_names
    for obs in scen_obs:
        assert obs["classification"] in {"positive", "negative", "boundary"}, obs["name"]
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(obs[section], dict) and obs[section], (obs["name"], section)
        assert obs["observed_outcome"].get("live_pass") is False, obs["name"]
        assert obs["observed_outcome"].get("telemetry_present") is False, obs["name"]
        assert obs["observed_outcome"].get("credentials_present") is False, obs["name"]

    boundary_ids = [c["case_id"] for c in fixture["boundary_cases"]]
    assert len(boundary_ids) == len(set(boundary_ids))
    bound_obs = ev["boundary_case_observations"]
    assert [o["case_id"] for o in bound_obs] == boundary_ids

    expected_by_id = {c["case_id"]: c["expected"] for c in fixture["boundary_cases"]}
    for obs in bound_obs:
        assert obs["classification"] in {"positive", "negative", "boundary"}, obs["case_id"]
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(obs[section], dict) and obs[section], (obs["case_id"], section)
        assert obs["expected_outcome"] == expected_by_id[obs["case_id"]], obs["case_id"]
        assert obs["observed_outcome"].get("live_pass") is False, obs["case_id"]
        assert obs["observed_outcome"].get("telemetry_present") is False, obs["case_id"]
        assert obs["observed_outcome"].get("credentials_present") is False, obs["case_id"]


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
