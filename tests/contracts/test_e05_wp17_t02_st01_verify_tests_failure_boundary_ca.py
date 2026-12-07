"""Offline ST01 negative and boundary contract replay tests for UAD-E05-WP17-T02-ST01 (#462).

Replays every negative and boundary case in ``tests/fixtures/planning/e05/tests.json``
and the legacy T01 integration fixture ``tests/fixtures/planning/e05/fah-integration.json``
against the real Folding@home adapter contracts:
- ``collectors/foldingathome/client.py``
- ``collectors/foldingathome/discovery-only-operation/discovery_gate.py``
- ``collectors/foldingathome/explicit-workload-opt-in/workload_consent.py``
- ``collectors/foldingathome/observation-normalization/fah_normalize.py``
- ``collectors/foldingathome/source-attribution/fah_attribution.py``
- ``collectors/foldingathome/resource-limitations/fah_resource_controls.py``
- ``collectors/foldingathome/synchronization/fah_sync.py``
- ``collectors/foldingathome/client-telemetry/fah_telemetry.py``
- ``schemas/observations/observation-envelope/observation_envelope.py``
- ``packages/uad_provenance/source_provenance.py``

Verifies:
- Unique ``sys.modules`` keys (``uad_e05_wp17_t02_st01_*``) registered before
  ``exec_module`` so ST01 module state stays isolated from the parent suite
- Separate ``input_preconditions``, ``expected_outcome``, ``failure_state``,
  and ``observed_outcome`` with ``live_pass=False``, ``not_a_live_pass=True``,
  ``synthetic_only=True``, ``client_startup_or_install_runs=False``, and
  ``workload_operations_executed=False``
- All boundary and negative failure paths: partial snapshot explicit nulls and
  redaction, nullable ``observed_at``, unsupported mobile/BSD platforms, bounded
  sync retries and quarantine, resource-policy denials, absent/stopped/
  unsupported/unavailable clients with zero legacy v7 TCP 36330 fallback,
  Origin/CORS permission denial without ``config.xml`` edits, consent
  quarantine, cross-tenant/unauthorized-role raw read refusal, digest mismatch
  fail-closed, forbidden mutating operations, ``cmd`` frames in both client and
  telemetry contracts, workload command keys, malformed snapshots, and
  cross-family BOINC XML refusal
- PostgreSQL three-collections separation (``user_data``, ``hardware_catalog``,
  ``software_catalog``), offline-only imports, and zero secrets or telemetry.

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "tests.json"
LEGACY_T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-integration.json"
PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e05_wp17_t02_e05_wp17_t02_tests.py"
)
WORK_ITEM_SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP17-T02-ST01.md"
TESTS_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "tests.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FAH_DIR = ROOT / "collectors" / "foldingathome"
CLIENT_MOD_PATH = FAH_DIR / "client.py"
GATE_MOD_PATH = FAH_DIR / "discovery-only-operation" / "discovery_gate.py"
CONSENT_MOD_PATH = FAH_DIR / "explicit-workload-opt-in" / "workload_consent.py"
NORM_MOD_PATH = FAH_DIR / "observation-normalization" / "fah_normalize.py"
ATTR_MOD_PATH = FAH_DIR / "source-attribution" / "fah_attribution.py"
RESOURCE_MOD_PATH = FAH_DIR / "resource-limitations" / "fah_resource_controls.py"
SYNC_MOD_PATH = FAH_DIR / "synchronization" / "fah_sync.py"
TELEMETRY_MOD_PATH = FAH_DIR / "client-telemetry" / "fah_telemetry.py"
ENVELOPE_MOD_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
)
PROV_MOD_PATH = ROOT / "packages" / "uad_provenance" / "source_provenance.py"

ST01_MOD_PREFIX = "uad_e05_wp17_t02_st01_"
ST01_MODULE_SPECS: tuple[tuple[str, Path], ...] = (
    ("uad_e05_wp17_t02_st01_client", CLIENT_MOD_PATH),
    ("uad_e05_wp17_t02_st01_discovery_gate", GATE_MOD_PATH),
    ("uad_e05_wp17_t02_st01_workload_consent", CONSENT_MOD_PATH),
    ("uad_e05_wp17_t02_st01_fah_normalize", NORM_MOD_PATH),
    ("uad_e05_wp17_t02_st01_fah_attribution", ATTR_MOD_PATH),
    ("uad_e05_wp17_t02_st01_fah_resource_controls", RESOURCE_MOD_PATH),
    ("uad_e05_wp17_t02_st01_fah_sync", SYNC_MOD_PATH),
    ("uad_e05_wp17_t02_st01_fah_telemetry", TELEMETRY_MOD_PATH),
    ("uad_e05_wp17_t02_st01_observation_envelope", ENVELOPE_MOD_PATH),
    ("uad_e05_wp17_t02_st01_source_provenance", PROV_MOD_PATH),
)


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module under a unique ST01 sys.modules key registered before exec_module."""
    assert mod_name.startswith(ST01_MOD_PREFIX), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_LOADED_MODS: dict[str, Any] = {
    name: _load_st01_module(name, path) for name, path in ST01_MODULE_SPECS
}

client_mod = _LOADED_MODS["uad_e05_wp17_t02_st01_client"]
gate_mod = _LOADED_MODS["uad_e05_wp17_t02_st01_discovery_gate"]
consent_mod = _LOADED_MODS["uad_e05_wp17_t02_st01_workload_consent"]
norm_mod = _LOADED_MODS["uad_e05_wp17_t02_st01_fah_normalize"]
attr_mod = _LOADED_MODS["uad_e05_wp17_t02_st01_fah_attribution"]
resource_mod = _LOADED_MODS["uad_e05_wp17_t02_st01_fah_resource_controls"]
sync_mod = _LOADED_MODS["uad_e05_wp17_t02_st01_fah_sync"]
telemetry_mod = _LOADED_MODS["uad_e05_wp17_t02_st01_fah_telemetry"]
envelope_mod = _LOADED_MODS["uad_e05_wp17_t02_st01_observation_envelope"]
prov_mod = _LOADED_MODS["uad_e05_wp17_t02_st01_source_provenance"]

BOUNDARY_CASE_IDS = (
    "FAH-TESTS-T02-002-PARTIAL-SNAPSHOT-EXPLICIT-UNKNOWN-AND-REDACTION",
    "FAH-TESTS-T02-005-PLATFORM-LIMITS-AND-TRANSIENT-RETRY-BOUNDED",
)

NEGATIVE_CASE_IDS = (
    "FAH-TESTS-T02-006-ABSENT-STOPPED-UNSUPPORTED-UNAVAILABLE-CLIENT",
    "FAH-TESTS-T02-007-ORIGIN-DENIED-QUARANTINE-AND-CROSS-TENANT-REFUSED",
    "FAH-TESTS-T02-008-NO-WORK-MUTATING-OPS-CMD-FRAMES-AND-MALFORMED-REFUSED",
)

POSITIVE_CASE_IDS = (
    "FAH-TESTS-T02-001-HAPPY-SNAPSHOT-NORMALIZED-LINEAGE",
    "FAH-TESTS-T02-003-OPT-IN-LIFECYCLE-AND-RESOURCE-ALLOW",
    "FAH-TESTS-T02-004-SYNC-CHECKPOINT-REPLAY-BUFFER-AND-CONFLICT",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = BOUNDARY_CASE_IDS + NEGATIVE_CASE_IDS
ALL_CASE_IDS = (
    "FAH-TESTS-T02-001-HAPPY-SNAPSHOT-NORMALIZED-LINEAGE",
    "FAH-TESTS-T02-002-PARTIAL-SNAPSHOT-EXPLICIT-UNKNOWN-AND-REDACTION",
    "FAH-TESTS-T02-003-OPT-IN-LIFECYCLE-AND-RESOURCE-ALLOW",
    "FAH-TESTS-T02-004-SYNC-CHECKPOINT-REPLAY-BUFFER-AND-CONFLICT",
    "FAH-TESTS-T02-005-PLATFORM-LIMITS-AND-TRANSIENT-RETRY-BOUNDED",
    "FAH-TESTS-T02-006-ABSENT-STOPPED-UNSUPPORTED-UNAVAILABLE-CLIENT",
    "FAH-TESTS-T02-007-ORIGIN-DENIED-QUARANTINE-AND-CROSS-TENANT-REFUSED",
    "FAH-TESTS-T02-008-NO-WORK-MUTATING-OPS-CMD-FRAMES-AND-MALFORMED-REFUSED",
)

EXPECTED_UNSUPPORTED_DISPOSITIONS = {
    "live_fah_client_or_network_fetch": "offline_synthetic_only",
    "unsupported_platforms_mobile_bsd": "unsupported_platform",
    "legacy_v7_client_or_port_36330": "unsupported",
    "origin_cors_permission_denied": "permission_denied",
    "client_startup_install_or_workload_ops": "forbidden_write",
    "cross_tenant_or_unauthorized_role_raw_read": "evidence_inaccessible",
}

LEGACY_T01_NEGATIVE_CASE_IDS = (
    "fah_integration_absent_client",
    "fah_integration_unsupported_state",
    "fah_integration_origin_rejected",
    "fah_integration_budget_over_ceiling",
    "fah_integration_workload_command_refused",
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "passkey",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "ip_address",
        "ip_addr",
        "hostname",
        "user_email",
        "host_cpid",
    }
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "subprocess", "urllib", "http", "ctypes", "requests", "websocket", "websockets", "aiohttp"}
)


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _cases_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for case in cases:
        cid = case["case_id"]
        assert cid not in indexed, f"duplicate case_id: {cid}"
        indexed[cid] = case
    return indexed


def _resolve_ref(fixture: dict[str, Any], ref: str) -> Any:
    node: Any = fixture
    for part in ref.split("."):
        match = re.fullmatch(r"([A-Za-z0-9_]+)(?:\[(\d+)\])?", part)
        assert match is not None, f"invalid ref segment: {part}"
        node = node[match.group(1)]
        if match.group(2) is not None:
            node = node[int(match.group(2))]
    return node


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def _assert_separate_non_live_case(case: dict[str, Any]) -> None:
    """Assert preconditions, expected, failure_state, and observed outcomes are distinct and non-live."""
    cid = case["case_id"]
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    assert pre is not exp, cid
    assert exp is not obs, cid
    assert fail is not obs, cid
    assert pre is not obs, cid

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid

    assert obs["live_pass"] is False, cid
    assert obs["not_a_live_pass"] is True, cid
    assert obs["client_startup_or_install_runs"] is False, cid
    assert obs["workload_operations_executed"] is False, cid
    assert obs["verified_by"] == "synthetic_offline_replay", cid


def _build_ceilings(raw: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        kind: resource_mod.OwnerCeiling(
            kind=kind,
            limit=entry["limit"],
            approved=entry["approved"],
        )
        for kind, entry in raw.items()
    }


def _parse_telemetry_isolated(snapshot: Any, observed_at: Any) -> dict[str, Any]:
    """Run telemetry parse_telemetry with ST01 client bound cleanly in sys.modules."""
    prev_client = sys.modules.get("client")
    sys.modules["client"] = client_mod
    try:
        return telemetry_mod.parse_telemetry(snapshot, observed_at)
    finally:
        if prev_client is None:
            sys.modules.pop("client", None)
        else:
            sys.modules["client"] = prev_client


# ------------------------------------------------------------------ layout & isolation


def test_st01_sys_modules_registered_pre_exec_and_deliverable_layout() -> None:
    for mod_name, path in ST01_MODULE_SPECS:
        assert mod_name in sys.modules, f"{mod_name} missing from sys.modules"
        assert sys.modules[mod_name] is _LOADED_MODS[mod_name]
        assert path.is_file(), f"missing module path: {path}"
        parent_key = mod_name.replace("_st01_", "_", 1)
        if parent_key in sys.modules:
            assert sys.modules[parent_key] is not _LOADED_MODS[mod_name]

    for required_path in (
        FIXTURE_PATH,
        LEGACY_T01_FIXTURE_PATH,
        PARENT_TEST_PATH,
        WORK_ITEM_SPEC_PATH,
        TESTS_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required_path.is_file(), f"missing required file: {required_path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e05",
        ROOT / "schemas",
        ROOT / "collectors",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_st01_preconditions_unsupported_dispositions_and_separate_outcomes() -> None:
    fixture = _load_json(FIXTURE_PATH)
    assert fixture["work_item"] == "UAD-E05-WP17-T02"
    assert fixture["issue"] == 439
    assert fixture["subtask"] == {"id": "UAD-E05-WP17-T02-ST01", "issue": 462}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["client_startup_or_install_runs"] is False
    assert pre["workload_operations_executed"] is False
    assert pre["network_access"] == "disabled"
    assert pre["legacy_v7_tcp_fallback"] is False
    assert pre["supported_platforms"] == ["linux", "macos", "windows"]
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["credentials_and_telemetry_excluded"] is True

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == set(EXPECTED_UNSUPPORTED_DISPOSITIONS.keys())
    for key, expected_disposition in EXPECTED_UNSUPPORTED_DISPOSITIONS.items():
        entry = unsupported[key]
        assert entry["disposition"] == expected_disposition, key
        assert entry["not_a_live_pass"] is True, key

    by_id = _cases_by_id(fixture["acceptance_cases"])
    assert tuple(by_id.keys()) == ALL_CASE_IDS
    for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        assert by_id[cid]["classification"] in {"negative", "boundary"}
        _assert_separate_non_live_case(by_id[cid])
    for cid in POSITIVE_CASE_IDS:
        assert by_id[cid]["classification"] == "positive"
        _assert_separate_non_live_case(by_id[cid])

    evidence = fixture["acceptance_evidence"]
    assert evidence["subtask"] == {"id": "UAD-E05-WP17-T02-ST01", "issue": 462}
    assert evidence["live_pass"] is False
    assert evidence["not_a_live_pass"] is True
    assert evidence["synthetic_replay_only"] is True
    assert evidence["client_startup_or_install_runs"] is False
    assert evidence["workload_operations_executed"] is False

    observations = evidence["case_observations"]
    assert len(observations) == len(ALL_CASE_IDS)
    for obs in observations:
        cid = obs["case_id"]
        case = by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert _resolve_ref(fixture, obs["input_preconditions_ref"]) == case["input_preconditions"]
        assert _resolve_ref(fixture, obs["expected_outcome_ref"]) == case["expected_outcome"]
        assert _resolve_ref(fixture, obs["failure_state_ref"]) == case["failure_state"]
        assert obs["observed_outcome"] == case["observed_outcome"]
        assert obs["observed_outcome"] is not case["expected_outcome"]


# ------------------------------------------------------------------ boundary cases


def test_st01_case_002_boundary_partial_snapshot_unknowns_redaction_and_null_time() -> None:
    fixture = _load_json(FIXTURE_PATH)
    case = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-TESTS-T02-002-PARTIAL-SNAPSHOT-EXPLICIT-UNKNOWN-AND-REDACTION"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_case(case)

    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    assert pre["platform"] in fixture["platforms"]
    probe_snapshot = copy.deepcopy(pre["snapshot"])
    for key, val in pre["redaction_probe_fields"]:
        probe_snapshot["info"][key] = val
    snapshot_before = copy.deepcopy(probe_snapshot)

    envelope = norm_mod.normalize_observation(probe_snapshot, copy.deepcopy(pre["context"]))
    assert probe_snapshot == snapshot_before, "normalize_observation mutated input snapshot"
    assert envelope_mod.schema_errors(envelope) == exp["schema_errors"]
    assert envelope_mod.semantic_errors(envelope) == exp["semantic_errors"]
    assert envelope["quality"]["state"] == exp["quality_state"]
    assert envelope["raw_value"]["redacted_keys"] == exp["expected_redacted_keys"]

    null_fields = sorted(
        item["field"]
        for item in envelope["normalized_value"]["hardware"]
        if item["value"] is None
    )
    assert null_fields == sorted(exp["null_hardware_fields"])

    rendered = json.dumps(
        {
            "raw_snapshot": envelope["raw_value"]["snapshot"],
            "normalized": envelope["normalized_value"],
        }
    )
    for token in exp["excluded_tokens"]:
        assert token not in rendered, token

    env_null = norm_mod.normalize_observation(probe_snapshot, copy.deepcopy(pre["null_observed_at_context"]))
    assert envelope_mod.validate(env_null) == []
    assert (env_null["observed_at"] is None) is exp["null_observed_at_preserved"]
    assert env_null["quality"]["state"] == exp["quality_state"]
    assert (
        env_null["normalized_value"]["health"]["disposition"]
        == exp["null_observed_at_health_disposition"]
    )
    assert (
        env_null["normalized_value"]["health"]["reason"]
        == exp["null_observed_at_health_reason"]
    )

    raw_bytes = attr_mod.canonical_json(envelope["raw_value"]["snapshot"])
    rec = attr_mod.build_attribution(env_null, raw_bytes)
    assert attr_mod.verify_audit(rec) == exp["verify_audit_problems"]

    assert fail["rejected"] is False
    assert fail["fabricated_unknowns"] is False
    assert fail["forbidden_keys_leaked"] is False
    assert obs["partial_and_redaction_verified"] is True


def test_st01_case_005_boundary_platform_limits_bounded_retry_and_resource_denials() -> None:
    fixture = _load_json(FIXTURE_PATH)
    case = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-TESTS-T02-005-PLATFORM-LIMITS-AND-TRANSIENT-RETRY-BOUNDED"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_case(case)

    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    supported = set(pre["supported_platforms"])
    assert supported == set(fixture["platforms"])
    for platform in pre["unsupported_platforms"]:
        assert platform not in supported
    assert (
        fixture["unsupported_platforms_or_permissions"]["unsupported_platforms_mobile_bsd"][
            "disposition"
        ]
        == exp["unsupported_platform_disposition"]
    )

    policy = pre["sync_retry_policy"]
    server = sync_mod.MockSyncServer()
    server.transient_failures_remaining = policy["transient_failures"]
    engine = sync_mod.SyncEngine(
        server,
        {"ce-active": "active"},
        base_seconds=policy["base_seconds"],
        max_backoff_seconds=policy["max_backoff_seconds"],
        max_attempts=policy["max_attempts"],
    )
    env = sync_mod.Envelope(sequence=1, envelope_id="env-retry-1", consent_event_id="ce-active")

    attempt_1 = engine.submit(env)
    attempt_2 = engine.retry_pending()[0]
    attempt_3 = engine.retry_pending()[0]
    assert attempt_1.kind == exp["attempt_1_kind"]
    assert attempt_2.kind == exp["attempt_2_kind"]
    assert attempt_3.kind == exp["attempt_3_kind"]
    assert attempt_3.reason == exp["attempt_3_reason"]
    assert server.records == {}

    backoffs = [
        sync_mod.backoff_seconds(
            attempt,
            base=policy["base_seconds"],
            cap=policy["max_backoff_seconds"],
        )
        for attempt in pre["backoff_attempts"]
    ]
    assert backoffs == exp["expected_backoff_seconds"]

    for scenario in pre["resource_deny_scenarios"]:
        decision = resource_mod.evaluate_policy(
            ceilings=_build_ceilings(scenario["ceilings"]),
            consent=copy.deepcopy(pre[scenario["consent_key"]]),
            request=resource_mod.ResourceRequest(**scenario["request"]),
            now=pre["now"],
        )
        assert decision.decision == exp["all_resource_decisions"], scenario["scenario"]
        assert decision.reason == scenario["expected_reason"], scenario["scenario"]
        assert decision.command_accepted is exp["command_accepted"]

    assert fail["transient_failures_observed"] == 3
    assert fail["bounded_retry_exhausted_quarantined"] is True
    assert fail["unsupported_platform_refused"] is True
    assert obs["bounds_and_retries_verified"] is True


# ------------------------------------------------------------------ negative cases


def test_st01_case_006_negative_absent_stopped_unsupported_and_unavailable_client() -> None:
    fixture = _load_json(FIXTURE_PATH)
    case = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-TESTS-T02-006-ABSENT-STOPPED-UNSUPPORTED-UNAVAILABLE-CLIENT"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_case(case)

    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    transport = gate_mod.MockTransport()
    observed_states: dict[str, str] = {}
    for probe in pre["probes"]:
        evidence_copy = copy.deepcopy(probe["evidence"])
        decision = client_mod.assess_client(evidence_copy)
        observed_states[probe["probe_id"]] = decision.state.value
        assert decision.state.value == probe["expected_state"], probe["probe_id"]
        if exp["all_side_effects_empty"]:
            assert decision.side_effects == ()
        if probe["probe_id"] == "unavailable_endpoint":
            assert str(client_mod.LEGACY_V7_TCP_PORT) in decision.reason
            assert exp["legacy_v7_tcp_fallback_attempted"] is False

    assert len(observed_states) == len(pre["probes"])
    assert transport.captured == exp["op_log"] == []

    assert fail["rejected"] is True
    assert fail["client_installed_or_started"] is False
    assert fail["fallback_transport_used"] is False
    assert obs["non_ready_states_verified"] is True


def test_st01_case_007_negative_origin_denied_quarantine_and_cross_tenant_refused() -> None:
    fixture = _load_json(FIXTURE_PATH)
    case = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-TESTS-T02-007-ORIGIN-DENIED-QUARANTINE-AND-CROSS-TENANT-REFUSED"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_case(case)

    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    decision = client_mod.assess_client(copy.deepcopy(pre["origin_denied_evidence"]))
    assert decision.state.value == exp["origin_denied_state"]
    assert list(decision.side_effects) == exp["origin_denied_side_effects"]
    assert "config.xml" in decision.reason

    server = sync_mod.MockSyncServer()
    engine = sync_mod.SyncEngine(
        server,
        {"ce-active": "active", "ce-revoked": "revoked"},
    )
    for item in pre["quarantine_envelopes"]:
        outcome = engine.submit(
            sync_mod.Envelope(
                sequence=item["sequence"],
                envelope_id=item["envelope_id"],
                consent_event_id=item["consent_event_id"],
            )
        )
        assert outcome.kind == exp["quarantine_kind"]
        assert outcome.reason == item["expected_reason"]
    assert server.records == {}

    happy_pre = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-TESTS-T02-001-HAPPY-SNAPSHOT-NORMALIZED-LINEAGE"
    ]["input_preconditions"]
    ctx = happy_pre["context"]
    store = prov_mod.ProvenanceStore()
    raw_ref = store.put_raw(
        ctx["tenant_id"],
        ctx["source_id"],
        ctx["source_record_id"],
        {"kind": "source_uri", "uri": "fah://127.0.0.1/api/websocket"},
        attr_mod.canonical_json(happy_pre["snapshot"]),
        {"tenant_id": ctx["tenant_id"], "purpose": "passive_discovery", "allowed_roles": ["auditor"]},
        True,
    )
    with pytest.raises(prov_mod.EvidenceInaccessible):
        store.get_raw(pre["cross_tenant_id"], "auditor", raw_ref["blob_id"])
    with pytest.raises(prov_mod.EvidenceInaccessible):
        store.get_raw(ctx["tenant_id"], pre["unauthorized_role"], raw_ref["blob_id"])

    env = norm_mod.normalize_observation(copy.deepcopy(happy_pre["snapshot"]), copy.deepcopy(ctx))
    env["raw_value"]["digest"] = pre["mismatched_digest"]
    with pytest.raises(attr_mod.AttributionError, match="digest mismatch"):
        attr_mod.build_attribution(env, attr_mod.canonical_json(happy_pre["snapshot"]))

    assert fail["rejected"] is True
    assert fail["fail_closed"] is True
    assert fail["config_xml_modified"] is False
    assert obs["permission_quarantine_isolation_verified"] is True


def test_st01_case_008_negative_mutating_ops_cmd_frames_and_malformed_refused() -> None:
    fixture = _load_json(FIXTURE_PATH)
    case = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-TESTS-T02-008-NO-WORK-MUTATING-OPS-CMD-FRAMES-AND-MALFORMED-REFUSED"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_case(case)

    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    fail = case["failure_state"]
    obs = case["observed_outcome"]

    transport = gate_mod.MockTransport()
    for op in sorted(gate_mod.FORBIDDEN_OPERATIONS):
        assert transport.attempt(op).value == exp["forbidden_ops_policy"], op
        with pytest.raises(gate_mod.DiscoveryGateError):
            gate_mod.assert_discovery_only(op)
    assert transport.attempt(pre["unverified_read_route"]).value == exp["unverified_read_policy"]
    assert transport.captured == exp["captured_op_log"] == []

    for cmd in fixture["no_work_assertion"]["forbidden_commands"]:
        assert client_mod.classify_cmd(cmd).value == exp["classify_cmd_policy"]
    for action in fixture["no_work_assertion"]["forbidden_state_actions"]:
        assert client_mod.is_forbidden_state_action(action) is True
        assert client_mod.classify_cmd("state", action).value == exp["classify_cmd_policy"]

    cmd_frame = copy.deepcopy(pre["cmd_frame"])
    with pytest.raises(client_mod.BoundaryError):
        client_mod.assert_passive_frame(cmd_frame)

    # Also replay cmd_frame and malformed_snapshots against telemetry contract.
    tel_cmd_parse = _parse_telemetry_isolated(cmd_frame, "2026-06-01T12:00:00Z")
    assert tel_cmd_parse["disposition"] == exp["telemetry_cmd_frame_disposition"]
    assert tel_cmd_parse["reason"] == exp["telemetry_cmd_frame_reason"]
    tel_cmd_redact = telemetry_mod.redact_telemetry(cmd_frame)
    assert tel_cmd_redact["disposition"] == exp["telemetry_cmd_frame_disposition"]
    assert tel_cmd_redact["reason"] == exp["telemetry_cmd_frame_reason"]

    for key in fixture["no_work_assertion"]["workload_command_keys"]:
        decision = resource_mod.evaluate_policy(
            ceilings={"cpu_threads": resource_mod.OwnerCeiling("cpu_threads", 4, True)},
            consent={"state": "active", "expires_at": "2026-06-02T00:00:00Z"},
            request={key: "synthetic-noop"},
            now="2026-06-01T12:00:00Z",
        )
        assert decision.decision == exp["workload_command_decision"], key
        assert decision.command_accepted is exp["command_accepted"], key

    for bad_snapshot in pre["malformed_snapshots"]:
        with pytest.raises(client_mod.BoundaryError):
            client_mod.validate_state_snapshot(copy.deepcopy(bad_snapshot))
        tel_bad = _parse_telemetry_isolated(copy.deepcopy(bad_snapshot), "2026-06-01T12:00:00Z")
        assert tel_bad["disposition"] == "refused"
        assert tel_bad["reason"] == "malformed_snapshot"

    happy_ctx = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-TESTS-T02-001-HAPPY-SNAPSHOT-NORMALIZED-LINEAGE"
    ]["input_preconditions"]["context"]
    with pytest.raises(ValueError, match="cross-family input rejected"):
        norm_mod.normalize_observation(pre["cross_family_boinc_xml"], copy.deepcopy(happy_ctx))

    telemetry_mod.assert_no_control_plane_imports()
    assert sorted(telemetry_mod.CONTROL_PLANE_MODULES & set(sys.modules)) == exp["control_plane_imports"]

    assert fail["rejected"] is True
    assert fail["rejected_pre_wire"] is True
    assert fail["cmd_frames_sent"] == 0
    assert obs["zero_work_and_malformed_refusals_verified"] is True


# ------------------------------------------------------------------ legacy T01 & safety


def test_st01_legacy_t01_negative_scenarios_and_no_work_boundary() -> None:
    t01 = _load_json(LEGACY_T01_FIXTURE_PATH)
    by_id = _cases_by_id(t01["scenarios"])

    for cid in LEGACY_T01_NEGATIVE_CASE_IDS:
        assert cid in by_id, cid
        assert by_id[cid]["kind"] == "negative", cid

    absent = client_mod.assess_client(by_id["fah_integration_absent_client"]["evidence"])
    assert absent.state.value == by_id["fah_integration_absent_client"]["expected"]["state"]
    assert absent.side_effects == ()

    unsupported = client_mod.assess_client(by_id["fah_integration_unsupported_state"]["evidence"])
    assert unsupported.state.value == by_id["fah_integration_unsupported_state"]["expected"]["state"]
    assert unsupported.side_effects == ()

    origin_denied = client_mod.assess_client(by_id["fah_integration_origin_rejected"]["evidence"])
    assert origin_denied.state.value == by_id["fah_integration_origin_rejected"]["expected"]["state"]
    assert origin_denied.side_effects == ()

    over_budget = resource_mod.evaluate_policy(
        ceilings={
            "cpu_threads": resource_mod.OwnerCeiling("cpu_threads", 4, True),
            "gpu_slots": resource_mod.OwnerCeiling("gpu_slots", 1, True),
        },
        consent={"state": "active", "expires_at": "2026-06-02T00:00:00Z"},
        request=resource_mod.ResourceRequest(cpu_threads=6),
        now="2026-06-01T12:00:00Z",
    )
    assert over_budget.decision == by_id["fah_integration_budget_over_ceiling"]["expected"]["decision"]
    assert (
        over_budget.command_accepted
        is by_id["fah_integration_budget_over_ceiling"]["expected"]["command_accepted"]
    )

    cmd_req = resource_mod.evaluate_policy(
        ceilings={"cpu_threads": resource_mod.OwnerCeiling("cpu_threads", 4, True)},
        consent={"state": "active", "expires_at": "2026-06-02T00:00:00Z"},
        request={"cmd": "set_gpu_mode", "value": 2},
        now="2026-06-01T12:00:00Z",
    )
    assert cmd_req.decision == by_id["fah_integration_workload_command_refused"]["expected"]["decision"]
    assert (
        cmd_req.command_accepted
        is by_id["fah_integration_workload_command_refused"]["expected"]["command_accepted"]
    )


def test_st01_three_collections_separation_offline_imports_and_zero_secrets() -> None:
    fixture = _load_json(FIXTURE_PATH)
    constraints = fixture["architectural_constraints"]
    assert constraints["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert constraints["unit_records_schema"] == "user_data"
    assert constraints["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert constraints["passive_discovery_separate_compute_opt_in"] is True
    assert constraints["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_collections_doc

    happy_pre = _cases_by_id(fixture["acceptance_cases"])[
        "FAH-TESTS-T02-001-HAPPY-SNAPSHOT-NORMALIZED-LINEAGE"
    ]["input_preconditions"]
    tel_res = _parse_telemetry_isolated(copy.deepcopy(happy_pre["snapshot"]), "2026-06-01T12:00:00Z")
    assert tel_res["disposition"] == "accepted"
    assert tel_res["record"]["collection"] == "user_data"

    for mod_name, mod_path in ST01_MODULE_SPECS:
        tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=str(mod_path))
        imported_roots: set[str] = set()
        imported_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_roots.add(alias.name.split(".")[0])
                    imported_modules.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_roots.add(node.module.split(".")[0])
                imported_modules.add(node.module)
        if mod_name == "uad_e05_wp17_t02_st01_source_provenance":
            # source_provenance uses urllib.parse.urlsplit purely for offline URI parsing.
            assert "urllib.request" not in imported_modules
            disallowed = FORBIDDEN_NETWORK_IMPORTS - {"urllib"}
            assert imported_roots.isdisjoint(disallowed), (mod_path.name, imported_roots & disallowed)
        else:
            assert imported_roots.isdisjoint(FORBIDDEN_NETWORK_IMPORTS), (
                mod_path.name,
                imported_roots & FORBIDDEN_NETWORK_IMPORTS,
            )

    for fixture_path in (FIXTURE_PATH, LEGACY_T01_FIXTURE_PATH):
        raw = fixture_path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(raw), (fixture_path.name, pattern.pattern)
        keys = _collect_keys(json.loads(raw))
        assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS), (
            fixture_path.name,
            keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS,
        )
