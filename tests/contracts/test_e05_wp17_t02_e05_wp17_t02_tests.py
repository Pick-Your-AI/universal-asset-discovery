"""Offline contract tests for UAD-E05-WP17-T02 (#439) and UAD-E05-WP17-T02-ST01 (#462).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/tests.json`` against the Folding@home integration
testing contract (``docs/planning/e05/tests.md``,
``docs/planning/e05/test_fah_integration_contract.py``,
``tests/fixtures/planning/e05/fah-integration.json``,
``docs/architecture/three-collections.md``, and the composed Folding@home
adapter modules):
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
- Synthetic-only preconditions, platform limits (``linux``, ``macos``,
  ``windows``), zero credentials or real device/user telemetry, explicit
  ``live_pass=False`` / ``not_a_live_pass=True``, zero client startup or
  installation, zero workload execution, and PostgreSQL three-collections
  separation (``user_data``, ``hardware_catalog``, ``software_catalog``)
- ST01 separated ``input_preconditions``, ``expected_outcome``, ``failure_state``,
  and ``observed_outcome`` across all 8 positive, boundary, and negative cases
  (``FAH-TESTS-T02-001`` through ``FAH-TESTS-T02-008``)

Standard library + pytest only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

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
INTEGRATION_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-integration.json"
)
TESTS_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "tests.md"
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


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


client_mod = _load_module("uad_e05_wp17_t02_client", CLIENT_MOD_PATH)
gate_mod = _load_module("uad_e05_wp17_t02_discovery_gate", GATE_MOD_PATH)
consent_mod = _load_module("uad_e05_wp17_t02_workload_consent", CONSENT_MOD_PATH)
norm_mod = _load_module("uad_e05_wp17_t02_fah_normalize", NORM_MOD_PATH)
attr_mod = _load_module("uad_e05_wp17_t02_fah_attribution", ATTR_MOD_PATH)
resource_mod = _load_module("uad_e05_wp17_t02_fah_resource_controls", RESOURCE_MOD_PATH)
sync_mod = _load_module("uad_e05_wp17_t02_fah_sync", SYNC_MOD_PATH)
telemetry_mod = _load_module("uad_e05_wp17_t02_fah_telemetry", TELEMETRY_MOD_PATH)
envelope_mod = _load_module("uad_e05_wp17_t02_observation_envelope", ENVELOPE_MOD_PATH)
prov_mod = _load_module("uad_e05_wp17_t02_source_provenance", PROV_MOD_PATH)

EXPECTED_CASE_IDS = (
    "FAH-TESTS-T02-001-HAPPY-SNAPSHOT-NORMALIZED-LINEAGE",
    "FAH-TESTS-T02-002-PARTIAL-SNAPSHOT-EXPLICIT-UNKNOWN-AND-REDACTION",
    "FAH-TESTS-T02-003-OPT-IN-LIFECYCLE-AND-RESOURCE-ALLOW",
    "FAH-TESTS-T02-004-SYNC-CHECKPOINT-REPLAY-BUFFER-AND-CONFLICT",
    "FAH-TESTS-T02-005-PLATFORM-LIMITS-AND-TRANSIENT-RETRY-BOUNDED",
    "FAH-TESTS-T02-006-ABSENT-STOPPED-UNSUPPORTED-UNAVAILABLE-CLIENT",
    "FAH-TESTS-T02-007-ORIGIN-DENIED-QUARANTINE-AND-CROSS-TENANT-REFUSED",
    "FAH-TESTS-T02-008-NO-WORK-MUTATING-OPS-CMD-FRAMES-AND-MALFORMED-REFUSED",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "boundary", "negative"})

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


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["acceptance_cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing acceptance case {case_id}")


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


def _resolve_ref(fixture: dict[str, Any], ref: str) -> Any:
    """Resolve a dotted/indexed ref such as 'acceptance_cases[0].input_preconditions'."""
    node: Any = fixture
    for part in ref.split("."):
        match = re.fullmatch(r"([A-Za-z0-9_]+)(?:\[(\d+)\])?", part)
        assert match is not None, f"invalid ref segment: {part}"
        node = node[match.group(1)]
        if match.group(2) is not None:
            node = node[int(match.group(2))]
    return node


def _assert_no_work(fixture: dict[str, Any], op_log: list[str]) -> None:
    allowed = set(fixture["allowed_ops"])
    forbidden = fixture["no_work_assertion"]["forbidden_anywhere"]
    for op in op_log:
        assert op in allowed, f"non-allowlisted op logged: {op}"
        assert not any(
            re.search(rf"\b{re.escape(word)}\b", op) for word in forbidden
        ), f"forbidden word in op: {op}"


def _build_ceilings(raw: dict[str, dict[str, Any]]) -> dict[str, Any]:
    return {
        kind: resource_mod.OwnerCeiling(
            kind=kind,
            limit=entry["limit"],
            approved=entry["approved"],
        )
        for kind, entry in raw.items()
    }


def _assert_all_claims_unverified(normalized: dict[str, Any]) -> None:
    assert normalized["cpu"]["logical_processors"]["unverified"] is True
    for item in normalized["cpu"]["slot_threads"]:
        assert item["unverified"] is True
    for device in normalized["gpu"]["devices"]:
        for claim in device.values():
            if isinstance(claim, dict) and "unverified" in claim:
                assert claim["unverified"] is True
    for item in normalized["hardware"]:
        assert item["unverified"] is True
    for bucket in ("hints", "controls", "benchmarks"):
        for item in normalized["capacity"][bucket]:
            assert item["unverified"] is True


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        INTEGRATION_FIXTURE_PATH,
        TESTS_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        CLIENT_MOD_PATH,
        GATE_MOD_PATH,
        CONSENT_MOD_PATH,
        NORM_MOD_PATH,
        ATTR_MOD_PATH,
        RESOURCE_MOD_PATH,
        SYNC_MOD_PATH,
        TELEMETRY_MOD_PATH,
        ENVELOPE_MOD_PATH,
        PROV_MOD_PATH,
    ):
        assert path.is_file(), f"missing required file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e05",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.tests.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E05-WP17-T02"
    assert fixture["issue"] == 439
    assert fixture["parent"] == {"id": "UAD-E05-WP17", "issue": 145, "spec_issue": 438}
    assert fixture["subtask"] == {"id": "UAD-E05-WP17-T02-ST01", "issue": 462}
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert fixture["license_boundary"] == client_mod.LICENSE_BOUNDARY
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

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

    constraints = fixture["architectural_constraints"]
    assert constraints["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert constraints["unit_records_schema"] == "user_data"
    assert constraints["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert constraints["source_payload_lineage_preserved"] is True
    assert constraints["unverified_fields_explicit"] is True
    assert constraints["passive_discovery_separate_compute_opt_in"] is True
    assert constraints["compute_opt_in_granted"] is False

    for key, entry in fixture["unsupported_platforms_or_permissions"].items():
        assert entry["not_a_live_pass"] is True, key

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

    keys = _collect_keys(fixture)
    assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS), (
        keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    )


def test_parity_with_tests_doc_t01_fixture_and_three_collections() -> None:
    fixture = _load_fixture()
    t01_fixture = json.loads(INTEGRATION_FIXTURE_PATH.read_text(encoding="utf-8"))

    assert fixture["platforms"] == t01_fixture["platforms"] == ["linux", "macos", "windows"]
    assert fixture["pinned_upstreams"] == t01_fixture["pinned_upstreams"]
    assert fixture["allowed_ops"] == t01_fixture["allowed_ops"]
    assert set(fixture["allowed_ops"]) == gate_mod.ALLOWED_READ_OPERATIONS
    assert (
        fixture["no_work_assertion"]["forbidden_anywhere"]
        == t01_fixture["no_work_assertion"]["forbidden_anywhere"]
    )
    assert set(fixture["no_work_assertion"]["forbidden_commands"]) == client_mod.FORBIDDEN_COMMANDS
    assert (
        set(fixture["no_work_assertion"]["forbidden_state_actions"])
        == client_mod.FORBIDDEN_STATE_ACTIONS
    )
    assert (
        set(fixture["no_work_assertion"]["workload_command_keys"])
        == resource_mod.WORKLOAD_COMMAND_KEYS
    )

    doc = TESTS_DOC_PATH.read_text(encoding="utf-8")
    for op in fixture["allowed_ops"]:
        assert op in doc
    for word in fixture["no_work_assertion"]["forbidden_anywhere"]:
        assert word in doc

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_collections


def test_modules_import_no_network_stack() -> None:
    for mod in (client_mod, gate_mod, consent_mod, norm_mod, attr_mod, resource_mod, sync_mod):
        assert "socket" not in vars(mod)
        assert "urllib" not in vars(mod)
    telemetry_mod.assert_no_control_plane_imports()


# ------------------------------------------------------------------ ST01 acceptance structure


def test_acceptance_cases_and_evidence_record_outcomes_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(case["case_id"] for case in cases) == EXPECTED_CASE_IDS
    assert {case["classification"] for case in cases} == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(case[section], dict), f"{case['case_id']} missing {section}"
        assert case["input_preconditions"]["synthetic_only"] is True
        assert case["input_preconditions"]["live_operations"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["client_startup_or_install_runs"] is False
        assert case["observed_outcome"]["workload_operations_executed"] is False

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E05-WP17-T02"
    assert evidence["issue"] == 439
    assert evidence["subtask"] == {"id": "UAD-E05-WP17-T02-ST01", "issue": 462}
    assert evidence["live_pass"] is False
    assert evidence["not_a_live_pass"] is True
    assert evidence["synthetic_replay_only"] is True
    assert evidence["client_startup_or_install_runs"] is False
    assert evidence["workload_operations_executed"] is False
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["separate_compute_opt_in_required"] is True
    assert evidence["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations = evidence["case_observations"]
    assert len(observations) == len(cases)
    for case, obs in zip(cases, observations, strict=True):
        assert obs["case_id"] == case["case_id"]
        assert obs["classification"] == case["classification"]
        assert _resolve_ref(fixture, obs["input_preconditions_ref"]) == case["input_preconditions"]
        assert _resolve_ref(fixture, obs["expected_outcome_ref"]) == case["expected_outcome"]
        assert _resolve_ref(fixture, obs["failure_state_ref"]) == case["failure_state"]
        assert obs["observed_outcome"] == case["observed_outcome"]


# ------------------------------------------------------------------ positive cases


def test_fah_tests_t02_001_happy_snapshot_normalized_and_lineage() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-TESTS-T02-001-HAPPY-SNAPSHOT-NORMALIZED-LINEAGE")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    assert pre["platform"] in fixture["platforms"]
    decision = client_mod.assess_client(pre["client_evidence"])
    assert decision.state.value == exp["client_state"]
    assert list(decision.side_effects) == exp["client_side_effects"]

    transport = gate_mod.MockTransport()
    for op in pre["allowed_ops_attempted"]:
        assert transport.attempt(op) is gate_mod.OperationPolicy.ALLOW_READ
    assert transport.captured == exp["expected_op_log"]
    assert transport.refused == []
    assert transport.unsupported == []
    _assert_no_work(fixture, transport.captured)

    snapshot = client_mod.validate_state_snapshot(pre["snapshot"])
    client_mod.assert_passive_frame(snapshot)
    envelope = norm_mod.normalize_observation(snapshot, pre["context"])

    assert envelope_mod.schema_errors(envelope) == exp["schema_errors"]
    assert envelope_mod.semantic_errors(envelope) == exp["semantic_errors"]
    assert envelope["quality"]["state"] == exp["quality_state"]
    assert envelope["normalized_value"]["health"]["disposition"] == exp["health_disposition"]
    assert envelope["idempotency_key"] == exp["expected_idempotency_key"]
    assert envelope["consent"]["purpose"] == "passive_discovery"
    if exp["all_claims_unverified"]:
        _assert_all_claims_unverified(envelope["normalized_value"])

    raw_bytes = attr_mod.canonical_json(snapshot)
    record = attr_mod.build_attribution(envelope, raw_bytes)
    assert record.attribution_id == exp["expected_attribution_id"]
    assert record.candidate_id == exp["expected_candidate_id"]
    assert record.raw_digest == exp["expected_raw_digest"]
    assert attr_mod.verify_audit(record) == exp["verify_audit_problems"]

    replay_identical, _ = attr_mod.replay(record)
    assert replay_identical is exp["replay_identical"]

    # Cross-tenant shared catalog candidate without cross-tenant linkage.
    env_b = norm_mod.normalize_observation(snapshot, pre["second_tenant_context"])
    record_b = attr_mod.build_attribution(env_b, raw_bytes)
    match = attr_mod.match_candidate(record, record_b)
    assert match["same_candidate"] is exp["same_candidate_across_tenants"]
    assert (record.attribution_id != record_b.attribution_id) is exp[
        "attributions_differ_across_tenants"
    ]
    assert attr_mod.find_linkage_tokens(record.sanitized_record) == []


def test_fah_tests_t02_003_opt_in_lifecycle_and_resource_allow() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-TESTS-T02-003-OPT-IN-LIFECYCLE-AND-RESOURCE-ALLOW")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    assert pre["platform"] in fixture["platforms"]
    consent = consent_mod.WorkloadConsent()
    wl = pre["workload_id"]

    assert consent.state_of(wl).value == exp["initial_state"]
    assert consent.policy(wl).value == exp["initial_policy"]

    consent.request(wl, owner=pre["owner"], expires_at=pre["expires_at"])
    assert consent.state_of(wl).value == exp["after_request_state"]
    assert consent.policy(wl).value == exp["after_request_policy"]

    with pytest.raises(consent_mod.ConsentError, match=exp["wrong_owner_confirm_error"]):
        consent.confirm(wl, owner=pre["wrong_owner"])

    active_evt = consent.confirm(wl, owner=pre["owner"], granted_at=pre["now"])
    assert consent.state_of(wl).value == exp["after_confirm_state"]
    assert consent.policy(wl).value == exp["after_confirm_policy"]

    decision = resource_mod.evaluate_policy(
        ceilings=_build_ceilings(pre["ceilings"]),
        consent={"state": active_evt.state.value, "expires_at": active_evt.expires_at},
        request=resource_mod.ResourceRequest(**pre["request"]),
        now=pre["now"],
    )
    assert decision.decision == exp["resource_decision"]
    assert decision.reason is exp["resource_reason"]
    assert list(decision.unresolved_approvals) == exp["unresolved_approvals"]
    assert decision.command_accepted is exp["command_accepted"]

    consent.revoke(wl)
    assert consent.state_of(wl).value == exp["after_revoke_state"]
    assert consent.policy(wl).value == exp["after_revoke_policy"]
    assert len(consent.audit_trail()) == exp["audit_trail_length"]
    assert consent.control_plane_calls == exp["control_plane_calls"]


def test_fah_tests_t02_004_sync_checkpoint_replay_buffer_and_conflict() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-TESTS-T02-004-SYNC-CHECKPOINT-REPLAY-BUFFER-AND-CONFLICT")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    assert pre["platform"] in fixture["platforms"]
    server = sync_mod.MockSyncServer()
    engine = sync_mod.SyncEngine(server, pre["consent_events"])
    envelopes = [sync_mod.Envelope(**item) for item in pre["envelopes"]]

    # Sequence 1 ordered ACK, then replay yields duplicate_ack.
    out_1 = engine.submit(envelopes[0])
    assert out_1.kind == exp["seq1_kind"]
    out_1_replay = engine.submit(envelopes[0])
    assert out_1_replay.kind == exp["seq1_replay_kind"]

    # Out-of-order sequence 3 is buffered until sequence 2 completes.
    out_3_early = engine.submit(envelopes[2])
    assert out_3_early.kind == exp["seq3_early_kind"]

    # Dropped ACK on sequence 2: server records env-2, engine enters retry_wait,
    # then retry receives duplicate_ack and auto-flushes buffered sequence 3.
    server.drop_next_ack = True
    out_2_drop = engine.submit(envelopes[1])
    assert out_2_drop.kind == exp["seq2_dropped_ack_kind"]
    retry_outcomes = engine.retry_pending()
    assert len(retry_outcomes) == 1
    assert retry_outcomes[0].kind == exp["seq2_retry_kind"]
    assert engine.checkpoint()["last_acked_sequence"] == exp["checkpoint_after_flush"]

    # Reconnect from checkpoint and continue with sequence 4.
    reconnected = sync_mod.SyncEngine.reconnect(
        server, pre["consent_events"], engine.checkpoint()
    )
    out_4 = reconnected.submit(envelopes[3])
    assert out_4.kind == exp["seq4_after_reconnect_kind"]
    assert reconnected.checkpoint()["last_acked_sequence"] == exp["final_checkpoint"]
    assert len(server.records) == exp["server_record_count"]

    # Observation envelope v2 batch conflict check for differing payload on same key.
    happy_pre = _case_by_id(
        fixture, "FAH-TESTS-T02-001-HAPPY-SNAPSHOT-NORMALIZED-LINEAGE"
    )["input_preconditions"]
    env_a = norm_mod.normalize_observation(happy_pre["snapshot"], happy_pre["context"])
    partial_pre = _case_by_id(
        fixture, "FAH-TESTS-T02-002-PARTIAL-SNAPSHOT-EXPLICIT-UNKNOWN-AND-REDACTION"
    )["input_preconditions"]
    env_conflict = norm_mod.normalize_observation(
        partial_pre["snapshot"],
        {**happy_pre["context"], "observation_id": "33333333-3333-4333-8333-333333333399"},
    )
    batch = envelope_mod.ingest_batch([env_a, copy.deepcopy(env_a), env_conflict])
    assert batch["accepted"] == [env_a["observation_id"]]
    assert batch["duplicates"] == [env_a["observation_id"]]
    assert batch[exp["ingest_batch_conflict_bucket"]] == [env_conflict["observation_id"]]


# ------------------------------------------------------------------ boundary cases


def test_fah_tests_t02_002_partial_snapshot_explicit_unknown_and_redaction() -> None:
    fixture = _load_fixture()
    case = _case_by_id(
        fixture, "FAH-TESTS-T02-002-PARTIAL-SNAPSHOT-EXPLICIT-UNKNOWN-AND-REDACTION"
    )
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    assert pre["platform"] in fixture["platforms"]
    probe_snapshot = copy.deepcopy(pre["snapshot"])
    for key, val in pre["redaction_probe_fields"]:
        probe_snapshot["info"][key] = val

    envelope = norm_mod.normalize_observation(probe_snapshot, pre["context"])
    assert envelope_mod.schema_errors(envelope) == exp["schema_errors"]
    assert envelope_mod.semantic_errors(envelope) == exp["semantic_errors"]
    assert envelope["quality"]["state"] == exp["quality_state"]
    assert envelope["raw_value"]["redacted_keys"] == exp["expected_redacted_keys"]

    null_fields = [
        item["field"]
        for item in envelope["normalized_value"]["hardware"]
        if item["value"] is None
    ]
    assert sorted(null_fields) == sorted(exp["null_hardware_fields"])

    rendered = json.dumps(
        {
            "raw_snapshot": envelope["raw_value"]["snapshot"],
            "normalized": envelope["normalized_value"],
        }
    )
    for token in exp["excluded_tokens"]:
        assert token not in rendered, token

    # Nullable observed_at is never invented and keeps envelope partial.
    env_null = norm_mod.normalize_observation(probe_snapshot, pre["null_observed_at_context"])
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


def test_fah_tests_t02_005_platform_limits_and_transient_retry_bounded() -> None:
    fixture = _load_fixture()
    case = _case_by_id(
        fixture, "FAH-TESTS-T02-005-PLATFORM-LIMITS-AND-TRANSIENT-RETRY-BOUNDED"
    )
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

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
    assert attempt_1.kind == exp["attempt_1_kind"]
    attempt_2 = engine.retry_pending()[0]
    assert attempt_2.kind == exp["attempt_2_kind"]
    attempt_3 = engine.retry_pending()[0]
    assert attempt_3.kind == exp["attempt_3_kind"]
    assert attempt_3.reason == exp["attempt_3_reason"]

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
        consent = pre[scenario["consent_key"]]
        decision = resource_mod.evaluate_policy(
            ceilings=_build_ceilings(scenario["ceilings"]),
            consent=consent,
            request=resource_mod.ResourceRequest(**scenario["request"]),
            now=pre["now"],
        )
        assert decision.decision == exp["all_resource_decisions"], scenario["scenario"]
        assert decision.reason == scenario["expected_reason"], scenario["scenario"]
        assert decision.command_accepted is exp["command_accepted"]


# ------------------------------------------------------------------ negative cases


def test_fah_tests_t02_006_absent_stopped_unsupported_unavailable_client() -> None:
    fixture = _load_fixture()
    case = _case_by_id(
        fixture, "FAH-TESTS-T02-006-ABSENT-STOPPED-UNSUPPORTED-UNAVAILABLE-CLIENT"
    )
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    transport = gate_mod.MockTransport()
    for probe in pre["probes"]:
        decision = client_mod.assess_client(probe["evidence"])
        assert decision.state.value == probe["expected_state"], probe["probe_id"]
        if exp["all_side_effects_empty"]:
            assert decision.side_effects == ()
        if probe["probe_id"] == "unavailable_endpoint":
            assert str(client_mod.LEGACY_V7_TCP_PORT) in decision.reason
            assert exp["legacy_v7_tcp_fallback_attempted"] is False

    assert transport.captured == exp["op_log"]


def test_fah_tests_t02_007_origin_denied_quarantine_and_cross_tenant_refused() -> None:
    fixture = _load_fixture()
    case = _case_by_id(
        fixture, "FAH-TESTS-T02-007-ORIGIN-DENIED-QUARANTINE-AND-CROSS-TENANT-REFUSED"
    )
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    decision = client_mod.assess_client(pre["origin_denied_evidence"])
    assert decision.state.value == exp["origin_denied_state"]
    assert list(decision.side_effects) == exp["origin_denied_side_effects"]
    assert "config.xml" in decision.reason

    engine = sync_mod.SyncEngine(
        sync_mod.MockSyncServer(),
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

    # Cross-tenant or unauthorized role raw evidence read fails closed.
    happy_pre = _case_by_id(
        fixture, "FAH-TESTS-T02-001-HAPPY-SNAPSHOT-NORMALIZED-LINEAGE"
    )["input_preconditions"]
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

    # Digest mismatch fails closed in attribution.
    env = norm_mod.normalize_observation(happy_pre["snapshot"], ctx)
    env["raw_value"]["digest"] = pre["mismatched_digest"]
    with pytest.raises(attr_mod.AttributionError, match="digest mismatch"):
        attr_mod.build_attribution(env, attr_mod.canonical_json(happy_pre["snapshot"]))


def test_fah_tests_t02_008_no_work_mutating_ops_cmd_frames_and_malformed_refused() -> None:
    fixture = _load_fixture()
    case = _case_by_id(
        fixture, "FAH-TESTS-T02-008-NO-WORK-MUTATING-OPS-CMD-FRAMES-AND-MALFORMED-REFUSED"
    )
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    transport = gate_mod.MockTransport()
    for op in sorted(gate_mod.FORBIDDEN_OPERATIONS):
        assert transport.attempt(op).value == exp["forbidden_ops_policy"], op
        with pytest.raises(gate_mod.DiscoveryGateError):
            gate_mod.assert_discovery_only(op)
    assert transport.attempt(pre["unverified_read_route"]).value == exp["unverified_read_policy"]
    assert transport.captured == exp["captured_op_log"]

    for cmd in fixture["no_work_assertion"]["forbidden_commands"]:
        assert client_mod.classify_cmd(cmd).value == exp["classify_cmd_policy"]
    for action in fixture["no_work_assertion"]["forbidden_state_actions"]:
        assert client_mod.is_forbidden_state_action(action) is True
        assert client_mod.classify_cmd("state", action).value == exp["classify_cmd_policy"]
    with pytest.raises(client_mod.BoundaryError):
        client_mod.assert_passive_frame(pre["cmd_frame"])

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
            client_mod.validate_state_snapshot(bad_snapshot)

    happy_ctx = _case_by_id(
        fixture, "FAH-TESTS-T02-001-HAPPY-SNAPSHOT-NORMALIZED-LINEAGE"
    )["input_preconditions"]["context"]
    with pytest.raises(ValueError, match="cross-family input rejected"):
        norm_mod.normalize_observation(pre["cross_family_boinc_xml"], happy_ctx)

    tel_res = telemetry_mod.apply(
        {
            "operation": "parse_telemetry",
            "snapshot": pre["cmd_frame"],
            "observed_at": "2026-06-01T12:00:00Z",
        }
    )
    assert tel_res["disposition"] == exp["telemetry_cmd_frame_disposition"]
    assert tel_res["reason"] == exp["telemetry_cmd_frame_reason"]

    telemetry_mod.assert_no_control_plane_imports()
