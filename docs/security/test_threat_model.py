"""Pytest contract checks for the E16 security threat model (#1155 / UAD-E16-WP01-T01).

Targets Python 3.12 with the standard library only; the sole test dependency
is pytest itself. Fixture under test: tests/fixtures/security/threat-model.json
(paired with docs/security/threat-model.md).

Coverage map:
  - all six flows (enrollment, collection, ingestion, storage, administration,
    release) carry a trust boundary, owner, threat, mitigation, and residual
    risk decision
  - crossings mark tenant/device IDs, timestamps, and source evidence without
    copying raw values
  - passive discovery is strictly separated from consented workload execution
    and fails closed at the execution boundary
  - the fixture is synthetic: zero PII, serials, secrets, or raw payload copies
  - unsupported or permission-denied platforms fail closed and are never
    marked safe by default
  - fictional reconnect, tenant-mismatch, and dormant-integration scenarios
    resolve against the data-flow model
"""

from __future__ import annotations

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent          # docs/security
ROOT = HERE.parents[1]                          # repository root
FIXTURE = ROOT / "tests/fixtures/security/threat-model.json"
OBSERVATIONS = ROOT / "tests/fixtures/observations/dual-source.json"

EXPECTED_FLOW_IDS = {
    "flow_enrollment",
    "flow_collection",
    "flow_ingestion",
    "flow_storage",
    "flow_administration",
    "flow_release",
}
REQUIRED_FLOW_FIELDS = (
    "trust_boundary",
    "owner",
    "threat",
    "mitigation",
    "residual_risk_decision",
)
FLOWS_CARRYING_TENANT_OR_DEVICE_ID = EXPECTED_FLOW_IDS - {"flow_release"}
SECRET_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private key block"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), "GitHub token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), "Slack token"),
    (re.compile(r"\bsk[-_]live_[A-Za-z0-9]{10,}"), "Stripe live key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "JWT"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "email address"),
    (re.compile(r"[^0-9a-fA-F][0-9a-fA-F]{32}[^0-9a-fA-F]"), "undashed hex serial"),
)


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _model() -> dict:
    return _load(FIXTURE)


def test_six_flows_each_with_boundary_owner_threat_mitigation_decision():
    model = _model()
    flows = {flow["flow_id"]: flow for flow in model["flows"]}
    assert set(flows) == EXPECTED_FLOW_IDS, "exactly the six end-to-end flows"
    for flow_id, flow in flows.items():
        for field in REQUIRED_FLOW_FIELDS:
            assert flow.get(field), f"{flow_id}: missing {field}"
        assert flow.get("severity") in {"low", "medium", "high", "critical"}, flow_id


def test_crossings_mark_ids_timestamps_and_source_evidence():
    model = _model()
    for flow in model["flows"]:
        flow_id, meta = flow["flow_id"], flow["crossing_metadata"]
        assert meta["identifiers"], f"{flow_id}: no identifiers marked at crossing"
        assert meta["timestamps"], f"{flow_id}: no timestamps marked at crossing"
        assert meta["source_evidence"], f"{flow_id}: no source evidence marked at crossing"
        if flow_id in FLOWS_CARRYING_TENANT_OR_DEVICE_ID:
            marked = set(meta["identifiers"])
            assert marked & {"tenant_id", "device_id"}, \
                f"{flow_id}: crossing carries neither tenant_id nor device_id"


def test_zero_raw_value_copying():
    model = _model()
    for flow in model["flows"]:
        assert flow["crossing_metadata"]["raw_values_copied"] is False, \
            f"{flow['flow_id']}: raw values copied at crossing"
    text = FIXTURE.read_text(encoding="utf-8")
    assert '"raw_value"' not in text, "raw_value payload embedded in fixture"
    assert "Example CPU A" not in text, "raw observation payload copied into fixture"
    assert "logical_cpus" not in text and "threads" not in text


def test_passive_only_boundary_and_fail_closed_execution():
    model = _model()
    walks = model["source_transition_walks"]
    assert walks, "missing source transition walks"
    for walk in walks:
        kind = walk["source_kind"]
        assert walk["workload_started_during_discovery"] is False, kind
        for stage in walk["transitions"]:
            if stage["stage"] != "execution_boundary":
                assert stage["writes_or_starts_workload"] is False, (kind, stage["stage"])
        execution = [s for s in walk["transitions"]
                     if s["stage"] == "execution_boundary"]
        assert execution, f"{kind}: missing execution_boundary stage"
        for stage in execution:
            assert stage["opt_in_present"] is False, kind
            assert stage["compute_credential_present"] is False, kind
            assert stage["outcome"] == "blocked_fail_closed", kind


def test_fixture_is_synthetic_without_pii_serials_or_secrets():
    model = _model()
    assert model["synthetic_only"] is True
    assert model["contains_real_pii_or_serials"] is False
    text = FIXTURE.read_text(encoding="utf-8")
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(text), f"fixture contains {label}"


def test_device_ids_match_synthetic_observation_fixture():
    observations = _load(OBSERVATIONS)
    synthetic_device_ids = {record["device_id"] for record in observations}
    assert len(synthetic_device_ids) == 1
    model = _model()
    for walk in model["source_transition_walks"]:
        assert walk["device_id"] in synthetic_device_ids, walk["source_kind"]
    for scenario in model["scenario_reviews"]:
        if "device_id" in scenario:  # dormant integration paths are device-less
            assert scenario["device_id"] in synthetic_device_ids, scenario["scenario_id"]


def test_fail_closed_unsupported_and_denied_platforms():
    model = _model()
    reviews = model["unknown_capability_reviews"]
    kinds = {review["kind"] for review in reviews}
    assert "unsupported_platform" in kinds, "no unsupported platform reviewed"
    assert "unavailable_permission" in kinds, "no permission-denied case reviewed"
    for review in reviews:
        assert review["marked_safe_by_default"] is False, review["case_id"]
        assert review["fail_closed"] is True, review["case_id"]
        assert review["capability_status"] in {
            "unsupported", "limited_by_os_permissions", "not_yet_verified"}, review["case_id"]
        assert review["owner"] and review["decision_gate"], review["case_id"]


def test_scenario_reviews_against_data_flow():
    model = _model()
    by_id = {scenario["scenario_id"]: scenario for scenario in model["scenario_reviews"]}
    assert set(by_id) == {
        "collector_reconnect", "tenant_mismatch", "dormant_integration_path"}
    reconnect = by_id["collector_reconnect"]
    assert reconnect["token_revoked"] is False
    assert reconnect["expected_outcome"] == (
        "accepted_idempotent_replay_without_duplicate_or_workload_start")
    assert reconnect["workload_started"] is False
    mismatch = by_id["tenant_mismatch"]
    assert mismatch["expected_outcome"] == "rejected_fail_closed_403_zero_writes"
    assert mismatch["writes_performed"] == 0
    dormant = by_id["dormant_integration_path"]
    assert dormant["enabled_by_default"] is False
    assert dormant["credentials_provisioned"] is False
    assert dormant["expected_outcome"] == "blocked_capability_disabled_fail_closed"
    assert dormant["outbound_calls_made"] == 0


def test_flow_boundaries_reference_declared_trust_boundaries():
    model = _model()
    declared = {boundary.split(":")[0] for boundary in model["trust_boundaries"]}
    assert len(declared) == 6
    for flow in model["flows"]:
        tokens = [token.strip() for token in flow["trust_boundary"].split("->")]
        for token in tokens:
            assert any(token.startswith(prefix) for prefix in declared), \
                f"{flow['flow_id']}: undeclared trust boundary {token}"


def test_markdown_doc_models_all_six_flows():
    doc = (HERE / "threat-model.md").read_text(encoding="utf-8")
    for flow_id in EXPECTED_FLOW_IDS:
        assert flow_id in doc, f"threat-model.md does not model {flow_id}"
    assert "passive" in doc.lower()
    assert "fail closed" in doc.lower() or "fail-closed" in doc.lower()
