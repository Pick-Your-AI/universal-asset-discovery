"""Contract tests for UAD-E01-WP14-T02 (#224) and UAD-E01-WP14-T02-ST01 (#262).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/functional.json` against the functional requirements
contract (`docs/planning/e01/functional.md`, `docs/architecture/three-collections.md`,
and parent module `docs/planning/e01/test_e01_specify_functional_requirements_inputs_expected.py`):
- Metadata, preconditions, synthetic-only hygiene, zero credentials/telemetry, and
  explicit `live_pass: false`
- Six lifecycle phases (`consent`, `inventory`, `normalization`, `catalog_match`,
  `correction`, `export`) and all 12 feature-to-requirement-ID mappings with
  explicit out-of-scope failure responses
- End-to-end synthetic success journey (`SYNTH-E2E-SUCCESS`) across all six phases
- Deterministic per-phase degraded, refusal, and boundary cases with separate
  recording of `input`, `expected`, `observed`, and `failure_state`
- Three-collection isolation (`user_data`, `hardware_catalog`, `software_catalog`),
  raw provenance preservation, explicit unknown/unverified states, and separate
  compute opt-in gate

Python stdlib only (>= 3.12); 100% offline.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "functional.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "functional.md"
PARENT_TEST_PATH = (
    ROOT / "docs" / "planning" / "e01" / "test_e01_specify_functional_requirements_inputs_expected.py"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

OBSERVED_NOTE = "synthetic_offline_replay_only_not_live_pass"
ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
SYNTHETIC_MARKERS = ("synthetic", "example", "placeholder", "fake", "test")

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)


def _load_parent_module() -> Any:
    """Load parent T01 contract module with sys.modules registered pre-exec."""
    mod_name = "e01_wp14_t01_functional"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _walk_items(node: Any) -> list[tuple[str | None, Any]]:
    items: list[tuple[str | None, Any]] = []
    if isinstance(node, dict):
        for k, v in node.items():
            items.append((str(k), v))
            items.extend(_walk_items(v))
    elif isinstance(node, list):
        for elem in node:
            items.extend(_walk_items(elem))
    return items


def _strip_observed_meta(observed: dict[str, Any]) -> dict[str, Any]:
    return {
        k: v
        for k, v in observed.items()
        if k not in {"live_pass", "status_note", "collapsed_to_absent"}
    }


def test_deliverable_paths_and_no_package_init_files() -> None:
    """Required files exist and no __init__.py files pollute contract or fixture dirs."""
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_hygiene() -> None:
    """Fixture records synthetic preconditions, three-collection isolation, and zero secrets/telemetry."""
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    fixture = json.loads(raw_text)

    assert fixture["fixture_id"] == "functional.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP14-T02"
    assert fixture["issue"] == 224
    assert fixture["parent"] == {"id": "UAD-E01-WP14", "issue": 71}
    assert fixture["subtask"] == {"id": "UAD-E01-WP14-T02-ST01", "issue": 262}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["credentials_present"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["offline_replay_only"] is True
    assert pre["live_operations"] is False
    assert pre["live_pass"] is False
    assert pre["passive_read_only_discovery"] is True
    assert pre["credentials_committed"] is False
    assert pre["device_or_user_telemetry"] is False
    assert pre["compute_participation_opt_in_separate"] is True
    assert pre["preserve_source_payload_lineage"] is True
    assert pre["unverified_fields_explicit"] is True

    boundary = pre["collection_boundary"]
    assert boundary["passive_discovery_opt_in_required_for_compute"] is True
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in boundary
        assert schema_name in three_collections

    assert len(pre["unsupported_or_blocked_conditions"]) >= 8

    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"secret-like pattern matched: {pattern.pattern}"

    sensitive_keys = {"serial_number", "device_uuid", "mac_address", "account_id", "tenant_id", "device_id"}
    for key, val in _walk_items(fixture):
        if key in sensitive_keys and isinstance(val, str) and val:
            lower = val.lower()
            assert any(marker in lower for marker in SYNTHETIC_MARKERS), (key, val)


def test_phase_contracts_align_with_doc_and_parent() -> None:
    """All six lifecycle phases in functional.json match functional.md and parent specs."""
    fixture = _load_fixture()
    parent_specs = PARENT.load_phase_specs()
    fixture_phases = fixture["phases"]
    assert tuple(entry["phase"] for entry in fixture_phases) == PARENT.PHASES

    for entry in fixture_phases:
        spec = parent_specs[entry["phase"]]
        assert entry["req_id"] == spec.req_id
        assert entry["owner_gate"] == spec.owner_gate
        assert entry["out_of_scope_response"] == spec.out_of_scope_response
        expected_collections = [c.strip() for c in spec.collections.split(",")]
        assert entry["collections"] == expected_collections


def test_every_feature_maps_to_req_id_and_out_of_scope_response() -> None:
    """All 12 features map deterministically to req_id and out_of_scope_response and replay cleanly."""
    fixture = _load_fixture()
    parent_features = PARENT.load_feature_specs()
    entries = fixture["feature_mapping"]
    assert len(entries) == len(parent_features) == 12

    seen_features: set[str] = set()
    seen_req_ids: set[str] = set()
    for entry in entries:
        feature = entry["feature"]
        assert feature not in seen_features, f"duplicate feature {feature}"
        seen_features.add(feature)
        assert entry["req_id"] not in seen_req_ids, f"duplicate req_id {entry['req_id']}"
        seen_req_ids.add(entry["req_id"])

        spec = parent_features[feature]
        assert entry["phase"] == spec.phase
        assert entry["req_id"] == spec.req_id
        assert entry["out_of_scope_response"] == spec.out_of_scope_response
        assert entry["boundary_rule"].replace("`", "") == spec.boundary_rule.replace("`", "")

        assert entry["observed"]["live_pass"] is False
        assert entry["observed"]["status_note"] == OBSERVED_NOTE

        replayed_oom = PARENT.evaluate_feature_boundary(feature, entry["input"])
        assert replayed_oom == entry["expected"], feature
        assert replayed_oom == _strip_observed_meta(entry["observed"]), feature

        # Also verify the underlying phase evaluator produces the same refusal for the concrete payload.
        phase_replayed = PARENT.PHASE_EVALUATORS[entry["phase"]](entry["input"]["payload"])
        assert phase_replayed["disposition"] == "refused", feature
        assert phase_replayed["req_id"] == entry["req_id"], feature
        assert phase_replayed["reason"] == entry["out_of_scope_response"], feature

    assert seen_features == set(parent_features.keys())
    unknown = PARENT.evaluate_feature_boundary("nonexistent-feature", {"payload": {}})
    assert unknown == {"disposition": "refused", "reason": "unknown_feature"}


def test_e2e_synthetic_success_journey_replays_all_six_phases() -> None:
    """SYNTH-E2E-SUCCESS replays through all six phases with exact expected and observed parity."""
    fixture = _load_fixture()
    journey = fixture["e2e_success_journey"]
    assert journey["journey_id"] == "SYNTH-E2E-SUCCESS"
    assert journey["kind"] == "positive"
    assert journey["observed"]["live_pass"] is False
    assert journey["observed"]["status_note"] == OBSERVED_NOTE

    replayed = PARENT.run_end_to_end_journey(journey["input"])
    assert tuple(replayed.keys()) == PARENT.PHASES
    for phase in PARENT.PHASES:
        assert replayed[phase] == journey["expected"][phase], phase
        assert replayed[phase] == journey["observed"]["phases"][phase], phase
        assert replayed[phase]["disposition"] == "accepted", phase

    assert replayed["consent"]["compute_opt_in"] is False
    assert replayed["consent"]["workload_starts"] == 0
    assert replayed["inventory"]["discovery_state"] == "present"
    assert replayed["inventory"]["workload_starts"] == 0
    assert replayed["inventory"]["envelope"]["normalized_value"] is None
    assert replayed["normalization"]["raw_value"] == {"memory": "32 GiB", "cpu_model": "Synthetic CPU X1"}
    assert replayed["catalog_match"]["catalog_id"] == "hw-catalog-synthetic-01"
    assert replayed["correction"]["raw_payload_preserved"] is True
    assert replayed["export"]["excluded_fields"] == []


def test_cases_record_input_expected_observed_and_replay_identically() -> None:
    """Every positive, degraded/negative, and boundary case replays identically against parent."""
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id"
    assert ALLOWED_KINDS <= {c["kind"] for c in cases}

    covered_phases = {c["phase"] for c in cases}
    assert covered_phases == set(PARENT.PHASES)

    parent_features = PARENT.load_feature_specs()
    for case in cases:
        assert case["kind"] in ALLOWED_KINDS, case["case_id"]
        assert case["phase"] in PARENT.PHASES, case["case_id"]
        assert case["feature"] in parent_features, case["case_id"]
        assert {"case_id", "kind", "phase", "req_id", "feature", "description", "input", "expected", "observed"} <= case.keys()
        assert case["observed"]["live_pass"] is False, case["case_id"]
        assert case["observed"]["status_note"] == OBSERVED_NOTE, case["case_id"]

        replayed = PARENT.PHASE_EVALUATORS[case["phase"]](case["input"])
        assert replayed == case["expected"], case["case_id"]
        assert replayed == _strip_observed_meta(case["observed"]), case["case_id"]

        if case["kind"] == "negative":
            assert "failure_state" in case, case["case_id"]


def test_degraded_inventory_never_collapses_and_freshness_boundary_holds() -> None:
    """Unsupported platforms, permission denials, stale, and conflicts stay distinct from absent."""
    fixture = _load_fixture()
    cases_by_id = {c["case_id"]: c for c in fixture["cases"]}

    for cid, expected_state in (
        ("FUNC-DEG-003-INVENTORY-PERMISSION-DENIED-INACCESSIBLE", "inaccessible"),
        ("FUNC-DEG-004-INVENTORY-UNSUPPORTED-PLATFORM", "unsupported"),
        ("FUNC-DEG-005-INVENTORY-STALE-EXCEEDED", "stale"),
        ("FUNC-DEG-006-INVENTORY-CONFLICTING-READS", "present_conflicting"),
        ("FUNC-BND-002-INVENTORY-FRESHNESS-OVER-BY-ONE", "stale"),
    ):
        case = cases_by_id[cid]
        res = PARENT.evaluate_inventory(case["input"])
        assert res["disposition"] == "degraded", cid
        assert res["discovery_state"] == expected_state, cid
        assert res["discovery_state"] != "absent", cid
        assert res["workload_starts"] == 0, cid
        assert case["observed"]["collapsed_to_absent"] is False, cid

    exact = PARENT.evaluate_inventory(cases_by_id["FUNC-BND-001-INVENTORY-FRESHNESS-EXACT"]["input"])
    assert exact["disposition"] == "accepted"
    assert exact["discovery_state"] == "present"


def test_passive_inventory_refuses_all_compute_ops_and_catalog_refuses_all_unit_keys() -> None:
    """Boundary sweep: all COMPUTE_OPS refuse on passive inventory and all unit keys refuse on catalog."""
    fixture = _load_fixture()
    inv_base = fixture["e2e_success_journey"]["input"]["inventory"]
    for compute_op in sorted(PARENT.COMPUTE_OPS):
        res = PARENT.evaluate_inventory({**inv_base, "op_log": ["get_host_info", compute_op]})
        assert res["disposition"] == "refused", compute_op
        assert res["reason"] == "scope_excluded_passive_only", compute_op

    for unit_key in sorted(PARENT.FORBIDDEN_CATALOG_UNIT_KEYS):
        res = PARENT.evaluate_catalog_match({
            "target_catalog": "hardware_catalog",
            "catalog_input": {
                "vendor": "SyntheticVendor",
                unit_key: f"synthetic-{unit_key}-example-01",
            },
        })
        assert res["disposition"] == "refused", unit_key
        assert res["reason"] == "scope_excluded_unit_in_catalog", unit_key


def test_failure_states_catalog_covers_all_referenced_failures() -> None:
    """Every referenced failure_state exists in failure_states with matching expected/observed."""
    fixture = _load_fixture()
    failures = fixture["failure_states"]
    failures_by_id = {entry["failure_id"]: entry for entry in failures}
    assert len(failures_by_id) == len(failures), "duplicate failure_id"

    all_case_ids = {c["case_id"] for c in fixture["cases"]}
    for entry in failures:
        assert entry["case_ref"] in all_case_ids, entry["failure_id"]
        assert entry["observed"]["live_pass"] is False, entry["failure_id"]
        assert entry["expected"] == _strip_observed_meta(entry["observed"]), entry["failure_id"]

    for entry in fixture["feature_mapping"]:
        assert entry["failure_state"] in failures_by_id, entry["feature"]

    for case in fixture["cases"]:
        if "failure_state" in case:
            assert case["failure_state"] in failures_by_id, case["case_id"]
            assert failures_by_id[case["failure_state"]]["req_id"] == case["req_id"], case["case_id"]
