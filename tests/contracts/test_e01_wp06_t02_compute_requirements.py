"""Contract tests for UAD-E01-WP06-T02 (#187) and UAD-E01-WP06-T02-ST01 (#211).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/compute-requirements.json` against the computational
capability contract (`docs/planning/e01/compute-requirements.md` and parent
module `docs/planning/e01/test_e01_compute_requirements.py`):
- Positive, negative, and boundary acceptance cases with explicit expected output
- Separate recognition of stale driver state, CPU flags absent from source, and
  unsupported backends (each distinct from generic negative/positive)
- No benchmark launch in discovery (`active-benchmarking` stays negative;
  launch operations refuse)
- Evidence reference and metric validity required (`invalid_shape` / `invalid_state`)
- Three-collections separation (`user_data` for unit-specific records) and
  explicit opt-in gate before compute participation
- Separate recording of fixture input/preconditions, expected outcomes, and
  observed outcomes with zero credentials, zero device/user telemetry, and
  live_pass=False
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "compute-requirements.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "compute-requirements.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_compute_requirements.py"

TELEMETRY_KEY_MARKERS = (
    "serial_number",
    "mac_address",
    "hostname",
    "ip_address",
    "user_email",
    "device_uuid",
)

SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "AIza",
)


def _load_parent_module():
    spec = importlib.util.spec_from_file_location("e01_wp06_t01_compute_requirements", PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


t01 = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(case for case in fixture["cases"] if case["case_id"] == case_id)


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.append(str(k))
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


# ------------------------------------------------------------------ safety & alignment


def test_fixture_metadata_and_synthetic_safety_invariants() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "compute-requirements.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP06-T02"
    assert fixture["issue"] == 187
    assert fixture["parent"] == {"id": "UAD-E01-WP06", "issue": 62}
    assert fixture["subtask"] == {"id": "UAD-E01-WP06-T02-ST01", "issue": 211}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["credentials_present"] is False
    assert fixture["live_operations"] is False

    boundary = fixture["collection_boundary"]
    assert boundary["passive_discovery_opt_in_required_for_compute"] is True
    assert "user_data" in boundary
    assert "hardware_catalog" in boundary
    assert "software_catalog" in boundary

    case_ids = [case["case_id"] for case in fixture["cases"]]
    assert len(case_ids) == len(set(case_ids))
    expected_ids = {
        "CR-001-ISA-SUPPORT-POSITIVE",
        "CR-002-OS-DRIVER-VISIBILITY-FRESH-POSITIVE",
        "CR-003-OPERATIONAL-CAPACITY-POSITIVE",
        "CR-004-OPERATIONAL-CAPACITY-NEGATIVE",
        "CR-005-STALE-DRIVER-AGED-EVIDENCE",
        "CR-006-STALE-DRIVER-BEHIND-LATEST",
        "CR-007-FRESHNESS-WINDOW-BOUNDARY-EXACT",
        "CR-008-DRIVER-UNTRACKED-BACKEND-UNKNOWN",
        "CR-009-CPU-FLAGS-ABSENT-FROM-SOURCE",
        "CR-010-UNSUPPORTED-BACKEND-SEPARATE",
        "CR-011-ACTIVE-BENCHMARKING-ALWAYS-NEGATIVE",
        "CR-012-LAUNCH-OPERATIONS-REFUSED",
        "CR-013-MISSING-EVIDENCE-OR-METRIC-REFUSED",
        "CR-014-INVALID-STATE-REFUSED",
        "CR-015-PASSIVE-OPT-IN-GATE",
    }
    assert expected_ids <= set(case_ids)

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in SECRET_MARKERS:
        assert marker not in raw_text, marker
    assert not re.search(
        r"(password|token|client_secret|api_key)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )

    keys, strings = _walk_keys_and_strings(fixture)
    lowered_keys = {k.lower() for k in keys}
    for telemetry_key in TELEMETRY_KEY_MARKERS:
        assert telemetry_key not in lowered_keys, telemetry_key
    for text_val in strings:
        for net_needle in ("http://", "https://"):
            assert net_needle not in text_val.lower(), text_val


def test_vocabulary_and_thresholds_align_with_t01_contract() -> None:
    fixture = _load_fixture()
    assert set(fixture["supported_backends"]) == set(t01.SUPPORTED_BACKENDS)
    assert fixture["freshness_window_days"] == t01.FRESHNESS_WINDOW_DAYS
    assert fixture["latest_driver_versions"] == t01.LATEST_DRIVER

    doc_rows = t01.load_rows()
    doc_by_name = {row.capability: row for row in doc_rows}
    fixture_vocab = {entry["capability"]: entry for entry in fixture["capability_vocabulary"]}
    assert set(fixture_vocab) == set(doc_by_name)
    for cap_name, doc_row in doc_by_name.items():
        fix_row = fixture_vocab[cap_name]
        assert fix_row["definition"] == doc_row.definition
        assert ", ".join(fix_row["allowed_states"]) == doc_row.allowed_states
        assert fix_row["evidence_reference"] == doc_row.evidence_reference
        assert fix_row["metric_validity"] == doc_row.metric_validity


# ------------------------------------------------------------------ core contract cases


def test_positive_and_explicit_negative_cases() -> None:
    fixture = _load_fixture()
    classifier = t01.CapabilityClassifier()

    for case_id in (
        "CR-001-ISA-SUPPORT-POSITIVE",
        "CR-002-OS-DRIVER-VISIBILITY-FRESH-POSITIVE",
        "CR-003-OPERATIONAL-CAPACITY-POSITIVE",
        "CR-004-OPERATIONAL-CAPACITY-NEGATIVE",
    ):
        case = _case_by_id(fixture, case_id)
        assert case["collection"] == "user_data"
        result = classifier.classify(case["observation"])
        for key in ("disposition", "reason", "state"):
            assert result[key] == case["expected"][key], f"{case_id}.{key}"

    cr002 = _case_by_id(fixture, "CR-002-OS-DRIVER-VISIBILITY-FRESH-POSITIVE")
    dc = cr002["driver_check"]
    assert t01.recognize_driver_state(
        dc["driver_version"], dc["backend"], dc["evidence_age_days"]
    ) == cr002["expected"]["driver_state"]


def test_stale_driver_state_boundary_and_behind_latest() -> None:
    fixture = _load_fixture()
    classifier = t01.CapabilityClassifier()

    for case_id in (
        "CR-005-STALE-DRIVER-AGED-EVIDENCE",
        "CR-006-STALE-DRIVER-BEHIND-LATEST",
        "CR-007-FRESHNESS-WINDOW-BOUNDARY-EXACT",
        "CR-008-DRIVER-UNTRACKED-BACKEND-UNKNOWN",
    ):
        case = _case_by_id(fixture, case_id)
        dc = case["driver_check"]
        recognized = t01.recognize_driver_state(
            dc["driver_version"], dc["backend"], dc["evidence_age_days"]
        )
        assert recognized == case["expected"]["driver_state"], case_id
        classified = classifier.classify(case["observation"])
        assert classified["disposition"] == case["expected"]["disposition"]
        assert classified["state"] == case["expected"]["state"]
        if "sub_state" in case["expected"]:
            assert classified.get("sub_state") == case["expected"]["sub_state"]
            assert classified["state"] != "positive"


def test_stale_driver_absent_flags_and_unsupported_backend_recognized_separately() -> None:
    fixture = _load_fixture()
    classifier = t01.CapabilityClassifier()

    stale_case = _case_by_id(fixture, "CR-005-STALE-DRIVER-AGED-EVIDENCE")
    absent_flags_case = _case_by_id(fixture, "CR-009-CPU-FLAGS-ABSENT-FROM-SOURCE")
    unsupported_case = _case_by_id(fixture, "CR-010-UNSUPPORTED-BACKEND-SEPARATE")
    negative_case = _case_by_id(fixture, "CR-004-OPERATIONAL-CAPACITY-NEGATIVE")

    stale_res = classifier.classify(stale_case["observation"])
    absent_res = classifier.classify(absent_flags_case["observation"])
    unsupported_res = classifier.classify(unsupported_case["observation"])
    negative_res = classifier.classify(negative_case["observation"])

    assert stale_res == {
        "disposition": "accepted",
        "reason": "ok",
        "state": stale_case["expected"]["state"],
        "sub_state": stale_case["expected"]["sub_state"],
    }
    assert absent_res == {
        "disposition": "accepted",
        "reason": "ok",
        "state": absent_flags_case["expected"]["state"],
        "sub_state": absent_flags_case["expected"]["sub_state"],
    }
    assert unsupported_res == {
        "disposition": "accepted",
        "reason": "ok",
        "state": unsupported_case["expected"]["state"],
    }

    signatures = {
        (stale_res["state"], stale_res.get("sub_state")),
        (absent_res["state"], absent_res.get("sub_state")),
        (unsupported_res["state"], unsupported_res.get("sub_state")),
        (negative_res["state"], negative_res.get("sub_state")),
    }
    assert len(signatures) == 4, "failure and boundary categories must remain distinct"


def test_no_benchmark_launch_and_validation_refusals() -> None:
    fixture = _load_fixture()
    classifier = t01.CapabilityClassifier()

    cr011 = _case_by_id(fixture, "CR-011-ACTIVE-BENCHMARKING-ALWAYS-NEGATIVE")
    assert classifier.classify(cr011["observation"]) == cr011["expected"]

    cr012 = _case_by_id(fixture, "CR-012-LAUNCH-OPERATIONS-REFUSED")
    for op in cr012["operations"]:
        assert classifier.classify(op) == cr012["expected"]

    cr013 = _case_by_id(fixture, "CR-013-MISSING-EVIDENCE-OR-METRIC-REFUSED")
    for bad_obs in cr013["observations"]:
        assert classifier.classify(bad_obs) == cr013["expected"]

    cr014 = _case_by_id(fixture, "CR-014-INVALID-STATE-REFUSED")
    assert classifier.classify(cr014["observation"]) == cr014["expected"]

    cr015 = _case_by_id(fixture, "CR-015-PASSIVE-OPT-IN-GATE")
    res015 = classifier.classify(cr015["observation"])
    assert res015["disposition"] == cr015["expected"]["disposition"]
    assert res015["state"] == cr015["expected"]["state"]
    assert cr015["preconditions"]["compute_participation_opt_in"] is False
    assert cr015["expected"]["compute_participation_allowed"] is False


# ------------------------------------------------------------------ ST01 acceptance evidence


def test_acceptance_evidence_records_input_expected_observed_separately() -> None:
    fixture = _load_fixture()
    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E01-WP06-T02-ST01"
    assert evidence["issue"] == 211
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True

    unsupported = evidence["unsupported_platforms_or_permissions"]
    assert unsupported["live_hardware_probing"] == "unsupported_offline_only"
    assert unsupported["compute_participation_without_opt_in"] == "refused_requires_separate_opt_in"
    assert set(unsupported["unsupported_backends"]).isdisjoint(t01.SUPPORTED_BACKENDS)
    assert set(unsupported["untracked_driver_backends"]) <= set(t01.SUPPORTED_BACKENDS)
    assert set(unsupported["untracked_driver_backends"]).isdisjoint(t01.LATEST_DRIVER)
    assert set(unsupported["disallowed_discovery_operations"]) == {
        "launch_benchmark",
        "run_benchmark",
        "measure",
    }

    distinct = evidence["distinct_failure_states"]
    assert set(distinct) == {
        "stale_driver_state",
        "flags_absent_from_source",
        "unsupported_backend",
    }
    assert distinct["stale_driver_state"] != distinct["flags_absent_from_source"]
    assert distinct["unsupported_backend"]["state"] == "unsupported_backend"

    case_map = {case["case_id"]: case for case in fixture["cases"]}
    records = {rec["case_id"]: rec for rec in evidence["case_records"]}
    assert set(records) == set(case_map)

    for case_id, record in records.items():
        assert record["classification"] in {"positive", "negative", "boundary"}
        assert isinstance(record["input_preconditions"], dict) and record["input_preconditions"]
        assert record["expected_outcome"] == case_map[case_id]["expected"], case_id
        observed = record["observed_outcome"]
        assert observed["live_pass"] is False
        assert observed["telemetry_present"] is False
        assert observed["credentials_present"] is False
        for key, val in record["expected_outcome"].items():
            assert observed[key] == val, f"{case_id}.{key}"


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
