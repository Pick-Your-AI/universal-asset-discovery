"""Offline contract tests for UAD-E12-WP04-T01-ST01 (#877).

Exercises synthetic canonical fixtures and negative controls at
tests/fixtures/uad/e12/validate/envelope/ against the parent T01 validator
(services/ingest/validate/envelope/envelope_validator.py) using Python 3.12+
standard library only and zero network/live state.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "validate" / "envelope"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
VALIDATOR_PATH = ROOT / "services" / "ingest" / "validate" / "envelope" / "envelope_validator.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-04-validate-envelope.md"


def _load_validator():
    module_name = "e12_wp04_st01_envelope_validator"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, VALIDATOR_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


validator = _load_validator()

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]

_VALID_BOINC = copy.deepcopy(
    next(c["observation"] for c in CASES if c["case_id"] == "ST01-VALID-BOINC")
)


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert CASES_DATA["issue"] == 877
    assert CONTROLS_DATA["issue"] == 877

    categories = {c["category"] for c in CASES}
    required_categories = {
        "valid",
        "skew",
        "schema_mismatch",
        "malformed",
        "unknown_extension",
        "unsupported_version",
        "oversized_nested_data",
        "multi_class_distinction",
    }
    assert required_categories <= categories
    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert len({c["case_id"] for c in CASES}) == len(CASES)
    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_canonical_envelope_fixtures(case: dict) -> None:
    before = copy.deepcopy(case["observation"])
    result = validator.validate_observation(case["observation"], source=case["source"])
    expected = case["expected"]

    assert result["valid"] is expected["valid"], case["case_id"]
    actual_codes = [err["code"] for err in result["errors"]]
    actual_paths = [err["path"] for err in result["errors"]]
    assert actual_codes == expected["codes"], f"{case['case_id']}: {actual_codes}"
    assert actual_paths == expected["paths"], f"{case['case_id']}: {actual_paths}"

    # Pure validator contract: input is never mutated, dropped, or backfilled.
    assert case["observation"] == before

    if expected["valid"]:
        assert case["observation"]["observed_at"] == before["observed_at"]
        assert case["observation"]["ingested_at"] == before["ingested_at"]


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_negative_controls_fail_closed_without_mutation(control: dict) -> None:
    before = copy.deepcopy(control["observation"])
    result = validator.validate_observation(control["observation"], source=control["source"])
    expected = control["expected"]

    assert expected["valid"] is False
    assert expected.get("must_not_accept") is True
    assert result["valid"] is False, control["control_id"]

    actual_codes = [err["code"] for err in result["errors"]]
    actual_paths = [err["path"] for err in result["errors"]]
    assert actual_codes == expected["codes"], f"{control['control_id']}: {actual_codes}"
    assert actual_paths == expected["paths"], f"{control['control_id']}: {actual_paths}"
    assert control["observation"] == before

    for absent_key in expected.get("absent_keys", []):
        assert absent_key not in control["observation"]

    preserved_raw_key = expected.get("must_preserve_raw_key")
    if preserved_raw_key is not None:
        assert preserved_raw_key in control["observation"]["raw_value"]


def test_payload_byte_size_boundaries_and_no_truncation() -> None:
    # Exact MAX_PAYLOAD_BYTES (8192) is accepted; 8193+ bytes is rejected.
    obs_ok = copy.deepcopy(_VALID_BOINC)
    obs_ok["raw_value"] = {"p_model": ""}
    overhead = len(json.dumps(obs_ok["raw_value"], separators=(",", ":"), sort_keys=True).encode("utf-8"))
    obs_ok["raw_value"]["p_model"] = "s" * (validator.MAX_PAYLOAD_BYTES - overhead)
    ok_res = validator.validate_observation(obs_ok, source="boinc")
    assert ok_res["valid"] is True

    for payload_key, field_key in (("raw_value", "p_model"), ("normalized_value", "value")):
        obs_big = copy.deepcopy(_VALID_BOINC)
        obs_big[payload_key][field_key] = "s" * (validator.MAX_PAYLOAD_BYTES + 1)
        before = copy.deepcopy(obs_big)
        big_res = validator.validate_observation(obs_big, source="boinc")
        assert big_res["valid"] is False
        assert [e["code"] for e in big_res["errors"]] == ["payload_too_large"]
        assert [e["path"] for e in big_res["errors"]] == [payload_key]
        assert obs_big == before


def test_all_passive_control_keys_are_rejected() -> None:
    assert len(validator.CONTROL_KEYS) >= 7
    for control_key in sorted(validator.CONTROL_KEYS):
        obs = copy.deepcopy(_VALID_BOINC)
        obs["raw_value"][control_key] = False
        result = validator.validate_observation(obs, source="boinc")
        assert result["valid"] is False, control_key
        assert [e["code"] for e in result["errors"]] == ["passive_phase1_violation"]
        assert [e["path"] for e in result["errors"]] == [f"raw_value.{control_key}"]


def test_mutation_negative_controls_detect_regressions() -> None:
    baseline = copy.deepcopy(_VALID_BOINC)
    assert validator.validate_observation(baseline, source="boinc")["valid"] is True

    mutations = [
        ("skew", lambda o: o.__setitem__("ingested_at", "2026-02-01T09:59:59Z"), "timestamp_skew"),
        ("schema_mismatch", lambda o: o.__setitem__("normalized_value", ["bad"]), "schema_mismatch"),
        ("unknown_extension", lambda o: o["raw_value"].__setitem__("synthetic_unknown", 1), "unknown_extension"),
        ("unsupported_version", lambda o: o.__setitem__("schema_version", "2.0.0"), "unsupported_schema_version"),
        ("missing_timestamp", lambda o: o.pop("observed_at"), "missing_field"),
        (
            "oversized_nested",
            lambda o: o["raw_value"].__setitem__(
                "p_model", {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": "too-deep"}}}}}}}}
            ),
            "payload_too_deep",
        ),
        (
            "coerced_unknown",
            lambda o: o["normalized_value"].update({"value_state": "unknown", "value": False}),
            "explicit_unknown_requires_null",
        ),
    ]
    for label, mutate, expected_code in mutations:
        mutated = copy.deepcopy(baseline)
        mutate(mutated)
        res = validator.validate_observation(mutated, source="boinc")
        assert res["valid"] is False, label
        assert expected_code in [e["code"] for e in res["errors"]], label


def test_fixture_error_code_coverage_matches_contract() -> None:
    observed_codes = {
        code
        for item in (*CASES, *CONTROLS)
        for code in item["expected"]["codes"]
    }
    expected_contract_codes = {
        "missing_field",
        "invalid_uuid",
        "invalid_timestamp",
        "timestamp_skew",
        "invalid_type",
        "invalid_value",
        "schema_mismatch",
        "unknown_extension",
        "unsupported_source",
        "unsupported_schema_version",
        "explicit_unknown_requires_null",
        "passive_phase1_violation",
        "payload_too_deep",
    }
    assert expected_contract_codes <= observed_codes
