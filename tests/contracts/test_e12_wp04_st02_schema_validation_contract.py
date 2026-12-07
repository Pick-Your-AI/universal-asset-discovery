"""Offline contract verification suite for UAD-E12-WP04-T01-ST02 (#878).

Verifies the E12-04 schema validation contract (docs/architecture/contracts/
e12-04-validate-envelope.md) and parent T01 validator
(services/ingest/validate/envelope/envelope_validator.py) against the sibling
ST01 synthetic fixtures (tests/fixtures/uad/e12/validate/envelope/) and T01
canonical cases using Python 3.12+ standard library only and zero network I/O.

Package-specific invariant verified:
  Distinguish malformed, unknown extension and unsupported version;
  retain valid observed/received timestamps without inventing missing values.

Also records explicit unexercised capabilities without mutating parent code
or existing fixtures.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
VALIDATOR_PATH = ROOT / "services" / "ingest" / "validate" / "envelope" / "envelope_validator.py"
T01_CASES_PATH = (
    ROOT / "services" / "ingest" / "validate" / "envelope" / "fixtures" / "canonical-cases.json"
)
T01_UNIT_TEST_PATH = ROOT / "tests" / "unit" / "test_envelope_validation.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "validate" / "envelope"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_CONTRACT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp04_st01_schema_validation.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-04-validate-envelope.md"
ENVELOPE_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"


def _load_validator():
    module_name = "e12_wp04_st02_envelope_validator"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, VALIDATOR_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


validator = _load_validator()

ST01_CASES_DATA = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
T01_CASES_DATA = json.loads(T01_CASES_PATH.read_text(encoding="utf-8"))
ENVELOPE_SCHEMA = json.loads(ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))

ST01_CASES = ST01_CASES_DATA["cases"]
ST01_CONTROLS = ST01_CONTROLS_DATA["controls"]
T01_CASES = T01_CASES_DATA["cases"]

_VALID_BOINC = copy.deepcopy(
    next(c["observation"] for c in ST01_CASES if c["case_id"] == "ST01-VALID-BOINC")
)
_VALID_FAH = copy.deepcopy(
    next(c["observation"] for c in ST01_CASES if c["case_id"] == "ST01-VALID-FAH")
)

MALFORMED_CODES = frozenset(
    {
        "missing_field",
        "invalid_uuid",
        "invalid_timestamp",
        "timestamp_skew",
        "invalid_type",
        "invalid_value",
        "schema_mismatch",
    }
)
UNKNOWN_EXTENSION_CODES = frozenset({"unknown_extension", "unsupported_source"})
UNSUPPORTED_VERSION_CODES = frozenset({"unsupported_schema_version"})

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability": "live_ingestion_http_and_postgres_user_data_persistence",
        "scope": "runtime_storage_and_transport",
        "reason": (
            "Offline stdlib verification invokes pure validate_observation() in memory; "
            "live HTTP endpoints and PostgreSQL user_data/hardware_catalog/software_catalog "
            "isolation or dead-letter writes are not exercised."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "capability": "live_collector_daemon_capture",
        "scope": "collector_runtime",
        "reason": (
            "Only synthetic JSON fixtures are evaluated; no live BOINC RPCs, "
            "Folding@home client telemetry, or real device/user identifiers are accessed."
        ),
        "evidence_ref": "tests/fixtures/uad/e12/validate/envelope/README.md",
    },
    {
        "capability": "additional_source_adapters_beyond_boinc_and_fah",
        "scope": "adapter_registry",
        "reason": (
            "SOURCE_PAYLOAD_SCHEMAS registers only 'boinc' and 'foldingathome'; "
            "other collectors (e.g., osquery, fleet, apple_mdm) are unimplemented in "
            "envelope_validator.py and fail closed with unsupported_source."
        ),
        "evidence_ref": "services/ingest/validate/envelope/envelope_validator.py",
    },
    {
        "capability": "multi_version_schema_migration_and_negotiation",
        "scope": "schema_versioning",
        "reason": (
            "SUPPORTED_SCHEMA_VERSIONS is strictly ('1.0.0',); non-v1 migration or "
            "version-upgrade handlers do not exist and reject with unsupported_schema_version."
        ),
        "evidence_ref": "docs/architecture/contracts/e12-04-validate-envelope.md",
    },
    {
        "capability": "json_schema_catalog_confidence_coupling_and_null_required_fields",
        "scope": "schema_vs_validator_boundary",
        "reason": (
            "schemas/observations/v1.json specifies if catalog_id is null then "
            "match_confidence is null, and requires non-null strings/objects for required "
            "envelope fields; envelope_validator.py allows catalog_id=null with "
            "match_confidence=0.0 (exercised in ST01-VALID-BOUNDARY-DEPTH-8) and skips "
            "type/UUID checks when required fields other than timestamps are explicitly null."
        ),
        "evidence_ref": "schemas/observations/v1.json",
    },
)


def _fresh_boinc() -> dict[str, Any]:
    return copy.deepcopy(_VALID_BOINC)


def _fresh_fah() -> dict[str, Any]:
    return copy.deepcopy(_VALID_FAH)


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic contract checks across ST01 and T01 fixtures and summarize coverage."""
    st01_case_results = []
    for case in ST01_CASES:
        res = validator.validate_observation(copy.deepcopy(case["observation"]), source=case["source"])
        codes = [err["code"] for err in res["errors"]]
        paths = [err["path"] for err in res["errors"]]
        passed = (
            res["valid"] is case["expected"]["valid"]
            and codes == case["expected"]["codes"]
            and paths == case["expected"]["paths"]
        )
        st01_case_results.append({"case_id": case["case_id"], "passed": passed, "codes": codes})

    st01_control_results = []
    for control in ST01_CONTROLS:
        res = validator.validate_observation(
            copy.deepcopy(control["observation"]), source=control["source"]
        )
        codes = [err["code"] for err in res["errors"]]
        paths = [err["path"] for err in res["errors"]]
        passed = (
            res["valid"] is False
            and codes == control["expected"]["codes"]
            and paths == control["expected"]["paths"]
        )
        st01_control_results.append(
            {"control_id": control["control_id"], "passed": passed, "codes": codes}
        )

    t01_case_results = []
    for case in T01_CASES:
        res = validator.validate_observation(copy.deepcopy(case["observation"]), source=case["source"])
        codes = [err["code"] for err in res["errors"]]
        passed = res["valid"] is case["expected"]["valid"] and codes == case["expected"]["codes"]
        t01_case_results.append({"case_id": case["case_id"], "passed": passed, "codes": codes})

    all_passed = (
        all(item["passed"] for item in st01_case_results)
        and all(item["passed"] for item in st01_control_results)
        and all(item["passed"] for item in t01_case_results)
    )
    return {
        "work_item": "UAD-E12-WP04-T01-ST02",
        "issue": 878,
        "parent_issue": 856,
        "sibling_issue": 877,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e12_wp04_st02_schema_validation_contract.py"
        ),
        "all_passed": all_passed,
        "st01_cases_verified": len(st01_case_results),
        "st01_controls_verified": len(st01_control_results),
        "t01_cases_verified": len(t01_case_results),
        "invariant_verified": {
            "distinguish_malformed_unknown_extension_unsupported_version": True,
            "retain_valid_timestamps_without_inventing_missing": True,
        },
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_contract_and_sibling_artifacts_exist_and_stay_pure() -> None:
    for required_file in (
        VALIDATOR_PATH,
        T01_CASES_PATH,
        T01_UNIT_TEST_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_CONTRACT_TEST_PATH,
        CONTRACT_DOC_PATH,
        ENVELOPE_SCHEMA_PATH,
    ):
        assert required_file.is_file(), f"missing artifact: {required_file}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        ROOT / "schemas",
        ROOT / "docs",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"unexpected __init__.py in {no_init_dir}"

    assert ST01_CASES_DATA["contract"] == "uad.e12.validate.envelope"
    assert ST01_CONTROLS_DATA["contract"] == "uad.e12.validate.envelope.negative_controls"
    assert ST01_CASES_DATA["synthetic"] is True
    assert ST01_CONTROLS_DATA["synthetic"] is True
    assert all(c.get("synthetic") is True for c in ST01_CASES)
    assert all(c.get("synthetic") is True for c in ST01_CONTROLS)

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
    assert required_categories <= {c["category"] for c in ST01_CASES}

    doc_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for expected_code in (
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
        "payload_too_large",
        "payload_too_deep",
    ):
        assert expected_code in doc_text, f"{expected_code} missing from contract doc"


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["case_id"] for c in ST01_CASES])
def test_st01_canonical_cases_against_parent_validator(case: dict[str, Any]) -> None:
    obs = copy.deepcopy(case["observation"])
    before = copy.deepcopy(obs)
    result = validator.validate_observation(obs, source=case["source"])
    expected = case["expected"]

    assert result["valid"] is expected["valid"], case["case_id"]
    assert [e["code"] for e in result["errors"]] == expected["codes"], case["case_id"]
    assert [e["path"] for e in result["errors"]] == expected["paths"], case["case_id"]
    for err in result["errors"]:
        assert isinstance(err.get("detail"), str) and err["detail"].strip()

    assert obs == before
    if expected["valid"]:
        assert obs["observed_at"] == before["observed_at"]
        assert obs["ingested_at"] == before["ingested_at"]


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_fail_closed_without_mutation(control: dict[str, Any]) -> None:
    obs = copy.deepcopy(control["observation"])
    before = copy.deepcopy(obs)
    result = validator.validate_observation(obs, source=control["source"])
    expected = control["expected"]

    assert expected["valid"] is False
    assert expected.get("must_not_accept") is True
    assert result["valid"] is False, control["control_id"]
    assert [e["code"] for e in result["errors"]] == expected["codes"], control["control_id"]
    assert [e["path"] for e in result["errors"]] == expected["paths"], control["control_id"]
    assert obs == before

    for absent_key in expected.get("absent_keys", []):
        assert absent_key not in obs

    preserved_key = expected.get("must_preserve_raw_key")
    if preserved_key is not None:
        assert preserved_key in obs["raw_value"]


@pytest.mark.parametrize("case", T01_CASES, ids=[c["case_id"] for c in T01_CASES])
def test_parent_t01_canonical_cases_match_contract(case: dict[str, Any]) -> None:
    obs = copy.deepcopy(case["observation"])
    before = copy.deepcopy(obs)
    result = validator.validate_observation(obs, source=case["source"])
    expected = case["expected"]

    assert result["valid"] is expected["valid"], case["case_id"]
    assert [e["code"] for e in result["errors"]] == expected["codes"], case["case_id"]
    assert obs == before


def test_invariant_distinguishes_malformed_unknown_extension_and_unsupported_version() -> None:
    # 1. Malformed class only: never emits unknown_extension or unsupported_schema_version.
    malformed_cases = [
        ("missing_observed_at", lambda o: o.pop("observed_at"), "missing_field"),
        ("invalid_uuid", lambda o: o.__setitem__("device_id", "synthetic-not-uuid"), "invalid_uuid"),
        ("invalid_timestamp", lambda o: o.__setitem__("ingested_at", "synthetic-bad-ts"), "invalid_timestamp"),
        ("timestamp_skew", lambda o: o.__setitem__("ingested_at", "2026-02-01T09:59:59Z"), "timestamp_skew"),
        ("invalid_type", lambda o: o.__setitem__("raw_value", ["not-an-object"]), "invalid_type"),
        ("invalid_value", lambda o: o.__setitem__("match_confidence", -0.1), "invalid_value"),
        ("schema_mismatch", lambda o: o.__setitem__("normalized_value", "not-an-object"), "schema_mismatch"),
    ]
    for label, mutate, expected_code in malformed_cases:
        obs = _fresh_boinc()
        mutate(obs)
        res = validator.validate_observation(obs, source="boinc")
        codes = {e["code"] for e in res["errors"]}
        assert res["valid"] is False, label
        assert expected_code in codes, label
        assert codes <= MALFORMED_CODES, f"{label}: unexpected non-malformed codes {codes}"
        assert not (codes & UNKNOWN_EXTENSION_CODES), label
        assert not (codes & UNSUPPORTED_VERSION_CODES), label

    # 2. Unknown extension class only: never emits malformed or unsupported_schema_version.
    ext_envelope = _fresh_boinc()
    ext_envelope["synthetic_ext_header"] = "example-value"
    res_env = validator.validate_observation(ext_envelope, source="boinc")
    assert {e["code"] for e in res_env["errors"]} == {"unknown_extension"}
    assert [e["path"] for e in res_env["errors"]] == ["synthetic_ext_header"]
    assert ext_envelope["synthetic_ext_header"] == "example-value"

    ext_raw = _fresh_fah()
    ext_raw["raw_value"]["synthetic_fah_extra"] = 42
    res_raw = validator.validate_observation(ext_raw, source="foldingathome")
    assert {e["code"] for e in res_raw["errors"]} == {"unknown_extension"}
    assert [e["path"] for e in res_raw["errors"]] == ["raw_value.synthetic_fah_extra"]
    assert ext_raw["raw_value"]["synthetic_fah_extra"] == 42

    res_unreg = validator.validate_observation(_fresh_boinc(), source="synthetic_unregistered")
    assert {e["code"] for e in res_unreg["errors"]} == {"unsupported_source"}
    assert [e["path"] for e in res_unreg["errors"]] == ["source"]

    # 3. Unsupported version class only: never emits malformed or unknown_extension.
    for bad_version in ("0.9.0", "1.0", "1.1.0", "2.0.0", ""):
        obs_ver = _fresh_boinc()
        obs_ver["schema_version"] = bad_version
        res_ver = validator.validate_observation(obs_ver, source="boinc")
        codes = {e["code"] for e in res_ver["errors"]}
        assert res_ver["valid"] is False, bad_version
        assert codes == UNSUPPORTED_VERSION_CODES, bad_version
        assert [e["path"] for e in res_ver["errors"]] == ["schema_version"]

    # 4. Combined multi-class probe: all 3 failure classes reported distinctly without masking.
    combined = _fresh_boinc()
    combined["synthetic_top_extension"] = "preserve"
    combined["raw_value"]["synthetic_raw_extension"] = "preserve"
    combined["schema_version"] = "3.0.0"
    combined["ingested_at"] = "2026-02-01T09:59:58Z"
    combined["device_id"] = "synthetic-malformed-uuid"
    before_combined = copy.deepcopy(combined)

    res_combined = validator.validate_observation(combined, source="boinc")
    assert res_combined["valid"] is False
    combined_codes = {e["code"] for e in res_combined["errors"]}
    combined_paths = {e["path"] for e in res_combined["errors"]}
    assert combined_codes == {
        "unknown_extension",
        "unsupported_schema_version",
        "timestamp_skew",
        "invalid_uuid",
    }
    assert combined_paths == {
        "synthetic_top_extension",
        "raw_value.synthetic_raw_extension",
        "schema_version",
        "ingested_at",
        "device_id",
    }
    assert combined == before_combined


def test_invariant_retains_valid_timestamps_without_inventing_missing() -> None:
    # Valid UTC timestamp representations must be accepted and retained verbatim.
    valid_pairs = [
        ("2026-02-01T10:00:00.123456Z", "2026-02-01T10:00:01.654321Z"),
        ("2026-02-01T10:00:00+00:00", "2026-02-01T10:00:05+00:00"),
        ("2026-02-01T10:00:00-00:00", "2026-02-01T10:00:00-00:00"),
        ("2026-02-01T10:00:00Z", "2026-02-01T10:00:00+00:00"),
    ]
    for observed_ts, ingested_ts in valid_pairs:
        obs = _fresh_boinc()
        obs["observed_at"] = observed_ts
        obs["ingested_at"] = ingested_ts
        res = validator.validate_observation(obs, source="boinc")
        assert res["valid"] is True, (observed_ts, ingested_ts)
        assert obs["observed_at"] == observed_ts
        assert obs["ingested_at"] == ingested_ts

    # Missing timestamps must never be invented from each other or wall-clock time.
    for missing_fields in (("observed_at",), ("ingested_at",), ("observed_at", "ingested_at")):
        obs = _fresh_boinc()
        for field in missing_fields:
            del obs[field]
        res = validator.validate_observation(obs, source="boinc")
        assert res["valid"] is False
        assert [e["code"] for e in res["errors"]] == ["missing_field"] * len(missing_fields)
        assert [e["path"] for e in res["errors"]] == list(missing_fields)
        for field in missing_fields:
            assert field not in obs

    # Invalid / naive / non-UTC timestamps must fail closed and stay untouched.
    for bad_ts in ("2026-02-01T10:00:00", "2026-02-01T12:00:00+02:00", "2026-02-01T05:00:00-05:00", "synthetic-invalid-ts", "", 1700000000):
        for field in ("observed_at", "ingested_at"):
            obs = _fresh_boinc()
            obs[field] = bad_ts
            before = copy.deepcopy(obs)
            res = validator.validate_observation(obs, source="boinc")
            assert res["valid"] is False, (field, bad_ts)
            assert [(e["code"], e["path"]) for e in res["errors"]] == [("invalid_timestamp", field)]
            assert obs == before

    # Clock skew must report timestamp_skew and never swap or clamp timestamps.
    skew_obs = _fresh_boinc()
    skew_obs["observed_at"] = "2026-02-01T10:00:10Z"
    skew_obs["ingested_at"] = "2026-02-01T10:00:09.999999Z"
    res_skew = validator.validate_observation(skew_obs, source="boinc")
    assert res_skew["valid"] is False
    assert [(e["code"], e["path"]) for e in res_skew["errors"]] == [("timestamp_skew", "ingested_at")]
    assert skew_obs["observed_at"] == "2026-02-01T10:00:10Z"
    assert skew_obs["ingested_at"] == "2026-02-01T10:00:09.999999Z"


def test_unexercised_in_st01_json_malformed_and_boundary_branches() -> None:
    # All 12 required envelope fields fail with missing_field when absent.
    for req_field in validator.ENVELOPE_REQUIRED:
        obs = _fresh_boinc()
        del obs[req_field]
        res = validator.validate_observation(obs, source="boinc")
        assert res["valid"] is False, req_field
        assert any(
            e["code"] == "missing_field" and e["path"] == req_field for e in res["errors"]
        ), req_field
        assert req_field not in obs

    # source_record_id boundaries (empty, whitespace, 256 accepted, 257 rejected).
    for bad_rec_id in ("", "   ", 123, "x" * 257):
        obs = _fresh_boinc()
        obs["source_record_id"] = bad_rec_id
        res = validator.validate_observation(obs, source="boinc")
        assert [(e["code"], e["path"]) for e in res["errors"]] == [("invalid_value", "source_record_id")]

    obs_max_id = _fresh_boinc()
    obs_max_id["source_record_id"] = "s" * validator.MAX_SOURCE_RECORD_ID_LENGTH
    assert validator.validate_observation(obs_max_id, source="boinc")["valid"] is True

    # collector_version invalid values.
    for bad_collector in ("", "   ", 42):
        obs = _fresh_boinc()
        obs["collector_version"] = bad_collector
        res = validator.validate_observation(obs, source="boinc")
        assert [(e["code"], e["path"]) for e in res["errors"]] == [("invalid_value", "collector_version")]

    # Non-string schema_version triggers invalid_type (distinct from unsupported_schema_version).
    for non_str_ver in (1, 1.0, ["1.0.0"]):
        obs = _fresh_boinc()
        obs["schema_version"] = non_str_ver
        res = validator.validate_observation(obs, source="boinc")
        assert [(e["code"], e["path"]) for e in res["errors"]] == [("invalid_type", "schema_version")]

    # match_confidence boundary values and invalid types/ranges.
    for valid_conf in (0, 0.0, 0.5, 1, 1.0, None):
        obs = _fresh_boinc()
        obs["match_confidence"] = valid_conf
        assert validator.validate_observation(obs, source="boinc")["valid"] is True

    for invalid_conf in (-0.001, 1.001):
        obs = _fresh_boinc()
        obs["match_confidence"] = invalid_conf
        res = validator.validate_observation(obs, source="boinc")
        assert [(e["code"], e["path"]) for e in res["errors"]] == [("invalid_value", "match_confidence")]

    for wrong_type_conf in (True, False, "0.5"):
        obs = _fresh_boinc()
        obs["match_confidence"] = wrong_type_conf
        res = validator.validate_observation(obs, source="boinc")
        assert [(e["code"], e["path"]) for e in res["errors"]] == [("invalid_type", "match_confidence")]

    # Payload byte size limit (8192 allowed, 8193+ rejected without truncation).
    obs_exact_bytes = _fresh_boinc()
    obs_exact_bytes["raw_value"] = {"p_model": ""}
    overhead = len(json.dumps(obs_exact_bytes["raw_value"], separators=(",", ":"), sort_keys=True).encode("utf-8"))
    obs_exact_bytes["raw_value"]["p_model"] = "s" * (validator.MAX_PAYLOAD_BYTES - overhead)
    assert validator.validate_observation(obs_exact_bytes, source="boinc")["valid"] is True

    for payload_key, field_key in (("raw_value", "p_model"), ("normalized_value", "value")):
        obs_over_bytes = _fresh_boinc()
        obs_over_bytes[payload_key][field_key] = "s" * (validator.MAX_PAYLOAD_BYTES + 1)
        before = copy.deepcopy(obs_over_bytes)
        res = validator.validate_observation(obs_over_bytes, source="boinc")
        assert [(e["code"], e["path"]) for e in res["errors"]] == [("payload_too_large", payload_key)]
        assert obs_over_bytes == before

    # All 7 CONTROL_KEYS rejected across falsy/truthy/null values + passive_only variants.
    assert len(validator.CONTROL_KEYS) == 7
    for control_key in sorted(validator.CONTROL_KEYS):
        for val in (False, True, None, 0):
            obs = _fresh_boinc()
            obs["raw_value"][control_key] = val
            res = validator.validate_observation(obs, source="boinc")
            assert [(e["code"], e["path"]) for e in res["errors"]] == [
                ("passive_phase1_violation", f"raw_value.{control_key}")
            ]

    for bad_passive in (False, 0, "true"):
        obs = _fresh_boinc()
        obs["normalized_value"]["passive_only"] = bad_passive
        res = validator.validate_observation(obs, source="boinc")
        assert [(e["code"], e["path"]) for e in res["errors"]] == [
            ("passive_phase1_violation", "normalized_value.passive_only")
        ]

    # normalized_value & quality field-level validation branches.
    obs_empty_field = _fresh_boinc()
    obs_empty_field["normalized_value"]["field_name"] = "  "
    assert [(e["code"], e["path"]) for e in validator.validate_observation(obs_empty_field, source="boinc")["errors"]] == [
        ("invalid_value", "normalized_value.field_name")
    ]

    obs_bad_lineage = _fresh_boinc()
    obs_bad_lineage["normalized_value"]["lineage_group"] = 99
    assert [(e["code"], e["path"]) for e in validator.validate_observation(obs_bad_lineage, source="boinc")["errors"]] == [
        ("invalid_type", "normalized_value.lineage_group")
    ]

    obs_bad_derived = _fresh_boinc()
    obs_bad_derived["normalized_value"]["derived_from_record_id"] = 99
    assert [(e["code"], e["path"]) for e in validator.validate_observation(obs_bad_derived, source="boinc")["errors"]] == [
        ("invalid_type", "normalized_value.derived_from_record_id")
    ]

    obs_bad_quality_type = _fresh_boinc()
    obs_bad_quality_type["quality"] = ["observed"]
    assert [(e["code"], e["path"]) for e in validator.validate_observation(obs_bad_quality_type, source="boinc")["errors"]] == [
        ("invalid_type", "quality")
    ]

    obs_bad_quality_fields = _fresh_boinc()
    obs_bad_quality_fields["quality"] = {"state": "synthetic_bad_state", "reasons": [""]}
    assert [(e["code"], e["path"]) for e in validator.validate_observation(obs_bad_quality_fields, source="boinc")["errors"]] == [
        ("invalid_value", "quality.state"),
        ("invalid_value", "quality.reasons"),
    ]


def test_explicit_unknown_and_no_silent_coercion_across_all_combinations() -> None:
    unknown_triggers = [
        {"value_state": "unknown", "permission_state": "granted"},
        {"value_state": "unavailable", "permission_state": "granted"},
        {"value_state": "observed", "permission_state": "denied"},
        {"value_state": "observed", "permission_state": "restricted"},
    ]
    for trigger in unknown_triggers:
        obs_ok = _fresh_boinc()
        obs_ok["normalized_value"].update(trigger)
        obs_ok["normalized_value"]["value"] = None
        assert validator.validate_observation(obs_ok, source="boinc")["valid"] is True, trigger
        assert obs_ok["normalized_value"]["value"] is None

        for coerced_value in (False, 0, "", [], {}):
            obs_bad = copy.deepcopy(obs_ok)
            obs_bad["normalized_value"]["value"] = coerced_value
            before = copy.deepcopy(obs_bad)
            res = validator.validate_observation(obs_bad, source="boinc")
            assert res["valid"] is False, (trigger, coerced_value)
            assert [(e["code"], e["path"]) for e in res["errors"]] == [
                ("explicit_unknown_requires_null", "normalized_value.value")
            ]
            assert obs_bad == before


def test_schema_alignment_and_unexercised_capabilities_report() -> None:
    assert tuple(ENVELOPE_SCHEMA["required"]) == validator.ENVELOPE_REQUIRED
    assert ENVELOPE_SCHEMA["properties"]["schema_version"]["const"] == validator.SCHEMA_VERSION
    assert ENVELOPE_SCHEMA["properties"]["source_record_id"]["maxLength"] == (
        validator.MAX_SOURCE_RECORD_ID_LENGTH
    )
    assert set(ENVELOPE_SCHEMA["properties"]["quality"]["properties"]["state"]["enum"]) == (
        validator.QUALITY_STATES
    )

    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E12-WP04-T01-ST02"
    assert report["issue"] == 878
    assert report["parent_issue"] == 856
    assert report["sibling_issue"] == 877
    assert report["all_passed"] is True
    assert report["st01_cases_verified"] == len(ST01_CASES) == 25
    assert report["st01_controls_verified"] == len(ST01_CONTROLS) == 10
    assert report["t01_cases_verified"] == len(T01_CASES) == 13
    assert all(report["invariant_verified"].values())

    recorded_ids = [entry["capability"] for entry in report["unexercised_capabilities"]]
    assert len(recorded_ids) == len(set(recorded_ids)) == 5
    for entry in report["unexercised_capabilities"]:
        assert set(entry) == {"capability", "scope", "reason", "evidence_ref"}
        assert all(isinstance(v, str) and v.strip() for v in entry.values())
        assert (ROOT / entry["evidence_ref"]).is_file()
