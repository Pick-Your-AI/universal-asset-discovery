"""Offline stdlib-only contract verification suite for UAD-E12-WP05-T01-ST02 (#880).

Executes all contract checks against the sibling ST01 synthetic fixtures
(`tests/fixtures/uad/e12/normalize/canonical/`) and the parent T01 canonical
normalizer (`services/ingest/normalize/canonical/canonical_normalizer.py`, #857).

Verifies the package-specific invariant:
    Deterministic normalization keeps original units, precision and
    unrecognized labels recoverable; raw remains immutable.

Records command-runnable contract assertions and explicit unexercised
capabilities using Python 3.12+ standard library only, 100% offline, with zero
live network, database, or user/device data.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_provenance.source_provenance import canonical, sha256  # noqa: E402

WORK_ITEM_ID = "UAD-E12-WP05-T01-ST02"
ISSUE_NUMBER = 880
PARENT_WORK_ITEM_ID = "UAD-E12-WP05-T01"
PARENT_ISSUE_NUMBER = 857
SIBLING_WORK_ITEM_ID = "UAD-E12-WP05-T01-ST01"
SIBLING_ISSUE_NUMBER = 879
PACKAGE_INVARIANT = (
    "Deterministic normalization keeps original units, precision and "
    "unrecognized labels recoverable; raw remains immutable."
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "normalize" / "canonical"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
FIXTURE_README_PATH = FIXTURE_DIR / "README.md"

NORMALIZER_DIR = ROOT / "services" / "ingest" / "normalize" / "canonical"
NORMALIZER_PATH = NORMALIZER_DIR / "canonical_normalizer.py"
PARENT_TESTS_PATH = NORMALIZER_DIR / "test_canonical_normalize.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-05-normalize-canonical.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP05-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP05-T01-ST02.md"
T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP05-T01.md"
SIBLING_ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp05_st01_canonical_normalization.py"


def _load_normalizer() -> Any:
    """Load the parent T01 normalizer via spec_from_file_location with sys.modules registration."""
    module_name = "e12_wp05_st02_canonical_normalizer"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, NORMALIZER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


normalizer = _load_normalizer()

CASES_DATA: dict[str, Any] = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

_GOLDEN_TEMPLATE = copy.deepcopy(
    next(c["observation"] for c in CASES if c["case_id"] == "ST01-GOLDEN-LOCALE-CLOCK-BOINC")
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability": "postgresql_three_collection_persistence",
        "owner_or_boundary": "PostgreSQL schemas (user_data, hardware_catalog, software_catalog)",
        "reason": (
            "Parent normalizer emits in-memory observation and catalog_projection dicts only; "
            "live SQL DDL, row-level access controls, and retention policies are not exercised offline."
        ),
    },
    {
        "capability": "upstream_validate_seal_envelope_validation",
        "owner_or_boundary": "E12-WP04 validate_envelope stage",
        "reason": (
            "Per docs/architecture/contracts/e12-05-normalize-canonical.md section 1, "
            "canonical normalization assumes a validated v1 envelope and does not re-validate "
            "ISO timestamps, UUID formats, or passive_only schema rules."
        ),
    },
    {
        "capability": "downstream_catalog_matching_and_conflict_resolution",
        "owner_or_boundary": "E12-WP09..WP11 matching and conflict stages",
        "reason": (
            "Populating catalog_id/match_confidence, fuzzy entity resolution, and multi-source "
            "conflict arbitration are owned by downstream stages and remain null/unexercised here."
        ),
    },
    {
        "capability": "live_collector_and_network_ingestion",
        "owner_or_boundary": "BOINC / Folding@home / osquery collectors and HTTP transport",
        "reason": (
            "Contract verification runs 100% offline against synthetic fixtures with sockets "
            "patched to fail; live device data and passive-to-compute opt-in flows are excluded."
        ),
    },
    {
        "capability": "projection_string_value_scanning_and_nan_rejection",
        "owner_or_boundary": "canonical_normalizer.projection_leaks_unit_identity / canonical_json",
        "reason": (
            "projection_leaks_unit_identity enforces excluded key names at any depth rather than "
            "regex-scanning arbitrary string values, and canonical_json delegates to json.dumps "
            "for finite JSON inputs."
        ),
    },
)


def _make_synthetic_envelope(
    field_name: str,
    value: Any,
    *,
    value_state: str = "observed",
    specificity: str = "structured_attribute",
    permission_state: str = "granted",
    raw_value: dict[str, Any] | None = None,
    source_record_id: str = "synthetic-st02-example-0001",
) -> dict[str, Any]:
    env = copy.deepcopy(_GOLDEN_TEMPLATE)
    env["source_record_id"] = source_record_id
    env["raw_value"] = {"synthetic_raw_metric": value} if raw_value is None else copy.deepcopy(raw_value)
    env["normalized_value"] = {
        "field_name": field_name,
        "value": copy.deepcopy(value),
        "value_state": value_state,
        "specificity": specificity,
        "permission_state": permission_state,
        "lineage_group": "synthetic-test-group",
        "derived_from_record_id": None,
        "passive_only": True,
    }
    return env


def _verify_positive_case(case: dict[str, Any]) -> None:
    before = copy.deepcopy(case["observation"])
    result = normalizer.normalize_record(case["observation"])
    second = normalizer.normalize_record(copy.deepcopy(before))
    expected = case["expected"]

    assert result["ok"] is expected["ok"], f"{case['case_id']}: {result['errors']}"
    assert result["errors"] == expected["errors"], case["case_id"]
    assert normalizer.canonical_json(result) == normalizer.canonical_json(second), case["case_id"]
    assert case["observation"] == before, f"{case['case_id']}: input envelope was mutated"

    obs = result["observation"]
    for key, expected_val in expected["observation"].items():
        assert obs[key] == expected_val, f"{case['case_id']}.{key}"
    assert type(obs["typed_value"]["value"]) is type(expected["observation"]["typed_value"]["value"])

    expected_digest = sha256(canonical(before["raw_value"]))
    assert obs["raw_lineage"] == {
        "source_id": before["source_id"],
        "source_record_id": before["source_record_id"],
        "device_id": before["device_id"],
        "observed_at": before["observed_at"],
        "ingested_at": before["ingested_at"],
        "collector_version": before["collector_version"],
        "schema_version": before["schema_version"],
        "raw_digest": expected_digest,
    }
    assert obs["raw_value"] == before["raw_value"]
    assert obs["normalized_value"] == before["normalized_value"]

    # Raw and normalized copies on the observation must stay isolated from the input.
    obs["raw_value"]["__synthetic_mutation_probe"] = "placeholder"
    obs["normalized_value"]["__synthetic_mutation_probe"] = "placeholder"
    assert case["observation"] == before

    proj = result["catalog_projection"]
    for key, expected_val in expected["catalog_projection"].items():
        assert proj[key] == expected_val, f"{case['case_id']}.projection.{key}"
    assert proj["lineage"] == {
        "source_id": before["source_id"],
        "source_record_id": before["source_record_id"],
        "raw_digest": expected_digest,
    }
    assert normalizer.projection_leaks_unit_identity(proj) == []


def _verify_negative_control(control: dict[str, Any]) -> None:
    before = copy.deepcopy(control["observation"])
    result = normalizer.normalize_record(control["observation"])
    expected = control["expected"]

    assert result["ok"] is expected["ok"], control["control_id"]
    assert [err["code"] for err in result["errors"]] == expected["codes"], control["control_id"]
    assert [err["path"] for err in result["errors"]] == expected["paths"], control["control_id"]
    assert control["observation"] == before, f"{control['control_id']}: input was mutated"

    if not expected["ok"]:
        assert result["observation"] is None
        assert result["catalog_projection"] is None
        return

    obs = result["observation"]
    proj = result["catalog_projection"]
    typed = obs["typed_value"]

    assert typed["value_type"] == expected["typed_value_type"], control["control_id"]
    assert typed["value"] == expected["must_equal_value"], control["control_id"]
    assert type(typed["value"]) is type(expected["must_equal_value"]), control["control_id"]

    if expected.get("must_not_be_numeric"):
        assert not isinstance(typed["value"], (int, float))
    if "numeric_interpretation" in expected:
        assert typed["numeric_interpretation"] is expected["numeric_interpretation"]
    if "unverified_reason" in expected:
        assert typed["unverified_reason"] == expected["unverified_reason"]
    if "unit" in expected:
        assert typed["unit"] == expected["unit"]
    if "unit_original" in expected:
        assert typed["unit_original"] == expected["unit_original"]
    if "unrecognized_label" in expected:
        assert obs["unrecognized_label"] == expected["unrecognized_label"]
    if "precision_preserved" in expected:
        assert typed["precision_preserved"] is expected["precision_preserved"]
    if "verification_state" in expected:
        assert obs["verification_state"] == expected["verification_state"]

    assert normalizer.projection_leaks_unit_identity(proj) == []
    dumped_proj = json.dumps(proj, sort_keys=True)
    for forbidden_token in expected.get("must_not_leak_tokens", []):
        assert forbidden_token not in dumped_proj, (control["control_id"], forbidden_token)

    for raw_key in expected.get("must_preserve_raw_keys", []):
        assert raw_key in obs["raw_value"], (control["control_id"], raw_key)
    if expected.get("must_preserve_raw_keys"):
        assert obs["raw_lineage"]["device_id"] == before["device_id"]


def build_contract_verification_report() -> dict[str, Any]:
    """Execute the ST02 verification checks offline and return a structured report."""
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("offline contract test: no sockets")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline contract test: no network")
        ),
        unittest.mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("offline contract test: no HTTP")
        ),
    ):
        for case in CASES:
            _verify_positive_case(case)
        for control in CONTROLS:
            _verify_negative_control(control)

        st01_case_fields = {c["observation"]["normalized_value"]["field_name"] for c in CASES}
        missing_map_fields = sorted(set(normalizer.FIELD_KIND_MAP) - st01_case_fields)
        for field_name in missing_map_fields:
            env = _make_synthetic_envelope(
                field_name,
                "ExampleSyntheticModel",
                source_record_id=f"synthetic-st02-map-{field_name}",
            )
            res = normalizer.normalize_record(env)
            assert res["ok"] is True
            exp_type, exp_kind = normalizer.FIELD_KIND_MAP[field_name]
            assert res["observation"]["observation_type"] == exp_type
            assert res["observation"]["kind"] == exp_kind
            assert res["observation"]["unrecognized_label"] is None

        st01_numeric_suffixes = {
            c["expected"]["observation"]["typed_value"]["unit_original"]
            for c in CASES
            if c["expected"]["observation"]["typed_value"]["value_type"] == "number"
        }
        all_suffix_originals = {suffix.lstrip("_") for suffix in normalizer.UNIT_SUFFIX_MAP}
        missing_numeric_suffixes = sorted(all_suffix_originals - st01_numeric_suffixes)
        for suffix_orig in missing_numeric_suffixes:
            env = _make_synthetic_envelope(
                f"synthetic_metric_{suffix_orig}",
                42.125,
                source_record_id=f"synthetic-st02-unit-{suffix_orig}",
            )
            res = normalizer.normalize_record(env)
            assert res["ok"] is True
            assert res["observation"]["typed_value"]["unit"] == normalizer.UNIT_SUFFIX_MAP[f"_{suffix_orig}"]
            assert res["observation"]["typed_value"]["unit_original"] == suffix_orig
            assert res["observation"]["typed_value"]["precision_preserved"] is True

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "synthetic_only": True,
        "live_database_verified": False,
        "live_network_verified": False,
        "passed": True,
        "assertions": {
            "st01_positive_cases_verified": len(CASES),
            "st01_negative_controls_verified": len(CONTROLS),
            "st01_uncovered_field_mappings_verified": missing_map_fields,
            "st01_uncovered_numeric_unit_suffixes_verified": missing_numeric_suffixes,
        },
        "exercised_capabilities": [
            "deterministic_normalization_canonical_json",
            "original_unit_and_suffix_preservation",
            "int_and_float_precision_preservation",
            "unrecognized_field_and_unit_label_recoverability",
            "locale_numeric_and_firmware_string_preservation",
            "explicit_verification_states_verified_unverified_unknown",
            "raw_payload_immutability_and_sha256_lineage",
            "catalog_projection_unit_tenant_serial_boundary",
            "fail_closed_invalid_type_and_missing_field_errors",
        ],
        "unexercised_capabilities": list(UNEXERCISED_CAPABILITIES),
    }


def test_st02_contract_deliverables_and_fixture_hygiene() -> None:
    required_paths = (
        NORMALIZER_PATH,
        PARENT_TESTS_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        FIXTURE_DIR,
        CASES_PATH,
        CONTROLS_PATH,
        FIXTURE_README_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
        T01_PROMPT_PATH,
        SIBLING_ST01_TEST_PATH,
    )
    for path in required_paths:
        assert path.exists(), f"Missing required deliverable/reference: {path}"

    # Repo rules: zero __init__.py in tests/contracts/ and fixture directory.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    # Work-item and contract alignment.
    st02_text = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in st02_text
    assert "issues/880" in st02_text
    assert "issues/857" in st02_text

    contract_text = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    assert "services/ingest/normalize/canonical/canonical_normalizer.py" in contract_text
    assert "normalize_record" in contract_text
    assert "projection_leaks_unit_identity" in contract_text

    # Synthetic labeling and secret cleanliness across ST01 fixture files.
    assert CASES_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic"] is True
    assert CASES_DATA["issue"] == SIBLING_ISSUE_NUMBER
    assert CONTROLS_DATA["issue"] == SIBLING_ISSUE_NUMBER
    assert CASES_DATA["parent_issue"] == PARENT_ISSUE_NUMBER
    assert CONTROLS_DATA["parent_issue"] == PARENT_ISSUE_NUMBER
    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS)

    for fixture_file in (CASES_PATH, CONTROLS_PATH, FIXTURE_README_PATH):
        raw_text = fixture_file.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw_text), f"{fixture_file.name}: matched {rx.pattern}"


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_st01_positive_fixtures_against_parent_normalizer(case: dict[str, Any]) -> None:
    _verify_positive_case(case)


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_st01_negative_controls_against_parent_normalizer(control: dict[str, Any]) -> None:
    _verify_negative_control(control)


def test_invariant_original_units_and_longest_suffix_precedence() -> None:
    expected_units = {
        "_mb": ("megabytes", "mb"),
        "_gb": ("gigabytes", "gb"),
        "_kb": ("kilobytes", "kb"),
        "_bytes": ("bytes", "bytes"),
        "_mhz": ("megahertz", "mhz"),
        "_ghz": ("gigahertz", "ghz"),
        "_count": ("count", "count"),
        "_processors": ("count", "processors"),
    }
    assert set(expected_units) == set(normalizer.UNIT_SUFFIX_MAP)

    for suffix, (canon_unit, orig_suffix) in expected_units.items():
        env = _make_synthetic_envelope(
            f"synthetic_metric{suffix}",
            256.75,
            source_record_id=f"synthetic-st02-suffix-{orig_suffix}",
        )
        res = normalizer.normalize_record(env)
        assert res["ok"] is True
        typed = res["observation"]["typed_value"]
        assert typed["unit"] == canon_unit
        assert typed["unit_original"] == orig_suffix
        assert typed["precision_preserved"] is True
        assert res["observation"]["unrecognized_label"] == f"synthetic_metric{suffix}"
        assert res["observation"]["kind"] == "generic"


def test_invariant_unrecognized_labels_and_dict_value_recoverable() -> None:
    # Multi-segment unknown unit suffix
    multi = normalizer.normalize_record(
        _make_synthetic_envelope("synthetic_gpu_teraflops", 12.5, source_record_id="synthetic-st02-tflops")
    )
    assert multi["ok"] is True
    assert multi["observation"]["observation_type"] == "hardware"
    assert multi["observation"]["kind"] == "generic"
    assert multi["observation"]["unrecognized_label"] == "synthetic_gpu_teraflops"
    assert multi["observation"]["typed_value"] == {
        "value": 12.5,
        "value_type": "number",
        "unit": "unknown",
        "unit_original": "teraflops",
        "precision_preserved": True,
    }

    # Single-segment field name (no underscore)
    single = normalizer.normalize_record(
        _make_synthetic_envelope("syntheticscalar", 7, source_record_id="synthetic-st02-scalar")
    )
    assert single["ok"] is True
    assert single["observation"]["unrecognized_label"] == "syntheticscalar"
    assert single["observation"]["typed_value"]["unit"] == "unknown"
    assert single["observation"]["typed_value"]["unit_original"] is None

    # Unrecognized JSON dict value type (complementing list in ST01 fixtures)
    nested_obj = {"vendor": "example-synth", "features": ["placeholder-a", "placeholder-b"]}
    obj_res = normalizer.normalize_record(
        _make_synthetic_envelope(
            "synthetic_vendor_blob",
            nested_obj,
            source_record_id="synthetic-st02-dict-val",
        )
    )
    assert obj_res["ok"] is True
    assert obj_res["observation"]["unrecognized_label"] == "synthetic_vendor_blob"
    assert obj_res["observation"]["typed_value"] == {
        "value": nested_obj,
        "value_type": "unrecognized",
        "unit": "unknown",
        "unit_original": "blob",
        "numeric_interpretation": None,
    }


def test_invariant_precision_boolean_and_locale_string_boundaries() -> None:
    # Exact 64-bit integer beyond IEEE-754 53-bit float precision must not be coerced to float.
    large_exact_int = (1 << 53) + 1
    int_res = normalizer.normalize_record(
        _make_synthetic_envelope("storage_total_bytes", large_exact_int, source_record_id="synthetic-st02-int64")
    )
    int_typed = int_res["observation"]["typed_value"]
    assert type(int_typed["value"]) is int
    assert int_typed["value"] == large_exact_int
    assert int_typed["precision_preserved"] is True

    # Fractional float must not be rounded.
    float_res = normalizer.normalize_record(
        _make_synthetic_envelope("cpu_clock_mhz", 3141.5926535, source_record_id="synthetic-st02-float")
    )
    float_typed = float_res["observation"]["typed_value"]
    assert type(float_typed["value"]) is float
    assert float_typed["value"] == 3141.5926535
    assert float_typed["precision_preserved"] is True

    # Boolean vs integer 0/1 must remain distinct types.
    bool_res = normalizer.normalize_record(
        _make_synthetic_envelope("cuda_capable", False, source_record_id="synthetic-st02-bool-false")
    )
    assert type(bool_res["observation"]["typed_value"]["value"]) is bool
    assert bool_res["observation"]["typed_value"]["value_type"] == "boolean"

    zero_res = normalizer.normalize_record(
        _make_synthetic_envelope("cpu_logical_processors", 0, source_record_id="synthetic-st02-int-zero")
    )
    assert type(zero_res["observation"]["typed_value"]["value"]) is int
    assert zero_res["observation"]["typed_value"]["value_type"] == "number"

    # Locale strings keep verbatim text + unverified_reason; non-locale strings omit unverified_reason.
    for locale_str in ("3,14", "16 384", "1 024,50"):
        loc_res = normalizer.normalize_record(
            _make_synthetic_envelope("cpu_clock_mhz", locale_str, source_record_id="synthetic-st02-locale")
        )
        loc_typed = loc_res["observation"]["typed_value"]
        assert loc_typed["value"] == locale_str
        assert loc_typed["value_type"] == "string"
        assert loc_typed["numeric_interpretation"] is None
        assert loc_typed["unverified_reason"] == "locale_separator_unparsed"

    non_locale = normalizer.normalize_record(
        _make_synthetic_envelope("firmware_version", "v1.2.3-beta+synth", source_record_id="synthetic-st02-fw")
    )
    assert "unverified_reason" not in non_locale["observation"]["typed_value"]
    assert non_locale["observation"]["typed_value"]["value"] == "v1.2.3-beta+synth"


@pytest.mark.parametrize(
    ("value_state", "permission_state", "specificity", "expected_state"),
    [
        ("observed", "granted", "exact_identifier", "verified"),
        ("observed", "granted", "structured_attribute", "verified"),
        ("observed", "granted", "heuristic", "unverified"),
        ("observed", "granted", "unknown_specificity", "unverified"),
        ("inferred", "granted", "exact_identifier", "unverified"),
        ("unknown", "granted", "exact_identifier", "unknown"),
        ("unavailable", "granted", "exact_identifier", "unknown"),
        ("observed", "denied", "exact_identifier", "unknown"),
        ("observed", "restricted", "structured_attribute", "unknown"),
        ("unavailable", "restricted", "heuristic", "unknown"),
    ],
)
def test_invariant_explicit_verification_state_matrix(
    value_state: str,
    permission_state: str,
    specificity: str,
    expected_state: str,
) -> None:
    env = _make_synthetic_envelope(
        "cuda_capable",
        None if expected_state == "unknown" else True,
        value_state=value_state,
        permission_state=permission_state,
        specificity=specificity,
        source_record_id="synthetic-st02-verify-matrix",
    )
    res = normalizer.normalize_record(env)
    assert res["ok"] is True
    assert res["observation"]["verification_state"] == expected_state
    assert res["catalog_projection"]["verification_state"] == expected_state
    if expected_state == "unknown":
        assert res["observation"]["typed_value"]["value"] is None
        assert res["observation"]["typed_value"]["value"] is not False


def test_invariant_determinism_and_raw_immutability_nested_structures() -> None:
    raw_a = {
        "cpu": {"cores": 8, "flags": ["avx2", "sha"]},
        "meta": {"synthetic_tag": "example-a"},
    }
    raw_b = {
        "meta": {"synthetic_tag": "example-a"},
        "cpu": {"flags": ["avx2", "sha"], "cores": 8},
    }
    env_a = _make_synthetic_envelope(
        "cpu_logical_processors",
        8,
        raw_value=raw_a,
        source_record_id="synthetic-st02-det-1",
    )
    env_b = _make_synthetic_envelope(
        "cpu_logical_processors",
        8,
        raw_value=raw_b,
        source_record_id="synthetic-st02-det-1",
    )
    before_a = copy.deepcopy(env_a)

    res_a = normalizer.normalize_record(env_a)
    res_b = normalizer.normalize_record(env_b)

    assert env_a == before_a
    assert res_a["observation"]["raw_lineage"]["raw_digest"] == res_b["observation"]["raw_lineage"]["raw_digest"]
    assert res_a["catalog_projection"]["lineage"]["raw_digest"] == res_b["catalog_projection"]["lineage"]["raw_digest"]
    assert normalizer.canonical_json(res_a) == normalizer.canonical_json(res_b)

    # Mutating nested raw_value / normalized_value in the returned observation must not touch input.
    res_a["observation"]["raw_value"]["cpu"]["flags"].append("tampered")
    res_a["observation"]["raw_value"]["cpu"]["cores"] = 999
    res_a["observation"]["normalized_value"]["value"] = 999
    assert env_a == before_a


def test_invariant_all_field_kind_mappings_and_catalog_boundary() -> None:
    expected_catalog_excluded = {
        "device_id",
        "device_uuid",
        "tenant_id",
        "serial",
        "serial_number",
        "mac_address",
    }
    assert expected_catalog_excluded == set(normalizer.CATALOG_EXCLUDED_KEYS)

    for field_name, (exp_type, exp_kind) in normalizer.FIELD_KIND_MAP.items():
        raw_with_unit_identity = {
            "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
            "device_uuid": "15941709-aeca-49bd-bad5-7bda6f21a620",
            "tenant_id": "synthetic-tenant-placeholder",
            "serial": "synthetic-serial-test-01",
            "serial_number": "synthetic-serial-number-test-01",
            "mac_address": "02:00:00:00:00:99",
            "metric": field_name,
        }
        val: Any = True if field_name.endswith("_capable") else "synthetic-example-val"
        env = _make_synthetic_envelope(
            field_name,
            val,
            raw_value=raw_with_unit_identity,
            source_record_id=f"synthetic-st02-boundary-{field_name}",
        )
        res = normalizer.normalize_record(env)
        assert res["ok"] is True
        obs = res["observation"]
        proj = res["catalog_projection"]

        assert obs["observation_type"] == exp_type
        assert obs["kind"] == exp_kind
        assert obs["unrecognized_label"] is None
        assert proj["record_kind"] == ("hardware_product" if exp_type == "hardware" else "software_product")
        assert set(proj["lineage"]) == {"source_id", "source_record_id", "raw_digest"}
        assert normalizer.projection_leaks_unit_identity(proj) == []
        dumped_proj = json.dumps(proj, sort_keys=True)
        for token in (
            "15941709-aeca-49bd-bad5-7bda6f21a620",
            "synthetic-tenant-placeholder",
            "synthetic-serial-test-01",
            "synthetic-serial-number-test-01",
            "02:00:00:00:00:99",
        ):
            assert token not in dumped_proj

    for excluded_key in sorted(normalizer.CATALOG_EXCLUDED_KEYS):
        tampered = {
            "record_kind": "software_product",
            "lineage": {"nested": [{excluded_key: "synthetic-leak-test"}]},
        }
        assert normalizer.projection_leaks_unit_identity(tampered) == [
            f"lineage.nested[0].{excluded_key}"
        ]


@pytest.mark.parametrize(
    ("bad_input", "expected_codes", "expected_paths"),
    [
        (None, ["invalid_type"], ["$"]),
        ("synthetic-str", ["invalid_type"], ["$"]),
        (42, ["invalid_type"], ["$"]),
        (["not", "an", "object"], ["invalid_type"], ["$"]),
        ({"raw_value": None, "normalized_value": {"field_name": "cpu_model"}}, ["invalid_type"], ["raw_value"]),
        ({"raw_value": {}, "normalized_value": None}, ["invalid_type"], ["normalized_value"]),
        ({"raw_value": [], "normalized_value": "bad"}, ["invalid_type", "invalid_type"], ["raw_value", "normalized_value"]),
        ({"raw_value": {}, "normalized_value": {}}, ["missing_field"], ["normalized_value.field_name"]),
        ({"raw_value": {}, "normalized_value": {"field_name": 123}}, ["missing_field"], ["normalized_value.field_name"]),
        ({"raw_value": {}, "normalized_value": {"field_name": ""}}, ["missing_field"], ["normalized_value.field_name"]),
        ({"raw_value": {}, "normalized_value": {"field_name": " \t\n "}}, ["missing_field"], ["normalized_value.field_name"]),
    ],
)
def test_fail_closed_error_contracts_without_mutation(
    bad_input: Any,
    expected_codes: list[str],
    expected_paths: list[str],
) -> None:
    before = copy.deepcopy(bad_input)
    res = normalizer.normalize_record(bad_input)
    assert res["ok"] is False
    assert [e["code"] for e in res["errors"]] == expected_codes
    assert [e["path"] for e in res["errors"]] == expected_paths
    assert res["observation"] is None
    assert res["catalog_projection"] is None
    assert bad_input == before


def test_contract_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["live_database_verified"] is False
    assert report["live_network_verified"] is False
    assert report["passed"] is True

    assertions = report["assertions"]
    assert assertions["st01_positive_cases_verified"] == len(CASES)
    assert assertions["st01_negative_controls_verified"] == len(CONTROLS)
    assert assertions["st01_uncovered_field_mappings_verified"] == ["gpu_model", "os_version"]
    assert assertions["st01_uncovered_numeric_unit_suffixes_verified"] == ["count", "ghz", "kb", "mhz"]

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert {entry["capability"] for entry in unexercised} == {
        "postgresql_three_collection_persistence",
        "upstream_validate_seal_envelope_validation",
        "downstream_catalog_matching_and_conflict_resolution",
        "live_collector_and_network_ingestion",
        "projection_string_value_scanning_and_nan_rejection",
    }
    for entry in unexercised:
        assert entry["capability"].strip()
        assert entry["owner_or_boundary"].strip()
        assert entry["reason"].strip()
