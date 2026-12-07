"""Offline contract tests for UAD-E12-WP05-T01-ST01 (#879).

Exercises every synthetic canonical normalization case and negative control at
tests/fixtures/uad/e12/normalize/canonical/ against the parent T01 normalizer
(services/ingest/normalize/canonical/canonical_normalizer.py) using Python 3.12+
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
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from uad_provenance.source_provenance import canonical, sha256  # noqa: E402

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "normalize" / "canonical"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
NORMALIZER_PATH = ROOT / "services" / "ingest" / "normalize" / "canonical" / "canonical_normalizer.py"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-05-normalize-canonical.md"


def _load_normalizer():
    module_name = "e12_wp05_st01_canonical_normalizer"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, NORMALIZER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


normalizer = _load_normalizer()

CASES_DATA = json.loads(CASES_PATH.read_text(encoding="utf-8"))
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = CONTROLS_DATA["controls"]

_GOLDEN_BASE = copy.deepcopy(
    next(c["observation"] for c in CASES if c["case_id"] == "ST01-GOLDEN-LOCALE-CLOCK-BOINC")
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
    assert CASES_DATA["issue"] == 879
    assert CASES_DATA["parent_issue"] == 857
    assert CONTROLS_DATA["issue"] == 879
    assert CONTROLS_DATA["parent_issue"] == 857
    assert "synthetic" in CASES_DATA.get("note", "").lower()
    assert "synthetic" in CONTROLS_DATA.get("note", "").lower()

    categories = {c["category"] for c in CASES}
    assert {"golden_mixed_source", "typed_observation", "verification_state", "unrecognized_type"} <= categories
    golden_sources = {c["source"] for c in CASES if c["category"] == "golden_mixed_source"}
    assert {"boinc", "foldingathome", "osquery"} <= golden_sources

    assert all(c.get("synthetic") is True for c in CASES)
    assert all(c.get("synthetic") is True for c in CONTROLS)
    assert len({c["case_id"] for c in CASES}) == len(CASES)
    assert len({c["control_id"] for c in CONTROLS}) == len(CONTROLS)


@pytest.mark.parametrize("case", CASES, ids=[c["case_id"] for c in CASES])
def test_canonical_normalization_fixtures(case: dict) -> None:
    before = copy.deepcopy(case["observation"])
    result = normalizer.normalize_record(case["observation"])
    second = normalizer.normalize_record(copy.deepcopy(before))
    expected = case["expected"]

    assert result["ok"] is expected["ok"], f"{case['case_id']}: {result['errors']}"
    assert result["errors"] == expected["errors"], case["case_id"]
    assert normalizer.canonical_json(result) == normalizer.canonical_json(second), case["case_id"]

    # Input envelope is never mutated.
    assert case["observation"] == before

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

    # Mutating returned copies does not affect the input envelope.
    obs["raw_value"]["__synthetic_mutated"] = True
    obs["normalized_value"]["__synthetic_mutated"] = True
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


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_negative_controls_enforce_invariants(control: dict) -> None:
    before = copy.deepcopy(control["observation"])
    result = normalizer.normalize_record(control["observation"])
    expected = control["expected"]

    assert result["ok"] is expected["ok"], control["control_id"]
    assert [e["code"] for e in result["errors"]] == expected["codes"], control["control_id"]
    assert [e["path"] for e in result["errors"]] == expected["paths"], control["control_id"]
    assert control["observation"] == before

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


def test_golden_mixed_source_batch_covers_locale_firmware_and_unknown_unit() -> None:
    golden_cases = [c for c in CASES if c["category"] == "golden_mixed_source"]
    assert len(golden_cases) >= 3

    outputs = [normalizer.normalize_record(copy.deepcopy(c["observation"])) for c in golden_cases]
    assert all(out["ok"] is True for out in outputs)

    by_id = {c["case_id"]: out for c, out in zip(golden_cases, outputs)}
    locale_out = by_id["ST01-GOLDEN-LOCALE-CLOCK-BOINC"]["observation"]
    firmware_out = by_id["ST01-GOLDEN-FIRMWARE-STRING-FAH"]["observation"]
    unknown_out = by_id["ST01-GOLDEN-UNKNOWN-UNIT-GPU-FLOPS"]["observation"]

    assert locale_out["typed_value"]["unverified_reason"] == "locale_separator_unparsed"
    assert firmware_out["observation_type"] == "software"
    assert firmware_out["kind"] == "firmware"
    assert unknown_out["typed_value"]["unit"] == "unknown"
    assert unknown_out["typed_value"]["unit_original"] == "flops"
    assert unknown_out["unrecognized_label"] == "gpu_flops"


def test_all_field_kind_mappings_and_unit_suffixes_are_deterministic() -> None:
    for field_name, (expected_type, expected_kind) in normalizer.FIELD_KIND_MAP.items():
        obs = copy.deepcopy(_GOLDEN_BASE)
        obs["normalized_value"]["field_name"] = field_name
        obs["normalized_value"]["value"] = True if field_name.endswith("_capable") else "synthetic-val"
        res = normalizer.normalize_record(obs)
        assert res["ok"] is True
        assert res["observation"]["observation_type"] == expected_type
        assert res["observation"]["kind"] == expected_kind
        assert res["observation"]["unrecognized_label"] is None
        expected_record_kind = "hardware_product" if expected_type == "hardware" else "software_product"
        assert res["catalog_projection"]["record_kind"] == expected_record_kind

    for suffix, expected_unit in normalizer.UNIT_SUFFIX_MAP.items():
        obs = copy.deepcopy(_GOLDEN_BASE)
        obs["normalized_value"]["field_name"] = f"synthetic_metric{suffix}"
        obs["normalized_value"]["value"] = 123.456
        res = normalizer.normalize_record(obs)
        assert res["ok"] is True
        typed = res["observation"]["typed_value"]
        assert typed["unit"] == expected_unit
        assert typed["unit_original"] == suffix.lstrip("_")
        assert typed["precision_preserved"] is True


def test_projection_leak_detector_flags_excluded_keys_at_any_depth() -> None:
    for excluded_key in sorted(normalizer.CATALOG_EXCLUDED_KEYS):
        tampered = {
            "record_kind": "hardware_product",
            "nested": [{"inner": {excluded_key: "synthetic-excluded-val"}}],
        }
        assert normalizer.projection_leaks_unit_identity(tampered) == [
            f"nested[0].inner.{excluded_key}"
        ]


def test_negative_control_error_code_coverage_matches_contract() -> None:
    observed_codes = {
        code
        for control in CONTROLS
        for code in control["expected"]["codes"]
    }
    assert {"invalid_type", "missing_field"} <= observed_codes
