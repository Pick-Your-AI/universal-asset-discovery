"""Offline contract tests for UAD-E16-WP06-T01-ST01 (#1225): Classify source fields.

Exercises every adapter field classification rule, synthetic scenario, duplicate-name
lineage preservation case, and negative control in
``tests/fixtures/security/minimization.json`` and ``docs/security/minimization.md``
against the parent T01 ``MinimizationGate`` implementation in
``docs/security/test_e16_wp06_publish_a_field_level_collection_and_storage_all.py``.

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_T01_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp06_publish_a_field_level_collection_and_storage_all.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "minimization.json"
DOC_PATH = ROOT / "docs" / "security" / "minimization.md"


def _load_parent_t01() -> Any:
    module_name = "uad_e16_wp06_t01_parent_minimization"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_T01_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 module from {PARENT_T01_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_parent_t01()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_SPEC: dict[str, Any] = FIXTURE["source_field_classification"]
ADAPTER_CASES: list[dict[str, Any]] = FIXTURE["adapter_cases"]
NEGATIVE_CONTROLS: list[dict[str, Any]] = ST01_SPEC["negative_controls"]
CROSS_ADAPTER_DUP_CASES: list[dict[str, Any]] = FIXTURE["duplicate_name_differing_source_cases"]
SAME_ADAPTER_DUP_CASES: list[dict[str, Any]] = ST01_SPEC["duplicate_name_same_adapter_cases"]

ADAPTER_SAMPLE_VALUES: dict[str, dict[str, Any]] = {
    "boinc": {
        "os_name": "ExampleOS",
        "os_version": "1.0",
        "p_vendor": "ExampleVendor",
        "p_model": "Example CPU A",
        "p_features": "sse4_2 avx2",
        "p_ncpus": 8,
        "p_fpops": 2500000000.0,
        "p_iops": 5000000000.0,
        "p_calculated": 1780315200,
        "m_nbytes": 17179869184,
        "d_total": 536870912000,
        "coprocs": [{"type": "example-gpu", "count": 1}],
    },
    "foldingathome": {
        "info.version": "8.5.1",
        "info.cpus": 8,
        "info.gpus": [{"vendor": "ExampleGPUVendor", "description": "Example GPU X", "memory": 8192}],
        "info.os": "linux",
        "info.arch": "x86_64",
        "connected": True,
        "paused": True,
        "units_summary": {"total": 0, "running": 0, "paused": 0},
    },
}


def _gate() -> Any:
    return PARENT_T01.MinimizationGate(FIXTURE)


def _doc_text() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _entries_to_dict(entries: list[dict[str, Any]]) -> dict[str, Any]:
    return PARENT_T01._entries_to_dict(entries)


def _assert_rejected_values_absent(output: dict[str, Any], raw_input: dict[str, Any], rejected: list[dict[str, str]]) -> None:
    rendered = json.dumps(output)
    claims = output["normalized_value"]["claims"]
    for item in rejected:
        field_name = item["field"]
        assert field_name not in claims, field_name
        if field_name in raw_input and isinstance(raw_input[field_name], str) and raw_input[field_name]:
            assert raw_input[field_name] not in rendered, field_name


def _assert_lineage_preserved(output: dict[str, Any], envelope_context: dict[str, Any], adapter: str) -> None:
    for ctx_key in PARENT_T01.REQUIRED_ENVELOPE_CONTEXT_FIELDS:
        assert output[ctx_key] == envelope_context[ctx_key], ctx_key
    assert output["adapter"] == adapter
    assert output["destination"] == "user_data"
    assert output["retention_class"] == "raw_data"
    assert output["raw_digest"].startswith("sha256:")
    assert output["normalized_value"]["unverified"] is True
    assert output["normalized_value"]["compute_participation"] is False
    assert output["catalog_id"] is None
    assert output["match_confidence"] is None


def test_st01_fixture_metadata_and_secret_hygiene() -> None:
    assert "UAD-E16-WP06-T01-ST01" in FIXTURE["issue_refs"]
    assert ST01_SPEC["issue_ref"] == "UAD-E16-WP06-T01-ST01"
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False

    rendered = json.dumps(FIXTURE)
    for marker in ("BEGIN PRIVATE KEY", "-----BEGIN", "ghp_", "github_pat_", "AKIA"):
        assert marker not in rendered, marker


@pytest.mark.parametrize("adapter", ["boinc", "foldingathome"])
def test_adapter_classification_partitions_required_optional_and_prohibited_fields(adapter: str) -> None:
    spec = ST01_SPEC["adapters"][adapter]
    required = spec["required_fields"]
    optional = spec["optional_fields"]
    prohibited = spec["prohibited_fields"]

    assert required, f"{adapter} must declare required fields"
    assert optional, f"{adapter} must declare optional fields"
    assert prohibited, f"{adapter} must declare prohibited fields"

    assert len(required) == len(set(required))
    assert len(optional) == len(set(optional))
    assert len(prohibited) == len(set(prohibited))

    req_set = set(required)
    opt_set = set(optional)
    proh_set = set(prohibited)
    assert req_set.isdisjoint(opt_set)
    assert req_set.isdisjoint(proh_set)
    assert opt_set.isdisjoint(proh_set)

    allowlist_for_adapter = [
        entry for entry in FIXTURE["field_allowlist"] if entry["scope"] == adapter
    ]
    expected_req = [
        entry["field"] for entry in allowlist_for_adapter if entry["requirement"] == "required"
    ]
    expected_opt = [
        entry["field"] for entry in allowlist_for_adapter if entry["requirement"] == "optional"
    ]
    assert required == expected_req
    assert optional == expected_opt

    adapter_scope = f"{adapter}_and_catalogs"
    expected_prohibited = [
        entry["field"]
        for entry in FIXTURE["prohibited_fields"]
        if entry["scope"] in ("all_adapters_and_catalogs", adapter_scope)
    ]
    assert prohibited == expected_prohibited

    for entry in allowlist_for_adapter:
        assert entry["destination"] == "user_data"
        assert entry["purpose"].strip()
        assert entry["sensitivity"] in set(FIXTURE["sensitivity_classes"])
        assert entry["retention_class"] in set(FIXTURE["retention_classes"])

    assert set(spec["lineage_envelope_fields"]) >= set(PARENT_T01.REQUIRED_ENVELOPE_CONTEXT_FIELDS) | {
        "raw_digest",
        "normalized_value",
    }


def test_doc_adapter_classification_table_matches_fixture_and_links_resolve() -> None:
    doc = _doc_text()
    rows = PARENT_T01._parse_markdown_table(doc, "adapter-classification-summary")
    expected_rows = []
    for adapter in ("boinc", "foldingathome"):
        spec = ST01_SPEC["adapters"][adapter]
        expected_rows.append(
            [
                adapter,
                ", ".join(spec["required_fields"]),
                ", ".join(spec["optional_fields"]),
                ", ".join(spec["prohibited_fields"]),
                ", ".join(spec["lineage_envelope_fields"]),
            ]
        )
    assert rows == expected_rows
    assert "UAD-E16-WP06-T01-ST01" in doc
    assert "#1225" in doc
    PARENT_T01.test_doc_links_resolve_and_contain_no_secrets()


@pytest.mark.parametrize("case", ADAPTER_CASES, ids=[c["case_id"] for c in ADAPTER_CASES])
def test_fixture_adapter_cases_retain_lineage_and_reject_disallowed_inputs(case: dict[str, Any]) -> None:
    gate = _gate()
    raw_input = _entries_to_dict(case["input_entries"])
    result = gate.transform_adapter_input(
        adapter=case["adapter"],
        envelope_context=case["envelope_context"],
        raw_input=raw_input,
    )
    expected = case["expected"]
    assert result["decision"] == expected["decision"]
    assert result["destination"] == expected["destination"]
    assert result["rejected_fields"] == expected["rejected_fields"]

    if expected["decision"] == "rejected":
        assert result["output"] is None
    else:
        output = result["output"]
        assert output is not None
        _assert_lineage_preserved(output, case["envelope_context"], case["adapter"])
        assert list(output["normalized_value"]["claims"].keys()) == expected["approved_fields"]
        _assert_rejected_values_absent(output, raw_input, expected["rejected_fields"])


@pytest.mark.parametrize("case", NEGATIVE_CONTROLS, ids=[c["case_id"] for c in NEGATIVE_CONTROLS])
def test_st01_negative_controls_fail_closed_or_strip_prohibited_fields(case: dict[str, Any]) -> None:
    gate = _gate()
    raw_input = _entries_to_dict(case["input_entries"])
    result = gate.transform_adapter_input(
        adapter=case["adapter"],
        envelope_context=case["envelope_context"],
        raw_input=raw_input,
    )
    expected = case["expected"]
    assert result["decision"] == expected["decision"]
    assert result["destination"] == expected["destination"]
    assert result["rejected_fields"] == expected["rejected_fields"]

    if expected["decision"] == "rejected":
        assert result["output"] is None
    else:
        output = result["output"]
        assert output is not None
        _assert_lineage_preserved(output, case["envelope_context"], case["adapter"])
        assert list(output["normalized_value"]["claims"].keys()) == expected["approved_fields"]
        _assert_rejected_values_absent(output, raw_input, expected["rejected_fields"])


@pytest.mark.parametrize(
    "case",
    CROSS_ADAPTER_DUP_CASES,
    ids=[c["case_id"] for c in CROSS_ADAPTER_DUP_CASES],
)
def test_duplicate_names_across_adapters_preserve_differing_source_lineage(case: dict[str, Any]) -> None:
    gate = _gate()
    outputs: list[dict[str, Any]] = []
    for record in case["records"]:
        raw_input = _entries_to_dict(record["input_entries"])
        result = gate.transform_adapter_input(
            adapter=record["adapter"],
            envelope_context=record["envelope_context"],
            raw_input=raw_input,
        )
        assert result["decision"] == "accepted_minimized"
        assert result["output"] is not None
        _assert_lineage_preserved(result["output"], record["envelope_context"], record["adapter"])
        _assert_rejected_values_absent(result["output"], raw_input, result["rejected_fields"])
        outputs.append(result["output"])

    assert len(outputs) == 2
    assert outputs[0]["source_id"] != outputs[1]["source_id"]
    assert outputs[0]["source_record_id"] != outputs[1]["source_record_id"]
    assert outputs[0]["observation_id"] != outputs[1]["observation_id"]
    assert outputs[0]["raw_digest"] != outputs[1]["raw_digest"]
    assert outputs[0]["normalized_value"]["claims"]["p_model"] == case["shared_product_label"]
    assert (
        outputs[1]["normalized_value"]["claims"]["info.gpus"][0]["description"]
        == case["shared_product_label"]
    )


@pytest.mark.parametrize(
    "case",
    SAME_ADAPTER_DUP_CASES,
    ids=[c["case_id"] for c in SAME_ADAPTER_DUP_CASES],
)
def test_duplicate_names_within_same_adapter_preserve_differing_source_lineage(case: dict[str, Any]) -> None:
    gate = _gate()
    adapter = case["adapter"]
    outputs: list[dict[str, Any]] = []
    for record in case["records"]:
        raw_input = _entries_to_dict(record["input_entries"])
        result = gate.transform_adapter_input(
            adapter=adapter,
            envelope_context=record["envelope_context"],
            raw_input=raw_input,
        )
        assert result["decision"] == "accepted_minimized"
        assert result["output"] is not None
        _assert_lineage_preserved(result["output"], record["envelope_context"], adapter)
        _assert_rejected_values_absent(result["output"], raw_input, result["rejected_fields"])
        outputs.append(result["output"])

    assert len(outputs) == 2
    assert outputs[0]["source_id"] != outputs[1]["source_id"]
    assert outputs[0]["source_record_id"] != outputs[1]["source_record_id"]
    assert outputs[0]["observation_id"] != outputs[1]["observation_id"]
    assert outputs[0]["raw_digest"] != outputs[1]["raw_digest"]
    assert outputs[0]["device_id"] == outputs[1]["device_id"]

    label_field = case["label_field"]
    if label_field == "p_model":
        assert outputs[0]["normalized_value"]["claims"]["p_model"] == case["shared_product_label"]
        assert outputs[1]["normalized_value"]["claims"]["p_model"] == case["shared_product_label"]
    else:
        assert (
            outputs[0]["normalized_value"]["claims"]["info.gpus"][0]["description"]
            == case["shared_product_label"]
        )
        assert (
            outputs[1]["normalized_value"]["claims"]["info.gpus"][0]["description"]
            == case["shared_product_label"]
        )


@pytest.mark.parametrize("adapter", ["boinc", "foldingathome"])
def test_required_vs_optional_field_boundaries_by_adapter(adapter: str) -> None:
    gate = _gate()
    ctx = copy.deepcopy(ADAPTER_CASES[0]["envelope_context"])
    spec = ST01_SPEC["adapters"][adapter]
    full_payload = copy.deepcopy(ADAPTER_SAMPLE_VALUES[adapter])

    # All required + optional fields accepted cleanly.
    full_res = gate.transform_adapter_input(adapter, ctx, full_payload)
    assert full_res["decision"] == "accepted"
    assert full_res["rejected_fields"] == []
    assert full_res["output"] is not None
    _assert_lineage_preserved(full_res["output"], ctx, adapter)

    # Required-only payload (all optional fields omitted) still succeeds.
    required_only = {k: full_payload[k] for k in spec["required_fields"]}
    req_res = gate.transform_adapter_input(adapter, ctx, required_only)
    assert req_res["decision"] == "accepted"
    assert req_res["rejected_fields"] == []
    assert list(req_res["output"]["normalized_value"]["claims"].keys()) == spec["required_fields"]

    # Omitting any single required field fails closed with missing_required_field.
    for req_field in spec["required_fields"]:
        missing_payload = copy.deepcopy(required_only)
        missing_payload.pop(req_field)
        fail_res = gate.transform_adapter_input(adapter, ctx, missing_payload)
        assert fail_res["decision"] == "rejected"
        assert fail_res["destination"] == "rejected"
        assert fail_res["output"] is None
        assert fail_res["rejected_fields"] == [
            {"field": req_field, "reason": "missing_required_field"}
        ]


def test_cross_adapter_fields_are_rejected_as_unknown() -> None:
    gate = _gate()
    ctx = copy.deepcopy(ADAPTER_CASES[0]["envelope_context"])

    boinc_req = {k: ADAPTER_SAMPLE_VALUES["boinc"][k] for k in ST01_SPEC["adapters"]["boinc"]["required_fields"]}
    for fah_field, fah_val in ADAPTER_SAMPLE_VALUES["foldingathome"].items():
        payload = {**boinc_req, fah_field: copy.deepcopy(fah_val)}
        res = gate.transform_adapter_input("boinc", ctx, payload)
        assert res["decision"] == "accepted_minimized"
        assert res["rejected_fields"] == [
            {"field": fah_field, "reason": "unknown_field_not_allowlisted"}
        ]
        assert fah_field not in res["output"]["normalized_value"]["claims"]

    fah_req = {
        k: ADAPTER_SAMPLE_VALUES["foldingathome"][k]
        for k in ST01_SPEC["adapters"]["foldingathome"]["required_fields"]
    }
    for boinc_field, boinc_val in ADAPTER_SAMPLE_VALUES["boinc"].items():
        payload = {**fah_req, boinc_field: copy.deepcopy(boinc_val)}
        res = gate.transform_adapter_input("foldingathome", ctx, payload)
        assert res["decision"] == "accepted_minimized"
        assert res["rejected_fields"] == [
            {"field": boinc_field, "reason": "unknown_field_not_allowlisted"}
        ]
        assert boinc_field not in res["output"]["normalized_value"]["claims"]
