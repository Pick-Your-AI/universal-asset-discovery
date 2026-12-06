"""Tests for the UAD Software Architectures taxonomy, validator, and fixtures."""

from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from arch_validator import ArchitectureCatalogStore  # noqa: E402

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.v1.json"
FIXTURE_PATH = ROOT / "tests/fixtures/uad/software-catalog/architectures.json"


def test_software_architectures_schema_contract() -> None:
    schema = json.loads(SCHEMA_PATH.read_text())
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["properties"]["collection"]["const"] == "software_catalog"
    props = schema["properties"]["architecture"]["properties"]
    assert "arm64" in props["canonical_id"]["enum"]
    assert "armhf" in props["canonical_id"]["enum"]
    assert "universal" in props["canonical_id"]["enum"]
    assert "noarch" in props["canonical_id"]["enum"]
    assert props["evidence"]["items"]["properties"]["rights"]["enum"] == [
        "cleared",
        "synthetic",
    ]


def test_software_architectures_fixture_cases() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text())
    assert fixture["collection"] == "software_catalog"
    assert fixture["synthetic_only"] is True

    store = ArchitectureCatalogStore()
    results_by_case: dict[str, dict] = {}

    for case in fixture["cases"]:
        case_id = case["case_id"]
        expected = case["expected"]
        res = store.apply(case["input"])
        results_by_case[case_id] = res

        assert res["disposition"] == expected["disposition"], case_id
        assert res["reason"] == expected["reason"], case_id

        if expected["disposition"] == "refused":
            if "forbidden_fields" in expected:
                assert res.get("forbidden_fields") == expected["forbidden_fields"], case_id
            continue

        rec = res["record"]
        assert rec["collection"] == "software_catalog", case_id

        if "architecture_resolution" in expected:
            actual = rec["architecture_resolution"]
            for key, value in expected["architecture_resolution"].items():
                assert actual[key] == value, f"{case_id}: {key}"
            continue
        if "build_architectures" in expected:
            actual = rec["build_architectures"]
            for key, value in expected["build_architectures"].items():
                assert actual[key] == value, f"{case_id}: {key}"
            continue
        if "compatibility" in expected:
            assert rec["compatibility"] == expected["compatibility"], case_id
            continue

        architecture = rec["architecture"]
        if "arch_id_set" in expected:
            assert architecture["arch_id"], case_id
        if "canonical_id" in expected:
            assert architecture["canonical_id"] == expected["canonical_id"], case_id
        if "aliases" in expected:
            assert architecture["aliases"] == expected["aliases"], case_id
        if "claim_origins" in expected:
            assert [c["claim_origin"] for c in architecture["claims"]] == expected["claim_origins"], case_id
        if "same_arch_as_case" in expected:
            other = results_by_case[expected["same_arch_as_case"]]["record"]["architecture"]
            assert architecture["arch_id"] == other["arch_id"], case_id
        if "distinct_arch_from_case" in expected:
            other = results_by_case[expected["distinct_arch_from_case"]]["record"]["architecture"]
            assert architecture["arch_id"] != other["arch_id"], case_id


def test_arm64_and_armhf_stay_distinct() -> None:
    from arch_catalog import normalize_architecture

    arm64 = normalize_architecture("aarch64")
    armhf = normalize_architecture("armv7l")
    assert arm64.canonical_id == "arm64"
    assert armhf.canonical_id == "armhf"
    assert arm64.canonical_id != armhf.canonical_id
    assert arm64.bits == 64
    assert armhf.bits == 32


def test_null_is_not_universal() -> None:
    from arch_catalog import normalize_architecture

    missing = normalize_architecture(None)
    assert missing.canonical_id == "unknown"
    assert missing.canonical_id != "universal"
    empty = normalize_architecture("")
    assert empty.canonical_id == "unknown"


def test_negative_controls_reject_device_install_and_serial_keys() -> None:
    store = ArchitectureCatalogStore()
    base = {
        "target_collection": "software_catalog",
        "operation": "register_architecture",
        "architecture": "x86_64",
        "evidence": [
            {
                "kind": "architecture_taxonomy_entry",
                "source": "synthetic:arch-taxonomy",
                "rights": "synthetic",
                "terms": None,
                "retrieved_at": "2026-02-01T00:00:00Z",
            }
        ],
        "claims": [],
    }
    for forbidden_key, dummy_value in (
        ("serial_number", "SYNTH-SN-NEG"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("installed_at", "2026-02-01T00:00:00Z"),
        ("installed_count", 3),
        ("serial_note", "SYNTH-SERIAL-SUBSTRING-KEY"),
    ):
        res = store.apply({**base, forbidden_key: dummy_value})
        assert res["disposition"] == "refused", forbidden_key
        assert res["reason"] == "forbidden_installation_or_tenant_data", forbidden_key
        assert forbidden_key in res["forbidden_fields"], forbidden_key

    nested = store.apply(
        {**base, "claims": [{
            "claim_id": "clm-nested-1",
            "field": "note",
            "value": {"installed_count": 2},
            "claim_origin": "observed",
            "source_id": "synth-source",
            "recorded_at": "2026-02-01T00:00:00Z",
        }]}
    )
    assert nested["disposition"] == "refused"
    assert nested["reason"] == "forbidden_installation_or_tenant_data"

    wrong_col = store.apply({**base, "target_collection": "user_data"})
    assert wrong_col["disposition"] == "refused"
    assert wrong_col["reason"] == "forbidden_target_collection"
