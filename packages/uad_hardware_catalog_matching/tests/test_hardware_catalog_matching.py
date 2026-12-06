"""Tests for the hardware catalog matching contract (UAD-E08-WP22-T01).

Standard library only; compatible with Python 3.12+. The package is imported
by dotted name (pytest runs with PYTHONPATH=packages).
"""

from __future__ import annotations

import json
from pathlib import Path

from uad_hardware_catalog_matching.hardware_catalog_matching import (
    ALGORITHM_REVISION,
    HardwareCatalogMatcher,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
assert (REPO_ROOT / "packages" / "uad_hardware_catalog_matching").is_dir(), "repo root resolution is off"

FIXTURE_PATH = (
    REPO_ROOT / "tests" / "fixtures" / "uad" / "hardware-catalog" / "catalog-matching.json"
)


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["collection"] == "hardware_catalog"
    assert fixture["synthetic_only"] is True

    for case in fixture["cases"]:
        case_id = case["name"]
        matcher = HardwareCatalogMatcher()
        explanations: list[str | None] = []
        for position, operation in enumerate(case["ops"]):
            result = matcher.apply(operation)
            expect = case["expects"][position]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{position}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{position}]"
            if result["disposition"] == "refused":
                explanations.append(None)
                continue
            if "match" not in result:
                explanations.append(None)
                continue
            match = result["match"]
            if "outcome" in expect:
                assert match["outcome"] == expect["outcome"], f"{case_id} op[{position}]"
            if "subject_id" in expect:
                assert match["subject_id"] == expect["subject_id"], f"{case_id} op[{position}]"
            if "candidates" in expect:
                assert match["candidates"] == expect["candidates"], f"{case_id} op[{position}]"
            if "method" in expect:
                assert match["method"] == expect["method"], f"{case_id} op[{position}]"
            if "confidence" in expect:
                assert match["confidence"] == expect["confidence"], f"{case_id} op[{position}]"
            if "revision_unconfirmed" in expect:
                assert match.get("revision_unconfirmed") is expect["revision_unconfirmed"], f"{case_id} op[{position}]"
            if "same_explanation_as" in expect:
                assert match["explanation"] == explanations[expect["same_explanation_as"]], f"{case_id} op[{position}]"
            assert match["algorithm_revision"] == ALGORITHM_REVISION, f"{case_id} op[{position}]"
            assert isinstance(match["explanation"], str) and match["explanation"], f"{case_id} op[{position}]"
            explanations.append(match["explanation"])


def test_matching_never_mutates_catalog_records() -> None:
    matcher = HardwareCatalogMatcher()
    matcher.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_model",
        "model": {"model_id": "model-readonly", "name": "Readonly Widget",
                  "identifiers": [{"type": "usb", "vendor_id": "4444", "product_id": "aaaa"}]},
    })
    matcher.apply({
        "target_collection": "hardware_catalog",
        "operation": "register_alias",
        "alias": {"alias_id": "alias-ro-1", "raw_form": "Readonly Old Name", "normalized_form": "Readonly Old Name",
                  "locale": "en", "source": {"source_id": "synthetic:alias-registry", "recorded_at": "2026-01-10T00:00:00Z"},
                  "validity": {"effective_from": "2026-01-10T00:00:00Z"},
                  "target": {"entity_type": "model", "target_id": "model-readonly"},
                  "alias_type": "oem", "curation_status": "curated", "verification_state": "verified"},
    })
    models_before = {mid: dict(model) for mid, model in matcher.models.items()}
    alias_records_before = matcher.alias_store.records()

    resolved = matcher.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_observation",
        "observation": {"observation_id": "obs-ro-1", "name": "Readonly Old Name"},
    })
    unresolved = matcher.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_observation",
        "observation": {"observation_id": "obs-ro-2", "name": "Missing Widget"},
    })
    assert resolved["match"]["outcome"] == "resolved"
    assert unresolved["match"]["outcome"] == "unresolved_unknown"
    assert matcher.models == models_before
    assert matcher.alias_store.records() == alias_records_before


def test_tied_candidates_never_auto_merge() -> None:
    matcher = HardwareCatalogMatcher()
    for model_id in ("model-tie-1", "model-tie-2"):
        matcher.apply({
            "target_collection": "hardware_catalog",
            "operation": "register_model",
            "model": {"model_id": model_id, "name": "Tie Widget",
                      "identifiers": [{"type": "usb", "vendor_id": "5555", "product_id": "bbbb"}]},
        })
    result = matcher.apply({
        "target_collection": "hardware_catalog",
        "operation": "resolve_observation",
        "observation": {"observation_id": "obs-tie-1", "name": "Tie Widget",
                        "usb": {"vendor_id": "5555", "product_id": "bbbb"}},
    })
    assert result["match"]["outcome"] == "ambiguous"
    assert result["match"]["subject_id"] is None
    assert result["match"]["candidates"] == ["model-tie-1", "model-tie-2"]


def test_unit_serial_and_tenant_keys_refused() -> None:
    matcher = HardwareCatalogMatcher()
    base = {
        "target_collection": "hardware_catalog",
        "operation": "resolve_observation",
        "observation": {"observation_id": "obs-probe-1", "name": "Probe Widget"},
    }
    for forbidden_key, value in (
        ("serial_number", "SYNTH-SN"),
        ("unit_serial", "SYNTH-UNIT"),
        ("device_uuid", "15941709-aeca-49bd-bad5-7bda6f21a620"),
        ("tenant_id", "11111111-1111-4111-8111-111111111111"),
        ("serial_note", "nested serial"),
    ):
        payload = dict(base)
        payload["observation"] = {**base["observation"], forbidden_key: value}
        result = matcher.apply(payload)
        assert result["disposition"] == "refused", forbidden_key
        assert result["reason"] == "forbidden_unit_or_tenant_identifier", forbidden_key
        assert forbidden_key in result["forbidden_fields"], forbidden_key

    unknown_op = matcher.apply({**base, "operation": "invent_catalog_entry"})
    assert unknown_op["reason"] == "unknown_operation"
