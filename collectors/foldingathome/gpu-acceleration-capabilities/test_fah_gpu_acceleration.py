"""Offline tests for the Folding@home GPU acceleration capabilities contract (#418)."""

from __future__ import annotations

from dataclasses import fields
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from fah_gpu_acceleration import (  # noqa: E402
    CAPABILITY_EVIDENCE,
    FORBIDDEN_COMMANDS,
    PRIVACY_GATED_FIELDS,
    AccelerationClaim,
    GpuAcceleration,
    assert_no_probe_modules_loaded,
    collect_acceleration,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e05" / "acceleration.json"

CAPABILITIES = ("cuda", "opencl", "hip")


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _claim_by_capability(acceleration: GpuAcceleration, capability: str) -> AccelerationClaim:
    for claim in acceleration.claims:
        if claim.capability == capability:
            return claim
    raise AssertionError(f"missing claim for capability {capability}")


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    code_evidence = {key: [meta["label"], meta["evidence_url"]] for key, meta in CAPABILITY_EVIDENCE.items()}
    assert code_evidence == fixture["capability_evidence"]
    assert FORBIDDEN_COMMANDS == set(fixture["forbidden_commands"])
    assert PRIVACY_GATED_FIELDS == set(fixture["privacy_gated_fields"])


def test_each_fixture_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        result = collect_acceleration(case["gpu"])
        expected = case["expected"]

        assert result.gpu_present is expected["gpu_present"], case["case_id"]
        assert result.backend_visible is expected["backend_visible"], case["case_id"]

        for capability in CAPABILITIES:
            claim = _claim_by_capability(result, capability)
            assert claim.label == expected["labels"][capability], case["case_id"]
            assert claim.readiness.value == expected["readiness"][capability], case["case_id"]
            assert claim.reported_value == expected["reported_values"][capability], case["case_id"]
            assert claim.driver_state == expected["driver_state"], case["case_id"]
            assert claim.unverified is expected["unverified"], case["case_id"]


def test_each_claim_carries_evidence_url() -> None:
    result = collect_acceleration({"vendor": "NVIDIA", "driver": "active", "cuda": "12.0"})
    for claim in result.claims:
        assert claim.evidence_url, claim.capability
        assert claim.evidence_url.startswith("https://")


def test_no_privacy_gated_identifier_leaks() -> None:
    for model in (GpuAcceleration, AccelerationClaim):
        model_fields = {f.name for f in fields(model)}
        assert model_fields.isdisjoint(PRIVACY_GATED_FIELDS)


def test_workload_executed_is_always_false() -> None:
    result = collect_acceleration({"vendor": "NVIDIA", "driver": "active", "cuda": "12.0"})
    assert result.workload_executed is False


def test_no_probe_modules_loaded() -> None:
    assert_no_probe_modules_loaded()


def test_malformed_entry_raises() -> None:
    try:
        collect_acceleration("not-a-dict")
    except ValueError:
        pass
    else:
        raise AssertionError("non-dict gpu entry must raise ValueError")
