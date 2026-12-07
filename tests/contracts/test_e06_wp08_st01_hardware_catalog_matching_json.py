"""Offline contract tests for UAD-E06-WP08-T01-ST01 (#533).

Validates the executable synthetic replay fixture at
``tests/fixtures/uad/initial-inventory/hardware-catalog-matching.json`` against
the hardware catalog matching harness
(``tests/integration/compute/hardware-catalog-matching/e06_hardware_catalog_matching.py``)
and the underlying E08 catalog matching contract
(``packages/uad_hardware_catalog_matching/hardware_catalog_matching.py``):

- Replays every planned ST01 fixture case (``hcm-01-exact-pci-tuple``,
  ``hcm-02-ambiguous-same-vendor-device``, ``hcm-03-whitespace-only-alias``,
  ``hcm-04-no-match-record``, ``hcm-05-tied-revision-stays-null``) against the
  real harness and verifies exact outcome, subject, method, confidence,
  candidates, revision, and verbatim provenance preservation.
- Verifies reproducible candidate links, immutable source observations,
  read-only catalog/alias stores, and null revision unless uniquely supported.
- Exercises edge cases (whitespace-only observation names, case-sensitive alias
  preservation, missing revision maps, name-only review disposition) and
  fail-closed refusals (missing provenance, malformed observations, forbidden
  unit/tenant keys, cross-collection writes, unknown operations).
- Enforces passive Phase 1 boundaries and synthetic-only fixture hygiene.

Python stdlib-only (>= 3.12) + pytest; 100% offline, zero network calls.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from uad_hardware_catalog_matching import (
    ALGORITHM_REVISION,
    COLLECTION,
    HardwareCatalogMatcher,
)

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages" / "uad_hardware_catalog_matching").is_dir(), (
    "repo root resolution failed"
)

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "hardware-catalog-matching.json"
)
HARNESS_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "hardware-catalog-matching"
    / "e06_hardware_catalog_matching.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "hardware-catalog-matching"
    / "test_e06_hardware_catalog_matching.py"
)
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E06-WP08-T01-ST01.md"
SPEC_DOC_PATH = (
    ROOT / "docs" / "planning" / "initial-inventory" / "hardware-catalog-matching.md"
)

EXPECTED_CASE_IDS = (
    "hcm-01-exact-pci-tuple",
    "hcm-02-ambiguous-same-vendor-device",
    "hcm-03-whitespace-only-alias",
    "hcm-04-no-match-record",
    "hcm-05-tied-revision-stays-null",
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_harness_module() -> Any:
    """Load the E06 hardware catalog matching module with sys.modules registered first."""
    module_name = "e06_wp08_st01_hardware_catalog_matching_harness"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, HARNESS_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load harness module: {HARNESS_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


HARNESS_MOD = _load_harness_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _fixture_digest() -> str:
    return hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()


def _build_harness(
    fixture: dict[str, Any], case: dict[str, Any]
) -> tuple[Any, HardwareCatalogMatcher]:
    """Construct a fresh CatalogMatchHarness seeded with fixture models and case alias."""
    matcher = HardwareCatalogMatcher()
    for model in fixture["models"]:
        reg_model = matcher.apply(
            {
                "target_collection": COLLECTION,
                "operation": "register_model",
                "model": copy.deepcopy(model),
            }
        )
        assert reg_model["disposition"] == "accepted", reg_model
    if "alias" in case:
        reg_alias = matcher.apply(
            {
                "target_collection": COLLECTION,
                "operation": "register_alias",
                "alias": copy.deepcopy(case["alias"]),
            }
        )
        assert reg_alias["disposition"] == "accepted", reg_alias
    revision_map = {
        model_id: tuple(revs)
        for model_id, revs in case.get("revision_map_override", fixture["revision_map"]).items()
    }
    return HARNESS_MOD.CatalogMatchHarness(matcher=matcher, revision_map=revision_map), matcher


def _assert_provenance_preserved(
    result: Any, tenant_id: str, observation: dict[str, Any]
) -> None:
    """Verify every required provenance field is copied verbatim onto CatalogMatchResult."""
    assert result.tenant_id == tenant_id
    for field in HARNESS_MOD.REQUIRED_PROVENANCE_FIELDS:
        if field == "tenant_id":
            assert result.tenant_id == observation["tenant_id"]
        else:
            assert getattr(result, field) == observation[field], field


def _make_sample_observation() -> dict[str, Any]:
    return {
        "tenant_id": "tenant-synthetic-test",
        "device_uuid": "99999999-0000-4000-8000-000000000099",
        "source_id": "boinc",
        "source_record_id": "synthetic-rec-99",
        "observed_at": "2026-02-12T10:00:00Z",
        "ingested_at": "2026-02-12T10:00:01Z",
        "adapter_version": "1.0.0",
        "schema_version": "1.0.0",
        "normalized": {
            "pci": {
                "vendor_id": "10de",
                "device_id": "2684",
                "subsystem_vendor": "1043",
                "subsystem_device": "88b8",
            },
            "name": "Synthetic GPU 9000",
        },
    }


def test_fixture_metadata_digest_and_case_inventory() -> None:
    """Verify fixture schema metadata, passive boundaries, digest stability, and case IDs."""
    assert FIXTURE_PATH.is_file()
    assert HARNESS_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()

    digest_before = _fixture_digest()
    assert len(digest_before) == 64

    fixture = _load_fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["schema_version"] == "1.0.0"

    dumped = json.dumps(fixture)
    for phrase in ("no workload", "no credentials", "no live endpoints", "no execution claim"):
        assert phrase in dumped, f"missing passive Phase 1 marker: {phrase}"
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(dumped), f"secret-like pattern matched: {pattern.pattern}"

    case_ids = tuple(case["case_id"] for case in fixture["cases"])
    assert case_ids == EXPECTED_CASE_IDS
    assert _fixture_digest() == digest_before


def test_prompt_and_spec_align_with_fixture_cases() -> None:
    """Verify ST01 prompt and planning spec reference the fixture and every planned case."""
    st01_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    spec_text = SPEC_DOC_PATH.read_text(encoding="utf-8")

    assert "hardware-catalog-matching.json" in st01_text
    assert "tests/fixtures/uad/initial-inventory/hardware-catalog-matching.json" in st01_text
    assert "tests/fixtures/uad/initial-inventory/hardware-catalog-matching.json" in spec_text
    assert "tests/integration/compute/hardware-catalog-matching/e06_hardware_catalog_matching.py" in spec_text
    for case_id in EXPECTED_CASE_IDS:
        assert case_id in spec_text, case_id


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_planned_fixture_case_replay(case_id: str) -> None:
    """Replay each planned ST01 fixture case and verify expected result, immutability, and repeatability."""
    fixture = _load_fixture()
    case = next(c for c in fixture["cases"] if c["case_id"] == case_id)
    harness, matcher = _build_harness(fixture, case)

    obs_before = copy.deepcopy(case["observation"])
    models_before = copy.deepcopy(matcher.models)
    aliases_before = matcher.alias_store.records()

    result = harness.match(case["tenant_id"], case["observation"])
    expected = case["expected"]

    _assert_provenance_preserved(result, case["tenant_id"], case["observation"])
    assert result.outcome == expected["outcome"]
    assert result.subject_id == expected["subject_id"]
    assert result.revision == expected["revision"]
    assert result.algorithm_revision == ALGORITHM_REVISION

    if "method" in expected:
        assert result.method == expected["method"]
    if "confidence" in expected:
        assert result.confidence == expected["confidence"]
    if "candidates" in expected:
        assert result.candidates == tuple(expected["candidates"])

    # Source observation and catalog registries must remain completely unchanged.
    assert case["observation"] == obs_before
    assert matcher.models == models_before
    assert matcher.alias_store.records() == aliases_before

    # Candidate link must be strictly reproducible across replays.
    replay = harness.match(case["tenant_id"], case["observation"])
    assert replay == result


def test_replay_report_retains_case_ids_digest_and_pass_states() -> None:
    """Execute the full fixture replay summary matching ST01 testing requirements."""
    fixture = _load_fixture()
    digest = _fixture_digest()
    records: list[dict[str, Any]] = []

    for case in fixture["cases"]:
        harness, _ = _build_harness(fixture, case)
        result = harness.match(case["tenant_id"], case["observation"])
        expected = case["expected"]
        matched_expected = (
            result.outcome == expected["outcome"]
            and result.subject_id == expected["subject_id"]
            and result.revision == expected["revision"]
            and ("method" not in expected or result.method == expected["method"])
            and ("confidence" not in expected or result.confidence == expected["confidence"])
            and ("candidates" not in expected or result.candidates == tuple(expected["candidates"]))
        )
        assert matched_expected, case["case_id"]
        records.append(
            {
                "case_id": case["case_id"],
                "outcome": result.outcome,
                "subject_id": result.subject_id,
                "method": result.method,
                "revision": result.revision,
                "status": "pass",
            }
        )

    assert len(digest) == 64
    assert [r["case_id"] for r in records] == list(EXPECTED_CASE_IDS)
    assert all(r["status"] == "pass" for r in records)


def test_whitespace_alias_normalization_and_case_sensitivity_edges() -> None:
    """Verify whitespace collapsing on alias lookup, case preservation, and blank-name refusal."""
    fixture = _load_fixture()
    alias_case = next(c for c in fixture["cases"] if c["case_id"] == "hcm-03-whitespace-only-alias")
    harness, _ = _build_harness(fixture, alias_case)

    # Whitespace variations in observation.normalized.name resolve to the same alias.
    spaced_obs = copy.deepcopy(alias_case["observation"])
    spaced_obs["normalized"]["name"] = "  Synthetic\t GPU\n9000  "
    resolved = harness.match(alias_case["tenant_id"], spaced_obs)
    assert resolved.outcome == "resolved"
    assert resolved.subject_id == "synthetic-gpu-9000"
    assert resolved.method == "alias"
    assert resolved.confidence == 0.5
    assert resolved.revision == "A0"

    # Case differences do NOT collapse under NFC/whitespace normalization.
    lowercase_obs = copy.deepcopy(alias_case["observation"])
    lowercase_obs["normalized"]["name"] = "synthetic gpu 9000"
    unmatched_case = harness.match(alias_case["tenant_id"], lowercase_obs)
    assert unmatched_case.outcome == "unresolved_unknown"
    assert unmatched_case.subject_id is None
    assert unmatched_case.method == "no_candidate"
    assert unmatched_case.revision is None

    # Pure whitespace-only observation name never matches any model or alias.
    blank_obs = copy.deepcopy(alias_case["observation"])
    blank_obs["normalized"]["name"] = "   \t\n  "
    unmatched_blank = harness.match(alias_case["tenant_id"], blank_obs)
    assert unmatched_blank.outcome == "unresolved_unknown"
    assert unmatched_blank.subject_id is None
    assert unmatched_blank.method == "no_candidate"
    assert unmatched_blank.candidates == ()
    assert unmatched_blank.revision is None


def test_missing_revision_and_name_only_stay_unresolved() -> None:
    """Missing revision maps yield null revision; name-only observations stay needs_review."""
    fixture = _load_fixture()
    base_case = next(c for c in fixture["cases"] if c["case_id"] == "hcm-01-exact-pci-tuple")

    missing_rev_case = copy.deepcopy(base_case)
    missing_rev_case["revision_map_override"] = {}
    harness_missing, _ = _build_harness(fixture, missing_rev_case)
    res_missing = harness_missing.match(missing_rev_case["tenant_id"], missing_rev_case["observation"])
    assert res_missing.outcome == "resolved"
    assert res_missing.subject_id == "synthetic-gpu-9000"
    assert res_missing.revision is None
    assert HARNESS_MOD.compute_revision(None, {"synthetic-gpu-9000": ("A0",)}) is None

    # Plain name without identifier or alias returns needs_review, never resolved.
    harness_name_only, _ = _build_harness(fixture, base_case)
    name_only_obs = copy.deepcopy(base_case["observation"])
    name_only_obs["normalized"] = {"name": "Synthetic GPU 9000"}
    res_name_only = harness_name_only.match(base_case["tenant_id"], name_only_obs)
    assert res_name_only.outcome == "needs_review"
    assert res_name_only.subject_id is None
    assert res_name_only.method == "name_only"
    assert res_name_only.candidates == ("synthetic-gpu-9000",)
    assert res_name_only.confidence is None
    assert res_name_only.revision is None


@pytest.mark.parametrize(
    ("field_name", "bad_value", "expected_msg"),
    [
        ("tenant_id", "", "observation tenant_id must be a non-empty string"),
        ("device_uuid", "", "observation device_uuid must be a non-empty string"),
        ("source_id", "", "observation source_id must be a non-empty string"),
        ("source_record_id", "", "observation source_record_id must be a non-empty string"),
        ("observed_at", "", "observation observed_at must be a non-empty string"),
        ("ingested_at", "", "observation ingested_at must be a non-empty string"),
        ("adapter_version", "", "observation adapter_version must be a non-empty string"),
        ("schema_version", "", "observation schema_version must be a non-empty string"),
        ("normalized", "not-a-dict", "observation normalized must be an object"),
    ],
)
def test_harness_refuses_incomplete_or_malformed_observations(
    field_name: str, bad_value: Any, expected_msg: str
) -> None:
    """Verify CatalogMatchHarness fails closed on every missing/invalid observation field."""
    fixture = _load_fixture()
    case = fixture["cases"][0]
    harness, _ = _build_harness(fixture, case)

    broken = _make_sample_observation()
    broken[field_name] = bad_value
    with pytest.raises(HARNESS_MOD.CatalogMatchError, match=expected_msg):
        harness.match("tenant-synthetic-test", broken)


def test_harness_refuses_bad_tenant_and_non_mapping_observation() -> None:
    """Verify CatalogMatchHarness rejects invalid tenant_id, non-mapping observations, and matcher refusals."""
    fixture = _load_fixture()
    case = fixture["cases"][0]
    harness, _ = _build_harness(fixture, case)
    obs = _make_sample_observation()

    for bad_tenant in ("", None, 123):
        with pytest.raises(HARNESS_MOD.CatalogMatchError, match="tenant_id must be a non-empty string"):
            harness.match(bad_tenant, obs)  # type: ignore[arg-type]

    for bad_obs in ("not-an-object", ["list"], None):
        with pytest.raises(HARNESS_MOD.CatalogMatchError, match="observation must be an object"):
            harness.match("tenant-synthetic-test", bad_obs)  # type: ignore[arg-type]

    # If normalized injects a forbidden unit key, underlying matcher refuses and harness raises.
    refusal_obs = _make_sample_observation()
    refusal_obs["normalized"]["pci"]["serial_number"] = "SYNTHETIC-TEST-SERIAL"
    with pytest.raises(HARNESS_MOD.CatalogMatchError, match="matcher refused: forbidden_unit_or_tenant_identifier"):
        harness.match("tenant-synthetic-test", refusal_obs)


@pytest.mark.parametrize(
    ("forbidden_key", "forbidden_value"),
    [
        ("serial_number", "SYNTHETIC-EXAMPLE-SN-001"),
        ("unit_serial", "SYNTHETIC-EXAMPLE-UNIT-001"),
        ("device_uuid", "11111111-0000-4000-8000-000000000001"),
        ("tenant_id", "tenant-synthetic-example"),
        ("host_id", "synthetic-host-example"),
        ("hostname", "synthetic-node.example.invalid"),
        ("raw_payload", "synthetic-raw-payload-example"),
    ],
)
def test_matcher_refuses_unit_and_tenant_keys_and_wrong_collection(
    forbidden_key: str, forbidden_value: str
) -> None:
    """Verify three-collections isolation and forbidden key refusal on HardwareCatalogMatcher."""
    matcher = HardwareCatalogMatcher()

    wrong_collection = matcher.apply(
        {
            "target_collection": "user_data",
            "operation": "resolve_observation",
            "observation": {"observation_id": "obs-synthetic-1", "name": "Synthetic GPU 9000"},
        }
    )
    assert wrong_collection["disposition"] == "refused"
    assert wrong_collection["reason"] == "forbidden_target_collection"

    unknown_op = matcher.apply(
        {
            "target_collection": COLLECTION,
            "operation": "invent_hardware_entry",
            "observation": {"observation_id": "obs-synthetic-2", "name": "Synthetic GPU 9000"},
        }
    )
    assert unknown_op["disposition"] == "refused"
    assert unknown_op["reason"] == "unknown_operation"

    forbidden_op = matcher.apply(
        {
            "target_collection": COLLECTION,
            "operation": "resolve_observation",
            "observation": {
                "observation_id": "obs-synthetic-3",
                "name": "Synthetic GPU 9000",
                forbidden_key: forbidden_value,
            },
        }
    )
    assert forbidden_op["disposition"] == "refused"
    assert forbidden_op["reason"] == "forbidden_unit_or_tenant_identifier"
    assert forbidden_key in forbidden_op["forbidden_fields"]
