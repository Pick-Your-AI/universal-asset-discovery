"""Offline contract tests for UAD-E06-WP06-T01-ST01 (#468).

Replays every planned synthetic case in
``tests/fixtures/uad/initial-inventory/duplicate-detection.json`` against the
real duplicate-detection module
(``tests/integration/compute/duplicate-detection/e06_duplicate_detection.py``)
and verifies:
- Duplicate delivery emits one observation and ignores exact retries.
- Out-of-order delivery deduplicates by identity, not arrival order.
- Payload variants and later readings retain their own lineage.
- Second collector corroboration retains both independent sources.
- Provenance fields (observed_at, ingested_at, source_record_id,
  adapter_version, schema_version, device_uuid, tenant_id) are preserved
  verbatim.
- Incomplete provenance, non-object payloads, and malformed observations fail
  closed with ``DuplicateDetectionError`` and zero stored records.
- Tenant isolation and retry-with-distinct-ingested_at edge cases hold.
- Deterministic replay captures case IDs, exact SHA-256 fixture digest,
  pass/refusal states, and zero unexpected outputs.

Python >= 3.12 standard library + pytest only; 100% offline; synthetic only.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "initial-inventory" / "duplicate-detection.json"
MODULE_PATH = ROOT / "tests" / "integration" / "compute" / "duplicate-detection" / "e06_duplicate_detection.py"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_DD_MOD = _load_module("uad_e06_wp06_t01_duplicate_detection", MODULE_PATH)

DuplicateDetectionError = _DD_MOD.DuplicateDetectionError
DuplicateDetector = _DD_MOD.DuplicateDetector
Observation = _DD_MOD.Observation
REQUIRED_OBSERVATION_FIELDS: tuple[str, ...] = _DD_MOD.REQUIRED_OBSERVATION_FIELDS
check_fixture_metadata = _DD_MOD.check_fixture_metadata
event_key = _DD_MOD.event_key
validate_observation = _DD_MOD.validate_observation

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}

EXPECTED_CASE_IDS = (
    "dd-01-duplicate-delivery",
    "dd-02-out-of-order-delivery",
    "dd-03-payload-variant-same-key",
    "dd-04-second-collector-corroboration",
    "dd-05-later-reading",
    "dd-06-provenance-preserved",
    "dd-07-incomplete-provenance-refused",
    "dd-08-non-object-payload-refused",
    "dd-09-malformed-observation-refused",
    "dd-10-retry-distinct-ingested-at",
    "dd-11-tenant-isolation-same-event",
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
)


def _replay_case(case: dict[str, Any]) -> dict[str, Any]:
    """Replay one fixture case against DuplicateDetector and summarize its state."""
    detector = DuplicateDetector()
    expected = case["expected"]
    if expected.get("outcome") == "refused":
        errors: list[str] = []
        for obs in case["observations"]:
            with pytest.raises(DuplicateDetectionError) as exc_info:
                detector.ingest(obs)
            errors.append(str(exc_info.value))
        return {
            "case_id": case["case_id"],
            "state": "refused",
            "detector": detector,
            "errors": errors,
        }

    outcomes = [detector.ingest(obs) for obs in case["observations"]]
    return {
        "case_id": case["case_id"],
        "state": "pass",
        "detector": detector,
        "outcomes": outcomes,
    }


def _run_full_fixture_replay() -> dict[str, Any]:
    """Execute the full fixture replay and collect digest, states, and mismatches."""
    fixture_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    case_results: list[dict[str, Any]] = []
    unexpected_outputs: list[dict[str, Any]] = []

    for case in CASES:
        res = _replay_case(case)
        expected = case["expected"]
        detector: DuplicateDetector = res["detector"]

        if res["state"] == "refused":
            if len(detector.records()) != expected["stored_count"]:
                unexpected_outputs.append(
                    {
                        "case_id": case["case_id"],
                        "reason": f"expected stored_count={expected['stored_count']}, got {len(detector.records())}",
                    }
                )
            if not any(expected["reason_substring"] in err for err in res["errors"]):
                unexpected_outputs.append(
                    {
                        "case_id": case["case_id"],
                        "reason": f"missing reason substring {expected['reason_substring']!r}",
                    }
                )
        elif "outcomes" in expected and res["outcomes"] != expected["outcomes"]:
            unexpected_outputs.append(
                {
                    "case_id": case["case_id"],
                    "reason": f"expected outcomes={expected['outcomes']!r}, got {res['outcomes']!r}",
                }
            )

        case_results.append(
            {
                "case_id": case["case_id"],
                "state": res["state"],
            }
        )

    return {
        "fixture_path": str(FIXTURE_PATH.relative_to(ROOT)),
        "fixture_sha256": fixture_digest,
        "case_results": case_results,
        "unexpected_outputs": unexpected_outputs,
    }


def test_fixture_metadata_boundaries_and_unique_case_ids() -> None:
    check_fixture_metadata(FIXTURE)
    assert FIXTURE.get("schema_version") == "1.0.0"

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"forbidden secret pattern matched: {pattern.pattern}"

    for phrase in ("no workload", "no credentials", "no live endpoints", "no execution claim"):
        assert phrase in raw_text, f"missing passive Phase 1 boundary phrase: {phrase}"

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id values in fixture"
    for expected_id in EXPECTED_CASE_IDS:
        assert expected_id in CASES_BY_ID, f"missing planned fixture case: {expected_id}"


def test_contracts_dir_has_no_init_and_module_is_offline_stdlib_only() -> None:
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    source = MODULE_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(MODULE_PATH))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS)


def test_full_fixture_replay_retains_digest_states_and_zero_unexpected_outputs() -> None:
    report_a = _run_full_fixture_replay()
    report_b = _run_full_fixture_replay()

    assert re.fullmatch(r"[0-9a-f]{64}", report_a["fixture_sha256"])
    assert report_a == report_b
    assert report_a["unexpected_outputs"] == []
    assert [entry["case_id"] for entry in report_a["case_results"]] == list(EXPECTED_CASE_IDS)
    assert {entry["state"] for entry in report_a["case_results"]} == {"pass", "refused"}


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_planned_fixture_case_replay(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]
    result = _replay_case(case)
    detector: DuplicateDetector = result["detector"]

    if expected.get("outcome") == "refused":
        assert result["state"] == "refused"
        assert len(detector.records()) == expected["stored_count"]
        assert any(expected["reason_substring"] in err for err in result["errors"])
        return

    assert result["state"] == "pass"
    outcomes: list[str] = result["outcomes"]
    records = detector.records()
    first_obs = case["observations"][0]

    if "outcomes" in expected:
        assert outcomes == expected["outcomes"]

    if case_id == "dd-01-duplicate-delivery":
        assert len(records) == 1
        assert detector.unique_event_count(
            first_obs["tenant_id"], first_obs["device_uuid"], first_obs["event_id"]
        ) == expected["unique_event_count"]

    elif case_id == "dd-02-out-of-order-delivery":
        assert len(records) == expected["unique_event_count"]
        assert detector.unique_event_count(first_obs["tenant_id"], first_obs["device_uuid"], "ev-1") == 1
        assert detector.unique_event_count(first_obs["tenant_id"], first_obs["device_uuid"], "ev-2") == 1

    elif case_id == "dd-03-payload-variant-same-key":
        lineage = detector.lineage(event_key(records[0]))
        assert len(lineage) == expected["lineage_entries"]
        assert [rec.payload["gpu_count"] for rec in lineage] == expected["values_retained"]

    elif case_id == "dd-04-second-collector-corroboration":
        assert detector.sources_for_event(
            first_obs["tenant_id"], first_obs["device_uuid"], first_obs["event_id"]
        ) == tuple(expected["sources"])
        assert detector.unique_event_count(
            first_obs["tenant_id"], first_obs["device_uuid"], first_obs["event_id"]
        ) == expected["unique_event_count"]
        assert len(records) == 2

    elif case_id == "dd-05-later-reading":
        lineage = detector.lineage(event_key(records[0]))
        assert len(lineage) == expected["lineage_entries"]
        assert [rec.observed_at for rec in lineage] == [
            obs["observed_at"] for obs in case["observations"]
        ]

    elif case_id == "dd-06-provenance-preserved":
        assert outcomes == ["new"]
        assert len(records) == 1
        rec = records[0]
        assert rec.observed_at == expected["observed_at"]
        assert rec.ingested_at == expected["ingested_at"]
        assert rec.source_record_id == expected["source_record_id"]
        assert rec.adapter_version == expected["adapter_version"]
        assert rec.schema_version == expected["schema_version"]
        assert rec.device_uuid == expected["device_uuid"]
        assert rec.tenant_id == first_obs["tenant_id"]

    elif case_id == "dd-10-retry-distinct-ingested-at":
        assert len(records) == 1
        assert detector.unique_event_count(
            first_obs["tenant_id"], first_obs["device_uuid"], first_obs["event_id"]
        ) == expected["unique_event_count"]
        assert records[0].ingested_at == expected["preserved_ingested_at"]

    elif case_id == "dd-11-tenant-isolation-same-event":
        assert len(records) == expected["stored_count"]
        for obs in case["observations"]:
            assert detector.unique_event_count(
                obs["tenant_id"], obs["device_uuid"], obs["event_id"]
            ) == 1


@pytest.mark.parametrize("missing_field", REQUIRED_OBSERVATION_FIELDS)
def test_every_required_provenance_field_fails_closed(missing_field: str) -> None:
    base_obs: dict[str, Any] = {
        "tenant_id": "tenant-synthetic",
        "device_uuid": "12121212-0000-4000-8000-000000000012",
        "source_id": "boinc",
        "source_record_id": "boinc-rec-synthetic",
        "event_id": "ev-synthetic",
        "observed_at": "2026-02-11T11:00:00Z",
        "ingested_at": "2026-02-11T11:00:01Z",
        "adapter_version": "1.0.0",
        "schema_version": "1.0.0",
        "payload": {"cpu_model": "Synthetic CPU"},
    }
    for bad_val in ("", None):
        bad_obs = dict(base_obs)
        if bad_val is None:
            bad_obs.pop(missing_field)
        else:
            bad_obs[missing_field] = bad_val
        detector = DuplicateDetector()
        with pytest.raises(DuplicateDetectionError, match=f"{missing_field} must be a non-empty string"):
            detector.ingest(bad_obs)
        assert detector.records() == ()
        problems = validate_observation(bad_obs)
        assert any(missing_field in p for p in problems)


def test_observation_dataclass_validation_and_defensive_payload_copy() -> None:
    detector = DuplicateDetector()
    bad_dataclass = Observation(
        tenant_id="tenant-synthetic",
        device_uuid="13131313-0000-4000-8000-000000000013",
        source_id="boinc",
        source_record_id="",
        event_id="ev-synthetic",
        observed_at="2026-02-11T11:10:00Z",
        ingested_at="2026-02-11T11:10:01Z",
        adapter_version="1.0.0",
        schema_version="1.0.0",
        payload={"cpu_model": "Synthetic CPU"},
    )
    with pytest.raises(DuplicateDetectionError, match="source_record_id must be a non-empty string"):
        detector.ingest(bad_dataclass)
    assert detector.records() == ()

    payload = {"cpu_model": "Synthetic CPU", "gpu_count": 1}
    mapping_obs = {
        "tenant_id": "tenant-synthetic",
        "device_uuid": "14141414-0000-4000-8000-000000000014",
        "source_id": "boinc",
        "source_record_id": "boinc-rec-14-synthetic",
        "event_id": "ev-14-synthetic",
        "observed_at": "2026-02-11T11:20:00Z",
        "ingested_at": "2026-02-11T11:20:01Z",
        "adapter_version": "1.0.0",
        "schema_version": "1.0.0",
        "payload": payload,
    }
    assert detector.ingest(mapping_obs) == "new"
    payload["gpu_count"] = 99
    assert detector.records()[0].payload["gpu_count"] == 1
    assert detector.ingest(mapping_obs) == "variant"
    assert len(detector.lineage(event_key(detector.records()[0]))) == 2


def test_corroboration_followed_by_exact_retry_dedups_source_record() -> None:
    detector = DuplicateDetector()
    boinc_obs = {
        "tenant_id": "tenant-synthetic",
        "device_uuid": "15151515-0000-4000-8000-000000000015",
        "source_id": "boinc",
        "source_record_id": "boinc-rec-15-synthetic",
        "event_id": "ev-15-synthetic",
        "observed_at": "2026-02-11T11:30:00Z",
        "ingested_at": "2026-02-11T11:30:01Z",
        "adapter_version": "1.0.0",
        "schema_version": "1.0.0",
        "payload": {"cpu_model": "Synthetic CPU"},
    }
    fah_obs = {
        "tenant_id": "tenant-synthetic",
        "device_uuid": "15151515-0000-4000-8000-000000000015",
        "source_id": "foldingathome",
        "source_record_id": "fah-rec-15-synthetic",
        "event_id": "ev-15-synthetic",
        "observed_at": "2026-02-11T11:30:02Z",
        "ingested_at": "2026-02-11T11:30:03Z",
        "adapter_version": "1.0.0",
        "schema_version": "1.0.0",
        "payload": {"cpu_model": "Synthetic CPU"},
    }
    assert detector.ingest(boinc_obs) == "new"
    assert detector.ingest(fah_obs) == "corroborated"
    assert detector.ingest(boinc_obs) == "duplicate"
    assert detector.sources_for_event(
        "tenant-synthetic", "15151515-0000-4000-8000-000000000015", "ev-15-synthetic"
    ) == ("boinc", "foldingathome")
    assert detector.unique_event_count(
        "tenant-synthetic", "15151515-0000-4000-8000-000000000015", "ev-15-synthetic"
    ) == 2
