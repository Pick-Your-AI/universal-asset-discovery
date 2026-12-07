"""Offline contract tests for UAD-E07-WP09-T01-ST01 (#546).

Replays the synthetic tenant-device fixture at
``tests/fixtures/uad/tenant-device/device-observations.json`` against
``schemas/user-data/device-observations/device_observations.py`` and validates
every planned positive, negative/refusal, and boundary/edge case:

- All 8 documented ST01 cases replay cleanly with exact expected status,
  stored time fields, as-of views, lineage chains, and quarantine reasons
- Event timestamps are retained in UTC (``observed_at_utc``) alongside
  ``observed_at_as_sent``, ``incoming_offset``, ``time_source``, and
  ``time_uncertainty``
- Future skew (> 300 s after ``ingested_at``) is retained as reported and
  marked ``future_skew`` rather than moved, remaining invisible prior to its
  reported valid time; boundary values at 300 s vs 301 s behave accurately
- Missing/invalid/unregistered/cross-tenant ``device_uuid`` and naive or
  malformed timestamps are quarantined unchanged without entering history
- Duplicate source records are idempotent while divergent payloads for the
  same source record are quarantined as ``divergent_record``
- Explicit corrections supersede prior observations without overwriting
  original ``raw_value``/``normalized_value`` or breaking auditor lineage
- Late ingestion keeps ``as_of(valid_at, known_at)`` deterministic for all
  prior ``known_at`` timestamps
- Missing ``observed_at`` (``null``) is stored untimed with
  ``time_uncertainty.kind == "missing"`` and never placed in valid time

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

import copy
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "device-observations.json"
MODULE_PATH = ROOT / "schemas" / "user-data" / "device-observations" / "device_observations.py"
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "device-observations.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP09-T01-ST01.md"
PARENT_TEST_PATH = ROOT / "schemas" / "user-data" / "device-observations" / "test_device_observations.py"

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e07_wp09_t01_device_observations", MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_DOB_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _DOB_MOD
_MOD_SPEC.loader.exec_module(_DOB_MOD)

DeviceObservationStore = _DOB_MOD.DeviceObservationStore
FUTURE_SKEW_TOLERANCE_SECONDS: int = _DOB_MOD.FUTURE_SKEW_TOLERANCE_SECONDS
TIME_SOURCES: tuple[str, ...] = _DOB_MOD.TIME_SOURCES
run_case = _DOB_MOD.run_case
run_fixture = _DOB_MOD.run_fixture

EXPECTED_CASE_NAMES = (
    "valid-offset-kept-and-normalized",
    "future-skew-kept-as-reported",
    "missing-or-unknown-identity-quarantined",
    "badly-formed-time-quarantined",
    "corrected-payload-keeps-original-lineage",
    "late-ingestion-keeps-as-of-deterministic",
    "duplicate-and-divergent-records",
    "missing-observed-at-stored-untimed",
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
)

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
REGISTERED_DEVICES: dict[str, str] = FIXTURE_DATA["registered_devices"]
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
DEVICE_A = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
DEVICE_B = "9b07e4d6-2a81-4f35-86c0-e3d1f5a2c978"
SYNTHETIC_SOURCE_ID = "b418a908-a91a-4e19-aea9-6313375a8a53"


def _make_synthetic_observation(**overrides: Any) -> dict[str, Any]:
    obs: dict[str, Any] = {
        "observation_id": "obs-synthetic-example-1",
        "tenant_id": TENANT_A,
        "device_uuid": DEVICE_A,
        "subject": "cpu.logical_processors",
        "source_id": SYNTHETIC_SOURCE_ID,
        "source_record_id": "rec-synthetic-example-1",
        "observed_at": "2026-06-01T12:00:00+00:00",
        "ingested_at": "2026-06-01T12:01:00+00:00",
        "time_source": "device",
        "collector_version": "fixture-synthetic-1",
        "schema_version": "2.0.0",
        "raw_value": {"logical_cpus": 8},
        "normalized_value": 8,
        "confidence_tier": "evidence_backed",
        "quality": {"state": "observed"},
    }
    obs.update(overrides)
    return obs


def test_fixture_structure_and_documented_st01_cases_present() -> None:
    assert FIXTURE_DATA["contract"] == "uad.device-observations"
    assert FIXTURE_DATA["contract_version"] == "1.0.0"
    assert FIXTURE_DATA["synthetic"] is True
    assert "synthetic" in FIXTURE_DATA["note"].lower()
    assert set(FIXTURE_DATA["input_contract"].keys()) == {"admit", "as_of"}
    assert set(FIXTURE_DATA["output_shape"].keys()) == {"admit", "record", "as_of", "lineage"}
    assert REGISTERED_DEVICES == {DEVICE_A: TENANT_A, DEVICE_B: TENANT_B}
    for dev_id, tenant_id in REGISTERED_DEVICES.items():
        assert UUID_RE.fullmatch(dev_id)
        assert UUID_RE.fullmatch(tenant_id)

    case_names = [case["name"] for case in CASES]
    assert len(case_names) == len(set(case_names)), "duplicate case name in fixture"
    assert tuple(case_names) == EXPECTED_CASE_NAMES

    for case in CASES:
        assert isinstance(case["input"], str) and case["input"].strip()
        assert isinstance(case["expected_output"], str) and case["expected_output"].strip()
        assert isinstance(case["disposition"], str) and case["disposition"].strip()
        assert isinstance(case["steps"], list) and len(case["steps"]) > 0

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "device-observations.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "device-observations.json" in doc_text
    assert "each of the 8 cases" in doc_text
    assert len(CASES) == 8
    for doc_named_case in (
        "late-ingestion-keeps-as-of-deterministic",
        "valid-offset-kept-and-normalized",
        "future-skew-kept-as-reported",
        "missing-observed-at-stored-untimed",
    ):
        assert doc_named_case in doc_text, f"{doc_named_case} missing from {DOC_PATH}"


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_fixture_case_replay_against_module(case: dict[str, Any]) -> None:
    failures = run_case(case, REGISTERED_DEVICES)
    assert failures == [], f"case {case['name']} failed: {failures}"


def test_full_fixture_replay_determinism_and_digest() -> None:
    digest_1 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    first = run_fixture(FIXTURE_PATH)
    second = run_fixture(FIXTURE_PATH)
    assert first == []
    assert second == []
    assert PARENT_TEST_PATH.is_file()


def test_valid_offset_kept_and_normalized_and_offset_variants() -> None:
    store = DeviceObservationStore(REGISTERED_DEVICES)
    case = CASES_BY_NAME["valid-offset-kept-and-normalized"]
    admit_res = store.admit(copy.deepcopy(case["steps"][0]["observation"]))
    assert admit_res == {"status": "stored", "observation_id": "o1"}

    rec = store.records["o1"]
    assert rec["observed_at_utc"] == "2026-06-01T12:00:00Z"
    assert rec["observed_at_as_sent"] == "2026-06-01T17:30:00+05:30"
    assert rec["incoming_offset"] == "+05:30"
    assert rec["time_source"] == "device"
    assert rec["time_uncertainty"] == {"kind": "reported", "seconds": 2}
    assert rec["ingested_at"] == "2026-06-01T12:05:00Z"

    # Negative offset, explicit +00:00 offset, and Z offset preserve incoming_offset distinctly
    neg = _make_synthetic_observation(
        observation_id="obs-neg-offset",
        source_record_id="rec-neg-offset",
        observed_at="2026-06-01T08:00:00-04:00",
        ingested_at="2026-06-01T12:05:00+00:00",
        time_source="collector",
    )
    assert store.admit(neg) == {"status": "stored", "observation_id": "obs-neg-offset"}
    assert store.records["obs-neg-offset"]["observed_at_utc"] == "2026-06-01T12:00:00Z"
    assert store.records["obs-neg-offset"]["incoming_offset"] == "-04:00"
    assert store.records["obs-neg-offset"]["observed_at_as_sent"] == "2026-06-01T08:00:00-04:00"
    assert store.records["obs-neg-offset"]["time_source"] == "collector"

    plus_zero = _make_synthetic_observation(
        observation_id="obs-plus-zero",
        source_record_id="rec-plus-zero",
        observed_at="2026-06-01T12:00:00+00:00",
        ingested_at="2026-06-01T12:05:00+00:00",
    )
    assert store.admit(plus_zero) == {"status": "stored", "observation_id": "obs-plus-zero"}
    assert store.records["obs-plus-zero"]["incoming_offset"] == "+00:00"
    assert store.records["obs-plus-zero"]["observed_at_utc"] == "2026-06-01T12:00:00Z"


def test_future_skew_kept_as_reported_and_tolerance_boundary() -> None:
    store = DeviceObservationStore(REGISTERED_DEVICES)
    case = CASES_BY_NAME["future-skew-kept-as-reported"]
    assert store.admit(copy.deepcopy(case["steps"][0]["observation"])) == {
        "status": "stored",
        "observation_id": "o1",
    }
    rec = store.records["o1"]
    assert rec["observed_at_utc"] == "2026-06-01T13:00:00Z"
    assert rec["incoming_offset"] == "Z"
    assert rec["time_uncertainty"] == {"kind": "future_skew", "seconds": 3600}
    assert store.as_of(TENANT_A, DEVICE_A, "cpu.logical_processors", "2026-06-01T12:30:00+00:00", "2026-06-01T12:01:00+00:00") is None
    assert store.as_of(TENANT_A, DEVICE_A, "cpu.logical_processors", "2026-06-01T13:00:00+00:00", "2026-06-01T12:01:00+00:00") == {
        "observation_id": "o1",
        "value": 8,
    }

    # Exact tolerance boundary: 300s is reported, 301s is future_skew
    assert FUTURE_SKEW_TOLERANCE_SECONDS == 300
    at_limit = _make_synthetic_observation(
        observation_id="obs-skew-300",
        source_record_id="rec-skew-300",
        observed_at="2026-06-01T12:05:00Z",
        ingested_at="2026-06-01T12:00:00Z",
        uncertainty_seconds=5,
    )
    over_limit = _make_synthetic_observation(
        observation_id="obs-skew-301",
        source_record_id="rec-skew-301",
        observed_at="2026-06-01T12:05:01Z",
        ingested_at="2026-06-01T12:00:00Z",
        uncertainty_seconds=5,
    )
    boundary_store = DeviceObservationStore(REGISTERED_DEVICES)
    assert boundary_store.admit(at_limit) == {"status": "stored", "observation_id": "obs-skew-300"}
    assert boundary_store.records["obs-skew-300"]["time_uncertainty"] == {"kind": "reported", "seconds": 5}
    assert boundary_store.admit(over_limit) == {"status": "stored", "observation_id": "obs-skew-301"}
    assert boundary_store.records["obs-skew-301"]["time_uncertainty"] == {"kind": "future_skew", "seconds": 301}


def test_missing_and_unknown_identity_quarantined_unchanged() -> None:
    store = DeviceObservationStore(REGISTERED_DEVICES)
    case = CASES_BY_NAME["missing-or-unknown-identity-quarantined"]
    admitted_inputs = []
    for step in case["steps"]:
        if step["op"] != "admit":
            continue
        obs = copy.deepcopy(step["observation"])
        admitted_inputs.append(copy.deepcopy(obs))
        assert store.admit(obs) == step["expect"]

    # Additional edge identity refusals: explicit null, empty string, mismatched tenant
    extra_refusals = [
        (_make_synthetic_observation(observation_id="obs-null-dev", device_uuid=None), "missing_identity"),
        (_make_synthetic_observation(observation_id="obs-empty-dev", device_uuid=""), "missing_identity"),
        (_make_synthetic_observation(observation_id="obs-wrong-tenant", tenant_id=TENANT_B, device_uuid=DEVICE_A), "unknown_device"),
    ]
    for obs, expected_reason in extra_refusals:
        admitted_inputs.append(copy.deepcopy(obs))
        assert store.admit(obs) == {"status": "quarantined", "reason": expected_reason}

    assert len(store.records) == 0
    assert len(store.history.records) == 0
    assert len(store.quarantine) == len(admitted_inputs)
    for item, original in zip(store.quarantine, admitted_inputs, strict=True):
        assert item["incoming"] == original


def test_badly_formed_time_and_invalid_time_source_quarantined() -> None:
    store = DeviceObservationStore(REGISTERED_DEVICES)
    case = CASES_BY_NAME["badly-formed-time-quarantined"]
    for step in case["steps"]:
        if step["op"] == "admit":
            assert store.admit(copy.deepcopy(step["observation"])) == step["expect"]

    # Additional edge cases: ISO timestamp without offset, non-string observed_at, invalid time_source
    edge_bad = [
        (_make_synthetic_observation(observation_id="obs-naive-t", observed_at="2026-06-01T12:00:00"), "time_without_offset"),
        (_make_synthetic_observation(observation_id="obs-int-time", observed_at=1780315200), "malformed_time"),
        (_make_synthetic_observation(observation_id="obs-bad-tsrc", time_source="unverified_clock"), "malformed_time"),
    ]
    for obs, expected_reason in edge_bad:
        assert store.admit(obs) == {"status": "quarantined", "reason": expected_reason}

    assert "none" in TIME_SOURCES
    assert len(store.records) == 0
    assert len(store.history.records) == 0


def test_corrected_payload_preserves_original_lineage_and_rejects_invalid_corrections() -> None:
    store = DeviceObservationStore(REGISTERED_DEVICES)
    case = CASES_BY_NAME["corrected-payload-keeps-original-lineage"]
    admits = [s["observation"] for s in case["steps"] if s["op"] == "admit"]
    assert store.admit(copy.deepcopy(admits[0])) == {"status": "stored", "observation_id": "o1"}
    assert store.admit(copy.deepcopy(admits[1])) == {"status": "stored", "observation_id": "o2"}

    assert store.records["o1"]["raw_value"] == {"logical_cpus": 8}
    assert store.records["o1"]["normalized_value"] == 8
    assert store.records["o2"]["raw_value"] == {"logical_cpus": 16}
    assert store.records["o2"]["normalized_value"] == 16
    assert store.lineage(TENANT_A, "o1", "auditor") == ["o1", "o2"]
    assert store.lineage(TENANT_A, "o1", "member") == ["o2"]

    # Edge refusals from historical model enforced through DeviceObservationStore
    bad_supersedes = _make_synthetic_observation(
        observation_id="obs-bad-corr-target",
        source_record_id="rec-bad-corr-target",
        ingested_at="2026-06-01T16:00:00+00:00",
        kind="correction",
        supersedes="nonexistent-observation-id",
    )
    res_missing_target = store.admit(bad_supersedes)
    assert res_missing_target["status"] == "quarantined"
    assert res_missing_target["reason"].startswith("history_rejected:")

    double_supersede = _make_synthetic_observation(
        observation_id="obs-double-supersede",
        source_record_id="rec-double-supersede",
        ingested_at="2026-06-01T16:05:00+00:00",
        kind="correction",
        supersedes="o1",
    )
    res_double = store.admit(double_supersede)
    assert res_double["status"] == "quarantined"
    assert res_double["reason"].startswith("history_rejected:")

    obs_with_supersedes = _make_synthetic_observation(
        observation_id="obs-with-supersedes",
        source_record_id="rec-obs-with-supersedes",
        ingested_at="2026-06-01T16:10:00+00:00",
        kind="observation",
        supersedes="o2",
    )
    res_obs_sup = store.admit(obs_with_supersedes)
    assert res_obs_sup["status"] == "quarantined"
    assert res_obs_sup["reason"].startswith("history_rejected:")


def test_late_ingestion_determinism_and_backwards_ingested_at_refused() -> None:
    store = DeviceObservationStore(REGISTERED_DEVICES)
    case = CASES_BY_NAME["late-ingestion-keeps-as-of-deterministic"]
    admits = [s["observation"] for s in case["steps"] if s["op"] == "admit"]
    assert store.admit(copy.deepcopy(admits[0])) == {"status": "stored", "observation_id": "o1"}
    assert store.admit(copy.deepcopy(admits[1])) == {"status": "stored", "observation_id": "o2"}

    before_late = store.as_of(
        TENANT_A,
        DEVICE_A,
        "cpu.logical_processors",
        "2026-06-03T00:00:00+00:00",
        "2026-06-06T00:00:00+00:00",
    )
    assert before_late == {"observation_id": "o1", "value": 8}

    assert store.admit(copy.deepcopy(admits[2])) == {"status": "stored", "observation_id": "o3"}
    after_late_same_known = store.as_of(
        TENANT_A,
        DEVICE_A,
        "cpu.logical_processors",
        "2026-06-03T00:00:00+00:00",
        "2026-06-06T00:00:00+00:00",
    )
    assert after_late_same_known == before_late
    assert store.as_of(
        TENANT_A,
        DEVICE_A,
        "cpu.logical_processors",
        "2026-06-03T00:00:00+00:00",
        "2026-06-10T00:00:00+00:00",
    ) == {"observation_id": "o3", "value": 16}

    # Transaction time (ingested_at) must not go backwards
    backwards = _make_synthetic_observation(
        observation_id="obs-backwards-tx",
        source_record_id="rec-backwards-tx",
        observed_at="2026-06-04T00:00:00+00:00",
        ingested_at="2026-06-09T00:00:00+00:00",
    )
    res_backwards = store.admit(backwards)
    assert res_backwards["status"] == "quarantined"
    assert "history_rejected:" in res_backwards["reason"]


def test_duplicate_divergent_and_cross_source_isolation() -> None:
    store = DeviceObservationStore(REGISTERED_DEVICES)
    case = CASES_BY_NAME["duplicate-and-divergent-records"]
    admits = [s["observation"] for s in case["steps"] if s["op"] == "admit"]
    assert store.admit(copy.deepcopy(admits[0])) == {"status": "stored", "observation_id": "o1"}
    assert store.admit(copy.deepcopy(admits[1])) == {"status": "duplicate", "observation_id": "o1"}
    assert store.admit(copy.deepcopy(admits[2])) == {"status": "quarantined", "reason": "divergent_record"}
    assert len(store.records) == 1

    # Same source_record_id from a different source_id or tenant_id is distinct
    other_source = _make_synthetic_observation(
        observation_id="obs-other-source",
        source_id="c529b019-b02b-4f2a-bfb0-7424486b9b64",
        source_record_id="rec-1",
        ingested_at="2026-06-01T15:00:00+00:00",
    )
    other_tenant = _make_synthetic_observation(
        observation_id="obs-other-tenant",
        tenant_id=TENANT_B,
        device_uuid=DEVICE_B,
        source_record_id="rec-1",
        ingested_at="2026-06-01T15:05:00+00:00",
    )
    assert store.admit(other_source) == {"status": "stored", "observation_id": "obs-other-source"}
    assert store.admit(other_tenant) == {"status": "stored", "observation_id": "obs-other-tenant"}
    assert len(store.records) == 3


def test_missing_observed_at_stored_untimed_and_input_isolation() -> None:
    store = DeviceObservationStore(REGISTERED_DEVICES)
    payload = _make_synthetic_observation(
        observation_id="obs-untimed-1",
        source_record_id="rec-untimed-1",
        observed_at=None,
        time_source="device",
    )
    caller_copy = copy.deepcopy(payload)
    assert store.admit(caller_copy) == {"status": "stored", "observation_id": "obs-untimed-1"}

    # Mutating caller input must not alter stored record
    caller_copy["raw_value"]["logical_cpus"] = 999
    rec = store.records["obs-untimed-1"]
    assert rec["observed_at_utc"] is None
    assert rec["incoming_offset"] is None
    assert rec["time_source"] == "none"
    assert rec["time_uncertainty"] == {"kind": "missing", "seconds": None}
    assert rec["raw_value"] == {"logical_cpus": 8}
    assert store.as_of(TENANT_A, DEVICE_A, "cpu.logical_processors", "2026-06-30T00:00:00+00:00", "2026-06-30T00:00:00+00:00") is None
    assert store.history.untimed(TENANT_A, DEVICE_A, "cpu.logical_processors", "2026-06-30T00:00:00+00:00") == ["obs-untimed-1"]


def test_fixture_and_docs_have_no_secrets_or_live_identifiers() -> None:
    for path in (FIXTURE_PATH, DOC_PATH, PROMPT_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert pattern not in text, f"unexpected secret-like pattern {pattern!r} in {path}"
    assert "synthetic" in FIXTURE_DATA["note"].lower()
