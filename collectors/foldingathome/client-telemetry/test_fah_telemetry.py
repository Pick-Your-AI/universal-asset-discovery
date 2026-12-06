"""Offline tests for passive Folding@home v8.5 client telemetry (#424).

Table-driven against the synthetic fixture tests/fixtures/planning/e05/telemetry.json.
Covers healthy/paused/error/offline/unknown dispositions, fail-closed snapshot
validation, redaction of donor identity/project data/credentials at any depth,
lineage digest verification, bounded aggregation, and zero control-plane
imports. Standard library only (Python 3.12+).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
PARENT = HERE.parent  # collectors/foldingathome
if str(PARENT) not in sys.path:
    sys.path.insert(0, str(PARENT))

from fah_telemetry import (  # noqa: E402
    CONTROL_PLANE_MODULES,
    FORBIDDEN_TELEMETRY_KEYS,
    MAX_UNIT_RECORDS,
    apply,
    assert_no_control_plane_imports,
    parse_telemetry,
    redact_telemetry,
    verify_lineage,
)

REPO_ROOT = HERE.parents[2]  # collectors/foldingathome/client-telemetry -> repo root
assert (REPO_ROOT / "collectors" / "foldingathome" / "client.py").is_file(), "repo root resolution is off"
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e05" / "telemetry.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _snapshot_with(**info_fields) -> dict:
    info = {"version": "8.5.7", **info_fields}
    return {"info": info, "units": []}


def test_fixture_cases_replay() -> None:
    fixture = _load_fixture()
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert fixture["synthetic_only"] is True
    for case in fixture["cases"]:
        result = apply(case["input"])
        expected = case["expected"]
        assert result["disposition"] == expected["disposition"], case["case_id"]
        if expected["disposition"] == "refused":
            assert result["reason"] == expected["reason"], case["case_id"]
            continue
        assert result["reason"] == "ok", case["case_id"]
        record = result.get("record")
        if "record_status" in expected or any(
            key in expected for key in ("units_total", "units_running", "units_ready", "units_finished", "units_error", "units_paused", "connected", "observed_at", "lineage_present")
        ):
            assert isinstance(record, dict), case["case_id"]
        if "record_status" in expected:
            assert record["status"] == expected["record_status"], case["case_id"]
        for key in ("units_total", "units_running", "units_ready", "units_finished", "units_error", "units_paused"):
            if key in expected:
                assert record[key] == expected[key], f"{case['case_id']}: {key}"
        if "connected" in expected:
            assert record["connected"] == expected["connected"], case["case_id"]
        if "observed_at" in expected:
            assert record["observed_at"] == expected["observed_at"], case["case_id"]
        if expected.get("lineage_present"):
            assert record["lineage_digest"].startswith("sha256:"), case["case_id"]
        if "redacted_keys" in expected or "redacted_keys" in result:
            assert result.get("redacted_keys") == expected.get("redacted_keys", []), case["case_id"]


def test_zero_control_plane_imports() -> None:
    assert_no_control_plane_imports()
    assert CONTROL_PLANE_MODULES.isdisjoint({"cuda", "torch", "pyopencl"})


def test_redaction_never_emits_forbidden_values() -> None:
    result = parse_telemetry(
        {
            "info": {"version": "8.5.7", "connected": True, "user": "synthetic-donor", "cpid": "SYNTH-CPID"},
            "units": [{"state": "running", "project": "synthetic-project", "unit": "synthetic-unit"}],
        },
        "2026-02-01T00:00:00Z",
    )
    assert result["disposition"] == "accepted"
    assert result["redacted_keys"] == ["cpid", "project", "unit", "user"]
    serialized = json.dumps(result["record"], sort_keys=True)
    for forbidden_value in ("synthetic-donor", "SYNTH-CPID", "synthetic-project", "synthetic-unit"):
        assert forbidden_value not in serialized


def test_lineage_digest_is_stable_and_tamper_evident() -> None:
    snapshot = _snapshot_with(connected=True)
    snapshot["units"] = [{"state": "finished"}]
    first = parse_telemetry(snapshot, "2026-02-01T00:00:00Z")
    second = parse_telemetry(snapshot, "2026-02-01T00:00:00Z")
    assert first["record"]["lineage_digest"] == second["record"]["lineage_digest"]
    assert verify_lineage(first["record"])["disposition"] == "accepted"
    tampered = dict(first["record"])
    tampered["units_finished"] = 99
    assert verify_lineage(tampered)["reason"] == "lineage_mismatch"
    assert verify_lineage({"units_finished": 1})["reason"] == "missing_lineage_digest"
    assert verify_lineage(None)["reason"] == "invalid_record_shape"


def test_bounded_aggregation_fails_closed() -> None:
    snapshot = _snapshot_with(connected=True)
    snapshot["units"] = [{"state": "running"}] * (MAX_UNIT_RECORDS + 1)
    result = parse_telemetry(snapshot, "2026-02-01T00:00:00Z")
    assert result["disposition"] == "refused"
    assert result["reason"] == "unbounded_telemetry"
    snapshot["units"] = snapshot["units"][:MAX_UNIT_RECORDS]
    accepted = parse_telemetry(snapshot, "2026-02-01T00:00:00Z")
    assert accepted["disposition"] == "accepted"
    assert accepted["record"]["units_running"] == MAX_UNIT_RECORDS


def test_command_frames_and_unknown_operations_fail_closed() -> None:
    assert parse_telemetry({"cmd": "state", "action": "fold"}, "2026-02-01T00:00:00Z")["reason"] == "control_plane_frame"
    assert redact_telemetry({"cmd": "config"})["reason"] == "control_plane_frame"
    assert apply({"operation": "start_compute"})["reason"] == "unknown_operation"


def test_forbidden_key_table_blocks_identity_project_and_credentials() -> None:
    for key in ("user", "team", "cpid", "passkey", "token", "project", "core", "workunit", "unit", "ip_addr", "domain_name", "email"):
        assert key in FORBIDDEN_TELEMETRY_KEYS, key
    snapshot = _snapshot_with(connected=True)
    snapshot["config"] = {"auth": {"passkey": "x"}}
    result = redact_telemetry(snapshot)
    assert result["disposition"] == "accepted"
    assert result["redacted_keys"] == ["passkey"]
