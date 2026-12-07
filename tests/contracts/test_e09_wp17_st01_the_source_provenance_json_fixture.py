"""Offline stdlib-only contract tests for UAD-E09-WP17-T01-ST01 (#686).

Exercises every synthetic scenario and negative control in
``tests/fixtures/uad/fleet-osquery/source-provenance.json`` against the
parent UAD-E09-WP17-T01 (#664) source provenance collector and policy in
``collectors/fleet/source-provenance/``.
"""

from __future__ import annotations

import builtins
import copy
import dataclasses
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "source-provenance.json"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "source-provenance.md"
PROVENANCE_DIR = ROOT / "collectors" / "fleet" / "source-provenance"
ENVELOPE_PATH = ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"


def _load_module(module_name: str, path: Path) -> Any:
    """Load a repo module via spec_from_file_location with sys.modules pre-registered."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_module(
    "e09_wp17_source_provenance_policy",
    PROVENANCE_DIR / "e09_wp17_source_provenance_policy.py",
)
sp = _load_module(
    "e09_wp17_source_provenance",
    PROVENANCE_DIR / "e09_wp17_source_provenance.py",
)
envelope_contract = _load_module(
    "uad_e02_wp10_observation_envelope",
    ENVELOPE_PATH,
)

RAW_FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
FIXTURE_CASES: list[dict[str, Any]] = RAW_FIXTURE["cases"]

# Synthetic secret/PII strings present in fixture inputs that must never leak
# into emitted envelopes, provenance records, quarantine details, or stored payloads.
SYNTHETIC_FIXTURE_SECRETS = (
    "test-bearer-token-placeholder",
    "test-header-token-placeholder",
    "test-cookie-placeholder",
    "test-x-token-placeholder",
    "TEST-SERIAL-REDACT-42",
    "TEST-BOARD-REDACT-42",
    "TEST-SERIAL-REDACT-ONLY",
    "test-node-key-placeholder",
    "test-enroll-secret-placeholder",
    "example-laptop-42.local",
    "example-host.local",
    "198.51.100.42",
    "02:00:00:00:00:42",
    "example-user@example.invalid",
)

SECRET_MATERIAL_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _markdown_block(text: str, name: str) -> str:
    begin = f"<!-- BEGIN {name} -->"
    end = f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, f"missing block {name}"
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _case_by_id(case_id: str) -> dict[str, Any]:
    for case in FIXTURE_CASES:
        if case["id"] == case_id:
            return case
    raise KeyError(case_id)


def test_fixture_schema_pins_license_and_synthetic_invariants() -> None:
    fx = sp.load_fixture(FIXTURE_PATH)
    assert fx["schema_version"] == "1.0.0"
    assert fx["synthetic"] is True
    assert fx["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    assert fx["license"]["selected_route"] is None
    assert fx["license"]["vendored_upstream_source"] is False
    assert fx["capabilities"] == policy.capabilities()
    assert fx["capabilities"]["collection_target"] == "user_data"
    assert fx["capabilities"]["catalog_writes_allowed"] is False
    assert fx["capabilities"]["stores_response_credentials"] is False
    assert fx["capabilities"]["stores_raw_pii"] is False

    seen_tags = {tag for case in fx["cases"] for tag in case["tags"]}
    assert policy.REQUIRED_TAGS <= seen_tags

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in SECRET_MATERIAL_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern


def test_replay_report_retains_case_ids_digest_and_zero_failures() -> None:
    expected_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("no sockets")),
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no network")),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess")),
    ):
        report = sp.replay_report(FIXTURE_PATH)

    assert report.all_passed is True
    assert report.case_count == len(FIXTURE_CASES)
    assert report.passed_count == len(FIXTURE_CASES)
    assert report.failed_count == 0
    assert report.fixture_sha256 == expected_digest
    assert [o["case_id"] for o in report.case_outcomes] == [c["id"] for c in FIXTURE_CASES]
    for outcome in report.case_outcomes:
        assert outcome["passed"] is True, outcome
        assert outcome["unexpected_outputs"] == [], outcome


def test_doc_parity_and_fixture_digest_match() -> None:
    fx = sp.load_fixture(FIXTURE_PATH)
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    expected_digest = f"sha256: {hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()}"
    assert _markdown_block(doc_text, "ENDPOINT CLASS TABLE") == policy.render_endpoint_class_table()
    assert _markdown_block(doc_text, "CASE TABLE") == sp.render_case_table(fx)
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == expected_digest


@pytest.mark.parametrize("case", FIXTURE_CASES, ids=lambda c: c["id"])
def test_every_fixture_case_replays_offline_against_expected_contract(
    case: dict[str, Any],
) -> None:
    store = sp.SanitizedPayloadStore()
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("no sockets")),
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no network")),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch.object(builtins, "open", side_effect=AssertionError("no extra file opens")),
    ):
        res = sp.collect_provenance(case, payload_store=store)

    exp = case["expected"]
    assert res.case_id == case["id"]
    assert res.kind == case["kind"]
    assert res.disposition == exp["disposition"], (case["id"], res.detail)
    assert res.endpoint_class == exp["endpoint_class"], case["id"]
    assert len(res.envelopes) == exp["envelope_count"], case["id"]
    assert len(res.quarantine_records) == exp["quarantine_count"], case["id"]
    assert [q["reason"] for q in res.quarantine_records] == exp["quarantine_reasons"], case["id"]
    assert list(res.redacted_fields) == exp["redacted_fields"], case["id"]
    assert res.observed_at_known is exp["observed_at_known"], case["id"]
    assert res.creates_catalog_writes is False, case["id"]
    assert res.hardware_catalog_writes == (), case["id"]
    assert res.software_catalog_writes == (), case["id"]

    for env in res.envelopes:
        assert envelope_contract.validate(env) == [], (case["id"], env["source_record_id"])
        assert "raw_ref" in env and "raw_value" not in env, case["id"]
        assert env["catalog_id"] is None, case["id"]
        assert env["match_confidence"] is None, case["id"]
        assert env["normalized_value"]["collection_target"] == "user_data", case["id"]
        ok, reason, stored_obj = store.verify_ref(env["tenant_id"], env["raw_ref"])
        assert ok is True and reason == "ok" and stored_obj is not None, (case["id"], reason)
        assert policy.payload_has_forbidden_keys(stored_obj) is None, case["id"]

    if res.envelopes:
        verifications = sp.verify_result_backreferences(
            res, payload_store=store, tenant_id=case["config"]["tenant_id"]
        )
        assert verifications and all(v.verified for v in verifications), case["id"]

    if not res.envelopes:
        assert store._objects == {}, case["id"]

    serialized = json.dumps(dataclasses.asdict(res))
    for secret in SYNTHETIC_FIXTURE_SECRETS:
        assert secret not in serialized, (case["id"], secret)


def test_redacted_recorded_responses_strip_credentials_and_pii_while_keeping_backreferences() -> None:
    store = sp.SanitizedPayloadStore()
    redacted_case = _case_by_id("fleet-rest-host-detail-redacted-credentials-and-pii")
    res = sp.collect_provenance(redacted_case, payload_store=store)

    assert res.disposition == policy.ACCEPTED_PARTIAL
    assert len(res.envelopes) == 1
    env = res.envelopes[0]
    prov = res.provenance_records[0]

    assert prov["endpoint_class"] == "fleet_host_detail"
    assert prov["server_version"] == "4.62.0"
    assert prov["agent_version"] == "5.14.1"
    assert prov["redacted_fields"] == [
        "board_serial",
        "email",
        "enroll_secret",
        "hardware_serial",
        "header:authorization",
        "header:set-cookie",
        "header:x-fleet-token",
        "hostname",
        "node_key",
        "primary_ip",
        "primary_mac",
    ]
    assert "credentials_or_pii_redacted" in env["quality"]["reasons"]

    stored_obj = json.loads(store.get(env["tenant_id"], env["raw_ref"]["location"]).decode("utf-8"))
    assert "headers" not in stored_obj
    assert policy.payload_has_forbidden_keys(stored_obj) is None

    trace = sp.trace_field(
        res,
        observation_id=env["observation_id"],
        normalized_field="hardware.model",
        payload_store=store,
        tenant_id=env["tenant_id"],
    )
    assert trace.verified is True
    assert trace.source_column == "hardware_model"
    assert trace.sanitized_json_pointer == "/columns/hardware_model"
    assert trace.sanitized_raw_value == "MacBookPro18,1"

    # Negative control: row containing only restricted PII/credential fields quarantines
    only_pii_case = _case_by_id("osquery-only-restricted-pii-fields-quarantined")
    only_pii_store = sp.SanitizedPayloadStore()
    only_pii_res = sp.collect_provenance(only_pii_case, payload_store=only_pii_store)
    assert only_pii_res.disposition == policy.QUARANTINED
    assert only_pii_res.quarantine_records[0]["reason"] == policy.REASON_EMPTY_ALLOWLIST_PROJECTION
    assert only_pii_store._objects == {}


def test_mismatched_and_missing_revisions_quarantine_fail_closed() -> None:
    qrev_case = _case_by_id("osquery-mismatched-query-revision-quarantined")
    qrev_res = sp.collect_provenance(qrev_case)
    assert qrev_res.disposition == policy.QUARANTINED
    assert qrev_res.envelopes == ()
    assert qrev_res.quarantine_records[0]["reason"] == policy.REASON_QUERY_REVISION_MISMATCH

    prev_case = _case_by_id("fleet-rest-mismatched-pack-revision-quarantined")
    prev_res = sp.collect_provenance(prev_case)
    assert prev_res.disposition == policy.QUARANTINED
    assert prev_res.envelopes == ()
    assert prev_res.quarantine_records[0]["reason"] == policy.REASON_PACK_REVISION_MISMATCH

    mrev_case = _case_by_id("osquery-missing-query-revision-quarantined")
    mrev_res = sp.collect_provenance(mrev_case)
    assert mrev_res.disposition == policy.QUARANTINED
    assert mrev_res.envelopes == ()
    assert mrev_res.quarantine_records[0]["reason"] == policy.REASON_MISSING_QUERY_REVISION

    # Additive negative control: query_sql_sha256 mismatch also triggers query_revision_mismatch
    sha_mismatch = copy.deepcopy(_case_by_id("osquery-pack-system-info-provenance-accepted"))
    sha_mismatch["recorded"]["query_sql_sha256"] = "f" * 64
    sha_res = sp.collect_provenance(sha_mismatch)
    assert sha_res.disposition == policy.QUARANTINED
    assert sha_res.quarantine_records[0]["reason"] == policy.REASON_QUERY_REVISION_MISMATCH


def test_content_hash_validation_field_backreference_and_tenant_isolation() -> None:
    mismatch_case = _case_by_id("osquery-content-hash-mismatch-quarantined")
    mismatch_res = sp.collect_provenance(mismatch_case)
    assert mismatch_res.disposition == policy.QUARANTINED
    assert mismatch_res.quarantine_records[0]["reason"] == policy.REASON_CONTENT_HASH_MISMATCH

    store = sp.SanitizedPayloadStore()
    report_case = _case_by_id("fleet-rest-query-report-premium-revision-accepted")
    report_res = sp.collect_provenance(report_case, payload_store=store)
    env = report_res.envelopes[0]
    prov = report_res.provenance_records[0]
    assert prov["pack_name"] == "uad-osquery-inventory"
    assert prov["pack_revision"] == "1.2.0"
    assert prov["query_revision"] == "2026.01.3"

    # Exact 64-bit integer precision traced via RFC 6901 pointer
    trace = sp.trace_field(
        report_res,
        observation_id=env["observation_id"],
        normalized_field="memory.total_bytes",
        payload_store=store,
        tenant_id=env["tenant_id"],
    )
    assert trace.verified is True
    assert trace.source_column == "memory_total"
    assert trace.sanitized_json_pointer == "/columns/memory_total"
    assert trace.sanitized_raw_value == "9007199254740993"
    assert trace.normalized_value == {
        "value": 9007199254740993,
        "exact_str": "9007199254740993",
        "unit": "bytes",
    }
    assert trace.recomputed_digest == env["raw_ref"]["digest"]

    # Cross-tenant trace fails closed
    other_tenant = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    with pytest.raises(sp.ProvenanceAccessError):
        sp.trace_field(
            report_res,
            observation_id=env["observation_id"],
            normalized_field="memory.total_bytes",
            payload_store=store,
            tenant_id=other_tenant,
        )

    # Tampered payload bytes trigger content_hash_mismatch on backreference trace
    loc = env["raw_ref"]["location"]
    orig_bytes = store.get(env["tenant_id"], loc)
    tampered_bytes = orig_bytes.replace(b"9007199254740993", b"9007199254740994")
    assert len(tampered_bytes) == len(orig_bytes)
    store.tamper_for_test(loc, tampered_bytes)
    tampered_trace = sp.trace_field(
        report_res,
        observation_id=env["observation_id"],
        normalized_field="memory.total_bytes",
        payload_store=store,
        tenant_id=env["tenant_id"],
    )
    assert tampered_trace.verified is False
    assert tampered_trace.reason == policy.REASON_CONTENT_HASH_MISMATCH


def test_unknown_upstream_timestamps_explicitly_marked_and_source_times_carried() -> None:
    missing_case = _case_by_id("osquery-unknown-upstream-timestamp-explicitly-marked")
    missing_res = sp.collect_provenance(missing_case)
    env = missing_res.envelopes[0]
    prov = missing_res.provenance_records[0]

    assert missing_res.disposition == policy.ACCEPTED_PARTIAL
    assert missing_res.observed_at_known is False
    assert env["observed_at"] is None
    assert env["clock"] == {"origin": "none", "quality": "missing", "skew_ms": None}
    assert "missing_observed_at" in env["quality"]["reasons"]
    assert prov["observed_at_known"] is False
    assert prov["upstream_timestamp_status"] == "unknown_missing"
    assert prov["source_time_format"] == "missing"
    assert prov["source_times"]["detail_updated_at"] == {"status": "unknown", "value": None}
    assert prov["source_times"]["seen_time"] == {"status": "unknown", "value": None}

    unix_res = sp.collect_provenance(_case_by_id("osquery-pack-system-info-provenance-accepted"))
    unix_prov = unix_res.provenance_records[0]
    assert unix_prov["source_time_format"] == "unix_seconds"
    assert unix_prov["source_time_raw"] == 1767225900
    assert unix_prov["observed_at"] == "2026-01-01T00:05:00Z"

    cal_res = sp.collect_provenance(_case_by_id("osquery-snapshot-os-version-calendar-time-accepted"))
    cal_prov = cal_res.provenance_records[0]
    assert cal_prov["source_time_format"] == "osquery_calendar_time"
    assert cal_prov["source_time_raw"] == "Thu Jan  1 00:05:00 2026 UTC"
    assert cal_prov["observed_at"] == "2026-01-01T00:05:00Z"

    unsync_res = sp.collect_provenance(_case_by_id("osquery-unsynchronized-clock-ahead-annotated"))
    assert unsync_res.disposition == policy.ACCEPTED_PARTIAL
    assert "unsynchronized_device_clock" in unsync_res.envelopes[0]["quality"]["reasons"]
    assert unsync_res.provenance_records[0]["upstream_timestamp_status"] == "unsynchronized_ahead_of_ingest"

    bad_time_res = sp.collect_provenance(_case_by_id("osquery-invalid-timestamp-quarantined"))
    assert bad_time_res.disposition == policy.QUARANTINED
    assert bad_time_res.quarantine_records[0]["reason"] == policy.REASON_INVALID_TIMESTAMP


def test_validate_fixture_fails_closed_on_schema_or_policy_tampering() -> None:
    mutators = (
        lambda d: d.update({"schema_version": "9.9.9"}),
        lambda d: d.update({"synthetic": False}),
        lambda d: d.update({"description": "   "}),
        lambda d: d["pins"].update({"osquery": "5.15.0"}),
        lambda d: d["license"].update({"selected_route": "MIT"}),
        lambda d: d["license"].update({"vendored_upstream_source": True}),
        lambda d: d["capabilities"].update({"catalog_writes_allowed": True}),
        lambda d: d.update({"cases": []}),
        lambda d: d["cases"].append(copy.deepcopy(d["cases"][0])),
        lambda d: d["cases"][0].update({"kind": "live-osquery"}),
        lambda d: d["cases"][0]["config"].update({"tenant_id": "not-a-uuid"}),
        lambda d: d["cases"][0]["expected"].update({"disposition": "bogus_disposition"}),
        lambda d: d["cases"][0]["expected"].update({"creates_catalog_writes": True}),
        lambda d: d["cases"][0]["expected"].update({"quarantine_reasons": ["unknown_reason"]}),
        lambda d: [c["tags"].clear() or c["tags"].append("allowed") for c in d["cases"]],
    )
    for mutate in mutators:
        tampered = copy.deepcopy(RAW_FIXTURE)
        mutate(tampered)
        with pytest.raises(sp.SourceProvenanceFixtureError):
            sp.validate_fixture(tampered)
