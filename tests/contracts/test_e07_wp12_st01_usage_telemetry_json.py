"""Offline contract tests for UAD-E07-WP12-T01-ST01 (#549).

Replays the synthetic tenant-device fixture at
``tests/fixtures/uad/tenant-device/usage-telemetry.json`` against
``schemas/user-data/usage-telemetry/usage_telemetry.py`` and validates every
planned positive, negative/refusal, and boundary/edge case:

- All 11 documented ST01 cases (``USAGE-001-OPTED-IN-CATEGORY-INGESTS`` through
  ``USAGE-011-CROSS-TENANT-AGGREGATE-ISOLATED``) replay cleanly with exact
  expected disposition, refusal reason, stored/zero event counts, and aggregate
  totals
- Collection defaults OFF (``consent_absent``) and category revocation stops
  ingestion immediately (``consent_revoked``) while preserving isolation across
  tenants, devices, and categories
- Recursive sensitive-key detection fails closed (``denied_sensitive_field``)
  for foreground titles, commands, keystrokes, content, and substring matches
  even when consent is active
- Negative values, non-numeric/boolean values, unit/purpose mismatches,
  unallowlisted categories, missing required fields, and invalid timestamps fail
  closed with exact reasons
- Skew boundaries (``+/- 600 s`` accepted vs ``601 s`` refused) and retention
  boundaries (exact 30-day boundary accepted/retained vs expired refused and
  purged) behave deterministically
- Aggregation is strictly scoped to ``(tenant_id, device_uuid, time_bucket)``
  and returns zero-filled totals for empty buckets

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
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
assert (ROOT / "schemas" / "user-data").is_dir(), "schemas/user-data marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "usage-telemetry.json"
MODULE_PATH = ROOT / "schemas" / "user-data" / "usage-telemetry" / "usage_telemetry.py"
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "usage-telemetry.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP12-T01-ST01.md"

_MOD_SPEC = importlib.util.spec_from_file_location(
    "uad_e07_wp12_t01_usage_telemetry", MODULE_PATH
)
assert _MOD_SPEC is not None and _MOD_SPEC.loader is not None
_UT_MOD = importlib.util.module_from_spec(_MOD_SPEC)
sys.modules[_MOD_SPEC.name] = _UT_MOD
_MOD_SPEC.loader.exec_module(_UT_MOD)

ALLOWLISTED_CATEGORIES: dict[str, dict[str, Any]] = _UT_MOD.ALLOWLISTED_CATEGORIES
SENSITIVE_KEYS: frozenset[str] = _UT_MOD.SENSITIVE_KEYS
SENSITIVE_SUBSTRINGS: tuple[str, ...] = _UT_MOD.SENSITIVE_SUBSTRINGS
DEFAULT_RETENTION_DAYS: int = _UT_MOD.DEFAULT_RETENTION_DAYS
MAX_SKEW_SECONDS: int = _UT_MOD.MAX_SKEW_SECONDS
ConsentRegistry = _UT_MOD.ConsentRegistry
TelemetryEvent = _UT_MOD.TelemetryEvent
UsageTelemetryStore = _UT_MOD.UsageTelemetryStore
check_fixture_metadata = _UT_MOD.check_fixture_metadata
find_sensitive_keys = _UT_MOD.find_sensitive_keys

EXPECTED_CASE_IDS = (
    "USAGE-001-OPTED-IN-CATEGORY-INGESTS",
    "USAGE-002-ABSENT-CONSENT-REFUSED",
    "USAGE-003-REVOKED-CONSENT-STOPS-COLLECTION",
    "USAGE-004-NEGATIVE-DURATION-REFUSED",
    "USAGE-005-SKEW-EXCEEDED-REFUSED",
    "USAGE-006-EMPTY-AGGREGATE-RETURNS-ZEROS",
    "USAGE-007-DENIED-PAYLOAD-FIELDS-REFUSED",
    "USAGE-008-COMMAND-FIELD-REFUSED",
    "USAGE-009-WRONG-UNIT-REFUSED",
    "USAGE-010-RETENTION-EXPIRED-REFUSED-AND-PURGED",
    "USAGE-011-CROSS-TENANT-AGGREGATE-ISOLATED",
)

EXPECTED_REFUSAL_REASONS = frozenset(
    {
        "consent_absent",
        "consent_revoked",
        "denied_sensitive_field",
        "category_not_allowlisted",
        "missing_required_field",
        "value_not_numeric",
        "negative_value",
        "unit_mismatch",
        "purpose_mismatch",
        "invalid_timestamp",
        "skew_exceeded",
        "retention_expired",
    }
)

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
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}

TENANT_SYNTHETIC_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TENANT_SYNTHETIC_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
DEVICE_SYNTHETIC_A = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
DEVICE_SYNTHETIC_B = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"


def _build_consent(fixture: dict[str, Any] | None = None) -> Any:
    data = fixture or FIXTURE_DATA
    registry = ConsentRegistry()
    for entry in data["consent"]:
        registry.set(
            entry["tenant_id"],
            entry["device_uuid"],
            entry["category"],
            entry["state"],
        )
    return registry


def _make_synthetic_event(category: str = "cpu.percent", **overrides: Any) -> dict[str, Any]:
    spec = ALLOWLISTED_CATEGORIES[category]
    event: dict[str, Any] = {
        "event_id": "usage-synthetic-example-1",
        "tenant_id": TENANT_SYNTHETIC_A,
        "device_uuid": DEVICE_SYNTHETIC_A,
        "category": category,
        "value": 25.0,
        "unit": spec["unit"],
        "time_bucket": "2026-06-15T12:00:00Z",
        "purpose": spec["purpose"],
        "collected_at": "2026-06-15T12:01:00Z",
    }
    event.update(overrides)
    return event


def _replay_all_cases() -> list[tuple[str, Any]]:
    consent = _build_consent(FIXTURE_DATA)
    store = UsageTelemetryStore(retention_days=FIXTURE_DATA["retention_days"])
    outputs: list[tuple[str, Any]] = []
    for case in CASES:
        payload = copy.deepcopy(case["input"])
        if "event_id" in payload:
            result = store.ingest(payload, consent, now=FIXTURE_DATA["now"])
            outputs.append((case["case_id"], result))
        else:
            agg_store = (
                store
                if case["case_id"] == "USAGE-011-CROSS-TENANT-AGGREGATE-ISOLATED"
                else UsageTelemetryStore(retention_days=FIXTURE_DATA["retention_days"])
            )
            totals = agg_store.aggregate(
                payload["tenant_id"],
                payload["device_uuid"],
                payload["time_bucket"],
            )
            outputs.append((case["case_id"], totals))
    return outputs


def test_fixture_structure_and_documented_st01_cases_present() -> None:
    check_fixture_metadata(FIXTURE_DATA)
    assert FIXTURE_DATA["fixture_id"] == "usage-telemetry.v1"
    assert FIXTURE_DATA["schema_version"] == "1.0.0"
    assert FIXTURE_DATA["collection"] == "user_data"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False
    assert FIXTURE_DATA["retention_days"] == DEFAULT_RETENTION_DAYS == 30
    assert FIXTURE_DATA["now"] == "2026-06-15T12:00:00Z"

    consent_map = {
        (c["tenant_id"], c["device_uuid"], c["category"]): c["state"]
        for c in FIXTURE_DATA["consent"]
    }
    assert consent_map[(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "cpu.percent")] == "active"
    assert (
        consent_map[(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "compute.duration_seconds")]
        == "revoked"
    )

    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in usage-telemetry.json"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert case["kind"] in {"positive", "negative"}, case["case_id"]
        assert isinstance(case["input"], dict) and case["input"], case["case_id"]
        expected = case["expected"]
        assert expected["disposition"] in {"accepted", "refused", "aggregated"}, case["case_id"]
        if expected["disposition"] == "refused":
            assert expected["reason"] in EXPECTED_REFUSAL_REASONS, case["case_id"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "usage-telemetry.json" in prompt_text

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "usage-telemetry.json" in doc_text
    cat_block = doc_text.split("<!-- BEGIN categories -->", 1)[1].split("<!-- END categories -->", 1)[0]
    doc_categories = set()
    for line in cat_block.strip().splitlines():
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) == 4 and not cells[0].startswith("-") and cells[0] != "Category" and cells[0]:
            doc_categories.add(cells[0])
            spec = ALLOWLISTED_CATEGORIES[cells[0]]
            assert cells[1] == spec["unit"]
            assert cells[2] == f"{spec['time_bucket_seconds']} s"
            assert cells[3] == spec["purpose"]
    assert doc_categories == set(ALLOWLISTED_CATEGORIES)


def test_fixture_digest_and_replay_determinism() -> None:
    digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert len(digest) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest)

    first_run = _replay_all_cases()
    second_run = _replay_all_cases()
    assert first_run == second_run
    assert len(first_run) == len(EXPECTED_CASE_IDS)


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_fixture_case_replay_against_module(case: dict[str, Any]) -> None:
    case_id = case["case_id"]
    payload = copy.deepcopy(case["input"])
    expected = case["expected"]
    consent = _build_consent(FIXTURE_DATA)
    store = UsageTelemetryStore(retention_days=FIXTURE_DATA["retention_days"])

    if "event_id" in payload:
        disposition, reason = store.ingest(payload, consent, now=FIXTURE_DATA["now"])
        assert disposition == expected["disposition"], f"{case_id}: got reason={reason!r}"
        assert reason == expected["reason"], case_id

        if disposition == "accepted":
            assert len(store.events) == 1, case_id
            stored = store.events[0]
            assert isinstance(stored, TelemetryEvent)
            assert stored.to_dict() == {**payload, "value": float(payload["value"])}
            totals = store.aggregate(
                payload["tenant_id"], payload["device_uuid"], payload["time_bucket"]
            )
            assert totals[payload["category"]] == float(payload["value"])
            for other_cat in ALLOWLISTED_CATEGORIES:
                if other_cat != payload["category"]:
                    assert totals[other_cat] == 0.0
        else:
            assert store.events == [], f"{case_id}: refused event leaked into store"
            totals = store.aggregate(
                payload["tenant_id"], payload["device_uuid"], payload["time_bucket"]
            )
            assert all(total == 0.0 for total in totals.values())
    else:
        assert expected["disposition"] == "aggregated", case_id
        if case_id == "USAGE-011-CROSS-TENANT-AGGREGATE-ISOLATED":
            # Seed tenant A's accepted event first, then query tenant B.
            seed_case = CASES_BY_ID["USAGE-001-OPTED-IN-CATEGORY-INGESTS"]
            assert store.ingest(
                copy.deepcopy(seed_case["input"]), consent, now=FIXTURE_DATA["now"]
            ) == ("accepted", "ok")

        totals = store.aggregate(
            payload["tenant_id"], payload["device_uuid"], payload["time_bucket"]
        )
        assert set(totals.keys()) == set(ALLOWLISTED_CATEGORIES)
        assert totals["cpu.percent"] == expected["total"]
        assert all(total == 0.0 for total in totals.values())

        if case_id == "USAGE-011-CROSS-TENANT-AGGREGATE-ISOLATED":
            tenant_a_totals = store.aggregate(
                TENANT_SYNTHETIC_A, payload["device_uuid"], payload["time_bucket"]
            )
            assert tenant_a_totals["cpu.percent"] == 42.5


def test_all_allowlisted_categories_accept_valid_events_when_opted_in() -> None:
    consent = ConsentRegistry()
    store = UsageTelemetryStore(retention_days=DEFAULT_RETENTION_DAYS)

    for idx, (category, spec) in enumerate(ALLOWLISTED_CATEGORIES.items()):
        consent.set(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, category, "active")
        value = 0 if idx == 0 else float(idx + 1.5)
        event = _make_synthetic_event(
            category=category,
            event_id=f"usage-synthetic-cat-{idx}",
            value=value,
        )
        assert store.ingest(event, consent, now="2026-06-15T12:05:00Z") == ("accepted", "ok")

    totals = store.aggregate(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "2026-06-15T12:00:00Z")
    assert totals["cpu.percent"] == 0.0
    assert totals["compute.duration_seconds"] == 7.5
    assert len(store.events) == len(ALLOWLISTED_CATEGORIES)


def test_consent_defaults_off_and_revocation_is_scoped_and_immediate() -> None:
    consent = ConsentRegistry()
    store = UsageTelemetryStore(retention_days=DEFAULT_RETENTION_DAYS)

    # Default state is off -> refused with consent_absent.
    assert consent.state_of(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "cpu.percent") == "off"
    assert store.ingest(
        _make_synthetic_event("cpu.percent", event_id="usage-test-default-off"),
        consent,
        now="2026-06-15T12:05:00Z",
    ) == ("refused", "consent_absent")

    # Opt-in on device A only; device B and tenant B remain off.
    consent.set(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "cpu.percent", "active")
    assert store.ingest(
        _make_synthetic_event("cpu.percent", event_id="usage-test-active-1"),
        consent,
        now="2026-06-15T12:05:00Z",
    ) == ("accepted", "ok")
    assert store.ingest(
        _make_synthetic_event(
            "cpu.percent", event_id="usage-test-other-device", device_uuid=DEVICE_SYNTHETIC_B
        ),
        consent,
        now="2026-06-15T12:05:00Z",
    ) == ("refused", "consent_absent")
    assert store.ingest(
        _make_synthetic_event(
            "cpu.percent", event_id="usage-test-other-tenant", tenant_id=TENANT_SYNTHETIC_B
        ),
        consent,
        now="2026-06-15T12:05:00Z",
    ) == ("refused", "consent_absent")

    # Revoking immediately halts subsequent ingestion without dropping prior accepted events.
    consent.revoke(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "cpu.percent")
    assert consent.state_of(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "cpu.percent") == "revoked"
    assert store.ingest(
        _make_synthetic_event("cpu.percent", event_id="usage-test-after-revoke"),
        consent,
        now="2026-06-15T12:05:00Z",
    ) == ("refused", "consent_revoked")
    assert [e.event_id for e in store.events] == ["usage-test-active-1"]


def test_sensitive_fields_fail_closed_recursively() -> None:
    consent = ConsentRegistry()
    consent.set(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "cpu.percent", "active")
    store = UsageTelemetryStore(retention_days=DEFAULT_RETENTION_DAYS)

    # Every documented SENSITIVE_KEYS entry fails closed at top level and nested.
    for key in sorted(SENSITIVE_KEYS):
        top_payload = _make_synthetic_event("cpu.percent", **{key: f"synthetic-{key}-example"})
        assert find_sensitive_keys(top_payload) == [key]
        assert store.ingest(top_payload, consent, now="2026-06-15T12:05:00Z") == (
            "refused",
            "denied_sensitive_field",
        )

        nested_payload = _make_synthetic_event(
            "cpu.percent", metadata=[{"inner": {key: f"placeholder-{key}"}}]
        )
        assert find_sensitive_keys(nested_payload) == [key]
        assert store.ingest(nested_payload, consent, now="2026-06-15T12:05:00Z") == (
            "refused",
            "denied_sensitive_field",
        )

    # Substring matches also fail closed.
    for sub in SENSITIVE_SUBSTRINGS:
        custom_key = f"synthetic_{sub}_placeholder"
        payload = _make_synthetic_event("cpu.percent", **{custom_key: "fake-value-example"})
        assert find_sensitive_keys(payload) == [custom_key]
        assert store.ingest(payload, consent, now="2026-06-15T12:05:00Z") == (
            "refused",
            "denied_sensitive_field",
        )

    assert find_sensitive_keys(_make_synthetic_event("cpu.percent")) == []
    assert store.events == []


def test_schema_and_validation_refusals() -> None:
    consent = ConsentRegistry()
    consent.set(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "cpu.percent", "active")
    store = UsageTelemetryStore(retention_days=DEFAULT_RETENTION_DAYS)
    now = "2026-06-15T12:05:00Z"

    required_fields = (
        "event_id",
        "tenant_id",
        "device_uuid",
        "category",
        "value",
        "unit",
        "time_bucket",
        "purpose",
        "collected_at",
    )
    for field_name in required_fields:
        missing = _make_synthetic_event("cpu.percent")
        missing.pop(field_name)
        assert store.ingest(missing, consent, now=now) == ("refused", "missing_required_field")
        for blank in (None, ""):
            empty_field = _make_synthetic_event()
            empty_field[field_name] = blank
            assert store.ingest(empty_field, consent, now=now) == (
                "refused",
                "missing_required_field",
            )

    # Unknown category.
    unknown_cat = _make_synthetic_event()
    unknown_cat["category"] = "gpu.temp_celsius"
    assert store.ingest(
        unknown_cat,
        consent,
        now=now,
    ) == ("refused", "category_not_allowlisted")

    # Non-numeric values (including booleans, which are int subclasses in Python).
    for bad_value in (True, False, "42.5", [1], {"v": 1}):
        assert store.ingest(
            _make_synthetic_event("cpu.percent", value=bad_value),
            consent,
            now=now,
        ) == ("refused", "value_not_numeric")

    # Negative values (including small negative float).
    for neg_value in (-0.001, -1, -120):
        assert store.ingest(
            _make_synthetic_event("cpu.percent", value=neg_value),
            consent,
            now=now,
        ) == ("refused", "negative_value")

    # Unit and purpose mismatches.
    assert store.ingest(
        _make_synthetic_event("cpu.percent", unit="bytes"),
        consent,
        now=now,
    ) == ("refused", "unit_mismatch")
    assert store.ingest(
        _make_synthetic_event("cpu.percent", purpose="resource_audit"),
        consent,
        now=now,
    ) == ("refused", "purpose_mismatch")

    # Invalid timestamps.
    assert store.ingest(
        _make_synthetic_event("cpu.percent", time_bucket="not-a-timestamp"),
        consent,
        now=now,
    ) == ("refused", "invalid_timestamp")
    assert store.ingest(
        _make_synthetic_event("cpu.percent", collected_at="2026-13-45T99:00:00Z"),
        consent,
        now=now,
    ) == ("refused", "invalid_timestamp")

    assert store.events == []


def test_skew_and_retention_boundaries_and_purge() -> None:
    consent = ConsentRegistry()
    consent.set(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "cpu.percent", "active")
    store = UsageTelemetryStore(retention_days=DEFAULT_RETENTION_DAYS)

    bucket_dt = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
    bucket_str = "2026-06-15T12:00:00Z"

    # Skew boundaries: +/- MAX_SKEW_SECONDS (600 s) accepted; +/- 601 s refused.
    for delta_s in (-MAX_SKEW_SECONDS, MAX_SKEW_SECONDS):
        collected = (bucket_dt + timedelta(seconds=delta_s)).isoformat().replace("+00:00", "Z")
        assert store.ingest(
            _make_synthetic_event(
                "cpu.percent",
                event_id=f"usage-skew-ok-{delta_s}",
                time_bucket=bucket_str,
                collected_at=collected,
            ),
            consent,
            now="2026-06-15T12:15:00Z",
        ) == ("accepted", "ok")

    for delta_s in (-(MAX_SKEW_SECONDS + 1), MAX_SKEW_SECONDS + 1):
        collected = (bucket_dt + timedelta(seconds=delta_s)).isoformat().replace("+00:00", "Z")
        assert store.ingest(
            _make_synthetic_event(
                "cpu.percent",
                event_id=f"usage-skew-bad-{delta_s}",
                time_bucket=bucket_str,
                collected_at=collected,
            ),
            consent,
            now="2026-06-15T12:15:00Z",
        ) == ("refused", "skew_exceeded")

    # Retention boundaries at ingest: exact 30 days accepted, 30 days + 1 s refused.
    retention_store = UsageTelemetryStore(retention_days=DEFAULT_RETENTION_DAYS)
    now_dt = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
    now_str = "2026-06-15T12:00:00Z"

    at_limit_dt = now_dt - timedelta(days=DEFAULT_RETENTION_DAYS)
    at_limit_str = at_limit_dt.isoformat().replace("+00:00", "Z")
    assert retention_store.ingest(
        _make_synthetic_event(
            "cpu.percent",
            event_id="usage-retention-boundary-ok",
            time_bucket=at_limit_str,
            collected_at=at_limit_str,
        ),
        consent,
        now=now_str,
    ) == ("accepted", "ok")

    past_limit_dt = at_limit_dt - timedelta(seconds=1)
    past_limit_str = past_limit_dt.isoformat().replace("+00:00", "Z")
    assert retention_store.ingest(
        _make_synthetic_event(
            "cpu.percent",
            event_id="usage-retention-boundary-expired",
            time_bucket=past_limit_str,
            collected_at=past_limit_str,
        ),
        consent,
        now=now_str,
    ) == ("refused", "retention_expired")

    # Purge drops events older than threshold (now - 30 days) and keeps events at threshold.
    assert retention_store.purge_expired(now=now_str) == 0
    assert [e.event_id for e in retention_store.events] == ["usage-retention-boundary-ok"]

    one_second_later = (now_dt + timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
    assert retention_store.purge_expired(now=one_second_later) == 1
    assert retention_store.events == []


def test_aggregation_scopes_tenant_device_and_time_bucket() -> None:
    consent = ConsentRegistry()
    for tenant in (TENANT_SYNTHETIC_A, TENANT_SYNTHETIC_B):
        for device in (DEVICE_SYNTHETIC_A, DEVICE_SYNTHETIC_B):
            consent.set(tenant, device, "cpu.percent", "active")

    store = UsageTelemetryStore(retention_days=DEFAULT_RETENTION_DAYS)
    samples = [
        ("usage-agg-1", TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "2026-06-15T12:00:00Z", 12.5),
        ("usage-agg-2", TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "2026-06-15T12:00:00Z", 27.5),
        ("usage-agg-3", TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "2026-06-15T12:05:00Z", 99.0),
        ("usage-agg-4", TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_B, "2026-06-15T12:00:00Z", 55.0),
        ("usage-agg-5", TENANT_SYNTHETIC_B, DEVICE_SYNTHETIC_A, "2026-06-15T12:00:00Z", 77.0),
    ]
    for eid, tenant, device, bucket, val in samples:
        assert store.ingest(
            _make_synthetic_event(
                "cpu.percent",
                event_id=eid,
                tenant_id=tenant,
                device_uuid=device,
                time_bucket=bucket,
                collected_at=bucket,
                value=val,
            ),
            consent,
            now="2026-06-15T12:10:00Z",
        ) == ("accepted", "ok")

    assert store.aggregate(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "2026-06-15T12:00:00Z")[
        "cpu.percent"
    ] == 40.0
    assert store.aggregate(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_A, "2026-06-15T12:05:00Z")[
        "cpu.percent"
    ] == 99.0
    assert store.aggregate(TENANT_SYNTHETIC_A, DEVICE_SYNTHETIC_B, "2026-06-15T12:00:00Z")[
        "cpu.percent"
    ] == 55.0
    assert store.aggregate(TENANT_SYNTHETIC_B, DEVICE_SYNTHETIC_A, "2026-06-15T12:00:00Z")[
        "cpu.percent"
    ] == 77.0


def test_fixture_and_contract_synthetic_only_no_secrets() -> None:
    for path in (FIXTURE_PATH, DOC_PATH, MODULE_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert pattern not in text, f"unexpected secret-like pattern {pattern!r} in {path}"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False
