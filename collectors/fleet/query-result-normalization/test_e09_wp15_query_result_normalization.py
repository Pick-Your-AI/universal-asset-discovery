"""Offline unit and contract tests for Fleet/osquery query result normalization (#662 / #684).

Stdlib-only (Python 3.12+): uses ``importlib.util.spec_from_file_location`` and
registers ``sys.modules[spec.name] = mod`` before ``exec_module`` so full-repo
pytest has zero module import collisions.
"""

from __future__ import annotations

import builtins
import copy
import dataclasses
import hashlib
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import unittest.mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def _load_sibling(module_name: str, path: Path):
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


policy = _load_sibling(
    "e09_wp15_query_result_normalization_policy",
    HERE / "e09_wp15_query_result_normalization_policy.py",
)
norm = _load_sibling(
    "e09_wp15_query_result_normalization",
    HERE / "e09_wp15_query_result_normalization.py",
)
envelope_contract = _load_sibling(
    "uad_e02_wp10_observation_envelope",
    ROOT / "schemas/observations/observation-envelope/observation_envelope.py",
)

FIXTURE = ROOT / "tests/fixtures/uad/fleet-osquery/query-result-normalization.json"
DOC = ROOT / "docs/planning/fleet-osquery/query-result-normalization.md"


def _fixture() -> dict:
    return norm.load_fixture(FIXTURE)


def _raw_fixture() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _base_case(
    *,
    case_id: str = "synthetic-case",
    kind: str = "recorded-osquery",
    table: str = "memory_info",
    contract_version: str = "1.0.0",
    host_os: str = "linux",
    rows: list | None = None,
    raw_json: str | None = None,
    column_pairs: list | None = None,
    config_overrides: dict | None = None,
    binding_overrides: dict | None = None,
    request_overrides: dict | None = None,
) -> dict:
    config = {
        "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "org_id": "org-synthetic-alpha",
        "source_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "consent_event_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "consent_purpose": "passive_discovery",
        "phase1_gate_passed": True,
        "tenant_approved": True,
        "ingested_at": "2026-01-01T00:10:00Z",
        "host_os": host_os,
        "osquery_version": "5.14.1",
        "fleet_version": "4.62.0",
        "fleet_edition": "free",
        "permission_scope": "unprivileged",
        "fleet_instance_id": "fleet-srv-alpha",
        "token": "synthetic-test-token-placeholder",
    }
    if config_overrides:
        config.update(config_overrides)

    binding = {
        "device_id": "11111111-1111-4111-8111-111111111111",
        "verified": True,
    }
    if binding_overrides:
        binding.update(binding_overrides)

    request: dict = {"table": table, "contract_version": contract_version}
    if request_overrides:
        request.update(request_overrides)

    recorded: dict = {"status": 0}
    if raw_json is not None:
        recorded["raw_json"] = raw_json
    elif column_pairs is not None:
        recorded["column_pairs"] = column_pairs
    else:
        recorded["rows"] = rows if rows is not None else []

    return {
        "id": case_id,
        "kind": kind,
        "config": config,
        "device_binding": binding,
        "request": request,
        "recorded": recorded,
        "expected": {
            "disposition": "accepted",
            "envelope_count": 0,
            "quarantine_count": 0,
            "quarantine_reasons": [],
            "dropped_fields": [],
            "duplicate_fields": [],
            "history_order": [],
            "unordered_records": [],
            "creates_catalog_writes": False,
        },
        "tags": ["allowed"],
    }


def test_fixture_validates_and_covers_required_tags():
    fx = _fixture()
    assert fx["synthetic"] is True
    assert fx["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    assert fx["license"]["selected_route"] is None
    assert fx["license"]["vendored_upstream_source"] is False
    assert policy.SELECTED_LICENSE_ROUTE is None
    assert policy.VENDORS_UPSTREAM_SOURCE is False
    tags = {tag for case in fx["cases"] for tag in case["tags"]}
    assert policy.REQUIRED_TAGS <= tags


def test_replay_report_passes_all_cases_with_zero_network_subprocess_or_file_opens():
    fx = _fixture()
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("no sockets")),
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("no network")),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch.object(builtins, "open", side_effect=AssertionError("no extra opens during replay")),
    ):
        results = norm.replay(fx)

    assert len(results) == len(fx["cases"])
    by_id = {res.case_id: res for res in results}
    for case in fx["cases"]:
        res = by_id[case["id"]]
        exp = case["expected"]
        assert res.disposition == exp["disposition"], (case["id"], res.detail)
        assert len(res.envelopes) == exp["envelope_count"], case["id"]
        assert len(res.quarantine_records) == exp["quarantine_count"], case["id"]
        assert [q["reason"] for q in res.quarantine_records] == exp["quarantine_reasons"], case["id"]
        assert list(res.dropped_fields) == exp["dropped_fields"], case["id"]
        assert list(res.duplicate_fields) == exp["duplicate_fields"], case["id"]
        assert list(res.history_order) == exp["history_order"], case["id"]
        assert list(res.unordered_records) == exp["unordered_records"], case["id"]
        assert res.creates_catalog_writes is False, case["id"]
        assert res.hardware_catalog_writes == (), case["id"]
        assert res.software_catalog_writes == (), case["id"]

        for env in res.envelopes:
            assert envelope_contract.validate(env) == [], (case["id"], env["source_record_id"])
            assert env["catalog_id"] is None
            assert env["match_confidence"] is None
            assert env["normalized_value"]["collection_target"] == "user_data"

        serialized = json.dumps(dataclasses.asdict(res))
        assert "synthetic-test-token-placeholder" not in serialized
        assert "SYNTHETIC-SERIAL-DROP" not in serialized
        assert "synthetic-node-key-placeholder" not in serialized
        assert "198.51.100.42" not in serialized
        assert "02:00:00:00:00:42" not in serialized

    report = norm.replay_report(FIXTURE)
    assert report.all_passed is True
    assert report.failed_count == 0
    assert report.passed_count == len(fx["cases"])


def test_doc_tables_and_fixture_digest_match():
    text = DOC.read_text(encoding="utf-8")
    fx = _fixture()
    expected_digest = f"sha256: {hashlib.sha256(FIXTURE.read_bytes()).hexdigest()}"
    assert _markdown_block(text, "CONTRACT TABLE") == policy.render_contract_table()
    assert _markdown_block(text, "CASE TABLE") == norm.render_case_table(fx)
    assert _markdown_block(text, "FIXTURE DIGEST") == expected_digest


def test_platform_version_unit_semantics_and_allowlisted_raw():
    by_id = {res.case_id: res for res in norm.replay(_fixture())}

    sysinfo = by_id["osquery-system-info-platform-version-unit-accepted"].envelopes[0]
    assert sysinfo["source_id"] == "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    assert sysinfo["source_record_id"] == "fleet-osquery:synthetic-sysinfo-001"
    assert sysinfo["observed_at"] == "2026-01-01T00:05:00Z"
    assert sysinfo["ingested_at"] == "2026-01-01T00:10:00Z"
    fields = sysinfo["normalized_value"]["fields"]
    assert fields["cpu.physical_cores"] == {"value": 8, "unit": "cores"}
    assert fields["cpu.sockets"] == {"value": 1, "unit": "sockets"}
    assert fields["memory.physical_bytes"] == {
        "value": 34359738368,
        "exact_str": "34359738368",
        "unit": "bytes",
    }

    osver = by_id["osquery-os-version-platform-retained"].envelopes[0]
    os_fields = osver["normalized_value"]["fields"]
    assert os_fields["os.platform"] == {
        "raw_platform": "ubuntu",
        "os": "linux",
        "verified_platform": True,
    }
    assert os_fields["os.major"] == 24
    assert os_fields["os.minor"] == 4
    assert os_fields["os.patch"] == 2
    assert os_fields["os.codename"] == "noble"
    assert os_fields["os.arch"] == "x86_64"

    fleet_host = by_id["fleet-host-summary-allowlisted-raw-drops-restricted"].envelopes[0]
    assert set(fleet_host["raw_value"].keys()) == {
        "platform",
        "os_version",
        "osquery_version",
        "memory",
        "uptime",
        "cpu_type",
        "hardware_vendor",
        "hardware_model",
    }
    assert fleet_host["normalized_value"]["fields"]["host.uptime_ns"] == {
        "value": 86400000000000,
        "exact_str": "86400000000000",
        "unit": "nanoseconds",
    }


def test_64bit_integer_precision_preserved_across_json_roundtrip_and_signed_bounds():
    by_id = {res.case_id: res for res in norm.replay(_fixture())}
    env = by_id["int64-precision-preserved-above-float64-safe-limit"].envelopes[0]
    roundtripped = json.loads(json.dumps(env))
    fields = roundtripped["normalized_value"]["fields"]

    assert fields["memory.total_bytes"]["value"] == 9007199254740993
    assert fields["memory.total_bytes"]["exact_str"] == "9007199254740993"
    assert fields["host.uptime_seconds"]["value"] == 9007199254740995
    assert fields["telemetry.counter_64"]["value"] == 18446744073709551615
    assert fields["telemetry.counter_64"]["exact_str"] == "18446744073709551615"

    # Signed int64 min/max on rpm_packages.install_time
    case = _base_case(
        table="rpm_packages",
        rows=[
            {
                "source_record_id": "rec-signed-int64-min",
                "observed_at": "2026-01-01T00:05:00Z",
                "name": "example-pkg",
                "version": "1.0.0",
                "install_time": policy.INT64_MIN,
            },
            {
                "source_record_id": "rec-signed-int64-max",
                "observed_at": "2026-01-01T00:05:00Z",
                "name": "example-pkg-2",
                "version": "1.0.0",
                "install_time": policy.INT64_MAX,
            },
        ],
    )
    res = norm.normalize(case)
    assert res.disposition == policy.ACCEPTED
    assert res.envelopes[0]["normalized_value"]["fields"]["package.install_time_unix"]["value"] == policy.INT64_MIN
    assert res.envelopes[1]["normalized_value"]["fields"]["package.install_time_unix"]["value"] == policy.INT64_MAX

    # Overflow uint64 > 2**64 - 1 quarantines
    overflow_case = _base_case(
        table="memory_info",
        rows=[{"observed_at": "2026-01-01T00:05:00Z", "counter_64": policy.UINT64_MAX + 1}],
    )
    overflow_res = norm.normalize(overflow_case)
    assert overflow_res.disposition == policy.QUARANTINED
    assert overflow_res.quarantine_records[0]["reason"] == policy.REASON_OUT_OF_RANGE_64BIT


def test_stale_and_out_of_order_and_clock_coherence_handling():
    by_id = {res.case_id: res for res in norm.replay(_fixture())}
    ooo = by_id["stale-and-out-of-order-replay-ordered-by-observed-at"]
    assert list(ooo.history_order) == ["rec-ooo-003", "rec-ooo-001", "rec-ooo-002"]
    by_srid = {env["source_record_id"]: env for env in ooo.envelopes}
    assert by_srid["rec-ooo-001"]["normalized_value"]["out_of_order"] is True
    assert by_srid["rec-ooo-002"]["normalized_value"]["out_of_order"] is False
    assert by_srid["rec-ooo-003"]["normalized_value"]["out_of_order"] is True

    # Stale retained mode when reject_stale_beyond_window=False
    stale_retained = norm.normalize(
        _base_case(
            table="memory_info",
            config_overrides={"max_staleness_seconds": 3600, "reject_stale_beyond_window": False},
            rows=[{"source_record_id": "rec-stale-keep", "observed_at": "2025-12-30T00:00:00Z", "memory_total": 1024}],
        )
    )
    assert stale_retained.disposition == policy.ACCEPTED_PARTIAL
    assert stale_retained.envelopes[0]["normalized_value"]["stale"] is True
    assert "stale_result" in stale_retained.envelopes[0]["quality"]["reasons"]

    # Synchronized clock ahead of ingest -> quarantined
    sync_ahead = norm.normalize(
        _base_case(
            table="memory_info",
            rows=[
                {
                    "observed_at": "2026-01-01T00:20:00Z",
                    "clock": {"origin": "device", "quality": "synchronized", "skew_ms": 0},
                    "memory_total": 1024,
                }
            ],
        )
    )
    assert sync_ahead.disposition == policy.QUARANTINED
    assert sync_ahead.quarantine_records[0]["reason"] == policy.REASON_INVALID_CLOCK_COHERENCE

    # Unsynchronized clock ahead of ingest -> accepted with quality reason
    unsync_ahead = norm.normalize(
        _base_case(
            table="memory_info",
            rows=[
                {
                    "observed_at": "2026-01-01T00:20:00Z",
                    "clock": {"origin": "device", "quality": "unsynchronized", "skew_ms": None},
                    "memory_total": 1024,
                }
            ],
        )
    )
    assert unsync_ahead.disposition == policy.ACCEPTED_PARTIAL
    assert "unsynchronized_device_clock" in unsync_ahead.envelopes[0]["quality"]["reasons"]


def test_missing_time_never_invented_and_invalid_time_quarantined():
    by_id = {res.case_id: res for res in norm.replay(_fixture())}
    missing = by_id["missing-time-never-invented"].envelopes[0]
    assert missing["observed_at"] is None
    assert missing["clock"] == {"origin": "none", "quality": "missing", "skew_ms": None}
    assert "missing_observed_at" in missing["quality"]["reasons"]

    for bad_time in ("not-a-timestamp", "2026-01-01T00:05:00", -1, True, 12.5):
        res = norm.normalize(
            _base_case(
                table="memory_info",
                rows=[{"observed_at": bad_time, "memory_total": 1024}],
            )
        )
        assert res.disposition == policy.QUARANTINED
        assert res.quarantine_records[0]["reason"] == policy.REASON_INVALID_TIMESTAMP


def test_duplicate_fields_via_column_pairs_and_invalid_json_and_oversized_raw():
    # Identical column_pairs deduplicated
    ident = norm.normalize(
        _base_case(
            table="memory_info",
            column_pairs=[
                ["source_record_id", "rec-pair-1"],
                ["observed_at", "2026-01-01T00:05:00Z"],
                ["memory_total", "4096"],
                ["memory_total", "4096"],
            ],
        )
    )
    assert ident.disposition == policy.ACCEPTED_PARTIAL
    assert ident.duplicate_fields == ("memory_total",)
    assert "duplicate_field_deduplicated" in ident.envelopes[0]["quality"]["reasons"]

    # Conflicting column_pairs quarantined
    conflict = norm.normalize(
        _base_case(
            table="memory_info",
            column_pairs=[
                ["observed_at", "2026-01-01T00:05:00Z"],
                ["memory_total", "4096"],
                ["memory_total", "8192"],
            ],
        )
    )
    assert conflict.disposition == policy.QUARANTINED
    assert conflict.quarantine_records[0]["reason"] == policy.REASON_DUPLICATE_FIELD_CONFLICT
    assert conflict.duplicate_fields == ("memory_total",)

    # Non-object root JSON quarantined
    root_scalar = norm.normalize(_base_case(table="memory_info", raw_json="42"))
    assert root_scalar.disposition == policy.QUARANTINED
    assert root_scalar.quarantine_records[0]["reason"] == policy.REASON_INVALID_JSON

    # Empty allowlist projection quarantined
    only_restricted = norm.normalize(
        _base_case(
            table="system_info",
            rows=[{"observed_at": "2026-01-01T00:05:00Z", "hardware_serial": "SYNTHETIC-SER"}],
        )
    )
    assert only_restricted.disposition == policy.QUARANTINED
    assert only_restricted.quarantine_records[0]["reason"] == policy.REASON_EMPTY_ALLOWLIST_PROJECTION

    # Oversized inline raw_value (> 64 KiB) quarantined
    big_str = "x" * (policy.MAX_INLINE_RAW_BYTES + 100)
    oversized = norm.normalize(
        _base_case(
            table="system_info",
            rows=[{"observed_at": "2026-01-01T00:05:00Z", "hardware_model": big_str}],
        )
    )
    assert oversized.disposition == policy.QUARANTINED
    assert oversized.quarantine_records[0]["reason"] == policy.REASON_RAW_INLINE_TOO_LARGE


def test_gate_and_capability_boundaries():
    # Compute participation consent purpose blocked
    compute_case = _base_case(
        config_overrides={"consent_purpose": "compute_participation"},
        rows=[{"memory_total": 1024}],
    )
    assert norm.normalize(compute_case).disposition == policy.REJECTED_NOT_APPROVED

    # Privileged table rejected
    priv_case = _base_case(table="processes", rows=[])
    assert norm.normalize(priv_case).disposition == policy.OS_PERMISSION_LIMITED

    # Version-gated table rejected at 5.14.1
    ver_case = _base_case(table="npu_accelerators", rows=[])
    assert norm.normalize(ver_case).disposition == policy.VERSION_GATED

    # Unverified OS rejected
    bsd_case = _base_case(host_os="freebsd", table="system_info", rows=[])
    assert norm.normalize(bsd_case).disposition == policy.NOT_YET_VERIFIED

    # Mobile OS rejected
    ios_case = _base_case(host_os="ios", table="system_info", rows=[])
    assert norm.normalize(ios_case).disposition == policy.UNSUPPORTED_FOR_OS

    # Non-readonly Fleet user rejected
    fleet_non_ro = _base_case(
        kind="mock-fleet-rest",
        table="fleet_host_summary",
        request_overrides={"method": "GET", "path": "/api/v1/fleet/hosts/42"},
    )
    fleet_non_ro["recorded"] = {
        "responses": {
            "GET /api/v1/fleet/version": [{"status": 200, "body": {"version": "4.62.0", "edition": "free"}}],
            "GET /api/v1/fleet/me": [
                {
                    "status": 200,
                    "body": {
                        "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                        "org_id": "org-synthetic-alpha",
                        "user": {"id": 1, "api_only": True, "global_role": "admin", "teams": []},
                    },
                }
            ],
        }
    }
    assert norm.normalize(fleet_non_ro).disposition == policy.REJECTED_NON_READONLY_IDENTITY

    # HTTP redirect fails closed
    fleet_redir = copy.deepcopy(fleet_non_ro)
    fleet_redir["recorded"]["responses"]["GET /api/v1/fleet/me"][0]["body"]["user"]["global_role"] = "observer"
    fleet_redir["recorded"]["responses"]["GET /api/v1/fleet/hosts/42"] = [{"status": 302, "body": {}}]
    assert norm.normalize(fleet_redir).disposition == policy.REJECTED_REDIRECT

    # SQL wildcard rejected
    wildcard = _base_case(
        table="system_info",
        request_overrides={"query": "SELECT * FROM system_info;"},
    )
    assert norm.normalize(wildcard).disposition == policy.REJECTED_QUERY_SHAPE


def test_validate_fixture_fails_closed_on_tampering():
    base = _raw_fixture()

    for mutator in (
        lambda d: d.update({"synthetic": False}),
        lambda d: d["pins"].update({"fleet": "fleet-v4.63.0"}),
        lambda d: d["license"].update({"vendored_upstream_source": True}),
        lambda d: d["license"].update({"selected_route": "MIT"}),
        lambda d: d["cases"][0]["expected"].update({"creates_catalog_writes": True}),
        lambda d: d["cases"].append(copy.deepcopy(d["cases"][0])),
        lambda d: [c["tags"].clear() or c["tags"].append("allowed") for c in d["cases"]],
    ):
        tampered = copy.deepcopy(base)
        mutator(tampered)
        try:
            norm.validate_fixture(tampered)
        except norm.QueryNormalizationFixtureError:
            pass
        else:
            raise AssertionError("expected QueryNormalizationFixtureError")
