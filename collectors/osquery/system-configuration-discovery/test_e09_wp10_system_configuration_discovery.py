"""Offline tests for system configuration discovery (UAD-E09-WP10-T01).

Stdlib-only; runs under the repository's pytest command with no live network,
no osquery runtime, and no host filesystem or registry access.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest.mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MODULE_PATH = HERE / "e09_wp10_system_configuration_discovery.py"

_SPEC = importlib.util.spec_from_file_location(
    "e09_wp10_system_configuration_discovery", MODULE_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = mod
_SPEC.loader.exec_module(mod)

FIXTURE_PATH = ROOT / "tests/fixtures/uad/fleet-osquery/system-configuration-discovery.json"
DOC_PATH = ROOT / "docs/planning/fleet-osquery/system-configuration-discovery.md"
NOTICE_PATH = HERE / "NOTICE.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas/observations/v1.json"


def _fixture():
    return mod.load_fixture(FIXTURE_PATH)


def _raw_document():
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _expect_error(doc) -> str:
    try:
        mod.validate_fixture(doc)
    except mod.DiscoveryContractError as exc:
        return str(exc)
    raise AssertionError("expected DiscoveryContractError")


def test_fixture_is_synthetic_pinned_and_license_separated():
    fixture = _fixture()
    assert fixture["synthetic"] is True
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    for src in ("osquery", "fleet"):
        assert fixture["licenses"][src]["selected_route"] is None
        assert fixture["licenses"][src]["vendored_upstream_source"] is False

    notice = NOTICE_PATH.read_text(encoding="utf-8")
    for token in ("Apache-2.0", "GPL-2.0-only", "Fleet", "vendors", "separate"):
        assert token in notice


def test_required_replay_categories_covered():
    tags = {tag for case in _fixture()["cases"] for tag in case["tags"]}
    assert mod.REQUIRED_TAGS <= tags


def test_all_fixture_cases_pass_exact_expectations():
    fixture = _fixture()
    results = mod.replay(fixture)
    assert len(results) == len(fixture["cases"])
    for case, result in zip(fixture["cases"], results):
        expected = case["expected"]
        assert result.case_id == case["id"]
        assert result.disposition == expected["disposition"], (case["id"], result.detail)
        actual_states = {
            fid: {"state": info["state"], "value": info["value"]}
            for fid, info in result.field_states.items()
        }
        assert actual_states == expected["field_states"], case["id"]
        assert list(result.dropped_fields) == expected["dropped_fields"], case["id"]


def test_null_and_denied_distinguished_from_disabled():
    fixture = _fixture()
    by_id = {c["id"]: c for c in fixture["cases"]}
    contrast = mod.collect(by_id["null-denied-disabled-contrast"])
    assert contrast.disposition == mod.ACCEPTED_PARTIAL

    disabled = contrast.field_states["disk_encryption_enabled"]
    null_field = contrast.field_states["reboot_needed"]
    denied = contrast.field_states["mdm_enrollment_status"]
    gated = contrast.field_states["os_eol_status"]

    assert disabled["state"] == mod.FIELD_DISABLED
    assert disabled["value"] is False
    assert disabled["permission_granted"] is True

    assert null_field["state"] == mod.FIELD_NULL
    assert null_field["value"] is None
    assert null_field["permission_granted"] is True

    assert denied["state"] == mod.FIELD_DENIED
    assert denied["value"] is None
    assert denied["permission_granted"] is False

    assert gated["state"] == mod.FIELD_VERSION_GATED
    assert gated["value"] is None
    assert gated["permission_granted"] is False


def test_version_gating_and_unapproved_field_dropping():
    base_case = {
        "id": "synthetic-version-check",
        "kind": "osquery-recorded",
        "phase1_gate": {"passed": True, "opt_in_posture_discovery": True},
        "os": "linux",
        "edition": "n/a",
        "runtime_versions": {"osquery": "invalid-ver", "fleet": None},
        "declared_permission": "unprivileged",
        "requested_fields": ["os_release", "unlisted_posture_field"],
        "request": {"format": "recorded-log", "query": "SELECT name, version FROM os_version;"},
        "recorded": {"status": 0, "rows": [{"name": "Ubuntu", "version": "24.04"}]},
    }
    res = mod.collect(base_case)
    assert res.disposition == mod.VERSION_GATED
    assert res.field_states["os_release"]["state"] == mod.FIELD_VERSION_GATED
    assert res.dropped_fields == ("unlisted_posture_field",)


def test_uptime_and_kernel_info_replay_and_restricted_arguments():
    uptime_case = {
        "id": "synthetic-uptime",
        "kind": "osquery-recorded",
        "phase1_gate": {"passed": True, "opt_in_posture_discovery": True},
        "os": "windows",
        "edition": "n/a",
        "runtime_versions": {"osquery": "5.14.1", "fleet": None},
        "declared_permission": "unprivileged",
        "requested_fields": ["uptime_seconds"],
        "request": {"format": "recorded-log", "query": "SELECT total_seconds FROM uptime;"},
        "recorded": {"status": 0, "rows": [{"total_seconds": "43200"}]},
    }
    res = mod.collect(uptime_case)
    assert res.disposition == mod.ACCEPTED
    assert res.field_states["uptime_seconds"]["state"] == mod.FIELD_OBSERVED
    assert res.field_states["uptime_seconds"]["value"] == 43200

    kernel_case = {
        "id": "synthetic-kernel",
        "kind": "osquery-recorded",
        "phase1_gate": {"passed": True, "opt_in_posture_discovery": True},
        "os": "linux",
        "edition": "n/a",
        "runtime_versions": {"osquery": "5.14.1", "fleet": None},
        "declared_permission": "unprivileged",
        "requested_fields": ["kernel_version"],
        "request": {"format": "recorded-log", "query": "SELECT version FROM kernel_info;"},
        "recorded": {"status": 0, "rows": [{"version": "6.8.0-49-generic"}]},
    }
    kres = mod.collect(kernel_case)
    assert kres.disposition == mod.ACCEPTED
    assert kres.field_states["kernel_version"]["value"] == "6.8.0-49-generic"

    # kernel_info.arguments may contain boot secrets and is restricted.
    args_case = copy.deepcopy(kernel_case)
    args_case["request"]["query"] = "SELECT version, arguments FROM kernel_info;"
    ares = mod.collect(args_case)
    assert ares.disposition == mod.REJECTED_RESTRICTED_FIELD


def test_forbidden_raw_configuration_blobs_and_secrets_rejected():
    for table in ("file", "registry", "plist", "etc_hosts", "process_envs", "shadow"):
        c = {
            "id": f"blob-table-{table}",
            "kind": "osquery-recorded",
            "phase1_gate": {"passed": True, "opt_in_posture_discovery": True},
            "os": "linux",
            "edition": "n/a",
            "runtime_versions": {"osquery": "5.14.1", "fleet": None},
            "declared_permission": "unprivileged",
            "requested_fields": ["os_release"],
            "request": {"format": "recorded-log", "query": f"SELECT path FROM {table};"},
            "recorded": {"status": 0, "rows": []},
        }
        assert mod.collect(c).disposition == mod.REJECTED_FORBIDDEN_BLOB, table

    blob_values = (
        {"plist_dump": "<!DOCTYPE plist PUBLIC><plist version=\"1.0\"></plist>"},
        {"notes": "-----BEGIN EXAMPLE BLOCK-----\nexample-placeholder-data"},
        {"notes": "[section-a]\nalpha=example\nbeta=placeholder\ngamma=test"},
        {"nested": {"api_key": "example-placeholder-api-key"}},
    )
    for idx, extra_payload in enumerate(blob_values):
        c = {
            "id": f"blob-payload-{idx}",
            "kind": "fleet-mock-rest",
            "phase1_gate": {"passed": True, "opt_in_posture_discovery": True},
            "os": "linux",
            "edition": "free",
            "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
            "declared_permission": "observer",
            "requested_fields": ["os_release"],
            "request": {"method": "GET", "path": "/api/v1/fleet/hosts/200"},
            "recorded": {"http_status": 200, "body": {"os_version": "Ubuntu 24.04", **extra_payload}},
        }
        res = mod.collect(c)
        assert res.disposition == mod.REJECTED_FORBIDDEN_BLOB, idx
        assert res.field_states == {}
        assert res.raw_projected == {}

    for secret_path in ("/api/v1/fleet/spec/enroll_secret", "/api/v1/fleet/configuration_profiles"):
        c = {
            "id": "secret-endpoint",
            "kind": "fleet-mock-rest",
            "phase1_gate": {"passed": True, "opt_in_posture_discovery": True},
            "os": "linux",
            "edition": "free",
            "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
            "declared_permission": "observer",
            "requested_fields": ["os_release"],
            "request": {"method": "GET", "path": secret_path},
            "recorded": {"http_status": 200, "body": {}},
        }
        assert mod.collect(c).disposition == mod.REJECTED_FORBIDDEN_BLOB


def test_sql_and_rest_boundaries_and_http_statuses():
    bad_sqls = (
        "",
        "SELECT name FROM os_version -- comment",
        "SELECT name FROM os_version; SELECT name FROM uptime;",
        "SELECT name FROM os_version UNION SELECT version FROM kernel_info;",
        "SELECT name FROM os_version WHERE name = 'Ubuntu';",
        "SELECT name FROM os_version LIMIT 0;",
        "SELECT name FROM os_version LIMIT 101;",
        "DELETE FROM os_version;",
        "SELECT name FROM osquery_info;",
        "SELECT name\x00 FROM os_version;",
    )
    for sql in bad_sqls:
        c = {
            "id": "bad-sql",
            "kind": "osquery-recorded",
            "phase1_gate": {"passed": True, "opt_in_posture_discovery": True},
            "os": "linux",
            "edition": "n/a",
            "runtime_versions": {"osquery": "5.14.1", "fleet": None},
            "declared_permission": "unprivileged",
            "requested_fields": ["os_release"],
            "request": {"format": "recorded-log", "query": sql},
            "recorded": {"status": 0, "rows": []},
        }
        assert mod.collect(c).disposition == mod.REJECTED_QUERY_SHAPE, sql

    # Deferred table -> not_collected
    deferred_case = {
        "id": "deferred-processes",
        "kind": "osquery-recorded",
        "phase1_gate": {"passed": True, "opt_in_posture_discovery": True},
        "os": "linux",
        "edition": "n/a",
        "runtime_versions": {"osquery": "5.14.1", "fleet": None},
        "declared_permission": "unprivileged",
        "requested_fields": ["os_release"],
        "request": {"format": "recorded-log", "query": "SELECT pid FROM processes;"},
        "recorded": {"status": 0, "rows": []},
    }
    assert mod.collect(deferred_case).disposition == mod.NOT_COLLECTED

    # HTTP status classification
    for status, expected_disp in (
        (401, mod.REJECTED_AUTH),
        (429, mod.RETRYABLE_RATE_LIMITED),
        (503, mod.RETRYABLE_UPSTREAM_ERROR),
    ):
        c = {
            "id": f"http-{status}",
            "kind": "fleet-mock-rest",
            "phase1_gate": {"passed": True, "opt_in_posture_discovery": True},
            "os": "linux",
            "edition": "free",
            "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
            "declared_permission": "observer",
            "requested_fields": ["os_release"],
            "request": {"method": "GET", "path": "/api/v1/fleet/hosts/300"},
            "recorded": {"http_status": status, "body": {}},
        }
        assert mod.collect(c).disposition == expected_disp


def test_no_io_sockets_or_subprocesses_during_replay():
    fixture = _fixture()
    with (
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")),
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("unexpected socket")),
        unittest.mock.patch.object(socket, "create_connection", side_effect=AssertionError("unexpected connect")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("unexpected subprocess")),
    ):
        results = mod.replay(fixture)
    assert len(results) == len(fixture["cases"])


def test_build_observation_matches_v1_schema_and_blocks_refused_cases():
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    results = {r.case_id: r for r in mod.replay(_fixture())}

    partial = results["null-denied-disabled-contrast"]
    obs = mod.build_observation(
        partial,
        source_id="11111111-1111-4111-8111-111111111111",
        device_id="22222222-2222-4222-8222-222222222222",
        observation_id="33333333-3333-4333-8333-333333333333",
        observed_at="2026-12-06T20:00:00Z",
        ingested_at="2026-12-06T20:00:01Z",
        collector_version="e09-wp10-system-config-1",
    )
    assert set(schema["required"]) <= set(obs)
    assert obs["schema_version"] == "1.0.0"
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["quality"]["state"] == "partial"
    assert "denied:mdm_enrollment_status" in obs["quality"]["reasons"]
    assert "null:reboot_needed" in obs["quality"]["reasons"]
    assert "version_gated:os_eol_status" in obs["quality"]["reasons"]

    # Refused cases cannot be admitted to user_data.
    for refused_id in ("forbidden-registry-dump-in-payload", "phase1-gate-failed", "disallowed-write-fleet-post"):
        try:
            mod.build_observation(
                results[refused_id],
                source_id="11111111-1111-4111-8111-111111111111",
                device_id="22222222-2222-4222-8222-222222222222",
                observation_id="33333333-3333-4333-8333-333333333333",
                observed_at="2026-12-06T20:00:00Z",
                ingested_at="2026-12-06T20:00:01Z",
                collector_version="e09-wp10-system-config-1",
            )
        except mod.DiscoveryContractError:
            pass
        else:
            raise AssertionError(f"expected DiscoveryContractError for {refused_id}")

    # Invalid UUID rejected.
    try:
        mod.build_observation(
            partial,
            source_id="not-a-uuid",
            device_id="22222222-2222-4222-8222-222222222222",
            observation_id="33333333-3333-4333-8333-333333333333",
            observed_at="2026-12-06T20:00:00Z",
            ingested_at="2026-12-06T20:00:01Z",
            collector_version="e09-wp10-system-config-1",
        )
    except mod.DiscoveryContractError:
        pass
    else:
        raise AssertionError("expected DiscoveryContractError for invalid UUID")


def test_document_sync_with_code_and_fixture():
    fixture = _fixture()
    doc = DOC_PATH.read_text(encoding="utf-8")
    assert _block(doc, "CAPABILITY TABLE") == mod.render_capability_table()
    assert _block(doc, "CASE TABLE") == mod.render_case_table(fixture)
    assert _block(doc, "FIXTURE DIGEST") == f"sha256: {mod.fixture_digest(FIXTURE_PATH)}"


def test_validation_fails_closed():
    base = _raw_document()

    assert _expect_error({**base, "synthetic": False})
    assert _expect_error({**base, "pins": {"fleet": "fleet-v4.61.0", "osquery": "5.14.1"}})
    assert _expect_error({**base, "extra_key": True})

    dup = copy.deepcopy(base)
    dup["cases"][1]["id"] = dup["cases"][0]["id"]
    assert _expect_error(dup)

    selected_route = copy.deepcopy(base)
    selected_route["licenses"]["osquery"]["selected_route"] = "Apache-2.0"
    assert _expect_error(selected_route)

    cap_drift = copy.deepcopy(base)
    cap_drift["capabilities"]["max_rows"] = 999
    assert _expect_error(cap_drift)

    missing_tag = copy.deepcopy(base)
    for case in missing_tag["cases"]:
        case["tags"] = [t for t in case["tags"] if t != "forbidden-blob"]
        if not case["tags"]:
            case["tags"] = ["allowed"]
    assert _expect_error(missing_tag)


def test_load_fixture_rejects_missing_or_invalid_json():
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "bad.json"
        bad.write_text("{not-json", encoding="utf-8")
        for candidate in (bad, Path(tmp) / "missing.json"):
            try:
                mod.load_fixture(candidate)
            except mod.DiscoveryContractError:
                pass
            else:
                raise AssertionError(f"expected DiscoveryContractError for {candidate}")
