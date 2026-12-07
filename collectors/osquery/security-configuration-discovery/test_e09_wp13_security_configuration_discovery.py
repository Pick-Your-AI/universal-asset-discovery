"""Offline tests for security configuration discovery (UAD-E09-WP13-T01).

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
MODULE_PATH = HERE / "e09_wp13_security_configuration_discovery.py"

_SPEC = importlib.util.spec_from_file_location(
    "e09_wp13_security_configuration_discovery", MODULE_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = mod
_SPEC.loader.exec_module(mod)

FIXTURE_PATH = ROOT / "tests/fixtures/uad/fleet-osquery/security-configuration-discovery.json"
DOC_PATH = ROOT / "docs/planning/fleet-osquery/security-configuration-discovery.md"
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
    except mod.SecurityDiscoveryContractError as exc:
        return str(exc)
    raise AssertionError("expected SecurityDiscoveryContractError")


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
        assert result.signal_only is True
        assert result.compliance_verdict is None
        assert result.observed_at == case["observed_at"]
        actual_states = {
            sid: {
                "state": info["state"],
                "value": info["value"],
                "observed_at": info["observed_at"],
            }
            for sid, info in result.signal_states.items()
        }
        assert actual_states == expected["signal_states"], case["id"]
        assert list(result.dropped_signals) == expected["dropped_signals"], case["id"]


def test_linux_macos_windows_positive_missing_false_unavailable_and_signal_only():
    results = {r.case_id: r for r in mod.replay(_fixture())}

    # Positive cases across Linux, macOS, Windows.
    for cid, sig in (
        ("linux-firewall-positive", "firewall_enabled"),
        ("linux-disk-encryption-positive", "disk_encryption_enabled"),
        ("macos-alf-firewall-positive", "firewall_enabled"),
        ("macos-gatekeeper-positive", "gatekeeper_enabled"),
        ("macos-sip-positive", "sip_enabled"),
        ("macos-filevault-positive", "disk_encryption_enabled"),
        ("windows-wsc-firewall-antivirus-positive", "firewall_enabled"),
        ("windows-bitlocker-positive", "disk_encryption_enabled"),
    ):
        res = results[cid]
        assert res.disposition == mod.ACCEPTED
        assert res.signal_only is True
        assert res.compliance_verdict is None
        claim = res.signal_states[sig]
        assert claim["state"] == mod.SIGNAL_SUPPORTED
        assert claim["value"] is True
        assert claim["observed_at"] == "2026-12-06T12:00:00Z"

    # False cases retain state='supported' with value=False (not coerced to unknown/compliance).
    for cid, sig in (
        ("linux-disk-encryption-false", "disk_encryption_enabled"),
        ("macos-alf-firewall-false", "firewall_enabled"),
        ("windows-wsc-firewall-false", "firewall_enabled"),
        ("fleet-disk-encryption-false", "disk_encryption_enabled"),
        ("fleet-policy-firewall-false", "firewall_enabled"),
    ):
        res = results[cid]
        assert res.disposition == mod.ACCEPTED
        assert res.signal_only is True
        assert res.compliance_verdict is None
        assert res.signal_states[sig]["state"] == mod.SIGNAL_SUPPORTED
        assert res.signal_states[sig]["value"] is False

    # Missing table cases map to state='unknown' with value=None.
    for cid, sig in (
        ("windows-missing-table-wsc", "firewall_enabled"),
        ("linux-missing-table-disk-encryption", "disk_encryption_enabled"),
        ("windows-unsupported-table-alf", "firewall_enabled"),
    ):
        res = results[cid]
        assert res.signal_states[sig]["state"] == mod.SIGNAL_UNKNOWN
        assert res.signal_states[sig]["value"] is None

    # Unavailable cases map to state='unknown' with value=None (never coerced to False).
    for cid, sig in (
        ("fleet-signal-unavailable-null", "disk_encryption_enabled"),
        ("windows-wsc-unavailable-na", "firewall_enabled"),
        ("osquery-empty-rows-unavailable", "gatekeeper_enabled"),
    ):
        res = results[cid]
        assert res.signal_states[sig]["state"] == mod.SIGNAL_UNKNOWN
        assert res.signal_states[sig]["value"] is None

    # Denied cases map to state='denied' with value=None and permission_granted=False.
    for cid, sig in (
        ("linux-iptables-permission-denied", "firewall_enabled"),
        ("macos-tcc-permission-denied", "disk_encryption_enabled"),
        ("fleet-permission-denied-403", "disk_encryption_enabled"),
    ):
        res = results[cid]
        assert res.signal_states[sig]["state"] == mod.SIGNAL_DENIED
        assert res.signal_states[sig]["value"] is None
        assert res.signal_states[sig]["permission_granted"] is False


def test_forbidden_secrets_blobs_and_scope_rejected():
    for table in ("certificates", "shadow", "keychain_items", "file", "registry", "plist", "process_envs"):
        c = {
            "id": f"secret-table-{table}",
            "kind": "osquery-recorded",
            "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
            "os": "linux",
            "edition": "n/a",
            "runtime_versions": {"osquery": "5.14.1", "fleet": None},
            "declared_permission": "unprivileged",
            "observed_at": "2026-12-06T12:00:00Z",
            "requested_signals": ["firewall_enabled"],
            "request": {"format": "recorded-log", "query": f"SELECT path FROM {table};"},
            "recorded": {"status": 0, "rows": []},
        }
        assert mod.collect(c).disposition == mod.REJECTED_FORBIDDEN_BLOB, table

    for bad_scope in ("device_compliance", "compliance_verdict", "exploit_check", "vulnerability_verification", "cve_check"):
        c = {
            "id": f"bad-scope-{bad_scope}",
            "kind": "fleet-mock-rest",
            "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
            "os": "linux",
            "edition": "free",
            "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
            "declared_permission": "observer",
            "observed_at": "2026-12-06T12:00:00Z",
            "requested_signals": [bad_scope],
            "request": {"method": "GET", "path": "/api/v1/fleet/hosts/200"},
            "recorded": {"http_status": 200, "body": {"disk_encryption_enabled": True}},
        }
        res = mod.collect(c)
        assert res.disposition == mod.REJECTED_FORBIDDEN_SCOPE, bad_scope
        assert res.signal_states == {}

    # Payload smuggling of compliance verdicts or secrets fails closed.
    for extra, exp_disp in (
        ({"recovery_key": "example-placeholder-recovery-key"}, mod.REJECTED_FORBIDDEN_BLOB),
        ({"filevault_key": "example-placeholder-fv-key"}, mod.REJECTED_FORBIDDEN_BLOB),
        ({"api_key": "example-placeholder-api-key"}, mod.REJECTED_FORBIDDEN_BLOB),
        ({"device_compliance": True}, mod.REJECTED_FORBIDDEN_SCOPE),
        ({"exploit_result": "not-vulnerable"}, mod.REJECTED_FORBIDDEN_SCOPE),
        ({"notes": "<!DOCTYPE plist PUBLIC><plist version=\"1.0\"></plist>"}, mod.REJECTED_FORBIDDEN_BLOB),
        ({"notes": "-----BEGIN EXAMPLE BLOCK-----\nexample-placeholder"}, mod.REJECTED_FORBIDDEN_BLOB),
    ):
        c = {
            "id": "smuggle-check",
            "kind": "fleet-mock-rest",
            "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
            "os": "macos",
            "edition": "free",
            "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
            "declared_permission": "observer",
            "observed_at": "2026-12-06T12:00:00Z",
            "requested_signals": ["disk_encryption_enabled"],
            "request": {"method": "GET", "path": "/api/v1/fleet/hosts/201"},
            "recorded": {"http_status": 200, "body": {"disk_encryption_enabled": True, **extra}},
        }
        res = mod.collect(c)
        assert res.disposition == exp_disp, extra
        assert res.signal_states == {}
        assert res.raw_projected == {}


def test_sql_rest_boundaries_restricted_columns_and_observed_at():
    bad_sqls = (
        "",
        "SELECT global_state FROM alf -- comment",
        "SELECT global_state FROM alf; SELECT enabled FROM sip_config;",
        "SELECT global_state FROM alf UNION SELECT enabled FROM sip_config;",
        "SELECT global_state FROM alf WHERE global_state = 1;",
        "SELECT global_state FROM alf LIMIT 0;",
        "SELECT global_state FROM alf LIMIT 101;",
        "DELETE FROM alf;",
        "SELECT name FROM osquery_info;",
        "SELECT global_state\x00 FROM alf;",
    )
    for sql in bad_sqls:
        c = {
            "id": "bad-sql",
            "kind": "osquery-recorded",
            "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
            "os": "macos",
            "edition": "n/a",
            "runtime_versions": {"osquery": "5.14.1", "fleet": None},
            "declared_permission": "unprivileged",
            "observed_at": "2026-12-06T12:00:00Z",
            "requested_signals": ["firewall_enabled"],
            "request": {"format": "recorded-log", "query": sql},
            "recorded": {"status": 0, "rows": []},
        }
        assert mod.collect(c).disposition == mod.REJECTED_QUERY_SHAPE, sql

    # Restricted columns rejected pre-replay.
    for table, col, os_name, perm in (
        ("disk_encryption", "user_uuid", "macos", "unprivileged"),
        ("iptables", "src_ip", "linux", "root"),
        ("bitlocker_info", "persistent_volume_id", "windows", "system"),
    ):
        c = {
            "id": f"restricted-{col}",
            "kind": "osquery-recorded",
            "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
            "os": os_name,
            "edition": "n/a",
            "runtime_versions": {"osquery": "5.14.1", "fleet": None},
            "declared_permission": perm,
            "observed_at": "2026-12-06T12:00:00Z",
            "requested_signals": ["disk_encryption_enabled"],
            "request": {"format": "recorded-log", "query": f"SELECT {col} FROM {table};"},
            "recorded": {"status": 0, "rows": []},
        }
        assert mod.collect(c).disposition == mod.REJECTED_RESTRICTED_FIELD

    # Deferred table -> not_collected.
    deferred = {
        "id": "deferred-users",
        "kind": "osquery-recorded",
        "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
        "os": "linux",
        "edition": "n/a",
        "runtime_versions": {"osquery": "5.14.1", "fleet": None},
        "declared_permission": "unprivileged",
        "observed_at": "2026-12-06T12:00:00Z",
        "requested_signals": ["firewall_enabled"],
        "request": {"format": "recorded-log", "query": "SELECT uid FROM users;"},
        "recorded": {"status": 0, "rows": []},
    }
    assert mod.collect(deferred).disposition == mod.NOT_COLLECTED

    # Missing or naive observed_at fails closed.
    for bad_ts in (None, "", "2026-12-06T12:00:00", "not-a-timestamp"):
        c = {
            "id": "bad-ts",
            "kind": "fleet-mock-rest",
            "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
            "os": "linux",
            "edition": "free",
            "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
            "declared_permission": "observer",
            "observed_at": bad_ts,
            "requested_signals": ["disk_encryption_enabled"],
            "request": {"method": "GET", "path": "/api/v1/fleet/hosts/202"},
            "recorded": {"http_status": 200, "body": {"disk_encryption_enabled": True}},
        }
        assert mod.collect(c).disposition == mod.REJECTED_UNEXPECTED_RESULT

    # HTTP status classification and secret endpoints.
    for status, expected_disp in (
        (401, mod.REJECTED_AUTH),
        (429, mod.RETRYABLE_RATE_LIMITED),
        (503, mod.RETRYABLE_UPSTREAM_ERROR),
    ):
        c = {
            "id": f"http-{status}",
            "kind": "fleet-mock-rest",
            "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
            "os": "linux",
            "edition": "free",
            "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
            "declared_permission": "observer",
            "observed_at": "2026-12-06T12:00:00Z",
            "requested_signals": ["disk_encryption_enabled"],
            "request": {"method": "GET", "path": "/api/v1/fleet/hosts/203"},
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


def test_build_observation_matches_v1_schema_and_enforces_signal_only():
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    results = {r.case_id: r for r in mod.replay(_fixture())}

    partial = results["mixed-supported-unknown-partial"]
    obs = mod.build_observation(
        partial,
        source_id="11111111-1111-4111-8111-111111111111",
        device_id="22222222-2222-4222-8222-222222222222",
        observation_id="33333333-3333-4333-8333-333333333333",
        ingested_at="2026-12-06T12:00:05Z",
        collector_version="e09-wp13-security-config-1",
    )
    assert set(schema["required"]) <= set(obs)
    assert obs["schema_version"] == "1.0.0"
    assert obs["observed_at"] == "2026-12-06T12:00:00Z"
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["normalized_value"]["signal_only"] is True
    assert obs["normalized_value"]["compliance_verdict"] is None
    assert obs["quality"]["state"] == "partial"
    assert "unknown:firewall_enabled" in obs["quality"]["reasons"]
    assert "unknown:secure_boot_verified" in obs["quality"]["reasons"]

    # Refused cases cannot be admitted to user_data.
    for refused_id in (
        "phase1-gate-not-passed",
        "forbidden-recovery-key-in-payload",
        "forbidden-compliance-verdict-scope",
        "prohibited-write-fleet-post",
    ):
        try:
            mod.build_observation(
                results[refused_id],
                source_id="11111111-1111-4111-8111-111111111111",
                device_id="22222222-2222-4222-8222-222222222222",
                observation_id="33333333-3333-4333-8333-333333333333",
                ingested_at="2026-12-06T12:00:05Z",
                collector_version="e09-wp13-security-config-1",
            )
        except mod.SecurityDiscoveryContractError:
            pass
        else:
            raise AssertionError(f"expected SecurityDiscoveryContractError for {refused_id}")

    # Invalid UUID rejected.
    try:
        mod.build_observation(
            partial,
            source_id="not-a-uuid",
            device_id="22222222-2222-4222-8222-222222222222",
            observation_id="33333333-3333-4333-8333-333333333333",
            ingested_at="2026-12-06T12:00:05Z",
            collector_version="e09-wp13-security-config-1",
        )
    except mod.SecurityDiscoveryContractError:
        pass
    else:
        raise AssertionError("expected SecurityDiscoveryContractError for invalid UUID")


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

    bad_obs = copy.deepcopy(base)
    bad_obs["cases"][0]["observed_at"] = "2026-12-06T12:00:00"
    assert _expect_error(bad_obs)

    bad_state = copy.deepcopy(base)
    bad_state["cases"][0]["expected"]["signal_states"]["firewall_enabled"]["state"] = "compliant"
    assert _expect_error(bad_state)

    missing_tag = copy.deepcopy(base)
    for case in missing_tag["cases"]:
        case["tags"] = [t for t in case["tags"] if t != "forbidden-scope"]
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
            except mod.SecurityDiscoveryContractError:
                pass
            else:
                raise AssertionError(f"expected SecurityDiscoveryContractError for {candidate}")
