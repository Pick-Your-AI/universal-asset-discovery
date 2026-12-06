"""Offline tests for network configuration discovery (UAD-E09-WP12-T01, #659).

Stdlib-only; runs under the repository's pytest command with zero network,
zero host/subnet/port probing, and zero extra file opens during replay.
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

_MODULE_PATH = HERE / "e09_wp12_network_configuration_discovery.py"
_SPEC = importlib.util.spec_from_file_location(
    "e09_wp12_network_configuration_discovery", _MODULE_PATH
)
assert _SPEC is not None and _SPEC.loader is not None
mod = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = mod
_SPEC.loader.exec_module(mod)

FIXTURE_PATH = ROOT / "tests/fixtures/uad/fleet-osquery/network-configuration-discovery.json"
DOC_PATH = ROOT / "docs/planning/fleet-osquery/network-configuration-discovery.md"
NOTICE_PATH = HERE / "NOTICE.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas/observations/v1.json"


def _fixture():
    return mod.load_fixture(FIXTURE_PATH)


def _document():
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _expect_error(document) -> str:
    try:
        mod.validate_fixture(document)
    except mod.NetworkDiscoveryError as exc:
        return str(exc)
    raise AssertionError("expected NetworkDiscoveryError")


def _block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_is_synthetic_pinned_and_license_separated():
    fixture = _fixture()
    assert fixture["synthetic"] is True
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["pins"] == {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"}
    assert fixture["license"] == {
        "expression": "Apache-2.0 OR GPL-2.0-only",
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    assert mod.SELECTED_LICENSE_ROUTE is None

    notice = NOTICE_PATH.read_text(encoding="utf-8")
    for token in ("Apache-2.0", "GPL-2.0-only", "Fleet", "vendors", "separate"):
        assert token in notice


def test_capabilities_default_opt_out_and_no_probing():
    caps = mod.capabilities()
    assert caps["default_opt_in"] is False
    assert caps["default_privacy_mode"] == "minimized"
    assert caps["phase_gate"] == "phase-2-after-passive-inventory"
    assert caps["read_only"] is True
    assert caps["probing_allowed"] is False
    assert caps["off_host_topology_inferred"] is False
    assert caps["catalog_target"] == "user_data"
    assert 0 < caps["max_limit"] <= caps["max_rows"]
    for surface in caps["surfaces"]:
        assert not set(surface["default_columns"]) & set(surface["restricted_secrets"])
        assert not set(surface["default_columns"]) & {
            "ip",
            "ip_address",
            "mac",
            "ssid",
            "bssid",
            "gateway",
            "destination",
            "netmask",
        }


def test_required_replay_tags_are_covered():
    tags = {tag for case in _fixture()["cases"] for tag in case["tags"]}
    assert mod.REQUIRED_TAGS <= tags


def test_replay_cases_match_expected_with_zero_network_and_extra_io():
    fixture = _fixture()
    with unittest.mock.patch(
        "builtins.open", side_effect=AssertionError("unexpected open")
    ):
        with unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket")
        ):
            with unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("unexpected connect"),
            ):
                with unittest.mock.patch.object(
                    subprocess,
                    "run",
                    side_effect=AssertionError("unexpected subprocess"),
                ):
                    results = mod.replay(fixture)

    assert len(results) == len(fixture["cases"])
    by_id = {result.case_id: result for result in results}
    for case in fixture["cases"]:
        result = by_id[case["id"]]
        expected = case["expected"]
        assert result.disposition == expected["disposition"], (case["id"], result.detail)
        assert result.connectivity_state == expected["connectivity_state"], case["id"]
        assert result.routed is expected["routed"], case["id"]
        assert result.vpn_active is expected["vpn_active"], case["id"]
        assert result.category_counts == expected["category_counts"], case["id"]
        assert result.link_state_counts == expected["link_state_counts"], case["id"]
        assert list(result.redacted_fields) == expected["redacted_fields"], case["id"]
        assert result.identifiers_emitted is expected["identifiers_emitted"], case["id"]


def test_allowed_projection_for_routed_vpn_link_down_denied_and_bait():
    fixture = _fixture()
    by_id = {result.case_id: result for result in mod.replay(fixture)}

    # Routed / VPN projection
    vpn_res = by_id["osquery-routed-vpn-routes"]
    assert vpn_res.connectivity_state == "vpn_active"
    assert vpn_res.routed is True
    assert vpn_res.vpn_active is True
    assert len(vpn_res.interfaces) == 2
    for iface in vpn_res.interfaces:
        assert set(iface) == {
            "category",
            "link_state",
            "admin_enabled",
            "mtu",
            "permission_state",
        }

    # Link down projection
    down_res = by_id["osquery-link-down-windows"]
    assert down_res.connectivity_state == "link_down"
    assert down_res.routed is False
    assert down_res.vpn_active is False
    assert down_res.interfaces[0]["category"] == "ethernet"
    assert down_res.interfaces[0]["link_state"] == "down"

    # Mixed denied interface stays explicitly unknown (never coerced to down)
    denied_mix = by_id["osquery-denied-interface-mixed"]
    assert denied_mix.disposition == mod.ACCEPTED_PARTIAL
    assert denied_mix.connectivity_state == "unknown"
    assert denied_mix.routed is None
    assert denied_mix.interfaces[1] == {
        "category": "unknown",
        "link_state": "unknown",
        "admin_enabled": None,
        "mtu": None,
        "permission_state": "denied",
    }

    # Full TCC permission denial remains unknown
    tcc_denied = by_id["osquery-permission-denied-wifi-tcc"]
    assert tcc_denied.disposition == mod.OS_PERMISSION_LIMITED
    assert tcc_denied.connectivity_state == "unknown"
    assert tcc_denied.routed is None

    # Address-like bait tokens must NEVER appear in any default projection
    bait_tokens = [
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "203.0.113.42",
        "192.0.2.88",
        "2001:db8::42",
        "02:00:00:00:00:44",
        "02:00:00:00:00:fe",
        "02:00:00:00:00:99",
        "198.51.100.42",
        "203.0.113.77",
        "192.0.2.55",
        "02:00:00:00:00:11",
        "203.0.113.9",
        "02:00:00:00:00:21",
        "ExampleCorp-Test-SSID",
        "example-placeholder-wpa-key",
        "utun0",
        "enp3s0",
        "Ethernet0",
        "wg0",
    ]
    for case_id, result in by_id.items():
        if result.identifiers_emitted:
            continue
        assert result.scoped_records == (), case_id
        serialized = json.dumps(
            {
                "disposition": result.disposition,
                "connectivity_state": result.connectivity_state,
                "interfaces": list(result.interfaces),
                "redacted_fields": list(result.redacted_fields),
                "detail": result.detail,
            }
        )
        for token in bait_tokens:
            assert token not in serialized, (case_id, token)


def test_probing_and_off_host_topology_blocked():
    probing_requests = (
        {"kind": "host-probe", "targets": ["192.0.2.10"]},
        {"kind": "subnet-scan", "subnet": "192.0.2.0/24"},
        {"kind": "port-scan", "ports": [22, 80, 443]},
        {"kind": "ping", "targets": ["192.0.2.1"]},
        {"kind": "recorded-log", "query": "SELECT interface FROM interface_details;", "cidr": "198.51.100.0/24"},
    )
    for req in probing_requests:
        res = mod.collect(
            {
                "id": "synthetic-probe-check",
                "source": "osquery-table",
                "os": "linux",
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_network_identifiers": False,
                "edition": "n/a",
                "request": req,
                "recorded": {"status": 0, "rows": []},
            }
        )
        assert res.disposition == mod.PROHIBITED_PROBING, req

    for fleet_path in (
        "/api/v1/fleet/queries/run",
        "/api/v1/fleet/scripts/run",
        "/api/v1/fleet/targets",
    ):
        res = mod.collect(
            {
                "id": "synthetic-fleet-probe",
                "source": "fleet-rest",
                "os": "linux",
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_network_identifiers": False,
                "edition": "premium",
                "request": {"method": "GET", "path": fleet_path},
                "recorded": {"status_code": 200, "body": {}},
            }
        )
        assert res.disposition == mod.PROHIBITED_PROBING, fleet_path

    for deferred_table in (
        "interface_addresses",
        "arp_cache",
        "ndp",
        "listening_ports",
        "process_open_sockets",
        "wifi_survey",
        "dns_resolvers",
        "etc_hosts",
        "curl",
    ):
        res = mod.collect(
            {
                "id": "synthetic-deferred-table",
                "source": "osquery-table",
                "os": "linux",
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_network_identifiers": False,
                "edition": "n/a",
                "request": {"kind": "recorded-log", "query": f"SELECT interface FROM {deferred_table};"},
                "recorded": {"status": 0, "rows": []},
            }
        )
        assert res.disposition == mod.NOT_COLLECTED, deferred_table


def test_sql_policy_os_version_and_fleet_rest_boundaries():
    bad_sql = (
        ("DELETE FROM interface_details;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT * FROM interface_details;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT interface FROM interface_details UNION SELECT interface FROM routes;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT interface FROM interface_details; SELECT interface FROM routes;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT interface FROM interface_details -- comment", mod.REJECTED_QUERY_SHAPE),
        ("SELECT interface FROM interface_details WHERE enabled = 1;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT interface FROM interface_details LIMIT 0;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT interface FROM interface_details LIMIT 257;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT name FROM osquery_info;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT mac FROM interface_details;", mod.REJECTED_RESTRICTED_COLUMN),
        ("SELECT destination, gateway FROM routes;", mod.REJECTED_RESTRICTED_COLUMN),
        ("SELECT wpa_key FROM interface_details;", mod.REJECTED_RESTRICTED_COLUMN),
    )
    for sql, expected_disp in bad_sql:
        res = mod.collect(
            {
                "id": "synthetic-sql-check",
                "source": "osquery-table",
                "os": "linux",
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_network_identifiers": False,
                "edition": "n/a",
                "request": {"kind": "recorded-log", "query": sql},
                "recorded": {"status": 0, "rows": []},
            }
        )
        assert res.disposition == expected_disp, (sql, res)

    # OS support & version gating
    for os_name, expected in (
        ("android", mod.UNSUPPORTED_FOR_OS),
        ("ipados", mod.UNSUPPORTED_FOR_OS),
        ("freebsd", mod.NOT_YET_VERIFIED),
        (None, mod.NOT_YET_VERIFIED),
    ):
        res = mod.collect(
            {
                "id": "synthetic-os-check",
                "source": "osquery-table",
                "os": os_name,
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_network_identifiers": False,
                "edition": "n/a",
                "request": {"kind": "recorded-log", "query": "SELECT interface, type FROM interface_details;"},
                "recorded": {"status": 0, "rows": []},
            }
        )
        assert res.disposition == expected, (os_name, res)

    # Fleet HTTP status dispositions & boundary checks
    for method, path in (
        ("POST", "/api/v1/fleet/hosts/1"),
        ("DELETE", "/api/v1/fleet/hosts/1"),
        ("GET", "/api/v2/hosts/1"),
        ("GET", "/api/v1/fleet/../admin"),
        ("GET", "/api/v1/fleet/https://example.invalid"),
    ):
        ok, _ = mod.observer_request_allowed(method, path)
        assert ok is False, (method, path)

    for status_code, expected in (
        (401, mod.REJECTED_AUTH),
        (402, mod.REJECTED_EDITION_GATED),
        (403, mod.REJECTED_PERMISSION),
        (429, mod.RETRYABLE_RUNTIME_ERROR),
        (503, mod.RETRYABLE_RUNTIME_ERROR),
        (500, mod.REJECTED_UNEXPECTED_RESULT),
    ):
        res = mod.collect(
            {
                "id": f"fleet-http-{status_code}",
                "source": "fleet-rest",
                "os": "linux",
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_network_identifiers": False,
                "edition": "premium",
                "request": {"method": "GET", "path": "/api/v1/fleet/hosts/1"},
                "recorded": {"status_code": status_code, "error": f"HTTP {status_code}"},
            }
        )
        assert res.disposition == expected, status_code


def test_scoped_approval_validation_and_row_limit_cap():
    base_case = next(
        copy.deepcopy(c)
        for c in _fixture()["cases"]
        if c["id"] == "scoped-approval-interface-only"
    )
    res_ok = mod.collect(base_case)
    assert res_ok.identifiers_emitted is True
    assert res_ok.scoped_records[0]["interface"] == "eth0"
    assert "02:00:00:00:00:77" not in json.dumps(res_ok.scoped_records)
    assert "192.0.2.77" not in json.dumps(res_ok.scoped_records)

    # IP/MAC/SSID and secrets can never be approved via scoped_approval
    for field_name, expected in (
        ("wpa_key", mod.REJECTED_RESTRICTED_COLUMN),
        ("mac", mod.REJECTED_RESTRICTED_COLUMN),
        ("ip_address", mod.REJECTED_RESTRICTED_COLUMN),
        ("ssid", mod.REJECTED_RESTRICTED_COLUMN),
    ):
        bad = copy.deepcopy(base_case)
        bad["scoped_approval"]["allowed_fields"] = [field_name]
        assert mod.collect(bad).disposition == expected, field_name

    # Invalid consent owner / unapproved / short purpose fail closed
    bad_owner = copy.deepcopy(base_case)
    bad_owner["scoped_approval"]["consent_owner"] = "none"
    assert mod.collect(bad_owner).disposition == mod.REJECTED_UNAPPROVED_SCOPE

    not_approved = copy.deepcopy(base_case)
    not_approved["scoped_approval"]["approved"] = False
    assert mod.collect(not_approved).disposition == mod.REJECTED_UNAPPROVED_SCOPE

    short_purpose = copy.deepcopy(base_case)
    short_purpose["scoped_approval"]["purpose"] = "too short"
    assert mod.collect(short_purpose).disposition == mod.REJECTED_UNAPPROVED_SCOPE

    # Row limit cap
    many_rows = [
        {"interface": f"eth{i}", "type": "ethernet", "enabled": 1}
        for i in range(mod.MAX_ROWS + 5)
    ]
    capped = mod.collect(
        {
            "id": "synthetic-row-cap",
            "source": "osquery-table",
            "os": "linux",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_network_identifiers": False,
            "edition": "n/a",
            "request": {"kind": "sandbox-json", "query": "SELECT interface, type, enabled FROM interface_details;"},
            "recorded": many_rows,
        }
    )
    assert capped.disposition == mod.ACCEPTED_PARTIAL
    assert sum(capped.category_counts.values()) == mod.MAX_ROWS
    assert "row_limit" in (capped.detail or "")


def test_build_observation_v1_schema_and_public_catalog_blocking():
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    by_id = {result.case_id: result for result in mod.replay(_fixture())}

    obs = mod.build_observation(
        by_id["osquery-routed-vpn-routes"],
        source_id="11111111-1111-4111-8111-111111111111",
        device_id="22222222-2222-4222-8222-222222222222",
        observation_id="33333333-3333-4333-8333-333333333333",
        observed_at="2026-12-06T00:00:00Z",
        ingested_at="2026-12-06T00:00:01Z",
        collector_version="e09-wp12-network-configuration-discovery-1",
    )
    assert set(schema["required"]) <= set(obs)
    assert set(obs) <= set(schema["properties"])
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["normalized_value"]["collection"] == "user_data"
    assert obs["normalized_value"]["connectivity_state"] == "vpn_active"
    assert obs["quality"]["state"] == "observed"
    serialized = json.dumps(obs)
    assert "192.0.2.1" not in serialized
    assert "198.51.100.1" not in serialized
    assert "utun0" not in serialized

    obs_denied_mix = mod.build_observation(
        by_id["osquery-denied-interface-mixed"],
        source_id="11111111-1111-4111-8111-111111111111",
        device_id="22222222-2222-4222-8222-222222222222",
        observation_id="44444444-4444-4444-8444-444444444444",
        observed_at="2026-12-06T00:00:00Z",
        ingested_at="2026-12-06T00:00:01Z",
        collector_version="e09-wp12-network-configuration-discovery-1",
    )
    assert obs_denied_mix["quality"]["state"] == "partial"

    obs_tcc = mod.build_observation(
        by_id["osquery-permission-denied-wifi-tcc"],
        source_id="11111111-1111-4111-8111-111111111111",
        device_id="22222222-2222-4222-8222-222222222222",
        observation_id="55555555-5555-4555-8555-555555555555",
        observed_at="2026-12-06T00:00:00Z",
        ingested_at="2026-12-06T00:00:01Z",
        collector_version="e09-wp12-network-configuration-discovery-1",
    )
    assert obs_tcc["quality"]["state"] == "unknown"

    # Raw fixtures and unit observations are strictly blocked from public catalogs
    for public_catalog in ("hardware_catalog", "software_catalog"):
        try:
            mod.ensure_catalog_blocked(public_catalog, obs)
        except mod.NetworkDiscoveryError:
            pass
        else:
            raise AssertionError(f"expected NetworkDiscoveryError for {public_catalog}")

    # Refusals such as opt-out or probing cannot produce observations
    for refusal_id in ("default-opt-out-disabled", "prohibited-subnet-port-probe"):
        try:
            mod.build_observation(
                by_id[refusal_id],
                source_id="11111111-1111-4111-8111-111111111111",
                device_id="22222222-2222-4222-8222-222222222222",
                observation_id="66666666-6666-4666-8666-666666666666",
                observed_at="2026-12-06T00:00:00Z",
                ingested_at="2026-12-06T00:00:01Z",
                collector_version="e09-wp12-network-configuration-discovery-1",
            )
        except mod.NetworkDiscoveryError:
            pass
        else:
            raise AssertionError(f"expected NetworkDiscoveryError for {refusal_id}")


def test_document_matches_fixture_and_digest():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "CAPABILITY TABLE") == mod.render_capability_table()
    assert _block(text, "CASE TABLE") == mod.render_case_table(fixture)
    assert (
        _block(text, "FIXTURE DIGEST") == f"sha256: {mod.fixture_digest(FIXTURE_PATH)}"
    )


def test_validation_fails_closed():
    base = _document()

    non_synth = copy.deepcopy(base)
    non_synth["synthetic"] = False
    assert _expect_error(non_synth)

    wrong_pin = copy.deepcopy(base)
    wrong_pin["pins"]["osquery"] = "5.14.0"
    assert _expect_error(wrong_pin)

    dup_id = copy.deepcopy(base)
    dup_id["cases"][1]["id"] = dup_id["cases"][0]["id"]
    assert _expect_error(dup_id)

    missing_tag = copy.deepcopy(base)
    for case in missing_tag["cases"]:
        case["tags"] = [t for t in case["tags"] if t != "prohibited-probing"]
        if not case["tags"]:
            case["tags"] = ["link-down"]
    assert _expect_error(missing_tag)

    bad_counts = copy.deepcopy(base)
    bad_counts["cases"][0]["expected"]["category_counts"]["ethernet"] = 99
    assert _expect_error(bad_counts)

    extra_field = copy.deepcopy(base)
    extra_field["cases"][0]["unexpected"] = True
    assert _expect_error(extra_field)

    with tempfile.TemporaryDirectory() as directory:
        broken = Path(directory) / "broken.json"
        broken.write_text("{not valid json", encoding="utf-8")
        for candidate in (broken, Path(directory) / "missing.json"):
            try:
                mod.load_fixture(candidate)
            except mod.NetworkDiscoveryError:
                pass
            else:
                raise AssertionError(f"expected NetworkDiscoveryError for {candidate}")
