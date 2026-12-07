"""Offline contract tests for UAD-E09-WP12-T01-ST01 (#681).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/network-configuration-discovery.json``
against the real module at
``collectors/osquery/network-configuration-discovery/e09_wp12_network_configuration_discovery.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest matching the contract doc.
- Replays all 27 planned fixture cases (positive, negative/refusal, partial,
  and boundary cases) under mocked offline network/process/open guards and
  asserts exact expected disposition, connectivity_state, routed, vpn_active,
  category_counts, link_state_counts, redacted_fields, and identifiers_emitted.
- Verifies ST01 acceptance invariants and edge cases against the real module:
  * Routed/VPN (routes + Fleet REST), link down, denied interface (mixed &
    full TCC/403 staying explicitly ``unknown``), and address-like bait scrubbing
  * Default opt-out, Phase 1 gate, active probing & deferred tables blocked
  * SQL allowlist, restricted columns, OS/version/edition gating, and Fleet
    REST method/path/HTTP status fail-closed dispositions
  * Separate scoped approval (``interface`` only) vs unapproved scope
  * ``schemas/observations/v1.json`` envelope targeting PostgreSQL
    ``user_data`` only, blocking raw fixtures & unit records from
    ``hardware_catalog`` and ``software_catalog``

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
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
import tempfile
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "collectors" / "osquery").is_dir(), "collectors/osquery marker missing"

COLLECTOR_DIR = ROOT / "collectors" / "osquery" / "network-configuration-discovery"
MODULE_PATH = COLLECTOR_DIR / "e09_wp12_network_configuration_discovery.py"
PARENT_TEST_PATH = COLLECTOR_DIR / "test_e09_wp12_network_configuration_discovery.py"
NOTICE_PATH = COLLECTOR_DIR / "NOTICE.md"
FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "network-configuration-discovery.json"
)
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "network-configuration-discovery.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP12-T01-ST01.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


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


netdisc = _load_module("e09_wp12_network_configuration_discovery", MODULE_PATH)

EXPECTED_CASE_IDS = (
    "osquery-routed-vpn-routes",
    "osquery-ethernet-routed-linux",
    "osquery-link-down-windows",
    "osquery-denied-interface-mixed",
    "osquery-address-like-bait-scrubbed",
    "osquery-permission-denied-wifi-tcc",
    "fleet-rest-routed-vpn-observer",
    "fleet-rest-edition-gated",
    "fleet-rest-permission-denied-403",
    "fleet-rest-prohibited-write",
    "fleet-rest-retryable-429",
    "default-opt-out-disabled",
    "phase1-gate-not-passed",
    "prohibited-subnet-port-probe",
    "restricted-ip-mac-ssid-column",
    "deferred-interface-addresses-table",
    "deferred-topology-arp-cache",
    "disallowed-wildcard-query",
    "unsupported-wifi-status-linux",
    "unsupported-mobile-ios",
    "unverified-freebsd-os",
    "version-gated-unverified-table",
    "version-gated-old-osquery-runtime",
    "empty-interface-result",
    "malformed-recorded-payload",
    "unapproved-network-identifier-scope",
    "scoped-approval-interface-only",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http.client", "urllib.request", "requests", "httpx", "subprocess", "ftplib", "ssl"}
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

BAIT_TOKENS = (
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
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = netdisc.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}


def _collect_offline(case: dict[str, Any]) -> Any:
    """Replay one fixture case with filesystem opens, sockets, and subprocesses blocked."""
    with unittest.mock.patch(
        "builtins.open", side_effect=AssertionError("unexpected file open during replay")
    ):
        with unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ):
            with unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("unexpected network connection"),
            ):
                with unittest.mock.patch.object(
                    subprocess,
                    "run",
                    side_effect=AssertionError("unexpected subprocess execution"),
                ):
                    return netdisc.collect(case)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        NOTICE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        OBSERVATION_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "collectors" / "osquery",
        COLLECTOR_DIR,
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets_in_deliverables() -> None:
    mod_tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    for node in ast.walk(mod_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in FORBIDDEN_NETWORK_IMPORTS, (
                    f"forbidden import {alias.name} in {MODULE_PATH}"
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in FORBIDDEN_NETWORK_IMPORTS, (
                f"forbidden import {node.module} in {MODULE_PATH}"
            )

    test_tree = ast.parse(Path(__file__).resolve().read_text(encoding="utf-8"))
    allowed_for_mocking = {"socket", "subprocess"}
    for node in ast.walk(test_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in (FORBIDDEN_NETWORK_IMPORTS - allowed_for_mocking)
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in (FORBIDDEN_NETWORK_IMPORTS - allowed_for_mocking)

    for text_path in (FIXTURE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


def test_fixture_metadata_capabilities_digest_and_st01_coverage() -> None:
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["pins"] == {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"}
    assert FIXTURE["license"] == {
        "expression": "Apache-2.0 OR GPL-2.0-only",
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    assert netdisc.SELECTED_LICENSE_ROUTE is None

    notice = NOTICE_PATH.read_text(encoding="utf-8")
    for token in ("Apache-2.0", "GPL-2.0-only", "Fleet", "vendors", "separate"):
        assert token in notice

    caps = FIXTURE["capabilities"]
    assert caps == netdisc.capabilities()
    assert caps["default_opt_in"] is False
    assert caps["default_privacy_mode"] == "minimized"
    assert caps["phase_gate"] == "phase-2-after-passive-inventory"
    assert caps["read_only"] is True
    assert caps["probing_allowed"] is False
    assert caps["off_host_topology_inferred"] is False
    assert caps["catalog_target"] == "user_data"
    assert 0 < caps["max_limit"] <= caps["max_rows"] == 256
    assert tuple(caps["interface_categories"]) == netdisc.INTERFACE_CATEGORIES
    assert tuple(caps["connectivity_states"]) == netdisc.CONNECTIVITY_STATES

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
    assert {entry["table"] for entry in caps["deferred_tables"]} == set(
        netdisc.DEFERRED_OR_PROHIBITED_TABLES
    )

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert netdisc.REQUIRED_TAGS <= seen_tags

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = netdisc.fixture_digest(FIXTURE_PATH)
    assert digest_1 == digest_2
    assert len(digest_1) == 64

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "network-configuration-discovery.json" in prompt_text
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest_1}"
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == netdisc.render_capability_table()
    assert _markdown_block(doc_text, "CASE TABLE") == netdisc.render_case_table(FIXTURE)
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    # Replay determinism across independent runs.
    assert netdisc.replay(FIXTURE) == netdisc.replay(FIXTURE)


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    result = _collect_offline(case)
    assert result.case_id == case_id
    assert result.disposition == expected["disposition"], result.detail
    assert result.connectivity_state == expected["connectivity_state"]
    assert result.routed is expected["routed"]
    assert result.vpn_active is expected["vpn_active"]
    assert result.category_counts == expected["category_counts"]
    assert result.link_state_counts == expected["link_state_counts"]
    assert list(result.redacted_fields) == expected["redacted_fields"]
    assert result.identifiers_emitted is expected["identifiers_emitted"]

    # Counts align with projected interface tuples and only allowed fields are emitted.
    total = sum(result.category_counts.values())
    assert total == sum(result.link_state_counts.values()) == len(result.interfaces)
    for iface in result.interfaces:
        assert set(iface) == {
            "category",
            "link_state",
            "admin_enabled",
            "mtu",
            "permission_state",
        }
        assert iface["category"] in netdisc.INTERFACE_CATEGORIES
        assert iface["link_state"] in netdisc.LINK_STATES
        assert iface["permission_state"] in {"granted", "denied", "unknown"}

    # Default privacy-minimized projections never emit scoped records or bait tokens.
    if not result.identifiers_emitted:
        assert result.scoped_records == ()
        serialized = json.dumps(
            {
                "disposition": result.disposition,
                "connectivity_state": result.connectivity_state,
                "interfaces": list(result.interfaces),
                "redacted_fields": list(result.redacted_fields),
                "detail": result.detail,
            }
        )
        for token in BAIT_TOKENS:
            assert token not in serialized, (case_id, token)


# ----------------------------------------------------------- ST01 case-specific checks


def test_st01_routed_vpn_link_down_denied_interface_and_bait_cases() -> None:
    # Routed + VPN (osquery routes)
    vpn_res = _collect_offline(CASES_BY_ID["osquery-routed-vpn-routes"])
    assert vpn_res.disposition == netdisc.ACCEPTED
    assert vpn_res.connectivity_state == "vpn_active"
    assert vpn_res.routed is True
    assert vpn_res.vpn_active is True
    assert vpn_res.category_counts["vpn_tunnel"] == 1
    assert vpn_res.category_counts["ethernet"] == 1
    assert vpn_res.interfaces == (
        {
            "category": "vpn_tunnel",
            "link_state": "up",
            "admin_enabled": None,
            "mtu": 1420,
            "permission_state": "granted",
        },
        {
            "category": "ethernet",
            "link_state": "up",
            "admin_enabled": None,
            "mtu": 1500,
            "permission_state": "granted",
        },
    )

    # Routed Ethernet (sandbox-json list)
    eth_res = _collect_offline(CASES_BY_ID["osquery-ethernet-routed-linux"])
    assert eth_res.disposition == netdisc.ACCEPTED
    assert eth_res.connectivity_state == "routed"
    assert eth_res.routed is True
    assert eth_res.vpn_active is False

    # Fleet Observer REST routed + VPN with host-level bait stripped
    fleet_vpn = _collect_offline(CASES_BY_ID["fleet-rest-routed-vpn-observer"])
    assert fleet_vpn.disposition == netdisc.ACCEPTED
    assert fleet_vpn.connectivity_state == "vpn_active"
    assert fleet_vpn.routed is True
    assert fleet_vpn.vpn_active is True
    assert fleet_vpn.redacted_fields == ("interface", "primary_ip", "primary_mac", "public_ip")

    # Link down on physical adapter while loopback stays up
    down_res = _collect_offline(CASES_BY_ID["osquery-link-down-windows"])
    assert down_res.disposition == netdisc.ACCEPTED
    assert down_res.connectivity_state == "link_down"
    assert down_res.routed is False
    assert down_res.vpn_active is False
    assert down_res.interfaces[0]["category"] == "ethernet"
    assert down_res.interfaces[0]["link_state"] == "down"
    assert down_res.interfaces[0]["admin_enabled"] is False
    assert down_res.interfaces[1]["category"] == "loopback"
    assert down_res.interfaces[1]["link_state"] == "up"

    # Mixed denied interface stays explicitly unknown (never coerced to link_down)
    denied_mix = _collect_offline(CASES_BY_ID["osquery-denied-interface-mixed"])
    assert denied_mix.disposition == netdisc.ACCEPTED_PARTIAL
    assert denied_mix.connectivity_state == "unknown"
    assert denied_mix.routed is None
    assert denied_mix.vpn_active is None
    assert denied_mix.interfaces[1] == {
        "category": "unknown",
        "link_state": "unknown",
        "admin_enabled": None,
        "mtu": None,
        "permission_state": "denied",
    }

    # Full TCC / Location Services denial & Fleet HTTP 403 stay unknown
    tcc_denied = _collect_offline(CASES_BY_ID["osquery-permission-denied-wifi-tcc"])
    assert tcc_denied.disposition == netdisc.OS_PERMISSION_LIMITED
    assert tcc_denied.connectivity_state == "unknown"
    assert tcc_denied.routed is None
    assert tcc_denied.vpn_active is None

    rest_403 = _collect_offline(CASES_BY_ID["fleet-rest-permission-denied-403"])
    assert rest_403.disposition == netdisc.REJECTED_PERMISSION
    assert rest_403.connectivity_state == "unknown"
    assert rest_403.routed is None

    # Disguised address-like bait in interface/type/custom_note is scrubbed & category stays unknown
    bait_res = _collect_offline(CASES_BY_ID["osquery-address-like-bait-scrubbed"])
    assert bait_res.disposition == netdisc.ACCEPTED_PARTIAL
    assert bait_res.connectivity_state == "link_up"
    assert bait_res.interfaces[0]["category"] == "wifi"
    assert bait_res.interfaces[1]["category"] == "unknown"
    assert set(bait_res.redacted_fields) == {
        "bssid",
        "custom_note",
        "interface",
        "ip_address",
        "ipv6",
        "mac",
        "ssid",
        "type",
        "wpa_key",
    }


def test_st01_gates_refusals_and_scoped_approval_cases() -> None:
    assert _collect_offline(CASES_BY_ID["default-opt-out-disabled"]).disposition == netdisc.NOT_COLLECTED
    assert _collect_offline(CASES_BY_ID["phase1-gate-not-passed"]).disposition == netdisc.NOT_COLLECTED
    assert _collect_offline(CASES_BY_ID["prohibited-subnet-port-probe"]).disposition == netdisc.PROHIBITED_PROBING
    assert _collect_offline(CASES_BY_ID["restricted-ip-mac-ssid-column"]).disposition == netdisc.REJECTED_RESTRICTED_COLUMN
    assert _collect_offline(CASES_BY_ID["deferred-interface-addresses-table"]).disposition == netdisc.NOT_COLLECTED
    assert _collect_offline(CASES_BY_ID["deferred-topology-arp-cache"]).disposition == netdisc.NOT_COLLECTED
    assert _collect_offline(CASES_BY_ID["disallowed-wildcard-query"]).disposition == netdisc.REJECTED_QUERY_SHAPE
    assert _collect_offline(CASES_BY_ID["unsupported-wifi-status-linux"]).disposition == netdisc.UNSUPPORTED_FOR_OS
    assert _collect_offline(CASES_BY_ID["unsupported-mobile-ios"]).disposition == netdisc.UNSUPPORTED_FOR_OS
    assert _collect_offline(CASES_BY_ID["unverified-freebsd-os"]).disposition == netdisc.NOT_YET_VERIFIED
    assert _collect_offline(CASES_BY_ID["version-gated-unverified-table"]).disposition == netdisc.VERSION_GATED
    assert _collect_offline(CASES_BY_ID["version-gated-old-osquery-runtime"]).disposition == netdisc.VERSION_GATED
    assert _collect_offline(CASES_BY_ID["fleet-rest-edition-gated"]).disposition == netdisc.REJECTED_EDITION_GATED
    assert _collect_offline(CASES_BY_ID["fleet-rest-prohibited-write"]).disposition == netdisc.PROHIBITED_WRITE
    assert _collect_offline(CASES_BY_ID["fleet-rest-retryable-429"]).disposition == netdisc.RETRYABLE_RUNTIME_ERROR
    assert _collect_offline(CASES_BY_ID["empty-interface-result"]).disposition == netdisc.ACCEPTED_EMPTY
    assert _collect_offline(CASES_BY_ID["malformed-recorded-payload"]).disposition == netdisc.REJECTED_UNEXPECTED_RESULT
    assert _collect_offline(CASES_BY_ID["unapproved-network-identifier-scope"]).disposition == netdisc.REJECTED_UNAPPROVED_SCOPE

    scoped = _collect_offline(CASES_BY_ID["scoped-approval-interface-only"])
    assert scoped.disposition == netdisc.ACCEPTED
    assert scoped.identifiers_emitted is True
    assert len(scoped.scoped_records) == 1
    assert scoped.scoped_records[0]["interface"] == "eth0"
    assert scoped.redacted_fields == ("ip_address", "mac")
    scoped_json = json.dumps(dataclasses.asdict(scoped))
    assert "02:00:00:00:00:77" not in scoped_json
    assert "192.0.2.77" not in scoped_json


# ----------------------------------------------------------- observation & catalog isolation


def test_st01_observation_envelope_user_data_and_catalog_isolation() -> None:
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    by_id = {result.case_id: result for result in netdisc.replay(FIXTURE)}

    source_id = "11111111-1111-4111-8111-111111111111"
    device_id = "22222222-2222-4222-8222-222222222222"
    obs_id = "33333333-3333-4333-8333-333333333333"

    expected_quality = {
        "osquery-routed-vpn-routes": "observed",
        "osquery-link-down-windows": "observed",
        "empty-interface-result": "observed",
        "osquery-denied-interface-mixed": "partial",
        "osquery-address-like-bait-scrubbed": "partial",
        "osquery-permission-denied-wifi-tcc": "unknown",
        "fleet-rest-permission-denied-403": "unknown",
        "version-gated-unverified-table": "unknown",
    }
    for case_id, expected_state in expected_quality.items():
        obs = netdisc.build_observation(
            by_id[case_id],
            source_id=source_id,
            device_id=device_id,
            observation_id=obs_id,
            observed_at="2026-12-07T00:00:00Z",
            ingested_at="2026-12-07T00:00:01Z",
            collector_version="e09-wp12-network-configuration-discovery-1",
        )
        assert set(schema["required"]) <= set(obs)
        assert set(obs) <= set(schema["properties"])
        for uuid_key in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(obs[uuid_key])
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["normalized_value"]["collection"] == "user_data"
        assert obs["normalized_value"]["record_type"] == "network_configuration_summary"
        assert obs["normalized_value"]["identifiers_emitted"] is False
        assert obs["quality"]["state"] == expected_state, case_id
        serialized = json.dumps(obs)
        for token in BAIT_TOKENS:
            assert token not in serialized, (case_id, token)

        assert netdisc.ensure_catalog_blocked("user_data", obs) == "user_data"
        for public_catalog in ("hardware_catalog", "software_catalog"):
            with pytest.raises(netdisc.NetworkDiscoveryError):
                netdisc.ensure_catalog_blocked(public_catalog, obs)
            with pytest.raises(netdisc.NetworkDiscoveryError):
                netdisc.ensure_catalog_blocked(public_catalog, FIXTURE)

    with pytest.raises(netdisc.NetworkDiscoveryError):
        netdisc.ensure_catalog_blocked("unknown_collection", {})
    with pytest.raises(netdisc.NetworkDiscoveryError):
        netdisc.ensure_catalog_blocked("user_data", {"catalog_id": source_id})

    # Scoped identifier emission cannot enter default observation envelopes.
    with pytest.raises(netdisc.NetworkDiscoveryError):
        netdisc.build_observation(
            by_id["scoped-approval-interface-only"],
            source_id=source_id,
            device_id=device_id,
            observation_id=obs_id,
            observed_at="2026-12-07T00:00:00Z",
            ingested_at="2026-12-07T00:00:01Z",
            collector_version="e09-wp12-network-configuration-discovery-1",
        )

    # Refusal dispositions cannot produce observations.
    for refusal_id in (
        "default-opt-out-disabled",
        "phase1-gate-not-passed",
        "prohibited-subnet-port-probe",
        "fleet-rest-prohibited-write",
        "disallowed-wildcard-query",
        "restricted-ip-mac-ssid-column",
        "malformed-recorded-payload",
        "unapproved-network-identifier-scope",
        "unsupported-mobile-ios",
        "unverified-freebsd-os",
        "fleet-rest-edition-gated",
        "fleet-rest-retryable-429",
    ):
        with pytest.raises(netdisc.NetworkDiscoveryError):
            netdisc.build_observation(
                by_id[refusal_id],
                source_id=source_id,
                device_id=device_id,
                observation_id=obs_id,
                observed_at="2026-12-07T00:00:00Z",
                ingested_at="2026-12-07T00:00:01Z",
                collector_version="e09-wp12-network-configuration-discovery-1",
            )


# ----------------------------------------------------------- edge cases against real module


def test_edge_cases_connectivity_shapes_and_error_classification() -> None:
    # Loopback-only host yields loopback_only with routed=False, vpn_active=False.
    loopback_res = _collect_offline(
        {
            "id": "synthetic-loopback-only",
            "source": "osquery-table",
            "os": "linux",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_network_identifiers": False,
            "edition": "n/a",
            "request": {
                "kind": "recorded-log",
                "query": "SELECT interface, type, mtu, enabled FROM interface_details;",
            },
            "recorded": {
                "columns": {"interface": "lo", "type": "loopback", "mtu": 65536, "enabled": 1}
            },
        }
    )
    assert loopback_res.disposition == netdisc.ACCEPTED
    assert loopback_res.connectivity_state == "loopback_only"
    assert loopback_res.routed is False
    assert loopback_res.vpn_active is False
    assert loopback_res.category_counts["loopback"] == 1
    assert loopback_res.redacted_fields == ("interface",)

    # macOS wifi_status success using snapshot shape and scrubbed SSID/BSSID bait.
    wifi_res = _collect_offline(
        {
            "id": "synthetic-macos-wifi-snapshot",
            "source": "osquery-table",
            "os": "macos",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_network_identifiers": False,
            "edition": "n/a",
            "request": {
                "kind": "recorded-log",
                "query": "SELECT interface, mode, security_type, transmit_rate FROM wifi_status;",
            },
            "recorded": {
                "snapshot": [
                    {
                        "interface": "en0",
                        "mode": "station",
                        "security_type": "WPA2 Personal",
                        "transmit_rate": 866,
                        "ssid": "Example-Test-Net",
                        "bssid": "02:00:00:00:00:aa",
                    }
                ]
            },
        }
    )
    assert wifi_res.disposition == netdisc.ACCEPTED
    assert wifi_res.connectivity_state == "link_up"
    assert wifi_res.category_counts["wifi"] == 1
    assert wifi_res.redacted_fields == ("bssid", "interface", "ssid")
    assert "Example-Test-Net" not in json.dumps(dataclasses.asdict(wifi_res))

    # classify_osquery_error mappings
    assert netdisc.classify_osquery_error("no such table: wifi_status") == netdisc.UNSUPPORTED_FOR_OS
    assert netdisc.classify_osquery_error("Operation not permitted") == netdisc.OS_PERMISSION_LIMITED
    assert netdisc.classify_osquery_error("query timed out after 5s") == netdisc.RETRYABLE_RUNTIME_ERROR
    assert netdisc.classify_osquery_error("unexpected internal failure") == netdisc.REJECTED_UNEXPECTED_RESULT

    # Fleet REST hosts list shape, HTTP status codes, and runtime version gating.
    fleet_hosts = _collect_offline(
        {
            "id": "synthetic-fleet-hosts-list",
            "source": "fleet-rest",
            "os": "windows",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_network_identifiers": False,
            "edition": "premium",
            "request": {"method": "GET", "path": "/api/v1/fleet/hosts"},
            "recorded": {
                "status_code": 200,
                "body": {
                    "hosts": [
                        {
                            "id": 1,
                            "primary_ip": "198.51.100.10",
                            "network_interfaces": [
                                {"interface": "eth0", "type": "ethernet", "enabled": 1, "routed": False}
                            ],
                        }
                    ]
                },
            },
        }
    )
    assert fleet_hosts.disposition == netdisc.ACCEPTED
    assert fleet_hosts.connectivity_state == "link_up"
    assert fleet_hosts.routed is False
    assert fleet_hosts.redacted_fields == ("interface", "primary_ip")

    fleet_old = _collect_offline(
        {
            "id": "synthetic-fleet-old-version",
            "source": "fleet-rest",
            "os": "linux",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_network_identifiers": False,
            "edition": "free",
            "runtime_versions": {"fleet": "fleet-v4.50.0"},
            "request": {"method": "GET", "path": "/api/v1/fleet/hosts/1"},
            "recorded": {"status_code": 200, "body": {"host": {"network_interfaces": []}}},
        }
    )
    assert fleet_old.disposition == netdisc.VERSION_GATED

    for code, disp in (
        (401, netdisc.REJECTED_AUTH),
        (402, netdisc.REJECTED_EDITION_GATED),
        (403, netdisc.REJECTED_PERMISSION),
        (429, netdisc.RETRYABLE_RUNTIME_ERROR),
        (502, netdisc.RETRYABLE_RUNTIME_ERROR),
        (503, netdisc.RETRYABLE_RUNTIME_ERROR),
        (504, netdisc.RETRYABLE_RUNTIME_ERROR),
        (500, netdisc.REJECTED_UNEXPECTED_RESULT),
    ):
        res = _collect_offline(
            {
                "id": f"synthetic-fleet-{code}",
                "source": "fleet-rest",
                "os": "linux",
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_network_identifiers": False,
                "edition": "premium",
                "request": {"method": "GET", "path": "/api/v1/fleet/hosts/1"},
                "recorded": {"status_code": code, "error": f"HTTP {code}"},
            }
        )
        assert res.disposition == disp

    for path in (
        "/api/v1/fleet/queries/run",
        "/api/v1/fleet/scripts/run",
        "/api/v1/fleet/targets",
        "/api/v1/fleet/live_query",
    ):
        res = _collect_offline(
            {
                "id": "synthetic-fleet-probing",
                "source": "fleet-rest",
                "os": "linux",
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_network_identifiers": False,
                "edition": "premium",
                "request": {"method": "GET", "path": path},
                "recorded": {"status_code": 200, "body": {}},
            }
        )
        assert res.disposition == netdisc.PROHIBITED_PROBING


def test_edge_cases_scoped_approval_row_cap_and_fail_closed_validation() -> None:
    base_scoped = copy.deepcopy(CASES_BY_ID["scoped-approval-interface-only"])

    # Scoped approval refuses secrets & address fields, and strips bait inside interface label.
    for blocked_col in ("wpa_key", "psk", "mac", "ip_address", "ssid", "bssid", "gateway"):
        bad = copy.deepcopy(base_scoped)
        bad["scoped_approval"]["allowed_fields"] = [blocked_col]
        assert _collect_offline(bad).disposition == netdisc.REJECTED_RESTRICTED_COLUMN

    for bad_mutator in (
        lambda c: c.__setitem__("scoped_approval", None),
        lambda c: c["scoped_approval"].__setitem__("approved", False),
        lambda c: c["scoped_approval"].__setitem__("consent_owner", "third-party"),
        lambda c: c["scoped_approval"].__setitem__("approval_id", "   "),
        lambda c: c["scoped_approval"].__setitem__("purpose", "short"),
        lambda c: c["scoped_approval"].__setitem__("purpose", "line1\nline2 line2"),
        lambda c: c["scoped_approval"].__setitem__("allowed_fields", ["mtu"]),
    ):
        bad = copy.deepcopy(base_scoped)
        bad_mutator(bad)
        assert _collect_offline(bad).disposition == netdisc.REJECTED_UNAPPROVED_SCOPE

    bait_iface = copy.deepcopy(base_scoped)
    bait_iface["recorded"]["rows"][0]["interface"] = "192.0.2.99"
    bait_res = _collect_offline(bait_iface)
    assert bait_res.disposition == netdisc.ACCEPTED
    assert bait_res.identifiers_emitted is True
    assert "interface" not in bait_res.scoped_records[0]
    assert "interface" in bait_res.redacted_fields
    assert "192.0.2.99" not in json.dumps(dataclasses.asdict(bait_res))

    # MAX_ROWS truncation produces ACCEPTED_PARTIAL with row_limit detail.
    many_rows = [
        {"interface": f"eth{i}", "type": "ethernet", "enabled": 1}
        for i in range(netdisc.MAX_ROWS + 4)
    ]
    capped = _collect_offline(
        {
            "id": "synthetic-row-cap",
            "source": "osquery-table",
            "os": "linux",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_network_identifiers": False,
            "edition": "n/a",
            "request": {
                "kind": "sandbox-json",
                "query": "SELECT interface, type, enabled FROM interface_details;",
            },
            "recorded": many_rows,
        }
    )
    assert capped.disposition == netdisc.ACCEPTED_PARTIAL
    assert sum(capped.category_counts.values()) == netdisc.MAX_ROWS
    assert "row_limit" in (capped.detail or "")

    # Fixture validation fails closed on structural/contract mutations.
    raw = json.loads(FIXTURE_BYTES.decode("utf-8"))
    mutations: list[tuple[Any, str]] = [
        (lambda d: d.pop("license"), "missing required fields"),
        (lambda d: d.__setitem__("synthetic", False), "synthetic"),
        (lambda d: d.__setitem__("schema_version", "2.0.0"), "schema_version"),
        (lambda d: d["pins"].__setitem__("osquery", "5.14.0"), "5.14.1"),
        (lambda d: d["license"].__setitem__("vendored_upstream_source", True), "false"),
        (lambda d: d["capabilities"].__setitem__("probing_allowed", True), "capabilities"),
        (lambda d: d["cases"][0].__setitem__("id", "NotKebabCase"), "kebab-case"),
        (lambda d: d["cases"][1].__setitem__("id", d["cases"][0]["id"]), "duplicate case id"),
        (lambda d: d["cases"][0]["tags"].append("unsupported-tag"), "unsupported tag"),
        (
            lambda d: d["cases"][0]["expected"]["category_counts"].__setitem__("ethernet", 99),
            "sum(category_counts)",
        ),
        (lambda d: d["cases"][0].__setitem__("unexpected", True), "unknown fields"),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(raw)
        mutator(mutated)
        with pytest.raises(netdisc.NetworkDiscoveryError) as exc_info:
            netdisc.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)

    with tempfile.TemporaryDirectory() as directory:
        broken = Path(directory) / "broken.json"
        broken.write_text("{invalid json", encoding="utf-8")
        for candidate in (broken, Path(directory) / "missing.json"):
            with pytest.raises(netdisc.NetworkDiscoveryError):
                netdisc.load_fixture(candidate)
