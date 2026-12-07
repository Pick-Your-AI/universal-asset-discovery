"""Offline contract tests for UAD-E09-WP13-T01-ST01 (#682).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/security-configuration-discovery.json`` against
the real module at
``collectors/osquery/security-configuration-discovery/e09_wp13_security_configuration_discovery.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest matching the contract doc.
- Replays all 39 planned fixture cases (Linux/macOS/Windows positive, false,
  missing table, unavailable, permission denied, partial/gated, and
  fail-closed refusal cases) under mocked offline I/O, socket, and subprocess
  guards.
- Verifies ST01 invariants and edge cases against the real module:
  * Three-state signal vocabulary (``supported``, ``unknown``, ``denied``) with
    explicit timezone-aware ``observed_at`` on every claim
  * Strictly ``signal_only`` output (``compliance_verdict is None``)
  * ``schemas/observations/v1.json`` alignment and ``user_data`` admission
    control (refused cases cannot build observations)
  * Osquery SQL lexical/allowlist/restricted-column/deferred-table gates and
    Fleet read-only Observer REST boundaries
  * Fail-closed secret, blob, and compliance/exploit scope rejection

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

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "security-configuration-discovery.json"
)
MODULE_DIR = ROOT / "collectors" / "osquery" / "security-configuration-discovery"
MODULE_PATH = MODULE_DIR / "e09_wp13_security_configuration_discovery.py"
PARENT_TEST_PATH = MODULE_DIR / "test_e09_wp13_security_configuration_discovery.py"
NOTICE_PATH = MODULE_DIR / "NOTICE.md"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "security-configuration-discovery.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP13-T01-ST01.md"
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


mod = _load_module("e09_wp13_security_configuration_discovery", MODULE_PATH)

EXPECTED_CASE_IDS = (
    "linux-firewall-positive",
    "linux-disk-encryption-positive",
    "macos-alf-firewall-positive",
    "macos-gatekeeper-positive",
    "macos-sip-positive",
    "macos-filevault-positive",
    "windows-wsc-firewall-antivirus-positive",
    "windows-bitlocker-positive",
    "fleet-host-signals-positive",
    "linux-disk-encryption-false",
    "macos-alf-firewall-false",
    "windows-wsc-firewall-false",
    "fleet-disk-encryption-false",
    "windows-missing-table-wsc",
    "linux-missing-table-disk-encryption",
    "windows-unsupported-table-alf",
    "fleet-signal-unavailable-null",
    "windows-wsc-unavailable-na",
    "osquery-empty-rows-unavailable",
    "linux-iptables-permission-denied",
    "macos-tcc-permission-denied",
    "fleet-permission-denied-403",
    "mixed-supported-unknown-partial",
    "version-gated-above-pin",
    "edition-gated-free-teams",
    "os-gate-unverified-freebsd",
    "phase1-gate-not-passed",
    "phase1-security-opt-in-false",
    "forbidden-secret-certificates-table",
    "forbidden-recovery-key-in-payload",
    "forbidden-compliance-verdict-scope",
    "forbidden-exploit-check-scope",
    "disallowed-sql-wildcard",
    "prohibited-write-fleet-post",
    "restricted-bitlocker-recovery-key-column",
    "malformed-recorded-payload",
    "unapproved-signal-dropped",
    "fleet-policy-firewall-false",
    "version-gated-host-runtime-below-min",
)

OBSERVABLE_DISPOSITIONS = frozenset(
    {
        mod.ACCEPTED,
        mod.ACCEPTED_PARTIAL,
        mod.ACCEPTED_EMPTY,
        mod.UNAVAILABLE,
        mod.MISSING_TABLE,
        mod.VERSION_GATED,
        mod.UNSUPPORTED_FOR_OS,
        mod.NOT_YET_VERIFIED,
        mod.OS_PERMISSION_LIMITED,
        mod.REJECTED_PERMISSION,
        mod.REJECTED_EDITION_GATED,
    }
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

UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = mod.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}


def _collect_offline(case: dict[str, Any]) -> Any:
    """Replay one fixture case with filesystem open, sockets, and subprocesses blocked."""
    with (
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")),
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("unexpected network connection")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess execution")
        ),
    ):
        return mod.collect(case)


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
        MODULE_DIR,
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets_in_deliverables() -> None:
    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    for node in ast.walk(tree):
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
    for node in ast.walk(test_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name not in (FORBIDDEN_NETWORK_IMPORTS - {"socket", "subprocess"})
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert node.module not in (FORBIDDEN_NETWORK_IMPORTS - {"socket", "subprocess"})

    for text_path in (FIXTURE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


def test_fixture_metadata_capabilities_digest_and_st01_coverage() -> None:
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["pins"] == {"fleet": "fleet-v4.62.0", "osquery": "5.14.1"}
    assert FIXTURE["licenses"] == {
        "osquery": {
            "expression": "Apache-2.0 OR GPL-2.0-only",
            "selected_route": None,
            "vendored_upstream_source": False,
        },
        "fleet": {
            "expression": "MIT AND CC-BY-SA-4.0 (docs) AND Fleet-EE",
            "selected_route": None,
            "vendored_upstream_source": False,
        },
    }

    caps = FIXTURE["capabilities"]
    assert caps == mod.capabilities()
    assert caps["phase"] == 2
    assert caps["requires_phase1_gate"] is True
    assert caps["read_only"] is True
    assert caps["signal_only"] is True
    assert caps["compliance_equated"] is False
    assert caps["max_rows"] == 100
    assert caps["max_limit"] == 100

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert mod.REQUIRED_TAGS <= seen_tags

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = mod.fixture_digest(FIXTURE_PATH)
    assert digest_1 == digest_2
    assert len(digest_1) == 64

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "security-configuration-discovery.json" in prompt_text
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest_1}"
    assert _markdown_block(doc_text, "CASE TABLE") == mod.render_case_table(FIXTURE)
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == mod.render_capability_table()
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    # Replay determinism across independent runs with I/O, sockets, and subprocesses blocked.
    with (
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")),
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("unexpected socket")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("unexpected connect")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess")
        ),
    ):
        run_1 = mod.replay(FIXTURE)
        run_2 = mod.replay(FIXTURE)
    assert run_1 == run_2
    assert len(run_1) == len(EXPECTED_CASE_IDS)


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    result = _collect_offline(case)
    assert result.case_id == case_id
    assert result.disposition == expected["disposition"], (case_id, result.detail)
    assert result.signal_only is True
    assert result.compliance_verdict is None
    assert result.observed_at == case["observed_at"]
    assert list(result.dropped_signals) == expected["dropped_signals"]

    expected_source = "osquery" if case["kind"] == "osquery-recorded" else "fleet"
    assert result.source == expected_source

    actual_states_summary = {
        sid: {
            "state": info["state"],
            "value": info["value"],
            "observed_at": info["observed_at"],
        }
        for sid, info in result.signal_states.items()
    }
    assert actual_states_summary == expected["signal_states"]

    # Three-state & observed-time invariants on every emitted signal claim.
    for sid, info in result.signal_states.items():
        assert sid in mod.SECURITY_SIGNALS
        assert info["state"] in mod.SIGNAL_STATES
        assert info["observed_at"] == case["observed_at"]
        assert info["permission_declared"] == case["declared_permission"]
        assert info["source"] == expected_source
        if info["state"] in {mod.SIGNAL_UNKNOWN, mod.SIGNAL_DENIED}:
            assert info["value"] is None
        if info["state"] == mod.SIGNAL_DENIED:
            assert info["permission_granted"] is False

    # Never leak forbidden scope or secret keys in serialized output.
    serialized = json.dumps(dataclasses.asdict(result))
    for forbidden in ("compliance_status", "overall_compliance", "recovery_key", "filevault_key"):
        assert forbidden not in result.raw_projected
        assert forbidden not in result.signal_states
    assert '"compliance_verdict": null' in serialized

    # Observation admission & user_data separation invariant.
    if result.disposition in OBSERVABLE_DISPOSITIONS:
        schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
        obs = mod.build_observation(
            result,
            source_id="11111111-1111-4111-8111-111111111111",
            device_id="22222222-2222-4222-8222-222222222222",
            observation_id="33333333-3333-4333-8333-333333333333",
            ingested_at="2026-12-06T12:00:05Z",
            collector_version="e09-wp13-security-config-1",
        )
        assert set(schema["required"]) <= set(obs)
        assert set(obs) <= set(schema["properties"])
        assert obs["schema_version"] == "1.0.0"
        assert obs["observed_at"] == case["observed_at"]
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["normalized_value"]["signal_only"] is True
        assert obs["normalized_value"]["compliance_verdict"] is None
        assert obs["normalized_value"]["disposition"] == result.disposition
        assert obs["source_record_id"].startswith(f"{expected_source}:secconfig:{case_id}:")
        for uuid_key in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(obs[uuid_key])
    else:
        assert result.signal_states == {}
        assert result.raw_projected == {}
        with pytest.raises(mod.SecurityDiscoveryContractError):
            mod.build_observation(
                result,
                source_id="11111111-1111-4111-8111-111111111111",
                device_id="22222222-2222-4222-8222-222222222222",
                observation_id="33333333-3333-4333-8333-333333333333",
                ingested_at="2026-12-06T12:00:05Z",
                collector_version="e09-wp13-security-config-1",
            )


# ----------------------------------------------------------- ST01 category checks


def test_st01_linux_macos_windows_positive_and_false_signal_only_cases() -> None:
    positive_expectations = (
        ("linux-firewall-positive", "firewall_enabled"),
        ("linux-disk-encryption-positive", "disk_encryption_enabled"),
        ("macos-alf-firewall-positive", "firewall_enabled"),
        ("macos-gatekeeper-positive", "gatekeeper_enabled"),
        ("macos-sip-positive", "sip_enabled"),
        ("macos-filevault-positive", "disk_encryption_enabled"),
        ("windows-wsc-firewall-antivirus-positive", "firewall_enabled"),
        ("windows-wsc-firewall-antivirus-positive", "antivirus_enabled"),
        ("windows-bitlocker-positive", "disk_encryption_enabled"),
        ("fleet-host-signals-positive", "disk_encryption_enabled"),
        ("fleet-host-signals-positive", "firewall_enabled"),
    )
    for cid, sig in positive_expectations:
        res = _collect_offline(CASES_BY_ID[cid])
        assert res.disposition == mod.ACCEPTED
        assert res.signal_only is True
        assert res.compliance_verdict is None
        claim = res.signal_states[sig]
        assert claim["state"] == mod.SIGNAL_SUPPORTED
        assert claim["value"] is True
        assert claim["permission_granted"] is True

    false_expectations = (
        ("linux-disk-encryption-false", "disk_encryption_enabled"),
        ("macos-alf-firewall-false", "firewall_enabled"),
        ("windows-wsc-firewall-false", "firewall_enabled"),
        ("fleet-disk-encryption-false", "disk_encryption_enabled"),
        ("fleet-policy-firewall-false", "firewall_enabled"),
    )
    for cid, sig in false_expectations:
        res = _collect_offline(CASES_BY_ID[cid])
        assert res.disposition == mod.ACCEPTED
        assert res.signal_only is True
        assert res.compliance_verdict is None
        claim = res.signal_states[sig]
        assert claim["state"] == mod.SIGNAL_SUPPORTED
        assert claim["value"] is False
        assert claim["reason"] == "signal_disabled"


def test_st01_missing_table_unavailable_denied_gated_and_refusal_cases() -> None:
    for cid, expected_disp, sig in (
        ("windows-missing-table-wsc", mod.MISSING_TABLE, "firewall_enabled"),
        ("windows-missing-table-wsc", mod.MISSING_TABLE, "antivirus_enabled"),
        ("linux-missing-table-disk-encryption", mod.MISSING_TABLE, "disk_encryption_enabled"),
        ("windows-unsupported-table-alf", mod.UNSUPPORTED_FOR_OS, "firewall_enabled"),
        ("fleet-signal-unavailable-null", mod.UNAVAILABLE, "disk_encryption_enabled"),
        ("fleet-signal-unavailable-null", mod.UNAVAILABLE, "firewall_enabled"),
        ("windows-wsc-unavailable-na", mod.UNAVAILABLE, "firewall_enabled"),
        ("osquery-empty-rows-unavailable", mod.ACCEPTED_EMPTY, "gatekeeper_enabled"),
        ("version-gated-above-pin", mod.VERSION_GATED, "secure_boot_verified"),
        ("version-gated-host-runtime-below-min", mod.VERSION_GATED, "firewall_enabled"),
        ("edition-gated-free-teams", mod.REJECTED_EDITION_GATED, "team_security_policy_scope"),
        ("os-gate-unverified-freebsd", mod.NOT_YET_VERIFIED, "firewall_enabled"),
    ):
        res = _collect_offline(CASES_BY_ID[cid])
        assert res.disposition == expected_disp
        assert res.signal_states[sig]["state"] == mod.SIGNAL_UNKNOWN
        assert res.signal_states[sig]["value"] is None

    for cid, expected_disp, sig in (
        ("linux-iptables-permission-denied", mod.OS_PERMISSION_LIMITED, "firewall_enabled"),
        ("macos-tcc-permission-denied", mod.OS_PERMISSION_LIMITED, "disk_encryption_enabled"),
        ("fleet-permission-denied-403", mod.REJECTED_PERMISSION, "disk_encryption_enabled"),
    ):
        res = _collect_offline(CASES_BY_ID[cid])
        assert res.disposition == expected_disp
        assert res.signal_states[sig]["state"] == mod.SIGNAL_DENIED
        assert res.signal_states[sig]["value"] is None
        assert res.signal_states[sig]["permission_granted"] is False

    partial = _collect_offline(CASES_BY_ID["mixed-supported-unknown-partial"])
    assert partial.disposition == mod.ACCEPTED_PARTIAL
    assert partial.signal_states["disk_encryption_enabled"]["state"] == mod.SIGNAL_SUPPORTED
    assert partial.signal_states["disk_encryption_enabled"]["value"] is False
    for unknown_sig in ("firewall_enabled", "secure_boot_verified", "team_security_policy_scope"):
        assert partial.signal_states[unknown_sig]["state"] == mod.SIGNAL_UNKNOWN
        assert partial.signal_states[unknown_sig]["value"] is None

    dropped = _collect_offline(CASES_BY_ID["unapproved-signal-dropped"])
    assert dropped.disposition == mod.ACCEPTED_PARTIAL
    assert dropped.dropped_signals == ("unapproved_custom_score",)
    assert dropped.signal_states["disk_encryption_enabled"]["value"] is True

    for cid, expected_disp in (
        ("phase1-gate-not-passed", mod.REJECTED_PHASE1_GATE),
        ("phase1-security-opt-in-false", mod.REJECTED_PHASE1_GATE),
        ("forbidden-secret-certificates-table", mod.REJECTED_FORBIDDEN_BLOB),
        ("forbidden-recovery-key-in-payload", mod.REJECTED_FORBIDDEN_BLOB),
        ("forbidden-compliance-verdict-scope", mod.REJECTED_FORBIDDEN_SCOPE),
        ("forbidden-exploit-check-scope", mod.REJECTED_FORBIDDEN_SCOPE),
        ("disallowed-sql-wildcard", mod.REJECTED_QUERY_SHAPE),
        ("prohibited-write-fleet-post", mod.PROHIBITED_WRITE),
        ("restricted-bitlocker-recovery-key-column", mod.REJECTED_RESTRICTED_FIELD),
        ("malformed-recorded-payload", mod.REJECTED_UNEXPECTED_RESULT),
    ):
        res = _collect_offline(CASES_BY_ID[cid])
        assert res.disposition == expected_disp
        assert res.signal_states == {}
        assert res.raw_projected == {}


# ----------------------------------------------------------- edge cases against real module


def test_edge_cases_osquery_multi_row_shapes_deferred_and_errors() -> None:
    # Mixed encrypted and unencrypted volumes on disk_encryption -> supported(False).
    mixed_de = {
        "id": "mixed-disk-encryption",
        "kind": "osquery-recorded",
        "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
        "os": "linux",
        "edition": "n/a",
        "runtime_versions": {"osquery": "5.14.1", "fleet": None},
        "declared_permission": "root",
        "observed_at": "2026-12-06T12:00:00Z",
        "requested_signals": ["disk_encryption_enabled"],
        "request": {"format": "recorded-log", "query": "SELECT name, encrypted FROM disk_encryption;"},
        "recorded": {
            "status": 0,
            "rows": [
                {"name": "/dev/mapper/cryptroot", "encrypted": "1"},
                {"name": "/dev/nvme0n1p3", "encrypted": "0"},
            ],
        },
    }
    res_de = _collect_offline(mixed_de)
    assert res_de.disposition == mod.ACCEPTED
    assert res_de.signal_states["disk_encryption_enabled"]["state"] == mod.SIGNAL_SUPPORTED
    assert res_de.signal_states["disk_encryption_enabled"]["value"] is False

    # iptables ACCEPT-only INPUT chain -> supported(False); non-INPUT chain -> unknown(None).
    iptables_accept = {
        "id": "linux-iptables-accept",
        "kind": "osquery-recorded",
        "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
        "os": "linux",
        "edition": "n/a",
        "runtime_versions": {"osquery": "5.14.1", "fleet": None},
        "declared_permission": "root",
        "observed_at": "2026-12-06T12:00:00Z",
        "requested_signals": ["firewall_enabled"],
        "request": {"format": "recorded-log", "query": "SELECT chain, policy FROM iptables;"},
        "recorded": [{"chain": "INPUT", "policy": "ACCEPT"}],
    }
    res_accept = _collect_offline(iptables_accept)
    assert res_accept.disposition == mod.ACCEPTED
    assert res_accept.signal_states["firewall_enabled"]["value"] is False

    # Alternative recorded shapes: columns dict & snapshot list, plus extra unallowlisted column dropped.
    snapshot_case = {
        "id": "macos-sip-snapshot-extra-col",
        "kind": "osquery-recorded",
        "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
        "os": "macos",
        "edition": "n/a",
        "runtime_versions": {"osquery": "5.14.1", "fleet": None},
        "declared_permission": "unprivileged",
        "observed_at": "2026-12-06T12:00:00Z",
        "requested_signals": ["sip_enabled"],
        "request": {"format": "recorded-log", "query": "SELECT enabled FROM sip_config;"},
        "recorded": {"snapshot": [{"enabled": 1, "unexpected_col": "ignored"}]},
    }
    res_snap = _collect_offline(snapshot_case)
    assert res_snap.disposition == mod.ACCEPTED_PARTIAL
    assert res_snap.signal_states["sip_enabled"]["value"] is True
    assert res_snap.dropped_signals == ("sip_config.unexpected_col",)

    columns_case = {
        "id": "macos-alf-columns-shape",
        "kind": "osquery-recorded",
        "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
        "os": "macos",
        "edition": "n/a",
        "runtime_versions": {"osquery": "5.14.1", "fleet": None},
        "declared_permission": "unprivileged",
        "observed_at": "2026-12-06T12:00:00Z",
        "requested_signals": ["firewall_enabled"],
        "request": {"format": "recorded-log", "query": "SELECT global_state FROM alf;"},
        "recorded": {"columns": {"global_state": "2"}},
    }
    res_cols = _collect_offline(columns_case)
    assert res_cols.disposition == mod.ACCEPTED
    assert res_cols.signal_states["firewall_enabled"]["value"] is True

    # Timeout error classifies as retryable_runtime_error; deferred tables return not_collected.
    timeout_case = {
        "id": "osquery-timeout",
        "kind": "osquery-recorded",
        "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
        "os": "macos",
        "edition": "n/a",
        "runtime_versions": {"osquery": "5.14.1", "fleet": None},
        "declared_permission": "unprivileged",
        "observed_at": "2026-12-06T12:00:00Z",
        "requested_signals": ["sip_enabled"],
        "request": {"format": "recorded-log", "query": "SELECT enabled FROM sip_config;"},
        "recorded": {"error": "query timed out after 5s"},
    }
    assert _collect_offline(timeout_case).disposition == mod.RETRYABLE_RUNTIME_ERROR

    for deferred_table, col in (
        ("listening_ports", "port"),
        ("processes", "name"),
        ("suid_bin", "path"),
        ("users", "username"),
    ):
        c = {
            "id": f"deferred-{deferred_table}",
            "kind": "osquery-recorded",
            "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
            "os": "linux",
            "edition": "n/a",
            "runtime_versions": {"osquery": "5.14.1", "fleet": None},
            "declared_permission": "unprivileged",
            "observed_at": "2026-12-06T12:00:00Z",
            "requested_signals": ["firewall_enabled"],
            "request": {"format": "recorded-log", "query": f"SELECT {col} FROM {deferred_table};"},
            "recorded": {"status": 0, "rows": []},
        }
        assert _collect_offline(c).disposition == mod.NOT_COLLECTED


def test_edge_cases_fleet_premium_teams_write_methods_and_secret_paths() -> None:
    # Fleet Premium /teams returns supported team_security_policy_scope.
    teams_case = {
        "id": "fleet-premium-teams-ok",
        "kind": "fleet-mock-rest",
        "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
        "os": "linux",
        "edition": "premium",
        "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
        "declared_permission": "observer",
        "observed_at": "2026-12-06T12:00:00Z",
        "requested_signals": ["team_security_policy_scope"],
        "request": {"method": "GET", "path": "/api/v1/fleet/teams"},
        "recorded": {
            "http_status": 200,
            "body": {"teams": [{"id": 1, "name": "workstations-example"}]},
        },
    }
    res_teams = _collect_offline(teams_case)
    assert res_teams.disposition == mod.ACCEPTED
    assert res_teams.signal_states["team_security_policy_scope"]["state"] == mod.SIGNAL_SUPPORTED
    assert res_teams.signal_states["team_security_policy_scope"]["value"] == "workstations-example"

    # All write HTTP methods fail closed with prohibited_write.
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        c = {
            "id": f"write-{method.lower()}",
            "kind": "fleet-mock-rest",
            "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
            "os": "linux",
            "edition": "free",
            "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
            "declared_permission": "observer",
            "observed_at": "2026-12-06T12:00:00Z",
            "requested_signals": ["disk_encryption_enabled"],
            "request": {"method": method, "path": "/api/v1/fleet/hosts"},
            "recorded": {"http_status": 200, "body": {}},
        }
        assert _collect_offline(c).disposition == mod.PROHIBITED_WRITE

    # Forbidden Fleet secret/profile paths fail closed with rejected_forbidden_blob.
    for path in (
        "/api/v1/fleet/spec/enroll_secret",
        "/api/v1/fleet/configuration_profiles",
        "/api/v1/fleet/mdm/apple/profiles",
        "/api/v1/fleet/mdm/windows/profiles",
    ):
        c = {
            "id": "forbidden-fleet-path",
            "kind": "fleet-mock-rest",
            "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
            "os": "macos",
            "edition": "free",
            "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
            "declared_permission": "observer",
            "observed_at": "2026-12-06T12:00:00Z",
            "requested_signals": ["disk_encryption_enabled"],
            "request": {"method": "GET", "path": path},
            "recorded": {"http_status": 200, "body": {}},
        }
        assert _collect_offline(c).disposition == mod.REJECTED_FORBIDDEN_BLOB, path

    # Unlisted Fleet endpoint fails closed with rejected_endpoint.
    unlisted = {
        "id": "unlisted-fleet-path",
        "kind": "fleet-mock-rest",
        "phase1_gate": {"passed": True, "opt_in_security_discovery": True},
        "os": "linux",
        "edition": "free",
        "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
        "declared_permission": "observer",
        "observed_at": "2026-12-06T12:00:00Z",
        "requested_signals": ["disk_encryption_enabled"],
        "request": {"method": "GET", "path": "/api/v1/fleet/queries/run"},
        "recorded": {"http_status": 200, "body": {}},
    }
    assert _collect_offline(unlisted).disposition == mod.REJECTED_ENDPOINT


def test_edge_cases_fixture_validation_fails_closed() -> None:
    raw = json.loads(FIXTURE_BYTES.decode("utf-8"))

    mutations: list[tuple[Any, str]] = [
        (lambda doc: doc.pop("licenses"), "expected exactly"),
        (lambda doc: doc.__setitem__("schema_version", "2.0.0"), "schema_version"),
        (lambda doc: doc.__setitem__("synthetic", False), "synthetic"),
        (lambda doc: doc["pins"].__setitem__("osquery", "5.0.0"), "5.14.1"),
        (lambda doc: doc["licenses"]["fleet"].__setitem__("vendored_upstream_source", True), "false"),
        (lambda doc: doc["capabilities"].__setitem__("signal_only", False), "capabilities"),
        (lambda doc: doc["cases"][0].__setitem__("id", "NotKebabCase"), "kebab-case"),
        (lambda doc: doc["cases"][0]["tags"].append("unsupported-tag"), "unsupported tag"),
        (lambda doc: doc["cases"][0].__setitem__("observed_at", "2026-12-06T12:00:00"), "observed_at"),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(raw)
        mutator(mutated)
        with pytest.raises(mod.SecurityDiscoveryContractError) as exc_info:
            mod.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)

    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "bad.json"
        bad.write_text("{not-json", encoding="utf-8")
        for candidate in (bad, Path(tmp) / "missing.json"):
            with pytest.raises(mod.SecurityDiscoveryContractError):
                mod.load_fixture(candidate)
