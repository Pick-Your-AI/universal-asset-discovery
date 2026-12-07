"""Offline contract tests for UAD-E09-WP10-T01-ST01 (#679).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/system-configuration-discovery.json`` against
``collectors/osquery/system-configuration-discovery/e09_wp10_system_configuration_discovery.py``
and verifies positive, negative/refusal, and boundary invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero secrets, and deterministic SHA-256
  fixture digest matching the planning doc
- All 28 documented ST01/T01 cases replayed offline against the real module and
  verified for exact disposition, field states, field values, permission flags,
  dropped fields, and projected values
- OS release (Linux, macOS sandbox, Fleet REST), reboot-needed posture
  (enabled/disabled/null), permission denials (Fleet 403, OS TCC/FDA,
  insufficient declared permission), and forbidden raw configuration blobs
  (forbidden tables, registry dumps, plist dumps, INI/PEM blobs, secret keys,
  enroll_secret/profiles endpoints)
- Explicit separation of ``null`` and ``denied`` from ``disabled``, and
  version-gating of unknown/unverified approved fields (``os_eol_status``,
  ``kernel_lockdown_mode``, host runtime below minimum)
- Phase 1 passive gate & posture opt-in, Fleet edition gating, OS gating,
  prohibited writes, disallowed SQL shapes, restricted serial fields, deferred
  tables, empty/malformed payloads, and ``schemas/observations/v1.json``
  envelope conformance for PostgreSQL ``user_data`` isolation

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
    ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "fleet-osquery"
    / "system-configuration-discovery.json"
)
COLLECTOR_DIR = ROOT / "collectors" / "osquery" / "system-configuration-discovery"
MODULE_PATH = COLLECTOR_DIR / "e09_wp10_system_configuration_discovery.py"
PARENT_TEST_PATH = COLLECTOR_DIR / "test_e09_wp10_system_configuration_discovery.py"
NOTICE_PATH = COLLECTOR_DIR / "NOTICE.md"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "system-configuration-discovery.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP10-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP10-T01.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_CASE_IDS = (
    "osquery-os-release-linux",
    "osquery-os-release-macos-sandbox",
    "fleet-os-release-and-posture-disabled",
    "fleet-reboot-needed-enabled",
    "osquery-reboot-needed-enabled",
    "osquery-reboot-needed-disabled",
    "null-distinguished-from-disabled",
    "null-denied-disabled-contrast",
    "fleet-permission-denied-403",
    "osquery-permission-denied-tcc",
    "version-gated-unknown-approved-field-fleet",
    "version-gated-unknown-approved-field-osquery",
    "version-gated-host-runtime-below-min",
    "forbidden-raw-config-file-table",
    "forbidden-registry-dump-in-payload",
    "forbidden-config-blob-in-rest-body",
    "forbidden-enroll-secret-endpoint",
    "phase1-gate-failed",
    "phase1-opt-in-missing",
    "edition-gated-free-teams",
    "os-gate-unsupported-mdm-linux",
    "os-gate-unverified-freebsd",
    "disallowed-write-fleet-post",
    "disallowed-sql-wildcard",
    "restricted-serial-rejected",
    "empty-osquery-result",
    "malformed-recorded-payload",
    "unapproved-requested-field-dropped",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {"socket", "http", "http.client", "urllib", "urllib.request", "requests", "httpx", "subprocess", "ftplib", "ssl"}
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


mod = _load_module("e09_wp10_system_configuration_discovery", MODULE_PATH)

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
RAW_FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
FIXTURE: dict[str, Any] = mod.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}


def _collect_offline(case: dict[str, Any]) -> Any:
    """Replay one case while blocking file reads, sockets, and subprocesses."""
    with (
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")),
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("unexpected socket")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("unexpected network connect")
        ),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("unexpected subprocess")),
    ):
        return mod.collect(case)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _base_osquery_case(**overrides: Any) -> dict[str, Any]:
    case: dict[str, Any] = {
        "id": "synthetic-osquery-case",
        "kind": "osquery-recorded",
        "phase1_gate": {"passed": True, "opt_in_posture_discovery": True},
        "os": "linux",
        "edition": "n/a",
        "runtime_versions": {"osquery": "5.14.1", "fleet": None},
        "declared_permission": "unprivileged",
        "requested_fields": ["os_release"],
        "request": {"format": "recorded-log", "query": "SELECT name, version FROM os_version;"},
        "recorded": {"status": 0, "rows": [{"name": "Ubuntu", "version": "24.04.1 LTS"}]},
    }
    case.update(overrides)
    return case


def _base_fleet_case(**overrides: Any) -> dict[str, Any]:
    case: dict[str, Any] = {
        "id": "synthetic-fleet-case",
        "kind": "fleet-mock-rest",
        "phase1_gate": {"passed": True, "opt_in_posture_discovery": True},
        "os": "linux",
        "edition": "free",
        "runtime_versions": {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"},
        "declared_permission": "observer",
        "requested_fields": ["os_release"],
        "request": {"method": "GET", "path": "/api/v1/fleet/hosts/901"},
        "recorded": {
            "http_status": 200,
            "body": {"host_id": 901, "os_version": "Ubuntu 24.04.1 LTS", "platform": "ubuntu"},
        },
    }
    case.update(overrides)
    return case


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        NOTICE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        PARENT_PROMPT_PATH,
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
    module_tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
    for node in ast.walk(module_tree):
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

    for text_path in (FIXTURE_PATH, MODULE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"


def test_fixture_metadata_capabilities_digest_and_doc_sync() -> None:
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
    assert "system-configuration-discovery.json" in prompt_text
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == mod.render_capability_table()
    assert _markdown_block(doc_text, "CASE TABLE") == mod.render_case_table(FIXTURE)
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest_1}"
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    # Replay determinism under full offline isolation.
    with (
        unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")),
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("unexpected socket")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("unexpected connect")
        ),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("unexpected subprocess")),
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
    assert result.source == ("osquery" if case["kind"] == "osquery-recorded" else "fleet")
    assert result.disposition == expected["disposition"], (case_id, result.detail)

    actual_states = {
        fid: {"state": info["state"], "value": info["value"]}
        for fid, info in result.field_states.items()
    }
    assert actual_states == expected["field_states"], case_id
    assert list(result.dropped_fields) == expected["dropped_fields"], case_id

    for fid, info in result.field_states.items():
        assert info["field"] == fid
        assert info["state"] in mod.FIELD_STATES
        assert info["source"] == result.source
        if info["state"] in {mod.FIELD_OBSERVED, mod.FIELD_ENABLED, mod.FIELD_DISABLED, mod.FIELD_NULL}:
            assert info["permission_granted"] is True
        else:
            assert info["permission_granted"] is False
            assert info["value"] is None

    # Invariant: no forbidden blob keys or restricted serial columns ever leak into raw_projected.
    serialized_projected = json.dumps(result.raw_projected, sort_keys=True)
    for forbidden_key in mod.FORBIDDEN_BLOB_KEYS | mod.RESTRICTED_COLUMNS:
        assert forbidden_key not in result.raw_projected
        assert f'"{forbidden_key}"' not in serialized_projected


# ----------------------------------------------------------- ST01 category & invariant tests


def test_st01_os_release_and_reboot_needed_replay() -> None:
    linux_rel = _collect_offline(CASES_BY_ID["osquery-os-release-linux"])
    assert linux_rel.disposition == mod.ACCEPTED
    assert linux_rel.field_states["os_release"]["state"] == mod.FIELD_OBSERVED
    assert linux_rel.field_states["os_release"]["value"]["platform"] == "ubuntu"
    assert linux_rel.field_states["os_release"]["value"]["codename"] == "noble"

    macos_rel = _collect_offline(CASES_BY_ID["osquery-os-release-macos-sandbox"])
    assert macos_rel.disposition == mod.ACCEPTED
    assert macos_rel.field_states["os_release"]["value"]["platform"] == "darwin"
    assert macos_rel.field_states["os_release"]["value"]["build"] == "24B91"

    fleet_disabled = _collect_offline(CASES_BY_ID["fleet-os-release-and-posture-disabled"])
    assert fleet_disabled.disposition == mod.ACCEPTED
    assert fleet_disabled.field_states["uptime_seconds"]["value"] == 86400
    assert fleet_disabled.field_states["osquery_agent_version"]["value"] == "5.14.1"
    assert fleet_disabled.field_states["disk_encryption_enabled"]["state"] == mod.FIELD_DISABLED
    assert fleet_disabled.field_states["disk_encryption_enabled"]["value"] is False
    assert fleet_disabled.field_states["reboot_needed"]["state"] == mod.FIELD_DISABLED
    assert fleet_disabled.field_states["reboot_needed"]["value"] is False

    fleet_reboot = _collect_offline(CASES_BY_ID["fleet-reboot-needed-enabled"])
    assert fleet_reboot.disposition == mod.ACCEPTED
    assert fleet_reboot.field_states["reboot_needed"]["state"] == mod.FIELD_ENABLED
    assert fleet_reboot.field_states["reboot_needed"]["value"] is True

    osq_reboot_true = _collect_offline(CASES_BY_ID["osquery-reboot-needed-enabled"])
    assert osq_reboot_true.disposition == mod.ACCEPTED
    assert osq_reboot_true.field_states["reboot_needed"]["state"] == mod.FIELD_ENABLED
    assert osq_reboot_true.field_states["reboot_needed"]["value"] is True

    osq_reboot_false = _collect_offline(CASES_BY_ID["osquery-reboot-needed-disabled"])
    assert osq_reboot_false.disposition == mod.ACCEPTED
    assert osq_reboot_false.field_states["reboot_needed"]["state"] == mod.FIELD_DISABLED
    assert osq_reboot_false.field_states["reboot_needed"]["value"] is False


def test_st01_null_and_denied_distinguished_from_disabled() -> None:
    null_vs_disabled = _collect_offline(CASES_BY_ID["null-distinguished-from-disabled"])
    assert null_vs_disabled.disposition == mod.ACCEPTED_PARTIAL
    assert null_vs_disabled.field_states["disk_encryption_enabled"]["state"] == mod.FIELD_NULL
    assert null_vs_disabled.field_states["disk_encryption_enabled"]["value"] is None
    assert null_vs_disabled.field_states["disk_encryption_enabled"]["permission_granted"] is True
    assert null_vs_disabled.field_states["reboot_needed"]["state"] == mod.FIELD_NULL
    assert null_vs_disabled.field_states["reboot_needed"]["value"] is None
    assert null_vs_disabled.field_states["reboot_needed"]["permission_granted"] is True

    contrast = _collect_offline(CASES_BY_ID["null-denied-disabled-contrast"])
    assert contrast.disposition == mod.ACCEPTED_PARTIAL
    assert contrast.field_states["disk_encryption_enabled"]["state"] == mod.FIELD_DISABLED
    assert contrast.field_states["disk_encryption_enabled"]["value"] is False
    assert contrast.field_states["disk_encryption_enabled"]["permission_granted"] is True

    assert contrast.field_states["reboot_needed"]["state"] == mod.FIELD_NULL
    assert contrast.field_states["reboot_needed"]["value"] is None
    assert contrast.field_states["reboot_needed"]["permission_granted"] is True

    assert contrast.field_states["mdm_enrollment_status"]["state"] == mod.FIELD_DENIED
    assert contrast.field_states["mdm_enrollment_status"]["value"] is None
    assert contrast.field_states["mdm_enrollment_status"]["permission_granted"] is False

    assert contrast.field_states["os_eol_status"]["state"] == mod.FIELD_VERSION_GATED
    assert contrast.field_states["os_eol_status"]["value"] is None
    assert contrast.field_states["os_eol_status"]["permission_granted"] is False


def test_st01_permission_failures_and_insufficient_declared_permission() -> None:
    fleet_403 = _collect_offline(CASES_BY_ID["fleet-permission-denied-403"])
    assert fleet_403.disposition == mod.REJECTED_PERMISSION
    assert fleet_403.field_states["mdm_enrollment_status"]["state"] == mod.FIELD_DENIED
    assert fleet_403.field_states["mdm_enrollment_status"]["permission_granted"] is False
    assert fleet_403.raw_projected == {}

    osq_tcc = _collect_offline(CASES_BY_ID["osquery-permission-denied-tcc"])
    assert osq_tcc.disposition == mod.OS_PERMISSION_LIMITED
    assert osq_tcc.field_states["os_release"]["state"] == mod.FIELD_DENIED
    assert osq_tcc.field_states["os_release"]["permission_granted"] is False
    assert osq_tcc.raw_projected == {}

    # Edge case: unprivileged declared permission requesting observer-only Fleet fields.
    insufficient_perm = _base_fleet_case(
        id="synthetic-insufficient-perm",
        declared_permission="unprivileged",
        requested_fields=["os_release", "disk_encryption_enabled"],
        recorded={
            "http_status": 200,
            "body": {
                "host_id": 902,
                "os_version": "Ubuntu 24.04.1 LTS",
                "platform": "ubuntu",
                "disk_encryption_enabled": True,
            },
        },
    )
    res = _collect_offline(insufficient_perm)
    assert res.disposition == mod.ACCEPTED_PARTIAL
    assert res.field_states["os_release"]["state"] == mod.FIELD_OBSERVED
    assert res.field_states["disk_encryption_enabled"]["state"] == mod.FIELD_DENIED
    assert res.field_states["disk_encryption_enabled"]["value"] is None
    assert res.field_states["disk_encryption_enabled"]["permission_granted"] is False
    assert "disk_encryption_enabled" not in res.raw_projected


def test_st01_version_gating_for_unknown_approved_fields_and_runtime_versions() -> None:
    fleet_vg = _collect_offline(CASES_BY_ID["version-gated-unknown-approved-field-fleet"])
    assert fleet_vg.disposition == mod.ACCEPTED_PARTIAL
    assert fleet_vg.field_states["os_release"]["state"] == mod.FIELD_OBSERVED
    assert fleet_vg.field_states["os_eol_status"]["state"] == mod.FIELD_VERSION_GATED
    assert fleet_vg.field_states["os_eol_status"]["value"] is None

    osq_vg = _collect_offline(CASES_BY_ID["version-gated-unknown-approved-field-osquery"])
    assert osq_vg.disposition == mod.VERSION_GATED
    assert osq_vg.field_states["kernel_lockdown_mode"]["state"] == mod.FIELD_VERSION_GATED

    below_min = _collect_offline(CASES_BY_ID["version-gated-host-runtime-below-min"])
    assert below_min.disposition == mod.VERSION_GATED
    assert below_min.field_states["os_release"]["state"] == mod.FIELD_VERSION_GATED

    # Even if host reports Fleet 4.65.0, verified_at_pin=False keeps os_eol_status gated.
    upgraded_fleet = _base_fleet_case(
        id="synthetic-unverified-pin",
        runtime_versions={"osquery": "5.14.1", "fleet": "fleet-v4.65.0"},
        requested_fields=["os_eol_status"],
    )
    res = _collect_offline(upgraded_fleet)
    assert res.disposition == mod.VERSION_GATED
    assert res.field_states["os_eol_status"]["state"] == mod.FIELD_VERSION_GATED

    # Missing or unparseable runtime version string fails closed to version_gated.
    bad_ver = _base_osquery_case(
        id="synthetic-bad-osquery-ver",
        runtime_versions={"osquery": "unknown", "fleet": None},
    )
    bad_res = _collect_offline(bad_ver)
    assert bad_res.disposition == mod.VERSION_GATED
    assert bad_res.field_states["os_release"]["state"] == mod.FIELD_VERSION_GATED


def test_st01_forbidden_raw_configuration_blobs_and_secrets_rejected() -> None:
    for cid in (
        "forbidden-raw-config-file-table",
        "forbidden-registry-dump-in-payload",
        "forbidden-config-blob-in-rest-body",
        "forbidden-enroll-secret-endpoint",
    ):
        res = _collect_offline(CASES_BY_ID[cid])
        assert res.disposition == mod.REJECTED_FORBIDDEN_BLOB
        assert res.field_states == {}
        assert res.raw_projected == {}

    # Every forbidden blob table must be refused pre-replay.
    for table in sorted(mod.FORBIDDEN_BLOB_TABLES):
        case = _base_osquery_case(
            id=f"synthetic-forbidden-table-{table}",
            request={"format": "recorded-log", "query": f"SELECT path FROM {table};"},
            recorded={"status": 0, "rows": []},
        )
        res = _collect_offline(case)
        assert res.disposition == mod.REJECTED_FORBIDDEN_BLOB, table
        assert res.field_states == {}

    # Every forbidden Fleet blob/secret path (and subpaths) must be refused.
    for path in sorted(mod.FLEET_FORBIDDEN_BLOB_PATHS):
        for candidate in (path, f"{path}/example-item"):
            case = _base_fleet_case(
                id="synthetic-forbidden-fleet-path",
                request={"method": "GET", "path": candidate},
                recorded={"http_status": 200, "body": {}},
            )
            res = _collect_offline(case)
            assert res.disposition == mod.REJECTED_FORBIDDEN_BLOB, candidate
            assert res.field_states == {}

    # Recursive payload scan rejects raw config/secret keys and raw blob signatures.
    blob_payloads = (
        {"config_file": "/etc/example/synthetic.conf"},
        {"plist_dump": '<!DOCTYPE plist PUBLIC><plist version="1.0"></plist>'},
        {"sysctl_dump": "Windows Registry Editor Version 5.00\n[HKEY_LOCAL_MACHINE\\Software\\Example]"},
        {"notes": "-----BEGIN EXAMPLE BLOCK-----\nexample-placeholder-material"},
        {"notes": "[synthetic-section]\nalpha=example\nbeta=placeholder\ngamma=test"},
        {"nested": {"items": [{"access_token": "example-placeholder-access-token"}]}},
    )
    for idx, extra in enumerate(blob_payloads):
        case = _base_fleet_case(
            id=f"synthetic-blob-body-{idx}",
            recorded={"http_status": 200, "body": {"os_version": "Ubuntu 24.04", **extra}},
        )
        res = _collect_offline(case)
        assert res.disposition == mod.REJECTED_FORBIDDEN_BLOB, idx
        assert res.field_states == {}
        assert res.raw_projected == {}


def test_st01_gates_disallowed_shapes_restricted_fields_and_error_classes() -> None:
    # Phase 1 gate & posture opt-in failures.
    for cid in ("phase1-gate-failed", "phase1-opt-in-missing"):
        res = _collect_offline(CASES_BY_ID[cid])
        assert res.disposition == mod.REJECTED_PHASE1_GATE
        assert res.field_states == {}

    missing_gate = _base_fleet_case(id="synthetic-missing-gate", phase1_gate=None)
    assert _collect_offline(missing_gate).disposition == mod.REJECTED_PHASE1_GATE

    # Edition, OS, write, SQL shape, restricted serial, empty, malformed, dropped field.
    assert _collect_offline(CASES_BY_ID["edition-gated-free-teams"]).disposition == mod.REJECTED_EDITION_GATED
    assert _collect_offline(CASES_BY_ID["os-gate-unsupported-mdm-linux"]).disposition == mod.UNSUPPORTED_FOR_OS
    assert _collect_offline(CASES_BY_ID["os-gate-unverified-freebsd"]).disposition == mod.NOT_YET_VERIFIED
    assert _collect_offline(CASES_BY_ID["disallowed-write-fleet-post"]).disposition == mod.PROHIBITED_WRITE
    assert _collect_offline(CASES_BY_ID["disallowed-sql-wildcard"]).disposition == mod.REJECTED_QUERY_SHAPE
    assert _collect_offline(CASES_BY_ID["restricted-serial-rejected"]).disposition == mod.REJECTED_RESTRICTED_FIELD
    assert _collect_offline(CASES_BY_ID["empty-osquery-result"]).disposition == mod.ACCEPTED_EMPTY
    assert _collect_offline(CASES_BY_ID["malformed-recorded-payload"]).disposition == mod.REJECTED_UNEXPECTED_RESULT

    dropped = _collect_offline(CASES_BY_ID["unapproved-requested-field-dropped"])
    assert dropped.disposition == mod.ACCEPTED_PARTIAL
    assert dropped.dropped_fields == ("unapproved_custom_flag",)

    # Additional disallowed SQL shapes, deferred tables, and restricted columns.
    for query, expected_disp in (
        ("SELECT name FROM os_version -- comment", mod.REJECTED_QUERY_SHAPE),
        ("SELECT name FROM os_version; SELECT total_seconds FROM uptime;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT name FROM os_version UNION SELECT version FROM kernel_info;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT name FROM os_version WHERE name = 'Ubuntu';", mod.REJECTED_QUERY_SHAPE),
        ("SELECT name, name FROM os_version;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT name FROM os_version LIMIT 0;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT name FROM os_version LIMIT 101;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT name\x00 FROM os_version;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT board_serial FROM system_info;", mod.REJECTED_RESTRICTED_FIELD),
        ("SELECT version, arguments FROM kernel_info;", mod.REJECTED_RESTRICTED_FIELD),
        ("SELECT pid FROM processes;", mod.NOT_COLLECTED),
        ("SELECT port FROM listening_ports;", mod.NOT_COLLECTED),
    ):
        res = _collect_offline(
            _base_osquery_case(
                id="synthetic-sql-check",
                request={"format": "recorded-log", "query": query},
                recorded={"status": 0, "rows": []},
            )
        )
        assert res.disposition == expected_disp, query

    # Additional Fleet write methods, unlisted endpoint, and HTTP statuses.
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        res = _collect_offline(
            _base_fleet_case(
                id=f"synthetic-write-{method.lower()}",
                request={"method": method, "path": "/api/v1/fleet/hosts/901"},
            )
        )
        assert res.disposition == mod.PROHIBITED_WRITE

    unlisted_ep = _collect_offline(
        _base_fleet_case(
            id="synthetic-unlisted-ep",
            request={"method": "GET", "path": "/api/v1/fleet/queries"},
        )
    )
    assert unlisted_ep.disposition == mod.REJECTED_ENDPOINT

    for status, expected_disp in (
        (401, mod.REJECTED_AUTH),
        (402, mod.REJECTED_EDITION_GATED),
        (403, mod.REJECTED_PERMISSION),
        (429, mod.RETRYABLE_RATE_LIMITED),
        (503, mod.RETRYABLE_UPSTREAM_ERROR),
    ):
        res = _collect_offline(
            _base_fleet_case(
                id=f"synthetic-http-{status}",
                recorded={"http_status": status, "body": {}},
            )
        )
        assert res.disposition == expected_disp

    # Extra non-allowlisted column in osquery row is dropped explicitly.
    extra_col_case = _base_osquery_case(
        id="synthetic-extra-col",
        recorded={
            "status": 0,
            "rows": [{"name": "Ubuntu", "version": "24.04", "extra_unapproved": "ignored"}],
        },
    )
    extra_res = _collect_offline(extra_col_case)
    assert extra_res.disposition == mod.ACCEPTED_PARTIAL
    assert extra_res.dropped_fields == ("os_version.extra_unapproved",)


def test_st01_observation_envelope_and_three_collection_isolation() -> None:
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    results = {r.case_id: r for r in mod.replay(FIXTURE)}

    observable_expectations = {
        "osquery-os-release-linux": "observed",
        "fleet-os-release-and-posture-disabled": "observed",
        "null-denied-disabled-contrast": "partial",
        "unapproved-requested-field-dropped": "partial",
        "empty-osquery-result": "unknown",
        "version-gated-unknown-approved-field-osquery": "unknown",
        "osquery-permission-denied-tcc": "unknown",
    }

    for cid, expected_qstate in observable_expectations.items():
        obs = mod.build_observation(
            results[cid],
            source_id="11111111-1111-4111-8111-111111111111",
            device_id="22222222-2222-4222-8222-222222222222",
            observation_id="33333333-3333-4333-8333-333333333333",
            observed_at="2026-12-06T20:00:00Z",
            ingested_at="2026-12-06T20:00:01Z",
            collector_version="e09-wp10-system-config-1",
        )
        assert set(schema["required"]) <= set(obs)
        assert set(obs) <= set(schema["properties"])
        assert obs["schema_version"] == "1.0.0"
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["quality"]["state"] == expected_qstate
        for uuid_key in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(obs[uuid_key])
        assert obs["source_record_id"].startswith(f"{results[cid].source}:sysconfig:{cid}:")

    # Refused / error / gated-out dispositions cannot be admitted to user_data.
    refused_ids = (
        "fleet-permission-denied-403",
        "forbidden-raw-config-file-table",
        "forbidden-registry-dump-in-payload",
        "forbidden-config-blob-in-rest-body",
        "forbidden-enroll-secret-endpoint",
        "phase1-gate-failed",
        "phase1-opt-in-missing",
        "edition-gated-free-teams",
        "os-gate-unsupported-mdm-linux",
        "os-gate-unverified-freebsd",
        "disallowed-write-fleet-post",
        "disallowed-sql-wildcard",
        "restricted-serial-rejected",
        "malformed-recorded-payload",
    )
    for refused_id in refused_ids:
        with pytest.raises(mod.DiscoveryContractError):
            mod.build_observation(
                results[refused_id],
                source_id="11111111-1111-4111-8111-111111111111",
                device_id="22222222-2222-4222-8222-222222222222",
                observation_id="33333333-3333-4333-8333-333333333333",
                observed_at="2026-12-06T20:00:00Z",
                ingested_at="2026-12-06T20:00:01Z",
                collector_version="e09-wp10-system-config-1",
            )


def test_st01_fixture_validation_fails_closed() -> None:
    mutations: list[tuple[Any, str]] = [
        (lambda doc: doc.pop("licenses"), "expected exactly"),
        (lambda doc: doc.__setitem__("schema_version", "2.0.0"), "schema_version"),
        (lambda doc: doc.__setitem__("synthetic", False), "synthetic"),
        (lambda doc: doc["pins"].__setitem__("osquery", "5.15.0"), "pins"),
        (lambda doc: doc["licenses"]["fleet"].__setitem__("vendored_upstream_source", True), "must be false"),
        (lambda doc: doc["capabilities"].__setitem__("read_only", False), "capabilities"),
        (lambda doc: doc["cases"][0].__setitem__("id", "NotKebabCase"), "kebab-case"),
        (lambda doc: doc["cases"][1].__setitem__("id", doc["cases"][0]["id"]), "duplicate case id"),
        (lambda doc: doc["cases"][0]["tags"].append("unknown-tag"), "unsupported tag"),
        (lambda doc: doc["cases"][0]["expected"].__setitem__("disposition", "unknown-disp"), "unsupported disposition"),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(RAW_FIXTURE)
        mutator(mutated)
        with pytest.raises(mod.DiscoveryContractError) as exc_info:
            mod.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)

    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "bad.json"
        bad.write_text("{not-valid-json", encoding="utf-8")
        for candidate in (bad, Path(tmp) / "missing.json"):
            with pytest.raises(mod.DiscoveryContractError):
                mod.load_fixture(candidate)
