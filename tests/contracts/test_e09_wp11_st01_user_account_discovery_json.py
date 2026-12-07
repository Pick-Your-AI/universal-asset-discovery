"""Offline contract tests for UAD-E09-WP11-T01-ST01 (#680).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/user-account-discovery.json`` against
``collectors/osquery/user-account-discovery/e09_wp11_user_account_discovery.py``,
verifying alignment with:
- ``prompts/work-items/UAD-E09-WP11-T01-ST01.md`` (#680) and parent
  ``prompts/work-items/UAD-E09-WP11-T01.md`` (#658)
- ``docs/planning/fleet-osquery/user-account-discovery.md``
- ``collectors/osquery/user-account-discovery/test_e09_wp11_user_account_discovery.py``
- ``docs/architecture/three-collections.md`` and ``schemas/observations/v1.json``

Covers:
- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero real secrets, and deterministic
  SHA-256 fixture digest matching the contract doc
- Complete offline replay of all 21 planned fixture cases (positive, partial,
  empty, malformed hive, permission-denied, opt-out, phase-gate, scoped
  approval, restricted column, query shape, deferred table, OS gating, and
  Fleet REST observer/edition/write boundaries) under mocked I/O, socket, and
  subprocess guards
- Redaction invariants: default discovery emits no personal identifiers or
  secrets; scoped approval emits only explicitly approved non-secret fields
- Unverifiable account classification remains ``unknown`` across Linux, macOS,
  Windows, and unverified OSes
- ``user_data`` observation envelope conformance and fail-closed validation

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
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "user-account-discovery.json"
)
COLLECTOR_DIR = ROOT / "collectors" / "osquery" / "user-account-discovery"
MODULE_PATH = COLLECTOR_DIR / "e09_wp11_user_account_discovery.py"
PARENT_TEST_PATH = COLLECTOR_DIR / "test_e09_wp11_user_account_discovery.py"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "user-account-discovery.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP11-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP11-T01.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_FIXTURE_SHA256 = (
    "68891bb97df3e18888fcd2f4136a772b6f50d386714a243ae0e56d94fb5d2b3a"
)

EXPECTED_CASE_IDS = (
    "osquery-linux-mixed-classified",
    "osquery-macos-mixed-and-unknown",
    "osquery-windows-users-classified",
    "windows-hive-valid-profiles",
    "windows-hive-malformed",
    "windows-hive-malformed-permission-denied",
    "osquery-permission-denied-tcc",
    "default-opt-out-disabled",
    "phase1-gate-not-passed",
    "unapproved-identifier-scope",
    "scoped-approval-emits-approved-only",
    "restricted-secret-column",
    "restricted-username-without-scope",
    "disallowed-wildcard-query",
    "deferred-shadow-table",
    "empty-users-result",
    "unsupported-mobile-os",
    "unverified-freebsd-os",
    "fleet-rest-observer-allowed",
    "fleet-rest-edition-gated",
    "fleet-rest-prohibited-write",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
    {
        "socket",
        "http.client",
        "urllib.request",
        "requests",
        "httpx",
        "subprocess",
        "ftplib",
        "ssl",
    }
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


mod = _load_module("e09_wp11_user_account_discovery", MODULE_PATH)

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = mod.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}


def _collect_offline(case: dict[str, Any]) -> Any:
    """Replay one case while blocking file open, socket, and subprocess calls."""
    with unittest.mock.patch(
        "builtins.open", side_effect=AssertionError("unexpected file open")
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
                    side_effect=AssertionError("unexpected subprocess call"),
                ):
                    return mod.collect(case)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _sensitive_values_in_recorded(recorded: Any) -> list[str]:
    """Collect string values stored under secret/PII keys in a recorded payload."""
    rows: list[dict[str, Any]] = []
    if isinstance(recorded, list):
        rows = [r for r in recorded if isinstance(r, dict)]
    elif isinstance(recorded, dict):
        if isinstance(recorded.get("rows"), list):
            rows = [r for r in recorded["rows"] if isinstance(r, dict)]
        elif isinstance(recorded.get("profiles"), list):
            rows = [r for r in recorded["profiles"] if isinstance(r, dict)]
        elif isinstance(recorded.get("body"), dict):
            host = recorded["body"].get("host")
            if isinstance(host, dict) and isinstance(host.get("users"), list):
                rows = [r for r in host["users"] if isinstance(r, dict)]

    sensitive_keys = mod.ACCOUNT_SECRET_FIELDS | mod.PERSONAL_IDENTIFIER_FIELDS
    values: list[str] = []
    for row in rows:
        for key, val in row.items():
            if str(key).lower() in sensitive_keys and isinstance(val, str) and len(val) >= 4:
                values.append(val)
    return values


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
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
        assert not (directory / "__init__.py").exists(), (
            f"unexpected __init__.py in {directory}"
        )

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
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["pins"] == {"osquery": "5.14.1", "fleet": "fleet-v4.62.0"}
    assert FIXTURE["license"] == {
        "expression": "Apache-2.0 OR GPL-2.0-only",
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    assert FIXTURE["capabilities"] == mod.capabilities()
    caps = FIXTURE["capabilities"]
    assert caps["default_opt_in"] is False
    assert caps["default_privacy_mode"] == "minimized"
    assert caps["phase_gate"] == "phase-2-after-passive-inventory"
    assert caps["read_only"] is True
    assert caps["max_rows"] == 1000
    assert caps["max_limit"] == 1000

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert mod.REQUIRED_TAGS <= seen_tags

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = mod.fixture_digest(FIXTURE_PATH)
    assert digest_1 == digest_2 == EXPECTED_FIXTURE_SHA256

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "user-account-discovery.json" in prompt_text
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest_1}"
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == mod.render_capability_table()
    assert _markdown_block(doc_text, "CASE TABLE") == mod.render_case_table(FIXTURE)
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    run_1 = mod.replay(FIXTURE)
    run_2 = mod.replay(FIXTURE)
    assert run_1 == run_2


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    result = _collect_offline(case)
    assert result.case_id == case_id
    assert result.disposition == expected["disposition"], result.detail
    assert result.source == case["source"]
    assert result.os == (case["os"].lower() if isinstance(case["os"], str) else None)
    assert result.counts == expected["counts"]
    assert result.total_accounts == expected["total_accounts"]
    assert sum(result.counts.values()) == result.total_accounts
    assert list(result.redacted_fields) == expected["redacted_fields"]
    assert result.identifiers_emitted is expected["identifiers_emitted"]

    # Invariant: default discovery emits no personal identifiers or secrets.
    if not result.identifiers_emitted:
        assert result.scoped_records == ()
        serialized = json.dumps(dataclasses.asdict(result))
        for sensitive_val in _sensitive_values_in_recorded(case["recorded"]):
            assert sensitive_val not in serialized, (case_id, sensitive_val)


# ----------------------------------------------------------- ST01 case-specific checks


def test_st01_classification_redactions_and_malformed_hive_precedence() -> None:
    linux_res = _collect_offline(CASES_BY_ID["osquery-linux-mixed-classified"])
    assert linux_res.disposition == mod.ACCEPTED
    assert linux_res.counts == {"system": 1, "service": 1, "regular": 1, "unknown": 0}
    assert linux_res.redacted_fields == (
        "description",
        "directory",
        "email",
        "gid",
        "password_hash",
        "uid",
        "username",
    )

    macos_res = _collect_offline(CASES_BY_ID["osquery-macos-mixed-and-unknown"])
    assert macos_res.disposition == mod.ACCEPTED_PARTIAL
    assert macos_res.counts == {"system": 2, "service": 1, "regular": 1, "unknown": 1}
    assert "unknown_classification:1" in (macos_res.detail or "")

    win_res = _collect_offline(CASES_BY_ID["osquery-windows-users-classified"])
    assert win_res.disposition == mod.ACCEPTED_PARTIAL
    assert win_res.counts == {"system": 2, "service": 1, "regular": 1, "unknown": 1}

    hive_ok = _collect_offline(CASES_BY_ID["windows-hive-valid-profiles"])
    assert hive_ok.disposition == mod.ACCEPTED
    assert hive_ok.surface == "ProfileList"
    assert hive_ok.counts == {"system": 1, "service": 2, "regular": 1, "unknown": 0}
    assert hive_ok.redacted_fields == ("nt_hash", "profile_image_path", "sid", "username")

    hive_bad = _collect_offline(CASES_BY_ID["windows-hive-malformed"])
    assert hive_bad.disposition == mod.REJECTED_MALFORMED_HIVE
    assert hive_bad.total_accounts == 0
    assert hive_bad.redacted_fields == ()

    # Permission denied takes precedence over parsing malformed/truncated hive.
    hive_denied = _collect_offline(CASES_BY_ID["windows-hive-malformed-permission-denied"])
    assert hive_denied.disposition == mod.OS_PERMISSION_LIMITED
    assert hive_denied.total_accounts == 0
    assert "denied" in (hive_denied.detail or "").lower()

    tcc_denied = _collect_offline(CASES_BY_ID["osquery-permission-denied-tcc"])
    assert tcc_denied.disposition == mod.OS_PERMISSION_LIMITED
    assert tcc_denied.total_accounts == 0


def test_st01_opt_in_phase_gate_scope_and_policy_refusals() -> None:
    assert _collect_offline(CASES_BY_ID["default-opt-out-disabled"]).disposition == mod.NOT_COLLECTED
    assert _collect_offline(CASES_BY_ID["phase1-gate-not-passed"]).disposition == mod.NOT_COLLECTED
    assert (
        _collect_offline(CASES_BY_ID["unapproved-identifier-scope"]).disposition
        == mod.REJECTED_UNAPPROVED_SCOPE
    )

    scoped = _collect_offline(CASES_BY_ID["scoped-approval-emits-approved-only"])
    assert scoped.disposition == mod.ACCEPTED
    assert scoped.identifiers_emitted is True
    assert scoped.scoped_records == ({"category": "regular", "uid": 1000},)
    assert scoped.redacted_fields == ("directory", "password_hash", "username")
    scoped_json = json.dumps(scoped.scoped_records)
    for forbidden in ("example.alice", "/home/example.alice", "example-placeholder-hash"):
        assert forbidden not in scoped_json

    assert (
        _collect_offline(CASES_BY_ID["restricted-secret-column"]).disposition
        == mod.REJECTED_RESTRICTED_COLUMN
    )
    assert (
        _collect_offline(CASES_BY_ID["restricted-username-without-scope"]).disposition
        == mod.REJECTED_RESTRICTED_COLUMN
    )
    assert (
        _collect_offline(CASES_BY_ID["disallowed-wildcard-query"]).disposition
        == mod.REJECTED_QUERY_SHAPE
    )
    assert _collect_offline(CASES_BY_ID["deferred-shadow-table"]).disposition == mod.NOT_COLLECTED
    assert _collect_offline(CASES_BY_ID["empty-users-result"]).disposition == mod.ACCEPTED_EMPTY
    assert _collect_offline(CASES_BY_ID["unsupported-mobile-os"]).disposition == mod.UNSUPPORTED_FOR_OS
    assert _collect_offline(CASES_BY_ID["unverified-freebsd-os"]).disposition == mod.NOT_YET_VERIFIED

    fleet_ok = _collect_offline(CASES_BY_ID["fleet-rest-observer-allowed"])
    assert fleet_ok.disposition == mod.ACCEPTED
    assert fleet_ok.counts == {"system": 1, "service": 1, "regular": 1, "unknown": 0}
    assert (
        _collect_offline(CASES_BY_ID["fleet-rest-edition-gated"]).disposition
        == mod.REJECTED_EDITION_GATED
    )
    assert (
        _collect_offline(CASES_BY_ID["fleet-rest-prohibited-write"]).disposition
        == mod.PROHIBITED_WRITE
    )


def test_st01_observation_envelopes_and_three_collection_isolation() -> None:
    schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
    common_kwargs = {
        "source_id": "11111111-1111-4111-8111-111111111111",
        "device_id": "22222222-2222-4222-8222-222222222222",
        "observed_at": "2026-12-07T00:00:00Z",
        "ingested_at": "2026-12-07T00:00:01Z",
        "collector_version": "e09-wp11-user-account-discovery-1",
    }

    for idx, (cid, expected_quality) in enumerate(
        (
            ("osquery-linux-mixed-classified", "observed"),
            ("osquery-macos-mixed-and-unknown", "partial"),
            ("osquery-windows-users-classified", "partial"),
            ("windows-hive-valid-profiles", "observed"),
            ("empty-users-result", "observed"),
            ("fleet-rest-observer-allowed", "observed"),
        ),
        start=1,
    ):
        res = _collect_offline(CASES_BY_ID[cid])
        obs = mod.build_observation(
            res,
            observation_id=f"33333333-3333-4333-8333-{idx:012d}",
            **common_kwargs,
        )
        assert set(schema["required"]) <= set(obs)
        assert set(obs) <= set(schema["properties"])
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["normalized_value"]["collection"] == "user_data"
        assert obs["normalized_value"]["record_type"] == "local_account_summary"
        assert obs["normalized_value"]["identifiers_emitted"] is False
        assert obs["quality"]["state"] == expected_quality
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(obs[uuid_field])
        obs_json = json.dumps(obs)
        for sensitive_val in _sensitive_values_in_recorded(CASES_BY_ID[cid]["recorded"]):
            assert sensitive_val not in obs_json, (cid, sensitive_val)

    # All-unknown classification yields quality.state == "unknown".
    all_unknown = _collect_offline(
        {
            "id": "synthetic-all-unknown",
            "source": "osquery-table",
            "os": "linux",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_identifiers": False,
            "edition": "n/a",
            "request": {"kind": "sandbox-json", "query": "SELECT uid, shell FROM users;"},
            "recorded": [{"uid": 1005, "shell": ""}],
        }
    )
    assert all_unknown.disposition == mod.ACCEPTED_PARTIAL
    obs_unknown = mod.build_observation(
        all_unknown,
        observation_id="44444444-4444-4444-8444-444444444444",
        **common_kwargs,
    )
    assert obs_unknown["quality"]["state"] == "unknown"

    # Refused and scoped-identifier results cannot enter default observation envelope.
    for blocked_cid in (
        "default-opt-out-disabled",
        "windows-hive-malformed",
        "osquery-permission-denied-tcc",
        "scoped-approval-emits-approved-only",
    ):
        blocked_res = _collect_offline(CASES_BY_ID[blocked_cid])
        with pytest.raises(mod.UserDiscoveryError):
            mod.build_observation(
                blocked_res,
                observation_id="55555555-5555-4555-8555-555555555555",
                **common_kwargs,
            )


# ----------------------------------------------------------- edge cases against real module


def test_edge_cases_classification_row_limit_sql_and_fleet_boundaries() -> None:
    # Unverifiable accounts always remain unknown.
    assert mod.classify_account_record({}, "linux") == "unknown"
    assert mod.classify_account_record({"uid": -1, "shell": "/bin/bash"}, "linux") == "unknown"
    assert mod.classify_account_record({"uid": 65534, "shell": "/usr/sbin/nologin"}, "linux") == "system"
    assert mod.classify_account_record({"uid": 50, "shell": "/sbin/nologin"}, "linux") == "system"
    assert mod.classify_account_record({"uid": 200, "shell": "/bin/bash"}, "linux") == "unknown"
    assert mod.classify_account_record({"uid": 502, "is_hidden": True, "shell": "/bin/zsh"}, "macos") == "unknown"
    assert mod.classify_account_record({"sid": "S-1-5-19"}, "windows") == "service"
    assert mod.classify_account_record({"sid": "S-1-5-21-1-2-3-501"}, "windows") == "system"
    assert mod.classify_account_record({"sid": "invalid-sid"}, "windows") == "unknown"
    assert mod.classify_account_record({"uid": 1001, "shell": "/bin/bash"}, "freebsd") == "unknown"

    # Row limit capping at MAX_ROWS produces ACCEPTED_PARTIAL with row_limit detail.
    many_rows = [{"uid": 1000 + i, "shell": "/bin/bash"} for i in range(mod.MAX_ROWS + 3)]
    capped = _collect_offline(
        {
            "id": "synthetic-row-cap",
            "source": "osquery-table",
            "os": "linux",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_identifiers": False,
            "edition": "n/a",
            "request": {"kind": "sandbox-json", "query": "SELECT uid, shell FROM users;"},
            "recorded": many_rows,
        }
    )
    assert capped.disposition == mod.ACCEPTED_PARTIAL
    assert capped.total_accounts == mod.MAX_ROWS
    assert "row_limit" in (capped.detail or "")

    # SQL validation edge cases.
    for bad_sql, expected_disp in (
        ("", mod.REJECTED_QUERY_SHAPE),
        ("SELECT uid FROM users\x00;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT uid FROM users /* comment */", mod.REJECTED_QUERY_SHAPE),
        ("SELECT uid, uid FROM users;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT uid FROM users LIMIT 1001;", mod.REJECTED_QUERY_SHAPE),
        ("SELECT uid FROM processes;", mod.NOT_COLLECTED),
        ("SELECT nt_hash FROM users;", mod.REJECTED_RESTRICTED_COLUMN),
        ("SELECT directory FROM users;", mod.REJECTED_RESTRICTED_COLUMN),
    ):
        res = _collect_offline(
            {
                "id": "synthetic-sql-edge",
                "source": "osquery-table",
                "os": "linux",
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_identifiers": False,
                "edition": "n/a",
                "request": {"kind": "recorded-log", "query": bad_sql},
                "recorded": {"status": 0, "rows": []},
            }
        )
        assert res.disposition == expected_disp, (bad_sql, res)

    # Scoped approval failure paths.
    base_scoped = copy.deepcopy(CASES_BY_ID["scoped-approval-emits-approved-only"])
    for mutator, expected_disp in (
        (lambda c: c.pop("scoped_approval"), mod.REJECTED_UNAPPROVED_SCOPE),
        (lambda c: c["scoped_approval"].__setitem__("approved", False), mod.REJECTED_UNAPPROVED_SCOPE),
        (lambda c: c["scoped_approval"].__setitem__("consent_owner", "other"), mod.REJECTED_UNAPPROVED_SCOPE),
        (lambda c: c["scoped_approval"].__setitem__("approval_id", "   "), mod.REJECTED_UNAPPROVED_SCOPE),
        (lambda c: c["scoped_approval"].__setitem__("purpose", "short"), mod.REJECTED_UNAPPROVED_SCOPE),
        (lambda c: c["scoped_approval"].__setitem__("purpose", "line1\nline2"), mod.REJECTED_UNAPPROVED_SCOPE),
        (lambda c: c["scoped_approval"].__setitem__("allowed_fields", ["nt_hash"]), mod.REJECTED_RESTRICTED_COLUMN),
        (lambda c: c["scoped_approval"].__setitem__("allowed_fields", ["email"]), mod.REJECTED_UNAPPROVED_SCOPE),
    ):
        mutated = copy.deepcopy(base_scoped)
        mutator(mutated)
        assert _collect_offline(mutated).disposition == expected_disp

    # Fleet REST edge cases: HTTP error mapping and hosts[] list aggregation.
    for code, expected_disp in (
        (401, mod.REJECTED_AUTH),
        (402, mod.REJECTED_EDITION_GATED),
        (403, mod.REJECTED_PERMISSION),
        (429, mod.RETRYABLE_RUNTIME_ERROR),
        (502, mod.RETRYABLE_RUNTIME_ERROR),
        (503, mod.RETRYABLE_RUNTIME_ERROR),
        (500, mod.REJECTED_UNEXPECTED_RESULT),
    ):
        res = _collect_offline(
            {
                "id": f"synthetic-fleet-{code}",
                "source": "fleet-rest",
                "os": "linux",
                "opt_in": True,
                "phase1_gate_passed": True,
                "include_identifiers": False,
                "edition": "premium",
                "request": {"method": "GET", "path": "/api/v1/fleet/hosts/1"},
                "recorded": {"status_code": code, "error": f"HTTP {code}"},
            }
        )
        assert res.disposition == expected_disp, code

    hosts_list_res = _collect_offline(
        {
            "id": "synthetic-fleet-hosts-list",
            "source": "fleet-rest",
            "os": "linux",
            "opt_in": True,
            "phase1_gate_passed": True,
            "include_identifiers": False,
            "edition": "free",
            "request": {"method": "GET", "path": "/api/v1/fleet/hosts"},
            "recorded": {
                "status_code": 200,
                "body": {
                    "hosts": [
                        {"id": 1, "users": [{"uid": 0, "shell": "/bin/bash", "username": "example-root"}]},
                        {"id": 2, "users": [{"uid": 1000, "shell": "/bin/zsh", "username": "example-user"}]},
                    ]
                },
            },
        }
    )
    assert hosts_list_res.disposition == mod.ACCEPTED
    assert hosts_list_res.counts == {"system": 1, "service": 0, "regular": 1, "unknown": 0}
    assert hosts_list_res.redacted_fields == ("uid", "username")


def test_edge_cases_validate_fixture_fails_closed() -> None:
    raw = json.loads(FIXTURE_BYTES.decode("utf-8"))

    mutations: list[tuple[Any, str]] = [
        (lambda doc: doc.pop("license"), "missing required fields"),
        (lambda doc: doc.__setitem__("extra_key", True), "unknown fields"),
        (lambda doc: doc.__setitem__("synthetic", False), "synthetic"),
        (lambda doc: doc.__setitem__("schema_version", "2.0.0"), "schema_version"),
        (lambda doc: doc["pins"].__setitem__("fleet", "fleet-v0.0.0"), "fleet-v4.62.0"),
        (lambda doc: doc["license"].__setitem__("selected_route", "Apache-2.0"), "null"),
        (lambda doc: doc["license"].__setitem__("vendored_upstream_source", True), "false"),
        (lambda doc: doc["capabilities"].__setitem__("default_opt_in", True), "capabilities"),
        (lambda doc: doc["cases"][0].__setitem__("id", "NotKebab"), "kebab-case"),
        (lambda doc: doc["cases"][1].__setitem__("id", doc["cases"][0]["id"]), "duplicate case id"),
        (lambda doc: doc["cases"][0].__setitem__("source", "live-ssh"), "source"),
        (lambda doc: doc["cases"][0]["tags"].append("unsupported-tag"), "unsupported tag"),
        (lambda doc: doc["cases"][0]["expected"].__setitem__("total_accounts", 99), "sum(counts)"),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(raw)
        mutator(mutated)
        with pytest.raises(mod.UserDiscoveryError) as exc_info:
            mod.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)

    with tempfile.TemporaryDirectory() as tmpdir:
        bad_json = Path(tmpdir) / "bad.json"
        bad_json.write_text("{invalid", encoding="utf-8")
        with pytest.raises(mod.UserDiscoveryError):
            mod.load_fixture(bad_json)
        with pytest.raises(mod.UserDiscoveryError):
            mod.load_fixture(Path(tmpdir) / "nonexistent.json")
