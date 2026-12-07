"""Offline contract tests for UAD-E09-WP09-T01-ST01 (#678).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/service-discovery.json`` against
``collectors/osquery/service-discovery/e09_service_discovery.py`` and verifies
positive, negative/refusal, and edge-case invariants:

- Deliverable paths, globally unique basename, zero unwanted ``__init__.py``
  files, stdlib-only offline imports, zero real secrets, and deterministic
  SHA-256 fixture digest matching the contract doc
- Complete replay of all 24 planned ST01/T01 cases across permitted platforms
  (Linux ``systemd_units``, macOS ``launchd``, Windows ``services``) plus mock
  Fleet Observer REST and sequential state-transition snapshots
- Strict state partitioning: ``disabled``, ``not_installed``, and ``unknown``
  remain distinct; empty service tables yield ``accepted_empty`` without
  inferring ``not_installed``
- Duplicate labels preserve raw allowlisted lineage (``duplicate_count`` and
  ``raw_rows``) and separate identical deduplication (``partial``) from
  conflicting states (``unknown`` / ``conflicting``)
- Inaccessible rows (``inaccessible`` / ``unknown`` / ``accepted_partial``) vs
  table-level OS permission denials (``os_permission_limited``)
- Changing state sequences run passively via ``track_state_transitions`` with
  empty ``control_operations`` and ``remote_probes`` traces
- Restricted columns dropped from recorded rows vs rejected in SQL projections,
  deferred privileged ``launchd_overrides``, OS gating (``unsupported_for_os``
  and ``freebsd`` ``not-yet-verified``), service-control verbs, remote probes,
  Phase 1 gate refusals, and mock Fleet REST boundaries
- Observation envelope v1 conformance (``schemas/observations/v1.json``) and
  three-collections isolation (``user_data`` vs catalogs)
- Fail-closed fixture validation on schema, pin, license, tag, and trace
  mutations

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import copy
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "collectors" / "osquery").is_dir(), "collectors/osquery marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "service-discovery.json"
)
COLLECTOR_DIR = ROOT / "collectors" / "osquery" / "service-discovery"
MODULE_PATH = COLLECTOR_DIR / "e09_service_discovery.py"
PARENT_TEST_PATH = COLLECTOR_DIR / "test_e09_service_discovery.py"
NOTICE_PATH = COLLECTOR_DIR / "NOTICE.md"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "service-discovery.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP09-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP09-T01.md"
OBSERVATION_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_FIXTURE_SHA256 = "9f7a236afd24383f5c7acea0ea8e64ae30fbb4f6610f5bc08bfe9fc07de4d2f9"

EXPECTED_CASE_IDS = (
    "linux-systemd-enabled-manual-disabled",
    "linux-systemd-not-installed",
    "linux-systemd-unknown-state",
    "macos-launchd-sandbox-json",
    "macos-launchd-duplicate-labels",
    "windows-services-inaccessible-row",
    "empty-service-table",
    "os-permission-denied-table",
    "restricted-column-dropped",
    "restricted-column-rejected-query",
    "privileged-deferred-launchd-overrides",
    "unsupported-os-table",
    "unknown-os-not-yet-verified",
    "disallowed-query-shape-star",
    "disallowed-service-control-operation",
    "disallowed-remote-probe",
    "phase1-gate-not-passed",
    "mock-rest-fleet-host-ok",
    "mock-rest-fleet-teams-edition-gated",
    "mock-rest-fleet-write-prohibited",
    "mock-rest-fleet-unknown-endpoint",
    "changing-state-sequence-linux",
    "malformed-recorded-payload",
    "retryable-timeout-error",
)

FORBIDDEN_MODULE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess", "ssl", "ftplib", "smtplib"}
)
FORBIDDEN_TEST_IMPORTS = frozenset(
    {"urllib", "http", "requests", "httpx", "ssl", "ftplib", "smtplib"}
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


sd = _load_module("e09_service_discovery", MODULE_PATH)

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
RAW_FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
VALIDATED_FIXTURE: dict[str, Any] = sd.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = VALIDATED_FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}
OBSERVATION_SCHEMA: dict[str, Any] = json.loads(
    OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8")
)


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail fast if any code path attempts outbound socket I/O."""

    def _refuse(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network access is forbidden in offline contract tests")

    monkeypatch.setattr(socket.socket, "connect", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _imported_top_level_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    return imported


def _expect_validation_error(document: Any, expected_substr: str | None = None) -> str:
    with pytest.raises(sd.ServiceDiscoveryError) as exc_info:
        sd.validate_fixture(document)
    message = str(exc_info.value)
    assert message
    if expected_substr is not None:
        assert expected_substr in message, message
    return message


def _assert_result_matches_expected(case: dict[str, Any], result: Any) -> None:
    case_id = case["id"]
    expected = case["expected"]

    assert result.case_id == case_id
    assert result.disposition == expected["disposition"], case_id
    assert result.table == expected["table"], case_id
    assert list(result.columns) == expected["columns"], case_id
    assert list(result.dropped_columns) == expected["dropped_columns"], case_id

    # Read-only trace invariant: zero service-control or remote-probe actions executed.
    assert expected["control_operations"] == [], case_id
    assert result.trace.control_operations == (), case_id
    assert result.trace.remote_probes == (), case_id
    assert result.trace.phase1_gate_verified is (
        case.get("phase1_passive_gate", True) is True
    ), case_id

    actual_services = [
        {
            "canonical_name": svc.canonical_name,
            "declared_state": svc.declared_state,
            "category": svc.category,
            "accessibility": svc.accessibility,
            "quality_state": svc.quality_state,
            "duplicate_count": svc.duplicate_count,
        }
        for svc in result.services
    ]
    assert actual_services == expected["services"], case_id

    actual_transitions = [
        {
            "canonical_name": tr.canonical_name,
            "previous_state": tr.previous_state,
            "current_state": tr.current_state,
            "previous_observed_at": tr.previous_observed_at,
            "current_observed_at": tr.current_observed_at,
            "changed": tr.changed,
        }
        for tr in result.state_transitions
    ]
    assert actual_transitions == expected["state_transitions"], case_id

    if result.disposition in {sd.ACCEPTED, sd.ACCEPTED_PARTIAL}:
        assert len(result.services) >= 1, case_id
    else:
        assert result.services == (), case_id


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for required_path in (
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
        assert required_path.is_file(), f"missing required file: {required_path}"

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


def test_stdlib_only_offline_imports_no_secrets_and_no_runtime_io() -> None:
    module_imports = _imported_top_level_modules(MODULE_PATH)
    test_imports = _imported_top_level_modules(Path(__file__).resolve())
    assert not (module_imports & FORBIDDEN_MODULE_IMPORTS)
    assert not (test_imports & FORBIDDEN_TEST_IMPORTS)

    for text_path in (FIXTURE_PATH, Path(__file__).resolve()):
        content = text_path.read_text(encoding="utf-8")
        for pat in FORBIDDEN_SECRET_PATTERNS:
            assert not pat.search(content), f"secret-like pattern {pat.pattern} in {text_path}"

    # Verify replay never opens files, sockets, or subprocesses at runtime.
    with unittest.mock.patch("builtins.open", side_effect=AssertionError("unexpected open")):
        with unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket")
        ):
            with unittest.mock.patch.object(
                socket, "create_connection", side_effect=AssertionError("unexpected connect")
            ):
                with unittest.mock.patch.object(
                    subprocess, "run", side_effect=AssertionError("unexpected subprocess")
                ):
                    results = sd.replay(VALIDATED_FIXTURE)
    assert len(results) == len(CASES)


# ------------------------------------------------------------ metadata, doc sync, determinism


def test_fixture_metadata_pins_license_capabilities_digest_and_doc_sync() -> None:
    assert VALIDATED_FIXTURE["schema_version"] == sd.SCHEMA_VERSION == "1.0.0"
    assert VALIDATED_FIXTURE["synthetic"] is True
    assert VALIDATED_FIXTURE["pins"] == {
        "osquery": "5.14.1",
        "osquery_schema_url": "https://osquery.io/schema/",
        "fleet": "fleet-v4.62.0",
        "fleet_rest_doc": "docs/REST API/rest-api.md",
    }
    assert VALIDATED_FIXTURE["license"]["osquery_expression"] == "Apache-2.0 OR GPL-2.0-only"
    assert VALIDATED_FIXTURE["license"]["selected_route"] is None
    assert VALIDATED_FIXTURE["license"]["vendored_upstream_source"] is False
    assert sd.SELECTED_LICENSE_ROUTE is None

    caps = sd.capabilities()
    assert VALIDATED_FIXTURE["capabilities"] == caps
    assert caps["read_only"] is True
    assert caps["service_control_allowed"] is False
    assert caps["remote_probes_allowed"] is False
    assert caps["phase1_gate_required"] is True
    assert caps["statements"] == ["SELECT"]
    assert caps["max_rows"] == 1000
    assert caps["max_limit"] == 1000
    assert caps["declared_states"] == [
        "disabled",
        "enabled",
        "manual",
        "not_installed",
        "unknown",
    ]
    assert {t["table"] for t in caps["tables"]} == {"systemd_units", "launchd", "services"}
    for table in caps["tables"]:
        assert table["permission"] == "unprivileged"
        assert set(table["columns"]).isdisjoint(set(table["restricted"]))

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert sd.REQUIRED_TAGS <= seen_tags

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = sd.fixture_digest(FIXTURE_PATH)
    assert digest_1 == digest_2 == EXPECTED_FIXTURE_SHA256

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    notice_text = NOTICE_PATH.read_text(encoding="utf-8")

    assert "service-discovery.json" in prompt_text
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == sd.render_capability_table()
    assert _markdown_block(doc_text, "CASE TABLE") == sd.render_case_table(VALIDATED_FIXTURE)
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest_1}"
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text
    for token in ("Apache-2.0", "GPL-2.0-only", "5.14.1", "fleet-v4.62.0", "SELECTED_LICENSE_ROUTE = None"):
        assert token in notice_text

    # Replay is pure and deterministic across independent invocations.
    assert sd.replay(VALIDATED_FIXTURE) == sd.replay(VALIDATED_FIXTURE)


# ------------------------------------------------------------ parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_matches_expected(case_id: str) -> None:
    case = copy.deepcopy(CASES_BY_ID[case_id])
    result = sd.collect(case)
    _assert_result_matches_expected(case, result)


# ------------------------------------------------------------ ST01 invariants & edge cases


def test_st01_distinct_states_and_empty_table_across_platforms() -> None:
    assert len({sd.STATE_ENABLED, sd.STATE_MANUAL, sd.STATE_DISABLED, sd.STATE_NOT_INSTALLED, sd.STATE_UNKNOWN}) == 5

    linux_ok = sd.collect(copy.deepcopy(CASES_BY_ID["linux-systemd-enabled-manual-disabled"]))
    assert linux_ok.disposition == sd.ACCEPTED
    assert {s.canonical_name: (s.declared_state, s.category, s.accessibility) for s in linux_ok.services} == {
        "example-sshd.service": ("enabled", "systemd_service", "accessible"),
        "example-cleanup.timer": ("manual", "systemd_timer", "accessible"),
        "example-legacy.service": ("disabled", "systemd_service", "accessible"),
    }

    linux_absent = sd.collect(copy.deepcopy(CASES_BY_ID["linux-systemd-not-installed"]))
    assert linux_absent.services[0].declared_state == "not_installed"
    assert linux_absent.services[0].accessibility == "absent"
    assert linux_absent.services[0].quality_state == "observed"

    linux_unknown = sd.collect(copy.deepcopy(CASES_BY_ID["linux-systemd-unknown-state"]))
    assert linux_unknown.services[0].declared_state == "unknown"
    assert linux_unknown.services[0].accessibility == "accessible"
    assert linux_unknown.services[0].quality_state == "unknown"

    macos_ok = sd.collect(copy.deepcopy(CASES_BY_ID["macos-launchd-sandbox-json"]))
    assert macos_ok.disposition == sd.ACCEPTED
    assert {s.canonical_name: (s.declared_state, s.category) for s in macos_ok.services} == {
        "com.example.daemon": ("enabled", "launchd_standard"),
        "com.example.disabled-agent": ("disabled", "launchd_background"),
        "com.example.ondemand": ("manual", None),
    }

    rest_ok = sd.collect(copy.deepcopy(CASES_BY_ID["mock-rest-fleet-host-ok"]))
    assert rest_ok.disposition == sd.ACCEPTED
    assert {s.canonical_name: (s.declared_state, s.accessibility) for s in rest_ok.services} == {
        "example-web.service": ("enabled", "accessible"),
        "example-backup.timer": ("disabled", "accessible"),
        "example-missing.service": ("not_installed", "absent"),
    }

    # Empty table returns accepted_empty without inferring not_installed.
    empty_osq = sd.collect(copy.deepcopy(CASES_BY_ID["empty-service-table"]))
    assert empty_osq.disposition == sd.ACCEPTED_EMPTY
    assert empty_osq.services == ()

    empty_rest = sd.collect(
        {
            "id": "mock-rest-empty",
            "kind": "mock-rest",
            "os": "linux",
            "phase1_passive_gate": True,
            "request": {"method": "GET", "endpoint": "/api/v1/fleet/hosts/101", "edition": "free"},
            "recorded": {"http_status": 200, "body": {"host_id": 101, "services": []}},
        }
    )
    assert empty_rest.disposition == sd.ACCEPTED_EMPTY
    assert empty_rest.services == ()


def test_st01_duplicate_labels_and_inaccessible_rows_preserve_lineage() -> None:
    dup_res = sd.collect(copy.deepcopy(CASES_BY_ID["macos-launchd-duplicate-labels"]))
    assert dup_res.disposition == sd.ACCEPTED_PARTIAL
    by_name = {s.canonical_name: s for s in dup_res.services}

    conflict = by_name["com.example.sync-agent"]
    assert conflict.declared_state == "unknown"
    assert conflict.accessibility == "accessible"
    assert conflict.quality_state == "conflicting"
    assert conflict.duplicate_count == 2
    assert len(conflict.raw_rows) == 2
    assert "duplicate_label_conflict:com.example.sync-agent" in conflict.quality_reasons

    dedup = by_name["com.example.helper"]
    assert dedup.declared_state == "enabled"
    assert dedup.accessibility == "accessible"
    assert dedup.quality_state == "partial"
    assert dedup.duplicate_count == 2
    assert len(dedup.raw_rows) == 2
    assert "duplicate_label_deduplicated:com.example.helper" in dedup.quality_reasons

    # Windows inaccessible row keeps sibling accessible rows and isolates unknown/inaccessible row.
    win_res = sd.collect(copy.deepcopy(CASES_BY_ID["windows-services-inaccessible-row"]))
    assert win_res.disposition == sd.ACCEPTED_PARTIAL
    win_by_name = {s.canonical_name: s for s in win_res.services}
    assert win_by_name["example-svc-auto"].declared_state == "enabled"
    assert win_by_name["example-svc-disabled"].declared_state == "disabled"
    protected = win_by_name["example-protected-svc"]
    assert protected.declared_state == "unknown"
    assert protected.accessibility == "inaccessible"
    assert protected.quality_state == "unknown"
    assert "inaccessible_row:example-protected-svc" in protected.quality_reasons

    # Table-level OS denial returns os_permission_limited with zero rows.
    denied_res = sd.collect(copy.deepcopy(CASES_BY_ID["os-permission-denied-table"]))
    assert denied_res.disposition == sd.OS_PERMISSION_LIMITED
    assert denied_res.services == ()

    # Duplicate inaccessible rows collapse to unknown quality_state without guessing enabled/disabled.
    dup_inaccessible = sd.collect(
        {
            "id": "dup-inaccessible-linux",
            "kind": "recorded-osquery",
            "os": "linux",
            "query": "SELECT id, load_state, active_state, unit_file_state FROM systemd_units;",
            "recorded": {
                "status": 0,
                "rows": [
                    {"id": "example-locked.service", "load_state": "error", "_inaccessible": True},
                    {"id": "example-locked.service", "load_state": "error", "_inaccessible": True},
                ],
            },
        }
    )
    assert dup_inaccessible.disposition == sd.ACCEPTED_PARTIAL
    assert dup_inaccessible.services[0].declared_state == "unknown"
    assert dup_inaccessible.services[0].accessibility == "inaccessible"
    assert dup_inaccessible.services[0].quality_state == "unknown"
    assert dup_inaccessible.services[0].duplicate_count == 2


def test_st01_changing_state_sequence_and_edge_cases() -> None:
    seq_res = sd.collect(copy.deepcopy(CASES_BY_ID["changing-state-sequence-linux"]))
    assert seq_res.disposition == sd.ACCEPTED_PARTIAL
    assert seq_res.trace.control_operations == ()
    assert seq_res.trace.remote_probes == ()
    assert [
        (tr.canonical_name, tr.previous_state, tr.current_state, tr.changed)
        for tr in seq_res.state_transitions
    ] == [
        ("example-worker.service", "enabled", "disabled", True),
        ("example-agent.service", "manual", "enabled", True),
        ("example-worker.service", "disabled", "not_installed", True),
        ("example-agent.service", "enabled", "unknown", True),
    ]

    # Stable sequence with no state change yields accepted and empty transitions.
    stable_seq = sd.collect(
        {
            "id": "stable-state-sequence",
            "kind": "state-sequence",
            "os": "linux",
            "query": "SELECT id, load_state, unit_file_state FROM systemd_units;",
            "snapshots": [
                {
                    "observed_at": "2026-12-06T10:00:00Z",
                    "recorded": {
                        "status": 0,
                        "rows": [{"id": "example-sshd.service", "load_state": "loaded", "unit_file_state": "enabled"}],
                    },
                },
                {
                    "observed_at": "2026-12-06T11:00:00Z",
                    "recorded": {
                        "status": 0,
                        "rows": [{"id": "example-sshd.service", "load_state": "loaded", "unit_file_state": "enabled"}],
                    },
                },
            ],
        }
    )
    assert stable_seq.disposition == sd.ACCEPTED
    assert stable_seq.state_transitions == ()
    assert stable_seq.trace.control_operations == ()

    # Fewer than 2 snapshots fails closed as rejected_unexpected_result.
    too_short = sd.collect(
        {
            "id": "short-state-sequence",
            "kind": "state-sequence",
            "os": "linux",
            "query": "SELECT id, load_state, unit_file_state FROM systemd_units;",
            "snapshots": [
                {
                    "observed_at": "2026-12-06T10:00:00Z",
                    "recorded": {"status": 0, "rows": []},
                }
            ],
        }
    )
    assert too_short.disposition == sd.REJECTED_UNEXPECTED_RESULT

    # Mid-sequence error aborts cleanly without emitting transitions.
    errored_seq = sd.collect(
        {
            "id": "errored-state-sequence",
            "kind": "state-sequence",
            "os": "linux",
            "query": "SELECT id, load_state, unit_file_state FROM systemd_units;",
            "snapshots": [
                {
                    "observed_at": "2026-12-06T10:00:00Z",
                    "recorded": {
                        "status": 0,
                        "rows": [{"id": "example-sshd.service", "load_state": "loaded", "unit_file_state": "enabled"}],
                    },
                },
                {
                    "observed_at": "2026-12-06T11:00:00Z",
                    "recorded": {"status": 1, "message": "permission denied"},
                },
            ],
        }
    )
    assert errored_seq.disposition == sd.OS_PERMISSION_LIMITED
    assert errored_seq.state_transitions == ()


def test_st01_refusal_gates_query_boundaries_and_rest_edges() -> None:
    # Restricted column projection vs dropped restricted fields in recorded rows.
    dropped = sd.collect(copy.deepcopy(CASES_BY_ID["restricted-column-dropped"]))
    assert dropped.disposition == sd.ACCEPTED_PARTIAL
    assert dropped.dropped_columns == ("program_arguments", "username")
    serialized_rows = json.dumps(dropped.services[0].raw_rows)
    assert "synthetic-token-value" not in serialized_rows
    assert "example_user" not in serialized_rows

    assert sd.collect(copy.deepcopy(CASES_BY_ID["restricted-column-rejected-query"])).disposition == sd.REJECTED_RESTRICTED_COLUMN
    assert sd.collect(copy.deepcopy(CASES_BY_ID["privileged-deferred-launchd-overrides"])).disposition == sd.NOT_COLLECTED
    assert sd.collect(copy.deepcopy(CASES_BY_ID["unsupported-os-table"])).disposition == sd.UNSUPPORTED_FOR_OS
    assert sd.collect(copy.deepcopy(CASES_BY_ID["unknown-os-not-yet-verified"])).disposition == sd.NOT_YET_VERIFIED
    assert sd.collect(copy.deepcopy(CASES_BY_ID["disallowed-query-shape-star"])).disposition == sd.REJECTED_QUERY_SHAPE
    assert sd.collect(copy.deepcopy(CASES_BY_ID["disallowed-service-control-operation"])).disposition == sd.PROHIBITED_SERVICE_CONTROL
    assert sd.collect(copy.deepcopy(CASES_BY_ID["disallowed-remote-probe"])).disposition == sd.PROHIBITED_REMOTE_PROBE
    assert sd.collect(copy.deepcopy(CASES_BY_ID["phase1-gate-not-passed"])).disposition == sd.REJECTED_PHASE_GATE
    assert sd.collect(copy.deepcopy(CASES_BY_ID["mock-rest-fleet-teams-edition-gated"])).disposition == sd.REJECTED_EDITION_GATED
    assert sd.collect(copy.deepcopy(CASES_BY_ID["mock-rest-fleet-write-prohibited"])).disposition == sd.PROHIBITED_WRITE
    assert sd.collect(copy.deepcopy(CASES_BY_ID["mock-rest-fleet-unknown-endpoint"])).disposition == sd.UNKNOWN_TARGET
    assert sd.collect(copy.deepcopy(CASES_BY_ID["malformed-recorded-payload"])).disposition == sd.REJECTED_UNEXPECTED_RESULT
    assert sd.collect(copy.deepcopy(CASES_BY_ID["retryable-timeout-error"])).disposition == sd.RETRYABLE_RUNTIME_ERROR

    # Exhaustive query policy checks across platforms and forbidden shapes.
    bad_queries = {
        "": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units\x00;": sd.REJECTED_QUERY_SHAPE,
        "SELECT * FROM systemd_units;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units WHERE id='example';": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units UNION SELECT label FROM launchd;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units; SELECT label FROM launchd;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units -- comment": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units /* comment */": sd.REJECTED_QUERY_SHAPE,
        "SELECT id, id FROM systemd_units;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units LIMIT 0;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM systemd_units LIMIT 1001;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id FROM processes;": sd.REJECTED_QUERY_SHAPE,
        "SELECT id, fragment_path FROM systemd_units;": sd.REJECTED_RESTRICTED_COLUMN,
        "SELECT label, program FROM launchd;": sd.REJECTED_RESTRICTED_COLUMN,
        "SELECT name, pid FROM services;": sd.REJECTED_RESTRICTED_COLUMN,
        "SELECT label, key FROM launchd_overrides;": sd.NOT_COLLECTED,
        "systemctl start example.service": sd.PROHIBITED_SERVICE_CONTROL,
        "launchctl kickstart system/com.example": sd.PROHIBITED_SERVICE_CONTROL,
        "sc.exe stop example-svc": sd.PROHIBITED_SERVICE_CONTROL,
    }
    for sql, expected_disp in bad_queries.items():
        os_name = "macos" if "launchd" in sql else ("windows" if "services" in sql or "sc.exe" in sql else "linux")
        assert sd.evaluate_query(sql, os_name).disposition == expected_disp, sql

    # Cross-platform OS gating and unknown OS isolation.
    assert sd.evaluate_query("SELECT id FROM systemd_units;", "windows").disposition == sd.UNSUPPORTED_FOR_OS
    assert sd.evaluate_query("SELECT label FROM launchd;", "linux").disposition == sd.UNSUPPORTED_FOR_OS
    assert sd.evaluate_query("SELECT name FROM services;", "macos").disposition == sd.UNSUPPORTED_FOR_OS
    assert sd.evaluate_query("SELECT name FROM services;", "openbsd").disposition == sd.NOT_YET_VERIFIED

    # All service-control verbs in case["operation"] fail closed with zero control_operations.
    for verb in (
        "start", "stop", "restart", "reload", "enable", "disable",
        "mask", "unmask", "bootstrap", "bootout", "kickstart", "kill", "activate", "control",
    ):
        res = sd.collect(
            {
                "id": f"control-{verb}",
                "kind": "recorded-osquery",
                "os": "linux",
                "operation": verb,
                "query": "SELECT id FROM systemd_units;",
                "recorded": {"status": 0, "rows": []},
            }
        )
        assert res.disposition == sd.PROHIBITED_SERVICE_CONTROL
        assert res.trace.control_operations == ()
        assert verb in res.trace.blocked_operations

    # Mock REST non-GET methods, off-prefix targets, HTTP status mapping, and field dropping.
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        res = sd.collect(
            {
                "id": f"rest-{method.lower()}",
                "kind": "mock-rest",
                "os": "linux",
                "request": {"method": method, "endpoint": "/api/v1/fleet/hosts/101", "edition": "premium"},
                "recorded": {"http_status": 200},
            }
        )
        assert res.disposition == sd.PROHIBITED_WRITE

    off_prefix = sd.collect(
        {
            "id": "rest-off-prefix",
            "kind": "mock-rest",
            "os": "linux",
            "request": {"method": "GET", "endpoint": "https://example.invalid/api/v1/fleet/hosts/101", "edition": "free"},
            "recorded": {"http_status": 200},
        }
    )
    assert off_prefix.disposition == sd.PROHIBITED_REMOTE_PROBE

    rest_dropped = sd.collect(
        {
            "id": "rest-dropped-restricted",
            "kind": "mock-rest",
            "os": "linux",
            "request": {"method": "GET", "endpoint": "/api/v1/fleet/queries/42", "edition": "free"},
            "recorded": {
                "http_status": 200,
                "body": {
                    "services": [
                        {
                            "canonical_name": "example-app.service",
                            "declared_state": "enabled",
                            "category": "systemd_service",
                            "hardware_serial": "synthetic-serial-placeholder",
                            "program_arguments": ["--secret=synthetic-placeholder"],
                        }
                    ]
                },
            },
        }
    )
    assert rest_dropped.disposition == sd.ACCEPTED_PARTIAL
    assert rest_dropped.dropped_columns == ("hardware_serial", "program_arguments")
    assert "synthetic-serial-placeholder" not in json.dumps(rest_dropped.services[0].raw_rows)

    for status, disp in (
        (200, sd.ACCEPTED),
        (400, sd.REJECTED_QUERY_SHAPE),
        (401, sd.REJECTED_AUTH),
        (402, sd.REJECTED_EDITION_GATED),
        (403, sd.REJECTED_PERMISSION),
        (404, sd.UNKNOWN_TARGET),
        (429, sd.RETRYABLE_RUNTIME_ERROR),
        (500, sd.RETRYABLE_RUNTIME_ERROR),
        (503, sd.RETRYABLE_RUNTIME_ERROR),
        (418, sd.REJECTED_UNEXPECTED_RESULT),
    ):
        assert sd.classify_http_status(status) == disp


def test_st01_observation_envelope_v1_and_row_limits() -> None:
    by_id = {res.case_id: res for res in sd.replay(VALIDATED_FIXTURE)}
    dropped = by_id["restricted-column-dropped"]

    obs = sd.build_observation(
        dropped,
        0,
        source_id="11111111-1111-4111-8111-111111111111",
        device_id="22222222-2222-4222-8222-222222222222",
        observation_id="33333333-3333-4333-8333-333333333333",
        observed_at="2026-12-06T12:00:00Z",
        ingested_at="2026-12-06T12:00:01Z",
        collector_version="e09-service-discovery-1.0.0",
        os_name="macos",
    )
    assert set(OBSERVATION_SCHEMA["required"]) <= set(obs)
    assert set(obs) <= set(OBSERVATION_SCHEMA["properties"])
    for uuid_key in ("source_id", "device_id", "observation_id"):
        assert UUID_RE.fullmatch(obs[uuid_key]), uuid_key
    assert obs["schema_version"] == "1.0.0"
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["source_record_id"].startswith("osquery-service:launchd:")
    assert obs["quality"]["state"] == "partial"
    assert set(obs["quality"]["reasons"]) >= {
        "dropped_column:program_arguments",
        "dropped_column:username",
    }

    serialized = json.dumps(obs)
    assert "synthetic-token-value" not in serialized
    assert "example_user" not in serialized
    raw_serialized = json.dumps(obs["raw_value"])
    norm_serialized = json.dumps(obs["normalized_value"])
    for restricted_col in ("program_arguments", "username"):
        assert restricted_col not in raw_serialized
        assert restricted_col not in norm_serialized

    # Non-collected cases, out-of-range index, and bad UUIDs fail closed.
    for empty_or_denied in ("empty-service-table", "os-permission-denied-table"):
        with pytest.raises(sd.ServiceDiscoveryError):
            sd.build_observation(
                by_id[empty_or_denied],
                0,
                source_id="11111111-1111-4111-8111-111111111111",
                device_id="22222222-2222-4222-8222-222222222222",
                observation_id="33333333-3333-4333-8333-333333333333",
                observed_at="2026-12-06T12:00:00Z",
                ingested_at="2026-12-06T12:00:01Z",
                collector_version="e09-service-discovery-1.0.0",
            )

    with pytest.raises(sd.ServiceDiscoveryError):
        sd.build_observation(
            dropped,
            99,
            source_id="11111111-1111-4111-8111-111111111111",
            device_id="22222222-2222-4222-8222-222222222222",
            observation_id="33333333-3333-4333-8333-333333333333",
            observed_at="2026-12-06T12:00:00Z",
            ingested_at="2026-12-06T12:00:01Z",
            collector_version="e09-service-discovery-1.0.0",
        )

    with pytest.raises(sd.ServiceDiscoveryError):
        sd.build_observation(
            dropped,
            0,
            source_id="not-a-uuid",
            device_id="22222222-2222-4222-8222-222222222222",
            observation_id="33333333-3333-4333-8333-333333333333",
            observed_at="2026-12-06T12:00:00Z",
            ingested_at="2026-12-06T12:00:01Z",
            collector_version="e09-service-discovery-1.0.0",
        )

    # Row-limit truncation ceiling (MAX_ROWS = 1000) reports accepted_partial.
    many_rows = [
        {"id": f"example-svc-{idx}.service", "load_state": "loaded", "unit_file_state": "enabled"}
        for idx in range(sd.MAX_ROWS + 5)
    ]
    truncated = sd.collect(
        {
            "id": "max-rows-truncation",
            "kind": "recorded-osquery",
            "os": "linux",
            "query": "SELECT id, load_state, unit_file_state FROM systemd_units;",
            "recorded": {"status": 0, "rows": many_rows},
        }
    )
    assert truncated.disposition == sd.ACCEPTED_PARTIAL
    assert len(truncated.services) == sd.MAX_ROWS
    assert truncated.detail is not None and "row_limit" in truncated.detail


def test_st01_fixture_validation_fails_closed() -> None:
    _expect_validation_error(["not", "an", "object"], "expected an object")

    missing_top = copy.deepcopy(RAW_FIXTURE)
    del missing_top["capabilities"]
    _expect_validation_error(missing_top, "missing required fields")

    extra_top = copy.deepcopy(RAW_FIXTURE)
    extra_top["unexpected"] = True
    _expect_validation_error(extra_top, "unknown fields")

    bad_version = copy.deepcopy(RAW_FIXTURE)
    bad_version["schema_version"] = "2.0.0"
    _expect_validation_error(bad_version, "schema_version")

    not_synthetic = copy.deepcopy(RAW_FIXTURE)
    not_synthetic["synthetic"] = False
    _expect_validation_error(not_synthetic, "synthetic")

    bad_pin = copy.deepcopy(RAW_FIXTURE)
    bad_pin["pins"]["osquery"] = "5.14.0"
    _expect_validation_error(bad_pin, "pins.osquery")

    bad_license = copy.deepcopy(RAW_FIXTURE)
    bad_license["license"]["selected_route"] = "Apache-2.0"
    _expect_validation_error(bad_license, "selected_route")

    vendored = copy.deepcopy(RAW_FIXTURE)
    vendored["license"]["vendored_upstream_source"] = True
    _expect_validation_error(vendored, "vendored_upstream_source")

    bad_caps = copy.deepcopy(RAW_FIXTURE)
    bad_caps["capabilities"]["service_control_allowed"] = True
    _expect_validation_error(bad_caps, "service_control_allowed")

    empty_cases = copy.deepcopy(RAW_FIXTURE)
    empty_cases["cases"] = []
    _expect_validation_error(empty_cases, "non-empty list")

    bad_case_id = copy.deepcopy(RAW_FIXTURE)
    bad_case_id["cases"][0]["id"] = "Bad_Case_Id"
    _expect_validation_error(bad_case_id, "kebab-case")

    dup_case_id = copy.deepcopy(RAW_FIXTURE)
    dup_case_id["cases"][1]["id"] = dup_case_id["cases"][0]["id"]
    _expect_validation_error(dup_case_id, "duplicate case id")

    bad_kind = copy.deepcopy(RAW_FIXTURE)
    bad_kind["cases"][0]["kind"] = "live-exec"
    _expect_validation_error(bad_kind, "kind")

    bad_tag = copy.deepcopy(RAW_FIXTURE)
    bad_tag["cases"][0]["tags"] = ["allowed", "unknown-tag"]
    _expect_validation_error(bad_tag, "unsupported tag")

    bad_disp = copy.deepcopy(RAW_FIXTURE)
    bad_disp["cases"][0]["expected"]["disposition"] = "nonexistent"
    _expect_validation_error(bad_disp, "unsupported disposition")

    bad_svc_state = copy.deepcopy(RAW_FIXTURE)
    bad_svc_state["cases"][0]["expected"]["services"][0]["declared_state"] = "active"
    _expect_validation_error(bad_svc_state, "declared_state")

    bad_ctrl = copy.deepcopy(RAW_FIXTURE)
    bad_ctrl["cases"][0]["expected"]["control_operations"] = ["restart"]
    _expect_validation_error(bad_ctrl, "control_operations")

    missing_required_tag = copy.deepcopy(RAW_FIXTURE)
    for case in missing_required_tag["cases"]:
        case["tags"] = [t for t in case["tags"] if t != "remote-probe"]
    _expect_validation_error(missing_required_tag, "missing required replay categories")

    with pytest.raises(sd.ServiceDiscoveryError):
        sd.load_fixture(FIXTURE_PATH.parent / "missing-service-discovery.json")
