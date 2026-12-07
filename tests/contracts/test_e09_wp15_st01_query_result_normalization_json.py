"""Offline contract tests for UAD-E09-WP15-T01-ST01 (#684).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/query-result-normalization.json`` against
the real normalization collector at
``collectors/fleet/query-result-normalization/e09_wp15_query_result_normalization.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest matching the contract documentation.
- Replays all 22 planned fixture cases (positive, partial-batch, stale /
  out-of-order, missing-time, duplicate-field, 64-bit precision, quarantine,
  and fail-closed gate/refusal cases) under mocked offline I/O, socket, and
  subprocess guards.
- Verifies ST01 invariants and edge cases against the real module:
  * Platform, version, and unit semantics retained; allowlisted ``raw_value``
    projected while restricted fields are stripped (names only in
    ``dropped_fields``, never leaked).
  * 64-bit signed (``int64``) and unsigned (``uint64``) integers preserved
    without float precision loss across JSON round-trip; float precision loss
    and out-of-range values route to quarantine.
  * Stale and out-of-order arrivals ordered chronologically without inventing
    missing ``observed_at`` timestamps; stale-beyond-window and invalid clock
    coherence or invalid timestamps route to quarantine.
  * Duplicate keys in ``raw_json`` and ``column_pairs`` deduplicate when
    identical and quarantine with ``duplicate_field_conflict`` when conflicting.
  * Invalid JSON/NaN/Infinity, invalid column types, invalid units,
    empty allowlist projections, oversized inline raw payloads, and unresolved
    device bindings route to quarantine with explicit reasons.
  * Strict three-collection separation: emitted envelopes conform to v2
    ``envelope.schema.json`` inside ``user_data`` with ``catalog_id is None``,
    ``match_confidence is None``, and zero catalog writes.
  * Fail-closed Phase 1 gate, tenant/consent gates, OS/version/edition/scope
    gates, prohibited writes, disallowed SQL shapes, and fixture tampering.

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
import builtins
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
assert (ROOT / "collectors" / "fleet").is_dir(), "collectors/fleet marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "query-result-normalization.json"
)
COLLECTOR_DIR = ROOT / "collectors" / "fleet" / "query-result-normalization"
MODULE_PATH = COLLECTOR_DIR / "e09_wp15_query_result_normalization.py"
POLICY_PATH = COLLECTOR_DIR / "e09_wp15_query_result_normalization_policy.py"
PARENT_TEST_PATH = COLLECTOR_DIR / "test_e09_wp15_query_result_normalization.py"
NOTICE_PATH = COLLECTOR_DIR / "NOTICE.md"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "query-result-normalization.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP15-T01-ST01.md"
ENVELOPE_SCHEMA_PATH = ROOT / "schemas" / "observations" / "observation-envelope" / "envelope.schema.json"
ENVELOPE_VALIDATOR_PATH = ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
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


policy = _load_module("e09_wp15_query_result_normalization_policy", POLICY_PATH)
norm = _load_module("e09_wp15_query_result_normalization", MODULE_PATH)
envelope_contract = _load_module("uad_e02_wp10_observation_envelope", ENVELOPE_VALIDATOR_PATH)

EXPECTED_CASE_IDS = (
    "osquery-system-info-platform-version-unit-accepted",
    "osquery-os-version-platform-retained",
    "fleet-host-summary-allowlisted-raw-drops-restricted",
    "int64-precision-preserved-above-float64-safe-limit",
    "int64-float-precision-loss-quarantined",
    "stale-and-out-of-order-replay-ordered-by-observed-at",
    "stale-beyond-max-window-quarantined",
    "missing-time-never-invented",
    "invalid-timestamp-routed-to-quarantine",
    "duplicate-fields-identical-deduplicated",
    "duplicate-fields-conflicting-quarantined",
    "invalid-json-syntax-quarantined",
    "invalid-type-boolean-for-integer-quarantined",
    "invalid-unit-mismatch-quarantined",
    "unresolved-device-binding-quarantined",
    "partial-batch-mixed-valid-and-quarantined",
    "phase1-gate-not-passed-rejected",
    "os-gate-deb-packages-on-macos-unsupported",
    "edition-gate-free-team-query-rejected",
    "version-gate-unverified-fleet-version",
    "prohibited-write-live-query-run-rejected",
    "restricted-serial-column-sql-rejected",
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
FIXTURE: dict[str, Any] = norm.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}


def _normalize_offline(case: dict[str, Any]) -> Any:
    """Replay one fixture case with file opens, sockets, and subprocesses blocked."""
    with (
        unittest.mock.patch.object(builtins, "open", side_effect=AssertionError("unexpected open")),
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("unexpected network connection")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess execution")
        ),
        unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("unexpected subprocess Popen")
        ),
    ):
        return norm.normalize(case)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _synthetic_case(
    *,
    case_id: str = "synthetic-edge-case",
    kind: str = "recorded-osquery",
    table: str = "memory_info",
    contract_version: str = "1.0.0",
    host_os: str = "linux",
    rows: list[Any] | None = None,
    raw_json: str | None = None,
    column_pairs: list[Any] | None = None,
    recorded_overrides: dict[str, Any] | None = None,
    config_overrides: dict[str, Any] | None = None,
    binding_overrides: dict[str, Any] | None = None,
    request_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    config: dict[str, Any] = {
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

    binding: dict[str, Any] = {
        "device_id": "11111111-1111-4111-8111-111111111111",
        "verified": True,
    }
    if binding_overrides:
        binding.update(binding_overrides)

    request: dict[str, Any] = {"table": table, "contract_version": contract_version}
    if request_overrides:
        request.update(request_overrides)

    recorded: dict[str, Any] = {"status": 0}
    if raw_json is not None:
        recorded["raw_json"] = raw_json
    elif column_pairs is not None:
        recorded["column_pairs"] = column_pairs
    else:
        recorded["rows"] = rows if rows is not None else []
    if recorded_overrides:
        recorded.update(recorded_overrides)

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


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        POLICY_PATH,
        PARENT_TEST_PATH,
        NOTICE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        ENVELOPE_SCHEMA_PATH,
        ENVELOPE_VALIDATOR_PATH,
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
        ROOT / "collectors" / "fleet",
        COLLECTOR_DIR,
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets_in_deliverables() -> None:
    for py_path in (MODULE_PATH, POLICY_PATH):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in FORBIDDEN_NETWORK_IMPORTS, (
                        f"forbidden import {alias.name} in {py_path}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module not in FORBIDDEN_NETWORK_IMPORTS, (
                    f"forbidden import {node.module} in {py_path}"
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
    assert FIXTURE["license"] == {
        "expression": policy.UPSTREAM_LICENSE_EXPRESSION,
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    assert policy.SELECTED_LICENSE_ROUTE is None
    assert policy.VENDORS_UPSTREAM_SOURCE is False

    caps = FIXTURE["capabilities"]
    assert caps == policy.capabilities()
    assert caps["phase"] == "phase_2_passive_inventory"
    assert caps["requires_phase1_gate"] is True
    assert caps["read_only"] is True
    assert caps["collection_target"] == "user_data"
    assert caps["catalog_writes_allowed"] is False
    assert caps["envelope_schema_version"] == "2.0.0"
    assert caps["max_inline_raw_bytes"] == 65536
    assert caps["int64_bounds"] == [-(2**63), 2**63 - 1]
    assert caps["uint64_bounds"] == [0, 2**64 - 1]

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert policy.REQUIRED_TAGS <= seen_tags

    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert len(digest) == 64

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "query-result-normalization.json" in prompt_text
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest}"
    assert _markdown_block(doc_text, "CONTRACT TABLE") == policy.render_contract_table()
    assert _markdown_block(doc_text, "CASE TABLE") == norm.render_case_table(FIXTURE)
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    # Replay determinism across independent runs with I/O, sockets, and subprocesses blocked.
    with (
        unittest.mock.patch.object(builtins, "open", side_effect=AssertionError("unexpected open")),
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("unexpected socket")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("unexpected connect")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess")
        ),
        unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("unexpected subprocess Popen")
        ),
    ):
        run_1 = norm.replay(FIXTURE)
        run_2 = norm.replay(FIXTURE)
    assert run_1 == run_2
    assert len(run_1) == len(EXPECTED_CASE_IDS)

    report = norm.replay_report(FIXTURE_PATH)
    assert report.fixture_sha256 == digest
    assert report.case_count == len(EXPECTED_CASE_IDS)
    assert report.passed_count == len(EXPECTED_CASE_IDS)
    assert report.failed_count == 0
    assert report.all_passed is True
    assert all(outcome["passed"] is True and outcome["unexpected_outputs"] == [] for outcome in report.case_outcomes)


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    result = _normalize_offline(case)
    assert result.case_id == case_id
    assert result.kind == case["kind"]
    assert result.disposition == expected["disposition"], (case_id, result.detail)
    assert len(result.envelopes) == expected["envelope_count"], case_id
    assert len(result.quarantine_records) == expected["quarantine_count"], case_id
    assert [q["reason"] for q in result.quarantine_records] == expected["quarantine_reasons"], case_id
    assert list(result.dropped_fields) == expected["dropped_fields"], case_id
    assert list(result.duplicate_fields) == expected["duplicate_fields"], case_id
    assert list(result.history_order) == expected["history_order"], case_id
    assert list(result.unordered_records) == expected["unordered_records"], case_id

    # Strict three-collection separation: zero catalog writes ever.
    assert result.creates_catalog_writes is False
    assert result.hardware_catalog_writes == ()
    assert result.software_catalog_writes == ()

    # Every emitted envelope conforms to v2 observation envelope contract inside user_data.
    for env in result.envelopes:
        assert envelope_contract.validate(env) == [], (case_id, env["source_record_id"])
        assert env["schema_version"] == "2.0.0"
        assert env["tenant_id"] == case["config"]["tenant_id"]
        assert env["source_id"] == case["config"]["source_id"]
        assert env["device_id"] == case["device_binding"]["device_id"]
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert env["consent"] == {
            "purpose": "passive_discovery",
            "consent_event_id": case["config"]["consent_event_id"],
        }
        assert env["idempotency_key"] == envelope_contract.idempotency_key(
            env["tenant_id"], env["source_id"], env["source_record_id"]
        )
        assert env["normalized_value"]["collection_target"] == "user_data"
        assert env["normalized_value"]["source_table"] == case["request"]["table"]
        assert env["normalized_value"]["contract_version"] == case["request"]["contract_version"]
        assert env["normalized_value"]["host_os"] == case["config"]["host_os"]
        assert env["normalized_value"]["fleet_version"] == policy.FLEET_PIN
        assert env["normalized_value"]["osquery_version"] == policy.OSQUERY_PIN
        for uuid_field in ("tenant_id", "device_id", "observation_id", "source_id"):
            assert UUID_RE.fullmatch(env[uuid_field]), (case_id, uuid_field)

    # Every quarantine record preserves lineage inside user_data with explicit reason.
    for qrec in result.quarantine_records:
        assert qrec["collection_target"] == "user_data"
        assert UUID_RE.fullmatch(qrec["quarantine_id"])
        assert qrec["tenant_id"] == case["config"]["tenant_id"]
        assert qrec["source_id"] == case["config"]["source_id"]
        assert qrec["reason"] in policy.QUARANTINE_REASONS
        assert qrec["raw_digest"].startswith("sha256:")
        assert len(qrec["raw_digest"]) == 7 + 64

    # Never leak synthetic tokens or restricted values in serialized outputs.
    serialized = json.dumps(dataclasses.asdict(result))
    for redacted in (
        "synthetic-test-token-placeholder",
        "SYNTHETIC-SERIAL-DROP",
        "synthetic-node-key-placeholder",
        "198.51.100.42",
        "02:00:00:00:00:42",
        "host-synthetic-redacted.example.internal",
    ):
        assert redacted not in serialized, (case_id, redacted)


# ----------------------------------------------------------- ST01 category checks


def test_st01_platform_version_unit_and_allowlisted_raw_semantics() -> None:
    sysinfo = _normalize_offline(CASES_BY_ID["osquery-system-info-platform-version-unit-accepted"])
    assert sysinfo.disposition == policy.ACCEPTED
    env_sys = sysinfo.envelopes[0]
    assert env_sys["source_record_id"] == "fleet-osquery:synthetic-sysinfo-001"
    assert env_sys["observed_at"] == "2026-01-01T00:05:00Z"
    assert env_sys["ingested_at"] == "2026-01-01T00:10:00Z"
    assert env_sys["clock"] == {"origin": "source_record", "quality": "synchronized", "skew_ms": 25}
    fields_sys = env_sys["normalized_value"]["fields"]
    assert fields_sys["cpu.physical_cores"] == {"value": 8, "unit": "cores"}
    assert fields_sys["cpu.logical_cores"] == {"value": 16, "unit": "cores"}
    assert fields_sys["cpu.sockets"] == {"value": 1, "unit": "sockets"}
    assert fields_sys["memory.physical_bytes"] == {
        "value": 34359738368,
        "exact_str": "34359738368",
        "unit": "bytes",
    }

    osver = _normalize_offline(CASES_BY_ID["osquery-os-version-platform-retained"])
    assert osver.disposition == policy.ACCEPTED
    fields_os = osver.envelopes[0]["normalized_value"]["fields"]
    assert fields_os["os.platform"] == {
        "raw_platform": "ubuntu",
        "os": "linux",
        "verified_platform": True,
    }
    assert fields_os["os.major"] == 24
    assert fields_os["os.minor"] == 4
    assert fields_os["os.patch"] == 2
    assert fields_os["os.build"] == ""
    assert fields_os["os.codename"] == "noble"
    assert fields_os["os.arch"] == "x86_64"

    fleet_host = _normalize_offline(CASES_BY_ID["fleet-host-summary-allowlisted-raw-drops-restricted"])
    assert fleet_host.disposition == policy.ACCEPTED_PARTIAL
    assert fleet_host.dropped_fields == (
        "hardware_serial",
        "hostname",
        "node_key",
        "primary_ip",
        "primary_mac",
    )
    env_fleet = fleet_host.envelopes[0]
    assert env_fleet["source_record_id"] == "fleet-rest:synthetic-host-42"
    assert set(env_fleet["raw_value"]) == {
        "platform",
        "os_version",
        "osquery_version",
        "memory",
        "uptime",
        "cpu_type",
        "hardware_vendor",
        "hardware_model",
    }
    assert env_fleet["normalized_value"]["fields"]["os.platform"] == {
        "raw_platform": "darwin",
        "os": "macos",
        "verified_platform": True,
    }
    assert env_fleet["normalized_value"]["fields"]["host.uptime_ns"] == {
        "value": 86400000000000,
        "exact_str": "86400000000000",
        "unit": "nanoseconds",
    }
    assert "non_allowlisted_fields_dropped" in env_fleet["quality"]["reasons"]


def test_st01_64bit_precision_stale_ooo_missing_time_and_quarantine_cases() -> None:
    # Exact 64-bit values above 2^53 - 1 preserved across JSON round-trip.
    p64 = _normalize_offline(CASES_BY_ID["int64-precision-preserved-above-float64-safe-limit"])
    assert p64.disposition == policy.ACCEPTED
    roundtripped = json.loads(json.dumps(p64.envelopes[0]))
    f64 = roundtripped["normalized_value"]["fields"]
    assert f64["memory.total_bytes"] == {
        "value": 9007199254740993,
        "exact_str": "9007199254740993",
        "unit": "bytes",
    }
    assert f64["memory.free_bytes"]["value"] == 9007199254740991
    assert f64["host.uptime_seconds"]["value"] == 9007199254740995
    assert f64["telemetry.counter_64"] == {
        "value": 18446744073709551615,
        "exact_str": "18446744073709551615",
        "unit": "count",
    }

    # Float precision loss quarantined.
    loss = _normalize_offline(CASES_BY_ID["int64-float-precision-loss-quarantined"])
    assert loss.disposition == policy.QUARANTINED
    assert loss.quarantine_records[0]["reason"] == policy.REASON_PRECISION_LOSS_64BIT
    assert loss.quarantine_records[0]["field"] == "memory_total"

    # Stale & out-of-order replay ordered chronologically by observed_at.
    ooo = _normalize_offline(CASES_BY_ID["stale-and-out-of-order-replay-ordered-by-observed-at"])
    assert ooo.disposition == policy.ACCEPTED_PARTIAL
    assert ooo.history_order == ("rec-ooo-003", "rec-ooo-001", "rec-ooo-002")
    by_srid = {env["source_record_id"]: env for env in ooo.envelopes}
    assert by_srid["rec-ooo-001"]["normalized_value"]["out_of_order"] is True
    assert by_srid["rec-ooo-002"]["normalized_value"]["out_of_order"] is False
    assert by_srid["rec-ooo-003"]["normalized_value"]["out_of_order"] is True
    assert "out_of_order_arrival" in by_srid["rec-ooo-001"]["quality"]["reasons"]

    # Stale beyond max window quarantined.
    stale_q = _normalize_offline(CASES_BY_ID["stale-beyond-max-window-quarantined"])
    assert stale_q.disposition == policy.QUARANTINED
    assert stale_q.quarantine_records[0]["reason"] == policy.REASON_STALE_RESULT

    # Missing time never invented.
    missing = _normalize_offline(CASES_BY_ID["missing-time-never-invented"])
    assert missing.disposition == policy.ACCEPTED_PARTIAL
    assert missing.history_order == ()
    assert missing.unordered_records == ("rec-missing-time-001",)
    env_missing = missing.envelopes[0]
    assert env_missing["observed_at"] is None
    assert env_missing["clock"] == {"origin": "none", "quality": "missing", "skew_ms": None}
    assert "missing_observed_at" in env_missing["quality"]["reasons"]

    # Invalid timestamp quarantined.
    bad_time = _normalize_offline(CASES_BY_ID["invalid-timestamp-routed-to-quarantine"])
    assert bad_time.disposition == policy.QUARANTINED
    assert bad_time.quarantine_records[0]["reason"] == policy.REASON_INVALID_TIMESTAMP

    # Duplicate fields: identical deduplicated vs conflicting quarantined.
    dup_ok = _normalize_offline(CASES_BY_ID["duplicate-fields-identical-deduplicated"])
    assert dup_ok.disposition == policy.ACCEPTED_PARTIAL
    assert dup_ok.duplicate_fields == ("name",)
    assert "duplicate_field_deduplicated" in dup_ok.envelopes[0]["quality"]["reasons"]

    dup_bad = _normalize_offline(CASES_BY_ID["duplicate-fields-conflicting-quarantined"])
    assert dup_bad.disposition == policy.QUARANTINED
    assert dup_bad.duplicate_fields == ("memory_total",)
    assert dup_bad.quarantine_records[0]["reason"] == policy.REASON_DUPLICATE_FIELD_CONFLICT
    assert dup_bad.quarantine_records[0]["field"] == "memory_total"

    # Invalid JSON / type / unit / unresolved device binding / mixed batch.
    bad_json = _normalize_offline(CASES_BY_ID["invalid-json-syntax-quarantined"])
    assert bad_json.disposition == policy.QUARANTINED
    assert bad_json.quarantine_records[0]["reason"] == policy.REASON_INVALID_JSON

    bad_type = _normalize_offline(CASES_BY_ID["invalid-type-boolean-for-integer-quarantined"])
    assert bad_type.disposition == policy.QUARANTINED
    assert bad_type.quarantine_records[0]["reason"] == policy.REASON_INVALID_TYPE
    assert bad_type.quarantine_records[0]["field"] == "number_of_cores"

    bad_unit = _normalize_offline(CASES_BY_ID["invalid-unit-mismatch-quarantined"])
    assert bad_unit.disposition == policy.QUARANTINED
    assert bad_unit.quarantine_records[0]["reason"] == policy.REASON_INVALID_UNIT
    assert bad_unit.quarantine_records[0]["field"] == "max_clock_speed"

    unlinked = _normalize_offline(CASES_BY_ID["unresolved-device-binding-quarantined"])
    assert unlinked.disposition == policy.QUARANTINED
    assert unlinked.quarantine_records[0]["reason"] == policy.REASON_UNRESOLVED_DEVICE_BINDING
    assert unlinked.quarantine_records[0]["device_id"] is None

    mixed = _normalize_offline(CASES_BY_ID["partial-batch-mixed-valid-and-quarantined"])
    assert mixed.disposition == policy.ACCEPTED_PARTIAL
    assert mixed.history_order == ("rec-rpm-ok-001",)
    assert mixed.quarantine_records[0]["reason"] == policy.REASON_OUT_OF_RANGE_64BIT
    assert mixed.quarantine_records[0]["field"] == "epoch"


def test_st01_gate_and_refusal_fixture_cases() -> None:
    expected_refusals = (
        ("phase1-gate-not-passed-rejected", policy.REJECTED_GATE_NOT_MET),
        ("os-gate-deb-packages-on-macos-unsupported", policy.UNSUPPORTED_FOR_OS),
        ("edition-gate-free-team-query-rejected", policy.REJECTED_EDITION_GATED),
        ("version-gate-unverified-fleet-version", policy.NOT_YET_VERIFIED),
        ("prohibited-write-live-query-run-rejected", policy.PROHIBITED_WRITE),
        ("restricted-serial-column-sql-rejected", policy.REJECTED_RESTRICTED_COLUMN),
    )
    for case_id, expected_disp in expected_refusals:
        res = _normalize_offline(CASES_BY_ID[case_id])
        assert res.disposition == expected_disp
        assert res.envelopes == ()
        assert res.quarantine_records == ()
        assert res.creates_catalog_writes is False


# ----------------------------------------------------------- edge cases against real module


def test_edge_cases_64bit_bounds_and_integer_parsing() -> None:
    # Signed int64 min/max accepted on rpm_packages.install_time
    signed_case = _synthetic_case(
        table="rpm_packages",
        rows=[
            {
                "source_record_id": "rec-int64-min",
                "observed_at": "2026-01-01T00:05:00Z",
                "name": "example-pkg-min",
                "version": "1.0.0",
                "install_time": policy.INT64_MIN,
            },
            {
                "source_record_id": "rec-int64-max",
                "observed_at": "2026-01-01T00:05:00Z",
                "name": "example-pkg-max",
                "version": "1.0.0",
                "install_time": policy.INT64_MAX,
            },
        ],
    )
    res_signed = _normalize_offline(signed_case)
    assert res_signed.disposition == policy.ACCEPTED
    assert res_signed.envelopes[0]["normalized_value"]["fields"]["package.install_time_unix"] == {
        "value": policy.INT64_MIN,
        "exact_str": str(policy.INT64_MIN),
        "unit": "unix_seconds",
    }
    assert res_signed.envelopes[1]["normalized_value"]["fields"]["package.install_time_unix"] == {
        "value": policy.INT64_MAX,
        "exact_str": str(policy.INT64_MAX),
        "unit": "unix_seconds",
    }

    # Signed overflow (< INT64_MIN or > INT64_MAX) and uint64 > UINT64_MAX quarantine
    for bad_int in (policy.INT64_MIN - 1, policy.INT64_MAX + 1):
        c = _synthetic_case(
            table="rpm_packages",
            rows=[{"observed_at": "2026-01-01T00:05:00Z", "name": "pkg", "install_time": bad_int}],
        )
        r = _normalize_offline(c)
        assert r.disposition == policy.QUARANTINED
        assert r.quarantine_records[0]["reason"] == policy.REASON_OUT_OF_RANGE_64BIT

    u64_overflow = _synthetic_case(
        table="memory_info",
        rows=[{"observed_at": "2026-01-01T00:05:00Z", "counter_64": policy.UINT64_MAX + 1}],
    )
    r_u64 = _normalize_offline(u64_overflow)
    assert r_u64.disposition == policy.QUARANTINED
    assert r_u64.quarantine_records[0]["reason"] == policy.REASON_OUT_OF_RANGE_64BIT

    # Small float in integer column -> invalid_type; fractional or >= 2^53-1 float -> precision_loss_64bit
    small_float = _normalize_offline(
        _synthetic_case(
            table="memory_info",
            rows=[{"observed_at": "2026-01-01T00:05:00Z", "memory_total": 1024.0}],
        )
    )
    assert small_float.disposition == policy.QUARANTINED
    assert small_float.quarantine_records[0]["reason"] == policy.REASON_INVALID_TYPE

    frac_float = _normalize_offline(
        _synthetic_case(
            table="memory_info",
            rows=[{"observed_at": "2026-01-01T00:05:00Z", "memory_total": 1024.5}],
        )
    )
    assert frac_float.disposition == policy.QUARANTINED
    assert frac_float.quarantine_records[0]["reason"] == policy.REASON_PRECISION_LOSS_64BIT

    # Negative value on min_value >= 0 column -> invalid_unit
    neg_cores = _normalize_offline(
        _synthetic_case(
            table="cpu_info",
            rows=[{"observed_at": "2026-01-01T00:05:00Z", "device_id": "CPU0", "number_of_cores": 0}],
        )
    )
    assert neg_cores.disposition == policy.QUARANTINED
    assert neg_cores.quarantine_records[0]["reason"] == policy.REASON_INVALID_TYPE

    neg_mem = _normalize_offline(
        _synthetic_case(
            table="memory_info",
            rows=[{"observed_at": "2026-01-01T00:05:00Z", "memory_total": -1}],
        )
    )
    assert neg_mem.disposition == policy.QUARANTINED
    assert neg_mem.quarantine_records[0]["reason"] == policy.REASON_OUT_OF_RANGE_64BIT


def test_edge_cases_json_shapes_column_pairs_allowlist_and_size_limits() -> None:
    # Identical column_pairs deduplicated
    pairs_ok = _normalize_offline(
        _synthetic_case(
            table="memory_info",
            column_pairs=[
                ["source_record_id", "rec-pair-ok"],
                ["observed_at", "2026-01-01T00:05:00Z"],
                ["memory_total", "4096"],
                ["memory_total", "4096"],
            ],
        )
    )
    assert pairs_ok.disposition == policy.ACCEPTED_PARTIAL
    assert pairs_ok.duplicate_fields == ("memory_total",)
    assert "duplicate_field_deduplicated" in pairs_ok.envelopes[0]["quality"]["reasons"]

    # Conflicting column_pairs quarantined
    pairs_bad = _normalize_offline(
        _synthetic_case(
            table="memory_info",
            column_pairs=[
                ["observed_at", "2026-01-01T00:05:00Z"],
                ["memory_total", "4096"],
                ["memory_total", "8192"],
            ],
        )
    )
    assert pairs_bad.disposition == policy.QUARANTINED
    assert pairs_bad.duplicate_fields == ("memory_total",)
    assert pairs_bad.quarantine_records[0]["reason"] == policy.REASON_DUPLICATE_FIELD_CONFLICT

    # Malformed column_pairs shape quarantined
    pairs_malformed = _normalize_offline(
        _synthetic_case(table="memory_info", column_pairs=[["only-one"]])
    )
    assert pairs_malformed.disposition == policy.QUARANTINED
    assert pairs_malformed.quarantine_records[0]["reason"] == policy.REASON_INVALID_JSON

    # raw_json osquery {"columns": ..., "calendarTime": ...} shape accepted
    raw_cols = _normalize_offline(
        _synthetic_case(
            table="os_version",
            raw_json=json.dumps(
                {
                    "calendarTime": "Thu Jan  1 00:05:00 2026 UTC",
                    "columns": {
                        "name": "SyntheticLinux",
                        "version": "1.0",
                        "platform": "rocky-custom-spin",
                        "arch": "aarch64",
                    },
                }
            ),
        )
    )
    assert raw_cols.disposition == policy.ACCEPTED
    # Unknown platform token is retained without guessing canonical os
    assert raw_cols.envelopes[0]["normalized_value"]["fields"]["os.platform"] == {
        "raw_platform": "rocky-custom-spin",
        "os": None,
        "verified_platform": False,
    }

    # Non-RFC8259 Infinity and scalar root JSON quarantined
    for raw_payload in ('{"memory_total": Infinity}', "42", '["not-an-object"]'):
        bad = _normalize_offline(_synthetic_case(table="memory_info", raw_json=raw_payload))
        assert bad.disposition == policy.QUARANTINED
        assert bad.quarantine_records[0]["reason"] == policy.REASON_INVALID_JSON

    # Empty allowlist projection quarantined
    empty_allow = _normalize_offline(
        _synthetic_case(
            table="system_info",
            rows=[{"observed_at": "2026-01-01T00:05:00Z", "hardware_serial": "SYNTHETIC-SER"}],
        )
    )
    assert empty_allow.disposition == policy.QUARANTINED
    assert empty_allow.quarantine_records[0]["reason"] == policy.REASON_EMPTY_ALLOWLIST_PROJECTION
    assert empty_allow.dropped_fields == ("hardware_serial",)

    # Oversized inline raw_value (> 64 KiB) quarantined
    big_str = "x" * (policy.MAX_INLINE_RAW_BYTES + 100)
    oversized = _normalize_offline(
        _synthetic_case(
            table="system_info",
            rows=[{"observed_at": "2026-01-01T00:05:00Z", "hardware_model": big_str}],
        )
    )
    assert oversized.disposition == policy.QUARANTINED
    assert oversized.quarantine_records[0]["reason"] == policy.REASON_RAW_INLINE_TOO_LARGE


def test_edge_cases_timestamps_clock_coherence_staleness_and_empty_status() -> None:
    # Timezone offset converted to UTC Z
    tz_res = _normalize_offline(
        _synthetic_case(
            table="memory_info",
            rows=[{"observed_at": "2026-01-01T02:05:00+02:00", "memory_total": "1024"}],
        )
    )
    assert tz_res.disposition == policy.ACCEPTED
    assert tz_res.envelopes[0]["observed_at"] == "2026-01-01T00:05:00Z"

    # Bad timestamps quarantined
    for bad_ts in ("not-a-time", "2026-01-01T00:05:00", "", -1, True, 12.5):
        r = _normalize_offline(
            _synthetic_case(
                table="memory_info",
                rows=[{"observed_at": bad_ts, "memory_total": 1024}],
            )
        )
        assert r.disposition == policy.QUARANTINED
        assert r.quarantine_records[0]["reason"] == policy.REASON_INVALID_TIMESTAMP

    # Synchronized device clock ahead of ingest -> invalid_clock_coherence
    sync_ahead = _normalize_offline(
        _synthetic_case(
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

    # Unsynchronized device clock ahead of ingest -> accepted_partial with reason
    unsync_ahead = _normalize_offline(
        _synthetic_case(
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

    # Stale retained mode when reject_stale_beyond_window=False
    stale_keep = _normalize_offline(
        _synthetic_case(
            table="memory_info",
            config_overrides={"max_staleness_seconds": 3600, "reject_stale_beyond_window": False},
            rows=[{"observed_at": "2025-12-30T00:00:00Z", "memory_total": 1024}],
        )
    )
    assert stale_keep.disposition == policy.ACCEPTED_PARTIAL
    assert stale_keep.envelopes[0]["normalized_value"]["stale"] is True
    assert "stale_result" in stale_keep.envelopes[0]["quality"]["reasons"]

    # Empty rows -> accepted_empty; non-zero osquery status -> os_permission_limited
    empty_res = _normalize_offline(_synthetic_case(table="memory_info", rows=[]))
    assert empty_res.disposition == policy.ACCEPTED_EMPTY
    assert empty_res.envelopes == ()

    nonzero_status = _normalize_offline(
        _synthetic_case(
            table="memory_info",
            recorded_overrides={"status": 1, "message": "osquery permission error"},
        )
    )
    assert nonzero_status.disposition == policy.OS_PERMISSION_LIMITED


def test_edge_cases_gates_sql_shape_and_fleet_rest_boundaries() -> None:
    # Consent, approval, OS, version, privilege gates
    assert (
        _normalize_offline(
            _synthetic_case(config_overrides={"tenant_approved": False})
        ).disposition
        == policy.REJECTED_NOT_APPROVED
    )
    assert (
        _normalize_offline(
            _synthetic_case(config_overrides={"consent_purpose": "compute_participation"})
        ).disposition
        == policy.REJECTED_NOT_APPROVED
    )
    assert (
        _normalize_offline(
            _synthetic_case(config_overrides={"osquery_version": "5.15.0"})
        ).disposition
        == policy.NOT_YET_VERIFIED
    )
    assert (
        _normalize_offline(_synthetic_case(host_os="freebsd")).disposition
        == policy.NOT_YET_VERIFIED
    )
    assert (
        _normalize_offline(_synthetic_case(host_os="android")).disposition
        == policy.UNSUPPORTED_FOR_OS
    )
    assert (
        _normalize_offline(_synthetic_case(table="processes")).disposition
        == policy.OS_PERMISSION_LIMITED
    )
    assert (
        _normalize_offline(_synthetic_case(table="npu_accelerators")).disposition
        == policy.VERSION_GATED
    )
    assert (
        _normalize_offline(
            _synthetic_case(table="memory_info", contract_version="2.0.0")
        ).disposition
        == policy.NOT_YET_VERIFIED
    )

    # Disallowed SQL shapes
    for bad_sql in (
        "SELECT * FROM system_info;",
        "SELECT uuid FROM system_info; SELECT name FROM os_version;",
        "SELECT uuid FROM system_info UNION SELECT name FROM os_version;",
        "SELECT uuid FROM system_info LIMIT 5000;",
        "SELECT unknown_col FROM system_info;",
    ):
        r = _normalize_offline(
            _synthetic_case(table="system_info", request_overrides={"query": bad_sql})
        )
        assert r.disposition == policy.REJECTED_QUERY_SHAPE, bad_sql

    # Fleet REST write methods, prohibited paths, edition gating, auth/tenant/redirect/rate-limit
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        r = _normalize_offline(
            _synthetic_case(
                kind="mock-fleet-rest",
                table="fleet_host_summary",
                request_overrides={"method": method, "path": "/api/v1/fleet/hosts/42"},
                recorded_overrides={"responses": {}},
            )
        )
        assert r.disposition == policy.PROHIBITED_WRITE, method

    for path in (
        "/api/v1/fleet/targets",
        "/api/v1/fleet/scripts",
        "/api/v1/fleet/enroll",
        "/api/v1/fleet/spec/secrets",
    ):
        r = _normalize_offline(
            _synthetic_case(
                kind="mock-fleet-rest",
                table="fleet_host_summary",
                request_overrides={"method": "GET", "path": path},
                recorded_overrides={"responses": {}},
            )
        )
        assert r.disposition == policy.PROHIBITED_WRITE, path

    # Fleet Premium allows /teams and team_id query; Free edition rejects
    premium_team = _synthetic_case(
        kind="mock-fleet-rest",
        table="fleet_host_summary",
        config_overrides={"fleet_edition": "premium", "permission_scope": "observer"},
        request_overrides={
            "method": "GET",
            "path": "/api/v1/fleet/hosts",
            "query": {"team_id": 10},
        },
        recorded_overrides={
            "responses": {
                "GET /api/v1/fleet/version": [{"status": 200, "body": {"version": "4.62.0"}}],
                "GET /api/v1/fleet/me": [
                    {
                        "status": 200,
                        "body": {
                            "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                            "org_id": "org-synthetic-alpha",
                            "user": {"id": 101, "api_only": True, "global_role": "observer", "teams": []},
                        },
                    }
                ],
                "GET /api/v1/fleet/hosts?team_id=10": [
                    {
                        "status": 200,
                        "body": {
                            "observed_at": "2026-01-01T00:05:00Z",
                            "rows": [{"source_record_id": "rec-team-10", "platform": "ubuntu"}],
                        },
                    }
                ],
            }
        },
    )
    assert _normalize_offline(premium_team).disposition == policy.ACCEPTED

    # Fleet /me tenant mismatch, org mismatch, non-api_only, HTTP 302, 429, 503
    def _fleet_with_me(me_resp: dict[str, Any], host_resp: dict[str, Any] | None = None) -> dict[str, Any]:
        responses: dict[str, Any] = {
            "GET /api/v1/fleet/version": [{"status": 200, "body": {"version": "4.62.0"}}],
            "GET /api/v1/fleet/me": [me_resp],
        }
        if host_resp is not None:
            responses["GET /api/v1/fleet/hosts/42"] = [host_resp]
        return _synthetic_case(
            kind="mock-fleet-rest",
            table="fleet_host_summary",
            config_overrides={"permission_scope": "observer"},
            request_overrides={"method": "GET", "path": "/api/v1/fleet/hosts/42"},
            recorded_overrides={"responses": responses},
        )

    ok_me = {
        "status": 200,
        "body": {
            "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "org_id": "org-synthetic-alpha",
            "user": {"id": 101, "api_only": True, "global_role": "observer", "teams": []},
        },
    }
    assert (
        _normalize_offline(_fleet_with_me({"status": 401, "body": {}})).disposition
        == policy.REJECTED_AUTH
    )
    assert (
        _normalize_offline(_fleet_with_me({"status": 403, "body": {}})).disposition
        == policy.REJECTED_PERMISSION
    )
    bad_tenant = copy.deepcopy(ok_me)
    bad_tenant["body"]["tenant_id"] = "99999999-9999-4999-8999-999999999999"
    assert _normalize_offline(_fleet_with_me(bad_tenant)).disposition == policy.REJECTED_TENANT_MISMATCH

    bad_org = copy.deepcopy(ok_me)
    bad_org["body"]["org_id"] = "org-other"
    assert _normalize_offline(_fleet_with_me(bad_org)).disposition == policy.REJECTED_ORG_SCOPE

    non_api = copy.deepcopy(ok_me)
    non_api["body"]["user"]["api_only"] = False
    assert _normalize_offline(_fleet_with_me(non_api)).disposition == policy.REJECTED_NON_READONLY_IDENTITY

    assert (
        _normalize_offline(_fleet_with_me(ok_me, {"status": 302, "body": {}})).disposition
        == policy.REJECTED_REDIRECT
    )
    assert (
        _normalize_offline(_fleet_with_me(ok_me, {"status": 429, "body": {}})).disposition
        == policy.RETRYABLE_RATE_LIMITED
    )
    assert (
        _normalize_offline(_fleet_with_me(ok_me, {"status": 503, "body": {}})).disposition
        == policy.RETRYABLE_UPSTREAM_ERROR
    )


def test_edge_cases_fixture_validation_fails_closed() -> None:
    raw = json.loads(FIXTURE_BYTES.decode("utf-8"))

    mutations: list[tuple[Any, str]] = [
        (lambda doc: doc.pop("license"), "top-level keys mismatch"),
        (lambda doc: doc.__setitem__("schema_version", "2.0.0"), "schema_version"),
        (lambda doc: doc.__setitem__("synthetic", False), "synthetic"),
        (lambda doc: doc["pins"].__setitem__("osquery", "5.0.0"), "pins"),
        (lambda doc: doc["license"].__setitem__("vendored_upstream_source", True), "license"),
        (lambda doc: doc["license"].__setitem__("selected_route", "MIT"), "license"),
        (lambda doc: doc["capabilities"].__setitem__("catalog_writes_allowed", True), "capabilities"),
        (lambda doc: doc["cases"][0].__setitem__("id", "NotKebabCase"), "invalid or duplicate case id"),
        (lambda doc: doc["cases"][0]["expected"].__setitem__("creates_catalog_writes", True), "creates_catalog_writes"),
        (lambda doc: doc["cases"].append(copy.deepcopy(doc["cases"][0])), "invalid or duplicate case id"),
        (lambda doc: [c["tags"].clear() or c["tags"].append("allowed") for c in doc["cases"]], "missing required coverage tags"),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(raw)
        mutator(mutated)
        with pytest.raises(norm.QueryNormalizationFixtureError) as exc_info:
            norm.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)

    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "bad.json"
        bad.write_text("{not-json", encoding="utf-8")
        with pytest.raises((json.JSONDecodeError, norm.QueryNormalizationFixtureError)):
            norm.load_fixture(bad)
        with pytest.raises(FileNotFoundError):
            norm.load_fixture(Path(tmp) / "missing.json")
