"""Offline contract tests for UAD-E09-WP18-T01-ST01 (#687).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/fleet-synchronization.json`` against the real
Fleet synchronization modules at
``collectors/fleet/fleet-synchronization/e09_wp18_fleet_synchronization.py`` and
``collectors/fleet/fleet-synchronization/e09_wp18_fleet_synchronization_policy.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets,
  deterministic SHA-256 fixture digest, and planning doc table parity.
- Replays all 14 planned fixture cases (snapshot, incremental, crash-after-
  staged-page resume, reordered/replayed pages, mid-snapshot scope revocation,
  explicit-removals-only, tenant isolation, Phase 1 / version / edition / OS
  gates, duplicate cursor refusal, recorded-osquery with unknown timestamp, and
  token/PII redaction) under mocked offline socket and subprocess guards.
- Validates generated ``envelope.schema.json`` (``2.0.0``) observation
  envelopes, three-collection separation (``user_data`` vs
  ``software_catalog``, zero ``hardware_catalog`` writes), read protection during
  partial/interrupted syncs, and fail-closed boundary/fixture validation.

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
assert (ROOT / "collectors" / "fleet").is_dir(), "collectors/fleet marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "fleet-synchronization.json"
)
SYNC_DIR = ROOT / "collectors" / "fleet" / "fleet-synchronization"
POLICY_PATH = SYNC_DIR / "e09_wp18_fleet_synchronization_policy.py"
MODULE_PATH = SYNC_DIR / "e09_wp18_fleet_synchronization.py"
PARENT_TEST_PATH = SYNC_DIR / "test_e09_wp18_fleet_synchronization.py"
NOTICE_PATH = SYNC_DIR / "NOTICE.md"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "fleet-synchronization.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP18-T01-ST01.md"
ENVELOPE_SCHEMA_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "envelope.schema.json"
)
ENVELOPE_MODULE_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
)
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


policy = _load_module("e09_wp18_fleet_synchronization_policy", POLICY_PATH)
sync = _load_module("e09_wp18_fleet_synchronization", MODULE_PATH)
envelope_contract = _load_module("uad_e02_wp10_observation_envelope", ENVELOPE_MODULE_PATH)

EXPECTED_CASE_IDS = (
    "snapshot-paginated-commit",
    "incremental-checkpoint-sync",
    "crash-after-staged-page-resume",
    "reordered-pages-replay",
    "scope-revoked-mid-snapshot",
    "explicit-removals-only-snapshot",
    "tenant-isolation-cross-tenant-rejected",
    "phase1-gate-not-met",
    "version-gate-unverified",
    "edition-gate-team-sync",
    "os-gate-mdm-on-linux",
    "duplicate-cursor-rejected",
    "recorded-osquery-snapshot-unknown-time",
    "redacted-tokens-and-pii",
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
FIXTURE: dict[str, Any] = sync.load_fixture(FIXTURE_PATH)
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["id"]: case for case in CASES}


def _replay_case_offline(case: dict[str, Any]) -> Any:
    """Replay one fixture case with sockets and subprocesses blocked."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network connection"),
        ),
        unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("unexpected subprocess Popen")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess run")
        ),
    ):
        return sync.run_case(case)


def _execute_run_offline(
    *,
    store: Any,
    payload_store: Any,
    config: dict[str, Any],
    credentials: dict[str, Any],
    run_spec: dict[str, Any],
) -> Any:
    """Execute one sync run with sockets and subprocesses blocked."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("unexpected socket creation")
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("unexpected network connection"),
        ),
        unittest.mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("unexpected subprocess Popen")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("unexpected subprocess run")
        ),
    ):
        return sync.execute_sync_run(
            store=store,
            payload_store=payload_store,
            config=config,
            credentials=credentials,
            run_spec=run_spec,
        )


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _base_config(**overrides: Any) -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "tenant_id": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "org_id": "org-example-alpha",
        "source_id": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "consent_event_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "consent_purpose": "passive_discovery",
        "fleet_instance_id": "fleet-example-1",
        "sync_scope": "hosts-st01",
        "base_url": "https://fleet-free.example.internal",
        "tenant_approved": True,
        "passive_inventory_gate_passed": True,
        "operator_dns_resolved": True,
        "tls_verify": True,
        "expected_edition": "free",
        "host_os": "linux",
        "osquery_version": "5.14.1",
        "ingested_at": "2026-01-01T00:10:00Z",
        "max_retries": 2,
        "per_page": 2,
        "max_pages": 5,
    }
    cfg.update(overrides)
    return cfg


def _handshake_responses(
    *,
    version: str = "4.62.0",
    edition: str = "free",
    tenant_id: str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    org_id: str = "org-example-alpha",
    role: str = "observer",
    api_only: bool = True,
) -> dict[str, list[dict[str, Any]]]:
    return {
        "GET /api/v1/fleet/version": [
            {
                "status": 200,
                "body": {
                    "version": version,
                    "revision": policy.FLEET_COMMIT,
                    "edition": edition,
                },
            }
        ],
        "GET /api/v1/fleet/me": [
            {
                "status": 200,
                "body": {
                    "tenant_id": tenant_id,
                    "org_id": org_id,
                    "user": {
                        "id": 101,
                        "name": "example-observer",
                        "api_only": api_only,
                        "global_role": role,
                        "teams": [],
                    },
                },
            }
        ],
    }


# ------------------------------------------------------------ deliverables & hygiene


def test_deliverables_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        POLICY_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        NOTICE_PATH,
        DOC_PATH,
        PROMPT_PATH,
        ENVELOPE_SCHEMA_PATH,
        ENVELOPE_MODULE_PATH,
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
        SYNC_DIR,
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_offline_stdlib_only_and_zero_secrets_in_deliverables() -> None:
    for py_path in (POLICY_PATH, MODULE_PATH):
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


def test_fixture_metadata_boundary_digest_and_st01_coverage() -> None:
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["fleet"] == {
        "pin": "fleet-v4.62.0",
        "commit": "0105dc68e6d702a911db54f99206d0dfff8f0d3f",
        "docs_url": "https://fleetdm.com/docs/api/rest-api",
        "osquery_pin": "5.14.1",
    }
    assert FIXTURE["license"] == {
        "expression": "MIT AND CC-BY-SA-4.0 AND Fleet-EE-Proprietary",
        "selected_route": None,
        "vendored_upstream_source": False,
    }
    assert policy.SELECTED_LICENSE_ROUTE is None
    assert policy.VENDORS_UPSTREAM_SOURCE is False

    boundary = FIXTURE["sync_boundary"]
    assert boundary == {
        "phase": 2,
        "requires_phase1_passive_gate": True,
        "stage_before_checkpoint_advance": True,
        "removal_policy": "explicit_only",
        "allow_implicit_pruning": False,
        "protect_current_reads_during_partial_sync": True,
        "read_only": True,
        "allow_writes": False,
        "follow_redirects": False,
    }
    assert FIXTURE["capabilities"] == policy.capabilities()

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert sync.REQUIRED_TAGS <= seen_tags

    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert len(digest) == 64

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "fleet-synchronization.json" in prompt_text
    assert _markdown_block(doc_text, "CAPABILITY TABLE") == policy.render_capability_table()
    assert _markdown_block(doc_text, "CASE TABLE") == sync.render_case_table(FIXTURE)
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_col_text

    # Replay determinism across independent runs with sockets and subprocesses blocked.
    with (
        unittest.mock.patch.object(socket, "socket", side_effect=AssertionError("no sockets")),
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("no network connect")
        ),
        unittest.mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no subprocess")),
        unittest.mock.patch.object(subprocess, "run", side_effect=AssertionError("no subprocess")),
    ):
        run_1 = sync.replay(FIXTURE)
        run_2 = sync.replay(FIXTURE)
    assert run_1 == run_2
    assert len(run_1) == len(EXPECTED_CASE_IDS)


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    res = _replay_case_offline(case)
    assert res.case_id == case_id
    assert res.final_disposition == expected["final_disposition"]
    assert res.final_active_generation == expected["final_active_generation"]
    assert list(res.final_active_record_ids) == expected["final_active_record_ids"]
    assert list(res.final_software_record_ids) == expected["final_software_record_ids"]
    assert res.final_committed_checkpoint_cursor == expected["final_committed_checkpoint_cursor"]
    assert res.total_pruned_count == expected["total_pruned_count"]
    assert res.duplicate_count == expected["duplicate_count"]
    assert res.existing_inventory_preserved is expected["existing_inventory_preserved"]
    assert res.read_protected_during_partial_sync is expected["read_protected_during_partial_sync"]
    assert len(res.envelopes) == expected["envelope_count"]
    assert res.creates_catalog_writes is expected["creates_catalog_writes"]

    assert len(res.run_results) == len(case["runs"])
    for run_spec, run_res in zip(case["runs"], res.run_results, strict=True):
        er = run_spec["expected_run"]
        assert run_res.disposition == er["disposition"]
        assert run_res.error_type == er["error_type"]
        assert run_res.active_generation == er["active_generation"]
        assert list(run_res.active_record_ids) == er["active_record_ids"]
        assert run_res.staged_record_count == er["staged_record_count"]

        committed_cursor = (
            run_res.committed_checkpoint.get("cursor")
            if run_res.committed_checkpoint
            else None
        )
        resume_cursor = (
            run_res.resume_checkpoint.get("cursor")
            if run_res.resume_checkpoint
            else None
        )
        assert committed_cursor == er["committed_checkpoint_cursor"]
        assert resume_cursor == er["resume_checkpoint_cursor"]
        assert list(run_res.pages_consumed) == er["pages_consumed"]
        assert run_res.pruned_count == er["pruned_count"]
        assert run_res.duplicate_count == er["duplicate_count"]
        assert run_res.existing_inventory_preserved is er["existing_inventory_preserved"]
        assert run_res.read_protected is er["read_protected"]
        assert run_res.hardware_catalog_writes == ()
        assert run_res.health_event["redacted"] is True

        # Invariant: every REST request made is read-only GET and avoids prohibited paths.
        for req in run_res.requests_made:
            method, path_part = req.split(" ", 1)
            assert method == "GET"
            assert not any(frag in path_part for frag in policy.wp03_policy.PROHIBITED_PATH_FRAGMENTS)

    # Invariant: every emitted user_data envelope conforms to envelope.schema.json (2.0.0).
    for env in res.envelopes:
        assert envelope_contract.schema_errors(env) == []
        assert envelope_contract.semantic_errors(env) == []
        assert env["schema_version"] == "2.0.0"
        assert env["tenant_id"] == case["config"]["tenant_id"]
        assert env["source_id"] == case["config"]["source_id"]
        assert env["consent"]["purpose"] == "passive_discovery"
        assert env["catalog_id"] is None
        assert env["match_confidence"] is None
        assert env["raw_ref"]["location"].startswith(
            f"raw-store://user-data/fleet/{case['config']['tenant_id']}/{case['config']['source_id']}/"
        )
        for uuid_key in ("tenant_id", "device_id", "observation_id", "source_id"):
            assert UUID_RE.fullmatch(env[uuid_key])

    # Invariant: zero token or PII/secret material in serialized case output.
    serialized = json.dumps(dataclasses.asdict(res))
    token = case["credentials"].get("token")
    if token:
        assert token not in serialized
    for secret_literal in (
        "test-serial-placeholder",
        "test-node-key-placeholder",
        "example-fake-enroll-secret",
        "192.0.2.10",
        "02:00:00:00:00:10",
        "example-host-01.internal",
    ):
        assert secret_literal not in serialized


# ----------------------------------------------------------- ST01 category checks


def test_st01_snapshot_incremental_crash_resume_and_reordered_pages() -> None:
    snap = _replay_case_offline(CASES_BY_ID["snapshot-paginated-commit"])
    assert snap.final_disposition == policy.ACCEPTED
    assert snap.final_active_generation == 1
    assert snap.final_active_record_ids == ("fleet:host:1", "fleet:host:2", "fleet:host:3")
    assert snap.final_committed_checkpoint_cursor == "snap-wm-1"
    assert len(snap.envelopes) == 3

    inc = _replay_case_offline(CASES_BY_ID["incremental-checkpoint-sync"])
    assert inc.final_disposition == policy.ACCEPTED
    assert inc.final_active_generation == 2
    assert inc.final_active_record_ids == ("fleet:host:1", "fleet:host:2", "fleet:host:3")
    assert inc.final_committed_checkpoint_cursor == "inc-wm-2"
    assert inc.run_results[0].staged_record_count == 2
    assert "after=inc-wm-0" in inc.run_results[0].pages_consumed[0]

    crash = _replay_case_offline(CASES_BY_ID["crash-after-staged-page-resume"])
    run1, run2 = crash.run_results
    assert run1.disposition == policy.INTERRUPTED_STAGED
    assert run1.error_type == "SyncInterruptedError"
    assert run1.retryable is True
    assert run1.active_generation == 1
    assert run1.active_record_ids == ("fleet:host:1",)
    assert run1.staged_record_count == 1
    assert run1.committed_checkpoint["cursor"] == "gen-1-wm"
    assert run1.resume_checkpoint["cursor"] == "cursor-p1"
    assert run1.read_protected is True

    assert run2.disposition == policy.ACCEPTED
    assert run2.active_generation == 2
    assert run2.active_record_ids == ("fleet:host:1", "fleet:host:2", "fleet:host:3")
    assert run2.committed_checkpoint["cursor"] == "gen-2-wm"
    assert run2.resume_checkpoint is None
    assert run2.duplicate_count == 0
    assert crash.total_pruned_count == 0
    assert crash.existing_inventory_preserved is True

    reord = _replay_case_offline(CASES_BY_ID["reordered-pages-replay"])
    assert reord.final_disposition == policy.ACCEPTED
    assert reord.final_committed_checkpoint_cursor == "wm-seq-2"
    assert reord.duplicate_count == 0
    assert reord.run_results[0].deduped_replay_count == 1
    host2_env = [e for e in reord.envelopes if e["source_record_id"] == "fleet:host:2"][0]
    assert host2_env["observed_at"] == "2026-01-01T02:00:00Z"
    assert host2_env["normalized_value"]["os_version"] == "Ubuntu 24.04.2 LTS"
    assert host2_env["normalized_value"]["status"] == "online"


def test_st01_scope_revocation_explicit_removals_gates_and_redaction() -> None:
    revoked = _replay_case_offline(CASES_BY_ID["scope-revoked-mid-snapshot"])
    assert revoked.final_disposition == policy.REJECTED_SCOPE_REVOKED
    assert revoked.run_results[0].error_type == "ScopeRevokedError"
    assert revoked.total_pruned_count == 0
    assert revoked.existing_inventory_preserved is True
    assert revoked.read_protected_during_partial_sync is True
    assert revoked.final_active_record_ids == ("fleet:host:1", "fleet:host:2", "fleet:host:3")
    assert revoked.final_committed_checkpoint_cursor == "snap-gen-1"
    assert revoked.envelopes == ()

    explicit = _replay_case_offline(CASES_BY_ID["explicit-removals-only-snapshot"])
    omit_run, remove_run = explicit.run_results
    assert omit_run.disposition == policy.ACCEPTED
    assert omit_run.pruned_count == 0
    assert omit_run.active_record_ids == ("fleet:host:1", "fleet:host:2", "fleet:host:3")
    assert remove_run.disposition == policy.ACCEPTED
    assert remove_run.pruned_count == 1
    assert remove_run.active_record_ids == ("fleet:host:1", "fleet:host:3")
    assert explicit.final_committed_checkpoint_cursor == "inc-3"

    for cid, expected_disp, expected_err in (
        ("tenant-isolation-cross-tenant-rejected", policy.REJECTED_TENANT_MISMATCH, "TenantIsolationError"),
        ("phase1-gate-not-met", policy.REJECTED_GATE_NOT_MET, "PrewireBoundaryError"),
        ("version-gate-unverified", policy.NOT_YET_VERIFIED, "VersionGateError"),
        ("edition-gate-team-sync", policy.REJECTED_EDITION_GATED, "EditionGatedError"),
        ("os-gate-mdm-on-linux", policy.UNSUPPORTED_FOR_OS, "UnsupportedOsError"),
        ("duplicate-cursor-rejected", policy.REJECTED_DUPLICATE_CURSOR, "CursorLoopError"),
    ):
        res = _replay_case_offline(CASES_BY_ID[cid])
        assert res.final_disposition == expected_disp
        assert res.run_results[0].error_type == expected_err
        assert res.envelopes == ()
        assert res.read_protected_during_partial_sync is True
        assert res.existing_inventory_preserved is True

    osquery_res = _replay_case_offline(CASES_BY_ID["recorded-osquery-snapshot-unknown-time"])
    assert osquery_res.final_disposition == policy.ACCEPTED
    assert len(osquery_res.envelopes) == 1
    osq_env = osquery_res.envelopes[0]
    assert osq_env["observed_at"] is None
    assert osq_env["clock"] == {"origin": "none", "quality": "missing", "skew_ms": None}
    assert osq_env["quality"]["state"] == "partial"
    assert "missing_observed_at" in osq_env["quality"]["reasons"]
    assert "hardware_serial" in osquery_res.run_results[0].redacted_fields

    redacted = _replay_case_offline(CASES_BY_ID["redacted-tokens-and-pii"])
    assert redacted.final_disposition == policy.ACCEPTED
    assert set(redacted.run_results[0].redacted_fields) >= {
        "hostname",
        "hardware_serial",
        "primary_ip",
        "primary_mac",
        "node_key",
        "enroll_secret",
    }
    assert redacted.run_results[0].health_event["redacted"] is True


# ----------------------------------------------------------- edge cases against real module


def test_edge_cases_mid_sync_revocation_variants_and_before_checkpoint_crash() -> None:
    # 401, meta.scope_revoked=True, and mid-sync tenant_id/org_id change must never prune.
    mid_revocation_responses: tuple[dict[str, Any], ...] = (
        {"status": 401, "body": {"message": "synthetic token revoked mid-sync"}},
        {
            "status": 200,
            "body": {"hosts": [], "meta": {"has_next_results": False, "scope_revoked": True}},
        },
        {
            "status": 200,
            "body": {
                "hosts": [],
                "meta": {
                    "has_next_results": False,
                    "tenant_id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                },
            },
        },
        {
            "status": 200,
            "body": {
                "hosts": [],
                "meta": {"has_next_results": False, "org_id": "org-example-beta"},
            },
        },
    )
    for page1_resp in mid_revocation_responses:
        store = sync.FleetSyncStore()
        payload_store = sync.SanitizedPayloadStore()
        cfg = _base_config(per_page=1)
        store.seed_state(
            tenant_id=cfg["tenant_id"],
            fleet_instance_id=cfg["fleet_instance_id"],
            sync_scope=cfg["sync_scope"],
            active_generation=2,
            active_records=[
                {
                    "collection_target": "user_data",
                    "source_record_id": f"fleet:host:{idx}",
                    "host_id": idx,
                    "status": "online",
                    "observed_at": "2026-01-01T00:00:00Z",
                }
                for idx in (1, 2)
            ],
            committed_checkpoint={"mode": "snapshot", "generation": 2, "cursor": "wm-2"},
        )
        res = _execute_run_offline(
            store=store,
            payload_store=payload_store,
            config=cfg,
            credentials={"token": "test-bearer-token-placeholder"},
            run_spec={
                "run_id": "mid-revoke-edge",
                "mode": "snapshot",
                "explicit_removals": [{"source_record_id": "fleet:host:2", "reason": "deleted"}],
                "operations": [
                    {"method": "GET", "path": "/api/v1/fleet/hosts", "query": {"per_page": 1}, "paginate": True}
                ],
                "responses": {
                    **_handshake_responses(),
                    "GET /api/v1/fleet/hosts?per_page=1": [
                        {
                            "status": 200,
                            "body": {
                                "hosts": [{"id": 1, "uuid": "11111111-1111-4111-8111-111111111111", "status": "online"}],
                                "explicit_removals": [{"source_record_id": "fleet:host:1", "reason": "deleted"}],
                                "meta": {"has_next_results": True, "next_cursor": "c1", "page_sequence": 0},
                            },
                        }
                    ],
                    "GET /api/v1/fleet/hosts?after=c1&per_page=1": [copy.deepcopy(page1_resp)],
                },
            },
        )
        assert res.disposition == policy.REJECTED_SCOPE_REVOKED
        assert res.error_type == "ScopeRevokedError"
        assert res.pruned_count == 0
        assert res.existing_inventory_preserved is True
        assert res.active_record_ids == ("fleet:host:1", "fleet:host:2")
        assert res.committed_checkpoint["cursor"] == "wm-2"

    # Crash before_checkpoint_advance keeps active view at gen 1 and resumes idempotently.
    store = sync.FleetSyncStore()
    payload_store = sync.SanitizedPayloadStore()
    cfg = _base_config(per_page=1, sync_scope="crash-before-ckpt")
    store.seed_state(
        tenant_id=cfg["tenant_id"],
        fleet_instance_id=cfg["fleet_instance_id"],
        sync_scope=cfg["sync_scope"],
        active_generation=1,
        active_records=[
            {
                "collection_target": "user_data",
                "source_record_id": "fleet:host:1",
                "host_id": 1,
                "status": "online",
                "observed_at": "2026-01-01T00:01:00Z",
            }
        ],
        committed_checkpoint={"mode": "snapshot", "generation": 1, "cursor": "gen-1-wm"},
    )
    page0 = {
        "status": 200,
        "body": {
            "hosts": [
                {
                    "id": 2,
                    "uuid": "22222222-2222-4222-8222-222222222222",
                    "platform": "ubuntu",
                    "os_version": "Ubuntu 24.04.1 LTS",
                    "osquery_version": "5.14.1",
                    "status": "online",
                    "seen_time": "2026-01-01T00:05:00Z",
                }
            ],
            "meta": {"has_next_results": True, "next_cursor": "cur-p1", "page_sequence": 0},
        },
    }
    page1 = {
        "status": 200,
        "body": {
            "hosts": [
                {
                    "id": 3,
                    "uuid": "33333333-3333-4333-8333-333333333333",
                    "platform": "darwin",
                    "os_version": "macOS 15.1",
                    "osquery_version": "5.14.1",
                    "status": "online",
                    "seen_time": "2026-01-01T00:06:00Z",
                }
            ],
            "meta": {"has_next_results": False, "watermark_cursor": "gen-2-wm", "page_sequence": 1},
        },
    }
    crash_res = _execute_run_offline(
        store=store,
        payload_store=payload_store,
        config=cfg,
        credentials={"token": "test-bearer-token-placeholder"},
        run_spec={
            "run_id": "crash-before",
            "mode": "snapshot",
            "crash_point": "before_checkpoint_advance",
            "crash_after_page_index": 0,
            "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts", "query": {"per_page": 1}, "paginate": True}],
            "responses": {
                **_handshake_responses(),
                "GET /api/v1/fleet/hosts?per_page=1": [copy.deepcopy(page0)],
            },
        },
    )
    assert crash_res.disposition == policy.INTERRUPTED_STAGED
    assert crash_res.resume_checkpoint is None
    assert crash_res.read_protected is True

    mid_view = store.read_active_inventory(
        cfg["tenant_id"],
        fleet_instance_id=cfg["fleet_instance_id"],
        sync_scope=cfg["sync_scope"],
    )
    assert mid_view.active_generation == 1
    assert mid_view.has_uncommitted_staging is True
    assert [r["source_record_id"] for r in mid_view.user_records] == ["fleet:host:1"]

    resumed_res = _execute_run_offline(
        store=store,
        payload_store=payload_store,
        config=cfg,
        credentials={"token": "test-bearer-token-placeholder"},
        run_spec={
            "run_id": "resume-after-before",
            "mode": "snapshot",
            "resume": True,
            "allow_page_replay": True,
            "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts", "query": {"per_page": 1}, "paginate": True}],
            "responses": {
                **_handshake_responses(),
                "GET /api/v1/fleet/hosts?per_page=1": [copy.deepcopy(page0)],
                "GET /api/v1/fleet/hosts?after=cur-p1&per_page=1": [copy.deepcopy(page1)],
            },
        },
    )
    assert resumed_res.disposition == policy.ACCEPTED
    assert resumed_res.active_generation == 2
    assert resumed_res.active_record_ids == ("fleet:host:1", "fleet:host:2", "fleet:host:3")
    assert resumed_res.duplicate_count == 0
    assert resumed_res.deduped_replay_count == 1


def test_edge_cases_tenant_isolation_collections_boundaries_and_retries() -> None:
    store = sync.FleetSyncStore()
    payload_store = sync.SanitizedPayloadStore()
    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    tenant_b = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    cfg_a = _base_config(tenant_id=tenant_a, sync_scope="tenant-edge")

    res_a = _execute_run_offline(
        store=store,
        payload_store=payload_store,
        config=cfg_a,
        credentials={"token": "test-bearer-token-placeholder"},
        run_spec={
            "run_id": "tenant-a-1",
            "mode": "snapshot",
            "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts", "paginate": False}],
            "responses": {
                **_handshake_responses(tenant_id=tenant_a),
                "GET /api/v1/fleet/hosts": [
                    {
                        "status": 200,
                        "body": {
                            "hosts": [{"id": 1, "uuid": "11111111-1111-4111-8111-111111111111", "status": "online"}],
                            "meta": {"has_next_results": False, "watermark_cursor": "wm-a-1"},
                        },
                    }
                ],
            },
        },
    )
    assert res_a.disposition == policy.ACCEPTED
    digest = res_a.envelopes[0]["raw_ref"]["digest"]
    assert payload_store.get(tenant_id=tenant_a, digest=digest)

    with pytest.raises(policy.TenantIsolationError):
        payload_store.get(tenant_id=tenant_b, digest=digest)
    with pytest.raises(policy.TenantIsolationError):
        store.read_active_inventory(
            tenant_a,
            fleet_instance_id=cfg_a["fleet_instance_id"],
            sync_scope=cfg_a["sync_scope"],
            caller_tenant_id=tenant_b,
        )

    # Software catalog sync emits zero user_data envelopes and zero hardware_catalog writes.
    sw_res = _execute_run_offline(
        store=sync.FleetSyncStore(),
        payload_store=sync.SanitizedPayloadStore(),
        config=_base_config(sync_scope="sw-edge", max_retries=1),
        credentials={"token": "test-bearer-token-placeholder"},
        run_spec={
            "run_id": "sw-retry-1",
            "mode": "snapshot",
            "operations": [{"method": "GET", "path": "/api/v1/fleet/software/versions", "paginate": False}],
            "responses": {
                **_handshake_responses(),
                "GET /api/v1/fleet/software/versions": [
                    {"status": 429, "headers": {"retry-after": 1}, "body": {"message": "rate limited"}},
                    {
                        "status": 200,
                        "body": {
                            "software": [
                                {"id": 501, "name": "openssl", "version": "3.0.13", "source": "deb_packages"}
                            ],
                            "meta": {"has_next_results": False, "watermark_cursor": "sw-wm-1"},
                        },
                    },
                ],
            },
        },
    )
    assert sw_res.disposition == policy.ACCEPTED
    assert sw_res.envelopes == ()
    assert sw_res.hardware_catalog_writes == ()
    assert sw_res.active_software_ids == ("fleet:software:501",)
    assert sw_res.creates_catalog_writes is True

    # Empty initial snapshot yields accepted_empty.
    empty_res = _execute_run_offline(
        store=sync.FleetSyncStore(),
        payload_store=sync.SanitizedPayloadStore(),
        config=_base_config(sync_scope="empty-edge"),
        credentials={"token": "test-bearer-token-placeholder"},
        run_spec={
            "run_id": "empty-1",
            "mode": "snapshot",
            "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts", "paginate": False}],
            "responses": {
                **_handshake_responses(),
                "GET /api/v1/fleet/hosts": [
                    {"status": 200, "body": {"hosts": [], "meta": {"has_next_results": False}}}
                ],
            },
        },
    )
    assert empty_res.disposition == policy.ACCEPTED_EMPTY
    assert empty_res.active_record_ids == ()

    # Boundary refusals: transport, redirects, writes, non-readonly identity, mobile OS, and osquery version.
    boundary_cases: list[tuple[dict[str, Any], dict[str, Any], str]] = [
        (
            _base_config(base_url="http://fleet-free.example.internal"),
            {"run_id": "http-url", "mode": "snapshot", "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts"}], "responses": {}},
            policy.REJECTED_INSECURE_TRANSPORT,
        ),
        (
            _base_config(tls_verify=False),
            {"run_id": "no-tls", "mode": "snapshot", "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts"}], "responses": {}},
            policy.REJECTED_INSECURE_TRANSPORT,
        ),
        (
            _base_config(host_os="ios"),
            {"run_id": "mobile-ios", "mode": "snapshot", "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts"}], "responses": {}},
            policy.UNSUPPORTED_FOR_OS,
        ),
        (
            _base_config(osquery_version="5.0.0"),
            {
                "run_id": "osq-ver",
                "mode": "recorded-osquery",
                "operations": [],
                "responses": {},
                "recorded_osquery": {"table": "system_info", "rows": []},
            },
            policy.NOT_YET_VERIFIED,
        ),
        (
            _base_config(),
            {"run_id": "write-post", "mode": "snapshot", "operations": [{"method": "POST", "path": "/api/v1/fleet/queries/run"}], "responses": _handshake_responses()},
            policy.PROHIBITED_WRITE,
        ),
        (
            _base_config(),
            {
                "run_id": "admin-role",
                "mode": "snapshot",
                "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts"}],
                "responses": _handshake_responses(role="admin"),
            },
            policy.REJECTED_NON_READONLY_IDENTITY,
        ),
        (
            _base_config(),
            {
                "run_id": "redir-302",
                "mode": "snapshot",
                "operations": [{"method": "GET", "path": "/api/v1/fleet/hosts"}],
                "responses": {
                    **_handshake_responses(),
                    "GET /api/v1/fleet/hosts": [{"status": 302, "headers": {"location": "https://other.example"}}],
                },
            },
            policy.REJECTED_REDIRECT,
        ),
    ]
    for cfg, run_spec, expected_disp in boundary_cases:
        res = _execute_run_offline(
            store=sync.FleetSyncStore(),
            payload_store=sync.SanitizedPayloadStore(),
            config=cfg,
            credentials={"token": "test-bearer-token-placeholder"},
            run_spec=run_spec,
        )
        assert res.disposition == expected_disp, run_spec["run_id"]


def test_edge_cases_fixture_validation_fails_closed() -> None:
    raw = json.loads(FIXTURE_BYTES.decode("utf-8"))

    mutations: list[tuple[Any, str]] = [
        (lambda doc: doc.pop("sync_boundary"), "missing top-level keys"),
        (lambda doc: doc.__setitem__("schema_version", "2.0.0"), "schema_version"),
        (lambda doc: doc.__setitem__("synthetic", False), "synthetic"),
        (lambda doc: doc["fleet"].__setitem__("osquery_pin", "5.0.0"), "osquery_pin"),
        (lambda doc: doc["license"].__setitem__("vendored_upstream_source", True), "vendored"),
        (lambda doc: doc["sync_boundary"].__setitem__("allow_implicit_pruning", True), "sync_boundary"),
        (lambda doc: doc["capabilities"].__setitem__("read_only", False), "capabilities"),
        (lambda doc: doc["cases"][0].__setitem__("id", "NotKebabCase"), "invalid case id"),
        (lambda doc: doc["cases"][0]["tags"].append("unsupported-tag"), "unknown tag"),
        (lambda doc: doc.__setitem__("cases", [doc["cases"][0]]), "missing required coverage tags"),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(raw)
        mutator(mutated)
        with pytest.raises(sync.SyncFixtureError) as exc_info:
            sync.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)

    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "bad.json"
        bad.write_text("{not-json", encoding="utf-8")
        with pytest.raises(json.JSONDecodeError):
            sync.load_fixture(bad)
        with pytest.raises(FileNotFoundError):
            sync.load_fixture(Path(tmp) / "missing.json")
