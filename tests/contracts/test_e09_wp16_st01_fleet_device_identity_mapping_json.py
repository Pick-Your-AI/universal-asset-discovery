"""Offline contract tests for UAD-E09-WP16-T01-ST01 (#685).

Replays every planned synthetic case in
``tests/fixtures/uad/fleet-osquery/fleet-device-identity-mapping.json`` against
the real implementation at
``collectors/fleet/fleet-device-identity-mapping/e09_wp16_fleet_device_identity_mapping.py``
and policy module at
``collectors/fleet/fleet-device-identity-mapping/e09_wp16_fleet_device_identity_mapping_policy.py``:

- Verifies deliverable paths, globally unique basename, zero unwanted
  ``__init__.py`` files, stdlib-only offline imports, zero real secrets, and
  deterministic SHA-256 fixture digest matching the contract doc.
- Replays all 19 planned fixture cases (positive preserved links, authorized E07
  enrollments, shared hostnames/serials, recycled host IDs, multi-server teams,
  tenant isolation, unresolved bindings, partial batches, E07 marker gates,
  edition/phase-1/write/version/OS gates, and secret redaction) under mocked
  offline I/O, socket, and subprocess guards.
- Verifies ST01 invariants and edge cases against the real module:
  * Deleted/re-enrolled hosts and recycled ``host_id`` values never collapse
  * Shared hostnames and hardware serials never collapse; heuristic-only matches
    fail closed as ``rejected_unverified_signal``
  * Preexisting active approved bindings survive inventory refresh unchanged
  * Scoped HMAC-SHA256 installation tokens isolate tenants, Fleet servers, and
    teams
  * ``schemas/observations/v1.json`` alignment and ``user_data`` three-collection
    separation (refused outcomes cannot emit observation envelopes)
  * Pre-wire transport/credential/write/version/edition/OS/E07 gates and
    redaction boundaries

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
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "collectors" / "fleet").is_dir(), "collectors/fleet marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "fleet-osquery" / "fleet-device-identity-mapping.json"
)
MAPPING_DIR = ROOT / "collectors" / "fleet" / "fleet-device-identity-mapping"
POLICY_PATH = MAPPING_DIR / "e09_wp16_fleet_device_identity_mapping_policy.py"
MODULE_PATH = MAPPING_DIR / "e09_wp16_fleet_device_identity_mapping.py"
PARENT_TEST_PATH = MAPPING_DIR / "test_e09_wp16_fleet_device_identity_mapping.py"
NOTICE_PATH = MAPPING_DIR / "NOTICE.md"
DOC_PATH = ROOT / "docs" / "planning" / "fleet-osquery" / "fleet-device-identity-mapping.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E09-WP16-T01-ST01.md"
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


policy = _load_module("e09_wp16_fleet_device_identity_mapping_policy", POLICY_PATH)
mapper = _load_module("e09_wp16_fleet_device_identity_mapping", MODULE_PATH)

EXPECTED_CASE_IDS = (
    "preserved-approved-link-survives-refresh",
    "authorized-e07-enrollment-new-device",
    "shared-hostname-and-serial-do-not-collapse",
    "hostname-and-serial-alone-refused",
    "deleted-and-reenrolled-host-recycled-id-new-uuid",
    "recycled-host-id-without-enrollment-refused",
    "multi-server-teams-isolated-mappings",
    "tenant-mismatch-handshake-rejected",
    "tenant-mismatch-binding-isolated",
    "unresolved-binding-no-enrollment",
    "partial-batch-approved-and-unresolved",
    "e07-enrollment-expired-marker-denied",
    "e07-enrollment-replayed-marker-denied",
    "free-edition-team-filter-gated",
    "phase1-gate-not-passed-rejected",
    "prohibited-enroll-secret-read-rejected",
    "unverified-fleet-version-rejected",
    "unsupported-osquery-table-for-os",
    "redacted-tokens-and-osquery-evidence",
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

SYNTHETIC_MARKERS = ("synthetic", "example", "placeholder", "fake", "test")
UUID_RE = re.compile(r"^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$")

FIXTURE_BYTES: bytes = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = mapper.load_fixture(FIXTURE_PATH)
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
        return mapper.collect(case)


def _markdown_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _base_server(
    hosts: list[dict[str, Any]],
    *,
    fleet_instance_id: str = "fleet-srv-alpha",
    org_id: str = "org-synthetic-alpha",
    tenant_id: str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    edition: str = "free",
    team_id: int | None = None,
    allowed_team_ids: list[int] | None = None,
    extra_ops: list[dict[str, Any]] | None = None,
    host_response_override: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build a synthetic Fleet server entry for real-module edge-case tests."""
    if allowed_team_ids is None:
        allowed_team_ids = [team_id] if team_id is not None else []
    query = {"team_id": team_id} if team_id is not None else None
    path_key = f"/api/v1/fleet/hosts?team_id={team_id}" if team_id is not None else "/api/v1/fleet/hosts"
    user = (
        {"id": 101, "api_only": True, "global_role": None, "teams": [{"id": team_id, "role": "observer"}]}
        if team_id is not None
        else {"id": 1, "api_only": True, "global_role": "observer", "teams": []}
    )
    ops = extra_ops
    if ops is None:
        op: dict[str, Any] = {"method": "GET", "path": "/api/v1/fleet/hosts"}
        if query:
            op["query"] = query
        ops = [op]
    return {
        "config": {
            "fleet_instance_id": fleet_instance_id,
            "org_id": org_id,
            "base_url": f"https://{fleet_instance_id}.example.internal",
            "expected_edition": edition,
            "allowed_team_ids": allowed_team_ids,
            "team_scope_required": bool(allowed_team_ids),
            "tls_verify": True,
            "operator_dns_resolved": True,
            "token": "synthetic-test-token-placeholder",
        },
        "operations": ops,
        "responses": {
            "GET /api/v1/fleet/version": [
                {"status": 200, "body": {"version": "4.62.0", "edition": edition}}
            ],
            "GET /api/v1/fleet/me": [
                {"status": 200, "body": {"tenant_id": tenant_id, "org_id": org_id, "user": user}}
            ],
            f"GET {path_key}": host_response_override or [{"status": 200, "body": {"hosts": hosts}}],
        },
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
        ROOT / "collectors" / "fleet",
        MAPPING_DIR,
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

    for case in CASES:
        for srv in case["servers"]:
            token = (srv.get("config") or {}).get("token")
            if token:
                lowered = token.lower()
                assert any(m in lowered for m in SYNTHETIC_MARKERS), (
                    f"{case['id']}: server token lacks synthetic marker"
                )
        for enr in case["enrollments"]:
            marker = enr.get("marker")
            if marker:
                lowered = marker.lower()
                assert any(m in lowered for m in SYNTHETIC_MARKERS), (
                    f"{case['id']}: enrollment marker lacks synthetic marker"
                )


def test_fixture_metadata_boundary_digest_and_st01_coverage() -> None:
    assert FIXTURE["schema_version"] == "1.0.0"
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
    assert FIXTURE["identity_boundary"] == {
        "trust_hostname_alone": False,
        "trust_hardware_serial_alone": False,
        "e07_enrollment_gate_required": True,
        "collection_target": "user_data",
    }

    case_ids = tuple(case["id"] for case in CASES)
    assert case_ids == EXPECTED_CASE_IDS
    assert len(case_ids) == len(set(case_ids))

    seen_tags = {tag for case in CASES for tag in case["tags"]}
    assert mapper.REQUIRED_TAGS <= seen_tags

    digest_1 = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    digest_2 = mapper.fixture_digest(FIXTURE_PATH)
    assert digest_1 == digest_2
    assert len(digest_1) == 64

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "fleet-device-identity-mapping.json" in prompt_text
    assert _markdown_block(doc_text, "FIXTURE DIGEST") == f"sha256: {digest_1}"
    assert _markdown_block(doc_text, "CASE TABLE") == mapper.render_case_table(FIXTURE)
    assert _markdown_block(doc_text, "BOUNDARY TABLE") == mapper.render_boundary_table()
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
        run_1 = mapper.replay(FIXTURE)
        run_2 = mapper.replay(FIXTURE)
    assert run_1 == run_2
    assert len(run_1) == len(EXPECTED_CASE_IDS)


# ----------------------------------------------------------- parametrized fixture replay


@pytest.mark.parametrize("case_id", EXPECTED_CASE_IDS)
def test_replay_fixture_case_and_enforce_st01_invariants(case_id: str) -> None:
    case = CASES_BY_ID[case_id]
    expected = case["expected"]

    result = _collect_offline(case)
    assert result.case_id == case_id
    assert result.tenant_id == case["mapping_config"]["tenant_id"]
    assert result.disposition == expected["disposition"], (case_id, result.detail)
    assert result.error_type == expected["error_type"], case_id
    assert result.mapped_count == expected["mapped_count"], case_id
    assert result.preserved_count == expected["preserved_count"], case_id
    assert result.new_enrollment_count == expected["new_enrollment_count"], case_id
    assert result.unresolved_count == expected["unresolved_count"], case_id
    assert result.refused_count == expected["refused_count"], case_id
    assert list(result.device_uuids) == expected["device_uuids"], case_id
    assert list(result.mapping_statuses) == expected["mapping_statuses"], case_id
    assert list(result.requests_made) == expected["requests_made"], case_id
    assert list(result.dropped_fields) == expected["dropped_fields"], case_id

    # Health event invariants.
    health = result.health_event
    assert health["schema_version"] == "1.0.0"
    assert health["case_id"] == case_id
    assert health["tenant_id"] == result.tenant_id
    assert health["status"] == expected["health_status"], case_id
    assert health["disposition"] == expected["disposition"]
    assert health["error_type"] == expected["error_type"]
    assert health["mapped_count"] == expected["mapped_count"]
    assert health["unresolved_count"] == expected["unresolved_count"]
    assert health["refused_count"] == expected["refused_count"]
    assert health["redacted"] is True

    # Read-only REST surface invariant: never issue non-GET or prohibited paths.
    for req in result.requests_made:
        _, req_part = req.split(":", 1)
        method, path_part = req_part.split(" ", 1)
        assert method == "GET"
        lowered_path = path_part.lower()
        assert lowered_path.startswith(policy.FLEET_API_PREFIX)
        assert not any(tok in lowered_path for tok in policy._PROHIBITED_PATH_TOKENS)

    # Zero secret tokens or E07 markers anywhere in serialized outcome/health output.
    serialized = json.dumps(dataclasses.asdict(result))
    for srv in case["servers"]:
        token = (srv.get("config") or {}).get("token")
        if token:
            assert token not in serialized, case_id
    for enr in case["enrollments"]:
        marker = enr.get("marker")
        if marker:
            assert marker not in serialized, case_id

    # Every host outcome stays strictly in user_data and yields valid UUIDs when mapped.
    for outcome in result.outcomes:
        assert outcome.collection_target == "user_data"
        assert len(outcome.scoped_token) == 64
        if outcome.device_uuid is not None:
            assert UUID_RE.fullmatch(outcome.device_uuid)
        else:
            assert outcome.mapping_status.startswith("refused_")

    # Observation admission & three-collection separation invariant.
    if result.disposition in {policy.ACCEPTED, policy.ACCEPTED_PARTIAL}:
        schema = json.loads(OBSERVATION_SCHEMA_PATH.read_text(encoding="utf-8"))
        envelopes = mapper.build_observations(
            result,
            source_id="10000000-0000-4000-8000-000000000001",
            observed_at="2026-01-01T00:05:00Z",
            ingested_at="2026-01-01T00:05:01Z",
        )
        assert len(envelopes) == result.mapped_count
        expected_quality = "partial" if result.disposition == policy.ACCEPTED_PARTIAL else "observed"
        for env in envelopes:
            assert set(schema["required"]) <= set(env)
            assert set(env) <= set(schema["properties"])
            assert env["schema_version"] == "1.0.0"
            assert env["catalog_id"] is None
            assert env["match_confidence"] is None
            assert env["normalized_value"]["collection_target"] == "user_data"
            assert env["source_record_id"].startswith("fleet:identity:")
            assert env["quality"]["state"] == expected_quality
            for uuid_key in ("source_id", "device_id", "observation_id"):
                assert UUID_RE.fullmatch(env[uuid_key])
    else:
        assert result.mapped_count == 0
        assert result.device_uuids == ()
        with pytest.raises(mapper.IdentityFixtureError):
            mapper.build_observations(
                result,
                source_id="10000000-0000-4000-8000-000000000001",
                observed_at="2026-01-01T00:05:00Z",
                ingested_at="2026-01-01T00:05:01Z",
            )


# ----------------------------------------------------------- ST01 category checks


def test_st01_approved_links_reenrollment_shared_names_and_multi_server_isolation() -> None:
    preserved = _collect_offline(CASES_BY_ID["preserved-approved-link-survives-refresh"])
    assert preserved.disposition == policy.ACCEPTED
    assert preserved.device_uuids == ("11111111-1111-4111-8111-111111111111",)
    assert preserved.mapping_statuses == (policy.MAPPING_PRESERVED_APPROVED,)
    assert preserved.outcomes[0].binding_id == "bind-alpha-10-42"
    assert preserved.outcomes[0].untrusted_signals_ignored == ("hardware_serial", "hostname")
    assert preserved.outcomes[0].osquery_evidence is not None
    assert preserved.outcomes[0].osquery_evidence["table"] == "system_info"
    assert preserved.outcomes[0].osquery_evidence["osquery_pin"] == "5.14.1"
    assert "hardware_serial" not in preserved.outcomes[0].osquery_evidence["rows"][0]

    enrolled = _collect_offline(CASES_BY_ID["authorized-e07-enrollment-new-device"])
    assert enrolled.disposition == policy.ACCEPTED
    assert enrolled.device_uuids == ("22222222-2222-4222-8222-222222222222",)
    assert enrolled.mapping_statuses == (policy.MAPPING_NEWLY_ENROLLED,)
    assert enrolled.outcomes[0].enrollment_id == "enroll-alpha-77"
    assert enrolled.outcomes[0].osquery_evidence is not None
    assert enrolled.outcomes[0].osquery_evidence["table"] == "osquery_info"

    shared = _collect_offline(CASES_BY_ID["shared-hostname-and-serial-do-not-collapse"])
    assert shared.disposition == policy.ACCEPTED
    assert shared.mapped_count == 2
    assert len(set(shared.device_uuids)) == 2
    assert len({o.scoped_token for o in shared.outcomes}) == 2
    assert shared.mapping_statuses == (
        policy.MAPPING_PRESERVED_APPROVED,
        policy.MAPPING_NEWLY_ENROLLED,
    )

    reenrolled = _collect_offline(CASES_BY_ID["deleted-and-reenrolled-host-recycled-id-new-uuid"])
    assert reenrolled.disposition == policy.ACCEPTED
    assert reenrolled.mapping_statuses == (policy.MAPPING_RE_ENROLLED_NEW_UUID,)
    assert reenrolled.device_uuids == ("33333333-3333-4333-8333-333333333042",)
    assert reenrolled.device_uuids[0] != "11111111-1111-4111-8111-111111111042"
    assert reenrolled.outcomes[0].re_enrollment_of == "enroll-42-old"

    multi = _collect_offline(CASES_BY_ID["multi-server-teams-isolated-mappings"])
    assert multi.disposition == policy.ACCEPTED
    assert multi.mapped_count == 3
    assert len(set(multi.device_uuids)) == 3
    assert len({o.scoped_token for o in multi.outcomes}) == 3
    alpha_t10 = next(
        o for o in multi.outcomes if o.fleet_instance_id == "fleet-srv-alpha" and o.team_id == 10
    )
    alpha_t20 = next(
        o for o in multi.outcomes if o.fleet_instance_id == "fleet-srv-alpha" and o.team_id == 20
    )
    beta_t10 = next(
        o for o in multi.outcomes if o.fleet_instance_id == "fleet-srv-beta" and o.team_id == 10
    )
    assert alpha_t10.host_id == beta_t10.host_id == 42
    assert alpha_t10.team_id == beta_t10.team_id == 10
    assert alpha_t10.device_uuid != beta_t10.device_uuid
    assert alpha_t10.scoped_token != beta_t10.scoped_token
    assert alpha_t10.device_uuid != alpha_t20.device_uuid


def test_st01_refusals_tenant_isolation_e07_gates_and_boundaries() -> None:
    heuristic = _collect_offline(CASES_BY_ID["hostname-and-serial-alone-refused"])
    assert heuristic.disposition == policy.REJECTED_UNVERIFIED_SIGNAL
    assert heuristic.error_type == "UntrustedIdentitySignalError"
    assert heuristic.mapping_statuses == (policy.MAPPING_REFUSED_UNTRUSTED_HEURISTIC,)
    assert heuristic.device_uuids == ()

    recycled = _collect_offline(CASES_BY_ID["recycled-host-id-without-enrollment-refused"])
    assert recycled.disposition == policy.REJECTED_UNRESOLVED_BINDING
    assert recycled.error_type == "UnresolvedBindingError"
    assert recycled.unresolved_count == 1
    assert "recycled Fleet host_id 42" in recycled.outcomes[0].detail

    unlinked = _collect_offline(CASES_BY_ID["unresolved-binding-no-enrollment"])
    assert unlinked.disposition == policy.REJECTED_UNRESOLVED_BINDING
    assert unlinked.error_type == "UnresolvedBindingError"
    assert unlinked.unresolved_count == 1

    partial = _collect_offline(CASES_BY_ID["partial-batch-approved-and-unresolved"])
    assert partial.disposition == policy.ACCEPTED_PARTIAL
    assert partial.error_type == "UnresolvedBindingError"
    assert partial.mapped_count == 1
    assert partial.unresolved_count == 1
    assert partial.refused_count == 1
    assert partial.device_uuids == ("11111111-1111-4111-8111-111111111111",)
    assert partial.mapping_statuses == (
        policy.MAPPING_PRESERVED_APPROVED,
        policy.MAPPING_REFUSED_UNRESOLVED_BINDING,
    )

    hs_mismatch = _collect_offline(CASES_BY_ID["tenant-mismatch-handshake-rejected"])
    assert hs_mismatch.disposition == policy.REJECTED_TENANT_MISMATCH
    assert hs_mismatch.error_type == "TenantMismatchError"
    assert hs_mismatch.requests_made == (
        "fleet-srv-alpha:GET /api/v1/fleet/version",
        "fleet-srv-alpha:GET /api/v1/fleet/me",
    )

    binding_mismatch = _collect_offline(CASES_BY_ID["tenant-mismatch-binding-isolated"])
    assert binding_mismatch.disposition == policy.REJECTED_TENANT_MISMATCH
    assert binding_mismatch.error_type == "TenantMismatchError"
    assert binding_mismatch.mapping_statuses == (policy.MAPPING_REFUSED_TENANT_MISMATCH,)
    assert "99999999-9999-4999-8999-bbbbbbbbbbbb" not in json.dumps(
        dataclasses.asdict(binding_mismatch)
    )

    for cid in (
        "e07-enrollment-expired-marker-denied",
        "e07-enrollment-replayed-marker-denied",
    ):
        denied = _collect_offline(CASES_BY_ID[cid])
        assert denied.disposition == policy.REJECTED_ENROLLMENT_DENIED
        assert denied.error_type == "EnrollmentGateError"
        assert denied.mapping_statuses == (policy.MAPPING_REFUSED_ENROLLMENT_DENIED,)

    edition = _collect_offline(CASES_BY_ID["free-edition-team-filter-gated"])
    assert edition.disposition == policy.REJECTED_EDITION_GATED
    assert edition.error_type == "EditionGatedError"

    phase1 = _collect_offline(CASES_BY_ID["phase1-gate-not-passed-rejected"])
    assert phase1.disposition == policy.REJECTED_GATE_NOT_MET
    assert phase1.error_type == "PrewireBoundaryError"
    assert phase1.requests_made == ()

    prohibited = _collect_offline(CASES_BY_ID["prohibited-enroll-secret-read-rejected"])
    assert prohibited.disposition == policy.PROHIBITED_WRITE
    assert prohibited.error_type == "PrewireBoundaryError"
    assert prohibited.requests_made == ()

    for cid in ("unverified-fleet-version-rejected", "unsupported-osquery-table-for-os"):
        unverified = _collect_offline(CASES_BY_ID[cid])
        assert unverified.disposition == policy.NOT_YET_VERIFIED
        assert unverified.error_type == "PrewireBoundaryError"

    redacted = _collect_offline(CASES_BY_ID["redacted-tokens-and-osquery-evidence"])
    assert redacted.disposition == policy.ACCEPTED
    assert redacted.dropped_fields == (
        "board_serial",
        "enroll_secret",
        "hardware_serial",
        "node_key",
    )
    serialized = json.dumps(dataclasses.asdict(redacted))
    for secret_str in (
        "synthetic-test-bearer-token-placeholder",
        "synthetic-node-key-placeholder",
        "synthetic-enroll-secret-placeholder",
        "SYNTHETIC-SER-0010",
        "SYNTHETIC-BOARD-0010",
    ):
        assert secret_str not in serialized


# ----------------------------------------------------------- edge cases against real module


def test_edge_cases_config_transport_and_http_error_boundaries() -> None:
    tenant_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

    # MappingConfig fail-closed branches.
    assert (
        policy.validate_mapping_config(
            policy.MappingConfig(tenant_id=tenant_id, tenant_approved=False)
        ).disposition
        == policy.REJECTED_NOT_APPROVED
    )
    assert (
        policy.validate_mapping_config(
            policy.MappingConfig(tenant_id="not-a-uuid")
        ).disposition
        == policy.REJECTED_INVALID_REQUEST
    )
    assert (
        policy.validate_mapping_config(
            policy.MappingConfig(tenant_id=tenant_id, now="2026-01-01")
        ).disposition
        == policy.REJECTED_INVALID_REQUEST
    )
    for heuristic_kw in ({"allow_hostname_alone": True}, {"allow_serial_alone": True}):
        dec = policy.validate_mapping_config(
            policy.MappingConfig(tenant_id=tenant_id, **heuristic_kw)
        )
        assert not dec.allowed and dec.disposition == policy.REJECTED_UNVERIFIED_SIGNAL

    # ServerConfig transport, DNS, credentials, and scope checks.
    bad_transport_cfgs = (
        policy.ServerConfig("s1", "o1", "http://fleet.example.internal", token="synthetic-test"),
        policy.ServerConfig("s1", "o1", "https://localhost", token="synthetic-test"),
        policy.ServerConfig("s1", "o1", "https://192.0.2.10", token="synthetic-test"),
        policy.ServerConfig("s1", "o1", "https://user:pass@fleet.example.internal", token="synthetic-test"),
        policy.ServerConfig("s1", "o1", "https://fleet.example.internal/subpath", token="synthetic-test"),
        policy.ServerConfig("s1", "o1", "https://fleet.example.internal", tls_verify=False, token="synthetic-test"),
        policy.ServerConfig("s1", "o1", "https://fleet.example.internal", operator_dns_resolved=False, token="synthetic-test"),
    )
    for sc in bad_transport_cfgs:
        dec = policy.validate_server_config(sc)
        assert not dec.allowed and dec.disposition == policy.REJECTED_INSECURE_TRANSPORT

    assert (
        policy.validate_server_config(
            policy.ServerConfig("s1", "o1", "https://fleet.example.internal", token="  ")
        ).disposition
        == policy.REJECTED_CREDENTIALS_MISSING
    )
    assert (
        policy.validate_server_config(
            policy.ServerConfig(
                "s1",
                "o1",
                "https://fleet.example.internal",
                team_scope_required=True,
                allowed_team_ids=(),
                token="synthetic-test",
            )
        ).disposition
        == policy.REJECTED_ORG_SCOPE
    )

    # HTTP fault & status handling on hosts endpoint.
    mc = policy.MappingConfig(tenant_id=tenant_id, now="2026-01-01T00:05:00Z")
    for fault_resp, expected_disp, expected_err in (
        ([{"status": 302, "body": {}}], policy.REJECTED_REDIRECT, "RedirectProhibitedError"),
        ([{"fault": "redirect"}], policy.REJECTED_REDIRECT, "RedirectProhibitedError"),
        ([{"status": 401, "body": {}}], policy.REJECTED_AUTH, "AuthError"),
        ([{"status": 402, "body": {}}], policy.REJECTED_EDITION_GATED, "EditionGatedError"),
        ([{"status": 403, "body": {}}], policy.REJECTED_PERMISSION, "ForbiddenError"),
        ([{"status": 500, "body": {}}], policy.REJECTED_UNEXPECTED_RESULT, "IdentityMappingError"),
    ):
        ledger = mapper.FleetIdentityLedger(tenant_id=tenant_id, now=mc.now)
        res = mapper.FleetIdentityMapper(mc, ledger).execute(
            "http-fault",
            [_base_server([], host_response_override=fault_resp)],
        )
        assert res.disposition == expected_disp
        assert res.error_type == expected_err

    # Empty hosts array fails closed as unresolved binding; out-of-scope team_id fails as org scope.
    empty_res = mapper.FleetIdentityMapper(
        mc, mapper.FleetIdentityLedger(tenant_id=tenant_id, now=mc.now)
    ).execute("empty-hosts", [_base_server([])])
    assert empty_res.disposition == policy.REJECTED_UNRESOLVED_BINDING
    assert empty_res.error_type == "UnresolvedBindingError"

    out_of_scope_res = mapper.FleetIdentityMapper(
        mc, mapper.FleetIdentityLedger(tenant_id=tenant_id, now=mc.now)
    ).execute(
        "team-out-of-scope",
        [
            _base_server(
                [{"id": 11, "team_id": 99, "installation_id": "inst-11"}],
                edition="premium",
                team_id=10,
                allowed_team_ids=[10],
            )
        ],
    )
    assert out_of_scope_res.disposition == policy.REJECTED_ORG_SCOPE
    assert out_of_scope_res.error_type == "ScopeMismatchError"

    # /api/v1/fleet/teams is edition-gated on Free.
    teams_free_res = mapper.FleetIdentityMapper(
        mc, mapper.FleetIdentityLedger(tenant_id=tenant_id, now=mc.now)
    ).execute(
        "teams-free",
        [_base_server([], edition="free", extra_ops=[{"method": "GET", "path": "/api/v1/fleet/teams"}])],
    )
    assert teams_free_res.disposition == policy.REJECTED_EDITION_GATED
    assert teams_free_res.error_type == "EditionGatedError"


def test_edge_cases_ledger_pending_missing_installation_and_e07_gates() -> None:
    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    tenant_b = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    mc = policy.MappingConfig(tenant_id=tenant_a, now="2026-01-01T00:05:00Z")

    # Pending binding cannot resolve to a device_uuid.
    pending_ledger = mapper.FleetIdentityLedger(
        tenant_id=tenant_a,
        now=mc.now,
        existing_bindings=[
            {
                "binding_id": "bind-pending-1",
                "tenant_id": tenant_a,
                "fleet_instance_id": "fleet-srv-alpha",
                "team_id": None,
                "host_id": 200,
                "installation_id": "inst-200",
                "device_uuid": "11111111-1111-4111-8111-111111111200",
                "approval_id": "appr-200",
                "approved_by": "owner-alice",
                "status": "pending",
            }
        ],
    )
    pending_res = mapper.FleetIdentityMapper(mc, pending_ledger).execute(
        "pending-binding",
        [_base_server([{"id": 200, "team_id": None, "installation_id": "inst-200"}])],
    )
    assert pending_res.disposition == policy.REJECTED_UNRESOLVED_BINDING
    assert "pending approval" in pending_res.outcomes[0].detail

    # Missing installation_id: unresolved without heuristic, unverified signal with heuristic.
    no_inst_res = mapper.FleetIdentityMapper(
        mc, mapper.FleetIdentityLedger(tenant_id=tenant_a, now=mc.now)
    ).execute(
        "missing-inst-id",
        [_base_server([{"id": 201, "team_id": None, "hostname": "h201.example.internal"}])],
    )
    assert no_inst_res.disposition == policy.REJECTED_UNRESOLVED_BINDING

    heur_no_inst_res = mapper.FleetIdentityMapper(
        mc, mapper.FleetIdentityLedger(tenant_id=tenant_a, now=mc.now)
    ).execute(
        "missing-inst-id-heuristic",
        [
            _base_server(
                [
                    {
                        "id": 202,
                        "team_id": None,
                        "hostname": "h202.example.internal",
                        "match_by": "hostname",
                    }
                ]
            )
        ],
    )
    assert heur_no_inst_res.disposition == policy.REJECTED_UNVERIFIED_SIGNAL
    assert heur_no_inst_res.error_type == "UntrustedIdentitySignalError"

    # Cross-tenant enrollment fails closed as TenantMismatchError.
    cross_enr = {
        "enrollment_id": "enroll-cross",
        "tenant_id": tenant_b,
        "fleet_instance_id": "fleet-srv-alpha",
        "team_id": None,
        "host_id": 203,
        "installation_id": "inst-203",
        "approval_id": "appr-203",
        "approved_by": "owner-bob",
        "approver_role": "owner",
        "collector_type": "fleet",
        "collector_version": "fleet-v4.62.0",
        "marker": "synthetic-test-marker-placeholder-203",
        "issued_at": "2026-01-01T00:00:00Z",
        "expires_at": "2026-01-01T00:10:00Z",
        "preview_categories": ["device_identity"],
        "accepted_categories": ["device_identity"],
    }
    cross_res = mapper.FleetIdentityMapper(
        mc,
        mapper.FleetIdentityLedger(tenant_id=tenant_a, now=mc.now, enrollments=[cross_enr]),
    ).execute(
        "cross-tenant-enrollment",
        [_base_server([{"id": 203, "team_id": None, "installation_id": "inst-203"}])],
    )
    assert cross_res.disposition == policy.REJECTED_TENANT_MISMATCH
    assert cross_res.error_type == "TenantMismatchError"

    # Re-used sha256: marker digest in used_markers fails closed as EnrollmentGateError.
    replayed_hash_enr = copy.deepcopy(cross_enr)
    replayed_hash_enr["tenant_id"] = tenant_a
    marker_digest = policy.marker_sha256(replayed_hash_enr["marker"])
    replay_hash_res = mapper.FleetIdentityMapper(
        mc,
        mapper.FleetIdentityLedger(
            tenant_id=tenant_a,
            now=mc.now,
            enrollments=[replayed_hash_enr],
            used_markers=[marker_digest],
        ),
    ).execute(
        "replayed-sha256-marker",
        [_base_server([{"id": 203, "team_id": None, "installation_id": "inst-203"}])],
    )
    assert replay_hash_res.disposition == policy.REJECTED_ENROLLMENT_DENIED
    assert replay_hash_res.error_type == "EnrollmentGateError"

    # Marker not yet active (now < issued_at) fails closed as EnrollmentGateError.
    future_enr = copy.deepcopy(replayed_hash_enr)
    future_enr["issued_at"] = "2026-01-01T00:06:00Z"
    future_enr["expires_at"] = "2026-01-01T00:10:00Z"
    future_res = mapper.FleetIdentityMapper(
        mc,
        mapper.FleetIdentityLedger(tenant_id=tenant_a, now=mc.now, enrollments=[future_enr]),
    ).execute(
        "future-marker",
        [_base_server([{"id": 203, "team_id": None, "installation_id": "inst-203"}])],
    )
    assert future_res.disposition == policy.REJECTED_ENROLLMENT_DENIED


def test_edge_cases_fixture_validation_fails_closed() -> None:
    raw = json.loads(FIXTURE_BYTES.decode("utf-8"))

    mutations: list[tuple[Any, str]] = [
        (lambda doc: doc.pop("identity_boundary"), "missing required fields"),
        (lambda doc: doc.__setitem__("unexpected", True), "unknown fields"),
        (lambda doc: doc.__setitem__("schema_version", "2.0.0"), "1.0.0"),
        (lambda doc: doc["fleet"].__setitem__("osquery_pin", "5.0.0"), "5.14.1"),
        (lambda doc: doc["license"].__setitem__("vendored_upstream_source", True), "false"),
        (lambda doc: doc["identity_boundary"].__setitem__("trust_hardware_serial_alone", True), "never be trusted"),
        (lambda doc: doc["identity_boundary"].__setitem__("e07_enrollment_gate_required", False), "E07"),
        (lambda doc: doc["identity_boundary"].__setitem__("collection_target", "software_catalog"), "user_data"),
        (lambda doc: doc["cases"][0].__setitem__("id", "Bad_Case_Id"), "kebab-case"),
        (lambda doc: doc["cases"][0]["tags"].append("unknown-tag"), "unsupported tag"),
    ]
    for mutator, expected_substr in mutations:
        mutated = copy.deepcopy(raw)
        mutator(mutated)
        with pytest.raises(mapper.IdentityFixtureError) as exc_info:
            mapper.validate_fixture(mutated)
        assert expected_substr in str(exc_info.value)
