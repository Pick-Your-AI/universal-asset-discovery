"""Offline contract tests for UAD-E07-WP15-T01-ST01 (#552).

Replays the synthetic tenant-device fixture at
``tests/fixtures/uad/tenant-device/user-data-export.json`` against
``services/api/user-data/user-data-export/user_data_export.py`` (backed by
``services/api/user-data/user-data-access/user_data_access.py``) and validates
every planned positive, negative/refusal, and edge/boundary case:

- All 7 documented cases in ``user-data-export.json`` replay cleanly with exact
  expected outputs, field allowlists, omissions, warnings, and refusals:
  ``member-export-on-shared-device``, ``second-user-sees-only-own-records``,
  ``owner-asset-audit-export``, ``delayed-export-rechecks-access``,
  ``revoked-membership-fails-closed``, ``cross-tenant-fails-closed``, and
  ``bounded-export-warns-and-counts``
- Two-user shared-device export enforces the #519 role/purpose field allowlist
  and isolates per-principal observations so members see device-level and own
  records only while owners see tenant-wide records without raw payloads
- Delayed exports re-evaluate access at generation time on the server clock:
  revoked device associations exclude the device and its observations, and
  revoked/changed memberships fail closed (``failed_access_revoked``) with no
  exported data
- Cross-tenant claims and disallowed purposes fail closed; cross-tenant job
  lookup is indistinguishable from a missing job (``UAD_RESOURCE_NOT_FOUND``)
- Credential-like keys at any nesting depth are stripped and counted in
  ``omissions``, and bounded truncation emits explicit warnings and counts
- Manifest hashes (``body_sha256``, ``manifest_sha256``), counts, and audit
  correlation IDs match canonical outputs, and ``verify_export`` detects tampering

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic data.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "services" / "api" / "user-data").is_dir(), "user-data services marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "user-data-export.json"
MODULE_PATH = ROOT / "services" / "api" / "user-data" / "user-data-export" / "user_data_export.py"
ACCESS_MODULE_PATH = (
    ROOT / "services" / "api" / "user-data" / "user-data-access" / "user_data_access.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "user-data-export.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP15-T01-ST01.md"
PARENT_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP15-T01.md"
PARENT_TEST_PATH = (
    ROOT / "services" / "api" / "user-data" / "user-data-export" / "test_user_data_export.py"
)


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


_UDE_MOD = _load_module("uad_e07_wp15_t01_user_data_export", MODULE_PATH)
_ACCESS_MOD = _UDE_MOD._load_access()

CONTRACT_VERSION: str = _UDE_MOD.CONTRACT_VERSION
OBSERVATION_FIELDS: tuple[str, ...] = _UDE_MOD.OBSERVATION_FIELDS
DEFAULT_MAX_RECORDS: int = _UDE_MOD.DEFAULT_MAX_RECORDS
ExportRefused = _UDE_MOD.ExportRefused
ExportService = _UDE_MOD.ExportService
canonical = _UDE_MOD.canonical
sha256 = _UDE_MOD.sha256
verify_export = _UDE_MOD.verify_export
run_case = _UDE_MOD.run_case
run_fixture = _UDE_MOD.run_fixture

Claim = _ACCESS_MOD.Claim
projected_fields = _ACCESS_MOD.projected_fields

EXPECTED_CASE_NAMES = (
    "member-export-on-shared-device",
    "second-user-sees-only-own-records",
    "owner-asset-audit-export",
    "delayed-export-rechecks-access",
    "revoked-membership-fails-closed",
    "cross-tenant-fails-closed",
    "bounded-export-warns-and-counts",
)

TENANT_A = "a1111111-1111-4111-8111-111111111111"
TENANT_B = "b2222222-2222-4222-8222-222222222222"
OWNER_A = "0a000001-0000-4000-8000-000000000001"
USER_1 = "0a000004-0000-4000-8000-000000000004"
USER_2 = "0a000005-0000-4000-8000-000000000005"
OWNER_B = "0b000001-0000-4000-8000-000000000001"

DEVICE_SHARED = "d1a00001-1111-4111-8111-111111111111"
DEVICE_U1 = "d1a00002-1111-4111-8111-111111111112"
DEVICE_U2 = "d1a00003-1111-4111-8111-111111111113"
DEVICE_B = "d2b00001-2222-4222-8222-222222222221"

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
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

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}


def _run_full_fixture_replay() -> dict[str, Any]:
    """Replay all cases in user-data-export.json and retain digest and dispositions."""
    fixture_digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    case_results: list[dict[str, Any]] = []
    unexpected_outputs: list[str] = []

    for case in CASES:
        failures = run_case(case, FIXTURE_DATA)
        unexpected_outputs.extend(failures)
        has_refusal = any("expect_error" in step for step in case["steps"])
        has_pass = any("expect_error" not in step for step in case["steps"])
        case_results.append(
            {
                "case_id": case["name"],
                "disposition": case["disposition"],
                "has_pass_steps": has_pass,
                "has_refusal_steps": has_refusal,
                "passed": not failures,
            }
        )

    return {
        "fixture_path": str(FIXTURE_PATH.relative_to(ROOT)),
        "fixture_sha256": fixture_digest,
        "case_results": case_results,
        "unexpected_outputs": unexpected_outputs,
    }


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden network/subprocess import in {path}: "
        f"{sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
    )


def test_fixture_structure_synthetic_markers_and_doc_alignment() -> None:
    assert FIXTURE_DATA["schema_version"] == CONTRACT_VERSION == "1.0.0"
    assert FIXTURE_DATA["issue_refs"] == ["UAD-E07-WP15-T01"]
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False
    assert "synthetic" in FIXTURE_DATA["note"].lower()
    assert set(FIXTURE_DATA["input_contract"].keys()) == {
        "request",
        "generate",
        "change_membership / revoke_association",
    }
    assert set(FIXTURE_DATA["output_contract"].keys()) == {"generate", "verify"}

    for member in FIXTURE_DATA["memberships"]:
        assert UUID_RE.fullmatch(member["tenant_id"])
        assert UUID_RE.fullmatch(member["account_id"])
    for device in FIXTURE_DATA["devices"]:
        assert UUID_RE.fullmatch(device["device_uuid"])
        assert UUID_RE.fullmatch(device["tenant_id"])
        assert device["ip_address"].startswith("192.0.2.")
        assert "synthetic" in device["hostname"]
        assert "synthetic" in device["local_username"]
        assert device["serial_number"].startswith("SYNTHETIC-SN-")

    case_names = [case["name"] for case in CASES]
    assert len(case_names) == len(set(case_names)), "duplicate case name in fixture"
    assert tuple(case_names) == EXPECTED_CASE_NAMES

    for case in CASES:
        assert isinstance(case["input"], str) and case["input"].strip()
        assert isinstance(case["expected_output"], str) and case["expected_output"].strip()
        assert isinstance(case["disposition"], str) and case["disposition"].strip()
        assert isinstance(case["steps"], list) and len(case["steps"]) > 0

    assert PROMPT_PATH.is_file()
    assert PARENT_PROMPT_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()

    assert "user-data-export.json" in PROMPT_PATH.read_text(encoding="utf-8")
    assert "user-data-export.json" in PARENT_PROMPT_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "user-data-export.json" in doc_text
    assert "7 cases" in doc_text
    for case_name in (
        "member-export-on-shared-device",
        "second-user-sees-only-own-records",
        "owner-asset-audit-export",
    ):
        assert case_name in doc_text, f"{case_name} missing from {DOC_PATH}"


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_fixture_case_replay_against_module(case: dict[str, Any]) -> None:
    failures = run_case(case, FIXTURE_DATA)
    assert failures == [], f"case {case['name']} failed: {failures}"


def test_full_fixture_replay_determinism_and_digest() -> None:
    report_first = _run_full_fixture_replay()
    report_second = _run_full_fixture_replay()

    assert report_first["fixture_sha256"] == report_second["fixture_sha256"]
    assert re.fullmatch(r"[0-9a-f]{64}", report_first["fixture_sha256"])
    assert report_first["unexpected_outputs"] == []
    assert report_first == report_second
    assert run_fixture(FIXTURE_PATH) == []

    by_id = {row["case_id"]: row for row in report_first["case_results"]}
    assert tuple(by_id.keys()) == EXPECTED_CASE_NAMES
    assert all(row["passed"] for row in by_id.values())
    assert by_id["revoked-membership-fails-closed"]["has_refusal_steps"] is True
    assert by_id["cross-tenant-fails-closed"]["has_refusal_steps"] is True


def test_two_user_shared_device_field_allowlist_and_isolation() -> None:
    expected_member_fields = list(projected_fields("member", "inventory_view"))
    assert expected_member_fields == [
        "cpu_model",
        "device_uuid",
        "gpu_model",
        "last_seen_at",
        "os_name",
        "status",
    ]

    # Replay U1 export directly through ExportService
    svc_u1 = ExportService(FIXTURE_DATA, lambda: "2026-03-01T00:00:00Z")
    req_u1 = svc_u1.request_export(Claim(USER_1, TENANT_A, "member", 1), "inventory_view", "exp-u1")
    assert req_u1 == {"job_id": "exp-u1", "state": "pending"}
    exp_u1 = svc_u1.generate(TENANT_A, "exp-u1")

    assert verify_export(exp_u1) == []
    assert [d["device_uuid"] for d in exp_u1["body"]["devices"]] == [DEVICE_SHARED, DEVICE_U1]
    assert [o["observation_id"] for o in exp_u1["body"]["observations"]] == ["o-d1", "o-ds-dev", "o-ds-u1"]
    assert exp_u1["manifest"]["device_fields"] == expected_member_fields
    assert exp_u1["manifest"]["observation_fields"] == list(OBSERVATION_FIELDS)
    assert exp_u1["manifest"]["omissions"] == [
        {"reason": "credential_fields", "count": 1},
        {"reason": "devices_not_visible_to_requester", "count": 1},
        {"reason": "other_principal_records", "count": 1},
        {"reason": "raw_payload_digest_only", "count": 3},
    ]
    for dev in exp_u1["body"]["devices"]:
        assert list(sorted(dev.keys())) == expected_member_fields
        for forbidden_key in ("hostname", "ip_address", "local_username", "serial_number", "tenant_id"):
            assert forbidden_key not in dev
    for obs in exp_u1["body"]["observations"]:
        assert set(obs.keys()) == set(OBSERVATION_FIELDS)
        assert obs["raw_sha256"].startswith("sha256:")
        assert "raw_value" not in obs
        assert "collector_token" not in obs
        assert "principal_id" not in obs

    # Replay U2 export directly through ExportService
    svc_u2 = ExportService(FIXTURE_DATA, lambda: "2026-03-01T00:00:00Z")
    svc_u2.request_export(Claim(USER_2, TENANT_A, "member", 1), "inventory_view", "exp-u2")
    exp_u2 = svc_u2.generate(TENANT_A, "exp-u2")

    assert verify_export(exp_u2) == []
    assert [d["device_uuid"] for d in exp_u2["body"]["devices"]] == [DEVICE_SHARED, DEVICE_U2]
    assert [o["observation_id"] for o in exp_u2["body"]["observations"]] == ["o-d2", "o-ds-dev", "o-ds-u2"]
    assert exp_u2["manifest"]["omissions"] == [
        {"reason": "credential_fields", "count": 2},
        {"reason": "devices_not_visible_to_requester", "count": 1},
        {"reason": "other_principal_records", "count": 1},
        {"reason": "raw_payload_digest_only", "count": 3},
    ]

    for forbidden in CASES_BY_NAME["member-export-on-shared-device"]["never_exported"]:
        assert forbidden not in json.dumps(exp_u1)
    for forbidden in CASES_BY_NAME["second-user-sees-only-own-records"]["never_exported"]:
        assert forbidden not in json.dumps(exp_u2)


def test_owner_asset_audit_scope_and_tenant_boundary() -> None:
    svc = ExportService(FIXTURE_DATA, lambda: "2026-03-01T00:00:00Z")
    svc.request_export(Claim(OWNER_A, TENANT_A, "owner", 1), "asset_audit", "exp-owner")
    export = svc.generate(TENANT_A, "exp-owner")

    assert verify_export(export) == []
    manifest = export["manifest"]
    assert manifest["counts"] == {"devices": 3, "observations": 5}
    assert manifest["device_fields"] == list(projected_fields("owner", "asset_audit"))
    assert "serial_number" in manifest["device_fields"]
    assert [d["device_uuid"] for d in export["body"]["devices"]] == [DEVICE_SHARED, DEVICE_U1, DEVICE_U2]
    assert [o["observation_id"] for o in export["body"]["observations"]] == [
        "o-d1",
        "o-d2",
        "o-ds-dev",
        "o-ds-u1",
        "o-ds-u2",
    ]
    assert manifest["omissions"] == [
        {"reason": "credential_fields", "count": 2},
        {"reason": "raw_payload_digest_only", "count": 5},
    ]
    for forbidden in CASES_BY_NAME["owner-asset-audit-export"]["never_exported"]:
        assert forbidden not in json.dumps(export)


def test_delayed_export_rechecks_associations_and_membership_at_generation_time() -> None:
    now = {"t": "2026-03-01T00:00:00Z"}
    svc = ExportService(FIXTURE_DATA, lambda: now["t"])
    svc.request_export(Claim(USER_1, TENANT_A, "member", 1), "inventory_view", "exp-delayed")

    # Revoke association on day 2, generate on day 3 -> D1 and o-d1 excluded
    svc.association_revocations.append(
        {
            "tenant_id": TENANT_A,
            "device_uuid": DEVICE_U1,
            "account_id": USER_1,
            "actor": OWNER_A,
            "at": "2026-03-02T00:00:00Z",
        }
    )
    now["t"] = "2026-03-03T00:00:00Z"
    export = svc.generate(TENANT_A, "exp-delayed")

    assert verify_export(export) == []
    assert export["manifest"]["requested_at"] == "2026-03-01T00:00:00Z"
    assert export["manifest"]["generated_at"] == "2026-03-03T00:00:00Z"
    assert [d["device_uuid"] for d in export["body"]["devices"]] == [DEVICE_SHARED]
    assert [o["observation_id"] for o in export["body"]["observations"]] == ["o-ds-dev", "o-ds-u1"]
    assert {"reason": "devices_not_visible_to_requester", "count": 2} in export["manifest"]["omissions"]
    assert DEVICE_U1 not in json.dumps(export)
    assert "o-d1" not in json.dumps(export)

    # Boundary: revocation timestamp equal to generation timestamp is already inactive
    svc_eq = ExportService(FIXTURE_DATA, lambda: "2026-03-02T00:00:00Z")
    svc_eq.request_export(Claim(USER_1, TENANT_A, "member", 1), "inventory_view", "exp-eq")
    svc_eq.association_revocations.append(
        {
            "tenant_id": TENANT_A,
            "device_uuid": DEVICE_U1,
            "account_id": USER_1,
            "actor": OWNER_A,
            "at": "2026-03-02T00:00:00Z",
        }
    )
    eq_export = svc_eq.generate(TENANT_A, "exp-eq")
    assert [d["device_uuid"] for d in eq_export["body"]["devices"]] == [DEVICE_SHARED]

    # Membership change (stale version or role change) between request and generate fails closed
    svc_stale = ExportService(FIXTURE_DATA, lambda: now["t"])
    now["t"] = "2026-03-01T00:00:00Z"
    svc_stale.request_export(Claim(USER_1, TENANT_A, "member", 1), "inventory_view", "exp-stale")
    svc_stale.membership_changes.append(
        {"tenant_id": TENANT_A, "account_id": USER_1, "role": "member", "version": 2, "active": True}
    )
    now["t"] = "2026-03-02T00:00:00Z"
    with pytest.raises(ExportRefused) as exc_info:
        svc_stale.generate(TENANT_A, "exp-stale")
    assert exc_info.value.code == "UAD_AUTH_UNAUTHENTICATED"
    assert svc_stale.jobs["exp-stale"]["state"] == "failed_access_revoked"
    assert svc_stale.jobs["exp-stale"]["export"] is None
    assert svc_stale.audit[-1]["event"] == "export_failed"
    assert svc_stale.audit[-1]["reason"] == "access_revoked"


def test_cross_tenant_refusals_idempotency_and_job_isolation() -> None:
    svc = ExportService(FIXTURE_DATA, lambda: "2026-03-01T00:00:00Z")

    # Cross-tenant claim rejected
    with pytest.raises(ExportRefused) as cross_claim_err:
        svc.request_export(Claim(OWNER_B, TENANT_A, "owner", 1), "inventory_view", "job-x")
    assert cross_claim_err.value.code == "UAD_AUTH_FORBIDDEN"

    # Disallowed purpose for member rejected; unknown purpose rejected
    for purpose in ("asset_audit", "troubleshooting", "unknown_purpose"):
        with pytest.raises(ExportRefused) as purpose_err:
            svc.request_export(Claim(USER_1, TENANT_A, "member", 1), purpose, f"job-{purpose}")
        assert purpose_err.value.code == "UAD_AUTH_FORBIDDEN"

    # Valid request followed by cross-tenant generate and missing-job generate produce same refusal
    assert svc.request_export(Claim(USER_1, TENANT_A, "member", 1), "inventory_view", "exp-a") == {
        "job_id": "exp-a",
        "state": "pending",
    }
    # Duplicate request_export is idempotent while pending
    assert svc.request_export(Claim(USER_1, TENANT_A, "member", 1), "inventory_view", "exp-a") == {
        "job_id": "exp-a",
        "state": "pending",
    }

    with pytest.raises(ExportRefused) as cross_gen_err:
        svc.generate(TENANT_B, "exp-a")
    with pytest.raises(ExportRefused) as missing_gen_err:
        svc.generate(TENANT_B, "does-not-exist")
    assert cross_gen_err.value.code == missing_gen_err.value.code == "UAD_RESOURCE_NOT_FOUND"

    # Completed job retry returns an isolated copy of the same export without creating extra audit events
    first_export = svc.generate(TENANT_A, "exp-a")
    audit_len = len(svc.audit)
    second_export = svc.generate(TENANT_A, "exp-a")
    assert first_export == second_export
    assert len(svc.audit) == audit_len
    second_export["body"]["devices"][0]["os_name"] = "MutatedInCallerCopy"
    assert svc.generate(TENANT_A, "exp-a")["body"]["devices"][0]["os_name"] == "Linux"


def test_bounded_export_truncation_manifest_hashes_and_nested_credentials() -> None:
    assert DEFAULT_MAX_RECORDS == 500
    svc = ExportService(FIXTURE_DATA, lambda: "2026-03-01T00:00:00Z", max_records=5)
    svc.request_export(Claim(OWNER_A, TENANT_A, "owner", 1), "inventory_view", "exp-bounded")
    export = svc.generate(TENANT_A, "exp-bounded")

    assert verify_export(export) == []
    manifest = export["manifest"]
    assert manifest["counts"] == {"devices": 3, "observations": 2}
    assert manifest["warnings"] == ["truncated: 8 records exceed the bound of 5; narrow the scope"]
    assert {"reason": "truncated_at_bound", "count": 3} in manifest["omissions"]
    assert manifest["audit_correlation_id"] == svc.audit[-1]["correlation_id"]
    assert manifest["body_sha256"] == sha256(export["body"]) == svc.audit[-1]["body_sha256"]

    # Edge bound: max_records smaller than device count keeps devices and truncates all observations
    svc_tight = ExportService(FIXTURE_DATA, lambda: "2026-03-01T00:00:00Z", max_records=2)
    svc_tight.request_export(Claim(OWNER_A, TENANT_A, "owner", 1), "inventory_view", "exp-tight")
    tight_export = svc_tight.generate(TENANT_A, "exp-tight")
    assert verify_export(tight_export) == []
    assert tight_export["manifest"]["counts"] == {"devices": 3, "observations": 0}
    assert {"reason": "truncated_at_bound", "count": 5} in tight_export["manifest"]["omissions"]

    # Tampering detection on body, manifest, and counts
    bad_body = copy.deepcopy(export)
    bad_body["body"]["devices"][0]["os_name"] = "Tampered"
    assert verify_export(bad_body) == ["body hash does not match the manifest"]

    bad_manifest = copy.deepcopy(export)
    bad_manifest["manifest"]["purpose"] = "asset_audit"
    assert verify_export(bad_manifest) == ["manifest hash does not match"]

    bad_counts = copy.deepcopy(export)
    bad_counts["manifest"]["counts"]["observations"] = 99
    assert sorted(verify_export(bad_counts)) == [
        "manifest counts do not match the body",
        "manifest hash does not match",
    ]

    # Nested credential keys inside normalized_value are stripped at any depth
    nested_fixture = copy.deepcopy(FIXTURE_DATA)
    nested_fixture["observations"][0]["normalized_value"] = {
        "logical_cpus": 8,
        "nested": [{"api_key": "fake-example-key-not-exported", "ok": "kept-synthetic-value"}],
        "private_key": "fake-placeholder-private-key",
    }
    svc_nested = ExportService(nested_fixture, lambda: "2026-03-01T00:00:00Z")
    svc_nested.request_export(Claim(USER_1, TENANT_A, "member", 1), "inventory_view", "exp-nested")
    nested_export = svc_nested.generate(TENANT_A, "exp-nested")
    assert verify_export(nested_export) == []
    serialized_nested = json.dumps(nested_export)
    assert "fake-example-key-not-exported" not in serialized_nested
    assert "fake-placeholder-private-key" not in serialized_nested
    assert "kept-synthetic-value" in serialized_nested
    assert {"reason": "credential_fields", "count": 3} in nested_export["manifest"]["omissions"]


def test_offline_stdlib_and_secret_hygiene() -> None:
    _assert_no_forbidden_imports(Path(__file__))
    _assert_no_forbidden_imports(MODULE_PATH)
    _assert_no_forbidden_imports(ACCESS_MODULE_PATH)

    for path in (FIXTURE_PATH, MODULE_PATH, DOC_PATH, PROMPT_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret pattern {pattern.pattern} in {path}"
