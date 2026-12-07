"""Offline contract tests for UAD-E07-WP17-T01-ST01 (#554).

Replays the synthetic tenant-device fixture at
``tests/fixtures/uad/tenant-device/user-data-deletion.json`` against
``services/api/user-data/user-data-deletion/user_data_deletion.py`` and
validates every planned positive, negative/refusal, and boundary/edge case:

- All 7 documented ST01 cases replay cleanly with exact expected reports,
  refusal codes, active record sets, tombstone counts, export states, and
  restore reconciliation outputs
- Principal self-deletion on a shared device removes only that principal's
  non-audit user_data, creates payload-free UUIDv5 tombstones, deletes
  derived views, invalidates affected exports, reports pending backups with
  expiry, and preserves audit logs, shared-device peer records, and global
  hardware/software catalog entities
- Verification gates fail closed (``not_verified`` before verify, ``forbidden``
  for self-verifying admin, non-admin device requests, or non-admin verify)
- Retrying an executed request is idempotent (same report, no extra tombstones)
- Late deliveries of deleted record IDs or (source_id, source_record_id) pairs
  cannot resurrect deleted records, while unrelated or cross-tenant records
  store normally
- Governed legal holds keep covered records active and report ``hold_id`` with
  ``completed_with_holds`` state
- Foreign-tenant targets and requests fail closed with ``not_found``
- Backup restore reconciliation removes tombstoned records without deleting
  held or non-deleted records

Python >= 3.12 standard library + pytest only; 100% offline; synthetic only.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "user-data-deletion.json"
MODULE_PATH = (
    ROOT / "services" / "api" / "user-data" / "user-data-deletion" / "user_data_deletion.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "user-data-deletion.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP17-T01-ST01.md"
PARENT_TEST_PATH = (
    ROOT / "services" / "api" / "user-data" / "user-data-deletion" / "test_user_data_deletion.py"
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


_UDD_MOD = _load_module("uad_e07_wp17_t01_user_data_deletion", MODULE_PATH)

DeletionRefused = _UDD_MOD.DeletionRefused
DeletionService = _UDD_MOD.DeletionService
REASON: str = _UDD_MOD.REASON
SCOPES: tuple[str, ...] = _UDD_MOD.SCOPES
run_case = _UDD_MOD.run_case
run_fixture = _UDD_MOD.run_fixture

EXPECTED_CASE_NAMES = (
    "principal-self-deletion-on-shared-device",
    "verification-required",
    "retry-is-idempotent",
    "late-duplicate-cannot-resurrect",
    "held-record-is-kept-and-reported",
    "foreign-tenant-fails-closed",
    "restore-does-not-resurrect",
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
)

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
)

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
ADMIN_A1 = "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"
ADMIN_A2 = "9c3e2a17-4b8d-4f60-a1c5-7e2d9b0f6a38"
PRINCIPAL_1 = "c48d2e71-05fa-4b3c-9e86-2d17a9f0b453"
PRINCIPAL_2 = "3e8c51a9-7f06-4d2b-a4e7-19b0c6d83f52"
ADMIN_B1 = "6c2b8e45-f019-4a73-9d6e-b5a40c3f7e18"
DEVICE_1 = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
DEVICE_2 = "9b07e4d6-2a81-4f35-86c0-e3d1f5a2c978"
SYNTHETIC_SOURCE_ID = "b418a908-a91a-4e19-aea9-6313375a8a53"


def _make_service(fixture: dict[str, Any] | None = None) -> tuple[Any, dict[str, Any], str]:
    data = copy.deepcopy(fixture or FIXTURE_DATA)
    catalogs = copy.deepcopy(data["catalog_sample"])
    before_catalogs = json.dumps(catalogs, sort_keys=True)
    return DeletionService(data, catalogs), catalogs, before_catalogs


def test_fixture_structure_and_documented_st01_cases_present() -> None:
    assert FIXTURE_DATA["contract"] == "uad.user-data-deletion"
    assert FIXTURE_DATA["contract_version"] == "1.0.0"
    assert FIXTURE_DATA["synthetic"] is True
    assert "synthetic" in FIXTURE_DATA["note"].lower()
    assert set(FIXTURE_DATA["input_contract"].keys()) == {
        "request",
        "verify",
        "execute",
        "ingest",
        "restore",
    }
    assert set(FIXTURE_DATA["output_shape"].keys()) == {
        "execute",
        "refusal",
        "ingest",
        "restore",
    }
    assert SCOPES == ("principal", "device", "tenant")
    assert REASON == "deleted_on_request"

    for member in FIXTURE_DATA["members"]:
        assert UUID_RE.fullmatch(member["tenant_id"])
        assert UUID_RE.fullmatch(member["principal_id"])
        assert member["role"] in ("admin", "member")

    case_names = [case["name"] for case in CASES]
    assert len(case_names) == len(set(case_names)), "duplicate case name in fixture"
    assert tuple(case_names) == EXPECTED_CASE_NAMES

    for case in CASES:
        assert isinstance(case["input"], str) and case["input"].strip()
        assert isinstance(case["expected_output"], str) and case["expected_output"].strip()
        assert isinstance(case["disposition"], str) and case["disposition"].strip()
        assert isinstance(case["steps"], list) and len(case["steps"]) > 0

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "user-data-deletion.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "user-data-deletion.json" in doc_text
    assert "each of the 7 cases" in doc_text
    for doc_named_case in (
        "principal-self-deletion-on-shared-device",
        "late-duplicate-cannot-resurrect",
        "restore-does-not-resurrect",
        "held-record-is-kept-and-reported",
    ):
        assert doc_named_case in doc_text, f"{doc_named_case} missing from {DOC_PATH}"


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_fixture_case_replay_against_module(case: dict[str, Any]) -> None:
    failures = run_case(case, FIXTURE_DATA)
    assert failures == [], f"case {case['name']} failed: {failures}"


def test_full_fixture_replay_determinism_and_digest() -> None:
    digest_1 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    first = run_fixture(FIXTURE_PATH)
    second = run_fixture(FIXTURE_PATH)
    assert first == []
    assert second == []
    assert PARENT_TEST_PATH.is_file()


def test_principal_self_deletion_on_shared_device_and_catalog_isolation() -> None:
    service, catalogs, before_catalogs = _make_service()
    req = service.request(
        TENANT_A, "del-1", "principal", PRINCIPAL_1, PRINCIPAL_1, "2026-06-01T00:00:00+00:00"
    )
    assert req["state"] == "requested"

    verified = service.verify(
        TENANT_A,
        "del-1",
        PRINCIPAL_1,
        {"kind": "reauthentication", "reference": "synthetic-reauth-1"},
        "2026-06-02T00:00:00+00:00",
    )
    assert verified["state"] == "verified"

    report = service.execute(TENANT_A, "del-1", "2026-06-03T00:00:00+00:00")
    assert report == {
        "request_id": "del-1",
        "state": "completed",
        "deleted": ["r-p1-a", "r-p1-b"],
        "tombstones": 2,
        "held": [],
        "audit_retained": ["r-p1-audit"],
        "shared_device_retained": ["r-p2-a"],
        "derived_removed": ["proj-p1-a", "search-p1-a"],
        "exports_invalidated": ["export-1"],
        "backups_pending": [{"backup_id": "backup-1", "expires_at": "2026-08-01T00:00:00+00:00"}],
    }
    assert service.active_record_ids(TENANT_A) == ["r-d2-a", "r-d2-held", "r-p1-audit", "r-p2-a"]
    assert {k: v["state"] for k, v in sorted(service.exports.items())} == {
        "export-1": "invalidated",
        "export-2": "valid",
    }
    assert "proj-p2-a" in service.derived
    assert json.dumps(catalogs, sort_keys=True) == before_catalogs

    # Tombstones match retention_policy UUIDv5 format and carry no payload fields
    records_by_id = {r["record_id"]: r for r in FIXTURE_DATA["records"]}
    assert len(service.tombstones) == 2
    for tombstone in service.tombstones.values():
        expected = service.rp._tombstone(
            service._rp_record(records_by_id[tombstone.record_id]),
            REASON,
            tombstone.effective_at,
        )
        assert tombstone == expected
        assert not ({"raw_value", "normalized_value", "payload"} & set(vars(tombstone)))


def test_verification_and_authorization_refusals_fail_closed() -> None:
    service, _, _ = _make_service()

    # Unknown scope is rejected with invalid_request
    with pytest.raises(DeletionRefused) as err_scope:
        service.request(
            TENANT_A, "del-bad-scope", "workspace", DEVICE_2, ADMIN_A1, "2026-06-01T00:00:00+00:00"
        )
    assert err_scope.value.code == "invalid_request"

    # Admin requests device deletion; executing before verification is refused
    service.request(TENANT_A, "del-2", "device", DEVICE_2, ADMIN_A1, "2026-06-01T00:00:00+00:00")
    with pytest.raises(DeletionRefused) as err_unverified:
        service.execute(TENANT_A, "del-2", "2026-06-03T00:00:00+00:00")
    assert err_unverified.value.code == "not_verified"

    # Same requesting admin cannot self-verify
    with pytest.raises(DeletionRefused) as err_self_verify:
        service.verify(TENANT_A, "del-2", ADMIN_A1, None, "2026-06-02T00:00:00+00:00")
    assert err_self_verify.value.code == "forbidden"

    # Non-admin member cannot request device deletion or verify someone else's request
    with pytest.raises(DeletionRefused) as err_member_req:
        service.request(
            TENANT_A, "del-3", "device", DEVICE_2, PRINCIPAL_1, "2026-06-01T00:00:00+00:00"
        )
    assert err_member_req.value.code == "forbidden"

    with pytest.raises(DeletionRefused) as err_member_ver:
        service.verify(
            TENANT_A,
            "del-2",
            PRINCIPAL_1,
            {"kind": "reauthentication", "reference": "synthetic-reauth-1"},
            "2026-06-02T00:00:00+00:00",
        )
    assert err_member_ver.value.code == "forbidden"

    # Principal self-request cannot verify without reauthentication evidence
    service.request(
        TENANT_A, "del-self", "principal", PRINCIPAL_1, PRINCIPAL_1, "2026-06-01T00:00:00+00:00"
    )
    with pytest.raises(DeletionRefused) as err_no_reauth:
        service.verify(TENANT_A, "del-self", PRINCIPAL_1, None, "2026-06-02T00:00:00+00:00")
    assert err_no_reauth.value.code == "forbidden"

    # Unknown requester (not a tenant member) is refused
    with pytest.raises(DeletionRefused) as err_outsider:
        service.request(
            TENANT_A,
            "del-outsider",
            "principal",
            PRINCIPAL_1,
            "00000000-0000-4000-8000-000000000999",
            "2026-06-01T00:00:00+00:00",
        )
    assert err_outsider.value.code == "forbidden"

    assert len(service.tombstones) == 0


def test_retry_is_idempotent_across_request_verify_and_execute() -> None:
    service, _, _ = _make_service()
    first_req = service.request(
        TENANT_A, "del-1", "principal", PRINCIPAL_1, PRINCIPAL_1, "2026-06-01T00:00:00+00:00"
    )
    dup_req = service.request(
        TENANT_A, "del-1", "principal", PRINCIPAL_1, PRINCIPAL_1, "2026-06-01T00:00:00+00:00"
    )
    assert dup_req == first_req

    first_ver = service.verify(
        TENANT_A,
        "del-1",
        PRINCIPAL_1,
        {"kind": "reauthentication", "reference": "synthetic-reauth-1"},
        "2026-06-02T00:00:00+00:00",
    )
    dup_ver = service.verify(
        TENANT_A,
        "del-1",
        PRINCIPAL_1,
        {"kind": "reauthentication", "reference": "synthetic-reauth-1"},
        "2026-06-02T00:00:00+00:00",
    )
    assert dup_ver == first_ver

    report_1 = service.execute(TENANT_A, "del-1", "2026-06-03T00:00:00+00:00")
    report_2 = service.execute(TENANT_A, "del-1", "2026-06-03T00:00:00+00:00")
    assert report_1 == report_2
    assert report_1["deleted"] == ["r-p1-a", "r-p1-b"]
    assert report_1["tombstones"] == 2
    assert len(service.tombstones) == 2


def test_late_duplicate_cannot_resurrect_and_cross_tenant_ingest_is_isolated() -> None:
    service, _, _ = _make_service()
    service.request(
        TENANT_A, "del-1", "principal", PRINCIPAL_1, PRINCIPAL_1, "2026-06-01T00:00:00+00:00"
    )
    service.verify(
        TENANT_A,
        "del-1",
        PRINCIPAL_1,
        {"kind": "reauthentication", "reference": "synthetic-reauth-1"},
        "2026-06-02T00:00:00+00:00",
    )
    service.execute(TENANT_A, "del-1", "2026-06-03T00:00:00+00:00")

    case = CASES_BY_NAME["late-duplicate-cannot-resurrect"]
    ingest_steps = [s for s in case["steps"] if s["op"] == "ingest"]
    assert len(ingest_steps) == 3
    assert service.ingest(copy.deepcopy(ingest_steps[0]["record"])) == "refused_tombstoned"
    assert service.ingest(copy.deepcopy(ingest_steps[1]["record"])) == "refused_tombstoned"
    assert service.ingest(copy.deepcopy(ingest_steps[2]["record"])) == "stored"

    # Same source_record_id under a different source_id or tenant_id is distinct
    other_source = {
        "record_id": "r-synthetic-other-source",
        "tenant_id": TENANT_A,
        "record_class": "raw_data",
        "created_at": "2026-05-01T00:00:00+00:00",
        "payload_sha256": "sha256:" + ("a" * 64),
        "device_id": DEVICE_1,
        "principal_id": PRINCIPAL_2,
        "source_id": "c529b019-b02b-4f2a-bfb0-7424486b9b64",
        "source_record_id": "src-r-p1-a",
    }
    other_tenant = {
        "record_id": "r-synthetic-other-tenant",
        "tenant_id": TENANT_B,
        "record_class": "raw_data",
        "created_at": "2026-05-01T00:00:00+00:00",
        "payload_sha256": "sha256:" + ("b" * 64),
        "device_id": "0d6a2f84-b937-4e15-8c40-a7f3e21b9c65",
        "principal_id": None,
        "source_id": SYNTHETIC_SOURCE_ID,
        "source_record_id": "src-r-p1-a",
    }
    assert service.ingest(other_source) == "stored"
    assert service.ingest(other_tenant) == "stored"


def test_held_record_is_kept_and_released_hold_allows_deletion() -> None:
    service, _, _ = _make_service()
    service.request(TENANT_A, "del-4", "device", DEVICE_2, ADMIN_A1, "2026-06-01T00:00:00+00:00")
    service.verify(TENANT_A, "del-4", ADMIN_A2, None, "2026-06-02T00:00:00+00:00")
    report = service.execute(TENANT_A, "del-4", "2026-06-03T00:00:00+00:00")
    assert report["state"] == "completed_with_holds"
    assert report["deleted"] == ["r-d2-a"]
    assert report["held"] == [{"record_id": "r-d2-held", "hold_id": "hold-1"}]
    assert service.active_record_ids(TENANT_A) == [
        "r-d2-held",
        "r-p1-a",
        "r-p1-audit",
        "r-p1-b",
        "r-p2-a",
    ]

    # Once a hold is released before execution time, a new request deletes the record
    released_fixture = copy.deepcopy(FIXTURE_DATA)
    released_fixture["holds"][0]["released_at"] = "2026-06-01T12:00:00+00:00"
    released_svc, _, _ = _make_service(released_fixture)
    released_svc.request(
        TENANT_A, "del-4b", "device", DEVICE_2, ADMIN_A1, "2026-06-02T00:00:00+00:00"
    )
    released_svc.verify(TENANT_A, "del-4b", ADMIN_A2, None, "2026-06-02T06:00:00+00:00")
    released_report = released_svc.execute(TENANT_A, "del-4b", "2026-06-03T00:00:00+00:00")
    assert released_report["state"] == "completed"
    assert released_report["deleted"] == ["r-d2-a", "r-d2-held"]
    assert released_report["held"] == []


def test_foreign_tenant_fails_closed_and_tenant_scope_deletion() -> None:
    service, _, _ = _make_service()

    # Foreign tenant targets and requests fail closed with not_found
    for fn, args in (
        (
            service.request,
            (TENANT_B, "x-1", "device", DEVICE_1, ADMIN_B1, "2026-06-01T00:00:00+00:00"),
        ),
        (
            service.request,
            (TENANT_B, "x-2", "principal", PRINCIPAL_1, ADMIN_B1, "2026-06-01T00:00:00+00:00"),
        ),
        (
            service.request,
            (TENANT_B, "x-3", "tenant", TENANT_A, ADMIN_B1, "2026-06-01T00:00:00+00:00"),
        ),
    ):
        with pytest.raises(DeletionRefused) as exc:
            fn(*args)
        assert exc.value.code == "not_found"

    service.request(TENANT_A, "del-5", "device", DEVICE_2, ADMIN_A1, "2026-06-01T00:00:00+00:00")
    for fn, args in (
        (service.verify, (TENANT_B, "del-5", ADMIN_B1, None, "2026-06-02T00:00:00+00:00")),
        (service.execute, (TENANT_B, "del-5", "2026-06-03T00:00:00+00:00")),
        (service.verify, (TENANT_A, "missing-req", ADMIN_A2, None, "2026-06-02T00:00:00+00:00")),
        (service.execute, (TENANT_A, "missing-req", "2026-06-03T00:00:00+00:00")),
    ):
        with pytest.raises(DeletionRefused) as exc:
            fn(*args)
        assert exc.value.code == "not_found"

    assert service.requests["del-5"]["state"] == "requested"
    assert service.active_record_ids(TENANT_B) == ["r-b-a"]

    # Tenant-scoped deletion removes all non-held, non-audit records in TENANT_A only
    tenant_svc, catalogs, before_catalogs = _make_service()
    tenant_svc.request(
        TENANT_A, "del-tenant", "tenant", TENANT_A, ADMIN_A1, "2026-06-01T00:00:00+00:00"
    )
    tenant_svc.verify(TENANT_A, "del-tenant", ADMIN_A2, None, "2026-06-02T00:00:00+00:00")
    tenant_report = tenant_svc.execute(TENANT_A, "del-tenant", "2026-06-03T00:00:00+00:00")
    assert tenant_report["state"] == "completed_with_holds"
    assert tenant_report["deleted"] == ["r-d2-a", "r-p1-a", "r-p1-b", "r-p2-a"]
    assert tenant_report["held"] == [{"record_id": "r-d2-held", "hold_id": "hold-1"}]
    assert tenant_report["audit_retained"] == ["r-p1-audit"]
    assert tenant_svc.active_record_ids(TENANT_A) == ["r-d2-held", "r-p1-audit"]
    assert tenant_svc.active_record_ids(TENANT_B) == ["r-b-a"]
    assert json.dumps(catalogs, sort_keys=True) == before_catalogs


def test_restore_does_not_resurrect_after_deletions() -> None:
    service, _, _ = _make_service()
    service.request(
        TENANT_A, "del-1", "principal", PRINCIPAL_1, PRINCIPAL_1, "2026-06-01T00:00:00+00:00"
    )
    service.verify(
        TENANT_A,
        "del-1",
        PRINCIPAL_1,
        {"kind": "reauthentication", "reference": "synthetic-reauth-1"},
        "2026-06-02T00:00:00+00:00",
    )
    service.execute(TENANT_A, "del-1", "2026-06-03T00:00:00+00:00")

    service.request(TENANT_A, "del-4", "device", DEVICE_2, ADMIN_A1, "2026-06-01T00:00:00+00:00")
    service.verify(TENANT_A, "del-4", ADMIN_A2, None, "2026-06-02T00:00:00+00:00")
    service.execute(TENANT_A, "del-4", "2026-06-03T00:00:00+00:00")

    restore_report = service.reconcile_restore("backup-1", "2026-06-04T00:00:00+00:00")
    assert restore_report == {
        "kept": ["r-d2-held", "r-p2-a"],
        "removed": ["r-d2-a", "r-p1-a"],
        "held": [],
    }


def test_module_is_offline_stdlib_only_and_artifacts_have_no_secrets() -> None:
    for py_path in (MODULE_PATH, Path(__file__)):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in FORBIDDEN_OFFLINE_IMPORTS
            elif isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in FORBIDDEN_OFFLINE_IMPORTS

    for path in (FIXTURE_PATH, MODULE_PATH, DOC_PATH, PROMPT_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert pattern not in text, f"unexpected secret-like pattern {pattern!r} in {path}"
    assert "synthetic" in FIXTURE_DATA["note"].lower()
