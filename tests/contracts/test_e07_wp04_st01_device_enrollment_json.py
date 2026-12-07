"""Offline contract replay tests for UAD-E07-WP04-T01-ST01 (#541).

Replays the executable synthetic fixture at
``tests/fixtures/uad/tenant-device/device-enrollment.json`` against
``schemas/user-data/device-enrollment/device_enrollment.py`` using a fake clock
and fake issuer, and verifies every planned case, refusal/boundary invariant,
marker secrecy invariant, and lineage/lifecycle rule:

- ``authorized-enrollment-records-actor-time-categories`` (``enrolled``):
  admin approval + single-use fake marker redemption records approving actor,
  timestamp, collector, new device UUID, and accepted collection categories
  without storing or logging raw marker bytes.
- ``expired-marker-rejected`` (``rejected``): redemption at or after
  ``expires_at`` fails with generic ``enrollment_denied`` and internal audit
  reason ``marker_expired``.
- ``replayed-marker-rejected`` (``rejected``): second redemption of a used
  marker fails with ``enrollment_denied`` and internal reason ``marker_replayed``.
- ``wrong-tenant-marker-rejected`` (``rejected``): redeeming tenant A's marker
  under tenant B fails with ``wrong_tenant`` without enrolling or consuming the
  marker for tenant A.
- ``revoked-approval-rejected`` (``rejected``): revoking an approval before
  redemption fails with ``approval_revoked``.
- ``collector-and-consent-preview-enforced`` (``rejected``): disallowed
  collector type/version fails with ``collector_not_allowed``, altered category
  list fails with ``consent_preview_mismatch``, and never-issued marker fails
  with ``unknown_marker``.
- ``approval-guards`` (``rejected``): non-admin member approval fails with
  ``EnrollmentError``, TTL > 900s fails with ``EnrollmentError``, and cross-tenant
  marker issuance fails with ``UnknownRecord``.
- ``suspend-revoke-re-enroll-keeps-lineage`` (``lineage kept``): supports
  ``enrolled`` <-> ``suspended`` -> ``revoked`` (terminal), blocks cross-tenant
  status changes, and re-enrolls with a new device UUID linked via
  ``re_enrollment_of`` without mutating the prior enrollment record.

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic
data only.
"""

from __future__ import annotations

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "device-enrollment.json"
MODULE_PATH = (
    ROOT / "schemas" / "user-data" / "device-enrollment" / "device_enrollment.py"
)
README_PATH = ROOT / "schemas" / "user-data" / "device-enrollment" / "README.md"
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "device-enrollment.md"
PARENT_WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP04-T01.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP04-T01-ST01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_MODULE_NAME = "uad_e07_wp04_t01_device_enrollment"
_SPEC = importlib.util.spec_from_file_location(_MODULE_NAME, MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None, f"cannot load {MODULE_PATH}"
_MOD = sys.modules.get(_MODULE_NAME)
if _MOD is None:
    _MOD = importlib.util.module_from_spec(_SPEC)
    sys.modules[_SPEC.name] = _MOD
    _SPEC.loader.exec_module(_MOD)

ADMIN_ROLES: tuple[str, ...] = _MOD.ADMIN_ROLES
MAX_MARKER_TTL_SECONDS: int = _MOD.MAX_MARKER_TTL_SECONDS
EnrollmentDenied = _MOD.EnrollmentDenied
EnrollmentError = _MOD.EnrollmentError
EnrollmentService = _MOD.EnrollmentService
UnknownRecord = _MOD.UnknownRecord
marker_hash = _MOD.marker_hash
run_case = _MOD.run_case
run_fixture = _MOD.run_fixture

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
ADMIN_A = "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"
MEMBER_A = "c48d2e71-05fa-4b3c-9e86-2d17a9f0b453"
ADMIN_B = "3e8c51a9-7f06-4d2b-a4e7-19b0c6d83f52"
OWNER_SYNTHETIC = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"

DEFAULT_COLLECTORS = [{"type": "boinc", "versions": ["fixture-1.0"]}]
DEFAULT_COLLECTOR = {"type": "boinc", "version": "fixture-1.0"}
DEFAULT_CATEGORIES = ["hardware_inventory", "software_inventory"]

EXPECTED_CASE_NAMES = (
    "authorized-enrollment-records-actor-time-categories",
    "expired-marker-rejected",
    "replayed-marker-rejected",
    "wrong-tenant-marker-rejected",
    "revoked-approval-rejected",
    "collector-and-consent-preview-enforced",
    "approval-guards",
    "suspend-revoke-re-enroll-keeps-lineage",
)

EXPECTED_DISPOSITIONS = {
    "authorized-enrollment-records-actor-time-categories": "enrolled",
    "expired-marker-rejected": "rejected",
    "replayed-marker-rejected": "rejected",
    "wrong-tenant-marker-rejected": "rejected",
    "revoked-approval-rejected": "rejected",
    "collector-and-consent-preview-enforced": "rejected",
    "approval-guards": "rejected",
    "suspend-revoke-re-enroll-keeps-lineage": "lineage kept",
}

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
SHA256_RE = re.compile(r"^[\da-f]{64}$")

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


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _fixture_digest() -> str:
    return hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()


def _case_by_name(fixture: dict[str, Any], name: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["name"] == name:
            return case
    raise KeyError(f"missing case {name!r}")


def _fake_clock(minute: int, second: int = 0) -> str:
    return f"2026-06-01T12:{minute:02d}:{second:02d}+00:00"


def _build_service(
    fixture: dict[str, Any],
    *,
    markers: list[str] | None = None,
    device_ids: list[str] | None = None,
) -> EnrollmentService:
    roles = {(r["tenant_id"], r["principal_id"]): r["role"] for r in fixture["roles"]}
    marker_iter = iter(markers or ["fake-enrollment-marker-synthetic-default"])
    device_iter = iter(device_ids or ["11111111-1111-4111-8111-111111111111"])
    return EnrollmentService(
        roles=roles,
        marker_factory=lambda: next(marker_iter),
        device_id_factory=lambda: next(device_iter),
    )


def _replay_case_into_service(
    case: dict[str, Any],
    roles: list[dict[str, str]],
) -> tuple[EnrollmentService, dict[str, str]]:
    """Execute a fixture case step-by-step against EnrollmentService directly."""
    markers = iter(case.get("issuer_markers", []))
    devices = iter(case.get("device_ids", []))
    service = EnrollmentService(
        {(r["tenant_id"], r["principal_id"]): r["role"] for r in roles},
        lambda: next(markers),
        (lambda: next(devices)) if "device_ids" in case else None,
    )
    issued: dict[str, str] = {}
    snapshots: dict[str, dict[str, Any]] = {}

    for step in case["steps"]:
        op = step["op"]
        if "expect_error" in step:
            expected_exc = getattr(_MOD, step["expect_error"])
            with pytest.raises(expected_exc) as exc_info:
                if op == "approve":
                    service.create_approval(
                        step["tenant"],
                        step["approval"],
                        step["actor"],
                        step["collectors"],
                        step["categories"],
                        step["expires_at"],
                        step["now"],
                    )
                elif op == "issue":
                    service.issue_marker(step["tenant"], step["approval"])
                elif op == "redeem":
                    service.redeem(
                        step["tenant"],
                        issued.get(step["marker"], step["marker"]),
                        step["collector"],
                        step["categories"],
                        step["enrollment"],
                        step["now"],
                    )
                elif op == "status":
                    service.set_status(
                        step["tenant"],
                        step["enrollment"],
                        step["status"],
                        step["actor"],
                        step["now"],
                    )
                else:
                    raise AssertionError(f"unexpected expect_error op: {op}")

            if step["expect_error"] == "EnrollmentDenied":
                assert str(exc_info.value) == "enrollment_denied"
                assert exc_info.value.reason == step["expect_reason"]
            continue

        if op == "approve":
            created = service.create_approval(
                step["tenant"],
                step["approval"],
                step["actor"],
                step["collectors"],
                step["categories"],
                step["expires_at"],
                step["now"],
            )
            assert created == step["approval"]
        elif op == "re_enrollment":
            service.set_re_enrollment(step["tenant"], step["approval"], step["previous"])
        elif op == "issue":
            issued[step["as"]] = service.issue_marker(step["tenant"], step["approval"])
        elif op == "revoke_approval":
            service.revoke_approval(
                step["tenant"], step["approval"], step["actor"], step["now"]
            )
        elif op == "redeem":
            record = service.redeem(
                step["tenant"],
                issued.get(step["marker"], step["marker"]),
                step["collector"],
                step["categories"],
                step["enrollment"],
                step["now"],
            )
            for key, expected_val in step.get("expect", {}).items():
                assert record[key] == expected_val
        elif op == "status":
            service.set_status(
                step["tenant"],
                step["enrollment"],
                step["status"],
                step["actor"],
                step["now"],
            )
        elif op == "snapshot":
            snapshots[step["as"]] = copy.deepcopy(
                service._enrollment(step["tenant"], step["enrollment"])
            )
        elif op == "unchanged_since":
            assert (
                service._enrollment(step["tenant"], step["enrollment"])
                == snapshots[step["snapshot"]]
            )
        elif op == "lineage":
            assert (
                service.lineage(step["tenant"], step["enrollment"]) == step["expect"]
            )
        elif op == "count":
            assert len(service.enrollments) == step["expect"]
        else:
            raise AssertionError(f"unknown op: {op}")

    return service, issued


# ------------------------------------------- fixture structure & documentation


def test_fixture_exists_metadata_and_digest_deterministic() -> None:
    assert FIXTURE_PATH.is_file(), f"missing fixture: {FIXTURE_PATH}"
    fixture = _load_fixture()

    assert fixture["contract"] == "uad.device-enrollment"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert fixture["max_marker_ttl_seconds"] == MAX_MARKER_TTL_SECONDS == 900
    assert "fake issuer" in fixture["note"].lower()
    assert "fake clock" in fixture["note"].lower()
    assert set(fixture["input_contract"].keys()) == {"approve", "issue", "redeem", "status"}
    assert set(fixture["output_shape"].keys()) == {"redeem", "approve/issue/status"}

    digest_first = _fixture_digest()
    digest_second = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert SHA256_RE.fullmatch(digest_first)
    assert digest_first == digest_second


def test_fixture_cases_inventory_roles_and_synthetic_markers() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    names = tuple(case["name"] for case in cases)

    assert len(names) == len(set(names)), "duplicate case name in fixture"
    assert names == EXPECTED_CASE_NAMES

    for role_entry in fixture["roles"]:
        assert UUID_RE.fullmatch(role_entry["tenant_id"])
        assert UUID_RE.fullmatch(role_entry["principal_id"])
        assert role_entry["role"] in {"owner", "admin", "member"}

    for case in cases:
        name = case["name"]
        assert case["input"].strip(), name
        assert case["expected_output"].strip(), name
        assert case["disposition"] == EXPECTED_DISPOSITIONS[name], name
        assert isinstance(case["steps"], list) and case["steps"], name
        for marker in case.get("issuer_markers", []):
            assert marker.startswith("fake-enrollment-marker-"), marker
        for device_id in case.get("device_ids", []):
            assert UUID_RE.fullmatch(device_id), device_id


def test_fixture_has_no_secrets_and_matches_docs_and_work_items() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"forbidden pattern {pattern.pattern} in fixture"

    for path in (
        README_PATH,
        DOC_PATH,
        PARENT_WORK_ITEM_PATH,
        WORK_ITEM_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing doc: {path}"

    assert "device-enrollment.json" in WORK_ITEM_PATH.read_text(encoding="utf-8")
    assert "device-enrollment.json" in PARENT_WORK_ITEM_PATH.read_text(encoding="utf-8")
    assert "device-enrollment.json" in DOC_PATH.read_text(encoding="utf-8")
    assert "user_data" in THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")


# -------------------------------------------- full harness & per-case replay


def test_run_fixture_reports_zero_failures() -> None:
    assert run_fixture(FIXTURE_PATH) == []


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_each_fixture_case_replays_cleanly(case_name: str) -> None:
    fixture = _load_fixture()
    case = _case_by_name(fixture, case_name)
    assert run_case(case, fixture["roles"]) == []

    service, issued = _replay_case_into_service(case, fixture["roles"])
    serialized_state = json.dumps(
        [service.approvals, service.markers, service.enrollments, service.audit],
        default=str,
    )
    for raw_marker in issued.values():
        assert raw_marker not in serialized_state
        assert marker_hash(raw_marker) in service.markers


def test_case_01_authorized_enrollment_records_actor_time_and_categories() -> None:
    fixture = _load_fixture()
    case = _case_by_name(fixture, "authorized-enrollment-records-actor-time-categories")
    service, issued = _replay_case_into_service(case, fixture["roles"])

    assert len(service.enrollments) == 1
    rec = service.enrollments["enr-1"]
    assert rec == {
        "enrollment_id": "enr-1",
        "tenant_id": TENANT_A,
        "device_id": "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b",
        "approval_id": "ap-1",
        "actor": ADMIN_A,
        "enrolled_at": "2026-06-01T12:05:00+00:00",
        "collector": {"type": "boinc", "version": "fixture-1.0"},
        "collection_categories": ["hardware_inventory", "software_inventory"],
        "re_enrollment_of": None,
        "status": "enrolled",
        "status_history": [],
    }
    raw_marker = issued["m1"]
    assert raw_marker == "fake-enrollment-marker-0001"
    digest = marker_hash(raw_marker)
    assert digest.startswith("sha256:")
    assert service.markers[digest] == {
        "approval_id": "ap-1",
        "used_at": "2026-06-01T12:05:00+00:00",
    }
    assert [e["event"] for e in service.audit] == [
        "approval_created",
        "marker_issued",
        "enrolled",
    ]


def test_case_02_expired_marker_rejected() -> None:
    fixture = _load_fixture()
    case = _case_by_name(fixture, "expired-marker-rejected")
    service, issued = _replay_case_into_service(case, fixture["roles"])

    assert len(service.enrollments) == 0
    assert service.markers[marker_hash(issued["m1"])]["used_at"] is None
    assert service.audit[-1] == {
        "event": "enrollment_denied",
        "reason": "marker_expired",
        "claimed_tenant": TENANT_A,
        "at": "2026-06-01T12:10:00+00:00",
    }


def test_case_03_replayed_marker_rejected() -> None:
    fixture = _load_fixture()
    case = _case_by_name(fixture, "replayed-marker-rejected")
    service, issued = _replay_case_into_service(case, fixture["roles"])

    assert len(service.enrollments) == 1
    assert service.markers[marker_hash(issued["m1"])]["used_at"] == "2026-06-01T12:05:00+00:00"
    denials = [e for e in service.audit if e["event"] == "enrollment_denied"]
    assert denials == [
        {
            "event": "enrollment_denied",
            "reason": "marker_replayed",
            "claimed_tenant": TENANT_A,
            "at": "2026-06-01T12:06:00+00:00",
        }
    ]


def test_case_04_wrong_tenant_marker_rejected_without_burning_marker() -> None:
    fixture = _load_fixture()
    case = _case_by_name(fixture, "wrong-tenant-marker-rejected")
    service, _ = _replay_case_into_service(case, fixture["roles"])

    assert len(service.enrollments) == 1
    assert service.enrollments["enr-1"]["tenant_id"] == TENANT_A
    denials = [e for e in service.audit if e["event"] == "enrollment_denied"]
    assert denials == [
        {
            "event": "enrollment_denied",
            "reason": "wrong_tenant",
            "claimed_tenant": TENANT_B,
            "at": "2026-06-01T12:05:00+00:00",
        }
    ]


def test_case_05_revoked_approval_rejected() -> None:
    fixture = _load_fixture()
    case = _case_by_name(fixture, "revoked-approval-rejected")
    service, issued = _replay_case_into_service(case, fixture["roles"])

    assert len(service.enrollments) == 0
    assert service.approvals["ap-1"]["revoked_at"] == "2026-06-01T12:02:00+00:00"
    assert service.markers[marker_hash(issued["m1"])]["used_at"] is None
    assert [e["event"] for e in service.audit] == [
        "approval_created",
        "marker_issued",
        "approval_revoked",
        "enrollment_denied",
    ]
    assert service.audit[-1]["reason"] == "approval_revoked"


def test_case_06_collector_and_consent_preview_enforced() -> None:
    fixture = _load_fixture()
    case = _case_by_name(fixture, "collector-and-consent-preview-enforced")
    service, _ = _replay_case_into_service(case, fixture["roles"])

    assert len(service.enrollments) == 0
    denial_reasons = [
        e["reason"] for e in service.audit if e["event"] == "enrollment_denied"
    ]
    assert denial_reasons == [
        "collector_not_allowed",
        "collector_not_allowed",
        "consent_preview_mismatch",
        "unknown_marker",
    ]


def test_case_07_approval_guards_enforced() -> None:
    fixture = _load_fixture()
    case = _case_by_name(fixture, "approval-guards")
    service, issued = _replay_case_into_service(case, fixture["roles"])

    assert issued == {}
    assert list(service.approvals.keys()) == ["ap-1"]
    assert service.approvals["ap-1"]["tenant_id"] == TENANT_A


def test_case_08_suspend_revoke_re_enroll_keeps_lineage() -> None:
    fixture = _load_fixture()
    case = _case_by_name(fixture, "suspend-revoke-re-enroll-keeps-lineage")
    service, _ = _replay_case_into_service(case, fixture["roles"])

    enr1 = service.enrollments["enr-1"]
    enr2 = service.enrollments["enr-2"]
    assert enr1["status"] == "revoked"
    assert enr1["device_id"] == "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
    assert enr1["status_history"] == [
        {
            "from": "enrolled",
            "to": "suspended",
            "actor": ADMIN_A,
            "at": "2026-06-01T12:06:00+00:00",
        },
        {
            "from": "suspended",
            "to": "enrolled",
            "actor": ADMIN_A,
            "at": "2026-06-01T12:07:00+00:00",
        },
        {
            "from": "enrolled",
            "to": "revoked",
            "actor": ADMIN_A,
            "at": "2026-06-01T12:08:00+00:00",
        },
    ]
    assert enr2["device_id"] == "9b07e4d6-2a81-4f35-86c0-e3d1f5a2c978"
    assert enr2["device_id"] != enr1["device_id"]
    assert enr2["re_enrollment_of"] == "enr-1"
    assert service.lineage(TENANT_A, "enr-2") == ["enr-2", "enr-1"]
    assert service.lineage(TENANT_A, "enr-1") == ["enr-1"]


# ----------------------------------------- boundary, refusal, and edge cases


def test_fake_clock_ttl_and_expiry_boundaries() -> None:
    fixture = _load_fixture()
    service = _build_service(
        fixture,
        markers=["fake-enrollment-marker-ttl-1", "fake-enrollment-marker-ttl-900"],
        device_ids=[
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        ],
    )

    # Non-positive or >900s TTLs are refused at approval creation.
    for bad_expires in (_fake_clock(0, 0), _fake_clock(15, 1)):
        with pytest.raises(EnrollmentError, match="1 to 900 seconds"):
            service.create_approval(
                TENANT_A,
                "ap-bad",
                ADMIN_A,
                DEFAULT_COLLECTORS,
                DEFAULT_CATEGORIES,
                bad_expires,
                _fake_clock(0, 0),
            )

    # 1-second TTL boundary: enrolled at 0s, expired at 1s.
    service.create_approval(
        TENANT_A,
        "ap-1s",
        ADMIN_A,
        DEFAULT_COLLECTORS,
        DEFAULT_CATEGORIES,
        _fake_clock(0, 1),
        _fake_clock(0, 0),
    )
    m_1s = service.issue_marker(TENANT_A, "ap-1s")
    rec = service.redeem(
        TENANT_A, m_1s, DEFAULT_COLLECTOR, DEFAULT_CATEGORIES, "enr-1s", _fake_clock(0, 0)
    )
    assert rec["status"] == "enrolled"

    # 900-second TTL boundary: allowed at approval, denied at exact expiry second.
    service.create_approval(
        TENANT_A,
        "ap-900s",
        ADMIN_A,
        DEFAULT_COLLECTORS,
        DEFAULT_CATEGORIES,
        _fake_clock(15, 0),
        _fake_clock(0, 0),
    )
    m_900s = service.issue_marker(TENANT_A, "ap-900s")
    with pytest.raises(EnrollmentDenied) as exc_info:
        service.redeem(
            TENANT_A,
            m_900s,
            DEFAULT_COLLECTOR,
            DEFAULT_CATEGORIES,
            "enr-900s",
            _fake_clock(15, 0),
        )
    assert str(exc_info.value) == "enrollment_denied"
    assert exc_info.value.reason == "marker_expired"


def test_revoked_approval_timestamp_and_consent_ordering_edges() -> None:
    fixture = _load_fixture()
    service = _build_service(
        fixture,
        markers=["fake-enrollment-marker-rev-future", "fake-enrollment-marker-order"],
        device_ids=[
            "44444444-4444-4444-8444-444444444444",
            "55555555-5555-4555-8555-555555555555",
        ],
    )

    # Approval revoked at 12:05:00 blocks redemption at 12:05:00.
    service.create_approval(
        TENANT_A,
        "ap-rev",
        ADMIN_A,
        DEFAULT_COLLECTORS,
        DEFAULT_CATEGORIES,
        _fake_clock(10, 0),
        _fake_clock(0, 0),
    )
    m_rev = service.issue_marker(TENANT_A, "ap-rev")
    service.revoke_approval(TENANT_A, "ap-rev", ADMIN_A, _fake_clock(5, 0))
    with pytest.raises(EnrollmentDenied) as revoked_exc:
        service.redeem(
            TENANT_A, m_rev, DEFAULT_COLLECTOR, DEFAULT_CATEGORIES, "enr-rev", _fake_clock(5, 0)
        )
    assert revoked_exc.value.reason == "approval_revoked"

    # Dropped category is refused; exact same set in reverse order is accepted and normalized.
    service.create_approval(
        TENANT_A,
        "ap-order",
        ADMIN_A,
        DEFAULT_COLLECTORS,
        ["software_inventory", "hardware_inventory"],
        _fake_clock(10, 0),
        _fake_clock(0, 0),
    )
    m_order = service.issue_marker(TENANT_A, "ap-order")
    with pytest.raises(EnrollmentDenied) as subset_exc:
        service.redeem(
            TENANT_A,
            m_order,
            DEFAULT_COLLECTOR,
            ["hardware_inventory"],
            "enr-order",
            _fake_clock(2, 0),
        )
    assert subset_exc.value.reason == "consent_preview_mismatch"

    record = service.redeem(
        TENANT_A,
        m_order,
        DEFAULT_COLLECTOR,
        ["software_inventory", "hardware_inventory"],
        "enr-order",
        _fake_clock(3, 0),
    )
    assert record["collection_categories"] == ["hardware_inventory", "software_inventory"]


def test_owner_role_allowed_and_empty_or_invalid_lifecycle_refused() -> None:
    fixture = _load_fixture()
    roles = list(fixture["roles"]) + [
        {"tenant_id": TENANT_A, "principal_id": OWNER_SYNTHETIC, "role": "owner"}
    ]
    service = EnrollmentService(
        {(r["tenant_id"], r["principal_id"]): r["role"] for r in roles},
        lambda: "fake-enrollment-marker-owner-test",
        lambda: "66666666-6666-4666-8666-666666666666",
    )

    with pytest.raises(EnrollmentError, match="allowed collectors and collection categories"):
        service.create_approval(
            TENANT_A, "ap-empty-c", OWNER_SYNTHETIC, [], DEFAULT_CATEGORIES, _fake_clock(5), _fake_clock(0)
        )
    with pytest.raises(EnrollmentError, match="allowed collectors and collection categories"):
        service.create_approval(
            TENANT_A, "ap-empty-cat", OWNER_SYNTHETIC, DEFAULT_COLLECTORS, [], _fake_clock(5), _fake_clock(0)
        )

    service.create_approval(
        TENANT_A,
        "ap-owner",
        OWNER_SYNTHETIC,
        DEFAULT_COLLECTORS,
        DEFAULT_CATEGORIES,
        _fake_clock(10),
        _fake_clock(0),
    )
    marker = service.issue_marker(TENANT_A, "ap-owner")
    rec = service.redeem(
        TENANT_A, marker, DEFAULT_COLLECTOR, DEFAULT_CATEGORIES, "enr-owner", _fake_clock(1)
    )
    assert rec["actor"] == OWNER_SYNTHETIC

    # Re-enrollment before revocation is refused.
    service.create_approval(
        TENANT_A,
        "ap-re-early",
        OWNER_SYNTHETIC,
        DEFAULT_COLLECTORS,
        DEFAULT_CATEGORIES,
        _fake_clock(10),
        _fake_clock(2),
    )
    with pytest.raises(EnrollmentError, match="revoked first"):
        service.set_re_enrollment(TENANT_A, "ap-re-early", "enr-owner")

    # Self-transition enrolled -> enrolled is refused.
    with pytest.raises(EnrollmentError, match="cannot move from enrolled to enrolled"):
        service.set_status(TENANT_A, "enr-owner", "enrolled", OWNER_SYNTHETIC, _fake_clock(3))

    # Cross-tenant revoke and lineage lookups fail closed as UnknownRecord.
    with pytest.raises(UnknownRecord):
        service.revoke_approval(TENANT_B, "ap-owner", ADMIN_B, _fake_clock(3))
    with pytest.raises(UnknownRecord):
        service.lineage(TENANT_B, "enr-owner")
