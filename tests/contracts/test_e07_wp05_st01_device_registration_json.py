"""Offline contract tests for UAD-E07-WP05-T01-ST01 (#542).

Replays every planned synthetic case in
``tests/fixtures/uad/tenant-device/device-registration.json`` against the real
device-registration module (``schemas/user-data/device-registration/device_registration.py``)
and verifies:
- Repeated registration of the same redeemed enrollment is idempotent, retains
  the original device UUID, and drops non-allowlisted claims such as hostname.
- Forged or foreign device UUIDs not issued for (tenant_id, enrollment_id) are
  denied with ``RegistrationDenied`` (``device_uuid_not_issued_for_enrollment``)
  and never authenticate.
- Revoked registrations fail authentication closed, cannot transition back to
  ``registered``, and revoked enrollments are denied.
- A reinstalled collector with the same hostname and a different
  ``collector_instance_id`` cannot claim an existing device registration.
- Replacement enrollments remain ``pending_decision`` without a UUID or
  authentication until an explicit admin decision (``same_device_reinstall`` vs
  ``new_device``) with actor and evidence.
- Cross-tenant authentication, status transitions, and enrollment binding fail
  closed.
- ``registered`` <-> ``suspended`` lifecycle transitions preserve history and
  gate authentication.
- Mismatched or incomplete collector claims are denied before recording state.
- Full replay retains case IDs, SHA-256 fixture digest, pass/refusal states,
  and zero unexpected outputs.

Python >= 3.12 standard library + pytest only; 100% offline; synthetic only.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "device-registration.json"
MODULE_PATH = ROOT / "schemas" / "user-data" / "device-registration" / "device_registration.py"
UUID_MODULE_PATH = ROOT / "schemas" / "user-data" / "device-uuid-generation" / "device_uuid_generation.py"
PARENT_TEST_PATH = ROOT / "schemas" / "user-data" / "device-registration" / "test_device_registration.py"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP05-T01-ST01.md"
SPEC_DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "device-registration.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module: {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


DR_MOD = _load_module("uad_e07_wp05_st01_device_registration", MODULE_PATH)
UUID_MOD = _load_module("uad_e07_wp05_st01_device_uuid_generation", UUID_MODULE_PATH)

RegistrationDenied = DR_MOD.RegistrationDenied
RegistrationError = DR_MOD.RegistrationError
RegistrationService = DR_MOD.RegistrationService
DeviceUuidIssuer = UUID_MOD.DeviceUuidIssuer

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}
ENROLLMENTS: dict[str, dict[str, Any]] = FIXTURE["enrollments"]

EXPECTED_CASE_NAMES = (
    "replay-same-enrollment-keeps-original-uuid",
    "forged-uuid-rejected",
    "revoked-registration-and-enrollment-fail",
    "reinstall-with-same-hostname-cannot-claim-device",
    "replacement-enrollment-needs-explicit-decision-same-device",
    "replacement-enrollment-decided-as-new-device",
    "cross-tenant-fails-closed",
    "suspend-and-resume",
    "collector-claims-must-match-enrollment",
)

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
ACTOR_ADMIN = "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"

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

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
)


def _fixture_digest() -> str:
    return hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()


def _new_service(hex_bytes: list[str] | None = None) -> tuple[Any, Any]:
    if hex_bytes is None:
        issuer = DeviceUuidIssuer()
    else:
        stream = iter(bytes.fromhex(h) for h in hex_bytes)
        issuer = DeviceUuidIssuer(random_source=lambda _n: next(stream))
    return RegistrationService(issuer), issuer


def _make_enrollment(
    *,
    enrollment_id: str = "enr-synthetic-test",
    tenant_id: str = TENANT_A,
    device_id: str | None = None,
    status: str = "enrolled",
    collector_type: str = "boinc",
    collector_version: str = "fixture-1.0",
) -> dict[str, Any]:
    return {
        "enrollment_id": enrollment_id,
        "tenant_id": tenant_id,
        "device_id": device_id,
        "actor": ACTOR_ADMIN,
        "enrolled_at": "2026-06-01T12:00:00+00:00",
        "collector": {"type": collector_type, "version": collector_version},
        "collection_categories": ["hardware_inventory", "software_inventory"],
        "status": status,
    }


def _replay_report() -> dict[str, Any]:
    digest = _fixture_digest()
    case_results: list[dict[str, Any]] = []
    unexpected_outputs: list[dict[str, Any]] = []

    for case in CASES:
        failures = DR_MOD.run_case(copy.deepcopy(case), copy.deepcopy(ENROLLMENTS))
        if failures:
            unexpected_outputs.append({"case_id": case["name"], "failures": failures})
        has_refusal = any("expect_error" in step or step.get("expect") is False for step in case["steps"])
        has_pass = any(
            step["op"] in ("register", "decide", "status") and "expect_error" not in step
            for step in case["steps"]
        )
        state = "mixed_pass_and_refusal" if (has_pass and has_refusal) else ("refused" if has_refusal else "pass")
        case_results.append(
            {
                "case_id": case["name"],
                "disposition": case["disposition"],
                "state": state,
                "step_count": len(case["steps"]),
            }
        )

    return {
        "fixture_path": str(FIXTURE_PATH.relative_to(ROOT)),
        "fixture_sha256": digest,
        "case_results": case_results,
        "unexpected_outputs": unexpected_outputs,
    }


def test_fixture_metadata_digest_and_case_inventory() -> None:
    """Verify fixture contract metadata, synthetic markers, digest stability, and case names."""
    assert FIXTURE_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()

    digest_before = _fixture_digest()
    assert re.fullmatch(r"[0-9a-f]{64}", digest_before)

    assert FIXTURE["contract"] == "uad.device-registration"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["synthetic"] is True
    assert set(FIXTURE["input_contract"]) == {"register", "decide", "status", "authenticate"}
    assert set(FIXTURE["output_shape"]) == {"register/decide", "authenticate"}

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"forbidden secret pattern matched: {pattern.pattern}"

    case_names = [case["name"] for case in CASES]
    assert len(case_names) == len(set(case_names)), "duplicate case names in fixture"
    assert tuple(case_names) == EXPECTED_CASE_NAMES

    for name, case in CASES_BY_NAME.items():
        assert case["input"], name
        assert case["expected_output"], name
        assert case["disposition"], name
        assert case["steps"], name

    assert _fixture_digest() == digest_before


def test_prompt_and_spec_align_with_fixture_cases() -> None:
    """Verify ST01 prompt and planning spec reference device-registration.json and cases."""
    st01_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    spec_text = SPEC_DOC_PATH.read_text(encoding="utf-8")

    assert "device-registration.json" in st01_text
    assert "tests/fixtures/uad/tenant-device/device-registration.json" in st01_text
    assert "tests/fixtures/uad/tenant-device/device-registration.json" in spec_text
    for required_case in (
        "replay-same-enrollment-keeps-original-uuid",
        "revoked-registration-and-enrollment-fail",
        "reinstall-with-same-hostname-cannot-claim-device",
    ):
        assert required_case in spec_text


def test_contracts_dir_has_no_init_and_module_is_offline_stdlib_only() -> None:
    """Ensure tests/contracts/ has no __init__.py and device_registration.py uses stdlib only."""
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    for path in (MODULE_PATH, UUID_MODULE_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), f"forbidden offline import in {path}"


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_planned_fixture_case_replay(case_name: str) -> None:
    """Replay every planned fixture case through device_registration.run_case."""
    case = copy.deepcopy(CASES_BY_NAME[case_name])
    enrollments_before = copy.deepcopy(ENROLLMENTS)

    failures = DR_MOD.run_case(case, enrollments_before)
    assert failures == [], f"{case_name} failed: {failures}"
    assert enrollments_before == ENROLLMENTS


def test_full_fixture_replay_retains_case_ids_digest_and_zero_unexpected_outputs() -> None:
    """Verify deterministic full replay report matching ST01 testing requirements."""
    report_a = _replay_report()
    report_b = _replay_report()

    assert report_a == report_b
    assert report_a["unexpected_outputs"] == []
    assert [entry["case_id"] for entry in report_a["case_results"]] == list(EXPECTED_CASE_NAMES)
    assert len(report_a["case_results"]) == 9
    assert DR_MOD.run_fixture(FIXTURE_PATH) == []


def test_replay_idempotency_and_claim_dropping_invariants() -> None:
    """Verify repeated enrollment returns original UUID and never persists unallowlisted claims."""
    service, issuer = _new_service(["a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"])
    issued = issuer.issue({"tenant_id": TENANT_A, "request_id": "enr-1"}, "2026-06-01T12:00:00+00:00")
    assert issued["device_uuid"] == ENROLLMENTS["enr-1"]["device_id"]

    claims = {
        "collector_type": "boinc",
        "collector_version": "fixture-1.0",
        "collector_instance_id": "collector-install-1",
        "hostname": "synthetic-host-a",
        "serial_number": "SYNTHETIC-EXAMPLE-SERIAL",
        "mac_address": "02:00:00:00:00:01",
        "owner": "synthetic-owner-example",
    }
    first = service.register(ENROLLMENTS["enr-1"], claims, "2026-06-01T12:01:00+00:00")
    second = service.register(ENROLLMENTS["enr-1"], claims, "2026-06-01T12:02:00+00:00")

    assert first == second
    assert len(service.registrations) == 1
    assert first["device_uuid"] == "a1a1a1a1-a1a1-41a1-a1a1-a1a1a1a1a1a1"
    assert first["ignored_claims"] == ["hostname", "mac_address", "owner", "serial_number"]
    serialized = json.dumps(service.registrations)
    for dropped_value in ("synthetic-host-a", "SYNTHETIC-EXAMPLE-SERIAL", "02:00:00:00:00:01", "synthetic-owner-example"):
        assert dropped_value not in serialized
    assert service.authenticate(TENANT_A, first["device_uuid"], "collector-install-1") is True


def test_forged_uuid_and_revoked_lifecycle_refusals() -> None:
    """Verify forged UUID denial hides internal reason externally and revoked state is terminal."""
    service, issuer = _new_service(["a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"])

    with pytest.raises(RegistrationDenied) as exc_info:
        service.register(
            ENROLLMENTS["enr-forged"],
            {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "collector-install-1"},
            "2026-06-01T12:01:00+00:00",
        )
    assert str(exc_info.value) == "registration_denied"
    assert exc_info.value.reason == "device_uuid_not_issued_for_enrollment"
    assert len(service.registrations) == 0
    assert service.audit[-1] == {
        "event": "denied",
        "reason": "device_uuid_not_issued_for_enrollment",
        "enrollment_id": "enr-forged",
    }
    assert service.authenticate(TENANT_A, ENROLLMENTS["enr-forged"]["device_id"], "collector-install-1") is False

    issuer.issue({"tenant_id": TENANT_A, "request_id": "enr-1"}, "2026-06-01T12:00:00+00:00")
    reg = service.register(
        ENROLLMENTS["enr-1"],
        {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "collector-install-1"},
        "2026-06-01T12:01:00+00:00",
    )
    service.set_status(TENANT_A, reg["registration_id"], "revoked", ACTOR_ADMIN, "2026-06-01T12:05:00+00:00", "credential compromised")
    assert service.authenticate(TENANT_A, reg["device_uuid"], "collector-install-1") is False

    for target_status in ("registered", "suspended", "retired"):
        with pytest.raises(RegistrationError, match="cannot move from revoked"):
            service.set_status(TENANT_A, reg["registration_id"], target_status, ACTOR_ADMIN, "2026-06-01T12:06:00+00:00", "retry")

    with pytest.raises(RegistrationDenied) as revoked_enr_exc:
        service.register(
            ENROLLMENTS["enr-revoked"],
            {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "collector-install-1"},
            "2026-06-01T12:07:00+00:00",
        )
    assert revoked_enr_exc.value.reason == "enrollment_not_active"


def test_replacement_decisions_lineage_and_terminal_retired_state() -> None:
    """Verify replacement enrollments wait pending_decision, then branch on explicit admin decision."""
    service, issuer = _new_service([
        "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
        "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
        "c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3",
    ])
    issuer.issue({"tenant_id": TENANT_A, "request_id": "enr-1"}, "2026-06-01T12:00:00+00:00")
    r1 = service.register(
        ENROLLMENTS["enr-1"],
        {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "collector-install-1", "hostname": "synthetic-host-a"},
        "2026-06-01T12:01:00+00:00",
    )
    r2 = service.register(
        ENROLLMENTS["enr-2"],
        {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "collector-install-2", "hostname": "synthetic-host-a"},
        "2026-06-01T12:02:00+00:00",
        replaces_registration=r1["registration_id"],
    )
    assert r2["status"] == "pending_decision"
    assert r2["device_uuid"] is None
    assert service.authenticate(TENANT_A, r1["device_uuid"], "collector-install-2") is False

    # Pending registration cannot jump straight to registered or suspended without decide().
    for invalid_status in ("registered", "suspended", "retired"):
        with pytest.raises(RegistrationError, match="cannot move from pending_decision"):
            service.set_status(TENANT_A, r2["registration_id"], invalid_status, ACTOR_ADMIN, "2026-06-01T12:03:00+00:00", "skip")

    # Missing actor/evidence or unknown decision must refuse.
    with pytest.raises(RegistrationError, match="actor and evidence"):
        service.decide(TENANT_A, r2["registration_id"], "same_device_reinstall", "", ["ticket"], "2026-06-01T12:04:00+00:00")
    with pytest.raises(RegistrationError, match="actor and evidence"):
        service.decide(TENANT_A, r2["registration_id"], "same_device_reinstall", ACTOR_ADMIN, [], "2026-06-01T12:04:00+00:00")
    with pytest.raises(RegistrationError, match="unknown decision"):
        service.decide(TENANT_A, r2["registration_id"], "auto_merge", ACTOR_ADMIN, ["ticket"], "2026-06-01T12:04:00+00:00")

    decided = service.decide(
        TENANT_A,
        r2["registration_id"],
        "same_device_reinstall",
        ACTOR_ADMIN,
        [{"source": "synthetic-ticket-7"}],
        "2026-06-01T12:05:00+00:00",
    )
    assert decided["status"] == "registered"
    assert decided["re_registration_of"] == r1["registration_id"]
    assert issuer.records[decided["device_uuid"]]["replaces"] == r1["device_uuid"]
    assert service.lineage(TENANT_A, r2["registration_id"]) == [r2["registration_id"], r1["registration_id"]]
    assert service.registrations[r1["registration_id"]]["status"] == "retired"
    assert service.authenticate(TENANT_A, r1["device_uuid"], "collector-install-1") is False
    assert service.authenticate(TENANT_A, decided["device_uuid"], "collector-install-2") is True

    # Retired registrations are terminal.
    with pytest.raises(RegistrationError, match="cannot move from retired"):
        service.set_status(TENANT_A, r1["registration_id"], "registered", ACTOR_ADMIN, "2026-06-01T12:06:00+00:00", "unretire")

    # Revoking a pending replacement prevents any later decision.
    enr_3 = _make_enrollment(enrollment_id="enr-3-synthetic-test", device_id=None)
    r3 = service.register(
        enr_3,
        {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "collector-install-3"},
        "2026-06-01T12:07:00+00:00",
        replaces_registration=r2["registration_id"],
    )
    service.set_status(TENANT_A, r3["registration_id"], "revoked", ACTOR_ADMIN, "2026-06-01T12:08:00+00:00", "cancelled")
    with pytest.raises(RegistrationError, match="not waiting for a decision"):
        service.decide(TENANT_A, r3["registration_id"], "new_device", ACTOR_ADMIN, ["ticket"], "2026-06-01T12:09:00+00:00")


@pytest.mark.parametrize(
    ("enrollment", "claims", "replaces_registration", "expected_reason"),
    [
        (
            _make_enrollment(enrollment_id=""),
            {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "i-test"},
            None,
            "enrollment_incomplete",
        ),
        (
            _make_enrollment(tenant_id=""),
            {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "i-test"},
            None,
            "enrollment_incomplete",
        ),
        (
            _make_enrollment(status="pending"),
            {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "i-test"},
            None,
            "enrollment_not_active",
        ),
        (
            _make_enrollment(),
            {"collector_type": "boinc", "collector_version": "fixture-1.0"},
            None,
            "collector_claims_missing",
        ),
        (
            _make_enrollment(),
            {"collector_type": "boinc", "collector_version": "fixture-2.0", "collector_instance_id": "i-test"},
            None,
            "collector_not_enrolled",
        ),
        (
            _make_enrollment(),
            {"collector_type": "fah", "collector_version": "fixture-1.0", "collector_instance_id": "i-test"},
            None,
            "collector_not_enrolled",
        ),
    ],
)
def test_register_refuses_invalid_inputs_and_persists_nothing(
    enrollment: dict[str, Any],
    claims: dict[str, Any],
    replaces_registration: str | None,
    expected_reason: str,
) -> None:
    """Verify every registration precondition fails closed without writing state."""
    service, _ = _new_service()
    with pytest.raises(RegistrationDenied) as exc_info:
        service.register(enrollment, claims, "2026-06-01T12:01:00+00:00", replaces_registration=replaces_registration)
    assert exc_info.value.reason == expected_reason
    assert len(service.registrations) == 0


def test_replacement_with_existing_uuid_or_unknown_target_refused() -> None:
    """Verify replacement enrollments cannot pre-supply a UUID or target missing/other-tenant registrations."""
    service, issuer = _new_service(["a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"])
    issuer.issue({"tenant_id": TENANT_A, "request_id": "enr-1"}, "2026-06-01T12:00:00+00:00")
    r1 = service.register(
        ENROLLMENTS["enr-1"],
        {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "collector-install-1"},
        "2026-06-01T12:01:00+00:00",
    )

    enr_with_uuid = _make_enrollment(
        enrollment_id="enr-replace-with-uuid-test",
        device_id="d4d4d4d4-d4d4-44d4-b4d4-d4d4d4d4d4d4",
    )
    with pytest.raises(RegistrationDenied) as exc_info:
        service.register(
            enr_with_uuid,
            {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "collector-install-2"},
            "2026-06-01T12:02:00+00:00",
            replaces_registration=r1["registration_id"],
        )
    assert exc_info.value.reason == "replacement_enrollment_has_uuid"

    with pytest.raises(RegistrationError, match="registration not found in tenant"):
        service.register(
            _make_enrollment(enrollment_id="enr-replace-missing-test"),
            {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "collector-install-2"},
            "2026-06-01T12:02:00+00:00",
            replaces_registration="reg-nonexistent-test",
        )

    with pytest.raises(RegistrationError, match="registration not found in tenant"):
        service.register(
            _make_enrollment(enrollment_id="enr-replace-cross-tenant-test", tenant_id=TENANT_B),
            {"collector_type": "boinc", "collector_version": "fixture-1.0", "collector_instance_id": "collector-install-2"},
            "2026-06-01T12:02:00+00:00",
            replaces_registration=r1["registration_id"],
        )


def test_run_case_reports_unknown_op() -> None:
    """Verify run_case fails explicitly when a fixture step names an unknown operation."""
    bad_case = {
        "name": "unknown-op-synthetic-test",
        "steps": [{"op": "invent_registration"}],
    }
    failures = DR_MOD.run_case(bad_case, ENROLLMENTS)
    assert failures == ["unknown-op-synthetic-test step 0 (invent_registration): unknown op"]
