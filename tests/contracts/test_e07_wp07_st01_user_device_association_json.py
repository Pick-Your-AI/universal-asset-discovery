"""Offline contract tests for UAD-E07-WP07-T01-ST01 (#544).

Replays every planned synthetic case in
``tests/fixtures/uad/tenant-device/user-device-association.json`` against the
real association ledger module
(``schemas/user-data/user-device-association/user_device_association.py``) and
verifies:
- All 6 documented ST01 cases (``concurrent-associations-keep-separate-roles``,
  ``grant-revoke-regrant-keeps-lineage``, ``revoke-one-grant-keeps-the-others``,
  ``other-tenant-cannot-associate-the-uuid``, ``device-administrator-may-grant``,
  and ``guards``) match expected outputs, lineages, histories, and refusals.
- Concurrent associations preserve separate roles across accounts and within
  the same account, while enforcing at most one active ``primary_user``.
- Revoking a grant ends only that grant without deleting association history
  or altering the device's own observation history.
- Re-grants create new records chained via ``re_grant_of``.
- Cross-tenant grant, revoke, active, and history queries on another tenant's
  device UUID fail closed (``UnknownDevice`` / ``AssociationError``) identically
  to an unknown UUID.
- Guardrails refuse suspended accounts, retired devices, missing reasons,
  unknown roles, duplicate active roles, and unauthorized actors.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "user-device-association.json"
MODULE_PATH = (
    ROOT / "schemas" / "user-data" / "user-device-association" / "user_device_association.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "user-device-association.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP07-T01-ST01.md"

EXPECTED_CASE_NAMES = (
    "concurrent-associations-keep-separate-roles",
    "grant-revoke-regrant-keeps-lineage",
    "revoke-one-grant-keeps-the-others",
    "other-tenant-cannot-associate-the-uuid",
    "device-administrator-may-grant",
    "guards",
)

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


_UDA_MOD = _load_module("uad_e07_wp07_t01_user_device_association", MODULE_PATH)

ROLES: tuple[str, ...] = _UDA_MOD.ROLES
TENANT_ADMIN_ROLES: tuple[str, ...] = _UDA_MOD.TENANT_ADMIN_ROLES
AssociationError = _UDA_MOD.AssociationError
UnknownDevice = _UDA_MOD.UnknownDevice
AssociationLedger = _UDA_MOD.AssociationLedger
run_case = _UDA_MOD.run_case
run_fixture = _UDA_MOD.run_fixture

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
DEVICE_A_REG = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
DEVICE_A_RET = "0d6a2f84-b937-4e15-8c40-a7f3e21b9c65"
DEVICE_B_REG = "9b07e4d6-2a81-4f35-86c0-e3d1f5a2c978"
UNKNOWN_SYNTHETIC_DEVICE = "11111111-2222-4333-8444-555555555555"


def _make_ledger(fixture: dict[str, Any] | None = None) -> tuple[Any, dict[str, dict[str, Any]]]:
    """Build a fresh AssociationLedger and mutable device map from the synthetic fixture."""
    src = fixture or FIXTURE_DATA
    accounts = {(a["tenant_id"], a["account_id"]): a["state"] for a in src["accounts"]}
    devices = {
        d["device_uuid"]: {
            "tenant_id": d["tenant_id"],
            "status": d["status"],
            "history": list(d["history"]),
        }
        for d in src["devices"]
    }
    roles = {(r["tenant_id"], r["account_id"]): r["role"] for r in src["tenant_roles"]}
    return AssociationLedger(accounts, devices, roles), devices


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden network/subprocess import in {path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
    )


def test_fixture_structure_synthetic_markers_and_doc_alignment() -> None:
    assert FIXTURE_DATA["contract"] == "uad.user-device-association"
    assert FIXTURE_DATA["contract_version"] == "1.0.0"
    assert FIXTURE_DATA["synthetic"] is True
    assert "synthetic" in FIXTURE_DATA["note"].lower()

    assert set(FIXTURE_DATA["input_contract"].keys()) == {"grant", "revoke", "active/history"}
    assert set(FIXTURE_DATA["output_shape"].keys()) == {"grant", "active", "history", "lineage"}

    for account in FIXTURE_DATA["accounts"]:
        assert UUID_RE.fullmatch(account["tenant_id"])
    for device in FIXTURE_DATA["devices"]:
        assert UUID_RE.fullmatch(device["device_uuid"])
        assert UUID_RE.fullmatch(device["tenant_id"])
    for role in FIXTURE_DATA["tenant_roles"]:
        assert UUID_RE.fullmatch(role["tenant_id"])

    case_names = [case["name"] for case in CASES]
    assert len(case_names) == len(set(case_names)), "duplicate case name in fixture"
    assert tuple(case_names) == EXPECTED_CASE_NAMES

    for case in CASES:
        assert isinstance(case["input"], str) and case["input"].strip()
        assert isinstance(case["expected_output"], str) and case["expected_output"].strip()
        assert isinstance(case["disposition"], str) and case["disposition"].strip()
        assert isinstance(case["steps"], list) and case["steps"]

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "user-device-association.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    for name in ("concurrent-associations-keep-separate-roles",
                 "revoke-one-grant-keeps-the-others",
                 "other-tenant-cannot-associate-the-uuid"):
        assert name in doc_text, f"{name} missing from {DOC_PATH}"


def test_offline_stdlib_only_and_no_secret_patterns() -> None:
    _assert_no_forbidden_imports(MODULE_PATH)
    _assert_no_forbidden_imports(Path(__file__))
    for path in (FIXTURE_PATH, DOC_PATH, MODULE_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret-like pattern in {path}"


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_fixture_case_replay_passes(case: dict[str, Any]) -> None:
    assert run_case(case, copy.deepcopy(FIXTURE_DATA)) == []


def test_run_fixture_determinism_and_sha256_digest() -> None:
    first = run_fixture(FIXTURE_PATH)
    second = run_fixture(FIXTURE_PATH)
    digest = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()

    assert first == [] and second == []
    assert len(digest) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest)


def test_concurrent_associations_keep_separate_roles() -> None:
    ledger, devices = _make_ledger()
    at = "2026-06-01T00:00:00+00:00"

    a1 = ledger.grant(TENANT_A, DEVICE_A_REG, "acct-1", "primary_user", "acct-admin", "synthetic assignment", at)
    a2 = ledger.grant(TENANT_A, DEVICE_A_REG, "acct-2", "shared_user", "acct-admin", "synthetic assignment", at)
    a3 = ledger.grant(TENANT_A, DEVICE_A_REG, "acct-2", "administrator", "acct-admin", "synthetic assignment", at)

    assert len({a1, a2, a3}) == 3
    active_pairs = sorted([r["account_id"], r["role"]] for r in ledger.active(TENANT_A, DEVICE_A_REG))
    assert active_pairs == [
        ["acct-1", "primary_user"],
        ["acct-2", "administrator"],
        ["acct-2", "shared_user"],
    ]
    history = ledger.history(TENANT_A, DEVICE_A_REG)
    assert len(history) == 3
    assert all(rec["re_grant_of"] is None and rec["revoked_at"] is None for rec in history)
    assert devices[DEVICE_A_REG]["history"] == ["obs-001", "obs-002"]


def test_grant_revoke_regrant_keeps_lineage_and_rejects_double_revoke() -> None:
    ledger, devices = _make_ledger()
    a1 = ledger.grant(
        TENANT_A, DEVICE_A_REG, "acct-1", "shared_user",
        "acct-admin", "synthetic assignment", "2026-06-01T00:00:00+00:00",
    )
    ledger.revoke(
        TENANT_A, a1, "acct-admin", "synthetic change", "2026-06-03T00:00:00+00:00"
    )
    assert ledger.active(TENANT_A, DEVICE_A_REG) == []

    a2 = ledger.grant(
        TENANT_A, DEVICE_A_REG, "acct-1", "shared_user",
        "acct-admin", "synthetic assignment", "2026-06-05T00:00:00+00:00",
    )
    assert a2 != a1
    assert ledger.lineage(a2) == [a2, a1]
    assert ledger.lineage(a1) == [a1]

    history = ledger.history(TENANT_A, DEVICE_A_REG)
    assert [(r["association_id"], r["role"], r["revoked_at"] is not None, r["re_grant_of"]) for r in history] == [
        (a1, "shared_user", True, None),
        (a2, "shared_user", False, a1),
    ]
    assert history[0]["revoked_by"] == "acct-admin"
    assert history[0]["revoke_reason"] == "synthetic change"

    with pytest.raises(AssociationError, match="already revoked"):
        ledger.revoke(TENANT_A, a1, "acct-admin", "synthetic change", "2026-06-06T00:00:00+00:00")
    assert devices[DEVICE_A_REG]["history"] == ["obs-001", "obs-002"]


def test_targeted_revoke_keeps_sibling_grants_and_device_history() -> None:
    ledger, devices = _make_ledger()
    at = "2026-06-01T00:00:00+00:00"
    a1 = ledger.grant(TENANT_A, DEVICE_A_REG, "acct-1", "primary_user", "acct-admin", "synthetic assignment", at)
    a2 = ledger.grant(TENANT_A, DEVICE_A_REG, "acct-2", "shared_user", "acct-admin", "synthetic assignment", at)
    a3 = ledger.grant(TENANT_A, DEVICE_A_REG, "acct-2", "administrator", "acct-admin", "synthetic assignment", at)

    ledger.revoke(TENANT_A, a2, "acct-admin", "synthetic change", "2026-06-04T00:00:00+00:00")

    assert sorted([r["account_id"], r["role"]] for r in ledger.active(TENANT_A, DEVICE_A_REG)) == [
        ["acct-1", "primary_user"],
        ["acct-2", "administrator"],
    ]
    assert [(r["association_id"], r["role"], r["revoked_at"] is not None)
            for r in ledger.history(TENANT_A, DEVICE_A_REG)] == [
        (a1, "primary_user", False),
        (a2, "shared_user", True),
        (a3, "administrator", False),
    ]
    assert devices[DEVICE_A_REG]["history"] == ["obs-001", "obs-002"]


def test_cross_tenant_uuid_refusals_match_unknown_device() -> None:
    ledger, _ = _make_ledger()
    a1 = ledger.grant(
        TENANT_A, DEVICE_A_REG, "acct-1", "primary_user",
        "acct-admin", "synthetic assignment", "2026-06-01T00:00:00+00:00",
    )

    for target_uuid in (DEVICE_A_REG, UNKNOWN_SYNTHETIC_DEVICE):
        with pytest.raises(UnknownDevice):
            ledger.grant(
                TENANT_B, target_uuid, "acct-b1", "shared_user",
                "acct-b-admin", "synthetic assignment", "2026-06-01T00:00:00+00:00",
            )
        with pytest.raises(UnknownDevice):
            ledger.active(TENANT_B, target_uuid)
        with pytest.raises(UnknownDevice):
            ledger.history(TENANT_B, target_uuid)

    with pytest.raises(AssociationError, match="not found in tenant"):
        ledger.revoke(
            TENANT_B, a1, "acct-b-admin", "synthetic change", "2026-06-02T00:00:00+00:00"
        )

    assert sorted([r["account_id"], r["role"]] for r in ledger.active(TENANT_A, DEVICE_A_REG)) == [
        ["acct-1", "primary_user"],
    ]


def test_device_administrator_delegation_and_non_admin_refusal() -> None:
    ledger, _ = _make_ledger()
    at = "2026-06-01T00:00:00+00:00"
    ledger.grant(TENANT_A, DEVICE_A_REG, "acct-2", "administrator", "acct-admin", "synthetic assignment", at)
    a2 = ledger.grant(TENANT_A, DEVICE_A_REG, "acct-1", "shared_user", "acct-2", "synthetic assignment", at)

    with pytest.raises(AssociationError, match="grantor"):
        ledger.grant(TENANT_A, DEVICE_A_REG, "acct-2", "shared_user", "acct-1", "synthetic assignment", at)

    assert sorted([r["account_id"], r["role"]] for r in ledger.active(TENANT_A, DEVICE_A_REG)) == [
        ["acct-1", "shared_user"],
        ["acct-2", "administrator"],
    ]

    # Device administrator can also revoke on that device, whereas non-admin cannot.
    with pytest.raises(AssociationError, match="revoker"):
        ledger.revoke(TENANT_A, a2, "acct-1", "synthetic change", "2026-06-02T00:00:00+00:00")
    ledger.revoke(TENANT_A, a2, "acct-2", "synthetic change", "2026-06-02T00:00:00+00:00")
    assert sorted([r["account_id"], r["role"]] for r in ledger.active(TENANT_A, DEVICE_A_REG)) == [
        ["acct-2", "administrator"],
    ]


def test_guard_refusals_and_edge_invariants() -> None:
    ledger, _ = _make_ledger()
    at = "2026-06-01T00:00:00+00:00"
    a1 = ledger.grant(TENANT_A, DEVICE_A_REG, "acct-1", "primary_user", "acct-admin", "synthetic assignment", at)

    refusal_calls = [
        ("second primary_user", lambda: ledger.grant(
            TENANT_A, DEVICE_A_REG, "acct-2", "primary_user", "acct-admin", "synthetic assignment", at)),
        ("duplicate role", lambda: ledger.grant(
            TENANT_A, DEVICE_A_REG, "acct-1", "primary_user", "acct-admin", "synthetic assignment", at)),
        ("suspended account", lambda: ledger.grant(
            TENANT_A, DEVICE_A_REG, "acct-suspended", "shared_user", "acct-admin", "synthetic assignment", at)),
        ("cross-tenant account", lambda: ledger.grant(
            TENANT_A, DEVICE_A_REG, "acct-b1", "shared_user", "acct-admin", "synthetic assignment", at)),
        ("retired device", lambda: ledger.grant(
            TENANT_A, DEVICE_A_RET, "acct-1", "shared_user", "acct-admin", "synthetic assignment", at)),
        ("empty grant reason", lambda: ledger.grant(
            TENANT_A, DEVICE_A_REG, "acct-2", "shared_user", "acct-admin", "", at)),
        ("unknown role", lambda: ledger.grant(
            TENANT_A, DEVICE_A_REG, "acct-2", "owner", "acct-admin", "synthetic assignment", at)),
        ("empty revoke reason", lambda: ledger.revoke(
            TENANT_A, a1, "acct-admin", "", "2026-06-02T00:00:00+00:00")),
        ("unknown association id", lambda: ledger.revoke(
            TENANT_A, "assoc-synthetic-missing", "acct-admin", "synthetic change", "2026-06-02T00:00:00+00:00")),
    ]
    for label, call in refusal_calls:
        with pytest.raises(AssociationError):
            call()
        assert len(ledger.active(TENANT_A, DEVICE_A_REG)) == 1, f"state mutated on refused {label}"

    # Retired device still allows reading active and history (read-only auditability).
    assert ledger.active(TENANT_A, DEVICE_A_RET) == []
    assert ledger.history(TENANT_A, DEVICE_A_RET) == []


def test_time_bounded_active_three_link_lineage_and_defensive_copies() -> None:
    ledger, _ = _make_ledger()
    a1 = ledger.grant(
        TENANT_A, DEVICE_A_REG, "acct-1", "primary_user",
        "acct-admin", "synthetic assignment", "2026-06-02T00:00:00+00:00",
    )
    assert ledger.active(TENANT_A, DEVICE_A_REG, at="2026-06-01T23:59:59+00:00") == []
    assert [r["association_id"] for r in ledger.active(TENANT_A, DEVICE_A_REG, at="2026-06-02T00:00:00+00:00")] == [a1]

    ledger.revoke(TENANT_A, a1, "acct-admin", "synthetic change", "2026-06-03T00:00:00+00:00")
    a2 = ledger.grant(
        TENANT_A, DEVICE_A_REG, "acct-1", "primary_user",
        "acct-admin", "synthetic assignment", "2026-06-04T00:00:00+00:00",
    )
    ledger.revoke(TENANT_A, a2, "acct-admin", "synthetic change", "2026-06-05T00:00:00+00:00")
    a3 = ledger.grant(
        TENANT_A, DEVICE_A_REG, "acct-1", "primary_user",
        "acct-admin", "synthetic assignment", "2026-06-06T00:00:00+00:00",
    )
    assert ledger.lineage(a3) == [a3, a2, a1]

    # Mutating returned history dicts must not corrupt ledger state.
    snapshot = ledger.history(TENANT_A, DEVICE_A_REG)
    snapshot[0]["role"] = "tampered-synthetic"
    assert ledger.history(TENANT_A, DEVICE_A_REG)[0]["role"] == "primary_user"


def test_tenant_owner_role_and_device_scope_isolation() -> None:
    synthetic_fixture = copy.deepcopy(FIXTURE_DATA)
    synthetic_fixture["devices"].append(
        {
            "device_uuid": "4c8e2a10-7b59-4d32-9a61-f0e8c4b2d753",
            "tenant_id": TENANT_A,
            "status": "registered",
            "history": ["obs-synthetic-2"],
        }
    )
    synthetic_fixture["tenant_roles"].append(
        {"tenant_id": TENANT_A, "account_id": "acct-owner-synthetic", "role": "owner"}
    )
    synthetic_fixture["accounts"].append(
        {"tenant_id": TENANT_A, "account_id": "acct-owner-synthetic", "state": "active"}
    )
    second_device = "4c8e2a10-7b59-4d32-9a61-f0e8c4b2d753"

    ledger, _ = _make_ledger(synthetic_fixture)
    at = "2026-06-01T00:00:00+00:00"
    assert set(TENANT_ADMIN_ROLES) == {"owner", "admin"}
    assert set(ROLES) == {"primary_user", "shared_user", "administrator"}

    # Tenant owner can grant on any registered device in the tenant.
    a_admin = ledger.grant(
        TENANT_A, DEVICE_A_REG, "acct-2", "administrator",
        "acct-owner-synthetic", "synthetic owner grant", at,
    )
    assert a_admin == "assoc-1"

    # Device administrator on DEVICE_A_REG cannot grant on second_device in the same tenant.
    with pytest.raises(AssociationError, match="grantor"):
        ledger.grant(TENANT_A, second_device, "acct-1", "shared_user", "acct-2", "synthetic assignment", at)
