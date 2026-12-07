"""Offline contract replay tests for UAD-E07-WP18-T01-ST01 (#555).

Replays the executable synthetic fixture at
``tests/fixtures/uad/tenant-device/retention-management.json`` against
``services/api/user-data/retention-management/retention_management.py`` and
verifies every planned case, refusal/boundary invariant, tenant isolation
guard, policy-version rule, backup reporting rule, and separate execution
authorization invariant:

- ``exact-expiry-boundary-across-timezones`` (``exact boundary, no deletion``):
  synthetic clock 1 second before expiry retains raw records, exact expiry at
  UTC midnight and equivalent ``+05:30`` offset expire both, ``expires_at`` is
  reported in UTC, and no records are deleted.
- ``legal-hold-blocks-purge`` (``held``): active ``hold-1`` overrides TTL
  expiry, records ``hold_id``, excludes the held record from
  ``would_tombstone``, and mutates nothing.
- ``mixed-tenants-scoped-dry-run`` (``scoped, fail closed``): dry run lists
  only the caller's tenant records, cross-tenant dry-run/execute attempts fail
  closed (``forbidden`` / ``not_found``), missing policy refuses with
  ``no_policy``, and no records are deleted.
- ``policy-version-change`` (``version in force``): dry runs at 14 June vs
  20 June select ``v1`` (30d) vs ``v2`` (60d) and recalculate ``expires_at``
  without deleting records.
- ``backup-retention-reported-separately`` (``reported``): tenant A backup
  catalog entries report independent ``platform_backups`` expiry/state while
  excluding tenant B backups.
- ``execution-is-separately-authorized`` (``authorized execution``): non-owner
  and self-planning approvers are refused (``forbidden``), distinct owner
  approval emits tombstones once and removes only unheld expired records,
  repeat execution emits nothing new, and backdated policy change makes an
  unexecuted plan fail with ``stale_plan``.
- ``invalid-policy-overrides-refused`` (``rejected``): above-bound, missing
  class, unknown class, and negative TTL overrides are refused with
  ``invalid_policy`` while leaving ``v2`` in force.
- ``scheduled-runs-only-plan`` (``planned only``): scheduler emits dry-run
  plans for tenants with active policies and deletes nothing.

Python >= 3.12 standard library + pytest only; 100% offline; synthetic data
only.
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

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "retention-management.json"
)
MODULE_PATH = (
    ROOT
    / "services"
    / "api"
    / "user-data"
    / "retention-management"
    / "retention_management.py"
)
ENGINE_PATH = ROOT / "database" / "retention" / "retention_policy.py"
README_PATH = (
    ROOT / "services" / "api" / "user-data" / "retention-management" / "README.md"
)
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "retention-management.md"
PARENT_WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP18-T01.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP18-T01-ST01.md"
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


_RM_MOD = _load_module("uad_e07_wp18_t01_retention_management", MODULE_PATH)

RetentionManagement = _RM_MOD.RetentionManagement
RetentionRefused = _RM_MOD.RetentionRefused
PLANNER_ROLES: tuple[str, ...] = _RM_MOD.PLANNER_ROLES
APPROVER_ROLES: tuple[str, ...] = _RM_MOD.APPROVER_ROLES
run_case = _RM_MOD.run_case
run_fixture = _RM_MOD.run_fixture

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
TENANT_C = "0d6a2f84-b937-4e15-8c40-a7f3e21b9c65"

OWNER_A1 = "1a6e8f30-9b24-4c71-a5d3-7e0f2b84c169"
OWNER_A2 = "9c3e2a17-4b8d-4f60-a1c5-7e2d9b0f6a38"
ADMIN_A = "c48d2e71-05fa-4b3c-9e86-2d17a9f0b453"
OWNER_B = "6c2b8e45-f019-4a73-9d6e-b5a40c3f7e18"
OWNER_C = "2f8a05c7-e1b9-4c64-9d3a-6b0e7f1c2d85"

ALL_INITIAL_RECORD_IDS = [
    "r-a-1",
    "r-a-2",
    "r-a-3",
    "r-a-audit",
    "r-a-held",
    "r-a-proj",
    "r-b-1",
]
TENANT_A_RECORD_IDS = [
    "r-a-1",
    "r-a-2",
    "r-a-3",
    "r-a-audit",
    "r-a-held",
    "r-a-proj",
]

EXPECTED_CASE_NAMES = (
    "exact-expiry-boundary-across-timezones",
    "legal-hold-blocks-purge",
    "mixed-tenants-scoped-dry-run",
    "policy-version-change",
    "backup-retention-reported-separately",
    "execution-is-separately-authorized",
    "invalid-policy-overrides-refused",
    "scheduled-runs-only-plan",
)

EXPECTED_DISPOSITIONS = {
    "exact-expiry-boundary-across-timezones": "exact boundary, no deletion",
    "legal-hold-blocks-purge": "held",
    "mixed-tenants-scoped-dry-run": "scoped, fail closed",
    "policy-version-change": "version in force",
    "backup-retention-reported-separately": "reported",
    "execution-is-separately-authorized": "authorized execution",
    "invalid-policy-overrides-refused": "rejected",
    "scheduled-runs-only-plan": "planned only",
}

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")
SHA256_HEX_RE = re.compile(r"^[\da-f]{64}$")
SHA256_PREFIXED_RE = re.compile(r"^sha256:[\da-f]{64}$")
UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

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


def _assert_no_forbidden_imports(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
        f"forbidden offline import in {path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
    )


def _replay_case(case: dict[str, Any]) -> tuple[Any, list[Any]]:
    """Replay a fixture case step-by-step directly against RetentionManagement."""
    service = RetentionManagement(copy.deepcopy(FIXTURE_DATA))
    outputs: list[Any] = []

    for step in case["steps"]:
        op = step["op"]
        if "expect_error" in step:
            with pytest.raises(RetentionRefused) as exc_info:
                if op == "dry_run":
                    service.dry_run(
                        step["tenant"], step["planner"], step["plan_id"], step["at"]
                    )
                elif op == "execute":
                    service.execute(
                        step["tenant"], step["plan_id"], step["approver"], step["at"]
                    )
                elif op == "add_policy":
                    service.add_policy_version(step["version"])
                else:
                    raise AssertionError(f"unexpected expect_error op: {op}")
            assert exc_info.value.code == step["expect_error"]
            outputs.append({"error": exc_info.value.code})
            continue

        if op == "dry_run":
            plan = service.dry_run(
                step["tenant"], step["planner"], step["plan_id"], step["at"]
            )
            view = {
                "actions": {r["record_id"]: r["action"] for r in plan["records"]},
                "expires_at": {r["record_id"]: r["expires_at"] for r in plan["records"]},
                "holds": {
                    r["record_id"]: r["hold_id"] for r in plan["records"] if r["hold_id"]
                },
                "would_tombstone": plan["would_tombstone"],
                "backups": plan["backups"],
                "policy_version": plan["policy_version"],
                "record_ids": [r["record_id"] for r in plan["records"]],
            }
            for key, expected_val in step.get("expect", {}).items():
                assert view[key] == expected_val
            outputs.append(plan)
        elif op == "execute":
            res = service.execute(
                step["tenant"], step["plan_id"], step["approver"], step["at"]
            )
            if "expect" in step:
                assert res == step["expect"]
            outputs.append(res)
        elif op == "add_policy":
            service.add_policy_version(step["version"])
            outputs.append(None)
        elif op == "scheduled":
            planned = service.scheduled(step["at"])
            if "expect" in step:
                assert planned == step["expect"]
            outputs.append(planned)
        elif op == "record_ids":
            current = sorted(service.records)
            assert current == step["expect"]
            outputs.append(current)
        else:
            raise AssertionError(f"unknown step op: {op}")

    return service, outputs


# ------------------------------------------- fixture structure & documentation


def test_fixture_exists_metadata_synthetic_markers_and_digest_determinism() -> None:
    assert FIXTURE_PATH.is_file(), f"missing fixture: {FIXTURE_PATH}"
    assert FIXTURE_DATA["schema_version"] == "1.0.0"
    assert FIXTURE_DATA["issue_refs"] == ["UAD-E07-WP18-T01"]
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False
    assert "synthetic only" in FIXTURE_DATA["note"].lower()

    assert set(FIXTURE_DATA["input_contract"].keys()) == {
        "dry_run",
        "execute",
        "add_policy",
        "scheduled",
    }
    assert set(FIXTURE_DATA["output_contract"].keys()) == {
        "dry_run",
        "execute",
        "refusal",
    }
    assert set(FIXTURE_DATA["platform_bounds"].keys()) == {
        "raw_data",
        "projected_history",
        "audit_logs",
        "platform_backups",
    }
    for cls, bounds in FIXTURE_DATA["platform_bounds"].items():
        assert isinstance(bounds, list) and len(bounds) == 2, cls
        assert 0 < bounds[0] < bounds[1], cls

    digest_first = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_second = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert SHA256_HEX_RE.fullmatch(digest_first)
    assert digest_first == digest_second


def test_fixture_entities_cases_and_dispositions_are_well_formed() -> None:
    for member in FIXTURE_DATA["members"]:
        assert UUID_RE.fullmatch(member["tenant_id"])
        assert UUID_RE.fullmatch(member["account_id"])
        assert member["role"] in {"owner", "admin", "member"}

    for version in FIXTURE_DATA["policy_versions"]:
        assert UUID_RE.fullmatch(version["tenant_id"])
        assert "synthetic" in version["approved_by"].lower()

    for record in FIXTURE_DATA["records"]:
        assert UUID_RE.fullmatch(record["tenant_id"])
        assert UUID_RE.fullmatch(record["device_id"])
        assert UUID_RE.fullmatch(record["source_id"])
        assert SHA256_PREFIXED_RE.fullmatch(record["payload_sha256"])
        assert record["source_record_id"].startswith("src-")

    names = tuple(case["name"] for case in CASES)
    assert len(names) == len(set(names)), "duplicate case name in fixture"
    assert names == EXPECTED_CASE_NAMES

    for case in CASES:
        name = case["name"]
        assert isinstance(case["input"], str) and case["input"].strip(), name
        assert isinstance(case["expected_output"], str) and case["expected_output"].strip(), name
        assert case["disposition"] == EXPECTED_DISPOSITIONS[name], name
        assert isinstance(case["steps"], list) and case["steps"], name


def test_offline_stdlib_only_no_secrets_and_doc_cross_references() -> None:
    for path in (MODULE_PATH, ENGINE_PATH, Path(__file__)):
        _assert_no_forbidden_imports(path)

    for path in (FIXTURE_PATH, MODULE_PATH, ENGINE_PATH, DOC_PATH, README_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"forbidden secret pattern in {path}"

    for doc in (
        README_PATH,
        DOC_PATH,
        PARENT_WORK_ITEM_PATH,
        WORK_ITEM_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert doc.is_file(), f"missing doc: {doc}"

    assert "retention-management.json" in WORK_ITEM_PATH.read_text(encoding="utf-8")
    assert "retention-management.json" in PARENT_WORK_ITEM_PATH.read_text(encoding="utf-8")
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "retention-management.json" in doc_text
    for case_name in (
        "exact-expiry-boundary-across-timezones",
        "mixed-tenants-scoped-dry-run",
        "execution-is-separately-authorized",
    ):
        assert case_name in doc_text, f"{case_name} missing from {DOC_PATH}"
    assert "user_data" in THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")


# -------------------------------------------- full harness & per-case replay


def test_run_fixture_reports_zero_failures_deterministically() -> None:
    assert run_fixture(FIXTURE_PATH) == []
    assert run_fixture(FIXTURE_PATH) == []


@pytest.mark.parametrize("case_name", EXPECTED_CASE_NAMES)
def test_each_fixture_case_replays_cleanly(case_name: str) -> None:
    case = CASES_BY_NAME[case_name]
    assert run_case(case, copy.deepcopy(FIXTURE_DATA)) == []
    _replay_case(case)


def test_case_01_exact_expiry_boundary_across_timezones() -> None:
    service, outputs = _replay_case(
        CASES_BY_NAME["exact-expiry-boundary-across-timezones"]
    )
    plan_before, plan_utc, plan_ist, remaining = outputs

    assert plan_before["state"] == "planned"
    assert plan_before["policy_version"] == "v1"
    for row in plan_before["records"]:
        assert UTC_ISO_RE.fullmatch(row["expires_at"])

    assert {r["record_id"]: r["action"] for r in plan_before["records"]} == {
        "r-a-1": "retained",
        "r-a-2": "retained",
        "r-a-3": "retained",
        "r-a-audit": "retained",
        "r-a-held": "held",
        "r-a-proj": "expired_ttl",
    }
    assert {r["record_id"]: r["action"] for r in plan_utc["records"]} == {
        "r-a-1": "expired_ttl",
        "r-a-2": "expired_ttl",
        "r-a-3": "retained",
        "r-a-audit": "retained",
        "r-a-held": "held",
        "r-a-proj": "expired_ttl",
    }
    assert plan_utc["would_tombstone"] == ["r-a-1", "r-a-2", "r-a-proj"]
    assert plan_ist["would_tombstone"] == ["r-a-1", "r-a-2", "r-a-proj"]
    assert plan_utc["record_digest"] == plan_ist["record_digest"]
    assert remaining == ALL_INITIAL_RECORD_IDS
    assert service.emitted == {}


def test_case_02_legal_hold_blocks_purge() -> None:
    service, outputs = _replay_case(CASES_BY_NAME["legal-hold-blocks-purge"])
    plan, remaining = outputs

    by_id = {r["record_id"]: r for r in plan["records"]}
    assert by_id["r-a-held"]["action"] == "held"
    assert by_id["r-a-held"]["hold_id"] == "hold-1"
    assert by_id["r-a-held"]["expires_at"] == "2026-05-01T00:00:00Z"
    assert "r-a-held" not in plan["would_tombstone"]
    assert plan["would_tombstone"] == ["r-a-1", "r-a-2", "r-a-proj"]
    assert remaining == ALL_INITIAL_RECORD_IDS
    assert service.emitted == {}


def test_case_03_mixed_tenants_scoped_dry_run_and_refusals() -> None:
    service, outputs = _replay_case(CASES_BY_NAME["mixed-tenants-scoped-dry-run"])
    plan_a, err_cross_plan, err_cross_exec, err_c_cross, err_c_nopol, plan_b, remaining = outputs

    assert [r["record_id"] for r in plan_a["records"]] == TENANT_A_RECORD_IDS
    assert plan_a["tenant_id"] == TENANT_A
    assert err_cross_plan == {"error": "forbidden"}
    assert err_cross_exec == {"error": "not_found"}
    assert err_c_cross == {"error": "forbidden"}
    assert err_c_nopol == {"error": "no_policy"}
    assert [r["record_id"] for r in plan_b["records"]] == ["r-b-1"]
    assert plan_b["tenant_id"] == TENANT_B
    assert plan_b["would_tombstone"] == ["r-b-1"]
    assert remaining == ALL_INITIAL_RECORD_IDS
    assert service.emitted == {}


def test_case_04_policy_version_change_updates_effective_ttl() -> None:
    service, outputs = _replay_case(CASES_BY_NAME["policy-version-change"])
    plan_v1, plan_v2, remaining = outputs

    assert plan_v1["policy_version"] == "v1"
    assert plan_v2["policy_version"] == "v2"
    v1_actions = {r["record_id"]: r["action"] for r in plan_v1["records"]}
    v2_actions = {r["record_id"]: r["action"] for r in plan_v2["records"]}
    assert v1_actions["r-a-1"] == "expired_ttl"
    assert v1_actions["r-a-2"] == "expired_ttl"
    assert v2_actions["r-a-1"] == "retained"
    assert v2_actions["r-a-2"] == "retained"
    assert v2_actions["r-a-3"] == "retained"
    assert v2_actions["r-a-held"] == "held"
    assert remaining == ALL_INITIAL_RECORD_IDS
    assert service.emitted == {}


def test_case_05_backup_retention_reported_separately() -> None:
    service, outputs = _replay_case(CASES_BY_NAME["backup-retention-reported-separately"])
    (plan,) = outputs

    assert plan["backups"] == [
        {
            "backup_id": "bk-1",
            "expires_at": "2026-05-25T00:00:00Z",
            "state": "expired",
            "records": 2,
        },
        {
            "backup_id": "bk-2",
            "expires_at": "2026-06-24T00:00:00Z",
            "state": "retained",
            "records": 3,
        },
    ]
    assert [b["backup_id"] for b in service.backups] == ["bk-1", "bk-2", "bk-b"]


def test_case_06_execution_is_separately_authorized_and_stale_plan_refused() -> None:
    service, outputs = _replay_case(
        CASES_BY_NAME["execution-is-separately-authorized"]
    )
    (
        _plan_pr,
        err_admin_exec_owner,
        _plan_pe,
        err_self_exec,
        exec_first,
        exec_repeat,
        remaining,
        _plan_ps,
        _added_v1b,
        err_stale,
    ) = outputs

    assert err_admin_exec_owner == {"error": "forbidden"}
    assert err_self_exec == {"error": "forbidden"}
    assert exec_first == {
        "plan_id": "pe",
        "state": "executed",
        "tombstones_emitted": ["r-a-1", "r-a-2", "r-a-proj"],
    }
    assert exec_repeat == {
        "plan_id": "pe",
        "state": "executed",
        "tombstones_emitted": [],
    }
    assert remaining == ["r-a-3", "r-a-audit", "r-a-held", "r-b-1"]
    assert err_stale == {"error": "stale_plan"}
    assert len(service.emitted) == 3
    assert sorted(t.record_id for t in service.emitted.values()) == [
        "r-a-1",
        "r-a-2",
        "r-a-proj",
    ]
    assert service.plans["pe"]["approved_by"] == OWNER_A1
    assert service.plans["ps"]["state"] == "planned"


def test_case_07_invalid_policy_overrides_refused_and_policy_unchanged() -> None:
    service, outputs = _replay_case(
        CASES_BY_NAME["invalid-policy-overrides-refused"]
    )
    err1, err2, err3, err4, plan = outputs

    assert [err1, err2, err3, err4] == [{"error": "invalid_policy"}] * 4
    assert plan["policy_version"] == "v2"
    assert [v["version"] for v in service.policies[TENANT_A]] == ["v1", "v2"]


def test_case_08_scheduled_runs_only_plan_without_deleting() -> None:
    service, outputs = _replay_case(CASES_BY_NAME["scheduled-runs-only-plan"])
    planned_ids, remaining = outputs

    assert planned_ids == [
        f"scheduled/{TENANT_A}/2026-06-01T00:00:00Z",
        f"scheduled/{TENANT_B}/2026-06-01T00:00:00Z",
    ]
    for plan_id in planned_ids:
        assert service.plans[plan_id]["state"] == "planned"
    assert remaining == ALL_INITIAL_RECORD_IDS
    assert service.emitted == {}
    assert [e["event"] for e in service.audit] == ["dry_run", "dry_run"]


# ----------------------------------------- boundary, refusal, and edge cases


def test_policy_bounds_edges_duplicate_version_and_naive_timestamp_refused() -> None:
    service = RetentionManagement(copy.deepcopy(FIXTURE_DATA))

    # Exact platform_bounds minima and maxima are accepted.
    min_version = {
        "tenant_id": TENANT_C,
        "version": "v-min-synthetic",
        "effective_from": "2026-01-01T00:00:00Z",
        "approved_by": "synthetic-policy-owner",
        "ttl_days": {
            "raw_data": 1,
            "projected_history": 1,
            "audit_logs": 30,
            "platform_backups": 7,
        },
    }
    max_version = {
        "tenant_id": TENANT_C,
        "version": "v-max-synthetic",
        "effective_from": "2026-02-01T00:00:00Z",
        "approved_by": "synthetic-policy-owner",
        "ttl_days": {
            "raw_data": 3650,
            "projected_history": 3650,
            "audit_logs": 3650,
            "platform_backups": 365,
        },
    }
    service.add_policy_version(min_version)
    service.add_policy_version(max_version)

    # Exact effective_from instant activates the new version.
    assert service.policy_at(TENANT_C, "2026-01-31T23:59:59Z")["version"] == "v-min-synthetic"
    assert service.policy_at(TENANT_C, "2026-02-01T00:00:00Z")["version"] == "v-max-synthetic"

    # Below-min, boolean TTL, and duplicate version are refused as invalid_policy.
    for bad_ttl in (
        {"raw_data": 0, "projected_history": 1, "audit_logs": 30, "platform_backups": 7},
        {"raw_data": 1, "projected_history": 1, "audit_logs": 29, "platform_backups": 7},
        {"raw_data": 1, "projected_history": 1, "audit_logs": 30, "platform_backups": 366},
        {"raw_data": True, "projected_history": 1, "audit_logs": 30, "platform_backups": 7},
    ):
        with pytest.raises(RetentionRefused) as exc_info:
            service.add_policy_version(
                {
                    "tenant_id": TENANT_C,
                    "version": "v-bad-synthetic",
                    "effective_from": "2026-03-01T00:00:00Z",
                    "approved_by": "synthetic-policy-owner",
                    "ttl_days": bad_ttl,
                }
            )
        assert exc_info.value.code == "invalid_policy"

    with pytest.raises(RetentionRefused) as dup_exc:
        service.add_policy_version(min_version)
    assert dup_exc.value.code == "invalid_policy"

    # Naive timestamps fail closed with ValueError.
    with pytest.raises(ValueError, match="timestamp without offset"):
        service.dry_run(TENANT_C, OWNER_C, "p-naive", "2026-06-01T00:00:00")


def test_stale_plan_on_record_digest_change_and_defensive_plan_copies() -> None:
    service = RetentionManagement(copy.deepcopy(FIXTURE_DATA))
    assert PLANNER_ROLES == ("owner", "admin")
    assert APPROVER_ROLES == ("owner",)

    plan = service.dry_run(TENANT_A, ADMIN_A, "p-digest-check", "2026-06-01T00:00:00Z")
    # Mutating the returned dict must not corrupt the stored plan.
    plan["state"] = "executed"
    assert service.plans["p-digest-check"]["state"] == "planned"

    # Adding a synthetic record after planning changes the tenant's record_digest.
    service.records["r-a-synthetic-new"] = {
        "record_id": "r-a-synthetic-new",
        "tenant_id": TENANT_A,
        "record_class": "raw_data",
        "created_at": "2026-05-25T00:00:00Z",
        "payload_sha256": "sha256:" + ("a" * 64),
        "device_id": "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b",
        "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
        "source_record_id": "src-r-a-synthetic-new",
    }
    with pytest.raises(RetentionRefused) as exc_info:
        service.execute(TENANT_A, "p-digest-check", OWNER_A1, "2026-06-01T01:00:00Z")
    assert exc_info.value.code == "stale_plan"

    # Unknown plan id fails closed with not_found.
    with pytest.raises(RetentionRefused) as missing_exc:
        service.execute(TENANT_A, "plan-synthetic-missing", OWNER_A1, "2026-06-01T01:00:00Z")
    assert missing_exc.value.code == "not_found"


def test_consent_revocation_precedence_and_audit_log_no_tombstone_invariant() -> None:
    synthetic_fixture = copy.deepcopy(FIXTURE_DATA)
    # Revoke consent for tenant A's device at 2026-05-15T00:00:00Z.
    # Precedence: active hold (r-a-held) > consent revocation (raw_data/projected_history)
    # > TTL expiry; audit_logs ignores consent revocation and emits no tombstone on TTL expiry.
    synthetic_fixture["consents"].append(
        {
            "tenant_id": TENANT_A,
            "device_id": "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b",
            "revoked_at": "2026-05-15T00:00:00Z",
        }
    )
    service = RetentionManagement(synthetic_fixture)

    # At 2026-05-25T00:00:00Z, r-a-3 (created 2026-05-20) is still within 30d TTL
    # but expires via consent revocation; r-a-held remains held; r-a-audit stays retained.
    plan = service.dry_run(TENANT_A, ADMIN_A, "p-consent", "2026-05-25T00:00:00Z")
    actions = {r["record_id"]: r["action"] for r in plan["records"]}
    assert actions == {
        "r-a-1": "expired_consent",
        "r-a-2": "expired_consent",
        "r-a-3": "expired_consent",
        "r-a-audit": "retained",
        "r-a-held": "held",
        "r-a-proj": "expired_consent",
    }
    assert plan["would_tombstone"] == ["r-a-1", "r-a-2", "r-a-3", "r-a-proj"]

    # Execute far in the future (2027-05-01T00:00:00Z) after r-a-audit's 365d TTL:
    # r-a-audit is removed from records, while only non-audit expired records get tombstones.
    service.dry_run(TENANT_A, ADMIN_A, "p-future", "2027-05-01T00:00:00Z")
    res = service.execute(TENANT_A, "p-future", OWNER_A2, "2027-05-01T00:05:00Z")
    assert res["tombstones_emitted"] == ["r-a-1", "r-a-2", "r-a-3", "r-a-proj"]
    assert sorted(service.records) == ["r-a-held", "r-b-1"]
    assert len(service.emitted) == 4
