"""Offline stdlib-only negative & boundary contract replay for UAD-E02-WP19-T02-ST01 (#327).

Replays every negative, boundary, and positive architecture decision record case
in ``tests/fixtures/planning/e02/adrs.json`` against the real parent T01 contract
module (``docs/data-model/architecture-decision-records/adr_registry.py``) and
parent T02 contract suite (``tests/contracts/test_e02_wp19_t02_adrs.py``).

Verifies:
- Separate recording and replay of fixture ``input_preconditions``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True`` and ``live_pass=False`` (never treated as a live pass).
- Strict ADR lifecycle (``draft -> proposed -> accepted|rejected``,
  ``accepted -> superseded``), mandatory decision fields, named owner and
  approver gating, post-acceptance/rejection/supersession immutability, and
  self-supersession refusal.
- Cross-checking ADR links against actual repository schema contracts
  (``schemas/...``) and read-only ``docs/adrs/*.md`` without mutating repo ADRs,
  recording every unresolved dependency together with its explicit owner.
- Three-collection PostgreSQL isolation (``user_data``, ``hardware_catalog``,
  ``software_catalog``), preserved source payload lineage, explicit unverified
  fields, and separate compute opt-in beyond passive discovery.
- Unsupported platforms/permissions (live GitHub mutation, live PostgreSQL
  DDL, denied repo write permission, unsupported host collector platform,
  compute participation without separate opt-in) explicitly identified.
- Unique ``sys.modules`` registration (``uad_e02_wp19_t02_st01_*``) before
  ``exec_module`` and zero ``__init__.py`` files under contract/fixture/doc dirs.

Python 3.12+ stdlib + pytest only; 100% offline; synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "adrs.json"
PARENT_T01_MODULE_PATH = (
    ROOT / "docs" / "data-model" / "architecture-decision-records" / "adr_registry.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "docs" / "data-model" / "architecture-decision-records" / "test_adr_registry.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp19_t02_adrs.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "adrs.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ADRS_DIR = ROOT / "docs" / "adrs"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP19-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp19_t02_st01_adr_registry"
T02_SYS_MODULE_KEY = "uad_e02_wp19_t02_st01_parent_t02_adrs"

POSITIVE_CASE_IDS = (
    "ADR-001-FULL-LIFECYCLE-DRAFT-TO-ACCEPTED",
    "ADR-009-DRAFT-EDIT-ALLOWED",
    "ADR-014-CROSS-LINKS-THREE-COLLECTIONS-AND-PASSIVE-DISCOVERY",
    "ADR-017-CROSS-CHECK-PASSES-WHEN-CONTRACTS-EXIST",
)

NEGATIVE_CASE_IDS = (
    "ADR-002-MISSING-ALTERNATIVES-REFUSED",
    "ADR-003-MISSING-CONSEQUENCES-REFUSED",
    "ADR-004-MISSING-MIGRATION-COST-REFUSED",
    "ADR-005-MISSING-REVERSIBILITY-REFUSED",
    "ADR-006-MISSING-DECISION-OWNERS-REFUSED",
    "ADR-007-ACCEPT-WITHOUT-APPROVERS-REFUSED",
    "ADR-008-ACCEPTED-IS-IMMUTABLE",
    "ADR-011-SELF-SUPERSESSION-REFUSED",
    "ADR-012-INVALID-STATUS-TRANSITION",
    "ADR-013-REJECTED-IS-TERMINAL",
    "ADR-018-ACCEPTED-LINK-CANNOT-BECOME-DEPENDENCY",
    "ADR-019-DUPLICATE-AD-ID-REFUSED",
    "ADR-022-DEPENDENCY-AND-SUPERSESSION-BOUNDARY-REFUSALS",
)

BOUNDARY_CASE_IDS = (
    "ADR-010-SUPERSEDE-RECORDS-LINK-AND-IMMUTABILITY",
    "ADR-015-UNRESOLVED-LINK-RECORDED-WITH-OWNER",
    "ADR-016-CROSS-CHECK-RECORDS-EVERY-UNRESOLVED-DEPENDENCY",
    "ADR-020-E02-DECISIONS-STAY-OPEN-UNTIL-OWNERS-AGREE",
    "ADR-021-CROSS-CHECK-REPO-CONTRACTS-RECORDS-UNRESOLVED-OWNERS",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "ADR-002-MISSING-ALTERNATIVES-REFUSED",
    "ADR-003-MISSING-CONSEQUENCES-REFUSED",
    "ADR-004-MISSING-MIGRATION-COST-REFUSED",
    "ADR-005-MISSING-REVERSIBILITY-REFUSED",
    "ADR-006-MISSING-DECISION-OWNERS-REFUSED",
    "ADR-007-ACCEPT-WITHOUT-APPROVERS-REFUSED",
    "ADR-008-ACCEPTED-IS-IMMUTABLE",
    "ADR-010-SUPERSEDE-RECORDS-LINK-AND-IMMUTABILITY",
    "ADR-011-SELF-SUPERSESSION-REFUSED",
    "ADR-012-INVALID-STATUS-TRANSITION",
    "ADR-013-REJECTED-IS-TERMINAL",
    "ADR-015-UNRESOLVED-LINK-RECORDED-WITH-OWNER",
    "ADR-016-CROSS-CHECK-RECORDS-EVERY-UNRESOLVED-DEPENDENCY",
    "ADR-018-ACCEPTED-LINK-CANNOT-BECOME-DEPENDENCY",
    "ADR-019-DUPLICATE-AD-ID-REFUSED",
    "ADR-020-E02-DECISIONS-STAY-OPEN-UNTIL-OWNERS-AGREE",
    "ADR-021-CROSS-CHECK-REPO-CONTRACTS-RECORDS-UNRESOLVED-OWNERS",
    "ADR-022-DEPENDENCY-AND-SUPERSESSION-BOUNDARY-REFUSALS",
)

ALL_CASE_IDS = tuple(f"ADR-{idx:03d}-" for idx in range(1, 23))

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa)\s+AAAA[0-9A-Za-z+/=]{20,}"),
)

_FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "apikey",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hardware_serial",
        "serial_number",
    }
)

_UNDASHED_HEX_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b"
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules registered pre-exec."""
    assert module_key.startswith("uad_e02_wp19_t02_st01_"), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _offline_guard() -> Any:
    """Block socket connections and subprocess execution during offline replay."""

    class _Guard:
        def __enter__(self) -> None:
            self._sock_patch = unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("offline contract test: network access forbidden"),
            )
            self._subproc_patch = unittest.mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("offline contract test: subprocess forbidden"),
            )
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _cases_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["name"]: case for case in fixture["cases"]}


def _observations_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {obs["case_id"]: obs for obs in fixture["case_observations"]}


def _replay_case_with_evidence(
    fixture: dict[str, Any], case: dict[str, Any], obs_entry: dict[str, Any]
) -> dict[str, Any]:
    """Replay one fixture case offline against PARENT_T01 with separate evidence buckets."""
    with _offline_guard():
        registry = PARENT_T01.AdrRegistry()
        ops = copy.deepcopy(case["ops"])
        results = [registry.apply(op) for op in ops]

    dispositions = [res["disposition"] for res in results]
    refusal_reasons = [
        res["reason"] for res in results if res["disposition"] == "refused"
    ]
    step_statuses = [
        res["record"]["status"] if isinstance(res.get("record"), dict) else None
        for res in results
    ]
    final_statuses = {
        adr_id: rec["status"] for adr_id, rec in registry.records.items()
    }
    superseded_by = {
        adr_id: rec["superseded_by"]
        for adr_id, rec in registry.records.items()
        if rec.get("superseded_by") is not None
    }
    supersedes = {
        adr_id: rec["supersedes"]
        for adr_id, rec in registry.records.items()
        if rec.get("supersedes") is not None
    }
    unresolved_dependencies: list[dict[str, str]] = []
    for rec in registry.records.values():
        unresolved_dependencies.extend(copy.deepcopy(rec.get("unresolved_dependencies", [])))

    last_violations = copy.deepcopy(results[-1].get("violations", []))

    replayed_observed: dict[str, Any] = {
        "dispositions": dispositions,
        "refusal_reasons": refusal_reasons,
        "step_statuses": step_statuses,
        "final_statuses": final_statuses,
        "superseded_by": superseded_by,
        "supersedes": supersedes,
        "unresolved_dependencies": unresolved_dependencies,
        "last_violations": last_violations,
        "records": copy.deepcopy(registry.records),
        "results": copy.deepcopy(results),
        "offline_verification": True,
        "live_pass": False,
        "actions_executed": [],
    }
    replayed_failure_state = {
        "rejected": any(d == "refused" for d in dispositions),
        "refusal_reasons": refusal_reasons,
        "unresolved_dependencies": copy.deepcopy(unresolved_dependencies),
        "cross_check_violation_messages": [v["message"] for v in last_violations],
        "not_a_live_pass": True,
    }

    return {
        "case_id": case["name"],
        "classification": obs_entry["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": False,
        "input": {
            "preconditions": copy.deepcopy(obs_entry["input_preconditions"]),
            "ops": copy.deepcopy(case["ops"]),
        },
        "expected": {
            "fixture_expects": copy.deepcopy(case["expects"]),
            "expected_outcome": copy.deepcopy(obs_entry["expected_outcome"]),
        },
        "failure_state": {
            "fixture_failure_state": copy.deepcopy(obs_entry["failure_state"]),
            "replayed_failure_state": replayed_failure_state,
        },
        "observed": {
            "fixture_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "replayed_observed": replayed_observed,
            "live_pass": False,
        },
    }


# ------------------------------------------------------------------ layout & sys.modules


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    """Verify unique sys.modules registration pre-exec and zero __init__.py files."""
    assert T01_SYS_MODULE_KEY.startswith("uad_e02_wp19_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e02_wp19_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "STATUSES",
        "TRANSITIONS",
        "EDITABLE_STATUSES",
        "REQUIRED_RECORD_FIELDS",
        "ALLOWED_LINK_TARGETS",
        "Violation",
        "AdrRegistry",
        "run_fixture",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"

    for attr in (
        "test_deliverable_paths_and_no_package_init_files",
        "test_fixture_metadata_is_synthetic_offline_and_secret_free",
        "test_t01_cases_preserved_and_parent_runner_passes",
        "test_case_observations_parity_and_separate_st01_evidence",
        "test_architectural_constraints_and_unsupported_boundaries",
        "test_repo_schema_contracts_and_existing_adrs_cross_check_without_mutation",
        "test_schema_cross_check_inventory_records_every_unresolved_dependency_with_owner",
        "test_negative_controls_catch_weakened_adr_invariants",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 test {attr}"

    for path in (
        FIXTURE_PATH,
        PARENT_T01_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), path
    assert ADRS_DIR.is_dir()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs" / "data-model" / "architecture-decision-records",
        ROOT / "docs" / "architecture",
    ):
        assert not (directory / "__init__.py").exists(), directory


# ------------------------------------------------------------------ metadata & architectural constraints


def test_fixture_metadata_synthetic_hygiene_and_unsupported_boundaries() -> None:
    """Confirm offline synthetic posture, secret-free fixture, and three-collection isolation."""
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw_text) is None, pattern.pattern
    assert _UNDASHED_HEX_RE.search(raw_text) is None

    assert FIXTURE["fixture_id"] == "uad.architecture-decision-records.v1"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E02-WP19-T02"
    assert FIXTURE["issue"] == 291
    assert FIXTURE["parent"] == {"id": "UAD-E02-WP19", "issue": 94}
    assert FIXTURE["subtask"] == {"id": "UAD-E02-WP19-T02-ST01", "issue": 327}
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["live_operations"] is False
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False

    keys, strings = _walk_keys_and_strings(FIXTURE)
    overlap = keys & _FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"forbidden credential/telemetry keys: {sorted(overlap)}"
    for text in strings:
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower

    pre = FIXTURE["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = FIXTURE["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_text

    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
    expected_unsupported = {
        "live_github_issue_or_pr_mutation",
        "live_postgresql_schema_ddl",
        "denied_repo_write_permission",
        "unsupported_host_collector_platform",
        "compute_participation_without_separate_opt_in",
    }
    assert expected_unsupported <= set(unsupported.keys())
    for key in expected_unsupported:
        val = unsupported[key]
        assert isinstance(val, str) and val.strip(), key
        assert "live_pass" not in val or "not_a_live_pass" in val, (key, val)


def test_case_inventory_completeness_and_classification_partition() -> None:
    """Every case in adrs.json has a matching case_observation partitioned across classes."""
    case_names = [c["name"] for c in FIXTURE["cases"]]
    obs_ids = [o["case_id"] for o in FIXTURE["case_observations"]]
    assert len(case_names) == len(set(case_names)) == 22
    assert len(obs_ids) == len(set(obs_ids)) == 22
    assert set(case_names) == set(obs_ids)

    for prefix in ALL_CASE_IDS:
        assert any(name.startswith(prefix) for name in case_names), prefix

    partition_union = set(POSITIVE_CASE_IDS) | set(NEGATIVE_CASE_IDS) | set(BOUNDARY_CASE_IDS)
    assert partition_union == set(case_names)
    assert not (set(POSITIVE_CASE_IDS) & set(NEGATIVE_CASE_IDS))
    assert not (set(POSITIVE_CASE_IDS) & set(BOUNDARY_CASE_IDS))
    assert not (set(NEGATIVE_CASE_IDS) & set(BOUNDARY_CASE_IDS))
    assert set(NEGATIVE_AND_BOUNDARY_CASE_IDS) == set(NEGATIVE_CASE_IDS) | set(BOUNDARY_CASE_IDS)

    obs_by_id = _observations_by_id(FIXTURE)
    for cid in POSITIVE_CASE_IDS:
        assert obs_by_id[cid]["classification"] == "positive", cid
    for cid in NEGATIVE_CASE_IDS:
        assert obs_by_id[cid]["classification"] == "negative", cid
    for cid in BOUNDARY_CASE_IDS:
        assert obs_by_id[cid]["classification"] == "boundary", cid
    for obs in FIXTURE["case_observations"]:
        assert obs["classification"] in ALLOWED_CLASSIFICATIONS


# ------------------------------------------------------------------ negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_cases_offline(case_id: str) -> None:
    """Replay every negative and boundary ADR case with separate expected/observed verification."""
    cases = _cases_by_name(FIXTURE)
    obs_map = _observations_by_id(FIXTURE)
    case = cases[case_id]
    obs_entry = obs_map[case_id]

    assert obs_entry["classification"] in {"negative", "boundary"}
    record = _replay_case_with_evidence(FIXTURE, case, obs_entry)

    # Strict offline, synthetic-only, non-live-pass posture
    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["input"] is not record["expected"]
    assert record["expected"] is not record["observed"]
    assert record["failure_state"] is not record["observed"]

    pre = record["input"]["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations"] is False

    fix_expects = record["expected"]["fixture_expects"]
    exp_outcome = record["expected"]["expected_outcome"]
    fix_fail = record["failure_state"]["fixture_failure_state"]
    rep_fail = record["failure_state"]["replayed_failure_state"]
    fix_obs = record["observed"]["fixture_observed"]
    rep_obs = record["observed"]["replayed_observed"]

    assert fix_fail["not_a_live_pass"] is True
    assert rep_fail["not_a_live_pass"] is True
    assert fix_obs["offline_verification"] is True
    assert rep_obs["offline_verification"] is True
    assert fix_obs["live_pass"] is False
    assert rep_obs["live_pass"] is False
    assert record["observed"]["live_pass"] is False
    assert rep_obs["actions_executed"] == []

    # Dispositions parity across replay, fixture expects, expected_outcome, and observed_outcome
    assert rep_obs["dispositions"] == [e["disposition"] for e in fix_expects]
    assert rep_obs["dispositions"] == exp_outcome["dispositions"]
    assert rep_obs["dispositions"] == fix_obs["dispositions"]

    # Step-by-step refusal reasons and status transitions match fixture expects
    expected_reasons = [e["reason"] for e in fix_expects if e["disposition"] == "refused"]
    assert rep_obs["refusal_reasons"] == expected_reasons
    for idx, expect in enumerate(fix_expects):
        if expect.get("status") is not None:
            assert rep_obs["step_statuses"][idx] == expect["status"], (case_id, idx)

    assert rep_obs["final_statuses"] == fix_obs["final_statuses"]
    if "final_status" in exp_outcome:
        assert len(rep_obs["final_statuses"]) == 1
        only_status = next(iter(rep_obs["final_statuses"].values()))
        assert only_status == exp_outcome["final_status"]

    if "final_statuses" in case:
        for adr_id, expected_status in case["final_statuses"].items():
            assert rep_obs["final_statuses"][adr_id] == expected_status

    # Expected failure reason(s) parity
    if "reason" in exp_outcome:
        assert exp_outcome["reason"] in rep_obs["refusal_reasons"]
    if "reasons" in exp_outcome:
        assert rep_obs["refusal_reasons"] == exp_outcome["reasons"]
    if fix_fail["rejected"] is True:
        assert rep_fail["rejected"] is True
        assert len(rep_obs["refusal_reasons"]) >= 1
    else:
        assert rep_fail["rejected"] is False
        assert rep_obs["refusal_reasons"] == []

    # Unresolved dependencies + owners parity
    if "unresolved_dependencies" in fix_fail:
        expected_deps = sorted(
            (d["target"], d["owner"]) for d in fix_fail["unresolved_dependencies"]
        )
        replayed_deps = sorted(
            (d["target"], d["owner"]) for d in rep_obs["unresolved_dependencies"]
        )
        assert replayed_deps == expected_deps
        for dep in rep_obs["unresolved_dependencies"]:
            assert isinstance(dep["owner"], str) and dep["owner"].strip(), dep

    if "unresolved_dependencies" in fix_obs:
        assert sorted(
            (d["target"], d["owner"]) for d in rep_obs["unresolved_dependencies"]
        ) == sorted(
            (d["target"], d["owner"]) for d in fix_obs["unresolved_dependencies"]
        )

    if "final_dependencies" in case:
        for adr_id, expected_targets in case["final_dependencies"].items():
            actual_targets = [
                d["target"]
                for d in rep_obs["records"][adr_id]["unresolved_dependencies"]
            ]
            assert sorted(actual_targets) == sorted(expected_targets)

    # Case-specific boundary invariants
    if case_id == "ADR-010-SUPERSEDE-RECORDS-LINK-AND-IMMUTABILITY":
        assert rep_obs["superseded_by"] == exp_outcome["superseded_by"] == fix_obs["superseded_by"]
        assert rep_obs["supersedes"] == {"syn-0011": "syn-0010"}
        assert rep_obs["refusal_reasons"] == ["adr_immutable"]
    elif case_id in (
        "ADR-016-CROSS-CHECK-RECORDS-EVERY-UNRESOLVED-DEPENDENCY",
        "ADR-021-CROSS-CHECK-REPO-CONTRACTS-RECORDS-UNRESOLVED-OWNERS",
    ):
        assert rep_obs["results"][-1]["disposition"] == "refused"
        assert rep_obs["results"][-1]["reason"] == "unresolved_dependency"
        violation_msgs = rep_fail["cross_check_violation_messages"]
        assert violation_msgs
        if "unresolved_targets" in exp_outcome:
            for target in exp_outcome["unresolved_targets"]:
                assert any(target in msg for msg in violation_msgs), target
        if "cross_check_violations" in fix_fail:
            for target in fix_fail["cross_check_violations"]:
                assert any(target in msg for msg in violation_msgs), target
    elif case_id == "ADR-022-DEPENDENCY-AND-SUPERSESSION-BOUNDARY-REFUSALS":
        assert rep_obs["refusal_reasons"] == [
            "invalid_dependency_shape",
            "duplicate_dependency",
            "unknown_replacement",
            "unknown_adr",
            "unknown_operation",
        ]
        # Verify compute opt-in operation is explicitly refused and not silently accepted
        assert case["ops"][-1]["operation"] == "grant_compute_opt_in"
        assert rep_obs["results"][-1] == {
            "disposition": "refused",
            "reason": "unknown_operation",
        }

    # Mutating observed copy must never alter expected or input buckets
    probe = copy.deepcopy(record["observed"])
    probe["fixture_observed"]["live_pass"] = True
    probe["replayed_observed"]["live_pass"] = True
    probe["replayed_observed"]["dispositions"].append("tampered")
    assert record["expected"]["expected_outcome"] == obs_entry["expected_outcome"]
    assert record["input"]["ops"] == case["ops"]


@pytest.mark.parametrize("case_id", POSITIVE_CASE_IDS)
def test_replay_positive_cases_offline_not_live_pass(case_id: str) -> None:
    """Replay positive ADR cases offline, confirming separate expected/observed and live_pass=False."""
    cases = _cases_by_name(FIXTURE)
    obs_map = _observations_by_id(FIXTURE)
    case = cases[case_id]
    obs_entry = obs_map[case_id]

    assert obs_entry["classification"] == "positive"
    record = _replay_case_with_evidence(FIXTURE, case, obs_entry)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["failure_state"]["fixture_failure_state"]["not_a_live_pass"] is True
    assert record["failure_state"]["replayed_failure_state"]["rejected"] is False
    assert record["observed"]["fixture_observed"]["offline_verification"] is True
    assert record["observed"]["fixture_observed"]["live_pass"] is False
    assert record["observed"]["replayed_observed"]["live_pass"] is False

    rep_obs = record["observed"]["replayed_observed"]
    exp_outcome = record["expected"]["expected_outcome"]
    fix_obs = record["observed"]["fixture_observed"]

    assert rep_obs["dispositions"] == exp_outcome["dispositions"] == fix_obs["dispositions"]
    assert rep_obs["final_statuses"] == fix_obs["final_statuses"]
    assert rep_obs["refusal_reasons"] == []

    if case_id == "ADR-009-DRAFT-EDIT-ALLOWED":
        assert rep_obs["records"]["syn-0009"]["decision"] == exp_outcome["decision"]
    elif case_id == "ADR-017-CROSS-CHECK-PASSES-WHEN-CONTRACTS-EXIST":
        assert rep_obs["results"][-1] == {"disposition": "accepted", "reason": "ok"}


def test_parent_t01_runner_passes_all_22_cases_offline() -> None:
    """Parent T01 run_fixture replays all 22 fixture cases with zero failures offline."""
    with _offline_guard():
        failures = PARENT_T01.run_fixture(FIXTURE_PATH)
    assert failures == [], "\n".join(failures)


# ------------------------------------------------------------------ schema cross-checks & read-only ADRs


def test_schema_cross_check_unresolved_dependency_owners_match_replayed_cases() -> None:
    """Cross-check inventory matches replayed unresolved dependencies and named owners."""
    cross = FIXTURE["schema_cross_check"]
    resolved = cross["resolved_contracts"]
    assert resolved == FIXTURE["preconditions"]["verified_repo_schema_contracts"]
    assert len(resolved) >= 6

    for rel_path in resolved:
        contract_file = ROOT / rel_path
        assert contract_file.is_file(), rel_path
        parsed = json.loads(contract_file.read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)

    unresolved_inventory = cross["unresolved_dependencies"]
    assert len(unresolved_inventory) == 5
    inventory_pairs = set()
    for entry in unresolved_inventory:
        assert entry["adr_id"].startswith("syn-")
        assert entry["target"].startswith("schemas/")
        assert isinstance(entry["owner"], str) and entry["owner"].strip()
        assert entry["status"] == "open_unresolved"
        assert not (ROOT / entry["target"]).exists(), entry["target"]
        inventory_pairs.add((entry["adr_id"], entry["target"], entry["owner"]))

    # Replay the four cases that create syn-0016, syn-0017, syn-0022, syn-0023
    cases = _cases_by_name(FIXTURE)
    obs_map = _observations_by_id(FIXTURE)
    replayed_unresolved_pairs: set[tuple[str, str, str]] = set()
    for cid in (
        "ADR-015-UNRESOLVED-LINK-RECORDED-WITH-OWNER",
        "ADR-016-CROSS-CHECK-RECORDS-EVERY-UNRESOLVED-DEPENDENCY",
        "ADR-021-CROSS-CHECK-REPO-CONTRACTS-RECORDS-UNRESOLVED-OWNERS",
        "ADR-022-DEPENDENCY-AND-SUPERSESSION-BOUNDARY-REFUSALS",
    ):
        rec = _replay_case_with_evidence(FIXTURE, cases[cid], obs_map[cid])
        for adr_id, adr_rec in rec["observed"]["replayed_observed"]["records"].items():
            for dep in adr_rec.get("unresolved_dependencies", []):
                if not (ROOT / dep["target"]).exists():
                    replayed_unresolved_pairs.add((adr_id, dep["target"], dep["owner"]))

    assert replayed_unresolved_pairs == inventory_pairs


def test_repo_adrs_remain_unmodified_and_immutable_when_accepted() -> None:
    """Reading docs/adrs/*.md never mutates disk files and accepted ADRs reject edits/links."""
    expected_repo_adrs = FIXTURE["preconditions"]["repo_adrs_read_only"]
    for rel in expected_repo_adrs:
        assert (ROOT / rel).is_file(), rel

    before_adrs = {
        p.name: p.read_text(encoding="utf-8") for p in sorted(ADRS_DIR.glob("*.md"))
    }
    with _offline_guard():
        registry = PARENT_T01.AdrRegistry()
        load_res = registry.load_from_repo(ADRS_DIR)

    assert load_res["disposition"] == "accepted"
    assert set(load_res["loaded"]) >= {"0001", "0002", "0003"}
    assert registry.records["0001"]["status"] == "accepted"
    assert registry.records["0002"]["status"] == "accepted"
    assert registry.records["0003"]["status"] == "proposed"

    # Accepted repo ADRs reject direct mutation and new unverified schema links
    assert registry.edit_adr({"adr_id": "0001", "decision": "mutate"}) == {
        "disposition": "refused",
        "reason": "adr_immutable",
    }
    assert registry.link_adr(
        {
            "adr_id": "0002",
            "target": "schemas/unmerged/passive-override/v1.json",
            "owner": "data_architect",
        }
    ) == {"disposition": "refused", "reason": "adr_immutable"}

    # Proposed repo ADR 0003 cannot be accepted without named approvers
    assert registry.accept_adr({"adr_id": "0003", "approvers": []}) == {
        "disposition": "refused",
        "reason": "acceptance_requires_named_owners",
    }

    after_adrs = {
        p.name: p.read_text(encoding="utf-8") for p in sorted(ADRS_DIR.glob("*.md"))
    }
    assert before_adrs == after_adrs


# ------------------------------------------------------------------ edge & boundary validation


def test_input_shape_and_transition_edge_boundaries() -> None:
    """Exercise all remaining boundary refusals and fallback owner assignment."""
    registry = PARENT_T01.AdrRegistry()

    # Invalid/missing creation shapes
    assert registry.apply({"operation": "create_adr", "adr": "not-a-dict"}) == {
        "disposition": "refused",
        "reason": "invalid_adr_shape",
    }
    assert registry.apply({"operation": "create_adr", "adr": {"adr_id": "  "}}) == {
        "disposition": "refused",
        "reason": "missing_adr_id",
    }
    assert registry.apply({"operation": "create_adr", "adr": {"adr_id": "b-1", "title": "  "}}) == {
        "disposition": "refused",
        "reason": "missing_title",
    }
    assert registry.apply(
        {
            "operation": "create_adr",
            "adr": {
                "adr_id": "b-1",
                "title": "Whitespace owners",
                "alternatives": ["a"],
                "consequences": ["c"],
                "migration_cost": "m",
                "reversibility": "r",
                "decision_owners": ["  "],
            },
        }
    ) == {"disposition": "refused", "reason": "missing_decision_owners"}

    # Create valid draft and check blank edit / blank link / default owner boundaries
    created = registry.create_adr(
        {
            "adr": {
                "adr_id": "b-1",
                "title": "Boundary record",
                "decision": "initial",
                "alternatives": ["a"],
                "consequences": ["c"],
                "migration_cost": "m",
                "reversibility": "r",
                "decision_owners": ["data_architect"],
            }
        }
    )
    assert created["disposition"] == "accepted"

    assert registry.edit_adr({"adr_id": "b-1", "decision": "   "}) == {
        "disposition": "refused",
        "reason": "invalid_adr_shape",
    }
    assert registry.link_adr({"adr_id": "b-1", "target": ""}) == {
        "disposition": "refused",
        "reason": "invalid_link_shape",
    }
    # Linking an unverified schema without explicit owner records fallback "unassigned"
    # and cross_check fills/retains an explicit owner without dropping the dependency.
    linked = registry.link_adr({"adr_id": "b-1", "target": "schemas/missing/no-owner.json"})
    assert linked["disposition"] == "accepted"
    assert registry.records["b-1"]["unresolved_dependencies"] == [
        {"target": "schemas/missing/no-owner.json", "owner": "unassigned"}
    ]
    # Duplicate allowed link is idempotent
    assert registry.link_adr(
        {"adr_id": "b-1", "target": "docs/architecture/three-collections.md"}
    )["disposition"] == "accepted"
    assert registry.link_adr(
        {"adr_id": "b-1", "target": "docs/architecture/three-collections.md"}
    )["disposition"] == "accepted"
    assert (
        registry.records["b-1"]["links"].count("docs/architecture/three-collections.md") == 1
    )

    # Cannot supersede a draft or proposed ADR (must be accepted first)
    registry.create_adr(
        {
            "adr": {
                "adr_id": "b-2",
                "title": "Replacement",
                "decision": "next",
                "alternatives": ["a"],
                "consequences": ["c"],
                "migration_cost": "m",
                "reversibility": "r",
                "decision_owners": ["data_architect"],
            }
        }
    )
    assert registry.supersede_adr({"adr_id": "b-1", "replacement_id": "b-2"}) == {
        "disposition": "refused",
        "reason": "invalid_status_transition",
    }

    # Unknown ADR across all ADR-scoped operations
    for op in (
        {"operation": "propose_adr", "adr_id": "missing"},
        {"operation": "accept_adr", "adr_id": "missing", "approvers": ["data_architect"]},
        {"operation": "reject_adr", "adr_id": "missing"},
        {"operation": "edit_adr", "adr_id": "missing", "decision": "x"},
        {"operation": "link_adr", "adr_id": "missing", "target": "docs/architecture/three-collections.md"},
        {"operation": "record_dependency", "adr_id": "missing", "dependency": "schemas/x.json", "owner": "o"},
        {"operation": "supersede_adr", "adr_id": "missing", "replacement_id": "b-2"},
    ):
        assert registry.apply(op) == {"disposition": "refused", "reason": "unknown_adr"}, op

    # Cross-check flags the unowned/unmerged link on b-1
    cross = registry.cross_check({"contract_ids": FIXTURE["preconditions"]["verified_repo_schema_contracts"]})
    assert cross["disposition"] == "refused"
    assert cross["reason"] == "unresolved_dependency"
    assert any("schemas/missing/no-owner.json" in v["message"] for v in cross["violations"])


# ------------------------------------------------------------------ negative controls & determinism


def test_negative_controls_catch_weakened_invariants_and_deterministic_replay() -> None:
    """Weakened ADR invariants fail PARENT_T01.run_fixture; repeated replay is deterministic."""
    # 1. Weakening cross_check to pass even with unresolved schemas/* links
    orig_cross_check = PARENT_T01.AdrRegistry.cross_check
    PARENT_T01.AdrRegistry.cross_check = lambda self, op: {"disposition": "accepted", "reason": "ok"}
    try:
        failures = PARENT_T01.run_fixture(FIXTURE_PATH)
        assert any("ADR-016" in f for f in failures)
        assert any("ADR-021" in f for f in failures)
    finally:
        PARENT_T01.AdrRegistry.cross_check = orig_cross_check

    # 2. Weakening self-supersession guard
    orig_supersede = PARENT_T01.AdrRegistry.supersede_adr

    def _allow_self_supersede(self: Any, operation: dict[str, Any]) -> dict[str, Any]:
        if operation.get("adr_id") == operation.get("replacement_id"):
            rec = self._get(operation["adr_id"])
            if rec is not None and rec["status"] == "accepted":
                rec["status"] = "superseded"
                rec["superseded_by"] = operation["replacement_id"]
                return {"disposition": "accepted", "reason": "ok", "record": dict(rec)}
        return orig_supersede(self, operation)

    PARENT_T01.AdrRegistry.supersede_adr = _allow_self_supersede
    try:
        failures = PARENT_T01.run_fixture(FIXTURE_PATH)
        assert any("ADR-011" in f for f in failures)
    finally:
        PARENT_T01.AdrRegistry.supersede_adr = orig_supersede

    # 3. Weakening dependency shape validation (accepting empty owner)
    orig_record_dep = PARENT_T01.AdrRegistry.record_dependency

    def _allow_empty_owner(self: Any, operation: dict[str, Any]) -> dict[str, Any]:
        if not operation.get("owner"):
            rec = self._get(operation["adr_id"])
            if rec is not None:
                rec.setdefault("unresolved_dependencies", []).append(
                    {"target": str(operation.get("dependency") or ""), "owner": ""}
                )
                return {"disposition": "accepted", "reason": "ok", "record": dict(rec)}
        return orig_record_dep(self, operation)

    PARENT_T01.AdrRegistry.record_dependency = _allow_empty_owner
    try:
        failures = PARENT_T01.run_fixture(FIXTURE_PATH)
        assert any("ADR-022" in f for f in failures)
    finally:
        PARENT_T01.AdrRegistry.record_dependency = orig_record_dep

    # 4. Deterministic repeated replay and fixture immutability
    snapshot = copy.deepcopy(FIXTURE)
    cases = _cases_by_name(FIXTURE)
    obs_map = _observations_by_id(FIXTURE)
    first = [
        _replay_case_with_evidence(FIXTURE, cases[c["name"]], obs_map[c["name"]])
        for c in FIXTURE["cases"]
    ]
    second = [
        _replay_case_with_evidence(FIXTURE, cases[c["name"]], obs_map[c["name"]])
        for c in FIXTURE["cases"]
    ]
    assert first == second
    assert FIXTURE == snapshot
