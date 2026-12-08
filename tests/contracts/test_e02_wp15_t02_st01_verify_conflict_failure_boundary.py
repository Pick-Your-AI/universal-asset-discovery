"""Offline stdlib-only negative & boundary contract replay for UAD-E02-WP15-T02-ST01 (#323).

Replays every negative and boundary conflict-resolution case in
``tests/fixtures/planning/e02/conflict.json`` against the real parent T01
module (``packages/uad_conflict_resolution/conflict_resolution.py``) and the
parent T02 contract test suite (``tests/contracts/test_e02_wp15_t02_conflict.py``).

Verifies:
- Separate recording and replay parity for fixture ``preconditions``,
  ``input``, ``expected``, ``failure_state``, and ``observed`` outcomes with
  ``synthetic_only=True``, ``live_pass=False``, ``telemetry_present=False``,
  ``credentials_present=False``, and ``not_a_live_pass=True``.
- Newer low-confidence claim (``boinc`` / ``evidence_backed``) never overrides an
  older authoritative claim (``mdm`` / ``verified``); losing evidence and raw
  digests remain preserved in append-only storage.
- Full-tie boundary resolution is deterministic by smallest ``claim_id`` with
  ``tie=True`` regardless of claim arrival order, and ``observed_at=None`` is
  treated as oldest without inventing timestamps.
- Explicit user choice and explicit ``user_correction`` claims win during active
  adjudication and revert cleanly to policy resolution with append-only history,
  including transitioning a single observed claim into ``conflicting`` and back.
- Negative refusal guards (agreement not a conflict, empty actor/reason/
  evidence, missing ``correction_claim_id``, unknown claim, cross-tenant claim
  selection, inactive/double revert, duplicate ``claim_id``, unknown
  ``confidence_tier``, and missing required claim keys) fail closed with
  ``AdjudicationRefused`` or ``ValueError`` without mutating stored state.
- Unsupported platforms/permissions, tenant isolation, and three-collection
  architectural constraints (``user_data``, ``hardware_catalog``,
  ``software_catalog``; preserved source lineage; explicit unverified fields;
  separate compute opt-in) are enforced offline and never counted as a live pass.
- Unique ``sys.modules`` registration (``uad_e02_wp15_t02_st01_*``) before
  ``exec_module``, zero unexpected ``__init__.py`` files, and zero network or
  subprocess calls.

Python 3.12+ stdlib + pytest only; 100% offline.
"""

from __future__ import annotations

import copy
import importlib.util
import itertools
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "conflict.json"
PARENT_T01_MODULE_PATH = (
    ROOT / "packages" / "uad_conflict_resolution" / "conflict_resolution.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "packages" / "uad_conflict_resolution" / "tests" / "test_conflict_resolution.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp15_t02_conflict.py"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "conflict.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP15-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP15-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp15_t02_st01_conflict_resolution"
T02_SYS_MODULE_KEY = "uad_e02_wp15_t02_st01_parent_t02_conflict"

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
DEVICE_1 = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
FIELD_CPU = "cpu.logical_processors"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
POSITIVE_CASE_IDS = (
    "CNF-001-NEWER-LOW-CONFIDENCE-VS-OLDER-AUTHORITATIVE",
    "CNF-002-SOURCE-AUTHORITY-AT-EQUAL-TIER",
    "CNF-003-PRECISION-BEFORE-FRESHNESS",
    "CNF-006-EXPLICIT-USER-CHOICE-AND-REVERT",
    "CNF-007-EXPLICIT-USER-CORRECTION-ADDS-CLAIM",
)
BOUNDARY_CASE_IDS = (
    "CNF-004-FRESHNESS-AND-NULL-OBSERVED-AT",
    "CNF-005-FULL-TIE-DETERMINISTIC",
    "CNF-010-TENANT-SCOPE-ISOLATION",
    "CNF-012-SINGLE-CLAIM-USER-CORRECTION-AND-REVERT-BOUNDARY",
)
NEGATIVE_CASE_IDS = (
    "CNF-008-AGREEMENT-NOT-CONFLICT-REFUSES-ADJUDICATION",
    "CNF-009-ADJUDICATION-AND-DUPLICATE-GUARDS",
    "CNF-011-CLAIM-VALIDATION-AND-DOUBLE-REVERT-GUARDS",
)
NEGATIVE_AND_BOUNDARY_CASE_IDS = NEGATIVE_CASE_IDS + BOUNDARY_CASE_IDS
ALL_CASE_IDS = POSITIVE_CASE_IDS + BOUNDARY_CASE_IDS + NEGATIVE_CASE_IDS

EXPECTED_UNSUPPORTED_KEYS = (
    "live_host_telemetry_or_database",
    "unsupported_platform_collector",
    "unauthorized_or_anonymous_adjudication",
    "adjudication_without_conflict_or_correction",
    "cross_tenant_claim_selection",
    "revert_inactive_or_unknown_adjudication",
    "duplicate_claim_or_unknown_confidence_tier",
    "compute_participation_without_separate_opt_in",
)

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
)

_FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "password",
        "passwd",
        "client_secret",
        "api_key",
        "private_key",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec_module."""
    assert module_key.startswith("uad_e02_wp15_t02_st01_"), module_key
    packages_dir = str(ROOT / "packages")
    if packages_dir not in sys.path:
        sys.path.insert(0, packages_dir)
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


cr = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
SCENARIOS_BY_NAME: dict[str, dict[str, Any]] = {
    s["name"]: s for s in FIXTURE["scenarios"]
}
CASES_BY_ID: dict[str, dict[str, Any]] = {
    c["case_id"]: c for c in FIXTURE["boundary_cases"]
}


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


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.append(str(key))
            sub_k, sub_s = _walk_keys_and_strings(value)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.extend(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _make_claim(
    claim_id: str,
    value: Any,
    source_kind: str,
    confidence_tier: str,
    observed_at: str | None,
    precision: str = "exact",
    tenant_id: str = TENANT_A,
    device_id: str = DEVICE_1,
    field: str = FIELD_CPU,
) -> dict[str, Any]:
    return {
        "claim_id": claim_id,
        "tenant_id": tenant_id,
        "device_id": device_id,
        "field": field,
        "value": value,
        "source_kind": source_kind,
        "confidence_tier": confidence_tier,
        "precision": precision,
        "observed_at": observed_at,
        "raw_digest": f"sha256:{claim_id}-synthetic-digest",
    }


def _summarize_view(view: dict[str, Any] | None) -> dict[str, Any] | None:
    if view is None:
        return None
    conflict = view["conflict"]
    return {
        "value": view["value"],
        "quality": view["quality"]["state"],
        "preferred": conflict["preferred_claim_id"] if conflict else None,
        "status": conflict["status"] if conflict else None,
        "decided_by": conflict["decided_by"] if conflict else None,
        "tie": conflict["tie"] if conflict else False,
        "claims": conflict["claim_ids"] if conflict else view["supporting_claims"],
        "history": [e["action"] for e in conflict["history"]] if conflict else [],
    }


def _replay_case_offline(case: dict[str, Any]) -> dict[str, Any]:
    """Execute a fixture boundary/negative case directly against ClaimStore with separate outcomes."""
    scenario = copy.deepcopy(SCENARIOS_BY_NAME[case["scenario_ref"]])
    case_copy = copy.deepcopy(case)
    store = cr.ClaimStore()
    views: list[dict[str, Any] | None] = []
    rejected_ops: list[dict[str, Any]] = []
    claim_counts: list[int] = []

    with _offline_guard():
        for index, step in enumerate(scenario["steps"]):
            op = step["op"]
            claims_before = copy.deepcopy(store.claims)
            adjudications_before = copy.deepcopy(store.adjudications)
            try:
                if op == "claim":
                    store.add_claim(copy.deepcopy(step["claim"]))
                    if step.get("expect_error"):
                        raise AssertionError(
                            f"{case_copy['case_id']} step {index}: expected claim refusal"
                        )
                elif op == "adjudicate":
                    store.adjudicate(
                        step["tenant"],
                        step["device"],
                        step["field"],
                        step["adjudication_id"],
                        step["actor"],
                        step["reason"],
                        step["evidence"],
                        step["at"],
                        step.get("chosen_claim_id"),
                        step.get("corrected_value"),
                        step.get("correction_claim_id"),
                    )
                    if step.get("expect_error"):
                        raise AssertionError(
                            f"{case_copy['case_id']} step {index}: expected adjudicate refusal"
                        )
                elif op == "revert":
                    store.revert(
                        step["tenant"],
                        step["device"],
                        step["field"],
                        step["adjudication_id"],
                        step["revert_id"],
                        step["actor"],
                        step["reason"],
                        step["at"],
                    )
                    if step.get("expect_error"):
                        raise AssertionError(
                            f"{case_copy['case_id']} step {index}: expected revert refusal"
                        )
                elif op == "view":
                    raw_view = store.view(step["tenant"], step["device"], step["field"])
                    views.append(_summarize_view(raw_view))
                elif op == "claim_count":
                    claim_counts.append(len(store.claims))
                else:
                    raise AssertionError(f"Unsupported step op: {op!r}")
            except (cr.AdjudicationRefused, ValueError) as exc:
                assert step.get("expect_error"), (
                    f"{case_copy['case_id']} step {index}: unexpected {type(exc).__name__}: {exc}"
                )
                assert store.claims == claims_before
                assert store.adjudications == adjudications_before
                rejected_ops.append(
                    {
                        "step_index": index,
                        "op": op,
                        "error_type": type(exc).__name__,
                        "error_message": str(exc),
                    }
                )

    case_id = case_copy["case_id"]
    replayed: dict[str, Any] = {
        "case_id": case_id,
        "kind": case_copy["kind"],
        "live_pass": False,
        "telemetry_present": False,
        "credentials_present": False,
        "claim_count": len(store.claims),
        "rejected_ops": rejected_ops,
        "views": views,
    }

    if case_id in (
        "CNF-001-NEWER-LOW-CONFIDENCE-VS-OLDER-AUTHORITATIVE",
        "CNF-002-SOURCE-AUTHORITY-AT-EQUAL-TIER",
        "CNF-003-PRECISION-BEFORE-FRESHNESS",
        "CNF-004-FRESHNESS-AND-NULL-OBSERVED-AT",
        "CNF-005-FULL-TIE-DETERMINISTIC",
    ):
        last_view = views[-1]
        assert last_view is not None
        replayed.update(
            {
                "value": last_view["value"],
                "quality": last_view["quality"],
                "preferred": last_view["preferred"],
                "status": last_view["status"],
                "decided_by": last_view["decided_by"],
                "tie": last_view["tie"],
                "claims": last_view["claims"],
            }
        )
    elif case_id == "CNF-006-EXPLICIT-USER-CHOICE-AND-REVERT":
        adj_view, rev_view = views[0], views[1]
        assert adj_view is not None and rev_view is not None
        replayed.update(
            {
                "adjudicated_value": adj_view["value"],
                "adjudicated_preferred": adj_view["preferred"],
                "reverted_value": rev_view["value"],
                "reverted_preferred": rev_view["preferred"],
                "reverted_status": rev_view["status"],
                "history": rev_view["history"],
            }
        )
    elif case_id == "CNF-007-EXPLICIT-USER-CORRECTION-ADDS-CLAIM":
        corr_view, rev_view = views[0], views[1]
        assert corr_view is not None and rev_view is not None
        replayed.update(
            {
                "corrected_view_value": corr_view["value"],
                "corrected_preferred": corr_view["preferred"],
                "corrected_status": corr_view["status"],
                "claims": corr_view["claims"],
                "reverted_preferred": rev_view["preferred"],
                "reverted_status": rev_view["status"],
            }
        )
    elif case_id == "CNF-008-AGREEMENT-NOT-CONFLICT-REFUSES-ADJUDICATION":
        obs_view = views[0]
        assert obs_view is not None
        assert len(rejected_ops) == 1
        replayed.update(
            {
                "value": obs_view["value"],
                "quality": obs_view["quality"],
                "preferred": obs_view["preferred"],
                "claims": obs_view["claims"],
                "adjudicate_error": rejected_ops[0]["error_type"],
                "adjudicate_reason": rejected_ops[0]["error_message"],
            }
        )
    elif case_id == "CNF-009-ADJUDICATION-AND-DUPLICATE-GUARDS":
        assert len(rejected_ops) == 5
        replayed.update(
            {
                "all_rejected": len(rejected_ops) == 5,
                "adjudicate_empty_actor": rejected_ops[0]["error_type"],
                "adjudicate_empty_evidence": rejected_ops[1]["error_type"],
                "adjudicate_unknown_claim": rejected_ops[2]["error_type"],
                "revert_nonexistent_adjudication": rejected_ops[3]["error_type"],
                "duplicate_claim_id": rejected_ops[4]["error_type"],
            }
        )
    elif case_id == "CNF-010-TENANT-SCOPE-ISOLATION":
        view_a, view_b = views[0], views[1]
        assert view_a is not None and view_b is not None
        replayed.update(
            {
                "tenant_a_value": view_a["value"],
                "tenant_a_quality": view_a["quality"],
                "tenant_b_value": view_b["value"],
                "tenant_b_quality": view_b["quality"],
                "cross_tenant_conflict_created": (
                    view_a["quality"] == "conflicting"
                    or view_b["quality"] == "conflicting"
                ),
            }
        )
    elif case_id == "CNF-011-CLAIM-VALIDATION-AND-DOUBLE-REVERT-GUARDS":
        final_view = views[-1]
        assert final_view is not None
        assert len(rejected_ops) == 5
        replayed.update(
            {
                "all_rejected": len(rejected_ops) == 5,
                "final_preferred": final_view["preferred"],
                "final_status": final_view["status"],
                "history": final_view["history"],
                "rejected_error_types": [r["error_type"] for r in rejected_ops],
            }
        )
    elif case_id == "CNF-012-SINGLE-CLAIM-USER-CORRECTION-AND-REVERT-BOUNDARY":
        init_view, corr_view, rev_view = views[0], views[1], views[2]
        assert init_view is not None and corr_view is not None and rev_view is not None
        replayed.update(
            {
                "initial_quality": init_view["quality"],
                "corrected_quality": corr_view["quality"],
                "corrected_preferred": corr_view["preferred"],
                "reverted_preferred": rev_view["preferred"],
                "reverted_status": rev_view["status"],
            }
        )
    else:
        raise AssertionError(f"Unhandled boundary case id: {case_id!r}")

    return {
        "case_id": case_id,
        "kind": case_copy["kind"],
        "synthetic_only": FIXTURE["synthetic_only"],
        "live_pass": False,
        "preconditions": copy.deepcopy(case_copy["preconditions"]),
        "input": copy.deepcopy(case_copy["input"]),
        "expected": copy.deepcopy(case_copy["expected"]),
        "failure_state": copy.deepcopy(case_copy["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case_copy["observed_outcome"]),
            "replayed": replayed,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        },
    }


# ------------------------------------------------------------------ structural & module loading checks


def test_unique_sys_modules_registration_and_deliverable_paths() -> None:
    """Unique sys.modules keys are registered pre-exec; no unexpected __init__.py or network imports."""
    assert T01_SYS_MODULE_KEY in sys.modules
    assert T02_SYS_MODULE_KEY in sys.modules
    assert sys.modules[T01_SYS_MODULE_KEY] is cr
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert T01_SYS_MODULE_KEY.startswith("uad_e02_wp15_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e02_wp15_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY

    for required_file in (
        FIXTURE_PATH,
        PARENT_T01_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        T02_PROMPT_PATH,
        ST01_PROMPT_PATH,
    ):
        assert required_file.is_file(), f"missing required file: {required_file}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"


def test_no_network_imports_or_secrets_in_test_or_fixture() -> None:
    """Test file and fixture contain zero network client imports, credentials, or telemetry."""
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in (
                "urllib",
                "requests",
                "httpx",
                "http.client",
                "aiohttp",
                "paramiko",
                "ftplib",
                "smtplib",
            ):
                assert banned not in stripped, stripped

    fixture_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(fixture_text)
        assert not pattern.search(test_text)

    keys, strings = _walk_keys_and_strings(FIXTURE)
    for key in keys:
        assert key.lower() not in _FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS, key
    for text in strings:
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text)


# ------------------------------------------------------------------ fixture & ST01 boundary replay


def test_fixture_catalog_and_offline_preconditions() -> None:
    """Fixture declares synthetic-only offline posture, three collections, and all 12 cases."""
    assert FIXTURE["contract"] == "uad.conflict-resolution"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["policy_version"] == cr.POLICY["id"]
    assert FIXTURE["fixture_id"] == "conflict.v1"
    assert FIXTURE["work_item"] == "UAD-E02-WP15-T02"
    assert FIXTURE["issue"] == 283
    assert FIXTURE["parent"] == {"id": "UAD-E02-WP15", "issue": 90}
    assert FIXTURE["subtask"] == {"id": "UAD-E02-WP15-T02-ST01", "issue": 323}
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_credentials_or_telemetry"] is False
    assert FIXTURE["contains_device_or_user_telemetry"] is False
    assert FIXTURE["live_operations"] is False

    preconditions = FIXTURE["preconditions"]
    assert preconditions["network_access"] == "disabled"
    assert preconditions["live_operations_allowed"] is False
    assert preconditions["live_pass"] is False
    assert preconditions["offline_replay_only"] is True
    assert preconditions["telemetry_present"] is False
    assert preconditions["credentials_present"] is False

    boundaries = preconditions["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    unsupported = preconditions["unsupported_platforms_or_permissions"]
    assert set(unsupported) >= set(EXPECTED_UNSUPPORTED_KEYS)
    for key in EXPECTED_UNSUPPORTED_KEYS:
        assert isinstance(unsupported[key], str) and unsupported[key]

    assert tuple(CASES_BY_ID) == (
        "CNF-001-NEWER-LOW-CONFIDENCE-VS-OLDER-AUTHORITATIVE",
        "CNF-002-SOURCE-AUTHORITY-AT-EQUAL-TIER",
        "CNF-003-PRECISION-BEFORE-FRESHNESS",
        "CNF-004-FRESHNESS-AND-NULL-OBSERVED-AT",
        "CNF-005-FULL-TIE-DETERMINISTIC",
        "CNF-006-EXPLICIT-USER-CHOICE-AND-REVERT",
        "CNF-007-EXPLICIT-USER-CORRECTION-ADDS-CLAIM",
        "CNF-008-AGREEMENT-NOT-CONFLICT-REFUSES-ADJUDICATION",
        "CNF-009-ADJUDICATION-AND-DUPLICATE-GUARDS",
        "CNF-010-TENANT-SCOPE-ISOLATION",
        "CNF-011-CLAIM-VALIDATION-AND-DOUBLE-REVERT-GUARDS",
        "CNF-012-SINGLE-CLAIM-USER-CORRECTION-AND-REVERT-BOUNDARY",
    )
    assert {c["kind"] for c in FIXTURE["boundary_cases"]} == ALLOWED_KINDS


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_negative_and_boundary_case_replay_has_separate_expected_and_observed(
    case_id: str,
) -> None:
    """Every negative & boundary case replays offline with separate expected vs observed records."""
    case = CASES_BY_ID[case_id]
    assert case["kind"] in ("negative", "boundary")

    record = _replay_case_offline(case)
    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["preconditions"] is not record["expected"]
    assert record["expected"] is not record["observed"]
    assert record["failure_state"] is not record["observed"]
    assert record["failure_state"]["not_a_live_pass"] is True

    expected = record["expected"]
    fixture_obs = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_obs["live_pass"] is False
    assert fixture_obs["telemetry_present"] is False
    assert fixture_obs["credentials_present"] is False
    assert replayed["live_pass"] is False
    assert replayed["telemetry_present"] is False
    assert replayed["credentials_present"] is False

    # Verify parity across fixture expected, fixture observed_outcome, and live ClaimStore replay.
    for key, exp_val in expected.items():
        if key in fixture_obs:
            assert fixture_obs[key] == exp_val, f"{case_id} fixture_obs[{key}]"
        if key in replayed:
            assert replayed[key] == exp_val, f"{case_id} replayed[{key}]"

    for key, obs_val in fixture_obs.items():
        if key in replayed:
            assert replayed[key] == obs_val, f"{case_id} parity[{key}]"

    # Mutating a copy of observed must never mutate expected, input, or fixture.
    probe = copy.deepcopy(record["observed"])
    probe["fixture_observed"]["live_pass"] = True
    probe["replayed"]["live_pass"] = True
    assert record["expected"] == case["expected"]
    assert record["input"] == case["input"]


@pytest.mark.parametrize("case_id", ALL_CASE_IDS)
def test_all_twelve_boundary_cases_replay_with_zero_parent_failures(
    case_id: str,
) -> None:
    """All 12 positive, negative, and boundary cases pass offline replay and run_scenario."""
    case = CASES_BY_ID[case_id]
    record = _replay_case_offline(case)
    assert record["observed"]["replayed"]["live_pass"] is False
    assert record["failure_state"]["not_a_live_pass"] is True
    with _offline_guard():
        assert cr.run_scenario(SCENARIOS_BY_NAME[case["scenario_ref"]]) == []


def test_parent_run_fixture_offline_passes_with_zero_failures() -> None:
    """Parent conflict_resolution.run_fixture passes across all 12 fixture scenarios offline."""
    with _offline_guard():
        assert cr.run_fixture(FIXTURE_PATH) == []


# ------------------------------------------------------------------ core ST01 requirement checks


def test_newer_low_confidence_never_overrides_older_authoritative_claim() -> None:
    """CNF-001: older verified MDM claim beats newer evidence_backed BOINC claim without data loss."""
    case = CASES_BY_ID["CNF-001-NEWER-LOW-CONFIDENCE-VS-OLDER-AUTHORITATIVE"]
    record = _replay_case_offline(case)
    replayed = record["observed"]["replayed"]

    assert replayed["value"] == 8
    assert replayed["quality"] == "conflicting"
    assert replayed["preferred"] == "claim-a"
    assert replayed["status"] == "resolved_by_policy"
    assert replayed["decided_by"] == "confidence_tier"
    assert replayed["tie"] is False
    assert replayed["claims"] == ["claim-a", "claim-b"]
    assert replayed["claim_count"] == 2
    assert replayed["live_pass"] is False

    # Also verify directly that losing claim and both raw digests stay intact in ClaimStore.
    store = cr.ClaimStore()
    for step in SCENARIOS_BY_NAME[case["scenario_ref"]]["steps"]:
        if step["op"] == "claim":
            store.add_claim(step["claim"])
    view = store.view(TENANT_A, DEVICE_1, FIELD_CPU)
    assert view is not None
    assert view["conflict"]["trace"] == [{"criterion": "confidence_tier", "kept": ["claim-a"]}]
    assert [c["claim_id"] for c in store.claims] == ["claim-a", "claim-b"]
    assert all(c["raw_digest"].startswith("sha256:") for c in store.claims)


def test_tie_and_null_observed_at_boundaries_are_order_independent() -> None:
    """CNF-004 & CNF-005: observed_at=None stays oldest without invention; ties pick smallest claim_id."""
    null_record = _replay_case_offline(CASES_BY_ID["CNF-004-FRESHNESS-AND-NULL-OBSERVED-AT"])
    null_replayed = null_record["observed"]["replayed"]
    assert null_replayed["preferred"] == "claim-b"
    assert null_replayed["decided_by"] == "freshness"
    assert null_replayed["claims"] == ["claim-a", "claim-b", "claim-c"]
    assert null_record["failure_state"]["null_timestamp_invented"] is False

    # Verify ClaimStore preserves observed_at=None without fabricating a timestamp.
    store = cr.ClaimStore()
    for step in SCENARIOS_BY_NAME["freshness-decides-when-all-else-equal"]["steps"]:
        if step["op"] == "claim":
            store.add_claim(step["claim"])
    claim_c = next(c for c in store.claims if c["claim_id"] == "claim-c")
    assert claim_c["observed_at"] is None

    # Full tie boundary: CNF-005 + all permutations of a 3-way tie.
    tie_record = _replay_case_offline(CASES_BY_ID["CNF-005-FULL-TIE-DETERMINISTIC"])
    tie_replayed = tie_record["observed"]["replayed"]
    assert tie_replayed["preferred"] == "claim-m"
    assert tie_replayed["decided_by"] == "tie_break"
    assert tie_replayed["tie"] is True
    assert tie_record["failure_state"]["order_dependent_tie_break"] is False

    tied_claims = [
        _make_claim("claim-z", 16, "boinc", "evidence_backed", "2026-01-03T00:00:00+00:00"),
        _make_claim("claim-m", 8, "fah", "evidence_backed", "2026-01-03T00:00:00+00:00"),
        _make_claim("claim-q", 4, "boinc", "evidence_backed", "2026-01-03T00:00:00+00:00"),
    ]
    with _offline_guard():
        results = {
            json.dumps(cr.arbitrate(list(order)), sort_keys=True)
            for order in itertools.permutations(tied_claims)
        }
    assert len(results) == 1
    chosen = json.loads(results.pop())
    assert chosen["claim_id"] == "claim-m"
    assert chosen["decided_by"] == "tie_break"
    assert chosen["tie"] is True


def test_explicit_user_correction_single_and_multi_claim_boundaries() -> None:
    """CNF-007 & CNF-012: explicit user_correction adds traceable reversible claim."""
    multi_record = _replay_case_offline(CASES_BY_ID["CNF-007-EXPLICIT-USER-CORRECTION-ADDS-CLAIM"])
    multi_replayed = multi_record["observed"]["replayed"]
    assert multi_replayed["corrected_view_value"] == 12
    assert multi_replayed["corrected_preferred"] == "claim-user-1"
    assert multi_replayed["corrected_status"] == "adjudicated"
    assert multi_replayed["claims"] == ["claim-a", "claim-b", "claim-user-1"]
    assert multi_replayed["claim_count"] == 3
    assert multi_replayed["reverted_preferred"] == "claim-a"
    assert multi_replayed["reverted_status"] == "resolved_by_policy"

    single_record = _replay_case_offline(
        CASES_BY_ID["CNF-012-SINGLE-CLAIM-USER-CORRECTION-AND-REVERT-BOUNDARY"]
    )
    single_replayed = single_record["observed"]["replayed"]
    assert single_replayed["initial_quality"] == "observed"
    assert single_replayed["corrected_quality"] == "conflicting"
    assert single_replayed["corrected_preferred"] == "claim-user-single"
    assert single_replayed["reverted_preferred"] == "claim-a"
    assert single_replayed["reverted_status"] == "resolved_by_policy"
    assert single_replayed["claim_count"] == 2
    assert single_replayed["live_pass"] is False

    # Verify user_correction authority is highest and keeps provenance fields.
    assert cr.POLICY["source_authority"]["user_correction"] == 100
    assert (
        cr.POLICY["source_authority"]["user_correction"]
        > cr.POLICY["source_authority"]["mdm"]
    )
    store = cr.ClaimStore()
    store.add_claim(_make_claim("claim-a", 8, "mdm", "verified", "2026-01-01T00:00:00+00:00"))
    store.adjudicate(
        TENANT_A,
        DEVICE_1,
        FIELD_CPU,
        "adj-single-1",
        "synthetic-admin",
        "bench verification",
        [{"source": "synthetic-ticket-2"}],
        "2026-01-10T00:00:00+00:00",
        corrected_value=12,
        correction_claim_id="claim-user-single",
    )
    corr_claim = next(c for c in store.claims if c["claim_id"] == "claim-user-single")
    assert corr_claim["source_kind"] == "user_correction"
    assert corr_claim["raw_digest"] == "user-correction:adj-single-1"
    assert corr_claim["asserted_by"] == "synthetic-admin"


def test_negative_guards_and_missing_required_fields_fail_closed() -> None:
    """CNF-008, CNF-009, CNF-011 & claim schema guards refuse invalid ops without mutation."""
    agree_rec = _replay_case_offline(CASES_BY_ID["CNF-008-AGREEMENT-NOT-CONFLICT-REFUSES-ADJUDICATION"])
    assert agree_rec["observed"]["replayed"]["quality"] == "observed"
    assert agree_rec["observed"]["replayed"]["adjudicate_error"] == "AdjudicationRefused"
    assert agree_rec["failure_state"]["refused"] is True
    assert agree_rec["failure_state"]["refusal_reason"] in agree_rec["observed"]["replayed"]["adjudicate_reason"]

    guards_rec = _replay_case_offline(CASES_BY_ID["CNF-009-ADJUDICATION-AND-DUPLICATE-GUARDS"])
    guards_rep = guards_rec["observed"]["replayed"]
    assert guards_rep["all_rejected"] is True
    assert guards_rep["adjudicate_empty_actor"] == "AdjudicationRefused"
    assert guards_rep["adjudicate_empty_evidence"] == "AdjudicationRefused"
    assert guards_rep["adjudicate_unknown_claim"] == "AdjudicationRefused"
    assert guards_rep["revert_nonexistent_adjudication"] == "AdjudicationRefused"
    assert guards_rep["duplicate_claim_id"] == "ValueError"
    assert guards_rec["failure_state"]["state_mutated"] is False

    val_rec = _replay_case_offline(CASES_BY_ID["CNF-011-CLAIM-VALIDATION-AND-DOUBLE-REVERT-GUARDS"])
    val_rep = val_rec["observed"]["replayed"]
    assert val_rep["all_rejected"] is True
    assert val_rep["rejected_error_types"] == [
        "ValueError",
        "AdjudicationRefused",
        "AdjudicationRefused",
        "AdjudicationRefused",
        "AdjudicationRefused",
    ]
    assert val_rep["history"] == ["adjudicate", "revert"]
    assert val_rep["claim_count"] == 2

    # Every required claim key omitted or falsy must raise ValueError without mutating store.
    store = cr.ClaimStore()
    base_claim = _make_claim("claim-base", 8, "mdm", "verified", "2026-01-01T00:00:00+00:00")
    for required_key in (
        "claim_id",
        "tenant_id",
        "device_id",
        "field",
        "source_kind",
        "confidence_tier",
        "precision",
        "raw_digest",
    ):
        broken = copy.deepcopy(base_claim)
        broken[required_key] = ""
        with pytest.raises(ValueError):
            store.add_claim(broken)

    for required_presence_key in ("observed_at", "value"):
        broken = copy.deepcopy(base_claim)
        del broken[required_presence_key]
        with pytest.raises(ValueError):
            store.add_claim(broken)

    assert store.claims == []
    assert store.adjudications == []


def test_tenant_isolation_and_unsupported_platform_boundaries() -> None:
    """CNF-010 & unsupported collector/platform boundary keep claims isolated and non-live."""
    tenant_rec = _replay_case_offline(CASES_BY_ID["CNF-010-TENANT-SCOPE-ISOLATION"])
    tenant_rep = tenant_rec["observed"]["replayed"]
    assert tenant_rep["tenant_a_value"] == 8
    assert tenant_rep["tenant_a_quality"] == "observed"
    assert tenant_rep["tenant_b_value"] == 16
    assert tenant_rep["tenant_b_quality"] == "observed"
    assert tenant_rep["cross_tenant_conflict_created"] is False
    assert tenant_rec["failure_state"]["cross_tenant_leakage"] is False

    # Cross-tenant adjudication attempt must be refused and leave store untouched.
    store = cr.ClaimStore()
    store.add_claim(
        _make_claim("claim-a", 8, "mdm", "verified", "2026-01-01T00:00:00+00:00", tenant_id=TENANT_A)
    )
    store.add_claim(
        _make_claim("claim-c", 4, "fah", "evidence_backed", "2026-01-02T00:00:00+00:00", tenant_id=TENANT_A)
    )
    store.add_claim(
        _make_claim("claim-b", 16, "boinc", "evidence_backed", "2026-01-05T00:00:00+00:00", tenant_id=TENANT_B)
    )
    with pytest.raises(cr.AdjudicationRefused, match="not one of the competing claims"):
        store.adjudicate(
            TENANT_A,
            DEVICE_1,
            FIELD_CPU,
            "adj-cross-tenant",
            "synthetic-admin",
            "cross tenant refusal check",
            [{"source": "synthetic-ticket-cross"}],
            "2026-01-10T00:00:00+00:00",
            chosen_claim_id="claim-b",
        )
    assert store.adjudications == []

    # Unsupported collector/platform claim keeps confidence_tier="unknown" and never wins over verified.
    unsupported_store = cr.ClaimStore()
    unsupported_store.add_claim(
        _make_claim(
            "claim-unsupported-platform",
            32,
            "unsupported_platform_collector",
            "unknown",
            "2026-01-20T00:00:00+00:00",
            precision="unknown",
        )
    )
    unsupported_store.add_claim(
        _make_claim(
            "claim-verified-mdm",
            8,
            "mdm",
            "verified",
            "2026-01-01T00:00:00+00:00",
            precision="exact",
        )
    )
    view = unsupported_store.view(TENANT_A, DEVICE_1, FIELD_CPU)
    assert view is not None
    assert view["value"] == 8
    assert view["conflict"]["preferred_claim_id"] == "claim-verified-mdm"
    assert view["conflict"]["decided_by"] == "confidence_tier"
    assert cr.POLICY["source_authority"].get("unsupported_platform_collector", 0) == 0


def test_negative_controls_and_deterministic_replay_immutability() -> None:
    """Weakened policies are detected and repeated offline replay is deterministic & non-mutating."""
    # 1. Reordering criteria to put freshness first must fail CNF-001 scenario.
    orig_criteria = cr.POLICY["criteria"]
    cr.POLICY["criteria"] = ["freshness", "confidence_tier", "source_authority", "precision"]
    try:
        assert cr.run_scenario(SCENARIOS_BY_NAME["newer-low-confidence-vs-older-authoritative"])
    finally:
        cr.POLICY["criteria"] = orig_criteria

    # 2. Order-dependent tie break must fail CNF-005 scenario.
    orig_arbitrate = cr.arbitrate

    def _first_claim_tie(claims: list[dict[str, Any]]) -> dict[str, Any]:
        result = orig_arbitrate(claims)
        if result["tie"]:
            result["claim_id"] = claims[0]["claim_id"]
        return result

    cr.arbitrate = _first_claim_tie
    try:
        assert cr.run_scenario(SCENARIOS_BY_NAME["full-tie-is-deterministic"])
    finally:
        cr.arbitrate = orig_arbitrate

    # 3. Revert that erases history must fail CNF-006 scenario.
    orig_revert = cr.ClaimStore.revert

    def _erasing_revert(
        self: Any,
        tenant_id: str,
        device_id: str,
        field: str,
        adjudication_id: str,
        revert_id: str,
        actor: str,
        reason: str,
        at: str,
    ) -> None:
        orig_revert(self, tenant_id, device_id, field, adjudication_id, revert_id, actor, reason, at)
        self.adjudications = []

    cr.ClaimStore.revert = _erasing_revert
    try:
        assert cr.run_scenario(SCENARIOS_BY_NAME["explicit-user-choice-then-revert"])
    finally:
        cr.ClaimStore.revert = orig_revert

    # 4. Deterministic repeated replay across all negative & boundary cases.
    fixture_snapshot = copy.deepcopy(FIXTURE)
    first_pass = [_replay_case_offline(CASES_BY_ID[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second_pass = [_replay_case_offline(CASES_BY_ID[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first_pass == second_pass
    assert FIXTURE == fixture_snapshot
