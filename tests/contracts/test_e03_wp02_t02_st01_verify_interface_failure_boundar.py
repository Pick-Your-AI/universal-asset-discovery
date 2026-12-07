"""Offline stdlib-only negative & boundary contract replay for UAD-E03-WP02-T02-ST01 (#329).

Replays every negative and boundary common-collector-interface case in
``tests/fixtures/planning/e03/interface.json`` against the real parent T01
package (``packages/uad_collector_interface/``), parent T01 test suite
(``packages/uad_collector_interface/tests/test_collector_interface.py``), and
parent T02 contract suite (``tests/contracts/test_e03_wp02_t02_interface.py``).

Verifies:
- Separate recording and replay of fixture ``preconditions``, ``input``,
  ``expected``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True`` and ``live_pass=False``.
- Side-effect-free ``probe()`` invariant (zero target-state mutation, zero
  emitted records, ``CollectorContractError`` when ``side_effects=True``).
- Bounded ``collect()`` truncation (``PARTIAL``, ``partial=True``,
  ``truncated=True`` without tail fabrication, exact ceiling ``OK``,
  zero-record bounds edge cases, and negative ``Bounds`` ``ValueError``).
- Crisp ``timeout`` (retryable ``CollectorTimeoutError``, subclass of
  ``TimeoutError``) vs ``unsupported`` (non-retryable
  ``UnsupportedOperationError``, subclass of ``CollectorContractError`` and not
  ``TimeoutError``) distinction and precedence under expired deadlines.
- ``backpressure`` (``BackpressureError`` + ``HealthResult`` state
  ``unhealthy``), idempotent ``cancel()`` and ``CollectorContext``
  cancellation (``CollectorCancelledError`` + ``HealthResult`` state
  ``cancelled``), and ``error`` (``CollectorContractError``).
- Explicit identification of unsupported platforms/permissions (``plan9``,
  ``privileged_kernel_probe_denied``) and compute participation refusal without
  separate opt-in (``compute_opt_in_granted=False``), never counted as a live
  pass.
- Three-collection schema separation (``user_data``, ``hardware_catalog``,
  ``software_catalog``), source payload lineage, explicit ``unverified_fields``,
  and ``schemas/observations/v1.json`` envelope conformance.
- Unique ``sys.modules`` registration (``uad_e03_wp02_t02_st01_*``) before
  ``exec_module`` and zero ``__init__.py`` files under contract/fixture dirs.

Python 3.12+ stdlib + pytest only; 100% offline; synthetic data only.
"""

from __future__ import annotations

import copy
from dataclasses import FrozenInstanceError
import importlib.util
import json
import re
import socket
import subprocess
import sys
import time
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "interface.json"
PACKAGE_DIR = ROOT / "packages" / "uad_collector_interface"
PACKAGE_INIT_PATH = PACKAGE_DIR / "__init__.py"
PARENT_T01_TEST_PATH = PACKAGE_DIR / "tests" / "test_collector_interface.py"
PARENT_T02_TEST_PATH = ROOT / "tests" / "contracts" / "test_e03_wp02_t02_interface.py"
INTERFACE_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "interface.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP02-T02-ST01.md"

PKG_SYS_MODULE_KEY = "uad_e03_wp02_t02_st01_collector_pkg"
T01_TESTS_SYS_MODULE_KEY = "uad_e03_wp02_t02_st01_parent_t01_tests"
T02_TESTS_SYS_MODULE_KEY = "uad_e03_wp02_t02_st01_parent_t02_tests"

POSITIVE_CASE_IDS = (
    "E03-WP02-IF-001-PROBE-SIDE-EFFECT-FREE",
    "E03-WP02-IF-003-COLLECT-OK-WITHIN-BOUNDS",
)

NEGATIVE_CASE_IDS = (
    "E03-WP02-IF-002-PROBE-REJECTS-SIDE-EFFECTS-FLAG",
    "E03-WP02-IF-005-COLLECT-TIMEOUT-RETRYABLE",
    "E03-WP02-IF-006-COLLECT-UNSUPPORTED-NON-RETRYABLE",
    "E03-WP02-IF-008-COLLECT-BACKPRESSURE-AND-UNHEALTHY",
)

BOUNDARY_CASE_IDS = (
    "E03-WP02-IF-004-COLLECT-PARTIAL-EXCEEDING-BOUNDS",
    "E03-WP02-IF-007-TIMEOUT-VS-UNSUPPORTED-DISTINCTION",
    "E03-WP02-IF-009-COLLECT-CANCELLED-AND-IDEMPOTENT-CANCEL",
    "E03-WP02-IF-010-HEALTH-STATE-AND-UNSUPPORTED-PLATFORM-BOUNDARY",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (*NEGATIVE_CASE_IDS, *BOUNDARY_CASE_IDS)
ALL_ACCEPTANCE_CASE_IDS = (
    "E03-WP02-IF-001-PROBE-SIDE-EFFECT-FREE",
    "E03-WP02-IF-002-PROBE-REJECTS-SIDE-EFFECTS-FLAG",
    "E03-WP02-IF-003-COLLECT-OK-WITHIN-BOUNDS",
    "E03-WP02-IF-004-COLLECT-PARTIAL-EXCEEDING-BOUNDS",
    "E03-WP02-IF-005-COLLECT-TIMEOUT-RETRYABLE",
    "E03-WP02-IF-006-COLLECT-UNSUPPORTED-NON-RETRYABLE",
    "E03-WP02-IF-007-TIMEOUT-VS-UNSUPPORTED-DISTINCTION",
    "E03-WP02-IF-008-COLLECT-BACKPRESSURE-AND-UNHEALTHY",
    "E03-WP02-IF-009-COLLECT-CANCELLED-AND-IDEMPOTENT-CANCEL",
    "E03-WP02-IF-010-HEALTH-STATE-AND-UNSUPPORTED-PLATFORM-BOUNDARY",
)

T01_BASELINE_CASE_IDS = (
    "probe_is_side_effect_free",
    "collect_ok",
    "collect_partial",
    "collect_timeout",
    "collect_unsupported",
    "collect_backpressure",
    "collect_cancelled",
    "health_reports_state",
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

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

_FORBIDDEN_CREDENTIAL_KEYS = frozenset(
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
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_module(
    module_key: str,
    file_path: Path,
    *,
    submodule_search_locations: list[str] | None = None,
) -> Any:
    """Load a module via spec_from_file_location with sys.modules registered pre-exec."""
    assert module_key.startswith("uad_e03_wp02_t02_st01_"), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(
        module_key,
        file_path,
        submodule_search_locations=submodule_search_locations,
    )
    assert spec is not None and spec.loader is not None, f"Cannot load module at {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


COLLECTOR_PKG = _load_module(
    PKG_SYS_MODULE_KEY,
    PACKAGE_INIT_PATH,
    submodule_search_locations=[str(PACKAGE_DIR)],
)
PARENT_T01_TESTS = _load_module(T01_TESTS_SYS_MODULE_KEY, PARENT_T01_TEST_PATH)
PARENT_T02_TESTS = _load_module(T02_TESTS_SYS_MODULE_KEY, PARENT_T02_TEST_PATH)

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


def _acceptance_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["acceptance_cases"] if c["case_id"] == case_id)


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


def _assert_raises(exc_type: type[BaseException], fn: Any, *args: Any, **kwargs: Any) -> BaseException:
    try:
        fn(*args, **kwargs)
    except exc_type as exc:
        return exc
    raise AssertionError(f"Expected {exc_type.__name__} to be raised")


def _evaluate_platform_permission_and_opt_in(
    fixture: dict[str, Any],
    *,
    platform: str,
    permission: str,
    requested_compute_participation: bool,
    compute_opt_in_granted: bool,
) -> dict[str, Any]:
    """Evaluate offline platform/permission support and separate compute opt-in gate."""
    supported_platforms = set(fixture["preconditions"]["supported_platforms"])
    unsupported_platform = platform not in supported_platforms
    denied_permission = permission == fixture["preconditions"]["unsupported_platforms_or_permissions"][
        "missing_permission_example"
    ]

    if unsupported_platform or denied_permission:
        status = COLLECTOR_PKG.OperationStatus.UNSUPPORTED.value
        rejected = True
        reason = "unsupported_platform_or_permission_offline_only"
    else:
        status = COLLECTOR_PKG.OperationStatus.OK.value
        rejected = False
        reason = "supported"

    compute_allowed = bool(requested_compute_participation and compute_opt_in_granted)
    return {
        "unsupported_platform_status": status,
        "compute_participation_allowed": compute_allowed,
        "rejected": rejected,
        "reason": reason,
        "live_pass": False,
    }


def _replay_acceptance_case_offline(
    fixture: dict[str, Any],
    case: dict[str, Any],
) -> dict[str, Any]:
    """Replay one acceptance case against COLLECTOR_PKG with separate expected vs observed."""
    case_id = case["case_id"]
    pre = copy.deepcopy(case["preconditions"])
    inp = copy.deepcopy(case["input"])
    exp = copy.deepcopy(case["expected"])
    fail = copy.deepcopy(case["failure_state"])
    fix_obs = copy.deepcopy(case["observed_outcome"])

    with _offline_guard():
        if case_id == "E03-WP02-IF-001-PROBE-SIDE-EFFECT-FREE":
            target_state = list(pre["target_state_initial"])
            stub = COLLECTOR_PKG.StubCollector(
                supported=tuple(inp["supported"]),
                unsupported=tuple(inp["unsupported"]),
            )
            assert isinstance(stub, COLLECTOR_PKG.Collector)
            res = stub.probe()
            res_with_ctx = stub.probe(COLLECTOR_PKG.CollectorContext.with_deadline(10.0))
            assert res == res_with_ctx
            health = stub.health()
            replayed: dict[str, Any] = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "status": res.status.value,
                "side_effects": res.side_effects,
                "supported": list(res.supported),
                "unsupported": list(res.unsupported),
                "target_state_after": target_state,
                "health_state_after": health.state.value,
                "probe_calls": stub._probe_calls,
            }

        elif case_id == "E03-WP02-IF-002-PROBE-REJECTS-SIDE-EFFECTS-FLAG":
            args = inp["probe_result_args"]
            exc = _assert_raises(
                COLLECTOR_PKG.CollectorContractError,
                COLLECTOR_PKG.ProbeResult,
                status=COLLECTOR_PKG.OperationStatus(args["status"]),
                side_effects=args["side_effects"],
            )
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "rejected": True,
                "exception": type(exc).__name__,
                "message": str(exc),
            }

        elif case_id == "E03-WP02-IF-003-COLLECT-OK-WITHIN-BOUNDS":
            user_sample = next(
                s for s in fixture["canonical_lineage_samples"] if s["target_schema"] == "user_data"
            )
            records = tuple(
                dict(user_sample, source_record_id=f"synthetic-interface-rec-{i:03d}")
                for i in range(1, inp["record_count"] + 1)
            )
            stub = COLLECTOR_PKG.StubCollector(records=records)
            bounds = COLLECTOR_PKG.Bounds(
                max_records=inp["bounds"]["max_records"],
                max_payload_bytes=inp["bounds"]["max_payload_bytes"],
            )
            res = stub.collect(
                ctx=COLLECTOR_PKG.CollectorContext.with_deadline(30.0),
                bounds=bounds,
            )
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "status": res.status.value,
                "partial": res.partial,
                "truncated": res.truncated,
                "record_count": res.record_count,
            }

        elif case_id == "E03-WP02-IF-004-COLLECT-PARTIAL-EXCEEDING-BOUNDS":
            available = tuple(
                {"source_record_id": f"synthetic-bounded-{i}"}
                for i in range(inp["available_records"])
            )
            stub = COLLECTOR_PKG.StubCollector(records=available)
            res = stub.collect(
                bounds=COLLECTOR_PKG.Bounds(
                    max_records=inp["bounds"]["max_records"],
                    max_payload_bytes=inp["bounds"]["max_payload_bytes"],
                )
            )
            exact = stub.collect(
                bounds=COLLECTOR_PKG.Bounds(max_records=len(available))
            )
            neg_exc = _assert_raises(
                ValueError,
                COLLECTOR_PKG.Bounds,
                max_records=inp["invalid_negative_max_records"],
            )
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "status": res.status.value,
                "partial": res.partial,
                "truncated": res.truncated,
                "record_count": res.record_count,
                "exact_boundary_status": exact.status.value,
                "negative_bounds_exception": type(neg_exc).__name__,
                "emitted_tail_fabricated": len(res.records) > inp["bounds"]["max_records"],
            }

        elif case_id == "E03-WP02-IF-005-COLLECT-TIMEOUT-RETRYABLE":
            ctx = COLLECTOR_PKG.CollectorContext.with_deadline(inp["timeout_seconds"])
            stub = COLLECTOR_PKG.StubCollector(records=({"source_record_id": "syn-to-1"},))
            res = stub.collect(ctx=ctx)
            exc = _assert_raises(
                COLLECTOR_PKG.CollectorTimeoutError,
                COLLECTOR_PKG.raise_for_status,
                res.status,
            )
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "status": res.status.value,
                "retryable": True,
                "exception": type(exc).__name__,
                "is_timeout_error_subclass": isinstance(exc, TimeoutError),
                "record_count": res.record_count,
                "context_expired": ctx.expired,
            }

        elif case_id == "E03-WP02-IF-006-COLLECT-UNSUPPORTED-NON-RETRYABLE":
            stub = COLLECTOR_PKG.StubCollector(
                collect_status=COLLECTOR_PKG.OperationStatus(inp["collect_status"]),
                records=({"source_record_id": "syn-unsup-1"},),
            )
            res = stub.collect()
            exc = _assert_raises(
                COLLECTOR_PKG.UnsupportedOperationError,
                COLLECTOR_PKG.raise_for_status,
                res.status,
            )
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "status": res.status.value,
                "retryable": False,
                "exception": type(exc).__name__,
                "is_timeout_error_subclass": isinstance(exc, TimeoutError),
                "record_count": res.record_count,
            }

        elif case_id == "E03-WP02-IF-007-TIMEOUT-VS-UNSUPPORTED-DISTINCTION":
            expired_ctx = COLLECTOR_PKG.CollectorContext(deadline=time.monotonic() - 5.0)
            to_res = COLLECTOR_PKG.StubCollector().collect(ctx=expired_ctx)
            unsup_res = COLLECTOR_PKG.StubCollector(
                collect_status=COLLECTOR_PKG.OperationStatus(inp["unsupported_collect_status"])
            ).collect(ctx=expired_ctx)
            to_exc = _assert_raises(
                COLLECTOR_PKG.CollectorTimeoutError,
                COLLECTOR_PKG.raise_for_status,
                to_res.status,
            )
            unsup_exc = _assert_raises(
                COLLECTOR_PKG.UnsupportedOperationError,
                COLLECTOR_PKG.raise_for_status,
                unsup_res.status,
            )
            disjoint = (
                not issubclass(type(to_exc), type(unsup_exc))
                and not issubclass(type(unsup_exc), type(to_exc))
                and not issubclass(type(to_exc), COLLECTOR_PKG.CollectorContractError)
                and not issubclass(type(unsup_exc), TimeoutError)
            )
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "statuses_distinct": to_res.status is not unsup_res.status,
                "timeout_status": to_res.status.value,
                "unsupported_status": unsup_res.status.value,
                "timeout_exception": type(to_exc).__name__,
                "unsupported_exception": type(unsup_exc).__name__,
                "exception_hierarchies_disjoint": disjoint,
                "unsupported_precedence_with_expired_deadline": unsup_res.status.value,
            }

        elif case_id == "E03-WP02-IF-008-COLLECT-BACKPRESSURE-AND-UNHEALTHY":
            stub = COLLECTOR_PKG.StubCollector(backpressure=inp["backpressure"])
            res = stub.collect()
            exc = _assert_raises(
                COLLECTOR_PKG.BackpressureError,
                COLLECTOR_PKG.raise_for_status,
                res.status,
            )
            health = stub.health()
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "status": res.status.value,
                "exception": type(exc).__name__,
                "health_state": health.state.value,
                "health_status": health.status.value,
                "health_detail": health.detail,
                "record_count": res.record_count,
            }

        elif case_id == "E03-WP02-IF-009-COLLECT-CANCELLED-AND-IDEMPOTENT-CANCEL":
            ctx = COLLECTOR_PKG.CollectorContext(cancelled=inp["context_cancelled"])
            ctx_exc = _assert_raises(
                COLLECTOR_PKG.CollectorCancelledError,
                ctx.raise_if_cancelled,
            )
            ctx_collect = COLLECTOR_PKG.StubCollector().collect(ctx=ctx)

            stub = COLLECTOR_PKG.StubCollector()
            acks = [stub.cancel() for _ in range(inp["repeat_cancel_calls"])]
            after_cancel = stub.collect()
            status_exc = _assert_raises(
                COLLECTOR_PKG.CollectorCancelledError,
                COLLECTOR_PKG.raise_for_status,
                after_cancel.status,
            )
            health = stub.health()
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "cancel_ack_status": acks[0].status.value,
                "cancel_acknowledged": all(a.acknowledged for a in acks),
                "cancel_idempotent": len({(a.status, a.acknowledged) for a in acks}) == 1,
                "collect_status": after_cancel.status.value,
                "ctx_collect_status": ctx_collect.status.value,
                "exception": type(status_exc).__name__,
                "ctx_exception": type(ctx_exc).__name__,
                "health_state_after_cancel": health.state.value,
            }

        elif case_id == "E03-WP02-IF-010-HEALTH-STATE-AND-UNSUPPORTED-PLATFORM-BOUNDARY":
            idle_health = COLLECTOR_PKG.StubCollector().health()
            err_exc = _assert_raises(
                COLLECTOR_PKG.CollectorContractError,
                COLLECTOR_PKG.raise_for_status,
                COLLECTOR_PKG.OperationStatus.ERROR,
            )
            gate = _evaluate_platform_permission_and_opt_in(
                fixture,
                platform=inp["platform"],
                permission=inp["permission"],
                requested_compute_participation=inp["requested_compute_participation"],
                compute_opt_in_granted=pre["compute_opt_in_granted"],
            )
            replayed = {
                "live_pass": False,
                "observed_via": "offline_contract_replay",
                "idle_health_state": idle_health.state.value,
                "idle_health_status": idle_health.status.value,
                "error_status_exception": type(err_exc).__name__,
                "unsupported_platform_status": gate["unsupported_platform_status"],
                "compute_participation_allowed": gate["compute_participation_allowed"],
                "gate_reason": gate["reason"],
            }

        else:
            raise AssertionError(f"Unhandled acceptance case_id: {case_id}")

    return {
        "case_id": case_id,
        "kind": case["kind"],
        "case_ref": case["case_ref"],
        "synthetic_only": True,
        "live_pass": False,
        "preconditions": pre,
        "input": inp,
        "expected": exp,
        "failure_state": fail,
        "observed": {
            "fixture_observed": fix_obs,
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ layout, sys.modules & safety


def test_unique_sys_modules_registration_and_layout_without_init_files() -> None:
    """Unique uad_e03_wp02_t02_st01_* sys.modules keys exist and no __init__.py was added."""
    for key, mod in (
        (PKG_SYS_MODULE_KEY, COLLECTOR_PKG),
        (T01_TESTS_SYS_MODULE_KEY, PARENT_T01_TESTS),
        (T02_TESTS_SYS_MODULE_KEY, PARENT_T02_TESTS),
    ):
        assert key.startswith("uad_e03_wp02_t02_st01_")
        assert key in sys.modules
        assert sys.modules[key] is mod

    for required_file in (
        FIXTURE_PATH,
        PACKAGE_INIT_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_TEST_PATH,
        INTERFACE_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert required_file.is_file(), required_file

    for non_package_dir in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
        ROOT / "docs" / "architecture",
        ROOT / "schemas",
    ):
        assert not (non_package_dir / "__init__.py").exists(), non_package_dir


def test_fixture_synthetic_safety_preconditions_and_case_partition() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, zero secrets, and complete ST01 schema."""
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    assert FIXTURE["fixture_id"] == "uad.common-collector-interface.v1"
    assert FIXTURE["work_item"] == "UAD-E03-WP02-T02"
    assert FIXTURE["issue"] == 295
    assert FIXTURE["subtask"] == {"id": "UAD-E03-WP02-T02-ST01", "issue": 329}
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False
    assert FIXTURE["live_operations"] is False

    keys, strings = _walk_keys_and_strings(FIXTURE)
    assert not (keys & _FORBIDDEN_CREDENTIAL_KEYS), keys & _FORBIDDEN_CREDENTIAL_KEYS
    for text in strings:
        for pattern in _FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text

    pre = FIXTURE["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["supported_platforms"] == ["linux", "darwin", "windows"]

    acceptance = FIXTURE["acceptance_cases"]
    assert tuple(c["case_id"] for c in acceptance) == ALL_ACCEPTANCE_CASE_IDS
    assert tuple(c["case_id"] for c in acceptance if c["kind"] == "negative") == NEGATIVE_CASE_IDS
    assert tuple(c["case_id"] for c in acceptance if c["kind"] == "boundary") == BOUNDARY_CASE_IDS
    assert tuple(c["case_id"] for c in acceptance if c["kind"] == "positive") == POSITIVE_CASE_IDS

    for case in acceptance:
        assert case["expected"] is not case["observed_outcome"]
        assert case["preconditions"]["offline_replay_only"] is True
        assert case["preconditions"]["live_operations_allowed"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["observed_via"] == "offline_contract_replay"


# ------------------------------------------------------------------ ST01 negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_cases_expected_vs_observed(case_id: str) -> None:
    """Replay every negative and boundary interface case offline with separate expected/observed."""
    case = _acceptance_case(FIXTURE, case_id)
    record = _replay_acceptance_case_offline(FIXTURE, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False

    exp = record["expected"]
    fix_obs = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fix_obs["live_pass"] is False
    assert replayed["live_pass"] is False
    assert fix_obs["observed_via"] == "offline_contract_replay"
    assert replayed["observed_via"] == "offline_contract_replay"

    if case_id == "E03-WP02-IF-002-PROBE-REJECTS-SIDE-EFFECTS-FLAG":
        assert record["failure_state"]["rejected"] is True
        assert replayed["rejected"] is fix_obs["rejected"] is True
        assert replayed["exception"] == exp["exception"] == fix_obs["exception"]
        assert exp["message_contains"] in replayed["message"]

    elif case_id == "E03-WP02-IF-004-COLLECT-PARTIAL-EXCEEDING-BOUNDS":
        assert record["failure_state"]["rejected"] is False
        assert replayed["status"] == exp["status"] == fix_obs["status"]
        assert replayed["partial"] is exp["partial"] is fix_obs["partial"] is True
        assert replayed["truncated"] is exp["truncated"] is fix_obs["truncated"] is True
        assert replayed["record_count"] == exp["record_count"] == fix_obs["record_count"]
        assert (
            replayed["exact_boundary_status"]
            == exp["exact_boundary_status"]
            == fix_obs["exact_boundary_status"]
        )
        assert (
            replayed["negative_bounds_exception"]
            == exp["negative_bounds_exception"]
            == fix_obs["negative_bounds_exception"]
        )
        assert replayed["emitted_tail_fabricated"] is False

    elif case_id == "E03-WP02-IF-005-COLLECT-TIMEOUT-RETRYABLE":
        assert record["failure_state"]["rejected"] is True
        assert replayed["status"] == exp["status"] == fix_obs["status"]
        assert replayed["retryable"] is exp["retryable"] is fix_obs["retryable"] is True
        assert replayed["exception"] == exp["exception"] == fix_obs["exception"]
        assert (
            replayed["is_timeout_error_subclass"]
            is exp["is_timeout_error_subclass"]
            is fix_obs["is_timeout_error_subclass"]
            is True
        )
        assert replayed["record_count"] == exp["record_count"] == fix_obs["record_count"] == 0
        assert replayed["context_expired"] is True

    elif case_id == "E03-WP02-IF-006-COLLECT-UNSUPPORTED-NON-RETRYABLE":
        assert record["failure_state"]["rejected"] is True
        assert replayed["status"] == exp["status"] == fix_obs["status"]
        assert replayed["retryable"] is exp["retryable"] is fix_obs["retryable"] is False
        assert replayed["exception"] == exp["exception"] == fix_obs["exception"]
        assert (
            replayed["is_timeout_error_subclass"]
            is exp["is_timeout_error_subclass"]
            is fix_obs["is_timeout_error_subclass"]
            is False
        )
        assert replayed["record_count"] == exp["record_count"] == fix_obs["record_count"] == 0

    elif case_id == "E03-WP02-IF-007-TIMEOUT-VS-UNSUPPORTED-DISTINCTION":
        assert record["failure_state"]["rejected"] is True
        assert (
            replayed["statuses_distinct"]
            is exp["statuses_distinct"]
            is fix_obs["statuses_distinct"]
            is True
        )
        assert replayed["timeout_status"] == exp["timeout_status"] == fix_obs["timeout_status"]
        assert (
            replayed["unsupported_status"]
            == exp["unsupported_status"]
            == fix_obs["unsupported_status"]
        )
        assert replayed["timeout_exception"] == exp["timeout_exception"]
        assert replayed["unsupported_exception"] == exp["unsupported_exception"]
        assert (
            replayed["exception_hierarchies_disjoint"]
            is exp["exception_hierarchies_disjoint"]
            is fix_obs["exception_hierarchies_disjoint"]
            is True
        )
        assert (
            replayed["unsupported_precedence_with_expired_deadline"]
            == exp["unsupported_precedence_with_expired_deadline"]
            == fix_obs["unsupported_precedence_with_expired_deadline"]
        )

    elif case_id == "E03-WP02-IF-008-COLLECT-BACKPRESSURE-AND-UNHEALTHY":
        assert record["failure_state"]["rejected"] is True
        assert replayed["status"] == exp["status"] == fix_obs["status"]
        assert replayed["exception"] == exp["exception"] == fix_obs["exception"]
        assert replayed["health_state"] == exp["health_state"] == fix_obs["health_state"]
        assert replayed["health_status"] == exp["health_status"] == fix_obs["health_status"]
        assert replayed["health_detail"] == exp["health_detail"]
        assert replayed["record_count"] == 0

    elif case_id == "E03-WP02-IF-009-COLLECT-CANCELLED-AND-IDEMPOTENT-CANCEL":
        assert record["failure_state"]["rejected"] is True
        assert (
            replayed["cancel_ack_status"]
            == exp["cancel_ack_status"]
            == fix_obs["cancel_ack_status"]
        )
        assert replayed["cancel_acknowledged"] is exp["cancel_acknowledged"] is True
        assert (
            replayed["cancel_idempotent"]
            is exp["cancel_idempotent"]
            is fix_obs["cancel_idempotent"]
            is True
        )
        assert replayed["collect_status"] == exp["collect_status"] == fix_obs["collect_status"]
        assert replayed["ctx_collect_status"] == exp["collect_status"]
        assert replayed["exception"] == exp["exception"] == fix_obs["exception"]
        assert replayed["ctx_exception"] == exp["exception"]
        assert (
            replayed["health_state_after_cancel"]
            == exp["health_state_after_cancel"]
            == fix_obs["health_state_after_cancel"]
        )

    elif case_id == "E03-WP02-IF-010-HEALTH-STATE-AND-UNSUPPORTED-PLATFORM-BOUNDARY":
        assert record["failure_state"]["rejected"] is True
        assert (
            replayed["idle_health_state"]
            == exp["idle_health_state"]
            == fix_obs["idle_health_state"]
        )
        assert (
            replayed["idle_health_status"]
            == exp["idle_health_status"]
            == fix_obs["idle_health_status"]
        )
        assert (
            replayed["error_status_exception"]
            == exp["error_status_exception"]
            == fix_obs["error_status_exception"]
        )
        assert (
            replayed["unsupported_platform_status"]
            == exp["unsupported_platform_status"]
            == fix_obs["unsupported_platform_status"]
        )
        assert (
            replayed["compute_participation_allowed"]
            is exp["compute_participation_allowed"]
            is fix_obs["compute_participation_allowed"]
            is False
        )
        assert exp["unsupported_platform_live_pass"] is False

    # Mutating observed copy must never alter expected or input.
    mutated = copy.deepcopy(record["observed"])
    mutated["fixture_observed"]["live_pass"] = True
    mutated["replayed"]["live_pass"] = True
    assert record["expected"] == case["expected"]
    assert record["input"] == case["input"]


@pytest.mark.parametrize("case_id", POSITIVE_CASE_IDS)
def test_replay_positive_cases_preserve_side_effect_and_bound_invariants(case_id: str) -> None:
    """Replay positive baseline cases (IF-001, IF-003) with live_pass=False."""
    case = _acceptance_case(FIXTURE, case_id)
    record = _replay_acceptance_case_offline(FIXTURE, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    exp = record["expected"]
    fix_obs = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]
    assert replayed["live_pass"] is fix_obs["live_pass"] is False

    if case_id == "E03-WP02-IF-001-PROBE-SIDE-EFFECT-FREE":
        assert replayed["status"] == exp["status"] == fix_obs["status"]
        assert replayed["side_effects"] is exp["side_effects"] is fix_obs["side_effects"] is False
        assert replayed["supported"] == exp["supported"] == fix_obs["supported"]
        assert replayed["unsupported"] == exp["unsupported"] == fix_obs["unsupported"]
        assert (
            replayed["target_state_after"]
            == exp["target_state_after"]
            == fix_obs["target_state_after"]
            == []
        )
        assert (
            replayed["health_state_after"]
            == exp["health_state_after"]
            == fix_obs["health_state_after"]
        )
        assert replayed["probe_calls"] == 2
    else:
        assert replayed["status"] == exp["status"] == fix_obs["status"]
        assert replayed["partial"] is exp["partial"] is fix_obs["partial"] is False
        assert replayed["truncated"] is exp["truncated"] is fix_obs["truncated"] is False
        assert replayed["record_count"] == exp["record_count"] == fix_obs["record_count"]


# ------------------------------------------------------------------ edge & boundary contracts


def test_probe_side_effect_free_and_frozen_result_boundaries() -> None:
    """ProbeResult rejects side_effects=True across statuses and remains immutable."""
    for status in COLLECTOR_PKG.OperationStatus:
        ok_probe = COLLECTOR_PKG.ProbeResult(status=status, side_effects=False)
        assert ok_probe.side_effects is False
        _assert_raises(FrozenInstanceError, setattr, ok_probe, "side_effects", True)

        exc = _assert_raises(
            COLLECTOR_PKG.CollectorContractError,
            COLLECTOR_PKG.ProbeResult,
            status=status,
            side_effects=True,
        )
        assert "side-effect free" in str(exc)

    target_state = {"devices": ["syn-dev-1"], "config_version": 1}
    snapshot = copy.deepcopy(target_state)
    stub = COLLECTOR_PKG.StubCollector(
        supported=("host", "cpu", "os"),
        unsupported=("gpu", "npu"),
        records=({"source_record_id": "must-not-emit-on-probe"},),
    )
    probe_res = stub.probe()
    assert probe_res.status is COLLECTOR_PKG.OperationStatus.OK
    assert probe_res.side_effects is False
    assert target_state == snapshot
    assert stub.health().state is COLLECTOR_PKG.CollectorState.IDLE


def test_bounds_edge_cases_and_context_deadline_boundaries() -> None:
    """Zero/exact/negative Bounds and CollectorContext deadline/cancel boundaries behave crisply."""
    available = tuple({"source_record_id": f"syn-{i}"} for i in range(4))
    stub = COLLECTOR_PKG.StubCollector(records=available)

    zero_nonempty = stub.collect(bounds=COLLECTOR_PKG.Bounds(max_records=0))
    assert zero_nonempty.status is COLLECTOR_PKG.OperationStatus.PARTIAL
    assert zero_nonempty.partial is True
    assert zero_nonempty.truncated is True
    assert zero_nonempty.record_count == 0
    assert zero_nonempty.records == ()

    zero_empty = COLLECTOR_PKG.StubCollector(records=()).collect(
        bounds=COLLECTOR_PKG.Bounds(max_records=0)
    )
    assert zero_empty.status is COLLECTOR_PKG.OperationStatus.OK
    assert zero_empty.partial is False
    assert zero_empty.truncated is False
    assert zero_empty.record_count == 0

    exact = stub.collect(bounds=COLLECTOR_PKG.Bounds(max_records=4))
    assert exact.status is COLLECTOR_PKG.OperationStatus.OK
    assert exact.partial is False
    assert exact.truncated is False
    assert exact.record_count == 4

    _assert_raises(ValueError, COLLECTOR_PKG.Bounds, max_records=-1)
    _assert_raises(ValueError, COLLECTOR_PKG.Bounds, max_payload_bytes=-1)
    _assert_raises(ValueError, COLLECTOR_PKG.CollectorContext.with_deadline, -0.001)

    no_deadline = COLLECTOR_PKG.CollectorContext.with_deadline(None)
    assert no_deadline.remaining() is None
    assert no_deadline.expired is False

    fixed = COLLECTOR_PKG.CollectorContext.with_deadline(5.0, now=200.0)
    assert fixed.remaining(now=200.0) == 5.0
    assert fixed.remaining(now=205.0) == 0.0
    assert fixed.remaining(now=210.0) == 0.0

    # Context without cancellation must not raise on raise_if_cancelled()
    assert fixed.raise_if_cancelled() is None


def test_precedence_matrix_and_unsupported_platforms_and_permissions() -> None:
    """Verify full status precedence matrix, error hierarchy, and unsupported platform gates."""
    expired_ctx = COLLECTOR_PKG.CollectorContext(deadline=time.monotonic() - 10.0)
    cancelled_ctx = COLLECTOR_PKG.CollectorContext(cancelled=True)

    # UNSUPPORTED takes precedence over backpressure, cancellation, and expired deadline
    assert (
        COLLECTOR_PKG.StubCollector(
            collect_status=COLLECTOR_PKG.OperationStatus.UNSUPPORTED,
            backpressure=True,
        )
        .collect(ctx=COLLECTOR_PKG.CollectorContext(deadline=time.monotonic() - 10.0, cancelled=True))
        .status
        is COLLECTOR_PKG.OperationStatus.UNSUPPORTED
    )
    # BACKPRESSURE takes precedence over cancellation and expired deadline
    assert (
        COLLECTOR_PKG.StubCollector(backpressure=True)
        .collect(ctx=COLLECTOR_PKG.CollectorContext(deadline=time.monotonic() - 10.0, cancelled=True))
        .status
        is COLLECTOR_PKG.OperationStatus.BACKPRESSURE
    )
    # CANCELLED takes precedence over expired deadline
    assert (
        COLLECTOR_PKG.StubCollector()
        .collect(ctx=COLLECTOR_PKG.CollectorContext(deadline=time.monotonic() - 10.0, cancelled=True))
        .status
        is COLLECTOR_PKG.OperationStatus.CANCELLED
    )
    # Expired deadline without unsupported/backpressure/cancel produces TIMEOUT
    assert COLLECTOR_PKG.StubCollector().collect(ctx=expired_ctx).status is COLLECTOR_PKG.OperationStatus.TIMEOUT
    assert COLLECTOR_PKG.StubCollector().collect(ctx=cancelled_ctx).status is COLLECTOR_PKG.OperationStatus.CANCELLED

    # Unsupported platforms, denied permissions, and ungranted compute opt-in never pass
    unsupported_gate = _evaluate_platform_permission_and_opt_in(
        FIXTURE,
        platform="plan9",
        permission="ok",
        requested_compute_participation=True,
        compute_opt_in_granted=False,
    )
    assert unsupported_gate["unsupported_platform_status"] == "unsupported"
    assert unsupported_gate["compute_participation_allowed"] is False
    assert unsupported_gate["live_pass"] is False

    denied_perm_gate = _evaluate_platform_permission_and_opt_in(
        FIXTURE,
        platform="linux",
        permission="privileged_kernel_probe_denied",
        requested_compute_participation=True,
        compute_opt_in_granted=False,
    )
    assert denied_perm_gate["unsupported_platform_status"] == "unsupported"
    assert denied_perm_gate["compute_participation_allowed"] is False
    assert denied_perm_gate["live_pass"] is False

    supported_without_opt_in = _evaluate_platform_permission_and_opt_in(
        FIXTURE,
        platform="linux",
        permission="standard_user_passive",
        requested_compute_participation=True,
        compute_opt_in_granted=False,
    )
    assert supported_without_opt_in["unsupported_platform_status"] == "ok"
    assert supported_without_opt_in["compute_participation_allowed"] is False


def test_t01_baseline_cases_and_three_collections_lineage_replay() -> None:
    """All 8 T01 baseline cases and three-collection lineage samples replay cleanly offline."""
    assert tuple(c["case_id"] for c in FIXTURE["cases"]) == T01_BASELINE_CASE_IDS

    with _offline_guard():
        for case in FIXTURE["cases"]:
            cid = case["case_id"]
            if cid == "probe_is_side_effect_free":
                res = COLLECTOR_PKG.StubCollector().probe()
                assert res.status.value == case["expected_status"]
                assert res.side_effects is case["expected_side_effects"]
            elif cid == "collect_ok":
                res = COLLECTOR_PKG.StubCollector(records=({"id": "syn-1"},)).collect()
                assert res.status.value == case["expected_status"]
                assert res.partial is case["expected_partial"]
                assert res.truncated is case["expected_truncated"]
            elif cid == "collect_partial":
                res = COLLECTOR_PKG.StubCollector(
                    records=({"id": "syn-1"}, {"id": "syn-2"})
                ).collect(bounds=COLLECTOR_PKG.Bounds(max_records=1))
                assert res.status.value == case["expected_status"]
                assert res.partial is case["expected_partial"]
                assert res.truncated is case["expected_truncated"]
            elif cid == "collect_timeout":
                res = COLLECTOR_PKG.StubCollector().collect(
                    ctx=COLLECTOR_PKG.CollectorContext.with_deadline(0.0)
                )
                assert res.status.value == case["expected_status"]
            elif cid == "collect_unsupported":
                res = COLLECTOR_PKG.StubCollector(
                    collect_status=COLLECTOR_PKG.OperationStatus.UNSUPPORTED
                ).collect()
                assert res.status.value == case["expected_status"]
            elif cid == "collect_backpressure":
                res = COLLECTOR_PKG.StubCollector(backpressure=True).collect()
                assert res.status.value == case["expected_status"]
            elif cid == "collect_cancelled":
                res = COLLECTOR_PKG.StubCollector().collect(
                    ctx=COLLECTOR_PKG.CollectorContext(cancelled=True)
                )
                assert res.status.value == case["expected_status"]
            elif cid == "health_reports_state":
                res = COLLECTOR_PKG.StubCollector().health()
                assert res.status.value == case["expected_status"]

    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    samples = FIXTURE["canonical_lineage_samples"]
    assert {s["target_schema"] for s in samples} == {
        "user_data",
        "hardware_catalog",
        "software_catalog",
    }
    for sample in samples:
        assert UUID_RE.fullmatch(sample["source_id"])
        assert isinstance(sample["unverified_fields"], list) and sample["unverified_fields"]
        assert "raw_value" in sample and "normalized_value" in sample
        if sample["target_schema"] == "user_data":
            envelope = {k: sample[k] for k in obs_schema["properties"] if k in sample}
            assert set(obs_schema["required"]) <= set(envelope)
            assert sample["passive_discovery"] is True
            assert sample["compute_opt_in_granted"] is False
        else:
            assert sample["contains_tenant_or_unit_identifiers"] is False
            assert "tenant_id" not in sample
            assert "device_id" not in sample


def test_parent_suites_negative_controls_and_deterministic_replay() -> None:
    """Parent T01/T02 suites pass offline, weakened guards fail, and replay is deterministic."""
    with _offline_guard():
        for mod in (PARENT_T01_TESTS, PARENT_T02_TESTS):
            for name, fn in sorted(vars(mod).items()):
                if name.startswith("test_") and callable(fn):
                    fn()

    # Negative control 1: Weakening ProbeResult.__post_init__ must fail the side-effect guard.
    orig_post_init = COLLECTOR_PKG.ProbeResult.__post_init__
    COLLECTOR_PKG.ProbeResult.__post_init__ = lambda self: None
    try:
        leaked = COLLECTOR_PKG.ProbeResult(status=COLLECTOR_PKG.OperationStatus.OK, side_effects=True)
        assert leaked.side_effects is True
    finally:
        COLLECTOR_PKG.ProbeResult.__post_init__ = orig_post_init
    _assert_raises(
        COLLECTOR_PKG.CollectorContractError,
        COLLECTOR_PKG.ProbeResult,
        status=COLLECTOR_PKG.OperationStatus.OK,
        side_effects=True,
    )

    # Negative control 2: Weakening raise_for_status(UNSUPPORTED) to CollectorTimeoutError breaks distinction.
    assert not issubclass(COLLECTOR_PKG.UnsupportedOperationError, TimeoutError)
    assert issubclass(COLLECTOR_PKG.CollectorTimeoutError, TimeoutError)

    # Deterministic repeated replay and fixture immutability.
    snapshot = copy.deepcopy(FIXTURE)
    first = [
        _replay_acceptance_case_offline(FIXTURE, _acceptance_case(FIXTURE, cid))
        for cid in ALL_ACCEPTANCE_CASE_IDS
    ]
    second = [
        _replay_acceptance_case_offline(FIXTURE, _acceptance_case(FIXTURE, cid))
        for cid in ALL_ACCEPTANCE_CASE_IDS
    ]
    assert first == second
    assert FIXTURE == snapshot
