"""Offline tests for the Folding@home discovery-only operation gate (#426)."""

from __future__ import annotations

import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from discovery_gate import (  # noqa: E402
    ALLOWED_READ_OPERATIONS,
    FORBIDDEN_OPERATIONS,
    DiscoveryGateError,
    MockTransport,
    OperationPolicy,
    assert_discovery_only,
    gate_operation,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e05" / "passive.json"


def _load_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_fixture_metadata_matches_contract() -> None:
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert ALLOWED_READ_OPERATIONS == set(fixture["allowed_read_operations"])
    assert FORBIDDEN_OPERATIONS == fixture["forbidden_operations"]


def test_each_fixture_case() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        policy = gate_operation(case["operation"])
        assert policy.value == case["expected_policy"], case["case_id"]


def test_forbidden_operations_fail_closed() -> None:
    for operation in FORBIDDEN_OPERATIONS:
        try:
            assert_discovery_only(operation)
        except DiscoveryGateError:
            pass
        else:
            raise AssertionError(f"{operation!r} must fail closed")


def test_approved_reads_are_allowlisted() -> None:
    for operation in ALLOWED_READ_OPERATIONS:
        assert gate_operation(operation) is OperationPolicy.ALLOW_READ
        assert_discovery_only(operation)  # must not raise


def test_unverified_read_routes_are_unsupported() -> None:
    fixture = _load_fixture()
    for route in fixture["unverified_read_routes"]:
        assert gate_operation(route) is OperationPolicy.UNSUPPORTED, route


def test_mock_transport_captures_only_approved_reads() -> None:
    transport = MockTransport()
    transport.attempt("receive_initial_snapshot")
    transport.attempt("read_info")
    transport.attempt("fold")
    transport.attempt("pause")
    transport.attempt("read_slot")

    assert transport.captured == ["receive_initial_snapshot", "read_info"]
    assert transport.refused == ["fold", "pause"]
    assert transport.unsupported == ["read_slot"]


def test_explicit_opt_in_boundary_for_compute() -> None:
    # fold/pause/finish are compute controls requiring a separate opt-in path.
    for operation in ("fold", "pause", "finish"):
        assert gate_operation(operation) is OperationPolicy.DENY_WRITE, operation
        assert "opt-in" in FORBIDDEN_OPERATIONS["fold"]
