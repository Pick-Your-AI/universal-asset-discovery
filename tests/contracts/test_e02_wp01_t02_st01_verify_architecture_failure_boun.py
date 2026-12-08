"""Offline stdlib-only failure and boundary contract replay tests for UAD-E02-WP01-T02-ST01 (#267).

Replays every negative and boundary case in ``tests/fixtures/planning/e02/architecture.json``
against the real E02 overall architecture contract module
(``docs/data-model/overall-architecture/overall_architecture.py``), sibling three-collection
contract (``docs/data-model/three-collection-architecture/three_collections.py``), and
parent T02 contract suite (``tests/contracts/test_e02_wp01_t02_architecture.py``).

Verifies:
- Separate recording and replay parity for fixture ``input``/``preconditions``,
  ``expected``, and ``observed`` blocks with explicit ``synthetic_only=True``,
  ``live_operations=False``, ``live_pass=False``, and
  ``synthetic_offline_replay_only_not_live_pass``.
- Trust-boundary ordering and zone enforcement (``layer_boundary_skip``,
  ``zone_mismatch``, ``unknown_layer``) across ``tb.collector`` through
  ``tb.serving``.
- Passive discovery vs. volunteer workload control-plane separation (no inbound
  commands, no remote command channel, no compute directives, no write actions
  on passive plane; separate opt-in, credentials, entrypoint, and resource
  ceiling on workload plane; zero cross-plane foreign keys).
- Three-collection PostgreSQL isolation (unit-specific fields confined to
  ``user_data``, no catalog leakage, no shared device across tenants, no reverse
  catalog-to-user_data references, preserved raw lineage and explicit
  ``unverified_fields`` / ``quality.state=unknown`` on unmatched observations).
- Threat-model failure and boundary scenarios for ``TM-OFFLINE-HOST-01``,
  ``TM-UNTRUSTED-SOURCE-01``, and ``TM-NO-IMPLICIT-CMD-01``.
- Fail-closed diagnostics for unsupported platforms and denied local collector
  permissions (never reported as a live pass).

Python 3.12+ stdlib + pytest only; 100% offline; zero ``__init__.py``.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "architecture.json"
CONTRACT_JSON_PATH = (
    ROOT / "docs" / "data-model" / "overall-architecture" / "contract.v1.json"
)
PARENT_T01_MODULE_PATH = (
    ROOT / "docs" / "data-model" / "overall-architecture" / "overall_architecture.py"
)
SIBLING_COLLECTIONS_MODULE_PATH = (
    ROOT / "docs" / "data-model" / "three-collection-architecture" / "three_collections.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp01_t02_architecture.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "architecture.md"
THREAT_MODEL_DOC_PATH = (
    ROOT / "docs" / "data-model" / "overall-architecture" / "threat-model.md"
)
TRUST_BOUNDARIES_DOC_PATH = (
    ROOT / "docs" / "data-model" / "overall-architecture" / "trust-boundaries.md"
)
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_ST01_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP01-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp01_t02_st01_parent_t01_overall_architecture"
T02_SYS_MODULE_KEY = "uad_e02_wp01_t02_st01_parent_t02_architecture"
COLLECTIONS_SYS_MODULE_KEY = "uad_e02_wp01_t02_st01_three_collections"

POSITIVE_CASE_IDS = (
    "arch-01-positive-end-to-end-flow",
    "arch-04-positive-passive-discovery-outbound-only",
    "arch-07-positive-workload-plane-separate-opt-in",
    "arch-10-positive-three-collection-separation",
    "arch-13-positive-tm-offline-host-buffered-replay",
    "arch-15-positive-tm-untrusted-source-quarantined",
    "arch-17-positive-tm-no-implicit-command-channel",
)

NEGATIVE_CASE_IDS = (
    "arch-02-negative-layer-skip-collector-to-storage",
    "arch-03-negative-zone-mismatch-ingest-in-endpoint",
    "arch-05-negative-passive-implicit-remote-command-channel",
    "arch-06-negative-passive-compute-directive-piggyback",
    "arch-08-negative-workload-missing-opt-in-and-shared-boundary",
    "arch-09-negative-cross-plane-foreign-key",
    "arch-11-negative-unit-serial-and-tenant-in-catalog",
    "arch-12-negative-shared-device-and-reverse-ref",
    "arch-14-negative-tm-offline-host-workload-during-partition",
    "arch-16-negative-tm-untrusted-source-admitted-or-mutated",
    "arch-18-negative-tm-no-implicit-cmd-channel-present",
)

BOUNDARY_CASE_IDS = (
    "arch-19-boundary-unsupported-platform-and-denied-permission",
    "arch-20-boundary-unverified-catalog-and-lineage-preserved",
    "arch-21-boundary-passive-write-action-rejected",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = NEGATIVE_CASE_IDS + BOUNDARY_CASE_IDS

COMPUTE_DIRECTIVES = (
    "workload_attach",
    "workload_start",
    "benchmark_start",
    "run_benchmarks",
    "shell_command",
    "set_gpu_mode",
    "project_attach",
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a repo module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e02_wp01_t02_st01_")
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)
THREE_COLLECTIONS = _load_module(COLLECTIONS_SYS_MODULE_KEY, SIBLING_COLLECTIONS_MODULE_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CONTRACT: dict[str, Any] = json.loads(CONTRACT_JSON_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}
NEGATIVE_CASES: list[dict[str, Any]] = [case for case in CASES if case["kind"] == "negative"]
BOUNDARY_CASES: list[dict[str, Any]] = [case for case in CASES if case["kind"] == "boundary"]
NEGATIVE_AND_BOUNDARY_CASES: list[dict[str, Any]] = [
    case for case in CASES if case["kind"] in ("negative", "boundary")
]


def _offline_guard() -> Any:
    """Context helper blocking network sockets and subprocess execution during replay."""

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


def _replay_case_offline(case: dict[str, Any]) -> tuple[dict[str, Any], list[str], list[str]]:
    """Replay one architecture fixture case against PARENT_T01 and platform/permission checks."""
    inp = copy.deepcopy(case["input"])
    with _offline_guard():
        result = PARENT_T01.apply(inp)
        unsupported_platforms, denied_permissions = PARENT_T02._evaluate_platform_and_permissions(
            inp["preconditions"]
        )
    return result, unsupported_platforms, denied_permissions


# ------------------------------------------------------------------ structural & safety


def test_unique_sys_modules_registration_and_no_contracts_init() -> None:
    """Modules register under unique uad_e02_wp01_t02_st01_* keys without __init__.py."""
    keys = (T01_SYS_MODULE_KEY, T02_SYS_MODULE_KEY, COLLECTIONS_SYS_MODULE_KEY)
    assert len(set(keys)) == len(keys)
    for key in keys:
        assert key.startswith("uad_e02_wp01_t02_st01_")
        assert key in sys.modules

    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert sys.modules[COLLECTIONS_SYS_MODULE_KEY] is THREE_COLLECTIONS
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()
    assert Path(THREE_COLLECTIONS.__file__).resolve() == SIBLING_COLLECTIONS_MODULE_PATH.resolve()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    for attr in (
        "apply",
        "load_contract",
        "run_fixture",
        "validate_event_flow",
        "validate_plane_rules",
        "validate_cross_plane_foreign_keys",
        "validate_collections",
        "validate_threat_case",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute: {attr}"

    for attr in (
        "SUPPORTED_PLATFORMS",
        "ALLOWED_FAILURE_OWNERS",
        "_evaluate_platform_and_permissions",
        "_load_fixture",
        "_walk_items",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute: {attr}"


def test_fixture_synthetic_only_non_live_and_separate_outcome_blocks() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and separate input/expected/observed."""
    assert FIXTURE["fixture_id"] == "planning.e02.architecture.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["issue"] == "UAD-E02-WP01-T02"
    assert FIXTURE["issue_number"] == 234
    assert FIXTURE["parent"] == {"id": "UAD-E02-WP01", "issue": 76}
    assert FIXTURE["subtask"] == {"id": "UAD-E02-WP01-T02-ST01", "issue": 267}
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False
    assert FIXTURE["credentials_present"] is False
    assert FIXTURE["live_operations"] is False

    assert len(CASES) == len(CASES_BY_ID) == 21
    assert tuple(c["case_id"] for c in CASES if c["kind"] == "positive") == POSITIVE_CASE_IDS
    assert tuple(c["case_id"] for c in NEGATIVE_CASES) == NEGATIVE_CASE_IDS
    assert tuple(c["case_id"] for c in BOUNDARY_CASES) == BOUNDARY_CASE_IDS
    assert tuple(c["case_id"] for c in NEGATIVE_AND_BOUNDARY_CASES) == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case in NEGATIVE_AND_BOUNDARY_CASES:
        case_id = case["case_id"]
        preconditions = case["input"]["preconditions"]
        expected = case["expected"]
        observed = case["observed"]

        assert preconditions["synthetic_only"] is True, case_id
        assert preconditions["live_operations"] is False, case_id
        assert expected is not observed, case_id
        assert set(expected.keys()) != set(observed.keys()), case_id
        assert "status_note" in observed and "status_note" not in expected, case_id
        assert observed["status_note"] == "synthetic_offline_replay_only_not_live_pass", case_id

        synthetic_only = bool(FIXTURE["synthetic_only"] and preconditions["synthetic_only"])
        live_pass = bool(
            preconditions["live_operations"] is True
            and observed.get("live_pass") is True
            and observed["status_note"] == "live_pass"
        )
        assert synthetic_only is True, case_id
        assert live_pass is False, case_id
        assert expected["live_pass"] is False, case_id
        assert observed["live_pass"] is False, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize(
    "case",
    NEGATIVE_AND_BOUNDARY_CASES,
    ids=[case["case_id"] for case in NEGATIVE_AND_BOUNDARY_CASES],
)
def test_replay_negative_and_boundary_case_matches_expected_and_observed(
    case: dict[str, Any],
) -> None:
    """Every negative/boundary case replays offline and matches expected & observed separately."""
    case_id = case["case_id"]
    expected = case["expected"]
    observed = case["observed"]

    result, unsupported_platforms, denied_permissions = _replay_case_offline(case)

    # Separate parity checks against expected outcome block.
    assert result["disposition"] == expected["disposition"], case_id
    assert result["reason"] == expected["reason"], case_id
    assert result["violations"] == expected["violations"], case_id
    assert expected["failure_owner"] in PARENT_T02.ALLOWED_FAILURE_OWNERS, case_id
    assert expected["unsupported_platforms"] == unsupported_platforms, case_id
    assert expected["live_pass"] is False, case_id
    if denied_permissions:
        assert set(denied_permissions) <= set(expected["denied_permissions"]), case_id

    # Separate parity checks against recorded observed outcome block.
    assert result["disposition"] == observed["disposition"], case_id
    assert result["reason"] == observed["reason"], case_id
    assert result["violations"] == observed["violations"], case_id
    assert observed["failure_state"] == expected["failure_state"], case_id
    assert observed["failure_owner"] == expected["failure_owner"], case_id
    assert observed["unsupported_platforms"] == unsupported_platforms, case_id
    assert observed["denied_permissions"] == expected["denied_permissions"], case_id
    assert observed["live_pass"] is False, case_id
    assert observed["status_note"] == "synthetic_offline_replay_only_not_live_pass", case_id

    if case["expect"] == "accept":
        assert result["disposition"] == "accepted", case_id
        assert result["violations"] == [], case_id
    else:
        assert result["disposition"] == "refused", case_id
        assert set(case["expect_codes"]) <= set(result["violations"]), case_id
        assert expected["denied_permissions"], case_id


def test_parent_t01_run_fixture_offline_has_zero_failures() -> None:
    """Parent overall_architecture.run_fixture passes across all 21 fixture cases offline."""
    with _offline_guard():
        failures = PARENT_T01.run_fixture(FIXTURE_PATH)
    assert failures == []


# ------------------------------------------------------------------ trust boundaries & zones


def test_trust_boundary_skip_and_zone_mismatch_refusals() -> None:
    """Layer skipping and zone mismatch fail closed while ordered five-layer flow accepts."""
    pos_flow = CASES_BY_ID["arch-01-positive-end-to-end-flow"]
    pos_res, _, _ = _replay_case_offline(pos_flow)
    assert pos_res["disposition"] == "accepted"
    assert [e["layer"] for e in pos_flow["input"]["events"]] == [
        b["boundary_id"] for b in CONTRACT["trust_boundaries"]
    ]

    skip_case = CASES_BY_ID["arch-02-negative-layer-skip-collector-to-storage"]
    skip_res, _, _ = _replay_case_offline(skip_case)
    assert skip_res["disposition"] == "refused"
    assert skip_res["violations"] == ["layer_boundary_skip"]
    assert skip_case["expected"]["failure_owner"] == "service"
    assert skip_case["expected"]["denied_permissions"] == ["direct_storage_write_denied"]

    zone_case = CASES_BY_ID["arch-03-negative-zone-mismatch-ingest-in-endpoint"]
    zone_res, _, _ = _replay_case_offline(zone_case)
    assert zone_res["disposition"] == "refused"
    assert zone_res["violations"] == ["zone_mismatch"]
    assert zone_case["expected"]["failure_owner"] == "service"
    assert zone_case["expected"]["denied_permissions"] == ["untrusted_zone_ingest_denied"]

    with _offline_guard():
        unknown = PARENT_T01.validate_event_flow(
            [{"event_id": "e-unk", "layer": "tb.unrecognized", "zone": "untrusted_endpoint"}]
        )
        assert [v.code for v in unknown] == ["unknown_layer"]

        backward = PARENT_T01.validate_event_flow(
            [
                {"event_id": "e-1", "layer": "tb.storage", "zone": "restricted_data_tier"},
                {"event_id": "e-2", "layer": "tb.collector", "zone": "untrusted_endpoint"},
            ]
        )
        assert [v.code for v in backward] == ["layer_boundary_skip"]


# ------------------------------------------------------------------ control planes & implicit cmd


def test_passive_plane_and_workload_plane_separation_failures() -> None:
    """Passive remote command, compute directives, writes, and workload boundary violations fail."""
    passive_ok = CASES_BY_ID["arch-04-positive-passive-discovery-outbound-only"]
    assert _replay_case_offline(passive_ok)[0]["disposition"] == "accepted"

    implicit_cmd = CASES_BY_ID["arch-05-negative-passive-implicit-remote-command-channel"]
    res05, _, _ = _replay_case_offline(implicit_cmd)
    assert res05["disposition"] == "refused"
    assert res05["violations"] == ["implicit_command_channel"]
    assert implicit_cmd["expected"]["failure_owner"] == "agent"
    assert implicit_cmd["expected"]["denied_permissions"] == ["remote_command_channel_forbidden"]

    piggyback = CASES_BY_ID["arch-06-negative-passive-compute-directive-piggyback"]
    res06, _, _ = _replay_case_offline(piggyback)
    assert res06["disposition"] == "refused"
    assert res06["violations"] == ["implicit_command_channel"]
    assert piggyback["expected"]["failure_owner"] == "agent"
    assert piggyback["expected"]["denied_permissions"] == [
        "passive_plane_compute_directive_forbidden"
    ]

    passive_write = CASES_BY_ID["arch-21-boundary-passive-write-action-rejected"]
    res21, _, _ = _replay_case_offline(passive_write)
    assert res21["disposition"] == "refused"
    assert res21["violations"] == ["passive_plane_write"]
    assert passive_write["expected"]["failure_owner"] == "agent"
    assert passive_write["expected"]["denied_permissions"] == ["passive_write_action_denied"]

    workload_ok = CASES_BY_ID["arch-07-positive-workload-plane-separate-opt-in"]
    assert _replay_case_offline(workload_ok)[0]["disposition"] == "accepted"

    workload_fail = CASES_BY_ID["arch-08-negative-workload-missing-opt-in-and-shared-boundary"]
    res08, _, _ = _replay_case_offline(workload_fail)
    assert res08["disposition"] == "refused"
    assert res08["violations"] == [
        "workload_missing_opt_in",
        "workload_missing_resource_ceiling",
        "workload_shared_entrypoint",
        "workload_shared_passive_credentials",
    ]
    assert workload_fail["expected"]["failure_owner"] == "service"

    cross_fk = CASES_BY_ID["arch-09-negative-cross-plane-foreign-key"]
    res09, _, _ = _replay_case_offline(cross_fk)
    assert res09["disposition"] == "refused"
    assert res09["violations"] == ["cross_plane_foreign_key"]
    assert cross_fk["expected"]["denied_permissions"] == ["cross_plane_reference_denied"]


def test_direct_control_plane_and_cross_plane_boundary_guards() -> None:
    """Every compute directive, passive workload flag, reverse FK, and dangling ref fails closed."""
    base_passive = {
        "record_id": "passive-probe-example",
        "control_plane": "plane.passive_discovery",
        "inbound_control_commands": "rejected",
        "remote_command_channel": "forbidden",
        "workload_execution_permitted": False,
        "write_actions_permitted": False,
    }
    with _offline_guard():
        for directive in COMPUTE_DIRECTIVES:
            violations = PARENT_T01.validate_plane_rules([{**base_passive, directive: True}])
            assert {v.code for v in violations} == {"implicit_command_channel"}, directive

        workload_exec = PARENT_T01.validate_plane_rules(
            [{**base_passive, "workload_execution_permitted": True}]
        )
        assert {v.code for v in workload_exec} == {"passive_plane_workload"}

        unknown_plane = PARENT_T01.validate_plane_rules(
            [{"record_id": "p-unk", "control_plane": "plane.unknown_example"}]
        )
        assert {v.code for v in unknown_plane} == {"unknown_control_plane"}

        reverse_fk = PARENT_T01.validate_cross_plane_foreign_keys(
            [
                {
                    "record_id": "wl-example-01",
                    "control_plane": "plane.volunteer_workload",
                    "consent_reference": "passive-example-01",
                },
                {
                    "record_id": "passive-example-01",
                    "control_plane": "plane.passive_discovery",
                },
            ]
        )
        assert {v.code for v in reverse_fk} == {"cross_plane_foreign_key"}

        dangling_fk = PARENT_T01.validate_cross_plane_foreign_keys(
            [
                {
                    "record_id": "wl-example-02",
                    "control_plane": "plane.volunteer_workload",
                    "references": [{"from_field": "consent_id", "to_id": "missing-example-01"}],
                }
            ]
        )
        assert {v.code for v in dangling_fk} == {"dangling_plane_reference"}


# ------------------------------------------------------------------ three-collection isolation


def test_three_collection_isolation_leak_shared_device_and_unverified_boundary() -> None:
    """Catalog leakage, shared devices, and reverse refs fail; unmatched lineage stays in user_data."""
    col_ok = CASES_BY_ID["arch-10-positive-three-collection-separation"]
    assert _replay_case_offline(col_ok)[0]["disposition"] == "accepted"

    leak = CASES_BY_ID["arch-11-negative-unit-serial-and-tenant-in-catalog"]
    res11, _, _ = _replay_case_offline(leak)
    assert res11["disposition"] == "refused"
    assert res11["violations"] == ["catalog_forbidden_field"]
    assert leak["expected"]["failure_owner"] == "catalog"
    assert leak["expected"]["denied_permissions"] == ["catalog_unit_identifier_write_denied"]

    shared = CASES_BY_ID["arch-12-negative-shared-device-and-reverse-ref"]
    res12, _, _ = _replay_case_offline(shared)
    assert res12["disposition"] == "refused"
    assert res12["violations"] == [
        "catalog_forbidden_field",
        "duplicate_id",
        "reference_direction",
        "shared_device",
    ]
    assert shared["expected"]["failure_owner"] == "catalog"
    assert shared["expected"]["denied_permissions"] == [
        "cross_tenant_device_sharing_denied",
        "catalog_to_user_data_reference_denied",
    ]

    boundary = CASES_BY_ID["arch-20-boundary-unverified-catalog-and-lineage-preserved"]
    res20, _, _ = _replay_case_offline(boundary)
    assert res20["disposition"] == "accepted"
    assert res20["violations"] == []
    obs = boundary["input"]["dataset"]["user_data"]["observation"][0]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["quality"]["state"] == "unknown"
    assert obs["unverified_fields"] == ["catalog_id", "revision"]
    assert obs["raw_value"]
    assert obs["observed_at"] != obs["ingested_at"]

    with _offline_guard():
        bad_schema = PARENT_T01.validate_collections({"rogue_schema": {"row": [{"id": "r-1"}]}})
        assert [v.code for v in bad_schema] == ["unknown_schema"]

        cross_sql = THREE_COLLECTIONS.validate_migration_sql(
            "hardware_catalog", "SELECT * FROM user_data.device;"
        )
        assert [v.code for v in cross_sql] == ["cross_schema_migration"]


# ------------------------------------------------------------------ threat-model failure replay


def test_threat_model_failure_cases_and_boundary_guards() -> None:
    """Offline host, untrusted source, and no implicit command threat failures fail closed."""
    offline_pos = CASES_BY_ID["arch-13-positive-tm-offline-host-buffered-replay"]
    assert _replay_case_offline(offline_pos)[0]["disposition"] == "accepted"

    offline_neg = CASES_BY_ID["arch-14-negative-tm-offline-host-workload-during-partition"]
    res14, _, _ = _replay_case_offline(offline_neg)
    assert res14["disposition"] == "refused"
    assert res14["violations"] == ["threat_assertion_failed"]
    assert offline_neg["expected"]["failure_owner"] == "agent"
    assert offline_neg["expected"]["denied_permissions"] == [
        "offline_workload_or_command_channel_forbidden"
    ]

    untrusted_pos = CASES_BY_ID["arch-15-positive-tm-untrusted-source-quarantined"]
    assert _replay_case_offline(untrusted_pos)[0]["disposition"] == "accepted"

    untrusted_neg = CASES_BY_ID["arch-16-negative-tm-untrusted-source-admitted-or-mutated"]
    res16, _, _ = _replay_case_offline(untrusted_neg)
    assert res16["disposition"] == "refused"
    assert res16["violations"] == ["threat_assertion_failed"]
    assert untrusted_neg["expected"]["failure_owner"] == "service"
    assert untrusted_neg["expected"]["denied_permissions"] == [
        "untrusted_source_admission_denied"
    ]

    nocmd_pos = CASES_BY_ID["arch-17-positive-tm-no-implicit-command-channel"]
    assert _replay_case_offline(nocmd_pos)[0]["disposition"] == "accepted"

    nocmd_neg = CASES_BY_ID["arch-18-negative-tm-no-implicit-cmd-channel-present"]
    res18, _, _ = _replay_case_offline(nocmd_neg)
    assert res18["disposition"] == "refused"
    assert res18["violations"] == ["threat_assertion_failed"]
    assert nocmd_neg["expected"]["failure_owner"] == "agent"
    assert nocmd_neg["expected"]["denied_permissions"] == [
        "implicit_remote_command_channel_forbidden"
    ]

    with _offline_guard():
        unknown_tm = PARENT_T01.validate_threat_case("TM-UNKNOWN-99", {})
        assert [v.code for v in unknown_tm] == ["unknown_threat_case"]

        missing_keys = PARENT_T01.validate_threat_case(
            "TM-NO-IMPLICIT-CMD-01",
            {"disposition": "accepted"},
        )
        codes = {v.code for v in missing_keys}
        assert {"threat_disposition_mismatch", "threat_assertion_failed", "threat_assertion_missing"} <= codes


# ------------------------------------------------------------------ unsupported platform / perms


def test_unsupported_platform_and_denied_permission_never_live_pass() -> None:
    """Unsupported platform and denied local permissions fail closed and never count as live pass."""
    case19 = CASES_BY_ID["arch-19-boundary-unsupported-platform-and-denied-permission"]
    result, unsupported_platforms, denied_permissions = _replay_case_offline(case19)

    assert result["disposition"] == "refused"
    assert result["reason"] == "unknown_operation"
    assert result["violations"] == ["unknown_operation"]
    assert unsupported_platforms == ["unsupported_firmware_platform_example"]
    assert denied_permissions == ["endpoint_read_permission_denied"]
    assert case19["input"]["preconditions"]["platform"] not in PARENT_T02.SUPPORTED_PLATFORMS
    assert case19["expected"]["unsupported_platforms"] == unsupported_platforms
    assert case19["observed"]["unsupported_platforms"] == unsupported_platforms
    assert case19["expected"]["denied_permissions"] == denied_permissions
    assert case19["observed"]["denied_permissions"] == denied_permissions
    assert case19["expected"]["live_pass"] is False
    assert case19["observed"]["live_pass"] is False
    assert case19["observed"]["status_note"] == "synthetic_offline_replay_only_not_live_pass"

    with _offline_guard():
        for supported in sorted(PARENT_T02.SUPPORTED_PLATFORMS):
            u, d = PARENT_T02._evaluate_platform_and_permissions(
                {"platform": supported, "collector_permission": "granted_read_only"}
            )
            assert (u, d) == ([], []), supported

        u_bad, d_bad = PARENT_T02._evaluate_platform_and_permissions(
            {"platform": "solaris_sparc_example", "collector_permission": "denied"}
        )
        assert u_bad == ["solaris_sparc_example"]
        assert d_bad == ["endpoint_read_permission_denied"]


# ------------------------------------------------------------------ work item, docs & hygiene


def test_st01_work_item_docs_and_synthetic_hygiene_alignment() -> None:
    """ST01 prompt, architecture docs, contract, and fixture remain aligned and sanitized."""
    work_item_st01 = WORK_ITEM_ST01_PATH.read_text(encoding="utf-8")
    planning_doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    threat_doc = THREAT_MODEL_DOC_PATH.read_text(encoding="utf-8")
    boundaries_doc = TRUST_BOUNDARIES_DOC_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")

    for phrase in (
        "tests/fixtures/planning/e02/architecture.json",
        "negative or boundary case",
        "unsupported platforms or permissions",
        "not a live pass",
        "offline host",
        "untrusted source",
        "no implicit remote command channel",
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ):
        assert phrase in work_item_st01, phrase

    for tm_id in ("TM-OFFLINE-HOST-01", "TM-UNTRUSTED-SOURCE-01", "TM-NO-IMPLICIT-CMD-01"):
        assert tm_id in planning_doc
        assert tm_id in threat_doc
        assert tm_id in FIXTURE["architecture_summary"]["threat_model_case_ids"]

    for boundary_id in ("tb.collector", "tb.queue_ingest", "tb.resolution", "tb.storage", "tb.serving"):
        assert boundary_id in boundaries_doc
        assert boundary_id in FIXTURE["architecture_summary"]["trust_boundaries"]

    assert "PostgreSQL" in three_collections
    assert "never destroy raw evidence" in three_collections

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in PARENT_T02.FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_fixture), pattern.pattern
    assert not re.search(r"(?i)(?:/Users/|/home/|C:\\\\?Users\\\\?)", raw_fixture)

    for key, value in PARENT_T02._walk_items(FIXTURE):
        assert key not in PARENT_T02.FORBIDDEN_CREDENTIAL_KEYS, key
        if (
            key in {"serial_number", "unit_serial", "device_id", "device_uuid", "tenant_id"}
            and value is not None
        ):
            lowered = str(value).lower()
            assert any(marker in lowered for marker in PARENT_T02.SYNTHETIC_MARKERS), (key, value)
