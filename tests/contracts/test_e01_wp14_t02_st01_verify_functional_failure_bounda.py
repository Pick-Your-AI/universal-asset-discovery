"""Failure and boundary contract replay tests for UAD-E01-WP14-T02-ST01 (#262).

Replays every negative and boundary functional case, feature out-of-scope
mapping, and failure-state catalog entry in
`tests/fixtures/planning/e01/functional.json` against the parent T01 contract
module (`docs/planning/e01/test_e01_specify_functional_requirements_inputs_expected.py`),
parent contract doc (`docs/planning/e01/functional.md`), and parent T02 contract
suite (`tests/contracts/test_e01_wp14_t02_functional.py`).

Verifies:
- Separate recording of fixture `input`, `expected`, and `observed` outcomes
  with explicit `live_pass=False` and `synthetic_only=True` (never a live pass).
- Deterministic feature-to-requirement-ID mapping (`FR-CON-1`..`FR-EXP-2`) and
  explicit `scope_excluded_*` out-of-scope failure responses across all 6 phases.
- Explicit recognition of unsupported platforms (`unsupported`), permission
  denials (`inaccessible`), stale evidence (`stale`), and conflicting reads
  (`present_conflicting`), never collapsing to `absent`, with `workload_starts=0`.
- Boundary enforcement across freshness windows, canonical hardware units,
  non-zero quantities, `[0.0, 1.0]` match confidence, passive read-only ops,
  catalog unit-key isolation, RBAC/tenant isolation, raw payload immutability,
  and tombstoned/private-field export gates.
- Three-collections isolation (`user_data`, `hardware_catalog`,
  `software_catalog`) and separate compute opt-in gating.

Python 3.12+ stdlib + pytest only, 100% offline, zero `__init__.py`.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "functional.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "functional.md"
PARENT_T01_MODULE_PATH = (
    ROOT / "docs" / "planning" / "e01" / "test_e01_specify_functional_requirements_inputs_expected.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp14_t02_functional.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e01_wp14_t02_st01_parent_t01_functional"
T02_SYS_MODULE_KEY = "uad_e01_wp14_t02_st01_parent_t02_functional"

OBSERVED_STATUS_NOTE = "synthetic_offline_replay_only_not_live_pass"
OBSERVED_META_KEYS = frozenset({"live_pass", "status_note", "collapsed_to_absent"})

POSITIVE_CASE_IDS = (
    "FUNC-POS-001-CATALOG-MATCH-SOFTWARE",
    "FUNC-POS-002-CORRECTION-USER-DATA-TENANT-ADMIN",
)

DEGRADED_NEGATIVE_CASE_IDS = (
    "FUNC-DEG-001-CONSENT-REVOKED-ISOLATION",
    "FUNC-DEG-002-CONSENT-EXPIRED",
    "FUNC-DEG-003-INVENTORY-PERMISSION-DENIED-INACCESSIBLE",
    "FUNC-DEG-004-INVENTORY-UNSUPPORTED-PLATFORM",
    "FUNC-DEG-005-INVENTORY-STALE-EXCEEDED",
    "FUNC-DEG-006-INVENTORY-CONFLICTING-READS",
    "FUNC-DEG-007-NORMALIZATION-UNKNOWN-AND-CONTRADICTORY",
    "FUNC-DEG-008-CATALOG-UNVERIFIED-REVISION",
    "FUNC-DEG-009-CATALOG-UNMATCHED-ALIAS",
    "FUNC-DEG-010-CORRECTION-PENDING-VERIFICATION",
    "FUNC-DEG-011-EXPORT-PRIVATE-EXCLUDED",
    "FUNC-DEG-012-EXPORT-TOMBSTONE-EXCLUDED",
)

REFUSAL_NEGATIVE_CASE_IDS = (
    "FUNC-REF-001-PASSIVE-CONSENT-COMPUTE-SCHEDULING",
    "FUNC-REF-002-UNCONSENTED-COMPUTE-OPT-IN",
    "FUNC-REF-003-INVENTORY-BENCHMARK-ON-PASSIVE",
    "FUNC-REF-004-INVENTORY-COLLAPSE-INACCESSIBLE",
    "FUNC-REF-005-NORMALIZATION-DROP-RAW-OR-INFER",
    "FUNC-REF-006-NORMALIZATION-COERCE-ZERO",
    "FUNC-REF-007-CATALOG-UNIT-KEY-LEAK",
    "FUNC-REF-008-CATALOG-FABRICATED-REVISION",
    "FUNC-REF-009-CORRECTION-AUDITOR-MUTATION",
    "FUNC-REF-010-CORRECTION-CROSS-TENANT-MUTATION",
    "FUNC-REF-011-CORRECTION-OVERWRITE-RAW",
    "FUNC-REF-012-EXPORT-CROSS-TENANT-REFUSED",
    "FUNC-REF-013-EXPORT-CURATOR-REFUSED",
    "FUNC-REF-014-EXPORT-FORCE-DELETED-REFUSED",
)

BOUNDARY_CASE_IDS = (
    "FUNC-BND-001-INVENTORY-FRESHNESS-EXACT",
    "FUNC-BND-002-INVENTORY-FRESHNESS-OVER-BY-ONE",
    "FUNC-BND-003-NORMALIZATION-ZERO-QUANTITY-INVALID",
    "FUNC-BND-004-NORMALIZATION-NON-CANONICAL-UNIT",
    "FUNC-BND-005-CATALOG-CONFIDENCE-OUT-OF-BOUNDS",
    "FUNC-BND-006-EXPORT-EMPTY-TENANT-FAIL-CLOSED",
    "FUNC-BND-007-CONSENT-MISSING-CONTEXT",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    *DEGRADED_NEGATIVE_CASE_IDS,
    *REFUSAL_NEGATIVE_CASE_IDS,
    *BOUNDARY_CASE_IDS,
)

FEATURE_NAMES = (
    "per-source-passive-consent",
    "separate-compute-opt-in-gate",
    "passive-inventory-collection",
    "discovery-state-resolution",
    "canonical-unit-normalization",
    "explicit-unknown-preservation",
    "catalog-product-resolution",
    "unverified-revision-quarantine",
    "versioned-correction-audit",
    "conflict-lineage-retention",
    "tenant-scoped-public-export",
    "tombstone-deletion-exclusion",
)

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)
_SYNTHETIC_MARKERS = ("synthetic", "example", "placeholder", "fake", "test")
_BANNED_NETWORK_MODULES = ("socket", "urllib", "requests", "httpx", "http.client", "aiohttp")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e01_wp14_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _features_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {entry["feature"]: entry for entry in fixture["feature_mapping"]}


def _failures_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {entry["failure_id"]: entry for entry in fixture["failure_states"]}


def _strip_observed_meta(observed: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in observed.items() if k not in OBSERVED_META_KEYS}


def _walk_items(node: Any) -> list[tuple[str | None, Any]]:
    items: list[tuple[str | None, Any]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            items.append((str(key), value))
            items.extend(_walk_items(value))
    elif isinstance(node, list):
        for elem in node:
            items.extend(_walk_items(elem))
    return items


def _replay_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay one case from functional.json against its real T01 phase evaluator."""
    case_copy = copy.deepcopy(case)
    phase = case_copy["phase"]
    evaluator = PARENT_T01.PHASE_EVALUATORS[phase]
    replayed_outcome = copy.deepcopy(evaluator(copy.deepcopy(case_copy["input"])))

    return {
        "case_id": case_copy["case_id"],
        "kind": case_copy["kind"],
        "phase": phase,
        "req_id": case_copy["req_id"],
        "feature": case_copy["feature"],
        "failure_state": case_copy.get("failure_state"),
        "synthetic_only": bool(fixture["synthetic_only"]),
        "offline_replay_only": bool(fixture["preconditions"]["offline_replay_only"]),
        "live_operations": bool(fixture["live_operations"]),
        "live_pass": bool(case_copy["observed"]["live_pass"]),
        "input": copy.deepcopy(case_copy["input"]),
        "expected": copy.deepcopy(case_copy["expected"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case_copy["observed"]),
            "replayed": replayed_outcome,
        },
    }


def _replay_feature_mapping(fixture: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any]:
    """Replay one feature out-of-scope boundary entry against T01 feature & phase gates."""
    entry_copy = copy.deepcopy(entry)
    feature = entry_copy["feature"]
    phase = entry_copy["phase"]
    boundary_replayed = copy.deepcopy(
        PARENT_T01.evaluate_feature_boundary(feature, copy.deepcopy(entry_copy["input"]))
    )
    phase_replayed = copy.deepcopy(
        PARENT_T01.PHASE_EVALUATORS[phase](copy.deepcopy(entry_copy["input"]["payload"]))
    )
    return {
        "feature": feature,
        "phase": phase,
        "req_id": entry_copy["req_id"],
        "failure_state": entry_copy["failure_state"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(entry_copy["observed"]["live_pass"]),
        "input": copy.deepcopy(entry_copy["input"]),
        "expected": copy.deepcopy(entry_copy["expected"]),
        "observed": {
            "fixture_observed": copy.deepcopy(entry_copy["observed"]),
            "boundary_replayed": boundary_replayed,
            "phase_replayed": phase_replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp14_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp14_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "PHASES",
        "READ_OPS",
        "COMPUTE_OPS",
        "FORBIDDEN_CATALOG_UNIT_KEYS",
        "PUBLIC_EXPORT_FIELDS",
        "PRIVATE_EXPORT_FIELDS",
        "CANONICAL_HW_UNITS",
        "PHASE_EVALUATORS",
        "load_phase_specs",
        "load_feature_specs",
        "evaluate_feature_boundary",
        "run_end_to_end_journey",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in (
        "test_every_feature_maps_to_req_id_and_out_of_scope_response",
        "test_cases_record_input_expected_observed_and_replay_identically",
        "test_degraded_inventory_never_collapses_and_freshness_boundary_holds",
        "test_failure_states_catalog_covers_all_referenced_failures",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_offline_posture_collection_boundary_and_hygiene() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    fixture = json.loads(raw_text)

    assert fixture["fixture_id"] == "functional.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP14-T02"
    assert fixture["issue"] == 224
    assert fixture["parent"] == {"id": "UAD-E01-WP14", "issue": 71}
    assert fixture["t01_contract"] == {
        "id": "UAD-E01-WP14-T01",
        "issue": 223,
        "doc": "docs/planning/e01/functional.md",
        "module": "docs/planning/e01/test_e01_specify_functional_requirements_inputs_expected.py",
    }
    assert fixture["subtask"] == {"id": "UAD-E01-WP14-T02-ST01", "issue": 262}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["credentials_present"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["offline_replay_only"] is True
    assert pre["live_operations"] is False
    assert pre["live_pass"] is False
    assert pre["passive_read_only_discovery"] is True
    assert pre["credentials_committed"] is False
    assert pre["device_or_user_telemetry"] is False
    assert pre["compute_participation_opt_in_separate"] is True
    assert pre["preserve_source_payload_lineage"] is True
    assert pre["unverified_fields_explicit"] is True

    for expected_condition in (
        "unsupported_platform_source_combination",
        "permission_denied_never_collapsed_to_absent",
        "stale_evidence_beyond_freshness_window",
        "conflicting_source_observations_never_collapsed_to_absent",
        "unverified_hardware_revision_or_software_alias",
        "unconsented_compute_or_active_benchmarking",
        "unit_identifier_in_catalog_write",
        "cross_tenant_or_unauthorized_mutation_or_export",
        "tombstoned_deleted_device_export",
        "live_endpoint_or_telemetry_collection",
    ):
        assert expected_condition in pre["unsupported_or_blocked_conditions"]

    boundary = pre["collection_boundary"]
    assert boundary["passive_discovery_opt_in_required_for_compute"] is True
    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    func_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in boundary
        assert schema_name in tc_doc
        assert schema_name in func_doc

    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"secret-like pattern matched: {pattern.pattern}"

    sensitive_keys = {"serial_number", "device_uuid", "mac_address", "account_id", "tenant_id", "device_id"}
    for key, val in _walk_items(fixture):
        if key in sensitive_keys and isinstance(val, str) and val:
            lowered = val.lower()
            assert any(marker in lowered for marker in _SYNTHETIC_MARKERS), (key, val)
        if isinstance(val, str):
            lowered = val.lower()
            assert "http://" not in lowered and "https://" not in lowered, val


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    failures = _failures_by_id(fixture)

    assert set(POSITIVE_CASE_IDS) | set(NEGATIVE_AND_BOUNDARY_CASE_IDS) == set(cases)
    assert set(POSITIVE_CASE_IDS).isdisjoint(set(NEGATIVE_AND_BOUNDARY_CASE_IDS))

    discovered_neg_or_boundary = tuple(
        c["case_id"] for c in fixture["cases"] if c["kind"] in {"negative", "boundary"}
    )
    assert discovered_neg_or_boundary == NEGATIVE_AND_BOUNDARY_CASE_IDS
    assert len(NEGATIVE_AND_BOUNDARY_CASE_IDS) == 33

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        assert case["phase"] in PARENT_T01.PHASES, case_id
        assert isinstance(case["input"], dict) and case["input"], case_id
        assert isinstance(case["expected"], dict) and case["expected"], case_id
        assert isinstance(case["observed"], dict) and case["observed"], case_id
        assert case["expected"] is not case["observed"], case_id
        assert case["observed"]["live_pass"] is False, case_id
        assert case["observed"]["status_note"] == OBSERVED_STATUS_NOTE, case_id
        if case["kind"] == "negative" or case_id != "FUNC-BND-001-INVENTORY-FRESHNESS-EXACT":
            failure_id = case["failure_state"]
            assert failure_id in failures, (case_id, failure_id)
            assert failures[failure_id]["req_id"] == case["req_id"], case_id
            assert failures[failure_id]["phase"] == case["phase"], case_id
        else:
            assert "failure_state" not in case


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]

    record = _replay_case(fixture, case)

    assert record["synthetic_only"] is True
    assert record["offline_replay_only"] is True
    assert record["live_operations"] is False
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_observed["live_pass"] is False
    assert fixture_observed["status_note"] == OBSERVED_STATUS_NOTE
    assert replayed == expected, case_id
    assert _strip_observed_meta(fixture_observed) == expected, case_id

    # Mutating observed copies must never alter expected or fixture expectations.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["disposition"] = "mutated"
    assert record["expected"] == case["expected"]


@pytest.mark.parametrize("feature", FEATURE_NAMES)
def test_replay_every_feature_to_req_id_and_out_of_scope_failure(feature: str) -> None:
    fixture = _load_fixture()
    parent_features = PARENT_T01.load_feature_specs()
    entries = _features_by_name(fixture)
    failures = _failures_by_id(fixture)

    assert set(entries) == set(FEATURE_NAMES) == set(parent_features)
    entry = entries[feature]
    spec = parent_features[feature]

    assert entry["phase"] == spec.phase
    assert entry["req_id"] == spec.req_id
    assert entry["out_of_scope_response"] == spec.out_of_scope_response
    assert entry["out_of_scope_response"].startswith("scope_excluded_")
    assert entry["boundary_rule"].replace("`", "") == spec.boundary_rule.replace("`", "")

    record = _replay_feature_mapping(fixture, entry)
    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["observed"]["boundary_replayed"] == record["expected"]
    assert _strip_observed_meta(record["observed"]["fixture_observed"]) == record["expected"]

    phase_res = record["observed"]["phase_replayed"]
    assert phase_res["disposition"] == "refused"
    assert phase_res["req_id"] == entry["req_id"]
    assert phase_res["reason"] == entry["out_of_scope_response"]

    failure_entry = failures[record["failure_state"]]
    assert failure_entry["req_id"] == entry["req_id"]
    assert failure_entry["phase"] == entry["phase"]
    assert failure_entry["disposition"] == "refused"
    assert failure_entry["reason"] == entry["out_of_scope_response"]
    assert failure_entry["observed"]["live_pass"] is False


def test_failure_states_catalog_replays_all_28_entries() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    failures = fixture["failure_states"]
    assert len(failures) == 28

    referenced_failure_ids = {
        case["failure_state"] for case in fixture["cases"] if "failure_state" in case
    } | {entry["failure_state"] for entry in fixture["feature_mapping"]}
    assert {entry["failure_id"] for entry in failures} == referenced_failure_ids

    for entry in failures:
        fid = entry["failure_id"]
        ref_case = cases[entry["case_ref"]]
        assert ref_case["phase"] == entry["phase"], fid
        assert ref_case["req_id"] == entry["req_id"], fid
        assert entry["observed"]["live_pass"] is False, fid
        assert entry["expected"] == _strip_observed_meta(entry["observed"]), fid

        replayed = _replay_case(fixture, ref_case)["observed"]["replayed"]
        assert replayed == ref_case["expected"], fid
        assert replayed["disposition"] == entry["disposition"], fid
        for key, expected_val in entry["expected"].items():
            if key == "unknown_preserved":
                assert expected_val is True, fid
                assert replayed["normalized_fields"], fid
                assert all(
                    f.get("status") == "unknown" and f.get("value") is None
                    for f in replayed["normalized_fields"].values()
                ), fid
            else:
                assert replayed[key] == expected_val, (fid, key)


# ------------------------------------------------------------------ targeted failure & boundary checks


def test_unsupported_platforms_permissions_stale_and_conflicts_stay_distinct_from_absent() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    expected_states = (
        ("FUNC-DEG-003-INVENTORY-PERMISSION-DENIED-INACCESSIBLE", "inaccessible", "permission_denied"),
        ("FUNC-DEG-004-INVENTORY-UNSUPPORTED-PLATFORM", "unsupported", "unsupported_platform"),
        ("FUNC-DEG-005-INVENTORY-STALE-EXCEEDED", "stale", "freshness_exceeded"),
        ("FUNC-DEG-006-INVENTORY-CONFLICTING-READS", "present_conflicting", "conflicting_source_observations"),
        ("FUNC-BND-002-INVENTORY-FRESHNESS-OVER-BY-ONE", "stale", "freshness_exceeded"),
    )
    seen_states: set[str] = set()
    for case_id, disc_state, degraded_reason in expected_states:
        rec = _replay_case(fixture, cases[case_id])
        replayed = rec["observed"]["replayed"]
        assert replayed["disposition"] == "degraded", case_id
        assert replayed["discovery_state"] == disc_state, case_id
        assert replayed["discovery_state"] != "absent", case_id
        assert replayed["degraded_reason"] == degraded_reason, case_id
        assert replayed["workload_starts"] == 0, case_id
        assert rec["observed"]["fixture_observed"]["collapsed_to_absent"] is False, case_id
        seen_states.add(disc_state)
    assert seen_states == {"inaccessible", "unsupported", "stale", "present_conflicting"}

    # Exact freshness boundary remains accepted/present; zero freshness window still accepts age=0, degrades age=1.
    exact = _replay_case(fixture, cases["FUNC-BND-001-INVENTORY-FRESHNESS-EXACT"])
    assert exact["observed"]["replayed"]["disposition"] == "accepted"
    assert exact["observed"]["replayed"]["discovery_state"] == "present"
    assert exact["live_pass"] is False

    inv_base = copy.deepcopy(cases["FUNC-BND-001-INVENTORY-FRESHNESS-EXACT"]["input"])
    assert PARENT_T01.evaluate_inventory({**inv_base, "last_success_age_seconds": 0, "freshness_seconds": 0})[
        "discovery_state"
    ] == "present"
    assert PARENT_T01.evaluate_inventory({**inv_base, "last_success_age_seconds": 1, "freshness_seconds": 0})[
        "discovery_state"
    ] == "stale"

    # Missing tenant fails closed; collapsing inaccessible to absent refuses.
    assert PARENT_T01.evaluate_inventory({**inv_base, "tenant_id": ""}) == {
        "disposition": "refused",
        "reason": "missing_tenant_context",
        "req_id": "FR-INV-1",
    }
    collapse_ref = _replay_case(fixture, cases["FUNC-REF-004-INVENTORY-COLLAPSE-INACCESSIBLE"])
    assert collapse_ref["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "scope_excluded_collapsed_inaccessible",
        "req_id": "FR-INV-2",
    }


def test_passive_consent_isolation_and_compute_opt_in_boundaries() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    revoked = _replay_case(fixture, cases["FUNC-DEG-001-CONSENT-REVOKED-ISOLATION"])["observed"]["replayed"]
    assert revoked["disposition"] == "degraded"
    assert revoked["outcome"] == "consent_revoked"
    assert revoked["admitted_records"] == 0
    assert revoked["active_sources"] == ["package_manager"]
    assert revoked["compute_opt_in"] is False
    assert revoked["workload_starts"] == 0

    expired = _replay_case(fixture, cases["FUNC-DEG-002-CONSENT-EXPIRED"])["observed"]["replayed"]
    assert expired["disposition"] == "degraded"
    assert expired["outcome"] == "consent_expired"
    assert expired["admitted_records"] == 0
    assert expired["active_sources"] == []
    assert expired["compute_opt_in"] is False
    assert expired["workload_starts"] == 0

    # Absent consent state degrades cleanly without admitting records or starting workloads.
    absent_res = PARENT_T01.evaluate_consent({
        "tenant_id": "synthetic-tenant-01",
        "device_id": "synthetic-device-01",
        "source_id": "osquery",
        "consents": {},
    })
    assert absent_res["disposition"] == "degraded"
    assert absent_res["outcome"] == "consent_absent"
    assert absent_res["admitted_records"] == 0
    assert absent_res["compute_opt_in"] is False
    assert absent_res["workload_starts"] == 0

    # Missing tenant_id or device_id fails closed.
    missing_ctx = _replay_case(fixture, cases["FUNC-BND-007-CONSENT-MISSING-CONTEXT"])["observed"]["replayed"]
    assert missing_ctx == {
        "disposition": "refused",
        "reason": "missing_tenant_or_device_context",
        "req_id": "FR-CON-1",
    }
    assert PARENT_T01.evaluate_consent({"tenant_id": "", "device_id": "synthetic-device-01"}) == missing_ctx

    # Both compute scheduling gates refuse.
    assert _replay_case(fixture, cases["FUNC-REF-001-PASSIVE-CONSENT-COMPUTE-SCHEDULING"])["observed"][
        "replayed"
    ] == {
        "disposition": "refused",
        "reason": "scope_excluded_compute_scheduling",
        "req_id": "FR-CON-1",
    }
    assert _replay_case(fixture, cases["FUNC-REF-002-UNCONSENTED-COMPUTE-OPT-IN"])["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "scope_excluded_unconsented_compute",
        "req_id": "FR-CON-2",
    }


def test_passive_ops_normalization_and_catalog_unit_isolation_boundaries() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    inv_base = copy.deepcopy(fixture["e2e_success_journey"]["input"]["inventory"])

    # Every compute op and any unapproved write/exec op refuses on passive inventory.
    for bad_op in (*sorted(PARENT_T01.COMPUTE_OPS), "write_file", "remote_exec"):
        res = PARENT_T01.evaluate_inventory({**inv_base, "op_log": ["get_host_info", bad_op]})
        assert res == {
            "disposition": "refused",
            "reason": "scope_excluded_passive_only",
            "req_id": "FR-INV-1",
        }, bad_op

    # Normalization boundaries: zero/negative quantity, non-canonical units, missing provenance, unknown/contradictory.
    zero_res = _replay_case(fixture, cases["FUNC-BND-003-NORMALIZATION-ZERO-QUANTITY-INVALID"])["observed"][
        "replayed"
    ]
    assert zero_res == {"disposition": "refused", "reason": "zero_or_negative_quantity_invalid", "req_id": "FR-NRM-2"}

    neg_res = PARENT_T01.evaluate_normalization({
        "source_id": "osquery",
        "source_record_id": "synthetic-rec-neg",
        "raw_value": {"cores": -1},
        "fields": {"cpu.physical_cores": {"value": -1, "unit": "count", "raw": "-1"}},
    })
    assert neg_res == {"disposition": "refused", "reason": "zero_or_negative_quantity_invalid", "req_id": "FR-NRM-2"}

    for bad_unit in ("GiB", "MB", "kHz", "GHz"):
        unit_res = PARENT_T01.evaluate_normalization({
            "source_id": "osquery",
            "source_record_id": "synthetic-rec-unit",
            "raw_value": {"memory": f"32 {bad_unit}"},
            "fields": {"memory.total": {"value": 32, "unit": bad_unit, "raw": f"32 {bad_unit}"}},
        })
        assert unit_res == {"disposition": "refused", "reason": "non_canonical_unit", "req_id": "FR-NRM-1"}, bad_unit

    assert PARENT_T01.evaluate_normalization({"source_id": "osquery", "raw_value": {"x": 1}}) == {
        "disposition": "refused",
        "reason": "missing_provenance_envelope",
        "req_id": "FR-NRM-1",
    }
    assert PARENT_T01.evaluate_normalization({
        "source_id": "osquery",
        "source_record_id": "synthetic-rec-infer",
        "raw_value": {"model": "Synthetic-X1"},
        "infer_missing_from_model": True,
    }) == {
        "disposition": "refused",
        "reason": "scope_excluded_destructive_or_fabricated_normalization",
        "req_id": "FR-NRM-1",
    }

    # Catalog match boundaries: unit keys on both catalogs, invalid catalog, confidence bounds [0.0, 1.0].
    for catalog in ("hardware_catalog", "software_catalog"):
        for unit_key in sorted(PARENT_T01.FORBIDDEN_CATALOG_UNIT_KEYS):
            res = PARENT_T01.evaluate_catalog_match({
                "target_catalog": catalog,
                "catalog_input": {"vendor": "SyntheticVendor", unit_key: f"synthetic-{unit_key}-01"},
            })
            assert res == {
                "disposition": "refused",
                "reason": "scope_excluded_unit_in_catalog",
                "req_id": "FR-MAT-1",
            }, (catalog, unit_key)

    assert PARENT_T01.evaluate_catalog_match({"target_catalog": "user_data", "catalog_input": {}}) == {
        "disposition": "refused",
        "reason": "invalid_target_catalog",
        "req_id": "FR-MAT-1",
    }
    for bad_conf in (-0.01, 1.01, 1.2):
        assert PARENT_T01.evaluate_catalog_match({
            "target_catalog": "hardware_catalog",
            "catalog_input": {"vendor": "SyntheticVendor", "model": "Synthetic-X1"},
            "match_confidence": bad_conf,
        }) == {"disposition": "refused", "reason": "invalid_confidence", "req_id": "FR-MAT-1"}, bad_conf

    for edge_conf in (0.0, 1.0):
        edge_res = PARENT_T01.evaluate_catalog_match({
            "target_catalog": "hardware_catalog",
            "catalog_input": {"vendor": "SyntheticVendor", "model": "Synthetic-X1"},
            "matched_catalog_id": "hw-catalog-synthetic-01",
            "match_confidence": edge_conf,
            "revision_verified": True,
        })
        assert edge_res["disposition"] == "accepted", edge_conf
        assert edge_res["match_confidence"] == edge_conf


def test_correction_and_export_rbac_tenant_and_tombstone_boundaries() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    # Correction RBAC matrix: auditor/non-member refused everywhere; user_data forbids catalog-curator;
    # catalogs forbid device-owner/fleet-admin.
    for payload in (
        {"actor_persona": "auditor", "target_collection": "hardware_catalog"},
        {"actor_persona": "non-member", "target_collection": "user_data"},
        {"actor_persona": "catalog-curator", "target_collection": "user_data", "tenant_id": "t", "record_tenant_id": "t"},
        {"actor_persona": "fleet-admin", "target_collection": "hardware_catalog"},
        {"actor_persona": "device-owner", "target_collection": "software_catalog"},
    ):
        assert PARENT_T01.evaluate_correction(payload) == {
            "disposition": "refused",
            "reason": "scope_excluded_unauthorized_or_destructive_mutation",
            "req_id": "FR-COR-1",
        }, payload

    assert _replay_case(fixture, cases["FUNC-REF-010-CORRECTION-CROSS-TENANT-MUTATION"])["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "scope_excluded_unauthorized_or_destructive_mutation",
        "req_id": "FR-COR-1",
    }
    assert _replay_case(fixture, cases["FUNC-REF-011-CORRECTION-OVERWRITE-RAW"])["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "scope_excluded_raw_fact_overwrite",
        "req_id": "FR-COR-2",
    }

    # Export boundaries: non-member, catalog-curator, cross-tenant, empty tenant, and force-deleted refuse;
    # private unapproved and tombstoned devices degrade cleanly.
    for bad_actor in ("catalog-curator", "non-member"):
        assert PARENT_T01.evaluate_export({
            "actor_persona": bad_actor,
            "tenant_id": "synthetic-tenant-01",
            "target_tenant_id": "synthetic-tenant-01",
            "device_id": "synthetic-device-01",
            "requested_fields": ["cpu_model"],
        }) == {"disposition": "refused", "reason": "scope_excluded_unauthorized_export", "req_id": "FR-EXP-1"}

    assert _replay_case(fixture, cases["FUNC-BND-006-EXPORT-EMPTY-TENANT-FAIL-CLOSED"])["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "scope_excluded_unauthorized_export",
        "req_id": "FR-EXP-1",
    }
    assert _replay_case(fixture, cases["FUNC-REF-014-EXPORT-FORCE-DELETED-REFUSED"])["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "scope_excluded_deleted_record_export",
        "req_id": "FR-EXP-2",
    }

    priv_deg = _replay_case(fixture, cases["FUNC-DEG-011-EXPORT-PRIVATE-EXCLUDED"])["observed"]["replayed"]
    assert priv_deg["disposition"] == "degraded"
    assert priv_deg["exported_fields"] == ["cpu_model"]
    assert priv_deg["excluded_fields"] == ["serial_number", "account_id"]
    assert priv_deg["reason"] == "private_excluded_pending_owner_review"

    tomb_deg = _replay_case(fixture, cases["FUNC-DEG-012-EXPORT-TOMBSTONE-EXCLUDED"])["observed"]["replayed"]
    assert tomb_deg["disposition"] == "degraded"
    assert tomb_deg["exported_records"] == []
    assert tomb_deg["reason"] == "tombstone_excluded"


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    cases = _cases_by_id(fixture)

    first = [_replay_case(fixture, cases[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_case(fixture, cases[cid]) for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second

    feat_first = [_replay_feature_mapping(fixture, entry) for entry in fixture["feature_mapping"]]
    feat_second = [_replay_feature_mapping(fixture, entry) for entry in fixture["feature_mapping"]]
    assert feat_first == feat_second
    assert fixture == snapshot


def test_no_banned_network_imports_or_local_paths_in_this_file() -> None:
    text = Path(__file__).read_text(encoding="utf-8")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in _BANNED_NETWORK_MODULES:
                assert banned not in stripped, stripped
    forbidden_prefixes = ("/" + "Users/", "/" + "home/", "C:" + "\\Users\\")
    for prefix in forbidden_prefixes:
        assert prefix.lower() not in text.lower(), prefix
