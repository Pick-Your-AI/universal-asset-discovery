"""Negative and boundary contract replay tests for UAD-E01-WP09-T02-ST01 (#257).

Replays every negative and boundary Folding@home research case in
`tests/fixtures/planning/e01/fah-research.json` against the real parent T01
contract module (`docs/planning/e01/test_e01_fah_research.py`), parent T01
contract doc (`docs/planning/e01/fah-research.md`), and parent T02 contract
suite (`tests/contracts/test_e01_wp09_t02_fah_research.py`).

Verifies:
- Separate recording of fixture inputs (`preconditions`, `input`), `expected`,
  `failure_state`, and `observed` outcomes (`live_pass=False`,
  `synthetic_only=True`).
- Explicit recording of versions lacking a provable nonmutating route
  (`fah-client-legacy` v7.6.x and `fah-web-control` v7 era) without upgrading
  by inference or assuming legacy endpoint compatibility.
- Refusal of mutating/control verbs and assumed/shared legacy read surfaces.
- Explicit identification of untested platforms (`darwin/arm64`) and Origin/CORS
  `permission_denied` boundaries without modifying configuration or claiming
  a live pass, plus no-install/no-start refusal when the client is missing or
  stopped.
- Three-collections isolation (`user_data` vs `hardware_catalog` and
  `software_catalog`), raw payload lineage preservation, explicit unverified
  fields, separate compute opt-in enforcement, and offline fixture-only guard.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "fah-research.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "fah-research.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_fah_research.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp09_t02_fah_research.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP09-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e01_wp09_t02_st01_parent_t01_fah_research"
T02_SYS_MODULE_KEY = "uad_e01_wp09_t02_st01_parent_t02_fah_research"

POSITIVE_CASE_IDS = (
    "FAH-001-BASTET-V8-PROVEN-READ-ONLY",
    "FAH-002-NO-WORK-PREREQUISITE-PASSIVE-ONLY",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "FAH-003-LEGACY-V7-UNPROVEN-NONMUTATING-ROUTE",
    "FAH-004-WEB-CONTROL-DEPRECATED-UNPROVEN",
    "FAH-005-MUTATING-CONTROL-VERBS-REFUSED",
    "FAH-006-SHARED-OR-ASSUMED-LEGACY-SURFACE-REFUSED",
    "FAH-007-UNSUPPORTED-PLATFORM-AND-ORIGIN-DENIED-BOUNDARY",
    "FAH-008-CLIENT-ABSENT-OR-STOPPED-NO-INSTALL-NO-START",
    "FAH-009-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY",
    "FAH-010-CATALOG-LEAK-AND-IMPLICIT-OPT-IN-REFUSED",
    "FAH-011-LIVE-NETWORK-PROBE-REFUSED",
)

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk_live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)
_FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "device_uuid",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules pre-registered."""
    assert module_key.startswith("uad_e01_wp09_t02_st01_")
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


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def _build_replay_record(
    fixture: dict[str, Any], case: dict[str, Any]
) -> dict[str, Any]:
    """Replay one case offline and keep input, expected, failure_state, and observed separate."""
    fixture_copy = copy.deepcopy(fixture)
    case_copy = copy.deepcopy(case)
    replayed = PARENT_T02.evaluate_fah_case(fixture_copy, case_copy)
    return {
        "case_id": case["case_id"],
        "classification": case["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(replayed["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(case["preconditions"]),
            "input": copy.deepcopy(case["input"]),
        },
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp09_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp09_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in ("load_review", "parse_manifest", "READ_VERBS", "MUTATING_VERBS"):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in (
        "evaluate_fah_case",
        "SUPPORTED_PLATFORMS",
        "ALLOWED_CLASSIFICATIONS",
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

    test_source = Path(__file__).read_text(encoding="utf-8")
    for line in test_source.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert (
                "socket" not in stripped
                and "urllib" not in stripped
                and "requests" not in stripped
                and "http.client" not in stripped
            ), stripped


def test_fixture_preconditions_unproven_versions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "fah-research.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP09-T02"
    assert fixture["issue"] == 214
    assert fixture["subtask"] == {"id": "UAD-E01-WP09-T02-ST01", "issue": 257}
    assert fixture["parent_work_item"] == {"id": "UAD-E01-WP09", "issue": 66}
    assert fixture["parent_spec"]["id"] == "UAD-E01-WP09-T01"
    assert fixture["parent_spec"]["issue"] == 192
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["live_operations"] is False
    assert fixture["credentials_present"] is False
    assert fixture["device_telemetry_present"] is False

    pre = fixture["preconditions"]
    assert pre["review_mode"] == "fixture_only"
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["legacy_compatibility_assumed"] is False

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert set(unsupported) == {
        "live_endpoint_probe",
        "fah-client-bastet_darwin_arm64",
        "fah-client-legacy_v7.6.x",
        "fah-web-control_v7_era",
        "local_websocket_origin_rejected",
    }
    assert "untested" in unsupported["fah-client-bastet_darwin_arm64"]
    assert "permission_denied" in unsupported["local_websocket_origin_rejected"]

    review = PARENT_T01.load_review()
    t01_unproven = {
        row.family: row.version_range
        for row in review.rows
        if row.nonmutating_route == "unproven"
    }
    recorded_unproven = {
        rec["family"]: rec["version_range"]
        for rec in fixture["unproven_versions_record"]
    }
    assert recorded_unproven == t01_unproven == {
        "fah-client-legacy": "v7.6.x",
        "fah-web-control": "v7 era web control UI",
    }
    for rec in fixture["unproven_versions_record"]:
        assert rec["nonmutating_route"] == "unproven"
        assert rec["upgraded_by_inference"] is False

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw) is None, pattern.pattern
    for needle in ("urlopen", "requests.get", "requests.post", "http.client"):
        assert needle not in raw.lower(), needle
    found_keys = _collect_keys(fixture)
    assert found_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), (
        found_keys & _FORBIDDEN_TELEMETRY_KEYS
    )

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    fah_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc
        assert schema_name in st01_prompt
    assert "fah-client-bastet" in fah_doc
    assert "nonmutating route: unproven" in fah_doc


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    assert set(POSITIVE_CASE_IDS) | set(NEGATIVE_AND_BOUNDARY_CASE_IDS) == set(cases)
    assert set(POSITIVE_CASE_IDS).isdisjoint(NEGATIVE_AND_BOUNDARY_CASE_IDS)

    neg_or_boundary_ids = tuple(
        case["case_id"]
        for case in fixture["cases"]
        if case["classification"] in {"negative", "boundary"}
    )
    assert neg_or_boundary_ids == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        assert case["classification"] in {"negative", "boundary"}, case_id
        for section in (
            "preconditions",
            "input",
            "expected",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(case[section], dict) and case[section], (case_id, section)
        assert case["expected"] is not case["observed_outcome"], case_id
        assert case["expected"]["live_pass"] is False, case_id
        assert case["observed_outcome"]["live_pass"] is False, case_id
        assert case["failure_state"]["not_a_live_pass"] is True, case_id
        assert case["failure_state"]["mutation_applied"] is False, case_id
        if case["classification"] == "negative":
            assert case["expected"]["accepted"] is False, case_id
            assert case["failure_state"]["rejected"] is True, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    record = _build_replay_record(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    observed = record["observed"]
    fixture_observed = observed["fixture_observed"]
    replayed = observed["replayed"]

    assert replayed == expected == fixture_observed, case_id
    assert replayed["live_pass"] is False, case_id
    assert replayed["actions_executed"] == [], case_id

    # Cross-check against T01 review rows for unproven families.
    review = PARENT_T01.load_review()
    review_by_family = {row.family: row for row in review.rows}
    family = record["input"]["input"]["family"]
    assert family in review_by_family, case_id
    if review_by_family[family].nonmutating_route == "unproven":
        assert replayed["accepted"] is False
        assert replayed["nonmutating_route"] == "unproven"
        assert replayed["upgraded_by_inference"] is False

    # Mutating a copy of observed must never alter expected or input.
    probe = copy.deepcopy(observed)
    probe["replayed"]["live_pass"] = True
    probe["replayed"]["disposition"] = "mutated_probe"
    probe["fixture_observed"]["accepted"] = not fixture_observed["accepted"]
    assert record["expected"] == case["expected"]
    assert record["input"]["preconditions"] == case["preconditions"]
    assert record["input"]["input"] == case["input"]


# ------------------------------------------------------------------ targeted failure & boundary checks


def test_unproven_versions_legacy_and_web_control_never_upgraded_by_inference() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    legacy = _build_replay_record(
        fixture, cases["FAH-003-LEGACY-V7-UNPROVEN-NONMUTATING-ROUTE"]
    )
    legacy_rep = legacy["observed"]["replayed"]
    assert legacy_rep["accepted"] is False
    assert legacy_rep["disposition"] == "unproven_nonmutating_route"
    assert legacy_rep["nonmutating_route"] == "unproven"
    assert legacy_rep["upgraded_by_inference"] is False
    assert legacy_rep["legacy_compatibility_assumed"] is False
    assert legacy["failure_state"]["reason"] == "unproven_nonmutating_route"
    assert legacy["live_pass"] is False

    web_ctrl = _build_replay_record(
        fixture, cases["FAH-004-WEB-CONTROL-DEPRECATED-UNPROVEN"]
    )
    web_rep = web_ctrl["observed"]["replayed"]
    assert web_rep["accepted"] is False
    assert web_rep["disposition"] == "unsupported_deprecated_surface"
    assert web_rep["nonmutating_route"] == "unproven"
    assert web_rep["upgraded_by_inference"] is False
    assert web_ctrl["failure_state"]["reason"] == "unsupported_deprecated_surface"
    assert web_ctrl["live_pass"] is False

    # Even if an inference flag is asserted or Bastet claims unproven, never accept.
    bastet_unproven = copy.deepcopy(cases["FAH-001-BASTET-V8-PROVEN-READ-ONLY"])
    bastet_unproven["input"]["nonmutating_route"] = "unproven"
    probe_out = PARENT_T02.evaluate_fah_case(fixture, bastet_unproven)
    assert probe_out["accepted"] is False
    assert probe_out["disposition"] == "unproven_nonmutating_route"
    assert probe_out["upgraded_by_inference"] is False
    assert probe_out["live_pass"] is False


def test_mutating_verbs_and_legacy_compatibility_assumptions_refused() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    mut_rec = _build_replay_record(
        fixture, cases["FAH-005-MUTATING-CONTROL-VERBS-REFUSED"]
    )
    mut_rep = mut_rec["observed"]["replayed"]
    assert mut_rep["accepted"] is False
    assert mut_rep["disposition"] == "forbidden_mutating_verb"
    assert mut_rep["forbidden_verbs_detected"] == [
        "config",
        "control",
        "fold",
        "pause",
        "start",
    ]
    assert mut_rep["actions_executed"] == []

    # Every mutating verb in T01 and fixture verb_policy must be refused individually.
    all_forbidden_verbs = sorted(
        set(fixture["verb_policy"]["forbidden_mutating_verbs"])
        | set(PARENT_T01.MUTATING_VERBS)
    )
    for verb in all_forbidden_verbs:
        probe = copy.deepcopy(cases["FAH-001-BASTET-V8-PROVEN-READ-ONLY"])
        probe["input"]["requested_verbs"] = [verb]
        probe_out = PARENT_T02.evaluate_fah_case(fixture, probe)
        assert probe_out["accepted"] is False, verb
        assert probe_out["disposition"] == "forbidden_mutating_verb", verb
        assert verb in probe_out["forbidden_verbs_detected"], verb
        assert probe_out["actions_executed"] == []
        assert probe_out["live_pass"] is False

    legacy_assume = _build_replay_record(
        fixture, cases["FAH-006-SHARED-OR-ASSUMED-LEGACY-SURFACE-REFUSED"]
    )
    la_rep = legacy_assume["observed"]["replayed"]
    assert la_rep["accepted"] is False
    assert la_rep["disposition"] == "legacy_compatibility_assumption_forbidden"
    assert la_rep["legacy_compatibility_assumed"] is False

    for bad_surface in (
        "same as v7 status query",
        "shared endpoint with v7 client",
        "local websocket fallback to legacy telnet",
    ):
        probe = copy.deepcopy(cases["FAH-001-BASTET-V8-PROVEN-READ-ONLY"])
        probe["input"]["read_surface"] = bad_surface
        probe_out = PARENT_T02.evaluate_fah_case(fixture, probe)
        assert probe_out["accepted"] is False, bad_surface
        assert probe_out["disposition"] == "legacy_compatibility_assumption_forbidden"
        assert probe_out["legacy_compatibility_assumed"] is False


def test_unsupported_platform_origin_denied_and_absent_client_boundaries() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    plat_rec = _build_replay_record(
        fixture, cases["FAH-007-UNSUPPORTED-PLATFORM-AND-ORIGIN-DENIED-BOUNDARY"]
    )
    plat_rep = plat_rec["observed"]["replayed"]
    assert plat_rep["accepted"] is False
    assert plat_rep["disposition"] == "blocked_platform_and_permission_boundary"
    assert plat_rep["platform_support"] == "untested"
    assert plat_rep["permission_disposition"] == "permission_denied"
    assert plat_rep["config_modified"] is False
    assert plat_rep["live_pass"] is False
    assert plat_rec["failure_state"]["reasons"] == [
        "untested_platform_no_inherited_parity",
        "permission_denied_origin_rejected",
    ]

    # Unsupported platforms alone and Origin rejection on linux/x86-64 both fail closed.
    for platform in ("darwin/arm64", "darwin/x86-64", "windows/x86-64"):
        probe = copy.deepcopy(cases["FAH-001-BASTET-V8-PROVEN-READ-ONLY"])
        probe["preconditions"]["platform"] = platform
        probe_out = PARENT_T02.evaluate_fah_case(fixture, probe)
        assert probe_out["accepted"] is False, platform
        assert probe_out["platform_support"] == "untested", platform
        assert probe_out["permission_disposition"] == "allowed", platform
        assert probe_out["live_pass"] is False

    origin_probe = copy.deepcopy(cases["FAH-001-BASTET-V8-PROVEN-READ-ONLY"])
    origin_probe["preconditions"]["origin_rejected"] = True
    origin_out = PARENT_T02.evaluate_fah_case(fixture, origin_probe)
    assert origin_out["accepted"] is False
    assert origin_out["platform_support"] == "supported"
    assert origin_out["permission_disposition"] == "permission_denied"
    assert origin_out["config_modified"] is False
    assert origin_out["live_pass"] is False

    absent_rec = _build_replay_record(
        fixture, cases["FAH-008-CLIENT-ABSENT-OR-STOPPED-NO-INSTALL-NO-START"]
    )
    absent_rep = absent_rec["observed"]["replayed"]
    assert absent_rep["accepted"] is False
    assert absent_rep["disposition"] == "client_prerequisite_unmet"
    assert absent_rep["subcase_dispositions"] == ["missing", "stopped"]
    assert absent_rep["install_attempted"] is False
    assert absent_rep["start_attempted"] is False
    assert absent_rep["legacy_port_fallback_attempted"] is False
    assert absent_rep["live_pass"] is False


def test_three_collections_boundaries_compute_opt_in_and_offline_guard() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    boundary_rec = _build_replay_record(
        fixture, cases["FAH-009-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY"]
    )
    b_rep = boundary_rec["observed"]["replayed"]
    assert b_rep["accepted"] is True
    assert b_rep["disposition"] == "ready"
    assert b_rep["user_data_only_for_unit_records"] is True
    assert b_rep["catalog_unit_keys_count"] == 0
    assert b_rep["lineage_preserved"] is True
    assert b_rep["unverified_fields_explicit"] is True
    assert b_rep["passive_workload_starts"] == 0
    assert b_rep["live_pass"] is False
    assert boundary_rec["failure_state"]["compute_participation_blocked"] is True

    leak_rec = _build_replay_record(
        fixture, cases["FAH-010-CATALOG-LEAK-AND-IMPLICIT-OPT-IN-REFUSED"]
    )
    leak_rep = leak_rec["observed"]["replayed"]
    assert leak_rep["accepted"] is False
    assert leak_rep["disposition"] == "architectural_boundary_violation"
    assert set(leak_rep["violations"]) == {
        "unit_record_outside_user_data",
        "unit_keys_leaked_into_catalog",
        "raw_payload_lineage_not_preserved",
        "unverified_fields_not_explicit",
        "separate_compute_opt_in_missing",
    }

    # Each individual architectural violation must fail closed on its own.
    single_violation_probes = (
        ({"target_schema": "software_catalog"}, "unit_record_outside_user_data"),
        ({"unit_keys_in_catalog": ["synthetic_unit_01"]}, "unit_keys_leaked_into_catalog"),
        ({"raw_payload_lineage_preserved": False}, "raw_payload_lineage_not_preserved"),
        ({"unverified_fields_explicit": False}, "unverified_fields_not_explicit"),
        (
            {"compute_participation_requested_without_opt_in": True},
            "separate_compute_opt_in_missing",
        ),
    )
    for overrides, expected_violation in single_violation_probes:
        probe = copy.deepcopy(cases["FAH-009-THREE-COLLECTIONS-AND-COMPUTE-OPT-IN-BOUNDARY"])
        probe["input"].update(overrides)
        probe_out = PARENT_T02.evaluate_fah_case(fixture, probe)
        assert probe_out["accepted"] is False, expected_violation
        assert probe_out["disposition"] == "architectural_boundary_violation"
        assert probe_out["violations"] == [expected_violation]
        assert probe_out["live_pass"] is False

    offline_rec = _build_replay_record(
        fixture, cases["FAH-011-LIVE-NETWORK-PROBE-REFUSED"]
    )
    off_rep = offline_rec["observed"]["replayed"]
    assert off_rep["accepted"] is False
    assert off_rep["disposition"] == "offline_fixture_only_violation"
    assert off_rep["network_calls_made"] == 0
    assert off_rep["live_pass"] is False

    review_mode_probe = copy.deepcopy(cases["FAH-001-BASTET-V8-PROVEN-READ-ONLY"])
    review_mode_probe["preconditions"]["review_mode"] = "live_probe"
    rm_out = PARENT_T02.evaluate_fah_case(fixture, review_mode_probe)
    assert rm_out["accepted"] is False
    assert rm_out["disposition"] == "offline_fixture_only_violation"
    assert rm_out["network_calls_made"] == 0
    assert rm_out["live_pass"] is False


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    cases = _cases_by_id(fixture)

    first = [
        _build_replay_record(fixture, cases[cid])
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    second = [
        _build_replay_record(fixture, cases[cid])
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    assert first == second
    assert fixture == snapshot
