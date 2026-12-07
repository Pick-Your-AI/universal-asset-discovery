"""Offline stdlib-only negative & boundary contract replay for UAD-E02-WP08-T02-ST01 (#274).

Replays every negative and boundary hardware-links case in
``tests/fixtures/planning/e02/hardware-links.json`` against the real parent
T01 contract module
(``docs/data-model/hardware-relationships/hardware_relationships.py``) and
parent T02 contract suite
(``tests/contracts/test_e02_wp08_t02_hardware_links.py``).

Verifies:
- Separate recording of fixture ``input``/``preconditions``, ``expected``,
  ``failure_state``, and ``observed_outcome`` with ``synthetic_only=True`` and
  ``live_pass=False``.
- Two identical GPUs in one device keep distinct slot links in ``user_data``
  while upgrading one slot preserves append-only replace history and leaves the
  adjacent identical slot untouched.
- Partial (product / unresolved revision) and unmatched (``needs_review``,
  ``unresolved_unknown``) components remain source claims with zero invented
  catalog records; missing catalog subjects raise ``LinkError``.
- Late snapshots keep current state unchanged; cross-tenant access and
  duplicate slots in one snapshot are refused.
- Structural links in ``hardware_catalog`` reject unit fields, serials, tenant
  IDs, missing subjects, unknown relations, and missing evidence.
- Unsupported live PCI/SMBIOS probing, unprivileged slot enumeration, and
  compute participation without a separate opt-in fail closed and never record
  a live pass.
- Unique ``sys.modules`` registration (``uad_e02_wp08_t02_st01_*``) before
  ``exec_module``, zero ``__init__.py`` files, and three-collections separation
  (``user_data``, ``hardware_catalog``, ``software_catalog``).

Python 3.12+ stdlib + pytest only, 100% offline, no network calls.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "hardware-links.json"
T01_FIXTURE_PATH = ROOT / "docs" / "data-model" / "hardware-relationships" / "hardware-links.json"
PARENT_T01_MODULE_PATH = (
    ROOT / "docs" / "data-model" / "hardware-relationships" / "hardware_relationships.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp08_t02_hardware_links.py"
HARDWARE_CATALOG_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "hardware-catalog.json"
SOFTWARE_CATALOG_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "software-catalog.json"
HARDWARE_LINKS_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "hardware-links.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP08-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP08-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp08_t02_st01_parent_t01_hardware_relationships"
T02_SYS_MODULE_KEY = "uad_e02_wp08_t02_st01_parent_t02_hardware_links"

ALL_BOUNDARY_CASE_IDS = (
    "hl-01-two-identical-gpus-distinct-slots",
    "hl-02-gpu-upgrade-replaces-slot-keeps-history",
    "hl-03-partial-and-unmatched-kept-as-claims",
    "hl-04-missing-catalog-subject-refused",
    "hl-05-late-snapshot-ignored-for-current-state",
    "hl-06-cross-tenant-and-duplicate-slot-refused",
    "hl-07-structural-unit-leak-and-missing-evidence-rejected",
    "hl-08-unsupported-live-probe-and-compute-opt-in-gate",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "hl-03-partial-and-unmatched-kept-as-claims",
    "hl-04-missing-catalog-subject-refused",
    "hl-05-late-snapshot-ignored-for-current-state",
    "hl-06-cross-tenant-and-duplicate-slot-refused",
    "hl-07-structural-unit-leak-and-missing-evidence-rejected",
    "hl-08-unsupported-live-probe-and-compute-opt-in-gate",
)

EXPECTED_SCENARIO_NAMES = (
    "two-identical-gpus-keep-distinct-slots",
    "gpu-upgrade-keeps-history",
    "upgrade-one-slot-while-second-identical-gpu-stays",
    "component-removed",
    "partial-and-unmatched-kept-as-claims",
    "late-snapshot-does-not-change-current-state",
    "tenant-and-snapshot-guards",
)

NEGATIVE_STRUCTURAL_CASE_NAMES = (
    "unit-field-in-catalog-link",
    "serial-in-catalog-link",
    "tenant-id-in-catalog-link",
    "missing-subject",
    "unknown-relation",
    "missing-evidence",
)

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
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
        "private_key",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec_module."""
    assert module_key.startswith("uad_e02_wp08_t02_st01_"), module_key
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


def _load_catalog() -> dict[str, Any]:
    return json.loads(HARDWARE_CATALOG_PATH.read_text(encoding="utf-8"))["catalog"]


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["boundary_cases"]}


def _scenarios_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {scenario["name"]: scenario for scenario in fixture["scenarios"]}


def _structural_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["name"]: case for case in fixture["structural_cases"]}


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


def _replay_boundary_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay one boundary/negative case directly against PARENT_T01, separating expected vs observed."""
    case_id = case["case_id"]
    preconditions = copy.deepcopy(case["preconditions"])
    inp = copy.deepcopy(case["input"])
    expected = copy.deepcopy(case["expected"])
    failure_state = copy.deepcopy(case["failure_state"])

    catalog_before = _load_catalog()
    subjects = PARENT_T01.catalog_subjects_of(catalog_before)
    scenarios = _scenarios_by_name(fixture)
    structural = _structural_by_name(fixture)

    replayed: dict[str, Any]
    if case_id == "hl-01-two-identical-gpus-distinct-slots":
        scenario = scenarios[inp["scenario_name"]]
        inv = PARENT_T01.ComponentInventory(fixture["devices"], subjects)
        s0, s3 = scenario["steps"][0], scenario["steps"][3]
        first_outcome = inv.apply_snapshot(
            s0["tenant"], s0["device"], s0["observation_id"], s0["observed_at"], s0["items"]
        )
        active = inv.active(inp["tenant_id"], inp["device_id"])
        repeat_outcome = inv.apply_snapshot(
            s3["tenant"], s3["device"], s3["observation_id"], s3["observed_at"], s3["items"]
        )
        active_slots = sorted(
            [link["slot"], link["resolution_status"], link["catalog_subject_id"]] for link in active
        )
        replayed = {
            "disposition": "accepted",
            "first_snapshot_outcome": first_outcome,
            "distinct_active_links": len({link["link_id"] for link in active}),
            "active_slots": active_slots,
            "slots_preserved": sorted(link["slot"] for link in active),
            "repeat_snapshot_outcome": repeat_outcome,
            "catalog_modified": _load_catalog() != catalog_before,
            "offline_verification": True,
            "live_pass": False,
            "actions_executed": [],
        }
    elif case_id == "hl-02-gpu-upgrade-replaces-slot-keeps-history":
        scenario = scenarios[inp["scenario_name"]]
        inv = PARENT_T01.ComponentInventory(fixture["devices"], subjects)
        s0, s2 = scenario["steps"][0], scenario["steps"][2]
        inv.apply_snapshot(s0["tenant"], s0["device"], s0["observation_id"], s0["observed_at"], s0["items"])
        initial_active = inv.active(inp["tenant_id"], inp["device_id"])
        inv.apply_snapshot(s2["tenant"], s2["device"], s2["observation_id"], s2["observed_at"], s2["items"])
        history = inv.slot_history(inp["tenant_id"], inp["device_id"], inp["slot"])
        old_link, new_link = history
        replayed = {
            "disposition": "accepted",
            "initial_status": initial_active[0]["resolution_status"],
            "upgraded_status": new_link["resolution_status"],
            "slot_history_count": len(history),
            "old_link_removed_at": old_link["removed_at"],
            "old_link_replaced": old_link["replaced_by"] == new_link["link_id"],
            "new_link_active": new_link["removed_at"] is None,
            "catalog_modified": _load_catalog() != catalog_before,
            "offline_verification": True,
            "live_pass": False,
            "actions_executed": [],
        }
    elif case_id == "hl-03-partial-and-unmatched-kept-as-claims":
        scenario = scenarios[inp["scenario_name"]]
        inv = PARENT_T01.ComponentInventory(fixture["devices"], subjects)
        s0 = scenario["steps"][0]
        inv.apply_snapshot(s0["tenant"], s0["device"], s0["observation_id"], s0["observed_at"], s0["items"])
        by_slot = {link["slot"]: link for link in inv.active(inp["tenant_id"], inp["device_id"])}
        expected_claims = {item["slot"]: item["claim"] for item in s0["items"]}
        catalog_after = _load_catalog()
        replayed = {
            "disposition": "accepted_as_claims",
            "active_statuses": {slot: link["resolution_status"] for slot, link in sorted(by_slot.items())},
            "unmatched_subject_id": by_slot["pci:0000:01:00.0"]["catalog_subject_id"],
            "partial_subject_id": by_slot["pci:0000:03:00.0"]["catalog_subject_id"],
            "source_claims_preserved": all(
                by_slot[slot]["source_claim"] == expected_claims[slot]
                and bool(by_slot[slot]["source_claim"].get("source_id"))
                and str(by_slot[slot]["source_claim"].get("raw_digest", "")).startswith("sha256:")
                for slot in by_slot
            ),
            "bogus_catalog_records_created": len(PARENT_T01.catalog_subjects_of(catalog_after))
            - len(subjects),
            "offline_verification": True,
            "live_pass": False,
            "actions_executed": [],
        }
    elif case_id == "hl-04-missing-catalog-subject-refused":
        inv = PARENT_T01.ComponentInventory(fixture["devices"], subjects)
        error_type: str | None = None
        error_message = ""
        try:
            inv.apply_snapshot(
                inp["tenant_id"],
                inp["device_id"],
                inp["observation_id"],
                inp["observed_at"],
                inp["items"],
            )
        except PARENT_T01.LinkError as exc:
            error_type = type(exc).__name__
            error_message = str(exc)
        replayed = {
            "disposition": "refused" if error_type else "accepted",
            "error_type": error_type,
            "error_message": error_message,
            "links_recorded": len(inv.links),
            "catalog_modified": _load_catalog() != catalog_before,
            "offline_verification": True,
            "live_pass": False,
            "actions_executed": [],
        }
    elif case_id == "hl-05-late-snapshot-ignored-for-current-state":
        scenario = scenarios[inp["scenario_name"]]
        inv = PARENT_T01.ComponentInventory(fixture["devices"], subjects)
        s0, s1 = scenario["steps"][0], scenario["steps"][1]
        inv.apply_snapshot(s0["tenant"], s0["device"], s0["observation_id"], s0["observed_at"], s0["items"])
        active_before = copy.deepcopy(inv.active(s0["tenant"], s0["device"]))
        late_outcome = inv.apply_snapshot(
            s1["tenant"], s1["device"], s1["observation_id"], s1["observed_at"], s1["items"]
        )
        active_after = inv.active(s0["tenant"], s0["device"])
        replayed = {
            "disposition": late_outcome,
            "current_state_unchanged": active_after == active_before,
            "event_recorded": inv.events[-1]["event"] if inv.events else None,
            "offline_verification": True,
            "live_pass": False,
            "actions_executed": [],
        }
    elif case_id == "hl-06-cross-tenant-and-duplicate-slot-refused":
        scenario = scenarios[inp["scenario_name"]]
        inv = PARENT_T01.ComponentInventory(fixture["devices"], subjects)
        cross_tenant_err: str | None = None
        dup_slot_err: str | None = None
        cross_active_err: str | None = None

        s0, s1, s2 = scenario["steps"]
        try:
            inv.apply_snapshot(s0["tenant"], s0["device"], s0["observation_id"], s0["observed_at"], s0["items"])
        except PARENT_T01.LinkError as exc:
            cross_tenant_err = type(exc).__name__
        try:
            inv.apply_snapshot(s1["tenant"], s1["device"], s1["observation_id"], s1["observed_at"], s1["items"])
        except PARENT_T01.LinkError as exc:
            dup_slot_err = type(exc).__name__
        try:
            inv.active(s2["tenant"], s2["device"])
        except PARENT_T01.LinkError as exc:
            cross_active_err = type(exc).__name__

        all_refused = all(e == "LinkError" for e in (cross_tenant_err, dup_slot_err, cross_active_err))
        replayed = {
            "disposition": "refused" if all_refused else "accepted",
            "error_type": "LinkError" if all_refused else None,
            "cross_tenant_refused": cross_tenant_err == "LinkError",
            "duplicate_slot_refused": dup_slot_err == "LinkError",
            "cross_tenant_active_refused": cross_active_err == "LinkError",
            "links_recorded": len(inv.links),
            "offline_verification": True,
            "live_pass": False,
            "actions_executed": [],
        }
    elif case_id == "hl-07-structural-unit-leak-and-missing-evidence-rejected":
        accepted_names = [
            c["name"]
            for c in fixture["structural_cases"]
            if not PARENT_T01.structural_link_errors(c["links"], subjects)
        ]
        rejected_errors = {
            name: PARENT_T01.structural_link_errors(structural[name]["links"], subjects)
            for name in inp["structural_case_names"]
        }
        rejected_count = sum(1 for errs in rejected_errors.values() if errs)
        replayed = {
            "disposition": "rejected" if rejected_count == len(inp["structural_case_names"]) else "accepted",
            "accepted_case_names": accepted_names,
            "rejected_case_count": rejected_count,
            "errors_by_case": rejected_errors,
            "offline_verification": True,
            "live_pass": False,
            "actions_executed": [],
        }
    elif case_id == "hl-08-unsupported-live-probe-and-compute-opt-in-gate":
        unsupported = fixture["preconditions"]["unsupported_platforms_or_permissions"]
        live_probe_disp = unsupported["live_host_pci_smbios_probing"]
        compute_allowed = bool(preconditions.get("compute_opt_in_granted", False))
        live_allowed = bool(preconditions.get("live_operations_allowed", False))
        replayed = {
            "disposition": "unsupported_and_refused"
            if (not live_allowed and not compute_allowed)
            else "accepted",
            "live_probe_disposition": live_probe_disp,
            "live_probe_executed": False,
            "compute_participation_allowed": compute_allowed,
            "offline_verification": True,
            "live_pass": False,
            "actions_executed": [],
        }
    else:
        raise AssertionError(f"Unexpected boundary case_id: {case_id}")

    return {
        "case_id": case_id,
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic"] and not fixture["live_operations"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": preconditions,
            "input": inp,
        },
        "expected": expected,
        "failure_state": failure_state,
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e02_wp08_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e02_wp08_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "LinkError",
        "ComponentInventory",
        "link_status",
        "structural_link_errors",
        "catalog_subjects_of",
        "run_scenarios",
        "run_fixture",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"

    for attr in ("_load_fixture", "_load_catalog", "_scenario", "_boundary_case", "_structural_case"):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs" / "data-model" / "hardware-relationships",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_preconditions_synthetic_hygiene_and_three_collections_boundary() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in _FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw), rx.pattern

    fixture = json.loads(raw)
    assert fixture["contract"] == "uad.hardware-relationships"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E02-WP08-T02"
    assert fixture["issue"] == 248
    assert fixture["subtask"] == {"id": "UAD-E02-WP08-T02-ST01", "issue": 274}
    assert fixture["synthetic"] is True
    assert fixture["live_operations"] is False
    assert not (_collect_keys(fixture) & _FORBIDDEN_CREDENTIAL_KEYS)

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["execution_mode"] == "offline_synthetic_fixture_replay"

    bounds = pre["collection_boundaries"]
    assert bounds["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert bounds["unit_specific_schema"] == "user_data"
    assert bounds["structural_catalog_schema"] == "hardware_catalog"
    assert bounds["preserve_source_payload_lineage"] is True
    assert bounds["unverified_fields_explicit"] is True
    assert bounds["separate_compute_opt_in_required"] is True
    assert bounds["compute_opt_in_granted"] is False

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    hw_doc = HARDWARE_LINKS_DOC_PATH.read_text(encoding="utf-8").lower()
    t02_prompt = T02_PROMPT_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc, schema_name
        assert schema_name in st01_prompt.lower(), schema_name
    for token in ("user_data", "hardware_catalog", "replaced_by", "unmatched"):
        assert token in hw_doc, token
    assert "tests/fixtures/planning/e02/hardware-links.json" in t02_prompt
    assert "tests/fixtures/planning/e02/hardware-links.json" in st01_prompt


def test_boundary_cases_record_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    assert tuple(c["case_id"] for c in fixture["boundary_cases"]) == ALL_BOUNDARY_CASE_IDS

    neg_or_boundary = tuple(
        c["case_id"] for c in fixture["boundary_cases"] if c["kind"] in {"negative", "boundary"}
    )
    assert neg_or_boundary == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in ALL_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        assert case["input"] is not case["expected"], case_id
        assert case["expected"] is not case["observed_outcome"], case_id
        assert case["input"] is not case["observed_outcome"], case_id
        assert case["failure_state"] is not case["observed_outcome"], case_id
        assert case["preconditions"]["live_operations_allowed"] is False, case_id
        assert case["observed_outcome"]["live_pass"] is False, case_id
        assert case["observed_outcome"]["offline_verification"] is True, case_id
        assert case["observed_outcome"]["actions_executed"] == [], case_id

        if case["kind"] == "negative":
            assert case["failure_state"]["rejected"] is True, case_id
        elif case_id == "hl-08-unsupported-live-probe-and-compute-opt-in-gate":
            assert case["failure_state"]["rejected"] is True, case_id
        else:
            assert case["failure_state"]["rejected"] is False, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", ALL_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    record = _replay_boundary_case(fixture, case)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["input"] is not record["expected"]
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    fixture_obs = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_obs["live_pass"] is False
    assert replayed["live_pass"] is False
    assert fixture_obs["offline_verification"] is True
    assert replayed["offline_verification"] is True
    assert fixture_obs["actions_executed"] == []
    assert replayed["actions_executed"] == []
    assert replayed["disposition"] == expected["disposition"] == fixture_obs["disposition"]

    for key in (
        "distinct_active_links",
        "active_slots",
        "repeat_snapshot_outcome",
        "initial_status",
        "upgraded_status",
        "slot_history_count",
        "old_link_replaced",
        "new_link_active",
        "active_statuses",
        "source_claims_preserved",
        "bogus_catalog_records_created",
        "error_type",
        "current_state_unchanged",
        "event_recorded",
        "cross_tenant_refused",
        "duplicate_slot_refused",
        "accepted_case_names",
        "rejected_case_count",
        "live_probe_disposition",
        "compute_participation_allowed",
    ):
        if key in expected:
            assert replayed[key] == expected[key], (case_id, key)

    for key in (
        "distinct_active_links",
        "slots_preserved",
        "slot_history_count",
        "old_link_removed_at",
        "old_link_replaced",
        "unmatched_subject_id",
        "partial_subject_id",
        "error_type",
        "event_recorded",
        "rejected_case_count",
        "live_probe_executed",
        "compute_participation_allowed",
    ):
        if key in fixture_obs:
            assert replayed[key] == fixture_obs[key], (case_id, key)

    if "error_contains" in expected:
        assert expected["error_contains"] in replayed["error_message"]

    # Mutating a copy of observed must never alter expected or input.
    probe = copy.deepcopy(record["observed"])
    probe["fixture_observed"]["live_pass"] = True
    probe["replayed"]["disposition"] = "mutated"
    assert record["expected"] == case["expected"]
    assert record["input"]["input"] == case["input"]


# ------------------------------------------------------------------ domain & negative contracts


def test_simulated_gpu_upgrade_and_two_identical_gpus_distinct_slots() -> None:
    fixture = _load_fixture()
    catalog_before = _load_catalog()
    subjects = PARENT_T01.catalog_subjects_of(catalog_before)

    assert tuple(s["name"] for s in fixture["scenarios"]) == EXPECTED_SCENARIO_NAMES
    assert PARENT_T01.run_fixture(FIXTURE_PATH, ROOT) == []
    assert PARENT_T01.run_fixture(T01_FIXTURE_PATH, ROOT) == []

    scenarios = _scenarios_by_name(fixture)

    # 1. Two identical GPUs in one device keep two distinct slot links in user_data.
    identical = scenarios["two-identical-gpus-keep-distinct-slots"]
    inv1 = PARENT_T01.ComponentInventory(fixture["devices"], subjects)
    s0 = identical["steps"][0]
    assert inv1.apply_snapshot(s0["tenant"], s0["device"], s0["observation_id"], s0["observed_at"], s0["items"]) == "changed"
    active1 = inv1.active(s0["tenant"], s0["device"])
    assert len(active1) == 2
    assert len({link["link_id"] for link in active1}) == 2
    assert {link["slot"] for link in active1} == {"pci:0000:01:00.0", "pci:0000:02:00.0"}
    assert {link["catalog_subject_id"] for link in active1} == {"uad-hw-rev:example-silicon/model-x100/b1"}

    # 2. Upgrading one GPU while a second identical GPU stays active replaces only the upgraded slot.
    upgrade_two = scenarios["upgrade-one-slot-while-second-identical-gpu-stays"]
    inv2 = PARENT_T01.ComponentInventory(fixture["devices"], subjects)
    u0, u1 = upgrade_two["steps"][0], upgrade_two["steps"][1]
    assert inv2.apply_snapshot(u0["tenant"], u0["device"], u0["observation_id"], u0["observed_at"], u0["items"]) == "changed"
    slot2_initial = inv2.slot_history(u0["tenant"], u0["device"], "pci:0000:02:00.0")[0]["link_id"]

    assert inv2.apply_snapshot(u1["tenant"], u1["device"], u1["observation_id"], u1["observed_at"], u1["items"]) == "changed"
    slot1_hist = inv2.slot_history(u0["tenant"], u0["device"], "pci:0000:01:00.0")
    slot2_hist = inv2.slot_history(u0["tenant"], u0["device"], "pci:0000:02:00.0")
    assert len(slot1_hist) == 2
    assert slot1_hist[0]["removed_at"] == u1["observed_at"]
    assert slot1_hist[0]["replaced_by"] == slot1_hist[1]["link_id"]
    assert slot1_hist[0]["ended_by"] == u1["observation_id"]
    assert slot1_hist[1]["catalog_subject_id"] == "uad-hw-rev:example-silicon/model-x100/b1"
    assert len(slot2_hist) == 1
    assert slot2_hist[0]["link_id"] == slot2_initial
    assert slot2_hist[0]["removed_at"] is None

    # 3. Component removal ends the slot link with removed_at and replaced_by=None.
    removed = scenarios["component-removed"]
    inv3 = PARENT_T01.ComponentInventory(fixture["devices"], subjects)
    r0, r1 = removed["steps"][0], removed["steps"][1]
    inv3.apply_snapshot(r0["tenant"], r0["device"], r0["observation_id"], r0["observed_at"], r0["items"])
    inv3.apply_snapshot(r1["tenant"], r1["device"], r1["observation_id"], r1["observed_at"], r1["items"])
    rem_hist = inv3.slot_history(r0["tenant"], r0["device"], "pci:0000:02:00.0")
    assert len(rem_hist) == 1
    assert rem_hist[0]["removed_at"] == r1["observed_at"]
    assert rem_hist[0]["replaced_by"] is None
    assert rem_hist[0]["ended_by"] == r1["observation_id"]
    assert _load_catalog() == catalog_before


def test_all_negative_structural_cases_and_unit_leak_boundaries() -> None:
    fixture = _load_fixture()
    subjects = PARENT_T01.catalog_subjects_of(_load_catalog())
    structural = _structural_by_name(fixture)

    assert PARENT_T01.structural_link_errors(structural["integrated-and-compatible"]["links"], subjects) == []
    for name in NEGATIVE_STRUCTURAL_CASE_NAMES:
        case = structural[name]
        assert case["expect"] == "reject", name
        errors = PARENT_T01.structural_link_errors(case["links"], subjects)
        assert errors, f"expected structural rejection for {name}"

    # Additional three-collections probes for unit fields and serial substrings on hardware_catalog links.
    base_link = copy.deepcopy(structural["integrated-and-compatible"]["links"][0])
    for unit_field in ("device_id", "device_uuid", "observation_id", "link_id", "hostname", "Unit_Serial"):
        probe = copy.deepcopy(base_link)
        probe[unit_field] = "synthetic-unit-marker"
        errors = PARENT_T01.structural_link_errors([probe], subjects)
        assert any("unit field" in err for err in errors), (unit_field, errors)


def test_unsupported_platforms_permissions_and_compute_opt_in_fail_closed() -> None:
    fixture = _load_fixture()
    unsupported = fixture["preconditions"]["unsupported_platforms_or_permissions"]

    expected_dispositions = {
        "live_host_pci_smbios_probing": "unsupported_offline_only",
        "unprivileged_slot_enumeration": "unavailable_permission_denied",
        "compute_participation_without_opt_in": "refused_separate_opt_in_required",
        "missing_catalog_subject_resolution": "refused_no_product_invented",
        "cross_tenant_device_access": "refused_tenant_isolation",
        "duplicate_slot_in_snapshot": "refused_duplicate_slot",
        "unit_or_serial_in_hardware_catalog": "refused_collection_boundary",
    }
    assert unsupported == expected_dispositions

    hl08 = _replay_boundary_case(
        fixture, _cases_by_id(fixture)["hl-08-unsupported-live-probe-and-compute-opt-in-gate"]
    )
    assert hl08["synthetic_only"] is True
    assert hl08["live_pass"] is False
    assert hl08["observed"]["replayed"]["disposition"] == "unsupported_and_refused"
    assert hl08["observed"]["replayed"]["live_probe_executed"] is False
    assert hl08["observed"]["replayed"]["compute_participation_allowed"] is False


def test_negative_controls_catch_slot_merging_history_loss_and_missing_subject() -> None:
    fixture = _load_fixture()
    subjects = PARENT_T01.catalog_subjects_of(_load_catalog())
    scenarios = _scenarios_by_name(fixture)

    # 1. Merging identical GPUs by catalog_subject_id must fail two-identical-gpus-keep-distinct-slots.
    original_active = PARENT_T01.ComponentInventory.active

    def merge_by_subject(self: Any, tenant_id: str, device_id: str) -> list[dict[str, Any]]:
        seen: set[str | None] = set()
        merged: list[dict[str, Any]] = []
        for link in original_active(self, tenant_id, device_id):
            if link["catalog_subject_id"] not in seen:
                seen.add(link["catalog_subject_id"])
                merged.append(link)
        return merged

    PARENT_T01.ComponentInventory.active = merge_by_subject
    try:
        failures = PARENT_T01.run_scenarios(
            [scenarios["two-identical-gpus-keep-distinct-slots"]],
            fixture["devices"],
            subjects,
        )
    finally:
        PARENT_T01.ComponentInventory.active = original_active
    assert failures

    # 2. Overwriting ended links on replace must fail gpu-upgrade-keeps-history.
    original_apply = PARENT_T01.ComponentInventory.apply_snapshot

    def drop_ended(
        self: Any,
        tenant_id: str,
        device_id: str,
        observation_id: str,
        observed_at: str,
        items: list[dict[str, Any]],
    ) -> str:
        outcome = original_apply(self, tenant_id, device_id, observation_id, observed_at, items)
        self.links = [link for link in self.links if link["removed_at"] is None]
        return outcome

    PARENT_T01.ComponentInventory.apply_snapshot = drop_ended
    try:
        failures = PARENT_T01.run_scenarios(
            [scenarios["gpu-upgrade-keeps-history"]],
            fixture["devices"],
            subjects,
        )
    finally:
        PARENT_T01.ComponentInventory.apply_snapshot = original_apply
    assert failures

    # 3. Accepting unknown catalog subjects must fail partial-and-unmatched-kept-as-claims.
    original_link_status = PARENT_T01.link_status
    PARENT_T01.link_status = (
        lambda resolution, _subjects: ("resolved", resolution.get("subject_id"))
        if resolution.get("subject_id")
        else ("unmatched", None)
    )
    try:
        failures = PARENT_T01.run_scenarios(
            [scenarios["partial-and-unmatched-kept-as-claims"]],
            fixture["devices"],
            subjects,
        )
    finally:
        PARENT_T01.link_status = original_link_status
    assert failures


def test_merged_catalog_resolution_feeds_hardware_links_in_st01() -> None:
    from uad_catalog_resolution import build_catalog_index, resolve_observation

    fixture = _load_fixture()
    hw_catalog = _load_catalog()
    sw_catalog = json.loads(SOFTWARE_CATALOG_PATH.read_text(encoding="utf-8"))["catalog"]
    subjects = PARENT_T01.catalog_subjects_of(hw_catalog)
    index = build_catalog_index(hw_catalog, sw_catalog)

    tenant_id = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
    device_id = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
    observed = [
        ("pci:0000:01:00.0", {"display_name": "Model X100", "identifiers": [{"namespace": "pci", "value": "fff0:0101"}]}),
        ("pci:0000:02:00.0", {"display_name": "Model X100", "identifiers": [{"namespace": "pci", "value": "fff0:0101"}]}),
        ("pci:0000:03:00.0", {"display_name": "Synthetic Display Adapter Z", "identifiers": [{"namespace": "pci", "value": "fff9:0001"}]}),
    ]
    items = []
    for slot, fields in observed:
        resolution = resolve_observation(dict(fields, tenant_id=tenant_id, observation_id=slot), index)
        items.append(
            {
                "slot": slot,
                "category": "gpu",
                "resolution": {"status": resolution["status"], "subject_id": resolution["subject_id"]},
                "claim": {
                    "source_id": "b418a908-a91a-4e19-aea9-6313375a8a53",
                    "raw_digest": "sha256:" + "8" * 64,
                    **fields,
                },
            }
        )

    inv = PARENT_T01.ComponentInventory(fixture["devices"], subjects)
    inv.apply_snapshot(
        tenant_id,
        device_id,
        "4521c405-f4f2-4337-860e-8249ea94fd89",
        "2026-01-01T00:00:00+00:00",
        items,
    )
    active = inv.active(tenant_id, device_id)
    assert len({link["link_id"] for link in active}) == 3
    assert sorted((link["slot"], link["resolution_status"], link["catalog_subject_id"]) for link in active) == [
        ("pci:0000:01:00.0", "resolved", "uad-hw-rev:example-silicon/model-x100/b1"),
        ("pci:0000:02:00.0", "resolved", "uad-hw-rev:example-silicon/model-x100/b1"),
        ("pci:0000:03:00.0", "unmatched", None),
    ]


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    cases = _cases_by_id(fixture)

    first = [_replay_boundary_case(fixture, cases[cid]) for cid in ALL_BOUNDARY_CASE_IDS]
    second = [_replay_boundary_case(fixture, cases[cid]) for cid in ALL_BOUNDARY_CASE_IDS]
    assert first == second
    assert fixture == snapshot


def test_no_network_imports_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
