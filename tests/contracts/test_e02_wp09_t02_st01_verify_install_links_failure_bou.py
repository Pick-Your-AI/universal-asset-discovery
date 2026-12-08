"""Failure and boundary contract replay tests for UAD-E02-WP09-T02-ST01 (#275).

Replays every negative and boundary install-links case in
`tests/fixtures/planning/e02/install-links.json` against the real parent T01
contract module
(`docs/data-model/software-installation-relationships/install_relationships.py`)
and parent T02 contract suite
(`tests/contracts/test_e02_wp09_t02_install_links.py`).

Verifies:
- Separate recording of fixture `input_preconditions`, `expected_outcome`,
  `failure_state`, and `observed_outcome` (`live_pass=False`,
  `synthetic_only=True`).
- Two versions on one device keep separate instances and catalog links, and
  uninstalling one preserves the other.
- Stale reports (sighting, empty full inventory, uninstall, inaccessible
  source, and equal-timestamp boundaries) never move state or dates backwards.
- Explicit uninstall transitions to `uninstalled` (`uninstall_event`), rejects
  duplicate uninstall, and links later sightings via `reinstall_of`.
- Inaccessible sources transition to `unverified` (`source_inaccessible`),
  never `uninstalled`, and only end on an accessible full inventory or explicit
  uninstall event.
- Unsupported platform claims, source-local unknown identities, cross-tenant
  access, missing identities, and invented catalog entries fail closed or stay
  unmatched without mutating `software_catalog` or claiming a live pass.
- Unique `sys.modules` keys (`uad_e02_wp09_t02_st01_*`) registered before
  `exec_module`, zero `__init__.py` files, and 100% offline stdlib + pytest.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "install-links.json"
PARENT_T01_MODULE_PATH = (
    ROOT
    / "docs"
    / "data-model"
    / "software-installation-relationships"
    / "install_relationships.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp09_t02_install_links.py"
INSTALL_LINKS_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "install-links.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP09-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP09-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp09_t02_st01_parent_t01_install_relationships"
T02_SYS_MODULE_KEY = "uad_e02_wp09_t02_st01_parent_t02_install_links"

POSITIVE_CASE_IDS = (
    "INST-001-TWO-VERSIONS-ON-ONE-DEVICE",
    "INST-003-EXPLICIT-UNINSTALL-AND-REINSTALL",
    "INST-006-SEPARATE-INSTANCES-PER-SOURCE",
)

NEGATIVE_CASE_IDS = (
    "INST-004-INACCESSIBLE-SOURCE-NOT-UNINSTALL",
    "INST-005-UNKNOWN-IDENTITY-AND-INVENTED-CATALOG-REFUSED",
    "INST-008-TENANT-ISOLATION-GUARD",
    "INST-009-ATOMIC-SNAPSHOT-VALIDATION",
)

BOUNDARY_CASE_IDS = (
    "INST-002-STALE-REPORT-GUARD",
    "INST-007-PARTIAL-INVENTORY-NEVER-UNINSTALLS",
    "INST-010-STALE-UNINSTALL-AND-INACCESSIBLE-IGNORED",
    "INST-011-TWO-VERSIONS-UNINSTALL-ONE-KEEPS-OTHER",
    "INST-012-UNSUPPORTED-PLATFORM-CLAIM-NO-LIVE-PASS",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "INST-002-STALE-REPORT-GUARD",
    "INST-004-INACCESSIBLE-SOURCE-NOT-UNINSTALL",
    "INST-005-UNKNOWN-IDENTITY-AND-INVENTED-CATALOG-REFUSED",
    "INST-007-PARTIAL-INVENTORY-NEVER-UNINSTALLS",
    "INST-008-TENANT-ISOLATION-GUARD",
    "INST-009-ATOMIC-SNAPSHOT-VALIDATION",
    "INST-010-STALE-UNINSTALL-AND-INACCESSIBLE-IGNORED",
    "INST-011-TWO-VERSIONS-UNINSTALL-ONE-KEEPS-OTHER",
    "INST-012-UNSUPPORTED-PLATFORM-CLAIM-NO-LIVE-PASS",
)

ALL_CASE_IDS = (
    "INST-001-TWO-VERSIONS-ON-ONE-DEVICE",
    "INST-002-STALE-REPORT-GUARD",
    "INST-003-EXPLICIT-UNINSTALL-AND-REINSTALL",
    "INST-004-INACCESSIBLE-SOURCE-NOT-UNINSTALL",
    "INST-005-UNKNOWN-IDENTITY-AND-INVENTED-CATALOG-REFUSED",
    "INST-006-SEPARATE-INSTANCES-PER-SOURCE",
    "INST-007-PARTIAL-INVENTORY-NEVER-UNINSTALLS",
    "INST-008-TENANT-ISOLATION-GUARD",
    "INST-009-ATOMIC-SNAPSHOT-VALIDATION",
    "INST-010-STALE-UNINSTALL-AND-INACCESSIBLE-IGNORED",
    "INST-011-TWO-VERSIONS-UNINSTALL-ONE-KEEPS-OTHER",
    "INST-012-UNSUPPORTED-PLATFORM-CLAIM-NO-LIVE-PASS",
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa)\s+"),
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
DEVICE_1 = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
SOURCE_1 = "b418a908-a91a-4e19-aea9-6313375a8a53"
SOURCE_2 = "cd62f310-20d0-4ade-8835-5ad9a3d13a7e"


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e02_wp09_t02_st01_"), module_key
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


def _load_catalog(fixture: dict[str, Any]) -> dict[str, Any]:
    catalog_path = ROOT / fixture["catalog_source"]
    return json.loads(catalog_path.read_text(encoding="utf-8"))["catalog"]


def _scenario_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {scenario["name"]: scenario for scenario in fixture["scenarios"]}


def _observation_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["case_observations"]}


def _walk_strings(node: Any) -> list[str]:
    out: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            out.append(str(k))
            out.extend(_walk_strings(v))
    elif isinstance(node, list):
        for item in node:
            out.extend(_walk_strings(item))
    elif isinstance(node, str):
        out.append(node)
    return out


def _execute_scenario_with_trace(
    scenario: dict[str, Any],
    devices: dict[str, str],
    catalog_ids: set[str],
) -> dict[str, Any]:
    """Replay scenario steps directly on PARENT_T01.InstallLedger and record trace."""
    ledger = PARENT_T01.InstallLedger(devices, catalog_ids)
    step_events: list[dict[str, Any]] = []
    for index, step in enumerate(scenario["steps"]):
        op = step["op"]
        event: dict[str, Any] = {
            "step_index": index,
            "op": op,
            "error": None,
            "result": None,
        }
        try:
            if op == "inventory":
                ledger.report_inventory(
                    step["tenant"],
                    step["device"],
                    step["source"],
                    step["observed_at"],
                    step["observation_id"],
                    step.get("accessible", True),
                    step.get("full", False),
                    step.get("items", []),
                )
                event["instances_snapshot"] = copy.deepcopy(ledger.instances)
                event["late_count"] = len(ledger.late)
            elif op == "uninstall":
                ledger.report_uninstall(
                    step["tenant"],
                    step["device"],
                    step["source"],
                    step["identity"],
                    step["observed_at"],
                    step["observation_id"],
                )
                event["instances_snapshot"] = copy.deepcopy(ledger.instances)
                event["late_count"] = len(ledger.late)
            elif op == "state":
                event["result"] = [
                    [
                        inst["identity_key"],
                        inst["state"],
                        inst["software_catalog_id"],
                        inst["first_seen"],
                        inst["last_seen"],
                        inst["ended_at"],
                    ]
                    for inst in ledger.view(step["tenant"], step["device"])
                ]
            elif op == "end_evidence":
                event["result"] = [
                    [inst["identity_key"], inst["transitions"][-1]["evidence"]["kind"]]
                    for inst in ledger.view(step["tenant"], step["device"])
                ]
            elif op == "late_count":
                event["result"] = len(ledger.late)
            elif op == "reinstall_of":
                event["result"] = [
                    [inst["instance_id"], inst["reinstall_of"]]
                    for inst in ledger.view(step["tenant"], step["device"])
                ]
            else:
                raise AssertionError(f"Unsupported op {op!r} in scenario {scenario['name']}")
        except PARENT_T01.InstallError as exc:
            event["error"] = str(exc)
        step_events.append(event)

    return {
        "ledger": ledger,
        "step_events": step_events,
        "instances": copy.deepcopy(ledger.instances),
        "late": copy.deepcopy(ledger.late),
    }


def _derive_replayed_outcome(
    case_id: str,
    trace: dict[str, Any],
) -> dict[str, Any]:
    """Extract observed metrics directly from the InstallLedger execution trace."""
    instances = trace["instances"]
    events = trace["step_events"]
    late = trace["late"]

    if case_id == "INST-001-TWO-VERSIONS-ON-ONE-DEVICE":
        return {
            "instance_count": len(instances),
            "states": [inst["state"] for inst in instances],
            "catalog_ids": [inst["software_catalog_id"] for inst in instances],
            "match_statuses": [inst["match_status"] for inst in instances],
            "live_pass": False,
        }

    if case_id == "INST-002-STALE-REPORT-GUARD":
        inst = instances[0]
        return {
            "state": inst["state"],
            "first_seen": inst["first_seen"],
            "last_seen": inst["last_seen"],
            "ended_at": inst["ended_at"],
            "late_count": len(late),
            "live_pass": False,
        }

    if case_id == "INST-003-EXPLICIT-UNINSTALL-AND-REINSTALL":
        dup_uninstall_event = events[4]
        return {
            "first_instance_ended_at": instances[0]["ended_at"],
            "end_evidence_kind": instances[0]["transitions"][-1]["evidence"]["kind"],
            "duplicate_uninstall_refused": dup_uninstall_event["error"] is not None,
            "duplicate_uninstall_error": dup_uninstall_event["error"],
            "reinstall_of": instances[1]["reinstall_of"],
            "instance_count": len(instances),
            "live_pass": False,
        }

    if case_id == "INST-004-INACCESSIBLE-SOURCE-NOT-UNINSTALL":
        after_inaccessible = events[1]["instances_snapshot"][0]
        after_resighting = events[3]["instances_snapshot"][0]
        after_full_absent = events[5]["instances_snapshot"][0]
        return {
            "state_after_inaccessible": after_inaccessible["state"],
            "ended_at_after_inaccessible": after_inaccessible["ended_at"],
            "inaccessible_evidence_kind": after_inaccessible["transitions"][-1]["evidence"]["kind"],
            "state_after_resighting": after_resighting["state"],
            "state_after_full_absent": after_full_absent["state"],
            "end_evidence_kind": after_full_absent["transitions"][-1]["evidence"]["kind"],
            "live_pass": False,
        }

    if case_id == "INST-005-UNKNOWN-IDENTITY-AND-INVENTED-CATALOG-REFUSED":
        inst = instances[0]
        missing_id_event = events[2]
        invented_cat_event = events[3]
        return {
            "source_local_identity_key": inst["identity_key"],
            "source_local_catalog_id": inst["software_catalog_id"],
            "source_local_match_status": inst["match_status"],
            "missing_identity_refused": missing_id_event["error"] is not None,
            "missing_identity_error": missing_id_event["error"],
            "invented_catalog_refused": invented_cat_event["error"] is not None,
            "invented_catalog_error": invented_cat_event["error"],
            "live_pass": False,
        }

    if case_id == "INST-006-SEPARATE-INSTANCES-PER-SOURCE":
        return {
            "instance_count": len(instances),
            "first_source_state": instances[0]["state"],
            "second_source_state": instances[1]["state"],
            "live_pass": False,
        }

    if case_id == "INST-007-PARTIAL-INVENTORY-NEVER-UNINSTALLS":
        omitted = instances[1]
        return {
            "omitted_version_state": omitted["state"],
            "omitted_version_ended_at": omitted["ended_at"],
            "omitted_version_last_seen": omitted["last_seen"],
            "live_pass": False,
        }

    if case_id == "INST-008-TENANT-ISOLATION-GUARD":
        write_event = events[0]
        read_event = events[1]
        return {
            "inventory_write_refused": write_event["error"] is not None,
            "inventory_write_error": write_event["error"],
            "state_read_refused": read_event["error"] is not None,
            "state_read_error": read_event["error"],
            "live_pass": False,
        }

    if case_id == "INST-009-ATOMIC-SNAPSHOT-VALIDATION":
        bad_snapshot_event = events[0]
        return {
            "snapshot_refused": bad_snapshot_event["error"] is not None,
            "snapshot_error": bad_snapshot_event["error"],
            "persisted_instance_count": len(instances),
            "live_pass": False,
        }

    if case_id == "INST-010-STALE-UNINSTALL-AND-INACCESSIBLE-IGNORED":
        inst = instances[0]
        return {
            "state": inst["state"],
            "ended_at": inst["ended_at"],
            "late_count": len(late),
            "live_pass": False,
        }

    if case_id == "INST-011-TWO-VERSIONS-UNINSTALL-ONE-KEEPS-OTHER":
        by_key = {inst["identity_key"]: inst for inst in instances}
        return {
            "kept_purl_state": by_key["pkg:pypi/example-editor@2.1.0"]["state"],
            "removed_purl_state": by_key["pkg:pypi/example-editor@2.0.0"]["state"],
            "live_pass": False,
        }

    if case_id == "INST-012-UNSUPPORTED-PLATFORM-CLAIM-NO-LIVE-PASS":
        inst = instances[0]
        return {
            "identity_key": inst["identity_key"],
            "state": inst["state"],
            "software_catalog_id": inst["software_catalog_id"],
            "match_status": inst["match_status"],
            "source_claim_os": inst["source_claim"].get("os"),
            "source_claim_arch": inst["source_claim"].get("arch"),
            "live_pass": False,
        }

    raise AssertionError(f"Unhandled case_id {case_id!r}")


def _replay_case_direct(
    fixture: dict[str, Any],
    case: dict[str, Any],
    catalog_ids: set[str],
) -> dict[str, Any]:
    """Replay a single fixture case observation and return separate expected/observed records."""
    scenario = _scenario_map(fixture)[case["scenario"]]
    trace = _execute_scenario_with_trace(scenario, fixture["devices"], catalog_ids)
    runner_failures = PARENT_T01.run_scenarios([scenario], fixture["devices"], catalog_ids)
    replayed = _derive_replayed_outcome(case["case_id"], trace)

    return {
        "case_id": case["case_id"],
        "scenario": case["scenario"],
        "classification": case["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": copy.deepcopy(case["input_preconditions"]),
        "expected": copy.deepcopy(case["expected_outcome"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed_outcome"]),
            "replayed": replayed,
            "t01_runner_failures": runner_failures,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e02_wp09_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e02_wp09_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    # Verify spec_from_file_location registration happens pre-exec on a fresh load.
    fresh_key = "uad_e02_wp09_t02_st01_fresh_probe_install_relationships"
    assert fresh_key not in sys.modules
    spec = importlib.util.spec_from_file_location(fresh_key, PARENT_T01_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    fresh_mod = importlib.util.module_from_spec(spec)
    sys.modules[fresh_key] = fresh_mod
    try:
        assert sys.modules.get(fresh_key) is fresh_mod
        spec.loader.exec_module(fresh_mod)
        assert hasattr(fresh_mod, "InstallLedger")
    finally:
        sys.modules.pop(fresh_key, None)

    for attr in (
        "InstallError",
        "InstallLedger",
        "identity_key",
        "catalog_ids_of",
        "run_scenarios",
        "run_fixture",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"

    for attr in (
        "_load_fixture",
        "_load_catalog",
        "_scenario_map",
        "_observation_map",
        "ir",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_synthetic_posture_offline_secrets_and_architectural_constraints() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx in FORBIDDEN_SECRET_PATTERNS:
        assert not rx.search(raw_text), rx.pattern
    assert not UNDASHED_HEX_RE.search(raw_text)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "install-links.v1"
    assert fixture["work_item"] == "UAD-E02-WP09-T02"
    assert fixture["subtask"] == "UAD-E02-WP09-T02-ST01"
    assert fixture["contract"] == "uad.software-installation-relationships"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_telemetry_or_credentials"] is False

    for text in _walk_strings(fixture):
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower
        assert "http://" not in lower
        assert "https://" not in lower

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schema"] == "software_catalog"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_unsupported = {
        "live_host_or_package_manager_scan": "unsupported_offline_synthetic_only",
        "inaccessible_source_inventory": "permission_denied_marks_unverified_never_uninstalled",
        "unsupported_platform_collector": "unsupported_platform_keeps_claim_unmatched_without_live_pass",
        "cross_tenant_device_access": "refused_tenant_mismatch",
        "invented_software_catalog_entry": "refused_catalog_immutable",
        "compute_participation_without_separate_opt_in": "refused_requires_separate_opt_in",
    }
    assert unsupported == expected_unsupported

    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    e02_doc = INSTALL_LINKS_DOC_PATH.read_text(encoding="utf-8").lower()
    t02_prompt = T02_PROMPT_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc, schema_name
        assert schema_name in st01_prompt.lower(), schema_name
    for token in ("two versions", "inaccessible", "unverified", "reinstall_of"):
        assert token in e02_doc, token
    assert "tests/fixtures/planning/e02/install-links.json" in t02_prompt
    assert "tests/fixtures/planning/e02/install-links.json" in st01_prompt


def test_case_observations_record_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    observations = fixture["case_observations"]
    scenarios = _scenario_map(fixture)

    assert tuple(c["case_id"] for c in observations) == ALL_CASE_IDS
    assert tuple(c["case_id"] for c in observations if c["classification"] == "positive") == POSITIVE_CASE_IDS
    assert tuple(c["case_id"] for c in observations if c["classification"] == "negative") == NEGATIVE_CASE_IDS
    assert tuple(c["case_id"] for c in observations if c["classification"] == "boundary") == BOUNDARY_CASE_IDS
    assert (
        tuple(
            c["case_id"]
            for c in observations
            if c["classification"] in {"negative", "boundary"}
        )
        == NEGATIVE_AND_BOUNDARY_CASE_IDS
    )

    for case in observations:
        cid = case["case_id"]
        assert case["scenario"] in scenarios, cid
        assert case["input_preconditions"] is not case["expected_outcome"], cid
        assert case["expected_outcome"] is not case["observed_outcome"], cid
        assert case["input_preconditions"] is not case["observed_outcome"], cid
        assert isinstance(case["input_preconditions"], dict) and case["input_preconditions"], cid
        assert isinstance(case["expected_outcome"], dict) and case["expected_outcome"], cid
        assert isinstance(case["failure_state"], dict) and case["failure_state"], cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert isinstance(case["observed_outcome"], dict) and case["observed_outcome"], cid
        assert case["observed_outcome"]["live_pass"] is False, cid


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _observation_map(fixture)[case_id]
    catalog_ids = PARENT_T01.catalog_ids_of(_load_catalog(fixture))
    record = _replay_case_direct(fixture, case, catalog_ids)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["classification"] in {"negative", "boundary"}
    assert record["input"] is not record["expected"]
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    failure_state = record["failure_state"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert record["observed"]["t01_runner_failures"] == []
    assert fixture_observed["live_pass"] is False
    assert replayed["live_pass"] is False
    assert failure_state["not_a_live_pass"] is True

    for key, exp_val in expected.items():
        assert replayed[key] == exp_val == fixture_observed[key], (case_id, key)

    if case_id == "INST-002-STALE-REPORT-GUARD":
        assert failure_state["recorded_as_late"] is True
        assert replayed["late_count"] == 1
    elif case_id == "INST-004-INACCESSIBLE-SOURCE-NOT-UNINSTALL":
        assert failure_state["degraded_to_unverified"] is True
        assert replayed["state_after_inaccessible"] == "unverified"
        assert replayed["ended_at_after_inaccessible"] is None
        assert replayed["inaccessible_evidence_kind"] == "source_inaccessible"
    elif case_id == "INST-005-UNKNOWN-IDENTITY-AND-INVENTED-CATALOG-REFUSED":
        assert failure_state["rejected"] is True
        assert "purl or a source-local identity" in replayed["missing_identity_error"]
        assert "does not exist; nothing is invented" in replayed["invented_catalog_error"]
    elif case_id == "INST-008-TENANT-ISOLATION-GUARD":
        assert failure_state["rejected"] is True
        assert replayed["inventory_write_error"] == failure_state["reason"]
        assert replayed["state_read_error"] == failure_state["reason"]
    elif case_id == "INST-009-ATOMIC-SNAPSHOT-VALIDATION":
        assert failure_state["rejected"] is True
        assert replayed["snapshot_error"] == failure_state["reason"]
        assert replayed["persisted_instance_count"] == 0
    elif case_id == "INST-010-STALE-UNINSTALL-AND-INACCESSIBLE-IGNORED":
        assert failure_state["recorded_as_late"] is True
        assert replayed["late_count"] == 1
    elif case_id == "INST-012-UNSUPPORTED-PLATFORM-CLAIM-NO-LIVE-PASS":
        assert failure_state["unsupported_platform_identified"] is True
        assert replayed["source_claim_os"] == case["input_preconditions"]["os"]
        assert replayed["source_claim_arch"] == case["input_preconditions"]["arch"]

    # Mutating a copy of observed must never mutate expected or input preconditions.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["live_pass"] = True
    assert record["expected"] == case["expected_outcome"]
    assert record["input"] == case["input_preconditions"]


@pytest.mark.parametrize("case_id", POSITIVE_CASE_IDS)
def test_replay_positive_and_mixed_uninstall_cases_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _observation_map(fixture)[case_id]
    catalog_ids = PARENT_T01.catalog_ids_of(_load_catalog(fixture))
    record = _replay_case_direct(fixture, case, catalog_ids)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["observed"]["t01_runner_failures"] == []
    assert record["observed"]["fixture_observed"]["live_pass"] is False
    assert record["observed"]["replayed"]["live_pass"] is False

    for key, exp_val in record["expected"].items():
        assert record["observed"]["replayed"][key] == exp_val == record["observed"]["fixture_observed"][key], (
            case_id,
            key,
        )

    if case_id == "INST-003-EXPLICIT-UNINSTALL-AND-REINSTALL":
        assert record["failure_state"]["rejected_duplicate_uninstall"] is True
        assert record["observed"]["replayed"]["duplicate_uninstall_error"] == record["failure_state"]["reason"]


# ------------------------------------------------------------------ targeted boundary & failure probes


def test_explicit_uninstall_from_unverified_and_reinstall_chain() -> None:
    fixture = _load_fixture()
    catalog_ids = PARENT_T01.catalog_ids_of(_load_catalog(fixture))
    ledger = PARENT_T01.InstallLedger({DEVICE_1: TENANT_A}, catalog_ids)

    item = {
        "identity": {"purl": "pkg:pypi/example-editor@2.1.0"},
        "name": "Example Editor",
        "version_raw": "2.1.0",
        "os": "linux",
        "arch": "x86_64",
        "resolution": {
            "status": "resolved",
            "subject_id": "uad-sw-rel:example-editor-community-2.1.0",
        },
    }
    ledger.report_inventory(
        TENANT_A, DEVICE_1, SOURCE_1, "2026-01-01T00:00:00+00:00", "obs-u1", True, True, [item]
    )
    ledger.report_inventory(
        TENANT_A, DEVICE_1, SOURCE_1, "2026-01-02T00:00:00+00:00", "obs-u2", False, True, []
    )
    first = ledger.view(TENANT_A, DEVICE_1)[0]
    assert first["state"] == "unverified"
    assert first["ended_at"] is None

    ledger.report_uninstall(
        TENANT_A,
        DEVICE_1,
        SOURCE_1,
        {"purl": "pkg:pypi/example-editor@2.1.0"},
        "2026-01-03T00:00:00+00:00",
        "obs-u3",
    )
    assert first["state"] == "uninstalled"
    assert first["ended_at"] == "2026-01-03T00:00:00+00:00"
    assert [t["state"] for t in first["transitions"]] == ["installed", "unverified", "uninstalled"]
    assert first["transitions"][-1]["evidence"] == {
        "kind": "uninstall_event",
        "observation_id": "obs-u3",
    }

    with pytest.raises(PARENT_T01.InstallError, match="no installed instance"):
        ledger.report_uninstall(
            TENANT_A,
            DEVICE_1,
            SOURCE_1,
            {"purl": "pkg:pypi/example-editor@2.1.0"},
            "2026-01-04T00:00:00+00:00",
            "obs-u4",
        )

    ledger.report_inventory(
        TENANT_A, DEVICE_1, SOURCE_1, "2026-01-05T00:00:00+00:00", "obs-u5", True, True, [item]
    )
    second = ledger.view(TENANT_A, DEVICE_1)[1]
    assert second["instance_id"] == "inst-2"
    assert second["reinstall_of"] == first["instance_id"]
    assert second["state"] == "installed"


def test_same_timestamp_stale_boundaries_and_cross_tenant_uninstall_refusal() -> None:
    fixture = _load_fixture()
    catalog_ids = PARENT_T01.catalog_ids_of(_load_catalog(fixture))
    ledger = PARENT_T01.InstallLedger({DEVICE_1: TENANT_A}, catalog_ids)

    item = {
        "identity": {"purl": "pkg:pypi/example-editor@2.1.0"},
        "name": "Example Editor",
        "version_raw": "2.1.0",
        "os": "linux",
        "arch": "x86_64",
        "resolution": {
            "status": "resolved",
            "subject_id": "uad-sw-rel:example-editor-community-2.1.0",
        },
    }
    ts = "2026-01-05T00:00:00+00:00"
    ledger.report_inventory(TENANT_A, DEVICE_1, SOURCE_1, ts, "obs-eq-1", True, True, [item])

    # Equal timestamp (<= latest evidence) must not update or transition.
    ledger.report_inventory(TENANT_A, DEVICE_1, SOURCE_1, ts, "obs-eq-sight", True, True, [item])
    ledger.report_inventory(TENANT_A, DEVICE_1, SOURCE_1, ts, "obs-eq-empty", True, True, [])
    ledger.report_inventory(TENANT_A, DEVICE_1, SOURCE_1, ts, "obs-eq-inacc", False, True, [])
    ledger.report_uninstall(
        TENANT_A, DEVICE_1, SOURCE_1, {"purl": "pkg:pypi/example-editor@2.1.0"}, ts, "obs-eq-uninst"
    )

    inst = ledger.view(TENANT_A, DEVICE_1)[0]
    assert inst["state"] == "installed"
    assert inst["last_seen"] == ts
    assert inst["ended_at"] is None
    assert [entry["observation_id"] for entry in ledger.late] == ["obs-eq-sight", "obs-eq-uninst"]

    # Cross-tenant uninstall and unknown device / missing identity are refused.
    with pytest.raises(PARENT_T01.InstallError, match="device not found in tenant"):
        ledger.report_uninstall(
            TENANT_B,
            DEVICE_1,
            SOURCE_1,
            {"purl": "pkg:pypi/example-editor@2.1.0"},
            "2026-01-06T00:00:00+00:00",
            "obs-ct-1",
        )
    with pytest.raises(PARENT_T01.InstallError, match="device not found in tenant"):
        ledger.report_uninstall(
            TENANT_A,
            "00000000-0000-4000-8000-000000000000",
            SOURCE_1,
            {"purl": "pkg:pypi/example-editor@2.1.0"},
            "2026-01-06T00:00:00+00:00",
            "obs-unk-dev",
        )
    with pytest.raises(PARENT_T01.InstallError, match="purl or a source-local identity"):
        ledger.report_uninstall(
            TENANT_A,
            DEVICE_1,
            SOURCE_1,
            {},
            "2026-01-06T00:00:00+00:00",
            "obs-no-id",
        )


def test_unsupported_platform_preserves_user_data_claim_and_catalog_immutability() -> None:
    fixture = _load_fixture()
    catalog_path = ROOT / fixture["catalog_source"]
    catalog_before = catalog_path.read_text(encoding="utf-8")
    fixture_before = FIXTURE_PATH.read_text(encoding="utf-8")

    catalog_ids = PARENT_T01.catalog_ids_of(_load_catalog(fixture))
    ledger = PARENT_T01.InstallLedger(fixture["devices"], catalog_ids)
    unsupported_scenario = _scenario_map(fixture)["unsupported-platform-claim-preserved-unmatched"]
    trace = _execute_scenario_with_trace(unsupported_scenario, fixture["devices"], catalog_ids)
    assert len(trace["instances"]) == 1
    inst = trace["instances"][0]
    assert inst["tenant_id"] == TENANT_A
    assert inst["device_id"] == DEVICE_1
    assert inst["source_id"] == SOURCE_2
    assert inst["software_catalog_id"] is None
    assert inst["match_status"] == "unmatched"
    assert inst["source_claim"]["os"] == "unsupported-mobile-example"
    assert inst["source_claim"]["arch"] == "arm64-example"
    assert inst["source_claim"]["version_raw"] == "1.2.0"

    assert PARENT_T01.run_fixture(FIXTURE_PATH, ROOT) == []
    assert catalog_path.read_text(encoding="utf-8") == catalog_before
    assert FIXTURE_PATH.read_text(encoding="utf-8") == fixture_before
    assert ledger.instances == []


def test_negative_controls_catch_weakened_contract_invariants() -> None:
    fixture = _load_fixture()
    scenarios = _scenario_map(fixture)
    catalog_ids = PARENT_T01.catalog_ids_of(_load_catalog(fixture))

    def _run(name: str) -> list[str]:
        return PARENT_T01.run_scenarios([scenarios[name]], fixture["devices"], catalog_ids)

    # 1. Treating inaccessible source as uninstall must fail.
    orig_report = PARENT_T01.InstallLedger.report_inventory

    def eager_uninstall(self, tenant_id, device_id, source_id, observed_at, observation_id, accessible, full, items):
        return orig_report(
            self,
            tenant_id,
            device_id,
            source_id,
            observed_at,
            observation_id,
            True,
            True if not accessible else full,
            items,
        )

    PARENT_T01.InstallLedger.report_inventory = eager_uninstall
    try:
        assert _run("inaccessible-source-is-not-uninstall")
    finally:
        PARENT_T01.InstallLedger.report_inventory = orig_report

    # 2. Disabling stale evidence check must fail.
    orig_latest = PARENT_T01.InstallLedger._latest_evidence
    PARENT_T01.InstallLedger._latest_evidence = lambda self, instance: PARENT_T01._t("2000-01-01T00:00:00+00:00")
    try:
        assert _run("stale-report-does-not-move-state-back")
        assert _run("stale-uninstall-and-stale-inaccessible-ignored")
    finally:
        PARENT_T01.InstallLedger._latest_evidence = orig_latest

    # 3. Dropping version from identity_key must fail two-versions scenarios.
    orig_key = PARENT_T01.identity_key
    PARENT_T01.identity_key = lambda identity: orig_key(identity).split("@")[0]
    try:
        assert _run("two-versions-on-one-device")
        assert _run("two-versions-uninstall-one-keeps-other")
    finally:
        PARENT_T01.identity_key = orig_key

    # 4. Treating partial inventory as full must fail partial-inventory-never-uninstalls.
    def partial_as_full(self, tenant_id, device_id, source_id, observed_at, observation_id, accessible, full, items):
        return orig_report(self, tenant_id, device_id, source_id, observed_at, observation_id, accessible, True, items)

    PARENT_T01.InstallLedger.report_inventory = partial_as_full
    try:
        assert _run("partial-inventory-never-uninstalls")
    finally:
        PARENT_T01.InstallLedger.report_inventory = orig_report

    # 5. Disabling tenant guard must fail tenant-guard.
    orig_device = PARENT_T01.InstallLedger._device
    PARENT_T01.InstallLedger._device = lambda self, tenant_id, device_id: None
    try:
        assert _run("tenant-guard")
    finally:
        PARENT_T01.InstallLedger._device = orig_device


def test_deterministic_replay_and_no_network_imports() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    observations = _observation_map(fixture)
    catalog_ids = PARENT_T01.catalog_ids_of(_load_catalog(fixture))

    first = [
        _replay_case_direct(fixture, observations[cid], catalog_ids)
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    second = [
        _replay_case_direct(fixture, observations[cid], catalog_ids)
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    assert first == second
    assert fixture == snapshot

    source_text = Path(__file__).read_text(encoding="utf-8")
    for line in source_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
