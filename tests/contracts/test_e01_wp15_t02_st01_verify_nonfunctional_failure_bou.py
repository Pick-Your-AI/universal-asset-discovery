"""Failure and boundary contract replay tests for UAD-E01-WP15-T02-ST01 (#263).

Replays every negative and boundary nonfunctional case in
`tests/fixtures/planning/e01/nonfunctional.json` against the parent T01
contract module (`docs/planning/e01/test_e01_nonfunctional.py`), parent
contract doc (`docs/planning/e01/nonfunctional.md`), parent T02 contract
suite (`tests/contracts/test_e01_wp15_t02_nonfunctional.py`), and
`docs/architecture/three-collections.md`.

Verifies:
- Unique `sys.modules` registration (`uad_e01_wp15_t02_st01_*`) before
  `exec_module` for both parent modules, with zero `__init__.py` files.
- Separate recording of fixture `input`/`preconditions`, `expected`, and
  `observed` outcomes (`live_pass=False`, `synthetic_only=True`).
- Explicit identification of unsupported platforms (`unsupported_platform`)
  and denied collector/storage permissions (`permission_denied`), never
  masquerading as a live pass.
- Tracing of outage, backlog, and rollback to norms when SLOs are agreed,
  while unknown SLOs remain `open` (never `breach`), and exact threshold
  boundaries (`43.2` min for `99.9%` availability, `>= 1000` for backlog).
- Tracing of collector and schema version skew against supported-version
  norms (`collector: [1, 2, 3]`, `schema: [3]`).
- Three-collections privacy isolation (`user_data` vs `hardware_catalog` /
  `software_catalog`), cross-tenant read refusal, catalog unit-key refusal,
  provenance envelope enforcement, durability ack-vs-store reconciliation,
  and separate passive-discovery vs compute opt-in gating.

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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "nonfunctional.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "nonfunctional.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_nonfunctional.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp15_t02_nonfunctional.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP15-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e01_wp15_t02_st01_parent_t01_nonfunctional"
T02_SYS_MODULE_KEY = "uad_e01_wp15_t02_st01_parent_t02_nonfunctional"

NEGATIVE_CASE_IDS = (
    "NFR-003-OUTAGE-AGREED-SLO-BREACH",
    "NFR-006-BACKLOG-AGREED-SLO-BREACH",
    "NFR-010-VERSION-SKEW-COLLECTOR-UNSUPPORTED",
    "NFR-011-VERSION-SKEW-SCHEMA-UNSUPPORTED",
    "NFR-012-PRIVACY-CROSS-TENANT-READ-REFUSED",
    "NFR-013-PRIVACY-CATALOG-WRITE-UNIT-KEY-REFUSED",
    "NFR-015-DIAGNOSTICS-MISSING-PROVENANCE-REFUSED",
    "NFR-016-DURABILITY-ACK-WITHOUT-STORE-BREACH",
    "NFR-019-UNSUPPORTED-PLATFORM-NOT-LIVE-PASS",
    "NFR-020-PERMISSION-DENIED-NOT-LIVE-PASS",
)

BOUNDARY_CASE_IDS = (
    "NFR-002-OUTAGE-UNKNOWN-SLO-REMAINS-OPEN",
    "NFR-004-OUTAGE-AGREED-SLO-BOUNDARY-WITHIN",
    "NFR-005-BACKLOG-UNKNOWN-SLO-REMAINS-OPEN",
    "NFR-007-BACKLOG-AGREED-SLO-THRESHOLD-BOUNDARY",
    "NFR-017-ROLLBACK-UNKNOWN-SLO-REMAINS-OPEN",
    "NFR-018-PASSIVE-DISCOVERY-COMPUTE-OPT-IN-GATE",
)

ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "NFR-002-OUTAGE-UNKNOWN-SLO-REMAINS-OPEN",
    "NFR-003-OUTAGE-AGREED-SLO-BREACH",
    "NFR-004-OUTAGE-AGREED-SLO-BOUNDARY-WITHIN",
    "NFR-005-BACKLOG-UNKNOWN-SLO-REMAINS-OPEN",
    "NFR-006-BACKLOG-AGREED-SLO-BREACH",
    "NFR-007-BACKLOG-AGREED-SLO-THRESHOLD-BOUNDARY",
    "NFR-010-VERSION-SKEW-COLLECTOR-UNSUPPORTED",
    "NFR-011-VERSION-SKEW-SCHEMA-UNSUPPORTED",
    "NFR-012-PRIVACY-CROSS-TENANT-READ-REFUSED",
    "NFR-013-PRIVACY-CATALOG-WRITE-UNIT-KEY-REFUSED",
    "NFR-015-DIAGNOSTICS-MISSING-PROVENANCE-REFUSED",
    "NFR-016-DURABILITY-ACK-WITHOUT-STORE-BREACH",
    "NFR-017-ROLLBACK-UNKNOWN-SLO-REMAINS-OPEN",
    "NFR-018-PASSIVE-DISCOVERY-COMPUTE-OPT-IN-GATE",
    "NFR-019-UNSUPPORTED-PLATFORM-NOT-LIVE-PASS",
    "NFR-020-PERMISSION-DENIED-NOT-LIVE-PASS",
)

_FORBIDDEN_SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "sk_live_",
)
_FORBIDDEN_TELEMETRY_KEYS = frozenset(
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
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e01_wp15_t02_st01_")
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


def _collect_strings(node: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(node, dict):
        for value in node.values():
            strings.extend(_collect_strings(value))
    elif isinstance(node, list):
        for item in node:
            strings.extend(_collect_strings(item))
    elif isinstance(node, str):
        strings.append(node)
    return strings


def _replay_against_contract(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Replay one case against PARENT_T01 / PARENT_T02 contract logic directly."""
    inp = case["input"]
    pre = inp["preconditions"]
    supported_platforms = set(fixture["preconditions"]["supported_platforms"])

    platform = pre["platform"]
    if platform not in supported_platforms:
        return {
            "status": "unsupported",
            "failure_state": "unsupported_platform",
            "unsupported_platform": platform,
            "live_pass": False,
        }

    if pre["permission"] != "granted":
        return {
            "status": "inaccessible",
            "failure_state": "permission_denied",
            "denied_permission": "endpoint_collector_permission_denied",
            "live_pass": False,
        }

    op = inp["operation"]
    if op == "trace_outage":
        res = PARENT_T01.trace_outage(inp["event"], inp["availability_slo_pct"])
        out: dict[str, Any] = {
            "status": res["status"],
            "failure_state": "availability_slo_breach" if res["status"] == "breach" else None,
            "live_pass": False,
        }
        if "reason" in res:
            out["reason"] = res["reason"]
        if "availability_pct" in res:
            out["availability_pct"] = res["availability_pct"]
        return out

    if op == "trace_backlog":
        res = PARENT_T01.trace_backlog(inp["event"], inp["backlog_slo"])
        out = {
            "status": res["status"],
            "failure_state": "backlog_slo_breach" if res["status"] == "breach" else None,
            "live_pass": False,
        }
        if "reason" in res:
            out["reason"] = res["reason"]
        return out

    if op == "trace_version_skew":
        supported = fixture["supported_versions"]
        obs = inp["observed_versions"]
        res = PARENT_T01.trace_version_skew(obs, supported)
        failure_state: str | None = None
        if res["status"] == "skewed":
            if obs["collector_version"] not in supported["collector"]:
                failure_state = "unsupported_collector_version"
            elif obs["schema_version"] not in supported["schema"]:
                failure_state = "unsupported_schema_version"
        return {
            "status": res["status"],
            "failure_state": failure_state,
            "live_pass": False,
        }

    if op == "trace_rollback":
        res = PARENT_T02._trace_rollback(
            inp["observed_rollback_minutes"], inp["rollback_slo_minutes"]
        )
        return {**res, "live_pass": False}

    if op == "query_user_data":
        if inp["requester_tenant_id"] != inp["record_tenant_id"]:
            return {
                "status": "refused",
                "failure_state": "cross_tenant_read_forbidden",
                "live_pass": False,
            }
        return {"status": "valid", "failure_state": None, "live_pass": False}

    if op == "write_catalog":
        forbidden = set(
            fixture["preconditions"]["collection_boundaries"]["forbidden_catalog_unit_keys"]
        )
        found = sorted(k for k in inp["payload"] if k in forbidden)
        if inp["target_collection"] in {"hardware_catalog", "software_catalog"} and found:
            return {
                "status": "refused",
                "failure_state": "unit_identifier_forbidden_in_catalog",
                "forbidden_keys_found": found,
                "live_pass": False,
            }
        return {
            "status": "valid",
            "failure_state": None,
            "forbidden_keys_found": [],
            "live_pass": False,
        }

    if op == "reconcile_ack_store":
        if inp["acknowledged"] and not inp["stored"]:
            return {
                "status": "breach",
                "failure_state": "ack_without_stored_record",
                "live_pass": False,
            }
        return {"status": "valid", "failure_state": None, "live_pass": False}

    if op == "ingest_observation":
        obs = inp["observation"]
        missing = sorted(PARENT_T02.CANONICAL_ENVELOPE_REQUIRED - set(obs))
        if missing or obs.get("raw_value") is None:
            return {
                "status": "refused",
                "failure_state": "missing_provenance_envelope",
                "missing_envelope_fields": missing,
                "live_pass": False,
            }
        if inp["acknowledged"] and not inp["stored"]:
            return {
                "status": "breach",
                "failure_state": "ack_without_stored_record",
                "live_pass": False,
            }
        return {"status": "valid", "failure_state": None, "live_pass": False}

    if op == "request_compute_participation":
        passive_ok = bool(pre.get("passive_discovery_enabled"))
        if not pre.get("compute_opt_in_granted"):
            return {
                "status": "refused",
                "failure_state": "compute_opt_in_required",
                "passive_discovery_permitted": passive_ok,
                "live_pass": False,
            }
        return {
            "status": "valid",
            "failure_state": None,
            "passive_discovery_permitted": passive_ok,
            "live_pass": False,
        }

    raise AssertionError(f"Unhandled operation for {case['case_id']}: {op}")


def _replay_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    """Return isolated input, expected, failure_state, and observed replay record."""
    case = _cases_by_id(fixture)[case_id]
    contract_replayed = _replay_against_contract(fixture, case)
    t02_replayed = PARENT_T02._replay_case(fixture, case)
    assert contract_replayed == t02_replayed, case_id

    return {
        "case_id": case_id,
        "kind": case["kind"],
        "requirement_ids": list(case["requirement_ids"]),
        "synthetic_only": bool(fixture["synthetic_only"]),
        "live_pass": bool(case["observed"]["live_pass"]),
        "input": copy.deepcopy(case["input"]),
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": {
            "expected": case["expected"]["failure_state"],
            "observed": case["observed"]["failure_state"],
            "replayed": contract_replayed["failure_state"],
        },
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed"]),
            "replayed": contract_replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp15_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp15_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "CATEGORIES",
        "distinguish",
        "trace_outage",
        "trace_backlog",
        "trace_version_skew",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in (
        "CANONICAL_ENVELOPE_REQUIRED",
        "_trace_rollback",
        "_replay_case",
        "test_replay_all_cases_and_match_expected_and_observed",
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


def test_fixture_preconditions_offline_posture_and_doc_parity() -> None:
    assert WORK_ITEM_PATH.is_file()
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "planning.e01.nonfunctional.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP15-T02"
    assert fixture["issue"] == 226
    assert fixture["parent"] == {"id": "UAD-E01-WP15", "issue": 72}
    assert fixture["subtask"] == {"id": "UAD-E01-WP15-T02-ST01", "issue": 263}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["credentials_present"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["supported_platforms"] == ["linux", "darwin", "windows"]
    assert pre["supported_versions"] == {"collector": [1, 2, 3], "schema": [3]}

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw, marker
    assert not re.search(
        r"(password|passwd|secret|client_secret|api_key|access_token)\s*[:=]\s*\S+",
        raw,
        re.IGNORECASE,
    )
    found_keys = _collect_keys(fixture)
    assert found_keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), (
        found_keys & _FORBIDDEN_TELEMETRY_KEYS
    )
    for text in _collect_strings(fixture):
        assert "http://" not in text.lower() and "https://" not in text.lower(), text

    nfr_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8")
    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    for req in fixture["requirements"]:
        assert req["id"] in nfr_doc, req["id"]
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in tc_doc
    assert "never destroy raw evidence" in tc_doc


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)

    discovered_neg_or_boundary = tuple(
        c["case_id"]
        for c in fixture["cases"]
        if c["kind"] in {"negative", "boundary"}
    )
    assert discovered_neg_or_boundary == ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS

    discovered_negative = tuple(
        c["case_id"] for c in fixture["cases"] if c["kind"] == "negative"
    )
    discovered_boundary = tuple(
        c["case_id"] for c in fixture["cases"] if c["kind"] == "boundary"
    )
    assert discovered_negative == NEGATIVE_CASE_IDS
    assert discovered_boundary == BOUNDARY_CASE_IDS

    for case_id in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        pre = case["input"]["preconditions"]
        assert pre["synthetic_only"] is True, case_id
        assert pre["live_operations"] is False, case_id
        assert isinstance(case["input"], dict) and case["input"], case_id
        assert isinstance(case["expected"], dict) and case["expected"], case_id
        assert isinstance(case["observed"], dict) and case["observed"], case_id
        assert case["expected"] is not case["observed"], case_id
        assert case["expected"]["live_pass"] is False, case_id
        assert case["observed"]["live_pass"] is False, case_id
        assert case["observed"]["status_note"] == "synthetic_offline_replay_only_not_live_pass", case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    record = _replay_case(fixture, case_id)

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_observed["live_pass"] is False
    assert replayed["live_pass"] is False
    for key, expected_val in expected.items():
        assert replayed[key] == expected_val, (case_id, key)
        assert fixture_observed[key] == expected_val, (case_id, key)

    # Mutating a copy of observed must never mutate expected.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["mutated"] = True
    assert record["expected"] == _cases_by_id(fixture)[case_id]["expected"]


# ------------------------------------------------------------------ targeted failure & boundary checks


def test_unknown_slos_stay_open_and_agreed_slo_boundaries_hold() -> None:
    fixture = _load_fixture()

    outage_open = _replay_case(fixture, "NFR-002-OUTAGE-UNKNOWN-SLO-REMAINS-OPEN")
    assert outage_open["observed"]["replayed"] == {
        "status": "open",
        "reason": "availability_slo_not_agreed",
        "failure_state": None,
        "live_pass": False,
    }
    assert outage_open["observed"]["replayed"]["status"] != "breach"

    outage_breach = _replay_case(fixture, "NFR-003-OUTAGE-AGREED-SLO-BREACH")
    assert outage_breach["observed"]["replayed"]["status"] == "breach"
    assert outage_breach["observed"]["replayed"]["availability_pct"] == 99.8912
    assert outage_breach["observed"]["replayed"]["failure_state"] == "availability_slo_breach"

    outage_boundary = _replay_case(fixture, "NFR-004-OUTAGE-AGREED-SLO-BOUNDARY-WITHIN")
    assert outage_boundary["observed"]["replayed"]["status"] == "within_slo"
    assert outage_boundary["observed"]["replayed"]["availability_pct"] == 99.9
    assert outage_boundary["observed"]["replayed"]["failure_state"] is None
    # Directly verify strict boundary just past 43.2m trips to breach.
    assert PARENT_T01.trace_outage(
        {"category": "availability", "outage_minutes": 43.25, "monthly_minutes": 43200},
        99.9,
    )["status"] == "breach"

    backlog_open = _replay_case(fixture, "NFR-005-BACKLOG-UNKNOWN-SLO-REMAINS-OPEN")
    assert backlog_open["observed"]["replayed"] == {
        "status": "open",
        "reason": "backlog_slo_not_agreed",
        "failure_state": None,
        "live_pass": False,
    }

    backlog_breach = _replay_case(fixture, "NFR-006-BACKLOG-AGREED-SLO-BREACH")
    assert backlog_breach["observed"]["replayed"]["status"] == "breach"
    assert backlog_breach["observed"]["replayed"]["failure_state"] == "backlog_slo_breach"

    backlog_ceiling = _replay_case(fixture, "NFR-007-BACKLOG-AGREED-SLO-THRESHOLD-BOUNDARY")
    assert backlog_ceiling["observed"]["replayed"]["status"] == "breach"
    assert backlog_ceiling["observed"]["replayed"]["failure_state"] == "backlog_slo_breach"
    assert PARENT_T01.trace_backlog({"category": "durability", "observed_records": 999}, 1000) == {
        "status": "within_slo"
    }

    rollback_open = _replay_case(fixture, "NFR-017-ROLLBACK-UNKNOWN-SLO-REMAINS-OPEN")
    assert rollback_open["observed"]["replayed"] == {
        "status": "open",
        "reason": "rollback_slo_not_agreed",
        "failure_state": None,
        "live_pass": False,
    }
    assert PARENT_T02._trace_rollback(30, 30)["status"] == "breach"
    assert PARENT_T02._trace_rollback(29.9, 30)["status"] == "within_slo"


def test_version_skew_norms_and_unsupported_platform_or_permission_failures() -> None:
    fixture = _load_fixture()

    collector_skew = _replay_case(fixture, "NFR-010-VERSION-SKEW-COLLECTOR-UNSUPPORTED")
    assert collector_skew["observed"]["replayed"] == {
        "status": "skewed",
        "failure_state": "unsupported_collector_version",
        "live_pass": False,
    }

    schema_skew = _replay_case(fixture, "NFR-011-VERSION-SKEW-SCHEMA-UNSUPPORTED")
    assert schema_skew["observed"]["replayed"] == {
        "status": "skewed",
        "failure_state": "unsupported_schema_version",
        "live_pass": False,
    }

    # Verify supported boundary edges directly against PARENT_T01.trace_version_skew.
    supported = fixture["supported_versions"]
    for collector_ver in supported["collector"]:
        assert PARENT_T01.trace_version_skew(
            {"collector_version": collector_ver, "schema_version": 3}, supported
        ) == {"status": "within_norm"}
    assert PARENT_T01.trace_version_skew(
        {"collector_version": 0, "schema_version": 3}, supported
    ) == {"status": "skewed"}

    unsupported_platform = _replay_case(fixture, "NFR-019-UNSUPPORTED-PLATFORM-NOT-LIVE-PASS")
    assert unsupported_platform["observed"]["replayed"] == {
        "status": "unsupported",
        "failure_state": "unsupported_platform",
        "unsupported_platform": "plan9",
        "live_pass": False,
    }
    assert unsupported_platform["live_pass"] is False

    permission_denied = _replay_case(fixture, "NFR-020-PERMISSION-DENIED-NOT-LIVE-PASS")
    assert permission_denied["observed"]["replayed"] == {
        "status": "inaccessible",
        "failure_state": "permission_denied",
        "denied_permission": "endpoint_collector_permission_denied",
        "live_pass": False,
    }
    assert permission_denied["live_pass"] is False


def test_three_collections_durability_provenance_and_compute_opt_in_boundaries() -> None:
    fixture = _load_fixture()

    cross_tenant = _replay_case(fixture, "NFR-012-PRIVACY-CROSS-TENANT-READ-REFUSED")
    assert cross_tenant["observed"]["replayed"]["status"] == "refused"
    assert cross_tenant["observed"]["replayed"]["failure_state"] == "cross_tenant_read_forbidden"

    catalog_unit = _replay_case(fixture, "NFR-013-PRIVACY-CATALOG-WRITE-UNIT-KEY-REFUSED")
    assert catalog_unit["observed"]["replayed"]["status"] == "refused"
    assert (
        catalog_unit["observed"]["replayed"]["failure_state"]
        == "unit_identifier_forbidden_in_catalog"
    )
    assert catalog_unit["observed"]["replayed"]["forbidden_keys_found"] == [
        "device_uuid",
        "tenant_id",
    ]

    missing_prov = _replay_case(fixture, "NFR-015-DIAGNOSTICS-MISSING-PROVENANCE-REFUSED")
    assert missing_prov["observed"]["replayed"]["status"] == "refused"
    assert missing_prov["observed"]["replayed"]["failure_state"] == "missing_provenance_envelope"
    assert missing_prov["observed"]["replayed"]["missing_envelope_fields"] == [
        "raw_value",
        "source_record_id",
    ]

    dur_breach = _replay_case(fixture, "NFR-016-DURABILITY-ACK-WITHOUT-STORE-BREACH")
    assert dur_breach["observed"]["replayed"]["status"] == "breach"
    assert dur_breach["observed"]["replayed"]["failure_state"] == "ack_without_stored_record"

    opt_in = _replay_case(fixture, "NFR-018-PASSIVE-DISCOVERY-COMPUTE-OPT-IN-GATE")
    assert opt_in["observed"]["replayed"] == {
        "status": "refused",
        "failure_state": "compute_opt_in_required",
        "passive_discovery_permitted": True,
        "live_pass": False,
    }


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    first = [_replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    second = [_replay_case(fixture, cid) for cid in ALL_NEGATIVE_AND_BOUNDARY_CASE_IDS]
    assert first == second
    assert fixture == snapshot
