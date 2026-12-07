"""Offline contract tests for UAD-E01-WP15-T02 (#226) and UAD-E01-WP15-T02-ST01 (#263).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e01/nonfunctional.json` against the nonfunctional
requirements contract (`docs/planning/e01/nonfunctional.md`, parent module
`docs/planning/e01/test_e01_nonfunctional.py`, and
`docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys (`contract_version`, `requirements`,
  `events`, `supported_versions`) and doc table parity
- Distinguishes hard constraints (`NFR-PRI-1`, `NFR-PRI-2`, `NFR-DUR-1`,
  `NFR-DIA-1`, `NFR-MNT-1`) from not-yet-agreed open SLOs (`NFR-AVA-1`,
  `NFR-DUR-2`, `NFR-MNT-2`)
- Traces outage, backlog, and rollback to norms when SLOs are agreed and keeps
  findings `open` (never `breach`) when the corresponding SLO is unknown
- Traces collector and schema version skew against supported-version norms
- Enforces three-collections boundaries (`user_data`, `hardware_catalog`,
  `software_catalog`), cross-tenant read refusal, catalog unit-key refusal,
  canonical source provenance with explicit unverified fields, durability
  ack-vs-stored reconciliation, and separate compute opt-in gating
- Records `input` preconditions, `expected`, and `observed` separately with
  explicit unsupported platform and permission-denied failures (`live_pass=False`)
  and zero credentials, zero live operations, and zero real telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "nonfunctional.json"
DOC_PATH = ROOT / "docs" / "planning" / "e01" / "nonfunctional.md"
PARENT_TEST_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_nonfunctional.py"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP15-T02.md"
SUBTASK_PATH = ROOT / "prompts" / "work-items" / "UAD-E01-WP15-T02-ST01.md"

ALLOWED_KINDS = frozenset({"positive", "negative", "boundary"})
CANONICAL_ENVELOPE_REQUIRED = frozenset(
    {
        "source_id",
        "source_record_id",
        "device_id",
        "observed_at",
        "ingested_at",
        "collector_version",
        "schema_version",
        "raw_value",
        "normalized_value",
        "catalog_id",
        "match_confidence",
    }
)
SYNTHETIC_VALUE_MARKERS = ("synthetic", "example", "placeholder", "fake", "test")
FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)
FORBIDDEN_TELEMETRY_AND_SECRET_KEYS = frozenset(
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


def _load_parent_module() -> Any:
    """Load the parent E01 WP15 T01 contract module with sys.modules registered pre-exec."""
    mod_name = "e01_wp15_t01_nonfunctional"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


t01 = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(case for case in fixture["cases"] if case["case_id"] == case_id)


def _walk_items(node: Any) -> list[tuple[str, Any]]:
    """Collect (lowercase_key, value) pairs across dicts and lists for hygiene checks."""
    items: list[tuple[str, Any]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            items.append((str(key).lower(), value))
            items.extend(_walk_items(value))
    elif isinstance(node, list):
        for elem in node:
            items.extend(_walk_items(elem))
    return items


def _walk_strings(node: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(node, dict):
        for value in node.values():
            strings.extend(_walk_strings(value))
    elif isinstance(node, list):
        for elem in node:
            strings.extend(_walk_strings(elem))
    elif isinstance(node, str):
        strings.append(node)
    return strings


def _trace_rollback(observed_minutes: float, rollback_slo_minutes: float | None) -> dict[str, Any]:
    """Trace deploy rollback duration; stays open when rollback SLO is not agreed."""
    if rollback_slo_minutes is None:
        return {"status": "open", "reason": "rollback_slo_not_agreed", "failure_state": None}
    breached = observed_minutes >= rollback_slo_minutes
    return {
        "status": "breach" if breached else "within_slo",
        "failure_state": "rollback_slo_breach" if breached else None,
    }


def _replay_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Deterministically replay one synthetic acceptance case offline."""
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
    if op == "distinguish_requirements":
        split = t01.distinguish(fixture["requirements"])
        return {
            "status": "valid",
            "failure_state": None,
            "constraint_ids": [r["id"] for r in split["constraints"]],
            "slo_open_ids": [r["id"] for r in split["slo_open"]],
            "live_pass": False,
        }

    if op == "trace_outage":
        res = t01.trace_outage(inp["event"], inp["availability_slo_pct"])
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
        res = t01.trace_backlog(inp["event"], inp["backlog_slo"])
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
        res = t01.trace_version_skew(obs, supported)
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
        res = _trace_rollback(inp["observed_rollback_minutes"], inp["rollback_slo_minutes"])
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
        forbidden = set(fixture["preconditions"]["collection_boundaries"]["forbidden_catalog_unit_keys"])
        payload = inp["payload"]
        found = sorted(k for k in payload if k in forbidden)
        if inp["target_collection"] in {"hardware_catalog", "software_catalog"} and found:
            return {
                "status": "refused",
                "failure_state": "unit_identifier_forbidden_in_catalog",
                "forbidden_keys_found": found,
                "live_pass": False,
            }
        return {"status": "valid", "failure_state": None, "forbidden_keys_found": [], "live_pass": False}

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
        missing = sorted(CANONICAL_ENVELOPE_REQUIRED - set(obs))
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
        dq = obs.get("data_quality", {})
        unverified_explicit = (
            dq.get("status") == "unverified" and bool(dq.get("unverified_fields"))
        )
        return {
            "status": "valid",
            "failure_state": None,
            "provenance_preserved": True,
            "unverified_explicit": unverified_explicit,
            "ack_stored_reconciled": inp["acknowledged"] and inp["stored"],
            "live_pass": False,
        }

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

    raise AssertionError(f"Unhandled operation in fixture case {case['case_id']}: {op}")


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    """Required files exist and zero __init__.py files pollute contract/doc/fixture dirs."""
    for path in (
        FIXTURE_PATH,
        DOC_PATH,
        PARENT_TEST_PATH,
        THREE_COLLECTIONS_PATH,
        WORK_ITEM_PATH,
        SUBTASK_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_t01_contract_keys_and_doc_parity_preserved() -> None:
    """All T01 top-level fixture keys and doc requirements remain intact."""
    fixture = _load_fixture()
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["supported_versions"] == {"collector": [1, 2, 3], "schema": [3]}

    split = t01.distinguish(fixture["requirements"])
    assert [r["id"] for r in split["constraints"]] == [
        "NFR-PRI-1",
        "NFR-PRI-2",
        "NFR-DUR-1",
        "NFR-DIA-1",
        "NFR-MNT-1",
    ]
    assert [r["id"] for r in split["slo_open"]] == [
        "NFR-AVA-1",
        "NFR-DUR-2",
        "NFR-MNT-2",
    ]
    for req in fixture["requirements"]:
        assert req["category"] in t01.CATEGORIES, req["id"]
        assert req["target"] and req["owner"] and req["measurement"], req["id"]

    assert fixture["events"] == {
        "outage": {"category": "availability", "outage_minutes": 47, "monthly_minutes": 43200},
        "backlog": {"category": "durability", "observed_records": 2500},
        "version_skew_ok": {"collector_version": 2, "schema_version": 3},
        "version_skew_bad": {"collector_version": 4, "schema_version": 3},
    }

    doc = DOC_PATH.read_text(encoding="utf-8")
    for req in fixture["requirements"]:
        assert req["id"] in doc, req["id"]


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    """Fixture declares synthetic bounds and contains zero secrets, telemetry, or network URLs."""
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not re.search(
        r"(password|passwd|token|client_secret|api_key)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )

    fixture = json.loads(raw_text)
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
    assert pre["supported_versions"] == fixture["supported_versions"]

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["passive_discovery_separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    for key, value in _walk_items(fixture):
        assert key not in FORBIDDEN_TELEMETRY_AND_SECRET_KEYS, key
        if key in {
            "device_id",
            "device_uuid",
            "tenant_id",
            "requester_tenant_id",
            "record_tenant_id",
            "source_id",
            "source_record_id",
        } and isinstance(value, str):
            lowered = value.lower()
            assert any(marker in lowered for marker in SYNTHETIC_VALUE_MARKERS), (key, value)

    for text in _walk_strings(fixture):
        assert "http://" not in text.lower() and "https://" not in text.lower(), text


# ------------------------------------------------------------------ cases & replay


def test_cases_structure_distinct_expected_observed_and_full_coverage() -> None:
    """Every case keeps input, expected, and observed distinct and covers all 8 NFRs."""
    fixture = _load_fixture()
    cases = fixture["cases"]
    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id"
    assert {c["kind"] for c in cases} == ALLOWED_KINDS

    covered_nfrs: set[str] = set()
    for case in cases:
        cid = case["case_id"]
        assert case["kind"] in ALLOWED_KINDS, cid
        assert set(("case_id", "kind", "requirement_ids", "description", "input", "expected", "observed")) <= case.keys(), cid
        assert case["requirement_ids"], cid
        covered_nfrs.update(case["requirement_ids"])

        pre = case["input"]["preconditions"]
        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid

        assert case["expected"] is not case["observed"], cid
        assert case["expected"]["live_pass"] is False, cid
        assert case["observed"]["live_pass"] is False, cid
        assert case["observed"]["status_note"] == "synthetic_offline_replay_only_not_live_pass", cid

    all_nfrs = {r["id"] for r in fixture["requirements"]}
    assert covered_nfrs == all_nfrs


def test_replay_all_cases_and_match_expected_and_observed() -> None:
    """Deterministic offline replay of every case matches expected and observed outcomes."""
    fixture = _load_fixture()
    for case in fixture["cases"]:
        cid = case["case_id"]
        actual = _replay_case(fixture, case)
        expected = case["expected"]
        observed = case["observed"]

        for key, exp_val in expected.items():
            assert actual[key] == exp_val, f"{cid}.expected.{key}"
            assert observed[key] == exp_val, f"{cid}.observed.{key}"


def test_unknown_slos_never_treated_as_breach_and_threshold_boundaries() -> None:
    """Unknown SLOs stay open; agreed SLOs and version norms enforce exact boundaries."""
    fixture = _load_fixture()

    outage_open = _case_by_id(fixture, "NFR-002-OUTAGE-UNKNOWN-SLO-REMAINS-OPEN")
    assert outage_open["expected"]["status"] == "open"
    assert outage_open["expected"]["reason"] == "availability_slo_not_agreed"

    outage_breach = _case_by_id(fixture, "NFR-003-OUTAGE-AGREED-SLO-BREACH")
    assert outage_breach["expected"]["status"] == "breach"
    assert outage_breach["expected"]["availability_pct"] < 99.9

    outage_boundary = _case_by_id(fixture, "NFR-004-OUTAGE-AGREED-SLO-BOUNDARY-WITHIN")
    assert outage_boundary["expected"]["status"] == "within_slo"
    assert outage_boundary["expected"]["availability_pct"] == 99.9

    backlog_open = _case_by_id(fixture, "NFR-005-BACKLOG-UNKNOWN-SLO-REMAINS-OPEN")
    assert backlog_open["expected"]["status"] == "open"
    assert backlog_open["expected"]["reason"] == "backlog_slo_not_agreed"

    backlog_ceiling = _case_by_id(fixture, "NFR-007-BACKLOG-AGREED-SLO-THRESHOLD-BOUNDARY")
    assert backlog_ceiling["expected"]["status"] == "breach"

    backlog_under = _case_by_id(fixture, "NFR-008-BACKLOG-BELOW-THRESHOLD-WITHIN-SLO")
    assert backlog_under["expected"]["status"] == "within_slo"

    rollback_open = _case_by_id(fixture, "NFR-017-ROLLBACK-UNKNOWN-SLO-REMAINS-OPEN")
    assert rollback_open["expected"]["status"] == "open"
    assert rollback_open["expected"]["reason"] == "rollback_slo_not_agreed"
    # Confirm an agreed 30m SLO flags the same 35m rollback as a breach, while 29m stays within_slo.
    assert _trace_rollback(35, 30)["status"] == "breach"
    assert _trace_rollback(29, 30)["status"] == "within_slo"

    skew_ok = _case_by_id(fixture, "NFR-009-VERSION-SKEW-WITHIN-NORM")
    skew_bad_collector = _case_by_id(fixture, "NFR-010-VERSION-SKEW-COLLECTOR-UNSUPPORTED")
    skew_bad_schema = _case_by_id(fixture, "NFR-011-VERSION-SKEW-SCHEMA-UNSUPPORTED")
    assert skew_ok["expected"]["status"] == "within_norm"
    assert skew_bad_collector["expected"]["failure_state"] == "unsupported_collector_version"
    assert skew_bad_schema["expected"]["failure_state"] == "unsupported_schema_version"


def test_three_collections_provenance_durability_and_platform_permission_boundaries() -> None:
    """Architectural isolation, provenance preservation, opt-in gate, and failure refusals hold."""
    fixture = _load_fixture()
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    assert "never destroy raw evidence" in three_collections

    cross_tenant = _case_by_id(fixture, "NFR-012-PRIVACY-CROSS-TENANT-READ-REFUSED")
    assert cross_tenant["expected"]["status"] == "refused"
    assert cross_tenant["expected"]["failure_state"] == "cross_tenant_read_forbidden"

    catalog_unit = _case_by_id(fixture, "NFR-013-PRIVACY-CATALOG-WRITE-UNIT-KEY-REFUSED")
    assert catalog_unit["expected"]["status"] == "refused"
    assert catalog_unit["expected"]["forbidden_keys_found"] == ["device_uuid", "tenant_id"]

    prov_ok = _case_by_id(fixture, "NFR-014-DIAGNOSTICS-PROVENANCE-AND-UNVERIFIED-EXPLICIT")
    assert prov_ok["expected"]["provenance_preserved"] is True
    assert prov_ok["expected"]["unverified_explicit"] is True
    assert prov_ok["expected"]["ack_stored_reconciled"] is True

    prov_missing = _case_by_id(fixture, "NFR-015-DIAGNOSTICS-MISSING-PROVENANCE-REFUSED")
    assert prov_missing["expected"]["status"] == "refused"
    assert prov_missing["expected"]["missing_envelope_fields"] == ["raw_value", "source_record_id"]

    dur_breach = _case_by_id(fixture, "NFR-016-DURABILITY-ACK-WITHOUT-STORE-BREACH")
    assert dur_breach["expected"]["status"] == "breach"
    assert dur_breach["expected"]["failure_state"] == "ack_without_stored_record"

    opt_in_gate = _case_by_id(fixture, "NFR-018-PASSIVE-DISCOVERY-COMPUTE-OPT-IN-GATE")
    assert opt_in_gate["expected"]["status"] == "refused"
    assert opt_in_gate["expected"]["failure_state"] == "compute_opt_in_required"
    assert opt_in_gate["expected"]["passive_discovery_permitted"] is True

    unsupported = _case_by_id(fixture, "NFR-019-UNSUPPORTED-PLATFORM-NOT-LIVE-PASS")
    assert unsupported["expected"]["status"] == "unsupported"
    assert unsupported["expected"]["live_pass"] is False

    denied = _case_by_id(fixture, "NFR-020-PERMISSION-DENIED-NOT-LIVE-PASS")
    assert denied["expected"]["status"] == "inaccessible"
    assert denied["expected"]["live_pass"] is False
