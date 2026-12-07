"""Offline contract tests for UAD-E03-WP15-T02 (#343) and UAD-E03-WP15-T02-ST01 (#385).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/health.json` against the agent health reporting
contract (`packages/uad_agent_health_reporting/agent_health_reporting.py`,
`docs/planning/e03/health.md`, and `docs/architecture/three-collections.md`):
- Minimized local health export containing only allowlisted report/collector
  fields (`REPORT_FIELDS`, `COLLECTOR_FIELDS`) and deterministic canonical JSON
- Seeded sentinel identifiers across host, user, serial, documentation IP,
  path, payload, error message, collector id, device ref, and auth placeholder
  never reach any exported report (`sentinels_found == []`)
- Clear distinction between `no_permission` (`asset_count is None`) and
  `no_assets` (`asset_count == 0`), plus `assets_found` and `not_run`
- Degraded mode meanings (`healthy`, `degraded`, `unavailable`), `draining`
  still counting as running, strict `>` threshold boundaries (`stale_after_seconds`,
  `backlog_high`), canonical `DEGRADED_REASONS` ordering, non-degrading
  `parse_error`, `unclassified` fallback for unknown error codes, and
  unregistered collector drop + count
- UTC offset normalization, fail-closed invalid input rejection (`HealthReportError`),
  and export refusal on unallowlisted fields
- ST01 separate `input`, `expected`, `failure_state`, and `observed` records,
  unsupported platform posture (`live_pass=False`), PostgreSQL three-collection
  boundaries (`user_data`, `hardware_catalog`, `software_catalog`), explicit
  unverified fields, preserved source lineage, and separate compute opt-in gating
- Compatibility with parent T01 fixture (`tests/fixtures/planning/e03/agent-health-reporting.json`)
  and negative controls catching weakened redaction/permission/boundary invariants.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "health.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-health-reporting.json"
PARENT_MODULE_PATH = (
    ROOT / "packages" / "uad_agent_health_reporting" / "agent_health_reporting.py"
)
PARENT_TEST_PATH = (
    ROOT / "packages" / "uad_agent_health_reporting" / "tests" / "test_agent_health_reporting.py"
)
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "health.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP15-T02.md"
SUBTASK_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP15-T02-ST01.md"

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})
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
FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)
UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")
FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hardware_serial",
        "serial_number",
        "hostname",
    }
)


def _load_parent_module() -> Any:
    """Load the parent T01 agent_health_reporting module with sys.modules registered pre-exec."""
    packages_dir = str(ROOT / "packages")
    if packages_dir not in sys.path:
        sys.path.insert(0, packages_dir)
    mod_name = "uad_e03_wp15_t01_agent_health_reporting"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ahr = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_k, sub_s = _walk_keys_and_strings(value)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _assert_raises_health_error(fn: Any, *args: Any, **kwargs: Any) -> None:
    try:
        fn(*args, **kwargs)
    except ahr.HealthReportError:
        return
    raise AssertionError("expected HealthReportError, no exception raised")


def _replay_case(fixture: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """Deterministically replay one synthetic health acceptance case offline."""
    inp = case["input"]
    pre = inp["preconditions"]
    supported_platforms = set(fixture["preconditions"]["supported_platforms"])
    config = copy.deepcopy(fixture["preconditions"]["health_config"])
    sentinels = fixture["sentinels"]

    if pre["platform"] not in supported_platforms:
        return {
            "status": "unsupported",
            "failure_state": "unsupported_platform",
            "unsupported_platform": pre["platform"],
            "live_pass": False,
        }

    op = inp["operation"]

    if op == "build_and_export":
        report = ahr.build_health_report(copy.deepcopy(inp["raw_snapshot"]), config)
        exported_text = ahr.export_status(report)
        assert exported_text == ahr.export_status(
            ahr.build_health_report(copy.deepcopy(inp["raw_snapshot"]), config)
        ), "export must be deterministic"
        exported = json.loads(exported_text)
        assert set(exported) == set(ahr.REPORT_FIELDS)
        assert all(set(c) == set(ahr.COLLECTOR_FIELDS) for c in exported["collectors"])
        leaked = ahr.sentinels_found(exported_text, sentinels)
        assert not leaked, f"sentinels leaked into export: {leaked}"

        return {
            "contract_version": exported["contract_version"],
            "agent_version": exported["agent_version"],
            "generated_at": exported["generated_at"],
            "mode": exported["mode"],
            "degraded_reasons": exported["degraded_reasons"],
            "unregistered_collectors": exported["unregistered_collectors"],
            "collector_order": [c["collector_id"] for c in exported["collectors"]],
            "collectors": {c["collector_id"]: c for c in exported["collectors"]},
            "no_sentinels": len(leaked) == 0,
            "live_pass": False,
        }

    if op == "reject_invalid_snapshots":
        rejected = 0
        for entry in inp["invalid_snapshots"]:
            _assert_raises_health_error(
                ahr.build_health_report, copy.deepcopy(entry["snapshot"]), config
            )
            rejected += 1
        return {
            "error": "HealthReportError",
            "rejected_count": rejected,
            "report_produced": False,
            "live_pass": False,
        }

    if op == "export_refuses_extra_fields":
        base_report = ahr.build_health_report(copy.deepcopy(inp["raw_snapshot"]), config)

        bad_collector_report = copy.deepcopy(base_report)
        c_inj = inp["injected_collector_field"]
        bad_collector_report["collectors"][0][c_inj["key"]] = c_inj["value"]
        _assert_raises_health_error(ahr.export_status, bad_collector_report)

        bad_top_report = copy.deepcopy(base_report)
        r_inj = inp["injected_report_field"]
        bad_top_report[r_inj["key"]] = r_inj["value"]
        _assert_raises_health_error(ahr.export_status, bad_top_report)

        return {
            "collector_injection_error": "HealthReportError",
            "report_injection_error": "HealthReportError",
            "live_pass": False,
        }

    if op == "check_architectural_boundaries":
        arch = fixture["architectural_constraints"]
        obs = inp["user_data_observation"]
        has_envelope = CANONICAL_ENVELOPE_REQUIRED <= set(obs) and obs["raw_value"] is not None
        unverified_explicit = (
            obs.get("catalog_id") is None
            and obs.get("match_confidence") is None
            and bool(obs.get("unverified_fields"))
        )
        catalog_target = inp["target_collection"] in set(arch["catalog_schemas"])
        has_unit_key = any(
            k in inp["attempted_catalog_payload"] for k in ("device_id", "unit_serial_ref")
        )
        compute_refused = not bool(pre.get("compute_opt_in_granted"))
        return {
            "passive_health_permitted": bool(pre.get("passive_discovery_enabled")),
            "compute_participation_status": "refused" if compute_refused else "permitted",
            "compute_failure_state": "compute_opt_in_required" if compute_refused else None,
            "catalog_unit_write_status": "refused" if (catalog_target and has_unit_key) else "permitted",
            "catalog_failure_state": (
                "unit_identifier_forbidden_in_catalog" if (catalog_target and has_unit_key) else None
            ),
            "user_data_lineage_preserved": has_envelope,
            "unverified_fields_explicit": unverified_explicit,
            "live_pass": False,
        }

    raise AssertionError(f"Unhandled operation in {case['case_id']}: {op}")


# ------------------------------------------------------------------ layout & hygiene


def test_deliverable_paths_and_no_package_init_files() -> None:
    """Deliverables and upstream contracts exist without stray __init__.py files."""
    for path in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        WORK_ITEM_PATH,
        SUBTASK_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_synthetic_safety_and_secrets() -> None:
    """Fixture declares synthetic metadata, seeds all sentinels, and has zero secrets/URLs."""
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not UNDASHED_HEX_RE.search(raw_text)

    fixture = json.loads(raw_text)
    assert fixture["fixture_id"] == "uad.e03.health.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == ahr.CONTRACT_VERSION_STR
    assert fixture["work_item"] == "UAD-E03-WP15-T02"
    assert fixture["issue"] == 343
    assert fixture["parent"] == {"id": "UAD-E03-WP15", "issue": 109}
    assert fixture["parent_implementation"] == {
        "id": "UAD-E03-WP15-T01",
        "issue": 342,
        "package": "uad_agent_health_reporting",
        "module": "packages/uad_agent_health_reporting/agent_health_reporting.py",
    }
    assert fixture["subtask"] == {"id": "UAD-E03-WP15-T02-ST01", "issue": 385}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["credentials_present"] is False

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS
    assert not overlap, f"forbidden credential/telemetry keys: {sorted(overlap)}"
    for text in strings:
        lower = text.lower()
        assert "http://" not in lower and "https://" not in lower, text

    sentinels = fixture["sentinels"]
    assert len(sentinels) >= 9
    inputs_blob = json.dumps([c["input"] for c in fixture["cases"]])
    missing_sentinels = [s for s in sentinels if s not in inputs_blob]
    assert not missing_sentinels, f"unseeded sentinels: {missing_sentinels}"


def test_architectural_constraints_and_unsupported_boundaries() -> None:
    """Three-collections isolation, compute opt-in gate, and unsupported boundaries are explicit."""
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["supported_platforms"] == ["linux", "darwin", "windows"]
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["local_health_export_excludes_user_and_source_payloads"] is True

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections

    unsupported = fixture["unsupported_platforms_or_permissions"]
    for key in (
        "unsupported_host_platform",
        "collector_source_permission_denied",
        "live_host_telemetry_or_credentials",
        "compute_participation_without_separate_opt_in",
        "unregistered_collector_export",
    ):
        assert isinstance(unsupported[key], str) and unsupported[key], key


# ------------------------------------------------------------------ cases & replay


def test_cases_record_separate_input_expected_failure_and_observed() -> None:
    """Every case keeps input, expected, failure_state, and observed separate."""
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert len(cases) == 13
    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id"
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

    required = {
        "case_id",
        "classification",
        "description",
        "input",
        "expected",
        "failure_state",
        "observed",
    }
    for case in cases:
        cid = case["case_id"]
        assert required <= set(case.keys()), cid
        assert case["classification"] in ALLOWED_CLASSIFICATIONS, cid
        assert case["input"]["preconditions"]["synthetic_only"] is True, cid
        assert case["input"]["preconditions"]["live_operations"] is False, cid
        assert case["expected"] is not case["observed"], cid
        assert case["expected"]["live_pass"] is False, cid
        assert case["observed"]["live_pass"] is False, cid
        assert case["observed"]["offline_verification"] is True, cid
        assert case["observed"]["status_note"] == "synthetic_offline_replay_only_not_live_pass", cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid


def test_replay_all_health_cases_match_expected_and_observed() -> None:
    """Deterministic offline replay of all 13 cases matches expected and observed outcomes."""
    fixture = _load_fixture()
    for case in fixture["cases"]:
        cid = case["case_id"]
        actual = _replay_case(fixture, case)
        expected = case["expected"]
        observed = case["observed"]

        for key, exp_val in expected.items():
            if key == "collectors":
                for col_id, col_fields in exp_val.items():
                    for c_key, c_val in col_fields.items():
                        assert actual["collectors"][col_id][c_key] == c_val, f"{cid}.{col_id}.{c_key}"
                        assert observed["collectors"][col_id][c_key] == c_val, f"{cid}.obs.{col_id}.{c_key}"
            else:
                assert actual[key] == exp_val, f"{cid}.expected.{key}"
                if key != "live_pass":
                    assert observed[key] == exp_val, f"{cid}.observed.{key}"


def test_no_permission_distinguished_from_no_assets() -> None:
    """permission_denied produces no_permission with asset_count=None, never 0."""
    fixture = _load_fixture()
    case = _case_by_id(fixture, "HLT-T02-003-NO-PERMISSION-VS-NO-ASSETS")
    actual = _replay_case(fixture, case)
    gpu = actual["collectors"]["gpu"]
    usb = actual["collectors"]["usb"]
    assert gpu["outcome"] == "no_permission"
    assert gpu["asset_count"] is None
    assert usb["outcome"] == "no_assets"
    assert usb["asset_count"] == 0
    assert actual["mode"] == "degraded"
    assert actual["degraded_reasons"] == ["permission_denied"]


def test_sentinel_redaction_and_unregistered_collector_drop() -> None:
    """Seeded sentinels are never exported and unregistered collectors are dropped and counted."""
    fixture = _load_fixture()
    redaction_case = _case_by_id(fixture, "HLT-T02-004-SENTINEL-REDACTION-AND-PARSE-ERROR")
    res_redact = _replay_case(fixture, redaction_case)
    assert res_redact["mode"] == "healthy"
    assert res_redact["no_sentinels"] is True
    assert res_redact["collectors"]["cpu"]["errors"] == {"parse_error": 1}

    unreg_case = _case_by_id(fixture, "HLT-T02-005-UNREGISTERED-COLLECTOR-AND-UNCLASSIFIED-ERROR")
    res_unreg = _replay_case(fixture, unreg_case)
    assert res_unreg["mode"] == "degraded"
    assert res_unreg["degraded_reasons"] == ["unregistered_collector"]
    assert res_unreg["unregistered_collectors"] == 1
    assert res_unreg["collector_order"] == ["cpu"]
    assert res_unreg["collectors"]["cpu"]["errors"] == {"unclassified": 1}
    assert res_unreg["no_sentinels"] is True


def test_thresholds_timezone_unavailable_and_fail_closed() -> None:
    """Boundary thresholds, UTC normalization, unavailable mode, and fail-closed guards hold."""
    fixture = _load_fixture()

    exact = _replay_case(fixture, _case_by_id(fixture, "HLT-T02-006-STALE-AND-BACKLOG-EXACT-BOUNDARY"))
    assert exact["mode"] == "healthy"
    assert exact["degraded_reasons"] == []

    over = _replay_case(fixture, _case_by_id(fixture, "HLT-T02-007-STALE-BACKLOG-AND-TRANSPORT-OVER-LIMIT"))
    assert over["mode"] == "degraded"
    assert over["degraded_reasons"] == ["stale_success", "backlog_high", "transport_failing"]

    unavail = _replay_case(fixture, _case_by_id(fixture, "HLT-T02-008-UNAVAILABLE-NOTHING-RUNNING-AND-NOT-RUN"))
    assert unavail["mode"] == "unavailable"
    assert unavail["collectors"]["gpu"]["outcome"] == "not_run"
    assert unavail["collectors"]["gpu"]["asset_count"] is None

    tz = _replay_case(fixture, _case_by_id(fixture, "HLT-T02-009-TIMEZONE-NORMALIZED-TO-UTC"))
    assert tz["generated_at"] == "2026-07-10T12:00:00Z"
    assert tz["collectors"]["cpu"]["last_success_at"] == "2026-07-10T11:55:00Z"

    invalid = _replay_case(fixture, _case_by_id(fixture, "HLT-T02-010-FAIL-CLOSED-INVALID-INPUTS"))
    assert invalid["rejected_count"] == 7
    assert invalid["report_produced"] is False

    refuse = _replay_case(fixture, _case_by_id(fixture, "HLT-T02-011-EXPORT-REFUSES-UNALLOWLISTED-FIELD"))
    assert refuse["collector_injection_error"] == "HealthReportError"
    assert refuse["report_injection_error"] == "HealthReportError"


def test_parent_t01_fixture_compatibility_and_doc_parity() -> None:
    """All parent T01 fixture cases remain valid and docs/planning/e03/health.md aligns."""
    t01 = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    cfg = t01["config"]
    t01_sentinels = t01["sentinels"]

    for case in t01["cases"]:
        if "input" in case:
            report = ahr.build_health_report(copy.deepcopy(case["input"]), cfg)
            text = ahr.export_status(report)
            assert not ahr.sentinels_found(text, t01_sentinels), case["case_id"]
            assert report["mode"] == case["expected"]["mode"], case["case_id"]
        else:
            for bad in case["invalid_inputs"]:
                _assert_raises_health_error(ahr.build_health_report, copy.deepcopy(bad), cfg)

    doc = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for term in (
        "no_permission",
        "no_assets",
        "HealthReportError",
        "unregistered_collectors",
        "unclassified",
    ):
        assert term in doc, term


# ------------------------------------------------------------------ negative controls


def test_negative_controls_detect_weakened_health_invariants() -> None:
    """Weakened redaction, permission, registry, or boundary logic must fail the fixture."""
    fixture = _load_fixture()
    config = copy.deepcopy(fixture["preconditions"]["health_config"])
    sentinels = fixture["sentinels"]

    # 1. Leaking error message breaks sentinel redaction check
    redact_case = _case_by_id(fixture, "HLT-T02-004-SENTINEL-REDACTION-AND-PARSE-ERROR")
    orig_collector = ahr._collector

    def leaky_collector(raw: dict[str, Any], now: Any, cfg: dict[str, Any]) -> dict[str, Any]:
        result = orig_collector(raw, now, cfg)
        result["errors"] = {e.get("message", ""): 1 for e in raw.get("errors", [])} or result["errors"]
        return result

    ahr._collector = leaky_collector
    try:
        leaked_report = ahr.build_health_report(copy.deepcopy(redact_case["input"]["raw_snapshot"]), config)
        assert ahr.sentinels_found(ahr.export_status(leaked_report), sentinels)
    finally:
        ahr._collector = orig_collector

    # 2. Reporting permission_denied as asset_count=0 breaks no_permission vs no_assets
    perm_case = _case_by_id(fixture, "HLT-T02-003-NO-PERMISSION-VS-NO-ASSETS")
    orig_outcome = ahr._outcome

    def collapse_permission_to_zero(raw: dict[str, Any], errors: dict[str, int]) -> tuple[str, int | None]:
        if errors.get("permission_denied"):
            return "no_assets", 0
        return orig_outcome(raw, errors)

    ahr._outcome = collapse_permission_to_zero
    try:
        bad_perm = _replay_case(fixture, perm_case)
        assert bad_perm["collectors"]["gpu"]["outcome"] != perm_case["expected"]["collectors"]["gpu"]["outcome"]
        assert bad_perm["collectors"]["gpu"]["asset_count"] != perm_case["expected"]["collectors"]["gpu"]["asset_count"]
    finally:
        ahr._outcome = orig_outcome

    # 3. Treating unregistered sentinel collector as registered leaks sentinel into export
    unreg_case = _case_by_id(fixture, "HLT-T02-005-UNREGISTERED-COLLECTOR-AND-UNCLASSIFIED-ERROR")
    permissive_cfg = copy.deepcopy(config)
    permissive_cfg["registered_collectors"].append("SENTINEL-COLLECTOR-fake-d30b84")
    leaked_unreg = ahr.build_health_report(
        copy.deepcopy(unreg_case["input"]["raw_snapshot"]), permissive_cfg
    )
    assert ahr.sentinels_found(ahr.export_status(leaked_unreg), sentinels)

    # 4. Exact boundary (3600s, 1000 backlog) stays healthy; exceeding by 1 triggers degraded
    boundary_case = _case_by_id(fixture, "HLT-T02-006-STALE-AND-BACKLOG-EXACT-BOUNDARY")
    tight_cfg = copy.deepcopy(config)
    tight_cfg["stale_after_seconds"] = 3599
    tight_cfg["backlog_high"] = 999
    over_tight = ahr.build_health_report(
        copy.deepcopy(boundary_case["input"]["raw_snapshot"]), tight_cfg
    )
    assert over_tight["mode"] == "degraded"
    assert over_tight["degraded_reasons"] == ["stale_success", "backlog_high"]
