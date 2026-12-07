"""Offline stdlib-only contract verification suite for UAD-E12-WP18-T01-ST02 (#938).

Verifies the Data quality validation contract (``docs/architecture/contracts/e12-18-quality-rules.md``)
and parent T01 implementation (``services/ingest/quality/rules/quality_rules.py``, #910)
against the sibling ST01 synthetic fixtures (``tests/fixtures/uad/e12/quality/rules/``, #937)
and parent T01 golden fixture (``services/ingest/quality/rules/quality-rules-fixtures.json``).

Package-specific invariant:
  Unknown, missing and invalid remain separately counted; threshold policy does
  not drop evidence.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network, synthetic data only. Records explicit unexercised capabilities without
mutating existing parent code or fixtures.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]

WORK_ITEM_ID = "UAD-E12-WP18-T01-ST02"
ISSUE_NUMBER = 938
PARENT_WORK_ITEM_ID = "UAD-E12-WP18-T01"
PARENT_ISSUE_NUMBER = 910
SIBLING_WORK_ITEM_ID = "UAD-E12-WP18-T01-ST01"
SIBLING_ISSUE_NUMBER = 937
PACKAGE_INVARIANT = (
    "Unknown, missing and invalid remain separately counted; "
    "threshold policy does not drop evidence."
)

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e12" / "quality" / "rules"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e12_wp18_st01_data_quality_validation.py"

PARENT_DIR = ROOT / "services" / "ingest" / "quality" / "rules"
PARENT_MODULE_PATH = PARENT_DIR / "quality_rules.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "quality-rules-fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_ingest_quality_rules.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e12-18-quality-rules.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ENVELOPE_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP18-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP18-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E12-WP18-T01-ST02.md"


def _load_quality_rules_module() -> Any:
    """Load parent T01 quality_rules.py via spec_from_file_location, registering sys.modules first."""
    module_name = "e12_wp18_st02_quality_rules"
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


qr = _load_quality_rules_module()

ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CASES_BY_ID: dict[str, dict[str, Any]] = {c["case_id"]: c for c in ST01_CASES}
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
ST01_CONTROLS_BY_ID: dict[str, dict[str, Any]] = {c["control_id"]: c for c in ST01_CONTROLS}

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-POSTGRES-THREE-COLLECTION-PERSISTENCE",
        "area": "PostgreSQL user_data / hardware_catalog / software_catalog isolation",
        "detail": (
            "quality_rules.publish_report executes strictly in memory over synthetic dicts; "
            "live PostgreSQL persistence, unit-specific user_data scoping, and access controls "
            "are not wired or exercised offline."
        ),
    },
    {
        "capability_id": "UNEXERCISED-UPSTREAM-ENVELOPE-SCHEMA-AND-UUID-VALIDATION",
        "area": "schemas/observations/v1.json & E12-WP04 envelope validation (#857)",
        "detail": (
            "quality_rules.py verifies presence of the 12 REQUIRED_FIELDS plus timestamp and "
            "collector_version checks, but assumes upstream E12-WP04 enforces UUID formats, "
            "schema_version='1.0.0', match_confidence bounds [0,1], catalog_id/confidence "
            "implication, source_id validity, and additionalProperties=false."
        ),
    },
    {
        "capability_id": "UNEXERCISED-OMITTED-INGESTED-AT-AND-MISSING-TIMES-SCOPE",
        "area": "quality_rules._assess_observation (ingested_at omission vs missing_times)",
        "detail": (
            "ST01 exercises omitted observed_at and null ingested_at, but never omits the "
            "ingested_at key itself; missing_times strictly tracks observed_at is None."
        ),
    },
    {
        "capability_id": "UNEXERCISED-NONLIST-NORMALIZED-VALUE-AND-UNNAMED-FALLBACK",
        "area": "quality_rules._normalized_fields / _assess_observation(field_name='unnamed')",
        "detail": (
            "ST01 fixtures always supply normalized_value as a list of dicts with explicit "
            "field_name; non-list normalized_value (empty list fallback), missing field_name "
            "('unnamed' fallback), and same-observation duplicate field_name overwriting "
            "are unexercised by ST01 fixtures."
        ),
    },
    {
        "capability_id": "UNEXERCISED-CONFLICT-PLUS-UNIT-CONFLICT-EXCEEDING-TOTAL",
        "area": "quality_rules.publish_report (consistent = total - unresolved_conflicts - unit_conflicts)",
        "detail": (
            "ST01 fixtures keep unresolved_conflicts + unit_conflicts <= observation_count "
            "(minimum consistent=0 in ST01-QR-002); buckets where combined conflict counts "
            "exceed observation_count (producing consistent < 0) are unexercised by ST01."
        ),
    },
    {
        "capability_id": "UNEXERCISED-LIVE-COLLECTORS-AND-PASSIVE-OPT-IN",
        "area": "BOINC / Folding@home / osquery transport & passive-to-compute opt-in",
        "detail": (
            "Contract verification runs 100% offline with sockets disabled and synthetic "
            "fixtures only; live device telemetry and passive opt-in gating are excluded."
        ),
    },
)


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return the verified list of capabilities outside ST01/T01 offline execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def _make_synthetic_observation(
    *,
    source_id: str = "boinc",
    source_record_id: str = "synthetic-st02-example-001",
    collector_version: str = "1.0.0",
    observed_at: Any = "2026-06-05T10:00:00Z",
    ingested_at: Any = "2026-06-05T10:00:01Z",
    field_name: str = "memory",
    value: Any = 17179869184,
    value_state: str = "observed",
    unit: str = "bytes",
    quality_state: str = "observed",
) -> dict[str, Any]:
    return {
        "source_id": source_id,
        "source_record_id": source_record_id,
        "device_id": "99999999-9999-4999-8999-999999999999",
        "observation_id": "30000001-1111-4111-8111-111111111111",
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "collector_version": collector_version,
        "schema_version": "1.0.0",
        "raw_value": {"kind": "hardware", "synthetic_marker": "st02-example-probe"},
        "normalized_value": [
            {
                "field_name": field_name,
                "value": value,
                "value_state": value_state,
                "unit": unit,
            }
        ],
        "catalog_id": None,
        "match_confidence": None,
        "quality": {"state": quality_state},
    }


# --- 1. Contract layout, traceability, stdlib-only & synthetic safety --------------------------


def test_contract_artifacts_layout_and_synthetic_boundaries() -> None:
    """Verify all required contract artifacts, non-package directories, and synthetic labeling."""
    for path in (
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ENVELOPE_SCHEMA_PATH,
        PARENT_MODULE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TEST_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.exists(), f"Missing expected artifact: {path}"

    # Repo directory conventions: no __init__.py in tests/contracts/ or fixture dirs.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "docs" / "__init__.py").exists()
    assert not (ROOT / "schemas" / "__init__.py").exists()

    # Globally unique basename for this ST02 contract test file.
    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches

    # Synthetic fixture metadata checks.
    for data in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert data["issue"] == SIBLING_ISSUE_NUMBER
        assert data["work_item"] == SIBLING_WORK_ITEM_ID
        assert data["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert data["contract_version"] == "1.0.0"
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False

    assert all(c.get("synthetic") is True for c in ST01_CASES)
    assert all(c.get("synthetic") is True for c in ST01_CONTROLS)
    assert len({c["case_id"] for c in ST01_CASES}) == len(ST01_CASES)
    assert len({c["control_id"] for c in ST01_CONTROLS}) == len(ST01_CONTROLS)

    # Scan fixture files and test files for accidental secret-like patterns.
    for text_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH, Path(__file__)):
        text = text_path.read_text(encoding="utf-8")
        if text_path != Path(__file__):
            for pat in SECRET_PATTERNS:
                assert pat.search(text) is None, f"Secret pattern {pat.pattern} matched in {text_path}"


def test_contract_doc_schema_and_stdlib_only_alignment() -> None:
    """Verify contract document, envelope v1 schema, and stdlib-only imports align with quality_rules."""
    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "1.0.0",
        "publish_report",
        "source_id/collector_version",
        "missing",
        "unknown",
        "invalid",
        "missing_times",
        "unit_conflicts",
        "unresolved_conflicts",
        "below_threshold",
        "evidence_dropped",
    ):
        assert token in contract_doc, f"Contract doc missing '{token}'"

    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in st02_prompt

    envelope_schema = json.loads(ENVELOPE_SCHEMA_PATH.read_text(encoding="utf-8"))
    assert tuple(envelope_schema["required"]) == qr.REQUIRED_FIELDS
    assert set(qr.TIMESTAMP_FIELDS) <= set(qr.REQUIRED_FIELDS)

    # Verify quality_rules.py uses Python stdlib only via AST import inspection.
    tree = ast.parse(PARENT_MODULE_PATH.read_text(encoding="utf-8"))
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".")[0])
    assert imported_roots <= sys.stdlib_module_names, imported_roots


# --- 2. Positive cases: ST01 fixture cases & parent T01 golden fixture -------------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["case_id"] for c in ST01_CASES])
def test_st01_positive_cases_against_parent_module(case: dict[str, Any]) -> None:
    """Execute every ST01 fixture case against parent T01 quality_rules.publish_report."""
    observations = copy.deepcopy(case["observations"])
    before = copy.deepcopy(observations)
    thresholds = case["thresholds"]

    report = qr.publish_report(
        observations,
        completeness_threshold=thresholds["completeness_threshold"],
        validity_threshold=thresholds["validity_threshold"],
        consistency_threshold=thresholds["consistency_threshold"],
    )

    assert report == case["expected"], case["case_id"]
    assert observations == before, f"{case['case_id']}: input observations mutated"

    # Cross-check structural invariants on every bucket.
    assert report["total_observations"] == len(observations)
    assert sum(b["observation_count"] for b in report["by_source_version"].values()) == len(observations)
    assert list(report["by_source_version"]) == sorted(report["by_source_version"])
    for key, bucket in report["by_source_version"].items():
        assert key == f"{bucket['source_id']}/{bucket['collector_version']}"
        assert bucket["evidence_dropped"] == 0

    # Determinism check.
    repeat = qr.publish_report(
        observations,
        completeness_threshold=thresholds["completeness_threshold"],
        validity_threshold=thresholds["validity_threshold"],
        consistency_threshold=thresholds["consistency_threshold"],
    )
    assert repeat == report


def test_parent_t01_golden_fixture_and_st01_golden_alignment() -> None:
    """Verify parent T01 golden fixture passes and aligns with ST01 golden report structure."""
    observations = copy.deepcopy(PARENT_FIXTURE_DATA["observations"])
    before = copy.deepcopy(observations)

    report = qr.publish_report(observations)
    assert observations == before
    assert report["contract_version"] == PARENT_FIXTURE_DATA["contract_version"] == "1.0.0"
    assert report["total_observations"] == len(observations) == 5

    bucket = report["by_source_version"]["boinc/1.0.0"]
    for key, expected_val in PARENT_FIXTURE_DATA["expected"]["boinc/1.0.0"].items():
        assert bucket[key] == expected_val, f"parent golden {key}: {bucket[key]} != {expected_val}"

    # Verify ST01 golden report reproduces the same golden signals (missing times, unit conflicts,
    # unresolved conflicts, separate missing/unknown/invalid, and evidence_dropped == 0).
    st01_golden = ST01_CASES_BY_ID["ST01-QR-001-GOLDEN-QUALITY-REPORT"]["expected"]["by_source_version"]["boinc/1.0.0"]
    for shared_metric in (
        "observation_count",
        "complete",
        "valid",
        "consistent",
        "missing_count",
        "unknown_count",
        "invalid_count",
        "missing_times",
        "unit_conflicts",
        "unresolved_conflicts",
        "below_threshold",
        "evidence_dropped",
    ):
        assert bucket[shared_metric] == st01_golden[shared_metric], shared_metric


# --- 3. Negative controls from ST01 ------------------------------------------------------------


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_against_parent_module(control: dict[str, Any]) -> None:
    """Verify every ST01 negative control against parent T01 quality_rules.publish_report."""
    op = control["operation"]
    expected = control["expected"]

    if op == "immutability_check":
        observations = copy.deepcopy(control["observations"])
        before = copy.deepcopy(observations)
        thresholds = control["thresholds"]
        report = qr.publish_report(
            observations,
            completeness_threshold=thresholds["completeness_threshold"],
            validity_threshold=thresholds["validity_threshold"],
            consistency_threshold=thresholds["consistency_threshold"],
        )
        assert expected["must_not_mutate_input"] is True
        assert observations == before
        assert [obs["observed_at"] for obs in observations] == expected["observed_at_must_remain"]
        assert [obs["normalized_value"][0]["unit"] for obs in observations] == expected["units_must_remain"]
        assert [obs["quality"]["state"] for obs in observations] == expected["quality_states_must_remain"]
        assert report["total_observations"] == len(observations)

    elif op == "strict_threshold_no_drop":
        observations = copy.deepcopy(control["observations"])
        before = copy.deepcopy(observations)
        thresholds = control["thresholds"]
        report = qr.publish_report(
            observations,
            completeness_threshold=thresholds["completeness_threshold"],
            validity_threshold=thresholds["validity_threshold"],
            consistency_threshold=thresholds["consistency_threshold"],
        )
        assert observations == before
        bucket = report["by_source_version"][expected["bucket"]]
        for key in (
            "below_threshold",
            "evidence_dropped",
            "observation_count",
            "missing_count",
            "unknown_count",
            "unresolved_conflicts",
        ):
            assert bucket[key] == expected[key], f"{control['control_id']} {key}"
        assert report["total_observations"] == expected["total_observations"]

    elif op == "state_separation_check":
        observations = copy.deepcopy(control["observations"])
        report = qr.publish_report(observations)
        bucket = report["by_source_version"][expected["bucket"]]
        for key in (
            "observation_count",
            "missing_count",
            "unknown_count",
            "invalid_count",
            "complete",
            "valid",
            "missing_times",
            "evidence_dropped",
        ):
            assert bucket[key] == expected[key], f"{control['control_id']} {key}"
        assert bucket["missing_count"] > 0
        assert bucket["unknown_count"] > 0
        assert bucket["invalid_count"] > 0

    elif op == "timestamp_validation_control":
        for bad_ts in control["bad_timestamps"]:
            obs = copy.deepcopy(control["base_observation"])
            obs["observed_at"] = bad_ts
            before = copy.deepcopy(obs)
            report = qr.publish_report([obs])
            bucket = report["by_source_version"][expected["bucket"]]
            assert bucket["valid"] == expected["valid"], f"bad_ts={bad_ts!r}"
            assert bucket["invalid_count"] == expected["invalid_count"], f"bad_ts={bad_ts!r}"
            assert bucket["missing_times"] == expected["missing_times"], f"bad_ts={bad_ts!r}"
            assert bucket["unknown_count"] == expected["unknown_count"], f"bad_ts={bad_ts!r}"
            assert bucket["evidence_dropped"] == expected["evidence_dropped"]
            assert obs == before

    elif op == "cross_bucket_isolation":
        observations = copy.deepcopy(control["observations"])
        report = qr.publish_report(observations)
        assert list(report["by_source_version"]) == expected["buckets"]
        for bucket_key in expected["buckets"]:
            bucket = report["by_source_version"][bucket_key]
            assert bucket["unit_conflicts"] == expected["unit_conflicts_per_bucket"]
            assert bucket["consistent"] == expected["consistent_per_bucket"]
            assert bucket["below_threshold"] is expected["below_threshold_per_bucket"]

    elif op == "conflict_state_isolation":
        observations = copy.deepcopy(control["observations"])
        report = qr.publish_report(observations)
        bucket = report["by_source_version"][expected["bucket"]]
        for key in (
            "observation_count",
            "unresolved_conflicts",
            "consistent",
            "below_threshold",
            "evidence_dropped",
        ):
            assert bucket[key] == expected[key], f"{control['control_id']} {key}"

    elif op == "order_invariance":
        forward = copy.deepcopy(control["observations"])
        reversed_obs = list(reversed(copy.deepcopy(control["observations"])))
        report_forward = qr.publish_report(forward)
        report_reversed = qr.publish_report(reversed_obs)
        assert expected["must_be_order_invariant"] is True
        assert report_forward == report_reversed
        assert list(report_forward["by_source_version"]) == expected["sorted_bucket_keys"]

    elif op == "collector_version_validation":
        for bad_version in control["bad_collector_versions"]:
            obs = copy.deepcopy(control["base_observation"])
            obs["collector_version"] = bad_version
            report = qr.publish_report([obs])
            assert len(report["by_source_version"]) == 1
            bucket = next(iter(report["by_source_version"].values()))
            for key, value in expected.items():
                assert bucket[key] == value, f"bad_version={bad_version!r} {key}"

    else:
        pytest.fail(f"Unhandled negative control operation: {op}")


# --- 4. Package-specific invariant verification ------------------------------------------------


def test_invariant_unknown_missing_and_invalid_remain_separately_counted() -> None:
    """Verify ST02 invariant part 1: missing, unknown, and invalid counts never merge."""
    missing_report = qr.publish_report(ST01_CASES_BY_ID["ST01-QR-003-MISSING-FIELDS-ONLY"]["observations"])
    missing_bucket = missing_report["by_source_version"]["fah/8.3.0"]
    assert missing_bucket["missing_count"] == 3
    assert missing_bucket["unknown_count"] == 0
    assert missing_bucket["invalid_count"] == 0
    assert missing_bucket["complete"] == 0
    assert missing_bucket["valid"] == 1

    unknown_report = qr.publish_report(ST01_CASES_BY_ID["ST01-QR-004-UNKNOWN-STATES-ONLY"]["observations"])
    unknown_bucket = unknown_report["by_source_version"]["fah/8.3.0"]
    assert unknown_bucket["missing_count"] == 0
    assert unknown_bucket["unknown_count"] == 4
    assert unknown_bucket["invalid_count"] == 0
    assert unknown_bucket["complete"] == 1
    assert unknown_bucket["valid"] == 1
    assert unknown_bucket["missing_times"] == 1

    invalid_report = qr.publish_report(ST01_CASES_BY_ID["ST01-QR-005-INVALID-FIELDS-ONLY"]["observations"])
    invalid_bucket = invalid_report["by_source_version"]["osquery/   "]
    assert invalid_bucket["missing_count"] == 0
    assert invalid_bucket["unknown_count"] == 0
    assert invalid_bucket["invalid_count"] == 3
    assert invalid_bucket["complete"] == 1
    assert invalid_bucket["valid"] == 0

    # Absent observed_at key records missing + unknown + missing_times, never invalid, never invented.
    absent_time_obs = copy.deepcopy(
        ST01_CASES_BY_ID["ST01-QR-006-ABSENT-OBSERVED-AT-COUNTS-MISSING-AND-UNKNOWN"]["observations"]
    )
    absent_report = qr.publish_report(absent_time_obs)
    absent_bucket = absent_report["by_source_version"]["boinc/1.2.0"]
    assert absent_bucket["missing_count"] == 1
    assert absent_bucket["unknown_count"] == 1
    assert absent_bucket["invalid_count"] == 0
    assert absent_bucket["missing_times"] == 1
    assert "observed_at" not in absent_time_obs[0]

    # Combined control NC-QR-003 keeps all three counts non-zero and independent.
    combined_report = qr.publish_report(
        ST01_CONTROLS_BY_ID["NC-QR-003-UNKNOWN-MISSING-INVALID-NEVER-MERGED"]["observations"]
    )
    combined_bucket = combined_report["by_source_version"]["fah/8.3.0"]
    assert combined_bucket["missing_count"] == 2
    assert combined_bucket["unknown_count"] == 2
    assert combined_bucket["invalid_count"] == 1
    assert combined_bucket["missing_times"] == 1
    assert combined_bucket["evidence_dropped"] == 0


def test_invariant_threshold_policy_never_drops_evidence() -> None:
    """Verify ST02 invariant part 2: thresholds toggle below_threshold only, never dropping counts."""
    golden_obs = copy.deepcopy(ST01_CASES_BY_ID["ST01-QR-001-GOLDEN-QUALITY-REPORT"]["observations"])
    # In ST01-QR-001: total=5, complete=5 (1.0), valid=4 (0.8), consistent=3 (0.6).
    threshold_sweep = [
        ((0.0, 0.0, 0.0), False),
        ((1.0, 0.8, 0.6), False),  # exact boundary equality must not trigger below_threshold
        ((1.0, 0.81, 0.6), True),  # validity 0.8 < 0.81 triggers flag
        ((1.0, 0.8, 0.61), True),  # consistency 0.6 < 0.61 triggers flag
        ((1.0, 1.0, 1.0), True),
    ]
    baseline_counts: dict[str, Any] | None = None
    for (c_th, v_th, s_th), expected_below in threshold_sweep:
        report = qr.publish_report(
            golden_obs,
            completeness_threshold=c_th,
            validity_threshold=v_th,
            consistency_threshold=s_th,
        )
        bucket = report["by_source_version"]["boinc/1.0.0"]
        assert report["total_observations"] == 5
        assert bucket["observation_count"] == 5
        assert bucket["evidence_dropped"] == 0
        assert bucket["below_threshold"] is expected_below
        counts_only = {k: v for k, v in bucket.items() if k != "below_threshold"}
        if baseline_counts is None:
            baseline_counts = counts_only
        else:
            assert counts_only == baseline_counts


# --- 5. Offline enforcement & isolated synthetic probes ----------------------------------------


def test_offline_zero_network_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prove the entire ST01 + T01 contract suite runs 100% offline with zero network calls."""

    def _forbid_network(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("Live network access is forbidden in data quality contract tests")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket.socket, "connect", _forbid_network)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid_network)

    for case in ST01_CASES:
        th = case["thresholds"]
        report = qr.publish_report(
            copy.deepcopy(case["observations"]),
            completeness_threshold=th["completeness_threshold"],
            validity_threshold=th["validity_threshold"],
            consistency_threshold=th["consistency_threshold"],
        )
        assert report == case["expected"], case["case_id"]

    parent_report = qr.publish_report(copy.deepcopy(PARENT_FIXTURE_DATA["observations"]))
    assert parent_report["total_observations"] == 5


def test_isolated_synthetic_probes_for_boundary_and_unexercised_paths() -> None:
    """Exercise boundary conditions on isolated synthetic observations without mutating ST01."""
    # 1. Explicit timezone offsets (+00:00, -05:30, Z) pass timestamp validation; blank fails.
    offset_obs = [
        _make_synthetic_observation(
            source_record_id="synthetic-st02-tz-1",
            observed_at="2026-06-05T10:00:00+00:00",
            ingested_at="2026-06-05T05:30:00-04:30",
        ),
        _make_synthetic_observation(
            source_record_id="synthetic-st02-tz-2",
            observed_at="2026-06-05T10:00:00Z",
            ingested_at="2026-06-05T10:00:01+02:00",
        ),
    ]
    tz_report = qr.publish_report(offset_obs)
    tz_bucket = tz_report["by_source_version"]["boinc/1.0.0"]
    assert tz_bucket["valid"] == 2
    assert tz_bucket["invalid_count"] == 0

    # 2. Omitted ingested_at increments missing_count and unknown_count, but not missing_times.
    omitted_ingested = _make_synthetic_observation(source_record_id="synthetic-st02-no-ingested")
    del omitted_ingested["ingested_at"]
    ing_report = qr.publish_report([omitted_ingested])
    ing_bucket = ing_report["by_source_version"]["boinc/1.0.0"]
    assert ing_bucket["missing_count"] == 1
    assert ing_bucket["unknown_count"] == 1
    assert ing_bucket["invalid_count"] == 0
    assert ing_bucket["missing_times"] == 0
    assert ing_bucket["complete"] == 0
    assert ing_bucket["evidence_dropped"] == 0

    # 3. Non-list normalized_value falls back safely to [] without raising or dropping evidence.
    dict_norm = _make_synthetic_observation(source_record_id="synthetic-st02-dict-norm")
    dict_norm["normalized_value"] = {"field_name": "memory", "value": 1024, "unit": "bytes"}
    dict_report = qr.publish_report([dict_norm])
    dict_bucket = dict_report["by_source_version"]["boinc/1.0.0"]
    assert dict_bucket["observation_count"] == 1
    assert dict_bucket["unit_conflicts"] == 0
    assert dict_bucket["evidence_dropped"] == 0

    # 4. Missing field_name in normalized_value item uses 'unnamed' fallback and detects unit conflict.
    unnamed_a = _make_synthetic_observation(source_record_id="synthetic-st02-unnamed-a")
    unnamed_a["normalized_value"] = [{"value": None, "value_state": "unknown", "unit": "bytes"}]
    unnamed_b = _make_synthetic_observation(source_record_id="synthetic-st02-unnamed-b")
    unnamed_b["normalized_value"] = [{"value": 1, "value_state": "observed", "unit": "gibibytes"}]
    unnamed_report = qr.publish_report([unnamed_a, unnamed_b])
    unnamed_bucket = unnamed_report["by_source_version"]["boinc/1.0.0"]
    assert unnamed_bucket["unknown_count"] == 1
    assert unnamed_bucket["unit_conflicts"] == 1
    assert unnamed_bucket["consistent"] == 1

    # 5. Arithmetic boundary: when unresolved_conflicts + unit_conflicts > observation_count,
    #    publish_report computes consistent = total - unresolved_conflicts - unit_conflicts (< 0)
    #    and preserves all evidence.
    conflict_a = _make_synthetic_observation(
        source_record_id="synthetic-st02-neg-consistent-a",
        unit="bytes",
        quality_state="conflicting",
    )
    conflict_b = _make_synthetic_observation(
        source_record_id="synthetic-st02-neg-consistent-b",
        unit="kibibytes",
        quality_state="conflicting",
    )
    neg_report = qr.publish_report([conflict_a, conflict_b])
    neg_bucket = neg_report["by_source_version"]["boinc/1.0.0"]
    assert neg_bucket["observation_count"] == 2
    assert neg_bucket["unresolved_conflicts"] == 2
    assert neg_bucket["unit_conflicts"] == 1
    assert neg_bucket["consistent"] == -1
    assert neg_bucket["below_threshold"] is True
    assert neg_bucket["evidence_dropped"] == 0


# --- 6. Explicit unexercised capabilities audit ------------------------------------------------


def test_unexercised_capabilities_inventory_is_accurate() -> None:
    """Verify explicit unexercised capabilities accurately describe ST01/T01 coverage gaps."""
    gaps = collect_unexercised_capabilities()
    gap_ids = {g["capability_id"] for g in gaps}
    expected_ids = {
        "UNEXERCISED-POSTGRES-THREE-COLLECTION-PERSISTENCE",
        "UNEXERCISED-UPSTREAM-ENVELOPE-SCHEMA-AND-UUID-VALIDATION",
        "UNEXERCISED-OMITTED-INGESTED-AT-AND-MISSING-TIMES-SCOPE",
        "UNEXERCISED-NONLIST-NORMALIZED-VALUE-AND-UNNAMED-FALLBACK",
        "UNEXERCISED-CONFLICT-PLUS-UNIT-CONFLICT-EXCEEDING-TOTAL",
        "UNEXERCISED-LIVE-COLLECTORS-AND-PASSIVE-OPT-IN",
    }
    assert gap_ids == expected_ids
    assert all(g["area"].strip() and g["detail"].strip() for g in gaps)

    # Confirm in ST01 fixtures:
    # - ingested_at is always present as a key (even when null in ST01-QR-004).
    # - normalized_value is always a list of dicts with explicit field_name.
    # - consistent is always >= 0 across all ST01 cases.
    for case in ST01_CASES:
        for obs in case["observations"]:
            assert "ingested_at" in obs, case["case_id"]
            norm = obs.get("normalized_value")
            assert isinstance(norm, list), case["case_id"]
            assert all(isinstance(item, dict) and bool(item.get("field_name")) for item in norm), case["case_id"]
        for bucket in case["expected"]["by_source_version"].values():
            assert bucket["consistent"] >= 0, case["case_id"]
