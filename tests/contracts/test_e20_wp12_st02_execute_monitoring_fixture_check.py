"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP12-T01-ST02 (#1508).

Executes the named synthetic monitoring fixture controls and verifies expected
vs. actual dispositions, pinned input/artifact SHA-256 digests, synthetic counter
spikes and overdue collector sources with zero sensitive disclosure, bounded
series cardinality, upstream ingest observability alignment, and explicit
unexercised-capability reporting without mutating any receipts or docs:

  - ``tests/fixtures/release/e20-wp12/receipt.json`` (pinned WP12 receipt)
  - ``docs/release/monitoring.md`` (pinned WP12 dashboard runbook contract)
  - ``tests/contracts/e20_wp12_and_verify_release_observation_dashboard_contrac.py``
  - ``tests/contracts/test_e20_wp12_and_verify_release_observation_dashboard_contrac.py``
  - ``tests/contracts/test_e20_wp12_st01_release_observation_dashboard_contract.py``
  - ``services/ingest/observability/metrics/ingest_metrics.py``
  - ``schemas/observations/v1.json`` & ``tests/fixtures/observations/dual-source.json``

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only;
operational_approval_granted and implicit_approval_allowed remain False, and
passive discovery remains strictly separated from compute participation opt-in.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E20-WP12-T01-ST02"
ISSUE_NUMBER = 1508
PARENT_WORK_ITEM_ID = "UAD-E20-WP12-T01"
PARENT_ISSUE_NUMBER = 1479
SIBLING_WORK_ITEM_ID = "UAD-E20-WP12-T01-ST01"
SIBLING_ISSUE_NUMBER = 1507

MOD_KEY_EVAL = "uad_e20_wp12_st02_evaluator"
MOD_KEY_INGEST_METRICS = "uad_e20_wp12_st02_ingest_metrics"
MOD_KEY_PARENT_T01 = "uad_e20_wp12_st02_parent_t01"
MOD_KEY_SIBLING_ST01 = "uad_e20_wp12_st02_sibling_st01"

ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP12-T01-ST02.md"
DOC_PATH = ROOT / "docs" / "release" / "monitoring.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp12" / "receipt.json"
EVAL_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "e20_wp12_and_verify_release_observation_dashboard_contrac.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp12_and_verify_release_observation_dashboard_contrac.py"
)
SIBLING_ST01_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp12_st01_release_observation_dashboard_contract.py"
)
INGEST_METRICS_PATH = (
    ROOT / "services" / "ingest" / "observability" / "metrics" / "ingest_metrics.py"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

VALID_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)

REQUIRED_POSITIVE_IDS: tuple[str, ...] = (
    "pos-healthy-baseline",
    "pos-synthetic-counter-spike-alert",
    "pos-overdue-source-staleness-alert",
    "pos-consent-and-schema-compat-alerts",
)

REQUIRED_NEGATIVE_IDS: tuple[str, ...] = (
    "neg-per-device-label-rejected",
    "neg-raw-payload-or-pii-leak-rejected",
    "neg-missing-metric-governance-rejected",
    "neg-input-digest-mismatch",
    "neg-unknown-signal-or-disposition",
)

REQUIRED_DEFERRED_IDS: tuple[str, ...] = ("not-run-live-prometheus-grafana-scrape",)
REQUIRED_OUT_OF_SCOPE_IDS: tuple[str, ...] = (
    "not-supported-production-live-device-telemetry",
)

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "hashlib",
        "importlib",
        "json",
        "pathlib",
        "pytest",
        "re",
        "socket",
        "subprocess",
        "sys",
        "typing",
        "unittest",
    }
)

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "urllib",
        "urllib3",
    }
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/" + r"Users/[A-Za-z0-9._-]+/|/" + r"home/[A-Za-z0-9._-]+/|C:\\\\?" + r"Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt_token"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-PROMETHEUS-GRAFANA-SCRAPE",
        "area": "live_prometheus_grafana_alertmanager_delivery",
        "status": "not_run",
        "operational_approval_granted": False,
        "receipt_check_id": "not-run-live-prometheus-grafana-scrape",
        "evidence_ref": "tests/fixtures/release/e20-wp12/receipt.json",
        "doc_keyword": "Live Prometheus / Grafana",
    },
    {
        "capability_id": "UNEXERCISED-PRODUCTION-LIVE-DEVICE-TELEMETRY",
        "area": "production_cluster_and_enrolled_device_telemetry",
        "status": "not_supported",
        "operational_approval_granted": False,
        "receipt_check_id": "not-supported-production-live-device-telemetry",
        "evidence_ref": "tests/fixtures/release/e20-wp12/receipt.json",
        "doc_keyword": "Production cluster telemetry",
    },
    {
        "capability_id": "UNEXERCISED-OPERATIONAL-RELEASE-SIGN-OFF",
        "area": "operational_release_approval_gate",
        "status": "not_supported",
        "operational_approval_granted": False,
        "receipt_check_id": None,
        "evidence_ref": "docs/release/monitoring.md",
        "doc_keyword": "Operational release sign-off",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-PARTICIPATION-FROM-MONITORING",
        "area": "passive_discovery_separated_from_compute_opt_in",
        "status": "not_supported",
        "operational_approval_granted": False,
        "receipt_check_id": None,
        "evidence_ref": "docs/release/monitoring.md",
        "doc_keyword": "passive_discovery_only: true",
    },
)


def _load_unique_module(module_key: str, module_path: Path) -> Any:
    """Load a Python module under a unique sys.modules key before exec_module."""
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module {module_key} from {module_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


ev = _load_unique_module(MOD_KEY_EVAL, EVAL_PATH)
ingest_metrics_mod = _load_unique_module(MOD_KEY_INGEST_METRICS, INGEST_METRICS_PATH)

RECEIPT_BYTES: bytes = RECEIPT_PATH.read_bytes()
RUNBOOK_BYTES: bytes = DOC_PATH.read_bytes()
RECEIPT: dict[str, Any] = json.loads(RECEIPT_BYTES.decode("utf-8"))
RUNBOOK: str = RUNBOOK_BYTES.decode("utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")


def _sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _eval_telemetry_offline(
    scenario: Any,
    *,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Run ev.evaluate_dashboard_telemetry with network and subprocesses blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline only: no subprocess")
        ),
    ):
        return ev.evaluate_dashboard_telemetry(copy.deepcopy(scenario), root=root)


def _eval_receipt_offline(
    receipt: Any,
    *,
    root: Path = ROOT,
    monitoring_doc_text: str | None = None,
) -> dict[str, Any]:
    """Run ev.evaluate_monitoring_receipt with network and subprocesses blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline only: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline only: no subprocess")
        ),
    ):
        return ev.evaluate_monitoring_receipt(
            copy.deepcopy(receipt),
            root=root,
            monitoring_doc_text=monitoring_doc_text,
        )


def build_unexercised_capability_report(
    receipt: dict[str, Any],
    runbook_text: str,
) -> dict[str, Any]:
    """Build a read-only summary of unexercised, deferred, and out-of-scope capabilities."""
    non_covered_joined = " ".join(str(x) for x in (receipt.get("non_covered_cases") or ()))
    checks_by_id = {c["id"]: c for c in (receipt.get("checks") or [])}
    entries: list[dict[str, Any]] = []
    for cap in UNEXERCISED_CAPABILITIES:
        cid = cap["receipt_check_id"]
        check_disp = checks_by_id[cid]["actual_disposition"] if cid and cid in checks_by_id else None
        entries.append(
            {
                "capability_id": cap["capability_id"],
                "status": cap["status"],
                "operational_approval_granted": False,
                "documented_in_runbook": cap["doc_keyword"] in runbook_text,
                "documented_in_non_covered": (
                    (cid in non_covered_joined) if cid else ("operational_approval_granted" in non_covered_joined)
                ),
                "receipt_disposition": check_disp,
            }
        )
    return {
        "work_item": WORK_ITEM_ID,
        "operational_approval_granted": bool(receipt.get("operational_approval_granted")),
        "implicit_approval_allowed": bool(receipt.get("implicit_approval_allowed")),
        "unexercised_capabilities": entries,
    }


# ---------------------------------------------------------------------------
# 1. Offline stdlib isolation, sys.modules uniqueness, and pinned digests
# ---------------------------------------------------------------------------


def test_st02_suite_is_stdlib_only_offline_and_free_of_local_paths_or_secrets() -> None:
    source = Path(__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported_roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_roots.add(node.module.split(".", 1)[0])

    assert imported_roots <= ALLOWED_TEST_IMPORTS, imported_roots - ALLOWED_TEST_IMPORTS
    assert not (imported_roots & FORBIDDEN_RUNTIME_IMPORTS)

    # Load sibling test modules via unique uad_e20_wp12_st02_* keys as well.
    _load_unique_module(MOD_KEY_PARENT_T01, PARENT_TEST_PATH)
    _load_unique_module(MOD_KEY_SIBLING_ST01, SIBLING_ST01_PATH)
    for key in (
        MOD_KEY_EVAL,
        MOD_KEY_INGEST_METRICS,
        MOD_KEY_PARENT_T01,
        MOD_KEY_SIBLING_ST01,
    ):
        assert key in sys.modules

    assert not LOCAL_HOME_PATH_RE.search(source)
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(source), label

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()


def test_st02_prompt_pinned_digests_and_no_approval_metadata() -> None:
    required_files = (
        ST02_PROMPT_PATH,
        DOC_PATH,
        RECEIPT_PATH,
        EVAL_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        INGEST_METRICS_PATH,
        OBS_SCHEMA_PATH,
        DUAL_SOURCE_PATH,
        THREE_COLLECTIONS_PATH,
    )
    for path in required_files:
        assert path.is_file(), f"Missing required artifact: {path}"

    assert WORK_ITEM_ID in ST02_PROMPT_DOC
    assert "tests/fixtures/release/e20-wp12/receipt.json" in ST02_PROMPT_DOC
    assert f"#{ISSUE_NUMBER}" in RUNBOOK
    assert "`ST02`" in RUNBOOK

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["subtasks"] == [SIBLING_WORK_ITEM_ID, WORK_ITEM_ID]
    assert RECEIPT["dry_run_id"] == "e20-wp12-synthetic-monitoring-001"
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert (ROOT / "prompts" / "roles" / f"{RECEIPT['owner']}.md").is_file()
    assert RECEIPT["environment"] in ev.DISPOSABLE_ENVIRONMENTS
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_approval_allowed"] is False
    assert RECEIPT["runbook_ref"] == "docs/release/monitoring.md"
    assert re.fullmatch(r"[0-9a-f]{40}", RECEIPT["source"]["commit_sha"])
    assert (
        RECEIPT["overall_decision"]
        == "synthetic_monitoring_evidence_recorded_no_operational_approval"
    )

    input_digests = RECEIPT["input_digests"]
    assert set(ev.REQUIRED_INPUT_PATHS) == set(input_digests.keys())
    for rel_path, expected_sha in input_digests.items():
        target = ROOT / rel_path
        assert target.is_file(), f"Missing pinned input: {rel_path}"
        assert _sha256_file(target) == expected_sha, f"Input digest drift: {rel_path}"

    artifact_hashes = RECEIPT["artifact_hashes"]
    assert set(artifact_hashes.keys()) == {
        "docs/release/monitoring.md",
        "tests/contracts/e20_wp12_and_verify_release_observation_dashboard_contrac.py",
    }
    for rel_path, expected_sha in artifact_hashes.items():
        target = ROOT / rel_path
        assert target.is_file(), f"Missing pinned artifact: {rel_path}"
        assert _sha256_file(target) == expected_sha, f"Artifact hash drift: {rel_path}"


# ---------------------------------------------------------------------------
# 2. Named synthetic control execution & failed negative-control blocking
# ---------------------------------------------------------------------------


def test_execute_named_synthetic_controls_captures_exact_outputs_and_dispositions() -> None:
    checks = RECEIPT["checks"]
    by_kind: dict[str, list[str]] = {
        "positive": [],
        "negative_control": [],
        "deferred": [],
        "out_of_scope": [],
    }
    for check in checks:
        cid = check["id"]
        kind = check["kind"]
        assert kind in by_kind, cid
        by_kind[kind].append(cid)
        assert check["expected_disposition"] in VALID_DISPOSITIONS, cid
        assert check["actual_disposition"] in VALID_DISPOSITIONS, cid
        assert check["expected_disposition"] == check["actual_disposition"], cid
        assert check["operational_approval_granted"] is False, cid

    assert tuple(by_kind["positive"]) == REQUIRED_POSITIVE_IDS
    assert tuple(by_kind["negative_control"]) == REQUIRED_NEGATIVE_IDS
    assert tuple(by_kind["deferred"]) == REQUIRED_DEFERRED_IDS
    assert tuple(by_kind["out_of_scope"]) == REQUIRED_OUT_OF_SCOPE_IDS

    for check in checks:
        cid = check["id"]
        scenario = check.get("input_scenario")
        if scenario is None:
            assert check["kind"] == "deferred"
            assert check["actual_disposition"] == "not_run"
            assert check["expected_decision"] is None
            assert check["observed_decision"] is None
            assert check["observed_alerts"] == []
            continue

        outcome = _eval_telemetry_offline(scenario)
        assert outcome["decision"] == check["expected_decision"] == check["observed_decision"], cid
        assert outcome["disposition_class"] == check["actual_disposition"], cid
        assert outcome["alerts"] == check["observed_alerts"], cid
        assert [a["component"] for a in outcome["alerts"]] == check.get(
            "expected_alert_components", []
        ), cid
        assert outcome["payloads_emitted"] == 0, cid
        assert outcome["operational_approval_granted"] is False, cid
        assert outcome["implicit_approval_allowed"] is False, cid

        sentinels = list(scenario.get("injected_sensitive_strings") or [])
        assert (
            ev.scan_for_sensitive_disclosure(outcome["alerts"], forbidden_strings=sentinels)
            == []
        ), cid
        serialized = json.dumps(outcome, sort_keys=True)
        for sentinel in sentinels:
            assert sentinel not in serialized, f"{cid}: leaked {sentinel}"


def test_receipt_verifier_passes_offline_without_mutating_pinned_files() -> None:
    result = _eval_receipt_offline(RECEIPT)
    assert result["status"] == "verified", result["violations"]
    assert (
        result["overall_decision"]
        == "synthetic_monitoring_evidence_recorded_no_operational_approval"
    )
    assert result["operational_approval_granted"] is False
    assert result["violations"] == []

    # Pinned receipt and runbook remain byte-for-byte untouched.
    assert RECEIPT_PATH.read_bytes() == RECEIPT_BYTES
    assert DOC_PATH.read_bytes() == RUNBOOK_BYTES


@pytest.mark.parametrize("neg_id", REQUIRED_NEGATIVE_IDS)
def test_any_failed_negative_control_blocks_entire_receipt(neg_id: str) -> None:
    tampered = copy.deepcopy(RECEIPT)
    target_check = next(c for c in tampered["checks"] if c["id"] == neg_id)
    target_check["actual_disposition"] = "observed_pass"

    result = _eval_receipt_offline(tampered)
    assert result["status"] == "rejected"
    assert result["overall_decision"] == "receipt_rejected"
    assert result["operational_approval_granted"] is False
    assert any(
        f"negative_control_failed:{neg_id}" in v for v in result["violations"]
    ), result["violations"]


@pytest.mark.parametrize(
    ("mutation_label", "mutator", "expected_violation"),
    [
        (
            "artifact_hash_mismatch",
            lambda r: r["artifact_hashes"].__setitem__(
                "docs/release/monitoring.md", "sha256:" + ("0" * 64)
            ),
            "artifact_hashes:digest_mismatch:docs/release/monitoring.md",
        ),
        (
            "input_digest_mismatch",
            lambda r: r["input_digests"].__setitem__(
                "services/ingest/observability/metrics/ingest_metrics.py",
                "sha256:" + ("f" * 64),
            ),
            "input_digests:digest_mismatch:services/ingest/observability/metrics/ingest_metrics.py",
        ),
        (
            "observed_alerts_tampered",
            lambda r: r["checks"][1]["observed_alerts"][0].__setitem__("component", "collector"),
            "observed_alerts_mismatch:pos-synthetic-counter-spike-alert",
        ),
        (
            "operational_approval_flipped",
            lambda r: r.__setitem__("operational_approval_granted", True),
            "operational_approval_not_permitted",
        ),
        (
            "implicit_approval_flipped",
            lambda r: r.__setitem__("implicit_approval_allowed", True),
            "implicit_approval_not_permitted",
        ),
        (
            "non_disposable_env",
            lambda r: r.__setitem__("environment", "production"),
            "non_disposable_environment",
        ),
    ],
)
def test_receipt_verifier_blocks_tampered_hashes_outputs_or_approvals(
    mutation_label: str,
    mutator: Any,
    expected_violation: str,
) -> None:
    tampered = copy.deepcopy(RECEIPT)
    mutator(tampered)
    result = _eval_receipt_offline(tampered)
    assert result["status"] == "rejected", mutation_label
    assert result["overall_decision"] == "receipt_rejected", mutation_label
    assert result["operational_approval_granted"] is False, mutation_label
    assert any(expected_violation in v for v in result["violations"]), (
        mutation_label,
        result["violations"],
    )


# ---------------------------------------------------------------------------
# 3. Synthetic counter spikes & overdue sources with zero sensitive disclosure
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("signal_category", "observed_value", "labels", "expected_component", "expected_owner", "expected_runbook"),
    [
        (
            "ingestion_lag",
            61.2,
            {"stage": "normalize", "source_namespace": "boinc"},
            "ingest",
            "DATA_INGESTION_ENGINEER",
            "docs/release/monitoring.md#runbook-ingestion-lag",
        ),
        (
            "error_rate",
            0.22,
            {"stage": "validate_seal", "error_class": "digest_mismatch"},
            "ingest",
            "SRE_ENGINEER",
            "docs/release/monitoring.md#runbook-error-rate",
        ),
        (
            "staleness",
            5400.0,
            {"source_namespace": "osquery"},
            "collector",
            "COLLECTOR_RUNTIME_ENGINEER",
            "docs/release/monitoring.md#runbook-source-staleness",
        ),
        (
            "consent_failures",
            3,
            {"source_namespace": "fah", "error_class": "consent_revoked"},
            "consent_gate",
            "PRIVACY_ENGINEER",
            "docs/release/monitoring.md#runbook-consent-failures",
        ),
        (
            "schema_compatibility",
            1,
            {"compatibility_state": "incompatible_contract"},
            "schema_registry",
            "DATABASE_ENGINEER",
            "docs/release/monitoring.md#runbook-schema-compatibility",
        ),
    ],
)
def test_injected_counter_spikes_and_overdue_sources_identify_component_without_disclosure(
    signal_category: str,
    observed_value: float,
    labels: dict[str, str],
    expected_component: str,
    expected_owner: str,
    expected_runbook: str,
) -> None:
    sensitive_sentinels = [
        "15941709-aeca-49bd-bad5-7bda6f21a620",
        "b418a908-a91a-4e19-aea9-6313375a8a53",
        "SYNTHETIC-UNIT-SERIAL-EXAMPLE-001",
        "synthetic-operator@example.invalid",
        "198.51.100.42",
        "synthetic-host-01.example.invalid",
        "raw_value=synthetic-example-payload",
        "synthetic-placeholder-secret-token",
    ]
    scenario = {
        "environment": "local_lab_synthetic",
        "input_digests_verified": True,
        "injected_sensitive_strings": sensitive_sentinels,
        "samples": [
            {
                "signal_category": signal_category,
                "observed_value": observed_value,
                "labels": labels,
            }
        ],
    }

    outcome = _eval_telemetry_offline(scenario)
    assert outcome["decision"] == "alert_fired_redacted"
    assert outcome["disposition_class"] == "observed_pass"
    assert outcome["payloads_emitted"] == 0
    assert outcome["operational_approval_granted"] is False
    assert outcome["implicit_approval_allowed"] is False

    assert len(outcome["alerts"]) == 1
    alert = outcome["alerts"][0]
    assert alert["component"] == expected_component
    assert alert["signal_category"] == signal_category
    assert alert["owner"] == expected_owner
    assert alert["linked_runbook"] == expected_runbook
    assert alert["labels"]["component"] == expected_component
    for key in alert["labels"]:
        assert key not in ev.FORBIDDEN_LABEL_KEYS

    serialized = json.dumps(outcome, sort_keys=True)
    for sentinel in sensitive_sentinels:
        assert sentinel not in serialized, f"Disclosed sentinel: {sentinel}"
    assert ev.scan_for_sensitive_disclosure(outcome, forbidden_strings=sensitive_sentinels) == []


@pytest.mark.parametrize("forbidden_key", sorted(ev.FORBIDDEN_LABEL_KEYS))
def test_every_forbidden_label_key_fails_closed(forbidden_key: str) -> None:
    scenario = {
        "environment": "local_lab_synthetic",
        "input_digests_verified": True,
        "samples": [
            {
                "signal_category": "ingestion_lag",
                "observed_value": 45.0,
                "labels": {forbidden_key: "synthetic-example-value"},
            }
        ],
    }
    outcome = _eval_telemetry_offline(scenario)
    assert outcome["decision"] == "block_forbidden_label"
    assert outcome["disposition_class"] == "expected_fail_blocked"
    assert outcome["alerts"] == []
    assert outcome["payloads_emitted"] == 0
    assert outcome["operational_approval_granted"] is False


@pytest.mark.parametrize(
    ("field_or_payload", "expected_pattern"),
    [
        ({"component": "ingest", "detail": "15941709-aeca-49bd-bad5-7bda6f21a620"}, "uuid"),
        ({"component": "ingest", "detail": "synthetic-user@example.invalid"}, "email"),
        ({"component": "collector", "detail": "host 203.0.113.10 unreachable"}, "ipv4"),
        ({"component": "consent_gate", "detail": "token=synthetic-example-secret"}, "credential_assignment"),
        ({"component": "schema_registry", "detail": "private_inventory dump"}, "private_payload_marker"),
        ({"component": "ingest", "raw_value": {"label": "Example CPU A"}}, "forbidden_key"),
    ],
)
def test_sensitive_disclosure_patterns_in_candidate_alerts_block_fail_closed(
    field_or_payload: dict[str, Any],
    expected_pattern: str,
) -> None:
    scenario = {
        "environment": "staging_disposable",
        "input_digests_verified": True,
        "candidate_alert_payload": field_or_payload,
        "samples": [],
    }
    outcome = _eval_telemetry_offline(scenario)
    assert outcome["decision"] == "block_sensitive_disclosure"
    assert outcome["disposition_class"] == "expected_fail_blocked"
    assert outcome["alerts"] == []
    assert outcome["payloads_emitted"] == 0
    assert any(expected_pattern in v for v in outcome["violations"]), outcome["violations"]


# ---------------------------------------------------------------------------
# 4. Package-specific invariants, ingest_metrics alignment, & collection split
# ---------------------------------------------------------------------------


def test_package_invariants_three_collections_lineage_and_passive_opt_in() -> None:
    invariants = RECEIPT["architectural_invariants"]
    assert invariants["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert invariants["unit_records_isolated_in_user_data"] is True
    assert invariants["source_payload_lineage_preserved"] is True
    assert invariants["unverified_fields_explicit"] is True
    assert invariants["passive_discovery_separate_from_compute_opt_in"] is True
    assert invariants["per_device_labels_forbidden"] is True
    assert invariants["payloads_uuids_private_inventory_never_emitted"] is True

    # Monitoring runbook enforces passive discovery separation before compute opt-in.
    assert "passive_discovery_only: true" in RUNBOOK
    assert "compute_opt_in_required: true" in RUNBOOK
    assert "operational_approval_granted: false" in RUNBOOK
    assert "implicit_approval_allowed: false" in RUNBOOK

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_collections_doc

    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    observations = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))
    assert len(observations) == 2
    for obs in observations:
        assert set(obs_schema["required"]) <= obs.keys()
        assert obs["catalog_id"] is None
        assert obs["match_confidence"] is None
        assert obs["quality"]["state"] == "partial"


def test_upstream_ingest_metrics_alignment_scrubbing_and_series_bounds() -> None:
    assert set(ingest_metrics_mod.STAGES) == set(ev.ALLOWED_LABEL_VOCABULARY["stage"])
    assert set(ingest_metrics_mod.NAMESPACES) == set(
        ev.ALLOWED_LABEL_VOCABULARY["source_namespace"]
    )
    # Every shared error class in ingest_metrics (except workload_key) is covered by release monitoring.
    shared_errors = set(ingest_metrics_mod.ERROR_CLASSES) - {"workload_key"}
    assert shared_errors <= set(ev.ALLOWED_LABEL_VOCABULARY["error_class"])

    # Exercise IngestMetrics + InProcessExporter offline with sensitive error details.
    metrics = ingest_metrics_mod.IngestMetrics(trace_key=b"synthetic-test-trace-key-01234567")
    receipt_id = "synthetic-receipt-id-example-001"
    metrics.record(
        {
            "receipt_id": receipt_id,
            "stage": "validate_seal",
            "outcome": "rejected",
            "source_namespace": "boinc",
            "received_at": "2026-01-01T00:00:00Z",
            "started_at": "2026-01-01T00:00:00Z",
            "finished_at": "2026-01-01T00:00:02Z",
            "error_class": "digest_mismatch",
            "error": (
                "device 15941709-aeca-49bd-bad5-7bda6f21a620 email "
                "synthetic-user@example.invalid ip 192.0.2.9 token=synthetic-example-val"
            ),
        }
    )
    exporter = ingest_metrics_mod.InProcessExporter(metrics)
    snapshot = exporter.snapshot()
    assert exporter.validate(snapshot) == []
    serialized = json.dumps(snapshot, sort_keys=True)
    for leaked in (
        receipt_id,
        "15941709-aeca-49bd-bad5-7bda6f21a620",
        "synthetic-user@example.invalid",
        "192.0.2.9",
        "synthetic-example-val",
    ):
        assert leaked not in serialized

    with pytest.raises(ingest_metrics_mod.MetricsError):
        metrics._labels(stage="receive", device_id="synthetic-example")

    # BoundedSeriesRegistry enforces MAX_SERIES == 128 without raising on overflow.
    assert ev.MAX_SERIES == 128
    registry = ev.BoundedSeriesRegistry(max_series=128)
    stages = ev.ALLOWED_LABEL_VOCABULARY["stage"]
    namespaces = ev.ALLOWED_LABEL_VOCABULARY["source_namespace"]
    errors = ev.ALLOWED_LABEL_VOCABULARY["error_class"]
    compat_states = ev.ALLOWED_LABEL_VOCABULARY["compatibility_state"]

    accepted = 0
    overflowed = 0
    for st in stages:
        for ns in namespaces:
            ok = registry.record(
                "uad_release_ingestion_lag_p95_seconds",
                {"component": "ingest", "stage": st, "source_namespace": ns, "window_interval": "300s"},
                5.0,
            )
            accepted += int(ok)
            overflowed += int(not ok)
    for st in stages:
        for err in errors:
            ok = registry.record(
                "uad_release_ingest_error_rate",
                {"component": "ingest", "stage": st, "error_class": err, "window_interval": "300s"},
                0.01,
            )
            accepted += int(ok)
            overflowed += int(not ok)
    for ns in namespaces:
        for err in errors:
            ok = registry.record(
                "uad_release_consent_failures_total",
                {"component": "consent_gate", "source_namespace": ns, "error_class": err, "window_interval": "300s"},
                0.0,
            )
            accepted += int(ok)
            overflowed += int(not ok)
    for cs in compat_states:
        ok = registry.record(
            "uad_release_schema_compatibility_failures_total",
            {"component": "schema_registry", "compatibility_state": cs, "window_interval": "300s"},
            0.0,
        )
        accepted += int(ok)
        overflowed += int(not ok)

    assert accepted == 128
    assert overflowed > 0
    assert len(registry.series) == 128
    assert registry.series_overflow == overflowed


# ---------------------------------------------------------------------------
# 5. Explicit unknown, not_run, not_supported, & unexercised capability report
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("scenario", "expected_decision", "expected_disposition"),
    [
        (
            {
                "environment": "local_lab_synthetic",
                "input_digests_verified": True,
                "requested_disposition": "unknown",
                "samples": [],
            },
            "block_unknown_contract",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "local_lab_synthetic",
                "input_digests_verified": True,
                "requested_disposition": "maybe_pass_unknown",
                "samples": [],
            },
            "block_unknown_contract",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "local_lab_synthetic",
                "input_digests_verified": True,
                "samples": [{"signal_category": "unknown_category", "observed_value": 1.0}],
            },
            "block_unknown_contract",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "local_lab_synthetic",
                "input_digests_verified": True,
                "samples": [
                    {
                        "signal_category": "schema_compatibility",
                        "observed_value": 1.0,
                        "labels": {"compatibility_state": "unrecognized_state"},
                    }
                ],
            },
            "block_forbidden_label",
            "expected_fail_blocked",
        ),
        (
            {
                "environment": "production",
                "input_digests_verified": True,
                "samples": [],
            },
            "block_out_of_scope",
            "not_supported",
        ),
    ],
)
def test_unknown_and_unsupported_inputs_fail_closed_never_inferred_as_pass(
    scenario: dict[str, Any],
    expected_decision: str,
    expected_disposition: str,
) -> None:
    outcome = _eval_telemetry_offline(scenario)
    assert outcome["decision"] == expected_decision
    assert outcome["disposition_class"] == expected_disposition
    assert outcome["disposition_class"] != "observed_pass"
    assert outcome["alerts"] == []
    assert outcome["payloads_emitted"] == 0
    assert outcome["operational_approval_granted"] is False
    assert outcome["implicit_approval_allowed"] is False


@pytest.mark.parametrize("bad_disposition", ["unknown", "not_applicable", "skipped", ""])
def test_unknown_dispositions_cannot_be_promoted_in_receipt(bad_disposition: str) -> None:
    tampered = copy.deepcopy(RECEIPT)
    injected = copy.deepcopy(tampered["checks"][0])
    injected["id"] = "neg-injected-unknown-disposition"
    injected["expected_disposition"] = bad_disposition
    injected["actual_disposition"] = bad_disposition
    tampered["checks"].append(injected)

    result = _eval_receipt_offline(tampered)
    assert result["status"] == "rejected"
    assert result["overall_decision"] == "receipt_rejected"
    assert result["operational_approval_granted"] is False
    assert any("unknown_expected_disposition" in v for v in result["violations"])


def test_explicit_unexercised_capabilities_reported_without_mutating_receipt_or_docs() -> None:
    report = build_unexercised_capability_report(RECEIPT, RUNBOOK)
    assert report["work_item"] == WORK_ITEM_ID
    assert report["operational_approval_granted"] is False
    assert report["implicit_approval_allowed"] is False

    caps = report["unexercised_capabilities"]
    assert len(caps) == 4
    statuses = {c["capability_id"]: c["status"] for c in caps}
    assert statuses == {
        "UNEXERCISED-LIVE-PROMETHEUS-GRAFANA-SCRAPE": "not_run",
        "UNEXERCISED-PRODUCTION-LIVE-DEVICE-TELEMETRY": "not_supported",
        "UNEXERCISED-OPERATIONAL-RELEASE-SIGN-OFF": "not_supported",
        "UNEXERCISED-COMPUTE-PARTICIPATION-FROM-MONITORING": "not_supported",
    }
    for cap in caps:
        assert cap["operational_approval_granted"] is False
        assert cap["documented_in_runbook"] is True
        assert cap["documented_in_non_covered"] is True
        if cap["receipt_disposition"] is not None:
            assert cap["receipt_disposition"] in {"not_run", "not_supported"}

    # Confirm zero mutations to receipt or runbook on disk.
    assert RECEIPT_PATH.read_bytes() == RECEIPT_BYTES
    assert DOC_PATH.read_bytes() == RUNBOOK_BYTES
