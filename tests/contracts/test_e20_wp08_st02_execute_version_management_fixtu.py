"""Offline stdlib-only ST02 contract verification suite for UAD-E20-WP08-T01-ST02 (#1500).

Executes the named synthetic version-management controls and verifies exact
expected vs. actual dispositions, pinned input digests, compatibility matrix
behavior (additive, breaking, unknown, retired, unsupported pairings),
package-specific invariants, architectural collection boundaries, and explicit
unexercised-capability disclosures without mutating any receipts or docs:

  - ``tests/fixtures/release/e20-wp08/receipt.json`` (pinned WP08 receipt)
  - ``docs/release/versioning.md`` (pinned WP08 runbook)
  - ``tests/contracts/e20_wp08_and_verify_versioning_and_compatibility_decision.py``
  - ``packages/uad_schema_versioning/schema_versioning.py``
  - ``packages/uad_collector_version_management/collector_version_management.py``
  - ``services/api/versions/compat/versions_compat.py``
  - ``schemas/observations/v1.json`` & ``tests/fixtures/observations/dual-source.json``
  - ``tests/fixtures/planning/e02/schema-versions.json``

Python 3.12+ standard library + pytest only; 100% offline; synthetic data only;
operational_approval_granted remains False and passive_discovery_only remains True.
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

WORK_ITEM_ID = "UAD-E20-WP08-T01-ST02"
ISSUE_NUMBER = 1500
PARENT_WORK_ITEM_ID = "UAD-E20-WP08-T01"
PARENT_ISSUE_NUMBER = 1475
SIBLING_WORK_ITEM_ID = "UAD-E20-WP08-T01-ST01"
SIBLING_ISSUE_NUMBER = 1499

EVAL_MODULE_KEY = "uad_e20_wp08_st02_evaluator"
SCHEMA_VER_MODULE_KEY = "uad_e20_wp08_st02_schema_versioning"
COLLECTOR_VER_MODULE_KEY = "uad_e20_wp08_st02_collector_version_management"
API_COMPAT_MODULE_KEY = "uad_e20_wp08_st02_versions_compat"

ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E20-WP08-T01-ST02.md"
DOC_PATH = ROOT / "docs" / "release" / "versioning.md"
RECEIPT_PATH = ROOT / "tests" / "fixtures" / "release" / "e20-wp08" / "receipt.json"
EVAL_PATH = (
    ROOT / "tests" / "contracts" / "e20_wp08_and_verify_versioning_and_compatibility_decision.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "contracts"
    / "test_e20_wp08_and_verify_versioning_and_compatibility_decision.py"
)
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e20_wp08_st01_versioning_and_compatibility_decision.py"
)
SCHEMA_V1_PATH = ROOT / "schemas" / "observations" / "v1.json"
DUAL_SOURCE_PATH = ROOT / "tests" / "fixtures" / "observations" / "dual-source.json"
SCHEMA_VER_PATH = ROOT / "packages" / "uad_schema_versioning" / "schema_versioning.py"
COLLECTOR_VER_PATH = (
    ROOT / "packages" / "uad_collector_version_management" / "collector_version_management.py"
)
API_COMPAT_PATH = ROOT / "services" / "api" / "versions" / "compat" / "versions_compat.py"
E02_SCHEMA_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "schema-versions.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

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
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "urllib3",
    }
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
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

VALID_DISPOSITIONS = frozenset(
    {"observed_pass", "expected_fail_blocked", "not_run", "not_supported"}
)


def _load_unique_module(module_key: str, module_path: Path) -> Any:
    """Load a module under a unique sys.modules key before exec_module."""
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


ev = _load_unique_module(EVAL_MODULE_KEY, EVAL_PATH)
schema_ver_mod = _load_unique_module(SCHEMA_VER_MODULE_KEY, SCHEMA_VER_PATH)
collector_ver_mod = _load_unique_module(COLLECTOR_VER_MODULE_KEY, COLLECTOR_VER_PATH)
api_compat_mod = _load_unique_module(API_COMPAT_MODULE_KEY, API_COMPAT_PATH)

RECEIPT: dict[str, Any] = json.loads(RECEIPT_PATH.read_text(encoding="utf-8"))
RUNBOOK: str = DOC_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")


def _sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _eval_offline(
    receipt_or_matrix: dict[str, Any],
    record: dict[str, Any],
    *,
    at: str | None = None,
) -> dict[str, Any]:
    """Run ev.evaluate_compatibility with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return ev.evaluate_compatibility(receipt_or_matrix, record, at=at)


def _verify_offline(receipt: Any, *, root: Path = ROOT) -> dict[str, Any]:
    """Run ev.verify_release_receipt with network and subprocess calls blocked."""
    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        return ev.verify_release_receipt(receipt, root=root)


# ---------------------------------------------------------------------------
# 1. Offline stdlib isolation, pinned artifact hashes, and governance guards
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

    for key in (
        EVAL_MODULE_KEY,
        SCHEMA_VER_MODULE_KEY,
        COLLECTOR_VER_MODULE_KEY,
        API_COMPAT_MODULE_KEY,
    ):
        assert key in sys.modules

    assert not LOCAL_HOME_PATH_RE.search(source)
    for pattern, label in SECRET_PATTERNS:
        assert not pattern.search(source), label

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "db").exists()


def test_st02_prompt_pinned_digests_and_synthetic_governance_flags() -> None:
    required_paths = (
        ST02_PROMPT_PATH,
        DOC_PATH,
        RECEIPT_PATH,
        EVAL_PATH,
        PARENT_TEST_PATH,
        ST01_TEST_PATH,
        SCHEMA_V1_PATH,
        DUAL_SOURCE_PATH,
        SCHEMA_VER_PATH,
        COLLECTOR_VER_PATH,
        API_COMPAT_PATH,
        E02_SCHEMA_FIXTURE_PATH,
        THREE_COLLECTIONS_PATH,
    )
    for path in required_paths:
        assert path.is_file(), f"Missing expected artifact: {path}"

    assert WORK_ITEM_ID in ST02_PROMPT_DOC
    assert "tests/fixtures/release/e20-wp08/receipt.json" in ST02_PROMPT_DOC
    assert f"#{ISSUE_NUMBER}" in RUNBOOK
    assert "`ST02`" in RUNBOOK

    assert RECEIPT["work_item"] == PARENT_WORK_ITEM_ID
    assert RECEIPT["parent"] == "UAD-E20-WP08"
    assert WORK_ITEM_ID in RECEIPT["subtasks"]
    assert SIBLING_WORK_ITEM_ID in RECEIPT["subtasks"]
    assert RECEIPT["owner"] == "RELEASE_MANAGER"
    assert RECEIPT["environment"] == "local-lab-synthetic (1A)"
    assert RECEIPT["evidence_kind"] == "synthetic_disposable_only"
    assert RECEIPT["operational_approval_granted"] is False
    assert RECEIPT["implicit_deploy_allowed"] is False
    assert RECEIPT["passive_discovery_only"] is True
    assert RECEIPT["compute_opt_in_required"] is True
    assert RECEIPT["overall_decision"] == "synthetic_compatibility_verified_no_operational_approval"

    input_digests = RECEIPT["input_digests"]
    assert len(input_digests) == 5
    for rel_path, expected_sha in input_digests.items():
        target = ROOT / rel_path
        assert target.is_file(), rel_path
        assert _sha256_file(target) == expected_sha, rel_path

    assert RECEIPT["artifact_digests"]["checksum"] == "sha256:" + ("0" * 64)
    assert "not_run" in RECEIPT["artifact_digests"]["checksum_note"]


# ---------------------------------------------------------------------------
# 2. Named synthetic control execution & failed negative control blocking
# ---------------------------------------------------------------------------


def test_execute_named_synthetic_controls_captures_exact_dispositions() -> None:
    controls = RECEIPT["controls"]
    by_kind: dict[str, list[str]] = {
        "positive": [],
        "negative_control": [],
        "out_of_scope": [],
        "deferred": [],
    }
    for ctrl in controls:
        cid = ctrl["id"]
        kind = ctrl["kind"]
        assert kind in by_kind, cid
        by_kind[kind].append(cid)
        exp = ctrl["expected_disposition"]
        act = ctrl["actual_disposition"]
        assert exp in VALID_DISPOSITIONS, cid
        assert act in VALID_DISPOSITIONS, cid
        assert act == exp, cid

        if "input" in ctrl:
            outcome = _eval_offline(RECEIPT, ctrl["input"])
            assert outcome["disposition"] == act, cid
            assert outcome["classification"] == ctrl["expected_classification"], cid
            assert outcome["classification"] == ctrl["actual_classification"], cid
            assert outcome["operational_approval_granted"] is False, cid
            if kind == "positive":
                assert outcome["compatible"] is True, cid
                assert act == "observed_pass", cid
            else:
                assert outcome["compatible"] is False, cid
                assert act == "expected_fail_blocked", cid
                expected_reason = ctrl["failure_reason"]
                assert any(
                    r == expected_reason or r.startswith(f"{expected_reason}:")
                    for r in outcome["reasons"]
                ), (cid, outcome["reasons"])
        else:
            if kind == "out_of_scope":
                assert act == "not_supported", cid
            else:
                assert act == "not_run", cid

    assert len(by_kind["positive"]) == 2
    assert len(by_kind["negative_control"]) == 5
    assert len(by_kind["out_of_scope"]) == 1
    assert len(by_kind["deferred"]) == 1


@pytest.mark.parametrize(
    "neg_id",
    [ctrl["id"] for ctrl in RECEIPT["controls"] if ctrl["kind"] == "negative_control"],
)
def test_any_failed_negative_control_blocks_receipt(neg_id: str) -> None:
    # Case A: actual_disposition coerced to observed_pass.
    flipped_actual = copy.deepcopy(RECEIPT)
    for ctrl in flipped_actual["controls"]:
        if ctrl["id"] == neg_id:
            ctrl["actual_disposition"] = "observed_pass"
    res_actual = _verify_offline(flipped_actual, root=ROOT)
    assert res_actual["valid"] is False
    assert f"disposition_mismatch:{neg_id}" in res_actual["violations"]
    assert f"negative_control_not_blocked:{neg_id}" in res_actual["violations"]
    assert f"matrix_disposition_mismatch:{neg_id}" in res_actual["violations"]

    # Case B: both expected and actual coerced to observed_pass.
    flipped_both = copy.deepcopy(RECEIPT)
    for ctrl in flipped_both["controls"]:
        if ctrl["id"] == neg_id:
            ctrl["expected_disposition"] = "observed_pass"
            ctrl["actual_disposition"] = "observed_pass"
    res_both = _verify_offline(flipped_both, root=ROOT)
    assert res_both["valid"] is False
    assert f"negative_control_not_blocked:{neg_id}" in res_both["violations"]
    assert f"matrix_disposition_mismatch:{neg_id}" in res_both["violations"]

    # Case C: failure_reason drifted from evaluator output.
    drifted_reason = copy.deepcopy(RECEIPT)
    for ctrl in drifted_reason["controls"]:
        if ctrl["id"] == neg_id:
            ctrl["failure_reason"] = "unverified_override_reason"
    res_reason = _verify_offline(drifted_reason, root=ROOT)
    assert res_reason["valid"] is False
    assert f"matrix_reason_mismatch:{neg_id}" in res_reason["violations"]


@pytest.mark.parametrize(
    "non_cov_id",
    [
        ctrl["id"]
        for ctrl in RECEIPT["controls"]
        if ctrl["actual_disposition"] in ("not_run", "not_supported")
    ],
)
def test_non_covered_dispositions_block_if_promoted_or_omitted(non_cov_id: str) -> None:
    # Flipping actual_disposition to observed_pass triggers disposition_mismatch.
    promoted_actual = copy.deepcopy(RECEIPT)
    for ctrl in promoted_actual["controls"]:
        if ctrl["id"] == non_cov_id:
            ctrl["actual_disposition"] = "observed_pass"
    res_promoted = _verify_offline(promoted_actual, root=ROOT)
    assert res_promoted["valid"] is False
    assert f"disposition_mismatch:{non_cov_id}" in res_promoted["violations"]
    assert res_promoted["operational_approval_granted"] is False

    # Even if both expected and actual are coerced, operational approval stays False
    # because synthetic_evidence_only and non_covered_cases_present still block ops,
    # and ST02's kind-to-disposition invariant rejects observed_pass without input.
    promoted_both = copy.deepcopy(RECEIPT)
    for ctrl in promoted_both["controls"]:
        if ctrl["id"] == non_cov_id:
            ctrl["expected_disposition"] = "observed_pass"
            ctrl["actual_disposition"] = "observed_pass"
    ops_both = ev.evaluate_operational_approval(promoted_both, root=ROOT)
    assert ops_both["approved"] is False
    assert "synthetic_evidence_only" in ops_both["reasons"]
    assert "non_covered_cases_present" in ops_both["reasons"]

    # Omitting the control ID from non_covered_cases blocks verification.
    omitted_doc = copy.deepcopy(RECEIPT)
    omitted_doc["non_covered_cases"] = [
        line for line in omitted_doc["non_covered_cases"] if non_cov_id not in line
    ]
    res_omitted = _verify_offline(omitted_doc, root=ROOT)
    assert res_omitted["valid"] is False
    assert f"undocumented_non_covered_control:{non_cov_id}" in res_omitted["violations"]


# ---------------------------------------------------------------------------
# 3. Compatibility matrix coverage: additive, breaking, unknown, unsupported
# ---------------------------------------------------------------------------


def test_matrix_additive_breaking_unknown_and_unsupported_pairings_suite() -> None:
    records = [
        # Positive exact & additive cases
        {"release": "0.1.0-alpha.0+synthetic", "api": "1.0.0", "schema": "1.2.0"},
        {"api": "1.0.0", "api_target": "1.1.0", "api_change": "additive_field"},
        {"schema": "1.0.0", "schema_target": "1.2.0"},
        {"fixture": "1.0.0", "fixture_target": "1.1.0", "schema": "1.2.0"},
        {"collector": "1.5.0", "schema": "1.1.0"},
        {"collector": "2.0.0", "schema": "2.0.0"},
        # Breaking cases
        {
            "api": "1.0.0",
            "api_target": "1.1.0",
            "api_change": "enum_extension",
            "api_enum_field": "status",
            "api_enum_value": "deleted",
        },
        {"schema": "1.2.0", "schema_target": "2.0.0"},
        # Unknown / malformed tokens
        {"collector": "unknown", "schema": "1.2.0"},
        {"api": "9.9.9", "schema": "1.2.0"},
        {"schema": "v1.2.0"},
        # Unsupported cross-track pairings
        {"collector": "1.5.0", "schema": "2.0.0"},
        {"collector": "2.0.0", "schema": "1.0.0"},
        {"api": "1.0.0", "schema": "2.0.0"},
        {"fixture": "1.0.0", "schema": "2.0.0"},
        # Retired versions
        {"api": "0.9.0"},
        {"fixture": "0.9.0"},
        {"release": "0.0.9-alpha.0+synthetic"},
    ]

    with (
        unittest.mock.patch.object(
            socket, "create_connection", side_effect=AssertionError("offline test: no network")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline test: no subprocess")
        ),
    ):
        outcomes = ev.evaluate_matrix_batch(RECEIPT, records)

    assert len(outcomes) == len(records)
    assert all(out["operational_approval_granted"] is False for out in outcomes)

    expected_classifications = [
        "exact_match",
        "compatible_additive",
        "compatible_additive",
        "compatible_additive",
        "exact_match",
        "exact_match",
        "refuse_breaking",
        "refuse_breaking",
        "refuse_unknown",
        "refuse_unknown",
        "refuse_unknown",
        "refuse_unsupported_pairing",
        "refuse_unsupported_pairing",
        "refuse_unsupported_pairing",
        "refuse_unsupported_pairing",
        "refuse_retired",
        "refuse_retired",
        "refuse_retired",
    ]
    assert [out["classification"] for out in outcomes] == expected_classifications
    assert [out["disposition"] for out in outcomes[:6]] == ["observed_pass"] * 6
    assert [out["disposition"] for out in outcomes[6:]] == ["expected_fail_blocked"] * 12


def test_refusal_precedence_strictest_wins_for_combined_violations() -> None:
    # unknown overrides retired, breaking, and unsupported pairing
    res_unk = _eval_offline(
        RECEIPT,
        {"api": "0.9.0", "collector": "unknown", "schema": "1.0.0", "schema_target": "2.0.0"},
    )
    assert res_unk["classification"] == "refuse_unknown"
    assert res_unk["disposition"] == "expected_fail_blocked"

    # retired overrides breaking and unsupported pairing
    res_ret = _eval_offline(
        RECEIPT,
        {"api": "0.9.0", "collector": "1.5.0", "schema": "1.0.0", "schema_target": "2.0.0"},
    )
    assert res_ret["classification"] == "refuse_retired"
    assert res_ret["disposition"] == "expected_fail_blocked"

    # breaking overrides unsupported pairing
    res_brk = _eval_offline(
        RECEIPT,
        {"collector": "1.5.0", "schema": "1.0.0", "schema_target": "2.0.0"},
    )
    assert res_brk["classification"] == "refuse_breaking"
    assert res_brk["disposition"] == "expected_fail_blocked"


# ---------------------------------------------------------------------------
# 4. Package-specific invariants across pinned version-management modules
# ---------------------------------------------------------------------------


def test_schema_versioning_package_invariants_and_e02_fixture() -> None:
    failures = schema_ver_mod.run_fixture(E02_SCHEMA_FIXTURE_PATH)
    assert failures == [], failures

    definition = {
        "versions": [
            {
                "id": "obs@1.0.0",
                "writer_window": ["2026-01-01T00:00:00+00:00", None],
                "reader_window": ["2026-01-01T00:00:00+00:00", None],
                "fields": {"device_id": {"type": "string", "required": True}},
                "defaults": {},
            },
            {
                "id": "obs@1.2.0",
                "writer_window": ["2026-04-01T00:00:00+00:00", None],
                "reader_window": ["2026-04-01T00:00:00+00:00", None],
                "fields": {
                    "device_id": {"type": "string", "required": True},
                    "quality": {"type": "object", "required": False},
                },
                "defaults": {"quality": {"state": "unknown"}},
            },
            {
                "id": "obs@2.0.0",
                "writer_window": ["2026-06-01T00:00:00+00:00", None],
                "reader_window": ["2026-06-01T00:00:00+00:00", None],
                "fields": {
                    "device_id": {"type": "string", "required": True},
                    "tenant_id": {"type": "string", "required": True},
                },
                "defaults": {},
            },
        ],
        "converters": [],
    }
    registry = schema_ver_mod.Registry(definition)
    at = "2026-06-15T00:00:00+00:00"

    # Additive: older v1.0.0 read by v1.2.0 gets declared default ("unknown")
    upgraded, log_up = registry.read(
        {"schema_version": "obs@1.0.0", "device_id": "d-1"}, "obs@1.2.0", at
    )
    assert upgraded["quality"] == {"state": "unknown"}
    assert upgraded["converted_from"] == "obs@1.0.0"
    assert [step["op"] for step in log_up] == ["default"]

    # Forward-compatible: newer v1.2.0 read by v1.0.0 preserves unknown_fields untouched
    downgraded, log_down = registry.read(
        {
            "schema_version": "obs@1.2.0",
            "device_id": "d-1",
            "quality": {"state": "observed"},
        },
        "obs@1.0.0",
        at,
    )
    assert downgraded["unknown_fields"] == {"quality": {"state": "observed"}}
    assert [step["op"] for step in log_down] == ["preserved_unknown_field"]

    # Queue parks incompatible major jump (1.0.0 -> 2.0.0) without losing or mutating envelope
    queue = [
        {"envelope_id": "env-ok", "payload": {"schema_version": "obs@1.0.0", "device_id": "d-1"}},
        {"envelope_id": "env-brk", "payload": {"schema_version": "obs@1.0.0", "device_id": "d-2"}},
    ]
    res_q = schema_ver_mod.process_queue([queue[1]], registry, "obs@2.0.0", at)
    assert res_q["accepted"] == []
    assert len(res_q["parked"]) == 1
    assert res_q["parked"][0]["reason"] == "incompatible_version"
    assert res_q["parked"][0]["envelope"] == queue[1]

    # Type mismatch never coerces bool to integer
    assert schema_ver_mod.MAX_LOG_ENTRIES == 16
    with pytest.raises(schema_ver_mod.VersionRejected) as exc_type:
        registry.read({"schema_version": "obs@1.2.0", "device_id": 123}, "obs@1.2.0", at)
    assert exc_type.value.reason == "type_mismatch"


def test_collector_version_management_package_invariants() -> None:
    matrix = collector_ver_mod.COMPATIBILITY_MATRIX
    assert matrix["bastet-collector"]["current"] == "2.0.0"
    assert matrix["generic-http-collector"]["current"] == "1.3.0"
    assert collector_ver_mod.native_schema(matrix["bastet-collector"]) == "2.0.0"
    assert collector_ver_mod.native_schema(matrix["generic-http-collector"]) == "1.3.0"

    assert (
        collector_ver_mod.assess(matrix, "bastet-collector", "2.0.0", "2.0.0").verdict
        == "compatible"
    )
    assert (
        collector_ver_mod.assess(matrix, "bastet-collector", "1.5.0", "1.0.0").verdict == "upgrade"
    )
    fb = collector_ver_mod.assess(matrix, "bastet-collector", "3.0.0", "3.0.0")
    assert fb.verdict == "fallback" and fb.fallback_version == "2.5.0"

    assert (
        collector_ver_mod.assess(matrix, "bastet-collector", "unknown", "1.0.0").reason
        == "unknown_version"
    )
    assert (
        collector_ver_mod.assess(matrix, "bastet-collector", "1.5.0", "2.0.0").reason
        == "version_outside_schema_window"
    )
    assert (
        collector_ver_mod.assess(matrix, "unknown-collector", "1.0.0", "1.0.0").reason
        == "unknown_collector"
    )

    # Provenance-preserving bucketing & non-mutating upgrade
    ledger = collector_ver_mod.CollectorLedger(matrix)
    rec_v1 = collector_ver_mod.CollectorRecord(
        collector_name="bastet-collector",
        collector_version="1.5.0",
        schema_version="1.0.0",
        source_contract_version="1.0.0",
        payload={"device_id": "synth-1"},
        build_id="build-001",
        provenance=("ingested:raw-v1",),
    )
    rec_bad = collector_ver_mod.CollectorRecord(
        collector_name="bastet-collector",
        collector_version="unknown",
        schema_version="1.0.0",
        source_contract_version="1.0.0",
        payload={"device_id": "synth-2"},
    )
    assert ledger.ingest(rec_v1).verdict == "upgrade"
    assert ledger.ingest(rec_bad).verdict == "quarantine"
    derived = ledger.upgrade_record(rec_v1)

    assert derived.schema_version == "2.0.0"
    assert derived.provenance == ("ingested:raw-v1", "upgraded:1.0.0->2.0.0")
    assert ledger.records("bastet-collector", "1.0.0") == (rec_v1,)
    assert ledger.records("bastet-collector", "2.0.0") == (derived,)
    assert len(ledger.quarantine()) == 1
    assert ledger.quarantine()[0].reason == "unknown_version"


def test_api_versions_compat_module_invariants() -> None:
    assert api_compat_mod.negotiate("1.0.0") == {"status": "ok", "negotiated_version": "1.0.0"}
    assert api_compat_mod.negotiate("1.1.0") == {"status": "ok", "negotiated_version": "1.1.0"}

    sunset = api_compat_mod.negotiate("0.9.0")
    assert sunset["status"] == "sunset"
    assert sunset["negotiated_version"] is None
    assert sunset["migration"] == {
        "from": "0.9.0",
        "to": "1.0.0",
        "field_map": {"name": "device_name"},
    }

    unknown = api_compat_mod.negotiate("9.9.9")
    assert unknown == {"status": "unknown", "negotiated_version": None, "error": "unknown_version"}

    # Additive field tolerated by 1.0.0; enum extension "deleted" refused by 1.0.0, accepted by 1.1.0
    additive = api_compat_mod.validate_payload(
        {"device_id": "d-1", "device_name": "synth-host", "device_label": "lab"},
        "1.0.0",
    )
    assert additive == {"status": "ok", "ignored_additive_fields": ["device_label"]}

    additive_with_status = api_compat_mod.validate_payload(
        {"device_id": "d-1", "device_name": "synth-host", "status": "active", "device_label": "lab"},
        "1.0.0",
    )
    assert additive_with_status["status"] == "ok"
    assert "device_label" in additive_with_status["ignored_additive_fields"]

    enum_refused = api_compat_mod.validate_payload(
        {"device_id": "d-1", "device_name": "synth-host", "status": "deleted"},
        "1.0.0",
    )
    assert enum_refused == {
        "status": "incompatible",
        "reason": "unknown_enum",
        "field": "status",
        "value": "deleted",
    }
    enum_accepted = api_compat_mod.validate_payload(
        {"device_id": "d-1", "device_name": "synth-host", "status": "deleted"},
        "1.1.0",
    )
    assert enum_accepted["status"] == "ok"

    migrated = api_compat_mod.migrate_payload({"device_id": "d-1", "name": "legacy-host"}, "0.9.0")
    assert migrated == {
        "status": "ok",
        "migrated_to": "1.0.0",
        "payload": {"device_id": "d-1", "device_name": "legacy-host"},
    }
    assert api_compat_mod.migrate_payload({"name": "legacy-host"}, "9.9.9") == {
        "status": "incompatible",
        "reason": "no_migration_defined",
    }


def test_dual_source_fixture_lineage_and_three_collections_boundaries() -> None:
    schema_v1 = json.loads(SCHEMA_V1_PATH.read_text(encoding="utf-8"))
    observations = json.loads(DUAL_SOURCE_PATH.read_text(encoding="utf-8"))

    assert len(observations) == 2
    assert len({obs["device_id"] for obs in observations}) == 1
    assert len({obs["source_id"] for obs in observations}) == 2
    for obs in observations:
        assert set(schema_v1["required"]) <= set(obs.keys())
        assert obs["schema_version"] == "1.0.0"
        assert obs["catalog_id"] is None and obs["match_confidence"] is None
        assert obs["quality"]["state"] == "partial"

    cb = RECEIPT["collections_boundary"]
    assert set(cb["separated_schemas"]) == {"user_data", "hardware_catalog", "software_catalog"}
    assert cb["unit_records_confined_to"] == "user_data"
    assert cb["preserve_source_payload_lineage"] is True
    assert cb["explicit_unverified_fields"] is True

    # Rejects attempts to route unit records into hardware_catalog or software_catalog
    for bad_target in ("hardware_catalog", "software_catalog"):
        res = _eval_offline(
            RECEIPT,
            {
                "schema": "1.2.0",
                "collections": ["user_data", bad_target],
                "unit_record_target": bad_target,
            },
        )
        assert res["compatible"] is False
        assert res["classification"] == "refuse_unsupported_pairing"
        assert "unit_records_must_remain_in_user_data" in res["reasons"]


# ---------------------------------------------------------------------------
# 5. Unexercised capabilities disclosure & non-mutating ST02 execution report
# ---------------------------------------------------------------------------


def build_st02_verification_report() -> dict[str, Any]:
    """Replay ST02 controls and package checks in-memory; assert zero file mutations."""
    pinned_paths: dict[str, Path] = {
        "receipt": RECEIPT_PATH,
        "runbook": DOC_PATH,
        "evaluator": EVAL_PATH,
        "parent_test": PARENT_TEST_PATH,
        "st01_test": ST01_TEST_PATH,
        "schema_v1": SCHEMA_V1_PATH,
        "dual_source": DUAL_SOURCE_PATH,
        "schema_versioning": SCHEMA_VER_PATH,
        "collector_version_management": COLLECTOR_VER_PATH,
        "versions_compat": API_COMPAT_PATH,
    }
    pre_hashes = {name: _sha256_file(path) for name, path in pinned_paths.items()}

    receipt_check = _verify_offline(copy.deepcopy(RECEIPT), root=ROOT)
    ops_gate = ev.evaluate_operational_approval(copy.deepcopy(RECEIPT), root=ROOT)

    control_results: list[dict[str, Any]] = []
    for ctrl in RECEIPT["controls"]:
        cid = ctrl["id"]
        if "input" in ctrl:
            outcome = _eval_offline(RECEIPT, ctrl["input"])
            matched = (
                outcome["disposition"] == ctrl["actual_disposition"]
                and outcome["classification"] == ctrl["expected_classification"]
            )
            control_results.append(
                {
                    "id": cid,
                    "kind": ctrl["kind"],
                    "expected_disposition": ctrl["expected_disposition"],
                    "actual_disposition": outcome["disposition"],
                    "matched": matched,
                }
            )
        else:
            control_results.append(
                {
                    "id": cid,
                    "kind": ctrl["kind"],
                    "expected_disposition": ctrl["expected_disposition"],
                    "actual_disposition": ctrl["actual_disposition"],
                    "matched": ctrl["actual_disposition"] in ("not_run", "not_supported"),
                }
            )

    post_hashes = {name: _sha256_file(path) for name, path in pinned_paths.items()}

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "operational_approval_granted": False,
        "implicit_deploy_allowed": False,
        "passive_discovery_only": True,
        "compute_opt_in_required": True,
        "receipt_valid": receipt_check["valid"],
        "operational_approval_gate_approved": ops_gate["approved"],
        "pinned_files_unmutated": pre_hashes == post_hashes,
        "all_named_controls_matched": all(c["matched"] for c in control_results),
        "control_results": control_results,
        "unexercised_capabilities": [
            {
                "id": "live-fleet-collector-rollout",
                "status": "not_supported",
                "reason": "Out of scope for 1A/2A offline synthetic suite",
            },
            {
                "id": "live-pg-migration-dry-run",
                "status": "not_run",
                "reason": "Deferred to live PostgreSQL expand/contract lane",
            },
            {
                "id": "compiled-runtime-binary-distribution",
                "status": "not_run",
                "reason": "Pending M2+ runtime decision (ADR 0003); synthetic zero checksum retained",
            },
            {
                "id": "real-user-byod-compute-workloads",
                "status": "not_supported",
                "reason": "Excluded; passive_discovery_only is true and compute requires explicit opt-in",
            },
        ],
    }


def test_st02_execution_report_is_deterministic_non_mutating_and_blocks_ops_approval() -> None:
    report_a = build_st02_verification_report()
    report_b = build_st02_verification_report()
    assert report_a == report_b

    assert report_a["work_item"] == WORK_ITEM_ID
    assert report_a["issue"] == ISSUE_NUMBER
    assert report_a["offline_only"] is True
    assert report_a["live_network_used"] is False
    assert report_a["live_database_used"] is False
    assert report_a["operational_approval_granted"] is False
    assert report_a["implicit_deploy_allowed"] is False
    assert report_a["passive_discovery_only"] is True
    assert report_a["compute_opt_in_required"] is True
    assert report_a["receipt_valid"] is True
    assert report_a["operational_approval_gate_approved"] is False
    assert report_a["pinned_files_unmutated"] is True
    assert report_a["all_named_controls_matched"] is True

    ops = ev.evaluate_operational_approval(copy.deepcopy(RECEIPT), root=ROOT)
    assert ops["approved"] is False
    assert "synthetic_evidence_only" in ops["reasons"]
    assert "non_covered_cases_present" in ops["reasons"]
    assert "incomplete_for_ops:live-fleet-collector-rollout" in ops["reasons"]
    assert "incomplete_for_ops:live-pg-migration-dry-run" in ops["reasons"]

    unexercised = report_a["unexercised_capabilities"]
    assert {item["status"] for item in unexercised} == {"not_run", "not_supported"}
    for entry in RECEIPT["non_covered_cases"]:
        assert any(
            item["id"].split("-", 1)[0] in entry or "binary" in entry or "passive" in entry
            for item in unexercised
        )
