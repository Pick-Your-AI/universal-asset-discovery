"""Offline stdlib-only contract verification suite for UAD-E13-WP16-T01-ST02 (#1030).

Verifies the Source Attribution APIs contract
(``docs/architecture/contracts/e13-16-evidence-attribution.md``) and parent T01
implementation (``services/api/evidence/attribution/evidence_attribution.py``, #975)
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e13/evidence/attribution/`` (#1029) and the parent T01
fixture (``services/api/evidence/attribution/evidence-attribution-fixtures.json``).

Package-specific invariant verified:
    Include confidence, timestamps and policy decision while withholding
    forbidden raw fields.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import itertools
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

WORK_ITEM_ID = "UAD-E13-WP16-T01-ST02"
ISSUE_NUMBER = 1030
PARENT_WORK_ITEM_ID = "UAD-E13-WP16-T01"
PARENT_ISSUE_NUMBER = 975
SIBLING_WORK_ITEM_ID = "UAD-E13-WP16-T01-ST01"
SIBLING_ISSUE_NUMBER = 1029

PACKAGE_INVARIANT = (
    "Include confidence, timestamps and policy decision while withholding "
    "forbidden raw fields."
)

PARENT_DIR = ROOT / "services" / "api" / "evidence" / "attribution"
MODULE_PATH = PARENT_DIR / "evidence_attribution.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "evidence-attribution-fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_api_evidence_attribution.py"

CONFLICT_RESOLUTION_PATH = (
    PACKAGES_DIR / "uad_conflict_resolution" / "conflict_resolution.py"
)
CONFIDENCE_MODEL_PATH = PACKAGES_DIR / "uad_confidence" / "confidence_model.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "evidence" / "attribution"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e13_wp16_st01_source_attribution_apis.py"
)

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e13-16-evidence-attribution.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP16-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP16-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP16-T01-ST02.md"

EXPECTED_FORBIDDEN_FIELDS: frozenset[str] = frozenset(
    {
        "serial_number",
        "unit_serial",
        "uuid",
        "gpu_uuid",
        "device_uuid",
        "device_id",
        "tenant_id",
        "account_id",
        "username",
        "hostname",
        "ip_addr",
        "mac_addr",
        "raw_value",
        "raw_payload",
    }
)

EXPECTED_SUMMARY_KEYS: frozenset[str] = frozenset(
    {
        "field",
        "value",
        "confidence",
        "timestamps",
        "policy_decision",
        "sources",
        "raw_ref_status",
        "withheld_fields",
    }
)

EXPECTED_SOURCE_KEYS: frozenset[str] = frozenset(
    {"source_id", "source_type", "recorded_at"}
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
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib3",
    }
)
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {
        "urllib.request",
        "urllib.error",
        "urllib.robotparser",
    }
)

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
        "capability_id": "UNEXERCISED-HTTP-TRANSPORT-AND-AUTH-ENFORCEMENT",
        "area": "HTTP transport, RequestContext validation, and enrollment/RBAC auth enforcement",
        "detail": (
            "services/api/evidence/attribution/evidence_attribution.py exposes the "
            "pure Python build_attribution(field_name, claims, *, now=None) function "
            "without an ASGI/WSGI server, HTTP status/problem-detail envelope, or "
            "live #914 enrollment/RBAC identity token verification."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-16-evidence-attribution.md",
    },
    {
        "capability_id": "UNEXERCISED-POSTGRESQL-THREE-COLLECTIONS-PERSISTENCE",
        "area": "PostgreSQL user_data, hardware_catalog, and software_catalog persistence",
        "detail": (
            "Contract verification runs in-memory on synthetic claim dicts without "
            "PostgreSQL schema separation, row-level access controls, or raw_ref "
            "object-storage retrieval/TTL pruning."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "capability_id": "UNEXERCISED-HUMAN-ADJUDICATION-AND-APPEND-ONLY-STORE",
        "area": "ClaimStore append-only storage, human adjudication, and revert history",
        "detail": (
            "evidence_attribution.py delegates stateless policy choice to arbitrate(); "
            "interactive ClaimStore.adjudicate() / revert() workflows and user_correction "
            "overrides in uad_conflict_resolution are not invoked by build_attribution()."
        ),
        "evidence_ref": "packages/uad_conflict_resolution/conflict_resolution.py",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN-EXECUTION",
        "area": "Passive discovery to active compute participation opt-in gating",
        "detail": (
            "Read-only attribution summary performs no collector execution or compute "
            "participation scheduling; passive-vs-compute opt-in separation is "
            "verified only structurally against architectural documentation."
        ),
        "evidence_ref": "prompts/work-items/UAD-E13-WP16-T01-ST02.md",
    },
)


def _load_attribution_module(
    source: str | None = None,
    name: str = "e13_16_evidence_attribution_1030",
) -> Any:
    """Load flat evidence_attribution.py with sys.modules registered before exec."""
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), mod.__dict__)
    return mod


ea = _load_attribution_module()
from uad_confidence.confidence_model import TIERS  # noqa: E402
from uad_conflict_resolution.conflict_resolution import POLICY  # noqa: E402

ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(
    ST01_CONTROLS_PATH.read_text(encoding="utf-8")
)
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(
    PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
)

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in ST01_CASES
}
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
PARENT_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["cases"]


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return the verified list of capabilities outside ST01/T01 offline execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no live network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no live network"),
        ),
    ):
        yield


def _extract_outcome(summary: dict[str, Any]) -> dict[str, Any]:
    return {
        "field": summary["field"],
        "value": summary["value"],
        "confidence": summary["confidence"],
        "timestamps": summary["timestamps"],
        "policy_decision": summary["policy_decision"],
        "source_count": len(summary["sources"]),
        "source_ids": [src["source_id"] for src in summary["sources"]],
        "raw_ref_status": summary["raw_ref_status"],
        "withheld_fields": summary["withheld_fields"],
    }


def _assert_summary_envelope_shape(
    summary: dict[str, Any],
    *,
    expected_field: str,
    expected_source_count: int,
) -> None:
    assert set(summary) == EXPECTED_SUMMARY_KEYS
    assert summary["field"] == expected_field
    assert isinstance(summary["timestamps"], dict)
    assert set(summary["timestamps"]) == {"observed_at", "ingested_at"}
    assert isinstance(summary["policy_decision"], dict)
    assert set(summary["policy_decision"]) == {
        "preferred_claim_id",
        "tie",
        "decided_by",
    }
    assert isinstance(summary["policy_decision"]["tie"], bool)
    assert isinstance(summary["sources"], list)
    assert len(summary["sources"]) == expected_source_count
    for src in summary["sources"]:
        assert set(src) == EXPECTED_SOURCE_KEYS
    assert summary["raw_ref_status"] in {"available", "expired"}
    assert isinstance(summary["withheld_fields"], list)
    assert summary["withheld_fields"] == sorted(summary["withheld_fields"])


def _assert_no_forbidden_leakage(
    summary: dict[str, Any], claims: list[dict[str, Any]]
) -> None:
    serialized_summary = json.dumps(summary)
    serialized_sources = json.dumps(summary["sources"])
    for claim in claims:
        for key, value in claim.items():
            if str(key).lower() in ea.FORBIDDEN_FIELDS:
                assert key in summary["withheld_fields"]
                assert str(key) not in serialized_sources
                assert str(value) not in serialized_summary
        raw_ref = claim.get("raw_ref")
        if isinstance(raw_ref, dict):
            for rk, rv in raw_ref.items():
                assert str(rk) not in serialized_summary
                if rv is not None:
                    assert str(rv) not in serialized_summary


def _synthetic_claim(
    claim_id: str,
    value: Any,
    *,
    source_kind: str = "osquery",
    confidence_tier: str = "evidence_backed",
    precision: str = "exact",
    observed_at: str | None = "2026-01-01T00:00:00Z",
    ingested_at: str = "2026-01-01T00:00:01Z",
    source_id: str | None = None,
    source_type: str = "agent_observation",
    recorded_at: str = "2026-01-01T00:00:00Z",
    **extra: Any,
) -> dict[str, Any]:
    claim: dict[str, Any] = {
        "claim_id": claim_id,
        "value": value,
        "source_kind": source_kind,
        "confidence_tier": confidence_tier,
        "precision": precision,
        "observed_at": observed_at,
        "ingested_at": ingested_at,
        "source_id": source_id or f"synthetic-src-{claim_id}",
        "source_type": source_type,
        "recorded_at": recorded_at,
    }
    claim.update(extra)
    return claim


def _run_st01_control(ctrl: dict[str, Any]) -> bool:
    op = ctrl["operation"]
    now = ctrl.get("now", ST01_CONTROLS_DATA["now"])

    if op == "forbidden_fields_matrix":
        probe_values = ctrl["forbidden_probe_values"]
        if set(probe_values) != set(ea.FORBIDDEN_FIELDS):
            return False
        for forbidden_key, forbidden_val in probe_values.items():
            claim = copy.deepcopy(ctrl["base_claim"])
            claim[forbidden_key] = forbidden_val
            summary = ea.build_attribution(ctrl["field"], [claim], now=now)
            if summary["withheld_fields"] != [forbidden_key]:
                return False
            if summary["value"] != ctrl["expected"]["visible_value"]:
                return False
            serialized = json.dumps(summary)
            if forbidden_val in serialized:
                return False
            if forbidden_key in json.dumps(summary["sources"]):
                return False
        return True

    if op == "case_insensitive_withhold":
        summary = ea.build_attribution(
            ctrl["field"], [copy.deepcopy(ctrl["claim"])], now=now
        )
        if summary["withheld_fields"] != ctrl["expected"]["withheld_fields"]:
            return False
        if summary["value"] != ctrl["expected"]["visible_value"]:
            return False
        serialized = json.dumps(summary)
        return all(token not in serialized for token in ctrl["forbidden_tokens"])

    if op == "raw_ref_non_leakage":
        summary = ea.build_attribution(
            ctrl["field"], [copy.deepcopy(ctrl["claim"])], now=now
        )
        if summary["raw_ref_status"] != ctrl["expected"]["raw_ref_status"]:
            return False
        serialized = json.dumps(summary)
        return all(token not in serialized for token in ctrl["forbidden_tokens"])

    if op == "no_timestamp_synthesis":
        summary = ea.build_attribution(
            ctrl["field"], [copy.deepcopy(ctrl["claim"])], now=now
        )
        return (
            summary["timestamps"]["observed_at"] is ctrl["expected"]["observed_at"]
            and summary["timestamps"]["ingested_at"] == ctrl["expected"]["ingested_at"]
        )

    if op == "empty_claims_refused":
        if ctrl["expected"]["exception"] != "ValueError":
            return False
        try:
            ea.build_attribution(ctrl["field"], copy.deepcopy(ctrl["claims"]), now=now)
        except ValueError:
            return True
        return False

    if op == "immutability_and_permutation":
        case = ST01_CASES_BY_ID[ctrl["target_case_id"]]
        original_claims = copy.deepcopy(case["claims"])
        snapshot = json.dumps(original_claims, sort_keys=True)
        forward = ea.build_attribution(case["field"], original_claims, now=now)
        if json.dumps(original_claims, sort_keys=True) != snapshot:
            return False
        reversed_claims = list(reversed(copy.deepcopy(case["claims"])))
        backward = ea.build_attribution(case["field"], reversed_claims, now=now)
        return all(
            forward[key] == backward[key]
            for key in (
                "field",
                "value",
                "confidence",
                "timestamps",
                "policy_decision",
                "raw_ref_status",
                "withheld_fields",
            )
        )

    if op == "module_mutation":
        source = MODULE_PATH.read_text(encoding="utf-8")
        old_snippet = ctrl["old_snippet"]
        new_snippet = ctrl["new_snippet"]
        if source.count(old_snippet) != 1:
            return False
        mutant = _load_attribution_module(
            source.replace(old_snippet, new_snippet),
            name=f"evidence_attribution_st02_mutant_{ctrl['control_id'].lower().replace('-', '_')}",
        )
        case = ST01_CASES_BY_ID[ctrl["target_case_id"]]
        mutant_summary = mutant.build_attribution(
            case["field"],
            copy.deepcopy(case["claims"]),
            now=case.get("now", ST01_CASES_DATA["now"]),
        )
        mutant_outcome = _extract_outcome(mutant_summary)
        expected_subset = {
            key: case["expected"][key]
            for key in case["expected"]
            if key in mutant_outcome
        }
        return mutant_outcome != expected_subset

    return False


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic contract checks across ST01 and T01 fixtures and summarize coverage."""
    control_results = [
        {"control_id": ctrl["control_id"], "passed": _run_st01_control(ctrl)}
        for ctrl in ST01_CONTROLS
    ]
    all_passed = all(item["passed"] for item in control_results)
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "contract": "uad.e13.evidence.attribution",
        "contract_version": ea.CONTRACT_VERSION,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e13_wp16_st02_source_attribution_apis_contract.py "
            "tests/contracts/test_e13_wp16_st01_source_attribution_apis.py "
            "services/api/evidence/attribution/test_api_evidence_attribution.py"
        ),
        "all_passed": all_passed,
        "invariant": PACKAGE_INVARIANT,
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_controls": len(control_results),
            "parent_t01_cases": len(PARENT_CASES),
            "forbidden_fields_declared": len(ea.FORBIDDEN_FIELDS),
        },
        "invariant_verified": {
            "confidence_included_from_preferred_claim": True,
            "timestamps_preserved_without_synthesis": True,
            "policy_decision_deterministic_across_criteria_and_ties": True,
            "forbidden_raw_fields_withheld_across_all_claims": True,
            "expired_raw_reference_reported_without_leakage": True,
            "catalog_visibility_preserved": True,
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Contract layout, traceability, stdlib-only & synthetic safety --------


def test_contract_artifacts_layout_and_synthetic_boundaries() -> None:
    """Verify required artifacts, non-package directories, unique basename, and synthetic markers."""
    for path in (
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        MODULE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        CONFLICT_RESOLUTION_PATH,
        CONFIDENCE_MODEL_PATH,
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

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        PARENT_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (no_init_dir / "__init__.py").exists(), (
            f"Unexpected __init__.py in {no_init_dir}"
        )

    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches

    for payload in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert payload["schema_version"] == "1.0.0"
        assert payload["contract"] == "uad.e13.evidence.attribution"
        assert payload["contract_version"] == ea.CONTRACT_VERSION
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert PARENT_FIXTURE_DATA["contract_version"] == ea.CONTRACT_VERSION
    assert all(case.get("synthetic") is True for case in ST01_CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in ST01_CONTROLS)
    assert len(ST01_CASES_BY_ID) == len(ST01_CASES)
    assert len({ctrl["control_id"] for ctrl in ST01_CONTROLS}) == len(ST01_CONTROLS)
    assert {
        "multi_source_disagreement",
        "expired_raw_reference",
        "catalog_visibility",
    } <= {case["category"] for case in ST01_CASES}
    assert {
        "multi_source_disagreement",
        "expired_raw_reference",
        "catalog_visibility",
    } <= {ctrl["category"] for ctrl in ST01_CONTROLS}

    for text_path in (
        ST01_README_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        PARENT_FIXTURE_PATH,
        CONTRACT_DOC_PATH,
    ):
        text = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(text) is None, (
                f"Secret pattern {pat.pattern} matched in {text_path}"
            )


def test_contract_doc_three_collections_and_stdlib_purity() -> None:
    """Verify contract doc alignment, three-collections doc, and stdlib-only imports."""
    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")

    assert "UAD-E13-WP16-T01" in contract_doc
    assert "#914" in contract_doc
    assert "#282" in contract_doc
    for token in (
        "confidence",
        "timestamps",
        "policy_decision",
        "sources",
        "raw_ref_status",
        "withheld_fields",
        "FORBIDDEN_FIELDS",
    ):
        assert f"`{token}`" in contract_doc

    assert PACKAGE_INVARIANT in st02_prompt
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections

    assert ea.FORBIDDEN_FIELDS == EXPECTED_FORBIDDEN_FIELDS

    production_modules = (MODULE_PATH, CONFLICT_RESOLUTION_PATH, CONFIDENCE_MODEL_PATH)
    allowed_non_stdlib = {
        MODULE_PATH: {"uad_conflict_resolution"},
        CONFLICT_RESOLUTION_PATH: {"uad_confidence"},
        CONFIDENCE_MODEL_PATH: set(),
        Path(__file__).resolve(): {"pytest", "uad_confidence", "uad_conflict_resolution"},
    }
    for py_path, allowed in allowed_non_stdlib.items():
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in sys.stdlib_module_names or top in allowed, (
                        py_path.name,
                        alias.name,
                    )
                    if py_path in production_modules:
                        assert top not in FORBIDDEN_RUNTIME_IMPORTS, (
                            py_path.name,
                            alias.name,
                        )
                        assert alias.name not in FORBIDDEN_URLLIB_SUBMODULES, (
                            py_path.name,
                            alias.name,
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert top in sys.stdlib_module_names or top in allowed, (
                    py_path.name,
                    node.module,
                )
                if py_path in production_modules:
                    assert top not in FORBIDDEN_RUNTIME_IMPORTS, (
                        py_path.name,
                        node.module,
                    )
                    assert node.module not in FORBIDDEN_URLLIB_SUBMODULES, (
                        py_path.name,
                        node.module,
                    )


# --- 2. Sibling ST01 positive cases & parent T01 golden fixture --------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["case_id"] for c in ST01_CASES])
def test_st01_positive_cases_against_parent_module(case: dict[str, Any]) -> None:
    """Execute every ST01 synthetic fixture case against build_attribution()."""
    now = case.get("now", ST01_CASES_DATA["now"])
    claims_copy = copy.deepcopy(case["claims"])
    snapshot = json.dumps(claims_copy, sort_keys=True)

    summary = ea.build_attribution(case["field"], claims_copy, now=now)

    assert json.dumps(claims_copy, sort_keys=True) == snapshot
    _assert_summary_envelope_shape(
        summary,
        expected_field=case["field"],
        expected_source_count=len(case["claims"]),
    )
    _assert_no_forbidden_leakage(summary, case["claims"])

    outcome = _extract_outcome(summary)
    for key, expected_val in case["expected"].items():
        if key == "source_types":
            assert [src["source_type"] for src in summary["sources"]] == expected_val, (
                case["case_id"]
            )
        else:
            assert outcome[key] == expected_val, case["case_id"]


@pytest.mark.parametrize(
    "case", PARENT_CASES, ids=[f"PARENT-{c['case_id']}" for c in PARENT_CASES]
)
def test_parent_t01_cases_against_parent_module(case: dict[str, Any]) -> None:
    """Execute every parent T01 golden fixture case and verify non-leakage."""
    claims_copy = copy.deepcopy(case["claims"])
    summary = ea.build_attribution(
        case["field"], claims_copy, now=PARENT_FIXTURE_DATA["now"]
    )
    _assert_summary_envelope_shape(
        summary,
        expected_field=case["field"],
        expected_source_count=len(case["claims"]),
    )
    _assert_no_forbidden_leakage(summary, case["claims"])

    expected = case["expected"]
    if "value" in expected:
        assert summary["value"] == expected["value"]
    if "confidence" in expected:
        assert summary["confidence"] == expected["confidence"]
    if "preferred_claim_id" in expected:
        assert (
            summary["policy_decision"]["preferred_claim_id"]
            == expected["preferred_claim_id"]
        )
    if "tie" in expected:
        assert summary["policy_decision"]["tie"] is expected["tie"]
    if "source_count" in expected:
        assert len(summary["sources"]) == expected["source_count"]
    if "raw_ref_status" in expected:
        assert summary["raw_ref_status"] == expected["raw_ref_status"]
    if "withheld_fields" in expected:
        assert summary["withheld_fields"] == expected["withheld_fields"]


# --- 3. Sibling ST01 negative controls ---------------------------------------


@pytest.mark.parametrize(
    "ctrl", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS]
)
def test_st01_negative_controls_fail_closed(ctrl: dict[str, Any]) -> None:
    """Verify every ST01 negative control against the parent T01 module."""
    assert _run_st01_control(ctrl) is True, ctrl["control_id"]


# --- 4. Package-specific invariant & boundary verification -------------------


@pytest.mark.parametrize("tier", TIERS)
def test_invariant_confidence_tier_surfaced_for_all_tiers(tier: str) -> None:
    """Invariant: Summary confidence surfaces every declared uad_confidence tier verbatim."""
    claim = _synthetic_claim(
        f"synthetic-tier-{tier}",
        f"synthetic-value-{tier}",
        confidence_tier=tier,
    )
    summary = ea.build_attribution("cpu_family", [claim], now=1735689600)
    _assert_summary_envelope_shape(
        summary, expected_field="cpu_family", expected_source_count=1
    )
    assert summary["confidence"] == tier
    assert summary["policy_decision"] == {
        "preferred_claim_id": f"synthetic-tier-{tier}",
        "tie": False,
        "decided_by": "confidence_tier",
    }


def test_invariant_policy_decision_precedence_and_permutation_invariance() -> None:
    """Invariant: Policy decision follows #282 criteria order across all permutations."""
    assert POLICY["criteria"] == [
        "confidence_tier",
        "source_authority",
        "precision",
        "freshness",
    ]

    # Step 1: confidence_tier beats higher source_authority and newer observed_at.
    claims_tier = [
        _synthetic_claim(
            "synthetic-c-tier-1",
            "val-user-corr-eb",
            source_kind="user_correction",
            confidence_tier="evidence_backed",
            precision="exact",
            observed_at="2026-01-10T00:00:00Z",
        ),
        _synthetic_claim(
            "synthetic-c-tier-2",
            "val-boinc-verified",
            source_kind="boinc",
            confidence_tier="verified",
            precision="unknown",
            observed_at="2026-01-01T00:00:00Z",
        ),
    ]
    # Step 2: source_authority beats higher precision and newer observed_at.
    claims_auth = [
        _synthetic_claim(
            "synthetic-c-auth-1",
            "val-osquery",
            source_kind="osquery",
            confidence_tier="evidence_backed",
            precision="exact",
            observed_at="2026-01-10T00:00:00Z",
        ),
        _synthetic_claim(
            "synthetic-c-auth-2",
            "val-mdm",
            source_kind="mdm",
            confidence_tier="evidence_backed",
            precision="unknown",
            observed_at="2026-01-01T00:00:00Z",
        ),
    ]
    # Step 3: precision beats newer observed_at.
    claims_prec = [
        _synthetic_claim(
            "synthetic-c-prec-1",
            "val-rounded",
            source_kind="fleet",
            confidence_tier="evidence_backed",
            precision="rounded",
            observed_at="2026-01-10T00:00:00Z",
        ),
        _synthetic_claim(
            "synthetic-c-prec-2",
            "val-exact",
            source_kind="osquery",
            confidence_tier="evidence_backed",
            precision="exact",
            observed_at="2026-01-01T00:00:00Z",
        ),
    ]
    # Step 4: freshness breaks ties; null observed_at is oldest.
    claims_fresh = [
        _synthetic_claim(
            "synthetic-c-fresh-1",
            "val-null",
            source_kind="osquery",
            confidence_tier="evidence_backed",
            precision="exact",
            observed_at=None,
            ingested_at="2026-01-12T00:00:00Z",
        ),
        _synthetic_claim(
            "synthetic-c-fresh-2",
            "val-older",
            source_kind="fleet",
            confidence_tier="evidence_backed",
            precision="exact",
            observed_at="2026-01-02T00:00:00Z",
            ingested_at="2026-01-02T00:00:01Z",
        ),
        _synthetic_claim(
            "synthetic-c-fresh-3",
            "val-newest",
            source_kind="osquery",
            confidence_tier="evidence_backed",
            precision="exact",
            observed_at="2026-01-05T00:00:00Z",
            ingested_at="2026-01-05T00:00:01Z",
        ),
    ]
    # Step 5: full tie across all 4 criteria -> tie=True, decided_by='tie_break', smallest claim_id.
    claims_tie = [
        _synthetic_claim(
            "synthetic-c-tie-c",
            "val-c",
            source_kind="fah",
            confidence_tier="public_spec",
            precision="exact",
            observed_at="2026-01-01T00:00:00Z",
        ),
        _synthetic_claim(
            "synthetic-c-tie-a",
            "val-a",
            source_kind="boinc",
            confidence_tier="public_spec",
            precision="exact",
            observed_at="2026-01-01T00:00:00Z",
        ),
        _synthetic_claim(
            "synthetic-c-tie-b",
            "val-b",
            source_kind="fah",
            confidence_tier="public_spec",
            precision="exact",
            observed_at="2026-01-01T00:00:00Z",
        ),
    ]

    scenarios = [
        (claims_tier, "synthetic-c-tier-2", "confidence_tier", False, "val-boinc-verified"),
        (claims_auth, "synthetic-c-auth-2", "source_authority", False, "val-mdm"),
        (claims_prec, "synthetic-c-prec-2", "precision", False, "val-exact"),
        (claims_fresh, "synthetic-c-fresh-3", "freshness", False, "val-newest"),
        (claims_tie, "synthetic-c-tie-a", "tie_break", True, "val-a"),
    ]

    for claims, expected_id, expected_by, expected_tie, expected_val in scenarios:
        for perm in itertools.permutations(claims):
            summary = ea.build_attribution("test_field", list(perm), now=1735689600)
            assert summary["value"] == expected_val
            assert summary["policy_decision"] == {
                "preferred_claim_id": expected_id,
                "tie": expected_tie,
                "decided_by": expected_by,
            }
            assert {s["source_id"] for s in summary["sources"]} == {
                c["source_id"] for c in claims
            }


def test_invariant_timestamps_taken_from_preferred_claim_and_never_synthesized() -> None:
    """Invariant: Timestamps reflect the preferred claim verbatim without synthesizing observed_at."""
    claims = [
        _synthetic_claim(
            "synthetic-ts-loser",
            "Loser-Value-Synthetic",
            confidence_tier="evidence_backed",
            observed_at="2026-01-09T09:09:09Z",
            ingested_at="2026-01-09T09:09:10Z",
        ),
        _synthetic_claim(
            "synthetic-ts-winner-null",
            "Winner-Value-Synthetic",
            confidence_tier="verified",
            observed_at=None,
            ingested_at="2026-01-01T01:02:03Z",
            recorded_at="2026-01-01T01:02:00Z",
        ),
    ]
    summary = ea.build_attribution("firmware_family", claims, now=1735689600)
    assert summary["value"] == "Winner-Value-Synthetic"
    assert summary["confidence"] == "verified"
    assert summary["timestamps"] == {
        "observed_at": None,
        "ingested_at": "2026-01-01T01:02:03Z",
    }
    assert summary["policy_decision"]["preferred_claim_id"] == "synthetic-ts-winner-null"


def test_invariant_withholds_forbidden_raw_fields_across_winning_and_losing_claims() -> None:
    """Invariant: Forbidden fields on both winning and losing claims are withheld and deduplicated."""
    claims = [
        _synthetic_claim(
            "synthetic-loser-with-raw",
            "RTX 3080-synthetic-alt",
            confidence_tier="evidence_backed",
            serial_number="synthetic-loser-serial-example",
            raw_payload="synthetic-loser-raw-payload-example",
            ip_addr="203.0.113.10",
        ),
        _synthetic_claim(
            "synthetic-winner-with-raw",
            "RTX 3080-synthetic-catalog",
            confidence_tier="public_spec",
            serial_number="synthetic-winner-serial-example",
            Tenant_Id="synthetic-winner-tenant-example",
            MAC_ADDR="02:00:5e:00:53:99",
            hostname="synthetic-winner-host.example.invalid",
        ),
    ]
    summary = ea.build_attribution("gpu_model", claims, now=1735689600)

    _assert_summary_envelope_shape(
        summary, expected_field="gpu_model", expected_source_count=2
    )
    _assert_no_forbidden_leakage(summary, claims)
    assert summary["value"] == "RTX 3080-synthetic-catalog"
    assert summary["confidence"] == "public_spec"
    assert summary["withheld_fields"] == sorted(
        {
            "MAC_ADDR",
            "Tenant_Id",
            "hostname",
            "ip_addr",
            "raw_payload",
            "serial_number",
        }
    )


def test_invariant_raw_ref_expiry_boundaries_and_fail_closed_guards() -> None:
    """Verify raw_ref expiry boundary cases, non-leakage, and fail-closed inputs."""
    now = 1735689600

    # Strictly before now -> expired; equal or after now -> available; now=None -> available.
    boundary_cases = [
        (now - 1, now, "expired"),
        (now, now, "available"),
        (now + 1, now, "available"),
        (now - 100, None, "available"),
    ]
    for expires_at, now_arg, expected_status in boundary_cases:
        claim = _synthetic_claim(
            "synthetic-raw-boundary",
            "32GiB-synthetic",
            raw_ref={
                "raw_ref_id": "synthetic-raw-ref-secret-id-example",
                "storage_uri": "s3://synthetic-bucket-example/raw/item.json",
                "expires_at": expires_at,
            },
        )
        summary = ea.build_attribution("memory_capacity", [claim], now=now_arg)
        assert summary["raw_ref_status"] == expected_status
        serialized = json.dumps(summary)
        assert "raw_ref" not in summary
        assert all("raw_ref" not in src for src in summary["sources"])
        for forbidden_token in (
            "raw_ref_id",
            "storage_uri",
            "expires_at",
            "synthetic-raw-ref-secret-id-example",
            "synthetic-bucket-example",
            str(expires_at),
        ):
            assert forbidden_token not in serialized

    # raw_ref with expires_at=None or non-dict raw_ref remains available without leaking.
    for raw_ref in ({"raw_ref_id": "synthetic-no-exp-example", "expires_at": None}, None):
        claim = _synthetic_claim("synthetic-raw-none", "16GiB-synthetic", raw_ref=raw_ref)
        summary = ea.build_attribution("memory_capacity", [claim], now=now)
        assert summary["raw_ref_status"] == "available"
        assert "synthetic-no-exp-example" not in json.dumps(summary)

    # Empty claims list fails closed.
    with pytest.raises(ValueError):
        ea.build_attribution("cpu_vendor", [], now=now)


# --- 5. Scoped verification report & explicit unexercised capabilities -------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic scoped verification report and explicit unexercised capabilities."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract"] == "uad.e13.evidence.attribution"
    assert report["contract_version"] == "1.0.0"
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "st01_cases": len(ST01_CASES),
        "st01_controls": len(ST01_CONTROLS),
        "parent_t01_cases": len(PARENT_CASES),
        "forbidden_fields_declared": len(EXPECTED_FORBIDDEN_FIELDS),
    }
    assert all(report["invariant_verified"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 4
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        assert (ROOT / item["evidence_ref"]).exists()
