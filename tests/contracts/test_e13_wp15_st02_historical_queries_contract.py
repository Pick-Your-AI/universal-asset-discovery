"""Offline stdlib-only contract verification suite for UAD-E13-WP15-T01-ST02 (#1028).

Verifies the E13-15 Historical Queries (as-of and observed-window) contract
(``docs/architecture/contracts/e13-15-history-as-of.md``) and parent T01
implementation (``services/api/history/as-of/history_as_of.py``, #974) against
the sibling ST01 synthetic fixtures (``tests/fixtures/uad/e13/history/as-of/``,
#1027) and the parent T01 fixture
(``services/api/history/as-of/history-as-of-fixtures.json``).

Package-specific invariant verified:
    Late ingestion does not change historical reconstructed truth without
    showing evidence timestamp.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

WORK_ITEM_ID = "UAD-E13-WP15-T01-ST02"
ISSUE_NUMBER = 1028
PARENT_WORK_ITEM_ID = "UAD-E13-WP15-T01"
PARENT_ISSUE_NUMBER = 974
SIBLING_WORK_ITEM_ID = "UAD-E13-WP15-T01-ST01"
SIBLING_ISSUE_NUMBER = 1027

PACKAGE_INVARIANT = (
    "Late ingestion does not change historical reconstructed truth without "
    "showing evidence timestamp."
)

PARENT_DIR = ROOT / "services" / "api" / "history" / "as-of"
PARENT_MODULE_PATH = PARENT_DIR / "history_as_of.py"
PARENT_TESTS_PATH = PARENT_DIR / "test_api_history_as_of.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "history-as-of-fixtures.json"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "history" / "as-of"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-15-history-as-of.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
HISTORY_SQL_PATH = ROOT / "database" / "history" / "records" / "history_records.sql"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP15-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP15-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP15-T01-ST02.md"

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "collectors",
        "ftplib",
        "http",
        "httpx",
        "os",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib",
        "urllib3",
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
        "capability_id": "UNEXERCISED-POSTGRES-BACKING-AND-RLS",
        "area": "PostgreSQL user_data.observation_history_as_of, observation_history_ordered, and forced RLS",
        "reason": (
            "Contract suite executes 100% offline against the stdlib-only in-memory "
            "HistoryReader; live PostgreSQL #1021 execution and RLS enforcement are deferred."
        ),
        "contract_keyword": "user_data.observation_history_as_of",
    },
    {
        "capability_id": "UNEXERCISED-DEDICATED-HISTORY-ROUTE-REGISTRATION",
        "area": "Dedicated history route in E13-01 route table and live HTTP/ASGI server transport",
        "reason": (
            "E13-15 reads currently authorize via boundaries.authorize on the E13-01 "
            "observations route; no dedicated history route or ASGI server runs here."
        ),
        "contract_keyword": "no history route is in the e13-01 route table yet",
    },
    {
        "capability_id": "UNEXERCISED-PER-ROLE-AND-FIELD-SCOPING",
        "area": "Per-role member and attribute field scoping (#519)",
        "reason": (
            "As documented in E13-15 Section 8, any interactive principal with tenant:read "
            "can read all attributes of tenant devices; member/field scoping is not applied yet."
        ),
        "contract_keyword": "member and field scoping",
    },
    {
        "capability_id": "UNEXERCISED-WINDOW-CURSOR-PAGINATION",
        "area": "Cursor pagination beyond the 1,000-row provisional window cap",
        "reason": (
            "Observed-window reads truncate at MAX_WINDOW_ROWS (1,000) with truncated=true; "
            "cursor pagination across large windows remains an open contract item."
        ),
        "contract_keyword": "cursor pagination is an open item",
    },
    {
        "capability_id": "UNEXERCISED-PARTITIONED-HISTORY-CUTOVER",
        "area": "Monthly partitioned observation history tables (#1022)",
        "reason": (
            "Partitioned history cutover is not yet switched over in the reference reader "
            "and is excluded from offline contract verification."
        ),
        "contract_keyword": "monthly partitioned history",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-LAYOUT",
        "area": "Nested tests/contracts/uad/e13/history/as-of/ path layout",
        "reason": (
            "Delivered at globally unique tests/contracts/ basename without adding __init__.py "
            "files under tests/contracts/ or services/api/history/."
        ),
        "contract_keyword": "tests/contracts/uad/e13/history/as-of/",
    },
)


def _load_history_module(
    source_override: str | None = None,
    module_name: str = "uad_e13_wp15_history_as_of_st02",
) -> Any:
    """Load history_as_of.py via spec_from_file_location, registering sys.modules first."""
    if source_override is None and module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to create module spec for {PARENT_MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source_override is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(PARENT_MODULE_PATH)
        exec(compile(source_override, str(PARENT_MODULE_PATH), "exec"), mod.__dict__)
    return mod


history_mod = _load_history_module()

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    boundaries,
    request_context,
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PARENT_MODULE_SRC: str = PARENT_MODULE_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_DATA: dict[str, Any] = history_mod.load_fixture(PARENT_FIXTURE_PATH)

ST01_CASES_DATA: dict[str, Any] = history_mod.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CASES_BY_NAME: dict[str, dict[str, Any]] = {c["name"]: c for c in ST01_CASES}
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
ST01_CONTROLS_BY_ID: dict[str, dict[str, Any]] = {c["control_id"]: c for c in ST01_CONTROLS}

ST01_REFUSAL_CONTROLS: list[dict[str, Any]] = [
    c for c in ST01_CONTROLS if c["kind"] == "request_refusal"
]
ST01_MUTATION_CONTROLS: list[dict[str, Any]] = [
    c for c in ST01_CONTROLS if c["kind"] == "module_mutation"
]


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every contract test remains 100% offline with zero subprocesses."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: no subprocesses"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: no subprocesses"),
        ),
    ):
        yield


def _build_context(req: dict[str, Any], label: str) -> request_context.RequestContext:
    plane_raw = req.get("plane", "private_user_device")
    plane = request_context.Plane(plane_raw)
    return request_context.RequestContext(
        request_id=f"req-{label}"[:120],
        plane=plane,
        tenant_id=req["tenant_id"],
    )


def _execute_request(
    req: dict[str, Any],
    *,
    label: str,
    module: Any = history_mod,
    fixture: dict[str, Any] = ST01_CASES_DATA,
) -> Any:
    reader = module.reader_from_fixture(fixture)
    ctx = _build_context(req, label)
    common = {
        "context": ctx,
        "principal_kind": boundaries.PrincipalKind(req["principal_kind"]),
        "scopes": set(req["scopes"]),
        "principal_tenant_id": req["principal_tenant_id"],
        "device_id": req["device_id"],
    }
    if req["op"] == "as_of":
        return reader.as_of(
            **common,
            valid_at=req.get("valid_at"),
            known_at=req.get("known_at"),
            attribute=req.get("attribute"),
        )
    if req["op"] == "window":
        return reader.observed_window(
            **common,
            start=req.get("start"),
            end=req.get("end"),
            known_at=req.get("known_at"),
        )
    raise AssertionError(f"Unsupported op {req['op']!r}")


def _summarize_response(response: Any, *, include_st01_fields: bool = True) -> dict[str, Any]:
    doc = response.document
    if response.http_status != 200:
        out: dict[str, Any] = {"status": response.http_status, "code": doc["code"]}
        reason = doc.get("details", {}).get("reason")
        if reason:
            out["reason"] = reason
        return out

    if "attributes" in doc:
        attributes: dict[str, Any] = {}
        for entry in doc["attributes"]:
            current = entry["current"] or {"history_id": None, "late": None}
            item: dict[str, Any] = {
                "history_id": current["history_id"],
                "late": current["late"],
                "changed_since_valid_at": entry["changed_since_valid_at"],
                "same_instant_disagreement": [
                    ev["history_id"] for ev in entry["same_instant_disagreement"]
                ],
            }
            if entry["changed_since_valid_at"]:
                item["known_at_valid_at"] = (
                    entry["known_at_valid_at"] and entry["known_at_valid_at"]["history_id"]
                )
                item["changed_by"] = [ev["history_id"] for ev in entry["changed_by"]]
            attributes[entry["attribute"]] = item

        out = {
            "status": 200,
            "valid_at": doc["valid_at"],
            "known_at": doc["known_at"],
            "attributes": attributes,
            "later_evidence": [ev["history_id"] for ev in doc["later_evidence"]],
            "unknown_observed_time": doc["unknown_observed_time"],
        }
        if include_st01_fields:
            out["known_at_defaulted"] = doc["known_at_defaulted"]
        return out

    if include_st01_fields:
        return {
            "status": 200,
            "window": [doc["window"]["start"], doc["window"]["end"]],
            "known_at": doc["known_at"],
            "known_at_defaulted": doc["known_at_defaulted"],
            "items": [
                [
                    item["history_id"],
                    item["late_for_window"],
                    item["is_current"],
                    item["superseded_by"]["history_id"] if item["superseded_by"] else None,
                ]
                for item in doc["items"]
            ],
        }

    return {
        "status": 200,
        "window": [doc["window"]["start"], doc["window"]["end"]],
        "known_at": doc["known_at"],
        "items": [
            [item["history_id"], item["late_for_window"], item["is_current"]]
            for item in doc["items"]
        ],
    }


def _collect_all_evidence_objects(doc: dict[str, Any]) -> list[dict[str, Any]]:
    collected: list[dict[str, Any]] = []
    for entry in doc.get("attributes", []):
        if entry.get("current") is not None:
            collected.append(entry["current"])
        if entry.get("known_at_valid_at") is not None:
            collected.append(entry["known_at_valid_at"])
        collected.extend(entry.get("changed_by", []))
        collected.extend(entry.get("same_instant_disagreement", []))
    collected.extend(doc.get("later_evidence", []))
    for item in doc.get("items", []):
        collected.append(item)
        if item.get("superseded_by") is not None:
            collected.append(item["superseded_by"])
    return collected


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP15-T01-ST02."""
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_fixture_issue": SIBLING_ISSUE_NUMBER,
        "contract": "uad.e13.history.as-of",
        "contract_version": history_mod.CONTRACT_VERSION,
        "route": history_mod.ROUTE,
        "invariant": PACKAGE_INVARIANT,
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "st01_refusal_controls": len(ST01_REFUSAL_CONTROLS),
            "st01_mutation_controls": len(ST01_MUTATION_CONTROLS),
            "st01_history_rows": len(ST01_CASES_DATA["history"]),
            "parent_t01_cases": len(PARENT_FIXTURE_DATA["cases"]),
            "parent_t01_history_rows": len(PARENT_FIXTURE_DATA["history"]),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract layout, stdlib purity, three-collections & secret hygiene ----


def test_contract_docs_prompts_layout_and_three_collections_alignment() -> None:
    for required_path in (
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        HISTORY_SQL_PATH,
        PARENT_MODULE_PATH,
        PARENT_TESTS_PATH,
        PARENT_FIXTURE_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required_path.is_file(), f"Missing expected file: {required_path}"

    # Repo layout constraints: zero __init__.py files in contracts/fixtures/history dirs.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not list((ROOT / "services" / "api" / "history").rglob("__init__.py"))

    # Contract constants match docs/architecture/contracts/e13-15-history-as-of.md.
    assert history_mod.CONTRACT_VERSION == "1.0.0"
    assert history_mod.ROUTE == "/api/v1/tenants/{tenant_id}/observations"
    assert history_mod.MIN_INSTANT == datetime(1970, 1, 1, tzinfo=timezone.utc)
    assert history_mod.MAX_INSTANT == datetime(9999, 12, 31, 23, 59, 59, tzinfo=timezone.utc)
    assert history_mod.MAX_WINDOW == timedelta(days=366)
    assert history_mod.MAX_WINDOW_ROWS == 1000

    # Three-collections boundaries: device/observation history stays in user_data.
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
    for term in ("observed_at", "ingested_at", "source_id", "source_record_id"):
        assert term in THREE_COLLECTIONS_DOC
    assert boundaries.plane_for("/api/v1/tenants/a1111111-1111-4111-8111-111111111111/observations") is (
        request_context.Plane.PRIVATE_USER_DEVICE
    )

    # Contract doc traceability to parent cases & ST01/ST02 deliverables.
    assert "#974" in CONTRACT_DOC and "#1027" in CONTRACT_DOC and "#1028" in CONTRACT_DOC
    for case in PARENT_FIXTURE_DATA["cases"]:
        assert f"`{case['name']}`" in CONTRACT_DOC, case["name"]
    for fn_name in (
        "test_default_reconstruction_is_unchanged_by_any_later_ingestion",
        "test_every_value_shows_its_evidence_timestamps",
        "test_a_changed_answer_always_carries_the_earlier_answer",
        "test_negative_control",
    ):
        assert f"def {fn_name}" in PARENT_TESTS_SRC


def test_history_module_is_stdlib_only_and_fixtures_pass_secret_hygiene() -> None:
    tree = ast.parse(PARENT_MODULE_SRC, filename=PARENT_MODULE_PATH.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert alias.name not in FORBIDDEN_RUNTIME_IMPORTS and top not in FORBIDDEN_RUNTIME_IMPORTS, (
                    f"{PARENT_MODULE_PATH.name} imports forbidden module {alias.name}"
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert node.module not in FORBIDDEN_RUNTIME_IMPORTS and top not in FORBIDDEN_RUNTIME_IMPORTS, (
                f"{PARENT_MODULE_PATH.name} imports from forbidden module {node.module}"
            )

    # Every fixture file must declare synthetic markers and contain zero key material.
    for fixture_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        raw_text = fixture_path.read_text(encoding="utf-8")
        payload = json.loads(raw_text)
        assert payload["synthetic"] is True, fixture_path.name
        for rx in SECRET_PATTERNS:
            assert rx.search(raw_text) is None, f"{fixture_path.name} matched {rx.pattern}"


# --- 2. Sibling ST01 & Parent T01 fixture verification ---------------------


def test_st01_fixtures_are_complete_and_cover_required_categories() -> None:
    assert ST01_CASES_DATA["issue"] == SIBLING_ISSUE_NUMBER
    assert ST01_CASES_DATA["work_item"] == SIBLING_WORK_ITEM_ID
    assert ST01_CASES_DATA["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert ST01_CASES_DATA["synthetic"] is True
    assert ST01_CASES_DATA["synthetic_only"] is True
    assert ST01_CASES_DATA["contains_real_pii_or_serials"] is False

    assert ST01_CONTROLS_DATA["issue"] == SIBLING_ISSUE_NUMBER
    assert ST01_CONTROLS_DATA["work_item"] == SIBLING_WORK_ITEM_ID
    assert ST01_CONTROLS_DATA["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert ST01_CONTROLS_DATA["synthetic"] is True
    assert ST01_CONTROLS_DATA["synthetic_only"] is True
    assert ST01_CONTROLS_DATA["contains_real_pii_or_serials"] is False

    assert len(ST01_CASES_BY_NAME) == len(ST01_CASES)
    assert len(ST01_CONTROLS_BY_ID) == len(ST01_CONTROLS)
    assert all(case.get("synthetic") is True for case in ST01_CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in ST01_CONTROLS)

    required_case_categories = {
        "late_ingestion",
        "same_observation_time",
        "timezone_boundary",
        "utc_range",
        "tenancy_isolation",
    }
    assert required_case_categories <= {c["category"] for c in ST01_CASES}
    assert {"same_observation_time", "timezone_boundary", "utc_range", "tenancy_isolation"} <= {
        c["category"] for c in ST01_CONTROLS
    }


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["name"] for c in ST01_CASES])
def test_st01_positive_cases_against_parent_module(case: dict[str, Any]) -> None:
    resp = _execute_request(case["request"], label=f"st01-{case['name']}")
    assert isinstance(resp, history_mod.HistoryResponse)
    assert resp.http_status == 200
    assert resp.headers == {
        "X-Request-Id": f"req-st01-{case['name']}"[:120],
        "Content-Type": "application/json",
    }
    doc = resp.document
    assert doc["contract_version"] == "1.0.0"
    assert doc["device_id"] == case["request"]["device_id"]
    assert _summarize_response(resp, include_st01_fields=True) == case["expected"]

    if "items" in doc:
        assert doc["count"] == len(doc["items"])
        assert doc["truncated"] is False


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DATA["cases"],
    ids=[c["name"] for c in PARENT_FIXTURE_DATA["cases"]],
)
def test_parent_t01_fixture_cases_against_parent_module(case: dict[str, Any]) -> None:
    resp = _execute_request(
        case["request"],
        label=f"parent-{case['name']}",
        fixture=PARENT_FIXTURE_DATA,
    )
    assert _summarize_response(resp, include_st01_fields=False) == case["expected"]


# --- 3. Package-specific invariant verification -----------------------------


def test_invariant_default_reconstruction_unchanged_by_later_ingestion() -> None:
    """Late ingestion never alters default (known_at = valid_at) reconstructed truth."""
    default_asof_cases = [
        case
        for case in ST01_CASES
        if case["request"]["op"] == "as_of" and "known_at" not in case["request"]
    ]
    assert len(default_asof_cases) >= 5

    for case in default_asof_cases:
        valid = history_mod.parse_instant(case["request"]["valid_at"], "valid_at")
        early_only = copy.deepcopy(ST01_CASES_DATA)
        early_only["history"] = [
            row
            for row in early_only["history"]
            if history_mod.parse_instant(row["ingested_at"], "ingested_at") <= valid
        ]
        full_doc = _execute_request(case["request"], label=f"inv-full-{case['name']}").document
        early_doc = _execute_request(
            case["request"], label=f"inv-early-{case['name']}", fixture=early_only
        ).document

        assert full_doc["known_at_defaulted"] is True
        assert full_doc["known_at"] == full_doc["valid_at"]
        assert full_doc["attributes"] == early_doc["attributes"]
        assert early_doc["later_evidence"] == []
        for attr_entry in full_doc["attributes"]:
            assert attr_entry["changed_since_valid_at"] is False
            if attr_entry["current"] is not None:
                assert attr_entry["current"]["late"] is False


def test_invariant_changed_truth_always_exposes_prior_answer_and_evidence_timestamps() -> None:
    """When known_at > valid_at alters truth, prior state and late causal evidence are shown."""
    for case in ST01_CASES:
        resp = _execute_request(case["request"], label=f"ts-{case['name']}")
        assert resp.http_status == 200
        doc = resp.document

        # Every returned evidence object carries canonical UTC Z observed_at & ingested_at.
        for ev in _collect_all_evidence_objects(doc):
            assert ev["observed_at"].endswith("Z"), (case["name"], ev)
            assert ev["ingested_at"].endswith("Z"), (case["name"], ev)
            assert ev["revision"] >= 1
            assert ev["source_id"] and ev["source_record_id"] and ev["history_id"]

        if "attributes" in doc:
            valid_dt = history_mod.parse_instant(doc["valid_at"], "valid_at")
            known_dt = history_mod.parse_instant(doc["known_at"], "known_at")
            for entry in doc["attributes"]:
                cur = entry["current"]
                if cur is not None:
                    ing_dt = history_mod.parse_instant(cur["ingested_at"], "ingested_at")
                    assert cur["late"] is (ing_dt > valid_dt)
                if entry["changed_since_valid_at"]:
                    assert known_dt > valid_dt
                    assert "known_at_valid_at" in entry
                    assert entry["changed_by"], case["name"]
                    for cause in entry["changed_by"]:
                        cause_ing = history_mod.parse_instant(cause["ingested_at"], "ingested_at")
                        assert valid_dt < cause_ing <= known_dt
                        assert cause["late"] is True
                else:
                    assert "known_at_valid_at" not in entry
                    assert "changed_by" not in entry


def test_invariant_same_observation_time_tie_break_and_disagreement_surfacing() -> None:
    """Same-instant records select deterministically via #1021 order and surface disagreements."""
    before_doc = _execute_request(
        ST01_CASES_BY_NAME["same-observation-time-before-late-ingestion"]["request"],
        label="same-before",
    ).document
    after_doc = _execute_request(
        ST01_CASES_BY_NAME["same-observation-time-after-late-ingestion"]["request"],
        label="same-after",
    ).document

    os_before = next(e for e in before_doc["attributes"] if e["attribute"] == "os.version")
    os_after = next(e for e in after_doc["attributes"] if e["attribute"] == "os.version")

    assert os_before["current"]["history_id"] == "sh2"
    assert os_before["current"]["late"] is False
    assert os_before["same_instant_disagreement"] == []
    assert any(ev["history_id"] == "sh3" for ev in before_doc["later_evidence"])

    assert os_after["current"]["history_id"] == "sh3"
    assert os_after["current"]["late"] is True
    assert os_after["known_at_valid_at"]["history_id"] == "sh2"
    assert [ev["history_id"] for ev in os_after["changed_by"]] == ["sh1b", "sh3"]
    assert [ev["history_id"] for ev in os_after["same_instant_disagreement"]] == ["sh2"]

    # Cross-offset identical instant + identical ingested_at tie-breaks deterministically by source_id.
    tie_doc = _execute_request(
        ST01_CASES_BY_NAME["same-observation-time-tie-break-across-offsets"]["request"],
        label="same-tie",
    ).document
    agent_entry = next(e for e in tie_doc["attributes"] if e["attribute"] == "agent.version")
    assert agent_entry["current"]["history_id"] == "sh10b"
    assert agent_entry["current"]["observed_at"] == "2026-03-01T12:00:00Z"
    assert [ev["history_id"] for ev in agent_entry["same_instant_disagreement"]] == ["sh10a"]


def test_invariant_unknown_observed_time_and_boundary_limits() -> None:
    """Null observed_at is never invented; 366d/1000-row/epoch/9999 boundaries hold."""
    now_doc = _execute_request(
        ST01_CASES_BY_NAME["asof-known-now-shows-late-evidence-and-change"]["request"],
        label="unknown-obs",
    ).document
    assert now_doc["unknown_observed_time"] == 1
    for entry in now_doc["attributes"]:
        if entry["current"] is not None:
            assert entry["current"]["history_id"] != "sh5"

    # Exactly 366 days succeeds; 366 days + 1 second fails.
    base_req = dict(ST01_CASES_BY_NAME["window-max-366-days-accepted"]["request"])
    ok_resp = _execute_request(base_req, label="max-window-ok")
    assert ok_resp.http_status == 200

    over_req = dict(base_req, start="2025-03-01T23:59:59Z")
    over_resp = _execute_request(over_req, label="max-window-over")
    assert over_resp.http_status == 400
    assert over_resp.document["details"]["reason"] == "window_too_long"

    # MAX_WINDOW_ROWS (1000) truncation boundary using synthetic in-memory rows.
    large_fixture = {
        "server_now": "2026-03-10T00:00:00Z",
        "devices": [
            {
                "device_id": "d1a00001-1111-4111-8111-111111111111",
                "tenant_id": "a1111111-1111-4111-8111-111111111111",
            }
        ],
        "history": [
            {
                "tenant_id": "a1111111-1111-4111-8111-111111111111",
                "history_id": f"sh-bulk-{idx:04d}",
                "device_id": "d1a00001-1111-4111-8111-111111111111",
                "attribute": "bulk.probe",
                "source_id": "5e000001-0000-4000-8000-000000000001",
                "source_record_id": f"synthetic-bulk-{idx:04d}",
                "revision": 1,
                "observed_at": "2026-03-01T12:00:00Z",
                "ingested_at": "2026-03-01T12:00:01Z",
                "value": idx,
            }
            for idx in range(history_mod.MAX_WINDOW_ROWS + 1)
        ],
    }
    trunc_resp = _execute_request(
        {
            "principal_kind": "interactive_user",
            "scopes": ["tenant:read"],
            "tenant_id": "a1111111-1111-4111-8111-111111111111",
            "principal_tenant_id": "a1111111-1111-4111-8111-111111111111",
            "device_id": "d1a00001-1111-4111-8111-111111111111",
            "op": "window",
            "start": "2026-03-01T00:00:00Z",
            "end": "2026-03-02T00:00:00Z",
        },
        label="window-truncation",
        fixture=large_fixture,
    )
    assert trunc_resp.http_status == 200
    assert trunc_resp.document["count"] == history_mod.MAX_WINDOW_ROWS + 1
    assert trunc_resp.document["truncated"] is True
    assert len(trunc_resp.document["items"]) == history_mod.MAX_WINDOW_ROWS

    # Upper range instant 9999-12-31T23:59:59Z passes parse_instant; 1s past fails.
    max_dt = history_mod.parse_instant("9999-12-31T23:59:59Z", "valid_at")
    assert history_mod.utc(max_dt) == "9999-12-31T23:59:59Z"
    with pytest.raises(history_mod.TimeRejected) as exc_info:
        history_mod.parse_instant("9999-12-31T23:59:59-01:00", "valid_at")
    assert exc_info.value.reason == "valid_at_out_of_range"


def test_reads_are_non_mutating_and_records_are_frozen() -> None:
    before_json = json.dumps(ST01_CASES_DATA["history"], sort_keys=True)
    for case in ST01_CASES:
        _execute_request(case["request"], label=f"ro-{case['name']}")
    assert json.dumps(ST01_CASES_DATA["history"], sort_keys=True) == before_json

    reader = history_mod.reader_from_fixture(ST01_CASES_DATA)
    with pytest.raises(FrozenInstanceError):
        reader.records[0].value = "mutated"  # type: ignore[misc]

    resp = _execute_request(
        ST01_CASES_BY_NAME["asof-default-known-at-is-valid-at"]["request"],
        label="frozen-resp",
    )
    with pytest.raises(FrozenInstanceError):
        resp.http_status = 500  # type: ignore[misc]


# --- 4. Negative controls (NC-HIST-001 through NC-HIST-032) -----------------


@pytest.mark.parametrize(
    "control",
    ST01_REFUSAL_CONTROLS,
    ids=[c["control_id"] for c in ST01_REFUSAL_CONTROLS],
)
def test_st01_request_refusal_negative_controls(control: dict[str, Any]) -> None:
    resp = _execute_request(control["request"], label=control["control_id"])
    expected = control["expected"]
    assert resp.http_status == expected["status"], control["control_id"]
    assert resp.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
    assert resp.headers["X-Request-Id"] == f"req-{control['control_id']}"[:120]

    validated = api_errors.validate_problem_document(resp.document)
    assert validated.code == expected["code"]
    assert validated.status == expected["status"]
    if "reason" in expected:
        assert validated.details.get("reason") == expected["reason"]


def test_nc_hist_016_foreign_vs_unknown_device_indistinguishable() -> None:
    ctrl = ST01_CONTROLS_BY_ID["NC-HIST-016-FOREIGN-VS-UNKNOWN-DEVICE-INDISTINGUISHABLE"]
    foreign_resp = _execute_request(ctrl["foreign_request"], label="shared-404-check")
    unknown_resp = _execute_request(ctrl["unknown_request"], label="shared-404-check")

    expected = ctrl["expected"]
    assert foreign_resp.http_status == unknown_resp.http_status == expected["status"] == 404
    assert foreign_resp.headers == unknown_resp.headers
    assert foreign_resp.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
    assert foreign_resp.document == unknown_resp.document

    validated = api_errors.validate_problem_document(foreign_resp.document)
    assert validated.code == expected["code"]


@pytest.mark.parametrize(
    "control",
    ST01_MUTATION_CONTROLS,
    ids=[c["control_id"] for c in ST01_MUTATION_CONTROLS],
)
def test_st01_source_mutation_negative_controls(control: dict[str, Any]) -> None:
    old = control["old_snippet"]
    new = control["new_snippet"]
    assert PARENT_MODULE_SRC.count(old) == 1, control["control_id"]

    mutant_name = f"uad_e13_wp15_mutant_{control['control_id'].lower().replace('-', '_')}"
    mutant = _load_history_module(
        source_override=PARENT_MODULE_SRC.replace(old, new, 1),
        module_name=mutant_name,
    )

    if "target_case" in control:
        target = ST01_CASES_BY_NAME[control["target_case"]]
        target_req = target["request"]
        include_st01_fields = True
    else:
        target = ST01_CONTROLS_BY_ID[control["target_control"]]
        target_req = target.get("foreign_request") or target["request"]
        include_st01_fields = False

    try:
        resp = _execute_request(
            target_req,
            label=f"mut-{control['control_id']}",
            module=mutant,
        )
        got: Any = _summarize_response(resp, include_st01_fields=include_st01_fields)
    except (ValueError, OverflowError) as exc:
        got = {"escaped_exception": type(exc).__name__}

    assert got != target["expected"], f"{control['control_id']} did not break target expectation"


# --- 5. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_fixture_issue"] == SIBLING_ISSUE_NUMBER
    assert report["contract"] == "uad.e13.history.as-of"
    assert report["contract_version"] == "1.0.0"
    assert report["route"] == "/api/v1/tenants/{tenant_id}/observations"
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "st01_cases": 20,
        "st01_negative_controls": 32,
        "st01_refusal_controls": 19,
        "st01_mutation_controls": 12,
        "st01_history_rows": 16,
        "parent_t01_cases": 33,
        "parent_t01_history_rows": 12,
    }

    contract_lower = CONTRACT_DOC.lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == 6
    for item in unexercised:
        assert item["capability_id"]
        assert item["area"]
        assert item["reason"]
        assert item["contract_keyword"] in contract_lower, item["capability_id"]
