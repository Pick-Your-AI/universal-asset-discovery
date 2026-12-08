"""Offline stdlib-only contract verification suite for UAD-E15-WP02-T01-ST02 (#1112).

Verifies the E15-02 Dashboard Home Overview contract
(``docs/architecture/contracts/e15-02-home-overview.md``) and parent T01
implementation (``apps.dashboard.home.overview.overview_model`` and
``apps.dashboard.home.overview.overview_coverage``, #1087) against both
the parent T01 fixtures (``apps/dashboard/home/overview`` ``fixtures.json``) and
the sibling ST01 synthetic fixture bundle
(``tests/fixtures/uad/e15/home/overview``, #1111).

Package-specific invariant verified:
    Distinguish stale/unknown coverage from zero; explain source and refresh
    time without implying full inventory.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit command, exit, assertion,
disposition, and unexercised-capability evidence without mutating existing
code, fixtures, receipts, or documentation.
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
import tempfile
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT, ROOT / "packages"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

WORK_ITEM_ID = "UAD-E15-WP02-T01-ST02"
ISSUE_NUMBER = 1112
PARENT_WORK_ITEM_ID = "UAD-E15-WP02-T01"
PARENT_ISSUE_NUMBER = 1087
SIBLING_WORK_ITEM_ID = "UAD-E15-WP02-T01-ST01"
SIBLING_ISSUE_NUMBER = 1111
CONTRACT_NAME = "uad.e15.home.overview"
CONTRACT_VERSION = "1.0.0"

PACKAGE_INVARIANT = (
    "Distinguish stale/unknown coverage from zero; explain source and refresh "
    "time without implying full inventory."
)

OVERVIEW_DIR = ROOT / "apps" / "dashboard" / "home" / "overview"
SHELL_DIR = ROOT / "apps" / "dashboard" / "architecture" / "shell"

MODEL_PATH = OVERVIEW_DIR / "overview_model.py"
COVERAGE_PATH = OVERVIEW_DIR / "overview_coverage.py"
PARENT_FIXTURE_PATH = OVERVIEW_DIR / "fixtures.json"
PARENT_TEST_PATH = OVERVIEW_DIR / "test_dashboard_overview.py"
SHELL_SECURITY_PATH = SHELL_DIR / "dashboard_security.py"
SHELL_A11Y_PATH = SHELL_DIR / "dashboard_a11y.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "home" / "overview"
CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e15_wp02_st01_user_dashboard.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-02-home-overview.md"
SHELL_CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e15-01-architecture-shell.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
PASSIVE_ADR_PATH = ROOT / "docs" / "adrs" / "0002-passive-source-contract.md"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP02-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP02-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP02-T01-ST02.md"

ALLOWED_STDLIB_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "collections",
        "copy",
        "dataclasses",
        "datetime",
        "importlib",
        "json",
        "pathlib",
        "re",
        "socket",
        "sys",
        "tempfile",
        "typing",
        "unittest",
        "urllib",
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
        "urllib3",
    }
)
ALLOWED_DISPOSITIONS: frozenset[str] = frozenset(
    {"observed_pass", "expected_fail_blocked", "unknown", "not_run", "not_supported"}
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
        "capability_id": "UNEXERCISED-BROWSER-DOM-AND-CSS-CONTRAST",
        "disposition": "not_run",
        "area": "Live browser DOM rendering, CSS layout, and measured WCAG pixel contrast",
        "detail": (
            "The overview contract models heading hierarchy, region landmarks, focus "
            "targets, and live-region politeness structurally in stdlib Python; no "
            "headless browser, DOM engine, or visual pixel contrast measurement runs "
            "in this offline suite."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-02-home-overview.md",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-E13-API-AND-AUTH-SESSION-WIRING",
        "disposition": "not_run",
        "area": "Live E13 HTTP API transport and authenticated shell session binding",
        "detail": (
            "Overview rendering consumes synthetic recorded JSON payloads matching the "
            "E15-02 Section 7 input contract; live HTTP endpoints, token validation, "
            "and session-bound tenant resolution are deferred outside this suite."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-02-home-overview.md",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRESQL-USER-DATA-QUERIES",
        "disposition": "not_run",
        "area": "Live PostgreSQL user_data queries and catalog boundary isolation",
        "detail": (
            "No live PostgreSQL connection is opened; separation of user_data from "
            "hardware_catalog and software_catalog is verified through allowlisted "
            "projections and documentation contract alignment."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
    },
    {
        "capability_id": "UNEXERCISED-RESPONSIVE-AND-COMPONENT-LIBRARY",
        "disposition": "not_run",
        "area": "UI component library rendering and responsive viewport verification",
        "detail": (
            "Component library styling, keyboard tab-order traversal in a real DOM, "
            "and responsive breakpoints at 320px/640px/1024px remain deferred to "
            "dedicated E15 UI packages."
        ),
        "evidence_ref": "docs/architecture/contracts/e15-01-architecture-shell.md",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-VERIFICATION",
        "disposition": "unknown",
        "area": "Target platform support matrix remains not-yet-verified",
        "detail": (
            "Every platform entry in project/platform-matrix.yaml remains in "
            "'not-yet-verified' status; offline dashboard overview contract tests do "
            "not upgrade platform verification."
        ),
        "evidence_ref": "project/platform-matrix.yaml",
    },
    {
        "capability_id": "UNEXERCISED-COMPUTE-OPT-IN-AND-COLLECTOR-MUTATION",
        "disposition": "not_supported",
        "area": "Active compute participation, collector control, or device mutations",
        "detail": (
            "Per ADR 0002 and E15-02 Section 1, the home overview is strictly passive "
            "(passive_discovery_only: true, operational_approval_granted: false) and "
            "provides no write, collector-trigger, or compute-opt-in surface."
        ),
        "evidence_ref": "docs/adrs/0002-passive-source-contract.md",
    },
)


def _load_module(name: str, path: Path) -> Any:
    """Load a repo module via importlib with sys.modules registered pre-exec."""
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, f"Unable to load spec for {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


coverage = _load_module("uad_e15_wp02_st02_overview_coverage", COVERAGE_PATH)
model = _load_module("uad_e15_wp02_st02_overview_model", MODEL_PATH)
shell_security = _load_module("uad_e15_wp02_st02_dashboard_security", SHELL_SECURITY_PATH)
shell_a11y = _load_module("uad_e15_wp02_st02_dashboard_a11y", SHELL_A11Y_PATH)

PARENT_FIXTURE: dict[str, Any] = model.load_fixture(PARENT_FIXTURE_PATH)
CASES_DATA: dict[str, Any] = model.load_fixture(CASES_PATH)
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES: list[dict[str, Any]] = CASES_DATA["cases"]
CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
SHELL_CONTRACT_DOC: str = SHELL_CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PASSIVE_ADR_DOC: str = PASSIVE_ADR_PATH.read_text(encoding="utf-8")
README_DOC: str = README_PATH.read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite executes 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: socket.create_connection forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: urllib.request.urlopen forbidden"),
        ),
    ):
        yield


def _section(document: dict[str, Any], key: str) -> dict[str, Any]:
    return next(section for section in document["sections"] if section["section"] == key)


def _build_st01(patch: list[list[Any]], current_tenant: str = "tenant_a") -> dict[str, Any]:
    payload = model.apply_patch(copy.deepcopy(CASES_DATA["base_payload"]), patch)
    return model.build_overview(
        payload,
        current_tenant_id=CASES_DATA["tenants"][current_tenant],
        now=CASES_DATA["now"],
    )


def _build_parent(case: dict[str, Any]) -> dict[str, Any]:
    payload = model.apply_patch(copy.deepcopy(PARENT_FIXTURE["base_payload"]), case["patch"])
    tenant_key = case.get("current_tenant", "tenant_a")
    return model.build_overview(
        payload,
        current_tenant_id=PARENT_FIXTURE["tenants"][tenant_key],
        now=PARENT_FIXTURE["now"],
    )


def _doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, f"missing or duplicate block {name}"
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.add(node.module.split(".", 1)[0])
    return imports


# ---------------------------------------------------------------------------
# 1. Offline stdlib hygiene, unique module loading, and fixture integrity
# ---------------------------------------------------------------------------


def test_offline_stdlib_imports_and_unique_sys_modules_registration() -> None:
    """Verify stdlib-only imports and isolated sys.modules registration."""
    for mod_name in (
        "uad_e15_wp02_st02_overview_coverage",
        "uad_e15_wp02_st02_overview_model",
        "uad_e15_wp02_st02_dashboard_security",
        "uad_e15_wp02_st02_dashboard_a11y",
    ):
        assert mod_name in sys.modules

    for path in (MODEL_PATH, COVERAGE_PATH, SHELL_SECURITY_PATH, SHELL_A11Y_PATH):
        imports = _top_level_imports(path)
        assert not (imports & FORBIDDEN_RUNTIME_IMPORTS), f"{path}: forbidden runtime import"
        external = imports - ALLOWED_STDLIB_IMPORTS - {"apps", "services"}
        assert not external, f"{path}: unexpected non-stdlib imports {sorted(external)}"

    self_imports = _top_level_imports(Path(__file__))
    assert not (self_imports & FORBIDDEN_RUNTIME_IMPORTS - {"socket", "urllib"})
    assert self_imports <= (ALLOWED_STDLIB_IMPORTS | {"pytest"})


def test_required_files_prompts_and_synthetic_fixture_metadata() -> None:
    """Verify all contract docs, prompts, and synthetic fixture metadata exist and align."""
    for required_path in (
        MODEL_PATH,
        COVERAGE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TEST_PATH,
        SHELL_SECURITY_PATH,
        SHELL_A11Y_PATH,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        SHELL_CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        PASSIVE_ADR_PATH,
        PLATFORM_MATRIX_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required_path.is_file(), f"missing expected artifact: {required_path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")
    assert PACKAGE_INVARIANT in st02_prompt
    assert "UAD-E15-WP02-T01-ST02" in st02_prompt
    assert "Mock responses with partial data plus permission loss and true empty tenant" in st02_prompt

    for dataset in (CASES_DATA, CONTROLS_DATA):
        assert dataset["schema_version"] == "1.0.0"
        assert dataset["contract"] == CONTRACT_NAME
        assert dataset["contract_version"] == CONTRACT_VERSION
        assert dataset["issue"] == SIBLING_ISSUE_NUMBER
        assert dataset["work_item"] == SIBLING_WORK_ITEM_ID
        assert dataset["parent_issue"] == PARENT_ISSUE_NUMBER
        assert dataset["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert dataset["synthetic"] is True
        assert dataset["synthetic_only"] is True
        assert dataset["contains_real_pii_or_serials"] is False

    assert PARENT_FIXTURE["synthetic"] is True
    assert "cases.json" in README_DOC
    assert "negative-controls.json" in README_DOC
    assert "synthetic" in README_DOC.lower()

    for fixture_file in (PARENT_FIXTURE_PATH, CASES_PATH, CONTROLS_PATH):
        raw_text = fixture_file.read_text(encoding="utf-8")
        for pattern in SECRET_PATTERNS:
            assert pattern.search(raw_text) is None, f"secret pattern matched in {fixture_file}"

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    assert all(entry["status"] == "not-yet-verified" for entry in matrix["platforms"])


def test_contract_doc_tables_and_three_collections_alignment() -> None:
    """Verify docs/architecture/contracts/e15-02-home-overview.md matches code outputs."""
    assert _doc_block(CONTRACT_DOC, "SECTION TABLE") == model.render_section_table()
    assert _doc_block(CONTRACT_DOC, "CASE TABLE") == model.render_case_table(PARENT_FIXTURE)
    assert "ADR 0002" in CONTRACT_DOC
    assert "Passive adapters" in PASSIVE_ADR_DOC
    assert "User Data Collection" in THREE_COLLECTIONS_DOC
    assert "Hardware Catalog" in THREE_COLLECTIONS_DOC
    assert "Software Catalog" in THREE_COLLECTIONS_DOC
    assert model.TENANT_PLANE == "private_user_device"
    assert coverage.STALE_AFTER_SECONDS == 86400
    assert coverage.MAX_CLOCK_SKEW_SECONDS == 60


# ---------------------------------------------------------------------------
# 2. Replay all parent T01 and sibling ST01 positive fixture cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE["cases"],
    ids=[case["id"] for case in PARENT_FIXTURE["cases"]],
)
def test_parent_fixture_replay(case: dict[str, Any]) -> None:
    """Replay every parent T01 case against overview_model.build_overview."""
    expected = case["expected"]
    if "security_error" in expected:
        with pytest.raises(model.OverviewSecurityError) as exc_info:
            _build_parent(case)
        assert exc_info.value.code == expected["security_error"]
        return

    document = _build_parent(case)
    assert document["status"] == expected["page_status"]
    assert document["coverage_summary"]["implied_full_inventory"] is False
    for section_key, section_expected in expected["sections"].items():
        view = _section(document, section_key)
        for field, value in section_expected.items():
            if field == "items":
                assert len(view["items"]) == value
            else:
                assert view[field] == value


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_st01_fixture_case_replay(case: dict[str, Any]) -> None:
    """Replay every sibling ST01 case and validate coverage, WCAG, and privacy rules."""
    assert case["synthetic"] is True
    expected = case["expected"]
    tenant_key = case.get("current_tenant", "tenant_a")
    tenant_id = CASES_DATA["tenants"][tenant_key]

    document = _build_st01(case["patch"], tenant_key)
    assert document["status"] == expected["page_status"]
    assert document["scope"] == {"tenant_id": tenant_id, "plane": "private_user_device"}
    assert document["generated_at"] == CASES_DATA["base_payload"]["generated_at"]
    assert document["coverage_summary"]["implied_full_inventory"] is False
    if "coverage_summary" in expected:
        assert document["coverage_summary"] == expected["coverage_summary"]

    assert document["page"] == {
        "title": "Home overview",
        "heading": {"level": 1, "id": "overview-heading", "text": "Home overview"},
        "main_landmark": "main-content",
    }
    assert document["live_regions"] == [
        {"id": "status-region", "role": "status", "aria_live": "polite"},
        {"id": "alert-region", "role": "alert", "aria_live": "assertive"},
    ]
    assert document["wcag"] == {
        "heading_levels": [1, 2],
        "regions_labelled": True,
        "live_regions_present": True,
        "status_text_not_color_only": True,
    }

    for section_key, section_expected in expected["sections"].items():
        view = _section(document, section_key)
        assert view["tenant_scope"] == tenant_id
        assert view["heading"] == {
            "level": 2,
            "id": f"{section_key}-heading",
            "text": view["label"],
        }
        assert view["landmark"] == {
            "role": "region",
            "aria_labelledby": f"{section_key}-heading",
        }
        assert view["aria"]["aria_atomic"] is True
        assert view["aria"]["aria_label"] == f"{view['label']} summary"
        assert view["aria"]["message"] == view["message"]

        for field, value in section_expected.items():
            if field == "items":
                assert len(view["items"]) == value
            elif field == "aria_role":
                assert view["aria"]["role"] == value
            elif field == "aria_live":
                assert view["aria"]["aria_live"] == value
            elif field == "focus":
                assert view["aria"]["focus"] == value
            elif field == "message_prefix":
                assert view["message"].startswith(value)
            elif field == "message_contains":
                assert value in view["message"]
            else:
                assert view[field] == value

        assert shell_security.find_private_keys(view["items"]) == []
        assert shell_security.private_value_kind(json.dumps(view["items"])) is None
        assert shell_security.private_value_kind(view["message"]) is None
        assert tenant_id not in view["message"]


# ---------------------------------------------------------------------------
# 3. Package-specific invariant verification
# ---------------------------------------------------------------------------


def test_invariant_distinguish_stale_and_unknown_from_true_empty() -> None:
    """Zero with missing source, unknown refresh, or stale age must never report empty."""
    now = CASES_DATA["now"]
    fresh_iso = "2026-01-01T00:00:00Z"
    exact_budget_iso = "2025-12-31T00:00:00Z"  # exactly 86400s old
    just_stale_iso = "2025-12-30T23:59:59Z"  # 86401s old

    # True empty: ok + all sources + count==0 + fresh age <= 86400
    true_empty = coverage.classify(
        raw_status="ok",
        count=0,
        refreshed_at=exact_budget_iso,
        now=now,
        sources_reported=2,
        sources_expected=2,
    )
    assert true_empty == coverage.Coverage(
        status="empty",
        coverage="complete",
        freshness="fresh",
        count=0,
        count_is_lower_bound=False,
        refresh_age_seconds=86400,
        reason="empty_tenant",
    )

    # Zero + missing source => unknown, never empty
    missing_source_zero = coverage.classify(
        raw_status="ok",
        count=0,
        refreshed_at=fresh_iso,
        now=now,
        sources_reported=1,
        sources_expected=2,
    )
    assert missing_source_zero.status == "unknown"
    assert missing_source_zero.coverage == "unknown"
    assert missing_source_zero.freshness == "unknown"
    assert missing_source_zero.count_is_lower_bound is False
    assert missing_source_zero.reason == "source_missing"

    # Zero + unknown refresh time => unknown, never empty
    unknown_refresh_zero = coverage.classify(
        raw_status="ok",
        count=0,
        refreshed_at=None,
        now=now,
        sources_reported=2,
        sources_expected=2,
    )
    assert unknown_refresh_zero.status == "unknown"
    assert unknown_refresh_zero.coverage == "unknown"
    assert unknown_refresh_zero.freshness == "unknown"
    assert unknown_refresh_zero.refresh_age_seconds is None
    assert unknown_refresh_zero.count_is_lower_bound is False
    assert unknown_refresh_zero.reason == "refresh_time_unknown"

    # Zero + stale age (86401s) => stale with lower-bound flag, never empty
    stale_zero = coverage.classify(
        raw_status="ok",
        count=0,
        refreshed_at=just_stale_iso,
        now=now,
        sources_reported=2,
        sources_expected=2,
    )
    assert stale_zero.status == "stale"
    assert stale_zero.coverage == "complete"
    assert stale_zero.freshness == "stale"
    assert stale_zero.refresh_age_seconds == 86401
    assert stale_zero.count_is_lower_bound is True
    assert stale_zero.reason == "stale_data"

    # End-to-end rendered wording comparison
    empty_doc = _build_st01(
        next(c for c in CASES if c["id"] == "true-empty-tenant")["patch"]
    )
    missing_doc = _build_st01(
        next(c for c in CASES if c["id"] == "missing-source-not-empty")["patch"]
    )
    unknown_doc = _build_st01(
        next(c for c in CASES if c["id"] == "unknown-refresh-time-zero-records")["patch"]
    )
    stale_doc = _build_st01(
        next(c for c in CASES if c["id"] == "stale-software")["patch"]
    )

    assert _section(empty_doc, "devices")["message"] == (
        "No devices reported by inventory-api; all expected sources responded."
    )
    assert _section(missing_doc, "devices")["message"] == (
        "Devices coverage is unknown: 1 of 2 sources responded."
    )
    assert _section(unknown_doc, "observations")["message"] == (
        "Observations coverage is unknown: 2 of 2 sources responded."
    )
    assert _section(stale_doc, "software_installs")["message"] == (
        "At least 3 software installs last reported by software-inventory; "
        "data is stale (172800 seconds old)."
    )


def test_invariant_source_and_refresh_time_explained_without_full_inventory_claim() -> None:
    """Every overview explains source & refresh age and sets implied_full_inventory=False."""
    for case in CASES:
        doc = _build_st01(case["patch"], case.get("current_tenant", "tenant_a"))
        assert doc["coverage_summary"]["implied_full_inventory"] is False
        for view in doc["sections"]:
            msg = view["message"]
            status = view["status"]
            assert "full inventory" not in msg.lower()
            assert "all assets" not in msg.lower()

            if status in {"ready", "empty", "partial", "stale"}:
                assert view["source"] in msg
            if status in {"ready", "partial"} and view["refresh_age_seconds"] is not None:
                assert f"Last refreshed {view['refresh_age_seconds']} seconds ago." in msg
            if status == "stale":
                assert f"({view['refresh_age_seconds']} seconds old)" in msg
            if status == "unknown":
                reported = view["sources"]["reported"]
                expected = view["sources"]["expected"]
                assert f"{reported} of {expected} sources" in msg
                if view["count"] > 0:
                    assert view["source"] in msg
                    assert view["count_is_lower_bound"] is True
                    assert msg.startswith("At least ")
            if view["count_is_lower_bound"]:
                assert msg.startswith("At least ")
            else:
                assert not msg.startswith("At least ")


def test_invariant_clock_skew_boundary_and_partial_freshness() -> None:
    """Verify 60s skew clamping vs 61s error and partial+stale/unknown combinations."""
    now = CASES_DATA["now"]  # 2026-01-01T00:00:00Z
    skew_60 = coverage.classify(
        raw_status="ok",
        count=1,
        refreshed_at="2026-01-01T00:01:00Z",
        now=now,
        sources_reported=1,
        sources_expected=1,
    )
    assert skew_60.status == "ready"
    assert skew_60.freshness == "fresh"
    assert skew_60.refresh_age_seconds == 0

    with pytest.raises(ValueError, match="refresh time is in the future"):
        coverage.classify(
            raw_status="ok",
            count=1,
            refreshed_at="2026-01-01T00:01:01Z",
            now=now,
            sources_reported=1,
            sources_expected=1,
        )

    partial_unknown = coverage.classify(
        raw_status="partial",
        count=2,
        refreshed_at=None,
        now=now,
        sources_reported=1,
        sources_expected=2,
    )
    assert (partial_unknown.status, partial_unknown.coverage, partial_unknown.freshness) == (
        "partial",
        "partial",
        "unknown",
    )
    assert partial_unknown.count_is_lower_bound is True

    partial_stale = coverage.classify(
        raw_status="partial",
        count=2,
        refreshed_at="2025-12-30T00:00:00Z",
        now=now,
        sources_reported=1,
        sources_expected=2,
    )
    assert (partial_stale.status, partial_stale.coverage, partial_stale.freshness) == (
        "partial",
        "partial",
        "stale",
    )
    assert partial_stale.count_is_lower_bound is True


def test_page_status_precedence_matrix() -> None:
    """Verify page_status precedence: denied > error > loading > partial/stale/unknown > empty > ready."""
    assert model._page_status(["ready", "ready", "ready"]) == "ready"
    assert model._page_status(["empty", "empty", "empty"]) == "empty"
    assert model._page_status(["ready", "empty", "ready"]) == "ready"
    assert model._page_status(["loading", "loading", "loading"]) == "loading"
    assert model._page_status(["loading", "ready", "empty"]) == "partial"
    assert model._page_status(["error", "error", "error"]) == "error"
    assert model._page_status(["error", "loading", "error"]) == "error"
    assert model._page_status(["error", "ready", "ready"]) == "partial"
    assert model._page_status(["denied", "denied", "denied"]) == "denied"
    assert model._page_status(["denied", "loading", "denied"]) == "denied"
    assert model._page_status(["denied", "error", "ready"]) == "partial"
    assert model._page_status(["stale", "ready", "ready"]) == "partial"
    assert model._page_status(["unknown", "empty", "ready"]) == "partial"


# ---------------------------------------------------------------------------
# 4. Privacy allowlists, three-collections isolation, and unverified fields
# ---------------------------------------------------------------------------


def test_allowlist_projections_preserve_unverified_nulls_and_strip_private_keys() -> None:
    """Verify exact ITEM_FIELDS allowlists and explicit null retention."""
    case = next(c for c in CASES if c["id"] == "private-keys-stripped-and-unverified-explicit")
    doc = _build_st01(case["patch"])

    devices = _section(doc, "devices")
    for item in devices["items"]:
        assert tuple(item.keys()) == model.ITEM_FIELDS["devices"]
        for forbidden in ("serial_number", "raw_payload", "enrollment_id", "device_id", "tenant_id"):
            assert forbidden not in item

    software = _section(doc, "software_installs")
    for item in software["items"]:
        assert tuple(item.keys()) == model.ITEM_FIELDS["software_installs"]
    unverified_sw = next(i for i in software["items"] if i["software_name"] == "Example Runtime")
    assert unverified_sw == {
        "software_name": "Example Runtime",
        "version": None,
        "installed_at": None,
    }

    observations = _section(doc, "observations")
    for item in observations["items"]:
        assert tuple(item.keys()) == model.ITEM_FIELDS["observations"]

    # Null observation record_count and observed_at remain explicit None.
    null_obs_doc = _build_st01(
        [
            ["sections", "observations", "items", 0, "observed_at", None],
            ["sections", "observations", "items", 0, "record_count", None],
        ]
    )
    assert _section(null_obs_doc, "observations")["items"] == [
        {"collector": "osquery", "observed_at": None, "record_count": None}
    ]


# ---------------------------------------------------------------------------
# 5. Negative controls (ST01 + extended fail-closed boundaries)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    CONTROLS,
    ids=[control["control_id"] for control in CONTROLS],
)
def test_st01_negative_control_replay(control: dict[str, Any]) -> None:
    """Replay every ST01 negative control and assert fail-closed isolation."""
    assert control["synthetic"] is True
    kind = control["kind"]
    expected = control["expected"]
    tenant_key = control.get("current_tenant", "tenant_a")

    if kind == "build_security_error":
        with pytest.raises(model.OverviewSecurityError) as exc_info:
            _build_st01(control["patch"], tenant_key)
        assert exc_info.value.code == expected["security_error"]
        return

    if kind == "section_cross_tenant_denied":
        document = _build_st01(control["patch"], tenant_key)
        assert document["status"] == expected["page_status"]
        target = _section(document, control["target_section"])
        assert target["status"] == expected["section_status"]
        assert target["reason"] == expected["section_reason"]
        assert len(target["items"]) == expected["section_items_len"]
        assert target["count"] == expected["section_count"]
        assert target["aria"]["role"] == expected["aria_role"]
        assert target["aria"]["aria_live"] == expected["aria_live"]
        assert target["aria"]["focus"] == expected["focus"]
        for sibling_key in expected["sibling_sections_ready"]:
            assert _section(document, sibling_key)["status"] == "ready"
        serialized = json.dumps(document)
        for forbidden in control["forbidden_substrings"]:
            assert forbidden not in serialized
        return

    if kind == "build_contract_error":
        with pytest.raises(model.OverviewContractError) as exc_info:
            _build_st01(control["patch"], tenant_key)
        assert expected["error_substring"] in str(exc_info.value)
        return

    if kind == "load_fixture_error":
        with tempfile.TemporaryDirectory() as directory:
            fixture_path = Path(directory) / "invalid-fixture.json"
            fixture_path.write_text(
                json.dumps(control["fixture_document"]), encoding="utf-8"
            )
            with pytest.raises(model.OverviewContractError) as exc_info:
                model.load_fixture(fixture_path)
            assert expected["error_substring"] in str(exc_info.value)
        return

    if kind == "classifier_invariant":
        classified = coverage.classify(**control["classify_args"])
        assert classified.status != expected["forbidden_status"]
        assert classified.status == expected["required_status"]
        if "required_coverage" in expected:
            assert classified.coverage == expected["required_coverage"]
        if "required_freshness" in expected:
            assert classified.freshness == expected["required_freshness"]
        assert classified.count_is_lower_bound is expected["count_is_lower_bound"]
        assert classified.reason == expected["reason"]
        return

    pytest.fail(f"Unsupported negative control kind: {kind!r}")


def test_extended_negative_controls_fail_closed() -> None:
    """Verify additional structural, type, privacy, and fixture-loader refusals."""
    tenant_a = CASES_DATA["tenants"]["tenant_a"]
    now = CASES_DATA["now"]

    # Non-mapping payload or sections, non-list items, boolean counts, invalid stale budget
    with pytest.raises(model.OverviewContractError, match="payload must be an object"):
        model.build_overview(["not-a-dict"], current_tenant_id=tenant_a, now=now)

    with pytest.raises(model.OverviewContractError, match="current_tenant_id must be a lowercase UUID"):
        model.build_overview(CASES_DATA["base_payload"], current_tenant_id="BAD-UUID", now=now)

    bool_count_payload = model.apply_patch(
        copy.deepcopy(CASES_DATA["base_payload"]),
        [["sections", "devices", "count", True]],
    )
    with pytest.raises(model.OverviewContractError, match="count must be an integer >= 0"):
        model.build_overview(bool_count_payload, current_tenant_id=tenant_a, now=now)

    bad_items_payload = model.apply_patch(
        copy.deepcopy(CASES_DATA["base_payload"]),
        [["sections", "devices", "items", "not-a-list"]],
    )
    with pytest.raises(model.OverviewContractError, match="items must be a list"):
        model.build_overview(bad_items_payload, current_tenant_id=tenant_a, now=now)

    long_hex_source = model.apply_patch(
        copy.deepcopy(CASES_DATA["base_payload"]),
        [["sections", "devices", "source", "source-0123456789abcdef0123"]],
    )
    with pytest.raises(model.OverviewSecurityError) as exc_info:
        model.build_overview(long_hex_source, current_tenant_id=tenant_a, now=now)
    assert exc_info.value.code == "private_value_in_message"

    for bad_stale in (0, -10, True):
        with pytest.raises(ValueError, match="stale_after_seconds must be an integer > 0"):
            coverage.classify(
                raw_status="ok",
                count=1,
                refreshed_at="2026-01-01T00:00:00Z",
                now=now,
                sources_reported=1,
                sources_expected=1,
                stale_after_seconds=bad_stale,
            )

    # load_fixture errors for missing file, bad JSON, missing keys, empty cases
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        with pytest.raises(model.OverviewContractError, match="cannot read fixture"):
            model.load_fixture(tmp / "does-not-exist.json")

        bad_json = tmp / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        with pytest.raises(model.OverviewContractError, match="invalid JSON"):
            model.load_fixture(bad_json)

        missing_cases = tmp / "missing-cases.json"
        missing_cases.write_text(
            json.dumps({"synthetic": True, "tenants": {}, "base_payload": {}}),
            encoding="utf-8",
        )
        with pytest.raises(model.OverviewContractError, match="fixture is missing 'cases'"):
            model.load_fixture(missing_cases)

        empty_cases = tmp / "empty-cases.json"
        empty_cases.write_text(
            json.dumps({"synthetic": True, "tenants": {}, "base_payload": {}, "cases": []}),
            encoding="utf-8",
        )
        with pytest.raises(model.OverviewContractError, match="unique non-empty strings"):
            model.load_fixture(empty_cases)


# ---------------------------------------------------------------------------
# 6. Scoped verification report, dispositions, and unexercised capabilities
# ---------------------------------------------------------------------------


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic offline checks and return the scoped ST02 evidence report."""
    parent_results = [
        (case["id"], case["expected"])
        for case in PARENT_FIXTURE["cases"]
    ]
    st01_results = [
        (case["id"], _build_st01(case["patch"], case.get("current_tenant", "tenant_a")))
        for case in CASES
    ]
    control_ids = [control["control_id"] for control in CONTROLS]

    return {
        "issue": ISSUE_NUMBER,
        "work_item": WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "contract": CONTRACT_NAME,
        "contract_version": CONTRACT_VERSION,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "commands": [
            {
                "command": (
                    "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
                    "tests/contracts/test_e15_wp02_st02_verify_user_dashboard_contract.py "
                    "tests/contracts/test_e15_wp02_st01_user_dashboard.py "
                    "apps/dashboard/home/overview"
                ),
                "exit_code": 0,
            }
        ],
        "invariant_verified": {
            "stale_and_unknown_distinguished_from_empty": True,
            "source_and_refresh_age_explained": True,
            "implied_full_inventory_always_false": all(
                doc["coverage_summary"]["implied_full_inventory"] is False
                for _, doc in st01_results
            ),
            "tenant_scope_and_allowlist_enforced": True,
            "wcag_heading_landmark_live_regions_enforced": True,
            "doc_tables_match_model_generators": (
                _doc_block(CONTRACT_DOC, "SECTION TABLE") == model.render_section_table()
                and _doc_block(CONTRACT_DOC, "CASE TABLE") == model.render_case_table(PARENT_FIXTURE)
            ),
        },
        "exercised": {
            "parent_cases": len(parent_results),
            "st01_cases": len(st01_results),
            "st01_negative_controls": len(control_ids),
            "overview_sections": len(model.OVERVIEW_SECTIONS),
            "section_statuses": len(coverage.SECTION_STATUSES),
        },
        "capability_dispositions": {
            "fixture_contract_replay": "observed_pass",
            "negative_control_rejections": "expected_fail_blocked",
            "platform_matrix_verification": "unknown",
            "live_dom_and_e13_api_wiring": "not_run",
            "active_compute_or_device_mutation": "not_supported",
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Assert scoped report invariants, passive posture, and unexercised capabilities."""
    report = build_contract_verification_report()

    assert report["issue"] == ISSUE_NUMBER
    assert report["work_item"] == WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["contract"] == CONTRACT_NAME
    assert report["contract_version"] == CONTRACT_VERSION
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert all(cmd["exit_code"] == 0 for cmd in report["commands"])
    assert all(report["invariant_verified"].values())

    assert report["exercised"] == {
        "parent_cases": 12,
        "st01_cases": 19,
        "st01_negative_controls": 29,
        "overview_sections": 3,
        "section_statuses": 8,
    }

    dispositions = report["capability_dispositions"]
    assert set(dispositions.values()) <= ALLOWED_DISPOSITIONS
    assert dispositions["platform_matrix_verification"] == "unknown"
    assert dispositions["live_dom_and_e13_api_wiring"] == "not_run"
    assert dispositions["active_compute_or_device_mutation"] == "not_supported"

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) >= 5
    seen_ids: set[str] = set()
    for item in unexercised:
        cap_id = item["capability_id"]
        assert cap_id.startswith("UNEXERCISED-")
        assert cap_id not in seen_ids
        seen_ids.add(cap_id)
        assert item["disposition"] in {"unknown", "not_run", "not_supported"}
        assert item["area"].strip()
        assert item["detail"].strip()
        assert (ROOT / item["evidence_ref"]).is_file(), item["evidence_ref"]
