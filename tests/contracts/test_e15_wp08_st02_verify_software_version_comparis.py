"""Offline stdlib-only contract verification suite for UAD-E15-WP08-T01-ST02 (#1124).

Verifies the E15-08 Software Release Comparison contract
(``docs/architecture/contracts/e15-08-software-compare.md``) and parent T01
implementation (``apps/dashboard/software/compare/``, #1093) against the
sibling ST01 synthetic fixtures (``tests/fixtures/uad/e15/software/compare/``,
#1123), parent T01 fixture (``apps/dashboard/software/compare/fixtures.json``),
and E13-10 software catalog API fixture (``services/api/catalog/software/fixtures.json``).

Package-specific invariant verified:
    Preserve native version semantics, distinguish different tracks, and show
    unknown or incomparable values.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network or subprocess I/O, synthetic data only. Records explicit unexercised
capabilities without mutating receipts, fixtures, or docs.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from typing import Any
import unittest.mock
from urllib.parse import quote
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

WORK_ITEM_ID = "UAD-E15-WP08-T01-ST02"
ISSUE_NUMBER = 1124
PARENT_WORK_ITEM_ID = "UAD-E15-WP08-T01"
PARENT_ISSUE_NUMBER = 1093
SIBLING_WORK_ITEM_ID = "UAD-E15-WP08-T01-ST01"
SIBLING_ISSUE_NUMBER = 1123
WP_ID = "UAD-E15-WP08"
WP_ISSUE_NUMBER = 1077

PACKAGE_INVARIANT = (
    "Preserve native version semantics, distinguish different tracks, and show "
    "unknown or incomparable values."
)

COMPARE_DIR = ROOT / "apps" / "dashboard" / "software" / "compare"
ROUTES_PATH = (
    COMPARE_DIR / "e15_wp08_compare_software_releases_on_verified_evidence_a_routes.py"
)
MODEL_PATH = (
    COMPARE_DIR / "e15_wp08_compare_software_releases_on_verified_evidence_a_model.py"
)
PARENT_FIXTURE_PATH = COMPARE_DIR / "fixtures.json"
PARENT_TESTS_PATH = (
    COMPARE_DIR / "test_e15_wp08_compare_software_releases_on_verified_evidence_a.py"
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e15" / "software" / "compare"
ST01_CASES_PATH = FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = FIXTURE_DIR / "README.md"
ST01_CONTRACT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e15_wp08_st01_software_version_comparison.py"
)

API_FIXTURE_PATH = ROOT / "services" / "api" / "catalog" / "software" / "fixtures.json"
VERSIONS_PATH = (
    ROOT / "schemas" / "software-catalog" / "package-identifiers" / "versions.py"
)
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e15-08-software-compare.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E15-WP08-T01-ST02.md"

SECRET = b"synthetic-e15-software-compare-st02-key"
FORBIDDEN_OUTPUT_TOKENS = (
    "serial",
    "tenant_id",
    "device_id",
    "installation_id",
    "install_path",
    "hostname",
    "mac_address",
    "raw_value",
    "hosts_count",
    "host_count",
    "installed_count",
    "installation_count",
    "install_count",
    "device_count",
    "15941709-aeca-49bd-bad5-7bda6f21a620",
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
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
        "pytest",
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "urllib3",
    }
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-BROWSER-DOM-AND-CONTRAST",
        "capability": "Live browser DOM rendering, CSS layout, and measured color contrast",
        "reason": (
            "ST02 contract verification runs offline in Python stdlib without a "
            "headless browser, DOM engine, or CSS renderer; structural WCAG 2.2 AA "
            "landmarks and ARIA semantics are verified on the model contract."
        ),
        "contract_keyword": "no browser, dom, or css rendering",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-API-AND-POSTGRESQL-TRANSPORT",
        "capability": "Live E13-10 HTTP API and PostgreSQL software_catalog queries",
        "reason": (
            "Contract suite consumes recorded synthetic E13-10 documents via the "
            "in-memory SoftwareCatalogStore without live network or database calls."
        ),
        "contract_keyword": "no live api calls",
    },
    {
        "capability_id": "UNEXERCISED-NESTED-CONTRACT-DIRECTORY-LAYOUT",
        "capability": "Nested tests/contracts/uad/e15/software/compare/ deliverable path",
        "reason": (
            "Delivered at globally unique basename "
            "tests/contracts/test_e15_wp08_st02_verify_software_version_comparis.py "
            "with zero __init__.py files added under tests/contracts/."
        ),
        "contract_keyword": "tests/contracts/uad/e15/software/compare/",
    },
    {
        "capability_id": "UNEXERCISED-PLATFORM-MATRIX-PROMOTION",
        "capability": "Promoting project/platform-matrix.yaml from not-yet-verified",
        "reason": (
            "Deferred in E15-08 Section 11; platform-matrix verification remains "
            "not-yet-verified outside this offline contract suite."
        ),
        "contract_keyword": "platform-matrix.yaml",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN",
        "capability": "Separate compute-participation opt-in beyond passive read-only comparison",
        "reason": (
            "E15-08 operates strictly read-only on the shared software_catalog plane "
            "(passive_discovery_only: true, operational_approval_granted: false); "
            "device/compute opt-in is out of scope per three-collections constraints."
        ),
        "contract_keyword": "opt-in before compute participation",
    },
)


def _load_unique_module(module_name: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


routes = _load_unique_module("uad_e15_wp08_st02_routes", ROUTES_PATH)
model = _load_unique_module("uad_e15_wp08_st02_model", MODEL_PATH)
versions = _load_unique_module("uad_e15_wp08_st02_versions", VERSIONS_PATH)

from services.api.architecture.contracts import boundaries, request_context  # noqa: E402
from services.api.catalog.software import software_catalog_api as catalog_api  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_a11y as shell_a11y  # noqa: E402
from apps.dashboard.architecture.shell import dashboard_security as shell_security  # noqa: E402

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
ST02_PROMPT_DOC: str = ST02_PROMPT_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")

ST01_CASES_DATA: dict[str, Any] = json.loads(ST01_CASES_PATH.read_text(encoding="utf-8"))
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = model.load_fixture(PARENT_FIXTURE_PATH)
API_FIXTURE_DATA: dict[str, Any] = catalog_api.load_fixture(API_FIXTURE_PATH)

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_ROUTES: list[dict[str, Any]] = ST01_CASES_DATA["routes"]
ST01_QUERY_STATES: list[dict[str, Any]] = ST01_CASES_DATA["query_states"]
ST01_STATES: list[dict[str, Any]] = ST01_CASES_DATA["states"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]

NOW: int = ST01_CASES_DATA["now"]
REQUEST_ID: str = ST01_CASES_DATA["request_id"]
RELEASE_IDS: dict[str, str] = ST01_CASES_DATA["release_ids"]

EXCEPTION_TYPES: dict[str, type[Exception]] = {
    "CatalogLeakError": catalog_api.CatalogLeakError,
    "ShellSecurityError": shell_security.ShellSecurityError,
    "SoftwareCompareContractError": routes.SoftwareCompareContractError,
    "SoftwareCompareModelError": model.SoftwareCompareModelError,
}


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Prove every contract check is 100% offline with zero network or subprocess I/O."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: network forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: subprocess forbidden"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: subprocess forbidden"),
        ),
    ):
        yield


def _store() -> catalog_api.SoftwareCatalogStore:
    return catalog_api.SoftwareCatalogStore(API_FIXTURE_DATA["catalog"])


def _serve_release(release_id: str) -> dict[str, Any]:
    path = catalog_api.BASE_PATH + "/releases/" + quote(release_id, safe="")
    response = catalog_api.serve(
        _store(),
        method="GET",
        path=path,
        context=request_context.RequestContext(
            request_id=REQUEST_ID, plane=request_context.Plane.SHARED_CATALOG
        ),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SECRET,
        now=NOW,
    )
    assert response.http_status == 200
    return copy.deepcopy(response.document)


def _apply_patch(doc: Any, patch_ops: list[dict[str, Any]]) -> Any:
    target = copy.deepcopy(doc)
    for op in patch_ops:
        assert op["op"] == "set"
        node = target
        for key in op["path"][:-1]:
            node = node[key]
        node[op["path"][-1]] = copy.deepcopy(op["value"])
    return target


def _expand_handles(text: str) -> str:
    left_h = routes.release_handle(RELEASE_IDS["community"])
    right_h = routes.release_handle(RELEASE_IDS["enterprise"])
    return text.replace("{left_handle}", left_h).replace("{right_handle}", right_h)


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _synth_release(
    *,
    release_id: str,
    version_raw: str,
    version_scheme: str,
    version_state: str = "comparable",
    product_id: str = "uad-sw-prod:synth-ver",
    edition_id: str | None = "uad-sw-ed:synth-ver-main",
    track: str | None = None,
    effective_from: str | None = "2026-01-15T00:00:00Z",
    rights: str = "synthetic",
    packages: list[dict[str, Any]] | None = None,
    features: Any = None,
    license_claims: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    release: dict[str, Any] = {
        "id": release_id,
        "product_id": product_id,
        "edition_id": edition_id,
        "version_raw": version_raw,
        "version_scheme": version_scheme,
        "version_state": version_state,
        "effective_from": effective_from,
        "evidence": [
            {
                "kind": "release_note",
                "source": "synthetic-catalog-feed",
                "locator": f"releases/{version_raw}",
                "rights": rights,
                "retrieved_at": "2026-01-15T00:00:00Z",
            }
        ],
    }
    if track is not None:
        release["track"] = track
    doc: dict[str, Any] = {
        "record_kind": "catalog_release",
        "release": release,
        "packages": copy.deepcopy(packages) if packages is not None else [],
        "license_claims": copy.deepcopy(license_claims) if license_claims is not None else [],
    }
    if features is not None:
        doc["features"] = copy.deepcopy(features)
    return doc


def _assert_comparison_safe_output(card: dict[str, Any], label: str) -> None:
    assert card["card_kind"] == "software_release_comparison", label
    assert card["collection"] == "software_catalog", label
    assert card["unit_data"] == "excluded", label
    assert card["counts"] == "catalog_only", label
    assert card["version_comparison"]["coerced"] is False, label
    assert card["left"]["version"]["coerced"] is False, label
    assert card["right"]["version"]["coerced"] is False, label
    serialized = json.dumps(card, sort_keys=True).lower()
    for token in FORBIDDEN_OUTPUT_TOKENS:
        assert token not in serialized, f"{label}: leaked token {token!r}"
    model.assert_compare_safe(card)


def _assert_expected_metrics(card: dict[str, Any], expected: dict[str, Any], label: str) -> None:
    vc = card["version_comparison"]
    tc = card["track_comparison"]
    pc = card["platform_comparison"]
    fc = card["feature_comparison"]["summary"]
    lc = card["license_comparison"]
    ec = card["evidence_comparison"]

    metric_extractors: dict[str, Any] = {
        "comparison_state": vc["comparison_state"],
        "comparable": vc["comparable"],
        "outcome": vc["outcome"],
        "ordering": vc["ordering"],
        "reason": vc["reason"],
        "coerced": vc["coerced"],
        "raw_differs": vc["raw_differs"],
        "prerelease_involved": vc["prerelease_involved"],
        "post_release_involved": vc["post_release_involved"],
        "epoch_involved": vc.get("epoch_involved"),
        "left_prerelease": vc["left"]["prerelease"],
        "right_prerelease": vc["right"]["prerelease"],
        "right_post_release": vc["right"]["post_release"],
        "left_raw": vc["left"]["raw"],
        "right_raw": vc["right"]["raw"],
        "same_product": tc["same_product"],
        "same_track": tc["same_track"],
        "cross_track": tc["cross_track"],
        "track_status": tc["track_status"],
        "left_release_date_status": card["left"]["release_date_status"],
        "right_release_date_status": card["right"]["release_date_status"],
        "left_compatible": pc["left"]["platform_summary"]["compatible"],
        "left_incompatible": pc["left"]["platform_summary"]["incompatible"],
        "left_unknown_platform": pc["left"]["platform_summary"]["unknown"],
        "right_compatible": pc["right"]["platform_summary"]["compatible"],
        "right_incompatible": pc["right"]["platform_summary"]["incompatible"],
        "right_unknown_platform": pc["right"]["platform_summary"]["unknown"],
        "left_packages": len(pc["left"]["packages"]),
        "left_filtered_out": pc["left"]["filtered_out_packages"],
        "right_packages": len(pc["right"]["packages"]),
        "right_filtered_out": pc["right"]["filtered_out_packages"],
        "shared_ecosystems": len(pc["shared_ecosystems"]),
        "left_mismatch_count": pc["left"]["mismatch_count"],
        "right_mismatch_count": pc["right"]["mismatch_count"],
        "right_only_ecosystems": pc["right_only_ecosystems"],
        "feature_state": fc["state"],
        "feature_same": fc["same"],
        "feature_different": fc["different"],
        "feature_unknown": fc["unknown"],
        "feature_unverified": fc["unverified"],
        "unknown_features": fc["unknown_features"],
        "license_outcome": lc["outcome"],
        "license_unknown": lc["license_unknown"],
        "license_incompatible": lc["license_incompatible"],
        "evidence_status": ec["status"],
        "all_verified": ec["all_verified"],
    }

    for key, val in expected.items():
        if key == "incomparable_reasons_contains":
            for reason in val:
                assert reason in card["incomparable_reasons"], (label, reason)
        elif key == "ecosystem_ordering":
            for eco, exp_ord in val.items():
                entry = next(
                    item for item in pc["ecosystem_version_comparisons"] if item["ecosystem"] == eco
                )
                assert entry["ordering"] == exp_ord, (label, eco)
        elif key == "ecosystem_comparison_reason":
            for eco, exp_reason in val.items():
                entry = next(
                    item for item in pc["ecosystem_version_comparisons"] if item["ecosystem"] == eco
                )
                assert entry["reason"] == exp_reason, (label, eco)
        else:
            assert metric_extractors[key] == val, (label, key)


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E15-WP08-T01-ST02."""
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_fixture_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "contract": "e15-08-software-compare",
        "contract_version": ST01_CASES_DATA["contract_version"],
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "exercised": {
            "st01_comparison_cases": len(ST01_CASES),
            "st01_route_cases": len(ST01_ROUTES),
            "st01_query_states": len(ST01_QUERY_STATES),
            "st01_boundary_states": len(ST01_STATES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_t01_comparisons": len(PARENT_FIXTURE_DATA["comparisons"]),
            "parent_t01_routes": len(PARENT_FIXTURE_DATA["routes"]),
            "parent_t01_query_states": len(PARENT_FIXTURE_DATA["query_states"]),
            "parent_t01_states": len(PARENT_FIXTURE_DATA["states"]),
            "parent_t01_negative_cases": len(PARENT_FIXTURE_DATA["negative_cases"]),
        },
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract documentation, layout, three-collections & stdlib purity ----


def test_contract_doc_layout_and_three_collections_alignment() -> None:
    for required_dir in (COMPARE_DIR, FIXTURE_DIR):
        assert required_dir.is_dir(), required_dir
    for required_file in (
        ROUTES_PATH,
        MODEL_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TESTS_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_CONTRACT_TEST_PATH,
        API_FIXTURE_PATH,
        VERSIONS_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ST02_PROMPT_PATH,
    ):
        assert required_file.is_file(), required_file

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    for issue_ref in ("#1077", "#1093", "#1123", "#1124", "#969"):
        assert issue_ref in CONTRACT_DOC, issue_ref

    assert _extract_doc_block(CONTRACT_DOC, "ROUTE TABLE") == routes.render_route_table()
    assert _extract_doc_block(CONTRACT_DOC, "CASE TABLE") == model.render_case_table(
        PARENT_FIXTURE_DATA
    )

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
    assert "never touches a device or an installation" in CONTRACT_DOC
    assert "shared catalog plane" in CONTRACT_DOC

    assert "def test_comparison_fixture_cases" in PARENT_TESTS_SRC
    assert "def test_native_version_semantics_and_incomparability" in PARENT_TESTS_SRC
    assert "def test_document_matches_contract" in PARENT_TESTS_SRC


def test_compare_modules_are_stdlib_only_offline_and_delegate_versions() -> None:
    for path in (ROUTES_PATH, MODEL_PATH):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert alias.name not in FORBIDDEN_RUNTIME_IMPORTS and top not in FORBIDDEN_RUNTIME_IMPORTS, (
                        f"{path.name} imports forbidden module {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert node.module not in FORBIDDEN_RUNTIME_IMPORTS and top not in FORBIDDEN_RUNTIME_IMPORTS, (
                    f"{path.name} imports from forbidden module {node.module}"
                )
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in {"open", "urlopen", "create_connection", "system", "popen"}
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in {"urlopen", "create_connection", "popen"}

    model_src = MODEL_PATH.read_text(encoding="utf-8")
    assert "versions.compare_versions(" in model_src
    assert "def deb_compare(" not in model_src
    assert "def rpmvercmp(" not in model_src
    assert "def pep440_compare(" not in model_src


def test_fixtures_are_synthetic_complete_and_free_of_secrets() -> None:
    for data in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert data["issue"] == SIBLING_ISSUE_NUMBER
        assert data["work_item"] == SIBLING_WORK_ITEM_ID
        assert data["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert data["synthetic"] is True
        assert data["synthetic_only"] is True
        assert data["contains_real_pii_or_serials"] is False
        assert "synthetic" in data["description"].lower()

    assert PARENT_FIXTURE_DATA["synthetic"] is True
    assert API_FIXTURE_DATA["synthetic"] is True

    assert all(case.get("synthetic") is True and case["id"] for case in ST01_CASES)
    assert all(case.get("synthetic") is True and case["id"] for case in ST01_ROUTES)
    assert all(case.get("synthetic") is True and case["id"] for case in ST01_QUERY_STATES)
    assert all(case.get("synthetic") is True and case["id"] for case in ST01_STATES)
    assert all(ctrl.get("synthetic") is True and ctrl["control_id"] for ctrl in ST01_CONTROLS)

    assert len({case["id"] for case in ST01_CASES}) == len(ST01_CASES)
    assert len({ctrl["control_id"] for ctrl in ST01_CONTROLS}) == len(ST01_CONTROLS)

    required_case_categories = {
        "api_baseline",
        "synthetic_prerelease",
        "distro_version",
        "incomparable_and_tracks",
        "platform_ecosystem",
        "unknown_feature_and_license",
    }
    assert required_case_categories <= {case["category"] for case in ST01_CASES}

    required_control_categories = {
        "unit_data_leak_rejection",
        "shared_plane_isolation",
        "route_validation",
        "query_validation",
        "evidence_and_version_validation",
        "feature_and_license_validation",
        "fixture_and_state_validation",
    }
    assert required_control_categories <= {ctrl["category"] for ctrl in ST01_CONTROLS}

    secret_patterns = (
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
        re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    )
    for path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH, API_FIXTURE_PATH):
        raw = path.read_text(encoding="utf-8")
        for pat in secret_patterns:
            assert not pat.search(raw), f"Unexpected secret pattern in {path.name}"


# --- 2. Positive golden cases (ST01 + parent T01) ----------------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["id"] for c in ST01_CASES])
def test_st01_golden_comparison_cases(case: dict[str, Any]) -> None:
    if case["source"] == "api":
        left_doc = _serve_release(case["left_id"])
        right_doc = _serve_release(case["right_id"])
    else:
        left_doc = copy.deepcopy(case["left"])
        right_doc = copy.deepcopy(case["right"])

    left_before = copy.deepcopy(left_doc)
    right_before = copy.deepcopy(right_doc)

    card = model.build_release_comparison(
        left_doc,
        right_doc,
        platform=case.get("platform"),
        package_type=case.get("package_type"),
    )
    assert left_doc == left_before, f"{case['id']}: input left_doc mutated"
    assert right_doc == right_before, f"{case['id']}: input right_doc mutated"

    _assert_comparison_safe_output(card, case["id"])
    _assert_expected_metrics(card, case["expected"], case["id"])


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DATA["comparisons"],
    ids=[c["id"] for c in PARENT_FIXTURE_DATA["comparisons"]],
)
def test_parent_t01_comparison_cases(case: dict[str, Any]) -> None:
    if case["source"] == "api":
        left_doc = _serve_release(case["left_id"])
        right_doc = _serve_release(case["right_id"])
    else:
        left_doc = copy.deepcopy(case["left"])
        right_doc = copy.deepcopy(case["right"])

    card = model.build_release_comparison(
        left_doc,
        right_doc,
        platform=case.get("platform"),
        package_type=case.get("package_type"),
    )
    _assert_comparison_safe_output(card, case["id"])
    _assert_expected_metrics(card, case["expected"], case["id"])


@pytest.mark.parametrize("case", ST01_ROUTES, ids=[c["id"] for c in ST01_ROUTES])
def test_st01_route_cases(case: dict[str, Any]) -> None:
    path = _expand_handles(case["path"])
    match = routes.match_compare_route(path)
    expected = case["expected"]
    if expected["match"] is False:
        assert match is None, case["id"]
    else:
        assert match is not None, case["id"]
        assert match.route.name == expected["route"], case["id"]
        has_handles = match.left_handle is not None and match.right_handle is not None
        assert has_handles is expected["handles"], case["id"]
        assert routes.assert_shared_plane(match.route, None) is None


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DATA["routes"],
    ids=[c["id"] for c in PARENT_FIXTURE_DATA["routes"]],
)
def test_parent_t01_route_cases(case: dict[str, Any]) -> None:
    path = _expand_handles(case["path"])
    expected = case["expected"]
    if expected.get("error") == "private_value_in_url":
        with pytest.raises(shell_security.ShellSecurityError) as exc_info:
            routes.match_compare_route(path)
        assert exc_info.value.code == "private_value_in_url"
    elif expected.get("error") == "contract":
        with pytest.raises(routes.SoftwareCompareContractError):
            routes.match_compare_route(path)
    elif expected.get("match") is False:
        assert routes.match_compare_route(path) is None
    else:
        match = routes.match_compare_route(path)
        assert match is not None
        assert match.route.name == expected["route"]
        has_handles = match.left_handle is not None and match.right_handle is not None
        assert has_handles is expected["handles"]


@pytest.mark.parametrize(
    "case", ST01_QUERY_STATES, ids=[c["id"] for c in ST01_QUERY_STATES]
)
def test_st01_query_state_cases(case: dict[str, Any]) -> None:
    query = _expand_handles(case["query"])
    expected = case["expected"]
    assert expected["valid"] is True
    parsed = routes.parse_compare_query(query, route_name=case["route"])
    canonical = _expand_handles(expected["canonical"])
    assert routes.build_compare_query(**parsed) == canonical, case["id"]


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DATA["query_states"],
    ids=[c["id"] for c in PARENT_FIXTURE_DATA["query_states"]],
)
def test_parent_t01_query_state_cases(case: dict[str, Any]) -> None:
    query = _expand_handles(case["query"])
    expected = case["expected"]
    if expected.get("valid"):
        parsed = routes.parse_compare_query(query, route_name=case["route"])
        canonical = _expand_handles(expected["canonical"])
        assert routes.build_compare_query(**parsed) == canonical
    elif expected.get("error") == "private_value_in_url":
        with pytest.raises(shell_security.ShellSecurityError) as exc_info:
            routes.parse_compare_query(query, route_name=case["route"])
        assert exc_info.value.code == "private_value_in_url"
    else:
        assert expected.get("error") == "contract"
        with pytest.raises(routes.SoftwareCompareContractError):
            routes.parse_compare_query(query, route_name=case["route"])


@pytest.mark.parametrize("case", ST01_STATES, ids=[c["id"] for c in ST01_STATES])
def test_st01_boundary_state_cases(case: dict[str, Any]) -> None:
    state = model.software_compare_state(
        http_status=case.get("http_status"),
        document=case.get("document"),
        elapsed_ms=case.get("elapsed_ms", 0),
    )
    expected = case["expected"]
    assert state["status"] == expected["status"], case["id"]
    assert state["aria_busy"] is expected["aria_busy"], case["id"]
    assert state["aria"]["aria_live"] == expected["politeness"], case["id"]
    assert state["aria"]["aria_atomic"] is True, case["id"]
    if "code" in expected:
        assert state["code"] == expected["code"], case["id"]
    if "retryable" in expected:
        assert state["retryable"] is expected["retryable"], case["id"]


# --- 3. Package-specific invariants & deep edge checks -----------------------


@pytest.mark.parametrize(
    "scheme,left_raw,right_raw,expected_ordering,expected_outcome,expected_state",
    [
        ("semver", "2.1.0-alpha.2", "2.1.0-alpha.10", -1, "older", "comparable"),
        ("semver", "2.1.0-rc.1", "2.1.0", -1, "older", "comparable"),
        ("semver", "2.1.0+build.1", "2.1.0+build.2", 0, "equivalent", "comparable"),
        ("pep440", "2.1.0.dev1", "2.1.0a1", -1, "older", "comparable"),
        ("pep440", "2.1.0rc1", "2.1.0", -1, "older", "comparable"),
        ("pep440", "2.1.0", "2.1.0.post1+synthetic.1", -1, "older", "comparable"),
        ("deb", "1:1.2.3-1", "2.0.0-1", 1, "newer", "comparable"),
        ("deb", "1:2.0.0~rc1-1", "1:2.0.0-1", -1, "older", "comparable"),
        ("rpm", "2.1.0~rc1-1", "2.1.0-1", -1, "older", "comparable"),
        ("rpm", "2.1.0-1", "2.1.0^git20260101-1", -1, "older", "comparable"),
        ("opaque", "build-20260101", "build-20260101", 0, "equal_raw", "opaque"),
        ("opaque", "build-20260101", "build-20260102", None, "incomparable", "opaque"),
        ("brew", "2026.01.1", "2026.01.1", 0, "equal_raw", "opaque"),
        ("brew", "2026.01.1", "2026.01.2", None, "incomparable", "opaque"),
        ("macos_bundle", "1401.2", "1401.3", None, "incomparable", "opaque"),
    ],
)
def test_invariant_native_version_semantics_and_symmetry(
    scheme: str,
    left_raw: str,
    right_raw: str,
    expected_ordering: int | None,
    expected_outcome: str,
    expected_state: str,
) -> None:
    left_doc = _synth_release(
        release_id=f"uad-sw-rel:synth-{scheme}-l",
        version_raw=left_raw,
        version_scheme=scheme,
        version_state="opaque" if expected_state == "opaque" else "comparable",
    )
    right_doc = _synth_release(
        release_id=f"uad-sw-rel:synth-{scheme}-r",
        version_raw=right_raw,
        version_scheme=scheme,
        version_state="opaque" if expected_state == "opaque" else "comparable",
    )
    card = model.build_release_comparison(left_doc, right_doc)
    _assert_comparison_safe_output(card, f"{scheme}:{left_raw}:{right_raw}")

    vc = card["version_comparison"]
    assert vc["comparison_state"] == expected_state
    assert vc["ordering"] == expected_ordering
    assert vc["outcome"] == expected_outcome
    assert vc["coerced"] is False
    assert vc["left"]["raw"] == left_raw
    assert vc["right"]["raw"] == right_raw
    assert vc["raw_differs"] is (left_raw != right_raw)
    assert vc["comparable"] is (expected_state == "comparable")

    # Verify symmetry / anti-symmetry without mutating raw strings
    swapped = model.build_release_comparison(right_doc, left_doc)
    svc = swapped["version_comparison"]
    assert svc["coerced"] is False
    assert svc["left"]["raw"] == right_raw
    assert svc["right"]["raw"] == left_raw
    if expected_ordering is None:
        assert svc["ordering"] is None
    else:
        assert svc["ordering"] == -expected_ordering


def test_invariant_cross_scheme_unknown_scheme_and_unparseable_versions() -> None:
    deb_doc = _synth_release(
        release_id="uad-sw-rel:synth-x-deb",
        version_raw="1:2.1.0-1",
        version_scheme="deb",
    )
    semver_doc = _synth_release(
        release_id="uad-sw-rel:synth-x-sem",
        version_raw="2.1.0",
        version_scheme="semver",
    )
    cross = model.build_release_comparison(deb_doc, semver_doc)
    assert cross["version_comparison"]["comparison_state"] == "incomparable"
    assert cross["version_comparison"]["comparable"] is False
    assert cross["version_comparison"]["ordering"] is None
    assert cross["version_comparison"]["reason"] == "scheme_mismatch"
    assert cross["version_comparison"]["coerced"] is False
    assert "scheme_mismatch" in cross["incomparable_reasons"]

    # Unknown version scheme stays incomparable
    unk_a = _synth_release(
        release_id="uad-sw-rel:synth-unk-a",
        version_raw="r42",
        version_scheme="custom_calver",
    )
    unk_b = _synth_release(
        release_id="uad-sw-rel:synth-unk-b",
        version_raw="r43",
        version_scheme="custom_calver",
    )
    unk_card = model.build_release_comparison(unk_a, unk_b)
    assert unk_card["version_comparison"]["comparison_state"] == "incomparable"
    assert unk_card["version_comparison"]["comparable"] is False
    assert unk_card["version_comparison"]["reason"] == "unknown_version_scheme"
    assert unk_card["version_comparison"]["coerced"] is False

    # Unparseable SemVer (both declared unparseable and parser-detected unparseable)
    bad_declared = _synth_release(
        release_id="uad-sw-rel:synth-bad-decl",
        version_raw="01.2.3",
        version_scheme="semver",
        version_state="unparseable",
    )
    bad_parsed = _synth_release(
        release_id="uad-sw-rel:synth-bad-parse",
        version_raw="01.2.3",
        version_scheme="semver",
        version_state="comparable",
    )
    for left_cand in (bad_declared, bad_parsed):
        card = model.build_release_comparison(left_cand, semver_doc)
        vc = card["version_comparison"]
        assert vc["comparison_state"] == "unparseable"
        assert vc["comparable"] is False
        assert vc["ordering"] is None
        assert vc["outcome"] == "incomparable"
        assert vc["coerced"] is False
        assert vc["left"]["raw"] == "01.2.3"

    # Cross-check directly against canonical versions.py comparator
    assert versions.compare_versions("deb", "1:1.2.3-1", "2.0.0-1") == {
        "state": "comparable",
        "result": 1,
    }
    assert versions.compare_versions("semver", "01.2.3", "1.2.3") == {
        "state": "unparseable",
        "result": None,
    }


def test_invariant_track_edition_and_product_separation() -> None:
    # 1. Same product, differing editions, identical raw version -> never collapsed
    ed_a = _synth_release(
        release_id="uad-sw-rel:synth-track-a",
        product_id="uad-sw-prod:synth-tr",
        edition_id="uad-sw-ed:community",
        version_raw="2.1.0",
        version_scheme="semver",
    )
    ed_b = _synth_release(
        release_id="uad-sw-rel:synth-track-b",
        product_id="uad-sw-prod:synth-tr",
        edition_id="uad-sw-ed:enterprise",
        version_raw="2.1.0",
        version_scheme="semver",
    )
    diff_ed = model.build_release_comparison(ed_a, ed_b)
    assert diff_ed["version_comparison"]["outcome"] == "equivalent"
    assert diff_ed["track_comparison"]["same_product"] is True
    assert diff_ed["track_comparison"]["same_track"] is False
    assert diff_ed["track_comparison"]["cross_track"] is True
    assert diff_ed["track_comparison"]["track_status"] == "different_tracks"
    assert "different_tracks" in diff_ed["incomparable_reasons"]
    assert diff_ed["track_comparison"]["caveat"]

    # 2. Both unassigned (edition_id=None, no track label) -> unassigned, same_track=False
    un_a = _synth_release(
        release_id="uad-sw-rel:synth-un-a",
        product_id="uad-sw-prod:synth-tr",
        edition_id=None,
        version_raw="1.0.0",
        version_scheme="semver",
    )
    un_b = _synth_release(
        release_id="uad-sw-rel:synth-un-b",
        product_id="uad-sw-prod:synth-tr",
        edition_id=None,
        version_raw="1.1.0",
        version_scheme="semver",
    )
    unassigned = model.build_release_comparison(un_a, un_b)
    assert unassigned["track_comparison"]["track_status"] == "unassigned"
    assert unassigned["track_comparison"]["same_track"] is False
    assert unassigned["track_comparison"]["cross_track"] is False

    # 3. edition_id=None with explicit differing vs matching track labels
    tr_lts = _synth_release(
        release_id="uad-sw-rel:synth-tr-lts",
        product_id="uad-sw-prod:synth-tr",
        edition_id=None,
        track="lts",
        version_raw="1.0.0",
        version_scheme="semver",
    )
    tr_cur = _synth_release(
        release_id="uad-sw-rel:synth-tr-cur",
        product_id="uad-sw-prod:synth-tr",
        edition_id=None,
        track="current",
        version_raw="1.0.0",
        version_scheme="semver",
    )
    tr_diff = model.build_release_comparison(tr_lts, tr_cur)
    assert tr_diff["track_comparison"]["track_status"] == "different_tracks"
    assert tr_diff["track_comparison"]["cross_track"] is True

    tr_lts_2 = _synth_release(
        release_id="uad-sw-rel:synth-tr-lts-2",
        product_id="uad-sw-prod:synth-tr",
        edition_id=None,
        track="lts",
        version_raw="1.1.0",
        version_scheme="semver",
    )
    tr_same = model.build_release_comparison(tr_lts, tr_lts_2)
    assert tr_same["track_comparison"]["track_status"] == "same_track"
    assert tr_same["track_comparison"]["same_track"] is True

    # 4. Different products -> different_products, cross_track=True
    prod_other = _synth_release(
        release_id="uad-sw-rel:synth-other-prod",
        product_id="uad-sw-prod:synth-other",
        edition_id="uad-sw-ed:community",
        version_raw="2.1.0",
        version_scheme="semver",
    )
    diff_prod = model.build_release_comparison(ed_a, prod_other)
    assert diff_prod["track_comparison"]["same_product"] is False
    assert diff_prod["track_comparison"]["track_status"] == "different_products"
    assert diff_prod["track_comparison"]["cross_track"] is True
    assert "different_products" in diff_prod["incomparable_reasons"]


def test_invariant_unknown_unverified_and_platform_states_explicit() -> None:
    # No features on either side -> explicit unknown state & caveat
    left = _synth_release(
        release_id="uad-sw-rel:synth-u-l",
        version_raw="1.0.0",
        version_scheme="semver",
        effective_from=None,
        rights="unknown",
        packages=[
            {
                "id": "pkg:pypi/synth-pkg@1.0.0",
                "release_id": "uad-sw-rel:synth-u-l",
                "os": "any",
                "arch": "any",
                "ecosystem": "pep440",
                "version_raw": "1.0.0",
                "purl": {"canonical": "pkg:pypi/synth-pkg@1.0.0", "type": "pypi"},
                "evidence": [
                    {
                        "source": "synthetic-pypi",
                        "locator": "wheel",
                        "rights": "unknown",
                        "retrieved_at": "2026-01-15T00:00:00Z",
                    }
                ],
            }
        ],
    )
    right = _synth_release(
        release_id="uad-sw-rel:synth-u-r",
        version_raw="1.1.0",
        version_scheme="semver",
        rights="unknown",
        packages=[
            {
                "id": "pkg:pypi/synth-pkg@1.1.0",
                "release_id": "uad-sw-rel:synth-u-r",
                "os": "macos",
                "arch": "arm64",
                "ecosystem": "pep440",
                "version_raw": "1.1.0",
                "purl": {"canonical": "pkg:pypi/synth-pkg@1.1.0", "type": "pypi"},
                "evidence": [
                    {
                        "source": "synthetic-pypi",
                        "locator": "wheel",
                        "rights": "unknown",
                        "retrieved_at": "2026-01-15T00:00:00Z",
                    }
                ],
            }
        ],
    )
    card = model.build_release_comparison(left, right)
    assert card["left"]["release_date_status"] == "unknown"
    assert card["right"]["release_date_status"] == "known"
    assert card["feature_comparison"]["summary"]["state"] == "unknown"
    assert card["feature_comparison"]["summary"]["caveat"]
    assert card["license_comparison"]["outcome"] == "unknown"
    assert card["license_comparison"]["license_unknown"] is True
    assert card["evidence_comparison"]["status"] == "unverified"
    assert card["evidence_comparison"]["all_verified"] is False
    assert card["platform_comparison"]["left"]["platform_summary"]["unknown"] == 1
    assert card["platform_comparison"]["right"]["platform_summary"]["unknown"] == 1
    assert "unknown_features" in card["incomparable_reasons"]
    assert "unknown_license" in card["incomparable_reasons"]

    # Requesting windows platform marks os="any" compatible and os="macos" incompatible
    win_card = model.build_release_comparison(left, right, platform="windows")
    assert win_card["platform_comparison"]["left"]["platform_summary"]["compatible"] == 1
    assert win_card["platform_comparison"]["right"]["platform_summary"]["incompatible"] == 1


def test_opaque_handles_and_wcag_a11y_contract() -> None:
    left_h = routes.release_handle(RELEASE_IDS["community"])
    right_h = routes.release_handle(RELEASE_IDS["enterprise"])
    assert routes.RELEASE_HANDLE_PATTERN.fullmatch(left_h)
    assert routes.RELEASE_HANDLE_PATTERN.fullmatch(right_h)
    assert left_h == routes.release_handle(RELEASE_IDS["community"])
    assert left_h != right_h
    assert RELEASE_IDS["community"] not in left_h
    assert shell_security.private_value_kind(left_h) is None

    shell_contract = shell_a11y.a11y_contract()
    assert shell_a11y.validate_a11y_contract(shell_contract) == ()

    cmp_contract = model.a11y_contract()
    assert cmp_contract["page_heading"] == {
        "level": 1,
        "id": "software-compare-heading",
        "text": "Compare software releases",
    }
    assert cmp_contract["section_heading_level"] == 2
    assert cmp_contract["detail_heading_level"] == 3
    assert cmp_contract["skip_link"]["first_focusable"] is True
    assert cmp_contract["target_size_px"] == 44
    assert cmp_contract["breakpoints_px"] == {"mobile": 640, "tablet": 1024}
    assert cmp_contract["non_color_only"] is True
    assert set(shell_a11y.WCAG_CRITERIA) <= set(cmp_contract["wcag_criteria"])

    card = model.build_release_comparison(
        _serve_release(RELEASE_IDS["community"]),
        _serve_release(RELEASE_IDS["enterprise"]),
    )
    assert card["a11y"]["comparison_table"]["role"] == "table"
    assert card["a11y"]["feature_list"]["role"] == "list"
    assert card["a11y"]["tab_order"][:2] == [left_h, right_h]


# --- 4. Fail-closed negative controls ----------------------------------------


def _control_cases(control_id: str) -> list[dict[str, Any]]:
    ctrl = next(c for c in ST01_CONTROLS if c["control_id"] == control_id)
    return ctrl["cases"]


@pytest.mark.parametrize(
    "case",
    _control_cases("NC-SW-CMP-001-UNIT-AND-PRIVACY-LEAKS"),
    ids=[c["case_id"] for c in _control_cases("NC-SW-CMP-001-UNIT-AND-PRIVACY-LEAKS")],
)
def test_negative_control_unit_and_privacy_leaks(case: dict[str, Any]) -> None:
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    if case["kind"] == "assert_compare_safe":
        with pytest.raises(exc_type) as exc_info:
            model.assert_compare_safe(case["payload"])
    else:
        left_doc = _serve_release(RELEASE_IDS["community"])
        right_doc = _serve_release(RELEASE_IDS["enterprise"])
        if case["side"] == "left":
            left_doc = _apply_patch(left_doc, case["patch"])
        else:
            right_doc = _apply_patch(right_doc, case["patch"])
        with pytest.raises(exc_type) as exc_info:
            model.build_release_comparison(left_doc, right_doc)

    if "expected_error_substring" in case:
        assert case["expected_error_substring"] in str(exc_info.value).lower()
    if "expected_code" in case:
        assert getattr(exc_info.value, "code", None) == case["expected_code"]


def test_negative_control_supplemental_privacy_and_count_guards() -> None:
    for bad_payload, expected_code in (
        ({"device_count": 4}, "installation_count_exposed"),
        ({"installation_count": 2}, "installation_count_exposed"),
        ({"summary": {"mac_address": "02:00:00:00:00:01"}}, None),
        ({"summary": {"note": "02:00:00:00:00:01"}}, "private_value_in_card"),
    ):
        with pytest.raises(
            (shell_security.ShellSecurityError, catalog_api.CatalogLeakError)
        ) as exc_info:
            model.assert_compare_safe(bad_payload)
        if expected_code is not None and isinstance(
            exc_info.value, shell_security.ShellSecurityError
        ):
            assert exc_info.value.code == expected_code

    # Canonical PURLs remain explicitly exempted from private_value_in_card false positives
    model.assert_compare_safe(
        {"purl": "pkg:deb/debian/synth-tool@1%3A2.0.0-1?arch=amd64"}
    )


def test_negative_control_shared_plane_isolation() -> None:
    ctrl = next(
        c for c in ST01_CONTROLS if c["control_id"] == "NC-SW-CMP-002-SHARED-PLANE-TENANT-REJECTION"
    )
    for route in routes.ROUTE_SPECS:
        with pytest.raises(shell_security.ShellSecurityError) as exc_info:
            routes.assert_shared_plane(route, ctrl["tenant_id"])
        assert exc_info.value.code == ctrl["expected_code"]

    wrong_plane = routes.CompareRouteSpec(
        "bad", "/catalog/software/compare", request_context.Plane.PRIVATE_USER_DEVICE, "Bad"
    )
    with pytest.raises(routes.SoftwareCompareContractError):
        routes.assert_shared_plane(wrong_plane, None)

    # E13-10 catalog API also rejects tenant/private plane context
    resp = catalog_api.serve(
        _store(),
        method="GET",
        path=catalog_api.BASE_PATH + "/releases",
        context=request_context.RequestContext(
            request_id=REQUEST_ID,
            plane=request_context.Plane.PRIVATE_USER_DEVICE,
            tenant_id=ctrl["tenant_id"],
        ),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=SECRET,
        now=NOW,
    )
    assert resp.http_status == 403
    assert resp.document["code"] == "UAD_AUTH_TENANT_MISMATCH"


@pytest.mark.parametrize(
    "case",
    _control_cases("NC-SW-CMP-003-ROUTE-REJECTIONS"),
    ids=[c["case_id"] for c in _control_cases("NC-SW-CMP-003-ROUTE-REJECTIONS")],
)
def test_negative_control_route_rejections(case: dict[str, Any]) -> None:
    path = _expand_handles(case["path"])
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        routes.match_compare_route(path)
    if "expected_code" in case:
        assert getattr(exc_info.value, "code", None) == case["expected_code"]


@pytest.mark.parametrize(
    "case",
    _control_cases("NC-SW-CMP-004-QUERY-STATE-REJECTIONS"),
    ids=[c["case_id"] for c in _control_cases("NC-SW-CMP-004-QUERY-STATE-REJECTIONS")],
)
def test_negative_control_query_rejections(case: dict[str, Any]) -> None:
    if "query_repeat" in case:
        rep = case["query_repeat"]
        query = rep["prefix"] + (rep["char"] * rep["count"])
    else:
        query = _expand_handles(case["query"])
    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        routes.parse_compare_query(query, route_name=case["route"])
    if "expected_code" in case:
        assert getattr(exc_info.value, "code", None) == case["expected_code"]


def test_negative_control_supplemental_route_and_query_edges() -> None:
    with pytest.raises(routes.SoftwareCompareContractError):
        routes.release_handle("")
    with pytest.raises(routes.SoftwareCompareContractError):
        routes.parse_compare_query("", route_name="unknown-route")
    with pytest.raises(routes.SoftwareCompareContractError):
        routes.parse_compare_query(123, route_name="software-compare")  # type: ignore[arg-type]
    with pytest.raises(routes.SoftwareCompareContractError):
        routes.parse_compare_query("platform=", route_name="software-compare")
    with pytest.raises(shell_security.ShellSecurityError) as exc_info:
        routes.match_compare_route(
            "/catalog/software/compare/02:00:00:00:00:01/swr_0123456789abcdef"
        )
    assert exc_info.value.code == "private_value_in_url"


@pytest.mark.parametrize(
    "case",
    (
        *_control_cases("NC-SW-CMP-005-EVIDENCE-AND-VERSION-VALIDATION"),
        *_control_cases("NC-SW-CMP-006-FEATURE-AND-LICENSE-VALIDATION"),
    ),
    ids=[
        c["case_id"]
        for c in (
            *_control_cases("NC-SW-CMP-005-EVIDENCE-AND-VERSION-VALIDATION"),
            *_control_cases("NC-SW-CMP-006-FEATURE-AND-LICENSE-VALIDATION"),
        )
    ],
)
def test_negative_control_model_validation(case: dict[str, Any]) -> None:
    left_doc = _serve_release(RELEASE_IDS["community"])
    right_doc = _serve_release(RELEASE_IDS["enterprise"])
    if case["side"] == "left":
        left_doc = _apply_patch(left_doc, case["patch"])
    else:
        right_doc = _apply_patch(right_doc, case["patch"])

    exc_type = EXCEPTION_TYPES[case["expected_exception"]]
    with pytest.raises(exc_type) as exc_info:
        model.build_release_comparison(
            left_doc,
            right_doc,
            platform=case.get("platform"),
            package_type=case.get("package_type"),
        )
    assert case["expected_error_substring"] in str(exc_info.value).lower()


def test_negative_control_fixture_and_state_guards() -> None:
    for case in _control_cases("NC-SW-CMP-007-FIXTURE-AND-STATE-GUARDS"):
        exc_type = EXCEPTION_TYPES[case["expected_exception"]]
        if case["kind"] == "load_fixture":
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "fixture.json"
                path.write_text(json.dumps(case["payload"]), encoding="utf-8")
                with pytest.raises(exc_type):
                    model.load_fixture(path)
        elif case["kind"] == "compare_state":
            with pytest.raises(exc_type):
                model.software_compare_state(http_status=case["http_status"])
        else:
            raise AssertionError(f"unexpected guard kind: {case['kind']!r}")

    with tempfile.TemporaryDirectory() as directory:
        missing = Path(directory) / "missing.json"
        with pytest.raises(model.SoftwareCompareModelError):
            model.load_fixture(missing)

        bad_json = Path(directory) / "bad.json"
        bad_json.write_text("{invalid", encoding="utf-8")
        with pytest.raises(model.SoftwareCompareModelError):
            model.load_fixture(bad_json)

        empty_group = copy.deepcopy(PARENT_FIXTURE_DATA)
        empty_group["routes"] = []
        empty_path = Path(directory) / "empty_group.json"
        empty_path.write_text(json.dumps(empty_group), encoding="utf-8")
        with pytest.raises(model.SoftwareCompareModelError):
            model.load_fixture(empty_path)

    with pytest.raises(model.SoftwareCompareModelError):
        model.build_release_comparison({}, _serve_release(RELEASE_IDS["enterprise"]))
    with pytest.raises(model.SoftwareCompareModelError):
        model.build_release_comparison(_serve_release(RELEASE_IDS["community"]), {})


# --- 5. Scoped verification report & explicit unexercised capabilities -------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_fixture_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["contract"] == "e15-08-software-compare"
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["exercised"] == {
        "st01_comparison_cases": 20,
        "st01_route_cases": 4,
        "st01_query_states": 4,
        "st01_boundary_states": 10,
        "st01_negative_controls": 7,
        "parent_t01_comparisons": 10,
        "parent_t01_routes": 8,
        "parent_t01_query_states": 13,
        "parent_t01_states": 8,
        "parent_t01_negative_cases": 6,
    }

    combined_docs = (CONTRACT_DOC + "\n" + ST02_PROMPT_DOC).lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["capability"]
        assert item["reason"]
        assert item["contract_keyword"] in combined_docs, item["capability_id"]
