"""Offline stdlib-only contract verification suite for UAD-E13-WP17-T01-ST02 (#1032).

Verifies the API contract version compatibility rules
(``docs/architecture/contracts/e13-17-versions-compat.md``) and parent T01
implementation (``services/api/versions/compat/versions_compat.py``, #976)
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e13/versions/compat/`` (#1031) and the parent T01 fixture
file ``services/api/versions/compat/versions-compat-fixtures.json``.

Package-specific invariant:
    Versioned clients can negotiate known contract; breaking version has
    explicit migration/error behavior.

Python 3.12+ standard library only (plus pytest), 100% offline, synthetic data
only. Records explicit unexercised capabilities without mutating existing
parent code or fixtures.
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
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
COMPAT_DIR = ROOT / "services" / "api" / "versions" / "compat"
MODULE_PATH = COMPAT_DIR / "versions_compat.py"
PARENT_FIXTURE_PATH = COMPAT_DIR / "versions-compat-fixtures.json"
PARENT_TESTS_PATH = COMPAT_DIR / "test_api_versions_compat.py"

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e13-17-versions-compat.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "versions" / "compat"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TESTS_PATH = ROOT / "tests" / "contracts" / "test_e13_wp17_st01_api_versioning.py"

INVARIANT_STATEMENT = (
    "Versioned clients can negotiate known contract; "
    "breaking version has explicit migration/error behavior."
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

UNEXERCISED_CAPABILITIES: tuple[dict[str, Any], ...] = (
    {
        "id": "live-http-version-header-and-path-routing",
        "capability": (
            "Live ASGI/WSGI HTTP version negotiation via Accept / X-API-Version "
            "headers, URL path prefixes, and RFC 8594 Sunset/Deprecation headers"
        ),
        "boundary": "HTTP transport and API gateway middleware",
        "verified_offline": False,
        "reason": (
            "Parent T01 versions_compat.py exposes pure Python functions returning "
            "structured dicts without an HTTP server or socket listener."
        ),
    },
    {
        "id": "multi-hop-chained-version-migration",
        "capability": (
            "Multi-hop chained migrations across multiple major/minor releases "
            "and simultaneous legacy/target field collision resolution"
        ),
        "boundary": "versions_compat.MIGRATIONS single-hop field_map",
        "verified_offline": False,
        "reason": (
            "MIGRATIONS currently declares a single-hop 0.9.0 -> 1.0.0 field_map; "
            "multi-hop migration chains remain outside T01 scope."
        ),
    },
    {
        "id": "required-field-presence-and-type-validation",
        "capability": (
            "Required-field presence checks, scalar type validation, and nested "
            "schema structural validation"
        ),
        "boundary": "versions_compat.validate_payload additive/enum contract rules",
        "verified_offline": False,
        "reason": (
            "validate_payload evaluates additive key detection and enum membership "
            "rather than full JSON Schema required/type constraints."
        ),
    },
    {
        "id": "postgresql-version-registry-and-deprecation-telemetry",
        "capability": (
            "PostgreSQL persisted API version catalog, user_data/catalog separation "
            "enforcement at SQL boundary, and client deprecation audit telemetry"
        ),
        "boundary": "PostgreSQL runtime and observability sinks",
        "verified_offline": False,
        "reason": (
            "Contract verification runs 100% offline in memory against static "
            "contract tables with zero database or network I/O."
        ),
    },
    {
        "id": "nested-uad-e13-versions-compat-path-layout",
        "capability": "Nested tests/contracts/uad/e13/versions/compat/ directory layout",
        "boundary": "Repository pytest layout rule (no __init__.py under tests/contracts/)",
        "verified_offline": False,
        "reason": (
            "Delivered at globally unique tests/contracts/"
            "test_e13_wp17_st02_api_versioning_contract.py with zero __init__.py files."
        ),
    },
)


def _load_versions_compat(
    source: str | None = None,
    name: str = "versions_compat_st02_1032",
) -> Any:
    """Load flat versions_compat.py registering sys.modules before exec_module."""
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), mod.__dict__)
    return mod


vc = _load_versions_compat()
CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_DATA: dict[str, Any] = json.loads(
    PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
)
ST01_CASES_DATA: dict[str, Any] = json.loads(
    ST01_CASES_PATH.read_text(encoding="utf-8")
)
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(
    ST01_CONTROLS_PATH.read_text(encoding="utf-8")
)
ST01_README_TEXT: str = ST01_README_PATH.read_text(encoding="utf-8")

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CASES_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in ST01_CASES
}
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
ST01_CONTROLS_BY_ID: dict[str, dict[str, Any]] = {
    ctrl["control_id"]: ctrl for ctrl in ST01_CONTROLS
}


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every contract check runs 100% offline with zero subprocesses."""
    with (
        unittest.mock.patch.object(
            socket,
            "socket",
            side_effect=AssertionError("offline contract suite: no sockets"),
        ),
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no urlopen"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract suite: no subprocess.run"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract suite: no subprocess.Popen"),
        ),
    ):
        yield


def _payload(name: str) -> dict[str, Any]:
    return copy.deepcopy(ST01_CASES_DATA["payloads"][name])


def _run_st01_case(case: dict[str, Any], module: Any = vc) -> dict[str, Any]:
    op = case["operation"]
    if op == "negotiate":
        return module.negotiate(case["client_version"])
    if op == "validate":
        return module.validate_payload(
            _payload(case["payload"]), case["client_version"]
        )
    if op == "migrate":
        return module.migrate_payload(
            _payload(case["payload"]), case["from_version"]
        )
    if op == "migrate_then_validate":
        migrated = module.migrate_payload(
            _payload(case["payload"]), case["from_version"]
        )
        validated = module.validate_payload(
            copy.deepcopy(migrated["payload"]), migrated["migrated_to"]
        )
        return {"migrate": migrated, "validate": validated}
    raise AssertionError(f"Unsupported ST01 case operation: {op!r}")


def _run_st01_control(ctrl: dict[str, Any], module: Any = vc) -> dict[str, Any]:
    kind = ctrl["kind"]
    if kind == "negotiate_refusal":
        return module.negotiate(ctrl["client_version"])
    if kind == "validate_refusal":
        return module.validate_payload(
            copy.deepcopy(ctrl["payload"]), ctrl["client_version"]
        )
    if kind == "migrate_refusal":
        return module.migrate_payload(
            copy.deepcopy(ctrl["payload"]), ctrl["from_version"]
        )
    raise AssertionError(f"Unsupported ST01 control kind: {kind!r}")


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP17-T01-ST02."""
    return {
        "work_item": "UAD-E13-WP17-T01-ST02",
        "issue": 1032,
        "parent_issue": 976,
        "sibling_fixture_issue": 1031,
        "contract": "uad.e13.versions.compat",
        "contract_version": vc.CONTRACT_VERSION,
        "latest_version": vc.LATEST_VERSION,
        "known_versions": sorted(vc.CONTRACT_VERSIONS),
        "sunset_versions": sorted(vc.SUNSET_VERSIONS),
        "invariant": INVARIANT_STATEMENT,
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_t01_cases": len(PARENT_FIXTURE_DATA["cases"]),
            "st01_payloads": len(ST01_CASES_DATA["payloads"]),
            "st01_case_categories": sorted({case["category"] for case in ST01_CASES}),
            "st01_control_categories": sorted(
                {ctrl["category"] for ctrl in ST01_CONTROLS}
            ),
        },
        "offline_only": True,
        "synthetic_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Artifact layout, contract doc alignment, & stdlib/I/O-free purity ---


def test_contract_doc_layout_and_three_collections_alignment() -> None:
    for path in (
        COMPAT_DIR,
        MODULE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TESTS_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TESTS_PATH,
    ):
        assert path.exists(), f"Missing required artifact: {path}"

    # Flat module and test layout constraints: zero __init__.py files.
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()
    assert not (COMPAT_DIR / "__init__.py").exists()

    for expected_doc_token in (
        "UAD-E13-WP17-T01",
        "1.0.0",
        "services/api/versions/compat/",
        "negotiate(client_version)",
        "validate_payload(payload, client_version)",
        "migrate_payload(payload, from_version)",
        "ignored_additive_fields",
        "unknown_enum",
        "unknown_version",
        "0.9.0",
        "device_name",
        "sys.modules[spec.name] = module",
    ):
        assert expected_doc_token in CONTRACT_DOC, expected_doc_token

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC

    for fn_name in (
        "test_fixture_metadata_matches_contract",
        "test_each_case",
        "test_negotiate_known_contract",
        "test_unknown_negotiation_fails_clearly",
        "test_breaking_version_has_explicit_migration",
        "test_enum_extension_is_incompatible_for_prior_client",
        "test_migrate_sunset_payload",
    ):
        assert f"def {fn_name}" in PARENT_TESTS_SRC

    for fixture_file in (
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        PARENT_FIXTURE_PATH,
    ):
        raw = fixture_file.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), f"{fixture_file.name}: matched {rx.pattern}"


def test_versions_compat_module_is_stdlib_only_and_io_free() -> None:
    forbidden_modules = {
        "socket",
        "urllib",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "sqlite3",
        "subprocess",
        "os",
        "pathlib",
    }
    allowed_roots = set(sys.stdlib_module_names)
    forbidden_calls = {"open", "urlopen", "create_connection", "system", "popen", "run"}

    tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=MODULE_PATH.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                assert top in allowed_roots, f"Non-stdlib import: {alias.name}"
                assert alias.name not in forbidden_modules and top not in forbidden_modules, (
                    f"Forbidden import: {alias.name}"
                )
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".")[0]
            assert top in allowed_roots, f"Non-stdlib import from: {node.module}"
            assert node.module not in forbidden_modules and top not in forbidden_modules, (
                f"Forbidden import from: {node.module}"
            )
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in forbidden_calls, f"Forbidden call: {node.func.id}"
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in forbidden_calls, (
                    f"Forbidden method call: .{node.func.attr}"
                )


# --- 2. Sibling ST01 & Parent T01 fixture verification ---------------------


def test_st01_and_parent_fixtures_are_synthetic_and_aligned() -> None:
    discovered = sorted(ST01_FIXTURE_DIR.glob("*.json"))
    assert discovered == sorted([ST01_CASES_PATH, ST01_CONTROLS_PATH])

    for doc in (ST01_CASES_DATA, ST01_CONTROLS_DATA):
        assert doc["issue"] == 1031
        assert doc["work_item"] == "UAD-E13-WP17-T01-ST01"
        assert doc["parent_work_item"] == "UAD-E13-WP17-T01"
        assert doc["contract"] == "uad.e13.versions.compat"
        assert doc["contract_version"] == vc.CONTRACT_VERSION
        assert doc["synthetic"] is True
        assert doc["synthetic_only"] is True
        assert doc["contains_real_pii_or_serials"] is False
        assert "synthetic" in doc["description"].lower()

    spec = ST01_CASES_DATA["contract_spec"]
    assert spec["contract_version"] == vc.CONTRACT_VERSION
    assert spec["latest_version"] == vc.LATEST_VERSION
    assert spec["known_versions"] == sorted(vc.CONTRACT_VERSIONS)
    assert spec["sunset_versions"] == sorted(vc.SUNSET_VERSIONS)
    assert spec["migrations"] == vc.MIGRATIONS
    assert set(spec["versions"]) == set(vc.CONTRACT_VERSIONS)
    for version, rules in spec["versions"].items():
        actual = vc.CONTRACT_VERSIONS[version]
        assert sorted(actual["fields"]) == rules["fields"]
        assert {
            enum_name: sorted(values)
            for enum_name, values in actual["enums"].items()
        } == rules["enums"]

    assert len(ST01_CASES_BY_ID) == len(ST01_CASES)
    assert len(ST01_CONTROLS_BY_ID) == len(ST01_CONTROLS)
    assert all(case.get("synthetic") is True for case in ST01_CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in ST01_CONTROLS)

    expected_case_categories = {
        "negotiation",
        "golden_prior_payload",
        "golden_current_payload",
        "enum_extension",
        "sunset_migration",
    }
    expected_control_categories = {
        "unknown_negotiation",
        "enum_extension",
        "payload_validation",
        "sunset_migration",
    }
    assert expected_case_categories <= {case["category"] for case in ST01_CASES}
    assert expected_control_categories <= {ctrl["category"] for ctrl in ST01_CONTROLS}
    for token in (
        *expected_case_categories,
        *expected_control_categories,
        "module_mutation",
        "UAD-E13-WP17-T01-ST01",
    ):
        assert token in ST01_README_TEXT, token

    assert PARENT_FIXTURE_DATA["contract_version"] == vc.CONTRACT_VERSION


@pytest.mark.parametrize(
    "case", ST01_CASES, ids=[case["case_id"] for case in ST01_CASES]
)
def test_st01_positive_cases_against_parent_module(case: dict[str, Any]) -> None:
    result = _run_st01_case(case)
    assert result == case["expected"], case["case_id"]


@pytest.mark.parametrize(
    "ctrl", ST01_CONTROLS, ids=[ctrl["control_id"] for ctrl in ST01_CONTROLS]
)
def test_st01_negative_controls_against_parent_module(ctrl: dict[str, Any]) -> None:
    kind = ctrl["kind"]
    cid = ctrl["control_id"]
    if kind in ("negotiate_refusal", "validate_refusal", "migrate_refusal"):
        assert _run_st01_control(ctrl) == ctrl["expected"], cid
    elif kind == "module_mutation":
        source = MODULE_PATH.read_text(encoding="utf-8")
        old_snippet = ctrl["old_snippet"]
        new_snippet = ctrl["new_snippet"]
        assert source.count(old_snippet) == 1, cid
        mutant = _load_versions_compat(
            source.replace(old_snippet, new_snippet),
            name=f"versions_compat_st02_mutant_{cid.lower().replace('-', '_')}",
        )
        if "target_case" in ctrl:
            target = ST01_CASES_BY_ID[ctrl["target_case"]]
            assert _run_st01_case(target, module=mutant) != target["expected"], cid
        else:
            target = ST01_CONTROLS_BY_ID[ctrl["target_control"]]
            assert _run_st01_control(target, module=mutant) != target["expected"], cid
    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DATA["cases"],
    ids=[case["case_id"] for case in PARENT_FIXTURE_DATA["cases"]],
)
def test_parent_t01_fixture_cases_also_pass(case: dict[str, Any]) -> None:
    op = case["operation"]
    if op == "negotiate":
        result = vc.negotiate(case["client_version"])
    elif op == "validate":
        result = vc.validate_payload(
            copy.deepcopy(PARENT_FIXTURE_DATA[case["payload"]]), case["client_version"]
        )
    elif op == "migrate":
        result = vc.migrate_payload(
            copy.deepcopy(PARENT_FIXTURE_DATA[case["payload"]]), case["from_version"]
        )
    else:
        raise AssertionError(f"Unsupported parent operation: {op!r}")

    for key, value in case["expected"].items():
        assert result[key] == value, f"{case['case_id']}:{key}"


# --- 3. Package-specific invariant verification -----------------------------


def test_invariant_known_client_negotiation_and_additive_compatibility() -> None:
    assert vc.LATEST_VERSION in vc.CONTRACT_VERSIONS
    for version in sorted(vc.CONTRACT_VERSIONS):
        assert vc.negotiate(version) == {
            "status": "ok",
            "negotiated_version": version,
        }

    # Golden 1.0.0 payload remains valid on both 1.0.0 and 1.1.0.
    prior_payload = _payload("golden_prior_active")
    assert vc.validate_payload(prior_payload, "1.0.0") == {
        "status": "ok",
        "ignored_additive_fields": ["status"],
    }
    assert vc.validate_payload(prior_payload, "1.1.0") == {
        "status": "ok",
        "ignored_additive_fields": ["status"],
    }

    # Additive fields (including preserved source provenance / unverified notes)
    # are accepted on 1.1.0 and deterministically reported on 1.0.0 without loss.
    synthetic_additive = {
        "device_id": "synthetic-device-inv-001",
        "device_name": "synthetic-node-inv-01",
        "device_label": "synthetic-rack-a",
        "source_lineage": {"collector": "synthetic-passive-probe"},
        "unverified_cpu_stepping": "synthetic-unknown",
        "status": "active",
    }
    snapshot = copy.deepcopy(synthetic_additive)
    res_current = vc.validate_payload(synthetic_additive, "1.1.0")
    assert res_current == {
        "status": "ok",
        "ignored_additive_fields": [
            "source_lineage",
            "status",
            "unverified_cpu_stepping",
        ],
    }
    res_prior = vc.validate_payload(synthetic_additive, "1.0.0")
    assert res_prior == {
        "status": "ok",
        "ignored_additive_fields": [
            "device_label",
            "source_lineage",
            "status",
            "unverified_cpu_stepping",
        ],
    }
    assert synthetic_additive == snapshot


def test_invariant_breaking_version_explicit_migration_and_error_behavior() -> None:
    # Contract tables must keep active and sunset versions disjoint and complete.
    assert set(vc.CONTRACT_VERSIONS).isdisjoint(vc.SUNSET_VERSIONS)
    assert set(vc.MIGRATIONS) == set(vc.SUNSET_VERSIONS)
    for sunset_version, migration in vc.MIGRATIONS.items():
        assert migration["to"] in vc.CONTRACT_VERSIONS
        negotiated = vc.negotiate(sunset_version)
        assert negotiated == {
            "status": "sunset",
            "negotiated_version": None,
            "migration": {
                "from": sunset_version,
                "to": migration["to"],
                "field_map": dict(migration["field_map"]),
            },
        }

        # Direct validation against a sunset version fails explicitly without guessing.
        assert vc.validate_payload(_payload("golden_sunset_0_9_0"), sunset_version) == {
            "status": "incompatible",
            "reason": "unknown_version",
        }

    # Applying the declared 0.9.0 migration preserves extra/lineage fields and
    # produces a payload valid on both 1.0.0 and 1.1.0.
    legacy_payload = {
        "device_id": "synthetic-device-inv-002",
        "name": "synthetic-legacy-inv-02",
        "status": "stale",
        "source_record_id": "synthetic-src-rec-002",
    }
    legacy_snapshot = copy.deepcopy(legacy_payload)
    migrated = vc.migrate_payload(legacy_payload, "0.9.0")
    assert legacy_payload == legacy_snapshot
    assert migrated == {
        "status": "ok",
        "migrated_to": "1.0.0",
        "payload": {
            "device_id": "synthetic-device-inv-002",
            "device_name": "synthetic-legacy-inv-02",
            "status": "stale",
            "source_record_id": "synthetic-src-rec-002",
        },
    }
    assert vc.validate_payload(migrated["payload"], migrated["migrated_to"]) == {
        "status": "ok",
        "ignored_additive_fields": ["source_record_id", "status"],
    }
    assert vc.validate_payload(migrated["payload"], vc.LATEST_VERSION) == {
        "status": "ok",
        "ignored_additive_fields": ["source_record_id", "status"],
    }

    # Non-sunset and unknown versions get explicit no_migration_defined refusal.
    for non_sunset in (*sorted(vc.CONTRACT_VERSIONS), "0.8.0", "1.2.0", "9.9.9", ""):
        assert vc.migrate_payload(legacy_payload, non_sunset) == {
            "status": "incompatible",
            "reason": "no_migration_defined",
        }


def test_invariant_enum_extension_fails_closed_for_prior_clients() -> None:
    prior_enums = vc.CONTRACT_VERSIONS["1.0.0"]["enums"]["status"]
    current_enums = vc.CONTRACT_VERSIONS["1.1.0"]["enums"]["status"]
    assert prior_enums < current_enums
    extended_values = sorted(current_enums - prior_enums)
    assert extended_values == ["deleted"]

    for ext_val in extended_values:
        payload = {
            "device_id": "synthetic-device-inv-003",
            "device_name": "synthetic-node-inv-03",
            "device_label": "synthetic-decommissioned",
            "status": ext_val,
        }
        assert vc.validate_payload(payload, "1.1.0") == {
            "status": "ok",
            "ignored_additive_fields": ["status"],
        }
        assert vc.validate_payload(payload, "1.0.0") == {
            "status": "incompatible",
            "reason": "unknown_enum",
            "field": "status",
            "value": ext_val,
        }

    for invalid_enum in ("", None, "ACTIVE", "archived_synthetic", 123):
        for version in sorted(vc.CONTRACT_VERSIONS):
            assert vc.validate_payload(
                {
                    "device_id": "synthetic-device-inv-004",
                    "device_name": "synthetic-node-inv-04",
                    "status": invalid_enum,
                },
                version,
            ) == {
                "status": "incompatible",
                "reason": "unknown_enum",
                "field": "status",
                "value": invalid_enum,
            }


def test_invariant_unknown_version_fail_closed_and_table_immutability() -> None:
    unknown_versions = (
        "",
        " ",
        "0.0.0",
        "0.8.0",
        "1.0",
        "1.0.0-alpha",
        "1.0.0+synthetic",
        "1.2.0",
        "2.0.0",
        "9.9.9",
        "v1.0.0",
        "v1.1.0",
        " 1.0.0",
        "1.0.0 ",
    )
    sample = _payload("golden_prior_minimal")
    for version in unknown_versions:
        assert vc.negotiate(version) == {
            "status": "unknown",
            "negotiated_version": None,
            "error": "unknown_version",
        }
        assert vc.validate_payload(sample, version) == {
            "status": "incompatible",
            "reason": "unknown_version",
        }

    # Returned migration dicts are defensive copies; mutating them never leaks.
    negotiated = vc.negotiate("0.9.0")
    negotiated["migration"]["to"] = "9.9.9"
    negotiated["migration"]["field_map"]["injected"] = "should_not_persist"
    assert vc.MIGRATIONS["0.9.0"] == {"to": "1.0.0", "field_map": {"name": "device_name"}}

    migrated = vc.migrate_payload(_payload("golden_sunset_0_9_0"), "0.9.0")
    migrated["payload"]["mutated"] = "should_not_persist"
    assert "mutated" not in _payload("golden_sunset_0_9_0")


# --- 4. Scoped verification report & unexercised capabilities ---------------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E13-WP17-T01-ST02"
    assert report["issue"] == 1032
    assert report["parent_issue"] == 976
    assert report["sibling_fixture_issue"] == 1031
    assert report["contract"] == "uad.e13.versions.compat"
    assert report["contract_version"] == vc.CONTRACT_VERSION
    assert report["latest_version"] == vc.LATEST_VERSION
    assert report["known_versions"] == ["1.0.0", "1.1.0"]
    assert report["sunset_versions"] == ["0.9.0"]
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "st01_cases": 15,
        "st01_negative_controls": 19,
        "parent_t01_cases": 7,
        "st01_payloads": 10,
        "st01_case_categories": [
            "enum_extension",
            "golden_current_payload",
            "golden_prior_payload",
            "negotiation",
            "sunset_migration",
        ],
        "st01_control_categories": [
            "enum_extension",
            "payload_validation",
            "sunset_migration",
            "unknown_negotiation",
        ],
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == 5
    assert len({item["id"] for item in unexercised}) == len(unexercised)
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["boundary"]
        assert item["verified_offline"] is False
        assert item["reason"]

    # Report is strictly JSON-serializable for CI evidence attachment.
    encoded = json.dumps(report, sort_keys=True)
    assert json.loads(encoded) == report
