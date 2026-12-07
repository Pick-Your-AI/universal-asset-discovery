"""Offline contract verification suite for UAD-E13-WP08-T01-ST02 (#988).

Verifies the E13-08 observation and receipt read resources contract
(``docs/architecture/contracts/e13-08-observations-resources.md``) and parent
T01 implementation (``services/api/observations/resources/``, #967) against the
sibling ST01 synthetic fixtures (``tests/fixtures/uad/e13/observations/resources/``,
#987) and parent T01 fixture (``services/api/observations/resources/fixtures.json``).

Package-specific invariant:
    Read scopes distinguish projected facts and redacted raw evidence; no
    synchronous collector execution.

Offline, Python 3.12+ standard library only (plus pytest). Synthetic data only.
"""

from __future__ import annotations

import ast
import copy
from dataclasses import FrozenInstanceError
from datetime import datetime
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
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
OBS_PKG_DIR = ROOT / "services" / "api" / "observations" / "resources"
MODELS_PATH = OBS_PKG_DIR / "observation_read_models.py"
SERVICE_PATH = OBS_PKG_DIR / "observation_read_service.py"
PARENT_FIXTURE_PATH = OBS_PKG_DIR / "fixtures.json"
PARENT_TESTS_PATH = OBS_PKG_DIR / "test_api_observations_resources.py"

CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e13-08-observations-resources.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "observations" / "resources"
ST01_CASES_PATH = FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = FIXTURE_DIR / "README.md"

INVARIANT_STATEMENT = (
    "Read scopes distinguish projected facts and redacted raw evidence; "
    "no synchronous collector execution."
)

SYNTHETIC_SECRET = b"synthetic-e13-wp08-st02-cursor-secret-32"

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "id": "postgresql-persistence-and-live-http-server",
        "capability": "PostgreSQL user_data persistence and live HTTP ASGI/WSGI transport",
        "reason": "Contract suite is offline and stdlib-only against the in-memory ObservationReadStore.",
        "contract_deferred_keyword": "no postgresql or live http server",
    },
    {
        "id": "async-raw-evidence-export-surface",
        "capability": "Asynchronous authorized raw evidence export pipeline and retention retrieval",
        "reason": "E13-08 synchronous reads intentionally redact raw payloads; raw export is a separate E14 surface.",
        "contract_deferred_keyword": "raw evidence export",
    },
    {
        "id": "rate-limiting-audit-events-and-retention",
        "capability": "Per-principal rate limiting, audit event emission, and retention lifecycle enforcement",
        "reason": "Deferred in E13-08 Section 11 to dedicated E13/E14 infrastructure concerns.",
        "contract_deferred_keyword": "rate limiting, audit events and retention",
    },
    {
        "id": "nested-uad-e13-observations-path-layout",
        "capability": "Nested tests/contracts/uad/e13/observations/... path placement",
        "reason": "Contract verification is delivered at the globally unique tests/contracts/ basename without adding __init__.py files.",
        "contract_deferred_keyword": "tests/contracts/uad/e13/observations/",
    },
    {
        "id": "platform-matrix-verification-status",
        "capability": "Runtime platform-matrix.yaml promotion to verified",
        "reason": "Deferred in E13-08 Section 11; project/platform-matrix.yaml remains unverified and out of scope.",
        "contract_deferred_keyword": "platform-matrix.yaml",
    },
)


def _load_package_and_module(module_name: str, file_path: Path) -> Any:
    """Load module via spec_from_file_location, registering sys.modules first."""
    if module_name in sys.modules:
        return sys.modules[module_name]
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module spec from {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_observations_resources_package() -> Any:
    pkg_name = "services.api.observations.resources"
    if pkg_name in sys.modules:
        return sys.modules[pkg_name]
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        OBS_PKG_DIR / "__init__.py",
        submodule_search_locations=[str(OBS_PKG_DIR)],
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load package spec from {OBS_PKG_DIR}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_load_observations_resources_package()
models = _load_package_and_module(
    "services.api.observations.resources.observation_read_models", MODELS_PATH
)
service = _load_package_and_module(
    "services.api.observations.resources.observation_read_service", SERVICE_PATH
)

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    pagination,
    request_context,
)
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
ST01_CASES_DATA: dict[str, Any] = service.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(
    ST01_CONTROLS_PATH.read_text(encoding="utf-8")
)
PARENT_FIXTURE_DATA: dict[str, Any] = service.load_fixture(PARENT_FIXTURE_PATH)

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CONTROLS: dict[str, dict[str, Any]] = {
    ctrl["control_id"]: ctrl for ctrl in ST01_CONTROLS_DATA["controls"]
}


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Prove every contract check is 100% offline with zero collector execution."""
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
            side_effect=AssertionError("contract invariant: no synchronous collector execution"),
        ),
        unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("contract invariant: no synchronous collector execution"),
        ),
    ):
        yield


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _extract_doc_block(text: str, name: str) -> str:
    begin = f"<!-- BEGIN {name} -->"
    end = f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_section(doc: str, heading: str) -> str:
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, doc, re.M | re.S)
    assert match is not None, f"Missing section '## {heading}' in contract document"
    return match.group(1)


def _principal_from_fixture(
    fixture: dict[str, Any], name: str | None
) -> InteractiveUserPrincipal | CollectorServicePrincipal | None:
    if name is None:
        return None
    raw = fixture["principals"][name]
    tenant_id = fixture["tenants"][raw["tenant_id"]]
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            principal_id=raw["principal_id"],
            collector_id=raw["collector_id"],
            device_id=fixture["devices"][raw["device_id"]],
            tenant_id=tenant_id,
            credential_id=raw["credential_id"],
            collector_type=raw["collector_type"],
            scopes=frozenset(raw["scopes"]),
            issuer=raw["issuer"],
            audience=raw["audience"],
            issued_at=_dt(raw["issued_at"]),
            expires_at=_dt(raw["expires_at"]),
        )
    return InteractiveUserPrincipal(
        principal_id=raw["principal_id"],
        subject_id=raw["subject_id"],
        tenant_id=tenant_id,
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        scopes=frozenset(raw["scopes"]),
        issuer=raw["issuer"],
        audience=raw["audience"],
        issued_at=_dt(raw["issued_at"]),
        expires_at=_dt(raw["expires_at"]),
    )


def _case_path(fixture: dict[str, Any], case: dict[str, Any]) -> str:
    tenant = fixture["tenants"][case["path_tenant"]]
    op = case["op"]
    if op == "unknown":
        return case["path"].format(tenant_id=tenant)
    base = f"/api/v1/tenants/{tenant}/observations"
    if op == "get_observation":
        subject_id = fixture["subjects"].get(case["subject"], case["subject"])
        return f"{base}/{subject_id}"
    if op == "list_receipts":
        return f"{base}/receipts"
    if op == "get_receipt":
        subject_id = fixture["subjects"].get(case["subject"], case["subject"])
        return f"{base}/receipts/{subject_id}"
    return base


def _context(
    fixture: dict[str, Any],
    tenant_name: str | None,
    *,
    plane: request_context.Plane = request_context.Plane.PRIVATE_USER_DEVICE,
) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=fixture["request_id"],
        plane=plane,
        tenant_id=fixture["tenants"][tenant_name] if tenant_name is not None else None,
    )


def _store(fixture: dict[str, Any] = ST01_CASES_DATA) -> Any:
    return service.ObservationReadStore(fixture["observations"], fixture["receipts"])


def _assert_no_tenant_or_raw_leak(
    response: Any,
    fixture: dict[str, Any],
    label: str,
) -> None:
    serialized = json.dumps(response.document, sort_keys=True)
    for tenant_uuid in fixture["tenants"].values():
        assert tenant_uuid not in serialized, f"{label}: leaked tenant_id {tenant_uuid}"
    raw_ctrl = ST01_CONTROLS["NC-OBS-004-RAW-EVIDENCE-AND-EXECUTION-FORBIDDEN"]
    for token in raw_ctrl["forbidden_plaintext_tokens"]:
        assert token not in serialized, f"{label}: leaked raw token {token}"
    for legacy_private in ("EXAMPLE-HOST", "EXAMPLE-NOT-A-SERIAL"):
        assert legacy_private not in serialized, f"{label}: leaked private token {legacy_private}"


def _serve(
    store: Any,
    *,
    fixture: dict[str, Any] = ST01_CASES_DATA,
    method: str = "GET",
    path: str,
    context: request_context.RequestContext,
    principal: Any,
    scopes: frozenset[str] | set[str] | None = None,
    query: Any = None,
    now: int | None = None,
) -> Any:
    if scopes is None:
        scopes = principal.scopes if principal is not None else frozenset()
    response = service.serve(
        store,
        method=method,
        path=path,
        context=context,
        principal=principal,
        scopes=scopes,
        secret=SYNTHETIC_SECRET,
        query=query,
        now=fixture["now"] if now is None else now,
    )
    _assert_no_tenant_or_raw_leak(response, fixture, f"{method} {path}")
    return response


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP08-T01-ST02."""
    return {
        "work_item": "UAD-E13-WP08-T01-ST02",
        "issue": 988,
        "parent_issue": 967,
        "sibling_fixture_issue": 987,
        "contract": "uad.e13.observations.resources",
        "contract_version": service.API_VERSION,
        "schema_version": models.OBSERVATION_SCHEMA_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "capabilities": dict(service.CAPABILITIES),
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_t01_cases": len(PARENT_FIXTURE_DATA["cases"]),
            "st01_observations": len(ST01_CASES_DATA["observations"]),
            "st01_receipts": len(ST01_CASES_DATA["receipts"]),
            "parent_observations": len(PARENT_FIXTURE_DATA["observations"]),
            "parent_receipts": len(PARENT_FIXTURE_DATA["receipts"]),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "synchronous_collector_execution": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract documentation, layout & stdlib / no-collector purity -------


def test_contract_doc_sync_layout_and_three_collections_alignment() -> None:
    assert CONTRACT_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert FIXTURE_DIR.is_dir()
    assert ST01_CASES_PATH.is_file()
    assert ST01_CONTROLS_PATH.is_file()
    assert ST01_README_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert "#967" in CONTRACT_DOC
    assert "#987" in CONTRACT_DOC and "#988" in CONTRACT_DOC
    assert _extract_doc_block(CONTRACT_DOC, "RESOURCE TABLE") == service.render_resource_table()
    assert _extract_doc_block(CONTRACT_DOC, "CASE TABLE") == service.render_case_table(
        PARENT_FIXTURE_DATA
    )

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in THREE_COLLECTIONS_DOC
    assert "Raw evidence separation" in CONTRACT_DOC
    assert "No collector, MDM query or device command is executed synchronously" in CONTRACT_DOC
    assert "asynchronous authorized export surface" in CONTRACT_DOC

    assert "def test_fixture_cases" in PARENT_TESTS_SRC
    assert "def test_raw_evidence_is_redacted" in PARENT_TESTS_SRC
    assert "def test_receipt_reads_are_metadata_only" in PARENT_TESTS_SRC


def test_observation_package_is_stdlib_only_io_free_and_collector_free() -> None:
    forbidden_modules = {
        "socket",
        "urllib.request",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "psycopg",
        "psycopg2",
        "asyncpg",
        "sqlite3",
        "subprocess",
        "collectors",
        "os",
    }
    forbidden_calls = {"open", "urlopen", "create_connection", "system", "popen", "run"}
    for path in (MODELS_PATH, SERVICE_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert alias.name not in forbidden_modules and top not in forbidden_modules, (
                        f"{path.name} imports {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                assert node.module not in forbidden_modules and top not in forbidden_modules, (
                    f"{path.name} imports from {node.module}"
                )
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls, f"{path.name} calls {node.func.id}"
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls, (
                        f"{path.name} calls .{node.func.attr}"
                    )


# --- 2. Sibling ST01 & Parent T01 fixture execution -------------------------


def test_st01_and_parent_fixtures_are_synthetic_and_complete() -> None:
    assert ST01_CASES_DATA["synthetic"] is True
    assert "synthetic" in ST01_CASES_DATA["description"].lower()
    assert ST01_CONTROLS_DATA["issue"] == 987
    assert ST01_CONTROLS_DATA["work_item"] == "UAD-E13-WP08-T01-ST01"
    assert ST01_CONTROLS_DATA["parent_work_item"] == "UAD-E13-WP08-T01"
    assert ST01_CONTROLS_DATA["synthetic"] is True
    assert ST01_CONTROLS_DATA["synthetic_only"] is True
    assert ST01_CONTROLS_DATA["contains_real_pii_or_serials"] is False
    assert PARENT_FIXTURE_DATA["synthetic"] is True

    assert all(case.get("synthetic") is True for case in ST01_CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in ST01_CONTROLS_DATA["controls"])

    required_categories = {
        "redacted_observation",
        "mixed_success_receipt",
        "missing_resource",
        "unauthorized_access",
        "pagination_and_validation",
    }
    assert required_categories <= {case["category"] for case in ST01_CASES}
    assert required_categories <= {ctrl["category"] for ctrl in ST01_CONTROLS.values()}


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["id"] for c in ST01_CASES])
def test_st01_fixture_cases_against_parent_service(case: dict[str, Any]) -> None:
    store = _store(ST01_CASES_DATA)
    principal = _principal_from_fixture(ST01_CASES_DATA, case.get("principal"))
    scopes = (
        set(case["scopes"])
        if "scopes" in case
        else (set(principal.scopes) if principal is not None else set())
    )
    response = _serve(
        store,
        fixture=ST01_CASES_DATA,
        method=case.get("method", "GET"),
        path=_case_path(ST01_CASES_DATA, case),
        context=_context(ST01_CASES_DATA, case["context_tenant"]),
        principal=principal,
        scopes=scopes,
        query=case.get("query"),
    )
    expected = case["expected"]
    doc = response.document

    assert response.http_status == expected["http_status"], case["id"]
    assert response.headers["X-Request-Id"] == ST01_CASES_DATA["request_id"]
    if expected["http_status"] >= 400:
        assert response.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
        assert doc.get("code") == expected["code"], case["id"]
    else:
        assert response.headers["Content-Type"] == "application/json"

    if "items" in expected:
        assert len(doc["items"]) == expected["items"], case["id"]
    if "ordered_ids" in expected:
        assert [item["observation_id"] for item in doc["items"]] == expected["ordered_ids"]
    if "next_cursor" in expected:
        assert bool(doc["next_cursor"]) is expected["next_cursor"], case["id"]
    if "observed_at" in expected:
        assert doc["timestamps"]["observed_at"] == expected["observed_at"]
    if "observed_at_status" in expected:
        assert doc["timestamps"]["observed_at_status"] == expected["observed_at_status"]
    if "quality_state" in expected:
        assert doc["quality"]["state"] == expected["quality_state"]
    if "value_display" in expected:
        assert doc["value_display"] == expected["value_display"]
    if "raw_disposition" in expected:
        assert doc["raw_evidence"]["disposition"] == expected["raw_disposition"]
    if "raw_present" in expected:
        assert doc["raw_evidence"]["raw_present"] is expected["raw_present"]
    if "redacted_field_count" in expected:
        assert doc["raw_evidence"]["redacted_field_count"] == expected["redacted_field_count"]
    if "catalog_resolved" in expected:
        assert doc["catalog_match"]["resolved"] is expected["catalog_resolved"]
    if "mixed_success" in expected:
        assert doc["mixed_success"] is expected["mixed_success"]


@pytest.mark.parametrize(
    "case",
    PARENT_FIXTURE_DATA["cases"],
    ids=[c["id"] for c in PARENT_FIXTURE_DATA["cases"]],
)
def test_parent_t01_fixture_cases_also_pass(case: dict[str, Any]) -> None:
    store = _store(PARENT_FIXTURE_DATA)
    principal = _principal_from_fixture(PARENT_FIXTURE_DATA, case.get("principal"))
    scopes = set(case.get("scopes", ["tenant:read"]))
    response = _serve(
        store,
        fixture=PARENT_FIXTURE_DATA,
        method=case.get("method", "GET"),
        path=_case_path(PARENT_FIXTURE_DATA, case),
        context=_context(PARENT_FIXTURE_DATA, case["context_tenant"]),
        principal=principal,
        scopes=scopes,
        query=case.get("query"),
    )
    expected = case["expected"]
    doc = response.document
    assert response.http_status == expected["http_status"], case["id"]
    if expected.get("code"):
        assert doc.get("code") == expected["code"]
    if "items" in expected:
        assert len(doc["items"]) == expected["items"]
    if "next_cursor" in expected:
        assert bool(doc["next_cursor"]) is expected["next_cursor"]
    if "observed_at" in expected:
        assert doc["timestamps"]["observed_at"] == expected["observed_at"]
    if "observed_at_status" in expected:
        assert doc["timestamps"]["observed_at_status"] == expected["observed_at_status"]
    if "quality_state" in expected:
        assert doc["quality"]["state"] == expected["quality_state"]
    if "value_display" in expected:
        assert doc["value_display"] == expected["value_display"]
    if "raw_disposition" in expected:
        assert doc["raw_evidence"]["disposition"] == expected["raw_disposition"]
    if "mixed_success" in expected:
        assert doc["mixed_success"] is expected["mixed_success"]
    if "catalog_resolved" in expected:
        assert doc["catalog_match"]["resolved"] is expected["catalog_resolved"]


# --- 3. Package-specific invariant: Projected facts vs redacted raw & no exec


def test_invariant_projected_facts_vs_redacted_raw_and_provenance() -> None:
    store = _store(ST01_CASES_DATA)
    principal = _principal_from_fixture(ST01_CASES_DATA, "user_alpha")
    ctx = _context(ST01_CASES_DATA, "tenant_alpha")
    tenant_alpha = ST01_CASES_DATA["tenants"]["tenant_alpha"]
    base = f"/api/v1/tenants/{tenant_alpha}/observations"

    before_obs = list(store.observations())
    before_rec = list(store.receipts())

    list_resp = _serve(store, path=base, context=ctx, principal=principal)
    assert list_resp.http_status == 200
    items = list_resp.document["items"]
    assert len(items) == 5

    # Every observation separates projected facts from redacted raw evidence.
    for item in items:
        stored = store.observation(item["observation_id"])
        assert stored is not None
        assert item["record_kind"] == "normalized_observation"
        assert "tenant_id" not in item
        assert "raw_value" not in item
        assert item["source"] == {
            "source_id": stored.source_id,
            "source_record_id": stored.source_record_id,
            "source_namespace": stored.source_namespace,
            "collector_version": stored.collector_version,
            "schema_version": stored.schema_version,
        }
        assert item["timestamps"]["observed_at"] == stored.observed_at
        assert item["timestamps"]["observed_at_status"] == (
            "known" if stored.observed_at is not None else "unknown"
        )
        assert item["timestamps"]["ingested_at"] == stored.ingested_at
        assert item["timestamps"]["ordering"] == "ingested_at"
        if stored.observed_at is None:
            assert item["timestamps"]["observed_at"] is None
            assert item["timestamps"]["observed_at"] != item["timestamps"]["ingested_at"]

        assert item["normalized_facts"] == stored.normalized_value
        if stored.quality_state == "conflicting":
            assert item["value_display"] is None
            assert item["quality"]["conflicting"] is True
        else:
            assert item["value_display"] == stored.normalized_value
            assert item["quality"]["conflicting"] is False
        assert item["quality"]["coerced"] is False
        assert item["quality"]["verified"] is (stored.quality_state == "observed")
        assert item["quality"]["unverified"] is (stored.quality_state != "observed")

        expected_redacted_count = len(stored.raw_value or {})
        assert item["raw_evidence"] == {
            "disposition": "redacted",
            "raw_present": stored.raw_value is not None,
            "redacted_field_count": expected_redacted_count,
            "reason": (
                "raw payloads are served only through the asynchronous authorized "
                "export surface"
            ),
        }
        if stored.catalog_id is None:
            assert item["catalog_match"] == {
                "catalog_id": None,
                "match_confidence": None,
                "resolved": False,
            }
        else:
            assert item["catalog_match"] == {
                "catalog_id": stored.catalog_id,
                "match_confidence": stored.match_confidence,
                "resolved": True,
            }

    # Receipts expose metadata and explicit capabilities without raw payloads.
    rec_list = _serve(store, path=f"{base}/receipts", context=ctx, principal=principal)
    assert rec_list.http_status == 200
    assert len(rec_list.document["items"]) == 2
    for rec in rec_list.document["items"]:
        assert rec["record_kind"] == "ingest_receipt"
        assert "tenant_id" not in rec
        assert "raw_value" not in rec
        assert rec["raw_evidence"]["disposition"] == "redacted"
        assert rec["raw_evidence"]["raw_present"] is True
        assert rec["capabilities"] == {
            "read_only": True,
            "synchronous_collector_execution": False,
            "raw_evidence": "asynchronous_export_only",
            "actions": [],
        }
        nonzero = sum(1 for v in rec["counts"].values() if v > 0)
        assert rec["mixed_success"] is (nonzero > 1)
        assert sum(rec["counts"].values()) == len(rec["records"])

    # Store remains unmodified (strictly read-only).
    assert store.observations() == before_obs
    assert store.receipts() == before_rec


def test_invariant_read_scope_boundaries_and_no_collector_execution() -> None:
    store = _store(ST01_CASES_DATA)
    user_alpha = _principal_from_fixture(ST01_CASES_DATA, "user_alpha")
    user_no_scope = _principal_from_fixture(ST01_CASES_DATA, "user_alpha_no_scope")
    collector = _principal_from_fixture(ST01_CASES_DATA, "collector_alpha")
    ctx_alpha = _context(ST01_CASES_DATA, "tenant_alpha")
    tenant_alpha = ST01_CASES_DATA["tenants"]["tenant_alpha"]
    obs_id = ST01_CASES_DATA["subjects"]["obs_observed_redacted"]
    rec_id = ST01_CASES_DATA["subjects"]["rec_mixed"]
    resource_paths = (
        f"/api/v1/tenants/{tenant_alpha}/observations",
        f"/api/v1/tenants/{tenant_alpha}/observations/{obs_id}",
        f"/api/v1/tenants/{tenant_alpha}/observations/receipts",
        f"/api/v1/tenants/{tenant_alpha}/observations/receipts/{rec_id}",
    )

    # All 4 resource endpoints enforce read-only interactive tenant:read scope.
    for path in resource_paths:
        ok_resp = _serve(store, path=path, context=ctx_alpha, principal=user_alpha)
        assert ok_resp.http_status == 200

        # Collector principals are always denied read scopes even with tenant:read.
        for bad_scopes in ({"ingest:write"}, {"tenant:read"}):
            col_resp = _serve(
                store,
                path=path,
                context=ctx_alpha,
                principal=collector,
                scopes=bad_scopes,
            )
            assert col_resp.http_status == 403
            assert col_resp.document["code"] == "UAD_AUTH_FORBIDDEN"

        # Interactive principal missing tenant:read is denied.
        no_scope_resp = _serve(
            store,
            path=path,
            context=ctx_alpha,
            principal=user_no_scope,
            scopes=set(),
        )
        assert no_scope_resp.http_status == 403
        assert no_scope_resp.document["code"] == "UAD_AUTH_FORBIDDEN"

        # Non-GET HTTP methods are always denied with 403 UAD_AUTH_FORBIDDEN.
        for method in ("POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
            method_resp = _serve(
                store,
                method=method,
                path=path,
                context=ctx_alpha,
                principal=user_alpha,
            )
            assert method_resp.http_status == 403
            assert method_resp.document["code"] == "UAD_AUTH_FORBIDDEN"

    # Synchronous raw-evidence, collector-execution, and unit-level queries fail closed.
    raw_exec_unit_queries = (
        "raw=true",
        "include_raw=true",
        "Include-Raw=1",
        "raw_value=1",
        "RAW_PAYLOAD=true",
        "refresh=true",
        "execute=true",
        "Execute=1",
        "run=1",
        "collect=1",
        "query=1",
        "scan=1",
        "serial=EXAMPLE",
        "hardware_serial=EXAMPLE",
        "hostname=EXAMPLE",
        "mac_address=02",
        "udid=1",
        "install=1",
        "enrollment=1",
    )
    for path in resource_paths:
        for query in raw_exec_unit_queries:
            resp = _serve(
                store,
                path=path,
                context=ctx_alpha,
                principal=user_alpha,
                query=query,
            )
            assert resp.http_status == 403, f"{path}?{query}"
            assert resp.document["code"] == "UAD_AUTH_FORBIDDEN", f"{path}?{query}"


# --- 4. Negative controls (NC-OBS-001 through NC-OBS-008) -------------------


def test_nc_obs_001_missing_and_cross_tenant_indistinguishable() -> None:
    ctrl = ST01_CONTROLS["NC-OBS-001-MISSING-AND-CROSS-TENANT-INDISTINGUISHABLE"]
    store = _store(ST01_CASES_DATA)
    principal = _principal_from_fixture(ST01_CASES_DATA, ctrl["principal"])
    ctx = _context(ST01_CASES_DATA, ctrl["context_tenant"])
    base = f"/api/v1/tenants/{ST01_CASES_DATA['tenants'][ctrl['path_tenant']]}/observations"

    obs_cross = _serve(
        store,
        path=f"{base}/{ST01_CASES_DATA['subjects'][ctrl['observation_cross_tenant']]}",
        context=ctx,
        principal=principal,
    )
    obs_missing = _serve(
        store,
        path=f"{base}/{ST01_CASES_DATA['subjects'][ctrl['observation_missing']]}",
        context=ctx,
        principal=principal,
    )
    assert obs_cross.http_status == obs_missing.http_status == 404
    assert obs_cross.document == obs_missing.document
    assert obs_cross.document["code"] == "UAD_RESOURCE_NOT_FOUND"

    rec_cross = _serve(
        store,
        path=f"{base}/receipts/{ST01_CASES_DATA['subjects'][ctrl['receipt_cross_tenant']]}",
        context=ctx,
        principal=principal,
    )
    rec_missing = _serve(
        store,
        path=f"{base}/receipts/{ST01_CASES_DATA['subjects'][ctrl['receipt_missing']]}",
        context=ctx,
        principal=principal,
    )
    rec_malformed = _serve(
        store,
        path=f"{base}/receipts/{ctrl['malformed_receipt_id']}",
        context=ctx,
        principal=principal,
    )
    assert rec_cross.http_status == rec_missing.http_status == rec_malformed.http_status == 404
    assert rec_cross.document == rec_missing.document == rec_malformed.document
    assert rec_cross.document["code"] == "UAD_RESOURCE_NOT_FOUND"


def test_nc_obs_002_and_003_auth_tenant_and_plane_boundaries() -> None:
    ctrl_auth = ST01_CONTROLS["NC-OBS-002-UNAUTHORIZED-CALLERS-AND-METHODS"]
    ctrl_iso = ST01_CONTROLS["NC-OBS-003-TENANT-ISOLATION-AND-PLANE-BOUNDARY"]
    store = _store(ST01_CASES_DATA)
    ctx_alpha = _context(ST01_CASES_DATA, ctrl_auth["context_tenant"])
    tenant_alpha = ST01_CASES_DATA["tenants"]["tenant_alpha"]
    tenant_beta = ST01_CASES_DATA["tenants"]["tenant_beta"]
    base_alpha = f"/api/v1/tenants/{tenant_alpha}/observations"
    base_beta = f"/api/v1/tenants/{tenant_beta}/observations"

    for bad_principal in (None, "synthetic-not-a-principal", 42):
        resp = _serve(
            store,
            path=base_alpha,
            context=ctx_alpha,
            principal=bad_principal,
            scopes=set(),
        )
        assert resp.http_status == ctrl_auth["expected"]["unauthenticated_status"]
        assert resp.document["code"] == ctrl_auth["expected"]["unauthenticated_code"]

    user_alpha = _principal_from_fixture(ST01_CASES_DATA, ctrl_iso["principal"])
    mismatch_cases = [
        (base_beta, _context(ST01_CASES_DATA, "tenant_alpha"), None),
        (base_alpha, _context(ST01_CASES_DATA, "tenant_beta"), None),
        (
            base_alpha,
            _context(ST01_CASES_DATA, None, plane=request_context.Plane.SHARED_CATALOG),
            None,
        ),
        *[
            (base_alpha, ctx_alpha, query)
            for query in (
                *ctrl_iso["override_queries"],
                f"tenant-id={tenant_beta}",
                f"TenantUuid={tenant_beta}",
            )
        ],
    ]
    for path, ctx, query in mismatch_cases:
        resp = _serve(
            store,
            path=path,
            context=ctx,
            principal=user_alpha,
            query=query,
        )
        assert resp.http_status == ctrl_iso["expected"]["http_status"]
        assert resp.document["code"] == ctrl_iso["expected"]["code"]

    with pytest.raises(api_errors.ContractValidationError) as missing_tenant_err:
        _context(ST01_CASES_DATA, None, plane=request_context.Plane.PRIVATE_USER_DEVICE)
    assert missing_tenant_err.value.code == "UAD_REQ_INVALID_FORMAT"

    with pytest.raises(api_errors.ContractValidationError) as shared_tenant_err:
        _context(ST01_CASES_DATA, "tenant_alpha", plane=request_context.Plane.SHARED_CATALOG)
    assert shared_tenant_err.value.code == "UAD_AUTH_TENANT_MISMATCH"


def test_nc_obs_004_and_005_raw_blocks_and_non_coercion() -> None:
    ctrl_raw = ST01_CONTROLS["NC-OBS-004-RAW-EVIDENCE-AND-EXECUTION-FORBIDDEN"]
    ctrl_nc = ST01_CONTROLS["NC-OBS-005-NO-COERCION-OR-TIMESTAMP-INVENTION"]
    store = _store(ST01_CASES_DATA)
    principal = _principal_from_fixture(ST01_CASES_DATA, ctrl_raw["principal"])
    ctx = _context(ST01_CASES_DATA, ctrl_raw["context_tenant"])
    base = f"/api/v1/tenants/{ST01_CASES_DATA['tenants'][ctrl_raw['path_tenant']]}/observations"

    for query in ctrl_raw["forbidden_queries"]:
        for path in (base, f"{base}/receipts"):
            resp = _serve(store, path=path, context=ctx, principal=principal, query=query)
            assert resp.http_status == ctrl_raw["expected"]["http_status"], query
            assert resp.document["code"] == ctrl_raw["expected"]["code"], query

    conflicting_doc = _serve(
        store,
        path=f"{base}/{ST01_CASES_DATA['subjects'][ctrl_nc['conflicting_subject']]}",
        context=ctx,
        principal=principal,
    ).document
    assert conflicting_doc["quality"]["state"] == "conflicting"
    assert conflicting_doc["quality"]["conflicting"] is True
    assert conflicting_doc["quality"]["coerced"] is ctrl_nc["expected"]["conflicting_coerced"]
    assert conflicting_doc["value_display"] is ctrl_nc["expected"]["conflicting_value_display"]
    assert conflicting_doc["normalized_facts"]["memory_bytes"]["candidates"] == [
        17179869184,
        34359738368,
    ]

    unknown_id = ST01_CASES_DATA["subjects"][ctrl_nc["unknown_time_subject"]]
    stored = store.observation(unknown_id)
    assert stored is not None and stored.observed_at is None
    unknown_doc = _serve(
        store, path=f"{base}/{unknown_id}", context=ctx, principal=principal
    ).document
    assert unknown_doc["timestamps"]["observed_at"] is ctrl_nc["expected"]["observed_at"]
    assert (
        unknown_doc["timestamps"]["observed_at_status"]
        == ctrl_nc["expected"]["observed_at_status"]
    )
    assert unknown_doc["timestamps"]["ingested_at"] == stored.ingested_at


def test_nc_obs_006_cursor_traversal_binding_expiry_and_tamper() -> None:
    ctrl = ST01_CONTROLS["NC-OBS-006-CURSOR-SCOPE-EXPIRY-AND-TAMPER"]
    store = _store(ST01_CASES_DATA)
    principal = _principal_from_fixture(ST01_CASES_DATA, ctrl["principal"])
    ctx = _context(ST01_CASES_DATA, ctrl["context_tenant"])
    base = f"/api/v1/tenants/{ST01_CASES_DATA['tenants'][ctrl['path_tenant']]}/observations"

    # Full keyset traversal of observations and receipts with zero skips or duplicates.
    seen_obs: list[str] = []
    cursor = None
    while True:
        query = "limit=2" if cursor is None else f"limit=2&cursor={cursor}"
        page = _serve(store, path=base, context=ctx, principal=principal, query=query)
        assert page.http_status == 200
        seen_obs.extend(item["observation_id"] for item in page.document["items"])
        cursor = page.document["next_cursor"]
        if cursor is None:
            break
    assert len(seen_obs) == 5 and len(set(seen_obs)) == 5

    seen_rec: list[str] = []
    cursor = None
    while True:
        query = "limit=1" if cursor is None else f"limit=1&cursor={cursor}"
        page = _serve(
            store, path=f"{base}/receipts", context=ctx, principal=principal, query=query
        )
        assert page.http_status == 200
        seen_rec.extend(item["receipt_id"] for item in page.document["items"])
        cursor = page.document["next_cursor"]
        if cursor is None:
            break
    assert len(seen_rec) == 2 and len(set(seen_rec)) == 2

    # Max limit boundary (200 allowed, 201 rejected).
    max_page = _serve(
        store, path=base, context=ctx, principal=principal, query="limit=200"
    )
    assert max_page.http_status == 200 and max_page.document["next_cursor"] is None

    first_obs = _serve(store, path=base, context=ctx, principal=principal, query="limit=1")
    valid_cursor = first_obs.document["next_cursor"]
    assert valid_cursor

    filtered_obs = _serve(
        store,
        path=base,
        context=ctx,
        principal=principal,
        query="source=osquery&limit=1",
    )
    filtered_cursor = filtered_obs.document["next_cursor"]
    assert filtered_cursor

    first_rec = _serve(
        store, path=f"{base}/receipts", context=ctx, principal=principal, query="limit=1"
    )
    receipt_cursor = first_rec.document["next_cursor"]
    assert receipt_cursor

    foreign_cursor = pagination.encode_cursor(
        pagination.CursorPosition(
            resource="observations",
            tenant_id=ST01_CASES_DATA["tenants"]["tenant_beta"],
            last_key=ST01_CASES_DATA["subjects"]["obs_observed_redacted"],
            direction="next",
            issued_at=ST01_CASES_DATA["now"],
        ),
        SYNTHETIC_SECRET,
    )
    stale_cursor = pagination.encode_cursor(
        pagination.CursorPosition(
            resource="observations",
            tenant_id=ST01_CASES_DATA["tenants"]["tenant_alpha"],
            last_key=ST01_CASES_DATA["subjects"]["missing_observation"],
            direction="next",
            issued_at=ST01_CASES_DATA["now"],
        ),
        SYNTHETIC_SECRET,
    )
    tampered = valid_cursor[:-1] + ("A" if valid_cursor[-1] != "A" else "B")

    invalid_attempts = [
        (base, f"cursor={foreign_cursor}", ST01_CASES_DATA["now"]),
        (base, f"source=osquery&cursor={valid_cursor}", ST01_CASES_DATA["now"]),
        (base, f"cursor={filtered_cursor}", ST01_CASES_DATA["now"]),
        (base, f"cursor={receipt_cursor}", ST01_CASES_DATA["now"]),
        (f"{base}/receipts", f"cursor={valid_cursor}", ST01_CASES_DATA["now"]),
        (base, f"cursor={tampered}", ST01_CASES_DATA["now"]),
        (base, f"cursor={stale_cursor}", ST01_CASES_DATA["now"]),
        (
            base,
            f"cursor={valid_cursor}",
            ST01_CASES_DATA["now"] + pagination.DEFAULT_CURSOR_TTL_SECONDS + 1,
        ),
    ]
    for path, query, now in invalid_attempts:
        resp = _serve(
            store, path=path, context=ctx, principal=principal, query=query, now=now
        )
        assert resp.http_status == ctrl["expected"]["http_status"], query
        assert resp.document["code"] == ctrl["expected"]["code"], query


def test_nc_obs_007_query_path_and_unknown_route_validation() -> None:
    ctrl = ST01_CONTROLS["NC-OBS-007-QUERY-AND-ROUTE-VALIDATION"]
    store = _store(ST01_CASES_DATA)
    principal = _principal_from_fixture(ST01_CASES_DATA, ctrl["principal"])
    ctx = _context(ST01_CASES_DATA, ctrl["context_tenant"])
    base = f"/api/v1/tenants/{ST01_CASES_DATA['tenants'][ctrl['path_tenant']]}/observations"

    for query in (*ctrl["invalid_observation_queries"], "limit=", "cursor="):
        resp = _serve(store, path=base, context=ctx, principal=principal, query=query)
        assert resp.http_status == ctrl["expected"]["http_status"], query
        assert resp.document["code"] == ctrl["expected"]["code"], query

    detail_path = f"{base}/{ST01_CASES_DATA['subjects']['obs_observed_redacted']}"
    for query in (*ctrl["invalid_detail_queries"], "device_id=" + ST01_CASES_DATA["devices"]["device_alpha_1"]):
        resp = _serve(store, path=detail_path, context=ctx, principal=principal, query=query)
        assert resp.http_status == ctrl["expected"]["http_status"], query
        assert resp.document["code"] == ctrl["expected"]["code"], query

    for path in (
        *ctrl["invalid_paths"],
        "relative/path",
        "https://example.invalid/api/v1/tenants/" + ST01_CASES_DATA["tenants"]["tenant_alpha"] + "/observations",
        f"{base}#fragment",
        f"{base} space",
    ):
        resp = _serve(store, path=path, context=ctx, principal=principal)
        assert resp.http_status == ctrl["expected"]["http_status"], path
        assert resp.document["code"] == ctrl["expected"]["code"], path

    # Non-observation tenant route returns canonical 404.
    unknown_route = _serve(
        store,
        path=f"/api/v1/tenants/{ST01_CASES_DATA['tenants']['tenant_alpha']}/unknown",
        context=ctx,
        principal=principal,
    )
    assert unknown_route.http_status == 404
    assert unknown_route.document["code"] == "UAD_RESOURCE_NOT_FOUND"


def test_nc_obs_008_store_fixture_and_immutability_controls() -> None:
    obs_base = copy.deepcopy(ST01_CASES_DATA["observations"][0])
    rec_base = copy.deepcopy(ST01_CASES_DATA["receipts"][0])

    bad_store_inputs = [
        ([obs_base, obs_base], []),
        ([{**obs_base, "extra": 1}], []),
        ([{**obs_base, "schema_version": "9.9.9"}], []),
        ([{**obs_base, "observed_at": "not-a-timestamp"}], []),
        ([{**obs_base, "ingested_at": "not-a-timestamp"}], []),
        ([{**obs_base, "normalized_value": "not-an-object"}], []),
        ([{**obs_base, "raw_value": ["not-an-object"]}], []),
        ([{**obs_base, "match_confidence": 0.5}], []),
        (
            [
                {
                    **obs_base,
                    "catalog_id": "e0000000-0000-4000-8000-000000000001",
                    "match_confidence": True,
                }
            ],
            [],
        ),
        (
            [
                {
                    **obs_base,
                    "catalog_id": "e0000000-0000-4000-8000-000000000001",
                    "match_confidence": 1.5,
                }
            ],
            [],
        ),
        ([{**obs_base, "quality_state": "guessed"}], []),
        ([{**obs_base, "quality_reasons": [123]}], []),
        ([], [rec_base, rec_base]),
        ([], [{**rec_base, "counts": {"accepted": True, "duplicate": 0, "conflict": 0, "rejected": 0}}]),
        (
            [obs_base],
            [
                {
                    **rec_base,
                    "counts": {"accepted": 4, "duplicate": 0, "conflict": 0, "rejected": 0},
                }
            ],
        ),
        (
            [obs_base],
            [
                {
                    **rec_base,
                    "counts": {"accepted": 0, "duplicate": 0, "conflict": 0, "rejected": 1},
                    "records": [
                        {
                            "index": 0,
                            "status": "rejected",
                            "observation_id": obs_base["observation_id"],
                            "collector_observation_id": "c0000000-0000-4000-8000-000000000099",
                            "errors": ["synthetic_bad"],
                        }
                    ],
                }
            ],
        ),
    ]
    for observations, receipts in bad_store_inputs:
        with pytest.raises(service.ObservationContractError):
            service.ObservationReadStore(observations, receipts)

    with tempfile.TemporaryDirectory() as tmpdir:
        bad_synth = Path(tmpdir) / "non_synthetic.json"
        bad_synth.write_text(
            json.dumps({**ST01_CASES_DATA, "synthetic": False}), encoding="utf-8"
        )
        with pytest.raises(service.ObservationContractError):
            service.load_fixture(bad_synth)

        trimmed = {k: v for k, v in ST01_CASES_DATA.items() if k != "receipts"}
        bad_keys = Path(tmpdir) / "missing_keys.json"
        bad_keys.write_text(json.dumps(trimmed), encoding="utf-8")
        with pytest.raises(service.ObservationContractError):
            service.load_fixture(bad_keys)

    store = _store(ST01_CASES_DATA)
    record = store.observation(ST01_CASES_DATA["subjects"]["obs_observed_redacted"])
    receipt = store.receipt(ST01_CASES_DATA["subjects"]["rec_mixed"])
    assert record is not None and receipt is not None
    with pytest.raises(FrozenInstanceError):
        record.quality_state = "partial"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        receipt.batch_version = "2.0.0"  # type: ignore[misc]


# --- 5. Scoped verification report & unexercised capabilities ---------------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E13-WP08-T01-ST02"
    assert report["issue"] == 988
    assert report["parent_issue"] == 967
    assert report["sibling_fixture_issue"] == 987
    assert report["contract_version"] == service.API_VERSION
    assert report["schema_version"] == models.OBSERVATION_SCHEMA_VERSION
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["synchronous_collector_execution"] is False
    assert report["exercised"] == {
        "st01_cases": 31,
        "st01_negative_controls": 8,
        "parent_t01_cases": 25,
        "st01_observations": 6,
        "st01_receipts": 3,
        "parent_observations": 5,
        "parent_receipts": 2,
    }

    deferred_section = _extract_section(CONTRACT_DOC, "11. Deferred").lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    for item in unexercised:
        assert item["id"]
        assert item["capability"]
        assert item["reason"]
        assert item["contract_deferred_keyword"] in deferred_section
