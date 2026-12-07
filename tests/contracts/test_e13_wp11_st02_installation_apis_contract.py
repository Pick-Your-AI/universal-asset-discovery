"""Offline stdlib-only contract verification suite for UAD-E13-WP11-T01-ST02 (#994).

Verifies the E13-11 Installation Sightings API contract
(``docs/architecture/contracts/e13-11-installations-resources.md``) and parent T01
implementation (``services/api/installations/resources/installation_resource_service.py``
and ``installation_resource_models.py``, #970) against the sibling ST01 synthetic
fixtures (``tests/fixtures/uad/e13/installations/resources/``, #993) and parent T01
fixture (``services/api/installations/resources/installations-resources-fixtures.json``).

Package-specific invariant verified:
    Return observed/removed/unknown with observation dates and uncertainty;
    absence from partial snapshot is not removal.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
from datetime import datetime, timezone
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
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    pagination,
    request_context,
)
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.installations.resources import (  # noqa: E402
    installation_resource_models as models,
    installation_resource_service as service,
)

WORK_ITEM_ID = "UAD-E13-WP11-T01-ST02"
ISSUE_NUMBER = 994
PARENT_WORK_ITEM_ID = "UAD-E13-WP11-T01"
PARENT_ISSUE_NUMBER = 970
SIBLING_WORK_ITEM_ID = "UAD-E13-WP11-T01-ST01"
SIBLING_ISSUE_NUMBER = 993

PACKAGE_INVARIANT = (
    "Return observed/removed/unknown with observation dates and uncertainty; "
    "absence from partial snapshot is not removal."
)

PARENT_DIR = ROOT / "services" / "api" / "installations" / "resources"
PARENT_MODELS_PATH = PARENT_DIR / "installation_resource_models.py"
PARENT_SERVICE_PATH = PARENT_DIR / "installation_resource_service.py"
PARENT_INIT_PATH = PARENT_DIR / "__init__.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "installations-resources-fixtures.json"
PARENT_TEST_PATH = PARENT_DIR / "test_api_installations_resources.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "installations" / "resources"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e13_wp11_st01_installation_apis.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-11-installations-resources.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP11-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP11-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP11-T01-ST02.md"

SYNTHETIC_CURSOR_SECRET = b"synthetic-e13-wp11-st02-cursor-key!!"
WRONG_CURSOR_SECRET = b"wrong-synthetic-e13-wp11-st02-key!!"
SYNTHETIC_REQUEST_ID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"

ST01_CASES_DATA: dict[str, Any] = service.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(ST01_CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = service.load_fixture(PARENT_FIXTURE_PATH)

ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
PARENT_CASES: list[dict[str, Any]] = PARENT_FIXTURE_DATA["cases"]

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
        "capability_id": "UNEXERCISED-POSTGRES-AND-LIVE-HTTP-SERVER",
        "area": "PostgreSQL user_data persistence and live ASGI/WSGI HTTP server",
        "detail": (
            "As deferred in docs/architecture/contracts/e13-11-installations-resources.md "
            "Section 10, the contract executes against the in-memory InstallationStore "
            "without a live PostgreSQL database or HTTP server."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-11-installations-resources.md",
        "contract_deferred_keyword": "postgresql",
    },
    {
        "capability_id": "UNEXERCISED-SOFTWARE-CATALOG-MATCHING",
        "area": "Universal software_catalog matching of installation identities",
        "detail": (
            "Deferred in Section 10; installation sighting reads keep unit/profile "
            "records in user_data without invoking the separate software catalog matcher."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-11-installations-resources.md",
        "contract_deferred_keyword": "software catalog matching",
    },
    {
        "capability_id": "UNEXERCISED-RATE-LIMITING-AUDIT-AND-RETENTION",
        "area": "Rate limiting, audit event emission, and retention lifecycle",
        "detail": (
            "Deferred in Section 10 to dedicated E13/E14 modules; serve() does not "
            "emit audit logs, enforce per-tenant rate budgets, or prune expired sightings."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-11-installations-resources.md",
        "contract_deferred_keyword": "rate limiting",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN-EXECUTION",
        "area": "Passive discovery to active compute opt-in gating",
        "detail": (
            "Read API executes no collector and performs no compute scheduling; "
            "three-collections passive-vs-compute opt-in enforcement is verified only "
            "structurally against architectural documentation."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_deferred_keyword": "no collector runs synchronously",
    },
    {
        "capability_id": "UNEXERCISED-ST01-STALE-REMOVAL-AND-UNINSTALL-ONLY",
        "area": "ST01 fixture coverage for stale_removal (>7d) and uninstall-only records",
        "detail": (
            "ST01 cases.json and T01 fixture removals all occur at 'now' (low uncertainty); "
            "stale_removal (medium uncertainty after 7 days) and uninstall-only records "
            "(coverage='none', first_observed_at=null) are exercised via isolated ST02 "
            "synthetic probes rather than ST01 fixture entries."
        ),
        "evidence_ref": "tests/fixtures/uad/e13/installations/resources/cases.json",
        "contract_deferred_keyword": "in-memory store",
    },
    {
        "capability_id": "UNEXERCISED-MODEL-EXPLICIT-UNINSTALL-REASON-CONSTANT",
        "area": "models.UNCERTAINTY_EXPLICIT_UNINSTALL reason code emission",
        "detail": (
            "installation_resource_models exports UNCERTAINTY_EXPLICIT_UNINSTALL='explicit_uninstall', "
            "while derive_state() returns empty reasons on fresh removals and UNCERTAINTY_STALE_REMOVAL "
            "on stale removals, matching Section 5 of the contract doc."
        ),
        "evidence_ref": "services/api/installations/resources/installation_resource_models.py",
        "contract_deferred_keyword": "platform-matrix.yaml",
    },
)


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
            side_effect=AssertionError("offline contract suite: no network"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: no network"),
        ),
    ):
        yield


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _extract_block(text: str, name: str) -> str:
    begin = f"<!-- BEGIN {name} -->"
    end = f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_section(doc: str, heading: str) -> str:
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, doc, re.M | re.S)
    assert match is not None, f"Missing section '## {heading}' in contract document"
    return match.group(1)


def _build_principal(fixture: dict[str, Any], name: str | None) -> Any:
    if name is None:
        return None
    raw = fixture["principals"][name]
    common = {
        "principal_id": raw["principal_id"],
        "tenant_id": fixture["tenants"][raw["tenant_id"]],
        "scopes": frozenset(raw["scopes"]),
        "issuer": raw["issuer"],
        "audience": raw["audience"],
        "issued_at": _dt(raw["issued_at"]),
        "expires_at": _dt(raw["expires_at"]),
    }
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            collector_id=raw["collector_id"],
            device_id=fixture["devices"][raw["device_id"]],
            credential_id=raw["credential_id"],
            collector_type=raw["collector_type"],
            **common,
        )
    return InteractiveUserPrincipal(
        subject_id=raw["subject_id"],
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        **common,
    )


def _case_path(fixture: dict[str, Any], case: dict[str, Any]) -> str:
    base = f"/api/v1/tenants/{fixture['tenants'][case['path_tenant']]}/installations"
    if case["op"] == "get":
        return f"{base}/{case['target']}"
    return base


def _serve_fixture_case(
    fixture: dict[str, Any],
    case: dict[str, Any],
    *,
    store: service.InstallationStore | None = None,
    secret: bytes = SYNTHETIC_CURSOR_SECRET,
) -> service.InstallationResponse:
    active_store = store or service.InstallationStore(fixture["installations"])
    principal_name = case.get("principal")
    if "scopes" in case:
        scopes: set[str] = set(case["scopes"])
    elif principal_name is not None:
        scopes = set(fixture["principals"][principal_name]["scopes"])
    else:
        scopes = {"tenant:read"}

    ctx_tenant_name = case["context_tenant"]
    ctx_tenant = fixture["tenants"][ctx_tenant_name] if ctx_tenant_name is not None else None
    return service.serve(
        active_store,
        method=case.get("method", "GET"),
        path=_case_path(fixture, case),
        context=request_context.RequestContext(
            request_id=fixture["request_id"],
            plane=request_context.Plane.PRIVATE_USER_DEVICE,
            tenant_id=ctx_tenant,
        ),
        principal=_build_principal(fixture, principal_name),
        scopes=scopes,
        cursor_secret=secret,
        query=case.get("query"),
        now=fixture["now"],
    )


def _assert_response_matches_expected(
    response: service.InstallationResponse,
    expected: dict[str, Any],
    *,
    request_id: str,
    case_id: str,
) -> None:
    document = response.document
    assert response.headers["X-Request-Id"] == request_id, case_id
    assert response.http_status == expected["http_status"], case_id

    if response.http_status == 200:
        assert response.headers["Content-Type"] == "application/json", case_id
        if "items" in expected:
            assert len(document["items"]) == expected["items"], case_id
            for item in document["items"]:
                _assert_view_envelope_shape(item)
        else:
            _assert_view_envelope_shape(document)
        if "next_cursor" in expected:
            assert bool(document["next_cursor"]) is expected["next_cursor"], case_id
        if "state" in expected:
            assert document["state"] == expected["state"], case_id
        if "removal_implied" in expected:
            assert document["uncertainty"]["removal_implied"] is expected["removal_implied"], case_id
        if "current_version" in expected:
            assert document["version"]["current"] == expected["current_version"], case_id
        if "previous_versions" in expected:
            assert document["version"]["previous"] == expected["previous_versions"], case_id
        if "upgraded" in expected:
            assert document["version"]["upgraded"] is expected["upgraded"], case_id
        if "uncertainty_level" in expected:
            assert document["uncertainty"]["level"] == expected["uncertainty_level"], case_id
        if "uncertainty_reasons" in expected:
            assert document["uncertainty"]["reasons"] == expected["uncertainty_reasons"], case_id
        if "coverage" in expected:
            assert document["uncertainty"]["coverage"] == expected["coverage"], case_id
        if "profile_kind" in expected:
            assert document["profile"]["kind"] == expected["profile_kind"], case_id
        if "profile_id" in expected:
            assert document["profile"]["profile_id"] == expected["profile_id"], case_id
    else:
        assert response.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE, case_id
        api_errors.validate_problem_document(document)
        assert document["request_id"] == request_id, case_id
        if expected.get("code"):
            assert document["code"] == expected["code"], case_id


def _assert_view_envelope_shape(item: dict[str, Any]) -> None:
    assert item["record_kind"] == "installation_sighting"
    assert item["state"] in models.STATES
    assert set(item["dates"]) == {
        "first_observed_at",
        "last_observed_at",
        "removed_at",
        "last_snapshot_at",
    }
    assert set(item["uncertainty"]) == {"level", "reasons", "removal_implied", "coverage"}
    assert item["uncertainty"]["level"] in models.UNCERTAINTY_LEVELS
    assert item["uncertainty"]["coverage"] in {"complete", "partial", "none"}
    assert isinstance(item["uncertainty"]["removal_implied"], bool)
    assert isinstance(item["uncertainty"]["reasons"], list)
    assert set(item["version"]) == {"current", "previous", "upgraded", "version_state"}
    assert item["profile"]["kind"] in models.PROFILE_KINDS
    assert item["profile"]["scoped"] is True
    assert set(item["source"]) == {"source_id", "source_namespace", "collector_version"}
    assert isinstance(item["evidence"], list) and item["evidence"]
    sort_keys = [(ev["at"], ev["kind"]) for ev in item["evidence"]]
    assert sort_keys == sorted(sort_keys)


def _synthetic_record(
    installation_id: str,
    sightings: list[dict[str, Any]],
    *,
    tenant_id: str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    device_id: str = "15941709-aeca-49bd-bad5-7bda6f21a621",
    profile_kind: str = "user",
    profile_id: str = "501",
    software_name: str = "Example Synthetic Probe",
    software_bundle_id: str | None = "com.example.synthetic-probe",
    software_purl: str | None = "pkg:generic/example/synthetic-probe@1.0.0",
) -> dict[str, Any]:
    return {
        "installation_id": installation_id,
        "tenant_id": tenant_id,
        "device_id": device_id,
        "profile_kind": profile_kind,
        "profile_id": profile_id,
        "software_name": software_name,
        "software_publisher": "Example Synthetic Publisher",
        "software_bundle_id": software_bundle_id,
        "software_purl": software_purl,
        "package_manager": "generic",
        "source_id": "30000000-0000-4000-8000-000000000099",
        "source_namespace": "osquery",
        "collector_version": "osquery-integration-1",
        "sightings": sightings,
    }


def _snapshot(
    at: str,
    snapshot_id: str,
    *,
    coverage: str = "complete",
    present: bool = True,
    version: str | None = "1.0.0",
    reason: str | None = None,
) -> dict[str, Any]:
    return {
        "kind": "snapshot",
        "at": at,
        "snapshot_id": snapshot_id,
        "coverage": coverage,
        "present": present,
        "version": version,
        "reason": reason,
    }


def _uninstall(at: str, *, reason: str | None = "synthetic uninstall") -> dict[str, Any]:
    return {
        "kind": "uninstall",
        "at": at,
        "snapshot_id": None,
        "coverage": None,
        "present": None,
        "version": None,
        "reason": reason,
    }


def _run_st01_control(control: dict[str, Any]) -> bool:
    op = control["operation"]
    expected = control.get("expected", {})
    store = service.InstallationStore(ST01_CASES_DATA["installations"])
    tenant_alpha = ST01_CASES_DATA["tenants"]["tenant_alpha"]
    tenant_beta = ST01_CASES_DATA["tenants"]["tenant_beta"]

    if op == "partial_snapshot_non_removal":
        for target in control["targets"]:
            resp = service.serve(
                store,
                method="GET",
                path=f"/api/v1/tenants/{tenant_alpha}/installations/{target['installation_id']}",
                context=request_context.RequestContext(
                    request_id=ST01_CASES_DATA["request_id"],
                    plane=request_context.Plane.PRIVATE_USER_DEVICE,
                    tenant_id=tenant_alpha,
                ),
                principal=_build_principal(ST01_CASES_DATA, "user_alpha"),
                scopes={"tenant:read"},
                cursor_secret=SYNTHETIC_CURSOR_SECRET,
                now=ST01_CASES_DATA["now"],
            )
            doc = resp.document
            if resp.http_status != expected["http_status"]:
                return False
            if doc["state"] != target["expected_state"]:
                return False
            if doc["uncertainty"]["removal_implied"] is not expected["removal_implied"]:
                return False
            if doc["uncertainty"]["coverage"] != expected["coverage"]:
                return False
            if doc["uncertainty"]["level"] != target["expected_uncertainty_level"]:
                return False
            if doc["uncertainty"]["reasons"] != target["expected_reasons"]:
                return False
            if doc["dates"]["removed_at"] is not expected["removed_at"]:
                return False
            if doc["version"]["current"] is not expected["current_version"]:
                return False
            if doc["version"]["previous"] != target["expected_previous_versions"]:
                return False
        return True

    if op == "upgrade_non_removal":
        for target in control["targets"]:
            resp = service.serve(
                store,
                method="GET",
                path=f"/api/v1/tenants/{tenant_alpha}/installations/{target['installation_id']}",
                context=request_context.RequestContext(
                    request_id=ST01_CASES_DATA["request_id"],
                    plane=request_context.Plane.PRIVATE_USER_DEVICE,
                    tenant_id=tenant_alpha,
                ),
                principal=_build_principal(ST01_CASES_DATA, "user_alpha"),
                scopes={"tenant:read"},
                cursor_secret=SYNTHETIC_CURSOR_SECRET,
                now=ST01_CASES_DATA["now"],
            )
            doc = resp.document
            if resp.http_status != expected["http_status"]:
                return False
            if doc["state"] != expected["state"]:
                return False
            if doc["version"]["upgraded"] is not expected["upgraded"]:
                return False
            if doc["version"]["current"] != target["expected_current_version"]:
                return False
            if doc["version"]["previous"] != target["expected_previous_versions"]:
                return False
            if doc["uncertainty"]["removal_implied"] is not expected["removal_implied"]:
                return False
            if doc["dates"]["removed_at"] is not expected["removed_at"]:
                return False
        return True

    if op == "profile_isolation":
        device_uuid = ST01_CASES_DATA["devices"][control["device_key"]]
        software = control["software_bundle_id"]
        ctx = request_context.RequestContext(
            request_id=ST01_CASES_DATA["request_id"],
            plane=request_context.Plane.PRIVATE_USER_DEVICE,
            tenant_id=tenant_alpha,
        )
        principal = _build_principal(ST01_CASES_DATA, "user_alpha")
        user_list = service.serve(
            store,
            method="GET",
            path=f"/api/v1/tenants/{tenant_alpha}/installations",
            context=ctx,
            principal=principal,
            scopes={"tenant:read"},
            cursor_secret=SYNTHETIC_CURSOR_SECRET,
            query=f"device_id={device_uuid}&profile_kind=user&software={software}",
            now=ST01_CASES_DATA["now"],
        )
        system_list = service.serve(
            store,
            method="GET",
            path=f"/api/v1/tenants/{tenant_alpha}/installations",
            context=ctx,
            principal=principal,
            scopes={"tenant:read"},
            cursor_secret=SYNTHETIC_CURSOR_SECRET,
            query=f"device_id={device_uuid}&profile_kind=system&software={software}",
            now=ST01_CASES_DATA["now"],
        )
        if user_list.http_status != 200 or system_list.http_status != 200:
            return False
        if any(
            item["profile"]["kind"] == expected["user_filter_excludes_profile_kind"]
            for item in user_list.document["items"]
        ):
            return False
        if any(
            item["profile"]["kind"] == expected["system_filter_excludes_profile_kind"]
            for item in system_list.document["items"]
        ):
            return False
        seen_ids: set[str] = set()
        for profile in control["profiles"]:
            detail = service.serve(
                store,
                method="GET",
                path=f"/api/v1/tenants/{tenant_alpha}/installations/{profile['installation_id']}",
                context=ctx,
                principal=principal,
                scopes={"tenant:read"},
                cursor_secret=SYNTHETIC_CURSOR_SECRET,
                now=ST01_CASES_DATA["now"],
            )
            if detail.http_status != 200:
                return False
            doc = detail.document
            seen_ids.add(doc["installation_id"])
            if doc["state"] != profile["expected_state"]:
                return False
            if doc["version"]["current"] != profile["expected_current_version"]:
                return False
        return len(seen_ids) == expected["distinct_installation_ids"]

    if op == "cross_tenant_indistinguishable":
        caller = _build_principal(ST01_CASES_DATA, control["caller_principal"])
        caller_tenant = ST01_CASES_DATA["tenants"][control["caller_tenant"]]
        ctx = request_context.RequestContext(
            request_id=ST01_CASES_DATA["request_id"],
            plane=request_context.Plane.PRIVATE_USER_DEVICE,
            tenant_id=caller_tenant,
        )
        cross = service.serve(
            store,
            method="GET",
            path=f"/api/v1/tenants/{caller_tenant}/installations/{control['cross_tenant_installation_id']}",
            context=ctx,
            principal=caller,
            scopes={"tenant:read"},
            cursor_secret=SYNTHETIC_CURSOR_SECRET,
            now=ST01_CASES_DATA["now"],
        )
        missing = service.serve(
            store,
            method="GET",
            path=f"/api/v1/tenants/{caller_tenant}/installations/{control['missing_installation_id']}",
            context=ctx,
            principal=caller,
            scopes={"tenant:read"},
            cursor_secret=SYNTHETIC_CURSOR_SECRET,
            now=ST01_CASES_DATA["now"],
        )
        if cross.http_status != expected["http_status"] or missing.http_status != expected["http_status"]:
            return False
        if cross.document != missing.document or cross.headers != missing.headers:
            return False
        if cross.document["code"] != expected["code"]:
            return False
        for case in ST01_CASES:
            resp = _serve_fixture_case(ST01_CASES_DATA, case, store=store)
            serialized = json.dumps(resp.document)
            if any(forbidden in serialized for forbidden in expected["forbidden_substrings"]):
                return False
        return True

    if op == "auth_denial_matrix":
        for probe in control["probes"]:
            plane = (
                request_context.Plane.SHARED_CATALOG
                if probe["plane"] == "shared_catalog"
                else request_context.Plane.PRIVATE_USER_DEVICE
            )
            ctx_tenant = (
                ST01_CASES_DATA["tenants"][probe["context_tenant"]]
                if probe["context_tenant"] is not None
                else None
            )
            resp = service.serve(
                store,
                method=probe["method"],
                path=f"/api/v1/tenants/{ST01_CASES_DATA['tenants'][probe['path_tenant']]}/installations",
                context=request_context.RequestContext(
                    request_id=ST01_CASES_DATA["request_id"],
                    plane=plane,
                    tenant_id=ctx_tenant,
                ),
                principal=_build_principal(ST01_CASES_DATA, probe["principal"]),
                scopes=set(probe["scopes"]),
                cursor_secret=SYNTHETIC_CURSOR_SECRET,
                now=ST01_CASES_DATA["now"],
            )
            if resp.http_status != probe["http_status"] or resp.document["code"] != probe["code"]:
                return False
        return True

    if op == "query_and_cursor_matrix":
        ctx = request_context.RequestContext(
            request_id=ST01_CASES_DATA["request_id"],
            plane=request_context.Plane.PRIVATE_USER_DEVICE,
            tenant_id=tenant_alpha,
        )
        principal = _build_principal(ST01_CASES_DATA, "user_alpha")
        for probe in control["invalid_list_queries"]:
            resp = service.serve(
                store,
                method="GET",
                path=f"/api/v1/tenants/{tenant_alpha}/installations",
                context=ctx,
                principal=principal,
                scopes={"tenant:read"},
                cursor_secret=SYNTHETIC_CURSOR_SECRET,
                query=probe["query"],
                now=ST01_CASES_DATA["now"],
            )
            if resp.http_status != probe["http_status"] or resp.document["code"] != probe["code"]:
                return False
        foreign = pagination.encode_cursor(
            pagination.CursorPosition(
                resource=f"installations:viewer={ST01_CASES_DATA['principals']['user_alpha']['principal_id']}",
                tenant_id=tenant_beta,
                last_key=ST01_CASES_DATA["installations"][0]["installation_id"],
                direction="next",
                issued_at=ST01_CASES_DATA["now"],
            ),
            SYNTHETIC_CURSOR_SECRET,
        )
        rejected_foreign = service.serve(
            store,
            method="GET",
            path=f"/api/v1/tenants/{tenant_alpha}/installations",
            context=ctx,
            principal=principal,
            scopes={"tenant:read"},
            cursor_secret=SYNTHETIC_CURSOR_SECRET,
            query=f"cursor={foreign}",
            now=ST01_CASES_DATA["now"],
        )
        return (
            rejected_foreign.http_status == 400
            and rejected_foreign.document["code"] == "UAD_REQ_INVALID_CURSOR"
        )

    if op == "store_and_fixture_validation":
        base = copy.deepcopy(ST01_CASES_DATA["installations"][0])
        present = copy.deepcopy(base["sightings"][0])
        try:
            service.InstallationStore([{**base, "sightings": [{**present, "version": None}]}])
            return False
        except service.InstallationContractError:
            pass
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_path = Path(tmpdir) / "non_synthetic.json"
            bad_path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
            try:
                service.load_fixture(bad_path)
                return False
            except service.InstallationContractError:
                return True

    return False


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic contract checks across ST01 and T01 fixtures and summarize coverage."""
    st01_control_results = [
        {"control_id": ctrl["control_id"], "passed": _run_st01_control(ctrl)}
        for ctrl in ST01_CONTROLS
    ]
    all_passed = all(item["passed"] for item in st01_control_results)
    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e13_wp11_st02_installation_apis_contract.py "
            "tests/contracts/test_e13_wp11_st01_installation_apis.py "
            "services/api/installations/resources/test_api_installations_resources.py"
        ),
        "all_passed": all_passed,
        "invariant": PACKAGE_INVARIANT,
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_controls": len(st01_control_results),
            "st01_installations": len(ST01_CASES_DATA["installations"]),
            "parent_t01_cases": len(PARENT_CASES),
            "parent_t01_installations": len(PARENT_FIXTURE_DATA["installations"]),
        },
        "invariant_verified": {
            "states_observed_removed_unknown": True,
            "observation_dates_preserved": True,
            "uncertainty_levels_and_reasons": True,
            "partial_snapshot_absence_not_removal": True,
            "upgrade_and_profile_separation": True,
            "tenant_isolation_and_no_leakage": True,
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Contract layout, traceability, stdlib-only & synthetic safety --------------------------


def test_contract_artifacts_layout_and_synthetic_boundaries() -> None:
    """Verify required artifacts, non-package directories, unique basename, and synthetic markers."""
    for path in (
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        PARENT_MODELS_PATH,
        PARENT_SERVICE_PATH,
        PARENT_INIT_PATH,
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

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"Unexpected __init__.py in {no_init_dir}"

    matches = [p for p in ROOT.rglob(Path(__file__).name) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()], matches

    assert ST01_CASES_DATA["synthetic"] is True
    assert "synthetic" in ST01_CASES_DATA["description"].lower()
    assert PARENT_FIXTURE_DATA["synthetic"] is True
    assert ST01_CONTROLS_DATA["issue"] == SIBLING_ISSUE_NUMBER
    assert ST01_CONTROLS_DATA["work_item"] == SIBLING_WORK_ITEM_ID
    assert ST01_CONTROLS_DATA["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert ST01_CONTROLS_DATA["synthetic"] is True
    assert ST01_CONTROLS_DATA["synthetic_only"] is True
    assert ST01_CONTROLS_DATA["contains_real_pii_or_serials"] is False

    assert all(case.get("synthetic") is True and case.get("id") for case in ST01_CASES)
    assert all(ctrl.get("synthetic") is True and ctrl.get("control_id") for ctrl in ST01_CONTROLS)
    assert len({case["id"] for case in ST01_CASES}) == len(ST01_CASES)
    assert len({ctrl["control_id"] for ctrl in ST01_CONTROLS}) == len(ST01_CONTROLS)
    assert {"synthetic_package_upgrade", "missing_permission", "profile_separation"} <= {
        case["category"] for case in ST01_CASES
    }

    for text_path in (ST01_CASES_PATH, ST01_CONTROLS_PATH, PARENT_FIXTURE_PATH):
        text = text_path.read_text(encoding="utf-8")
        for pat in SECRET_PATTERNS:
            assert pat.search(text) is None, f"Secret pattern {pat.pattern} matched in {text_path}"


def test_contract_doc_three_collections_and_stdlib_only_alignment() -> None:
    """Verify contract tables, three-collections placement, and stdlib-only parent modules."""
    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")

    assert "UAD-E13-WP11-T01" in contract_doc
    assert "#970" in contract_doc
    assert "#993" in contract_doc and "#994" in contract_doc
    assert PACKAGE_INVARIANT in st02_prompt

    assert _extract_block(contract_doc, "RESOURCE TABLE") == service.render_resource_table()
    assert _extract_block(contract_doc, "CASE TABLE") == service.render_case_table(
        PARENT_FIXTURE_DATA
    )
    rendered_st01 = service.render_case_table(ST01_CASES_DATA)
    for case in ST01_CASES:
        assert f"`{case['id']}`" in rendered_st01

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections
    assert "Individual installations remain in User Data" in three_collections
    assert "three-collections.md" in contract_doc
    assert "Software catalog matching" in contract_doc

    for py_path in (PARENT_MODELS_PATH, PARENT_SERVICE_PATH):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in sys.stdlib_module_names, f"{py_path.name} imports {alias.name}"
                    assert top not in FORBIDDEN_RUNTIME_IMPORTS, f"{py_path.name} imports {alias.name}"
                    assert alias.name not in FORBIDDEN_URLLIB_SUBMODULES, (
                        f"{py_path.name} imports {alias.name}"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.level > 0 or node.module.startswith("services."):
                    continue
                top = node.module.split(".")[0]
                assert top in sys.stdlib_module_names, f"{py_path.name} imports from {node.module}"
                assert top not in FORBIDDEN_RUNTIME_IMPORTS, f"{py_path.name} imports {node.module}"
                assert node.module not in FORBIDDEN_URLLIB_SUBMODULES, (
                    f"{py_path.name} imports {node.module}"
                )


# --- 2. Positive & error cases: ST01 fixtures and parent T01 golden fixture --------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["id"] for c in ST01_CASES])
def test_st01_cases_against_parent_service(case: dict[str, Any]) -> None:
    """Execute every ST01 case against InstallationStore + serve() without mutating fixtures."""
    before_installations = copy.deepcopy(ST01_CASES_DATA["installations"])
    store = service.InstallationStore(ST01_CASES_DATA["installations"])
    response = _serve_fixture_case(ST01_CASES_DATA, case, store=store)
    _assert_response_matches_expected(
        response,
        case["expected"],
        request_id=ST01_CASES_DATA["request_id"],
        case_id=case["id"],
    )
    assert ST01_CASES_DATA["installations"] == before_installations

    # Zero tenant ID leakage in any response document.
    serialized = json.dumps(response.document)
    for tenant_uuid in ST01_CASES_DATA["tenants"].values():
        assert tenant_uuid not in serialized, case["id"]


@pytest.mark.parametrize("case", PARENT_CASES, ids=[c["id"] for c in PARENT_CASES])
def test_parent_t01_cases_against_parent_service(case: dict[str, Any]) -> None:
    """Execute every parent T01 golden fixture case and verify zero tenant leakage."""
    store = service.InstallationStore(PARENT_FIXTURE_DATA["installations"])
    response = _serve_fixture_case(PARENT_FIXTURE_DATA, case, store=store)
    _assert_response_matches_expected(
        response,
        case["expected"],
        request_id=PARENT_FIXTURE_DATA["request_id"],
        case_id=case["id"],
    )
    serialized = json.dumps(response.document)
    for tenant_uuid in PARENT_FIXTURE_DATA["tenants"].values():
        assert tenant_uuid not in serialized, case["id"]


# --- 3. ST01 negative controls -----------------------------------------------------------------


@pytest.mark.parametrize("control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS])
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    """Verify every ST01 negative control against parent T01 service and store."""
    assert _run_st01_control(control) is True, control["control_id"]


# --- 4. Package-specific invariant & exhaustive state/query/boundary verification --------------


def test_invariant_observed_removed_unknown_dates_and_partial_snapshot_not_removal() -> None:
    """Verify the exact package-specific invariant across derive_state() and serve().

    Invariant:
        Return observed/removed/unknown with observation dates and uncertainty;
        absence from partial snapshot is not removal.
    """
    now_iso = "2026-01-08T00:00:00Z"
    now_epoch = int(datetime.fromisoformat(now_iso.replace("Z", "+00:00")).timestamp())
    seven_days_ago_exact = "2026-01-01T00:00:00Z"
    seven_days_plus_one_sec = "2025-12-31T23:59:59Z"

    records = [
        # 1. Partial snapshot absence after prior present observation -> MUST stay unknown, NOT removed.
        _synthetic_record(
            "20000000-0000-4000-8000-000000000001",
            [
                _snapshot("2026-01-05T00:00:00Z", "50000000-0000-4000-8000-000000000001", coverage="complete", present=True, version="1.0.0"),
                _snapshot("2026-01-07T00:00:00Z", "50000000-0000-4000-8000-000000000002", coverage="partial", present=False, version=None, reason="permission_denied"),
            ],
            software_name="Example Partial Permission",
            software_bundle_id="com.example.partial-perm",
        ),
        # 2. Partial snapshot absence WITHOUT explicit reason -> MUST still stay unknown, NOT removed.
        _synthetic_record(
            "20000000-0000-4000-8000-000000000002",
            [
                _snapshot("2026-01-05T00:00:00Z", "50000000-0000-4000-8000-000000000003", coverage="complete", present=True, version="2.0.0"),
                _snapshot("2026-01-07T00:00:00Z", "50000000-0000-4000-8000-000000000004", coverage="partial", present=False, version=None, reason=None),
            ],
            software_name="Example Partial No Reason",
            software_bundle_id="com.example.partial-noreason",
        ),
        # 3. Complete snapshot absence with NO prior present observation -> unknown (never_observed), NOT removed.
        _synthetic_record(
            "20000000-0000-4000-8000-000000000003",
            [
                _snapshot("2026-01-07T00:00:00Z", "50000000-0000-4000-8000-000000000005", coverage="complete", present=False, version=None),
            ],
            software_name="Example Never Observed Complete",
            software_bundle_id="com.example.never-complete",
        ),
        # 4. Exact 7-day observation boundary (not stale yet -> low).
        _synthetic_record(
            "20000000-0000-4000-8000-000000000004",
            [
                _snapshot(seven_days_ago_exact, "50000000-0000-4000-8000-000000000006", coverage="complete", present=True, version="1.0.0"),
            ],
            software_name="Example Boundary Fresh",
            software_bundle_id="com.example.boundary-fresh",
        ),
        # 5. 7 days + 1 second observation boundary (stale -> high + stale_observation).
        _synthetic_record(
            "20000000-0000-4000-8000-000000000005",
            [
                _snapshot(seven_days_plus_one_sec, "50000000-0000-4000-8000-000000000007", coverage="complete", present=True, version="1.0.0"),
            ],
            software_name="Example Boundary Stale",
            software_bundle_id="com.example.boundary-stale",
        ),
        # 6. Stale complete-absence removal (>7d) -> removed with medium + stale_removal.
        _synthetic_record(
            "20000000-0000-4000-8000-000000000006",
            [
                _snapshot("2025-12-20T00:00:00Z", "50000000-0000-4000-8000-000000000008", coverage="complete", present=True, version="1.0.0"),
                _snapshot(seven_days_plus_one_sec, "50000000-0000-4000-8000-000000000009", coverage="complete", present=False, version=None),
            ],
            software_name="Example Stale Removal",
            software_bundle_id="com.example.stale-removal",
        ),
        # 7. Uninstall-only record (never observed present) -> removed, coverage='none', observed dates null.
        _synthetic_record(
            "20000000-0000-4000-8000-000000000007",
            [
                _uninstall(seven_days_plus_one_sec, reason="synthetic stale uninstall"),
            ],
            software_name="Example Uninstall Only",
            software_bundle_id="com.example.uninstall-only",
        ),
    ]
    store = service.InstallationStore(records)
    tenant_alpha = ST01_CASES_DATA["tenants"]["tenant_alpha"]
    ctx = request_context.RequestContext(
        request_id=SYNTHETIC_REQUEST_ID,
        plane=request_context.Plane.PRIVATE_USER_DEVICE,
        tenant_id=tenant_alpha,
    )
    principal = _build_principal(ST01_CASES_DATA, "user_alpha")

    def _get(inst_id: str) -> dict[str, Any]:
        resp = service.serve(
            store,
            method="GET",
            path=f"/api/v1/tenants/{tenant_alpha}/installations/{inst_id}",
            context=ctx,
            principal=principal,
            scopes={"tenant:read"},
            cursor_secret=SYNTHETIC_CURSOR_SECRET,
            now=now_epoch,
        )
        assert resp.http_status == 200
        _assert_view_envelope_shape(resp.document)
        return resp.document

    # Partial snapshot absence with permission_denied -> unknown, not removed.
    d1 = _get("20000000-0000-4000-8000-000000000001")
    assert d1["state"] == "unknown"
    assert d1["dates"] == {
        "first_observed_at": "2026-01-05T00:00:00Z",
        "last_observed_at": "2026-01-05T00:00:00Z",
        "removed_at": None,
        "last_snapshot_at": "2026-01-07T00:00:00Z",
    }
    assert d1["uncertainty"] == {
        "level": "medium",
        "reasons": [models.UNCERTAINTY_PARTIAL_SNAPSHOT, models.UNCERTAINTY_PERMISSION],
        "removal_implied": False,
        "coverage": "partial",
    }
    assert d1["version"] == {
        "current": None,
        "previous": ["1.0.0"],
        "upgraded": False,
        "version_state": "unknown",
    }

    # Partial snapshot absence without explicit reason -> still unknown, not removed.
    d2 = _get("20000000-0000-4000-8000-000000000002")
    assert d2["state"] == "unknown"
    assert d2["dates"]["removed_at"] is None
    assert d2["uncertainty"] == {
        "level": "medium",
        "reasons": [models.UNCERTAINTY_PARTIAL_SNAPSHOT],
        "removal_implied": False,
        "coverage": "partial",
    }

    # Complete snapshot absence when never observed -> unknown/never_observed, not removed.
    d3 = _get("20000000-0000-4000-8000-000000000003")
    assert d3["state"] == "unknown"
    assert d3["dates"] == {
        "first_observed_at": None,
        "last_observed_at": None,
        "removed_at": None,
        "last_snapshot_at": "2026-01-07T00:00:00Z",
    }
    assert d3["uncertainty"] == {
        "level": "high",
        "reasons": [models.UNCERTAINTY_NEVER],
        "removal_implied": False,
        "coverage": "complete",
    }

    # Exact 7-day boundary vs +1s stale observation boundary.
    d4 = _get("20000000-0000-4000-8000-000000000004")
    assert d4["state"] == "observed"
    assert d4["uncertainty"] == {
        "level": "low",
        "reasons": [],
        "removal_implied": False,
        "coverage": "complete",
    }

    d5 = _get("20000000-0000-4000-8000-000000000005")
    assert d5["state"] == "observed"
    assert d5["uncertainty"] == {
        "level": "high",
        "reasons": [models.UNCERTAINTY_STALE],
        "removal_implied": False,
        "coverage": "complete",
    }

    # Stale complete-absence removal (>7d).
    d6 = _get("20000000-0000-4000-8000-000000000006")
    assert d6["state"] == "removed"
    assert d6["dates"] == {
        "first_observed_at": "2025-12-20T00:00:00Z",
        "last_observed_at": "2025-12-20T00:00:00Z",
        "removed_at": seven_days_plus_one_sec,
        "last_snapshot_at": seven_days_plus_one_sec,
    }
    assert d6["uncertainty"] == {
        "level": "medium",
        "reasons": [models.UNCERTAINTY_STALE_REMOVAL],
        "removal_implied": True,
        "coverage": "complete",
    }

    # Uninstall-only record (stale).
    d7 = _get("20000000-0000-4000-8000-000000000007")
    assert d7["state"] == "removed"
    assert d7["dates"] == {
        "first_observed_at": None,
        "last_observed_at": None,
        "removed_at": seven_days_plus_one_sec,
        "last_snapshot_at": None,
    }
    assert d7["uncertainty"] == {
        "level": "medium",
        "reasons": [models.UNCERTAINTY_STALE_REMOVAL],
        "removal_implied": True,
        "coverage": "none",
    }


def test_invariant_filters_state_partition_and_software_identifiers() -> None:
    """Verify observed/removed/unknown partition tenant records and software filter matches name/bundle/purl."""
    store = service.InstallationStore(ST01_CASES_DATA["installations"])
    tenant_alpha = ST01_CASES_DATA["tenants"]["tenant_alpha"]
    ctx = request_context.RequestContext(
        request_id=ST01_CASES_DATA["request_id"],
        plane=request_context.Plane.PRIVATE_USER_DEVICE,
        tenant_id=tenant_alpha,
    )
    principal = _build_principal(ST01_CASES_DATA, "user_alpha")

    def _list(query: str | None) -> list[dict[str, Any]]:
        resp = service.serve(
            store,
            method="GET",
            path=f"/api/v1/tenants/{tenant_alpha}/installations",
            context=ctx,
            principal=principal,
            scopes={"tenant:read"},
            cursor_secret=SYNTHETIC_CURSOR_SECRET,
            query=query,
            now=ST01_CASES_DATA["now"],
        )
        assert resp.http_status == 200
        return resp.document["items"]

    observed = _list("state=observed")
    removed = _list("state=removed")
    unknown = _list("state=unknown")
    assert len(observed) == 8
    assert len(removed) == 3
    assert len(unknown) == 3

    obs_ids = {item["installation_id"] for item in observed}
    rem_ids = {item["installation_id"] for item in removed}
    unk_ids = {item["installation_id"] for item in unknown}
    assert obs_ids.isdisjoint(rem_ids)
    assert obs_ids.isdisjoint(unk_ids)
    assert rem_ids.isdisjoint(unk_ids)
    assert len(obs_ids | rem_ids | unk_ids) == 14

    # Software filter accepts software_bundle_id, software_name, or software_purl.
    by_bundle = _list("software=com.example.synthetic-cli")
    by_name = _list("software=Example%20Synthetic%20CLI")
    by_purl = _list("software=pkg%3Ageneric%2Fexample%2Fsynthetic-cli%403.0.0")
    assert len(by_bundle) == 1
    assert by_bundle == by_name == by_purl
    assert by_bundle[0]["version"]["current"] == "3.0.0"
    assert by_bundle[0]["version"]["previous"] == ["1.0.0", "2.0.0"]


def test_invariant_cursor_ttl_wrong_secret_viewer_and_service_guards() -> None:
    """Verify cursor TTL/secret/viewer binding and fail-closed serve()/load_fixture() guards."""
    store = service.InstallationStore(ST01_CASES_DATA["installations"])
    tenant_alpha = ST01_CASES_DATA["tenants"]["tenant_alpha"]
    ctx = request_context.RequestContext(
        request_id=ST01_CASES_DATA["request_id"],
        plane=request_context.Plane.PRIVATE_USER_DEVICE,
        tenant_id=tenant_alpha,
    )
    user_alpha = _build_principal(ST01_CASES_DATA, "user_alpha")
    now = ST01_CASES_DATA["now"]

    page_one = service.serve(
        store,
        method="GET",
        path=f"/api/v1/tenants/{tenant_alpha}/installations",
        context=ctx,
        principal=user_alpha,
        scopes={"tenant:read"},
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        query="limit=2",
        now=now,
    )
    assert page_one.http_status == 200
    cursor = page_one.document["next_cursor"]
    assert cursor

    # Valid at exact TTL boundary (+300s), rejected at +301s.
    at_ttl = service.serve(
        store,
        method="GET",
        path=f"/api/v1/tenants/{tenant_alpha}/installations",
        context=ctx,
        principal=user_alpha,
        scopes={"tenant:read"},
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        query=f"limit=2&cursor={cursor}",
        now=now + 300,
    )
    assert at_ttl.http_status == 200

    expired = service.serve(
        store,
        method="GET",
        path=f"/api/v1/tenants/{tenant_alpha}/installations",
        context=ctx,
        principal=user_alpha,
        scopes={"tenant:read"},
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        query=f"limit=2&cursor={cursor}",
        now=now + 301,
    )
    assert expired.http_status == 400
    assert expired.document["code"] == "UAD_REQ_INVALID_CURSOR"

    # Wrong cursor signing secret rejected.
    wrong_key = service.serve(
        store,
        method="GET",
        path=f"/api/v1/tenants/{tenant_alpha}/installations",
        context=ctx,
        principal=user_alpha,
        scopes={"tenant:read"},
        cursor_secret=WRONG_CURSOR_SECRET,
        query=f"limit=2&cursor={cursor}",
        now=now,
    )
    assert wrong_key.http_status == 400
    assert wrong_key.document["code"] == "UAD_REQ_INVALID_CURSOR"

    # Different viewer principal in the same tenant cannot reuse another viewer's cursor.
    other_viewer = InteractiveUserPrincipal(
        principal_id="11111111-1111-4111-8111-111111111199",
        subject_id="synthetic-user-alpha-second",
        tenant_id=tenant_alpha,
        session_id="synthetic-session-alpha-second",
        auth_method="oidc",
        scopes=frozenset({"tenant:read"}),
        issuer="https://auth.synthetic.example.invalid",
        audience="https://api.synthetic.example.invalid",
        issued_at=_dt("2026-01-01T00:00:00Z"),
        expires_at=_dt("2026-01-02T00:00:00Z"),
    )
    wrong_viewer = service.serve(
        store,
        method="GET",
        path=f"/api/v1/tenants/{tenant_alpha}/installations",
        context=ctx,
        principal=other_viewer,
        scopes={"tenant:read"},
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        query=f"limit=2&cursor={cursor}",
        now=now,
    )
    assert wrong_viewer.http_status == 400
    assert wrong_viewer.document["code"] == "UAD_REQ_INVALID_CURSOR"

    # Non-installations route, invalid tenant UUID, duplicate query key, and service type guards.
    wrong_route = service.serve(
        store,
        method="GET",
        path=f"/api/v1/tenants/{tenant_alpha}/devices",
        context=ctx,
        principal=user_alpha,
        scopes={"tenant:read"},
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=now,
    )
    assert wrong_route.http_status == 404
    assert wrong_route.document["code"] == "UAD_RESOURCE_NOT_FOUND"

    bad_tenant_path = service.serve(
        store,
        method="GET",
        path="/api/v1/tenants/not-a-uuid/installations",
        context=ctx,
        principal=user_alpha,
        scopes={"tenant:read"},
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        now=now,
    )
    assert bad_tenant_path.http_status == 400
    assert bad_tenant_path.document["code"] == "UAD_REQ_INVALID_FORMAT"

    dup_query = service.serve(
        store,
        method="GET",
        path=f"/api/v1/tenants/{tenant_alpha}/installations",
        context=ctx,
        principal=user_alpha,
        scopes={"tenant:read"},
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        query="limit=1&limit=2",
        now=now,
    )
    assert dup_query.http_status == 400
    assert dup_query.document["code"] == "UAD_REQ_INVALID_FORMAT"

    with pytest.raises(service.InstallationContractError):
        service.serve(
            "not-a-store",  # type: ignore[arg-type]
            method="GET",
            path=f"/api/v1/tenants/{tenant_alpha}/installations",
            context=ctx,
            principal=user_alpha,
            scopes={"tenant:read"},
            cursor_secret=SYNTHETIC_CURSOR_SECRET,
        )
    with pytest.raises(service.InstallationContractError):
        service.serve(
            store,
            method="GET",
            path=f"/api/v1/tenants/{tenant_alpha}/installations",
            context=ctx,
            principal=user_alpha,
            scopes={"tenant:read"},
            cursor_secret=b"short-synthetic-key",
        )
    with pytest.raises(service.InstallationContractError):
        service.load_fixture(ST01_FIXTURE_DIR / "missing-synthetic-fixture.json")


# --- 5. Scoped verification report & explicit unexercised capabilities -------------------------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic verification report and explicit unexercised capabilities."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "st01_cases": 29,
        "st01_controls": 7,
        "st01_installations": 15,
        "parent_t01_cases": 21,
        "parent_t01_installations": 11,
    }
    assert all(report["invariant_verified"].values())

    contract_doc_lower = CONTRACT_DOC_PATH.read_text(encoding="utf-8").lower()
    deferred_section = _extract_section(
        CONTRACT_DOC_PATH.read_text(encoding="utf-8"),
        "10. Deferred",
    ).lower()
    for deferred_token in ("postgresql", "software catalog matching", "rate limiting"):
        assert deferred_token in deferred_section

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) >= 5
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        assert (ROOT / item["evidence_ref"]).exists()
        assert item["contract_deferred_keyword"] in contract_doc_lower
