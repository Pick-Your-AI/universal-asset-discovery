"""Offline stdlib-only contract verification suite for UAD-E13-WP07-T01-ST02 (#986).

Executes all contract checks for ``docs/architecture/contracts/e13-07-enrollments-lifecycle.md``
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e13/enrollments/lifecycle/`` (#985), the parent T01 fixture
(``services/api/enrollments/lifecycle/enrollment-lifecycle-fixtures.json``), and
the parent T01 module (``services/api/enrollments/lifecycle/enrollment_lifecycle_service.py``
and ``enrollment_lifecycle_models.py``, #966).

Package-specific invariant:
    Store token digest only; grant binds to intended tenant/device and expiry;
    revoke prevents subsequent auth.

Python 3.12+ standard library only (plus pytest), 100% offline, synthetic data only.
"""

from __future__ import annotations

import ast
from dataclasses import FrozenInstanceError
from datetime import datetime
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

LIFECYCLE_DIR = ROOT / "services" / "api" / "enrollments" / "lifecycle"
LIFECYCLE_MODELS_PATH = LIFECYCLE_DIR / "enrollment_lifecycle_models.py"
LIFECYCLE_SERVICE_PATH = LIFECYCLE_DIR / "enrollment_lifecycle_service.py"
PARENT_FIXTURE_PATH = LIFECYCLE_DIR / "enrollment-lifecycle-fixtures.json"
PARENT_TESTS_PATH = LIFECYCLE_DIR / "test_api_enrollments_lifecycle.py"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "enrollments" / "lifecycle"
ST01_CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
ST01_CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
ST01_README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TESTS_PATH = ROOT / "tests" / "contracts" / "test_e13_wp07_st01_enrollment_apis.py"

DEVICE_ENROLLMENT_SCHEMA_PATH = (
    ROOT / "schemas" / "user-data" / "device-enrollment" / "device_enrollment.py"
)
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e13-07-enrollments-lifecycle.md"
)
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

INVARIANT_STATEMENT = (
    "Store token digest only; grant binds to intended tenant/device and expiry; "
    "revoke prevents subsequent auth."
)

SYNTHETIC_CURSOR_SECRET = b"synthetic-e13-wp07-st02-cursor-secret-32"
WRONG_CURSOR_SECRET = b"wrong-synthetic-e13-wp07-st02-secret-32b"
SYNTHETIC_REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-200000000986"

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
        "id": "postgresql-and-live-http-transport",
        "capability": "Live PostgreSQL user_data persistence and HTTP ASGI/WSGI transport",
        "boundary": "user_data DDL, SQL unique constraints, and HTTP server",
        "verified_offline": False,
        "reason": (
            "EnrollmentLifecycleStore runs in memory with threading.Lock; "
            "live PostgreSQL user_data tables and HTTP transport are unexercised."
        ),
        "contract_deferred_keyword": "no postgresql or live http transport",
    },
    {
        "id": "approval-consent-preview-and-re-enrollment-lineage",
        "capability": "Approval/consent preview flow and re-enrollment lineage API endpoints",
        "boundary": "E07 approval/re-enrollment workflow (#498/#499)",
        "verified_offline": False,
        "reason": (
            "E13-07 models single-use token issue, redeem, and revoke; "
            "consent preview and re-enrollment lineage remain in E07 schema layer."
        ),
        "contract_deferred_keyword": "approval/consent preview flow",
    },
    {
        "id": "post-enrollment-credential-rotation-and-collector-auth",
        "capability": "Post-enrollment collector credential rotation and bearer auth endpoint",
        "boundary": "E07 credential lifecycle (#1157) and E13-02 collector authentication",
        "verified_offline": False,
        "reason": (
            "Revoke blocks subsequent token redemption on POST /enrollments/redeem; "
            "subsequent collector-credential rotation/auth after enrollment (#1157) is adjacent work."
        ),
        "contract_deferred_keyword": "#1157",
    },
    {
        "id": "rate-limiting-and-audit-retention",
        "capability": "Rate-limiting enforcement and durable audit log persistence/retention",
        "boundary": "E13-19 rate limits and E14 audit retention",
        "verified_offline": False,
        "reason": (
            "Denials and transitions append to an in-memory audit list; "
            "rate-limit headers/quotas and E14 audit retention policies are unexercised."
        ),
        "contract_deferred_keyword": "rate limiting, audit persistence and retention",
    },
    {
        "id": "multi-process-distributed-race-locking",
        "capability": "Multi-process / multi-worker distributed lock contention on redeem",
        "boundary": "PostgreSQL row/transaction locking across API pods",
        "verified_offline": False,
        "reason": (
            "Atomic single-winner race redemption is verified via in-process threading.Barrier "
            "over threading.Lock; cross-process database locking is unexercised."
        ),
        "contract_deferred_keyword": "in-memory store with a real lock",
    },
)


def _load_lifecycle_package() -> Any:
    """Load services.api.enrollments.lifecycle with sys.modules pre-registration."""
    pkg_name = "services.api.enrollments.lifecycle"
    if pkg_name in sys.modules:
        return sys.modules[pkg_name]
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        LIFECYCLE_DIR / "__init__.py",
        submodule_search_locations=[str(LIFECYCLE_DIR)],
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load lifecycle package from {LIFECYCLE_DIR}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_load_lifecycle_package()

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    pagination,
    request_context,
)
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.enrollments.lifecycle import (  # noqa: E402
    enrollment_lifecycle_models as models,
    enrollment_lifecycle_service as service,
)
from services.api.isolation.tenant.tenant_scope import ScopeError  # noqa: E402
from services.api.organizations.membership.membership_service import (  # noqa: E402
    MembershipStore,
)

CONTRACT_DOC: str = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
THREE_COLLECTIONS_DOC: str = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
PARENT_TESTS_SRC: str = PARENT_TESTS_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE: dict[str, Any] = service.load_fixture(PARENT_FIXTURE_PATH)
ST01_CASES_DATA: dict[str, Any] = service.load_fixture(ST01_CASES_PATH)
ST01_CONTROLS_DATA: dict[str, Any] = json.loads(
    ST01_CONTROLS_PATH.read_text(encoding="utf-8")
)
ST01_CASES: list[dict[str, Any]] = ST01_CASES_DATA["cases"]
ST01_CONTROLS: list[dict[str, Any]] = ST01_CONTROLS_DATA["controls"]
PARENT_CASES: list[dict[str, Any]] = PARENT_FIXTURE["cases"]


@pytest.fixture(autouse=True)
def _forbid_live_network_and_subprocesses() -> Any:
    """Guarantee every verification test remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket, "socket", side_effect=AssertionError("offline contract suite: no sockets")
        ),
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
            subprocess, "Popen", side_effect=AssertionError("offline contract suite: no subprocess")
        ),
        unittest.mock.patch.object(
            subprocess, "run", side_effect=AssertionError("offline contract suite: no subprocess")
        ),
    ):
        yield


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _extract_section(doc: str, heading: str) -> str:
    pattern = rf"^## {re.escape(heading)}\n(.*?)(?=^## |\Z)"
    match = re.search(pattern, doc, re.M | re.S)
    assert match is not None, f"Missing section '## {heading}' in contract document"
    return match.group(1)


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _principal_from(fixture: dict[str, Any], name: str | None) -> Any:
    if name is None:
        return None
    raw = fixture["principals"][name]
    tenant_uuid = fixture["tenants"][raw["tenant_id"]]
    if raw.get("kind") == "collector":
        return CollectorServicePrincipal(
            principal_id=raw["principal_id"],
            collector_id=raw["collector_id"],
            device_id=raw["device_id"],
            tenant_id=tenant_uuid,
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
        tenant_id=tenant_uuid,
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        scopes=frozenset(raw["scopes"]),
        issuer=raw["issuer"],
        audience=raw["audience"],
        issued_at=_dt(raw["issued_at"]),
        expires_at=_dt(raw["expires_at"]),
    )


def _resolve_tokens(value: Any, tokens: dict[str, str]) -> Any:
    if isinstance(value, str):
        for name, token in tokens.items():
            value = value.replace("{" + name + "}", token)
        return value
    if isinstance(value, dict):
        return {k: _resolve_tokens(v, tokens) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_tokens(item, tokens) for item in value]
    return value


def _build_store(fixture: dict[str, Any]) -> service.EnrollmentLifecycleStore:
    tokens = fixture["seed_tokens"]
    records = []
    for raw in fixture["enrollments"]:
        rec = dict(raw)
        ref = rec.pop("token_ref")
        rec["token_digest"] = service.token_digest(tokens[ref])
        records.append(rec)
    issued = iter(
        [
            "uen_example_synthetic_st02_issued_0001",
            "uen_example_synthetic_st02_issued_0002",
            "uen_example_synthetic_st02_issued_0003",
            "uen_example_synthetic_st02_issued_0004",
        ]
    )
    return service.EnrollmentLifecycleStore(
        records,
        MembershipStore(fixture["memberships"]),
        token_factory=lambda: next(issued),
    )


def _make_context(
    fixture: dict[str, Any],
    context_tenant: str | None,
    *,
    plane: request_context.Plane = request_context.Plane.PRIVATE_USER_DEVICE,
) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=fixture["request_id"],
        plane=plane,
        tenant_id=fixture["tenants"][context_tenant] if context_tenant is not None else None,
    )


def _endpoint_path(
    fixture: dict[str, Any], path_tenant: str, op: str, target: str | None = None
) -> str:
    base = f"/api/v1/tenants/{fixture['tenants'][path_tenant]}/enrollments"
    if op == "redeem":
        return f"{base}/redeem"
    if op == "revoke":
        assert target is not None
        return f"{base}/{target}/revoke"
    if op == "get":
        assert target is not None
        return f"{base}/{target}"
    return base


def _assert_no_response_leaks(
    fixture: dict[str, Any],
    response: service.EnrollmentResponse,
    label: str,
    *,
    expect_token_shown: bool = False,
) -> None:
    serialized = json.dumps(response.document)
    for tenant_uuid in fixture["tenants"].values():
        assert tenant_uuid not in serialized, f"{label}: leaked tenant UUID {tenant_uuid}"
    for seed_token in fixture["seed_tokens"].values():
        assert seed_token not in serialized, f"{label}: leaked seed token"
    assert "token_digest" not in serialized, f"{label}: leaked token_digest"
    if not expect_token_shown:
        assert "uen_" not in serialized, f"{label}: unexpected token value in response"


def _assert_digest_only_store(
    fixture: dict[str, Any],
    store: service.EnrollmentLifecycleStore,
    extra_tokens: list[str] | None = None,
) -> None:
    snapshot = store.snapshot()
    serialized = json.dumps(snapshot)
    for token in list(fixture["seed_tokens"].values()) + list(extra_tokens or []):
        assert token not in serialized, "plaintext token persisted in store snapshot"
    for record in snapshot["records"]:
        assert record["token_digest"].startswith("sha256:")
        assert len(record["token_digest"]) == len("sha256:") + 64
        assert "token" not in {k for k in record if k != "token_digest"}


def _serve_fixture(
    fixture: dict[str, Any],
    store: service.EnrollmentLifecycleStore,
    *,
    method: str,
    path: str,
    context: request_context.RequestContext,
    principal: Any = None,
    query: Any = None,
    body: Any = None,
    now: int | None = None,
    expect_token_shown: bool = False,
) -> service.EnrollmentResponse:
    resolved_body = (
        _resolve_tokens(body, fixture["seed_tokens"]) if body is not None else None
    )
    response = service.serve(
        store,
        method=method,
        path=path,
        context=context,
        cursor_secret=SYNTHETIC_CURSOR_SECRET,
        principal=principal,
        query=query,
        body=resolved_body,
        now=fixture["now"] if now is None else now,
    )
    _assert_no_response_leaks(
        fixture, response, f"{method} {path}", expect_token_shown=expect_token_shown
    )
    return response


def build_contract_verification_report() -> dict[str, Any]:
    """Build deterministic scoped verification report for UAD-E13-WP07-T01-ST02."""
    return {
        "work_item": "UAD-E13-WP07-T01-ST02",
        "issue": 986,
        "parent_issue": 966,
        "sibling_fixture_issue": 985,
        "contract": "uad.e13.enrollments.lifecycle",
        "api_version": service.API_VERSION,
        "invariant": INVARIANT_STATEMENT,
        "exercised": {
            "st01_cases": len(ST01_CASES),
            "st01_negative_controls": len(ST01_CONTROLS),
            "parent_t01_cases": len(PARENT_CASES),
            "invariant_token_digest_only": True,
            "invariant_tenant_device_expiry_binding": True,
            "invariant_revoke_prevents_subsequent_auth": True,
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": [dict(item) for item in UNEXERCISED_CAPABILITIES],
    }


# --- 1. Contract doc, three-collections alignment, fixtures & stdlib purity --


def test_contract_doc_three_collections_and_artifact_integrity() -> None:
    for required_path in (
        LIFECYCLE_DIR,
        LIFECYCLE_MODELS_PATH,
        LIFECYCLE_SERVICE_PATH,
        PARENT_FIXTURE_PATH,
        PARENT_TESTS_PATH,
        ST01_FIXTURE_DIR,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
        ST01_TESTS_PATH,
        DEVICE_ENROLLMENT_SCHEMA_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required_path.exists(), f"Missing artifact: {required_path}"

    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ST01_FIXTURE_DIR / "__init__.py").exists()

    assert "UAD-E13-WP07-T01" in CONTRACT_DOC
    assert "#966" in CONTRACT_DOC
    assert "#985" in CONTRACT_DOC and "#986" in CONTRACT_DOC
    assert _extract_doc_block(CONTRACT_DOC, "RESOURCE TABLE") == service.render_resource_table()
    assert _extract_doc_block(CONTRACT_DOC, "CASE TABLE") == service.render_case_table(
        PARENT_FIXTURE
    )

    # Three-collections constraint: enrollments belong strictly to user_data.
    user_data_section = _extract_section(THREE_COLLECTIONS_DOC, "1. User Data Collection")
    hw_section = _extract_section(THREE_COLLECTIONS_DOC, "2. Universal Hardware Catalog")
    sw_section = _extract_section(THREE_COLLECTIONS_DOC, "3. Universal Software Catalog")
    assert "enrollments" in user_data_section.lower()
    assert "enrollment" not in hw_section.lower()
    assert "enrollment" not in sw_section.lower()

    # Fixture metadata and secret hygiene.
    assert PARENT_FIXTURE["synthetic"] is True
    assert ST01_CASES_DATA["synthetic"] is True
    assert ST01_CONTROLS_DATA["synthetic"] is True
    assert ST01_CONTROLS_DATA["synthetic_only"] is True
    assert ST01_CONTROLS_DATA["contains_real_pii_or_serials"] is False
    assert ST01_CONTROLS_DATA["issue"] == 985
    assert ST01_CONTROLS_DATA["work_item"] == "UAD-E13-WP07-T01-ST01"
    assert ST01_CONTROLS_DATA["parent_work_item"] == "UAD-E13-WP07-T01"
    assert all(case.get("synthetic") is True for case in ST01_CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in ST01_CONTROLS)

    for text_file in (
        PARENT_FIXTURE_PATH,
        ST01_CASES_PATH,
        ST01_CONTROLS_PATH,
        ST01_README_PATH,
    ):
        raw = text_file.read_text(encoding="utf-8")
        for rx in SECRET_PATTERNS:
            assert not rx.search(raw), f"{text_file.name}: matched {rx.pattern}"

    # Parent test file covers expected tests.
    for test_fn in (
        "test_fixture_cases",
        "test_seed_tokens_are_never_stored",
        "test_issued_token_is_shown_once_and_never_stored",
        "test_redeem_denials_are_identical",
        "test_revocation_prevents_redemption",
        "test_racing_redeem_has_exactly_one_winner",
        "test_cross_tenant_reads_and_revokes_are_404",
    ):
        assert f"def {test_fn}(" in PARENT_TESTS_SRC


def test_parent_lifecycle_modules_are_stdlib_only_and_network_free() -> None:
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
    }
    forbidden_calls = {"urlopen", "create_connection", "system", "popen"}
    for path in (LIFECYCLE_MODELS_PATH, LIFECYCLE_SERVICE_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name not in forbidden_modules
                    assert alias.name.split(".")[0] in sys.stdlib_module_names
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.level == 0:
                    top = node.module.split(".")[0]
                    assert node.module not in forbidden_modules
                    assert top in (set(sys.stdlib_module_names) | {"services"})
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    assert node.func.id not in forbidden_calls
                elif isinstance(node.func, ast.Attribute):
                    assert node.func.attr not in forbidden_calls


# --- 2. Sibling ST01 synthetic fixture cases (#985) -------------------------


@pytest.mark.parametrize("case", ST01_CASES, ids=[c["id"] for c in ST01_CASES])
def test_st01_fixture_cases_against_parent_service(case: dict[str, Any]) -> None:
    store = _build_store(ST01_CASES_DATA)
    op = case["op"]
    expected = case["expected"]

    if op == "redeem":
        resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "redeem"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            body=case["body"],
        )
        assert resp.http_status == expected["http_status"]
        assert resp.document["code"] == expected["code"]
        audit = store.snapshot()["audit"][-1]
        assert audit["action"] == expected["audit_action"]
        assert audit["detail"] == expected["audit_detail"]
        _assert_digest_only_store(ST01_CASES_DATA, store)

    elif op == "redeem_and_detail":
        redeem_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "redeem"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            body=case["body"],
        )
        assert redeem_resp.http_status == expected["redeem_http_status"]
        assert redeem_resp.document["code"] == expected["redeem_code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]

        detail_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="GET",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "get", case["target"]),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            principal=_principal_from(ST01_CASES_DATA, case["principal"]),
        )
        assert detail_resp.http_status == expected["detail_http_status"]
        assert detail_resp.document["status"] == expected["detail_status"]
        assert detail_resp.document["expired"] is expected["detail_expired"]
        assert detail_resp.document["token_storage"] == "digest_only"

    elif op == "issue_expire_reissue":
        issue_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "issue"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            principal=_principal_from(ST01_CASES_DATA, case["principal"]),
            body=case["issue_body"],
            expect_token_shown=True,
        )
        assert issue_resp.http_status == expected["issue_http_status"]
        token = issue_resp.document["token"]

        later = ST01_CASES_DATA["now"] + case["advance_seconds"]
        redeem_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "redeem"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            body={"token": token, "device_id": case["issue_body"]["device_id"]},
            now=later,
        )
        assert redeem_resp.http_status == expected["redeem_http_status"]
        assert redeem_resp.document["code"] == expected["redeem_code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]

        reissue_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "issue"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            principal=_principal_from(ST01_CASES_DATA, case["principal"]),
            body=case["issue_body"],
            now=later,
            expect_token_shown=True,
        )
        assert reissue_resp.http_status == expected["reissue_http_status"]
        new_token = reissue_resp.document["token"]
        assert new_token != token
        _assert_digest_only_store(ST01_CASES_DATA, store, [token, new_token])

    elif op == "race_store":
        token = _resolve_tokens(case["token"], ST01_CASES_DATA["seed_tokens"])
        tenant_id = ST01_CASES_DATA["tenants"][case["path_tenant"]]
        barrier = threading.Barrier(case["threads"])
        outcomes: list[str] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            try:
                store.redeem(
                    tenant_id=tenant_id,
                    token=token,
                    device_id=case["device_id"],
                    request_id=ST01_CASES_DATA["request_id"],
                    now=ST01_CASES_DATA["now"],
                )
                outcome = "won"
            except service.DEVICE_ENROLLMENT.EnrollmentDenied:
                outcome = "denied"
            with lock:
                outcomes.append(outcome)

        workers = [threading.Thread(target=worker) for _ in range(case["threads"])]
        for w in workers:
            w.start()
        for w in workers:
            w.join()

        assert outcomes.count("won") == expected["winners"]
        assert outcomes.count("denied") == expected["denials"]
        record = store.get(tenant_id, case["target"])
        assert record is not None and record.version == expected["final_version"]
        denied_events = [e for e in store.snapshot()["audit"] if e["action"] == "denied"]
        assert len(denied_events) == expected["denials"]
        assert all(e["detail"] == expected["denial_audit_detail"] for e in denied_events)
        _assert_digest_only_store(ST01_CASES_DATA, store)

    elif op == "race_http":
        tenant_id = ST01_CASES_DATA["tenants"][case["path_tenant"]]
        path = _endpoint_path(ST01_CASES_DATA, case["path_tenant"], "redeem")
        ctx = _make_context(ST01_CASES_DATA, case["context_tenant"])
        barrier = threading.Barrier(case["threads"])
        responses: list[service.EnrollmentResponse] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            resp = _serve_fixture(
                ST01_CASES_DATA,
                store,
                method="POST",
                path=path,
                context=ctx,
                body={"token": case["token"], "device_id": case["device_id"]},
            )
            with lock:
                responses.append(resp)

        workers = [threading.Thread(target=worker) for _ in range(case["threads"])]
        for w in workers:
            w.start()
        for w in workers:
            w.join()

        winners = [r for r in responses if r.http_status == expected["winner_http_status"]]
        denials = [r for r in responses if r.http_status == expected["denial_http_status"]]
        assert len(winners) == expected["winners"]
        assert len(denials) == expected["denials"]
        assert winners[0].document["enrollment"]["status"] == expected["winner_status"]
        assert all(r.document["code"] == expected["denial_code"] for r in denials)
        assert all(r.document == denials[0].document for r in denials[1:])
        record = store.get(tenant_id, case["target"])
        assert record is not None and record.version == 2
        _assert_digest_only_store(ST01_CASES_DATA, store)

    elif op == "redeem_double_use":
        first = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "redeem"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            body=case["body"],
        )
        assert first.http_status == expected["first_http_status"]
        assert first.document["enrollment"]["status"] == expected["first_status"]
        assert first.document["enrollment"]["version"] == expected["first_version"]
        assert first.document["device_binding"]["tenant_bound"] is expected["tenant_bound"]

        second = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "redeem"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            body=case["body"],
        )
        assert second.http_status == expected["second_http_status"]
        assert second.document["code"] == expected["second_code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["second_audit_detail"]
        record = store.get(ST01_CASES_DATA["tenants"][case["path_tenant"]], case["target"])
        assert record is not None and record.version == expected["first_version"]

    elif op == "revoke_then_redeem":
        revoke_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "revoke", case["target"]),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            principal=_principal_from(ST01_CASES_DATA, case["principal"]),
            body=case["revoke_body"],
        )
        assert revoke_resp.http_status == expected["revoke_http_status"]
        assert revoke_resp.document["enrollment"]["status"] == expected["revoke_status"]
        assert revoke_resp.document["enrollment"]["version"] == expected["revoke_version"]
        ev = revoke_resp.document["audit_event"]
        assert (ev is not None) is expected["audit_emitted"]
        assert ev["from_status"] == expected["audit_from_status"]
        assert ev["to_status"] == expected["audit_to_status"]

        redeem_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "redeem"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            body=case["redeem_body"],
        )
        assert redeem_resp.http_status == expected["redeem_http_status"]
        assert redeem_resp.document["code"] == expected["redeem_code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["redeem_audit_detail"]

    elif op == "revoke":
        resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "revoke", case["target"]),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            principal=_principal_from(ST01_CASES_DATA, case["principal"]),
            body=case["body"],
        )
        assert resp.http_status == expected["http_status"]
        assert resp.document["enrollment"]["status"] == expected["status"]
        assert resp.document["enrollment"]["version"] == expected["version"]
        has_audit = resp.document.get("audit_event") is not None
        assert has_audit is expected["audit"]
        if expected["audit"]:
            assert resp.document["audit_event"]["from_status"] == expected["from_status"]
            assert resp.document["audit_event"]["to_status"] == expected["to_status"]

    elif op == "issue":
        resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "issue"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            principal=_principal_from(ST01_CASES_DATA, case["principal"]),
            body=case["body"],
            expect_token_shown=True,
        )
        assert resp.http_status == expected["http_status"]
        assert ("token" in resp.document) is expected["token_shown"]
        assert resp.document["token_shown_once"] is expected["token_shown"]
        token = resp.document["token"]
        assert service.TOKEN_PATTERN.fullmatch(token)
        assert resp.document["enrollment"]["status"] == expected["status"]
        assert resp.document["enrollment"]["token_storage"] == expected["token_storage"]
        _assert_digest_only_store(ST01_CASES_DATA, store, [token])

    elif op == "issue_redeem_replay":
        issue_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "issue"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            principal=_principal_from(ST01_CASES_DATA, case["principal"]),
            body=case["body"],
            expect_token_shown=True,
        )
        assert issue_resp.http_status == expected["issue_http_status"]
        token = issue_resp.document["token"]
        enrollment_id = issue_resp.document["enrollment"]["enrollment_id"]

        redeem_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "redeem"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            body={"token": token, "device_id": case["body"]["device_id"]},
        )
        assert redeem_resp.http_status == expected["redeem_http_status"]
        assert redeem_resp.document["enrollment"]["status"] == expected["redeem_status"]

        replay_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "redeem"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            body={"token": token, "device_id": case["body"]["device_id"]},
        )
        assert replay_resp.http_status == expected["replay_http_status"]
        assert replay_resp.document["code"] == expected["replay_code"]

        detail_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="GET",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "get", enrollment_id),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            principal=_principal_from(ST01_CASES_DATA, case["principal"]),
        )
        assert detail_resp.http_status == expected["detail_http_status"]
        assert detail_resp.document["status"] == expected["detail_status"]
        assert detail_resp.document["token_storage"] == "digest_only"
        _assert_digest_only_store(ST01_CASES_DATA, store, [token])

    elif op == "list":
        resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="GET",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "list"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            principal=_principal_from(ST01_CASES_DATA, case["principal"]),
            query=case.get("query"),
        )
        assert resp.http_status == expected["http_status"]
        items = resp.document["items"]
        assert len(items) == expected["items"]
        assert all(item["token_storage"] == "digest_only" for item in items)
        if "enrollment_ids" in expected:
            assert [item["enrollment_id"] for item in items] == expected["enrollment_ids"]

    elif op == "pagination_check":
        page1 = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="GET",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "list"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            principal=_principal_from(ST01_CASES_DATA, case["principal"]),
            query=case["query"],
        )
        assert page1.http_status == expected["http_status"]
        assert len(page1.document["items"]) == expected["page1_items"]
        assert [i["enrollment_id"] for i in page1.document["items"]] == expected["page1_ids"]
        cursor = page1.document["next_cursor"]
        assert bool(cursor) is expected["next_cursor"]

        page2 = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="GET",
            path=_endpoint_path(ST01_CASES_DATA, case["path_tenant"], "list"),
            context=_make_context(ST01_CASES_DATA, case["context_tenant"]),
            principal=_principal_from(ST01_CASES_DATA, case["principal"]),
            query=f"{case['query']}&cursor={cursor}",
        )
        assert page2.http_status == expected["http_status"]
        assert len(page2.document["items"]) == expected["page2_items"]
        assert [i["enrollment_id"] for i in page2.document["items"]] == expected["page2_ids"]

    else:
        pytest.fail(f"Unsupported ST01 case op: {op!r}")


# --- 3. Sibling ST01 negative controls (#985) -------------------------------


@pytest.mark.parametrize(
    "control", ST01_CONTROLS, ids=[c["control_id"] for c in ST01_CONTROLS]
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    expected = control["expected"]
    assert expected["must_deny"] is True
    operation = control["operation"]

    if operation == "expired_redemption_matrix":
        store = _build_store(ST01_CASES_DATA)
        ctx = _make_context(ST01_CASES_DATA, control["context_tenant"])
        redeem_path = _endpoint_path(ST01_CASES_DATA, control["path_tenant"], "redeem")
        denial_docs = []

        for key in ("pre_expired", "boundary_expired"):
            target = control[key]
            before = store.get(
                ST01_CASES_DATA["tenants"][control["path_tenant"]], target["enrollment_id"]
            )
            resp = _serve_fixture(
                ST01_CASES_DATA,
                store,
                method="POST",
                path=redeem_path,
                context=ctx,
                body={"token": target["token"], "device_id": target["device_id"]},
            )
            assert resp.http_status == expected["http_status"]
            assert resp.document["code"] == expected["code"]
            assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]
            assert (
                store.get(
                    ST01_CASES_DATA["tenants"][control["path_tenant"]], target["enrollment_id"]
                )
                == before
            )
            denial_docs.append(resp.document)

        issued = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, control["path_tenant"], "issue"),
            context=ctx,
            principal=_principal_from(ST01_CASES_DATA, control["principal"]),
            body=control["fresh_issue"],
            expect_token_shown=True,
        )
        fresh_token = issued.document["token"]
        expired_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=redeem_path,
            context=ctx,
            body={"token": fresh_token, "device_id": control["fresh_issue"]["device_id"]},
            now=ST01_CASES_DATA["now"] + control["fresh_issue"]["ttl_seconds"],
        )
        assert expired_resp.http_status == expected["http_status"]
        assert expired_resp.document["code"] == expected["code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]
        denial_docs.append(expired_resp.document)
        assert all(doc == denial_docs[0] for doc in denial_docs[1:])
        _assert_digest_only_store(ST01_CASES_DATA, store, [fresh_token])

    elif operation == "double_use_matrix":
        store = _build_store(ST01_CASES_DATA)
        ctx = _make_context(ST01_CASES_DATA, control["context_tenant"])
        redeem_path = _endpoint_path(ST01_CASES_DATA, control["path_tenant"], "redeem")
        active = control["active_target"]
        tenant_uuid = ST01_CASES_DATA["tenants"][control["path_tenant"]]

        first = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=redeem_path,
            context=ctx,
            body={"token": active["token"], "device_id": active["device_id"]},
        )
        assert first.http_status == expected["first_http_status"]
        after_first = store.get(tenant_uuid, active["enrollment_id"])

        replay_active = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=redeem_path,
            context=ctx,
            body={"token": active["token"], "device_id": active["device_id"]},
        )
        assert replay_active.http_status == expected["replay_http_status"]
        assert replay_active.document["code"] == expected["code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]
        assert store.get(tenant_uuid, active["enrollment_id"]) == after_first

        pre = control["pre_redeemed_target"]
        pre_before = store.get(tenant_uuid, pre["enrollment_id"])
        replay_pre = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=redeem_path,
            context=ctx,
            body={"token": pre["token"], "device_id": pre["device_id"]},
        )
        assert replay_pre.http_status == expected["replay_http_status"]
        assert replay_pre.document["code"] == expected["code"]
        assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]
        assert store.get(tenant_uuid, pre["enrollment_id"]) == pre_before

    elif operation == "racing_redemption_control":
        store = _build_store(ST01_CASES_DATA)
        ctx = _make_context(ST01_CASES_DATA, control["context_tenant"])
        redeem_path = _endpoint_path(ST01_CASES_DATA, control["path_tenant"], "redeem")
        barrier = threading.Barrier(control["threads"])
        responses: list[service.EnrollmentResponse] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            resp = _serve_fixture(
                ST01_CASES_DATA,
                store,
                method="POST",
                path=redeem_path,
                context=ctx,
                body={"token": control["token"], "device_id": control["device_id"]},
            )
            with lock:
                responses.append(resp)

        workers = [threading.Thread(target=worker) for _ in range(control["threads"])]
        for w in workers:
            w.start()
        for w in workers:
            w.join()

        winners = [r for r in responses if r.http_status == 200]
        denials = [r for r in responses if r.http_status == expected["denial_http_status"]]
        assert len(winners) == expected["winners"]
        assert len(denials) == expected["denials"]
        assert all(r.document["code"] == expected["denial_code"] for r in denials)
        assert all(r.document == denials[0].document for r in denials[1:])
        denied_audit = [e for e in store.snapshot()["audit"] if e["action"] == "denied"]
        assert len(denied_audit) == expected["denials"]
        assert all(e["detail"] == expected["denial_audit_detail"] for e in denied_audit)

    elif operation == "revoke_negative_matrix":
        store = _build_store(ST01_CASES_DATA)
        ctx = _make_context(ST01_CASES_DATA, control["context_tenant"])
        principal = _principal_from(ST01_CASES_DATA, control["principal"])
        redeem_path = _endpoint_path(ST01_CASES_DATA, control["path_tenant"], "redeem")
        active = control["active_target"]

        revoke_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(
                ST01_CASES_DATA, control["path_tenant"], "revoke", active["enrollment_id"]
            ),
            context=ctx,
            principal=principal,
            body={"reason": "Synthetic negative control revocation"},
        )
        assert revoke_resp.http_status == 200

        for target in (active, control["pre_revoked_target"]):
            redeem_resp = _serve_fixture(
                ST01_CASES_DATA,
                store,
                method="POST",
                path=redeem_path,
                context=ctx,
                body={"token": target["token"], "device_id": target["device_id"]},
            )
            assert redeem_resp.http_status == expected["redeem_http_status"]
            assert redeem_resp.document["code"] == expected["redeem_code"]
            assert store.snapshot()["audit"][-1]["detail"] == expected["audit_detail"]

        foreign_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(
                ST01_CASES_DATA, control["path_tenant"], "revoke", control["foreign_enrollment_id"]
            ),
            context=ctx,
            principal=principal,
            body={"reason": "Synthetic cross-tenant revoke probe"},
        )
        unknown_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(
                ST01_CASES_DATA, control["path_tenant"], "revoke", control["unknown_enrollment_id"]
            ),
            context=ctx,
            principal=principal,
            body={"reason": "Synthetic unknown revoke probe"},
        )
        assert foreign_resp.http_status == unknown_resp.http_status == expected["not_found_http_status"]
        assert foreign_resp.document["code"] == expected["not_found_code"]
        assert foreign_resp.document == unknown_resp.document

    elif operation == "uniform_denial_matrix":
        store = _build_store(ST01_CASES_DATA)
        ctx = _make_context(ST01_CASES_DATA, control["context_tenant"])
        redeem_path = _endpoint_path(ST01_CASES_DATA, control["path_tenant"], "redeem")
        docs = []
        for probe in control["probes"]:
            resp = _serve_fixture(
                ST01_CASES_DATA,
                store,
                method="POST",
                path=redeem_path,
                context=ctx,
                body=probe["body"],
            )
            assert resp.http_status == expected["http_status"]
            assert resp.document["code"] == expected["code"]
            assert store.snapshot()["audit"][-1]["detail"] == probe["expected_reason"]
            docs.append(resp.document)
        assert all(doc == docs[0] for doc in docs[1:])

    elif operation == "rbac_and_auth_matrix":
        store = _build_store(ST01_CASES_DATA)
        ctx = _make_context(ST01_CASES_DATA, control["context_tenant"])
        audit_before = len(store.snapshot()["audit"])
        admin_calls = (
            ("POST", _endpoint_path(ST01_CASES_DATA, control["path_tenant"], "issue"), control["issue_body"]),
            ("GET", _endpoint_path(ST01_CASES_DATA, control["path_tenant"], "list"), None),
            ("GET", _endpoint_path(ST01_CASES_DATA, control["path_tenant"], "get", control["target"]), None),
            ("POST", _endpoint_path(ST01_CASES_DATA, control["path_tenant"], "revoke", control["target"]), control["revoke_body"]),
        )
        non_interactive = SimpleNamespace(tenant_id=ST01_CASES_DATA["tenants"][control["path_tenant"]])
        for bad_principal in (None, non_interactive):
            for method, path, body in admin_calls:
                resp = _serve_fixture(
                    ST01_CASES_DATA, store, method=method, path=path, context=ctx, principal=bad_principal, body=body
                )
                assert resp.http_status == expected["unauthenticated_http_status"]
                assert resp.document["code"] == expected["unauthenticated_code"]

        with pytest.raises(ScopeError):
            _serve_fixture(
                ST01_CASES_DATA,
                store,
                method="GET",
                path=_endpoint_path(ST01_CASES_DATA, control["path_tenant"], "list"),
                context=ctx,
                principal=object(),
            )

        for name in control["forbidden_principals"]:
            principal = _principal_from(ST01_CASES_DATA, name)
            for method, path, body in admin_calls:
                resp = _serve_fixture(
                    ST01_CASES_DATA, store, method=method, path=path, context=ctx, principal=principal, body=body
                )
                assert resp.http_status == expected["forbidden_http_status"]
                assert resp.document["code"] == expected["forbidden_code"]
        assert len(store.snapshot()["audit"]) == audit_before + expected["audit_events_added"]

    elif operation == "tenant_isolation_matrix":
        store = _build_store(ST01_CASES_DATA)
        principal = _principal_from(ST01_CASES_DATA, control["principal"])
        home = control["home_tenant"]
        other = control["other_tenant"]
        mismatch_responses = [
            _serve_fixture(
                ST01_CASES_DATA, store, method="GET", path=_endpoint_path(ST01_CASES_DATA, other, "list"),
                context=_make_context(ST01_CASES_DATA, home), principal=principal
            ),
            _serve_fixture(
                ST01_CASES_DATA, store, method="GET", path=_endpoint_path(ST01_CASES_DATA, home, "list"),
                context=_make_context(ST01_CASES_DATA, other), principal=principal
            ),
            _serve_fixture(
                ST01_CASES_DATA, store, method="GET", path=_endpoint_path(ST01_CASES_DATA, home, "list"),
                context=_make_context(ST01_CASES_DATA, None, plane=request_context.Plane.SHARED_CATALOG),
                principal=principal
            ),
            *(
                _serve_fixture(
                    ST01_CASES_DATA, store, method="GET", path=_endpoint_path(ST01_CASES_DATA, home, "list"),
                    context=_make_context(ST01_CASES_DATA, home), principal=principal, query=q
                )
                for q in control["override_queries"]
            ),
        ]
        for resp in mismatch_responses:
            assert resp.http_status == expected["mismatch_http_status"]
            assert resp.document["code"] == expected["mismatch_code"]

        cross_detail = _serve_fixture(
            ST01_CASES_DATA, store, method="GET",
            path=_endpoint_path(ST01_CASES_DATA, home, "get", control["cross_tenant_target"]),
            context=_make_context(ST01_CASES_DATA, home), principal=principal
        )
        unknown_detail = _serve_fixture(
            ST01_CASES_DATA, store, method="GET",
            path=_endpoint_path(ST01_CASES_DATA, home, "get", control["unknown_target"]),
            context=_make_context(ST01_CASES_DATA, home), principal=principal
        )
        assert cross_detail.http_status == unknown_detail.http_status == expected["not_found_http_status"]
        assert cross_detail.document["code"] == expected["not_found_code"]
        assert cross_detail.document == unknown_detail.document

    elif operation == "validation_and_conflict_matrix":
        store = _build_store(ST01_CASES_DATA)
        ctx = _make_context(ST01_CASES_DATA, control["context_tenant"])
        principal = _principal_from(ST01_CASES_DATA, control["principal"])

        conflict = _serve_fixture(
            ST01_CASES_DATA, store, method="POST",
            path=_endpoint_path(ST01_CASES_DATA, control["path_tenant"], "issue"),
            context=ctx, principal=principal, body=control["duplicate_issue_body"]
        )
        assert conflict.http_status == expected["conflict_http_status"]
        assert conflict.document["code"] == expected["conflict_code"]

        for bad_issue in control["invalid_issue_bodies"]:
            resp = _serve_fixture(
                ST01_CASES_DATA, store, method="POST",
                path=_endpoint_path(ST01_CASES_DATA, control["path_tenant"], "issue"),
                context=ctx, principal=principal, body=bad_issue
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

        for bad_redeem in control["invalid_redeem_bodies"]:
            resp = _serve_fixture(
                ST01_CASES_DATA, store, method="POST",
                path=_endpoint_path(ST01_CASES_DATA, control["path_tenant"], "redeem"),
                context=ctx, body=bad_redeem
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

        for bad_revoke in control["invalid_revoke_bodies"]:
            resp = _serve_fixture(
                ST01_CASES_DATA, store, method="POST",
                path=_endpoint_path(ST01_CASES_DATA, control["path_tenant"], "revoke", control["active_target"]),
                context=ctx, principal=principal, body=bad_revoke
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

        for forbidden_q in control["forbidden_queries"]:
            resp = _serve_fixture(
                ST01_CASES_DATA, store, method="GET",
                path=_endpoint_path(ST01_CASES_DATA, control["path_tenant"], "list"),
                context=ctx, principal=principal, query=forbidden_q
            )
            assert resp.http_status == expected["forbidden_http_status"]
            assert resp.document["code"] == expected["forbidden_code"]

        for bad_q in control["invalid_queries"]:
            resp = _serve_fixture(
                ST01_CASES_DATA, store, method="GET",
                path=_endpoint_path(ST01_CASES_DATA, control["path_tenant"], "list"),
                context=ctx, principal=principal, query=bad_q
            )
            assert resp.http_status == expected["invalid_http_status"]
            assert resp.document["code"] == expected["invalid_code"]

    elif operation == "cursor_binding_matrix":
        store = _build_store(ST01_CASES_DATA)
        ctx = _make_context(ST01_CASES_DATA, control["context_tenant"])
        list_path = _endpoint_path(ST01_CASES_DATA, control["path_tenant"], "list")
        owner = _principal_from(ST01_CASES_DATA, control["owner_principal"])
        admin = _principal_from(ST01_CASES_DATA, control["admin_principal"])

        page1 = _serve_fixture(
            ST01_CASES_DATA, store, method="GET", path=list_path, context=ctx, principal=owner, query="limit=1"
        )
        cursor = page1.document["next_cursor"]
        assert isinstance(cursor, str) and cursor

        for query_str, viewer in (
            (f"limit=1&cursor={control['malformed_cursor']}", owner),
            (f"limit=1&cursor={cursor}", admin),
            (f"limit=1&status=issued&cursor={cursor}", owner),
        ):
            resp = _serve_fixture(
                ST01_CASES_DATA, store, method="GET", path=list_path, context=ctx, principal=viewer, query=query_str
            )
            assert resp.http_status == expected["invalid_cursor_http_status"]
            assert resp.document["code"] == expected["invalid_cursor_code"]

        oversized = _serve_fixture(
            ST01_CASES_DATA, store, method="GET", path=list_path, context=ctx, principal=owner,
            query="limit=1&cursor=" + ("a" * (service.MAX_CURSOR_LENGTH + 1)),
        )
        assert oversized.http_status == expected["oversized_http_status"]
        assert oversized.document["code"] == expected["oversized_code"]

        tampered = cursor[:-1] + ("A" if cursor[-1] != "A" else "B")
        for tok, tid in (
            (tampered, ST01_CASES_DATA["tenants"][control["path_tenant"]]),
            (cursor, ST01_CASES_DATA["tenants"][control["other_tenant"]]),
        ):
            with pytest.raises(api_errors.ContractValidationError) as exc_info:
                pagination.decode_cursor(
                    tok,
                    SYNTHETIC_CURSOR_SECRET,
                    resource=f"enrollments:viewer={owner.principal_id}",
                    tenant_id=tid,
                    now=ST01_CASES_DATA["now"],
                )
            assert exc_info.value.code == expected["invalid_cursor_code"]

    elif operation == "store_and_fixture_validation":
        base = dict(ST01_CASES_DATA["enrollments"][0])
        ref = base.pop("token_ref")
        base["token_digest"] = service.token_digest(ST01_CASES_DATA["seed_tokens"][ref])

        bad_batches = (
            [base, base],
            [base, {**base, "enrollment_id": "e0000000-0000-4000-8000-000000000099"}],
            [{**base, "token_digest": "uen_example_synthetic_raw_not_hashed_0001"}],
            [{**base, "collector_type": "invalid_collector"}],
            [{**base, "version": 0}],
            [{**base, "expires_at": "2025-12-31T00:00:00Z"}],
        )
        for batch in bad_batches:
            with pytest.raises(service.EnrollmentContractError):
                service.EnrollmentLifecycleStore(batch, MembershipStore(ST01_CASES_DATA["memberships"]))

        with tempfile.TemporaryDirectory() as tmpdir:
            for payload in (
                {"synthetic": False},
                {k: v for k, v in ST01_CASES_DATA.items() if k != "seed_tokens"},
                {**ST01_CASES_DATA, "cases": [ST01_CASES[0], ST01_CASES[0]]},
            ):
                p = Path(tmpdir) / "bad_fixture.json"
                p.write_text(json.dumps(payload), encoding="utf-8")
                with pytest.raises(service.EnrollmentContractError):
                    service.load_fixture(p)
    else:
        pytest.fail(f"Unsupported ST01 control operation: {operation!r}")


# --- 4. Parent T01 fixture cross-check (#966) -------------------------------


@pytest.mark.parametrize("case", PARENT_CASES, ids=[c["id"] for c in PARENT_CASES])
def test_parent_t01_fixture_cases_also_pass(case: dict[str, Any]) -> None:
    store = _build_store(PARENT_FIXTURE)
    expected = case["expected"]

    if case["op"] == "race":
        token = _resolve_tokens(case["token"], PARENT_FIXTURE["seed_tokens"])
        tenant_id = PARENT_FIXTURE["tenants"][case["path_tenant"]]
        barrier = threading.Barrier(case["threads"])
        outcomes: list[str] = []
        lock = threading.Lock()

        def worker() -> None:
            barrier.wait()
            try:
                store.redeem(
                    tenant_id=tenant_id,
                    token=token,
                    device_id=case["device_id"],
                    request_id=PARENT_FIXTURE["request_id"],
                    now=PARENT_FIXTURE["now"],
                )
                outcome = "won"
            except service.DEVICE_ENROLLMENT.EnrollmentDenied:
                outcome = "denied"
            with lock:
                outcomes.append(outcome)

        workers = [threading.Thread(target=worker) for _ in range(case["threads"])]
        for w in workers:
            w.start()
        for w in workers:
            w.join()

        assert {"winners": outcomes.count("won"), "denials": outcomes.count("denied")} == expected
        _assert_digest_only_store(PARENT_FIXTURE, store)
        return

    method = "GET" if case["op"] in {"list", "get"} else "POST"
    path = _endpoint_path(PARENT_FIXTURE, case["path_tenant"], case["op"], case.get("target"))
    ctx = _make_context(PARENT_FIXTURE, case["context_tenant"])
    principal = _principal_from(PARENT_FIXTURE, case.get("principal"))
    expect_token = bool(expected.get("token_shown"))

    resp = _serve_fixture(
        PARENT_FIXTURE,
        store,
        method=method,
        path=path,
        context=ctx,
        principal=principal,
        query=case.get("query"),
        body=case.get("body"),
        expect_token_shown=expect_token,
    )
    if case.get("repeat"):
        resp = _serve_fixture(
            PARENT_FIXTURE,
            store,
            method=method,
            path=path,
            context=ctx,
            principal=principal,
            query=case.get("query"),
            body=case.get("body"),
            expect_token_shown=expect_token,
        )

    assert resp.http_status == expected["http_status"]
    if expected.get("code"):
        assert resp.document.get("code") == expected["code"]
    if "status" in expected:
        assert resp.document["enrollment"]["status"] == expected["status"]
    if "items" in expected:
        assert len(resp.document["items"]) == expected["items"]
    if "next_cursor" in expected:
        assert bool(resp.document["next_cursor"]) is expected["next_cursor"]
    if "token_shown" in expected:
        assert ("token" in resp.document) is expected["token_shown"]
        assert resp.document.get("token_shown_once") is expected["token_shown"]
    if "audit" in expected:
        assert (resp.document.get("audit_event") is not None) is expected["audit"]


# --- 5. Package-specific invariant verification -----------------------------


def test_invariant_store_token_digest_only_and_e07_hash_parity() -> None:
    """Invariant clause 1: Store token digest only (never plaintext)."""
    # Boundary validation on token format: "uen_" + 16..128 URL-safe chars.
    min_token = "uen_" + ("a" * 16)
    max_token = "uen_" + ("B9_-" * 32)  # 128 chars after uen_
    assert len(max_token) == 4 + 128

    for valid_tok in (min_token, max_token):
        digest = service.token_digest(valid_tok)
        expected_digest = "sha256:" + hashlib.sha256(valid_tok.encode("utf-8")).hexdigest()
        assert digest == expected_digest
        assert digest == service.DEVICE_ENROLLMENT.marker_hash(valid_tok)

    for invalid_tok in (
        "uen_" + ("a" * 15),
        "uen_" + ("a" * 129),
        "bad_" + ("a" * 20),
        "uen_invalid+char_0001",
        "",
        12345,
    ):
        with pytest.raises(service.EnrollmentContractError):
            service.token_digest(invalid_tok)  # type: ignore[arg-type]

    # Issued token appears once in 201 and never in store snapshot, detail, or list.
    store = _build_store(ST01_CASES_DATA)
    ctx = _make_context(ST01_CASES_DATA, "tenant_alpha")
    admin = _principal_from(ST01_CASES_DATA, "admin_alpha")
    fresh_device = ST01_CASES_DATA["devices"]["device_fresh_9"]

    issued = _serve_fixture(
        ST01_CASES_DATA,
        store,
        method="POST",
        path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "issue"),
        context=ctx,
        principal=admin,
        body={"device_id": fresh_device, "collector_type": "osquery", "ttl_seconds": 300},
        expect_token_shown=True,
    )
    assert issued.http_status == 201
    token = issued.document["token"]
    enrollment_id = issued.document["enrollment"]["enrollment_id"]
    assert issued.document["token_shown_once"] is True
    assert issued.document["enrollment"]["token_storage"] == "digest_only"

    _assert_digest_only_store(ST01_CASES_DATA, store, [token])
    stored_rec = store.get(ST01_CASES_DATA["tenants"]["tenant_alpha"], enrollment_id)
    assert stored_rec is not None
    assert stored_rec.token_digest == service.token_digest(token)

    detail = _serve_fixture(
        ST01_CASES_DATA,
        store,
        method="GET",
        path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "get", enrollment_id),
        context=ctx,
        principal=admin,
    )
    listed = _serve_fixture(
        ST01_CASES_DATA,
        store,
        method="GET",
        path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "list"),
        context=ctx,
        principal=admin,
    )
    for view_doc in (detail.document, listed.document):
        dumped = json.dumps(view_doc)
        assert token not in dumped
        assert stored_rec.token_digest not in dumped
        assert "token_digest" not in dumped


def test_invariant_grant_binds_to_tenant_device_and_expiry() -> None:
    """Invariant clause 2: Grant binds to intended tenant/device and expiry."""
    store = _build_store(ST01_CASES_DATA)
    now = ST01_CASES_DATA["now"]
    alpha_uuid = ST01_CASES_DATA["tenants"]["tenant_alpha"]
    ctx_alpha = _make_context(ST01_CASES_DATA, "tenant_alpha")
    ctx_beta = _make_context(ST01_CASES_DATA, "tenant_beta")
    admin_alpha = _principal_from(ST01_CASES_DATA, "admin_alpha")
    admin_beta = _principal_from(ST01_CASES_DATA, "admin_beta")
    target_device = ST01_CASES_DATA["devices"]["device_fresh_9"]
    wrong_device = ST01_CASES_DATA["devices"]["device_active_1"]

    # TTL bounds: 60..900 allowed; 59, 901, bool rejected.
    assert service.MIN_TOKEN_TTL_SECONDS == 60
    assert service.MAX_TOKEN_TTL_SECONDS == service.DEVICE_ENROLLMENT.MAX_MARKER_TTL_SECONDS == 900
    for bad_ttl in (59, 901, False, True):
        bad_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "issue"),
            context=ctx_alpha,
            principal=admin_alpha,
            body={"device_id": target_device, "collector_type": "osquery", "ttl_seconds": bad_ttl},
        )
        assert bad_resp.http_status == 400
        assert bad_resp.document["code"] == "UAD_REQ_INVALID_FORMAT"

    # Issue minimum-TTL (60s) grant in tenant_alpha for target_device.
    issue_alpha = _serve_fixture(
        ST01_CASES_DATA,
        store,
        method="POST",
        path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "issue"),
        context=ctx_alpha,
        principal=admin_alpha,
        body={"device_id": target_device, "collector_type": "osquery", "ttl_seconds": 60},
        expect_token_shown=True,
    )
    assert issue_alpha.http_status == 201
    token_alpha = issue_alpha.document["token"]
    enrollment_id_alpha = issue_alpha.document["enrollment"]["enrollment_id"]

    # Active grant blocks duplicate issue in same tenant (409), NOT in tenant_beta (201).
    dup_alpha = _serve_fixture(
        ST01_CASES_DATA,
        store,
        method="POST",
        path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "issue"),
        context=ctx_alpha,
        principal=admin_alpha,
        body={"device_id": target_device, "collector_type": "osquery", "ttl_seconds": 900},
    )
    assert dup_alpha.http_status == 409
    assert dup_alpha.document["code"] == "UAD_CONFLICT"

    issue_beta = _serve_fixture(
        ST01_CASES_DATA,
        store,
        method="POST",
        path=_endpoint_path(ST01_CASES_DATA, "tenant_beta", "issue"),
        context=ctx_beta,
        principal=admin_beta,
        body={"device_id": target_device, "collector_type": "osquery", "ttl_seconds": 900},
        expect_token_shown=True,
    )
    assert issue_beta.http_status == 201
    token_beta = issue_beta.document["token"]

    # Wrong tenant or wrong device is denied (401) and does NOT consume the valid grant.
    wrong_tenant_redeem = _serve_fixture(
        ST01_CASES_DATA,
        store,
        method="POST",
        path=_endpoint_path(ST01_CASES_DATA, "tenant_beta", "redeem"),
        context=ctx_beta,
        body={"token": token_alpha, "device_id": target_device},
        now=now + 10,
    )
    assert wrong_tenant_redeem.http_status == 401
    assert wrong_tenant_redeem.document["code"] == "UAD_AUTH_UNAUTHENTICATED"
    assert store.snapshot()["audit"][-1]["detail"] == "wrong_tenant"

    wrong_device_redeem = _serve_fixture(
        ST01_CASES_DATA,
        store,
        method="POST",
        path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "redeem"),
        context=ctx_alpha,
        body={"token": token_alpha, "device_id": wrong_device},
        now=now + 10,
    )
    assert wrong_device_redeem.http_status == 401
    assert wrong_device_redeem.document["code"] == "UAD_AUTH_UNAUTHENTICATED"
    assert store.snapshot()["audit"][-1]["detail"] == "device_mismatch"
    assert wrong_tenant_redeem.document == wrong_device_redeem.document

    # Grant is still issued and succeeds for the intended tenant + device at expires_at - 1.
    ok_redeem = _serve_fixture(
        ST01_CASES_DATA,
        store,
        method="POST",
        path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "redeem"),
        context=ctx_alpha,
        body={"token": token_alpha, "device_id": target_device},
        now=now + 59,
    )
    assert ok_redeem.http_status == 200
    assert ok_redeem.document["enrollment"]["enrollment_id"] == enrollment_id_alpha
    assert ok_redeem.document["enrollment"]["status"] == "redeemed"
    assert ok_redeem.document["device_binding"] == {
        "device_id": target_device,
        "tenant_bound": True,
    }
    rec = store.get(alpha_uuid, enrollment_id_alpha)
    assert rec is not None and rec.redeemed_device_id == target_device

    # token_beta expires at now + 900 (fails at exact boundary now + 900, succeeds nowhere after).
    beta_expired = _serve_fixture(
        ST01_CASES_DATA,
        store,
        method="POST",
        path=_endpoint_path(ST01_CASES_DATA, "tenant_beta", "redeem"),
        context=ctx_beta,
        body={"token": token_beta, "device_id": target_device},
        now=now + 900,
    )
    assert beta_expired.http_status == 401
    assert beta_expired.document["code"] == "UAD_AUTH_UNAUTHENTICATED"
    assert store.snapshot()["audit"][-1]["detail"] == "expired"


def test_invariant_revoke_prevents_subsequent_auth_across_states() -> None:
    """Invariant clause 3: Revoke is terminal, audited, and prevents subsequent auth."""
    store = _build_store(ST01_CASES_DATA)
    now = ST01_CASES_DATA["now"]
    ctx = _make_context(ST01_CASES_DATA, "tenant_alpha")
    owner = _principal_from(ST01_CASES_DATA, "owner_alpha")
    redeem_path = _endpoint_path(ST01_CASES_DATA, "tenant_alpha", "redeem")

    # Reason length boundaries: 3..200 allowed; 2 and 201 rejected.
    target_id = "e0000000-0000-4000-8000-000000000001"
    for bad_reason in ("ab", "x" * 201):
        resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "revoke", target_id),
            context=ctx,
            principal=owner,
            body={"reason": bad_reason},
        )
        assert resp.http_status == 400
        assert resp.document["code"] == "UAD_REQ_INVALID_FORMAT"

    # Revoking active, redeemed, and expired grants all transition to revoked and block subsequent auth.
    transitions = (
        ("e0000000-0000-4000-8000-000000000001", "valid_active", "device_active_1", "issued", "abc"),
        ("e0000000-0000-4000-8000-000000000006", "redeemed", "device_redeemed_6", "redeemed", "r" * 200),
        ("e0000000-0000-4000-8000-000000000005", "expired", "device_expired_5", "expired", "Synthetic expired cleanup"),
    )
    for enrollment_id, token_ref, device_key, expected_from, reason in transitions:
        revoke_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "revoke", enrollment_id),
            context=ctx,
            principal=owner,
            body={"reason": reason},
        )
        assert revoke_resp.http_status == 200
        assert revoke_resp.document["enrollment"]["status"] == "revoked"
        ev = revoke_resp.document["audit_event"]
        assert ev is not None
        assert ev["from_status"] == expected_from
        assert ev["to_status"] == "revoked"
        assert ev["detail"] == reason

        stored_ev = store._audit[-1]
        assert isinstance(stored_ev, models.EnrollmentAuditEvent)
        with pytest.raises(FrozenInstanceError):
            stored_ev.to_status = "issued"  # type: ignore[misc]

        # Idempotent second revoke returns 200 with audit_event=None and unchanged version.
        version_after_revoke = revoke_resp.document["enrollment"]["version"]
        idem_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "revoke", enrollment_id),
            context=ctx,
            principal=owner,
            body={"reason": reason},
        )
        assert idem_resp.http_status == 200
        assert idem_resp.document["audit_event"] is None
        assert idem_resp.document["enrollment"]["version"] == version_after_revoke

        # Subsequent redemption is always denied with detail="revoked".
        redeem_resp = _serve_fixture(
            ST01_CASES_DATA,
            store,
            method="POST",
            path=redeem_path,
            context=ctx,
            body={
                "token": f"{{{token_ref}}}",
                "device_id": ST01_CASES_DATA["devices"][device_key],
            },
            now=now,
        )
        assert redeem_resp.http_status == 401
        assert redeem_resp.document["code"] == "UAD_AUTH_UNAUTHENTICATED"
        assert store.snapshot()["audit"][-1]["detail"] == "revoked"

    # After revoking device_active_1, issuing a new enrollment for device_active_1 succeeds.
    reissue = _serve_fixture(
        ST01_CASES_DATA,
        store,
        method="POST",
        path=_endpoint_path(ST01_CASES_DATA, "tenant_alpha", "issue"),
        context=ctx,
        principal=owner,
        body={
            "device_id": ST01_CASES_DATA["devices"]["device_active_1"],
            "collector_type": "osquery",
            "ttl_seconds": 300,
        },
        expect_token_shown=True,
    )
    assert reissue.http_status == 201
    assert reissue.document["enrollment"]["status"] == "issued"
    assert reissue.document["enrollment"]["enrollment_id"] != "e0000000-0000-4000-8000-000000000001"


# --- 6. Scoped verification report & explicit unexercised capabilities ------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_contract_verification_report()
    assert report["work_item"] == "UAD-E13-WP07-T01-ST02"
    assert report["issue"] == 986
    assert report["parent_issue"] == 966
    assert report["sibling_fixture_issue"] == 985
    assert report["api_version"] == service.API_VERSION
    assert report["invariant"] == INVARIANT_STATEMENT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False

    assert report["exercised"] == {
        "st01_cases": 18,
        "st01_negative_controls": 10,
        "parent_t01_cases": 24,
        "invariant_token_digest_only": True,
        "invariant_tenant_device_expiry_binding": True,
        "invariant_revoke_prevents_subsequent_auth": True,
    }

    deferred_section = _extract_section(CONTRACT_DOC, "10. Deferred").lower()
    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES)
    assert len({entry["id"] for entry in unexercised}) == len(unexercised)
    for entry in unexercised:
        assert entry["verified_offline"] is False
        assert entry["capability"]
        assert entry["boundary"]
        assert entry["reason"]
        assert entry["contract_deferred_keyword"] in deferred_section
