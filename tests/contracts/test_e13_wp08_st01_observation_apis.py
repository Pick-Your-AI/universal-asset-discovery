"""Offline contract tests for UAD-E13-WP08-T01-ST01 (#987).

Exercises every synthetic case and negative control at
``tests/fixtures/uad/e13/observations/resources/`` against the parent T01 module
(``services/api/observations/resources/observation_read_service.py`` and
``observation_read_models.py``), covering synthetic missing, unauthorized,
redacted observation, and mixed-success receipt scenarios. Python 3.12+ stdlib
only, 100% offline, synthetic data only.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import datetime
import json
from pathlib import Path
import sys
import tempfile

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
from services.api.observations.resources import (  # noqa: E402
    observation_read_models as models,
    observation_read_service as service,
)

FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "observations" / "resources"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = (
    ROOT / "docs" / "architecture" / "contracts" / "e13-08-observations-resources.md"
)

SECRET = b"synthetic-e13-observation-cursor-secret-32"

CASES_DATA = service.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
CASES = CASES_DATA["cases"]
CONTROLS = {ctrl["control_id"]: ctrl for ctrl in CONTROLS_DATA["controls"]}


def _dt(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _tenant(name: str) -> str:
    return CASES_DATA["tenants"][name]


def _principal(name: str | None):
    if name is None:
        return None
    raw = CASES_DATA["principals"][name]
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            principal_id=raw["principal_id"],
            collector_id=raw["collector_id"],
            device_id=CASES_DATA["devices"][raw["device_id"]],
            tenant_id=_tenant(raw["tenant_id"]),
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
        tenant_id=_tenant(raw["tenant_id"]),
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        scopes=frozenset(raw["scopes"]),
        issuer=raw["issuer"],
        audience=raw["audience"],
        issued_at=_dt(raw["issued_at"]),
        expires_at=_dt(raw["expires_at"]),
    )


def _path(case: dict) -> str:
    tenant = _tenant(case["path_tenant"])
    op = case["op"]
    if op == "unknown":
        return case["path"].format(tenant_id=tenant)
    base = f"/api/v1/tenants/{tenant}/observations"
    if op == "get_observation":
        subject_id = CASES_DATA["subjects"].get(case["subject"], case["subject"])
        return f"{base}/{subject_id}"
    if op == "list_receipts":
        return f"{base}/receipts"
    if op == "get_receipt":
        subject_id = CASES_DATA["subjects"].get(case["subject"], case["subject"])
        return f"{base}/receipts/{subject_id}"
    return base


def _context(
    tenant_name: str | None,
    *,
    plane: request_context.Plane = request_context.Plane.PRIVATE_USER_DEVICE,
) -> request_context.RequestContext:
    return request_context.RequestContext(
        request_id=CASES_DATA["request_id"],
        plane=plane,
        tenant_id=_tenant(tenant_name) if tenant_name is not None else None,
    )


def _store() -> service.ObservationReadStore:
    return service.ObservationReadStore(
        CASES_DATA["observations"], CASES_DATA["receipts"]
    )


def _assert_no_tenant_or_raw_leak(response: models.ReadResponse, label: str) -> None:
    serialized = json.dumps(response.document)
    for tenant_uuid in CASES_DATA["tenants"].values():
        assert tenant_uuid not in serialized, f"{label}: leaked tenant_id {tenant_uuid}"
    raw_ctrl = CONTROLS["NC-OBS-004-RAW-EVIDENCE-AND-EXECUTION-FORBIDDEN"]
    for token in raw_ctrl["forbidden_plaintext_tokens"]:
        assert token not in serialized, f"{label}: leaked raw token {token}"


def _serve(
    store: service.ObservationReadStore,
    *,
    method: str,
    path: str,
    context: request_context.RequestContext,
    principal,
    scopes: frozenset[str] | set[str] | None = None,
    query=None,
    now: int | None = None,
) -> models.ReadResponse:
    if scopes is None:
        scopes = principal.scopes if principal is not None else frozenset()
    response = service.serve(
        store,
        method=method,
        path=path,
        context=context,
        principal=principal,
        scopes=scopes,
        secret=SECRET,
        query=query,
        now=CASES_DATA["now"] if now is None else now,
    )
    _assert_no_tenant_or_raw_leak(response, f"{method} {path}")
    return response


def test_fixture_layout_and_synthetic_labeling() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()

    assert CASES_DATA["synthetic"] is True
    assert "synthetic" in CASES_DATA["description"].lower()
    assert CONTROLS_DATA["issue"] == 987
    assert CONTROLS_DATA["work_item"] == "UAD-E13-WP08-T01-ST01"
    assert CONTROLS_DATA["parent_work_item"] == "UAD-E13-WP08-T01"
    assert CONTROLS_DATA["synthetic"] is True
    assert CONTROLS_DATA["synthetic_only"] is True
    assert CONTROLS_DATA["contains_real_pii_or_serials"] is False

    assert all(case.get("synthetic") is True for case in CASES)
    assert all(ctrl.get("synthetic") is True for ctrl in CONTROLS_DATA["controls"])
    assert len({case["id"] for case in CASES}) == len(CASES)
    assert len({ctrl["control_id"] for ctrl in CONTROLS_DATA["controls"]}) == len(
        CONTROLS_DATA["controls"]
    )

    required_categories = {
        "redacted_observation",
        "mixed_success_receipt",
        "missing_resource",
        "unauthorized_access",
        "pagination_and_validation",
    }
    assert required_categories <= {case["category"] for case in CASES}
    assert required_categories <= {
        ctrl["category"] for ctrl in CONTROLS_DATA["controls"]
    }
    assert models.QUALITY_STATES == frozenset(
        {"observed", "partial", "unknown", "conflicting"}
    )
    assert models.RECEIPT_RECORD_STATUSES == frozenset(
        {"accepted", "duplicate", "conflict", "rejected"}
    )


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_observation_fixture_cases(case: dict) -> None:
    store = _store()
    principal = _principal(case.get("principal"))
    scopes = (
        set(case["scopes"])
        if "scopes" in case
        else (set(principal.scopes) if principal is not None else set())
    )
    response = _serve(
        store,
        method=case.get("method", "GET"),
        path=_path(case),
        context=_context(case["context_tenant"]),
        principal=principal,
        scopes=scopes,
        query=case.get("query"),
    )
    expected = case["expected"]
    doc = response.document

    assert response.http_status == expected["http_status"], case["id"]
    if expected["http_status"] >= 400:
        assert response.headers["Content-Type"] == api_errors.PROBLEM_MEDIA_TYPE
        assert doc.get("code") == expected["code"], case["id"]
    else:
        assert response.headers["Content-Type"] == "application/json"

    if "items" in expected:
        assert len(doc["items"]) == expected["items"], case["id"]
    if "ordered_ids" in expected:
        assert [item["observation_id"] for item in doc["items"]] == expected[
            "ordered_ids"
        ], case["id"]
    if "next_cursor" in expected:
        assert bool(doc["next_cursor"]) is expected["next_cursor"], case["id"]
    if "observed_at" in expected:
        assert doc["timestamps"]["observed_at"] == expected["observed_at"], case["id"]
    if "observed_at_status" in expected:
        assert (
            doc["timestamps"]["observed_at_status"] == expected["observed_at_status"]
        ), case["id"]
    if "quality_state" in expected:
        assert doc["quality"]["state"] == expected["quality_state"], case["id"]
    if "value_display" in expected:
        assert doc["value_display"] == expected["value_display"], case["id"]
    if "raw_disposition" in expected:
        assert doc["raw_evidence"]["disposition"] == expected["raw_disposition"], case[
            "id"
        ]
    if "raw_present" in expected:
        assert doc["raw_evidence"]["raw_present"] is expected["raw_present"], case["id"]
    if "redacted_field_count" in expected:
        assert (
            doc["raw_evidence"]["redacted_field_count"]
            == expected["redacted_field_count"]
        ), case["id"]
    if "catalog_resolved" in expected:
        assert doc["catalog_match"]["resolved"] is expected["catalog_resolved"], case[
            "id"
        ]
    if "mixed_success" in expected:
        assert doc["mixed_success"] is expected["mixed_success"], case["id"]


def test_redacted_observation_and_mixed_receipt_structures() -> None:
    store = _store()
    principal = _principal("user_alpha")
    ctx = _context("tenant_alpha")
    base = f"/api/v1/tenants/{_tenant('tenant_alpha')}/observations"

    obs_resp = _serve(
        store,
        method="GET",
        path=f"{base}/{CASES_DATA['subjects']['obs_observed_redacted']}",
        context=ctx,
        principal=principal,
    )
    assert obs_resp.http_status == 200
    obs_doc = obs_resp.document
    assert obs_doc["record_kind"] == "normalized_observation"
    assert obs_doc["source"] == {
        "source_id": "1a000000-0000-4000-8000-000000000001",
        "source_record_id": "synthetic-record-1",
        "source_namespace": "osquery",
        "collector_version": "osquery-integration-1",
        "schema_version": "1.0.0",
    }
    assert obs_doc["quality"] == {
        "state": "observed",
        "reasons": [],
        "verified": True,
        "unverified": False,
        "conflicting": False,
        "coerced": False,
    }
    assert obs_doc["raw_evidence"]["disposition"] == "redacted"
    assert obs_doc["raw_evidence"]["raw_present"] is True
    assert obs_doc["raw_evidence"]["redacted_field_count"] == 3
    assert "asynchronous" in obs_doc["raw_evidence"]["reason"]

    rec_resp = _serve(
        store,
        method="GET",
        path=f"{base}/receipts/{CASES_DATA['subjects']['rec_mixed']}",
        context=ctx,
        principal=principal,
    )
    assert rec_resp.http_status == 200
    rec_doc = rec_resp.document
    assert rec_doc["record_kind"] == "ingest_receipt"
    assert rec_doc["counts"] == {
        "accepted": 1,
        "duplicate": 1,
        "conflict": 1,
        "rejected": 1,
    }
    assert rec_doc["mixed_success"] is True
    assert [r["status"] for r in rec_doc["records"]] == [
        "accepted",
        "duplicate",
        "conflict",
        "rejected",
    ]
    assert rec_doc["records"][3]["observation_id"] is None
    assert rec_doc["records"][3]["errors"] == ["synthetic_malformed_envelope"]
    assert rec_doc["capabilities"] == service.CAPABILITIES
    assert rec_doc["capabilities"]["read_only"] is True
    assert rec_doc["capabilities"]["synchronous_collector_execution"] is False
    assert rec_doc["capabilities"]["raw_evidence"] == "asynchronous_export_only"
    assert rec_doc["capabilities"]["actions"] == []


def test_negative_control_missing_and_cross_tenant_indistinguishable() -> None:
    ctrl = CONTROLS["NC-OBS-001-MISSING-AND-CROSS-TENANT-INDISTINGUISHABLE"]
    store = _store()
    principal = _principal(ctrl["principal"])
    ctx = _context(ctrl["context_tenant"])
    base = f"/api/v1/tenants/{_tenant(ctrl['path_tenant'])}/observations"

    obs_cross = _serve(
        store,
        method="GET",
        path=f"{base}/{CASES_DATA['subjects'][ctrl['observation_cross_tenant']]}",
        context=ctx,
        principal=principal,
    )
    obs_missing = _serve(
        store,
        method="GET",
        path=f"{base}/{CASES_DATA['subjects'][ctrl['observation_missing']]}",
        context=ctx,
        principal=principal,
    )
    assert obs_cross.http_status == obs_missing.http_status == ctrl["expected"]["http_status"]
    assert obs_cross.document == obs_missing.document
    assert obs_cross.document["code"] == ctrl["expected"]["code"]

    rec_cross = _serve(
        store,
        method="GET",
        path=f"{base}/receipts/{CASES_DATA['subjects'][ctrl['receipt_cross_tenant']]}",
        context=ctx,
        principal=principal,
    )
    rec_missing = _serve(
        store,
        method="GET",
        path=f"{base}/receipts/{CASES_DATA['subjects'][ctrl['receipt_missing']]}",
        context=ctx,
        principal=principal,
    )
    rec_malformed = _serve(
        store,
        method="GET",
        path=f"{base}/receipts/{ctrl['malformed_receipt_id']}",
        context=ctx,
        principal=principal,
    )
    assert rec_cross.http_status == rec_missing.http_status == rec_malformed.http_status == 404
    assert rec_cross.document == rec_missing.document == rec_malformed.document
    assert rec_cross.document["code"] == ctrl["expected"]["code"]


def test_negative_control_unauthorized_callers_and_methods() -> None:
    ctrl = CONTROLS["NC-OBS-002-UNAUTHORIZED-CALLERS-AND-METHODS"]
    store = _store()
    ctx = _context(ctrl["context_tenant"])
    base = f"/api/v1/tenants/{_tenant(ctrl['path_tenant'])}/observations"

    for bad_principal in (None, "not-a-principal-object"):
        resp = _serve(
            store,
            method="GET",
            path=base,
            context=ctx,
            principal=bad_principal,
            scopes=set(),
        )
        assert resp.http_status == ctrl["expected"]["unauthenticated_status"]
        assert resp.document["code"] == ctrl["expected"]["unauthenticated_code"]

    collector = _principal("collector_alpha")
    for collector_scopes in ({"ingest:write"}, {"tenant:read"}):
        resp = _serve(
            store,
            method="GET",
            path=base,
            context=ctx,
            principal=collector,
            scopes=collector_scopes,
        )
        assert resp.http_status == ctrl["expected"]["forbidden_status"]
        assert resp.document["code"] == ctrl["expected"]["forbidden_code"]

    no_scope = _principal("user_alpha_no_scope")
    resp = _serve(
        store,
        method="GET",
        path=base,
        context=ctx,
        principal=no_scope,
        scopes=set(),
    )
    assert resp.http_status == ctrl["expected"]["forbidden_status"]
    assert resp.document["code"] == ctrl["expected"]["forbidden_code"]

    user_alpha = _principal("user_alpha")
    for method in ctrl["write_methods"]:
        for path in (base, f"{base}/receipts"):
            resp = _serve(
                store,
                method=method,
                path=path,
                context=ctx,
                principal=user_alpha,
            )
            assert resp.http_status == ctrl["expected"]["forbidden_status"]
            assert resp.document["code"] == ctrl["expected"]["forbidden_code"]


def test_negative_control_tenant_isolation_and_plane_boundary() -> None:
    ctrl = CONTROLS["NC-OBS-003-TENANT-ISOLATION-AND-PLANE-BOUNDARY"]
    store = _store()
    principal = _principal(ctrl["principal"])
    base_alpha = f"/api/v1/tenants/{_tenant('tenant_alpha')}/observations"
    base_beta = f"/api/v1/tenants/{_tenant('tenant_beta')}/observations"

    mismatch_cases = [
        (base_beta, _context("tenant_alpha"), None),
        (base_alpha, _context("tenant_beta"), None),
        (
            base_alpha,
            _context(None, plane=request_context.Plane.SHARED_CATALOG),
            None,
        ),
        *[
            (base_alpha, _context("tenant_alpha"), query)
            for query in ctrl["override_queries"]
        ],
    ]
    for path, ctx, query in mismatch_cases:
        resp = _serve(
            store,
            method="GET",
            path=path,
            context=ctx,
            principal=principal,
            query=query,
        )
        assert resp.http_status == ctrl["expected"]["http_status"]
        assert resp.document["code"] == ctrl["expected"]["code"]

    with pytest.raises(api_errors.ContractValidationError) as missing_tenant_err:
        _context(None, plane=request_context.Plane.PRIVATE_USER_DEVICE)
    assert missing_tenant_err.value.code == "UAD_REQ_INVALID_FORMAT"

    with pytest.raises(api_errors.ContractValidationError) as shared_tenant_err:
        _context("tenant_alpha", plane=request_context.Plane.SHARED_CATALOG)
    assert shared_tenant_err.value.code == "UAD_AUTH_TENANT_MISMATCH"


def test_negative_control_raw_evidence_and_execution_forbidden() -> None:
    ctrl = CONTROLS["NC-OBS-004-RAW-EVIDENCE-AND-EXECUTION-FORBIDDEN"]
    store = _store()
    principal = _principal(ctrl["principal"])
    ctx = _context(ctrl["context_tenant"])
    base = f"/api/v1/tenants/{_tenant(ctrl['path_tenant'])}/observations"

    for query in ctrl["forbidden_queries"]:
        for path in (base, f"{base}/receipts"):
            resp = _serve(
                store,
                method="GET",
                path=path,
                context=ctx,
                principal=principal,
                query=query,
            )
            assert resp.http_status == ctrl["expected"]["http_status"], query
            assert resp.document["code"] == ctrl["expected"]["code"], query


def test_negative_control_no_coercion_or_timestamp_invention() -> None:
    ctrl = CONTROLS["NC-OBS-005-NO-COERCION-OR-TIMESTAMP-INVENTION"]
    store = _store()
    principal = _principal(ctrl["principal"])
    ctx = _context(ctrl["context_tenant"])
    base = f"/api/v1/tenants/{_tenant(ctrl['path_tenant'])}/observations"

    conflicting = _serve(
        store,
        method="GET",
        path=f"{base}/{CASES_DATA['subjects'][ctrl['conflicting_subject']]}",
        context=ctx,
        principal=principal,
    ).document
    assert conflicting["quality"]["state"] == "conflicting"
    assert conflicting["quality"]["conflicting"] is True
    assert conflicting["quality"]["coerced"] is ctrl["expected"]["conflicting_coerced"]
    assert conflicting["value_display"] is ctrl["expected"]["conflicting_value_display"]
    assert conflicting["normalized_facts"]["memory_bytes"]["candidates"] == [
        17179869184,
        34359738368,
    ]

    unknown_time_id = CASES_DATA["subjects"][ctrl["unknown_time_subject"]]
    stored = store.observation(unknown_time_id)
    assert stored is not None
    assert stored.observed_at is None
    unknown_time = _serve(
        store,
        method="GET",
        path=f"{base}/{unknown_time_id}",
        context=ctx,
        principal=principal,
    ).document
    assert unknown_time["timestamps"]["observed_at"] is ctrl["expected"]["observed_at"]
    assert (
        unknown_time["timestamps"]["observed_at_status"]
        == ctrl["expected"]["observed_at_status"]
    )
    assert unknown_time["timestamps"]["ingested_at"] == stored.ingested_at
    assert unknown_time["timestamps"]["ordering"] == "ingested_at"


def test_negative_control_cursor_scope_expiry_and_tamper() -> None:
    ctrl = CONTROLS["NC-OBS-006-CURSOR-SCOPE-EXPIRY-AND-TAMPER"]
    store = _store()
    principal = _principal(ctrl["principal"])
    ctx = _context(ctrl["context_tenant"])
    base = f"/api/v1/tenants/{_tenant(ctrl['path_tenant'])}/observations"

    seen_ids: list[str] = []
    cursor = None
    while True:
        query = "limit=2" if cursor is None else f"limit=2&cursor={cursor}"
        page = _serve(
            store,
            method="GET",
            path=base,
            context=ctx,
            principal=principal,
            query=query,
        )
        assert page.http_status == 200
        seen_ids.extend(item["observation_id"] for item in page.document["items"])
        cursor = page.document["next_cursor"]
        if cursor is None:
            break
    assert len(seen_ids) == 5
    assert len(set(seen_ids)) == 5

    first_page = _serve(
        store,
        method="GET",
        path=base,
        context=ctx,
        principal=principal,
        query="limit=1",
    )
    valid_cursor = first_page.document["next_cursor"]
    assert valid_cursor

    foreign_cursor = pagination.encode_cursor(
        pagination.CursorPosition(
            resource="observations",
            tenant_id=_tenant("tenant_beta"),
            last_key=CASES_DATA["subjects"]["obs_observed_redacted"],
            direction="next",
            issued_at=CASES_DATA["now"],
        ),
        SECRET,
    )
    stale_cursor = pagination.encode_cursor(
        pagination.CursorPosition(
            resource="observations",
            tenant_id=_tenant("tenant_alpha"),
            last_key=CASES_DATA["subjects"]["missing_observation"],
            direction="next",
            issued_at=CASES_DATA["now"],
        ),
        SECRET,
    )
    receipt_page = _serve(
        store,
        method="GET",
        path=f"{base}/receipts",
        context=ctx,
        principal=principal,
        query="limit=1",
    )
    receipt_cursor = receipt_page.document["next_cursor"]
    assert receipt_cursor

    tampered = valid_cursor[:-1] + ("A" if valid_cursor[-1] != "A" else "B")

    invalid_cursor_attempts = [
        (base, f"cursor={foreign_cursor}", CASES_DATA["now"]),
        (base, f"source=osquery&cursor={valid_cursor}", CASES_DATA["now"]),
        (base, f"cursor={receipt_cursor}", CASES_DATA["now"]),
        (base, f"cursor={tampered}", CASES_DATA["now"]),
        (base, f"cursor={stale_cursor}", CASES_DATA["now"]),
        (
            base,
            f"cursor={valid_cursor}",
            CASES_DATA["now"] + pagination.DEFAULT_CURSOR_TTL_SECONDS + 1,
        ),
    ]
    for path, query, now in invalid_cursor_attempts:
        resp = _serve(
            store,
            method="GET",
            path=path,
            context=ctx,
            principal=principal,
            query=query,
            now=now,
        )
        assert resp.http_status == ctrl["expected"]["http_status"], query
        assert resp.document["code"] == ctrl["expected"]["code"], query


def test_negative_control_query_and_route_validation() -> None:
    ctrl = CONTROLS["NC-OBS-007-QUERY-AND-ROUTE-VALIDATION"]
    store = _store()
    principal = _principal(ctrl["principal"])
    ctx = _context(ctrl["context_tenant"])
    base = f"/api/v1/tenants/{_tenant(ctrl['path_tenant'])}/observations"

    for query in ctrl["invalid_observation_queries"]:
        resp = _serve(
            store,
            method="GET",
            path=base,
            context=ctx,
            principal=principal,
            query=query,
        )
        assert resp.http_status == ctrl["expected"]["http_status"], query
        assert resp.document["code"] == ctrl["expected"]["code"], query

    detail_path = f"{base}/{CASES_DATA['subjects']['obs_observed_redacted']}"
    for query in ctrl["invalid_detail_queries"]:
        resp = _serve(
            store,
            method="GET",
            path=detail_path,
            context=ctx,
            principal=principal,
            query=query,
        )
        assert resp.http_status == ctrl["expected"]["http_status"], query
        assert resp.document["code"] == ctrl["expected"]["code"], query

    for path in ctrl["invalid_paths"]:
        resp = _serve(
            store,
            method="GET",
            path=path,
            context=ctx,
            principal=principal,
        )
        assert resp.http_status == ctrl["expected"]["http_status"], path
        assert resp.document["code"] == ctrl["expected"]["code"], path

    unknown_root = _serve(
        store,
        method="GET",
        path=f"/api/v1/tenants/{_tenant('tenant_alpha')}/unknown",
        context=ctx,
        principal=principal,
    )
    assert unknown_root.http_status == 404
    assert unknown_root.document["code"] == "UAD_RESOURCE_NOT_FOUND"


def test_negative_control_store_and_fixture_integrity() -> None:
    obs_base = CASES_DATA["observations"][0]
    rec_base = CASES_DATA["receipts"][0]

    bad_store_inputs = [
        ([obs_base, obs_base], []),
        ([{**obs_base, "observed_at": "not-a-timestamp"}], []),
        ([{**obs_base, "match_confidence": 0.5}], []),
        ([{**obs_base, "catalog_id": "e0000000-0000-4000-8000-000000000001", "match_confidence": 1.5}], []),
        ([{**obs_base, "quality_state": "guessed"}], []),
        ([], [rec_base, rec_base]),
        (
            [obs_base],
            [
                {
                    **rec_base,
                    "counts": {
                        "accepted": 4,
                        "duplicate": 0,
                        "conflict": 0,
                        "rejected": 0,
                    },
                }
            ],
        ),
        (
            [obs_base],
            [
                {
                    **rec_base,
                    "counts": {
                        "accepted": 0,
                        "duplicate": 0,
                        "conflict": 0,
                        "rejected": 1,
                    },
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

    with tempfile.TemporaryDirectory() as directory:
        bad_synth = Path(directory) / "non_synthetic.json"
        bad_synth.write_text(
            json.dumps({**CASES_DATA, "synthetic": False}), encoding="utf-8"
        )
        with pytest.raises(service.ObservationContractError):
            service.load_fixture(bad_synth)

        bad_keys = Path(directory) / "missing_keys.json"
        trimmed = {k: v for k, v in CASES_DATA.items() if k != "receipts"}
        bad_keys.write_text(json.dumps(trimmed), encoding="utf-8")
        with pytest.raises(service.ObservationContractError):
            service.load_fixture(bad_keys)

    store = _store()
    record = store.observation(CASES_DATA["subjects"]["obs_observed_redacted"])
    receipt = store.receipt(CASES_DATA["subjects"]["rec_mixed"])
    assert record is not None and receipt is not None
    with pytest.raises(FrozenInstanceError):
        record.quality_state = "partial"  # type: ignore[misc]
    with pytest.raises(FrozenInstanceError):
        receipt.batch_version = "2.0.0"  # type: ignore[misc]
