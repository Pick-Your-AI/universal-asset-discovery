"""Tests for the E13-08 observation and receipt read resources.

Stdlib-only; runs under the repository's pytest command. All tenants, devices
and observations are synthetic.
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.architecture.contracts import (  # noqa: E402
    pagination,
    request_context,
)
from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    InteractiveUserPrincipal,
)
from services.api.observations.resources import (  # noqa: E402
    observation_read_service as service,
)

FIXTURE_PATH = HERE / "fixtures.json"
DOC_PATH = ROOT / "docs/architecture/contracts/e13-08-observations-resources.md"
SECRET = b"synthetic-observation-read-cursor-key"
REQUEST_ID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"


def _fixture():
    document = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert document["synthetic"] is True
    for name in (
        "request_id",
        "now",
        "tenants",
        "devices",
        "subjects",
        "principals",
        "observations",
        "receipts",
        "cases",
    ):
        assert name in document, name
    ids = [case["id"] for case in document["cases"]]
    assert len(set(ids)) == len(ids)
    return document


def _tenant(fixture, name):
    return fixture["tenants"][name]


def _dt(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _principal(fixture, name):
    if name is None:
        return None
    raw = fixture["principals"][name]
    if raw["kind"] == "collector":
        return CollectorServicePrincipal(
            principal_id=raw["principal_id"],
            collector_id=raw["collector_id"],
            device_id=fixture["devices"][raw["device_id"]],
            tenant_id=_tenant(fixture, raw["tenant_id"]),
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
        tenant_id=_tenant(fixture, raw["tenant_id"]),
        session_id=raw["session_id"],
        auth_method=raw["auth_method"],
        scopes=frozenset(raw["scopes"]),
        issuer=raw["issuer"],
        audience=raw["audience"],
        issued_at=_dt(raw["issued_at"]),
        expires_at=_dt(raw["expires_at"]),
    )


def _path(fixture, case):
    tenant = _tenant(fixture, case["path_tenant"])
    if case["op"] == "unknown":
        return case["path"].format(tenant_id=tenant)
    base = f"/api/v1/tenants/{tenant}/observations"
    if case["op"] == "get_observation":
        return base + "/" + fixture["subjects"].get(case["subject"], case["subject"])
    if case["op"] == "list_receipts":
        return base + "/receipts"
    if case["op"] == "get_receipt":
        return base + "/receipts/" + fixture["subjects"][case["subject"]]
    return base


def _context(fixture, tenant_name):
    return request_context.RequestContext(
        request_id=REQUEST_ID,
        plane=request_context.Plane.PRIVATE_USER_DEVICE,
        tenant_id=_tenant(fixture, tenant_name),
    )


def _store(fixture):
    return service.ObservationReadStore(fixture["observations"], fixture["receipts"])


def _serve(case, *, store=None, fixture=None):
    fixture = fixture or _fixture()
    return service.serve(
        store or _store(fixture),
        method=case.get("method", "GET"),
        path=_path(fixture, case),
        context=_context(fixture, case["context_tenant"]),
        principal=_principal(fixture, case.get("principal")),
        scopes=set(case.get("scopes", ["tenant:read"])),
        secret=SECRET,
        query=case.get("query"),
        now=fixture["now"],
    )


def _block(text, name):
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def test_fixture_cases():
    fixture = _fixture()
    for case in fixture["cases"]:
        response = _serve(case, fixture=fixture)
        expected = case["expected"]
        document = response.document
        assert response.http_status == expected["http_status"], case["id"]
        if expected.get("code"):
            assert document.get("code") == expected["code"], case["id"]
        if "items" in expected:
            assert len(document["items"]) == expected["items"], case["id"]
        if "next_cursor" in expected:
            assert bool(document["next_cursor"]) is expected["next_cursor"], case["id"]
        if "observed_at" in expected:
            assert document["timestamps"]["observed_at"] == expected["observed_at"], (
                case["id"]
            )
        if "observed_at_status" in expected:
            assert (
                document["timestamps"]["observed_at_status"]
                == expected["observed_at_status"]
            ), case["id"]
        if "quality_state" in expected:
            assert document["quality"]["state"] == expected["quality_state"], case["id"]
        if "value_display" in expected:
            assert document["value_display"] == expected["value_display"], case["id"]
        if "raw_disposition" in expected:
            assert (
                document["raw_evidence"]["disposition"] == expected["raw_disposition"]
            ), case["id"]
        if "mixed_success" in expected:
            assert document["mixed_success"] is expected["mixed_success"], case["id"]
        if "catalog_resolved" in expected:
            assert (
                document["catalog_match"]["resolved"] is expected["catalog_resolved"]
            ), case["id"]


def test_cross_tenant_and_missing_are_identical():
    fixture = _fixture()
    cases = {case["id"]: case for case in fixture["cases"]}
    cross = _serve(cases["observation-cross-tenant"], fixture=fixture)
    missing = _serve(cases["observation-missing"], fixture=fixture)
    assert cross.http_status == missing.http_status == 404
    assert cross.document == missing.document
    receipt_cross = _serve(cases["receipt-cross-tenant"], fixture=fixture)
    assert receipt_cross.http_status == 404
    assert receipt_cross.document["code"] == "UAD_RESOURCE_NOT_FOUND"


def test_observed_at_is_never_invented():
    fixture = _fixture()
    store = _store(fixture)
    record = store.observation(fixture["subjects"]["obs2"])
    assert record is not None
    assert record.observed_at is None
    assert record.ingested_at is not None
    response = _serve(
        next(
            case
            for case in fixture["cases"]
            if case["id"] == "observation-unknown-time"
        ),
        store=store,
        fixture=fixture,
    )
    timestamps = response.document["timestamps"]
    assert timestamps["observed_at"] is None
    assert timestamps["observed_at_status"] == "unknown"
    assert timestamps["ingested_at"] == record.ingested_at
    assert timestamps["observed_at"] != timestamps["ingested_at"]
    assert timestamps["ordering"] == "ingested_at"


def test_conflicting_value_is_not_coerced():
    fixture = _fixture()
    response = _serve(
        next(
            case for case in fixture["cases"] if case["id"] == "observation-conflicting"
        ),
        fixture=fixture,
    )
    document = response.document
    assert document["quality"]["state"] == "conflicting"
    assert document["quality"]["conflicting"] is True
    assert document["quality"]["coerced"] is False
    assert document["value_display"] is None
    assert document["normalized_facts"]["memory_bytes"]["candidates"] == [
        17179869184,
        34359738368,
    ]


def test_source_provenance_and_catalog_match():
    fixture = _fixture()
    cases = {case["id"]: case for case in fixture["cases"]}
    observed = _serve(cases["observation-detail"], fixture=fixture).document
    assert observed["source"]["source_record_id"] == "synthetic-record-1"
    assert observed["source"]["source_namespace"] == "osquery"
    assert observed["source"]["collector_version"] == "osquery-integration-1"
    assert observed["quality"]["verified"] is True
    assert observed["quality"]["unverified"] is False
    assert observed["catalog_match"] == {
        "catalog_id": None,
        "match_confidence": None,
        "resolved": False,
    }
    matched = _serve(cases["observation-catalog-match"], fixture=fixture).document
    assert matched["catalog_match"]["resolved"] is True
    assert matched["catalog_match"]["match_confidence"] == 0.9


def test_raw_evidence_is_redacted():
    fixture = _fixture()
    case = next(case for case in fixture["cases"] if case["id"] == "observation-detail")
    response = _serve(case, fixture=fixture)
    raw = response.document["raw_evidence"]
    assert raw["disposition"] == "redacted"
    assert raw["raw_present"] is True
    assert raw["redacted_field_count"] == 2
    assert "asynchronous" in raw["reason"]
    serialized = json.dumps(response.document)
    for private in ("EXAMPLE-HOST", "EXAMPLE-NOT-A-SERIAL", "hardware_serial"):
        assert private not in serialized


def test_no_cross_tenant_or_tenant_id_leakage():
    fixture = _fixture()
    tenant_a, tenant_b = _tenant(fixture, "tenant_a"), _tenant(fixture, "tenant_b")
    device_b = fixture["devices"]["device_b1"]
    for case in fixture["cases"]:
        response = _serve(case, fixture=fixture)
        serialized = json.dumps(response.document)
        assert tenant_a not in serialized, case["id"]
        assert tenant_b not in serialized, case["id"]
        if response.http_status == 200:
            assert device_b not in serialized, case["id"]
            assert "Example CPU B" not in serialized, case["id"]


def test_receipt_reads_are_metadata_only():
    fixture = _fixture()
    response = _serve(
        next(case for case in fixture["cases"] if case["id"] == "receipt-detail-mixed"),
        fixture=fixture,
    )
    document = response.document
    assert document["record_kind"] == "ingest_receipt"
    assert document["counts"] == {
        "accepted": 1,
        "duplicate": 1,
        "conflict": 0,
        "rejected": 1,
    }
    assert document["mixed_success"] is True
    statuses = [record["status"] for record in document["records"]]
    assert statuses == ["accepted", "duplicate", "rejected"]
    rejected = document["records"][2]
    assert rejected["observation_id"] is None
    assert rejected["errors"] == ["malformed_envelope"]
    assert document["capabilities"] == service.CAPABILITIES
    assert document["capabilities"]["synchronous_collector_execution"] is False
    assert "raw_value" not in json.dumps(document)


def test_pagination_is_bound_to_tenant_and_filters():
    fixture = _fixture()
    store = _store(fixture)
    first = _serve(
        {
            "op": "list_observations",
            "principal": "user_a",
            "context_tenant": "tenant_a",
            "path_tenant": "tenant_a",
            "query": "limit=1",
        },
        store=store,
        fixture=fixture,
    )
    cursor = first.document["next_cursor"]
    assert cursor
    second = _serve(
        {
            "op": "list_observations",
            "principal": "user_a",
            "context_tenant": "tenant_a",
            "path_tenant": "tenant_a",
            "query": f"limit=1&cursor={cursor}",
        },
        store=store,
        fixture=fixture,
    )
    assert second.http_status == 200
    assert (
        second.document["items"][0]["observation_id"]
        != first.document["items"][0]["observation_id"]
    )

    foreign = pagination.encode_cursor(
        pagination.CursorPosition(
            resource="observations",
            tenant_id=_tenant(fixture, "tenant_b"),
            last_key=fixture["subjects"]["obs1"],
            direction="next",
            issued_at=fixture["now"],
        ),
        SECRET,
    )
    cross_tenant = _serve(
        {
            "op": "list_observations",
            "principal": "user_a",
            "context_tenant": "tenant_a",
            "path_tenant": "tenant_a",
            "query": f"cursor={foreign}",
        },
        store=store,
        fixture=fixture,
    )
    assert cross_tenant.http_status == 400
    assert cross_tenant.document["code"] == "UAD_REQ_INVALID_CURSOR"


def test_store_rejects_invalid_records():
    fixture = _fixture()
    duplicate = [fixture["observations"][0], fixture["observations"][0]]
    for observations, receipts in (
        (duplicate, []),
        ([{**fixture["observations"][0], "observed_at": "never"}], []),
        ([{**fixture["observations"][0], "match_confidence": 0.5}], []),
        ([{**fixture["observations"][0], "quality_state": "guessed"}], []),
        (
            [fixture["observations"][0]],
            [
                {
                    **fixture["receipts"][0],
                    "counts": {
                        "accepted": 3,
                        "duplicate": 0,
                        "conflict": 0,
                        "rejected": 0,
                    },
                }
            ],
        ),
    ):
        try:
            service.ObservationReadStore(observations, receipts)
        except service.ObservationContractError:
            continue
        raise AssertionError("expected ObservationContractError")


def test_load_fixture_rejects_invalid():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "fixture.json"
        path.write_text(json.dumps({"synthetic": False}), encoding="utf-8")
        try:
            service.load_fixture(path)
        except service.ObservationContractError:
            pass
        else:
            raise AssertionError(
                "expected ObservationContractError for a non-synthetic fixture"
            )


def test_document_matches_contract():
    fixture = _fixture()
    text = DOC_PATH.read_text(encoding="utf-8")
    assert _block(text, "RESOURCE TABLE") == service.render_resource_table()
    assert _block(text, "CASE TABLE") == service.render_case_table(fixture)
