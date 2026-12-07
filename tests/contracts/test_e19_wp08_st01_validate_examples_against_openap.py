"""Offline stdlib-only ST01 contract tests for UAD-E19-WP08-T01-ST01 (#1438).

Validates ``docs/api/examples.md`` and its companion fixtures against the
repository's pinned OpenAPI 3.1.0 specification and local schema/pagination
tooling via ``tests/fixtures/architecture/e19-wp08-st01/validate_examples_against_openap.json``:

  - Local schema tooling: ``openapi_spec_lint.lint``, ``openapi_spec_lint.check``,
    ``openapi_spec_lint.generate_client``, ``api_errors.validate_problem_document``,
    ``schemas/observations/v1.json``, and ``envelope_validator.validate_observation``.
  - Named status codes and response payloads for all 15 examples (``ex-01``..``ex-15``)
    match the pinned OpenAPI baseline and E13/E12 contracts.
  - Sample pagination with stable HMAC-SHA256 opaque cursors across
    ``HardwareCatalogStore`` and ``query_pagination.paginate`` tie-breaks /
    concurrent appends, plus tamper/expiry/scope failure checks.
  - Unsupported source (``ex-09`` -> ``400 UAD_REQ_INVALID_FORMAT``), genuine
    not-found (``ex-11``) vs. privacy-preserving cross-tenant denial (``ex-12``),
    cross-tenant path denial (``ex-13`` -> ``403 UAD_AUTH_TENANT_MISMATCH``),
    collector read denial (``ex-14``), and passive-policy violation (``ex-15``).
  - Bounded-cardinality labels (aligned to ``ops/observability/log-schema.json``),
    single-line scrubbed messages, and ``auditref://user_data/...`` tokens with
    ``collection_boundary == "user_data_ref_only"``.
  - 4A retention tombstone & legal-hold precedence on a single platform backup
    schedule (``legal_hold > tombstone > expired_ttl > kept``).
  - One-writer boundaries across ``user_data``, ``hardware_catalog``, and
    ``software_catalog`` pinned to ``database/architecture/storage/access_matrix.json``,
    plus single-writer artifact leases with independent reviewers.
  - Fail-closed negative controls (``NC-01``..``NC-23``).

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "packages") not in sys.path:
    sys.path.insert(0, str(ROOT / "packages"))

from services.api.architecture.contracts import (  # noqa: E402
    api_errors,
    boundaries,
    pagination,
    request_context,
)

DOC_PATH = ROOT / "docs" / "api" / "examples.md"
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "api" / "e19-wp08" / "versioned-request-response-examples.json"
)
PARENT_TEST_PATH = (
    ROOT / "tests" / "contracts" / "test_e19_wp08_publish_versioned_request_respon.py"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "architecture"
    / "e19-wp08-st01"
    / "validate_examples_against_openap.json"
)
OPENAPI_SPEC_PATH = ROOT / "services" / "api" / "openapi" / "spec" / "openapi-v1.json"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
LOG_SCHEMA_PATH = ROOT / "ops" / "observability" / "log-schema.json"
ACCESS_MATRIX_PATH = ROOT / "database" / "architecture" / "storage" / "access_matrix.json"
HW_FIXTURE_PATH = ROOT / "services" / "api" / "catalog" / "hardware" / "fixtures.json"

UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), "jwt"),
)
REQUIRED_COLLECTIONS = ("user_data", "hardware_catalog", "software_catalog")
TEST_CURSOR_SECRET = b"synthetic-test-cursor-secret-32b"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with a unique sys.modules key registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, path
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_module("uad_e19_wp08_st01_parent_tests", PARENT_TEST_PATH)
OPENAPI_BUILDER = _load_module(
    "uad_e19_wp08_st01_openapi_builder",
    ROOT / "services" / "api" / "openapi" / "spec" / "openapi_spec_builder.py",
)
OPENAPI_LINT = _load_module(
    "uad_e19_wp08_st01_openapi_lint",
    ROOT / "services" / "api" / "openapi" / "spec" / "openapi_spec_lint.py",
)
HW_API = _load_module(
    "uad_e19_wp08_st01_hw_api",
    ROOT / "services" / "api" / "catalog" / "hardware" / "hardware_catalog_api.py",
)
QUERY_PAGINATION = _load_module(
    "uad_e19_wp08_st01_query_pagination",
    ROOT / "services" / "api" / "query" / "pagination" / "query_pagination.py",
)
ENVELOPE_VALIDATOR = _load_module(
    "uad_e19_wp08_st01_envelope_validator",
    ROOT / "services" / "ingest" / "validate" / "envelope" / "envelope_validator.py",
)

DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
OPENAPI_SPEC = json.loads(OPENAPI_SPEC_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
LOG_SCHEMA = json.loads(LOG_SCHEMA_PATH.read_text(encoding="utf-8"))
ACCESS_MATRIX = json.loads(ACCESS_MATRIX_PATH.read_text(encoding="utf-8"))
HW_FIXTURE = HW_API.load_fixture(HW_FIXTURE_PATH)


class OpenAPIValidationError(ValueError):
    """Fail-closed validation error carrying a machine-checkable disposition code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


def _reconcile_4a_record(record: dict[str, Any]) -> str:
    """Apply ADR 0003 4A restore-time precedence: legal_hold > tombstone > expired_ttl > kept."""
    if record.get("active_legal_hold") is True:
        return "held"
    if record.get("tombstoned") is True:
        return "removed"
    if record.get("expired_ttl") is True:
        return "removed"
    return "kept"


def _find_openapi_operation(
    spec: dict[str, Any], method: str, path: str
) -> tuple[str, dict[str, Any], dict[str, str]]:
    for template, path_item in spec.get("paths", {}).items():
        regex = "^" + re.sub(r"\{([a-z_]+)\}", r"(?P<\1>[^/]+)", template) + "$"
        match = re.fullmatch(regex, path)
        if match and method.lower() in path_item:
            return template, path_item[method.lower()], match.groupdict()
    raise OpenAPIValidationError(
        "openapi_operation_mismatch", f"no OpenAPI operation for {method} {path}"
    )


def _validate_example_against_openapi(
    spec: dict[str, Any],
    example: dict[str, Any],
    expectation: dict[str, Any],
) -> None:
    ex_id = example.get("id", "<unknown>")
    req = example["request"]
    resp = example["response"]

    if req["method"] != expectation["method"]:
        raise OpenAPIValidationError(
            "method_mismatch", f"{ex_id}: {req['method']!r} != {expectation['method']!r}"
        )
    if resp["status"] != expectation["expected_status"]:
        raise OpenAPIValidationError(
            "status_code_mismatch",
            f"{ex_id}: status {resp['status']} != expected {expectation['expected_status']}",
        )
    if example.get("openapi_operation") != expectation.get("openapi_operation"):
        raise OpenAPIValidationError(
            "openapi_operation_mismatch",
            f"{ex_id}: operation {example.get('openapi_operation')!r} != {expectation.get('openapi_operation')!r}",
        )

    if resp["status"] >= 400:
        if resp.get("content_type") != api_errors.PROBLEM_MEDIA_TYPE:
            raise OpenAPIValidationError(
                "problem_document_invalid",
                f"{ex_id}: unexpected content_type {resp.get('content_type')!r}",
            )
        try:
            doc = api_errors.validate_problem_document(resp["body"]).to_dict()
        except Exception as exc:
            raise OpenAPIValidationError("problem_document_invalid", f"{ex_id}: {exc}") from exc
        if doc["status"] != resp["status"] or doc["details"] != {}:
            raise OpenAPIValidationError(
                "problem_document_invalid", f"{ex_id}: status/details mismatch"
            )
        if doc["code"] != expectation["expected_error_code"]:
            raise OpenAPIValidationError(
                "error_code_mismatch",
                f"{ex_id}: code {doc['code']!r} != {expectation['expected_error_code']!r}",
            )

    if expectation["openapi_operation"] is None:
        return

    _, op, path_params = _find_openapi_operation(spec, req["method"], req["path"])
    if op["operationId"] != expectation["openapi_operation"]:
        raise OpenAPIValidationError(
            "openapi_operation_mismatch",
            f"{ex_id}: resolved {op['operationId']!r} != {expectation['openapi_operation']!r}",
        )

    req_id = (req.get("headers") or {}).get("X-Request-Id", "")
    if not api_errors.REQUEST_ID_PATTERN.fullmatch(req_id):
        raise OpenAPIValidationError("invalid_request_id", f"{ex_id}: invalid X-Request-Id")
    if (resp.get("headers") or {}).get("X-Request-Id") != req_id:
        raise OpenAPIValidationError("invalid_request_id", f"{ex_id}: response X-Request-Id mismatch")

    params = [OPENAPI_LINT.resolve(spec, p) for p in op.get("parameters", [])]
    for param in params:
        if param["in"] == "path" and param.get("schema", {}).get("format") == "uuid":
            if not UUID_RE.fullmatch(path_params[param["name"]]):
                raise OpenAPIValidationError(
                    "invalid_path_parameter", f"{ex_id}: {param['name']}"
                )

    declared_query = {p["name"]: p for p in params if p["in"] == "query"}
    req_query = req.get("query") or {}
    extra_query = set(req_query) - set(declared_query)
    if extra_query:
        raise OpenAPIValidationError(
            "undeclared_query_parameter",
            f"{ex_id}: undeclared query parameter(s) {sorted(extra_query)}",
        )
    for qname, qparam in declared_query.items():
        if qparam.get("required") and qname not in req_query:
            raise OpenAPIValidationError(
                "missing_required_query_parameter", f"{ex_id}: missing {qname}"
            )
        if qname in req_query:
            qschema = qparam["schema"]
            if qschema.get("type") == "integer":
                val_int = int(req_query[qname])
                if not qschema["minimum"] <= val_int <= qschema["maximum"]:
                    raise OpenAPIValidationError(
                        "query_parameter_out_of_range", f"{ex_id}: {qname}={val_int}"
                    )
            elif qschema.get("type") == "string":
                val_str = str(req_query[qname])
                if not qschema.get("minLength", 0) <= len(val_str) <= qschema.get("maxLength", 10_000):
                    raise OpenAPIValidationError(
                        "query_parameter_out_of_range", f"{ex_id}: {qname}"
                    )

    status_str = str(resp["status"])
    declared_status = status_str if status_str in op["responses"] else status_str[0] + "XX"
    if declared_status not in op["responses"]:
        raise OpenAPIValidationError(
            "status_code_mismatch",
            f"{ex_id}: {status_str} not declared on {op['operationId']}",
        )
    resp_spec = op["responses"][declared_status]
    if resp["status"] >= 400:
        examples_map = resp_spec["content"][api_errors.PROBLEM_MEDIA_TYPE]["examples"]
        if resp["body"]["code"] not in examples_map:
            raise OpenAPIValidationError(
                "error_code_mismatch",
                f"{ex_id}: {resp['body']['code']} absent from OpenAPI examples",
            )
    else:
        schema_ref = resp_spec["content"]["application/json"]["schema"].get("$ref")
        if schema_ref == "#/components/schemas/Page":
            page_schema = spec["components"]["schemas"]["Page"]
            if set(resp["body"]) != set(page_schema["required"]):
                raise OpenAPIValidationError(
                    "page_schema_mismatch", f"{ex_id}: Page envelope keys mismatch"
                )
        if expectation["collection"] in ("hardware_catalog", "software_catalog"):
            leaks = list(HW_API.CATALOG_MODEL._leaks(resp["body"], "response", HW_API.CONTRACT))
            if leaks:
                raise OpenAPIValidationError(
                    "shared_catalog_leak", f"{ex_id}: catalog leak(s) {leaks}"
                )


def _validate_pagination_sampling(
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
) -> None:
    sampling = st01_fixture["openapi_validation_contract"]["pagination_sampling"]
    by_id = {ex["id"]: ex for ex in parent_fixture["examples"]}
    ex_p1 = by_id[sampling["page_1_example_id"]]
    ex_p2 = by_id[sampling["page_2_example_id"]]

    cursor = ex_p1["response"]["body"]["next_cursor"]
    if not cursor or cursor != ex_p2["request"]["query"].get("cursor"):
        raise OpenAPIValidationError(
            "cursor_tamper_or_scope_violation",
            "page 1 next_cursor does not chain into page 2 request cursor",
        )
    if ex_p2["response"]["body"]["next_cursor"] is not None:
        raise OpenAPIValidationError(
            "cursor_tamper_or_scope_violation",
            "page 2 must terminate with next_cursor=None",
        )

    try:
        pos = pagination.decode_cursor(
            cursor,
            TEST_CURSOR_SECRET,
            resource=sampling["catalog_resource"],
            tenant_id=sampling["catalog_tenant_id"],
            now=int(parent_fixture["now"]),
            ttl_seconds=sampling["cursor_ttl_seconds"],
        )
    except api_errors.ContractValidationError as exc:
        raise OpenAPIValidationError("cursor_tamper_or_scope_violation", str(exc)) from exc

    if pos.last_key != sampling["expected_last_key"]:
        raise OpenAPIValidationError(
            "cursor_tamper_or_scope_violation",
            f"unexpected last_key {pos.last_key!r}",
        )

    # Tampered, expired, wrong-resource, and tenant-bound cursors must fail closed.
    tampered = cursor[:-4] + ("AAAA" if cursor[-4:] != "AAAA" else "BBBB")
    negative_attempts = (
        (tampered, sampling["catalog_resource"], None, int(parent_fixture["now"])),
        (cursor, sampling["catalog_resource"], None, int(parent_fixture["now"]) + 301),
        (cursor, "revisions", None, int(parent_fixture["now"])),
        (
            cursor,
            sampling["catalog_resource"],
            parent_fixture["tenants"]["tenant_alpha"],
            int(parent_fixture["now"]),
        ),
    )
    for token, res_name, t_id, ts in negative_attempts:
        try:
            pagination.decode_cursor(
                token, TEST_CURSOR_SECRET, resource=res_name, tenant_id=t_id, now=ts
            )
        except api_errors.ContractValidationError as exc:
            if exc.code != "UAD_REQ_INVALID_CURSOR":
                raise OpenAPIValidationError("cursor_tamper_or_scope_violation", str(exc)) from exc
        else:
            raise OpenAPIValidationError(
                "cursor_tamper_or_scope_violation",
                "tampered/expired/out-of-scope cursor unexpectedly decoded",
            )

    # Sample live HardwareCatalogStore pagination with limit=1
    hw_store = HW_API.HardwareCatalogStore(HW_FIXTURE["catalog"])
    ctx = request_context.RequestContext(
        request_id="req-e19-wp08-st01-p1",
        plane=request_context.Plane.SHARED_CATALOG,
    )
    r1 = HW_API.serve(
        hw_store,
        method="GET",
        path="/api/v1/hardware/catalog/products",
        context=ctx,
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=TEST_CURSOR_SECRET,
        query={"limit": "1"},
        now=int(parent_fixture["now"]),
    )
    assert r1.http_status == 200
    assert [i["id"] for i in r1.document["items"]] == sampling["expected_page_1_item_ids"]

    r2 = HW_API.serve(
        hw_store,
        method="GET",
        path="/api/v1/hardware/catalog/products",
        context=request_context.RequestContext(
            request_id="req-e19-wp08-st01-p2",
            plane=request_context.Plane.SHARED_CATALOG,
        ),
        principal_kind=boundaries.PrincipalKind.INTERACTIVE_USER,
        scopes={"catalog:read"},
        secret=TEST_CURSOR_SECRET,
        query={"limit": "1", "cursor": r1.document["next_cursor"]},
        now=int(parent_fixture["now"]),
    )
    assert r2.http_status == 200
    assert [i["id"] for i in r2.document["items"]] == sampling["expected_page_2_item_ids"]
    assert r2.document["next_cursor"] is None

    # Tie-break & concurrent append sampling via query_pagination.paginate
    tbs = sampling["tie_break_sample"]
    rows = copy.deepcopy(tbs["initial_rows"])
    p1 = QUERY_PAGINATION.paginate(
        rows,
        tenant_id=tbs["tenant_id"],
        sort_field=tbs["sort_field"],
        filters=tbs["filters"],
        limit=tbs["limit"],
        now=int(parent_fixture["now"]),
        secret=TEST_CURSOR_SECRET,
    )
    assert [r["id"] for r in p1["items"]] == tbs["expected_page_1_ids"]
    rows.append(copy.deepcopy(tbs["appended_row"]))
    p2 = QUERY_PAGINATION.paginate(
        rows,
        tenant_id=tbs["tenant_id"],
        sort_field=tbs["sort_field"],
        filters=tbs["filters"],
        cursor=p1["next_cursor"],
        limit=tbs["limit"],
        now=int(parent_fixture["now"]),
        secret=TEST_CURSOR_SECRET,
    )
    assert [r["id"] for r in p2["items"]] == tbs["expected_page_2_ids"]
    assert p2["next_cursor"] is None


def _validate_unsupported_source_and_denials(
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
) -> None:
    controls = st01_fixture["openapi_validation_contract"]["unsupported_source_and_denial_controls"]
    by_id = {ex["id"]: ex for ex in parent_fixture["examples"]}

    # Unsupported source must fail envelope validation with unsupported_source
    ex_unsup = by_id[controls["unsupported_source_example_id"]]
    source_ns = ex_unsup["request"]["body"]["source_namespace"]
    obs = ex_unsup["request"]["body"]["observations"][0]
    env_res = ENVELOPE_VALIDATOR.validate_observation(obs, source=source_ns)
    if env_res["valid"] or controls["expected_envelope_error_code"] not in {
        e["code"] for e in env_res["errors"]
    }:
        raise OpenAPIValidationError(
            "unsupported_source_accepted",
            f"source_namespace={source_ns!r} was not rejected with unsupported_source",
        )

    stub_privacy = PARENT.LocalUADApiStub(
        parent_fixture, denial_policy="privacy_preserving_not_found"
    )
    status_u, _, body_u = stub_privacy.handle(ex_unsup["request"])
    if status_u != 400 or body_u.get("code") != controls["expected_http_error_code"]:
        raise OpenAPIValidationError(
            "unsupported_source_accepted",
            f"API stub returned {status_u} {body_u.get('code')!r} for unsupported source",
        )

    # Privacy-preserving cross-tenant denial vs genuine missing observation
    ex_nf = by_id[controls["not_found_private_example_id"]]
    ex_xt = by_id[controls["cross_tenant_privacy_example_id"]]
    s_nf, _, b_nf = stub_privacy.handle(ex_nf["request"])
    s_xt, _, b_xt = stub_privacy.handle(ex_xt["request"])
    if s_nf != 404 or s_xt != 404:
        raise OpenAPIValidationError(
            "cross_tenant_oracle_leak",
            f"status divergence between not_found ({s_nf}) and cross_tenant ({s_xt})",
        )
    nf_cmp = {k: v for k, v in b_nf.items() if k != "request_id"}
    xt_cmp = {k: v for k, v in b_xt.items() if k != "request_id"}
    ex_xt_doc_cmp = {k: v for k, v in ex_xt["response"]["body"].items() if k != "request_id"}
    if nf_cmp != xt_cmp or nf_cmp != ex_xt_doc_cmp:
        raise OpenAPIValidationError(
            "cross_tenant_oracle_leak",
            "cross-tenant 404 body diverges from genuine not-found body",
        )
    if [e["audit_reason"] for e in stub_privacy.audit_log[-2:]] != [
        "object_not_found",
        "cross_tenant_object",
    ]:
        raise OpenAPIValidationError(
            "cross_tenant_oracle_leak",
            "internal audit log failed to distinguish object_not_found vs cross_tenant_object",
        )

    # Explicit forbidden policy returns 403 for cross-tenant object
    stub_explicit = PARENT.LocalUADApiStub(parent_fixture, denial_policy="explicit_forbidden")
    s_nf_e, _, _ = stub_explicit.handle(ex_nf["request"])
    s_xt_e, _, b_xt_e = stub_explicit.handle(ex_xt["request"])
    if s_nf_e != 404 or s_xt_e != 403 or b_xt_e.get("code") != "UAD_AUTH_FORBIDDEN":
        raise OpenAPIValidationError(
            "cross_tenant_oracle_leak",
            "explicit_forbidden policy did not return 403 UAD_AUTH_FORBIDDEN",
        )


def validate_st01_bundle(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    openapi_spec: dict[str, Any],
    access_matrix: dict[str, Any],
) -> None:
    """Validate the ST01 OpenAPI & E19 boundary verification bundle end-to-end."""
    # 1. Synthetic-only and passive-only baseline guards
    if (
        st01_fixture.get("synthetic_only") is not True
        or st01_fixture.get("contains_real_pii_or_serials") is not False
        or st01_fixture.get("operational_approval_granted") is not False
        or st01_fixture.get("passive_discovery_only") is not True
        or st01_fixture.get("compute_execution_controls_present") is not False
    ):
        raise OpenAPIValidationError(
            "non_synthetic_or_approval_violation",
            "ST01 fixture must remain synthetic-only, passive-only, and unapproved for prod",
        )

    # 2. OpenAPI schema tooling lint & deterministic baseline parity
    if OPENAPI_LINT.lint(openapi_spec) != []:
        raise OpenAPIValidationError("openapi_lint_failed", "openapi-v1.json failed lint")
    drift_res = OPENAPI_LINT.check(OPENAPI_BUILDER.build_spec(), openapi_spec)
    if not drift_res["ok"]:
        raise OpenAPIValidationError(
            "openapi_lint_failed", f"OpenAPI drift check failed: {drift_res['problems']}"
        )

    # 3. Validate all 15 examples against OpenAPI 3.1.0 & pinned expectations
    contract = st01_fixture["openapi_validation_contract"]
    if tuple(contract.get("three_collections", ())) != REQUIRED_COLLECTIONS:
        raise OpenAPIValidationError(
            "three_collections_mismatch",
            f"unexpected collections {contract.get('three_collections')!r}",
        )

    examples_by_id = {ex["id"]: ex for ex in parent_fixture["examples"]}
    expectations = contract["example_expectations"]
    if [e["id"] for e in expectations] != [ex["id"] for ex in parent_fixture["examples"]]:
        raise OpenAPIValidationError(
            "example_inventory_mismatch",
            "ST01 example expectations IDs diverged from parent fixture",
        )
    for expectation in expectations:
        ex = examples_by_id[expectation["id"]]
        _validate_example_against_openapi(openapi_spec, ex, expectation)

    # 4. Sample pagination with stable cursors + unsupported source + cross-tenant denials
    _validate_pagination_sampling(parent_fixture, st01_fixture)
    _validate_unsupported_source_and_denials(parent_fixture, st01_fixture)

    # 5. Bounded-cardinality labels, single-line scrubbed messages, and auditref://user_data/...
    policy = st01_fixture["bounded_cardinality_and_logging_policy"]
    allowed_label_keys = set(policy["allowed_label_keys"])
    forbidden_unbounded = set(policy["forbidden_unbounded_keys"])
    allowed_enums = {k: set(v) for k, v in policy["allowed_label_enums"].items()}
    line_re = re.compile(policy["single_line_message_regex"])
    audit_ref_re = re.compile(policy["audit_ref_regex"])
    forbidden_markers = tuple(policy["synthetic_forbidden_markers"])

    for evt in policy["positive_inspection_events"]:
        evt_id = evt.get("event_id", "<unknown>")
        labels = evt.get("labels", {})
        for key, val in labels.items():
            if key in forbidden_unbounded or key not in allowed_label_keys:
                raise OpenAPIValidationError(
                    "unbounded_label_cardinality",
                    f"{evt_id} uses forbidden/unbounded label key {key!r}",
                )
            if key in allowed_enums and val not in allowed_enums[key]:
                raise OpenAPIValidationError(
                    "undeclared_label_value",
                    f"{evt_id} label {key}={val!r} outside bounded enum",
                )
        if set(labels.keys()) != allowed_label_keys:
            raise OpenAPIValidationError(
                "unbounded_label_cardinality",
                f"{evt_id} label key set mismatch",
            )

        msg = evt.get("message", "")
        if not line_re.fullmatch(msg):
            raise OpenAPIValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message violates single-line scrubbed regex",
            )
        if UUID_RE.search(msg) or LOCAL_HOME_PATH_RE.search(msg):
            raise OpenAPIValidationError(
                "multiline_or_unscrubbed_message",
                f"{evt_id} message leaks raw UUID or local path",
            )
        for marker in forbidden_markers:
            if marker in msg:
                raise OpenAPIValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks forbidden marker {marker!r}",
                )
        for rx, secret_label in SECRET_PATTERNS:
            if rx.search(msg):
                raise OpenAPIValidationError(
                    "multiline_or_unscrubbed_message",
                    f"{evt_id} message leaks secret pattern {secret_label}",
                )

        audit_ref = evt.get("audit_ref")
        boundary = evt.get("collection_boundary")
        if audit_ref is not None:
            if not isinstance(audit_ref, str) or ".." in audit_ref or not audit_ref_re.fullmatch(audit_ref):
                raise OpenAPIValidationError(
                    "invalid_audit_ref",
                    f"{evt_id} invalid audit_ref {audit_ref!r}",
                )
            if boundary != "user_data_ref_only":
                raise OpenAPIValidationError(
                    "collection_boundary_mismatch",
                    f"{evt_id} collection_boundary {boundary!r} != 'user_data_ref_only'",
                )

    # 6. 4A retention tombstone & legal-hold precedence
    four_a = st01_fixture["four_a_retention_tombstone_precedence"]
    if four_a.get("backup_schedule_mode") != "single_platform_schedule":
        raise OpenAPIValidationError(
            "per_tenant_backup_schedule_forbidden",
            "4A requires single_platform_schedule",
        )
    if four_a.get("per_tenant_backup_schedules_allowed") is not False:
        raise OpenAPIValidationError(
            "per_tenant_backup_schedule_forbidden",
            "per_tenant_backup_schedules_allowed must be False",
        )
    if four_a.get("tombstone_storage_schema") != "user_data":
        raise OpenAPIValidationError(
            "tombstone_schema_violation",
            "tombstones must remain in user_data",
        )
    if tuple(four_a.get("covered_schemas", ())) != REQUIRED_COLLECTIONS:
        raise OpenAPIValidationError(
            "three_collections_mismatch",
            "4A backup coverage must match three collections",
        )

    for rec in four_a.get("reconciliation_records", []):
        computed = _reconcile_4a_record(rec)
        expected = rec.get("expected_disposition")
        if computed != expected:
            if rec.get("active_legal_hold") is True and expected != "held":
                raise OpenAPIValidationError(
                    "legal_hold_precedence_violated",
                    f"{rec.get('record_id')} legal hold overridden by {expected!r}",
                )
            if rec.get("tombstoned") is True and expected == "kept":
                raise OpenAPIValidationError(
                    "tombstone_resurrection_forbidden",
                    f"{rec.get('record_id')} tombstoned record resurrected as kept",
                )
            raise OpenAPIValidationError(
                "four_a_reconciliation_mismatch",
                f"{rec.get('record_id')} computed {computed!r} != {expected!r}",
            )

    # 7. One-writer boundaries (schemas, access matrix roles, and artifact leases)
    ow = st01_fixture["one_writer_boundaries"]
    expected_schema_writer = {
        "user_data": "uad_ingest_writer",
        "hardware_catalog": "uad_hw_catalog_writer",
        "software_catalog": "uad_sw_catalog_writer",
    }
    grants = access_matrix.get("grants", {})
    for schema_name, writer_spec in ow["schema_writers"].items():
        writers = writer_spec.get("assigned_writers", [])
        if len(writers) != 1:
            raise OpenAPIValidationError(
                "competing_writer_refused",
                f"{schema_name} must have exactly one writer, got {writers!r}",
            )
        writer_role = writers[0]
        if writer_role != expected_schema_writer.get(schema_name):
            raise OpenAPIValidationError(
                "catalog_writer_boundary_violation",
                f"{schema_name} writer {writer_role!r} violates one-writer schema boundary",
            )
        role_grants = grants.get(writer_role, {})
        for tbl in writer_spec.get("allowed_tables", []):
            if tbl not in role_grants:
                raise OpenAPIValidationError(
                    "missing_writer_grant",
                    f"{writer_role} missing grant on {tbl}",
                )
        for granted_tbl in role_grants:
            if not granted_tbl.startswith(f"{schema_name}."):
                raise OpenAPIValidationError(
                    "cross_schema_writer_violation",
                    f"{writer_role} granted write outside {schema_name}: {granted_tbl}",
                )

    for ro_role in ow["read_only_roles"]:
        for tbl, ops in grants.get(ro_role, {}).items():
            write_ops = [op for op in ops if op != "SELECT"]
            if write_ops:
                raise OpenAPIValidationError(
                    "reader_write_violation",
                    f"read-only role {ro_role} granted {write_ops!r} on {tbl}",
                )

    seen_artifacts: set[str] = set()
    for lease in ow["artifact_writer_leases"]:
        lease_id = lease.get("lease_id", "<unknown>")
        artifact = lease.get("artifact_path", "")
        if artifact in seen_artifacts:
            raise OpenAPIValidationError(
                "overlapping_artifact_scope",
                f"duplicate lease on {artifact}",
            )
        seen_artifacts.add(artifact)
        writers = lease.get("assigned_writers", [])
        if len(writers) != 1:
            raise OpenAPIValidationError(
                "competing_writer_refused",
                f"{lease_id} must have exactly one writer",
            )
        if lease.get("reviewer") == writers[0]:
            raise OpenAPIValidationError(
                "self_review_forbidden",
                f"{lease_id} reviewer equals writer {writers[0]!r}",
            )


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned SHA-256 inputs, and repo hygiene
# ---------------------------------------------------------------------------


def test_st01_deliverables_pinned_inputs_and_repo_hygiene() -> None:
    assert DOC_PATH.is_file(), DOC_PATH
    assert PARENT_FIXTURE_PATH.is_file(), PARENT_FIXTURE_PATH
    assert PARENT_TEST_PATH.is_file(), PARENT_TEST_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert OPENAPI_SPEC_PATH.is_file(), OPENAPI_SPEC_PATH
    assert OBS_SCHEMA_PATH.is_file(), OBS_SCHEMA_PATH
    assert LOG_SCHEMA_PATH.is_file(), LOG_SCHEMA_PATH
    assert ACCESS_MATRIX_PATH.is_file(), ACCESS_MATRIX_PATH

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E19-WP08-T01-ST01"
    assert ST01_FIXTURE["issue_number"] == 1438
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E19-WP08-T01"
    assert ST01_FIXTURE["parent_issue_number"] == 1417
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E19-WP08"
    assert ST01_FIXTURE["epic_issue_number"] == 1395
    assert ST01_FIXTURE["deliverables"] == ["docs/api/examples.md"]
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_execution_controls_present"] is False

    for pin in ST01_FIXTURE["pinned_inputs"]:
        target = (ROOT / pin["path"]).resolve()
        assert target.is_file(), pin["path"]
        assert str(target).startswith(str(ROOT)), pin["path"]
        actual = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
        assert actual == pin["sha256"], (pin["path"], actual, pin["sha256"])

    self_text = Path(__file__).read_text(encoding="utf-8")
    for label, text in (
        ("examples.md", DOC_TEXT),
        ("validate_examples_against_openap.json", ST01_FIXTURE_TEXT),
        ("test_e19_wp08_st01", self_text),
    ):
        assert LOCAL_HOME_PATH_RE.search(text) is None, label
        for rx, secret_kind in SECRET_PATTERNS:
            assert rx.search(text) is None, (label, secret_kind)


# ---------------------------------------------------------------------------
# 2. Local schema tooling, generated client, and parent T01 parity
# ---------------------------------------------------------------------------


def test_local_openapi_tooling_and_fixture_client_generation() -> None:
    assert OPENAPI_SPEC["openapi"] == "3.1.0"
    assert OPENAPI_SPEC["info"]["version"] == "1.0.0"
    assert OPENAPI_LINT.lint(OPENAPI_SPEC) == []
    assert OPENAPI_LINT.check(OPENAPI_BUILDER.build_spec(), OPENAPI_SPEC)["ok"] is True

    # Generate offline FixtureClient and verify every OpenAPI-bound example operation exists
    client_src = OPENAPI_LINT.generate_client(OPENAPI_SPEC)
    for forbidden in ("import socket", "urllib", "http.client", "requests", "open("):
        assert forbidden not in client_src, forbidden

    ns: dict[str, Any] = {}
    exec(compile(client_src, "<uad-e19-wp08-st01-fixture-client>", "exec"), ns)
    table: dict[tuple[str, str, tuple[tuple[str, str], ...]], Any] = {}
    for ex in PARENT_FIXTURE["examples"]:
        op_id = ex["openapi_operation"]
        if op_id is None:
            continue
        req = ex["request"]
        key = (op_id, req["path"], tuple(sorted((req.get("query") or {}).items())))
        table[key] = ex["response"]

    client = ns["FixtureClient"](table, "req-e19-wp08-st01-client")
    for _, _, op in OPENAPI_LINT.operations(OPENAPI_SPEC):
        assert callable(getattr(client, op["operationId"]))

    # Sample pagination via the generated offline FixtureClient
    p1_resp = client.get_hardware_catalog_products(query={"limit": "1"})
    assert p1_resp["status"] == 200
    next_cur = p1_resp["body"]["next_cursor"]
    p2_resp = client.get_hardware_catalog_products(query={"limit": "1", "cursor": next_cur})
    assert p2_resp["status"] == 200
    assert p2_resp["body"]["next_cursor"] is None


def test_parent_t01_parity_and_log_schema_alignment() -> None:
    PARENT.test_doc_links_and_source_pins_match_disk()
    PARENT.test_doc_blocks_and_matrix_match_fixture_exactly()
    PARENT.test_observation_records_and_ingest_payload_validate_against_v1_schema()

    policy = ST01_FIXTURE["bounded_cardinality_and_logging_policy"]
    assert policy["audit_ref_regex"] == LOG_SCHEMA["properties"]["audit_ref"]["pattern"]
    assert policy["single_line_message_regex"] == LOG_SCHEMA["properties"]["message"]["pattern"]
    assert policy["allowed_label_enums"]["component"] == LOG_SCHEMA["properties"]["component"]["enum"]
    assert policy["allowed_label_enums"]["outcome"] == LOG_SCHEMA["properties"]["outcome"]["enum"]
    assert policy["allowed_label_enums"]["error_code"] == LOG_SCHEMA["properties"]["error_code"]["enum"]
    assert (
        policy["allowed_label_enums"]["source_namespace"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["source_namespace"]["enum"]
    )
    assert (
        policy["allowed_label_enums"]["environment"]
        == LOG_SCHEMA["$defs"]["bounded_context"]["properties"]["environment"]["enum"]
    )


def test_st01_positive_bundle_passes() -> None:
    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(OPENAPI_SPEC),
        copy.deepcopy(ACCESS_MATRIX),
    )


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["positive_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_pass(case: dict[str, Any]) -> None:
    assert case["case_id"] and case["description"]
    validate_st01_bundle(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(OPENAPI_SPEC),
        copy.deepcopy(ACCESS_MATRIX),
    )


# ---------------------------------------------------------------------------
# 3. Fail-closed negative controls (NC-01..NC-23)
# ---------------------------------------------------------------------------


def _apply_negative_mutation(
    doc_text: str,
    parent_fixture: dict[str, Any],
    st01_fixture: dict[str, Any],
    openapi_spec: dict[str, Any],
    access_matrix: dict[str, Any],
    mutation: dict[str, Any],
) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    target = mutation["target"]
    if target == "st01_top_level":
        st01_fixture.update(mutation["patch"])
    elif target == "example_response":
        ex_id = mutation["example_id"]
        for ex in parent_fixture["examples"]:
            if ex["id"] == ex_id:
                ex["response"].update(mutation["patch"])
    elif target == "example_top_level":
        ex_id = mutation["example_id"]
        for ex in parent_fixture["examples"]:
            if ex["id"] == ex_id:
                ex.update(mutation["patch"])
    elif target == "example_request_query":
        ex_id = mutation["example_id"]
        for ex in parent_fixture["examples"]:
            if ex["id"] == ex_id:
                ex["request"]["query"] = dict(mutation["query"])
    elif target == "example_response_body":
        ex_id = mutation["example_id"]
        for ex in parent_fixture["examples"]:
            if ex["id"] == ex_id:
                ex["response"]["body"].update(mutation["patch"])
    elif target == "pagination_cursor_tamper":
        ex_id = mutation["example_id"]
        for ex in parent_fixture["examples"]:
            if ex["id"] == ex_id:
                cur = ex["request"]["query"]["cursor"]
                ex["request"]["query"]["cursor"] = cur[:-4] + ("AAAA" if cur[-4:] != "AAAA" else "BBBB")
    elif target == "example_request_body":
        ex_id = mutation["example_id"]
        for ex in parent_fixture["examples"]:
            if ex["id"] == ex_id:
                ex["request"]["body"].update(mutation["patch"])
    elif target == "example_catalog_item_leak":
        ex_id = mutation["example_id"]
        for ex in parent_fixture["examples"]:
            if ex["id"] == ex_id:
                ex["response"]["body"]["items"][0].update(mutation["patch"])
    elif target == "event_labels":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_inspection_events"]:
            if evt["event_id"] == evt_id:
                if "add_label" in mutation:
                    evt["labels"].update(mutation["add_label"])
                if "patch_labels" in mutation:
                    evt["labels"].update(mutation["patch_labels"])
    elif target == "event_message":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_inspection_events"]:
            if evt["event_id"] == evt_id:
                evt["message"] = mutation["message"]
    elif target == "event_field":
        evt_id = mutation["event_id"]
        for evt in st01_fixture["bounded_cardinality_and_logging_policy"]["positive_inspection_events"]:
            if evt["event_id"] == evt_id:
                evt.update(mutation["patch"])
    elif target == "reconciliation_record":
        rec_id = mutation["record_id"]
        for rec in st01_fixture["four_a_retention_tombstone_precedence"]["reconciliation_records"]:
            if rec["record_id"] == rec_id:
                rec.update(mutation["patch"])
    elif target == "four_a_field":
        st01_fixture["four_a_retention_tombstone_precedence"].update(mutation["patch"])
    elif target == "schema_writer":
        schema = mutation["schema"]
        st01_fixture["one_writer_boundaries"]["schema_writers"][schema].update(mutation["patch"])
    elif target == "access_matrix_grant":
        role = mutation["role"]
        table = mutation["table"]
        access_matrix["grants"][role][table] = list(mutation["operations"])
    elif target == "artifact_lease":
        lease_id = mutation["lease_id"]
        for lease in st01_fixture["one_writer_boundaries"]["artifact_writer_leases"]:
            if lease["lease_id"] == lease_id:
                lease.update(mutation["patch"])
    else:
        raise AssertionError(f"Unsupported mutation target: {target}")
    return doc_text, parent_fixture, st01_fixture, openapi_spec, access_matrix


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    doc_text, parent_fix, st01_fix, spec, matrix = _apply_negative_mutation(
        DOC_TEXT,
        copy.deepcopy(PARENT_FIXTURE),
        copy.deepcopy(ST01_FIXTURE),
        copy.deepcopy(OPENAPI_SPEC),
        copy.deepcopy(ACCESS_MATRIX),
        control["mutation"],
    )
    with pytest.raises(OpenAPIValidationError) as exc_info:
        validate_st01_bundle(doc_text, parent_fix, st01_fix, spec, matrix)
    assert exc_info.value.code == control["expected_error_code"], (
        control["case_id"],
        exc_info.value.code,
        exc_info.value.detail,
    )
