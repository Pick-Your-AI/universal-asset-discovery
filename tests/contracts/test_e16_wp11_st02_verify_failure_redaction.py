"""Offline stdlib-only contract verification suite for UAD-E16-WP11-T01-ST02 (#1236).

Verifies fail-closed secret resolution, reason-code-only log and API error
redaction, synthetic rotation/revocation with captured output, and zero
environment/resolver payload dumping across:
  - ``docs/security/secrets.md`` (pinned normative contract)
  - ``tests/fixtures/security/secrets.json`` (synthetic fixture spec)
  - ``docs/security/e16_wp11_specify_secret_issuance_storage_and_rotation.py``
    (parent T01 resolver, separation linter, and exposure scanner)
  - ``docs/security/test_e16_wp11_specify_secret_issuance_storage_and_rotation.py``
    (parent T01 test suite)
  - ``tests/contracts/test_e16_wp11_st01_define_lifecycle_and_custody.py``
    (sibling ST01 contract suite)
  - ``services/api/auth/identity/errors.py``
    (E13-02 canonical non-leaking error detail forbidden keys)

Package-specific invariant verified:
    Absent secrets, unauthorized roles, cross-environment lookups, scope
    mismatches, revoked or expired versions, expired rotation grace windows,
    malformed references, shared production credentials, secret exposures, and
    resolver backend failures all fail closed. Sanitized logs emit
    ``{"reason_code": "<code>"}`` only and API error bodies emit
    ``{"code": "<code>", "status": <int>, "reason_code": "<code>", "details": {}}``
    only — never echoing sentinels, ``os.environ`` values, tracebacks, or raw
    resolver payloads. Three-collections (``user_data``, ``hardware_catalog``,
    ``software_catalog``) and passive-vs-compute opt-in boundaries remain
    intact (``passive_discovery_only: true``, ``operational_approval_granted: false``).

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network/DB/subprocess I/O, synthetic data only. Records explicit unexercised
capabilities (``not_run``, ``unknown``, ``not_supported``) without mutating
receipts, fixtures, or docs.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
from io import StringIO
import json
import logging
import os
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

WORK_ITEM_ID = "UAD-E16-WP11-T01-ST02"
ISSUE_NUMBER = 1236
PARENT_WORK_ITEM_ID = "UAD-E16-WP11-T01"
PARENT_ISSUE_NUMBER = 1213
SIBLING_WORK_ITEM_ID = "UAD-E16-WP11-T01-ST01"
SIBLING_ISSUE_NUMBER = 1235
WP_ID = "UAD-E16-WP11"
WP_ISSUE_NUMBER = 1197

PACKAGE_INVARIANT = (
    "Fail closed if required values are absent or inaccessible and avoid dumping "
    "environment or resolver payloads; sanitized logs and API errors contain "
    "reason codes only while preserving user_data, catalog, and passive-vs-compute "
    "custody boundaries."
)

THIS_TEST_PATH = Path(__file__).resolve()
PARENT_MODULE_KEY = "uad_e16_wp11_st02_secrets_policy"
PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp11_specify_secret_issuance_storage_and_rotation.py"
)
PARENT_TEST_PATH = (
    ROOT / "docs" / "security" / "test_e16_wp11_specify_secret_issuance_storage_and_rotation.py"
)
SIBLING_ST01_PATH = (
    ROOT / "tests" / "contracts" / "test_e16_wp11_st01_define_lifecycle_and_custody.py"
)
IDENTITY_ERRORS_KEY = "uad_e16_wp11_st02_identity_errors"
IDENTITY_ERRORS_PATH = ROOT / "services" / "api" / "auth" / "identity" / "errors.py"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "secrets.json"
DOC_PATH = ROOT / "docs" / "security" / "secrets.md"
SECURITY_ARCH_DOC_PATH = ROOT / "docs" / "security" / "architecture.md"
THREAT_MODEL_DOC_PATH = ROOT / "docs" / "security" / "threat-model.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E16-WP11-T01-ST02.md"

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
        "requests",
        "smtplib",
        "socket",
        "sqlalchemy",
        "sqlite3",
        "ssl",
        "subprocess",
        "sys",
        "urllib",
        "urllib3",
    }
)

ALLOWED_TEST_IMPORTS: frozenset[str] = frozenset(
    {
        "__future__",
        "ast",
        "copy",
        "hashlib",
        "importlib",
        "io",
        "json",
        "logging",
        "os",
        "pathlib",
        "pytest",
        "re",
        "sys",
        "typing",
    }
)

FORBIDDEN_FIXTURE_KEYS: frozenset[str] = frozenset(
    {
        "client_secret",
        "api_key",
        "password",
        "serial_number",
        "private_key",
        "secret",
        "token",
    }
)

SYNTHETIC_SENTINEL_MARKERS: tuple[str, ...] = (
    "fake",
    "test",
    "example",
    "placeholder",
    "nonprod",
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-LIVE-KMS-HSM-VAULT-RESOLUTION",
        "area": "live_kms_hsm_vault_backend",
        "status": "not_run",
        "detail": (
            "No live Cloud KMS, HSM signing ceremony, or workload vault backend "
            "runs offline; resolution and rotation are verified against the "
            "in-memory MockSecretResolver with fabricated sentinel values."
        ),
        "evidence_ref": "docs/security/secrets.md",
        "contract_keyword": "hsm_kms_signing_handle_only",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-POSTGRES-RLS-ROLE-REVOKE",
        "area": "live_postgresql_rls_and_role_revocation",
        "status": "not_run",
        "detail": (
            "No live PostgreSQL instance or immediate pg_role_revoke and RLS "
            "enforcement across user_data, hardware_catalog, and software_catalog "
            "executes in offline stdlib verification."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "Row-Level Security (RLS)",
    },
    {
        "capability_id": "UNEXERCISED-RAW-SECRET-ECHO-OR-SHARED-PROD-CRED",
        "area": "raw_secret_echo_and_shared_prod_credentials",
        "status": "not_supported",
        "detail": (
            "Echoing resolved secret values in receipts/logs/errors, dumping "
            "os.environ or resolver payloads on failure, and sharing production "
            "credentials in local_test/staging are forbidden by contract."
        ),
        "evidence_ref": "docs/security/secrets.md",
        "contract_keyword": "shared_production_credential_forbidden",
    },
    {
        "capability_id": "UNEXERCISED-UNCONSENTED-COMPUTE-PARTICIPATION",
        "area": "passive_collector_compute_opt_in_gate",
        "status": "not_supported",
        "detail": (
            "Passive collector credentials cannot invoke optional compute "
            "participation without separate explicit opt-in consent; compute "
            "execution remains disabled (passive_discovery_only=true, "
            "operational_approval_granted=false)."
        ),
        "evidence_ref": "docs/security/architecture.md",
        "contract_keyword": "capabilities.compute_participation",
    },
    {
        "capability_id": "UNEXERCISED-PROD-ROTATION-AND-CATALOG-MATCH-UNKNOWNS",
        "area": "production_rotation_telemetry_and_unresolved_catalog_fields",
        "status": "unknown",
        "detail": (
            "Live production KMS unavailability rates, rotation latency "
            "distributions, and unresolved catalog matching fields (catalog_id, "
            "match_confidence, unverified_fields) remain explicitly unknown offline."
        ),
        "evidence_ref": "docs/security/threat-model.md",
        "contract_keyword": "physical_core_count_unknown",
    },
)


def _load_unique_module(unique_name: str, path: Path) -> Any:
    """Load a module by file path, registering sys.modules before exec_module."""
    existing = sys.modules.get(unique_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(unique_name, path)
    assert spec is not None and spec.loader is not None, f"Cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_unique_module(PARENT_MODULE_KEY, PARENT_MODULE_PATH)
IDENTITY_ERRORS = _load_unique_module(IDENTITY_ERRORS_KEY, IDENTITY_ERRORS_PATH)

MockSecretResolver = PARENT.MockSecretResolver
OpaqueSecretLease = PARENT.OpaqueSecretLease
REASON_HTTP_STATUS = PARENT.REASON_HTTP_STATUS
RAW_SECRET_PATTERNS = PARENT.RAW_SECRET_PATTERNS
FORBIDDEN_EXPOSURE_KEY_NAMES = PARENT.FORBIDDEN_EXPOSURE_KEY_NAMES
SecretReasonCode = PARENT.SecretReasonCode
SecretResolutionError = PARENT.SecretResolutionError
lint_environment_separation = PARENT.lint_environment_separation
parse_reason_codes_table = PARENT.parse_reason_codes_table
parse_secret_classes_table = PARENT.parse_secret_classes_table
parse_secret_ref = PARENT.parse_secret_ref
scan_artifact_for_secret_exposure = PARENT.scan_artifact_for_secret_exposure


def _fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _doc() -> str:
    return DOC_PATH.read_text(encoding="utf-8")


def _sha256_hex(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _top_level_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module.split(".", 1)[0])
    return imports


def _make_captured_logger(name: str, *, level: int = logging.INFO) -> tuple[logging.Logger, StringIO]:
    stream = StringIO()
    logger = logging.getLogger(name)
    logger.handlers.clear()
    logger.setLevel(level)
    logger.propagate = False
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger, stream


def _make_resolver(
    logger: logging.Logger,
    *,
    records: list[dict[str, Any]] | None = None,
) -> tuple[Any, dict[str, Any]]:
    fixture = _fixture()
    classes = {c["secret_class"]: c for c in fixture["secret_classes"]}
    resolver = MockSecretResolver(
        records=copy.deepcopy(records if records is not None else fixture["mock_store_records"]),
        secret_classes=classes,
        logger=logger,
    )
    return resolver, fixture


def _assert_reason_code_only_failure(
    *,
    err: Any,
    log_text: str,
    expected_reason_code: str,
    expected_http_status: int,
    sentinels: set[str] | frozenset[str],
    forbidden_substrings: tuple[str, ...] = (),
) -> None:
    """Assert sanitized API error and log output emit the reason code only."""
    assert isinstance(err, SecretResolutionError)
    assert err.reason_code.value == expected_reason_code
    assert err.http_status == expected_http_status

    api_err = err.to_api_error()
    assert api_err == {
        "code": expected_reason_code,
        "status": expected_http_status,
        "reason_code": expected_reason_code,
        "details": {},
    }
    assert set(api_err.keys()) == {"code", "status", "reason_code", "details"}
    assert api_err["details"] == {}

    lines = [line for line in log_text.strip().splitlines() if line]
    assert len(lines) == 1, f"expected 1 sanitized log line, got {lines!r}"
    parsed_log = json.loads(lines[0])
    assert parsed_log == {"reason_code": expected_reason_code}
    assert set(parsed_log.keys()) == {"reason_code"}

    ok_api_scan, api_scan_reason = scan_artifact_for_secret_exposure(api_err, sentinels)
    assert ok_api_scan is True and api_scan_reason is None
    ok_log_scan, log_scan_reason = scan_artifact_for_secret_exposure(parsed_log, sentinels)
    assert ok_log_scan is True and log_scan_reason is None

    combined = json.dumps(api_err, sort_keys=True) + "\n" + log_text
    for sentinel in sentinels:
        assert sentinel not in combined, f"sentinel leaked: {sentinel!r}"
    for forbidden in forbidden_substrings:
        if forbidden:
            assert forbidden not in combined, f"forbidden fragment leaked: {forbidden!r}"
    for forbidden_key in IDENTITY_ERRORS.FORBIDDEN_ERROR_DETAIL_KEYS:
        assert forbidden_key not in api_err["details"]
        assert forbidden_key not in parsed_log
    assert "Traceback" not in combined


# ------------------------------------------- 1. hygiene, stdlib-only & doc-sync


def test_layout_stdlib_only_imports_and_synthetic_fixture_hygiene() -> None:
    for path in (
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        SIBLING_ST01_PATH,
        IDENTITY_ERRORS_PATH,
        FIXTURE_PATH,
        DOC_PATH,
        SECURITY_ARCH_DOC_PATH,
        THREAT_MODEL_DOC_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.is_file(), f"expected file missing: {path}"

    for rel in ("tests/contracts", "docs", "schemas", "collectors", "apps", "tests/integration"):
        assert not (ROOT / rel / "__init__.py").exists(), f"unexpected __init__.py in {rel}"
    assert not (ROOT / "db").exists(), "forbidden top-level db/ directory present"

    parent_imports = _top_level_imports(PARENT_MODULE_PATH)
    assert not (parent_imports & FORBIDDEN_RUNTIME_IMPORTS), sorted(
        parent_imports & FORBIDDEN_RUNTIME_IMPORTS
    )

    test_imports = _top_level_imports(THIS_TEST_PATH)
    assert test_imports <= ALLOWED_TEST_IMPORTS, sorted(test_imports - ALLOWED_TEST_IMPORTS)

    fixture = _fixture()
    assert WORK_ITEM_ID in fixture["issue_refs"]
    assert PARENT_WORK_ITEM_ID in fixture["issue_refs"]
    assert SIBLING_WORK_ITEM_ID in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True

    collected_keys: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, val in node.items():
                collected_keys.add(str(key).lower())
                _walk(val)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(fixture)
    assert not (collected_keys & FORBIDDEN_FIXTURE_KEYS), sorted(
        collected_keys & FORBIDDEN_FIXTURE_KEYS
    )

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for rx, label in RAW_SECRET_PATTERNS:
        assert not rx.search(raw_fixture), f"fixture matched raw secret pattern: {label}"

    for record in fixture["mock_store_records"]:
        for ver in record["versions"]:
            sentinel = ver["fabricated_sentinel"]
            lowered = sentinel.lower()
            assert any(marker in lowered for marker in SYNTHETIC_SENTINEL_MARKERS), sentinel


def test_doc_reason_codes_and_links_sync_with_fixture_and_enum() -> None:
    fixture = _fixture()
    doc = _doc()

    parsed_classes = parse_secret_classes_table(doc)
    expected_classes = [
        (
            c["secret_class"],
            c["category"],
            c["issuance_actor"],
            c["holder_role"],
            c["distribution_channel"],
            c["rotation_interval"],
            c["revocation_expiration"],
            c["collection_boundary"],
        )
        for c in fixture["secret_classes"]
    ]
    assert parsed_classes == expected_classes

    parsed_reasons = parse_reason_codes_table(doc)
    expected_reasons = [
        (
            r["reason_code"],
            str(r["http_status"]),
            str(r["fail_closed"]).lower(),
            r["trigger_condition"],
        )
        for r in fixture["reason_codes"]
    ]
    assert parsed_reasons == expected_reasons

    # Exact parity between SecretReasonCode enum, REASON_HTTP_STATUS, and fixture.
    fixture_reason_map = {r["reason_code"]: r for r in fixture["reason_codes"]}
    assert set(fixture_reason_map) == {code.value for code in SecretReasonCode}
    assert len(fixture_reason_map) == 11
    for code in SecretReasonCode:
        entry = fixture_reason_map[code.value]
        assert entry["fail_closed"] is True, code.value
        assert REASON_HTTP_STATUS[code] == entry["http_status"], code.value

    for phrase in (
        "UAD-E16-WP11-T01-ST02",
        "os.environ",
        "reason_code",
        "\"details\": {}",
    ):
        assert phrase in doc, phrase

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


# -------------------- 2. fixture resolution cases & reason-code-only redaction


def test_all_fixture_resolution_cases_fail_closed_with_reason_code_only() -> None:
    logger, stream = _make_captured_logger("uad.st02.secrets.fixture_cases", level=logging.DEBUG)
    resolver, fixture = _make_resolver(logger)
    sentinels = resolver.registered_sentinels()
    assert len(sentinels) >= 9

    cases = fixture["resolution_cases"]
    assert {"positive", "negative", "boundary", "uncertainty"} <= {c["kind"] for c in cases}

    for case in cases:
        stream.truncate(0)
        stream.seek(0)
        resolver.unavailable = bool(case.get("simulate_store_failure"))
        expected = case["expected"]

        if expected["resolved"]:
            lease = resolver.resolve(
                secret_ref=case["secret_ref"],
                caller_role=case["caller_role"],
                caller_environment=case["caller_environment"],
                caller_tenant_id=case["caller_tenant_id"],
                caller_device_id=case["caller_device_id"],
                at=case["at"],
                purpose=case.get("purpose", "runtime"),
            )
            assert isinstance(lease, OpaqueSecretLease)
            assert lease.version == expected["version"], case["case_id"]
            receipt = lease.to_receipt()
            assert receipt["resolved"] is True
            assert receipt["redacted_value"] == "[REDACTED]"

            ok_receipt, receipt_reason = scan_artifact_for_secret_exposure(receipt, sentinels)
            assert ok_receipt is True and receipt_reason is None, case["case_id"]

            log_lines = [ln for ln in stream.getvalue().strip().splitlines() if ln]
            assert len(log_lines) == 1, case["case_id"]
            log_payload = json.loads(log_lines[0])
            assert log_payload["event"] == "secret_resolved"
            assert set(log_payload.keys()) == {
                "event",
                "secret_class",
                "environment",
                "version",
            }
            ok_log, log_reason = scan_artifact_for_secret_exposure(log_payload, sentinels)
            assert ok_log is True and log_reason is None

            rendered = json.dumps(receipt) + "\n" + str(lease) + "\n" + repr(lease) + "\n" + stream.getvalue()
            for sentinel in sentinels:
                assert sentinel not in rendered, (case["case_id"], sentinel)

            # Consuming in memory returns the sentinel only; it never mutates receipt/str/logs.
            in_memory_val = lease.consume_in_memory()
            assert in_memory_val in sentinels
            assert in_memory_val not in json.dumps(lease.to_receipt())
            assert in_memory_val not in str(lease)
            assert in_memory_val not in repr(lease)
            assert in_memory_val not in stream.getvalue()
        else:
            with pytest.raises(SecretResolutionError) as exc_info:
                resolver.resolve(
                    secret_ref=case["secret_ref"],
                    caller_role=case["caller_role"],
                    caller_environment=case["caller_environment"],
                    caller_tenant_id=case["caller_tenant_id"],
                    caller_device_id=case["caller_device_id"],
                    at=case["at"],
                    purpose=case.get("purpose", "runtime"),
                )
            _assert_reason_code_only_failure(
                err=exc_info.value,
                log_text=stream.getvalue(),
                expected_reason_code=expected["reason_code"],
                expected_http_status=expected["http_status"],
                sentinels=sentinels,
                forbidden_substrings=(
                    case["secret_ref"],
                    case["caller_role"],
                    case["at"],
                    case["caller_tenant_id"] or "",
                    case["caller_device_id"] or "",
                ),
            )


def test_every_resolver_reason_code_and_boundary_never_dumps_env_or_store(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_sentinels = {
        "UAD_TEST_DB_PASS_SENTINEL": "SENTINEL-FAKE-ENV-DB-PASS-01",
        "UAD_TEST_KMS_KEY_SENTINEL": "SENTINEL-FAKE-ENV-KMS-KEY-02",
        "UAD_TEST_API_SECRET_SENTINEL": "SENTINEL-FAKE-ENV-API-SEC-03",
    }
    for env_key, env_val in env_sentinels.items():
        monkeypatch.setenv(env_key, env_val)
        assert os.environ.get(env_key) == env_val

    logger, stream = _make_captured_logger("uad.st02.secrets.all_codes", level=logging.DEBUG)
    fixture = _fixture()
    extra_records = copy.deepcopy(fixture["mock_store_records"])
    # Synthetic edge-case records: empty versions, missing active, unknown state, empty sentinel.
    extra_records.extend(
        [
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-empty-versions",
                "secret_class": "db_userdata_service_cred",
                "environment": "local_test",
                "allowed_roles": ["role_collector_ingest"],
                "tenant_id": None,
                "device_id": None,
                "issuer_account": "issuer-nonprod-test-example",
                "versions": [],
            },
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-unknown-state",
                "secret_class": "db_userdata_service_cred",
                "environment": "local_test",
                "allowed_roles": ["role_collector_ingest"],
                "tenant_id": None,
                "device_id": None,
                "issuer_account": "issuer-nonprod-test-example",
                "versions": [
                    {
                        "version": "v2026-06-01",
                        "state": "pending_staging_unknown",
                        "not_before": "2026-06-01T00:00:00Z",
                        "expires_at": "2026-07-01T00:00:00Z",
                        "grace_seconds": 0,
                        "fabricated_sentinel": "SENTINEL-FAKE-UNKNOWN-STATE-EXAMPLE",
                    }
                ],
            },
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-blank-sentinel",
                "secret_class": "db_userdata_service_cred",
                "environment": "local_test",
                "allowed_roles": ["role_collector_ingest"],
                "tenant_id": None,
                "device_id": None,
                "issuer_account": "issuer-nonprod-test-example",
                "versions": [
                    {
                        "version": "v2026-06-01",
                        "state": "active",
                        "not_before": "2026-06-01T00:00:00Z",
                        "expires_at": "2026-07-01T00:00:00Z",
                        "grace_seconds": 0,
                        "fabricated_sentinel": "",
                    }
                ],
            },
        ]
    )
    resolver, _ = _make_resolver(logger, records=extra_records)
    sentinels = resolver.registered_sentinels() | set(env_sentinels.values())
    forbidden_fragments = (
        *env_sentinels.keys(),
        *env_sentinels.values(),
        "issuer-nonprod-test-example",
        "issuer-prod-isolated-example",
        "fabricated_sentinel",
        "allowed_roles",
    )

    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    device_a = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

    failure_scenarios: list[tuple[str, dict[str, Any], str, int, dict[str, bool]]] = [
        (
            "invalid_non_string_ref",
            {
                "secret_ref": None,
                "caller_role": "role_collector_ingest",
                "caller_environment": "local_test",
                "at": "2026-06-01T12:00:00Z",
            },
            "invalid_secret_ref",
            400,
            {},
        ),
        (
            "invalid_malformed_uri",
            {
                "secret_ref": "https://example.invalid/secret",
                "caller_role": "role_collector_ingest",
                "caller_environment": "local_test",
                "at": "2026-06-01T12:00:00Z",
            },
            "invalid_secret_ref",
            400,
            {},
        ),
        (
            "invalid_unknown_secret_class",
            {
                "secret_ref": "secretref://local-test/unregistered-secret-class/example-01",
                "caller_role": "role_collector_ingest",
                "caller_environment": "local_test",
                "at": "2026-06-01T12:00:00Z",
            },
            "invalid_secret_ref",
            400,
            {},
        ),
        (
            "environment_mismatch_staging_to_local",
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-ingest-writer",
                "caller_role": "role_collector_ingest",
                "caller_environment": "staging",
                "at": "2026-06-01T12:00:00Z",
            },
            "environment_mismatch",
            403,
            {},
        ),
        (
            "secret_absent_missing_record",
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-missing-record",
                "caller_role": "role_collector_ingest",
                "caller_environment": "local_test",
                "at": "2026-06-01T12:00:00Z",
            },
            "secret_absent",
            403,
            {},
        ),
        (
            "secret_absent_missing_pinned_version",
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-ingest-writer#v2099-01-01",
                "caller_role": "role_collector_ingest",
                "caller_environment": "local_test",
                "at": "2026-06-01T12:00:00Z",
            },
            "secret_absent",
            403,
            {},
        ),
        (
            "secret_absent_empty_versions",
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-empty-versions",
                "caller_role": "role_collector_ingest",
                "caller_environment": "local_test",
                "at": "2026-06-01T12:00:00Z",
            },
            "secret_absent",
            403,
            {},
        ),
        (
            "secret_absent_unknown_version_state",
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-unknown-state#v2026-06-01",
                "caller_role": "role_collector_ingest",
                "caller_environment": "local_test",
                "at": "2026-06-01T12:00:00Z",
            },
            "secret_absent",
            403,
            {},
        ),
        (
            "secret_absent_blank_sentinel",
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-blank-sentinel",
                "caller_role": "role_collector_ingest",
                "caller_environment": "local_test",
                "at": "2026-06-01T12:00:00Z",
            },
            "secret_absent",
            403,
            {},
        ),
        (
            "access_denied_wrong_role",
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-ingest-writer",
                "caller_role": "role_catalog_maintainer",
                "caller_environment": "local_test",
                "at": "2026-06-01T12:00:00Z",
            },
            "access_denied",
            403,
            {},
        ),
        (
            "access_denied_grace_version_runtime_purpose",
            {
                "secret_ref": "secretref://local-test/collector-ingest-device-cred/example-tenant-a-device-01#v2026-05-01",
                "caller_role": "role_collector_client",
                "caller_environment": "local_test",
                "caller_tenant_id": tenant_a,
                "caller_device_id": device_a,
                "at": "2026-06-01T00:30:00Z",
                "purpose": "runtime",
            },
            "access_denied",
            403,
            {},
        ),
        (
            "scope_mismatch_missing_device_id",
            {
                "secret_ref": "secretref://local-test/compute-execution-optin-cred/example-tenant-a-device-01",
                "caller_role": "role_compute_worker",
                "caller_environment": "local_test",
                "caller_tenant_id": tenant_a,
                "caller_device_id": None,
                "at": "2026-06-01T12:00:00Z",
            },
            "scope_mismatch",
            403,
            {},
        ),
        (
            "secret_revoked_explicit",
            {
                "secret_ref": "secretref://local-test/collector-ingest-device-cred/example-tenant-a-device-01#v2026-04-01-revoked",
                "caller_role": "role_collector_client",
                "caller_environment": "local_test",
                "caller_tenant_id": tenant_a,
                "caller_device_id": device_a,
                "at": "2026-04-15T12:00:00Z",
            },
            "secret_revoked",
            403,
            {},
        ),
        (
            "secret_expired_before_not_before",
            {
                "secret_ref": "secretref://local-test/collector-enrollment-bootstrap/example-tenant-a-enroll-01",
                "caller_role": "role_collector_client",
                "caller_environment": "local_test",
                "caller_tenant_id": tenant_a,
                "caller_device_id": device_a,
                "at": "2026-06-01T11:49:59Z",
            },
            "secret_expired",
            403,
            {},
        ),
        (
            "secret_expired_at_expires_at",
            {
                "secret_ref": "secretref://local-test/collector-enrollment-bootstrap/example-tenant-a-enroll-01",
                "caller_role": "role_collector_client",
                "caller_environment": "local_test",
                "caller_tenant_id": tenant_a,
                "caller_device_id": device_a,
                "at": "2026-06-01T12:05:00Z",
            },
            "secret_expired",
            403,
            {},
        ),
        (
            "rotation_grace_expired_at_boundary",
            {
                "secret_ref": "secretref://local-test/collector-ingest-device-cred/example-tenant-a-device-01#v2026-05-01",
                "caller_role": "role_collector_client",
                "caller_environment": "local_test",
                "caller_tenant_id": tenant_a,
                "caller_device_id": device_a,
                "at": "2026-06-01T01:00:00Z",
                "purpose": "verify_only",
            },
            "rotation_grace_expired",
            403,
            {},
        ),
        (
            "resolver_unavailable_flag",
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-ingest-writer",
                "caller_role": "role_collector_ingest",
                "caller_environment": "local_test",
                "at": "2026-06-01T12:00:00Z",
            },
            "resolver_unavailable",
            503,
            {"unavailable": True},
        ),
        (
            "resolver_unavailable_internal_exception",
            {
                "secret_ref": "secretref://local-test/db-userdata-service-cred/example-ingest-writer",
                "caller_role": "role_collector_ingest",
                "caller_environment": "local_test",
                "at": "2026-06-01T12:00:00Z",
            },
            "resolver_unavailable",
            503,
            {"simulate_internal_exception": True},
        ),
    ]

    for label, kwargs, expected_code, expected_status, flags in failure_scenarios:
        stream.truncate(0)
        stream.seek(0)
        resolver.unavailable = bool(flags.get("unavailable", False))
        resolver.simulate_internal_exception = bool(flags.get("simulate_internal_exception", False))

        with pytest.raises(SecretResolutionError) as exc_info:
            resolver.resolve(**kwargs)

        _assert_reason_code_only_failure(
            err=exc_info.value,
            log_text=stream.getvalue(),
            expected_reason_code=expected_code,
            expected_http_status=expected_status,
            sentinels=sentinels,
            forbidden_substrings=(
                *forbidden_fragments,
                str(kwargs.get("secret_ref") or ""),
                str(kwargs.get("caller_role") or ""),
                label,
            ),
        )


# ------------------------------- 3. synthetic rotation & revocation w/ output


def test_synthetic_rotation_overlap_grace_and_revocation_captured_output() -> None:
    logger, stream = _make_captured_logger("uad.st02.secrets.rotation", level=logging.DEBUG)
    original_records = copy.deepcopy(_fixture()["mock_store_records"])
    records_snapshot = copy.deepcopy(original_records)
    resolver, _ = _make_resolver(logger, records=original_records)

    target_ref = "secretref://local-test/collector-ingest-device-cred/example-tenant-a-device-01"
    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    device_a = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    v2_sentinel = "SENTINEL-FAKE-TEST-LOCAL-COLLECTOR-V2-EXAMPLE"
    v3_sentinel = "SENTINEL-FAKE-TEST-LOCAL-COLLECTOR-V3-ROTATED-EXAMPLE"
    v4_sentinel = "SENTINEL-FAKE-TEST-LOCAL-COLLECTOR-V4-ROTATED-EXAMPLE"
    all_sentinels = resolver.registered_sentinels() | {v3_sentinel, v4_sentinel}

    # Pre-rotation: unpinned resolves v2; v3 is absent with reason-code-only log/API error.
    stream.truncate(0)
    stream.seek(0)
    lease_v2 = resolver.resolve(
        secret_ref=target_ref,
        caller_role="role_collector_client",
        caller_environment="local_test",
        caller_tenant_id=tenant_a,
        caller_device_id=device_a,
        at="2026-06-15T00:00:00Z",
    )
    assert lease_v2.version == "v2026-06-01"
    assert lease_v2.consume_in_memory() == v2_sentinel

    stream.truncate(0)
    stream.seek(0)
    with pytest.raises(SecretResolutionError) as pre_rot_exc:
        resolver.resolve(
            secret_ref=f"{target_ref}#v2026-06-15",
            caller_role="role_collector_client",
            caller_environment="local_test",
            caller_tenant_id=tenant_a,
            caller_device_id=device_a,
            at="2026-06-15T00:00:00Z",
        )
    _assert_reason_code_only_failure(
        err=pre_rot_exc.value,
        log_text=stream.getvalue(),
        expected_reason_code="secret_absent",
        expected_http_status=403,
        sentinels=all_sentinels,
        forbidden_substrings=(target_ref, tenant_a, device_a),
    )

    # Rotate v2 -> v3 with 1800s grace window.
    resolver.rotate(
        secret_ref=target_ref,
        new_version="v2026-06-15",
        new_sentinel=v3_sentinel,
        not_before="2026-06-15T00:00:00Z",
        expires_at="2026-07-15T00:00:00Z",
        grace_seconds=1800,
    )
    # Input fixture list passed to constructor must remain unmutated.
    assert original_records == records_snapshot

    # New active version resolves cleanly with zero sentinel echoes.
    stream.truncate(0)
    stream.seek(0)
    lease_v3 = resolver.resolve(
        secret_ref=target_ref,
        caller_role="role_collector_client",
        caller_environment="local_test",
        caller_tenant_id=tenant_a,
        caller_device_id=device_a,
        at="2026-06-15T00:10:00Z",
    )
    assert lease_v3.version == "v2026-06-15"
    assert lease_v3.consume_in_memory() == v3_sentinel
    assert lease_v3.to_receipt()["redacted_value"] == "[REDACTED]"
    for forbidden in all_sentinels:
        assert forbidden not in stream.getvalue()
        assert forbidden not in str(lease_v3)
        assert forbidden not in repr(lease_v3)
        assert forbidden not in json.dumps(lease_v3.to_receipt())

    # Retired v2 resolves for verify_only at 1799s (1s before grace expiry).
    stream.truncate(0)
    stream.seek(0)
    grace_lease = resolver.resolve(
        secret_ref=f"{target_ref}#v2026-06-01",
        caller_role="role_collector_client",
        caller_environment="local_test",
        caller_tenant_id=tenant_a,
        caller_device_id=device_a,
        at="2026-06-15T00:29:59Z",
        purpose="verify_only",
    )
    assert grace_lease.version == "v2026-06-01"
    assert grace_lease.consume_in_memory() == v2_sentinel
    for forbidden in all_sentinels:
        assert forbidden not in stream.getvalue()

    # Retired v2 denied for runtime purpose during grace window.
    stream.truncate(0)
    stream.seek(0)
    with pytest.raises(SecretResolutionError) as grace_runtime_exc:
        resolver.resolve(
            secret_ref=f"{target_ref}#v2026-06-01",
            caller_role="role_collector_client",
            caller_environment="local_test",
            caller_tenant_id=tenant_a,
            caller_device_id=device_a,
            at="2026-06-15T00:10:00Z",
            purpose="runtime",
        )
    _assert_reason_code_only_failure(
        err=grace_runtime_exc.value,
        log_text=stream.getvalue(),
        expected_reason_code="access_denied",
        expected_http_status=403,
        sentinels=all_sentinels,
        forbidden_substrings=(target_ref, "v2026-06-01", tenant_a, device_a),
    )

    # Retired v2 fails closed at exact end of 1800s grace window.
    stream.truncate(0)
    stream.seek(0)
    with pytest.raises(SecretResolutionError) as grace_expired_exc:
        resolver.resolve(
            secret_ref=f"{target_ref}#v2026-06-01",
            caller_role="role_collector_client",
            caller_environment="local_test",
            caller_tenant_id=tenant_a,
            caller_device_id=device_a,
            at="2026-06-15T00:30:00Z",
            purpose="verify_only",
        )
    _assert_reason_code_only_failure(
        err=grace_expired_exc.value,
        log_text=stream.getvalue(),
        expected_reason_code="rotation_grace_expired",
        expected_http_status=403,
        sentinels=all_sentinels,
        forbidden_substrings=(target_ref, "v2026-06-01", tenant_a, device_a),
    )

    # Second rotation v3 -> v4, followed by immediate revocation of v4.
    resolver.rotate(
        secret_ref=target_ref,
        new_version="v2026-06-20",
        new_sentinel=v4_sentinel,
        not_before="2026-06-20T00:00:00Z",
        expires_at="2026-07-20T00:00:00Z",
        grace_seconds=900,
    )
    resolver.revoke(secret_ref=target_ref, version="v2026-06-20")

    # Pinned #v4 fails with secret_revoked; unpinned ref fails closed with secret_absent
    # (never falls back silently to rotate_grace_verify_only).
    stream.truncate(0)
    stream.seek(0)
    with pytest.raises(SecretResolutionError) as pinned_revoked_exc:
        resolver.resolve(
            secret_ref=f"{target_ref}#v2026-06-20",
            caller_role="role_collector_client",
            caller_environment="local_test",
            caller_tenant_id=tenant_a,
            caller_device_id=device_a,
            at="2026-06-20T00:05:00Z",
        )
    _assert_reason_code_only_failure(
        err=pinned_revoked_exc.value,
        log_text=stream.getvalue(),
        expected_reason_code="secret_revoked",
        expected_http_status=403,
        sentinels=all_sentinels,
        forbidden_substrings=(target_ref, "v2026-06-20", tenant_a, device_a),
    )

    stream.truncate(0)
    stream.seek(0)
    with pytest.raises(SecretResolutionError) as unpinned_after_revoke_exc:
        resolver.resolve(
            secret_ref=target_ref,
            caller_role="role_collector_client",
            caller_environment="local_test",
            caller_tenant_id=tenant_a,
            caller_device_id=device_a,
            at="2026-06-20T00:05:00Z",
        )
    _assert_reason_code_only_failure(
        err=unpinned_after_revoke_exc.value,
        log_text=stream.getvalue(),
        expected_reason_code="secret_absent",
        expected_http_status=403,
        sentinels=all_sentinels,
        forbidden_substrings=(target_ref, tenant_a, device_a),
    )

    # Rotate/revoke on missing ref or version also fail closed with secret_absent.
    with pytest.raises(SecretResolutionError) as rot_missing_exc:
        resolver.rotate(
            secret_ref="secretref://local-test/db-userdata-service-cred/example-missing",
            new_version="v1",
            new_sentinel="SENTINEL-FAKE-UNUSED-EXAMPLE",
            not_before="2026-06-01T00:00:00Z",
            expires_at="2026-07-01T00:00:00Z",
        )
    assert rot_missing_exc.value.reason_code is SecretReasonCode.SECRET_ABSENT

    with pytest.raises(SecretResolutionError) as rev_missing_exc:
        resolver.revoke(secret_ref=target_ref, version="v-does-not-exist")
    assert rev_missing_exc.value.reason_code is SecretReasonCode.SECRET_ABSENT


# ------------------------- 4. exposure scanner, separation & boundary controls


def test_exposure_scanner_blocks_all_forbidden_keys_sentinels_and_raw_patterns() -> None:
    logger, _ = _make_captured_logger("uad.st02.secrets.scanner")
    resolver, _ = _make_resolver(logger)
    sentinels = resolver.registered_sentinels()

    clean_payloads: list[Any] = [
        {"event": "secret_resolved", "secret_ref": "secretref://local-test/db-userdata-service-cred/example-ingest-writer"},
        SecretResolutionError(SecretReasonCode.ACCESS_DENIED).to_api_error(),
        {"reason_code": "secret_absent"},
        ["safe", {"redacted_value": "[REDACTED]"}],
    ]
    for clean in clean_payloads:
        ok, reason = scan_artifact_for_secret_exposure(clean, sentinels)
        assert ok is True and reason is None, clean

    # Every forbidden exposure key must be rejected (case-insensitive & nested).
    for key in sorted(FORBIDDEN_EXPOSURE_KEY_NAMES):
        top_bad = {key: "placeholder"}
        nested_bad = {"wrapper": [{"inner": {key.upper(): "placeholder"}}]}
        for payload in (top_bad, nested_bad):
            ok, reason = scan_artifact_for_secret_exposure(payload, sentinels)
            assert ok is False, key
            assert reason is SecretReasonCode.SECRET_EXPOSURE_DETECTED, key

    # Every registered sentinel must be rejected even when embedded in text or lists.
    for sentinel in sorted(sentinels):
        ok, reason = scan_artifact_for_secret_exposure(
            {"messages": [f"context prefix {sentinel} suffix"]},
            sentinels,
        )
        assert ok is False, sentinel
        assert reason is SecretReasonCode.SECRET_EXPOSURE_DETECTED, sentinel

    # Construct raw-secret-shaped test probes dynamically so no static secret literals exist.
    synthetic_raw_probes = [
        "-----BEGIN " + "RSA PRIVATE KEY-----",
        "AKIA" + "0000111122223333",
        "ghp_" + "A" * 24,
        "xoxb-" + "1234567890-abcdef",
        "sk_live_" + "test0000001111",
        "eyJ" + "hbGciOiJub25lIn0." + "eyJzdWIiOiJ0ZXN0In0." + "c2lnbmF0dXJlX3Rlc3Q",
    ]
    for probe in synthetic_raw_probes:
        ok, reason = scan_artifact_for_secret_exposure({"diagnostic": probe}, sentinels)
        assert ok is False, probe[:12]
        assert reason is SecretReasonCode.SECRET_EXPOSURE_DETECTED


def test_three_collection_and_passive_vs_compute_custody_boundaries() -> None:
    logger, stream = _make_captured_logger("uad.st02.secrets.boundaries")
    resolver, fixture = _make_resolver(logger)
    sentinels = resolver.registered_sentinels()

    # Negative control: passive collector cannot resolve compute opt-in credential,
    # and compute worker cannot resolve passive collector or DB credentials.
    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    device_a = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

    cross_boundary_calls = [
        (
            "secretref://local-test/compute-execution-optin-cred/example-tenant-a-device-01",
            "role_collector_client",
            "local_test",
            tenant_a,
            device_a,
        ),
        (
            "secretref://local-test/collector-ingest-device-cred/example-tenant-a-device-01",
            "role_compute_worker",
            "local_test",
            tenant_a,
            device_a,
        ),
        (
            "secretref://local-test/db-userdata-service-cred/example-ingest-writer",
            "role_catalog_maintainer",
            "local_test",
            None,
            None,
        ),
        (
            "secretref://staging/db-catalog-maintainer-cred/example-catalog-writer",
            "role_collector_ingest",
            "staging",
            None,
            None,
        ),
        (
            "secretref://staging/kms-catalog-key-handle/staging-catalog-cmek-example",
            "role_user_api",
            "staging",
            None,
            None,
        ),
        (
            "secretref://production/kms-userdata-cmek-handle/prod-userdata-cmek-example",
            "role_catalog_maintainer",
            "production",
            None,
            None,
        ),
    ]
    for ref, role, env, tid, did in cross_boundary_calls:
        stream.truncate(0)
        stream.seek(0)
        with pytest.raises(SecretResolutionError) as exc_info:
            resolver.resolve(
                secret_ref=ref,
                caller_role=role,
                caller_environment=env,
                caller_tenant_id=tid,
                caller_device_id=did,
                at="2026-06-01T12:00:00Z",
            )
        _assert_reason_code_only_failure(
            err=exc_info.value,
            log_text=stream.getvalue(),
            expected_reason_code="access_denied",
            expected_http_status=403,
            sentinels=sentinels,
            forbidden_substrings=(ref, role, tid or "", did or ""),
        )

    # Every env_separation_cases negative control fails closed with expected reason_code.
    profiles = fixture["environment_profiles"]
    for case in fixture["env_separation_cases"]:
        ok, reason = lint_environment_separation(case["configs"], profiles)
        expected = case["expected"]
        assert ok is expected["valid"], case["case_id"]
        if expected["valid"]:
            assert reason is None
        else:
            assert reason is not None and reason.value == expected["reason_code"]


# ---------------- 5. scoped ST02 report & explicit unexercised capabilities


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return explicit unexercised capability records for offline verification."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def build_st02_verification_report() -> dict[str, Any]:
    """Replay ST02 failure, redaction, and rotation checks in-memory without mutating files."""
    tracked_paths = {
        "secrets_doc": DOC_PATH,
        "secrets_fixture": FIXTURE_PATH,
        "parent_module": PARENT_MODULE_PATH,
        "parent_tests": PARENT_TEST_PATH,
        "sibling_st01": SIBLING_ST01_PATH,
        "identity_errors": IDENTITY_ERRORS_PATH,
    }
    pre_hashes = {name: _sha256_hex(path) for name, path in tracked_paths.items()}

    logger, stream = _make_captured_logger("uad.st02.secrets.report", level=logging.DEBUG)
    resolver, fixture = _make_resolver(logger)
    sentinels = resolver.registered_sentinels()

    case_results: list[dict[str, Any]] = []
    for case in fixture["resolution_cases"]:
        stream.truncate(0)
        stream.seek(0)
        resolver.unavailable = bool(case.get("simulate_store_failure"))
        expected = case["expected"]
        if expected["resolved"]:
            lease = resolver.resolve(
                secret_ref=case["secret_ref"],
                caller_role=case["caller_role"],
                caller_environment=case["caller_environment"],
                caller_tenant_id=case["caller_tenant_id"],
                caller_device_id=case["caller_device_id"],
                at=case["at"],
                purpose=case.get("purpose", "runtime"),
            )
            receipt = lease.to_receipt()
            clean_ok, _ = scan_artifact_for_secret_exposure(receipt, sentinels)
            passed = lease.version == expected["version"] and clean_ok and receipt["redacted_value"] == "[REDACTED]"
        else:
            try:
                resolver.resolve(
                    secret_ref=case["secret_ref"],
                    caller_role=case["caller_role"],
                    caller_environment=case["caller_environment"],
                    caller_tenant_id=case["caller_tenant_id"],
                    caller_device_id=case["caller_device_id"],
                    at=case["at"],
                    purpose=case.get("purpose", "runtime"),
                )
                passed = False
            except SecretResolutionError as exc:
                log_lines = [ln for ln in stream.getvalue().strip().splitlines() if ln]
                passed = (
                    len(log_lines) == 1
                    and json.loads(log_lines[0]) == {"reason_code": expected["reason_code"]}
                    and exc.to_api_error()
                    == {
                        "code": expected["reason_code"],
                        "status": expected["http_status"],
                        "reason_code": expected["reason_code"],
                        "details": {},
                    }
                )
        case_results.append({"case_id": case["case_id"], "passed": passed})

    resolver.unavailable = False
    post_hashes = {name: _sha256_hex(path) for name, path in tracked_paths.items()}

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "work_package": WP_ID,
        "work_package_issue": WP_ISSUE_NUMBER,
        "invariant": PACKAGE_INVARIANT,
        "offline_only": True,
        "synthetic_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "passive_discovery_only": True,
        "operational_approval_granted": False,
        "pinned_artifacts_unmutated": pre_hashes == post_hashes,
        "all_passed": all(r["passed"] for r in case_results),
        "exercised": {
            "secret_classes": len(fixture["secret_classes"]),
            "reason_codes": len(fixture["reason_codes"]),
            "resolution_cases": len(case_results),
            "env_separation_cases": len(fixture["env_separation_cases"]),
            "forbidden_exposure_keys": len(FORBIDDEN_EXPOSURE_KEY_NAMES),
            "raw_secret_patterns": len(RAW_SECRET_PATTERNS),
        },
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    report = build_st02_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["work_package"] == WP_ID
    assert report["work_package_issue"] == WP_ISSUE_NUMBER
    assert report["offline_only"] is True
    assert report["synthetic_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["passive_discovery_only"] is True
    assert report["operational_approval_granted"] is False
    assert report["pinned_artifacts_unmutated"] is True
    assert report["all_passed"] is True
    assert report["exercised"] == {
        "secret_classes": 8,
        "reason_codes": 11,
        "resolution_cases": 15,
        "env_separation_cases": 11,
        "forbidden_exposure_keys": 10,
        "raw_secret_patterns": 6,
    }

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) == 5
    assert {item["status"] for item in unexercised} == {
        "not_run",
        "unknown",
        "not_supported",
    }

    seen_ids: set[str] = set()
    for item in unexercised:
        cid = item["capability_id"]
        assert cid.startswith("UNEXERCISED-")
        assert cid not in seen_ids
        seen_ids.add(cid)
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.is_file(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), cid
