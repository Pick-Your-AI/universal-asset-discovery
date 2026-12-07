"""Contract and unit tests for startup environment overlay validation (UAD-E17-WP07-T01, #1284).

Validates config/environment.schema.json, sample dev/staging/production overlays
with dummy secret references, URL/environment/tenant/timeout/TLS/collection
type and policy checks, and fail-closed refusal of unresolved references and
malformed payloads without leaking any secret values.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = ROOT / "config" / "environment.schema.json"
OVERLAYS_DIR = ROOT / "config" / "overlays"
VALIDATOR_PATH = (
    ROOT
    / "infrastructure"
    / "validate-environment-overlays-at-startup"
    / "e17_wp07_validate_environment_overlays_at_startup.py"
)

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp07_validate_environment_overlays_at_startup",
    VALIDATOR_PATH,
)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

ErrorCode = _MOD.ErrorCode
StartupValidationError = _MOD.StartupValidationError
TIMEOUT_BOUNDS = _MOD.TIMEOUT_BOUNDS
assert_startup_overlay_valid = _MOD.assert_startup_overlay_valid
load_schema = _MOD.load_schema
validate_overlay = _MOD.validate_overlay
validate_overlay_file = _MOD.validate_overlay_file
validate_overlay_text = _MOD.validate_overlay_text


def _dummy_resolver_for(overlay: dict) -> dict[str, str]:
    """Build a synthetic in-memory resolver mapping every declared ref to a dummy value."""
    return {
        ref_value: f"synthetic-resolved-dummy-{idx}"
        for idx, ref_value in enumerate(overlay["secret_refs"].values(), start=1)
    }


def _load_overlay(env_name: str) -> dict:
    return json.loads((OVERLAYS_DIR / f"{env_name}.json").read_text(encoding="utf-8"))


def _run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", str(VALIDATOR_PATH), *args],
        capture_output=True,
        text=True,
    )


# ---------------------------------------------------------------------------
# Schema & sample overlay contracts
# ---------------------------------------------------------------------------


def test_schema_file_exists_and_declares_required_contract() -> None:
    assert SCHEMA_PATH.is_file(), SCHEMA_PATH
    schema = load_schema(SCHEMA_PATH)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == {
        "schema_version",
        "environment",
        "endpoints",
        "tls",
        "tenant_defaults",
        "timeouts",
        "secret_refs",
        "collections",
    }
    assert schema["properties"]["environment"]["enum"] == ["dev", "staging", "production"]
    assert schema["properties"]["tenant_defaults"]["properties"]["passive_discovery_only"] == {"const": True}
    assert schema["properties"]["tenant_defaults"]["properties"]["compute_opt_in_default"] == {"const": False}
    for key, (low, high) in TIMEOUT_BOUNDS.items():
        prop = schema["properties"]["timeouts"]["properties"][key]
        assert prop["type"] == "integer"
        assert prop["minimum"] == low
        assert prop["maximum"] == high


@pytest.mark.parametrize("env_name", ["dev", "staging", "production"])
def test_sample_overlays_validate_with_dummy_resolver(env_name: str) -> None:
    overlay_path = OVERLAYS_DIR / f"{env_name}.json"
    assert overlay_path.is_file(), overlay_path
    overlay = _load_overlay(env_name)
    resolver = _dummy_resolver_for(overlay)

    result = validate_overlay_file(
        overlay_path,
        secret_resolver=resolver,
        require_resolver=True,
        schema_path=SCHEMA_PATH,
    )
    assert result.valid is True, result.issues
    assert result.environment == env_name
    assert len(result.checked_secret_refs) == 5

    summary = assert_startup_overlay_valid(
        overlay,
        secret_resolver=resolver,
        require_resolver=True,
    )
    assert summary["valid"] is True
    assert summary["environment"] == env_name
    # Sanitized summary never exposes resolved secret values.
    serialized = json.dumps(summary)
    for resolved_val in resolver.values():
        assert resolved_val not in serialized


# ---------------------------------------------------------------------------
# Acceptance criteria: production rejections before startup
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "endpoint_key,loopback_url",
    [
        ("api_url", "https://127.0.0.1:8443"),
        ("api_url", "https://127.0.1.5"),
        ("ingest_url", "https://localhost:8443"),
        ("ingest_url", "https://ingest.localhost"),
        ("dashboard_url", "https://[::1]:8443"),
        ("dashboard_url", "https://0.0.0.0:8443"),
        ("api_url", "https://fixture.api.example"),
        ("dashboard_url", "https://dashboard.local"),
        ("database_url", "postgresql+tls://127.0.0.1:5432/uad_prod"),
        ("database_url", "postgresql+tls://localhost:5432/uad_prod"),
    ],
)
def test_production_rejects_loopback_and_fixture_endpoints(
    endpoint_key: str, loopback_url: str
) -> None:
    overlay = _load_overlay("production")
    overlay["endpoints"][endpoint_key] = loopback_url
    resolver = _dummy_resolver_for(overlay)

    result = validate_overlay(overlay, secret_resolver=resolver, require_resolver=True)
    assert result.valid is False
    assert any(
        issue.field == f"endpoints.{endpoint_key}"
        and issue.code == ErrorCode.LOOPBACK_ENDPOINT_REJECTED.value
        for issue in result.issues
    )
    with pytest.raises(StartupValidationError):
        assert_startup_overlay_valid(overlay, secret_resolver=resolver)


def test_staging_also_rejects_loopback_endpoints() -> None:
    overlay = _load_overlay("staging")
    overlay["endpoints"]["api_url"] = "https://127.0.0.1:8443"
    result = validate_overlay(overlay, secret_resolver=_dummy_resolver_for(overlay))
    assert result.valid is False
    assert any(
        issue.code == ErrorCode.LOOPBACK_ENDPOINT_REJECTED.value
        for issue in result.issues
    )


@pytest.mark.parametrize(
    "tls_patch,expected_code",
    [
        ({"enabled": False}, ErrorCode.TLS_DISABLED.value),
        ({"verify_certificates": False}, ErrorCode.INSECURE_TLS_POLICY.value),
        ({"allow_self_signed": True}, ErrorCode.INSECURE_TLS_POLICY.value),
        ({"require_mtls_for_collectors": False}, ErrorCode.INSECURE_TLS_POLICY.value),
        ({"allow_insecure_fallback": True}, ErrorCode.INSECURE_TLS_POLICY.value),
        ({"min_version": "TLSv1.2"}, ErrorCode.INSECURE_TLS_POLICY.value),
        ({"min_version": "none"}, ErrorCode.INSECURE_TLS_POLICY.value),
    ],
)
def test_production_rejects_disabled_or_weak_tls_policy(
    tls_patch: dict, expected_code: str
) -> None:
    overlay = _load_overlay("production")
    overlay["tls"].update(tls_patch)
    resolver = _dummy_resolver_for(overlay)

    result = validate_overlay(overlay, secret_resolver=resolver, require_resolver=True)
    assert result.valid is False
    assert any(issue.code == expected_code for issue in result.issues)


@pytest.mark.parametrize(
    "bad_env,expected_code",
    [
        ("prod", ErrorCode.UNKNOWN_ENVIRONMENT.value),
        ("local", ErrorCode.UNKNOWN_ENVIRONMENT.value),
        ("qa", ErrorCode.UNKNOWN_ENVIRONMENT.value),
        ("PRODUCTION", ErrorCode.UNKNOWN_ENVIRONMENT.value),
        ("", ErrorCode.UNKNOWN_ENVIRONMENT.value),
        (123, ErrorCode.INVALID_TYPE.value),
        (None, ErrorCode.INVALID_TYPE.value),
        (True, ErrorCode.INVALID_TYPE.value),
    ],
)
def test_rejects_unknown_or_non_string_environment_names(
    bad_env: object, expected_code: str
) -> None:
    overlay = _load_overlay("production")
    overlay["environment"] = bad_env
    result = validate_overlay(overlay, require_resolver=False)
    assert result.valid is False
    assert any(
        issue.field == "environment" and issue.code == expected_code
        for issue in result.issues
    )


# ---------------------------------------------------------------------------
# URL, tenant defaults, collection boundary, and timeout bounds checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "endpoint_key,bad_url,expected_code",
    [
        ("api_url", 42, ErrorCode.INVALID_TYPE.value),
        ("api_url", "http://api.prod.uad.example", ErrorCode.INSECURE_ENDPOINT_SCHEME.value),
        ("ingest_url", "ftp://ingest.prod.uad.example", ErrorCode.INVALID_URL.value),
        ("dashboard_url", "https://user:dummy-pw@dashboard.prod.uad.example", ErrorCode.EMBEDDED_URL_CREDENTIALS.value),
        ("api_url", "https://api.prod.uad.example:99999", ErrorCode.INVALID_URL.value),
        ("api_url", " https://api.prod.uad.example", ErrorCode.INVALID_URL.value),
        ("database_url", "postgresql://db.prod.uad.example:5432/uad_prod", ErrorCode.INSECURE_ENDPOINT_SCHEME.value),
        ("database_url", "postgresql+tls://db.prod.uad.example:5432", ErrorCode.INVALID_URL.value),
    ],
)
def test_url_type_and_scheme_checks(
    endpoint_key: str, bad_url: object, expected_code: str
) -> None:
    overlay = _load_overlay("production")
    overlay["endpoints"][endpoint_key] = bad_url
    result = validate_overlay(overlay, secret_resolver=_dummy_resolver_for(overlay))
    assert result.valid is False
    assert any(
        issue.field == f"endpoints.{endpoint_key}" and issue.code == expected_code
        for issue in result.issues
    )


@pytest.mark.parametrize(
    "tenant_patch,expected_code",
    [
        ({"isolation_mode": "dev_explicit"}, ErrorCode.INVALID_TENANT_DEFAULTS.value),
        ({"require_tenant_context": False}, ErrorCode.INVALID_TENANT_DEFAULTS.value),
        ({"allow_fallback_tenant": True, "default_tenant_id": "tenant-prod-example"}, ErrorCode.INVALID_TENANT_DEFAULTS.value),
        ({"default_tenant_id": "tenant-prod-example"}, ErrorCode.INVALID_TENANT_DEFAULTS.value),
        ({"max_tenants_per_query": 2}, ErrorCode.INVALID_TENANT_DEFAULTS.value),
        ({"max_tenants_per_query": True}, ErrorCode.INVALID_TYPE.value),
        ({"default_retention_days": 0}, ErrorCode.INVALID_TENANT_DEFAULTS.value),
        ({"default_retention_days": 3651}, ErrorCode.INVALID_TENANT_DEFAULTS.value),
        ({"passive_discovery_only": False}, ErrorCode.PASSIVE_DISCOVERY_DISABLED.value),
        ({"compute_opt_in_default": True}, ErrorCode.COMPUTE_OPT_IN_NOT_DEFAULT_FALSE.value),
    ],
)
def test_tenant_defaults_rejects_unsafe_or_badly_typed_values(
    tenant_patch: dict, expected_code: str
) -> None:
    overlay = _load_overlay("production")
    overlay["tenant_defaults"].update(tenant_patch)
    result = validate_overlay(overlay, secret_resolver=_dummy_resolver_for(overlay))
    assert result.valid is False
    assert any(issue.code == expected_code for issue in result.issues)


def test_dev_fallback_tenant_requires_valid_slug() -> None:
    overlay = _load_overlay("dev")
    overlay["tenant_defaults"]["default_tenant_id"] = "INVALID_UPPER_TENANT"
    result = validate_overlay(overlay, secret_resolver=_dummy_resolver_for(overlay))
    assert result.valid is False
    assert any(
        issue.field == "tenant_defaults.default_tenant_id"
        and issue.code == ErrorCode.INVALID_TENANT_DEFAULTS.value
        for issue in result.issues
    )


@pytest.mark.parametrize("field_name,bounds", list(TIMEOUT_BOUNDS.items()))
def test_timeout_bounds_inclusive_and_rejects_outliers(
    field_name: str, bounds: tuple[int, int]
) -> None:
    low, high = bounds
    base = _load_overlay("production")
    resolver = _dummy_resolver_for(base)

    # Ensure relational constraint db_connect_timeout_ms <= db_query_timeout_ms stays valid
    # when testing upper bound of db_connect_timeout_ms or lower bound of db_query_timeout_ms.
    for boundary in (low, high):
        ok_overlay = copy.deepcopy(base)
        ok_overlay["timeouts"][field_name] = boundary
        if field_name == "db_connect_timeout_ms":
            ok_overlay["timeouts"]["db_query_timeout_ms"] = max(boundary, 15000)
        elif field_name == "db_query_timeout_ms":
            ok_overlay["timeouts"]["db_connect_timeout_ms"] = min(boundary, 3000)
        res_ok = validate_overlay(ok_overlay, secret_resolver=resolver)
        assert res_ok.valid is True, (field_name, boundary, res_ok.issues)

    for bad_val, expected_code in (
        (low - 1, ErrorCode.TIMEOUT_OUT_OF_BOUNDS.value),
        (high + 1, ErrorCode.TIMEOUT_OUT_OF_BOUNDS.value),
        (True, ErrorCode.INVALID_TYPE.value),
        ("5000", ErrorCode.INVALID_TYPE.value),
        (1234.5, ErrorCode.INVALID_TYPE.value),
    ):
        bad_overlay = copy.deepcopy(base)
        bad_overlay["timeouts"][field_name] = bad_val
        res_bad = validate_overlay(bad_overlay, secret_resolver=resolver)
        assert res_bad.valid is False
        assert any(
            issue.field == f"timeouts.{field_name}" and issue.code == expected_code
            for issue in res_bad.issues
        )


def test_db_connect_timeout_cannot_exceed_query_timeout() -> None:
    overlay = _load_overlay("production")
    overlay["timeouts"]["db_connect_timeout_ms"] = 20000
    overlay["timeouts"]["db_query_timeout_ms"] = 5000
    result = validate_overlay(overlay, secret_resolver=_dummy_resolver_for(overlay))
    assert result.valid is False
    assert any(
        issue.code == ErrorCode.TIMEOUT_RELATION_INVALID.value
        for issue in result.issues
    )


def test_three_collection_boundaries_enforced() -> None:
    overlay = _load_overlay("production")
    overlay["collections"]["hardware_catalog_schema"] = "user_data"
    result = validate_overlay(overlay, secret_resolver=_dummy_resolver_for(overlay))
    assert result.valid is False
    assert any(
        issue.code == ErrorCode.INVALID_COLLECTION_BOUNDARY.value
        for issue in result.issues
    )

    overlay2 = _load_overlay("production")
    overlay2["secret_refs"]["postgres_hardware_catalog_dsn_ref"] = overlay2["secret_refs"][
        "postgres_user_data_dsn_ref"
    ]
    result2 = validate_overlay(overlay2, secret_resolver=_dummy_resolver_for(overlay2))
    assert result2.valid is False
    assert any(
        issue.code == ErrorCode.INVALID_COLLECTION_BOUNDARY.value
        for issue in result2.issues
    )


def test_missing_and_unknown_fields_and_schema_version() -> None:
    overlay = _load_overlay("production")
    overlay["schema_version"] = "2.0.0"
    overlay["unexpected_root_key"] = "bad"
    del overlay["timeouts"]["http_request_timeout_ms"]
    result = validate_overlay(overlay, secret_resolver=_dummy_resolver_for(overlay))
    codes = {(issue.field, issue.code) for issue in result.issues}
    assert ("schema_version", ErrorCode.INVALID_SCHEMA_VERSION.value) in codes
    assert ("unexpected_root_key", ErrorCode.UNKNOWN_FIELD.value) in codes
    assert ("timeouts.http_request_timeout_ms", ErrorCode.MISSING_FIELD.value) in codes


# ---------------------------------------------------------------------------
# Secret references, unresolved refusal, and zero secret-value leakage
# ---------------------------------------------------------------------------


def test_unresolved_template_and_inline_secrets_refused_without_printing_values() -> None:
    overlay = _load_overlay("production")
    seeded_marker = "SYNTHETIC_DUMMY_SECRET_MARKER_VALUE_12345"
    overlay["secret_refs"]["api_signing_key_ref"] = "${UNRESOLVED_SIGNING_KEY}"
    overlay["secret_refs"]["collector_ca_bundle_ref"] = seeded_marker

    result = validate_overlay(overlay, require_resolver=False)
    assert result.valid is False
    codes = {issue.field: issue.code for issue in result.issues}
    assert codes["secret_refs.api_signing_key_ref"] == ErrorCode.UNRESOLVED_SECRET_REFERENCE.value
    assert codes["secret_refs.collector_ca_bundle_ref"] == ErrorCode.INLINE_SECRET_REJECTED.value

    rendered = json.dumps(result.to_dict())
    assert seeded_marker not in rendered
    assert "UNRESOLVED_SIGNING_KEY" not in rendered


def test_secret_ref_environment_namespace_mismatch_rejected() -> None:
    overlay = _load_overlay("production")
    overlay["secret_refs"]["api_signing_key_ref"] = "secretref://local-test/signing-key/api-dummy#v1"
    resolver = _dummy_resolver_for(overlay)
    result = validate_overlay(overlay, secret_resolver=resolver, require_resolver=True)
    assert result.valid is False
    assert any(
        issue.field == "secret_refs.api_signing_key_ref"
        and issue.code == ErrorCode.SECRET_REF_ENV_MISMATCH.value
        for issue in result.issues
    )


def test_unresolved_ref_in_resolver_refused_without_leaking_resolved_values() -> None:
    overlay = _load_overlay("production")
    resolver = _dummy_resolver_for(overlay)
    leaked_canary = "SYNTHETIC_RESOLVED_CANARY_DO_NOT_PRINT_8877"
    resolver[overlay["secret_refs"]["postgres_user_data_dsn_ref"]] = leaked_canary
    # Drop one required reference from the resolver to force failure.
    del resolver[overlay["secret_refs"]["api_signing_key_ref"]]

    with pytest.raises(StartupValidationError) as exc_info:
        assert_startup_overlay_valid(overlay, secret_resolver=resolver, require_resolver=True)

    err_text = str(exc_info.value)
    result_text = json.dumps(exc_info.value.result.to_dict())
    assert "secret_refs.api_signing_key_ref" in err_text
    assert ErrorCode.UNRESOLVED_SECRET_REFERENCE.value in err_text
    assert leaked_canary not in err_text
    assert leaked_canary not in result_text


def test_resolver_exception_or_empty_value_fails_closed_without_leak() -> None:
    overlay = _load_overlay("staging")
    secret_canary = "SYNTHETIC_EXCEPTION_SECRET_MARKER_4455"

    def flaky_resolver(ref_name: str) -> str | None:
        if "api-dummy" in ref_name:
            raise RuntimeError(f"backend error containing {secret_canary}")
        if "collector-dummy" in ref_name:
            return "   "
        return "synthetic-valid-dummy-value"

    result = validate_overlay(overlay, secret_resolver=flaky_resolver, require_resolver=True)
    assert result.valid is False
    fields = {issue.field: issue.code for issue in result.issues}
    assert fields["secret_refs.api_signing_key_ref"] == ErrorCode.UNRESOLVED_SECRET_REFERENCE.value
    assert fields["secret_refs.collector_ca_bundle_ref"] == ErrorCode.UNRESOLVED_SECRET_REFERENCE.value
    assert secret_canary not in json.dumps(result.to_dict())


def test_malformed_json_containing_secret_marker_never_leaks_marker(tmp_path: Path) -> None:
    marker = "SYNTHETIC_MALFORMED_SECRET_MARKER_9911"
    malformed = f'{{"environment": "production", "secret": "{marker}"'  # missing closing brace
    bad_file = tmp_path / "malformed-overlay.json"
    bad_file.write_text(malformed, encoding="utf-8")

    # Direct API check
    res = validate_overlay_text(malformed)
    assert res.valid is False
    assert [i.code for i in res.issues] == [ErrorCode.MALFORMED_JSON.value]
    assert marker not in json.dumps(res.to_dict())

    # CLI stdout/stderr check
    proc = _run_cli("--overlay", str(bad_file))
    assert proc.returncode == 1
    assert marker not in proc.stdout
    assert marker not in proc.stderr
    assert ErrorCode.MALFORMED_JSON.value in proc.stderr


def test_cli_validates_overlays_and_resolver_manifest_cleanly(tmp_path: Path) -> None:
    prod_overlay = _load_overlay("production")
    manifest_path = tmp_path / "resolver.json"
    manifest = _dummy_resolver_for(prod_overlay)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    ok_proc = _run_cli(
        "--overlay",
        str(OVERLAYS_DIR / "production.json"),
        "--resolver-manifest",
        str(manifest_path),
        "--require-resolver",
        "--json",
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    report = json.loads(ok_proc.stdout)
    assert report["valid"] is True
    assert report["environment"] == "production"
    for val in manifest.values():
        assert val not in ok_proc.stdout
        assert val not in ok_proc.stderr

    # Missing resolver with --require-resolver fails closed (exit 1).
    no_res_proc = _run_cli(
        "--overlay",
        str(OVERLAYS_DIR / "production.json"),
        "--require-resolver",
    )
    assert no_res_proc.returncode == 1
    assert ErrorCode.UNRESOLVED_SECRET_REFERENCE.value in no_res_proc.stderr
