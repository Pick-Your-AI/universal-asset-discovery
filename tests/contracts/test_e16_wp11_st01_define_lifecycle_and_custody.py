"""Offline contract tests for UAD-E16-WP11-T01-ST01 (#1235).

Verifies secret lifecycle & custody definitions and strict dev/staging/prod
separation against the parent T01 module
(``docs/security/e16_wp11_specify_secret_issuance_storage_and_rotation.py``),
the normative specification (``docs/security/secrets.md``), and every synthetic
scenario and negative control in ``tests/fixtures/security/secrets.json``:
  - Complete issuance actor, holder role, distribution channel, rotation
    interval, revocation/expiration, and collection boundary per secret class
  - Strict Three-Collections and passive-vs-compute credential isolation
  - Zero shared production credentials assumed for test or collector enrollment
  - Environment-scoped restricted ``secretref://`` linting and mock resolution
  - Non-echoing ``OpaqueSecretLease`` handles and fail-closed reason codes

Python 3.12+ stdlib only (plus pytest), 100% offline, synthetic data only.
"""

from __future__ import annotations

import importlib.util
from io import StringIO
import json
import logging
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp11_specify_secret_issuance_storage_and_rotation.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "secrets.json"
DOC_PATH = ROOT / "docs" / "security" / "secrets.md"

FORBIDDEN_FIXTURE_KEYS = frozenset(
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
SYNTHETIC_SENTINEL_MARKERS = ("fake", "test", "example", "placeholder", "nonprod")


def _load_parent_module() -> Any:
    module_name = "uad_e16_wp11_t01_secrets"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_module()
MockSecretResolver = PARENT.MockSecretResolver
OpaqueSecretLease = PARENT.OpaqueSecretLease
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


def _make_captured_logger(name: str) -> tuple[logging.Logger, StringIO]:
    stream = StringIO()
    logger = logging.getLogger(name)
    logger.handlers.clear()
    logger.setLevel(logging.INFO)
    logger.propagate = False
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    return logger, stream


def _make_resolver(logger: logging.Logger) -> tuple[Any, dict[str, Any]]:
    fixture = _fixture()
    classes = {c["secret_class"]: c for c in fixture["secret_classes"]}
    resolver = MockSecretResolver(
        records=fixture["mock_store_records"],
        secret_classes=classes,
        logger=logger,
    )
    return resolver, fixture


# ---------------------------------------------------------- fixture & doc hygiene


def test_fixture_synthetic_markers_and_no_forbidden_keys() -> None:
    fixture = _fixture()
    assert "UAD-E16-WP11-T01-ST01" in fixture["issue_refs"]
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True

    collected_keys: set[str] = set()

    def _walk(node: Any) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                collected_keys.add(str(k).lower())
                _walk(v)
        elif isinstance(node, list):
            for item in node:
                _walk(item)

    _walk(fixture)
    assert not (collected_keys & FORBIDDEN_FIXTURE_KEYS)

    # Every fabricated sentinel must carry explicit synthetic markers and never
    # be reused across distinct environments.
    sentinels_by_env: dict[str, set[str]] = {}
    for record in fixture["mock_store_records"]:
        env = record["environment"]
        for ver in record["versions"]:
            sentinel = ver["fabricated_sentinel"]
            lower = sentinel.lower()
            assert any(marker in lower for marker in SYNTHETIC_SENTINEL_MARKERS), (
                record["secret_ref"],
                sentinel,
            )
            sentinels_by_env.setdefault(env, set()).add(sentinel)

    envs = list(sentinels_by_env)
    for idx, env_a in enumerate(envs):
        for env_b in envs[idx + 1 :]:
            overlap = sentinels_by_env[env_a] & sentinels_by_env[env_b]
            assert not overlap, (env_a, env_b, overlap)


def test_doc_sync_and_st01_sections() -> None:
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

    for required_heading in (
        "Secret Classes, Lifecycle, and Custody Matrix (`UAD-E16-WP11-T01-ST01`)",
        "Environment Separation & Restricted Reference Contract (`UAD-E16-WP11-T01-ST01`)",
        "test_e16_wp11_st01_define_lifecycle_and_custody.py",
        "shared_production_credential_forbidden",
    ):
        assert required_heading in doc, required_heading

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


# ---------------------------------------- secret classes, lifecycle & custody


def test_every_secret_class_records_lifecycle_custody_and_boundaries() -> None:
    fixture = _fixture()
    classes = fixture["secret_classes"]
    by_name = {c["secret_class"]: c for c in classes}

    expected_classes = {
        "deploy_release_signing_key",
        "kms_userdata_cmek_handle",
        "kms_catalog_key_handle",
        "db_userdata_service_cred",
        "db_catalog_maintainer_cred",
        "collector_enrollment_bootstrap",
        "collector_ingest_device_cred",
        "compute_execution_optin_cred",
    }
    assert set(by_name) == expected_classes
    assert {c["category"] for c in classes} == {
        "deployment",
        "key_management",
        "collector_credential",
    }

    required_fields = (
        "secret_class",
        "category",
        "issuance_actor",
        "holder_role",
        "distribution_channel",
        "rotation_interval",
        "revocation_expiration",
        "collection_boundary",
    )
    for item in classes:
        for field in required_fields:
            assert isinstance(item[field], str) and item[field].strip(), (
                item["secret_class"],
                field,
            )
        assert isinstance(item["requires_tenant_device_scope"], bool), item["secret_class"]

    # Collector credentials must require explicit tenant+device custody binding;
    # service/deployment/KMS classes must not assume device-level scope.
    for cls_name in (
        "collector_enrollment_bootstrap",
        "collector_ingest_device_cred",
        "compute_execution_optin_cred",
    ):
        assert by_name[cls_name]["requires_tenant_device_scope"] is True, cls_name
    for cls_name in (
        "deploy_release_signing_key",
        "kms_userdata_cmek_handle",
        "kms_catalog_key_handle",
        "db_userdata_service_cred",
        "db_catalog_maintainer_cred",
    ):
        assert by_name[cls_name]["requires_tenant_device_scope"] is False, cls_name

    # Three-collections isolation: user_data vs hardware/software catalogs.
    assert by_name["kms_userdata_cmek_handle"]["holder_role"] == "role_user_api"
    assert by_name["kms_userdata_cmek_handle"]["collection_boundary"] == "user_data"
    assert by_name["db_userdata_service_cred"]["holder_role"] == "role_collector_ingest"
    assert by_name["db_userdata_service_cred"]["collection_boundary"] == "user_data"

    for catalog_cls in ("kms_catalog_key_handle", "db_catalog_maintainer_cred"):
        assert by_name[catalog_cls]["holder_role"] == "role_catalog_maintainer"
        assert (
            by_name[catalog_cls]["collection_boundary"]
            == "hardware_catalog_and_software_catalog"
        )

    # Passive discovery vs optional opt-in compute separation.
    assert by_name["collector_enrollment_bootstrap"]["holder_role"] == "role_collector_client"
    assert by_name["collector_enrollment_bootstrap"]["rotation_interval"] == "single_use_15m_ttl"
    assert by_name["collector_ingest_device_cred"]["holder_role"] == "role_collector_client"
    assert by_name["compute_execution_optin_cred"]["holder_role"] == "role_compute_worker"
    assert (
        by_name["compute_execution_optin_cred"]["issuance_actor"]
        == "compute_consent_authority"
    )
    assert (
        by_name["compute_execution_optin_cred"]["collection_boundary"]
        == "compute_execution_separate_from_passive"
    )


def test_mock_store_covers_every_secret_class_and_custody_binding() -> None:
    fixture = _fixture()
    classes = {c["secret_class"]: c for c in fixture["secret_classes"]}
    profiles = fixture["environment_profiles"]
    records = fixture["mock_store_records"]

    covered_classes = {r["secret_class"] for r in records}
    assert covered_classes == set(classes)

    for record in records:
        parsed = parse_secret_ref(record["secret_ref"])
        cls_name = record["secret_class"]
        env = record["environment"]
        cls_meta = classes[cls_name]
        profile = profiles[env]

        assert parsed.secret_class == cls_name
        assert parsed.environment == env
        assert parsed.environment_namespace == profile["ref_namespace"]
        assert record["allowed_roles"] == [cls_meta["holder_role"]]
        assert record["issuer_account"] in {
            profile["issuer_account"],
            profile["kms_account"],
        }

        if cls_meta["requires_tenant_device_scope"]:
            assert record["tenant_id"] is not None
            assert record["device_id"] is not None
        else:
            assert record["tenant_id"] is None
            assert record["device_id"] is None


# ----------------------------------------- environment separation (dev vs prod)


def test_environment_profiles_are_strictly_disjoint() -> None:
    fixture = _fixture()
    profiles = fixture["environment_profiles"]
    assert set(profiles) == {"local_test", "staging", "production"}
    assert fixture["environments"] == ["local_test", "staging", "production"]

    assert profiles["local_test"]["allows_production_refs"] is False
    assert profiles["staging"]["allows_production_refs"] is False
    assert profiles["production"]["allows_production_refs"] is True

    namespaces: set[str] = set()
    issuers: set[str] = set()
    kms_accounts: set[str] = set()
    for env_name, profile in profiles.items():
        assert profile["shares_production_credentials"] is False, env_name
        assert profile["ref_namespace"] not in namespaces
        assert profile["issuer_account"] not in issuers
        assert profile["kms_account"] not in kms_accounts
        namespaces.add(profile["ref_namespace"])
        issuers.add(profile["issuer_account"])
        kms_accounts.add(profile["kms_account"])

    assert not (issuers & kms_accounts)


def test_fixture_env_separation_cases() -> None:
    fixture = _fixture()
    profiles = fixture["environment_profiles"]
    cases = fixture["env_separation_cases"]

    assert {"positive", "negative", "boundary"} <= {c["kind"] for c in cases}

    for case in cases:
        ok, reason = lint_environment_separation(case["configs"], profiles)
        expected = case["expected"]
        assert ok is expected["valid"], case["case_id"]
        if expected["valid"]:
            assert reason is None, case["case_id"]
        else:
            assert reason is not None, case["case_id"]
            assert reason.value == expected["reason_code"], case["case_id"]


@pytest.mark.parametrize(
    ("case_name", "configs", "expected_ok", "expected_reason"),
    [
        (
            "isolated_all_three_envs",
            [
                {
                    "config_id": "test_cfg",
                    "environment": "local_test",
                    "purpose": "test_runner",
                    "issuer_account": "issuer-nonprod-test-example",
                    "secret_refs": [
                        "secretref://local-test/db-userdata-service-cred/example-ingest-writer"
                    ],
                },
                {
                    "config_id": "staging_cfg",
                    "environment": "staging",
                    "purpose": "collector_enrollment",
                    "issuer_account": "issuer-nonprod-staging-example",
                    "secret_refs": [
                        "secretref://staging/collector-enrollment-bootstrap/example-staging-enroll-01"
                    ],
                },
                {
                    "config_id": "prod_cfg",
                    "environment": "production",
                    "purpose": "production_runtime",
                    "issuer_account": "issuer-prod-isolated-example",
                    "secret_refs": [
                        "secretref://production/db-userdata-service-cred/prod-ingest-writer-example"
                    ],
                },
            ],
            True,
            None,
        ),
        (
            "nonprod_test_claims_prod_issuer",
            [
                {
                    "config_id": "bad_test_issuer",
                    "environment": "local_test",
                    "purpose": "test_runner",
                    "issuer_account": "issuer-prod-isolated-example",
                    "secret_refs": [
                        "secretref://local-test/db-userdata-service-cred/example-ingest-writer"
                    ],
                }
            ],
            False,
            SecretReasonCode.SHARED_PRODUCTION_CREDENTIAL_FORBIDDEN,
        ),
        (
            "nonprod_staging_claims_prod_kms",
            [
                {
                    "config_id": "bad_staging_kms",
                    "environment": "staging",
                    "purpose": "staging_runtime",
                    "issuer_account": "kms-prod-isolated-example",
                    "secret_refs": [
                        "secretref://staging/kms-catalog-key-handle/staging-catalog-cmek-example"
                    ],
                }
            ],
            False,
            SecretReasonCode.SHARED_PRODUCTION_CREDENTIAL_FORBIDDEN,
        ),
        (
            "collector_enrollment_in_test_uses_prod_ref",
            [
                {
                    "config_id": "bad_enroll_ref",
                    "environment": "local_test",
                    "purpose": "collector_enrollment",
                    "issuer_account": "issuer-nonprod-test-example",
                    "secret_refs": [
                        "secretref://production/collector-enrollment-bootstrap/prod-enroll-example"
                    ],
                }
            ],
            False,
            SecretReasonCode.SHARED_PRODUCTION_CREDENTIAL_FORBIDDEN,
        ),
        (
            "local_test_and_prod_reuse_exact_ref",
            [
                {
                    "config_id": "local_cfg",
                    "environment": "local_test",
                    "purpose": "test_runner",
                    "issuer_account": "issuer-nonprod-test-example",
                    "secret_refs": [
                        "secretref://local-test/collector-ingest-device-cred/example-shared"
                    ],
                },
                {
                    "config_id": "prod_cfg",
                    "environment": "production",
                    "purpose": "production_runtime",
                    "issuer_account": "issuer-prod-isolated-example",
                    "secret_refs": [
                        "secretref://local-test/collector-ingest-device-cred/example-shared"
                    ],
                },
            ],
            False,
            SecretReasonCode.SHARED_PRODUCTION_CREDENTIAL_FORBIDDEN,
        ),
        (
            "staging_references_local_test_ref",
            [
                {
                    "config_id": "staging_cross_nonprod",
                    "environment": "staging",
                    "purpose": "staging_runtime",
                    "issuer_account": "issuer-nonprod-staging-example",
                    "secret_refs": [
                        "secretref://local-test/db-userdata-service-cred/example-ingest-writer"
                    ],
                }
            ],
            False,
            SecretReasonCode.ENVIRONMENT_MISMATCH,
        ),
        (
            "unknown_environment_fails_closed",
            [
                {
                    "config_id": "unknown_env_cfg",
                    "environment": "qa_sandbox",
                    "purpose": "test_runner",
                    "issuer_account": "issuer-nonprod-test-example",
                    "secret_refs": [],
                }
            ],
            False,
            SecretReasonCode.ENVIRONMENT_MISMATCH,
        ),
        (
            "malformed_secret_ref_fails_closed",
            [
                {
                    "config_id": "malformed_ref_cfg",
                    "environment": "local_test",
                    "purpose": "test_runner",
                    "issuer_account": "issuer-nonprod-test-example",
                    "secret_refs": ["env://PROD_DB_PASSWORD"],
                }
            ],
            False,
            SecretReasonCode.INVALID_SECRET_REF,
        ),
    ],
)
def test_environment_separation_matrix(
    case_name: str,
    configs: list[dict[str, Any]],
    expected_ok: bool,
    expected_reason: Any,
) -> None:
    profiles = _fixture()["environment_profiles"]
    ok, reason = lint_environment_separation(configs, profiles)
    assert ok is expected_ok, case_name
    assert reason is expected_reason, case_name


# ------------------------------------ resolution, custody & lifecycle controls


def test_fixture_resolution_cases_against_parent_resolver() -> None:
    logger, stream = _make_captured_logger("uad.contracts.secrets.resolution")
    resolver, fixture = _make_resolver(logger)
    sentinels = resolver.registered_sentinels()
    assert len(sentinels) >= 9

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
            assert isinstance(lease, OpaqueSecretLease)
            assert lease.version == expected["version"], case["case_id"]
            receipt = lease.to_receipt()
            assert receipt["redacted_value"] == "[REDACTED]"
            ok_scan, scan_reason = scan_artifact_for_secret_exposure(receipt, sentinels)
            assert ok_scan is True and scan_reason is None, case["case_id"]
            rendered = json.dumps(receipt) + str(lease) + repr(lease) + stream.getvalue()
            for sentinel in sentinels:
                assert sentinel not in rendered, (case["case_id"], sentinel)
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
            err = exc_info.value
            assert err.reason_code.value == expected["reason_code"], case["case_id"]
            api_err = err.to_api_error()
            assert api_err == {
                "code": expected["reason_code"],
                "status": expected["http_status"],
                "reason_code": expected["reason_code"],
                "details": {},
            }
            lines = [ln for ln in stream.getvalue().strip().splitlines() if ln]
            assert len(lines) == 1, case["case_id"]
            assert json.loads(lines[0]) == {"reason_code": expected["reason_code"]}


def test_cross_environment_and_cross_collection_isolation_for_all_records() -> None:
    logger, _ = _make_captured_logger("uad.contracts.secrets.isolation")
    resolver, fixture = _make_resolver(logger)
    classes = {c["secret_class"]: c for c in fixture["secret_classes"]}
    all_envs = set(fixture["environments"])
    all_roles = {c["holder_role"] for c in fixture["secret_classes"]}

    for record in fixture["mock_store_records"]:
        cls_meta = classes[record["secret_class"]]
        holder_role = cls_meta["holder_role"]
        record_env = record["environment"]
        active_ver = next(v for v in record["versions"] if v["state"] == "active")
        valid_at = active_ver["not_before"]

        # Own environment + holder role + matching scope resolves cleanly.
        lease = resolver.resolve(
            secret_ref=record["secret_ref"],
            caller_role=holder_role,
            caller_environment=record_env,
            caller_tenant_id=record["tenant_id"],
            caller_device_id=record["device_id"],
            at=valid_at,
        )
        assert lease.version == active_ver["version"]

        # Every other environment fails closed with ENVIRONMENT_MISMATCH.
        for wrong_env in sorted(all_envs - {record_env}):
            with pytest.raises(SecretResolutionError) as env_exc:
                resolver.resolve(
                    secret_ref=record["secret_ref"],
                    caller_role=holder_role,
                    caller_environment=wrong_env,
                    caller_tenant_id=record["tenant_id"],
                    caller_device_id=record["device_id"],
                    at=valid_at,
                )
            assert env_exc.value.reason_code is SecretReasonCode.ENVIRONMENT_MISMATCH

        # Every other holder role fails closed with ACCESS_DENIED.
        for wrong_role in sorted(all_roles - {holder_role}):
            with pytest.raises(SecretResolutionError) as role_exc:
                resolver.resolve(
                    secret_ref=record["secret_ref"],
                    caller_role=wrong_role,
                    caller_environment=record_env,
                    caller_tenant_id=record["tenant_id"],
                    caller_device_id=record["device_id"],
                    at=valid_at,
                )
            assert role_exc.value.reason_code is SecretReasonCode.ACCESS_DENIED

        # Tenant/device-scoped credentials fail closed on missing or mismatched scope.
        if cls_meta["requires_tenant_device_scope"]:
            bad_scopes = [
                (None, record["device_id"]),
                (record["tenant_id"], None),
                ("ffffffff-ffff-4fff-8fff-ffffffffffff", record["device_id"]),
                (record["tenant_id"], "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"),
            ]
            for bad_tenant, bad_device in bad_scopes:
                with pytest.raises(SecretResolutionError) as scope_exc:
                    resolver.resolve(
                        secret_ref=record["secret_ref"],
                        caller_role=holder_role,
                        caller_environment=record_env,
                        caller_tenant_id=bad_tenant,
                        caller_device_id=bad_device,
                        at=valid_at,
                    )
                assert scope_exc.value.reason_code is SecretReasonCode.SCOPE_MISMATCH


def test_validity_window_rotation_grace_and_revocation_lifecycle() -> None:
    logger, stream = _make_captured_logger("uad.contracts.secrets.lifecycle")
    resolver, _ = _make_resolver(logger)

    # 1. Before not_before fails closed with SECRET_EXPIRED.
    bootstrap_ref = (
        "secretref://local-test/collector-enrollment-bootstrap/example-tenant-a-enroll-01"
    )
    tenant_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    device_a = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

    with pytest.raises(SecretResolutionError) as early_exc:
        resolver.resolve(
            secret_ref=bootstrap_ref,
            caller_role="role_collector_client",
            caller_environment="local_test",
            caller_tenant_id=tenant_a,
            caller_device_id=device_a,
            at="2026-06-01T11:49:59Z",
        )
    assert early_exc.value.reason_code is SecretReasonCode.SECRET_EXPIRED

    # Exact not_before succeeds; exact expires_at fails closed.
    ok_lease = resolver.resolve(
        secret_ref=bootstrap_ref,
        caller_role="role_collector_client",
        caller_environment="local_test",
        caller_tenant_id=tenant_a,
        caller_device_id=device_a,
        at="2026-06-01T11:50:00Z",
    )
    assert ok_lease.version == "v2026-06-01"

    with pytest.raises(SecretResolutionError) as expired_exc:
        resolver.resolve(
            secret_ref=bootstrap_ref,
            caller_role="role_collector_client",
            caller_environment="local_test",
            caller_tenant_id=tenant_a,
            caller_device_id=device_a,
            at="2026-06-01T12:05:00Z",
        )
    assert expired_exc.value.reason_code is SecretReasonCode.SECRET_EXPIRED

    # 2. Rotation & revocation on catalog KMS handle in staging.
    kms_ref = "secretref://staging/kms-catalog-key-handle/staging-catalog-cmek-example"
    new_sentinel = "SENTINEL-FAKE-STAGING-KMS-CATALOG-V2-EXAMPLE"
    resolver.rotate(
        secret_ref=kms_ref,
        new_version="v2026-09-01",
        new_sentinel=new_sentinel,
        not_before="2026-08-30T00:00:00Z",
        expires_at="2026-11-28T00:00:00Z",
        grace_seconds=7200,
    )

    rotated_lease = resolver.resolve(
        secret_ref=kms_ref,
        caller_role="role_catalog_maintainer",
        caller_environment="staging",
        at="2026-08-30T00:15:00Z",
    )
    assert rotated_lease.version == "v2026-09-01"

    # Retired version allowed for verify_only within 7200s grace, denied for runtime.
    grace_lease = resolver.resolve(
        secret_ref=f"{kms_ref}#v2026-06-01",
        caller_role="role_catalog_maintainer",
        caller_environment="staging",
        at="2026-08-30T01:59:59Z",
        purpose="verify_only",
    )
    assert grace_lease.version == "v2026-06-01"

    with pytest.raises(SecretResolutionError) as runtime_exc:
        resolver.resolve(
            secret_ref=f"{kms_ref}#v2026-06-01",
            caller_role="role_catalog_maintainer",
            caller_environment="staging",
            at="2026-08-30T00:15:00Z",
            purpose="runtime",
        )
    assert runtime_exc.value.reason_code is SecretReasonCode.ACCESS_DENIED

    with pytest.raises(SecretResolutionError) as grace_end_exc:
        resolver.resolve(
            secret_ref=f"{kms_ref}#v2026-06-01",
            caller_role="role_catalog_maintainer",
            caller_environment="staging",
            at="2026-08-30T02:00:00Z",
            purpose="verify_only",
        )
    assert grace_end_exc.value.reason_code is SecretReasonCode.ROTATION_GRACE_EXPIRED

    # Immediate revocation denies active version before expires_at.
    resolver.revoke(secret_ref=kms_ref, version="v2026-09-01")
    with pytest.raises(SecretResolutionError) as revoked_exc:
        resolver.resolve(
            secret_ref=f"{kms_ref}#v2026-09-01",
            caller_role="role_catalog_maintainer",
            caller_environment="staging",
            at="2026-08-30T00:30:00Z",
        )
    assert revoked_exc.value.reason_code is SecretReasonCode.SECRET_REVOKED
    assert new_sentinel not in stream.getvalue()
