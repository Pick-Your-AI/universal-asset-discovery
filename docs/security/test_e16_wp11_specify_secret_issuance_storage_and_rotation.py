"""Offline contract tests for secret issuance, storage, and rotation (#1213).

Covers UAD-E16-WP11-T01 (#1213) and its subtasks:
  - UAD-E16-WP11-T01-ST01 (#1235): lifecycle & custody definition per secret class,
    strict dev/staging/prod separation with zero shared production credentials.
  - UAD-E16-WP11-T01-ST02 (#1236): fail-closed behavior on absent secret,
    access denied, revocation, expiry, backend failure, and synthetic rotation
    with captured logs and API error bodies emitting reason codes only.

Stdlib-only Python 3.12+ (plus pytest). 100% offline, fabricated sentinel strings only.
"""

from __future__ import annotations

import importlib.util
from io import StringIO
import json
import logging
import os
from pathlib import Path
import re
import sys

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MODULE_PATH = HERE / "e16_wp11_specify_secret_issuance_storage_and_rotation.py"

SPEC = importlib.util.spec_from_file_location(
    "e16_wp11_specify_secret_issuance_storage_and_rotation",
    MODULE_PATH,
)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)

MockSecretResolver = MOD.MockSecretResolver
OpaqueSecretLease = MOD.OpaqueSecretLease
SecretReasonCode = MOD.SecretReasonCode
SecretResolutionError = MOD.SecretResolutionError
lint_environment_separation = MOD.lint_environment_separation
parse_reason_codes_table = MOD.parse_reason_codes_table
parse_secret_classes_table = MOD.parse_secret_classes_table
parse_secret_ref = MOD.parse_secret_ref
scan_artifact_for_secret_exposure = MOD.scan_artifact_for_secret_exposure

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "secrets.json"
DOC_PATH = HERE / "secrets.md"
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


def _fixture() -> dict:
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


def _make_resolver(logger: logging.Logger) -> tuple[MockSecretResolver, dict]:
    fixture = _fixture()
    classes = {c["secret_class"]: c for c in fixture["secret_classes"]}
    resolver = MockSecretResolver(
        records=fixture["mock_store_records"],
        secret_classes=classes,
        logger=logger,
    )
    return resolver, fixture


# --------------------------------------------------------------- fixture sanity


def test_fixture_is_synthetic_and_free_of_forbidden_keys() -> None:
    fixture = _fixture()
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["no_key_material_committed"] is True

    def _collect_keys(obj: object, out: set[str]) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                out.add(str(k).lower())
                _collect_keys(v, out)
        elif isinstance(obj, list):
            for item in obj:
                _collect_keys(item, out)

    keys: set[str] = set()
    _collect_keys(fixture, keys)
    assert not (keys & FORBIDDEN_FIXTURE_KEYS), sorted(keys & FORBIDDEN_FIXTURE_KEYS)


def test_all_secret_classes_define_full_lifecycle_and_custody_st01() -> None:
    fixture = _fixture()
    classes = fixture["secret_classes"]
    categories = {c["category"] for c in classes}
    assert categories == {"deployment", "key_management", "collector_credential"}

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
            assert isinstance(item[field], str) and item[field].strip(), (item["secret_class"], field)

    by_name = {c["secret_class"]: c for c in classes}
    # Three-collection and passive-vs-compute role separation.
    assert by_name["db_userdata_service_cred"]["holder_role"] == "role_collector_ingest"
    assert by_name["db_userdata_service_cred"]["collection_boundary"] == "user_data"
    assert by_name["db_catalog_maintainer_cred"]["holder_role"] == "role_catalog_maintainer"
    assert (
        by_name["db_catalog_maintainer_cred"]["collection_boundary"]
        == "hardware_catalog_and_software_catalog"
    )
    assert by_name["collector_ingest_device_cred"]["holder_role"] == "role_collector_client"
    assert by_name["compute_execution_optin_cred"]["holder_role"] == "role_compute_worker"
    assert (
        by_name["compute_execution_optin_cred"]["collection_boundary"]
        == "compute_execution_separate_from_passive"
    )


# ------------------------------------------- environment separation (ST01)


def test_environment_separation_cases_st01() -> None:
    fixture = _fixture()
    profiles = fixture["environment_profiles"]
    assert profiles["local_test"]["allows_production_refs"] is False
    assert profiles["staging"]["allows_production_refs"] is False
    assert profiles["local_test"]["shares_production_credentials"] is False
    assert profiles["staging"]["shares_production_credentials"] is False

    cases = fixture["env_separation_cases"]
    kinds = {c["kind"] for c in cases}
    assert {"positive", "negative"} <= kinds

    for case in cases:
        ok, reason = lint_environment_separation(case["configs"], profiles)
        expected = case["expected"]
        assert ok is expected["valid"], case["case_id"]
        if ok:
            assert reason is None, case["case_id"]
        else:
            assert reason is not None and reason.value == expected["reason_code"], case["case_id"]


def test_environment_separation_boundary_invalid_ref_and_unknown_env() -> None:
    fixture = _fixture()
    profiles = fixture["environment_profiles"]

    ok_unknown, reason_unknown = lint_environment_separation(
        [{"config_id": "c1", "environment": "unknown_env", "secret_refs": []}],
        profiles,
    )
    assert not ok_unknown
    assert reason_unknown is SecretReasonCode.ENVIRONMENT_MISMATCH

    ok_bad_ref, reason_bad_ref = lint_environment_separation(
        [
            {
                "config_id": "c2",
                "environment": "local_test",
                "issuer_account": "issuer-nonprod-test-example",
                "secret_refs": ["https://not-a-secretref/value"],
            }
        ],
        profiles,
    )
    assert not ok_bad_ref
    assert reason_bad_ref is SecretReasonCode.INVALID_SECRET_REF


# ------------------------------------ resolution, permissions & redaction (T01/ST02)


def test_resolution_cases_with_sentinels_and_captured_logs() -> None:
    logger, stream = _make_captured_logger("uad.test.secrets.cases")
    resolver, fixture = _make_resolver(logger)
    sentinels = resolver.registered_sentinels()
    assert len(sentinels) >= 7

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

            # Never echo sentinel value in receipt, str, repr, or logs.
            receipt = lease.to_receipt()
            assert receipt["redacted_value"] == "[REDACTED]"
            rendered = json.dumps(receipt) + "\n" + str(lease) + "\n" + repr(lease) + "\n" + stream.getvalue()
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
            }, case["case_id"]

            # Captured log line must contain reason code only.
            log_lines = [line for line in stream.getvalue().strip().splitlines() if line]
            assert len(log_lines) == 1, case["case_id"]
            parsed_log = json.loads(log_lines[0])
            assert parsed_log == {"reason_code": expected["reason_code"]}, case["case_id"]

            combined = json.dumps(api_err) + "\n" + stream.getvalue()
            for sentinel in sentinels:
                assert sentinel not in combined, (case["case_id"], sentinel)
            assert case["secret_ref"] not in combined, case["case_id"]


def test_absent_secret_access_denied_and_internal_error_never_dump_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_sentinel = "SENTINEL-FAKE-ENV-LEAK-TEST-CHECK"
    monkeypatch.setenv("UAD_TEST_DUMMY_ENV_SENTINEL", env_sentinel)
    assert os.environ.get("UAD_TEST_DUMMY_ENV_SENTINEL") == env_sentinel

    logger, stream = _make_captured_logger("uad.test.secrets.env_isolation")
    resolver, _ = _make_resolver(logger)
    sentinels = resolver.registered_sentinels() | {env_sentinel}

    # 1. Absent secret
    with pytest.raises(SecretResolutionError) as absent_exc:
        resolver.resolve(
            secret_ref="secretref://local-test/db-userdata-service-cred/example-missing",
            caller_role="role_collector_ingest",
            caller_environment="local_test",
            at="2026-06-01T12:00:00Z",
        )
    assert absent_exc.value.to_api_error() == {
        "code": "secret_absent",
        "status": 403,
        "reason_code": "secret_absent",
        "details": {},
    }

    # 2. Access denied (wrong role)
    with pytest.raises(SecretResolutionError) as denied_exc:
        resolver.resolve(
            secret_ref="secretref://local-test/db-userdata-service-cred/example-ingest-writer",
            caller_role="role_catalog_maintainer",
            caller_environment="local_test",
            at="2026-06-01T12:00:00Z",
        )
    assert denied_exc.value.to_api_error() == {
        "code": "access_denied",
        "status": 403,
        "reason_code": "access_denied",
        "details": {},
    }

    # 3. Simulated internal resolver exception (must not dump traceback or env)
    resolver.simulate_internal_exception = True
    with pytest.raises(SecretResolutionError) as crash_exc:
        resolver.resolve(
            secret_ref="secretref://local-test/db-userdata-service-cred/example-ingest-writer",
            caller_role="role_collector_ingest",
            caller_environment="local_test",
            at="2026-06-01T12:00:00Z",
        )
    assert crash_exc.value.to_api_error() == {
        "code": "resolver_unavailable",
        "status": 503,
        "reason_code": "resolver_unavailable",
        "details": {},
    }

    captured_logs = stream.getvalue()
    assert len(captured_logs.strip().splitlines()) == 3
    for line in captured_logs.strip().splitlines():
        payload = json.loads(line)
        assert set(payload.keys()) == {"reason_code"}
    for sentinel in sentinels:
        assert sentinel not in captured_logs
        assert sentinel not in json.dumps(crash_exc.value.to_api_error())
    assert "UAD_TEST_DUMMY_ENV_SENTINEL" not in captured_logs
    assert "Traceback" not in captured_logs


def test_synthetic_rotation_and_revocation_with_captured_output() -> None:
    logger, stream = _make_captured_logger("uad.test.secrets.rotation")
    resolver, _ = _make_resolver(logger)
    target_ref = "secretref://local-test/db-userdata-service-cred/example-ingest-writer"
    old_sentinel = "SENTINEL-FAKE-TEST-DB-USERDATA-LOCAL-EXAMPLE"
    rotated_sentinel = "SENTINEL-FAKE-TEST-DB-USERDATA-ROTATED-V3"

    # Rotate active v2026-06-01 -> v2026-07-01 with 1800s grace window.
    resolver.rotate(
        secret_ref=target_ref,
        new_version="v2026-07-01",
        new_sentinel=rotated_sentinel,
        not_before="2026-06-15T00:00:00Z",
        expires_at="2026-07-15T00:00:00Z",
        grace_seconds=1800,
    )

    # New version resolves cleanly without echoing sentinel.
    new_lease = resolver.resolve(
        secret_ref=target_ref,
        caller_role="role_collector_ingest",
        caller_environment="local_test",
        at="2026-06-15T00:10:00Z",
    )
    assert new_lease.version == "v2026-07-01"
    assert new_lease.consume_in_memory() == rotated_sentinel
    assert rotated_sentinel not in str(new_lease)
    assert rotated_sentinel not in stream.getvalue()

    # Prior version works for verify_only within bounded 1800s grace window.
    grace_lease = resolver.resolve(
        secret_ref=f"{target_ref}#v2026-06-01",
        caller_role="role_collector_ingest",
        caller_environment="local_test",
        at="2026-06-15T00:29:59Z",
        purpose="verify_only",
    )
    assert grace_lease.version == "v2026-06-01"
    assert grace_lease.consume_in_memory() == old_sentinel

    # Prior version is denied for runtime (non-verify_only) use during grace.
    with pytest.raises(SecretResolutionError) as runtime_old_exc:
        resolver.resolve(
            secret_ref=f"{target_ref}#v2026-06-01",
            caller_role="role_collector_ingest",
            caller_environment="local_test",
            at="2026-06-15T00:10:00Z",
            purpose="runtime",
        )
    assert runtime_old_exc.value.reason_code is SecretReasonCode.ACCESS_DENIED

    # Prior version fails closed at exact end of grace window.
    with pytest.raises(SecretResolutionError) as expired_grace_exc:
        resolver.resolve(
            secret_ref=f"{target_ref}#v2026-06-01",
            caller_role="role_collector_ingest",
            caller_environment="local_test",
            at="2026-06-15T00:30:00Z",
            purpose="verify_only",
        )
    assert expired_grace_exc.value.reason_code is SecretReasonCode.ROTATION_GRACE_EXPIRED

    # Revoking active v2026-07-01 denies immediately.
    resolver.revoke(secret_ref=target_ref, version="v2026-07-01")
    with pytest.raises(SecretResolutionError) as revoked_exc:
        resolver.resolve(
            secret_ref=f"{target_ref}#v2026-07-01",
            caller_role="role_collector_ingest",
            caller_environment="local_test",
            at="2026-06-15T00:35:00Z",
        )
    assert revoked_exc.value.reason_code is SecretReasonCode.SECRET_REVOKED

    captured = stream.getvalue()
    assert old_sentinel not in captured
    assert rotated_sentinel not in captured


# ------------------------------------ report & telemetry exposure scanning


def test_reports_and_telemetry_reject_raw_secrets_and_accept_refs_only() -> None:
    logger, _ = _make_captured_logger("uad.test.secrets.scan")
    resolver, _ = _make_resolver(logger)
    sentinels = resolver.registered_sentinels()

    clean_telemetry = {
        "event": "collector_heartbeat",
        "environment": "local_test",
        "secret_ref": "secretref://local-test/collector-ingest-device-cred/example-tenant-a-device-01",
        "version": "v2026-06-01",
        "device_id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    }
    ok, reason = scan_artifact_for_secret_exposure(clean_telemetry, sentinels)
    assert ok is True and reason is None

    leaked_sentinel_report = {
        "event": "collector_error_report",
        "debug_note": "SENTINEL-FAKE-TEST-LOCAL-COLLECTOR-V2-EXAMPLE",
    }
    ok_leak, reason_leak = scan_artifact_for_secret_exposure(leaked_sentinel_report, sentinels)
    assert ok_leak is False
    assert reason_leak is SecretReasonCode.SECRET_EXPOSURE_DETECTED

    leaked_key_report = {
        "event": "local_report",
        "env_dump": {"SOME_VAR": "placeholder-value"},
    }
    ok_key, reason_key = scan_artifact_for_secret_exposure(leaked_key_report, sentinels)
    assert ok_key is False
    assert reason_key is SecretReasonCode.SECRET_EXPOSURE_DETECTED


def test_parse_secret_ref_rejects_malformed_uris() -> None:
    parsed = parse_secret_ref(
        "secretref://local-test/collector-ingest-device-cred/example-tenant-a-device-01#v2026-06-01"
    )
    assert parsed.environment == "local_test"
    assert parsed.secret_class == "collector_ingest_device_cred"
    assert parsed.pinned_version == "v2026-06-01"

    for bad in ("", "env://PROD_SECRET", "secretref://unknown/cls/id", "secretref://production/ONLY_UPPER/id"):
        with pytest.raises(SecretResolutionError) as exc:
            parse_secret_ref(bad)
        assert exc.value.reason_code is SecretReasonCode.INVALID_SECRET_REF


# ------------------------------------------------------------------ doc-sync


def test_doc_tables_match_fixture_exactly() -> None:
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


def test_doc_links_resolve_and_doc_contains_no_real_secrets() -> None:
    doc = _doc()
    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target
    assert "BEGIN PRIVATE KEY" not in doc
    for phrase in (
        "user_data",
        "hardware_catalog",
        "software_catalog",
        "reason_code",
        "shared_production_credential_forbidden",
    ):
        assert phrase in doc, phrase
