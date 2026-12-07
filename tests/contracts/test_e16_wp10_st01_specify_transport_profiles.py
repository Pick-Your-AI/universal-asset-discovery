"""Offline contract tests for UAD-E16-WP10-T01-ST01 (#1233).

Verifies transport profile specifications (allowed endpoint identity, trust
roots, and certificate renewal ownership by connection), remote health check
and collector submit profile binding, doc-fixture parity, and generated
endpoint-matrix linting for insecure fallbacks against the parent T01 module
(``docs/security/e16_wp10_require_authenticated_encrypted_network_transpor.py``)
and ``packages/uad_transport/transport.py``.

Python 3.12+ stdlib only (+ pytest), 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_transport.transport import (  # noqa: E402
    TransportError,
    TransportErrorCode,
    TransportProfile,
    validate_profile,
)

PARENT_MODULE_PATH = (
    ROOT / "docs" / "security" / "e16_wp10_require_authenticated_encrypted_network_transpor.py"
)
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "encryption-transit.json"
DOC_PATH = ROOT / "docs" / "security" / "encryption-transit.md"


def _load_parent_t01() -> Any:
    module_name = "e16_wp10_t01_transport_policy"
    if module_name in sys.modules:
        return sys.modules[module_name]
    spec = importlib.util.spec_from_file_location(module_name, PARENT_MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent T01 module from {PARENT_MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_parent_t01()
TransitErrorCode = PARENT_T01.TransitErrorCode
TransitPolicyError = PARENT_T01.TransitPolicyError

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
PROFILES: list[dict[str, Any]] = FIXTURE["transport_profiles"]
PROFILES_BY_ID: dict[str, dict[str, Any]] = {p["profile_id"]: p for p in PROFILES}
EXCEPTIONS_BY_ID: dict[str, dict[str, Any]] = {
    e["exception_id"]: e for e in FIXTURE["local_exceptions"]
}
ENDPOINT_MATRIX: list[dict[str, Any]] = FIXTURE["endpoint_matrix"]
NEGATIVE_MATRIX_CASES: list[dict[str, Any]] = FIXTURE["negative_matrix_cases"]


def _parse_endpoint_matrix_from_doc(doc_text: str) -> list[dict[str, str]]:
    match = re.search(
        r"<!-- BEGIN endpoint-matrix -->\s*(.*?)\s*<!-- END endpoint-matrix -->",
        doc_text,
        re.DOTALL,
    )
    if not match:
        raise AssertionError("missing endpoint-matrix markers in docs/security/encryption-transit.md")
    lines = [ln.strip() for ln in match.group(1).splitlines() if ln.strip().startswith("|")]
    if len(lines) < 3:
        raise AssertionError("endpoint-matrix table has fewer than 3 rows")
    rows: list[dict[str, str]] = []
    for line in lines[2:]:
        cells = [cell.strip().strip("`") for cell in line.strip("|").split("|")]
        assert len(cells) == 6, f"unexpected endpoint-matrix column count: {line}"
        rows.append(
            {
                "endpoint_id": cells[0],
                "kind": cells[1],
                "caller_role": cells[2],
                "interface_and_target": cells[3],
                "declared_profile_or_exception": cells[4],
                "allow_insecure_fallback": cells[5],
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 1. Layout, synthetic markers & secret-free hygiene
# ---------------------------------------------------------------------------


def test_layout_no_test_inits_and_fixture_is_synthetic() -> None:
    assert PARENT_MODULE_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory

    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["no_key_material_committed"] is True
    assert "UAD-E16-WP10-T01" in FIXTURE["issue_refs"]
    assert "UAD-E16-WP10-T01-ST01" in FIXTURE["issue_refs"]

    assert len(PROFILES_BY_ID) == len(PROFILES), "duplicate profile_id"
    assert len({ep["endpoint_id"] for ep in ENDPOINT_MATRIX}) == len(ENDPOINT_MATRIX)
    assert len({c["case_id"] for c in NEGATIVE_MATRIX_CASES}) == len(NEGATIVE_MATRIX_CASES)

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in ("BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY", "BEGIN CERTIFICATE", "AKIA", "ghp_"):
        assert marker not in raw_fixture, marker


# ---------------------------------------------------------------------------
# 2. Normative doc-sync & connection ownership guarantees
# ---------------------------------------------------------------------------


def test_doc_profiles_endpoint_matrix_and_links_synced_with_fixture() -> None:
    doc_text = DOC_PATH.read_text(encoding="utf-8")

    for required_ref in (
        "#1233",
        "UAD-E16-WP10-T01-ST01",
        "tests/contracts/test_e16_wp10_st01_specify_transport_profiles.py",
    ):
        assert required_ref in doc_text, required_ref

    doc_profiles = PARENT_T01.parse_profile_table_from_doc(doc_text)
    assert len(doc_profiles) == len(PROFILES)
    doc_by_id = {row["profile_id"]: row for row in doc_profiles}
    for prof in PROFILES:
        row = doc_by_id[prof["profile_id"]]
        assert row["link_class"] == prof["link_class"]
        assert row["protocol"] == prof["protocol"]
        assert row["min_tls_version"] == prof["min_tls_version"]
        assert row["auth_mode"] == prof["auth_mode"]
        assert row["allowed_endpoint_identity"] == prof["allowed_endpoint_identity"]
        assert row["trust_roots"] == prof["trust_roots"]
        assert row["renewal_owner"] == prof["renewal_owner"]
        assert row["renewal_cadence"] == prof["renewal_cadence"]
        assert row["allow_insecure_fallback"] == str(prof["allow_insecure_fallback"]).lower()

    doc_endpoints = _parse_endpoint_matrix_from_doc(doc_text)
    assert len(doc_endpoints) == len(ENDPOINT_MATRIX)
    doc_ep_by_id = {row["endpoint_id"]: row for row in doc_endpoints}
    for ep in ENDPOINT_MATRIX:
        row = doc_ep_by_id[ep["endpoint_id"]]
        assert row["kind"] == ep["kind"]
        assert row["caller_role"] == ep["caller_role"]
        assert ep["interface_id"] in row["interface_and_target"]
        assert ep["target_host"] in row["interface_and_target"]
        expected_binding = ep.get("profile_id") or ep.get("exception_id")
        assert row["declared_profile_or_exception"] == expected_binding
        assert row["allow_insecure_fallback"] == str(ep["allow_insecure_fallback"]).lower()

    for match in re.finditer(r"\[[^\]]*\]\(([^)]+)\)", doc_text):
        target = match.group(1).strip()
        if target.startswith("http"):
            continue
        resolved = (DOC_PATH.parent / target.split("#", 1)[0]).resolve()
        assert resolved.exists(), target
        assert str(resolved).startswith(str(ROOT)), target


# ---------------------------------------------------------------------------
# 3. Profile specification & uad_transport alignment
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("profile", PROFILES, ids=[p["profile_id"] for p in PROFILES])
def test_transport_profile_defines_identity_trust_roots_and_renewal_owner(
    profile: dict[str, Any],
) -> None:
    PARENT_T01.validate_transport_profile(profile)
    assert profile["min_tls_version"] == "TLSv1.3"
    assert profile["verify_peer"] is True
    assert profile["check_hostname"] is True
    assert profile["allow_insecure_fallback"] is False
    assert profile["allowed_endpoint_identity"].endswith(".synthetic.uad.invalid")
    assert profile["trust_roots"].startswith("uad_") and profile["trust_roots"].endswith("_ca_bundle")
    assert "owner" in profile["renewal_owner"]
    assert "dual-CA overlap" in profile["renewal_cadence"]


def test_profiles_cover_all_link_classes_and_align_with_uad_transport() -> None:
    assert {p["link_class"] for p in PROFILES} == {
        "collector_api",
        "service_database",
        "operational_management",
    }

    # Aligns with packages/uad_transport/transport.py offline profile validator.
    valid_pkg_profile = TransportProfile(
        trust_anchor_pem="synthetic-ca-bundle-placeholder.pem",
        allowed_destinations=(("ingest.synthetic.uad.invalid", 8443),),
    )
    validate_profile(valid_pkg_profile)

    insecure_pkg_overrides = [
        {"min_tls_version": "TLSv1.2"},
        {"verify_peer": False},
        {"check_hostname": False},
        {"scheme": "http"},
        {"trust_anchor_pem": ""},
        {"allowed_destinations": ()},
    ]
    for override in insecure_pkg_overrides:
        kwargs = {
            "trust_anchor_pem": "synthetic-ca-bundle-placeholder.pem",
            "allowed_destinations": (("ingest.synthetic.uad.invalid", 8443),),
            **override,
        }
        with pytest.raises(TransportError) as exc_info:
            validate_profile(TransportProfile(**kwargs))
        assert exc_info.value.code is TransportErrorCode.INSECURE_CONFIGURATION


# ---------------------------------------------------------------------------
# 4. Acceptance criterion: remote health checks & collector submit paths
# ---------------------------------------------------------------------------


def test_every_remote_health_check_and_collector_submit_uses_declared_profile() -> None:
    findings = PARENT_T01.lint_endpoint_matrix(ENDPOINT_MATRIX, PROFILES_BY_ID, EXCEPTIONS_BY_ID)
    assert findings == []
    PARENT_T01.assert_endpoint_matrix_secure(ENDPOINT_MATRIX, PROFILES_BY_ID, EXCEPTIONS_BY_ID)

    remote_endpoints = [ep for ep in ENDPOINT_MATRIX if ep["kind"] != "local_exception"]
    assert len(remote_endpoints) == 10
    for ep in remote_endpoints:
        profile_id = ep.get("profile_id")
        assert profile_id in PROFILES_BY_ID, ep["endpoint_id"]
        assert "exception_id" not in ep, ep["endpoint_id"]
        profile = PROFILES_BY_ID[profile_id]
        assert ep["link_class"] == profile["link_class"]
        assert ep["scheme"] == profile["protocol"]
        assert ep["target_host"] == profile["allowed_endpoint_identity"]
        assert ep["allow_insecure_fallback"] is False
        assert profile["trust_roots"]
        assert profile["renewal_owner"]

    health_checks = [ep for ep in ENDPOINT_MATRIX if ep["kind"] == "remote_health_check"]
    assert {ep["path"] for ep in health_checks} == {"/healthz", "/readyz"}
    for ep in health_checks:
        assert ep["profile_id"] == "profile_remote_health_tls"
        assert ep["scheme"] == "https"

    submit_paths = [ep for ep in ENDPOINT_MATRIX if ep["kind"] == "remote_collector_submit"]
    assert [ep["path"] for ep in submit_paths] == ["/v1/observations/ingest"]
    for ep in submit_paths:
        assert ep["profile_id"] == "profile_collector_ingest_mtls"
        assert ep["caller_role"] == "role_collector_client"
        assert ep["scheme"] == "https"

    for exc in FIXTURE["local_exceptions"]:
        assert exc["loopback_only"] is True
        assert exc["remote_allowed"] is False
        assert set(exc["allowed_hosts"]) <= {"127.0.0.1", "::1", "unix_socket", "local_disk"}


# ---------------------------------------------------------------------------
# 5. Negative controls & generated endpoint-matrix fallback linting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("case", NEGATIVE_MATRIX_CASES, ids=[c["case_id"] for c in NEGATIVE_MATRIX_CASES])
def test_fixture_negative_and_uncertainty_matrix_cases_fail_closed(case: dict[str, Any]) -> None:
    snapshot = copy.deepcopy(case)
    profiles = {k: dict(v) for k, v in PROFILES_BY_ID.items()}
    ep = copy.deepcopy(case["endpoint"])
    if "profile_override" in case and ep.get("profile_id") in profiles:
        profiles[ep["profile_id"]].update(case["profile_override"])

    findings = PARENT_T01.lint_endpoint_matrix([ep], profiles, EXCEPTIONS_BY_ID)
    assert findings, f"{case['case_id']} expected lint failure"
    assert findings[0]["code"] == case["expected_code"], (case["case_id"], findings)

    with pytest.raises(TransitPolicyError) as exc_info:
        PARENT_T01.assert_endpoint_matrix_secure([ep], profiles, EXCEPTIONS_BY_ID)
    assert exc_info.value.code.value == case["expected_code"]
    assert exc_info.value.retry_unsecured is False
    sanitized = exc_info.value.to_sanitized_dict()
    assert sanitized["code"] == case["expected_code"]
    assert sanitized["retry_unsecured"] is False
    assert sanitized["details"] == {}
    assert case == snapshot


def test_lint_generated_endpoint_matrix_for_insecure_fallbacks() -> None:
    # Build a synthetic generated matrix combining valid baseline links with
    # injected insecure fallback, downgrade, and identity violations.
    generated_matrix: list[dict[str, Any]] = copy.deepcopy(ENDPOINT_MATRIX)
    generated_profiles: dict[str, dict[str, Any]] = {
        k: dict(v) for k, v in PROFILES_BY_ID.items()
    }
    generated_profiles["profile_generated_downgraded"] = {
        **PROFILES_BY_ID["profile_remote_health_tls"],
        "profile_id": "profile_generated_downgraded",
        "min_tls_version": "TLSv1.2",
    }
    generated_profiles["profile_generated_no_verify"] = {
        **PROFILES_BY_ID["profile_collector_enroll_tls"],
        "profile_id": "profile_generated_no_verify",
        "verify_peer": False,
        "check_hostname": False,
    }

    injected_bad_endpoints: list[tuple[dict[str, Any], str]] = [
        (
            {
                "endpoint_id": "gen_bad_submit_fallback",
                "kind": "remote_collector_submit",
                "link_class": "collector_api",
                "interface_id": "interface_ingest_submit",
                "caller_role": "role_collector_client",
                "target_host": "ingest.synthetic.uad.invalid",
                "target_port": 8443,
                "path": "/v1/observations/ingest",
                "scheme": "https",
                "profile_id": "profile_collector_ingest_mtls",
                "allow_insecure_fallback": True,
            },
            TransitErrorCode.INSECURE_FALLBACK_REJECTED.value,
        ),
        (
            {
                "endpoint_id": "gen_bad_health_ws",
                "kind": "remote_health_check",
                "link_class": "collector_api",
                "interface_id": "interface_api_health",
                "caller_role": "role_collector_client",
                "target_host": "health.synthetic.uad.invalid",
                "target_port": 8080,
                "path": "/healthz",
                "scheme": "ws",
                "profile_id": "profile_remote_health_tls",
                "allow_insecure_fallback": False,
            },
            TransitErrorCode.PLAINTEXT_ENDPOINT_REJECTED.value,
        ),
        (
            {
                "endpoint_id": "gen_bad_health_downgrade",
                "kind": "remote_health_check",
                "link_class": "collector_api",
                "interface_id": "interface_api_health",
                "caller_role": "role_release_ops",
                "target_host": "health.synthetic.uad.invalid",
                "target_port": 8443,
                "path": "/readyz",
                "scheme": "https",
                "profile_id": "profile_generated_downgraded",
                "allow_insecure_fallback": False,
            },
            TransitErrorCode.INSECURE_CONFIGURATION.value,
        ),
        (
            {
                "endpoint_id": "gen_bad_enroll_noverify",
                "kind": "remote_collector_enroll",
                "link_class": "collector_api",
                "interface_id": "interface_enroll_device",
                "caller_role": "role_collector_client",
                "target_host": "enroll.synthetic.uad.invalid",
                "target_port": 8443,
                "path": "/v1/enroll",
                "scheme": "https",
                "profile_id": "profile_generated_no_verify",
                "allow_insecure_fallback": False,
            },
            TransitErrorCode.INSECURE_CONFIGURATION.value,
        ),
        (
            {
                "endpoint_id": "gen_bad_db_sslmode_require",
                "kind": "service_database_link",
                "link_class": "service_database",
                "interface_id": "interface_user_data_ingest_write",
                "caller_role": "role_collector_ingest",
                "target_host": "pg-userdata.internal.synthetic.uad.invalid",
                "target_port": 5432,
                "path": "user_data",
                "scheme": "postgresql+tls",
                "sslmode": "require",
                "profile_id": "profile_service_db_userdata_mtls",
                "allow_insecure_fallback": False,
            },
            TransitErrorCode.PLAINTEXT_ENDPOINT_REJECTED.value,
        ),
        (
            {
                "endpoint_id": "gen_bad_submit_omitted_profile",
                "kind": "remote_collector_submit",
                "link_class": "collector_api",
                "interface_id": "interface_ingest_submit",
                "caller_role": "role_collector_client",
                "target_host": "ingest.synthetic.uad.invalid",
                "target_port": 8443,
                "path": "/v1/observations/ingest",
                "scheme": "https",
                "allow_insecure_fallback": False,
            },
            TransitErrorCode.UNDECLARED_PROFILE_REJECTED.value,
        ),
        (
            {
                "endpoint_id": "gen_bad_health_wrong_host",
                "kind": "remote_health_check",
                "link_class": "collector_api",
                "interface_id": "interface_api_health",
                "caller_role": "role_collector_client",
                "target_host": "spoofed-health.synthetic.uad.invalid",
                "target_port": 8443,
                "path": "/healthz",
                "scheme": "https",
                "profile_id": "profile_remote_health_tls",
                "allow_insecure_fallback": False,
            },
            TransitErrorCode.HOSTNAME_MISMATCH.value,
        ),
        (
            {
                "endpoint_id": "gen_bad_collector_direct_db",
                "kind": "service_database_link",
                "link_class": "service_database",
                "interface_id": "interface_match_lookup",
                "caller_role": "role_collector_client",
                "target_host": "pg-catalog.internal.synthetic.uad.invalid",
                "target_port": 5432,
                "path": "hardware_catalog",
                "scheme": "postgresql+tls",
                "sslmode": "verify-full",
                "profile_id": "profile_service_db_catalog_mtls",
                "allow_insecure_fallback": False,
            },
            TransitErrorCode.DIRECT_DB_PATH_FORBIDDEN.value,
        ),
        (
            {
                "endpoint_id": "gen_bad_remote_exception",
                "kind": "local_exception",
                "link_class": "collector_api",
                "interface_id": "interface_api_health",
                "caller_role": "role_collector_client",
                "target_host": "health.synthetic.uad.invalid",
                "target_port": 80,
                "path": "/healthz",
                "scheme": "http",
                "exception_id": "exception_local_passive_source_ipc",
                "allow_insecure_fallback": False,
            },
            TransitErrorCode.REMOTE_EXCEPTION_FORBIDDEN.value,
        ),
    ]

    for bad_ep, _ in injected_bad_endpoints:
        generated_matrix.append(bad_ep)

    findings = PARENT_T01.lint_endpoint_matrix(
        generated_matrix, generated_profiles, EXCEPTIONS_BY_ID
    )
    findings_by_id = {f["endpoint_id"]: f["code"] for f in findings}
    expected_by_id = {ep["endpoint_id"]: code for ep, code in injected_bad_endpoints}
    assert findings_by_id == expected_by_id

    with pytest.raises(TransitPolicyError) as exc_info:
        PARENT_T01.assert_endpoint_matrix_secure(
            generated_matrix, generated_profiles, EXCEPTIONS_BY_ID
        )
    assert exc_info.value.retry_unsecured is False
