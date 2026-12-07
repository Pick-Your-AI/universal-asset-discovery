"""Offline contract tests for UAD-E03-WP12-T02 (#315) and UAD-E03-WP12-T02-ST01 (#339).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/auth.json` against the agent authentication
contract (`packages/uad_agent_authentication/agent_authentication.py`,
`docs/planning/e03/auth.md`, and `docs/architecture/three-collections.md`):
- Synthetic-only metadata, zero real credentials/telemetry/serials, explicit
  `live_pass=False` and `not_a_live_pass=True`, and architectural constraints
  (`user_data`, `hardware_catalog`, `software_catalog`, raw payload lineage,
  explicit unverified fields, separate compute opt-in)
- Separated `input_preconditions`, `expected_outcome`, `failure_state`, and
  `observed_outcome` across positive, negative, and boundary cases
- Cross-tenant token, expired credential (including exact TTL boundary), and
  revoked agent cannot submit or renew
- Least-privilege `collector` role, OS credential storage reference without raw
  token, token rotation on renewal, and unauthorized revoker refusal
- Redaction assertion (`assert_no_secret_in_diagnostic`) verifies no secret or
  token appears in diagnostics or refusals, plus negative-control checks.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "auth.json"
T01_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-authentication.json"
)
PARENT_MODULE_PATH = (
    ROOT / "packages" / "uad_agent_authentication" / "agent_authentication.py"
)
PARENT_TEST_PATH = (
    ROOT / "packages" / "uad_agent_authentication" / "tests" / "test_agent_authentication.py"
)
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "auth.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")

FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "user_email",
        "mac_address",
        "hostname",
        "ip_address",
        "hardware_serial",
        "serial_number",
    }
)

PLACEHOLDER_MARKERS = ("fake", "placeholder", "example", "test", "redact")


def _load_parent_module() -> Any:
    """Load uad_agent_authentication.agent_authentication with pre-exec registration."""
    mod_name = "uad_e03_wp12_t01_agent_authentication"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


auth_mod = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing case {case_id}")


def _walk_items(node: Any) -> list[tuple[str, Any]]:
    items: list[tuple[str, Any]] = []
    if isinstance(node, dict):
        for key, value in node.items():
            items.append((str(key).lower(), value))
            items.extend(_walk_items(value))
    elif isinstance(node, list):
        for elem in node:
            items.extend(_walk_items(elem))
    return items


def _replay_case(case: dict[str, Any]) -> list[dict[str, Any]]:
    """Replay a fixture case through AgentAuthStore, verifying redaction at each step."""
    store = auth_mod.AgentAuthStore()
    initial_tokens: dict[str, str] = {}
    current_tokens: dict[str, str] = {}
    results: list[dict[str, Any]] = []

    for idx, operation in enumerate(case["input_preconditions"]["ops"]):
        payload = dict(operation)
        op_type = payload.get("operation")
        agent_id = payload.get("agent_id")
        token_ref = payload.pop("use_token_ref", "current")
        if op_type in ("submit", "renew") and "token" not in payload and agent_id:
            if token_ref == "initial":
                payload["token"] = initial_tokens.get(agent_id)
            else:
                payload["token"] = current_tokens.get(agent_id)

        result = store.apply(payload)
        results.append(result)

        if agent_id:
            for tracked in {
                initial_tokens.get(agent_id),
                current_tokens.get(agent_id),
            }:
                if tracked is not None:
                    auth_mod.assert_no_secret_in_diagnostic(result, tracked)
        else:
            auth_mod.assert_no_secret_in_diagnostic(result)

        provisioning = result.get("provisioning")
        if result["disposition"] == "accepted" and isinstance(provisioning, dict):
            tok = provisioning["token"]
            if provisioning["agent_id"] not in initial_tokens:
                initial_tokens[provisioning["agent_id"]] = tok
            current_tokens[provisioning["agent_id"]] = tok

        for outcome_block in (case["expected_outcome"], case["observed_outcome"]):
            expected = outcome_block["op_results"][idx]
            assert result["disposition"] == expected["disposition"], (
                f"{case['case_id']} op[{idx}] disposition"
            )
            assert result["reason"] == expected["reason"], (
                f"{case['case_id']} op[{idx}] reason"
            )
            if "token_prefix" in expected:
                assert provisioning is not None
                assert provisioning["token"].startswith(expected["token_prefix"])
                assert len(provisioning["token"]) < 40
            if "ttl_seconds" in expected:
                assert provisioning is not None
                assert provisioning["ttl_seconds"] == expected["ttl_seconds"]
            if "expires_at" in expected:
                assert provisioning is not None
                assert provisioning["expires_at"] == expected["expires_at"]
            if expected.get("rotated_from_initial"):
                assert provisioning is not None
                assert provisioning["token"] != initial_tokens[provisioning["agent_id"]]
            if "backend" in expected:
                assert result["credential_reference"]["backend"] == expected["backend"]
            if expected.get("no_token_in_reference"):
                assert "token" not in str(result["credential_reference"]).lower()
            if "diagnostic_keys" in expected:
                assert sorted(result["diagnostic"].keys()) == expected["diagnostic_keys"]
            if expected.get("no_secret_in_diagnostic"):
                auth_mod.assert_no_secret_in_diagnostic(
                    result, current_tokens.get(agent_id or "")
                )
            if "redacted_fields" in expected:
                assert result["redacted_fields"] == expected["redacted_fields"]
            for forbidden in expected.get("forbidden_substrings", []):
                assert forbidden not in json.dumps(result)

    return results


# ------------------------------------------------------------------ layout & hygiene


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_is_synthetic_offline_and_secret_free() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern
    assert not UNDASHED_HEX_RE.search(raw)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.wp12.auth.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == auth_mod.CONTRACT_VERSION
    assert fixture["work_item"] == "UAD-E03-WP12-T02"
    assert fixture["issue"] == 315
    assert fixture["parent"] == {
        "id": "UAD-E03-WP12",
        "issue": 106,
        "t01_issue": 314,
        "package": "uad_agent_authentication",
        "module": "packages/uad_agent_authentication/agent_authentication.py",
    }
    assert fixture["subtask"] == {"id": "UAD-E03-WP12-T02-ST01", "issue": 339}
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    items = _walk_items(fixture)
    keys = {k for k, _ in items}
    assert not (keys & FORBIDDEN_TELEMETRY_KEYS), sorted(keys & FORBIDDEN_TELEMETRY_KEYS)

    for key, value in items:
        if key in ("password", "api_key", "secret", "private_key") and isinstance(value, str):
            lowered = value.lower()
            assert any(marker in lowered for marker in PLACEHOLDER_MARKERS), (key, value)


def test_architectural_constraints_and_unsupported_boundaries() -> None:
    fixture = _load_fixture()
    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["os_credential_backend"] == "system_keychain"
    assert pre["short_ttl_seconds"] == auth_mod.SHORT_TTL_SECONDS
    assert tuple(pre["valid_roles"]) == auth_mod.VALID_ROLES
    assert pre["passive_discovery_only"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "live_os_keychain_access",
        "live_idp_or_control_plane_token_exchange",
        "live_device_or_user_telemetry",
        "unprivileged_os_credential_store_access",
        "compute_participation_without_separate_opt_in",
        "cross_collection_catalog_write_by_collector_agent",
    }
    assert expected_keys <= set(unsupported.keys())
    for key in expected_keys:
        assert isinstance(unsupported[key], str) and unsupported[key], key


def test_all_cases_separate_input_expected_failure_and_observed() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert len(cases) == 15
    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id"
    assert {c["classification"] for c in cases} == {"positive", "negative", "boundary"}

    required_keys = {
        "case_id",
        "classification",
        "description",
        "input_preconditions",
        "expected_outcome",
        "failure_state",
        "observed_outcome",
    }
    for case in cases:
        cid = case["case_id"]
        assert required_keys <= set(case.keys()), cid
        assert case["input_preconditions"]["synthetic_only"] is True, cid
        assert case["input_preconditions"]["live_operations"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["expected_outcome"]["redaction_verified"] is True, cid
        assert case["observed_outcome"]["redaction_verified"] is True, cid
        assert len(case["input_preconditions"]["ops"]) == len(
            case["expected_outcome"]["op_results"]
        ), cid
        assert len(case["input_preconditions"]["ops"]) == len(
            case["observed_outcome"]["op_results"]
        ), cid


# ------------------------------------------------------------------ full fixture replay


def test_all_fixture_cases_replay_and_match_expected_and_observed() -> None:
    fixture = _load_fixture()
    for case in fixture["cases"]:
        _replay_case(case)


# ------------------------------------------------------------------ targeted acceptance assertions


def test_cross_tenant_expired_and_revoked_cannot_submit() -> None:
    fixture = _load_fixture()
    for cid in (
        "AUTH-T02-003-CROSS-TENANT-TOKEN-CANNOT-SUBMIT",
        "AUTH-T02-004-EXPIRED-CREDENTIAL-CANNOT-SUBMIT",
        "AUTH-T02-005-EXPIRY-BOUNDARY-BEFORE-AND-AT-TTL",
        "AUTH-T02-006-REVOKED-AGENT-CANNOT-SUBMIT",
        "AUTH-T02-007-REVOKED-AGENT-CANNOT-RENEW",
        "AUTH-T02-009-EXPIRED-CREDENTIAL-CANNOT-RENEW",
    ):
        results = _replay_case(_case_by_id(fixture, cid))
        assert results[-1]["disposition"] == "refused", cid


def test_redaction_assertion_catches_leaks_and_clears_valid_outputs() -> None:
    fixture = _load_fixture()
    valid_results = _replay_case(
        _case_by_id(fixture, "AUTH-T02-002-VALID-SUBMIT-AND-DIAGNOSTIC-REDACTION")
    )
    provisioned_token = valid_results[1]["provisioning"]["token"]
    submit_result = valid_results[2]
    auth_mod.assert_no_secret_in_diagnostic(submit_result, provisioned_token)

    _replay_case(_case_by_id(fixture, "AUTH-T02-010-SECRET-IN-ENVELOPE-AND-REDACTION"))
    _replay_case(_case_by_id(fixture, "AUTH-T02-015-NO-SECRET-IN-DIAGNOSTIC-INVARIANT"))

    # Negative controls: assert_no_secret_in_diagnostic must fail if a secret leaks.
    leaked_token_result = {
        "disposition": "refused",
        "reason": "invalid_credential",
        "diagnostic": {"detail": f"bad {provisioned_token}"},
    }
    try:
        auth_mod.assert_no_secret_in_diagnostic(leaked_token_result, provisioned_token)
    except AssertionError:
        pass
    else:
        raise AssertionError("expected assert_no_secret_in_diagnostic to reject leaked token")

    leaked_key_result = {
        "disposition": "accepted",
        "reason": "ok",
        "diagnostic": {"secret_note": "should-never-appear"},
    }
    try:
        auth_mod.assert_no_secret_in_diagnostic(leaked_key_result)
    except AssertionError:
        pass
    else:
        raise AssertionError("expected assert_no_secret_in_diagnostic to reject 'secret' in diagnostic")


def test_find_secret_keys_detects_nested_dicts_and_lists() -> None:
    nested = {
        "collection": "user_data",
        "entries": [
            {"observation": "synthetic", "meta": {"access_token": "fake-example-value"}},
            {"observation": "synthetic", "private_key": "fake-example-key"},
        ],
    }
    found = auth_mod.find_secret_keys(nested)
    assert found == ["access_token", "private_key"]
    assert auth_mod.find_secret_keys({"collection": "user_data", "token": None}) == []


def test_renewal_rotation_and_os_credential_storage_contract() -> None:
    fixture = _load_fixture()
    enroll_results = _replay_case(
        _case_by_id(fixture, "AUTH-T02-001-ENROLL-AND-OS-CREDENTIAL-REF")
    )
    assert enroll_results[1]["provisioning"]["ttl_seconds"] == 3600
    assert enroll_results[2]["credential_reference"] == {
        "agent_id": "agent-syn-auth-001",
        "backend": "system_keychain",
    }

    renew_results = _replay_case(
        _case_by_id(fixture, "AUTH-T02-008-RENEWAL-ROTATES-AND-INVALIDATES-OLD-TOKEN")
    )
    assert renew_results[2]["provisioning"]["token"] != renew_results[1]["provisioning"]["token"]
    assert renew_results[3]["reason"] == "invalid_credential"
    assert renew_results[4]["disposition"] == "accepted"


def test_least_privilege_and_revocation_guards() -> None:
    fixture = _load_fixture()
    _replay_case(_case_by_id(fixture, "AUTH-T02-011-LEAST-PRIVILEGE-ROLE-BOUNDARY"))
    _replay_case(_case_by_id(fixture, "AUTH-T02-012-UNAUTHORIZED-AND-CROSS-TENANT-REVOKER"))
    _replay_case(_case_by_id(fixture, "AUTH-T02-013-DUPLICATE-ENROLLMENT-AND-UNKNOWN-AGENT"))
    _replay_case(_case_by_id(fixture, "AUTH-T02-014-INVALID-CREDENTIAL-AND-SHAPE-GUARD"))
