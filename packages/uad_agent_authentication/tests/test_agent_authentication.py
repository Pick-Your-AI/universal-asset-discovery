"""Tests for the agent authentication contract (UAD-E03-WP12-T01).

Standard library only; compatible with Python 3.12+. The package is imported
by dotted name (pytest runs with PYTHONPATH=packages).
"""

from __future__ import annotations

import json
from pathlib import Path

from uad_agent_authentication.agent_authentication import (
    AgentAuthStore,
    assert_no_secret_in_diagnostic,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
assert (REPO_ROOT / "packages" / "uad_agent_authentication").is_dir(), "repo root resolution is off"

FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "planning" / "e03" / "agent-authentication.json"


def test_fixture_cases_replay() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert fixture["synthetic_only"] is True

    for case in fixture["cases"]:
        case_id = case["name"]
        store = AgentAuthStore()
        issued_tokens: dict[str, str] = {}
        for position, operation in enumerate(case["ops"]):
            # The replay injects the enrolled token into submit/renew ops that
            # do not carry their own token: agents submit with their stored
            # OS credential.
            payload = dict(operation)
            if operation["operation"] in ("submit", "renew") and "token" not in payload:
                payload["token"] = issued_tokens.get(operation.get("agent_id"))
            result = store.apply(payload)
            expect = case["expects"][position]
            assert result["disposition"] == expect["disposition"], f"{case_id} op[{position}]"
            assert result["reason"] == expect.get("reason", "ok"), f"{case_id} op[{position}]"
            if result["disposition"] == "refused":
                continue
            provisioning = result.get("provisioning")
            if provisioning is not None:
                if expect.get("token_fake"):
                    assert provisioning["token"].startswith("fake-token-"), case_id
                    assert len(provisioning["token"]) < 40, case_id
                if "ttl_seconds" in expect:
                    assert provisioning["ttl_seconds"] == expect["ttl_seconds"], case_id
                issued_tokens[provisioning["agent_id"]] = provisioning["token"]
            if expect.get("no_secret_in_diagnostic"):
                assert_no_secret_in_diagnostic(result, issued_tokens.get("agent-syn-2"))
            if "backend" in expect:
                assert result["credential_reference"]["backend"] == expect["backend"], case_id
            if expect.get("no_token_in_reference"):
                assert "token" not in str(result["credential_reference"]), case_id


def test_cross_tenant_expired_and_revoked_agents_cannot_submit() -> None:
    store = AgentAuthStore()
    store.apply({"operation": "register_tenant_admin", "tenant_id": "tenant-a", "account_id": "admin-a"})
    enrolled = store.apply({
        "operation": "enroll", "agent_id": "agent-x", "tenant_id": "tenant-a",
        "role": "collector", "nonce": "n1", "issued_at": "2026-01-10T00:00:00Z",
    })
    token = enrolled["provisioning"]["token"]

    cross = store.apply({
        "operation": "submit", "agent_id": "agent-x", "tenant_id": "tenant-b", "token": token,
        "at": "2026-01-10T00:10:00Z", "envelope": {"observation": "synthetic"},
    })
    assert cross["reason"] == "cross_tenant_credential"

    expired = store.apply({
        "operation": "submit", "agent_id": "agent-x", "tenant_id": "tenant-a", "token": token,
        "at": "2026-01-10T05:00:00Z", "envelope": {"observation": "synthetic"},
    })
    assert expired["reason"] == "expired_credential"

    store.apply({"operation": "revoke", "agent_id": "agent-x", "tenant_id": "tenant-a", "actor": "admin-a"})
    revoked = store.apply({
        "operation": "submit", "agent_id": "agent-x", "tenant_id": "tenant-a", "token": token,
        "at": "2026-01-10T00:10:00Z", "envelope": {"observation": "synthetic"},
    })
    assert revoked["reason"] == "revoked_agent"


def test_redaction_assertion_verifies_no_secret_in_diagnostic() -> None:
    store = AgentAuthStore()
    store.apply({"operation": "register_tenant_admin", "tenant_id": "tenant-a", "account_id": "admin-a"})
    enrolled = store.apply({
        "operation": "enroll", "agent_id": "agent-r", "tenant_id": "tenant-a",
        "role": "collector", "nonce": "nr", "issued_at": "2026-01-10T00:00:00Z",
    })
    token = enrolled["provisioning"]["token"]
    for op in (
        {"operation": "submit", "agent_id": "agent-r", "tenant_id": "tenant-b", "token": token,
         "at": "2026-01-10T00:10:00Z", "envelope": {"observation": "synthetic"}},
        {"operation": "submit", "agent_id": "agent-r", "tenant_id": "tenant-a", "token": token,
         "at": "2026-01-10T05:00:00Z", "envelope": {"observation": "synthetic"}},
        {"operation": "submit", "agent_id": "agent-ghost", "tenant_id": "tenant-a", "token": token,
         "at": "2026-01-10T00:10:00Z", "envelope": {"observation": "synthetic"}},
    ):
        result = store.apply(op)
        assert result["disposition"] == "refused"
        assert token not in str(result)
    secret_result = store.apply({
        "operation": "submit", "agent_id": "agent-r", "tenant_id": "tenant-a", "token": token,
        "at": "2026-01-10T00:10:00Z", "envelope": {"observation": "synthetic", "password": "hunter2"},
    })
    assert secret_result["reason"] == "secret_in_envelope"
    assert "hunter2" not in str(secret_result)


def test_renewal_rotates_and_old_token_fails() -> None:
    store = AgentAuthStore()
    store.apply({"operation": "register_tenant_admin", "tenant_id": "tenant-a", "account_id": "admin-a"})
    enrolled = store.apply({
        "operation": "enroll", "agent_id": "agent-n", "tenant_id": "tenant-a",
        "role": "collector", "nonce": "nn", "issued_at": "2026-01-10T00:00:00Z",
    })
    old_token = enrolled["provisioning"]["token"]
    renewed = store.apply({
        "operation": "renew", "agent_id": "agent-n", "tenant_id": "tenant-a",
        "token": old_token, "nonce": "nn2", "at": "2026-01-10T00:30:00Z",
    })
    new_token = renewed["provisioning"]["token"]
    assert new_token != old_token
    assert new_token.startswith("fake-token-")
    old_submit = store.apply({
        "operation": "submit", "agent_id": "agent-n", "tenant_id": "tenant-a",
        "token": old_token, "at": "2026-01-10T00:40:00Z", "envelope": {"observation": "synthetic"},
    })
    assert old_submit["reason"] == "invalid_credential"
    fresh_submit = store.apply({
        "operation": "submit", "agent_id": "agent-n", "tenant_id": "tenant-a",
        "token": new_token, "at": "2026-01-10T00:40:00Z", "envelope": {"observation": "synthetic"},
    })
    assert fresh_submit["disposition"] == "accepted"


def test_fixture_holds_no_real_key_material() -> None:
    text = FIXTURE_PATH.read_text(encoding="utf-8")
    assert "BEGIN PRIVATE KEY" not in text
    assert "BEGIN RSA" not in text
    import re
    assert not re.search(r"\b[0-9a-f]{40,64}\b", text), "long hex runs in fixture"
    for token in re.findall(r"fake-token-[0-9a-f]+", text):
        assert len(token) < 40
