"""Offline stdlib-only contract tests for UAD-E16-WP03-T01-ST01 (#1187).

Exercises the five identity states (issued, active, rotating, expired, revoked),
state transition invariants, collector reinstall reclaim rules, lost-state
re-enrollment with mock credentials, doc-fixture sync parity, and check-removal
negative controls in ``tests/fixtures/security/authentication.json`` and
``docs/security/authentication.md`` against the parent T01 implementation
(``services/api/auth/identity/``). 100% offline, synthetic data only.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import re
import secrets
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from services.api.auth.identity import (  # noqa: E402
    CollectorServicePrincipal,
    IdentityRecord,
    IdentityResolutionError,
    PrincipalResolver,
    PrincipalType,
    SigningKeyRecord,
    StubIdentityStore,
    authorize_principal,
    sign_identity_token,
)
from services.api.auth.identity.errors import validate_error_envelope  # noqa: E402

DOC_PATH = ROOT / "docs" / "security" / "authentication.md"
FIXTURE_PATH = ROOT / "tests" / "fixtures" / "security" / "authentication.json"
RESOLVER_PATH = ROOT / "services" / "api" / "auth" / "identity" / "resolver.py"
REQ_ID = "ffffffff-ffff-4fff-8fff-ffffffffffff"

FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
BASE_TIME = datetime.fromisoformat(FIXTURE["now"].replace("Z", "+00:00"))

# Ephemeral runtime-only synthetic signing secrets (never committed to disk).
RUNTIME_SECRETS: dict[str, bytes] = {
    entry["kid"]: secrets.token_bytes(32) for entry in FIXTURE["keyring"]
}

SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _parse_marked_table(markdown: str, marker: str) -> list[dict[str, str]]:
    """Extract a GitHub-flavored markdown table between <!-- BEGIN/END marker -->."""
    pattern = re.compile(
        rf"<!--\s*BEGIN\s+{re.escape(marker)}\s*-->(.*?)<!--\s*END\s+{re.escape(marker)}\s*-->",
        re.DOTALL,
    )
    match = pattern.search(markdown)
    assert match is not None, f"Missing marker block {marker!r} in {DOC_PATH}"
    lines = [
        line.strip()
        for line in match.group(1).strip().splitlines()
        if line.strip().startswith("|")
    ]
    assert len(lines) >= 3, f"Expected header, separator, and rows for {marker!r}"
    headers = [cell.strip().strip("`") for cell in lines[0].strip("|").split("|")]
    rows: list[dict[str, str]] = []
    for raw_line in lines[2:]:
        cells = [cell.strip().strip("`") for cell in raw_line.strip("|").split("|")]
        assert len(cells) == len(headers), (marker, raw_line)
        rows.append(dict(zip(headers, cells)))
    return rows


def _build_keyring(mod: Any = None) -> dict[str, Any]:
    key_cls = SigningKeyRecord if mod is None else mod.SigningKeyRecord
    return {
        entry["kid"]: key_cls(
            kid=entry["kid"],
            secret=RUNTIME_SECRETS[entry["kid"]],
            not_before=BASE_TIME + timedelta(seconds=entry["offset_start_s"]),
            expires_at=BASE_TIME + timedelta(seconds=entry["offset_end_s"]),
            rollover_grace_seconds=entry["rollover_grace_seconds"],
        )
        for entry in FIXTURE["keyring"]
    }


def _build_claims(case: dict[str, Any]) -> dict[str, Any]:
    collector = FIXTURE["collector_credential"]
    offsets = case["token_offsets_s"]
    overrides = case.get("claims_override", {})
    claims: dict[str, Any] = {
        "iss": FIXTURE["issuer"],
        "aud": FIXTURE["audience"],
        "iat": (BASE_TIME + timedelta(seconds=offsets["iat"])).timestamp(),
        "exp": (BASE_TIME + timedelta(seconds=offsets["exp"])).timestamp(),
        "principal_type": overrides.get("principal_type", collector["principal_type"]),
        "tenant_id": overrides.get("tenant_id", collector["tenant_id"]),
        "collector_id": overrides.get("collector_id", collector["collector_id"]),
        "device_id": overrides.get("device_id", collector["device_id"]),
        "credential_id": overrides.get("credential_id", collector["credential_id"]),
        "collector_type": overrides.get("collector_type", collector["collector_type"]),
        "scopes": overrides.get("scopes", collector["scopes"]),
    }
    if "nbf" in offsets:
        claims["nbf"] = (BASE_TIME + timedelta(seconds=offsets["nbf"])).timestamp()
    return claims


def _run_transition_case(case: dict[str, Any], *, resolver_mod: Any = None) -> tuple[dict[str, Any], str]:
    mod = resolver_mod
    store_cls = StubIdentityStore if mod is None else mod.StubIdentityStore
    record_cls = IdentityRecord if mod is None else mod.IdentityRecord
    principal_enum = PrincipalType if mod is None else mod.PrincipalType
    resolver_cls = PrincipalResolver if mod is None else mod.PrincipalResolver
    err_cls = IdentityResolutionError if mod is None else mod.IdentityResolutionError
    signer = sign_identity_token if mod is None else mod.sign_identity_token

    store = store_cls()
    rec = case.get("record")
    if rec is not None:
        store.register(
            record_cls(
                credential_id=rec["credential_id"],
                principal_type=principal_enum(rec["principal_type"]),
                tenant_id=rec["tenant_id"],
                revoked=rec.get("revoked", False),
                subject_id=rec.get("subject_id"),
                device_id=rec.get("device_id"),
            )
        )

    resolver = resolver_cls(
        expected_issuer=FIXTURE["issuer"],
        expected_audience=FIXTURE["audience"],
        keyring=_build_keyring(mod),
        identity_store=store,
        max_clock_skew_seconds=FIXTURE["clock_skew_seconds"],
        max_rollover_grace_seconds=FIXTURE["max_rollover_grace_seconds"],
    )
    kid = case["kid"]
    token = signer(_build_claims(case), kid=kid, secret=RUNTIME_SECRETS[kid])

    try:
        principal = resolver.resolve(token, now=BASE_TIME)
    except err_cls as exc:
        envelope = exc.to_error_envelope(REQ_ID)
        validate_error_envelope(envelope)
        return {
            "outcome": "denied",
            "code": exc.error_code,
            "audit_reason": exc.audit_reason,
            "envelope": envelope,
        }, token

    return {
        "outcome": "resolved",
        "tenant_id": principal.tenant_id,
        "device_id": getattr(principal, "device_id", None),
        "principal": principal,
    }, token


def _validate_transition(from_state: str, to_state: str) -> None:
    """Enforce the documented identity state-transition graph; fail closed on invalid moves."""
    states = FIXTURE["identity_states"]
    if from_state not in states or to_state not in states:
        raise ValueError(f"Unknown identity state: {from_state!r} -> {to_state!r}")
    if states[from_state]["terminal"]:
        raise ValueError(f"Terminal state {from_state!r} cannot transition to {to_state!r}")
    if to_state not in states[from_state]["allowed_next_states"]:
        raise ValueError(f"Disallowed transition: {from_state!r} -> {to_state!r}")


def _load_mutated_resolver(name: str, mutated_source: str) -> Any:
    """Load an in-memory mutated resolver module via spec_from_file_location."""
    spec = importlib.util.spec_from_file_location(name, RESOLVER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    mod.__package__ = "services.api.auth.identity"
    sys.modules[spec.name] = mod
    exec(compile(mutated_source, str(RESOLVER_PATH), "exec"), mod.__dict__)
    return mod


# ---------------------------------------------------------------- metadata & doc sync


def test_fixture_and_doc_are_synthetic_and_secret_free() -> None:
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert "UAD-E16-WP03-T01-ST01" in FIXTURE["issue_refs"]
    assert "UAD-E16-WP03-T01-ST01" in DOC_TEXT

    for label, content in (
        ("authentication.json", FIXTURE_PATH.read_text(encoding="utf-8")),
        ("authentication.md", DOC_TEXT),
    ):
        for pattern in SECRET_PATTERNS:
            assert pattern.search(content) is None, (label, pattern.pattern)


def test_identity_states_and_transitions_doc_sync_parity() -> None:
    required_states = {"issued", "active", "rotating", "expired", "revoked"}
    assert set(FIXTURE["identity_states"]) == required_states

    doc_states = _parse_marked_table(DOC_TEXT, "identity-states")
    assert {row["State"] for row in doc_states} == required_states
    for row in doc_states:
        state_name = row["State"]
        spec = FIXTURE["identity_states"][state_name]
        assert (row["Terminal"] == "true") is spec["terminal"], state_name
        doc_next = [] if row["Allowed Next States"] == "none" else [
            s.strip() for s in row["Allowed Next States"].split(",")
        ]
        assert doc_next == spec["allowed_next_states"], state_name

    doc_transitions = _parse_marked_table(DOC_TEXT, "state-transitions")
    doc_pairs = [
        (r["From State"], r["To State"], r["Trigger"], r["Allowed"] == "true")
        for r in doc_transitions
    ]
    fixture_pairs = [
        (t["from_state"], t["to_state"], t["trigger"], t["allowed"])
        for t in FIXTURE["state_transitions"]
    ]
    assert doc_pairs == fixture_pairs


def test_reclaim_rules_and_transition_graph_invariants() -> None:
    rules = FIXTURE["reclaim_rules"]
    assert rules["silent_takeover_allowed"] is False
    assert rules["hostname_or_hardware_claim_allowed"] is False
    assert rules["requires_prior_credential_revocation"] is True
    assert rules["requires_explicit_admin_reenrollment"] is True
    assert rules["new_device_id_on_reenrollment"] is True
    assert rules["user_data_collection_only"] is True
    assert rules["passive_only_without_compute_opt_in"] is True

    assert FIXTURE["identity_states"]["revoked"]["terminal"] is True
    assert FIXTURE["identity_states"]["revoked"]["allowed_next_states"] == []

    for edge in FIXTURE["state_transitions"]:
        if edge["allowed"]:
            _validate_transition(edge["from_state"], edge["to_state"])
        else:
            with pytest.raises(ValueError):
                _validate_transition(edge["from_state"], edge["to_state"])


# ---------------------------------------------------------------- state-transition cases


@pytest.mark.parametrize(
    "case",
    FIXTURE["state_transition_cases"],
    ids=lambda c: c["case_id"],
)
def test_state_transition_fixture_case_against_t01_resolver(case: dict[str, Any]) -> None:
    assert case.get("synthetic") is True, case["case_id"]
    actual, token = _run_transition_case(case)
    expected = case["expected"]
    assert actual["outcome"] == expected["outcome"], (case["case_id"], actual)

    if expected["outcome"] == "resolved":
        assert actual["tenant_id"] == expected["tenant_id"]
        assert actual["device_id"] == expected["device_id"]
        assert isinstance(actual["principal"], CollectorServicePrincipal)
        authorize_principal(
            actual["principal"],
            allowed_principal_types={PrincipalType.COLLECTOR_SERVICE},
            required_tenant_id=expected["tenant_id"],
            required_device_id=expected["device_id"],
            required_scopes={"ingest:write"},
        )
    else:
        assert actual["code"] == expected["code"], case["case_id"]
        assert actual["audit_reason"] == expected["audit_reason"], case["case_id"]
        envelope = actual["envelope"]
        assert envelope["error"]["code"] == FIXTURE["non_leak_requirements"]["external_code_for_every_denial"]
        assert envelope["error"]["message"] == FIXTURE["non_leak_requirements"]["external_message"]
        assert envelope["error"]["details"] == {}
        rendered = json.dumps(envelope)
        assert token not in rendered
        assert actual["audit_reason"] not in rendered
        for forbidden in FIXTURE["non_leak_requirements"]["forbidden_in_external_envelope"]:
            assert forbidden not in rendered, (case["case_id"], forbidden)


# ---------------------------------------------------------------- lost state & explicit re-enrollment


def test_lost_state_and_explicit_reenrollment_with_mock_credentials() -> None:
    seq = FIXTURE["lost_state_reenrollment_sequence"]
    assert seq["synthetic"] is True
    tenant_id = seq["tenant_id"]
    old_cred = seq["original_credential_id"]
    old_device = seq["original_device_id"]
    new_cred = seq["reinstalled_credential_id"]
    new_device = seq["reinstalled_device_id"]
    assert new_device != old_device

    store = StubIdentityStore(
        {
            old_cred: IdentityRecord(
                credential_id=old_cred,
                principal_type=PrincipalType.COLLECTOR_SERVICE,
                tenant_id=tenant_id,
                device_id=old_device,
                revoked=False,
            )
        }
    )
    resolver = PrincipalResolver(
        expected_issuer=FIXTURE["issuer"],
        expected_audience=FIXTURE["audience"],
        keyring=_build_keyring(),
        identity_store=store,
        max_clock_skew_seconds=FIXTURE["clock_skew_seconds"],
        max_rollover_grace_seconds=FIXTURE["max_rollover_grace_seconds"],
    )

    state_by_cred: dict[str, str] = {old_cred: "active", new_cred: "issued"}
    lineage: dict[str, dict[str, str]] = {}

    def _mint(cred_id: str, claimed_device: str, kid: str) -> str:
        return sign_identity_token(
            {
                "iss": FIXTURE["issuer"],
                "aud": FIXTURE["audience"],
                "iat": (BASE_TIME - timedelta(seconds=10)).timestamp(),
                "exp": (BASE_TIME + timedelta(seconds=600)).timestamp(),
                "principal_type": "collector_service",
                "tenant_id": tenant_id,
                "collector_id": seq["reinstalled_collector_id"] if cred_id == new_cred else FIXTURE["collector_credential"]["collector_id"],
                "device_id": claimed_device,
                "credential_id": cred_id,
                "collector_type": FIXTURE["collector_credential"]["collector_type"],
                "scopes": seq["passive_scopes"],
            },
            kid=kid,
            secret=RUNTIME_SECRETS[kid],
        )

    for step in seq["steps"]:
        action = step["action"]
        if action == "resolve":
            token = _mint(step["credential_id"], step["claimed_device_id"], step["kid"])
            expected = step["expected"]
            if expected["outcome"] == "resolved":
                principal = resolver.resolve(token, now=BASE_TIME)
                assert isinstance(principal, CollectorServicePrincipal)
                assert principal.device_id == expected["device_id"]
                assert principal.tenant_id == tenant_id
                assert "compute:execute" not in principal.scopes
            else:
                with pytest.raises(IdentityResolutionError) as ctx:
                    resolver.resolve(token, now=BASE_TIME)
                assert ctx.value.error_code == expected["code"], step["step_id"]
                assert ctx.value.audit_reason == expected["audit_reason"], step["step_id"]
                validate_error_envelope(ctx.value.to_error_envelope(REQ_ID))
        elif action == "revoke":
            cred = step["credential_id"]
            _validate_transition(state_by_cred[cred], step["expected_state"])
            store.revoke(cred)
            state_by_cred[cred] = step["expected_state"]
        elif action == "reenroll":
            # Prior credential must already be revoked before explicit re-enrollment.
            prior = step["re_enrollment_of"]
            assert state_by_cred[prior] == "revoked"
            assert step["device_id"] != step["prior_device_id"]
            cred = step["credential_id"]
            _validate_transition(state_by_cred[cred], step["expected_state"])
            store.register(
                IdentityRecord(
                    credential_id=cred,
                    principal_type=PrincipalType.COLLECTOR_SERVICE,
                    tenant_id=tenant_id,
                    device_id=step["device_id"],
                    revoked=False,
                )
            )
            state_by_cred[cred] = step["expected_state"]
            lineage[cred] = {
                "re_enrollment_of": prior,
                "prior_device_id": step["prior_device_id"],
                "device_id": step["device_id"],
            }
        else:
            raise AssertionError(f"Unknown sequence action: {action!r}")

    assert state_by_cred[old_cred] == "revoked"
    assert state_by_cred[new_cred] == "active"
    assert lineage[new_cred] == {
        "re_enrollment_of": old_cred,
        "prior_device_id": old_device,
        "device_id": new_device,
    }


def test_reinstall_does_not_auto_merge_in_device_registry() -> None:
    """Cross-verify with uad_identity.DeviceRegistry: reinstall issues a new UUID only."""
    from uad_identity.device_identity import DeviceRegistry

    tenant_id = FIXTURE["tenants"]["tenant_a"]
    uuids = iter([FIXTURE["devices"]["device_a"], FIXTURE["devices"]["device_reinstalled"]])
    registry = DeviceRegistry(b"synthetic-test-registry-secret-32b", lambda: next(uuids))
    original = registry.enroll(tenant_id, "enr-synthetic-01", FIXTURE["now"])
    registry.bind_source(tenant_id, original, "boinc", "synthetic-local-id", FIXTURE["now"])
    reinstalled, candidate = registry.reinstall(
        tenant_id, "enr-synthetic-02", FIXTURE["now"], "boinc", "synthetic-local-id"
    )
    assert reinstalled != original
    assert candidate == original
    assert registry.resolve(tenant_id, "boinc", "synthetic-local-id") == original


# ---------------------------------------------------------------- negative controls


@pytest.mark.parametrize(
    "control",
    FIXTURE["reclaim_negative_controls"]["mutation_controls"],
    ids=lambda c: c["name"],
)
def test_negative_control_mutation_breaks_expected_enforcement(control: dict[str, Any]) -> None:
    source = RESOLVER_PATH.read_text(encoding="utf-8")
    snippet = control["target_snippet"]
    replacement = control["replacement_snippet"]
    assert source.count(snippet) == 1, control["name"]

    mutated_source = source.replace(snippet, replacement)
    mutant_name = f"services.api.auth.identity._st01_mutant_{control['name'].replace('-', '_')}"
    mutant_mod = _load_mutated_resolver(mutant_name, mutated_source)

    cases_by_id = {c["case_id"]: c for c in FIXTURE["state_transition_cases"]}
    for case_id in control["affected_cases"]:
        case = cases_by_id[case_id]
        actual, _ = _run_transition_case(case, resolver_mod=mutant_mod)
        expected = case["expected"]
        assert (
            actual["outcome"] != expected["outcome"]
            or actual.get("audit_reason") != expected.get("audit_reason")
        ), (control["name"], case_id, actual)
