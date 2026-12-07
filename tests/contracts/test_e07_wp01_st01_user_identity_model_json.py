"""Offline contract tests for UAD-E07-WP01-T01-ST01 (#538).

Validates the synthetic replay fixture at
``tests/fixtures/uad/tenant-device/user-identity-model.json`` against the user
identity model implementation
(``schemas/user-data/user-identity-model/user_identity_model.py``), parent tests
(``schemas/user-data/user-identity-model/test_user_identity_model.py``),
planning specification (``docs/planning/tenant-device/user-identity-model.md``),
and three-collections boundaries (``docs/architecture/three-collections.md``):

- Verifies deliverable paths, unique basename, zero unwanted ``__init__.py``
  files, synthetic-only fixture hygiene, and deterministic SHA-256 digest
- Verifies all 7 documented ST01/T01 cases exist with explicit input,
  expected_output, disposition, and executable steps
- Replays every fixture case through ``run_case`` and ``run_fixture`` and
  verifies step-by-step outcomes, UUID principal keys, profile versioning, and
  named refusals (``MissingClaims``, ``DeactivatedPrincipal``,
  ``BindingConflict``, ``IdentityError``) directly on ``IdentityDirectory``
- Exercises edge cases and negative controls: cross-tenant isolation, UUID
  exhaustion, idempotent/conflicting admin bindings, invalid lifecycle
  transitions, audit event logging, catalog boundary leak detection, and
  ``run_case`` diagnostic failures

Python stdlib-only (>= 3.12) + pytest; 100% offline, synthetic data only.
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
import uuid

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "user-identity-model.json"
MODULE_PATH = ROOT / "schemas" / "user-data" / "user-identity-model" / "user_identity_model.py"
PARENT_TEST_PATH = (
    ROOT / "schemas" / "user-data" / "user-identity-model" / "test_user_identity_model.py"
)
SPEC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "user-identity-model.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP01-T01-ST01.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a Python module from path with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


uim = _load_module("uad_e07_wp01_st01_user_identity_model", MODULE_PATH)

FIXTURE_BYTES = FIXTURE_PATH.read_bytes()
FIXTURE: dict[str, Any] = json.loads(FIXTURE_BYTES.decode("utf-8"))
CASES: list[dict[str, Any]] = FIXTURE["cases"]
CASES_BY_NAME: dict[str, dict[str, Any]] = {case["name"]: case for case in CASES}

EXPECTED_CASE_NAMES = (
    "same-email-across-tenants",
    "same-subject-across-issuers",
    "immutable-principal-key",
    "missing-claims-create-nothing",
    "suspend-reactivate-deactivate",
    "service-principals-stay-separate",
    "explicit-link-by-administrator",
)

EXPECTED_REFUSAL_CLASSES = {
    "MissingClaims": uim.MissingClaims,
    "DeactivatedPrincipal": uim.DeactivatedPrincipal,
    "BindingConflict": uim.BindingConflict,
    "UnknownPrincipal": uim.UnknownPrincipal,
    "IdentityError": uim.IdentityError,
}

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
IDP_ONE = "https://idp-one.example.invalid"
IDP_TWO = "https://idp-two.example.invalid"
AT_T1 = "2026-01-01T00:00:00+00:00"
AT_T2 = "2026-01-02T00:00:00+00:00"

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


def _walk_emails(node: Any) -> list[str]:
    found: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "email" and isinstance(v, str):
                found.append(v)
            found.extend(_walk_emails(v))
    elif isinstance(node, list):
        for item in node:
            found.extend(_walk_emails(item))
    return found


def test_deliverables_exist_unique_basename_and_no_unwanted_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        MODULE_PATH,
        PARENT_TEST_PATH,
        SPEC_PATH,
        PROMPT_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert path.is_file(), f"missing expected file: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "uad" / "tenant-device",
        ROOT / "tests" / "integration",
        ROOT / "schemas",
        ROOT / "schemas" / "user-data",
        ROOT / "schemas" / "user-data" / "user-identity-model",
        ROOT / "docs",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    this_basename = Path(__file__).name
    matches = [p for p in ROOT.rglob(this_basename) if ".git" not in p.parts]
    assert matches == [Path(__file__).resolve()]


def test_fixture_metadata_digest_and_synthetic_hygiene() -> None:
    assert FIXTURE["contract"] == "uad.user-identity-model"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["synthetic"] is True
    assert "synthetic" in FIXTURE["note"].lower()
    assert set(FIXTURE["input_contract"]) == {"resolve", "service", "bind", "status"}
    assert set(FIXTURE["output_shape"]) == {"resolve", "bind/status", "count", "distinct/same"}
    assert FIXTURE["catalog_sources"] == [
        "tests/fixtures/planning/e02/hardware-catalog.json",
        "tests/fixtures/planning/e02/software-catalog.json",
    ]
    for source in FIXTURE["catalog_sources"]:
        assert (ROOT / source).is_file(), f"missing catalog source: {source}"

    digest = hashlib.sha256(FIXTURE_BYTES).hexdigest()
    assert len(digest) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest)
    assert digest == hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()

    raw_text = FIXTURE_BYTES.decode("utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"forbidden pattern matched: {pattern.pattern}"

    emails = _walk_emails(FIXTURE)
    assert emails, "expected synthetic email examples in fixture"
    for email in emails:
        assert email.endswith("@example.invalid"), f"non-synthetic email domain: {email}"


def test_fixture_covers_all_planned_st01_cases_and_three_collections_boundary() -> None:
    assert tuple(case["name"] for case in CASES) == EXPECTED_CASE_NAMES
    assert len(CASES_BY_NAME) == len(EXPECTED_CASE_NAMES)

    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")

    assert "user-identity-model.json" in prompt_text
    assert "user-identity-model.json" in spec_text
    assert "7 cases" in spec_text
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_col_text

    for doc_case in (
        "immutable-principal-key",
        "same-subject-across-issuers",
        "same-email-across-tenants",
        "missing-claims-create-nothing",
    ):
        assert doc_case in spec_text, f"case {doc_case} missing from {SPEC_PATH}"

    for case in CASES:
        assert isinstance(case["input"], str) and case["input"].strip()
        assert isinstance(case["expected_output"], str) and case["expected_output"].strip()
        assert isinstance(case["disposition"], str) and case["disposition"].strip()
        assert isinstance(case["steps"], list) and case["steps"]


def test_full_fixture_replay_and_catalog_boundary() -> None:
    assert uim.run_fixture(FIXTURE_PATH, ROOT) == []


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["name"])
def test_replay_each_planned_case_step_by_step(case: dict[str, Any]) -> None:
    assert uim.run_case(case) == []

    directory = uim.IdentityDirectory()
    refs: dict[str, str] = {}

    for index, step in enumerate(case["steps"]):
        op = step["op"]
        ref = lambda value: refs.get(value, value) if isinstance(value, str) else value
        expect_error = step.get("expect_error")

        if expect_error is not None:
            exc_cls = EXPECTED_REFUSAL_CLASSES[expect_error]
            with pytest.raises(exc_cls) as exc_info:
                if op == "resolve":
                    directory.resolve(step["tenant"], step["claims"], step["at"])
                elif op == "service":
                    directory.create_service_principal(step["tenant"], step["service"], step["at"])
                elif op == "bind":
                    directory.bind(
                        step["tenant"],
                        ref(step["principal"]),
                        step["issuer"],
                        step["subject"],
                        step["actor"],
                        step["evidence"],
                        step["at"],
                    )
                elif op == "status":
                    directory.set_status(
                        step["tenant"],
                        ref(step["principal"]),
                        step["status"],
                        step["actor"],
                        step["at"],
                    )
                else:
                    pytest.fail(f"unsupported error step op at {case['name']}[{index}]: {op}")
            assert type(exc_info.value).__name__ == expect_error
            continue

        if op == "resolve":
            resolved = directory.resolve(step["tenant"], step["claims"], step["at"])
            assert uuid.UUID(resolved["principal_id"])
            if "as" in step:
                refs[step["as"]] = resolved["principal_id"]
            expect = step.get("expect", {})
            for key, expected_val in expect.items():
                if key == "principal_ref":
                    assert resolved["principal_id"] == refs[expected_val]
                else:
                    assert resolved[key] == expected_val
        elif op == "service":
            service_pid = directory.create_service_principal(
                step["tenant"], step["service"], step["at"]
            )
            assert uuid.UUID(service_pid)
            refs[step["as"]] = service_pid
        elif op == "bind":
            assert (
                directory.bind(
                    step["tenant"],
                    ref(step["principal"]),
                    step["issuer"],
                    step["subject"],
                    step["actor"],
                    step["evidence"],
                    step["at"],
                )
                is None
            )
        elif op == "status":
            assert (
                directory.set_status(
                    step["tenant"],
                    ref(step["principal"]),
                    step["status"],
                    step["actor"],
                    step["at"],
                )
                is None
            )
        elif op == "count":
            assert directory.principal_count() == step["expect"]
        elif op == "distinct":
            values = [refs[name] for name in step["refs"]]
            assert (len(set(values)) == len(values)) is step["expect"]
        elif op == "same":
            assert (refs[step["refs"][0]] == refs[step["refs"][1]]) is step["expect"]
        elif op == "profile_versions":
            versions = directory.profile_history(step["tenant"], ref(step["principal"]))
            assert [v["claims"] for v in versions] == step["expect"]
            assert [v["version"] for v in versions] == list(range(1, len(versions) + 1))
        else:
            pytest.fail(f"unknown op in fixture step: {op}")


def test_same_email_and_subject_isolation_and_profile_versioning_edges() -> None:
    directory = uim.IdentityDirectory()

    # Empty tenant_id or empty iss/sub are refused with MissingClaims and create nothing.
    for bad_tenant, bad_claims in (
        ("", {"iss": IDP_ONE, "sub": "synthetic-sub"}),
        (TENANT_A, {}),
        (TENANT_A, {"iss": IDP_ONE, "sub": ""}),
        (TENANT_A, {"iss": "", "sub": "synthetic-sub"}),
        (TENANT_A, {"email": "synthetic.only@example.invalid", "display_name": "Synthetic User"}),
    ):
        with pytest.raises(uim.MissingClaims):
            directory.resolve(bad_tenant, bad_claims, AT_T1)
    assert directory.principal_count() == 0

    first = directory.resolve(
        TENANT_A,
        {
            "iss": IDP_ONE,
            "sub": "synthetic-sub-1",
            "email": "synthetic.one@example.invalid",
            "display_name": "Synthetic One",
        },
        AT_T1,
    )
    # Re-resolving with identical claims does not append a duplicate profile version.
    repeat = directory.resolve(
        TENANT_A,
        {
            "iss": IDP_ONE,
            "sub": "synthetic-sub-1",
            "email": "synthetic.one@example.invalid",
            "display_name": "Synthetic One",
        },
        AT_T2,
    )
    assert repeat["principal_id"] == first["principal_id"]
    # Omitting optional claims leaves existing profile history untouched.
    no_claims = directory.resolve(TENANT_A, {"iss": IDP_ONE, "sub": "synthetic-sub-1"}, AT_T2)
    assert no_claims["principal_id"] == first["principal_id"]
    assert directory.profile_history(TENANT_A, first["principal_id"]) == [
        {
            "version": 1,
            "claims": {
                "email": "synthetic.one@example.invalid",
                "display_name": "Synthetic One",
            },
            "recorded_at": AT_T1,
        }
    ]

    # Updating display_name creates version 2 while keeping principal_id immutable.
    updated = directory.resolve(
        TENANT_A,
        {
            "iss": IDP_ONE,
            "sub": "synthetic-sub-1",
            "email": "synthetic.one@example.invalid",
            "display_name": "Synthetic Renamed",
        },
        AT_T2,
    )
    assert updated["principal_id"] == first["principal_id"]
    assert len(directory.profile_history(TENANT_A, first["principal_id"])) == 2

    # Same email in same tenant with different sub produces a distinct principal.
    same_tenant_diff_sub = directory.resolve(
        TENANT_A,
        {"iss": IDP_ONE, "sub": "synthetic-sub-2", "email": "synthetic.one@example.invalid"},
        AT_T1,
    )
    assert same_tenant_diff_sub["principal_id"] != first["principal_id"]

    # Same (iss, sub, email) in Tenant B produces a third distinct principal.
    other_tenant = directory.resolve(
        TENANT_B,
        {"iss": IDP_ONE, "sub": "synthetic-sub-1", "email": "synthetic.one@example.invalid"},
        AT_T1,
    )
    assert len({first["principal_id"], same_tenant_diff_sub["principal_id"], other_tenant["principal_id"]}) == 3


def test_tenant_isolation_service_principals_binding_and_lifecycle_edges() -> None:
    directory = uim.IdentityDirectory()
    human_a = directory.resolve(TENANT_A, {"iss": IDP_ONE, "sub": "synthetic-human"}, AT_T1)
    pid_a = human_a["principal_id"]

    # Tenant B cannot access, mutate, or bind Tenant A's principal_id.
    with pytest.raises(uim.UnknownPrincipal):
        directory.profile_history(TENANT_B, pid_a)
    with pytest.raises(uim.UnknownPrincipal):
        directory.set_status(TENANT_B, pid_a, "suspended", "synthetic-admin", AT_T2)
    with pytest.raises(uim.UnknownPrincipal):
        directory.bind(
            TENANT_B, pid_a, IDP_TWO, "synthetic-sub-2", "synthetic-admin", "ticket-test-1", AT_T2
        )

    # Idempotent re-bind to the same principal succeeds; missing actor/issuer/subject refuses.
    directory.bind(
        TENANT_A, pid_a, IDP_TWO, "synthetic-sub-2", "synthetic-admin", "ticket-test-2", AT_T2
    )
    directory.bind(
        TENANT_A, pid_a, IDP_TWO, "synthetic-sub-2", "synthetic-admin", "ticket-test-3", AT_T2
    )
    for bad_args in (
        ("", "sub", "actor", "evidence"),
        (IDP_TWO, "", "actor", "evidence"),
        (IDP_TWO, "sub", "", "evidence"),
        (IDP_TWO, "sub", "actor", ""),
    ):
        with pytest.raises(uim.MissingClaims):
            directory.bind(TENANT_A, pid_a, *bad_args, AT_T2)

    # Service principals are scoped per tenant and cannot collide in the same tenant.
    svc_a = directory.create_service_principal(TENANT_A, "synthetic-worker", AT_T1)
    svc_b = directory.create_service_principal(TENANT_B, "synthetic-worker", AT_T1)
    assert svc_a != svc_b
    with pytest.raises(uim.BindingConflict):
        directory.create_service_principal(TENANT_A, "synthetic-worker", AT_T2)
    # Service principal can bind another service subject only under SERVICE_ISSUER.
    directory.bind(
        TENANT_A, svc_a, uim.SERVICE_ISSUER, "synthetic-worker-alias", "synthetic-admin", "ticket-test-4", AT_T2
    )

    # Invalid lifecycle transitions fail with IdentityError.
    with pytest.raises(uim.IdentityError):
        directory.set_status(TENANT_A, pid_a, "active", "synthetic-admin", AT_T2)
    with pytest.raises(uim.IdentityError):
        directory.set_status(TENANT_A, pid_a, "bogus-status", "synthetic-admin", AT_T2)

    directory.set_status(TENANT_A, pid_a, "deactivated", "synthetic-admin", AT_T2)
    with pytest.raises(uim.IdentityError):
        directory.set_status(TENANT_A, pid_a, "suspended", "synthetic-admin", AT_T2)
    # Deactivated principal's binding stays reserved (new sign-in refuses, does not re-provision).
    count_before = directory.principal_count()
    with pytest.raises(uim.DeactivatedPrincipal):
        directory.resolve(TENANT_A, {"iss": IDP_TWO, "sub": "synthetic-sub-2"}, AT_T2)
    assert directory.principal_count() == count_before

    assert [e["event"] for e in directory.events] == [
        "provisioned",
        "bound",
        "bound",
        "service_provisioned",
        "service_provisioned",
        "bound",
        "deactivated",
    ]


def test_uuid_exhaustion_and_catalog_leaks_and_runner_diagnostics() -> None:
    # Duplicate UUID factory exhausts 8 retries and raises IdentityError.
    constant_uuid = "11111111-1111-4111-8111-111111111111"
    directory = uim.IdentityDirectory(uuid_factory=lambda: constant_uuid)
    first = directory.resolve(TENANT_A, {"iss": IDP_ONE, "sub": "synthetic-1"}, AT_T1)
    assert first["principal_id"] == constant_uuid
    with pytest.raises(uim.IdentityError, match="unused principal id"):
        directory.resolve(TENANT_A, {"iss": IDP_ONE, "sub": "synthetic-2"}, AT_T1)

    # catalog_leaks checks all IDENTITY_FIELDS case-insensitively across nested structures.
    for field_name in uim.IDENTITY_FIELDS:
        sample = {"products": [{"title": "Example", field_name.upper(): "synthetic-leak"}]}
        assert uim.catalog_leaks(sample) == [f"$.products[0].{field_name.upper()}"]
    assert uim.catalog_leaks({"products": [{"id": "uad-hw-prod:example/model-x", "title": "Model X"}]}) == []

    # run_case detects unknown ops, unexpected successes, and expectation mismatches.
    assert uim.run_case({"name": "synthetic-bad-op", "steps": [{"op": "nonexistent"}]})
    assert uim.run_case(
        {
            "name": "synthetic-expected-error-missing",
            "steps": [
                {
                    "op": "resolve",
                    "tenant": TENANT_A,
                    "claims": {"iss": IDP_ONE, "sub": "synthetic-ok"},
                    "at": AT_T1,
                    "expect_error": "MissingClaims",
                }
            ],
        }
    )
    assert uim.run_case(
        {
            "name": "synthetic-same-op-and-deterministic-ids",
            "principal_ids": [
                "22222222-2222-4222-8222-222222222222",
                "33333333-3333-4333-8333-333333333333",
            ],
            "steps": [
                {
                    "op": "resolve",
                    "tenant": TENANT_A,
                    "claims": {"iss": IDP_ONE, "sub": "synthetic-a"},
                    "at": AT_T1,
                    "as": "p1",
                    "expect": {"principal_id": "22222222-2222-4222-8222-222222222222"},
                },
                {
                    "op": "resolve",
                    "tenant": TENANT_A,
                    "claims": {"iss": IDP_ONE, "sub": "synthetic-a"},
                    "at": AT_T2,
                    "as": "p1_again",
                },
                {"op": "same", "refs": ["p1", "p1_again"], "expect": True},
            ],
        }
    ) == []


def test_negative_controls_catch_broken_identity_lookup() -> None:
    original_resolve = uim.IdentityDirectory.resolve

    def broken_email_merge(self: Any, tenant_id: str, claims: dict[str, Any], at: str) -> dict[str, Any]:
        for (tenant, _, _), pid in self._bindings.items():
            principal = self._principals[(tenant, pid)]
            if principal.profiles and principal.profiles[-1]["claims"].get("email") == claims.get("email"):
                return {
                    "principal_id": pid,
                    "kind": principal.kind,
                    "status": principal.status,
                    "access": True,
                }
        return original_resolve(self, tenant_id, claims, at)

    uim.IdentityDirectory.resolve = broken_email_merge
    try:
        assert uim.run_case(CASES_BY_NAME["same-email-across-tenants"])
    finally:
        uim.IdentityDirectory.resolve = original_resolve

    def broken_ignore_issuer(self: Any, tenant_id: str, claims: dict[str, Any], at: str) -> dict[str, Any]:
        patched = dict(claims, iss=IDP_ONE) if claims.get("iss") else claims
        return original_resolve(self, tenant_id, patched, at)

    uim.IdentityDirectory.resolve = broken_ignore_issuer
    try:
        assert uim.run_case(CASES_BY_NAME["same-subject-across-issuers"])
    finally:
        uim.IdentityDirectory.resolve = original_resolve

    def broken_invent_claims(self: Any, tenant_id: str, claims: dict[str, Any], at: str) -> dict[str, Any]:
        patched = {"iss": IDP_ONE, "sub": claims.get("email", "invented"), **claims}
        return original_resolve(self, tenant_id, patched, at)

    uim.IdentityDirectory.resolve = broken_invent_claims
    try:
        assert uim.run_case(CASES_BY_NAME["missing-claims-create-nothing"])
    finally:
        uim.IdentityDirectory.resolve = original_resolve

    # Confirm deepcopied fixture cases remain unaffected after negative-control checks.
    assert uim.run_case(copy.deepcopy(CASES_BY_NAME["immutable-principal-key"])) == []
