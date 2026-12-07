"""Offline stdlib-only contract verification suite for UAD-E13-WP21-T01-ST02 (#1040).

Verifies the E13-21 API Integration Testing contract
(``docs/architecture/contracts/e13-21-testing-integration.md``) and parent T01
harness (``services/api/testing/integration/testing_integration.py``, #980)
against the sibling ST01 synthetic fixtures under
``tests/fixtures/uad/e13/testing/integration/`` (#1039) and the parent T01
fixture (``services/api/testing/integration/testing-integration-fixtures.json``).

Package-specific invariant verified:
    Verify policy and OpenAPI together against ephemeral services and make
    coverage gaps explicit.

Python 3.12+ standard library only (plus pytest runner), 100% offline, zero
network I/O, synthetic data only. Records explicit unexercised capabilities
and verification evidence without mutating existing parent code or fixtures.
"""

from __future__ import annotations

import ast
import copy
import importlib.util
import json
from pathlib import Path
import re
import socket
import sys
from typing import Any
import unittest.mock
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT, ROOT / "packages"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

WORK_ITEM_ID = "UAD-E13-WP21-T01-ST02"
ISSUE_NUMBER = 1040
PARENT_WORK_ITEM_ID = "UAD-E13-WP21-T01"
PARENT_ISSUE_NUMBER = 980
SIBLING_WORK_ITEM_ID = "UAD-E13-WP21-T01-ST01"
SIBLING_ISSUE_NUMBER = 1039

PACKAGE_INVARIANT = (
    "Verify policy and OpenAPI together against ephemeral services and make "
    "coverage gaps explicit."
)

PARENT_DIR = ROOT / "services" / "api" / "testing" / "integration"
MODULE_PATH = PARENT_DIR / "testing_integration.py"
PARENT_TEST_PATH = PARENT_DIR / "test_api_testing_integration.py"
PARENT_FIXTURE_PATH = PARENT_DIR / "testing-integration-fixtures.json"

ST01_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "testing" / "integration"
CASES_PATH = ST01_FIXTURE_DIR / "cases.json"
CONTROLS_PATH = ST01_FIXTURE_DIR / "negative-controls.json"
README_PATH = ST01_FIXTURE_DIR / "README.md"
ST01_TEST_PATH = ROOT / "tests" / "contracts" / "test_e13_wp21_st01_api_integration_tests.py"

CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-21-testing-integration.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
SPEC_PATH = ROOT / "services" / "api" / "openapi" / "spec" / "openapi-v1.json"

T01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP21-T01.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP21-T01-ST01.md"
ST02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E13-WP21-T01-ST02.md"

FORBIDDEN_RUNTIME_IMPORTS: frozenset[str] = frozenset(
    {
        "aiohttp",
        "asyncpg",
        "ftplib",
        "http",
        "httpx",
        "psycopg",
        "psycopg2",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "subprocess",
        "urllib3",
    }
)
FORBIDDEN_URLLIB_SUBMODULES: frozenset[str] = frozenset(
    {
        "urllib.request",
        "urllib.error",
        "urllib.robotparser",
    }
)

SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

UNEXERCISED_CAPABILITIES: tuple[dict[str, str], ...] = (
    {
        "capability_id": "UNEXERCISED-SPEC-OPERATIONS-20",
        "area": "20 unexercised OpenAPI operations in openapi-v1.json",
        "detail": (
            "The 20 operations listed under expected_gaps['spec_operations_not_exercised'] "
            "(hardware/software catalog detail/sub-routes, consents, deletions, exports, "
            "installations, and POST .../devices) are not invoked by any canonical journey."
        ),
        "evidence_ref": "tests/fixtures/uad/e13/testing/integration/cases.json",
        "contract_keyword": "spec_operations_not_exercised",
    },
    {
        "capability_id": "UNEXERCISED-LIVE-HTTP-AND-POSTGRES",
        "area": "Live ASGI/WSGI HTTP server transport and PostgreSQL persistence",
        "detail": (
            "The harness runs the real Python service modules in memory against an "
            "ephemeral tempfile SQLite sink for #854 without a live HTTP server or "
            "live PostgreSQL database."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-21-testing-integration.md",
        "contract_keyword": "running in memory",
    },
    {
        "capability_id": "UNEXERCISED-SERVICE-BEHAVIOR-UNDER-POLICY-DENY",
        "area": "Downstream service handling after gateway policy denial",
        "detail": (
            "Policy executes in gateway order before service dispatch; as documented in "
            "Section 1, the cross-check is one-way only and does not prove that a "
            "policy-denied request would also be refused by the downstream service."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-21-testing-integration.md",
        "contract_keyword": "cross-check works one way only",
    },
    {
        "capability_id": "UNEXERCISED-MISSING-ROUTE-TABLES-AND-FLOWS",
        "area": "Missing OpenAPI operations and policy rules for unrouted flows",
        "detail": (
            "Enrollments, memberships, receipt reads, tenant leave, and collector "
            "credential issuance after redeem lack OpenAPI operations and/or E13-01 "
            "policy rules in code, so those steps are recorded under "
            "exercised_without_spec_operation, exercised_without_policy_rule, and "
            "flows_without_route."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-21-testing-integration.md",
        "contract_keyword": "flows_without_route",
    },
    {
        "capability_id": "UNEXERCISED-INGEST-TO-READ-MODEL-PIPELINE",
        "area": "Normalization from #854 ingest envelopes into E13-08 observations and #965 device status",
        "detail": (
            "No stage projects accepted #854 envelopes (schema_version 2.0.0) into "
            "E13-08 observation read rows (schema_version 1.0.0) or updates #965 "
            "device status from 'unobserved', recorded explicitly in state_not_carried."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-21-testing-integration.md",
        "contract_keyword": "state_not_carried",
    },
    {
        "capability_id": "UNEXERCISED-SINGLE-SUBJECT-MULTI-TENANT",
        "area": "Single subject_id belonging to multiple tenants simultaneously",
        "detail": (
            "E13-03 StubMembershipStore is keyed by subject_id alone, so one subject "
            "in two tenants cannot be represented; synthetic journeys use distinct "
            "subjects per tenant."
        ),
        "evidence_ref": "docs/architecture/contracts/e13-21-testing-integration.md",
        "contract_keyword": "One subject, several tenants",
    },
    {
        "capability_id": "UNEXERCISED-PASSIVE-TO-COMPUTE-OPT-IN",
        "area": "Passive discovery to active compute opt-in execution",
        "detail": (
            "API integration journeys cover passive enrollment, ingest, and read paths "
            "only; active compute participation opt-in enforcement is verified "
            "structurally against docs/architecture/three-collections.md."
        ),
        "evidence_ref": "docs/architecture/three-collections.md",
        "contract_keyword": "Three independent collections",
    },
)


def _load_integration_module(
    source: str | None = None,
    name: str = "testing_integration_st02_1040",
) -> Any:
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # register before exec_module
    if source is None:
        spec.loader.exec_module(mod)
    else:
        mod.__file__ = str(MODULE_PATH)
        exec(compile(source, str(MODULE_PATH), "exec"), mod.__dict__)
    return mod


ti = _load_integration_module()
CASES_DATA: dict[str, Any] = ti.load_fixture(CASES_PATH)
CONTROLS_DATA: dict[str, Any] = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
PARENT_FIXTURE_DATA: dict[str, Any] = ti.load_fixture(PARENT_FIXTURE_PATH)

ST01_JOURNEYS: dict[str, dict[str, Any]] = {j["name"]: j for j in CASES_DATA["journeys"]}
ST01_SUPPLEMENTARY_JOURNEYS: dict[str, dict[str, Any]] = {
    j["name"]: j for j in CASES_DATA["supplementary_journeys"]
}
PARENT_JOURNEYS: dict[str, dict[str, Any]] = {
    j["name"]: j for j in PARENT_FIXTURE_DATA["journeys"]
}


def _collect_steps(journeys: list[dict[str, Any]]) -> list[tuple[str, dict[str, Any]]]:
    return [
        (journey["name"], step)
        for journey in journeys
        for step in journey["steps"]
        if "request" in step
    ]


ST01_PRIMARY_STEPS = _collect_steps(CASES_DATA["journeys"])
ST01_SUPPLEMENTARY_STEPS = _collect_steps(CASES_DATA["supplementary_journeys"])
PARENT_STEPS = _collect_steps(PARENT_FIXTURE_DATA["journeys"])
ST01_CONTROLS: list[dict[str, Any]] = CONTROLS_DATA["controls"]


def collect_unexercised_capabilities() -> list[dict[str, str]]:
    """Return the verified list of capabilities outside offline ST01/T01 execution."""
    return [dict(item) for item in UNEXERCISED_CAPABILITIES]


def _run_journey(
    fixture_data: dict[str, Any],
    journey: dict[str, Any],
    *,
    module: Any = ti,
    configure: Any = None,
) -> tuple[Any, dict[str, Any], list[Any]]:
    harness = module.Harness(fixture_data)
    try:
        if configure is not None:
            configure(harness)
        results, _names = module.run_journey(harness, journey)
        outcomes = {
            step["step"]: (module.outcome(resp, rec) if resp is not None else None)
            for step, resp, rec in results
        }
    except Exception:
        harness.close()
        raise
    return harness, outcomes, results


@pytest.fixture(autouse=True)
def _forbid_live_network() -> Any:
    """Guarantee every test in this contract suite remains 100% offline."""
    with (
        unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            socket.socket,
            "connect",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
        unittest.mock.patch.object(
            urllib.request,
            "urlopen",
            side_effect=AssertionError("offline contract suite: network access forbidden"),
        ),
    ):
        yield


@pytest.fixture(scope="module")
def st01_primary_runs() -> Any:
    out: dict[str, tuple[Any, dict[str, Any], list[Any]]] = {}
    for name, journey in ST01_JOURNEYS.items():
        out[name] = _run_journey(CASES_DATA, journey)
    yield out
    for harness, _, _ in out.values():
        harness.close()


@pytest.fixture(scope="module")
def st01_supplementary_runs() -> Any:
    out: dict[str, tuple[Any, dict[str, Any], list[Any]]] = {}
    for name, journey in ST01_SUPPLEMENTARY_JOURNEYS.items():
        out[name] = _run_journey(CASES_DATA, journey)
    yield out
    for harness, _, _ in out.values():
        harness.close()


@pytest.fixture(scope="module")
def parent_t01_runs() -> Any:
    out: dict[str, tuple[Any, dict[str, Any], list[Any]]] = {}
    for name, journey in PARENT_JOURNEYS.items():
        out[name] = _run_journey(PARENT_FIXTURE_DATA, journey)
    yield out
    for harness, _, _ in out.values():
        harness.close()


def _verify_st01_control(control: dict[str, Any]) -> bool:
    """Execute one ST01 negative control against the parent T01 harness."""
    kind = control["kind"]

    if kind == "module_mutation":
        source = MODULE_PATH.read_text(encoding="utf-8")
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        assert source.count(old_snippet) == 1, control["control_id"]
        mutant = _load_integration_module(
            source.replace(old_snippet, new_snippet),
            name=f"testing_integration_st02_mutant_{control['control_id'].lower().replace('-', '_')}",
        )
        harness, outcomes, _ = _run_journey(
            CASES_DATA,
            ST01_JOURNEYS[control["journey"]],
            module=mutant,
        )
        try:
            got = outcomes[control["target_step"]]
            expected = next(
                s["expect"]
                for s in ST01_JOURNEYS[control["journey"]]["steps"]
                if s["step"] == control["target_step"]
            )
            assert got != expected, control["control_id"]
            for key, val in control["expected_mutant"].items():
                assert got[key] == val, (control["control_id"], key, got)
        finally:
            harness.close()
        return True

    if kind == "harness_config":
        def _configure(h: Any) -> None:
            if "propagate_leave_to" in control:
                h.propagate_leave_to = tuple(control["propagate_leave_to"])
            if "propagate_revoke_to" in control:
                h.propagate_revoke_to = tuple(control["propagate_revoke_to"])

        harness, outcomes, _ = _run_journey(
            CASES_DATA,
            ST01_JOURNEYS[control["journey"]],
            configure=_configure,
        )
        try:
            exp = control["expected_mutant"]
            disagreements = (
                harness.membership_authority_agreement()
                if control["category"] == "leave"
                else harness.credential_authority_agreement()
            )
            assert bool(disagreements) is exp["authority_disagreement"], control["control_id"]
            got = outcomes[control["target_step"]]
            baseline = next(
                s["expect"]
                for s in ST01_JOURNEYS[control["journey"]]["steps"]
                if s["step"] == control["target_step"]
            )
            if "status" in exp:
                assert got["status"] == exp["status"], control["control_id"]
            if "step_differs_from_expected" in exp:
                assert (got != baseline) is exp["step_differs_from_expected"], control["control_id"]
        finally:
            harness.close()
        return True

    if kind == "spec_mutation":
        spec = copy.deepcopy(json.loads(SPEC_PATH.read_text(encoding="utf-8")))
        spec["paths"][control["spec_path"]][control["spec_method"]]["security"] = control[
            "mutated_security"
        ]
        harness = ti.Harness(CASES_DATA, spec=spec)
        try:
            findings = harness.policy_spec_drift()
            assert any(
                control["expected_finding_substring"] in f and "scope" in f
                for f in findings
            ), (control["control_id"], findings)
        finally:
            harness.close()
        return True

    if kind == "extra_request":
        harnesses = [_run_journey(CASES_DATA, j)[0] for j in ST01_JOURNEYS.values()]
        try:
            subject_id = next(
                m["subject_id"]
                for t in CASES_DATA["tenants"].values()
                for m in t["members"]
                if m["name"] == control["actor"]
            )
            resp = harnesses[0].request(
                control["method"],
                control["path"],
                actor=control["actor"],
                token=harnesses[0].user_token(subject_id),
            )
            assert resp.status == control["expected_status"], control["control_id"]
            report = ti.aggregate_gaps(harnesses)
            assert control["removed_gap_entry"] not in report["spec_operations_not_exercised"]
            assert report != CASES_DATA["expected_gaps"]
        finally:
            for h in harnesses:
                h.close()
        return True

    if kind == "adapter_disabled":
        harness = ti.Harness(CASES_DATA)
        try:
            harness.use_principal_adapter = False
            step_subset = {
                "name": "adapter-disabled-single-step",
                "steps": [ST01_JOURNEYS[control["journey"]]["steps"][control["step_index"]]],
            }
            results, _ = ti.run_journey(harness, step_subset)
            _step, response, record = results[0]
            exp = control["expected_mutant"]
            assert response.status == exp["status"]
            assert response.body["code"] == exp["code"]
            assert record.adapters == exp["adapters"]
        finally:
            harness.close()
        return True

    if kind == "receipt_contract_check":
        harness, _, _ = _run_journey(CASES_DATA, ST01_JOURNEYS[control["journey"]])
        try:
            raw_receipt = dict(
                harness.receipts[0],
                received_at=harness.receipts[0]["received_at"].replace(
                    control["replace_from"],
                    control["replace_to"],
                ),
            )
            with pytest.raises(ti.observation_reads.ObservationContractError):
                ti.observation_reads.ObservationReadStore([], [raw_receipt])
        finally:
            harness.close()
        return True

    if kind == "indistinguishable_404":
        harness, _, results = _run_journey(CASES_DATA, ST01_JOURNEYS[control["journey"]])
        try:
            by_step = {step["step"]: (resp, rec) for step, resp, rec in results if resp is not None}
            foreign_resp, foreign_rec = by_step[control["foreign_step"]]
            unknown_resp, unknown_rec = by_step[control["unknown_step"]]
            exp = control["expected"]
            for resp, rec in ((foreign_resp, foreign_rec), (unknown_resp, unknown_rec)):
                assert resp.status == exp["status"]
                assert rec.code == exp["code"]
                assert resp.body["code"] == exp["code"]
                assert resp.body["title"] == exp["title"]
                assert resp.body["type"] == exp["type"]
            assert foreign_resp.body["status"] == unknown_resp.body["status"]
            assert foreign_resp.body["code"] == unknown_resp.body["code"]
            assert foreign_resp.body["detail"] == unknown_resp.body["detail"]
        finally:
            harness.close()
        return True

    if kind == "token_refusal":
        harness = ti.Harness(CASES_DATA)
        try:
            tenant_a = CASES_DATA["tenants"]["A"]["tenant_id"]
            owner_a = CASES_DATA["tenants"]["A"]["members"][0]["subject_id"]
            exp = control["expected"]

            malformed_resp = harness.request(
                "GET",
                f"/api/v1/tenants/{tenant_a}/devices",
                actor="owner_a",
                token=control["malformed_token"],
            )
            malformed_rec = harness.records[-1]
            assert malformed_resp.status == exp["status"]
            assert malformed_rec.code == exp["code"]
            assert malformed_rec.policy == exp["policy"]

            valid_token = harness.user_token(owner_a)
            harness.advance(control["advance_seconds"])
            expired_resp = harness.request(
                "GET",
                f"/api/v1/tenants/{tenant_a}/devices",
                actor="owner_a",
                token=valid_token,
            )
            expired_rec = harness.records[-1]
            assert expired_resp.status == exp["status"]
            assert expired_rec.code == exp["code"]
            assert expired_rec.policy == exp["policy"]
            assert expired_rec.identity == exp["expired_identity"]
        finally:
            harness.close()
        return True

    raise AssertionError(f"Unsupported negative control kind: {kind!r}")


def build_contract_verification_report() -> dict[str, Any]:
    """Run deterministic ST01/T01 verification checks and assemble the scoped report."""
    primary_harnesses = []
    primary_outcomes_ok = True
    try:
        for journey in CASES_DATA["journeys"]:
            harness, outcomes, _ = _run_journey(CASES_DATA, journey)
            primary_harnesses.append(harness)
            for step in journey["steps"]:
                if "request" in step and outcomes[step["step"]] != step["expect"]:
                    primary_outcomes_ok = False
        computed_gaps = ti.aggregate_gaps(primary_harnesses)
        drift_ok = all(h.policy_spec_drift() == [] for h in primary_harnesses)
        authorities_ok = all(
            h.membership_authority_agreement() == []
            and h.credential_authority_agreement() == []
            for h in primary_harnesses
        )
        divergences_ok = all(
            not rec.divergences for h in primary_harnesses for rec in h.records
        )
    finally:
        for h in primary_harnesses:
            h.close()

    supplementary_ok = True
    for journey in CASES_DATA["supplementary_journeys"]:
        harness, outcomes, _ = _run_journey(CASES_DATA, journey)
        try:
            for step in journey["steps"]:
                if "request" in step and outcomes[step["step"]] != step["expect"]:
                    supplementary_ok = False
        finally:
            harness.close()

    control_results = [
        {"control_id": ctrl["control_id"], "passed": _verify_st01_control(ctrl)}
        for ctrl in ST01_CONTROLS
    ]

    gaps_match = computed_gaps == CASES_DATA["expected_gaps"]
    all_passed = (
        primary_outcomes_ok
        and supplementary_ok
        and drift_ok
        and authorities_ok
        and divergences_ok
        and gaps_match
        and all(item["passed"] for item in control_results)
    )

    return {
        "work_item": WORK_ITEM_ID,
        "issue": ISSUE_NUMBER,
        "parent_work_item": PARENT_WORK_ITEM_ID,
        "parent_issue": PARENT_ISSUE_NUMBER,
        "sibling_work_item": SIBLING_WORK_ITEM_ID,
        "sibling_issue": SIBLING_ISSUE_NUMBER,
        "command_ref": (
            "PYTHONPATH=packages /tmp/uad-pytest-venv/bin/pytest -p no:cacheprovider -q "
            "tests/contracts/test_e13_wp21_st02_api_integration_tests_contract.py "
            "tests/contracts/test_e13_wp21_st01_api_integration_tests.py "
            "services/api/testing/integration/test_api_testing_integration.py"
        ),
        "expected_exit_code": 0,
        "all_passed": all_passed,
        "invariant": PACKAGE_INVARIANT,
        "exercised": {
            "st01_primary_journeys": len(ST01_JOURNEYS),
            "st01_primary_steps": len(ST01_PRIMARY_STEPS),
            "st01_supplementary_journeys": len(ST01_SUPPLEMENTARY_JOURNEYS),
            "st01_supplementary_steps": len(ST01_SUPPLEMENTARY_STEPS),
            "parent_t01_journeys": len(PARENT_JOURNEYS),
            "parent_t01_steps": len(PARENT_STEPS),
            "st01_negative_controls": len(control_results),
            "gap_categories_pinned": len(computed_gaps),
        },
        "assertions_summary": {
            "primary_step_outcomes_matched": primary_outcomes_ok,
            "supplementary_step_outcomes_matched": supplementary_ok,
            "policy_and_openapi_zero_drift": drift_ok,
            "membership_and_credential_authorities_agree": authorities_ok,
            "zero_policy_service_divergences": divergences_ok,
            "coverage_gaps_computed_and_pinned": gaps_match,
            "negative_controls_all_passed": all(item["passed"] for item in control_results),
        },
        "offline_only": True,
        "live_network_used": False,
        "live_database_used": False,
        "unexercised_capabilities": collect_unexercised_capabilities(),
    }


# --- 1. Contract layout, traceability, three-collections, and stdlib purity ----------------------


def test_contract_artifacts_layout_and_synthetic_boundaries() -> None:
    """Verify required deliverables, no-__init__ dirs, unique basenames, and synthetic safety."""
    for path in (
        MODULE_PATH,
        PARENT_TEST_PATH,
        PARENT_FIXTURE_PATH,
        ST01_FIXTURE_DIR,
        CASES_PATH,
        CONTROLS_PATH,
        README_PATH,
        ST01_TEST_PATH,
        CONTRACT_DOC_PATH,
        THREE_COLLECTIONS_PATH,
        SPEC_PATH,
        T01_PROMPT_PATH,
        ST01_PROMPT_PATH,
        ST02_PROMPT_PATH,
    ):
        assert path.exists(), f"Missing expected artifact: {path}"

    for no_init_dir in (
        ROOT / "tests" / "contracts",
        ST01_FIXTURE_DIR,
        ROOT / "services" / "api" / "testing",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        assert not (no_init_dir / "__init__.py").exists(), f"Unexpected __init__.py in {no_init_dir}"
    assert not list((ROOT / "services" / "api" / "testing").rglob("__init__.py"))

    for unique_name in (
        Path(__file__).name,
        "testing_integration.py",
        "test_api_testing_integration.py",
        "testing-integration-fixtures.json",
        "e13-21-testing-integration.md",
    ):
        matches = [p for p in ROOT.rglob(unique_name) if ".git" not in p.parts]
        assert len(matches) == 1, (unique_name, matches)

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == SIBLING_ISSUE_NUMBER
        assert payload["work_item"] == SIBLING_WORK_ITEM_ID
        assert payload["parent_work_item"] == PARENT_WORK_ITEM_ID
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert PARENT_FIXTURE_DATA["synthetic"] is True
    assert ti.CONTRACT_VERSION == CASES_DATA["contract_version"] == PARENT_FIXTURE_DATA["contract_version"]

    required_journey_names = {
        "two-tenant-journey",
        "invalid-receipt-replay",
        "revoke",
        "scope-drift",
        "leave",
    }
    required_categories = {
        "two_tenant_journey",
        "invalid_receipt_replay",
        "revoke",
        "scope_drift",
        "leave",
    }
    assert required_journey_names <= set(ST01_JOURNEYS)
    assert required_categories <= {j["category"] for j in CASES_DATA["journeys"]}
    assert required_categories <= {c["category"] for c in ST01_CONTROLS}
    assert all(j.get("synthetic") is True for j in CASES_DATA["journeys"])
    assert all(j.get("synthetic") is True for j in CASES_DATA["supplementary_journeys"])
    assert all(c.get("synthetic") is True for c in ST01_CONTROLS)
    assert len({c["control_id"] for c in ST01_CONTROLS}) == len(ST01_CONTROLS)

    for text_path in (CASES_PATH, CONTROLS_PATH, PARENT_FIXTURE_PATH):
        text = text_path.read_text(encoding="utf-8")
        assert "eyJ" not in text
        assert "uen_" not in text
        for pat in SECRET_PATTERNS:
            assert pat.search(text) is None, f"Secret pattern {pat.pattern} matched in {text_path}"


def test_contract_doc_prompt_alignment_three_collections_and_stdlib_purity() -> None:
    """Verify doc traceability, three-collections isolation, and stdlib-only imports."""
    contract_doc = CONTRACT_DOC_PATH.read_text(encoding="utf-8")
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    st02_prompt = ST02_PROMPT_PATH.read_text(encoding="utf-8")

    assert PACKAGE_INVARIANT in st02_prompt
    assert "#980" in contract_doc
    assert "#1039" in contract_doc
    assert "#1040" in contract_doc
    assert "`tests/fixtures/uad/e13/testing/integration/`" in contract_doc
    assert "`tests/contracts/uad/e13/testing/integration/`" in contract_doc
    for _journey_name, step in ST01_PRIMARY_STEPS:
        assert f"`{step['step']}`" in contract_doc, step["step"]

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections
    assert "Individual installations remain in User Data" in three_collections

    # Verify plane separation on route rules exercised in the journeys.
    for path in (
        f"/api/v1/tenants/{CASES_DATA['tenants']['A']['tenant_id']}/devices",
        f"/api/v1/tenants/{CASES_DATA['tenants']['A']['tenant_id']}/observations",
    ):
        match = ti.boundaries.match_route("GET", path)
        assert match is not None
        assert match.rule.plane == ti.request_context.Plane.PRIVATE_USER_DEVICE

    catalog_match = ti.boundaries.match_route("GET", "/api/v1/software/catalog")
    assert catalog_match is not None
    assert catalog_match.rule.plane == ti.request_context.Plane.SHARED_CATALOG

    # Verify parent module and this verification suite remain stdlib-only.
    for py_path, allowed_extra in (
        (MODULE_PATH, {"services"}),
        (Path(__file__), {"services", "pytest"}),
    ):
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in sys.stdlib_module_names or top in allowed_extra, (
                        py_path.name,
                        alias.name,
                    )
                    if py_path == MODULE_PATH:
                        assert top not in FORBIDDEN_RUNTIME_IMPORTS, (py_path.name, alias.name)
                        assert alias.name not in FORBIDDEN_URLLIB_SUBMODULES, (
                            py_path.name,
                            alias.name,
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.level > 0:
                    continue
                top = node.module.split(".")[0]
                assert top in sys.stdlib_module_names or top in allowed_extra, (
                    py_path.name,
                    node.module,
                )
                if py_path == MODULE_PATH:
                    assert top not in FORBIDDEN_RUNTIME_IMPORTS, (py_path.name, node.module)
                    assert node.module not in FORBIDDEN_URLLIB_SUBMODULES, (
                        py_path.name,
                        node.module,
                    )


def test_st01_primary_journeys_align_with_parent_t01_fixture() -> None:
    """Verify ST01 primary journeys and expected gaps align 1:1 with parent T01."""
    assert CASES_DATA["expected_gaps"] == PARENT_FIXTURE_DATA["expected_gaps"]
    assert [j["name"] for j in CASES_DATA["journeys"]] == [
        j["name"] for j in PARENT_FIXTURE_DATA["journeys"]
    ]
    for st01_j, t01_j in zip(CASES_DATA["journeys"], PARENT_FIXTURE_DATA["journeys"]):
        assert [s["step"] for s in st01_j["steps"]] == [s["step"] for s in t01_j["steps"]]
        for s1, s2 in zip(st01_j["steps"], t01_j["steps"]):
            assert s1.get("expect") == s2.get("expect"), (st01_j["name"], s1["step"])


# --- 2. Positive journey execution: ST01 primary, ST01 supplementary, and parent T01 -----------


@pytest.mark.parametrize(
    "journey, step",
    ST01_PRIMARY_STEPS,
    ids=[f"{j}:{s['step']}" for j, s in ST01_PRIMARY_STEPS],
)
def test_st01_primary_journey_step_outcomes(
    st01_primary_runs: dict[str, tuple[Any, dict[str, Any], list[Any]]],
    journey: str,
    step: dict[str, Any],
) -> None:
    assert st01_primary_runs[journey][1][step["step"]] == step["expect"]


@pytest.mark.parametrize(
    "journey, step",
    ST01_SUPPLEMENTARY_STEPS,
    ids=[f"{j}:{s['step']}" for j, s in ST01_SUPPLEMENTARY_STEPS],
)
def test_st01_supplementary_journey_step_outcomes(
    st01_supplementary_runs: dict[str, tuple[Any, dict[str, Any], list[Any]]],
    journey: str,
    step: dict[str, Any],
) -> None:
    assert st01_supplementary_runs[journey][1][step["step"]] == step["expect"]


@pytest.mark.parametrize(
    "journey, step",
    PARENT_STEPS,
    ids=[f"PARENT-{j}:{s['step']}" for j, s in PARENT_STEPS],
)
def test_parent_t01_journey_step_outcomes(
    parent_t01_runs: dict[str, tuple[Any, dict[str, Any], list[Any]]],
    journey: str,
    step: dict[str, Any],
) -> None:
    assert parent_t01_runs[journey][1][step["step"]] == step["expect"]


def test_fixtures_are_unmutated_and_records_complete(
    st01_primary_runs: dict[str, tuple[Any, dict[str, Any], list[Any]]],
    st01_supplementary_runs: dict[str, tuple[Any, dict[str, Any], list[Any]]],
    parent_t01_runs: dict[str, tuple[Any, dict[str, Any], list[Any]]],
) -> None:
    assert CASES_DATA == ti.load_fixture(CASES_PATH)
    assert CONTROLS_DATA == json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
    assert PARENT_FIXTURE_DATA == ti.load_fixture(PARENT_FIXTURE_PATH)

    for runs in (st01_primary_runs, st01_supplementary_runs, parent_t01_runs):
        for journey_name, (harness, _, results) in runs.items():
            request_records = [rec for _, _, rec in results if rec is not None]
            assert len(request_records) == len(harness.records), journey_name
            assert all(rec.status >= 200 for rec in harness.records), journey_name


# --- 3. Sibling ST01 negative controls -----------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_CONTROLS,
    ids=[c["control_id"] for c in ST01_CONTROLS],
)
def test_st01_negative_controls_fail_closed(control: dict[str, Any]) -> None:
    """Verify every ST01 negative control against the parent T01 harness."""
    assert _verify_st01_control(control) is True, control["control_id"]


# --- 4. Package-specific invariant verification --------------------------------------------------


def test_invariant_policy_and_openapi_agree_and_detect_all_drift_dimensions(
    st01_primary_runs: dict[str, tuple[Any, dict[str, Any], list[Any]]],
) -> None:
    """Verify policy and OpenAPI agree on baseline and catch every drift kind."""
    for name, (harness, _, _) in st01_primary_runs.items():
        assert harness.policy_spec_drift() == [], name

    base_spec = json.loads(SPEC_PATH.read_text(encoding="utf-8"))

    # 1. Missing route in OpenAPI spec.
    missing_spec = copy.deepcopy(base_spec)
    missing_spec["paths"].pop("/api/v1/tenants/{tenant_id}/devices")
    h_missing = ti.Harness(CASES_DATA, spec=missing_spec)
    try:
        findings = h_missing.policy_spec_drift()
        assert any(
            "/api/v1/tenants/{tenant_id}/devices" in f and "not in the spec" in f
            for f in findings
        ), findings
    finally:
        h_missing.close()

    # 2. Scope mismatch between policy matrix and OpenAPI spec.
    scope_spec = copy.deepcopy(base_spec)
    scope_spec["paths"]["/api/v1/tenants/{tenant_id}/devices"]["get"]["security"] = [
        {"uadBearer": ["tenant:admin"]}
    ]
    h_scope = ti.Harness(CASES_DATA, spec=scope_spec)
    try:
        findings = h_scope.policy_spec_drift()
        assert any("/devices" in f and "spec scope" in f for f in findings), findings
    finally:
        h_scope.close()

    # 3. Principals mismatch between policy matrix and OpenAPI spec.
    principals_spec = copy.deepcopy(base_spec)
    principals_spec["paths"]["/api/v1/tenants/{tenant_id}/devices"]["get"][
        "x-uad-principals"
    ] = ["interactive_user"]
    h_principals = ti.Harness(CASES_DATA, spec=principals_spec)
    try:
        findings = h_principals.policy_spec_drift()
        assert any(
            "/devices" in f and "spec principals differ from policy" in f
            for f in findings
        ), findings
    finally:
        h_principals.close()

    # 4. Plane mismatch between policy matrix and OpenAPI spec.
    plane_spec = copy.deepcopy(base_spec)
    plane_spec["paths"]["/api/v1/tenants/{tenant_id}/devices"]["get"]["x-uad-plane"] = (
        "shared_catalog"
    )
    h_plane = ti.Harness(CASES_DATA, spec=plane_spec)
    try:
        findings = h_plane.policy_spec_drift()
        assert any(
            "/devices" in f and "spec plane differs from policy" in f
            for f in findings
        ), findings
    finally:
        h_plane.close()


def test_invariant_pipeline_enforces_policy_openapi_and_authority_agreement(
    st01_primary_runs: dict[str, tuple[Any, dict[str, Any], list[Any]]],
    st01_supplementary_runs: dict[str, tuple[Any, dict[str, Any], list[Any]]],
) -> None:
    """Verify gateway-order policy + OpenAPI checks and zero authority disagreement."""
    for runs in (st01_primary_runs, st01_supplementary_runs):
        for name, (harness, _, _) in runs.items():
            assert harness.membership_authority_agreement() == [], name
            assert harness.credential_authority_agreement() == [], name
            for rec in harness.records:
                assert rec.divergences == [], (name, rec.path, rec.divergences)
                in_matrix = ti.boundaries.match_route(rec.method, rec.path) is not None
                in_spec = rec.template is not None
                if in_matrix and rec.identity in ("interactive_user", "collector_service"):
                    assert rec.policy.startswith(("allow", "deny:")), (name, rec.path)
                if (
                    in_spec
                    and rec.identity != "anonymous"
                    and not rec.policy.startswith("deny:")
                    and rec.policy != "skipped"
                ):
                    assert rec.spec_request == "checked", (name, rec.path, rec.spec_request)
                if in_spec:
                    assert (
                        rec.spec_response == "checked"
                        or rec.spec_response.startswith("violation:")
                    ), (name, rec.path, rec.spec_response)


def test_invariant_spec_violation_and_cross_layer_divergence_detection() -> None:
    """Verify request/response OpenAPI violations and policy/service divergence reporting."""
    harness = ti.Harness(CASES_DATA)
    try:
        tenant_a = CASES_DATA["tenants"]["A"]["tenant_id"]
        owner_a = CASES_DATA["tenants"]["A"]["members"][0]["subject_id"]
        token_a = harness.user_token(owner_a)

        # Undeclared query key triggers spec_request violation.
        resp_q = harness.request(
            "GET",
            f"/api/v1/tenants/{tenant_a}/devices",
            actor="owner_a",
            token=token_a,
            query={"undeclared_probe": "1"},
        )
        assert resp_q.status == 200
        assert harness.records[-1].spec_request == "violation:undeclared query ['undeclared_probe']"

        # Undeclared status code & unexampled error code detected by _check_response.
        op = harness._operation("/api/v1/tenants/{tenant_id}/devices", "GET")
        assert op is not None
        assert (
            harness._check_response(op, ti.Response(418, {}))
            == "violation:status 418 not declared"
        )
        problem_doc = ti.api_errors.build_problem_document(
            request_id="req-synthetic-probe",
            code="UAD_CONFLICT",
        )
        assert (
            harness._check_response(op, ti.Response(403, problem_doc))
            == "violation:code UAD_CONFLICT not among the operation's examples"
        )

        # Cross-layer divergence: policy allow followed by service 403 surfaces in gaps.
        div_record = ti.StepRecord(
            method="GET",
            path=f"/api/v1/tenants/{tenant_a}/devices",
            template="/api/v1/tenants/{tenant_id}/devices",
            actor="owner_a",
            identity="interactive_user",
            policy="allow",
        )
        harness.records.append(div_record)
        harness._finish(
            div_record,
            "req-synthetic-div",
            ti.Response(
                403,
                ti.api_errors.build_problem_document(
                    request_id="req-synthetic-div",
                    code="UAD_AUTH_FORBIDDEN",
                ),
            ),
            operation=op,
        )
        assert div_record.divergences == ["policy allowed but service answered 403 UAD_AUTH_FORBIDDEN"]
        gaps = harness.coverage_gaps()
        assert gaps["divergences"] == [
            "GET /api/v1/tenants/{tenant_id}/devices: policy allowed but service answered 403 UAD_AUTH_FORBIDDEN"
        ]
    finally:
        harness.close()


def test_invariant_coverage_gaps_computed_explicitly_and_dynamically(
    st01_primary_runs: dict[str, tuple[Any, dict[str, Any], list[Any]]],
    parent_t01_runs: dict[str, tuple[Any, dict[str, Any], list[Any]]],
) -> None:
    """Verify computed gap reports, dynamic state_not_carried, and adapter accounting."""
    st01_gaps = ti.aggregate_gaps([h for h, _, _ in st01_primary_runs.values()])
    parent_gaps = ti.aggregate_gaps([h for h, _, _ in parent_t01_runs.values()])

    assert st01_gaps == CASES_DATA["expected_gaps"]
    assert parent_gaps == PARENT_FIXTURE_DATA["expected_gaps"]
    assert set(st01_gaps) == {
        "adapters_used",
        "divergences",
        "exercised_without_policy_rule",
        "exercised_without_spec_operation",
        "flows_without_route",
        "spec_operations_not_exercised",
        "spec_response_violations",
        "state_not_carried",
    }

    # Verify every named adapter constant is reflected in gaps/flows.
    named_adapters = {
        ti.ADAPTER_PRINCIPAL_ID,
        ti.ADAPTER_RECEIPT_TIME,
        ti.ADAPTER_INGEST_PATH,
        ti.ADAPTER_ANONYMOUS_CATALOG,
    }
    assert named_adapters == set(st01_gaps["adapters_used"])
    assert any("credential" in flow for flow in st01_gaps["flows_without_route"])

    # state_not_carried is computed dynamically from sink + read models, not hardcoded.
    fresh_harness = ti.Harness(CASES_DATA)
    try:
        assert fresh_harness.sink.count() == 0
        assert fresh_harness.coverage_gaps()["state_not_carried"] == []
    finally:
        fresh_harness.close()

    two_tenant_harness = st01_primary_runs["two-tenant-journey"][0]
    assert two_tenant_harness.sink.count() == 4
    assert ti.observation_reads.ObservationReadStore([], two_tenant_harness.receipts).observations() == []
    assert len(st01_gaps["state_not_carried"]) == 2


def test_invariant_ephemeral_services_isolation_keys_clock_and_cleanup() -> None:
    """Verify ephemeral runtime keys, fake clock isolation, and temporary sink cleanup."""
    h1 = ti.Harness(CASES_DATA)
    h2 = ti.Harness(CASES_DATA)
    try:
        sink_dir_1 = Path(h1._sink_dir.name)
        assert sink_dir_1.is_dir()
        assert (sink_dir_1 / "observations.sqlite").is_file()
        assert h1.keys["kid-harness"] != h2.keys["kid-harness"]
        assert h1.cursor_secret != h2.cursor_secret

        tenant_a = CASES_DATA["tenants"]["A"]["tenant_id"]
        owner_a = CASES_DATA["tenants"]["A"]["members"][0]["subject_id"]
        token_from_h1 = h1.user_token(owner_a)

        # Token signed by h1's ephemeral key is rejected by h2's independent ephemeral key.
        cross_resp = h2.request(
            "GET",
            f"/api/v1/tenants/{tenant_a}/devices",
            actor="owner_a",
            token=token_from_h1,
        )
        assert cross_resp.status == 401
        assert h2.records[-1].identity == "denied:invalid_signature"
        assert h2.records[-1].policy == "skipped"

        # Fake clock advance deterministically drives token validity on h1.
        t0 = h1.now
        h1.advance(100)
        assert h1.now == t0 + 100
        ok_resp = h1.request(
            "GET",
            f"/api/v1/tenants/{tenant_a}/devices",
            actor="owner_a",
            token=token_from_h1,
        )
        assert ok_resp.status == 200
    finally:
        h2.close()
        h1.close()

    assert not sink_dir_1.exists()


# --- 5. Scoped verification report & explicit unexercised capabilities -------------------------


def test_scoped_verification_report_and_unexercised_capabilities() -> None:
    """Verify deterministic report output, assertions, and unexercised capabilities."""
    report = build_contract_verification_report()
    assert report["work_item"] == WORK_ITEM_ID
    assert report["issue"] == ISSUE_NUMBER
    assert report["parent_work_item"] == PARENT_WORK_ITEM_ID
    assert report["parent_issue"] == PARENT_ISSUE_NUMBER
    assert report["sibling_work_item"] == SIBLING_WORK_ITEM_ID
    assert report["sibling_issue"] == SIBLING_ISSUE_NUMBER
    assert report["expected_exit_code"] == 0
    assert report["all_passed"] is True
    assert report["invariant"] == PACKAGE_INVARIANT
    assert report["offline_only"] is True
    assert report["live_network_used"] is False
    assert report["live_database_used"] is False
    assert report["exercised"] == {
        "st01_primary_journeys": 5,
        "st01_primary_steps": 46,
        "st01_supplementary_journeys": 1,
        "st01_supplementary_steps": 3,
        "parent_t01_journeys": 5,
        "parent_t01_steps": 46,
        "st01_negative_controls": 11,
        "gap_categories_pinned": 8,
    }
    assert all(report["assertions_summary"].values())

    unexercised = report["unexercised_capabilities"]
    assert len(unexercised) == len(UNEXERCISED_CAPABILITIES) >= 5
    for item in unexercised:
        assert item["capability_id"].startswith("UNEXERCISED-")
        assert item["area"]
        assert item["detail"]
        evidence_path = ROOT / item["evidence_ref"]
        assert evidence_path.exists(), item["evidence_ref"]
        assert item["contract_keyword"] in evidence_path.read_text(encoding="utf-8"), item[
            "capability_id"
        ]
