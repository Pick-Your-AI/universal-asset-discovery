"""Offline integration tests over the API contracts (E13-21, #980). Synthetic data only.

Covers the testing requirement "Synthetic two-tenant journey, invalid receipt replay, revoke
and scope drift" (plus leave) and the acceptance criterion: policy and OpenAPI are verified
together against ephemeral services, and coverage gaps are explicit (computed and pinned).
No __init__.py in services/api/testing/: modules load under unique names.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import sys

import pytest

HERE = Path(__file__).resolve().parent
MODULE = HERE / "testing_integration.py"


def load_module(source=None, name="testing_integration_980"):
    if source is None and name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MODULE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module          # before exec_module
    if source is None:
        spec.loader.exec_module(module)
    else:
        module.__file__ = str(MODULE)
        exec(compile(source, str(MODULE), "exec"), module.__dict__)
    return module


ti = load_module()
FIXTURE = ti.load_fixture(HERE / "testing-integration-fixtures.json")
JOURNEYS = {j["name"]: j for j in FIXTURE["journeys"]}
STEPS = [(j["name"], s) for j in FIXTURE["journeys"] for s in j["steps"] if "request" in s]


def run(name, module=ti, configure=None):
    harness = module.Harness(FIXTURE)
    if configure:
        configure(harness)
    results, names = module.run_journey(harness, JOURNEYS[name])
    return harness, {step["step"]: (module.outcome(resp, rec) if resp is not None else None) for step, resp, rec in results}


@pytest.fixture(scope="module")
def runs():
    out = {}
    for name in JOURNEYS:
        harness, outcomes = run(name)
        out[name] = (harness, outcomes)
    yield out
    for harness, _ in out.values():
        harness.close()


# --- fixture rules (ST01) -------------------------------------------------------------------------
def test_fixture_is_synthetic_and_every_step_has_an_expected_result():
    assert FIXTURE["synthetic"] is True
    assert {"two-tenant-journey", "invalid-receipt-replay", "revoke", "scope-drift", "leave"} <= set(JOURNEYS)
    for journey, step in STEPS:
        assert set(step["expect"]) >= {"status", "code", "identity", "policy", "spec"}, (journey, step["step"])
    text = json.dumps(FIXTURE)
    assert "eyJ" not in text and "uen_" not in text and "BEGIN " not in text           # no tokens or keys


# --- every step of every journey -------------------------------------------------------------------
@pytest.mark.parametrize("journey, step", STEPS, ids=[f"{j}:{s['step']}" for j, s in STEPS])
def test_step(runs, journey, step):
    assert runs[journey][1][step["step"]] == step["expect"]


# --- acceptance: policy and OpenAPI together ---------------------------------------------------------
def test_policy_and_spec_agree_on_every_e13_01_route(runs):
    harness = runs["two-tenant-journey"][0]
    assert harness.policy_spec_drift() == []


def test_no_policy_service_divergence_and_authorities_agree(runs):
    for name, (harness, _) in runs.items():
        assert [d for r in harness.records for d in r.divergences] == [], name
        assert harness.membership_authority_agreement() == [], name
        assert harness.credential_authority_agreement() == [], name


def test_every_spec_checked_step_ran_both_policy_and_spec_where_both_exist(runs):
    for name, (harness, _) in runs.items():
        for record in harness.records:
            in_matrix = ti.boundaries.match_route(record.method, record.path) is not None
            in_spec = record.template is not None
            if in_matrix and record.identity in ("interactive_user", "collector_service"):
                assert record.policy.startswith(("allow", "deny:")), (name, record.path)
            if in_spec and record.identity not in ("anonymous",) and not record.policy.startswith("deny:") and record.policy != "skipped":
                assert record.spec_request == "checked", (name, record.path, record.spec_request)


def test_coverage_gaps_are_computed_and_pinned(runs):
    assert ti.aggregate_gaps([h for h, _ in runs.values()]) == FIXTURE["expected_gaps"]


def test_no_network_is_used(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network used")
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket.socket, "connect", refuse)
    for name in JOURNEYS:
        harness, outcomes = run(name)
        harness.close()


# --- findings the harness surfaces --------------------------------------------------------------------
def test_finding_resolver_principal_id_is_not_a_member_id():
    """Without the adapter, a real E13-02 token can never act as an E13-07 admin."""
    harness = ti.Harness(FIXTURE)
    harness.use_principal_adapter = False
    first = {"name": "issue-only", "steps": JOURNEYS["two-tenant-journey"]["steps"][:1]}
    results, _ = ti.run_journey(harness, first)
    step, response, record = results[0]
    assert response.status == 403 and response.body["code"] == "UAD_AUTH_FORBIDDEN" and record.adapters == []
    harness.close()


def test_finding_envelope_schema_version_is_not_the_e13_08_one():
    envelope = json.loads(ti.ENVELOPE_FIXTURE.read_text())["cases"][0]["envelope"]
    assert envelope["schema_version"] != ti.observation_reads.OBSERVATION_SCHEMA_VERSION


def test_finding_854_receipt_timestamp_is_refused_by_the_e13_08_store():
    harness, _ = run("two-tenant-journey")
    raw = dict(harness.receipts[0], received_at=harness.receipts[0]["received_at"].replace("Z", "+00:00"))
    with pytest.raises(ti.observation_reads.ObservationContractError):
        ti.observation_reads.ObservationReadStore([], [raw])
    harness.close()


# --- negative controls ---------------------------------------------------------------------------------
def test_control_policy_step_removed_leaks_another_tenant():
    source = MODULE.read_text()
    old = "        if boundaries.match_route(method, path) is not None:\n"
    assert source.count(old) == 1
    mutant = load_module(source.replace(old, "        if False:\n"), name="testing_integration_980_no_policy")
    harness, outcomes = run("two-tenant-journey", module=mutant)
    assert outcomes["b-asks-for-a-devices"]["status"] == 200          # tenant B reads tenant A's devices
    harness.close()


def test_control_response_check_removed_hides_the_error_shape_finding():
    source = MODULE.read_text()
    old = "        if response.status < 400:\n            return \"checked\"\n"
    assert source.count(old) == 1
    mutant = load_module(source.replace(old, "        return \"checked\"\n"), name="testing_integration_980_no_response_check")
    harness, outcomes = run("invalid-receipt-replay", module=mutant)
    assert outcomes["replay-after-revoke"]["spec"] == "checked"
    assert outcomes["replay-after-revoke"] != next(s["expect"] for s in JOURNEYS["invalid-receipt-replay"]["steps"]
                                                   if s["step"] == "replay-after-revoke")
    harness.close()


def test_control_leave_reaching_one_authority_only_is_caught():
    harness, outcomes = run("leave", configure=lambda h: setattr(h, "propagate_leave_to", ("membership",)))
    assert outcomes["member-reads-after-leaving"]["status"] == 200
    assert harness.membership_authority_agreement() != []
    harness.close()


@pytest.mark.parametrize("only", [("identity",), ("policy",)])
def test_control_revoke_reaching_one_store_only_is_caught(only):
    harness, outcomes = run("revoke", configure=lambda h: setattr(h, "propagate_revoke_to", only))
    assert harness.credential_authority_agreement() != []
    expected = next(s["expect"] for s in JOURNEYS["revoke"]["steps"] if s["step"] == "ingest-after-revoke")
    if only == ("policy",):
        assert outcomes["ingest-after-revoke"] != expected                # denied, but by the wrong layer
    harness.close()


def test_control_spec_scope_drift_is_reported():
    spec = copy.deepcopy(json.loads(ti.SPEC_PATH.read_text()))
    spec["paths"]["/api/v1/tenants/{tenant_id}/devices"]["get"]["security"] = [{"uadBearer": ["tenant:admin"]}]
    harness = ti.Harness(FIXTURE, spec=spec)
    assert any("/devices" in finding and "scope" in finding for finding in harness.policy_spec_drift())
    harness.close()


def test_control_exercising_another_operation_changes_the_gap_report():
    """A real extra request closes one 'not exercised' gap, so the pin no longer matches."""
    harnesses = [run(name)[0] for name in JOURNEYS]
    extra = harnesses[0]
    subject = FIXTURE["tenants"]["A"]["members"][0]["subject_id"]
    response = extra.request("GET", "/api/v1/software/catalog/products", actor="owner_a", token=extra.user_token(subject))
    assert response.status == 200
    report = ti.aggregate_gaps(harnesses)
    assert "GET /api/v1/software/catalog/products" not in report["spec_operations_not_exercised"]
    assert report != FIXTURE["expected_gaps"]
    for harness in harnesses:
        harness.close()


def test_observation_isolation_is_shown_only_through_receipts_and_devices(runs):
    """E13-08 reads hold no observations (stated in state_not_carried), so their emptiness proves nothing."""
    harness = runs["two-tenant-journey"][0]
    record = next(r for r in harness.records if r.path.endswith("/observations") and r.method == "GET" and r.status == 200)
    assert harness.sink.count() == 4 and record.service == "e13-08-observation-reads"
    assert any(g.startswith("#854 accepted rows are not E13-08 observations") for g in FIXTURE["expected_gaps"]["state_not_carried"])


# --- contract and layout -----------------------------------------------------------------------------------
def test_contract_names_every_journey_step_and_the_path_mapping():
    contract = (ti.ROOT / "docs/architecture/contracts/e13-21-testing-integration.md").read_text()
    assert "`tests/fixtures/uad/e13/testing/integration/`" in contract and "`tests/contracts/uad/e13/testing/integration/`" in contract
    for journey, step in STEPS:
        assert f"`{step['step']}`" in contract, step["step"]


def test_no_init_files_and_unique_basenames():
    assert not list((ti.ROOT / "services/api/testing").rglob("__init__.py"))
    for filename in ("testing_integration.py", "test_api_testing_integration.py", "testing-integration-fixtures.json",
                     "e13-21-testing-integration.md"):
        found = [p for p in ti.ROOT.rglob(filename) if ".git" not in p.parts]
        assert len(found) == 1, (filename, found)
