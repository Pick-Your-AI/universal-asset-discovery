"""Offline contract tests for UAD-E13-WP21-T01-ST01 (#1039).

Loads every synthetic journey, expected outcome, pinned coverage gap report,
and negative control at ``tests/fixtures/uad/e13/testing/integration/`` and
exercises them against the parent UAD-E13-WP21-T01 harness module
(``services/api/testing/integration/testing_integration.py``).

Python 3.12+ stdlib only, 100% offline, synthetic data only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import socket
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
for _path in (ROOT, ROOT / "packages"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

MODULE_PATH = ROOT / "services" / "api" / "testing" / "integration" / "testing_integration.py"
PARENT_FIXTURE_PATH = ROOT / "services" / "api" / "testing" / "integration" / "testing-integration-fixtures.json"
FIXTURE_DIR = ROOT / "tests" / "fixtures" / "uad" / "e13" / "testing" / "integration"
CASES_PATH = FIXTURE_DIR / "cases.json"
CONTROLS_PATH = FIXTURE_DIR / "negative-controls.json"
README_PATH = FIXTURE_DIR / "README.md"
CONTRACT_DOC_PATH = ROOT / "docs" / "architecture" / "contracts" / "e13-21-testing-integration.md"


def _load_integration_module(
    source: str | None = None,
    name: str = "testing_integration_st01_1039",
):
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
CASES_DATA = ti.load_fixture(CASES_PATH)
CONTROLS_DATA = json.loads(CONTROLS_PATH.read_text(encoding="utf-8"))
JOURNEYS = {j["name"]: j for j in CASES_DATA["journeys"]}
SUPPLEMENTARY_JOURNEYS = {j["name"]: j for j in CASES_DATA["supplementary_journeys"]}
PRIMARY_STEPS = [
    (j["name"], s)
    for j in CASES_DATA["journeys"]
    for s in j["steps"]
    if "request" in s
]
SUPPLEMENTARY_STEPS = [
    (j["name"], s)
    for j in CASES_DATA["supplementary_journeys"]
    for s in j["steps"]
    if "request" in s
]
CONTROLS = CONTROLS_DATA["controls"]


def _run_journey(
    name: str,
    *,
    module=ti,
    configure=None,
    journeys: dict | None = None,
):
    pool = journeys if journeys is not None else JOURNEYS
    harness = module.Harness(CASES_DATA)
    if configure is not None:
        configure(harness)
    results, _names = module.run_journey(harness, pool[name])
    outcomes = {
        step["step"]: (module.outcome(resp, rec) if resp is not None else None)
        for step, resp, rec in results
    }
    return harness, outcomes, results


@pytest.fixture(scope="module")
def primary_runs():
    out = {}
    for name in JOURNEYS:
        harness, outcomes, results = _run_journey(name)
        out[name] = (harness, outcomes, results)
    yield out
    for harness, _, _ in out.values():
        harness.close()


@pytest.fixture(scope="module")
def supplementary_runs():
    out = {}
    for name in SUPPLEMENTARY_JOURNEYS:
        harness, outcomes, results = _run_journey(
            name,
            journeys=SUPPLEMENTARY_JOURNEYS,
        )
        out[name] = (harness, outcomes, results)
    yield out
    for harness, _, _ in out.values():
        harness.close()


# --- Layout, synthetic markers, and contract metadata --------------------------------------------


def test_fixture_layout_synthetic_markers_and_required_coverage() -> None:
    assert FIXTURE_DIR.is_dir()
    assert CASES_PATH.is_file()
    assert CONTROLS_PATH.is_file()
    assert README_PATH.is_file()
    assert CONTRACT_DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (FIXTURE_DIR / "__init__.py").exists()
    assert not list((ROOT / "services" / "api" / "testing").rglob("__init__.py"))

    found = [p for p in ROOT.rglob("test_e13_wp21_st01_api_integration_tests.py") if ".git" not in p.parts]
    assert len(found) == 1

    for payload in (CASES_DATA, CONTROLS_DATA):
        assert payload["issue"] == 1039
        assert payload["work_item"] == "UAD-E13-WP21-T01-ST01"
        assert payload["parent_work_item"] == "UAD-E13-WP21-T01"
        assert payload["synthetic"] is True
        assert payload["synthetic_only"] is True
        assert payload["contains_real_pii_or_serials"] is False
        assert "synthetic" in payload["description"].lower()

    assert ti.CONTRACT_VERSION == CASES_DATA["contract_version"]
    assert {
        "two-tenant-journey",
        "invalid-receipt-replay",
        "revoke",
        "scope-drift",
        "leave",
    } <= set(JOURNEYS)

    required_categories = {
        "two_tenant_journey",
        "invalid_receipt_replay",
        "revoke",
        "scope_drift",
        "leave",
    }
    assert required_categories <= {j["category"] for j in CASES_DATA["journeys"]}
    assert {"two_tenant_journey", "invalid_receipt_replay", "revoke", "scope_drift", "leave"} <= {
        c["category"] for c in CONTROLS
    }
    assert all(j.get("synthetic") is True for j in CASES_DATA["journeys"])
    assert all(j.get("synthetic") is True for j in CASES_DATA["supplementary_journeys"])
    assert all(c.get("synthetic") is True for c in CONTROLS)

    for journey_name, step in PRIMARY_STEPS + SUPPLEMENTARY_STEPS:
        assert set(step["expect"]) >= {"status", "code", "identity", "policy", "spec"}, (
            journey_name,
            step["step"],
        )

    serialized = json.dumps(CASES_DATA) + json.dumps(CONTROLS_DATA)
    assert "eyJ" not in serialized
    assert "uen_" not in serialized
    assert "BEGIN " not in serialized


def test_primary_journeys_align_with_parent_t01_contract() -> None:
    parent_fixture = ti.load_fixture(PARENT_FIXTURE_PATH)
    assert CASES_DATA["expected_gaps"] == parent_fixture["expected_gaps"]
    assert [j["name"] for j in CASES_DATA["journeys"]] == [
        j["name"] for j in parent_fixture["journeys"]
    ]
    for st01_j, t01_j in zip(CASES_DATA["journeys"], parent_fixture["journeys"]):
        st01_steps = [s["step"] for s in st01_j["steps"]]
        t01_steps = [s["step"] for s in t01_j["steps"]]
        assert st01_steps == t01_steps, st01_j["name"]
        for s1, s2 in zip(st01_j["steps"], t01_j["steps"]):
            assert s1.get("expect") == s2.get("expect"), (st01_j["name"], s1["step"])


# --- Every journey step --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "journey, step",
    PRIMARY_STEPS,
    ids=[f"{j}:{s['step']}" for j, s in PRIMARY_STEPS],
)
def test_primary_journey_step_outcomes(primary_runs, journey: str, step: dict) -> None:
    assert primary_runs[journey][1][step["step"]] == step["expect"]


@pytest.mark.parametrize(
    "journey, step",
    SUPPLEMENTARY_STEPS,
    ids=[f"{j}:{s['step']}" for j, s in SUPPLEMENTARY_STEPS],
)
def test_supplementary_journey_step_outcomes(
    supplementary_runs,
    journey: str,
    step: dict,
) -> None:
    assert supplementary_runs[journey][1][step["step"]] == step["expect"]


# --- Cross-layer policy, OpenAPI, authority, and gap invariants ----------------------------------


def test_policy_and_spec_agree_and_no_divergences(primary_runs) -> None:
    for name, (harness, _, _) in primary_runs.items():
        assert harness.policy_spec_drift() == [], name
        assert [d for rec in harness.records for d in rec.divergences] == [], name
        assert harness.membership_authority_agreement() == [], name
        assert harness.credential_authority_agreement() == [], name


def test_every_spec_checked_step_ran_policy_and_spec_where_applicable(primary_runs) -> None:
    for name, (harness, _, _) in primary_runs.items():
        for rec in harness.records:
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


def test_coverage_gaps_are_computed_and_pinned(primary_runs) -> None:
    computed = ti.aggregate_gaps([h for h, _, _ in primary_runs.values()])
    assert computed == CASES_DATA["expected_gaps"]


def test_state_not_carried_and_three_collection_boundaries(primary_runs) -> None:
    harness = primary_runs["two-tenant-journey"][0]
    assert harness.sink.count() == 4
    obs_read = next(
        rec
        for rec in harness.records
        if rec.method == "GET" and rec.path.endswith("/observations") and rec.status == 200
    )
    assert obs_read.service == "e13-08-observation-reads"
    assert ti.observation_reads.ObservationReadStore([], harness.receipts).observations() == []
    assert any(
        entry.startswith("#854 accepted rows are not E13-08 observations")
        for entry in CASES_DATA["expected_gaps"]["state_not_carried"]
    )


def test_offline_execution_uses_no_network(monkeypatch) -> None:
    def _refuse(*args, **kwargs):
        raise AssertionError("network access is forbidden in offline contract tests")

    monkeypatch.setattr(socket, "create_connection", _refuse)
    monkeypatch.setattr(socket.socket, "connect", _refuse)
    for name in JOURNEYS:
        harness, _, _ = _run_journey(name)
        harness.close()
    for name in SUPPLEMENTARY_JOURNEYS:
        harness, _, _ = _run_journey(name, journeys=SUPPLEMENTARY_JOURNEYS)
        harness.close()


# --- Negative controls ---------------------------------------------------------------------------


@pytest.mark.parametrize("control", CONTROLS, ids=[c["control_id"] for c in CONTROLS])
def test_api_integration_negative_controls(control: dict) -> None:
    kind = control["kind"]

    if kind == "module_mutation":
        source = MODULE_PATH.read_text(encoding="utf-8")
        old_snippet = control["old_snippet"]
        new_snippet = control["new_snippet"]
        assert source.count(old_snippet) == 1, control["control_id"]
        mutant = _load_integration_module(
            source.replace(old_snippet, new_snippet),
            name=f"testing_integration_mutant_{control['control_id'].lower().replace('-', '_')}",
        )
        harness, outcomes, _ = _run_journey(control["journey"], module=mutant)
        try:
            got = outcomes[control["target_step"]]
            expected = next(
                s["expect"]
                for s in JOURNEYS[control["journey"]]["steps"]
                if s["step"] == control["target_step"]
            )
            assert got != expected, control["control_id"]
            for key, val in control["expected_mutant"].items():
                assert got[key] == val, (control["control_id"], key, got)
        finally:
            harness.close()

    elif kind == "harness_config":
        def _configure(h):
            if "propagate_leave_to" in control:
                h.propagate_leave_to = tuple(control["propagate_leave_to"])
            if "propagate_revoke_to" in control:
                h.propagate_revoke_to = tuple(control["propagate_revoke_to"])

        harness, outcomes, _ = _run_journey(control["journey"], configure=_configure)
        try:
            exp = control["expected_mutant"]
            if control["category"] == "leave":
                disagreements = harness.membership_authority_agreement()
            else:
                disagreements = harness.credential_authority_agreement()
            assert bool(disagreements) is exp["authority_disagreement"], control["control_id"]
            got = outcomes[control["target_step"]]
            baseline = next(
                s["expect"]
                for s in JOURNEYS[control["journey"]]["steps"]
                if s["step"] == control["target_step"]
            )
            if "status" in exp:
                assert got["status"] == exp["status"], control["control_id"]
            if "step_differs_from_expected" in exp:
                assert (got != baseline) is exp["step_differs_from_expected"], control["control_id"]
        finally:
            harness.close()

    elif kind == "spec_mutation":
        spec = copy.deepcopy(json.loads(ti.SPEC_PATH.read_text(encoding="utf-8")))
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

    elif kind == "extra_request":
        harnesses = [_run_journey(name)[0] for name in JOURNEYS]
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

    elif kind == "adapter_disabled":
        harness = ti.Harness(CASES_DATA)
        try:
            harness.use_principal_adapter = False
            step_subset = {
                "name": "adapter-disabled-single-step",
                "steps": [JOURNEYS[control["journey"]]["steps"][control["step_index"]]],
            }
            results, _ = ti.run_journey(harness, step_subset)
            _step, response, record = results[0]
            exp = control["expected_mutant"]
            assert response.status == exp["status"]
            assert response.body["code"] == exp["code"]
            assert record.adapters == exp["adapters"]
        finally:
            harness.close()

    elif kind == "receipt_contract_check":
        harness, _, _ = _run_journey(control["journey"])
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

    elif kind == "indistinguishable_404":
        harness, _, results = _run_journey(control["journey"])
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

    elif kind == "token_refusal":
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

    else:
        pytest.fail(f"Unsupported negative control kind: {kind!r}")
