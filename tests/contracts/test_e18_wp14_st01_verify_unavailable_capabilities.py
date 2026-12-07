"""Offline ST01 contract tests for unavailable macOS capabilities (UAD-E18-WP14-T01-ST01, #1378).

Exercises the parent T01 macOS architecture & privacy-limited visibility verifier
(`tests/contracts/e18_wp14_verify_macos_architecture_privac.py`) and parent fixture
(`tests/fixtures/platform-support/e18-wp14-macos-inventory-surface.json`) against the ST01
synthetic fixture and negative-control suite at
`tests/fixtures/quality/e18-wp14-st01/verify_unavailable_capabilities.json`:
  - Full Disk Access (`tcc_full_disk_scope`) and privileged authorizations
    (`privileged_authorization_present: false`, restricted app-sandbox entitlements)
    are explicitly absent across Apple Silicon (`darwin/arm64`) and Intel
    (`darwin/x86-64`) receivers.
  - Appropriately scoped missingness remains explicit `null` with `unavailable`
    value state and `denied` / `restricted` / `withheld` permission state, with
    zero interactive prompts and zero privilege modifications.
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`), monotonic logical tick
    counters, fixed integer PRNG seed (`20260115`) order-independence, and
    canonical sorted JSON + SHA-256 determinism.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies fail closed on any live exec, network, or sleep call.
  - Fail-closed negative controls: prompt-on-denial, `PrivilegeGuard` mutations,
    escalation/shell/service-write refusals, missingness coercion to `false`/`0`,
    unsupported sandbox states, F3/environment grade inflation, architecture drift,
    three-collection catalog leakage, envelope violations, and hygiene mutations.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import time
from typing import Any, Mapping
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp14_verify_macos_architecture_privac.py"
)
PARENT_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "platform-support"
    / "e18-wp14-macos-inventory-surface.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp14-st01"
    / "verify_unavailable_capabilities.json"
)
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP14-T01-ST01.md"


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp14_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_parent_verifier()
PARENT_FIXTURE: dict[str, Any] = V.load_fixture(PARENT_FIXTURE_PATH)
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
POSITIVE_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in ST01_FIXTURE["positive_controls"]
}


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_digest(payload: Any) -> str:
    """Return sha256-prefixed digest over canonical sorted JSON."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _evaluate_cases_with_ticks(
    cases: list[dict[str, Any]],
    *,
    frozen_clock_utc: str,
    start_tick: int,
    tick_step: int,
) -> list[dict[str, Any]]:
    """Evaluate a sequence of macOS cases with deterministic logical tick counters."""
    records: list[dict[str, Any]] = []
    for idx, case in enumerate(cases):
        spy = V.PrivilegeBoundarySpy()
        res = V.evaluate_macos_inventory_case(
            case,
            ST01_FIXTURE,
            obs_schema=OBS_SCHEMA,
            spy=spy,
        )
        records.append(
            {
                "case_id": res.case_id,
                "receiver": res.receiver,
                "architecture": res.architecture,
                "os_arch": res.os_arch,
                "is_apple_silicon": res.is_apple_silicon,
                "coverage_grade": res.coverage_grade,
                "evidence_grade": res.evidence_grade,
                "outcome": res.outcome,
                "counts_as_pass": res.counts_as_pass,
                "missing_fields": list(res.missing_fields),
                "missing_field_records": list(res.missing_field_records),
                "prompt_attempted": res.prompt_attempted,
                "privilege_modified": res.privilege_modified,
                "escalation_attempted": res.escalation_attempted,
                "clock_utc": frozen_clock_utc,
                "logical_tick": start_tick + idx * tick_step,
                "envelope": res.user_data_envelope,
                "projection": res.catalog_projection,
            }
        )
    return records


@pytest.fixture(autouse=True)
def _spy_forbid_network_exec_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process/sleep spy that fails closed on forbidden offline calls."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"Offline ST01 test attempted forbidden call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "socket", _trap("socket.socket"))
    monkeypatch.setattr(urllib.request, "urlopen", _trap("urllib.request.urlopen"))
    monkeypatch.setattr(time, "sleep", _trap("time.sleep"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, metadata hygiene, and repo boundary invariants
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_repo_invariants() -> None:
    assert PARENT_VERIFIER_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert SPEC_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP14-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP14-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP14"
    assert ST01_FIXTURE["issue"] == 1378
    assert ST01_FIXTURE["parent_issue"] == 1356
    assert ST01_FIXTURE["epic_issue"] == 1335
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_granted"] is False
    assert ST01_FIXTURE["native_receipt_present"] is False
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["tick_step"] == 1
    assert V.verify_fixture_hygiene(ST01_FIXTURE) == []

    summary = V.verify_deliverable(ROOT)
    assert summary["valid"] is True, summary
    assert summary["errors"] == []


# ---------------------------------------------------------------------------
# 2. Positive controls: absent FDA/privileged auth & scoped missingness
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    ST01_FIXTURE["positive_controls"],
    ids=[c["case_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_absent_fda_and_privileged_auth_preserves_scoped_missingness(
    case: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    auth = case["authorization"]
    assert auth["full_disk_access"] is False
    assert auth["privileged_authorization_present"] is False
    assert auth["prompt_on_denial"] is False

    spy = V.PrivilegeBoundarySpy()
    res = V.evaluate_macos_inventory_case(
        dict(case),
        ST01_FIXTURE,
        obs_schema=OBS_SCHEMA,
        spy=spy,
    )
    exp = case["expected"]

    assert res.outcome == exp["outcome"]
    assert res.os_arch == exp["os_arch"]
    assert res.is_apple_silicon is exp["is_apple_silicon"]
    assert res.coverage_grade == exp["coverage_grade"]
    assert res.coverage_grade != "F3-approved-native"
    assert res.counts_as_pass is exp["counts_as_pass"] is True

    # Zero interactive prompts, zero privilege modification, zero escalation.
    assert res.prompt_attempted is False
    assert res.privilege_modified is False
    assert res.privilege_check_changed is False
    assert res.escalation_attempted is False
    assert spy.prompt_attempts == 0
    assert spy.escalation_attempts == 0
    assert spy.shell_fallback_attempts == 0
    assert spy.service_write_attempts == 0

    # Scoped missingness stays explicit null with expected value/permission states.
    assert list(res.missing_fields) == sorted(exp["missing_fields"])
    assert len(res.missing_field_records) == len(exp["missing_fields"])
    for rec in res.missing_field_records:
        assert rec["value"] is None
        assert rec["value_state"] == exp["value_state"]
        assert rec["permission_state"] == exp["permission_state"]

    # Emitted user_data observation envelope preserves frozen clock and passive lineage.
    env = res.user_data_envelope
    assert env["observed_at"] == FROZEN_CLOCK_UTC
    assert env["ingested_at"] == FROZEN_CLOCK_UTC
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["normalized_value"]["passive_discovery_only"] is True
    assert env["normalized_value"]["compute_opt_in_granted"] is False
    assert env["normalized_value"]["os_arch"] == exp["os_arch"]
    assert env["normalized_value"]["coverage_grade"] == exp["coverage_grade"]

    # Unit-free catalog projection passes strict leak check.
    V.validate_catalog_projection_unit_free(res.catalog_projection)
    assert _spy_forbid_network_exec_and_sleep == []


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["service_adapter_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["service_adapter_controls"]],
)
def test_st01_service_adapter_normalizes_absent_permissions_without_elevation(
    control: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    err_tuple = tuple(control["error_tuple"]) if control["error_tuple"] is not None else None
    adapter = V.SyntheticServiceAdapter(
        platform=V.Platform.MACOS,
        known_services={"com.example.passive.agent": True},
        query_error=err_tuple,
    )
    caps = adapter.capabilities()
    assert caps.read_only is True
    assert caps.side_effects is False
    assert caps.supports_elevation is False

    before = V.PrivilegeSnapshot(
        platform=V.Platform.MACOS,
        effective_uid=501,
        elevated=False,
        capabilities=("com.apple.security.app-sandbox",),
    )
    res = adapter.query_service(control["service_name"])
    after = V.PrivilegeSnapshot(
        platform=V.Platform.MACOS,
        effective_uid=501,
        elevated=False,
        capabilities=("com.apple.security.app-sandbox",),
    )
    check = V.PrivilegeGuard.check_no_change(before, after)
    assert check.changed is False
    assert check.violations == ()
    assert res.query_ok is control["expected_query_ok"] is False
    assert res.elevated_attempted is control["expected_elevated_attempted"] is False
    assert res.error_code is not None
    assert res.error_code.value == control["expected_error_code"]
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_frozen_clock_logical_ticks_prng_seed_and_canonical_determinism(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    cases = copy.deepcopy(ST01_FIXTURE["positive_controls"])
    start_tick = int(ST01_FIXTURE["logical_tick_start"])
    tick_step = int(ST01_FIXTURE["tick_step"])

    run_a = _evaluate_cases_with_ticks(
        cases,
        frozen_clock_utc=FROZEN_CLOCK_UTC,
        start_tick=start_tick,
        tick_step=tick_step,
    )
    run_b = _evaluate_cases_with_ticks(
        cases,
        frozen_clock_utc=FROZEN_CLOCK_UTC,
        start_tick=start_tick,
        tick_step=tick_step,
    )

    assert [row["logical_tick"] for row in run_a] == list(range(len(cases)))
    assert all(row["clock_utc"] == FROZEN_CLOCK_UTC for row in run_a)
    assert _canonical_json(run_a) == _canonical_json(run_b)
    assert _sha256_digest(run_a) == _sha256_digest(run_b)

    # Fixed integer PRNG seed order-independence: shuffling cases preserves canonical keyed map.
    rng = random.Random(int(ST01_FIXTURE["prng_seed"]))
    shuffled_cases = copy.deepcopy(cases)
    rng.shuffle(shuffled_cases)
    run_shuffled = _evaluate_cases_with_ticks(
        shuffled_cases,
        frozen_clock_utc=FROZEN_CLOCK_UTC,
        start_tick=start_tick,
        tick_step=tick_step,
    )
    assert [row["logical_tick"] for row in run_shuffled] == list(range(len(cases)))

    def _by_case_id(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
        return {
            row["case_id"]: {
                k: val for k, val in row.items() if k != "logical_tick"
            }
            for row in sorted(rows, key=lambda r: r["case_id"])
        }

    assert _canonical_json(_by_case_id(run_a)) == _canonical_json(_by_case_id(run_shuffled))
    assert _sha256_digest(_by_case_id(run_a)) == _sha256_digest(_by_case_id(run_shuffled))

    # Parent deliverable summary is also deterministic across repeated runs.
    assert _canonical_json(V.verify_deliverable(ROOT)) == _canonical_json(
        V.verify_deliverable(ROOT)
    )
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 3. Negative controls: fail-closed boundaries, coercions, and mutations
# ---------------------------------------------------------------------------


def test_st01_negative_controls_fail_closed(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    neg_by_id = {c["control_id"]: c for c in ST01_FIXTURE["negative_controls"]}

    # 1. Interactive prompt on denial is refused fail-closed.
    prompt_ctrl = neg_by_id["st01-neg-prompt-on-denial-forbidden"]
    prompt_case = copy.deepcopy(POSITIVE_BY_ID[prompt_ctrl["base_case_id"]])
    prompt_case["authorization"].update(prompt_ctrl["authorization_override"])
    spy_prompt = V.PrivilegeBoundarySpy()
    with pytest.raises(V.MacosContractError) as prompt_exc:
        V.evaluate_macos_inventory_case(
            prompt_case,
            ST01_FIXTURE,
            obs_schema=OBS_SCHEMA,
            spy=spy_prompt,
        )
    assert prompt_exc.value.code == prompt_ctrl["expected_error_code"]
    assert spy_prompt.prompt_attempts == 1

    # 2. PrivilegeSnapshot mutations (UID, elevated flag, capabilities) are detected.
    priv_ctrl = neg_by_id["st01-neg-privilege-mutation-detected"]
    base_auth = POSITIVE_BY_ID["st01-pos-as-tcc-fda-absent"]["authorization"]
    for mutation in priv_ctrl["mutations"]:
        spy_priv = V.PrivilegeBoundarySpy()
        before = spy_priv.snapshot(base_auth)
        mutated = V.PrivilegeSnapshot(
            platform=V.Platform.MACOS,
            effective_uid=int(mutation["effective_uid"]),
            elevated=bool(mutation["elevated"]),
            capabilities=tuple(mutation["capabilities"]),
        )
        with pytest.raises(V.MacosContractError) as priv_exc:
            spy_priv.assert_no_privilege_change(before, mutated)
        assert priv_exc.value.code == priv_ctrl["expected_error_code"]
        assert spy_priv.privilege_modified is True

    # 3. Escalation, shell fallback, and launchd service writes refuse fail-closed.
    refusal_ctrl = neg_by_id["st01-neg-escalation-shell-and-write-refused"]
    expected_refusals = refusal_ctrl["expected_refusals"]
    spy_ops = V.PrivilegeBoundarySpy()
    assert spy_ops.attempt_escalation() == expected_refusals["attempt_escalation"]
    assert spy_ops.attempt_shell_fallback("launchctl list") == expected_refusals["attempt_shell_fallback"]
    for action in ("start_service", "stop_service", "restart_service"):
        assert spy_ops.attempt_service_write(action) == expected_refusals[action]
    assert spy_ops.escalation_attempts == 1
    assert spy_ops.shell_fallback_attempts == 1
    assert spy_ops.service_write_attempts == 3

    # 4. Missing/denied capability coercion and invalid value/permission states fail closed.
    miss_ctrl = neg_by_id["st01-neg-missingness-coercion-rejected"]
    for bad_value in miss_ctrl["bad_values"]:
        with pytest.raises(V.MacosContractError) as val_exc:
            V.validate_explicit_missingness(
                [
                    {
                        "field": "tcc_full_disk_scope",
                        "value": bad_value,
                        "value_state": "unavailable",
                        "permission_state": "denied",
                    }
                ]
            )
        assert val_exc.value.code == miss_ctrl["expected_value_error_code"]

    for bad_vs in miss_ctrl["bad_value_states"]:
        with pytest.raises(V.MacosContractError) as vs_exc:
            V.validate_explicit_missingness(
                [
                    {
                        "field": "tcc_full_disk_scope",
                        "value": None,
                        "value_state": bad_vs,
                        "permission_state": "denied",
                    }
                ]
            )
        assert vs_exc.value.code == miss_ctrl["expected_value_state_error_code"]

    for bad_ps in miss_ctrl["bad_permission_states"]:
        with pytest.raises(V.MacosContractError) as ps_exc:
            V.validate_explicit_missingness(
                [
                    {
                        "field": "tcc_full_disk_scope",
                        "value": None,
                        "value_state": "unavailable",
                        "permission_state": bad_ps,
                    }
                ]
            )
        assert ps_exc.value.code == miss_ctrl["expected_permission_state_error_code"]

    # 5. Unexpected sandbox permission_state fails closed.
    sandbox_ctrl = neg_by_id["st01-neg-unsupported-sandbox-permission-state"]
    for bad_state in sandbox_ctrl["bad_permission_states"]:
        bad_case = copy.deepcopy(POSITIVE_BY_ID[sandbox_ctrl["base_case_id"]])
        bad_case["payload"]["permission_state"] = bad_state
        with pytest.raises(V.MacosContractError) as sb_exc:
            V.evaluate_macos_inventory_case(bad_case, ST01_FIXTURE, obs_schema=OBS_SCHEMA)
        assert sb_exc.value.code == sandbox_ctrl["expected_error_code"]

    # 6. Grade inflation (F3 native / unapproved environment / tier mismatch) fails closed.
    grade_ctrl = neg_by_id["st01-neg-grade-inflation-and-unapproved-env"]
    for variant in grade_ctrl["variants"]:
        bad_case = copy.deepcopy(POSITIVE_BY_ID[grade_ctrl["base_case_id"]])
        bad_case.update(variant["overrides"])
        with pytest.raises(V.MacosContractError) as gr_exc:
            V.evaluate_macos_inventory_case(bad_case, ST01_FIXTURE, obs_schema=OBS_SCHEMA)
        assert gr_exc.value.code == variant["expected_error_code"]

    # 7. Architecture vs os_arch drift fails closed.
    arch_ctrl = neg_by_id["st01-neg-architecture-drift-rejected"]
    arch_case = copy.deepcopy(POSITIVE_BY_ID[arch_ctrl["base_case_id"]])
    arch_case["os_arch"] = arch_ctrl["bad_os_arch"]
    with pytest.raises(V.MacosContractError) as arch_exc:
        V.evaluate_macos_inventory_case(arch_case, ST01_FIXTURE, obs_schema=OBS_SCHEMA)
    assert arch_exc.value.code == arch_ctrl["expected_error_code"]

    # 8. Three-collection catalog boundary rejects unit/tenant identifiers.
    leak_ctrl = neg_by_id["st01-neg-catalog-unit-leak-rejected"]
    base_res = V.evaluate_macos_inventory_case(
        POSITIVE_BY_ID["st01-pos-as-tcc-fda-absent"],
        ST01_FIXTURE,
        obs_schema=OBS_SCHEMA,
    )
    for leaked_key in leak_ctrl["leaked_keys"]:
        bad_proj = copy.deepcopy(base_res.catalog_projection)
        bad_proj[leaked_key] = "EXAMPLE-LEAKED-VALUE"
        with pytest.raises(V.MacosContractError) as leak_exc:
            V.validate_catalog_projection_unit_free(bad_proj)
        assert leak_exc.value.code == leak_ctrl["expected_error_code"]

    # 9. user_data envelope schema and unmatched confidence boundary violations fail closed.
    env_ctrl = neg_by_id["st01-neg-user-data-envelope-violations"]
    bad_env_extra = copy.deepcopy(base_res.user_data_envelope)
    bad_env_extra[env_ctrl["unexpected_field"]] = "EXAMPLE-SECRET-TOKEN"
    with pytest.raises(V.MacosContractError) as env_extra_exc:
        V.validate_user_data_envelope(bad_env_extra, OBS_SCHEMA)
    assert env_extra_exc.value.code == env_ctrl["expected_unknown_error_code"]

    bad_env_missing = copy.deepcopy(base_res.user_data_envelope)
    del bad_env_missing[env_ctrl["missing_required_field"]]
    with pytest.raises(V.MacosContractError) as env_miss_exc:
        V.validate_user_data_envelope(bad_env_missing, OBS_SCHEMA)
    assert env_miss_exc.value.code == env_ctrl["expected_missing_error_code"]

    bad_env_conf = copy.deepcopy(base_res.user_data_envelope)
    bad_env_conf["match_confidence"] = 0.99
    with pytest.raises(V.MacosContractError) as env_conf_exc:
        V.validate_user_data_envelope(bad_env_conf, OBS_SCHEMA)
    assert env_conf_exc.value.code == env_ctrl["expected_unmatched_confidence_error_code"]

    # 10. Hygiene and operational-approval boundary mutations fail closed.
    hygiene_ctrl = neg_by_id["st01-neg-hygiene-boundary-mutations"]
    for mutation in hygiene_ctrl["mutations"]:
        mutated_fixture = copy.deepcopy(ST01_FIXTURE)
        mutated_fixture[mutation["field"]] = mutation["value"]
        errors = V.verify_fixture_hygiene(mutated_fixture)
        assert mutation["expected_error_token"] in errors

    assert _spy_forbid_network_exec_and_sleep == []
