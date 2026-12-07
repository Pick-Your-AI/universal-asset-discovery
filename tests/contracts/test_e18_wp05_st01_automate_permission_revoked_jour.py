"""Offline ST01 contract tests for the permission-revoked passive discovery journey
(UAD-E18-WP05-T01-ST01, #1369).

Exercises the parent T01 passive inventory workflow harness
(`tests/contracts/e18_wp05_exercise_passive_inventory_workf.py`) and the underlying
rollout controller, consent interface, FAH workload consent, and dashboard view
models against the synthetic ST01 fixture at:
  `tests/fixtures/quality/e18-wp05-st01/automate_permission_revoked_jour.json`

Verification guarantees:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`), monotonic logical tick
    counters, fixed integer PRNG seed (`136901`), and canonical sorted JSON
    digests (never `time.sleep()` or raw wall-clock thresholds).
  - Mocked `socket`, `subprocess`, `os.system`, and workload-control dispatch
    spies assert zero network calls, zero subprocess launches, and zero
    workload starts across every positive and negative scenario.
  - Typed denied status (`consent_revoked` / `denied`), zero subsequent
    collection (`read_attempts == 0`, `transmission_attempts == 0`), zero
    workload-control dispatch, and the documented resulting dashboard state
    across Consent, Home Overview, Installations, and Source Evidence views.
  - Fail-closed negative controls for unconfirmed revocation, revoking refused
    or unknown grants, missing write scope, cross-tenant records, passive/compute
    separation, revoked compute gates, silent removal inference, revoked
    membership, and three-collection boundaries.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import tempfile
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
HARNESS_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp05_exercise_passive_inventory_workf.py"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp05-st01"
    / "automate_permission_revoked_jour.json"
)
PARENT_SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP05-T01-ST01.md"


def _load_parent_harness() -> Any:
    """Load parent T01 harness via spec_from_file_location, registering sys.modules first."""
    mod_name = "e18_wp05_st01_parent_harness"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, HARNESS_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent harness from {HARNESS_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


h = _load_parent_harness()
ST01_FIXTURE = h.load_fixture(ST01_FIXTURE_PATH)


class LogicalTickClock:
    """Deterministic frozen-clock & monotonic logical tick oracle (no wall-clock)."""

    def __init__(self, schedule: list[dict[str, Any]]) -> None:
        self._schedule = {int(entry["tick"]): entry for entry in schedule}
        self._current_tick = 0

    @property
    def current_tick(self) -> int:
        return self._current_tick

    def advance_to(self, tick: int) -> dict[str, Any]:
        if tick < self._current_tick:
            raise AssertionError(f"non-monotonic tick {tick} < {self._current_tick}")
        if tick not in self._schedule:
            raise KeyError(f"unknown tick {tick}")
        self._current_tick = tick
        entry = self._schedule[tick]
        return {
            "tick": tick,
            "phase": entry["phase"],
            "utc": entry["utc"],
            "epoch": int(entry["epoch"]),
            "dt": datetime.fromtimestamp(int(entry["epoch"]), tz=timezone.utc),
        }


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _canonical_sha256(payload: Any) -> str:
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


@pytest.fixture
def isolated_spies(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Trap subprocess, os.system, and network socket creation while recording launches."""
    recorder = h.ProcessLaunchRecorder()
    socket_calls: list[dict[str, Any]] = []

    def _trap_proc(target: str):
        def _blocked(*args: Any, **kwargs: Any) -> Any:
            recorder.record_launch(target, args=repr(args), kwargs=repr(kwargs))
            raise AssertionError(f"forbidden process launch via {target}: {args!r}")

        return _blocked

    def _trap_socket(target: str):
        def _blocked(*args: Any, **kwargs: Any) -> Any:
            socket_calls.append({"target": target, "args": repr(args)})
            raise AssertionError(f"forbidden network socket call via {target}: {args!r}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap_proc(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap_proc("os.system"))
    monkeypatch.setattr(socket, "socket", _trap_socket("socket.socket"))
    monkeypatch.setattr(socket, "create_connection", _trap_socket("socket.create_connection"))
    return {"recorder": recorder, "socket_calls": socket_calls}


def _build_rollout_controller_for_tenant_a() -> tuple[Any, dict[str, Any], Path]:
    ta = ST01_FIXTURE["tenants"]["tenant_a"]
    ctrl = h.rollout_mod.PassiveCollectorRolloutController(h.rollout_mod.load_manifest())
    ctrl.register_device(ta["tenant_id"], ta["device_id"], ta["platform"], tenant_enabled=True)
    ctrl.install(ta["tenant_id"], ta["device_id"], "boinc")
    ctrl.install(ta["tenant_id"], ta["device_id"], "foldingathome")
    ctrl.grant_consent(ta["tenant_id"], ta["device_id"], "boinc", capability="passive_discovery")
    ctrl.grant_consent(
        ta["tenant_id"], ta["device_id"], "foldingathome", capability="passive_discovery"
    )
    return ctrl, ta, ROOT


def _build_consent_controller_for_tenant_a(
    *,
    now_iso: str | None = None,
    scopes: set[str] | frozenset[str] | None = None,
    membership_status: str = "active",
    with_active_grant: bool = True,
) -> tuple[Any, dict[str, Any]]:
    ta = ST01_FIXTURE["tenants"]["tenant_a"]
    rev_cfg = ta["revocation_journey"]
    ctrl = h.consent_mod.ConsentInterfaceController(
        tenant_id=ta["tenant_id"],
        membership={"status": membership_status, "tenant_id": ta["tenant_id"]},
        scopes=scopes if scopes is not None else {"consent:read", "consent:write"},
        current_policy_version=ST01_FIXTURE["current_policy_version"],
        now=now_iso or ST01_FIXTURE["frozen_clock_utc"],
    )
    if with_active_grant:
        ctrl.grant_consent(
            grant_id=f"grant-synthetic-passive-tenant_a",
            purpose="passive_discovery",
            scope_type="device",
            selection_key=ta["selection_key"],
            device_label=ta["device_display_name"],
            source=rev_cfg["source_metadata"],
            grace_period_hours=72,
        )
    return ctrl, ta


# ---------------------------------------------------------------------------
# 1. ST01 Fixture Metadata, Frozen Clock, PRNG Seed, and Layout Hygiene
# ---------------------------------------------------------------------------


def test_st01_fixture_metadata_frozen_clock_and_repo_hygiene() -> None:
    assert HARNESS_PATH.is_file(), HARNESS_PATH
    assert ST01_FIXTURE_PATH.is_file(), ST01_FIXTURE_PATH
    assert PARENT_SPEC_PATH.is_file(), PARENT_SPEC_PATH
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP05-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP05-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP05"
    assert ST01_FIXTURE["issue"] == 1369
    assert ST01_FIXTURE["parent_issue"] == 1347
    assert ST01_FIXTURE["epic_issue"] == 1326
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["live_accounts_used"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_granted"] is False
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert ST01_FIXTURE["frozen_clock_epoch"] == 1768478400
    assert ST01_FIXTURE["now_iso"] == ST01_FIXTURE["frozen_clock_utc"]
    assert ST01_FIXTURE["now_epoch"] == ST01_FIXTURE["frozen_clock_epoch"]
    assert ST01_FIXTURE["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert ST01_FIXTURE["pinned_revisions"]["boinc"] == h.boinc_rpc.PINNED_REVISION

    # Logical tick schedule is strictly monotonic and matches UTC epochs.
    tick_clock = LogicalTickClock(ST01_FIXTURE["logical_tick_schedule"])
    for idx in range(len(ST01_FIXTURE["logical_tick_schedule"])):
        state = tick_clock.advance_to(idx)
        assert state["dt"].strftime("%Y-%m-%dT%H:%M:%SZ") == state["utc"]

    # Fixed integer PRNG seed produces deterministic synthetic correlation IDs.
    rng_a = random.Random(ST01_FIXTURE["prng_seed"])
    rng_b = random.Random(ST01_FIXTURE["prng_seed"])
    seq_a = [rng_a.randrange(10**9) for _ in range(5)]
    seq_b = [rng_b.randrange(10**9) for _ in range(5)]
    assert seq_a == seq_b


# ---------------------------------------------------------------------------
# 2. Positive ST01 Journey: Revoke Between Observations & Dashboard State
# ---------------------------------------------------------------------------


def test_st01_pos01_revoke_between_observations_and_dashboard_state(
    isolated_spies: dict[str, Any],
) -> None:
    recorder = isolated_spies["recorder"]
    socket_calls = isolated_spies["socket_calls"]
    expected = ST01_FIXTURE["positive_cases"][0]["expected"]

    report = h.run_passive_inventory_journey(
        ST01_FIXTURE,
        process_recorder=recorder,
        revoke_tenant_a_between_observations=True,
    )

    assert socket_calls == []
    assert report["workload_start_counter"] == expected["workload_start_counter"] == 0
    assert report["process_launch_calls"] == []
    assert report["control_dispatch_calls"] == []
    assert recorder.workload_start_counter == 0
    assert recorder.launch_calls == []

    # Observation 1 (tick 1, before revocation): passive read permitted, 0 jobs.
    obs1 = report["collection_gates"]["tenant_a"]["observation_1"]
    for src in ("boinc", "foldingathome"):
        assert obs1[src]["status"] == expected["obs1_status"]
        assert obs1[src]["read_permitted"] is True
        assert obs1[src]["transmit_permitted"] is True
        assert obs1[src]["read_attempts"] == expected["obs1_read_attempts"]
        assert obs1[src]["transmission_attempts"] == 1
        assert obs1[src]["jobs_launched"] == 0
        assert obs1[src]["subprocess_calls"] == 0
        assert obs1[src]["collection"] == "user_data"

    # Revocation (tick 2) & Observation 2 (tick 3): typed denied status, 0 collection, 0 dispatch.
    rev_out = report["revocation_outcomes"]["tenant_a"]
    for src in ("boinc", "foldingathome"):
        assert rev_out["revoke_actions"][src]["status"] == expected["obs2_status"]
        assert rev_out["revoke_actions"][src]["jobs_launched"] == 0
        assert rev_out["revoke_actions"][src]["subprocess_calls"] == 0
        assert rev_out["revoke_actions"][src]["prompt_suppressed"] is True

    obs2 = rev_out["observation_2_attempt"]
    assert obs2["transmissions_sent"] == 0
    for src in ("boinc", "foldingathome"):
        assert obs2[src]["status"] == expected["obs2_status"]
        assert obs2[src]["reason"] == expected["obs2_reason"]
        assert obs2[src]["read_permitted"] is False
        assert obs2[src]["transmit_permitted"] is False
        assert obs2[src]["read_attempts"] == expected["obs2_read_attempts"]
        assert obs2[src]["transmission_attempts"] == expected["obs2_transmission_attempts"]
        assert obs2[src]["jobs_launched"] == 0
        assert obs2[src]["subprocess_calls"] == 0
        assert obs2[src]["prompt_emitted"] is expected["obs2_prompt_emitted"]
        assert obs2[src]["observation"] is None

    # Consent controller revocation & workload dispatch gate fail closed.
    assert rev_out["consent_revocation"]["history_retained"] is expected["history_retained"]
    assert rev_out["consent_revocation"]["workload_requests_emitted"] == 0
    assert rev_out["consent_revocation"]["record"]["status"] == expected["consent_status"]
    assert rev_out["consent_revocation"]["record"]["authorized"] is expected["consent_authorized"]
    assert (
        rev_out["consent_revocation"]["record"]["authorizes_work_execution"]
        is expected["authorizes_work_execution"]
    )
    assert rev_out["workload_dispatch_gate"]["allowed"] is False

    # Resulting dashboard views for Tenant A.
    ta_views = report["tenant_views"]["tenant_a"]

    consent_dash = ta_views["dashboard_consent"]
    assert (
        consent_dash["workload_dispatch"]["emitted_count"]
        == expected["workload_dispatch_emitted_count"]
    )
    assert consent_dash["workload_dispatch"]["emitted_requests"] == []
    assert len(consent_dash["items"]) == 1
    consent_item = consent_dash["items"][0]
    assert consent_item["status"] == expected["consent_status"]
    assert consent_item["authorized"] is expected["consent_authorized"]
    assert consent_item["authorizes_work_execution"] is expected["authorizes_work_execution"]
    assert consent_item["revoke_consequences"]["can_revoke"] is False
    assert consent_item["revoke_consequences"]["history_retained"] is True
    assert consent_item["revoke_consequences"]["triggers_workload_dispatch"] is False

    overview_dash = ta_views["dashboard_overview"]
    assert overview_dash["status"] == expected["overview_status"]
    assert overview_dash["coverage_summary"]["denied_sections"] == 1
    obs_section = next(s for s in overview_dash["sections"] if s["section"] == "observations")
    assert obs_section["status"] == expected["overview_observations_status"]
    assert obs_section["coverage"] == "unknown"
    assert obs_section["count"] == expected["overview_observations_count"]
    assert obs_section["items"] == []
    assert obs_section["sources"] == {"reported": 0, "expected": 2}
    assert obs_section["aria"]["aria_live"] == "assertive"

    inst_dash = ta_views["dashboard_installations"]
    assert inst_dash["content"]["visibility"]["status"] == expected["installations_visibility_status"]
    assert (
        inst_dash["content"]["visibility"]["permission_lost"]
        is expected["installations_permission_lost"]
    )
    assert inst_dash["capabilities"] == {"read_only": True, "actions": []}
    caveats = {c["code"] for c in inst_dash["content"]["caveats"]}
    assert {"permission_lost:boinc", "permission_lost:foldingathome"} <= caveats
    fah_inst = next(
        i
        for i in inst_dash["content"]["installations"]
        if i["software"]["name"] == "Folding@home Client"
    )
    assert fah_inst["state"] == expected["fah_state_after_revocation"]
    assert fah_inst["uncertainty"]["removal_implied"] is expected["fah_removal_implied"]
    assert "observation_permission_lost" in fah_inst["uncertainty"]["reasons"]

    ev_dash = ta_views["dashboard_evidence"]
    ev_caveats = {c["code"] for c in ev_dash["content"]["caveats"]}
    assert {"denied_source:boinc", "denied_source:foldingathome"} <= ev_caveats
    assert ev_dash["content"]["panel"]["summary"]["raw_payload_returned"] is False
    assert ev_dash["capabilities"]["actions"] == []

    # Tenant B remains unaffected.
    tb_views = report["tenant_views"]["tenant_b"]
    assert tb_views["dashboard_overview"]["status"] == expected["tenant_b_overview_status"]
    assert tb_views["dashboard_consent"]["items"][0]["status"] == "active"
    assert tb_views["dashboard_installations"]["content"]["visibility"]["permission_lost"] is False

    # Canonical sorted JSON digest of deterministic revocation + dashboard outputs is repeatable.
    report_2 = h.run_passive_inventory_journey(
        ST01_FIXTURE,
        process_recorder=recorder,
        revoke_tenant_a_between_observations=True,
    )

    def _deterministic_slice(rep: dict[str, Any]) -> dict[str, Any]:
        return {
            "revocation_outcomes": rep["revocation_outcomes"],
            "tenant_a_overview": rep["tenant_views"]["tenant_a"]["dashboard_overview"],
            "tenant_a_installations": rep["tenant_views"]["tenant_a"]["dashboard_installations"],
            "tenant_a_consent": rep["tenant_views"]["tenant_a"]["dashboard_consent"],
            "tenant_a_evidence": rep["tenant_views"]["tenant_a"]["dashboard_evidence"],
        }

    assert _canonical_sha256(_deterministic_slice(report)) == _canonical_sha256(
        _deterministic_slice(report_2)
    )


def test_st01_repeated_post_revocation_observations_emit_zero_reads_or_prompts(
    isolated_spies: dict[str, Any],
) -> None:
    ctrl, ta, _ = _build_rollout_controller_for_tenant_a()
    tick_clock = LogicalTickClock(ST01_FIXTURE["logical_tick_schedule"])
    transmissions: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="uad-e18-wp05-st01-") as tmp_dir:
        source_root = Path(tmp_dir) / "source_tree"
        h.rollout_mod.populate_synthetic_source_tree(source_root)

        t1 = tick_clock.advance_to(1)
        for src in ("boinc", "foldingathome"):
            res1 = ctrl.evaluate_and_collect(
                ta["tenant_id"],
                ta["device_id"],
                src,
                source_root=source_root,
                transport_fn=transmissions.append,
                observed_at=t1["utc"],
                ingested_at=t1["utc"],
            )
            assert res1["status"] == h.rollout_mod.STATUS_ALLOWED
            assert res1["read_attempts"] == 1
        assert len(transmissions) == 2

        tick_clock.advance_to(2)
        for src in ("boinc", "foldingathome"):
            rev = ctrl.revoke(ta["tenant_id"], ta["device_id"], src)
            assert rev["status"] == h.rollout_mod.STATUS_CONSENT_REVOKED
            assert rev["jobs_launched"] == 0

        # Multiple subsequent observation ticks after revocation stay fail-closed.
        for tick_idx in (3, 4, 5):
            t_post = tick_clock.advance_to(tick_idx)
            for src in ("boinc", "foldingathome"):
                res_post = ctrl.evaluate_and_collect(
                    ta["tenant_id"],
                    ta["device_id"],
                    src,
                    source_root=source_root,
                    transport_fn=transmissions.append,
                    prompt_if_eligible=True,
                    observed_at=t_post["utc"],
                    ingested_at=t_post["utc"],
                )
                assert res_post["status"] == h.rollout_mod.STATUS_CONSENT_REVOKED
                assert res_post["reason"] == "consent_revoked_fail_closed"
                assert res_post["read_attempts"] == 0
                assert res_post["transmission_attempts"] == 0
                assert res_post["jobs_launched"] == 0
                assert res_post["subprocess_calls"] == 0
                assert res_post["prompt_emitted"] is False
                assert res_post["observation"] is None

        assert len(transmissions) == 2
        assert isolated_spies["socket_calls"] == []
        assert isolated_spies["recorder"].workload_start_counter == 0


def test_st01_pos02_idempotent_revocation_and_exact_withdrawn_boundary(
    isolated_spies: dict[str, Any],
) -> None:
    case = ST01_FIXTURE["positive_cases"][1]
    expected = case["expected"]
    ctrl, ta = _build_consent_controller_for_tenant_a(now_iso=case["before_utc"])
    grant_id = "grant-synthetic-passive-tenant_a"

    first_revoke = ctrl.revoke_consent(grant_id, confirmed=True, at=case["withdrawn_at"])
    assert first_revoke["idempotent"] is False
    assert first_revoke["history_retained"] is expected["history_retained"]
    assert first_revoke["record"]["status"] == expected["at_boundary_status"]
    assert first_revoke["workload_requests_emitted"] == expected["workload_requests_emitted"]

    # Boundary classification: before withdrawn_at -> active; >= withdrawn_at -> revoked.
    rec = ctrl.records[0]
    before_dt = datetime.fromisoformat(case["before_utc"].replace("Z", "+00:00"))
    at_dt = datetime.fromisoformat(case["at_boundary_utc"].replace("Z", "+00:00"))
    after_dt = datetime.fromisoformat(case["after_utc"].replace("Z", "+00:00"))
    policy_ver = ST01_FIXTURE["current_policy_version"]

    assert (
        h.consent_mod.classify_consent_state(rec, current_policy_version=policy_ver, now=before_dt)[
            "status"
        ]
        == expected["before_status"]
    )
    assert (
        h.consent_mod.classify_consent_state(rec, current_policy_version=policy_ver, now=at_dt)[
            "status"
        ]
        == expected["at_boundary_status"]
    )
    assert (
        h.consent_mod.classify_consent_state(rec, current_policy_version=policy_ver, now=after_dt)[
            "status"
        ]
        == expected["after_status"]
    )

    # Second revoke at or after withdrawn_at is idempotent and retains history.
    second_revoke = ctrl.revoke_consent(grant_id, confirmed=True, at=case["after_utc"])
    assert second_revoke["idempotent"] is expected["idempotent_second_revoke"]
    assert second_revoke["history_retained"] is expected["history_retained"]
    assert second_revoke["workload_requests_emitted"] == 0
    assert len(ctrl.records) == 1
    assert isolated_spies["socket_calls"] == []
    assert isolated_spies["recorder"].workload_start_counter == 0


def test_st01_pos03_lifecycle_upgrade_and_pause_preserve_revocation(
    isolated_spies: dict[str, Any],
) -> None:
    case = ST01_FIXTURE["positive_cases"][2]
    expected = case["expected"]
    ctrl, ta, _ = _build_rollout_controller_for_tenant_a()
    transmissions: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="uad-e18-wp05-st01-upg-") as tmp_dir:
        source_root = Path(tmp_dir) / "source_tree"
        h.rollout_mod.populate_synthetic_source_tree(source_root)

        for src in ("boinc", "foldingathome"):
            ctrl.revoke(ta["tenant_id"], ta["device_id"], src)
            upg = ctrl.upgrade(
                ta["tenant_id"],
                ta["device_id"],
                src,
                target_version=case["upgrade_target_version"],
            )
            assert upg["consent_state_preserved"] == expected["consent_state_preserved"]
            assert upg["prompt_suppressed"] is expected["prompt_suppressed"]
            assert upg["jobs_launched"] == expected["jobs_launched"]

            res_after_upgrade = ctrl.evaluate_and_collect(
                ta["tenant_id"],
                ta["device_id"],
                src,
                source_root=source_root,
                transport_fn=transmissions.append,
                prompt_if_eligible=True,
            )
            assert res_after_upgrade["status"] == expected["post_upgrade_status"]
            assert res_after_upgrade["read_attempts"] == expected["read_attempts"]
            assert res_after_upgrade["transmission_attempts"] == expected["transmission_attempts"]
            assert res_after_upgrade["jobs_launched"] == expected["jobs_launched"]

            pause_res = ctrl.pause(ta["tenant_id"], ta["device_id"], src)
            assert pause_res["consent_state"] == expected["consent_state_preserved"]

            res_after_pause = ctrl.evaluate_and_collect(
                ta["tenant_id"],
                ta["device_id"],
                src,
                source_root=source_root,
                transport_fn=transmissions.append,
                prompt_if_eligible=True,
            )
            assert res_after_pause["status"] == expected["post_pause_status"]
            assert res_after_pause["read_attempts"] == 0
            assert res_after_pause["transmission_attempts"] == 0
            assert res_after_pause["jobs_launched"] == 0

    assert transmissions == []
    assert isolated_spies["socket_calls"] == []


def test_st01_pos04_fah_workload_consent_revocation_preserves_audit_trail(
    isolated_spies: dict[str, Any],
) -> None:
    case = ST01_FIXTURE["positive_cases"][3]
    expected = case["expected"]
    consent = h.fah_consent.WorkloadConsent()
    wid = case["workload_id"]
    owner = case["owner"]

    assert consent.policy(wid).value == expected["initial_policy"]
    assert consent.compute_authorized(wid) is False

    consent.request(wid, owner, expires_at="2026-06-01T00:00:00Z")
    assert consent.policy(wid).value == expected["initial_policy"]

    consent.confirm(wid, owner, granted_at=ST01_FIXTURE["tenants"]["tenant_a"]["revocation_journey"]["granted_at"])
    assert consent.policy(wid).value == expected["active_policy"]
    assert consent.compute_authorized(wid) is True

    revoked_ev = consent.revoke(wid, reason="user_revoked_passive_grant")
    assert revoked_ev.state.value == expected["revoked_state"]
    assert consent.compute_authorized(wid) is False
    assert consent.policy(wid).value == expected["revoked_policy"]
    assert consent.control_plane_calls == expected["control_plane_calls"]
    assert len(consent.audit_trail()) == expected["audit_trail_len"]
    assert [e.state.value for e in consent.audit_trail()] == ["pending", "active", "revoked"]
    assert isolated_spies["socket_calls"] == []


# ---------------------------------------------------------------------------
# 3. Fail-Closed Negative Controls (Parameterized from ST01 Fixture)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[nc["id"] for nc in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(
    control: dict[str, Any],
    isolated_spies: dict[str, Any],
) -> None:
    nc_id = control["id"]
    ta = ST01_FIXTURE["tenants"]["tenant_a"]
    tb = ST01_FIXTURE["tenants"]["tenant_b"]
    now_iso = ST01_FIXTURE["frozen_clock_utc"]
    now_epoch = ST01_FIXTURE["frozen_clock_epoch"]
    now_dt = datetime.fromtimestamp(now_epoch, tz=timezone.utc)
    policy_ver = ST01_FIXTURE["current_policy_version"]

    if nc_id == "nc_01_unconfirmed_revocation_rejected":
        ctrl, _ = _build_consent_controller_for_tenant_a()
        with pytest.raises(h.consent_mod.ConsentInterfaceValidationError) as exc_info:
            ctrl.revoke_consent("grant-synthetic-passive-tenant_a", confirmed=False)
        assert exc_info.value.code == control["expected_error_code"]
        assert ctrl.view()["items"][0]["status"] == control["expected_post_status"]

    elif nc_id == "nc_02_revoke_refused_consent_rejected":
        ctrl, _ = _build_consent_controller_for_tenant_a(with_active_grant=False)
        ctrl.deny_consent(
            grant_id="grant-synthetic-denied-alpha",
            purpose="passive_discovery",
            scope_type="device",
            selection_key=ta["selection_key"],
            device_label=ta["device_display_name"],
            source=ta["revocation_journey"]["source_metadata"],
        )
        with pytest.raises(h.consent_mod.ConsentInterfaceValidationError) as exc_info:
            ctrl.revoke_consent("grant-synthetic-denied-alpha", confirmed=True)
        assert exc_info.value.code == control["expected_error_code"]
        assert ctrl.view()["items"][0]["status"] == control["expected_post_status"]

    elif nc_id == "nc_03_revoke_unknown_grant_rejected":
        ctrl, _ = _build_consent_controller_for_tenant_a()
        with pytest.raises(h.consent_mod.ConsentInterfaceValidationError) as exc_info:
            ctrl.revoke_consent(control["grant_id"], confirmed=True)
        assert exc_info.value.code == control["expected_error_code"]

    elif nc_id == "nc_04_missing_write_scope_revocation_blocked":
        rec = h.consent_mod.ConsentRecord.from_dict(
            {
                "grant_id": "grant-synthetic-passive-tenant_a",
                "tenant_id": ta["tenant_id"],
                "purpose": "passive_discovery",
                "categories": ["hardware", "software"],
                "scope_type": "device",
                "selection_key": ta["selection_key"],
                "device_label": ta["device_display_name"],
                "policy_version": policy_ver,
                "recorded_decision": "granted",
                "effective_at": ta["revocation_journey"]["granted_at"],
                "source": ta["revocation_journey"]["source_metadata"],
            }
        )
        ctrl = h.consent_mod.ConsentInterfaceController(
            tenant_id=ta["tenant_id"],
            membership={"status": "active", "tenant_id": ta["tenant_id"]},
            scopes=set(control["scopes"]),
            current_policy_version=policy_ver,
            now=now_iso,
            records=[rec],
        )
        with pytest.raises(h.consent_mod.ConsentInterfaceSecurityError) as exc_info:
            ctrl.revoke_consent("grant-synthetic-passive-tenant_a", confirmed=True)
        assert exc_info.value.code == control["expected_error_code"]

    elif nc_id == "nc_05_cross_tenant_record_rejected_on_consent_view":
        foreign_rec = {
            "grant_id": "grant-synthetic-foreign-beta",
            "tenant_id": tb["tenant_id"],
            "purpose": "passive_discovery",
            "categories": ["hardware", "software"],
            "scope_type": "device",
            "selection_key": tb["selection_key"],
            "device_label": tb["device_display_name"],
            "policy_version": policy_ver,
            "recorded_decision": "granted",
            "effective_at": ta["revocation_journey"]["granted_at"],
            "source": ta["revocation_journey"]["source_metadata"],
        }
        ctrl = h.consent_mod.ConsentInterfaceController(
            tenant_id=ta["tenant_id"],
            membership={"status": "active", "tenant_id": ta["tenant_id"]},
            scopes={"consent:read"},
            current_policy_version=policy_ver,
            now=now_iso,
            records=[foreign_rec],
        )
        with pytest.raises(h.consent_mod.ConsentInterfaceSecurityError) as exc_info:
            ctrl.view()
        assert exc_info.value.code == control["expected_error_code"]

    elif nc_id == "nc_06_passive_grant_never_authorizes_workload_dispatch":
        ctrl, _ = _build_consent_controller_for_tenant_a()
        gate = h.consent_mod.evaluate_workload_dispatch_gate(
            ctrl.records,
            tenant_id=ta["tenant_id"],
            selection_key=ta["selection_key"],
            current_policy_version=policy_ver,
            now=now_dt,
        )
        assert gate["allowed"] is control["expected_allowed"]
        assert gate["reason"] == control["expected_reason"]

    elif nc_id == "nc_07_revoked_compute_grant_fails_dispatch_gate":
        ctrl, _ = _build_consent_controller_for_tenant_a(with_active_grant=False)
        ctrl.grant_consent(
            grant_id="grant-synthetic-compute-alpha",
            purpose="compute_participation",
            scope_type="device",
            selection_key=ta["selection_key"],
            device_label=ta["device_display_name"],
            source=ta["revocation_journey"]["source_metadata"],
            explicit_compute_opt_in=True,
        )
        ctrl.revoke_consent(
            "grant-synthetic-compute-alpha",
            confirmed=True,
            at=ta["revocation_journey"]["revoked_at"],
        )
        gate = h.consent_mod.evaluate_workload_dispatch_gate(
            ctrl.records,
            tenant_id=ta["tenant_id"],
            selection_key=ta["selection_key"],
            current_policy_version=policy_ver,
            now=now_dt,
        )
        assert gate["allowed"] is control["expected_allowed"]
        assert gate["reason"] == control["expected_reason"]

    elif nc_id == "nc_08_revoked_collector_blocks_compute_opt_in_and_stays_revoked":
        ctrl, _, _ = _build_rollout_controller_for_tenant_a()
        ctrl.revoke(ta["tenant_id"], ta["device_id"], "boinc")
        blocked = ctrl.grant_consent(
            ta["tenant_id"], ta["device_id"], "boinc", capability="compute_participation"
        )
        assert blocked["accepted"] is False
        assert blocked["status"] == control["expected_grant_status"]
        with tempfile.TemporaryDirectory(prefix="uad-e18-wp05-st01-nc08-") as tmp_dir:
            source_root = Path(tmp_dir) / "source_tree"
            h.rollout_mod.populate_synthetic_source_tree(source_root)
            collect = ctrl.evaluate_and_collect(
                ta["tenant_id"],
                ta["device_id"],
                "boinc",
                source_root=source_root,
                prompt_if_eligible=True,
            )
            assert collect["status"] == control["expected_collect_status"]
            assert collect["read_attempts"] == 0
            assert collect["jobs_launched"] == 0

    elif nc_id == "nc_09_cross_tenant_overview_observations_denied":
        overview_payload = {
            "tenant_id": ta["tenant_id"],
            "generated_at": now_iso,
            "sections": {
                "devices": {
                    "source": "inventory-api",
                    "refreshed_at": now_iso,
                    "status": "ok",
                    "count": 0,
                    "sources": {"reported": 1, "expected": 1},
                    "items": [],
                },
                "software_installs": {
                    "source": "software-inventory",
                    "refreshed_at": now_iso,
                    "status": "ok",
                    "count": 0,
                    "sources": {"reported": 1, "expected": 1},
                    "items": [],
                },
                "observations": {
                    "source": "observation-ingest",
                    "refreshed_at": now_iso,
                    "status": "ok",
                    "count": 1,
                    "sources": {"reported": 1, "expected": 1},
                    "items": [
                        {
                            "tenant_id": tb["tenant_id"],
                            "collector": "boinc",
                            "observed_at": ta["boinc"]["observed_at"],
                            "record_count": 1,
                        }
                    ],
                },
            },
        }
        view = h.overview_mod.build_overview(
            overview_payload, current_tenant_id=ta["tenant_id"], now=now_epoch
        )
        obs_sec = next(s for s in view["sections"] if s["section"] == "observations")
        assert obs_sec["status"] == control["expected_section_status"]
        assert obs_sec["reason"] == control["expected_section_reason"]
        assert obs_sec["count"] == control["expected_count"]
        assert obs_sec["items"] == []

    elif nc_id == "nc_10_installations_no_silent_removal_on_permission_loss":
        fah_cfg = ta["foldingathome"]
        payload = {
            "membership": {"status": "active", "tenant_id": ta["tenant_id"]},
            "device": {
                "selection_key": ta["selection_key"],
                "tenant_id": ta["tenant_id"],
                "device_id": ta["device_id"],
                "display_name": ta["device_display_name"],
                "platform": ta["platform"],
            },
            "sources": {
                "foldingathome": {
                    "status": "denied",
                    "refreshed_at": fah_cfg["ingested_at"],
                    "expected": True,
                    "permission_state": "revoked",
                    "reason": "collection_grant_revoked",
                }
            },
            "profiles": [
                {
                    "profile_kind": "system",
                    "profile_id": "system",
                    "label": "System profile",
                    "visibility": "denied",
                }
            ],
            "installations": [
                {
                    "installation_id": fah_cfg["installation_id"],
                    "tenant_id": ta["tenant_id"],
                    "device_id": ta["device_id"],
                    "profile_kind": "system",
                    "profile_id": "system",
                    "software": {
                        "name": fah_cfg["software_product"]["title"],
                        "publisher": fah_cfg["software_product"]["publisher_id"],
                        "bundle_id": None,
                        "purl": fah_cfg["software_product"]["purl"],
                        "package_manager": fah_cfg["software_product"]["package_manager"],
                    },
                    "sightings": [
                        {
                            "kind": "snapshot",
                            "at": fah_cfg["observed_at"],
                            "source": "foldingathome",
                            "source_namespace": "foldingathome",
                            "collector_version": fah_cfg["collector_version"],
                            "snapshot_id": fah_cfg["snapshot_id"],
                            "coverage": "complete",
                            "present": True,
                            "version": fah_cfg["software_product"]["version"],
                            "reason": None,
                        },
                        {
                            "kind": "snapshot",
                            "at": ta["revocation_journey"]["obs2_at"],
                            "source": "foldingathome",
                            "source_namespace": "foldingathome",
                            "collector_version": fah_cfg["collector_version"],
                            "snapshot_id": "40000000-0000-4000-8000-000000000999",
                            "coverage": "partial",
                            "present": False,
                            "version": None,
                            "reason": "permission_revoked",
                        },
                    ],
                }
            ],
        }
        view = h.installations_mod.build_installations_list(
            payload,
            path=f"/devices/{ta['selection_key']}/installations",
            current_tenant_id=ta["tenant_id"],
            now=now_epoch,
            scopes={"tenant:read"},
        )
        inst = view["content"]["installations"][0]
        assert inst["state"] == control["expected_state"]
        assert inst["uncertainty"]["removal_implied"] is control["expected_removal_implied"]
        assert control["expected_reason"] in inst["uncertainty"]["reasons"]

    elif nc_id == "nc_11_revoked_membership_denies_consent_and_installations":
        ctrl, _ = _build_consent_controller_for_tenant_a(
            membership_status="revoked",
            with_active_grant=False,
        )
        c_view = ctrl.view()
        assert c_view["access"]["allowed"] is False
        assert c_view["boundary"]["http_status"] == control["expected_http_status"]
        assert c_view["boundary"]["error_code"] == control["expected_error_code"]
        assert c_view["items"] == []

        inst_view = h.installations_mod.build_installations_list(
            {
                "membership": {"status": "revoked", "tenant_id": ta["tenant_id"]},
                "device": {
                    "selection_key": ta["selection_key"],
                    "tenant_id": ta["tenant_id"],
                    "device_id": ta["device_id"],
                    "display_name": ta["device_display_name"],
                    "platform": ta["platform"],
                },
                "sources": {},
                "profiles": [],
                "installations": [],
            },
            path=f"/devices/{ta['selection_key']}/installations",
            current_tenant_id=ta["tenant_id"],
            now=now_epoch,
            scopes={"tenant:read"},
        )
        assert inst_view["access"]["status"] == "denied"
        assert inst_view["access"]["code"] == "membership_revoked"
        assert inst_view["content"]["state"] == "denied"
        assert inst_view["content"]["device"] is None
        assert inst_view["content"]["installations"] == []

    elif nc_id == "nc_12_forbidden_catalog_collection_for_revocation":
        ctrl, _, _ = _build_rollout_controller_for_tenant_a()
        with tempfile.TemporaryDirectory(prefix="uad-e18-wp05-st01-nc12-") as tmp_dir:
            source_root = Path(tmp_dir) / "source_tree"
            h.rollout_mod.populate_synthetic_source_tree(source_root)
            for col in control["forbidden_collections"]:
                with pytest.raises(h.rollout_mod.RolloutBoundaryError):
                    ctrl.revoke(ta["tenant_id"], ta["device_id"], "boinc", collection=col)
                blocked = ctrl.evaluate_and_collect(
                    ta["tenant_id"],
                    ta["device_id"],
                    "boinc",
                    source_root=source_root,
                    collection=col,
                )
                assert blocked["status"] == control["expected_collect_status"]
                assert blocked["read_attempts"] == 0
                assert blocked["jobs_launched"] == 0

    else:
        raise AssertionError(f"Unhandled negative control id: {nc_id}")

    assert isolated_spies["socket_calls"] == []
    assert isolated_spies["recorder"].workload_start_counter == 0
    assert isolated_spies["recorder"].launch_calls == []
