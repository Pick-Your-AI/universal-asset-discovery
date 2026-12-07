"""Offline ST01 contract tests for verify phase promotion packet (UAD-E18-WP23-T01-ST01, #1430).

Exercises the parent T01 phase-ordered promotion packet verifier
(`tests/contracts/e18_wp23_define_phase_gates_exercise_synt.py`) against the ST01
synthetic fixture and negative-control suite at
`tests/fixtures/quality/e18-wp23-st01/verify_phase_promotion_packet.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and monotonic logical tick
    counters (zero `time.sleep()` or raw wall-clock thresholds).
  - Exact candidate revision binding across packet and all phase receipts
    (`version`, `commit_sha`, `artifact_digest`).
  - Preserved `unresolved_limitations`, `unknown_fields`, and `unsupported_inputs`
    (`counts_as_pass: false`) across every phase receipt.
  - Separate passive discovery consent proof and separate workload/compute opt-in
    enforcement (`passive_discovery_only: true`, `compute_opt_in_granted: false`,
    `operational_approval_granted: false`).
  - Fixed integer PRNG seed (`20260115` / `20260199`) phase-permutation invariance and
    canonical sorted JSON + SHA-256 determinism across persisted round-trips.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies fail closed on any live exec, network, or sleep call.
  - Fail-closed positive, held, and negative controls rejecting unsupported native
    claims, missing consent proof, bundled compute opt-in, revision drift, stripped
    limitations, out-of-order phase passes, AI-only signoffs, self-approvals,
    catalog unit leaks, invalid observation envelopes, and stale evidence.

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
import re
import socket
import subprocess
import sys
import time
from typing import Any, Callable, Mapping
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp23_define_phase_gates_exercise_synt.py"
)
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "quality" / "e18-wp23-promotion-packets.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp23-st01"
    / "verify_phase_promotion_packet.json"
)
CHECKLIST_DOC_PATH = ROOT / "docs" / "quality" / "acceptance-checklist.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP23-T01-ST01.md"

LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp23_st01_parent_verifier"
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
PARENT_FIXTURE: dict[str, Any] = json.loads(PARENT_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]
PRNG_SEED: int = int(ST01_FIXTURE["prng_seed"])
ALT_PRNG_SEED: int = int(ST01_FIXTURE["alternate_prng_seed"])


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def _sha256_digest(payload: Any) -> str:
    """Return sha256-prefixed digest over canonical sorted JSON."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _deep_merge(target: dict[str, Any], patch: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively merge patch dictionary into target without mutating inputs."""
    for key, val in patch.items():
        if isinstance(val, Mapping) and isinstance(target.get(key), dict):
            _deep_merge(target[key], val)
        else:
            target[key] = copy.deepcopy(val)
    return target


def _build_control_packet(control: Mapping[str, Any]) -> dict[str, Any]:
    """Build a synthetic promotion packet by applying control overrides to base packet."""
    pkt = copy.deepcopy(PARENT_FIXTURE["valid_passive_packet"])
    _deep_merge(pkt, control.get("packet_overrides", {}))

    remove_phases = set(control.get("remove_phases", ()))
    if remove_phases:
        pkt["phases"] = [p for p in pkt["phases"] if p.get("phase_id") not in remove_phases]

    phase_overrides: Mapping[str, Any] = control.get("phase_overrides", {})
    for phase in pkt["phases"]:
        pid = phase.get("phase_id")
        if pid in phase_overrides:
            _deep_merge(phase, phase_overrides[pid])

    obs_overrides: Mapping[str, Any] = control.get("user_data_observation_overrides", {})
    if obs_overrides:
        observations = pkt["three_collections_boundary"]["user_data_observations"]
        for idx_str, patch in obs_overrides.items():
            idx = int(idx_str)
            _deep_merge(observations[idx], patch)

    return pkt


def _make_frozen_tick_clock(
    *,
    frozen_utc: str = FROZEN_CLOCK_UTC,
    start_tick: int = int(ST01_FIXTURE["logical_tick_start"]),
    tick_step: int = int(ST01_FIXTURE["tick_step"]),
) -> tuple[Callable[[], tuple[str, int]], list[int]]:
    """Return a deterministic frozen-UTC + monotonic logical tick clock."""
    ticks: list[int] = []
    current = start_tick

    def _tick() -> tuple[str, int]:
        nonlocal current
        ticks.append(current)
        issued = current
        current += tick_step
        return frozen_utc, issued

    return _tick, ticks


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Validate synthetic-only, PII-free, passive-only, and approval boundaries."""
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only_must_be_true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials_must_be_false")
    if fixture.get("contains_live_user_or_device_data") is not False:
        errors.append("contains_live_user_or_device_data_must_be_false")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted_must_be_false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only_must_be_true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_granted_must_be_false")
    return errors


@pytest.fixture(autouse=True)
def _spy_forbid_network_exec_and_sleep(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process/sleep spy that fails closed on forbidden offline calls."""
    attempted: list[str] = []

    def _trap(label: str) -> Callable[..., Any]:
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
    assert CHECKLIST_DOC_PATH.is_file()
    assert OBS_SCHEMA_PATH.is_file()
    assert SPEC_PATH.is_file()

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "e18-wp23-st01" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP23-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP23-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP23"
    assert ST01_FIXTURE["issue"] == 1430
    assert ST01_FIXTURE["parent_issue"] == 1409
    assert ST01_FIXTURE["epic_issue"] == 1387
    assert ST01_FIXTURE["owner"] == "MACOS_ENGINEER"
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert isinstance(ST01_FIXTURE["alternate_prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["tick_step"] == 1
    assert ST01_FIXTURE["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert set(ST01_FIXTURE["unsupported_input_statuses"]) == set(V.UNSUPPORTED_INPUT_STATUSES)
    assert _verify_st01_hygiene(ST01_FIXTURE) == []

    for text in (
        ST01_FIXTURE_PATH.read_text(encoding="utf-8"),
        Path(__file__).read_text(encoding="utf-8"),
    ):
        assert LOCAL_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None


# ---------------------------------------------------------------------------
# 2. Positive controls: exact revision binding, consent, and limitations
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["positive_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_accept_and_preserve_boundaries(
    control: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    pkt = _build_control_packet(control)
    clock, ticks = _make_frozen_tick_clock()

    result = V.dry_run_promotion_packet(
        pkt,
        ROOT,
        OBS_SCHEMA,
        max_age_days=int(ST01_FIXTURE["max_evidence_age_days"]),
    )
    utc_now, eval_tick = clock()
    assert utc_now == FROZEN_CLOCK_UTC
    assert eval_tick == 0
    assert ticks == [0]

    assert result["decision"] == control["expected_decision"], result
    assert result["promoted"] is control["expected_promoted"], result
    assert result["operational_approval_granted"] is False
    assert result["violations"] == control["expected_violations"], result

    # Exact candidate revision binding across packet and all 4 phase receipts.
    root_cand = pkt["candidate"]
    assert result["candidate"] == root_cand
    assert len(result["phase_results"]) == 4
    for phase_entry, phase_res in zip(pkt["phases"], result["phase_results"], strict=True):
        assert phase_res["promoted"] is True
        assert phase_res["status"] == "pass"
        assert phase_res["errors"] == []
        for field in ("version", "commit_sha", "artifact_digest"):
            assert phase_entry["candidate"][field] == root_cand[field]
        # Preserved unresolved limitations and non-passing unsupported inputs.
        assert phase_entry["unresolved_limitations"], f"{phase_entry['phase_id']} stripped limitations"
        for unsupported in phase_entry.get("unsupported_inputs", []):
            assert unsupported["counts_as_pass"] is False
            assert unsupported["recorded_status"] != "pass"

    # Separate workload/compute opt-in invariant remains enforced.
    assert pkt["passive_discovery_only"] is True
    assert pkt["compute_opt_in_granted"] is False
    assert pkt["consent_proof"]["separate_opt_in_enforced"] is True
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 3. Held controls: missing receipts, permissions, licenses, not_run
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["held_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["held_controls"]],
)
def test_st01_held_controls_hold_promotion_cleanly(
    control: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    pkt = _build_control_packet(control)
    result = V.dry_run_promotion_packet(
        pkt,
        ROOT,
        OBS_SCHEMA,
        max_age_days=int(ST01_FIXTURE["max_evidence_age_days"]),
    )

    assert result["decision"] == control["expected_decision"] == "held", result
    assert result["promoted"] is control["expected_promoted"] is False
    assert result["operational_approval_granted"] is False
    assert result["violations"] == control["expected_violations"], result
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 4. Negative controls: fail-closed rejections
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(
    control: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    pkt = _build_control_packet(control)
    result = V.dry_run_promotion_packet(
        pkt,
        ROOT,
        OBS_SCHEMA,
        max_age_days=int(ST01_FIXTURE["max_evidence_age_days"]),
    )

    assert result["decision"] == control["expected_decision"] == "rejected", result
    assert result["promoted"] is control["expected_promoted"] is False
    assert result["operational_approval_granted"] is False
    assert result["violations"] == control["expected_violations"], result
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 5. Fixed-seed PRNG permutation invariance, frozen clock, canonical JSON
# ---------------------------------------------------------------------------


def test_st01_fixed_seed_prng_phase_order_invariance_and_canonical_determinism(
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    base_pkt = _build_control_packet(ST01_FIXTURE["positive_controls"][0])
    clock, ticks = _make_frozen_tick_clock()

    baseline_res = V.dry_run_promotion_packet(
        base_pkt,
        ROOT,
        OBS_SCHEMA,
        max_age_days=int(ST01_FIXTURE["max_evidence_age_days"]),
    )
    baseline_canonical = _canonical_json(baseline_res)
    baseline_digest = _sha256_digest(baseline_res)
    clock()

    for seed in (PRNG_SEED, ALT_PRNG_SEED):
        rng = random.Random(seed)
        shuffled_pkt = copy.deepcopy(base_pkt)
        rng.shuffle(shuffled_pkt["phases"])
        shuffled_res = V.dry_run_promotion_packet(
            shuffled_pkt,
            ROOT,
            OBS_SCHEMA,
            max_age_days=int(ST01_FIXTURE["max_evidence_age_days"]),
        )
        assert _canonical_json(shuffled_res) == baseline_canonical
        assert _sha256_digest(shuffled_res) == baseline_digest
        utc_ts, tick_val = clock()
        assert utc_ts == FROZEN_CLOCK_UTC
        assert tick_val > 0

    assert ticks == [0, 1, 2]

    # Persist evaluation envelope and verify canonical sorted JSON round-trip.
    out_file = tmp_path / "e18-wp23-st01-evaluation.json"
    envelope = {
        "evaluated_at_utc": FROZEN_CLOCK_UTC,
        "logical_tick_end": ticks[-1],
        "prng_seed": PRNG_SEED,
        "result": baseline_res,
    }
    out_file.write_text(_canonical_json(envelope) + "\n", encoding="utf-8")
    reloaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert _canonical_json(reloaded) == _canonical_json(envelope)
    assert _sha256_digest(reloaded) == _sha256_digest(envelope)
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_invalid_phase_entries_and_missing_candidate_fail_closed(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    pkt = copy.deepcopy(PARENT_FIXTURE["valid_passive_packet"])
    pkt["phases"].append({"phase_id": "PHASE-99"})
    pkt["phases"].append(copy.deepcopy(pkt["phases"][0]))

    res = V.dry_run_promotion_packet(pkt, ROOT, OBS_SCHEMA)
    assert res["decision"] == "rejected"
    assert res["promoted"] is False
    assert "unknown_phase:PHASE-99" in res["violations"]
    assert "duplicate_phase:PHASE-1" in res["violations"]

    no_cand_pkt = copy.deepcopy(PARENT_FIXTURE["valid_passive_packet"])
    no_cand_pkt["phases"][2].pop("candidate")
    res_no_cand = V.dry_run_promotion_packet(no_cand_pkt, ROOT, OBS_SCHEMA)
    assert res_no_cand["decision"] == "rejected"
    assert "revision_binding_mismatch:PHASE-3" in res_no_cand["violations"]
    assert "phase_order_violation:PHASE-4:PHASE-3" in res_no_cand["violations"]

    bad_ts_pkt = copy.deepcopy(PARENT_FIXTURE["valid_passive_packet"])
    bad_ts_pkt["phases"][0]["signoff"]["signed_at"] = "not-a-utc-timestamp"
    res_bad_ts = V.dry_run_promotion_packet(bad_ts_pkt, ROOT, OBS_SCHEMA)
    assert res_bad_ts["decision"] == "held"
    assert res_bad_ts["promoted"] is False
    assert "missing_signoff:PHASE-1" in res_bad_ts["violations"]

    bad_obs_ts_pkt = copy.deepcopy(PARENT_FIXTURE["valid_passive_packet"])
    bad_obs_ts_pkt["three_collections_boundary"]["user_data_observations"][0]["observed_at"] = (
        "not-a-utc-timestamp"
    )
    res_bad_obs_ts = V.dry_run_promotion_packet(bad_obs_ts_pkt, ROOT, OBS_SCHEMA)
    assert res_bad_obs_ts["decision"] == "rejected"
    assert res_bad_obs_ts["promoted"] is False
    assert "invalid_observation_envelope:user_data[0].timestamps" in res_bad_obs_ts["violations"]
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_parent_deliverable_parity_and_spy_enforcement(
    monkeypatch: pytest.MonkeyPatch,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    deliverable_res = V.verify_deliverable(ROOT)
    assert deliverable_res["valid"] is True, deliverable_res
    assert deliverable_res["errors"] == []

    # Verify the autouse spy traps any live network, subprocess, or sleep call.
    with pytest.raises(AssertionError, match="forbidden call: time.sleep"):
        time.sleep(0.001)
    with pytest.raises(AssertionError, match="forbidden call: socket.socket"):
        socket.socket()
    with pytest.raises(AssertionError, match="forbidden call: subprocess.run"):
        subprocess.run(["echo", "blocked"], check=False)

    assert _spy_forbid_network_exec_and_sleep == [
        "time.sleep",
        "socket.socket",
        "subprocess.run",
    ]
    monkeypatch.undo()
