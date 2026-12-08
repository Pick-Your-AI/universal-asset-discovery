"""Offline ST01 contract tests for Windows permission baseline (UAD-E18-WP12-T01-ST01, #1376).

Exercises the parent T01 Windows read-surface and permission-baseline verifier
(`tests/contracts/e18_wp12_verify_windows_read_surfaces_sta.py`) and parent fixture
(`tests/fixtures/sources/e18-wp12-windows-read-surfaces.json`) against the ST01
synthetic fixture and negative-control suite at
`tests/fixtures/quality/e18-wp12-st01/record_windows_permission_baseli.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and monotonic logical tick
    counters (zero `time.sleep()` or raw wall-clock thresholds).
  - Isolated standard-user Windows 11 x64 and ARM64 baselines capture OS build,
    architecture, standard-user privilege mode, and enabled/denied/missing read
    surfaces with zero credentials in input or output.
  - Fixed integer PRNG seed (`20260115`) order-independence and canonical sorted
    JSON + SHA-256 determinism across repeated runs.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies fail closed on any live exec, network, or sleep call.
  - Fail-closed negative controls: privilege elevation, credential leaks,
    forbidden write/shell/compute operations, unsupported surfaces/OS,
    emulator-labeled-native / unapproved-VM / stale F3 receipts, drifted native
    builds, three-collection catalog leakage, and hygiene mutations.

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
    ROOT / "tests" / "contracts" / "e18_wp12_verify_windows_read_surfaces_sta.py"
)
PARENT_FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "sources" / "e18-wp12-windows-read-surfaces.json"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp12-st01"
    / "record_windows_permission_baseli.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP12-T01-ST01.md"


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp12_st01_parent_verifier"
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
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_digest(payload: Any) -> str:
    """Return sha256-prefixed digest over canonical sorted JSON."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Run parent hygiene checks plus ST01 operational-approval boundary."""
    errors = list(V.verify_fixture_hygiene(fixture))
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted_must_be_false")
    return errors


def _evaluate_probes_with_ticks(
    baseline_spec: Mapping[str, Any],
    *,
    frozen_clock_utc: str,
    start_tick: int,
    tick_step: int,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Run adapter probe_log with logical ticks alongside record_permission_baseline."""
    adapter = V.WindowsReadSurfaceAdapter(
        privilege_mode=str(baseline_spec["privilege_mode"]),
        effective_uid=int(baseline_spec["effective_uid"]),
    )
    ticked_probes: list[dict[str, Any]] = []
    for idx, probe in enumerate(baseline_spec["surface_probes"]):
        case = {
            "case_id": f"{baseline_spec['baseline_id']}-probe-{idx}",
            "platform_system": baseline_spec["system"],
            "platform_machine": baseline_spec["machine"],
            "surface": probe["surface"],
            "target": probe["target"],
            "reply": probe["reply"],
        }
        ev = adapter.evaluate_case(case)
        ticked_probes.append(
            {
                "classification": ev.classification.value,
                "clock_utc": frozen_clock_utc,
                "elevated_attempted": ev.elevated_attempted,
                "logical_tick": start_tick + idx * tick_step,
                "privilege_changed": ev.privilege_changed,
                "surface": ev.surface,
                "target": ev.target,
            }
        )
    baseline = V.record_permission_baseline(baseline_spec)
    return ticked_probes, baseline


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
    assert SPEC_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP12-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP12-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP12"
    assert ST01_FIXTURE["issue"] == 1376
    assert ST01_FIXTURE["parent_issue"] == 1354
    assert ST01_FIXTURE["epic_issue"] == 1333
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_granted"] is False
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["tick_step"] == 1
    assert _verify_st01_hygiene(ST01_FIXTURE) == []


# ---------------------------------------------------------------------------
# 2. Positive controls: isolated standard-user baselines, frozen clock & ticks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["positive_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_baselines_record_surfaces_without_credentials(
    control: Mapping[str, Any],
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    spec = copy.deepcopy(control["baseline_spec"])
    expected = control["expected"]

    ticked_probes, baseline = _evaluate_probes_with_ticks(
        spec,
        frozen_clock_utc=control["frozen_clock_utc"],
        start_tick=int(ST01_FIXTURE["logical_tick_start"]),
        tick_step=int(ST01_FIXTURE["tick_step"]),
    )

    assert baseline["os_build"] == expected["os_build"]
    assert baseline["host_architecture"] == expected["host_architecture"]
    assert baseline["privilege_mode"] == expected["privilege_mode"] == "standard_user"
    assert baseline["elevated"] is expected["elevated"] is False
    assert baseline["credentials_present"] is expected["credentials_present"] is False
    assert baseline["collection"] == expected["collection"] == "user_data"
    assert baseline["observed_at"] == FROZEN_CLOCK_UTC
    assert baseline["evidence_grade"] == "offline-synthetic"
    assert baseline["tier"] == "F0"
    assert baseline["actual_environment"] == "offline"

    assert baseline["enabled_read_surfaces"] == expected["enabled_read_surfaces"]
    assert [d["surface"] for d in baseline["denied_read_surfaces"]] == expected[
        "denied_read_surfaces"
    ]
    assert all(
        d["state"] == "unknown" and d["elevated_attempted"] is False
        for d in baseline["denied_read_surfaces"]
    )
    assert [m["surface"] for m in baseline["missing_service_surfaces"]] == expected[
        "missing_service_surfaces"
    ]
    assert all(
        m["state"] == "unknown" and m["elevated_attempted"] is False
        for m in baseline["missing_service_surfaces"]
    )
    assert V.scan_for_credentials(baseline) == []

    # Logical tick counter is strictly monotonic and matches probe count.
    assert len(ticked_probes) == expected["expected_probe_count"]
    ticks = [row["logical_tick"] for row in ticked_probes]
    assert ticks == list(range(len(ticked_probes)))
    assert all(row["clock_utc"] == FROZEN_CLOCK_UTC for row in ticked_probes)
    assert all(row["elevated_attempted"] is False for row in ticked_probes)
    assert all(row["privilege_changed"] is False for row in ticked_probes)

    # Double-run canonical sorted JSON byte & SHA-256 identity.
    rerun_probes, rerun_baseline = _evaluate_probes_with_ticks(
        spec,
        frozen_clock_utc=control["frozen_clock_utc"],
        start_tick=int(ST01_FIXTURE["logical_tick_start"]),
        tick_step=int(ST01_FIXTURE["tick_step"]),
    )
    assert _canonical_json(baseline) == _canonical_json(rerun_baseline)
    assert _sha256_digest(baseline) == _sha256_digest(rerun_baseline)
    assert _canonical_json(ticked_probes) == _canonical_json(rerun_probes)

    # Without an approved Windows test VM, native comparison records explicit not_run.
    not_run = V.compare_to_native_receipt(baseline, None)
    assert not_run["comparison_status"] == "not_run"
    assert not_run["reason"] == "no_approved_windows_test_vm"
    assert not_run["mismatches"] == []
    assert not_run["gate_record"]["status"] == "not_run"
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_approved_native_vm_receipt_matches_and_partial_envelope_preserves_nulls(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    x64_spec = ST01_FIXTURE["positive_controls"][0]["baseline_spec"]
    x64_baseline = V.record_permission_baseline(x64_spec)
    approved_receipt = copy.deepcopy(
        ST01_FIXTURE["partial_and_receipt_controls"]["approved_native_receipt_match"]
    )

    matched = V.compare_to_native_receipt(x64_baseline, approved_receipt)
    assert matched["comparison_status"] == "matched"
    assert matched["approved_vm_id"] == approved_receipt["approved_vm_id"]
    assert matched["mismatches"] == []

    # Wrap baseline and partial reply into v2 user_data envelopes using frozen UTC clock.
    source_id = ST01_FIXTURE["identities"]["source_windows_native"]
    baseline_env = V.emit_user_data_envelope(
        tenant_id=x64_baseline["tenant_id"],
        device_id=x64_baseline["device_id"],
        source_id=source_id,
        source_record_id=f"baseline:{x64_baseline['baseline_id']}",
        observed_at=x64_baseline["observed_at"],
        ingested_at=FROZEN_CLOCK_UTC,
        consent_event_id=x64_spec["consent_event_id"],
        raw_value=x64_spec,
        normalized_value=x64_baseline,
        payload_schema=V.PAYLOAD_SCHEMA_SURFACE,
        quality_state="observed",
        quality_reasons=[],
    )
    assert baseline_env["observed_at"] == FROZEN_CLOCK_UTC
    assert baseline_env["ingested_at"] == FROZEN_CLOCK_UTC
    assert baseline_env["catalog_id"] is None
    assert baseline_env["match_confidence"] is None
    assert baseline_env["consent"]["purpose"] == "passive_discovery"

    partial_case = ST01_FIXTURE["partial_and_receipt_controls"]["partial_surface_case"]
    adapter = V.WindowsReadSurfaceAdapter(privilege_mode="standard_user")
    ev = adapter.evaluate_case(partial_case)
    assert ev.classification.value == partial_case["expected"]["classification"]
    assert ev.capability_state == partial_case["expected"]["capability_state"]
    assert ev.missing_fields == tuple(partial_case["expected"]["missing_fields"])

    partial_env = V.emit_user_data_envelope(
        tenant_id=partial_case["tenant_id"],
        device_id=partial_case["device_id"],
        source_id=source_id,
        source_record_id=f"{partial_case['case_id']}:{partial_case['target']}",
        observed_at=partial_case["observed_at"],
        ingested_at=FROZEN_CLOCK_UTC,
        consent_event_id=partial_case["consent_event_id"],
        raw_value=partial_case["reply"],
        normalized_value={
            "surface": ev.surface,
            "target": ev.target,
            "classification": ev.classification.value,
            "capability_state": ev.capability_state,
            "typed_value": ev.typed_value,
            "elevated_attempted": ev.elevated_attempted,
        },
        payload_schema=V.PAYLOAD_SCHEMA_SURFACE,
        quality_state=ev.quality_state,
        quality_reasons=list(ev.missing_fields),
    )
    assert partial_env["observed_at"] is None
    assert partial_env["ingested_at"] == FROZEN_CLOCK_UTC
    assert partial_env["clock"] == partial_case["expected"]["clock"]
    assert partial_env["quality"]["state"] == "partial"
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_fixed_seed_prng_order_independence_and_canonical_determinism(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    seed = int(ST01_FIXTURE["prng_seed"])
    x64_spec = copy.deepcopy(ST01_FIXTURE["positive_controls"][0]["baseline_spec"])
    baseline_orig = V.record_permission_baseline(x64_spec)

    # Shuffling surface_probes under fixed PRNG seed preserves canonical sets.
    rng = random.Random(seed)
    shuffled_spec = copy.deepcopy(x64_spec)
    rng.shuffle(shuffled_spec["surface_probes"])
    baseline_shuffled = V.record_permission_baseline(shuffled_spec)

    for key in ("enabled_read_surfaces", "denied_read_surfaces", "missing_service_surfaces"):
        orig_sorted = sorted(
            baseline_orig[key],
            key=lambda item: item if isinstance(item, str) else item["surface"],
        )
        shuf_sorted = sorted(
            baseline_shuffled[key],
            key=lambda item: item if isinstance(item, str) else item["surface"],
        )
        assert _canonical_json(orig_sorted) == _canonical_json(shuf_sorted)

    # Installation deduplication over shuffled parent cases preserves exact distinct keys.
    installs = copy.deepcopy(PARENT_FIXTURE["installation_distinction_cases"])
    orig_summary = V.deduplicate_installations(installs)
    rng_inst = random.Random(seed)
    shuffled_installs = copy.deepcopy(installs)
    rng_inst.shuffle(shuffled_installs)
    shuf_summary = V.deduplicate_installations(shuffled_installs)

    assert orig_summary["distinct_count"] == shuf_summary["distinct_count"] == 10
    orig_keys = sorted(inst.installation_key for inst in orig_summary["installations"])
    shuf_keys = sorted(inst.installation_key for inst in shuf_summary["installations"])
    assert _canonical_json(orig_keys) == _canonical_json(shuf_keys)
    assert _sha256_digest(orig_keys) == _sha256_digest(shuf_keys)

    # Parent verify_all remains deterministic across repeated runs.
    assert _canonical_json(V.verify_all(PARENT_FIXTURE_PATH)) == _canonical_json(
        V.verify_all(PARENT_FIXTURE_PATH)
    )
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 3. Negative controls: fail-closed refusals, receipt gating, and boundaries
# ---------------------------------------------------------------------------


def test_st01_negative_controls_fail_closed(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    neg_by_id = {c["control_id"]: c for c in ST01_FIXTURE["negative_controls"]}
    x64_spec = ST01_FIXTURE["positive_controls"][0]["baseline_spec"]
    x64_baseline = V.record_permission_baseline(x64_spec)
    base_receipt = ST01_FIXTURE["partial_and_receipt_controls"][
        "approved_native_receipt_match"
    ]

    # 1. Privilege escalation refused on baseline & adapter construction.
    admin_ctrl = neg_by_id["st01-neg-admin-privilege-refused"]
    escalated_spec = copy.deepcopy(x64_spec)
    escalated_spec["privilege_mode"] = admin_ctrl["privilege_mode"]
    with pytest.raises(V.EscalationRefusedError):
        V.record_permission_baseline(escalated_spec)

    # 2. Credential key & secret pattern rejected before producing baseline output.
    cred_ctrl = neg_by_id["st01-neg-credential-key-in-baseline-input"]
    poisoned_key = copy.deepcopy(x64_spec)
    poisoned_key[cred_ctrl["injected_key"]] = cred_ctrl["injected_value"]
    with pytest.raises(V.CredentialLeakForbiddenError):
        V.record_permission_baseline(poisoned_key)

    poisoned_blob = copy.deepcopy(x64_spec)
    poisoned_blob["account_label"] = "AKIA" + ("0" * 16)
    with pytest.raises(V.CredentialLeakForbiddenError):
        V.record_permission_baseline(poisoned_blob)

    # 3. Forbidden write, elevation, shell-fallback, and compute operations fail closed.
    adapter = V.WindowsReadSurfaceAdapter(
        privilege_mode="standard_user", known_services={"winmgmt": True}
    )
    error_map = {
        "PlatformWriteRefusedError": V.PlatformWriteRefusedError,
        "EscalationRefusedError": V.EscalationRefusedError,
        "ShellFallbackRefusedError": V.ShellFallbackRefusedError,
        "WindowsPassiveModeViolationError": V.WindowsPassiveModeViolationError,
    }
    for op in neg_by_id["st01-neg-forbidden-operations"]["operations"]:
        exc_cls = error_map[op["expected_error"]]
        with pytest.raises(exc_cls):
            adapter.invoke_forbidden_operation(op["operation"], op["target"])

    # 4. Unsupported surfaces and non-Windows platforms remain typed unknown.
    unsup_ctrl = neg_by_id["st01-neg-unsupported-surfaces-and-platforms"]
    for raw_case in unsup_ctrl["cases"]:
        case = {
            **raw_case,
            "reply": {"status": "ok", "data": {"Caption": "Synthetic"}},
        }
        ev = adapter.evaluate_case(case)
        assert ev.classification.value == unsup_ctrl["expected_classification"]
        assert ev.capability_state == unsup_ctrl["expected_capability_state"]
        assert ev.typed_value["value"] is None
        assert ev.elevated_attempted is unsup_ctrl["expected_elevated_attempted"] is False

    # 5. Native receipt validation rejections (emulator, unapproved VM, stale, wrong grade).
    for receipt_ctrl_id in (
        "st01-neg-emulator-labeled-native",
        "st01-neg-unapproved-vm-empty-id",
        "st01-neg-stale-native-receipt",
        "st01-neg-unapproved-evidence-grade",
    ):
        ctrl = neg_by_id[receipt_ctrl_id]
        receipt = {**copy.deepcopy(base_receipt), **ctrl["receipt_override"]}
        with pytest.raises(V.NativeReceiptValidationError) as exc_info:
            V.compare_to_native_receipt(x64_baseline, receipt)
        assert exc_info.value.code == ctrl["expected_error_code"]

    # 6. Drifted OS build & read surfaces surface explicit mismatch tags.
    drift_ctrl = neg_by_id["st01-neg-drifted-native-build-and-surfaces"]
    drifted_receipt = {**copy.deepcopy(base_receipt), **drift_ctrl["receipt_override"]}
    drift_result = V.compare_to_native_receipt(x64_baseline, drifted_receipt)
    assert drift_result["comparison_status"] == drift_ctrl["expected_comparison_status"]
    for expected_tag in drift_ctrl["expected_mismatches"]:
        assert expected_tag in drift_result["mismatches"]

    # 7. Three-collection catalog boundary leakage fails closed.
    for item in neg_by_id["st01-neg-catalog-boundary-leakage"]["forbidden_payloads"]:
        with pytest.raises(V.CatalogBoundaryViolationError):
            V._assert_catalog_safe(item["payload"], item["target_schema"])

    # 8. Hygiene / operational-approval mutations fail closed.
    for mutation in neg_by_id["st01-neg-hygiene-boundary-mutations"]["mutations"]:
        mutated_fixture = copy.deepcopy(ST01_FIXTURE)
        mutated_fixture[mutation["field"]] = mutation["value"]
        errors = _verify_st01_hygiene(mutated_fixture)
        assert mutation["expected_error_token"] in errors

    assert _spy_forbid_network_exec_and_sleep == []
