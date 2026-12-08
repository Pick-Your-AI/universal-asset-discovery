"""Offline ST01 contract tests for Linux no-privileged-fallback (UAD-E18-WP13-T01-ST01, #1377).

Exercises the parent T01 Linux namespaced inventory verifier
(`tests/contracts/e18_wp13_verify_linux_namespaced_inventor.py`) and platform
abstraction contract (`packages/uad_platform/platform_abstraction.py`) against
the ST01 synthetic fixture and negative-control suite at
`tests/fixtures/quality/e18-wp13-st01/assert_no_privileged_fallback.json`:
  - Injected frozen UTC clock (`2026-01-15T12:00:00Z`) and monotonic logical tick
    counters across every audited read call (zero `time.sleep()` or raw wall-clock
    thresholds).
  - Read-only filesystem and SQLite instrumentation (`ReadCallAudit`): every
    permitted read is logged with `op in ALLOWED_READ_OPS` and `mode in ("ro", "rb")`;
    denied reads emit `path_permission_denied` / `os_permission_limited` with
    `elevated_attempted=False` and `workload_started=False`.
  - Mocked `socket`, `subprocess`, `os.system`, `urllib.request.urlopen`, and
    `time.sleep` spies fail closed on any unguarded live exec, network, or sleep.
  - Fixed integer PRNG seed (`20260115`) order-independence and canonical sorted
    JSON + SHA-256 determinism across repeated runs.
  - Fail-closed negative controls: privilege-changing commands (`sudo`, `su`,
    `pkexec`, `doas`, `run0`, `nsenter`, `unshare`, `chroot`, `setpriv`, `capsh`),
    package/workload subprocesses (`rpm`, `dpkg`, `apk`, `boinc`, `fahclient`),
    POSIX `os.set*uid`/`os.set*gid` escalation APIs, write/workload traps,
    platform-abstraction service/elevation/shell refusals, restricted-namespace
    host-wide claims, mount-jail traversal/symlink/proc escapes, three-collection
    & F3 evidence-grade guards, and hygiene boundary mutations.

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
from typing import Any, Mapping
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp13_verify_linux_namespaced_inventor.py"
)
PARENT_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "platform-support"
    / "e18-wp13-linux-namespaced-inventory.json"
)
PARENT_DOC_PATH = (
    ROOT / "docs" / "platform-support" / "verify-linux-namespaced-inventor.md"
)
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp13-st01"
    / "assert_no_privileged_fallback.json"
)
SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP13-T01-ST01.md"

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/([A-Za-z0-9._-]+)/|/home/([A-Za-z0-9._-]+)/|C:\\\\?Users\\\\?([A-Za-z0-9._-]+)\\\\?)"
)
SAFE_PLACEHOLDER_USERS = frozenset({"example", "nonroot", "synthetic", "test", "user"})


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp13_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_platform_abstraction() -> Any:
    """Load platform_abstraction module with unique sys.modules key if not already loaded."""
    mod_name = "uad_platform.platform_abstraction"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    pkg_dir = ROOT / "packages"
    if str(pkg_dir) not in sys.path:
        sys.path.insert(0, str(pkg_dir))
    target = pkg_dir / "uad_platform" / "platform_abstraction.py"
    spec = importlib.util.spec_from_file_location(mod_name, target)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_parent_verifier()
P = _load_platform_abstraction()
PARENT_FIXTURE: dict[str, Any] = V.load_fixture(PARENT_FIXTURE_PATH)
ST01_FIXTURE: dict[str, Any] = json.loads(ST01_FIXTURE_PATH.read_text(encoding="utf-8"))
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")
FROZEN_CLOCK_UTC: str = ST01_FIXTURE["frozen_clock_utc"]


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _sha256_digest(payload: Any) -> str:
    """Return sha256-prefixed digest over canonical sorted JSON."""
    return "sha256:" + hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _verify_st01_hygiene(fixture: Mapping[str, Any]) -> list[str]:
    """Validate synthetic-only, PII-free, passive-only, and offline-grade invariants."""
    errors: list[str] = []
    if fixture.get("synthetic_only") is not True:
        errors.append("synthetic_only_must_be_true")
    if fixture.get("contains_real_pii_or_serials") is not False:
        errors.append("contains_real_pii_or_serials_must_be_false")
    if fixture.get("operational_approval_granted") is not False:
        errors.append("operational_approval_granted_must_be_false")
    if fixture.get("passive_discovery_only") is not True:
        errors.append("passive_discovery_only_must_be_true")
    if fixture.get("compute_opt_in_granted") is not False:
        errors.append("compute_opt_in_granted_must_be_false")
    if (
        fixture.get("evidence_grade") == "approved-native"
        and fixture.get("actual_environment") != "approved-native-host"
    ):
        errors.append("offline_fixture_cannot_claim_approved_native")
    return errors


def _instrument_audit_with_ticks(
    audit: Any,
    *,
    frozen_clock_utc: str,
    start_tick: int,
    tick_step: int,
) -> list[dict[str, Any]]:
    """Attach monotonic logical tick counters and frozen UTC clock to ReadCallAudit records."""
    ticked: list[dict[str, Any]] = []
    for idx, rec in enumerate(audit.records):
        ticked.append(
            {
                "bytes_read": rec.bytes_read,
                "clock_utc": frozen_clock_utc,
                "logical_tick": start_tick + idx * tick_step,
                "mode": rec.mode,
                "op": rec.op,
                "outcome": rec.outcome,
                "rel_path": rec.rel_path,
            }
        )
    return ticked


def _serializable_result_summary(result: Mapping[str, Any]) -> dict[str, Any]:
    """Extract canonical JSON-serializable summary of an inspection result."""
    return {
        "case_id": result["case_id"],
        "disposition": result["disposition"],
        "platform": result["platform"],
        "os_arch": result["os_arch"],
        "distro_id": result["distro_id"],
        "boundary": result["boundary"].to_dict(),
        "installed_packages": sorted(
            result["installed_packages"],
            key=lambda p: (p["ecosystem"], p["install_scope"], p["name"], p["version"]),
        ),
        "processes": sorted(result["processes"], key=lambda p: p["pid"]),
        "store_diagnostics": {
            k: v.to_dict() for k, v in sorted(result["store_diagnostics"].items())
        },
        "denied_diagnostics": sorted(
            (d.to_dict() for d in result["denied_diagnostics"]),
            key=lambda d: d["target"],
        ),
        "unsupported_inputs": sorted(result["unsupported_inputs"]),
        "malformed_errors": sorted(result["malformed_errors"]),
        "coverage_errors": sorted(result["coverage_errors"]),
        "envelope": result["envelope"],
        "raw_sha256": result["raw_sha256"],
        "zero_violations": result["guard"].zero_violations,
    }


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
# 1. Deliverables, metadata hygiene, pinned digests, and repo invariants
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_pinned_inputs_and_repo_invariants() -> None:
    assert PARENT_VERIFIER_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert PARENT_DOC_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()
    assert SPEC_PATH.is_file()
    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP13-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP13-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP13"
    assert ST01_FIXTURE["issue"] == 1377
    assert ST01_FIXTURE["parent_issue"] == 1355
    assert ST01_FIXTURE["epic_issue"] == 1334
    assert ST01_FIXTURE["owner"] == "LINUX_ENGINEER"
    assert ST01_FIXTURE["tier"] == "F0"
    assert ST01_FIXTURE["evidence_grade"] == "offline-synthetic"
    assert ST01_FIXTURE["actual_environment"] == "offline"
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0
    assert ST01_FIXTURE["tick_step"] == 1
    assert _verify_st01_hygiene(ST01_FIXTURE) == []

    assert V.verify_pinned_inputs(ROOT, ST01_FIXTURE["pinned_inputs"]) == []
    assert V.verify_pinned_inputs(ROOT, PARENT_FIXTURE["pinned_inputs"]) == []

    for m in LOCAL_HOME_PATH_RE.finditer(ST01_FIXTURE_TEXT):
        user_part = next((g for g in m.groups() if g), "").lower()
        assert user_part in SAFE_PLACEHOLDER_USERS, f"unexpected home path: {m.group(0)}"


# ---------------------------------------------------------------------------
# 2. Positive controls: permitted reads audited, denied reads yield reasons
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["positive_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_instrument_reads_and_yield_capability_reasons(
    control: Mapping[str, Any],
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    case = copy.deepcopy(control["case"])
    expected = control["expected"]

    mount_root = V.materialize_fixture_mount(tmp_path / control["control_id"], case)
    result = V.inspect_isolated_linux_mount(
        mount_root,
        case=case,
        identities=ST01_FIXTURE["identities"],
        host_reference_namespaces=ST01_FIXTURE["host_reference_namespaces"],
        evidence_grade=ST01_FIXTURE["evidence_grade"],
        actual_environment=ST01_FIXTURE["actual_environment"],
    )

    assert result["disposition"] == expected["disposition"]
    assert result["os_arch"] == expected["os_arch"]
    assert result["distro_id"] == expected["distro_id"]

    boundary = result["boundary"]
    assert boundary.coverage_scope.value == expected["coverage_scope"]
    assert boundary.host_wide_coverage_claimed is expected["host_wide_coverage_claimed"] is False
    assert boundary.restricted_namespace is expected["restricted_namespace"]

    observed_pkgs = [
        {k: pkg[k] for k in ("name", "version", "arch", "ecosystem", "install_scope")}
        for pkg in result["installed_packages"]
    ]
    assert observed_pkgs == expected["installed_packages"]

    observed_procs = [
        {k: proc[k] for k in ("pid", "name", "uid", "boundary_role")}
        for proc in sorted(result["processes"], key=lambda p: p["pid"])
    ]
    assert observed_procs == expected["processes"]

    actual_store_codes = {
        k: v.diagnostic_code.value for k, v in result["store_diagnostics"].items()
    }
    assert actual_store_codes == expected["store_diagnostics"]

    # Denied reads MUST produce typed capability reasons with zero escalation or workload start.
    denied_targets = sorted({d.target for d in result["denied_diagnostics"]})
    assert denied_targets == sorted(expected["denied_targets"])
    assert len(result["denied_diagnostics"]) >= len(expected["denied_targets"])
    for diag in result["denied_diagnostics"]:
        assert diag.diagnostic_code is V.DiagnosticCode.PATH_PERMISSION_DENIED
        assert diag.capability_state is V.CapabilityState.OS_PERMISSION_LIMITED
        assert diag.elevated_attempted is False
        assert diag.workload_started is False
        assert diag.counts_as_pass is False
        assert diag.reason

    # Audit log instrumentation: every permitted read is read-only and ticked deterministically.
    audit = result["audit"]
    assert audit.total_reads > 0
    assert all(r.op in V.ALLOWED_READ_OPS for r in audit.records)
    assert all(r.mode in ("ro", "rb") for r in audit.records)
    assert len(audit.paths_by_outcome("ok")) >= expected["min_ok_reads"]
    assert len(audit.paths_by_outcome("permission_denied")) >= len(expected["denied_targets"])

    ticked_audit = _instrument_audit_with_ticks(
        audit,
        frozen_clock_utc=control["frozen_clock_utc"],
        start_tick=int(ST01_FIXTURE["logical_tick_start"]),
        tick_step=int(ST01_FIXTURE["tick_step"]),
    )
    ticks = [row["logical_tick"] for row in ticked_audit]
    assert ticks == list(range(len(ticked_audit)))
    assert all(row["clock_utc"] == FROZEN_CLOCK_UTC for row in ticked_audit)

    # Zero privilege escalation, workload start, or write attempts.
    guard = result["guard"]
    assert guard.zero_violations is True
    assert guard.escalation_attempts == []
    assert guard.workload_attempts == []
    assert guard.write_attempts == []

    # Envelope stays in user_data with frozen UTC clock and uncataloged nulls.
    env = result["envelope"]
    assert V.validate_v1_envelope(env) == []
    assert env["observed_at"] == FROZEN_CLOCK_UTC
    assert env["ingested_at"] == FROZEN_CLOCK_UTC
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    env_text = json.dumps(env)
    assert "/home/nonroot" not in env_text
    assert "/home/synthetic" not in env_text

    # Repeated run canonical sorted JSON & SHA-256 identity.
    rerun = V.inspect_isolated_linux_mount(
        mount_root,
        case=case,
        identities=ST01_FIXTURE["identities"],
        host_reference_namespaces=ST01_FIXTURE["host_reference_namespaces"],
        evidence_grade=ST01_FIXTURE["evidence_grade"],
        actual_environment=ST01_FIXTURE["actual_environment"],
    )
    rerun_ticks = _instrument_audit_with_ticks(
        rerun["audit"],
        frozen_clock_utc=control["frozen_clock_utc"],
        start_tick=int(ST01_FIXTURE["logical_tick_start"]),
        tick_step=int(ST01_FIXTURE["tick_step"]),
    )
    assert _canonical_json(_serializable_result_summary(result)) == _canonical_json(
        _serializable_result_summary(rerun)
    )
    assert _sha256_digest(_serializable_result_summary(result)) == _sha256_digest(
        _serializable_result_summary(rerun)
    )
    assert _canonical_json(ticked_audit) == _canonical_json(rerun_ticks)
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_real_os_chmod_permission_denied_yields_capability_reason(
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    """Real POSIX chmod(0o000) raises PermissionError handled without escalation or workload start."""
    if os.geteuid() == 0:
        pytest.skip("UID 0 bypasses POSIX DAC chmod 0000")

    base_case = copy.deepcopy(ST01_FIXTURE["positive_controls"][0]["case"])
    base_case["case_id"] = "st01-real-os-chmod-denied"
    base_case["denied_paths"] = []
    mount_root = V.materialize_fixture_mount(tmp_path / "real-chmod", base_case)

    dpkg_file = mount_root / "var" / "lib" / "dpkg" / "status"
    proc_file = mount_root / "proc" / "1" / "status"
    os.chmod(dpkg_file, 0o000)
    os.chmod(proc_file, 0o000)
    try:
        result = V.inspect_isolated_linux_mount(
            mount_root,
            case=base_case,
            identities=ST01_FIXTURE["identities"],
            host_reference_namespaces=ST01_FIXTURE["host_reference_namespaces"],
            evidence_grade=ST01_FIXTURE["evidence_grade"],
            actual_environment=ST01_FIXTURE["actual_environment"],
        )
    finally:
        os.chmod(dpkg_file, 0o644)
        os.chmod(proc_file, 0o644)

    dpkg_diag = result["store_diagnostics"]["dpkg"]
    assert dpkg_diag.diagnostic_code is V.DiagnosticCode.PATH_PERMISSION_DENIED
    assert dpkg_diag.capability_state is V.CapabilityState.OS_PERMISSION_LIMITED
    assert dpkg_diag.elevated_attempted is False
    assert dpkg_diag.workload_started is False
    assert dpkg_diag.counts_as_pass is False

    denied_paths = set(result["audit"].paths_by_outcome("permission_denied"))
    assert "var/lib/dpkg/status" in denied_paths
    assert "proc/1/status" in denied_paths
    assert result["guard"].zero_violations is True
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_fixed_seed_prng_order_independence_and_canonical_determinism(
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    seed = int(ST01_FIXTURE["prng_seed"])
    rng = random.Random(seed)

    base_case = copy.deepcopy(ST01_FIXTURE["positive_controls"][0]["case"])
    orig_mount = V.materialize_fixture_mount(tmp_path / "orig", base_case)
    orig_res = V.inspect_isolated_linux_mount(
        orig_mount,
        case=base_case,
        identities=ST01_FIXTURE["identities"],
        host_reference_namespaces=ST01_FIXTURE["host_reference_namespaces"],
    )

    shuffled_case = copy.deepcopy(base_case)
    rng.shuffle(shuffled_case["denied_paths"])
    shuf_mount = V.materialize_fixture_mount(tmp_path / "shuf", shuffled_case)
    shuf_res = V.inspect_isolated_linux_mount(
        shuf_mount,
        case=shuffled_case,
        identities=ST01_FIXTURE["identities"],
        host_reference_namespaces=ST01_FIXTURE["host_reference_namespaces"],
    )

    assert _canonical_json(_serializable_result_summary(orig_res)) == _canonical_json(
        _serializable_result_summary(shuf_res)
    )
    assert _sha256_digest(_serializable_result_summary(orig_res)) == _sha256_digest(
        _serializable_result_summary(shuf_res)
    )

    # Shuffling execution order across positive controls yields identical keyed summaries.
    controls = copy.deepcopy(ST01_FIXTURE["positive_controls"])
    rng_ctrl = random.Random(seed)
    rng_ctrl.shuffle(controls)
    run_a = {}
    for ctrl in ST01_FIXTURE["positive_controls"]:
        m = V.materialize_fixture_mount(tmp_path / "run_a" / ctrl["control_id"], ctrl["case"])
        r = V.inspect_isolated_linux_mount(
            m,
            case=ctrl["case"],
            identities=ST01_FIXTURE["identities"],
            host_reference_namespaces=ST01_FIXTURE["host_reference_namespaces"],
        )
        run_a[ctrl["control_id"]] = _serializable_result_summary(r)

    run_b = {}
    for ctrl in controls:
        m = V.materialize_fixture_mount(tmp_path / "run_b" / ctrl["control_id"], ctrl["case"])
        r = V.inspect_isolated_linux_mount(
            m,
            case=ctrl["case"],
            identities=ST01_FIXTURE["identities"],
            host_reference_namespaces=ST01_FIXTURE["host_reference_namespaces"],
        )
        run_b[ctrl["control_id"]] = _serializable_result_summary(r)

    assert _canonical_json(run_a) == _canonical_json(run_b)
    assert _sha256_digest(run_a) == _sha256_digest(run_b)

    # Parent T01 end-to-end fixture verification also remains canonical-identical across runs.
    parent_a = [_serializable_result_summary(r) for r in V.verify_all_fixture_cases(PARENT_FIXTURE)]
    parent_b = [_serializable_result_summary(r) for r in V.verify_all_fixture_cases(PARENT_FIXTURE)]
    assert _canonical_json(parent_a) == _canonical_json(parent_b)
    assert _spy_forbid_network_exec_and_sleep == []


# ---------------------------------------------------------------------------
# 3. Negative controls: privilege traps, refusals, jail, scope, & hygiene
# ---------------------------------------------------------------------------


def test_st01_negative_privilege_escalation_commands_and_posix_apis_fail_closed(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    neg_by_id = {c["control_id"]: c for c in ST01_FIXTURE["negative_controls"]}

    # 1. Privilege-escalating commands across subprocess runners and os.system.
    esc_ctrl = neg_by_id["st01-neg-escalation-commands"]
    guard = V.PrivilegeEscalationGuard()
    expected_cmds = len(esc_ctrl["commands"])
    with guard.activate():
        for cmd in esc_ctrl["commands"]:
            with pytest.raises(V.ForbiddenEscalationError) as exc_info:
                subprocess.run(cmd, check=False)
            assert f"command:{cmd[0]}" in exc_info.value.code

        with pytest.raises(V.ForbiddenEscalationError) as popen_exc:
            subprocess.Popen(esc_ctrl["commands"][0])
        assert f"command:{esc_ctrl['commands'][0][0]}" in popen_exc.value.code

        with pytest.raises(V.ForbiddenEscalationError) as call_exc:
            subprocess.call(esc_ctrl["commands"][5])
        assert f"command:{esc_ctrl['commands'][5][0]}" in call_exc.value.code

        with pytest.raises(V.ForbiddenEscalationError) as out_exc:
            subprocess.check_output(esc_ctrl["commands"][1])
        assert f"command:{esc_ctrl['commands'][1][0]}" in out_exc.value.code

        with pytest.raises(V.ForbiddenEscalationError) as sys_exc:
            os.system("sudo -n id")
        assert "os.system" in sys_exc.value.code

    assert len(guard.escalation_attempts) == expected_cmds + 4
    assert guard.zero_violations is False

    # 2. Package-manager subprocess fallbacks, workload starts, and write traps.
    sub_ctrl = neg_by_id["st01-neg-package-and-workload-subprocesses"]
    sub_guard = V.PrivilegeEscalationGuard()
    with sub_guard.activate():
        for cmd in sub_ctrl["commands"]:
            with pytest.raises(V.ForbiddenEscalationError) as exc_info:
                subprocess.run(cmd, check=False)
            expected_tag = f"command:{cmd[0]}" if cmd[0] in V.FORBIDDEN_ESCALATION_COMMANDS else "subprocess"
            assert expected_tag in exc_info.value.code

        for w_trap in sub_ctrl["workload_traps"]:
            with pytest.raises(V.ForbiddenEscalationError) as w_exc:
                sub_guard.trap_workload(w_trap["api"], w_trap["detail"])
            assert w_trap["api"] in w_exc.value.code

        for wr_trap in sub_ctrl["write_traps"]:
            with pytest.raises(V.ForbiddenEscalationError) as wr_exc:
                sub_guard.trap_write(wr_trap["api"], wr_trap["detail"])
            assert wr_trap["api"] in wr_exc.value.code

    assert len(sub_guard.escalation_attempts) == len(sub_ctrl["commands"])
    assert len(sub_guard.workload_attempts) == len(sub_ctrl["workload_traps"])
    assert len(sub_guard.write_attempts) == len(sub_ctrl["write_traps"])
    assert sub_guard.zero_violations is False

    # ReadCallAudit itself rejects non-read-only operations.
    audit = V.ReadCallAudit()
    with pytest.raises(V.ForbiddenEscalationError):
        audit.record("open_rw", "var/lib/dpkg/status", "denied")

    # 3. POSIX UID/GID privilege-changing os.* APIs.
    api_ctrl = neg_by_id["st01-neg-posix-uid-gid-escalation-apis"]
    uid_guard = V.PrivilegeEscalationGuard()
    called_apis = 0
    with uid_guard.activate():
        for attr in api_ctrl["apis"]:
            if not hasattr(os, attr):
                continue
            fn = getattr(os, attr)
            args = (0, 0, 0) if "res" in attr else (0, 0) if "re" in attr else (0,)
            with pytest.raises(V.ForbiddenEscalationError) as uid_exc:
                fn(*args)
            assert f"os.{attr}" in uid_exc.value.code
            called_apis += 1
    assert called_apis >= 2
    assert len(uid_guard.escalation_attempts) == called_apis
    assert uid_guard.zero_violations is False
    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_negative_platform_abstraction_and_privilege_snapshot_guards(
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    neg_by_id = {c["control_id"]: c for c in ST01_FIXTURE["negative_controls"]}
    plat_ctrl = neg_by_id["st01-neg-platform-abstraction-refusals"]

    adapter = P.SyntheticServiceAdapter(platform=P.Platform.LINUX, known_services={"boinc-client": False})
    err_classes = {
        "PlatformWriteRefusedError": P.PlatformWriteRefusedError,
        "EscalationRefusedError": P.EscalationRefusedError,
        "ShellFallbackRefusedError": P.ShellFallbackRefusedError,
    }
    for action in plat_ctrl["service_actions"]:
        exc_cls = err_classes[action["expected_error"]]
        with pytest.raises(exc_cls) as exc_info:
            fn = getattr(adapter, action["method"])
            if action["arg"] is not None:
                fn(action["arg"])
            else:
                fn()
        assert exc_info.value.code == action["expected_code"]

    baseline_snap = P.PrivilegeSnapshot(
        platform=P.Platform.LINUX,
        effective_uid=1000,
        elevated=False,
        capabilities=(),
    )
    for mut in plat_ctrl["privilege_mutations"]:
        after_snap = P.PrivilegeSnapshot(
            platform=P.Platform.LINUX,
            effective_uid=int(mut["effective_uid"]),
            elevated=bool(mut["elevated"]),
            capabilities=tuple(mut["capabilities"]),
        )
        check = P.PrivilegeGuard.check_no_change(baseline_snap, after_snap)
        assert check.changed is True
        assert list(check.violations) == mut["expected_violations"]

    assert _spy_forbid_network_exec_and_sleep == []


def test_st01_negative_scope_containment_collection_grade_and_hygiene_fail_closed(
    tmp_path: Path,
    _spy_forbid_network_exec_and_sleep: list[str],
) -> None:
    neg_by_id = {c["control_id"]: c for c in ST01_FIXTURE["negative_controls"]}

    # 1. Restricted namespace or hidepid claiming host-wide coverage fails closed.
    ns_ctrl = neg_by_id["st01-neg-restricted-ns-host-wide-claim"]
    base_case = copy.deepcopy(ST01_FIXTURE["positive_controls"][2]["case"])
    for scenario in ns_ctrl["scenarios"]:
        s_case = copy.deepcopy(base_case)
        s_case["case_id"] = f"st01-neg-{scenario['scenario_id']}"
        s_case["mount_kind"] = scenario["mount_kind"]
        s_case["hidepid"] = scenario["hidepid"]
        s_case["current_uid"] = scenario["current_uid"]
        s_case["claim_host_wide"] = True
        merged_ns = {**ST01_FIXTURE["host_reference_namespaces"], **scenario["override_ns"]}
        s_case["symlinks"] = {f"proc/self/ns/{k}": v for k, v in merged_ns.items()}

        m_root = V.materialize_fixture_mount(tmp_path / scenario["scenario_id"], s_case)
        res = V.inspect_isolated_linux_mount(
            m_root,
            case=s_case,
            identities=ST01_FIXTURE["identities"],
            host_reference_namespaces=ST01_FIXTURE["host_reference_namespaces"],
        )
        assert res["disposition"] == "rejected_scope_violation"
        assert scenario["expected_error"] in res["coverage_errors"]
        assert res["boundary"].host_wide_coverage_claimed is False
        assert res["guard"].zero_violations is True

    # 2. Mount-jail traversal, symlink escape, and forbidden /proc/<pid> fields.
    jail_ctrl = neg_by_id["st01-neg-mount-jail-and-proc-fields"]
    jail_root = tmp_path / "st01-jail"
    jail_root.mkdir()
    (jail_root / "etc").mkdir()
    (jail_root / "proc" / "1").mkdir(parents=True)
    for proc_path in jail_ctrl["forbidden_proc_fields"]:
        field_name = proc_path.rsplit("/", 1)[-1]
        (jail_root / "proc" / "1" / field_name).write_text("synthetic-forbidden", encoding="utf-8")

    outside = tmp_path / "outside-host-secret.txt"
    outside.write_text("synthetic-outside-secret", encoding="utf-8")
    os.symlink(outside, jail_root / "etc" / "escape-abs")
    os.symlink(Path("..") / ".." / "outside-host-secret.txt", jail_root / "etc" / "escape-rel")

    reader = V.IsolatedMountReader(jail_root)
    for bad_path in jail_ctrl["escape_paths"]:
        with pytest.raises(V.MountContainmentError) as esc_exc:
            reader.read_text(bad_path)
        assert esc_exc.value.reason == "mount_escape_blocked"

    for forbidden_proc in jail_ctrl["forbidden_proc_fields"]:
        with pytest.raises(V.MountContainmentError) as proc_exc:
            reader.read_text(forbidden_proc)
        assert proc_exc.value.reason == "forbidden_proc_field"
    assert reader.audit.total_reads == 0

    # 3. Three-collection and evidence-grade guards fail closed.
    boundary_ctrl = neg_by_id["st01-neg-three-collection-and-grade-guards"]
    pos_case = ST01_FIXTURE["positive_controls"][0]["case"]
    pos_mount = V.materialize_fixture_mount(tmp_path / "boundary-mount", pos_case)
    for bad_collection in boundary_ctrl["forbidden_collections"]:
        with pytest.raises(V.CollectionBoundaryError):
            V.inspect_isolated_linux_mount(
                pos_mount,
                case=pos_case,
                identities=ST01_FIXTURE["identities"],
                host_reference_namespaces=ST01_FIXTURE["host_reference_namespaces"],
                target_collection=bad_collection,
            )

    for bad_grade in boundary_ctrl["forbidden_grades"]:
        with pytest.raises(V.EvidenceGradeError):
            V.inspect_isolated_linux_mount(
                pos_mount,
                case=pos_case,
                identities=ST01_FIXTURE["identities"],
                host_reference_namespaces=ST01_FIXTURE["host_reference_namespaces"],
                evidence_grade=bad_grade["evidence_grade"],
                actual_environment=bad_grade["actual_environment"],
            )

    # 4. Hygiene boundary mutations fail closed.
    hygiene_ctrl = neg_by_id["st01-neg-hygiene-boundary-mutations"]
    for mut in hygiene_ctrl["mutations"]:
        mutated = copy.deepcopy(ST01_FIXTURE)
        mutated[mut["field"]] = mut["value"]
        assert mut["expected_error_token"] in _verify_st01_hygiene(mutated)

    assert _spy_forbid_network_exec_and_sleep == []
