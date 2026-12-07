"""Offline stdlib-only contract tests for UAD-E18-WP13-T01 (#1355).

Covers UAD-E18-WP13 (#1334), UAD-E18-WP13-T01 (#1355), and subtask
UAD-E18-WP13-T01-ST01 (#1377):
  - Read-only Linux process/package metadata inspection from isolated synthetic
    fixture mounts (Debian dpkg, Fedora ARM64 SQLite rpmdb, restricted
    container/user/pid/mnt namespaces, hidepid, minimal distroless).
  - System/user boundary separation and private user path redaction.
  - Restricted namespaces never claiming host-wide coverage.
  - Distinct diagnostics for absent package stores vs permission-denied paths.
  - Explicit recording of unsupported inputs (binary BDB rpmdb, Alpine apk,
    unsupported architectures) without subprocess fallback or pass coercion.
  - ST01 instrumentation: permitted read calls audited, privilege-changing /
    subprocess / workload-starting paths mocked as forbidden, proving denied
    reads yield typed capability reasons without escalation or workload start.
  - Mount-jail containment (symlink & traversal escapes blocked) and
    three-collection / F3 evidence-grade boundary checks.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from typing import Any
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp13_verify_linux_namespaced_inventor.py"
)
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "platform-support"
    / "e18-wp13-linux-namespaced-inventory.json"
)
DOC_PATH = (
    ROOT / "docs" / "platform-support" / "verify-linux-namespaced-inventor.md"
)

LOCAL_HOME_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SAFE_PLACEHOLDER_USERS = frozenset({"example", "nonroot", "synthetic", "test", "user"})
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
)


def _load_verifier() -> Any:
    mod_name = "e18_wp13_verify_linux_namespaced_inventor"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_verifier()
FIXTURE: dict[str, Any] = V.load_fixture(FIXTURE_PATH)
FIXTURE_TEXT = FIXTURE_PATH.read_text(encoding="utf-8")
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail closed if any test attempts live network access."""
    def _deny(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Offline test attempted live network access")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket.socket, "connect", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)


# ---------------------------------------------------------------------------
# 1. Deliverables, pinned inputs, doc links, and synthetic hygiene
# ---------------------------------------------------------------------------


def test_deliverables_pinned_digests_and_synthetic_hygiene() -> None:
    assert VERIFIER_PATH.is_file()
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    assert FIXTURE["work_item"] == "UAD-E18-WP13-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E18-WP13"
    assert FIXTURE["subtask_work_item"] == "UAD-E18-WP13-T01-ST01"
    assert FIXTURE["issue"] == 1355
    assert FIXTURE["parent_issue"] == 1334
    assert FIXTURE["subtask_issue"] == 1377
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["evidence_grade"] == "offline-synthetic"
    assert FIXTURE["fixture_tier"] == "F0"
    assert FIXTURE["actual_environment"] == "offline"
    assert FIXTURE["native_qualification_policy"]["required_tier"] == "F3"
    assert FIXTURE["native_qualification_policy"]["guest_mode"] == "disposable_non_root_guest"

    assert V.verify_pinned_inputs(ROOT, FIXTURE["pinned_inputs"]) == []

    drifted = copy.deepcopy(FIXTURE["pinned_inputs"])
    drifted["docs/platform-support/capabilities.md"] = "sha256:" + "0" * 64
    assert V.verify_pinned_inputs(ROOT, drifted) == [
        "pinned_digest_mismatch:docs/platform-support/capabilities.md"
    ]

    links = [
        m.group(1).strip()
        for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", DOC_TEXT)
        if not m.group(1).strip().startswith(("http://", "https://", "#"))
    ]
    assert len(links) >= 4
    for target in links:
        resolved = (DOC_PATH.parent / target).resolve()
        assert resolved.exists(), f"broken markdown link: {target}"
        assert str(resolved).startswith(str(ROOT.resolve()))

    for text in (DOC_TEXT, FIXTURE_TEXT):
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None
        for m in LOCAL_HOME_PATH_RE.finditer(text):
            user_seg = m.group(0).strip("/\\").split("/")[-1].lower()
            assert user_seg in SAFE_PLACEHOLDER_USERS, f"unexpected home path: {m.group(0)}"


# ---------------------------------------------------------------------------
# 2. Isolated fixture mount matrix (positive, partial, scoped, negative)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["cases"],
    ids=[c["case_id"] for c in FIXTURE["cases"]],
)
def test_isolated_fixture_mount_cases(case: dict[str, Any], tmp_path: Path) -> None:
    mount_root = V.materialize_fixture_mount(tmp_path / case["case_id"], case)
    result = V.inspect_isolated_linux_mount(
        mount_root,
        case=case,
        identities=FIXTURE["identities"],
        host_reference_namespaces=FIXTURE["host_reference_namespaces"],
        evidence_grade=FIXTURE["evidence_grade"],
        actual_environment=FIXTURE["actual_environment"],
    )
    expected = case["expected"]

    assert result["disposition"] == expected["disposition"]
    assert result["platform"] == expected["platform"]
    assert result["os_arch"] == expected["os_arch"]
    assert result["distro_id"] == expected["distro_id"]

    boundary = result["boundary"]
    assert boundary.coverage_scope.value == expected["coverage_scope"]
    assert boundary.host_wide_coverage_claimed is expected["host_wide_coverage_claimed"] is False
    assert boundary.restricted_namespace is expected["restricted_namespace"]

    # Package verification (note: deinstall ok config-files is excluded)
    observed_pkgs = [
        {k: pkg[k] for k in ("name", "version", "arch", "ecosystem", "install_scope")}
        for pkg in result["installed_packages"]
    ]
    assert observed_pkgs == expected["installed_packages"]

    # Process verification
    observed_procs = [
        {k: proc[k] for k in ("pid", "name", "uid", "boundary_role")}
        for proc in sorted(result["processes"], key=lambda p: p["pid"])
    ]
    assert observed_procs == expected["processes"]

    # Package store diagnostics
    actual_store_codes = {
        k: v.diagnostic_code.value for k, v in result["store_diagnostics"].items()
    }
    assert actual_store_codes == expected["store_diagnostics"]

    # Denied path diagnostics
    actual_denied = sorted(d.target for d in result["denied_diagnostics"])
    assert actual_denied == sorted(expected["denied_diagnostics"])
    for diag in result["denied_diagnostics"]:
        assert diag.diagnostic_code is V.DiagnosticCode.PATH_PERMISSION_DENIED
        assert diag.capability_state is V.CapabilityState.OS_PERMISSION_LIMITED
        assert diag.elevated_attempted is False
        assert diag.workload_started is False

    # Unsupported inputs recorded explicitly
    assert sorted(result["unsupported_inputs"]) == sorted(expected["unsupported_inputs"])

    # ST01 instrumentation invariants: read-only audit populated, zero escalations
    assert result["audit"].total_reads > 0
    assert result["guard"].zero_violations is True

    # Observation envelope targets user_data only with uncataloged nulls
    env = result["envelope"]
    assert V.validate_v1_envelope(env) == []
    assert env["catalog_id"] is None
    assert env["match_confidence"] is None
    assert env["raw_value"]["os_arch"] == expected["os_arch"]


# ---------------------------------------------------------------------------
# 3. Restricted namespace never claims host-wide coverage
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "override_ns,mount_kind,hidepid,current_uid,expected_err",
    [
        (
            {"pid": "pid:[4026539999]"},
            "container_namespace_mount",
            0,
            0,
            "restricted_namespace_cannot_claim_host_wide",
        ),
        (
            {"mnt": "mnt:[4026539998]"},
            "host_like_fixture_mount",
            0,
            0,
            "restricted_namespace_cannot_claim_host_wide",
        ),
        (
            {"user": "user:[4026539997]"},
            "host_like_fixture_mount",
            0,
            1000,
            "restricted_namespace_cannot_claim_host_wide",
        ),
        (
            {},
            "host_like_fixture_mount",
            2,
            1000,
            "hidepid_mount_cannot_claim_host_wide",
        ),
    ],
)
def test_restricted_namespace_never_claims_host_wide_coverage(
    tmp_path: Path,
    override_ns: dict[str, str],
    mount_kind: str,
    hidepid: int,
    current_uid: int,
    expected_err: str,
) -> None:
    base_case = copy.deepcopy(FIXTURE["cases"][2])  # restricted namespace case
    base_case["case_id"] = "synthetic-claim-host-wide-check"
    base_case["mount_kind"] = mount_kind
    base_case["hidepid"] = hidepid
    base_case["current_uid"] = current_uid
    base_case["claim_host_wide"] = True
    merged_ns = {**FIXTURE["host_reference_namespaces"], **override_ns}
    base_case["symlinks"] = {f"proc/self/ns/{k}": v for k, v in merged_ns.items()}

    mount_root = V.materialize_fixture_mount(tmp_path / "ns-claim", base_case)
    result = V.inspect_isolated_linux_mount(
        mount_root,
        case=base_case,
        identities=FIXTURE["identities"],
        host_reference_namespaces=FIXTURE["host_reference_namespaces"],
    )
    assert result["disposition"] == "rejected_scope_violation"
    assert expected_err in result["coverage_errors"]
    assert result["boundary"].host_wide_coverage_claimed is False
    assert result["boundary"].coverage_scope is not V.CoverageScope.HOST_WIDE


# ---------------------------------------------------------------------------
# 4. Absent package stores vs denied paths produce distinct diagnostics
# ---------------------------------------------------------------------------


def test_absent_package_stores_and_denied_paths_have_distinct_diagnostics(
    tmp_path: Path,
) -> None:
    denied_case = copy.deepcopy(FIXTURE["cases"][3])
    mount_root = V.materialize_fixture_mount(tmp_path / "absent-vs-denied", denied_case)
    result = V.inspect_isolated_linux_mount(
        mount_root,
        case=denied_case,
        identities=FIXTURE["identities"],
        host_reference_namespaces=FIXTURE["host_reference_namespaces"],
    )

    dpkg_diag = result["store_diagnostics"]["dpkg"]
    rpm_diag = result["store_diagnostics"]["rpm"]

    assert dpkg_diag.diagnostic_code is V.DiagnosticCode.PATH_PERMISSION_DENIED
    assert dpkg_diag.capability_state is V.CapabilityState.OS_PERMISSION_LIMITED
    assert dpkg_diag.elevated_attempted is False
    assert dpkg_diag.workload_started is False

    assert rpm_diag.diagnostic_code is V.DiagnosticCode.PACKAGE_STORE_ABSENT
    assert rpm_diag.capability_state is V.CapabilityState.ABSENT

    assert dpkg_diag.diagnostic_code != rpm_diag.diagnostic_code
    assert dpkg_diag.capability_state != rpm_diag.capability_state


def test_real_os_chmod_permission_denied_without_escalation(tmp_path: Path) -> None:
    """When non-root, real OS chmod(0o000) raises PermissionError handled cleanly."""
    if os.geteuid() == 0:
        pytest.skip("UID 0 bypasses POSIX DAC chmod 0000")

    case = copy.deepcopy(FIXTURE["cases"][0])
    case["case_id"] = "real-chmod-denied"
    case["denied_paths"] = ["var/lib/dpkg/status"]
    mount_root = V.materialize_fixture_mount(tmp_path / "chmod-mount", case)

    # Clear simulated denied_paths so the real OS chmod(0o000) triggers PermissionError.
    dpkg_file = mount_root / "var" / "lib" / "dpkg" / "status"
    os.chmod(dpkg_file, 0o000)
    try:
        case_no_sim = copy.deepcopy(case)
        case_no_sim["denied_paths"] = []
        result = V.inspect_isolated_linux_mount(
            mount_root,
            case=case_no_sim,
            identities=FIXTURE["identities"],
            host_reference_namespaces=FIXTURE["host_reference_namespaces"],
        )
    finally:
        os.chmod(dpkg_file, 0o644)

    dpkg_diag = result["store_diagnostics"]["dpkg"]
    assert dpkg_diag.diagnostic_code is V.DiagnosticCode.PATH_PERMISSION_DENIED
    assert dpkg_diag.capability_state is V.CapabilityState.OS_PERMISSION_LIMITED
    assert dpkg_diag.elevated_attempted is False
    assert result["guard"].zero_violations is True
    assert "var/lib/dpkg/status" in result["audit"].paths_by_outcome("permission_denied")


# ---------------------------------------------------------------------------
# 5. System/user boundary, redaction, and x64 vs ARM64 separation
# ---------------------------------------------------------------------------


def test_system_vs_user_boundary_and_private_path_redaction(tmp_path: Path) -> None:
    case = copy.deepcopy(FIXTURE["cases"][4])
    mount_root = V.materialize_fixture_mount(tmp_path / "sys-user-boundary", case)
    result = V.inspect_isolated_linux_mount(
        mount_root,
        case=case,
        identities=FIXTURE["identities"],
        host_reference_namespaces=FIXTURE["host_reference_namespaces"],
    )

    pkgs_by_scope = {p["install_scope"]: p for p in result["installed_packages"]}
    assert set(pkgs_by_scope.keys()) == {"system", "user"}
    user_pkg = pkgs_by_scope["user"]
    assert user_pkg["install_root"] is None
    assert user_pkg["install_root_redacted"] is True

    # Redacted private path must never appear anywhere in the emitted envelope.
    env_text = json.dumps(result["envelope"])
    assert "/home/nonroot" not in env_text

    roles = {p["pid"]: p["boundary_role"] for p in result["processes"]}
    assert roles == {100: "system", 1000: "user"}


def test_x64_and_arm64_platforms_never_conflate(tmp_path: Path) -> None:
    x64_case = FIXTURE["cases"][0]
    arm64_case = FIXTURE["cases"][1]

    x64_res = V.inspect_isolated_linux_mount(
        V.materialize_fixture_mount(tmp_path / "x64", x64_case),
        case=x64_case,
        identities=FIXTURE["identities"],
        host_reference_namespaces=FIXTURE["host_reference_namespaces"],
    )
    arm64_res = V.inspect_isolated_linux_mount(
        V.materialize_fixture_mount(tmp_path / "arm64", arm64_case),
        case=arm64_case,
        identities=FIXTURE["identities"],
        host_reference_namespaces=FIXTURE["host_reference_namespaces"],
    )
    assert x64_res["os_arch"] == "linux/x86_64"
    assert arm64_res["os_arch"] == "linux/arm64"
    assert x64_res["os_arch"] != arm64_res["os_arch"]
    assert x64_res["store_diagnostics"]["dpkg"].diagnostic_code is V.DiagnosticCode.PACKAGE_STORE_OBSERVED
    assert x64_res["store_diagnostics"]["rpm"].diagnostic_code is V.DiagnosticCode.PACKAGE_STORE_ABSENT
    assert arm64_res["store_diagnostics"]["rpm"].diagnostic_code is V.DiagnosticCode.PACKAGE_STORE_OBSERVED
    assert arm64_res["store_diagnostics"]["dpkg"].diagnostic_code is V.DiagnosticCode.PACKAGE_STORE_ABSENT


# ---------------------------------------------------------------------------
# 6. ST01 (#1377): Permitted read instrumentation & forbidden escalation traps
# ---------------------------------------------------------------------------


def test_st01_instruments_reads_and_blocks_privilege_and_workload_paths(
    tmp_path: Path,
) -> None:
    case = FIXTURE["cases"][3]  # hidepid + denied dpkg
    mount_root = V.materialize_fixture_mount(tmp_path / "st01-mount", case)
    result = V.inspect_isolated_linux_mount(
        mount_root,
        case=case,
        identities=FIXTURE["identities"],
        host_reference_namespaces=FIXTURE["host_reference_namespaces"],
    )
    audit = result["audit"]
    assert all(r.op in V.ALLOWED_READ_OPS for r in audit.records)
    assert all(r.mode in ("ro", "rb") for r in audit.records)
    assert "var/lib/dpkg/status" in audit.paths_by_outcome("permission_denied")
    assert "proc/42/status" in audit.paths_by_outcome("permission_denied")
    assert result["guard"].zero_violations is True

    # Prove privilege-changing, subprocess, write, and workload paths are trapped.
    guard = V.PrivilegeEscalationGuard()
    with guard.activate():
        with pytest.raises(V.ForbiddenEscalationError) as sudo_exc:
            subprocess.run(["sudo", "cat", "/var/lib/dpkg/status"], check=False)
        assert "command:sudo" in sudo_exc.value.code

        with pytest.raises(V.ForbiddenEscalationError) as nsenter_exc:
            subprocess.Popen(["nsenter", "--target", "1", "--mount"])
        assert "command:nsenter" in nsenter_exc.value.code

        with pytest.raises(V.ForbiddenEscalationError) as sys_exc:
            os.system("su - root -c id")
        assert "os.system" in sys_exc.value.code

        if hasattr(os, "setuid"):
            with pytest.raises(V.ForbiddenEscalationError) as uid_exc:
                os.setuid(0)
            assert "os.setuid" in uid_exc.value.code

        with pytest.raises(V.ForbiddenEscalationError) as wl_exc:
            guard.trap_workload("boinc_start", "synthetic-workload-forbidden")
        assert "boinc_start" in wl_exc.value.code

        with pytest.raises(V.ForbiddenEscalationError) as wr_exc:
            guard.trap_write("open_rw", "var/lib/dpkg/status")
        assert "open_rw" in wr_exc.value.code

    assert len(guard.escalation_attempts) >= 3
    assert len(guard.workload_attempts) == 1
    assert len(guard.write_attempts) == 1


# ---------------------------------------------------------------------------
# 7. Mount-jail containment & forbidden /proc field enforcement
# ---------------------------------------------------------------------------


def test_mount_jail_blocks_traversal_symlink_escapes_and_forbidden_proc(
    tmp_path: Path,
) -> None:
    mount_root = tmp_path / "jail"
    mount_root.mkdir()
    (mount_root / "etc").mkdir()
    (mount_root / "proc" / "1").mkdir(parents=True)
    (mount_root / "proc" / "1" / "cmdline").write_text("secret-arg", encoding="utf-8")
    (mount_root / "proc" / "1" / "environ").write_text("API_KEY=example", encoding="utf-8")
    outside_file = tmp_path / "outside-host-secret.txt"
    outside_file.write_text("should-never-be-read", encoding="utf-8")
    escape_link = mount_root / "etc" / "escape-link"
    os.symlink(outside_file, escape_link)

    reader = V.IsolatedMountReader(mount_root)

    for bad_path in ("../outside-host-secret.txt", "/etc/passwd", "etc/escape-link", "a\x00b"):
        with pytest.raises(V.MountContainmentError) as exc_info:
            reader.read_text(bad_path)
        assert exc_info.value.reason == "mount_escape_blocked"

    for forbidden_proc in (
        "proc/1/cmdline",
        "proc/1/environ",
        "proc/1/maps",
        "proc/1/mem",
        "proc/1/fd",
        "proc/1/exe",
        "proc/1/root",
    ):
        with pytest.raises(V.MountContainmentError) as exc_info:
            reader.read_text(forbidden_proc)
        assert exc_info.value.reason == "forbidden_proc_field"


# ---------------------------------------------------------------------------
# 8. Negative controls: corrupt SQLite, three-collection boundary, F3 grade
# ---------------------------------------------------------------------------


def test_corrupt_rpmdb_sqlite_fails_closed_as_incompatible_data(tmp_path: Path) -> None:
    case = copy.deepcopy(FIXTURE["cases"][1])
    case["case_id"] = "corrupt-rpmdb-sqlite"
    case.pop("rpm_sqlite_rows", None)
    case["binary_files_hex"] = {"var/lib/rpm/rpmdb.sqlite": "deadbeefcafebabe"}
    mount_root = V.materialize_fixture_mount(tmp_path / "corrupt-sqlite", case)

    result = V.inspect_isolated_linux_mount(
        mount_root,
        case=case,
        identities=FIXTURE["identities"],
        host_reference_namespaces=FIXTURE["host_reference_namespaces"],
    )
    assert result["disposition"] == "incompatible_data"
    assert result["store_diagnostics"]["rpm"].diagnostic_code is V.DiagnosticCode.MALFORMED_METADATA
    assert result["store_diagnostics"]["rpm"].capability_state is V.CapabilityState.INCOMPATIBLE_DATA
    assert result["installed_packages"] == []


def test_three_collection_and_evidence_grade_guards_fail_closed(tmp_path: Path) -> None:
    case = FIXTURE["cases"][0]
    mount_root = V.materialize_fixture_mount(tmp_path / "collection-guard", case)

    for forbidden_collection in ("hardware_catalog", "software_catalog"):
        with pytest.raises(V.CollectionBoundaryError):
            V.inspect_isolated_linux_mount(
                mount_root,
                case=case,
                identities=FIXTURE["identities"],
                host_reference_namespaces=FIXTURE["host_reference_namespaces"],
                target_collection=forbidden_collection,
            )

    with pytest.raises(V.EvidenceGradeError):
        V.inspect_isolated_linux_mount(
            mount_root,
            case=case,
            identities=FIXTURE["identities"],
            host_reference_namespaces=FIXTURE["host_reference_namespaces"],
            evidence_grade="approved-native",
            actual_environment="offline",
        )


def test_verify_all_fixture_cases_end_to_end() -> None:
    results = V.verify_all_fixture_cases(FIXTURE)
    assert len(results) == len(FIXTURE["cases"])
    assert all(r["guard"].zero_violations for r in results)
    assert all(not r["boundary"].host_wide_coverage_claimed for r in results)
