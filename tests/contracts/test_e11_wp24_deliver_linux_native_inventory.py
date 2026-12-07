"""Offline contract tests for UAD-E11-WP24-T01 (#847): Linux native inventory.

Exercises the permission-aware Linux native inventory adapter for Linux x86-64
and Linux ARM64 across rootless hosts and namespace-isolated containers using
approved read-only cpuinfo/sysfs and package sources, retaining observed,
denied, unavailable, and missing-field states, plus conflicting, unauthorized,
passive-violation, three-collection isolation, and documentation sync checks.

Python 3.12+ standard library + pytest only; 100% offline.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from types import ModuleType
from typing import Any
import unicodedata
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
LINUX_DIR = ROOT / "collectors" / "linux" / "native"
POLICY_PATH = LINUX_DIR / "e11_wp24_linux_policy.py"
ADAPTER_PATH = LINUX_DIR / "e11_wp24_linux_adapter.py"
FIXTURES_PATH = LINUX_DIR / "e11_wp24_linux_fixtures.json"
WP_DOC_PATH = ROOT / "docs" / "work-packages" / "UAD-E11-WP24.md"
SUPPORT_DOC_PATH = ROOT / "docs" / "platform-support" / "deliver-linux-native-inventory.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"


def _load_module(name: str, path: Path) -> ModuleType:
    """Load a module via spec_from_file_location, registering sys.modules first."""
    existing = sys.modules.get(name)
    if existing is not None and getattr(existing, "__file__", None) == str(path):
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot create module spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


POLICY = _load_module("e11_wp24_linux_policy", POLICY_PATH)
ADAPTER = _load_module("e11_wp24_linux_adapter", ADAPTER_PATH)
FIXTURE: dict[str, Any] = ADAPTER.load_fixture(FIXTURES_PATH)
OBS_SCHEMA: dict[str, Any] = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))

_UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")


def _case_by_id(case_id: str) -> dict[str, Any]:
    return copy.deepcopy(next(c for c in FIXTURE["cases"] if c["case_id"] == case_id))


def _extract_doc_block(text: str, name: str) -> str:
    begin, end = f"<!-- BEGIN {name} -->", f"<!-- END {name} -->"
    assert text.count(begin) == 1 and text.count(end) == 1, name
    return text.split(begin, 1)[1].split(end, 1)[0].strip("\n")


def _assert_matches_v1_schema(obs: dict[str, Any], schema: dict[str, Any]) -> None:
    assert set(schema["required"]) <= set(obs)
    assert set(obs) <= set(schema["properties"])
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert isinstance(obs[uuid_field], str)
        assert _UUID_RE.fullmatch(obs[uuid_field]), uuid_field
    assert 1 <= len(obs["source_record_id"]) <= 256
    assert obs["schema_version"] == "1.0.0"
    assert isinstance(obs["collector_version"], str) and obs["collector_version"]
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    quality = obs["quality"]
    assert set(quality) <= {"state", "reasons"}
    assert quality["state"] in ("observed", "partial", "unknown", "conflicting")
    assert isinstance(quality["reasons"], list) and len(quality["reasons"]) >= 1


@pytest.fixture(autouse=True)
def _block_network_and_subprocesses(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Fail closed if any offline test path attempts network or subprocess I/O."""
    attempted: list[str] = []

    def _deny(label: str):
        def _blocked(*_args: Any, **_kwargs: Any) -> None:
            attempted.append(label)
            raise AssertionError(f"Offline test attempted forbidden call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _deny(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _deny("os.system"))
    monkeypatch.setattr(socket, "create_connection", _deny("socket.create_connection"))
    monkeypatch.setattr(socket.socket, "connect", _deny("socket.socket.connect"))
    monkeypatch.setattr(urllib.request, "urlopen", _deny("urllib.request.urlopen"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Offline hygiene, repo boundaries, and doc synchronization
# ---------------------------------------------------------------------------


def test_repo_layout_and_zero_network_subprocess_imports() -> None:
    assert not (ROOT / "db").exists()
    for leaf in (
        ROOT / "collectors" / "linux",
        LINUX_DIR,
        ROOT / "docs" / "work-packages",
        ROOT / "docs" / "platform-support",
        ROOT / "tests" / "contracts",
    ):
        assert not (leaf / "__init__.py").exists(), f"forbidden __init__.py in {leaf}"

    forbidden = {
        "socket",
        "urllib",
        "http",
        "subprocess",
        "ssl",
        "ftplib",
        "poplib",
        "imaplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
    }
    for path in (POLICY_PATH, ADAPTER_PATH):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".", 1)[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".", 1)[0])
        assert not (imported & forbidden), (path.name, imported & forbidden)


def test_fixture_bundle_is_synthetic_and_secret_clean() -> None:
    assert FIXTURE["work_item"] == "UAD-E11-WP24-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E11-WP24"
    assert FIXTURE["issue"] == 847
    assert FIXTURE["parent_issue"] == 827
    assert FIXTURE["synthetic"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["passive_discovery_only"] is True
    assert FIXTURE["compute_opt_in_granted"] is False

    raw = FIXTURES_PATH.read_text(encoding="utf-8")
    assert "-----BEGIN " not in raw
    assert not re.search(r"AKIA[0-9A-Z]{16}", raw)
    assert not re.search(r"gh[pousr]_[A-Za-z0-9]{20,}", raw)
    assert not re.search(r"AIza[0-9A-Za-z_-]{20,}", raw)


def test_docs_tables_pinned_digests_and_platform_matrix_honesty() -> None:
    wp_text = WP_DOC_PATH.read_text(encoding="utf-8")
    support_text = SUPPORT_DOC_PATH.read_text(encoding="utf-8")

    assert "UAD-E11-WP24" in wp_text
    assert "UAD-E11-WP24-T01" in wp_text
    assert "linux-x64-rootless-positive" in wp_text
    assert "linux-arm64-rootless-positive" in wp_text
    assert "linux-x64-container-rootless-positive" in wp_text

    assert "UAD-E11-WP24-T01" in support_text
    for key, url in POLICY.PINNED_REFERENCES.items():
        assert key in support_text
        assert url in support_text

    assert _extract_doc_block(support_text, "ARCHITECTURE POLICY TABLE") == (
        POLICY.render_architecture_policy_table()
    )
    assert _extract_doc_block(support_text, "PROVIDER POLICY TABLE") == (
        POLICY.render_provider_policy_table()
    )
    assert _extract_doc_block(support_text, "CASE MATRIX TABLE") == (
        ADAPTER.render_case_matrix_table(FIXTURE)
    )

    digest_matches = re.findall(
        r"\|\s*\[`([^`]+)`\]\([^)]+\)\s*\|[^|]+\|\s*`(sha256:[0-9a-f]{64})`\s*\|",
        support_text,
    )
    assert len(digest_matches) >= 7
    for rel_path, expected_digest in digest_matches:
        actual = "sha256:" + hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
        assert actual == expected_digest, rel_path

    # Neither Linux x86-64 nor Linux ARM64 is promoted in platform-matrix.yaml.
    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    linux_rows = {
        row["platform"]: row
        for row in matrix["platforms"]
        if row["platform"] in ("Linux x86-64", "Linux ARM64")
    }
    assert set(linux_rows) == {"Linux x86-64", "Linux ARM64"}
    for name, row in linux_rows.items():
        assert row["status"] == "not-yet-verified", name
        assert row["evidence"] is None, name


# ---------------------------------------------------------------------------
# 2. Positive cases defined in docs/work-packages/UAD-E11-WP24.md
# ---------------------------------------------------------------------------


def test_positive_linux_x64_rootless_correlation(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("linux-x64-rootless-positive")
    res = ADAPTER.correlate_linux_native_inventory(case)

    assert res["status"] == "partial"
    assert res["counts_as_pass"] is True
    assert res["errors"] == []

    sys_info = res["correlated_system"]
    assert sys_info["host_profile"] == "linux-x86_64"
    assert sys_info["platform_matrix_name"] == "Linux x86-64"
    assert sys_info["os_arch"] == "linux/x86-64"
    assert sys_info["host_architecture"] == "x86_64"
    assert sys_info["privilege_mode"] == "rootless"
    assert sys_info["elevated"] is False
    assert sys_info["in_container"] is False
    assert sys_info["coverage_scope"] == "unprivileged_host_mount"
    assert sys_info["host_wide_coverage_claimed"] is False
    assert sys_info["cpu_vendor_id"] == "AuthenticAMD"
    assert sys_info["physical_cores"] == 8
    assert sys_info["logical_processors"] == 16

    # Observed, denied, and unavailable providers are all explicitly retained.
    assert "proc_cpuinfo:/proc/cpuinfo" in sys_info["observed_providers"]
    assert "os_release:/etc/os-release" in sys_info["observed_providers"]
    assert "uname_kernel:uname" in sys_info["observed_providers"]
    assert sys_info["denied_providers"] == ["sysfs_dmi:/sys/class/dmi/id"]
    assert sys_info["unavailable_providers"] == [
        "sysfs_device_tree:/sys/firmware/devicetree/base",
        "rpm_sqlite:/var/lib/rpm/rpmdb.sqlite",
    ]

    unresolved_keys = {(u["provider"], u["target"], u["state"]) for u in res["unresolved_inputs"]}
    assert ("sysfs_dmi", "/sys/class/dmi/id", "denied") in unresolved_keys
    assert ("sysfs_device_tree", "/sys/firmware/devicetree/base", "unavailable") in unresolved_keys
    assert ("rpm_sqlite", "/var/lib/rpm/rpmdb.sqlite", "unavailable") in unresolved_keys

    # Packages keep native, i386 compat, arch-neutral, and user-scope entries distinct.
    pkgs = res["correlated_packages"]
    assert len(pkgs) == 5
    legacy_pkg = next(p for p in pkgs if p["package_id"] == "example-legacy-lib")
    assert legacy_pkg["canonical_architecture"] == "x86_32"
    assert legacy_pkg["abi_mode"] == "compat_ia32_x86"
    certs_pkg = next(p for p in pkgs if p["package_id"] == "example-ca-certs")
    assert certs_pkg["canonical_architecture"] == "noarch"
    assert certs_pkg["abi_mode"] == "architecture_neutral"
    user_pkg = next(p for p in pkgs if p["package_id"] == "example-user-cli")
    assert user_pkg["scope"] == "user"

    # Unit identifiers are suppressed and never appear in normalized_value or catalogs.
    suppressed = res["raw_lineage"]["suppressed_fields"]
    assert any(s.endswith(".serial") for s in suppressed)
    assert any(s.endswith(".nodename") for s in suppressed)
    assert any(s.endswith(".username") for s in suppressed)
    assert any(s.endswith(".uid") for s in suppressed)

    serialized_norm = json.dumps(res["observation"]["normalized_value"])
    assert "synthetic-cpu-serial-placeholder-001" not in serialized_norm
    assert "SYNTHETIC-LINUX-X64-01" not in serialized_norm

    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is True
    assert res["catalog_projection"]["software_catalog"]["admissible"] is True
    assert len(res["catalog_projection"]["software_catalog"]["entries"]) == 5
    assert _block_network_and_subprocesses == []


def test_positive_linux_arm64_distinct_abi_and_devicetree(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("linux-arm64-rootless-positive")
    res = ADAPTER.correlate_linux_native_inventory(case)

    assert res["status"] == "complete"
    assert res["counts_as_pass"] is True
    assert res["observation"]["quality"]["state"] == "observed"
    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)

    sys_info = res["correlated_system"]
    assert sys_info["host_profile"] == "linux-arm64"
    assert sys_info["platform_matrix_name"] == "Linux ARM64"
    assert sys_info["os_arch"] == "linux/arm64"
    assert sys_info["host_architecture"] == "arm64"
    assert sys_info["cpu_implementer"] == "0x41"
    assert sys_info["cpu_part"] == "0xd40"
    assert sys_info["dt_model"] == "Synthetic ARM64 Reference Workstation"

    suppressed = res["raw_lineage"]["suppressed_fields"]
    assert any(s.endswith(".serial") for s in suppressed)
    assert any(s.endswith(".serial-number") for s in suppressed)
    assert "synthetic-dt-serial-placeholder-002" not in json.dumps(res["observation"]["normalized_value"])

    pkgs = res["correlated_packages"]
    assert len(pkgs) == 5

    # Native ARM64 vs QEMU-emulated x86_64 installations of example-git stay distinct.
    git_entries = [p for p in pkgs if p["package_id"] == "example-git"]
    assert len(git_entries) == 2
    by_arch = {p["canonical_architecture"]: p for p in git_entries}
    assert by_arch["arm64"]["abi_mode"] == "native"
    assert by_arch["x86_64"]["abi_mode"] == "emulated_qemu_x86_64"

    arm32_pkg = next(p for p in pkgs if p["package_id"] == "example-arm32-codec")
    assert arm32_pkg["canonical_architecture"] == "armhf"
    assert arm32_pkg["abi_mode"] == "compat_aarch32_arm"

    tz_pkg = next(p for p in pkgs if p["package_id"] == "example-tzdata")
    assert tz_pkg["canonical_architecture"] == "noarch"
    assert tz_pkg["abi_mode"] == "architecture_neutral"
    assert _block_network_and_subprocesses == []


def test_positive_rootless_container_namespace_scope(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("linux-x64-container-rootless-positive")
    res = ADAPTER.correlate_linux_native_inventory(case)

    assert res["status"] == "partial"
    assert res["counts_as_pass"] is True
    sys_info = res["correlated_system"]
    assert sys_info["runtime_environment"] == "container"
    assert sys_info["in_container"] is True
    assert sys_info["namespace_isolated"] is True
    assert sys_info["coverage_scope"] == "namespace_scoped"
    assert sys_info["host_wide_coverage_claimed"] is False
    assert sys_info["container_runtime"] == "rootless-podman"
    assert sys_info["os_id"] == "alpine"

    assert any(s.endswith(".container_id") for s in res["raw_lineage"]["suppressed_fields"])
    assert "synthetic-container-id-placeholder-003" not in json.dumps(
        res["observation"]["normalized_value"]
    )
    assert len(res["correlated_packages"]) == 2
    assert _block_network_and_subprocesses == []


# ---------------------------------------------------------------------------
# 3. Parametrized fixture suite across positive, missing, conflicting, negative
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["cases"],
    ids=[c["case_id"] for c in FIXTURE["cases"]],
)
def test_all_fixture_cases_match_expected_contract(
    case: dict[str, Any],
    _block_network_and_subprocesses: list[str],
) -> None:
    res = ADAPTER.correlate_linux_native_inventory(case)
    exp = case["expected"]

    assert res["status"] == exp["status"]
    assert res["counts_as_pass"] is exp["counts_as_pass"]
    assert len(res["correlated_packages"]) == exp["correlated_package_count"]

    if res["observation"] is not None:
        _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
        assert res["observation"]["quality"]["state"] == exp["quality_state"]
        assert res["correlated_system"]["denied_providers"] == exp["denied_providers"]
        assert res["correlated_system"]["unavailable_providers"] == exp["unavailable_providers"]
        if "coverage_scope" in exp:
            assert res["correlated_system"]["coverage_scope"] == exp["coverage_scope"]
            assert res["correlated_system"]["host_wide_coverage_claimed"] is False
    else:
        assert exp["quality_state"] == "rejected"

    assert res["passive_boundary"] == {
        "passive_only": True,
        "compute_opt_in_granted": False,
        "elevated_attempted": False,
        "privilege_changed": False,
        "zero_device_control_commands": True,
    }
    assert res["evidence_boundary"] == {
        "tier": "F0",
        "evidence_grade": "offline-synthetic",
        "actual_environment": "offline",
        "platform_matrix_status": "not-yet-verified",
        "operational_approval_granted": False,
    }
    assert _block_network_and_subprocesses == []


# ---------------------------------------------------------------------------
# 4. Negative, boundary, permission, correlation & three-collection controls
# ---------------------------------------------------------------------------


def test_empty_packages_and_missing_fields_never_fabricate_or_coerce() -> None:
    empty_res = ADAPTER.correlate_linux_native_inventory(
        _case_by_id("linux-x64-empty-packages-observed")
    )
    pkg_states = [
        st for st in empty_res["provider_states"] if st["provider_category"] == "package"
    ]
    assert all(st["provider_status"] == "observed_empty" for st in pkg_states)
    assert all(st["capability_state"] == "observed" for st in pkg_states)

    partial_res = ADAPTER.correlate_linux_native_inventory(
        _case_by_id("linux-arm64-container-missing-fields")
    )
    assert partial_res["status"] == "partial"
    assert partial_res["correlated_system"]["cpu_model"] is None
    assert partial_res["correlated_system"]["physical_cores"] is None
    assert partial_res["correlated_system"]["smt_active"] is None
    assert partial_res["correlated_system"]["logical_processors"] == 4
    assert len(partial_res["unresolved_inputs"]) == 2


def test_all_denied_unavailable_never_escalates_and_blocks_catalog() -> None:
    res = ADAPTER.correlate_linux_native_inventory(
        _case_by_id("linux-x64-all-providers-denied-unavailable")
    )
    assert res["status"] == "unknown"
    assert res["counts_as_pass"] is False
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert res["catalog_projection"]["software_catalog"]["admissible"] is False
    for st in res["provider_states"]:
        assert st["elevated_attempted"] is False
        assert st["capability_state"] == "unknown"
        assert st["provider_status"] in ("denied", "unavailable")


def test_cross_provider_correlation_and_unicode_install_paths_never_collapse() -> None:
    case = _case_by_id("linux-x64-rootless-positive")
    nfc = unicodedata.normalize("NFC", "/opt/synthetic-apps/Caf\u00e9/tool")
    nfd = unicodedata.normalize("NFD", "/opt/synthetic-apps/Caf\u00e9/tool")
    upper = "/opt/synthetic-apps/CAFE/tool"
    lower = "/opt/synthetic-apps/cafe/tool"
    case["package_providers"] = [
        {
            "provider": "dpkg_status",
            "target": "/var/lib/dpkg/status",
            "reply": {
                "status": "ok",
                "packages": [
                    {
                        "package_id": "example-shared-tool",
                        "display_name": "Example Shared Tool",
                        "maintainer": "Example OSS",
                        "version": "1.2.3",
                        "architecture": "amd64",
                        "install_path": "/usr/bin/example-shared",
                        "scope": "system",
                    },
                    *[
                        {
                            "package_id": "example-unicode-tool",
                            "display_name": "Example Unicode Tool",
                            "maintainer": "Example Co",
                            "version": "1.0.0",
                            "architecture": "x86_64",
                            "install_path": p,
                            "scope": "system",
                        }
                        for p in (nfc, nfd, upper, lower)
                    ],
                ],
            },
        },
        {
            "provider": "user_local_packages",
            "target": "user-local-packages",
            "reply": {
                "status": "ok",
                "packages": [
                    {
                        "package_id": "example-shared-tool",
                        "display_name": "Example Shared Tool",
                        "publisher": "Example OSS",
                        "version": "1.2.3",
                        "architecture": "x86_64",
                        "install_path": "/usr/bin/example-shared",
                        "scope": "system",
                    }
                ],
            },
        },
    ]
    res = ADAPTER.correlate_linux_native_inventory(case)
    pkgs = res["correlated_packages"]
    assert len(pkgs) == 5

    shared = next(p for p in pkgs if p["package_id"] == "example-shared-tool")
    assert shared["provider_count"] == 2
    assert set(shared["observed_providers"]) == {
        "dpkg_status:/var/lib/dpkg/status",
        "user_local_packages:user-local-packages",
    }

    unicode_entries = [p for p in pkgs if p["package_id"] == "example-unicode-tool"]
    assert len(unicode_entries) == 4
    forms = [p["install_path_unicode_form"] for p in unicode_entries]
    assert "NFC" in forms and "NFD" in forms and "ascii" in forms


def test_cross_architecture_parity_promotion_is_forbidden() -> None:
    with pytest.raises(ADAPTER.LinuxNativeContractError) as exc_info:
        ADAPTER.assert_cross_architecture_parity_forbidden(
            "linux-x86_64", "linux-arm64"
        )
    assert exc_info.value.code == "cross_arch_parity_forbidden"

    with pytest.raises(ADAPTER.LinuxNativeContractError):
        ADAPTER.assert_cross_architecture_parity_forbidden(
            "linux-arm64", "linux-x86_64"
        )

    ADAPTER.assert_cross_architecture_parity_forbidden("linux-arm64", "linux-arm64")


def test_three_collection_catalog_boundary_rejects_unit_and_secret_leaks() -> None:
    case = _case_by_id("linux-x64-rootless-positive")
    res = ADAPTER.correlate_linux_native_inventory(case)
    sys_info = res["correlated_system"]
    pkgs = res["correlated_packages"]

    for forbidden_key in ("device_id", "tenant_id", "serial_number", "product_uuid", "nodename"):
        with pytest.raises(ADAPTER.LinuxCatalogBoundaryError):
            ADAPTER.project_hardware_catalog(
                sys_info,
                admissible=True,
                extra_fields={forbidden_key: "synthetic-unit-leak"},
            )

    for forbidden_key in ("device_id", "install_path", "container_id", "api_key"):
        with pytest.raises(ADAPTER.LinuxCatalogBoundaryError):
            ADAPTER.project_software_catalog(
                pkgs,
                host_admissible=True,
                extra_fields={forbidden_key: "synthetic-placeholder-leak"},
            )


@pytest.mark.parametrize("passive_key", sorted(POLICY.PASSIVE_VIOLATION_KEYS))
def test_every_passive_violation_key_fails_closed(passive_key: str) -> None:
    case = _case_by_id("linux-x64-rootless-positive")
    case["system_providers"][0]["reply"]["data"][passive_key] = True
    res = ADAPTER.correlate_linux_native_inventory(case)
    assert res["status"] == "rejected"
    assert res["counts_as_pass"] is False
    assert res["errors"][0]["code"] == "passive_discovery_violation"


@pytest.mark.parametrize("forbidden_provider", sorted(POLICY.FORBIDDEN_PROVIDERS))
def test_every_forbidden_provider_refused_as_unsupported(forbidden_provider: str) -> None:
    case = _case_by_id("linux-x64-rootless-positive")
    case["package_providers"].append(
        {
            "provider": forbidden_provider,
            "target": "forbidden-target",
            "reply": {"status": "ok", "packages": []},
        }
    )
    res = ADAPTER.correlate_linux_native_inventory(case)
    assert res["status"] == "unsupported"
    assert res["counts_as_pass"] is False
    assert f"{forbidden_provider}:forbidden-target" in res["correlated_system"]["unsupported_providers"]


def test_secret_rejection_never_echoes_secret_value() -> None:
    case = _case_by_id("linux-rejected-secret-present")
    sentinel = "synthetic-placeholder-test-api-key-value"
    res = ADAPTER.correlate_linux_native_inventory(case)
    assert res["status"] == "rejected"
    assert res["errors"][0]["code"] == "secret_present"
    assert sentinel not in json.dumps(res)


def test_escalation_namespace_timestamps_and_arch_boundaries() -> None:
    elevated_case = _case_by_id("linux-x64-rootless-positive")
    elevated_case["elevated"] = True
    assert ADAPTER.correlate_linux_native_inventory(elevated_case)["status"] == "rejected"

    root_case = _case_by_id("linux-x64-rootless-positive")
    root_case["privilege_mode"] = "root"
    assert ADAPTER.correlate_linux_native_inventory(root_case)["status"] == "rejected"

    cgroup_container_claim = _case_by_id("linux-x64-rootless-positive")
    cgroup_container_claim["claim_host_wide"] = True
    for sp in cgroup_container_claim["system_providers"]:
        if sp["provider"] == "proc_cgroup":
            sp["reply"]["data"]["in_container"] = True
    cgroup_res = ADAPTER.correlate_linux_native_inventory(cgroup_container_claim)
    assert cgroup_res["status"] == "rejected"
    assert cgroup_res["errors"][0]["code"] == "namespace_scope_violation"

    bad_time_case = _case_by_id("linux-x64-rootless-positive")
    bad_time_case["ingested_at"] = "2026-12-07T17:00:00Z"
    assert ADAPTER.correlate_linux_native_inventory(bad_time_case)["status"] == "rejected"

    bad_uuid_case = _case_by_id("linux-x64-rootless-positive")
    bad_uuid_case["device_id"] = "not-a-uuid"
    assert ADAPTER.correlate_linux_native_inventory(bad_uuid_case)["status"] == "rejected"

    assert ADAPTER.correlate_linux_native_inventory(["not-a-dict"])["status"] == "rejected"

    assert POLICY.normalize_linux_arch(None)["canonical_id"] == "unknown"
    assert POLICY.normalize_linux_arch("")["canonical_id"] == "unknown"
    assert POLICY.normalize_linux_arch("riscv64")["canonical_id"] == "unsupported"
    assert POLICY.normalize_linux_arch("loongarch64")["canonical_id"] == "unsupported"
    assert POLICY.normalize_linux_arch("custom-abi-xyz")["canonical_id"] == "opaque"
    assert POLICY.normalize_linux_arch("aarch64", host_profile_id="linux-arm64")["abi_mode"] == "native"
    assert POLICY.normalize_linux_arch("x86_64", host_profile_id="linux-arm64")["abi_mode"] == "emulated_qemu_x86_64"
    assert POLICY.normalize_linux_arch("armhf", host_profile_id="linux-arm64")["abi_mode"] == "compat_aarch32_arm"
