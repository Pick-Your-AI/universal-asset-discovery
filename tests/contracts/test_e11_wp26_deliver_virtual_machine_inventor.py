"""Offline contract tests for UAD-E11-WP26-T01 (#849): Virtual machine inventory.

Exercises the Virtual Machine capability contract covering:
- Platform device UUID separation from guest SMBIOS/DMI and OS machine IDs
- Guest-side hypervisor hints (CPUID, DMI/SMBIOS, virt_detector, guest tools)
  retained with explicit ``guest_unverified_hint`` trust and ``denied`` /
  ``unavailable`` provider states
- Cloned guest identities (SMBIOS/machine-id collision without auto-merge,
  duplicate collector credential fencing, non-unique template/zero UUIDs, and
  tenant isolation)
- Strict prohibition against a guest claim implicitly becoming host inventory
- Three-collection isolation, passive discovery (ADR 0002), and doc sync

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
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[2]
VM_DIR = ROOT / "collectors" / "virtualization" / "vm"
POLICY_PATH = VM_DIR / "e11_wp26_vm_policy.py"
ADAPTER_PATH = VM_DIR / "e11_wp26_vm_adapter.py"
FIXTURES_PATH = VM_DIR / "e11_wp26_vm_fixtures.json"
WP_DOC_PATH = ROOT / "docs" / "work-packages" / "UAD-E11-WP26.md"
SUPPORT_DOC_PATH = ROOT / "docs" / "platform-support" / "deliver-virtual-machine-inventor.md"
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


POLICY = _load_module("e11_wp26_vm_policy", POLICY_PATH)
ADAPTER = _load_module("e11_wp26_vm_adapter", ADAPTER_PATH)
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
        ROOT / "collectors" / "virtualization",
        VM_DIR,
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
    assert FIXTURE["work_item"] == "UAD-E11-WP26-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E11-WP26"
    assert FIXTURE["issue"] == 849
    assert FIXTURE["parent_issue"] == 829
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

    assert "UAD-E11-WP26" in wp_text
    assert "UAD-E11-WP26-T01" in wp_text
    assert "vm-kvm-guest-positive" in wp_text
    assert "vm-hyperv-win-guest-positive" in wp_text

    assert "UAD-E11-WP26-T01" in support_text
    for key, url in POLICY.PINNED_REFERENCES.items():
        assert key in support_text
        assert url in support_text

    assert _extract_doc_block(support_text, "GUEST PROFILE TABLE") == (
        POLICY.render_guest_profile_table()
    )
    assert _extract_doc_block(support_text, "PROVIDER POLICY TABLE") == (
        POLICY.render_provider_policy_table()
    )
    assert _extract_doc_block(support_text, "CLONE POLICY TABLE") == (
        POLICY.render_clone_policy_table()
    )
    assert _extract_doc_block(support_text, "CASE MATRIX TABLE") == (
        ADAPTER.render_case_matrix_table(FIXTURE)
    )

    digest_matches = re.findall(
        r"\|\s*\[`([^`]+)`\]\([^)]+\)\s*\|[^|]+\|\s*`(sha256:[0-9a-f]{64})`\s*\|",
        support_text,
    )
    assert len(digest_matches) >= 8
    for rel_path, expected_digest in digest_matches:
        actual = "sha256:" + hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
        assert actual == expected_digest, rel_path

    # Virtual machines, Hypervisors, Containers, and Cloud remain not-yet-verified offline.
    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    virt_rows = {
        row["platform"]: row
        for row in matrix["platforms"]
        if row["platform"] in ("Virtual machines", "Hypervisors", "Containers", "Cloud-hosted infrastructure")
    }
    assert set(virt_rows) == {
        "Virtual machines",
        "Hypervisors",
        "Containers",
        "Cloud-hosted infrastructure",
    }
    for name, row in virt_rows.items():
        assert row["status"] == "not-yet-verified", name
        assert row["evidence"] is None, name


# ---------------------------------------------------------------------------
# 2. Positive cases defined in docs/work-packages/UAD-E11-WP26.md
# ---------------------------------------------------------------------------


def test_positive_kvm_linux_guest_preserves_uuid_hints_and_host_boundary(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("vm-kvm-guest-positive")
    res = ADAPTER.evaluate_vm_guest_inventory(case)

    assert res["status"] == "partial"
    assert res["counts_as_pass"] is True
    assert res["errors"] == []

    vm = res["correlated_vm"]
    assert vm["guest_profile"] == "vm-guest-linux-x86_64"
    assert vm["platform_matrix_name"] == "Virtual machines"
    assert vm["asset_role"] == "virtual_machine_guest"
    assert vm["os_arch"] == "linux/x86-64"
    assert vm["platform_device_uuid"] == "11111111-0849-4000-8000-000000000001"
    assert vm["cpuid_hypervisor_present"] is True
    assert vm["cpuid_vendor_signature"] == "KVMKVMKVM"
    assert vm["hypervisor_family_hint"] == "kvm"
    assert vm["hypervisor_hint_trust"] == "guest_unverified_hint"
    assert vm["dmi_sys_vendor"] == "QEMU"
    assert vm["unavailable_providers"] == ["hypervisor_hint_channel:guest_tools_metadata"]

    assert res["clone_assessment"]["clone_status"] == "unique_observed"
    assert res["clone_assessment"]["clone_suspected"] is False
    assert res["clone_assessment"]["auto_merged"] is False

    # Guest claims never become host inventory.
    assert res["host_inventory_boundary"] == {
        "asset_role": "virtual_machine_guest",
        "host_inventory_claimed": False,
        "host_inventory_created": False,
        "host_inventory_updated": False,
        "host_association_state": "unverified_guest_hint_only",
        "host_attribution_requires": "authorized_tenant_hypervisor_api",
    }

    # Unit identifiers are suppressed from normalized_value and catalogs.
    suppressed = res["raw_lineage"]["suppressed_fields"]
    assert any(s.endswith(".product_uuid") for s in suppressed)
    assert any(s.endswith(".product_serial") for s in suppressed)
    assert any(s.endswith(".machine_id") for s in suppressed)
    assert any(s.endswith(".vm_boot_id") for s in suppressed)
    assert any(s.endswith(".enrollment_id") for s in suppressed)

    serialized_norm = json.dumps(res["observation"]["normalized_value"])
    assert "aaaaaaaa-0849-4000-8000-000000000001" not in serialized_norm
    assert "synthetic-vm-serial-placeholder-001" not in serialized_norm
    assert "synthetic-machine-id-example-001" not in serialized_norm
    assert "synthetic-vm-guest-01" not in serialized_norm

    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is True
    assert res["catalog_projection"]["software_catalog"]["admissible"] is True
    assert _block_network_and_subprocesses == []


def test_positive_hyperv_windows_guest_complete_observation(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("vm-hyperv-win-guest-positive")
    res = ADAPTER.evaluate_vm_guest_inventory(case)

    assert res["status"] == "complete"
    assert res["counts_as_pass"] is True
    assert res["observation"]["quality"]["state"] == "observed"
    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)

    vm = res["correlated_vm"]
    assert vm["guest_profile"] == "vm-guest-windows-x86_64"
    assert vm["os_arch"] == "windows/x86-64"
    assert vm["hypervisor_family_hint"] == "hyperv"
    assert vm["hypervisor_hint_trust"] == "guest_unverified_hint"
    assert vm["guest_tools_channel"] == "hv_kvp_read"
    assert res["host_inventory_boundary"]["host_inventory_created"] is False

    sw_names = {e["name"] for e in res["catalog_projection"]["software_catalog"]["entries"]}
    assert sw_names == {"Microsoft Windows 11 Enterprise", "hv_kvp_read"}
    assert _block_network_and_subprocesses == []


# ---------------------------------------------------------------------------
# 3. Parametrized fixture suite across positive, missing, cloned, unauthorized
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
    res = ADAPTER.evaluate_vm_guest_inventory(case)
    exp = case["expected"]

    assert res["status"] == exp["status"]
    assert res["counts_as_pass"] is exp["counts_as_pass"]
    assert res["clone_assessment"]["clone_status"] == exp["clone_status"]
    assert res["host_inventory_boundary"]["host_inventory_created"] is exp["host_inventory_created"]
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is exp["hardware_catalog_admissible"]

    if res["observation"] is not None:
        _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
        assert res["observation"]["quality"]["state"] == exp["quality_state"]
        assert res["correlated_vm"]["hypervisor_family_hint"] == exp["hypervisor_family_hint"]
        assert res["correlated_vm"]["hypervisor_hint_trust"] == exp["hypervisor_hint_trust"]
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
# 4. Cloned guest identity, tenant isolation, and guest-to-host boundaries
# ---------------------------------------------------------------------------


def test_cloned_smbios_collision_keeps_devices_distinct_and_isolates_tenants() -> None:
    case = _case_by_id("vm-cloned-guest-smbios-collision")
    res = ADAPTER.evaluate_vm_guest_inventory(case)
    assert res["status"] == "conflicting"
    assert res["counts_as_pass"] is False
    assert res["clone_assessment"]["clone_suspected"] is True
    assert res["clone_assessment"]["auto_merged"] is False
    assert res["clone_assessment"]["merge_candidate_ids"] == ["11111111-0849-4000-8000-000000000001"]
    assert set(res["clone_assessment"]["collided_token_kinds"]) == {"machine_id", "smbios_uuid"}
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is False

    # Same SMBIOS/machine-id in a DIFFERENT tenant must NOT collide or leak prior device_id.
    other_tenant_case = copy.deepcopy(case)
    other_tenant_case["tenant_id"] = "22222222-0849-4000-8000-000000000999"
    iso_res = ADAPTER.evaluate_vm_guest_inventory(other_tenant_case)
    assert iso_res["status"] == "complete"
    assert iso_res["clone_assessment"]["clone_status"] == "unique_observed"
    assert iso_res["clone_assessment"]["merge_candidate_ids"] == []


def test_cloned_credential_fences_duplicate_writer_and_template_uuid_not_bound() -> None:
    cred_res = ADAPTER.evaluate_vm_guest_inventory(
        _case_by_id("vm-cloned-credential-duplicate-writer")
    )
    assert cred_res["status"] == "rejected"
    assert cred_res["counts_as_pass"] is False
    assert cred_res["errors"][0]["code"] == "cloned_collector_credential"
    assert cred_res["clone_assessment"]["fence_required"] is True
    assert cred_res["clone_assessment"]["credential_revocation_required"] is True
    assert cred_res["clone_assessment"]["auto_merged"] is False

    tmpl_res = ADAPTER.evaluate_vm_guest_inventory(
        _case_by_id("vm-template-zero-uuid-nonunique")
    )
    assert tmpl_res["status"] == "partial"
    assert tmpl_res["clone_assessment"]["guest_uuid_uniqueness"] == "non_unique_template_or_zero"
    assert tmpl_res["clone_assessment"]["scoped_tokens"]["smbios_uuid_token"] is None
    assert any(
        u["reason_code"] == "non_unique_template_or_zero"
        for u in tmpl_res["unresolved_inputs"]
    )


def test_platform_device_uuid_cannot_collapse_to_guest_smbios_uuid() -> None:
    case = _case_by_id("vm-kvm-guest-positive")
    # Force DMI product_uuid to equal the envelope device_id.
    case["providers"][2]["reply"]["data"]["product_uuid"] = case["device_id"]
    res = ADAPTER.evaluate_vm_guest_inventory(case)
    assert res["status"] == "conflicting"
    assert res["counts_as_pass"] is False
    assert any(e["code"] == "platform_uuid_collapsed_to_guest_smbios" for e in res["errors"])


def test_denied_dmi_and_absent_hypervisor_never_escalate_or_coerce() -> None:
    denied_res = ADAPTER.evaluate_vm_guest_inventory(_case_by_id("vm-dmi-denied-partial-guest"))
    assert denied_res["status"] == "partial"
    assert denied_res["correlated_vm"]["dmi_sys_vendor"] is None
    assert denied_res["correlated_vm"]["dmi_product_name"] is None
    dmi_state = next(st for st in denied_res["provider_states"] if st["provider"] == "dmi_smbios")
    assert dmi_state["provider_status"] == "denied"
    assert dmi_state["capability_state"] == "unknown"
    assert dmi_state["elevated_attempted"] is False

    absent_res = ADAPTER.evaluate_vm_guest_inventory(
        _case_by_id("vm-hypervisor-signals-absent-unknown")
    )
    assert absent_res["status"] == "unknown"
    assert absent_res["counts_as_pass"] is False
    assert absent_res["catalog_projection"]["hardware_catalog"]["admissible"] is False


@pytest.mark.parametrize("claim_key", sorted(POLICY.HOST_PROMOTION_CLAIM_KEYS))
def test_every_guest_to_host_promotion_claim_fails_closed(claim_key: str) -> None:
    case = _case_by_id("vm-kvm-guest-positive")
    case["providers"][3]["reply"]["data"][claim_key] = True
    res = ADAPTER.evaluate_vm_guest_inventory(case)
    assert res["status"] == "rejected"
    assert res["counts_as_pass"] is False
    assert res["errors"][0]["code"] == "guest_to_host_promotion_forbidden"
    assert res["host_inventory_boundary"]["host_inventory_created"] is False
    assert res["host_inventory_boundary"]["host_inventory_updated"] is False


def test_explicit_host_boundary_and_cross_platform_guards() -> None:
    with pytest.raises(ADAPTER.VmInventoryContractError) as exc_info:
        ADAPTER.assert_guest_cannot_promote_to_host(
            source_role="virtual_machine_guest",
            target_inventory_scope="host",
            authorized_hypervisor_api=False,
        )
    assert exc_info.value.code == "guest_to_host_promotion_forbidden"

    with pytest.raises(ADAPTER.VmInventoryContractError) as parity_exc:
        ADAPTER.assert_cross_platform_parity_forbidden("Virtual machines", "Hypervisors")
    assert parity_exc.value.code == "cross_platform_parity_forbidden"

    ADAPTER.assert_cross_platform_parity_forbidden("Virtual machines", "Virtual machines")


def test_three_collection_catalog_boundary_rejects_unit_host_and_secret_leaks() -> None:
    case = _case_by_id("vm-hyperv-win-guest-positive")
    res = ADAPTER.evaluate_vm_guest_inventory(case)
    vm = res["correlated_vm"]

    for forbidden_key in (
        "device_id",
        "tenant_id",
        "product_uuid",
        "smbios_uuid",
        "machine_id",
        "host_device_id",
        "host_serial",
        "claim_host_inventory",
    ):
        with pytest.raises(ADAPTER.VmCatalogBoundaryError):
            ADAPTER.project_hardware_catalog(
                vm,
                admissible=True,
                extra_fields={forbidden_key: "synthetic-unit-leak"},
            )

    for forbidden_key in ("device_id", "tenant_id", "smbios_uuid", "api_key"):
        with pytest.raises(ADAPTER.VmCatalogBoundaryError):
            ADAPTER.project_software_catalog(
                vm,
                admissible=True,
                extra_fields={forbidden_key: "synthetic-placeholder-leak"},
            )


@pytest.mark.parametrize("passive_key", sorted(POLICY.PASSIVE_VIOLATION_KEYS))
def test_every_passive_violation_key_fails_closed(passive_key: str) -> None:
    case = _case_by_id("vm-kvm-guest-positive")
    case["providers"][0]["reply"]["data"][passive_key] = True
    res = ADAPTER.evaluate_vm_guest_inventory(case)
    assert res["status"] == "rejected"
    assert res["counts_as_pass"] is False
    assert res["errors"][0]["code"] == "passive_discovery_violation"


@pytest.mark.parametrize("forbidden_provider", sorted(POLICY.FORBIDDEN_PROVIDERS))
def test_every_forbidden_host_probe_provider_refused_as_unsupported(
    forbidden_provider: str,
) -> None:
    case = _case_by_id("vm-kvm-guest-positive")
    case["providers"].append(
        {
            "provider": forbidden_provider,
            "target": "forbidden-host-target",
            "reply": {"status": "ok", "data": {}},
        }
    )
    res = ADAPTER.evaluate_vm_guest_inventory(case)
    assert res["status"] == "unsupported"
    assert res["counts_as_pass"] is False
    assert f"{forbidden_provider}:forbidden-host-target" in res["correlated_vm"]["unsupported_providers"]


def test_secret_non_echo_and_metadata_validation_boundaries() -> None:
    case = _case_by_id("vm-rejected-secret-present")
    sentinel = "synthetic-placeholder-test-api-key-value"
    res = ADAPTER.evaluate_vm_guest_inventory(case)
    assert res["status"] == "rejected"
    assert res["errors"][0]["code"] == "secret_present"
    assert sentinel not in json.dumps(res)

    elevated_case = _case_by_id("vm-kvm-guest-positive")
    elevated_case["elevated"] = True
    assert ADAPTER.evaluate_vm_guest_inventory(elevated_case)["status"] == "rejected"

    bad_time_case = _case_by_id("vm-kvm-guest-positive")
    bad_time_case["ingested_at"] = "2026-12-07T17:00:00Z"
    assert ADAPTER.evaluate_vm_guest_inventory(bad_time_case)["status"] == "rejected"

    bad_uuid_case = _case_by_id("vm-kvm-guest-positive")
    bad_uuid_case["device_id"] = "not-a-uuid"
    assert ADAPTER.evaluate_vm_guest_inventory(bad_uuid_case)["status"] == "rejected"

    bad_profile_case = _case_by_id("vm-kvm-guest-positive")
    bad_profile_case["guest_profile"] = "vm-guest-solaris-sparc"
    assert ADAPTER.evaluate_vm_guest_inventory(bad_profile_case)["status"] == "unsupported"

    assert ADAPTER.evaluate_vm_guest_inventory(["not-a-dict"])["status"] == "rejected"
