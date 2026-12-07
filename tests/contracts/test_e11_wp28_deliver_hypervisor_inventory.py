"""Offline contract tests for UAD-E11-WP28-T01 (#851): Hypervisor inventory.

Exercises the scoped hypervisor inventory adapter using authorized read-only
metadata APIs (``libvirt_ro``, ``proxmox_api_ro``, ``vsphere_rest_ro``,
``hyperv_wmi_ro``) and explicit host versus guest relationships, retaining
observed, denied, and unavailable endpoint states, plus missing, conflicting,
cross-tenant, passive-violation, three-collection isolation, and documentation
synchronization checks.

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
HYP_DIR = ROOT / "collectors" / "hypervisor" / "inventory"
POLICY_PATH = HYP_DIR / "e11_wp28_hypervisor_policy.py"
ADAPTER_PATH = HYP_DIR / "e11_wp28_hypervisor_adapter.py"
FIXTURES_PATH = HYP_DIR / "e11_wp28_hypervisor_fixtures.json"
WP_DOC_PATH = ROOT / "docs" / "work-packages" / "UAD-E11-WP28.md"
SUPPORT_DOC_PATH = ROOT / "docs" / "platform-support" / "deliver-hypervisor-inventory.md"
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


POLICY = _load_module("e11_wp28_hypervisor_policy", POLICY_PATH)
ADAPTER = _load_module("e11_wp28_hypervisor_adapter", ADAPTER_PATH)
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
        ROOT / "collectors" / "hypervisor",
        HYP_DIR,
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
    assert FIXTURE["work_item"] == "UAD-E11-WP28-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E11-WP28"
    assert FIXTURE["issue"] == 851
    assert FIXTURE["parent_issue"] == 831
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

    assert "UAD-E11-WP28" in wp_text
    assert "UAD-E11-WP28-T01" in wp_text
    assert "hyp-kvm-libvirt-positive" in wp_text
    assert "hyp-proxmox-cluster-ro-positive" in wp_text

    assert "UAD-E11-WP28-T01" in support_text
    for key, url in POLICY.PINNED_REFERENCES.items():
        assert key in support_text
        assert url in support_text

    assert _extract_doc_block(support_text, "PROFILE POLICY TABLE") == (
        POLICY.render_profile_policy_table()
    )
    assert _extract_doc_block(support_text, "API POLICY TABLE") == (
        POLICY.render_api_policy_table()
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

    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    hyp_rows = [row for row in matrix["platforms"] if row["platform"] == "Hypervisors"]
    assert len(hyp_rows) == 1
    assert hyp_rows[0]["status"] == "not-yet-verified"
    assert hyp_rows[0]["evidence"] is None


# ---------------------------------------------------------------------------
# 2. Positive cases defined in docs/work-packages/UAD-E11-WP28.md
# ---------------------------------------------------------------------------


def test_positive_kvm_libvirt_host_guest_separation_and_denied_retention(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("hyp-kvm-libvirt-positive")
    res = ADAPTER.correlate_hypervisor_inventory(case)

    assert res["status"] == "partial"
    assert res["counts_as_pass"] is True
    assert res["errors"] == []

    host = res["correlated_host"]
    assert host["entity_role"] == "hypervisor_host"
    assert host["hypervisor_profile"] == "kvm-libvirt"
    assert host["hypervisor_family"] == "kvm"
    assert host["platform_matrix_name"] == "Hypervisors"
    assert host["management_api"] == "libvirt_ro"
    assert host["os_arch"] == "linux/x86-64"
    assert host["host_architecture"] == "x86_64"
    assert host["hypervisor_product"] == "KVM/QEMU"
    assert host["hypervisor_version"] == "9.1.0"
    assert host["cpus"] == 64
    assert host["memory_mb"] == 262144
    assert host["no_implicit_host_guest_collapse"] is True
    assert host["guest_count"] == 3
    assert host["denied_endpoints"] == ["libvirt_ro:getSysinfo"]
    assert host["unavailable_endpoints"] == []

    unresolved = {(u["api_source"], u["endpoint"], u["state"]) for u in res["unresolved_inputs"]}
    assert ("libvirt_ro", "getSysinfo", "denied") in unresolved

    rels = res["guest_relationships"]
    assert len(rels) == 3
    ADAPTER.assert_host_guest_separation(host, rels)
    for rel in rels:
        assert rel["entity_role"] == "virtual_machine_guest"
        assert rel["relationship_type"] == "hosted_on"
        assert rel["parent_hypervisor_id"] == "hyp-synthetic-kvm-01"
        assert rel["relationship_status"] == "verified"
        assert rel["relationship_verified"] is True
        assert rel["tenant_verified"] is True

    power_states = {r["guest_id"]: r["power_state"] for r in rels}
    assert power_states == {
        "guest-kvm-app-01": "running",
        "guest-kvm-batch-02": "paused",
        "guest-kvm-archive-03": "shutoff",
    }

    # Suppressed host/network identifiers never leak into catalogs or normalized_value.
    suppressed = res["raw_lineage"]["suppressed_fields"]
    assert any(s.endswith(".host_uuid") for s in suppressed)
    assert any(s.endswith(".management_ip") for s in suppressed)
    assert any(s.endswith(".hostname") for s in suppressed)

    serialized_norm = json.dumps(res["observation"]["normalized_value"])
    assert "synthetic-host-uuid-placeholder-001" not in serialized_norm
    assert "192.0.2.10" not in serialized_norm
    assert "SYNTHETIC-HYP-KVM-01" not in serialized_norm

    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is True
    sw = res["catalog_projection"]["software_catalog"]
    assert sw["admissible"] is True
    assert len(sw["entries"]) == 1
    assert sw["entries"][0]["hypervisor_product"] == "KVM/QEMU"
    # Guest OSes are never collapsed into the hypervisor software catalog.
    sw_json = json.dumps(sw)
    assert "Debian GNU/Linux 12" not in sw_json
    assert "FreeBSD 14.1" not in sw_json
    assert _block_network_and_subprocesses == []


def test_positive_proxmox_cluster_readonly_complete(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("hyp-proxmox-cluster-ro-positive")
    res = ADAPTER.correlate_hypervisor_inventory(case)

    assert res["status"] == "complete"
    assert res["counts_as_pass"] is True
    assert res["observation"]["quality"]["state"] == "observed"
    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)

    host = res["correlated_host"]
    assert host["hypervisor_profile"] == "proxmox-ve"
    assert host["cluster_name"] == "synthetic-lab-cluster"
    assert host["pool_name"] == "tenant-example-pool"
    assert host["quorum_state"] == "quorate"
    assert host["guest_count"] == 2

    rels = res["guest_relationships"]
    assert {r["guest_type"] for r in rels} == {"qemu", "lxc"}
    assert all(r["relationship_verified"] is True for r in rels)
    assert _block_network_and_subprocesses == []


# ---------------------------------------------------------------------------
# 3. Parametrized fixture suite across all positive and negative controls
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
    res = ADAPTER.correlate_hypervisor_inventory(case)
    exp = case["expected"]

    assert res["status"] == exp["status"]
    assert res["counts_as_pass"] is exp["counts_as_pass"]
    assert len(res["guest_relationships"]) == exp["guest_count"]

    if res["observation"] is not None:
        _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
        assert res["observation"]["quality"]["state"] == exp["quality_state"]
        assert res["correlated_host"]["denied_endpoints"] == exp["denied_endpoints"]
        assert res["correlated_host"]["unavailable_endpoints"] == exp["unavailable_endpoints"]
    else:
        assert exp["quality_state"] == "rejected"

    assert res["passive_boundary"] == {
        "passive_only": True,
        "compute_opt_in_granted": False,
        "elevated_attempted": False,
        "privilege_changed": False,
        "zero_vm_control_commands": True,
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
# 4. Missing, conflicting, unauthorized, passive, and boundary controls
# ---------------------------------------------------------------------------


def test_empty_guests_and_missing_fields_never_fabricate_or_coerce() -> None:
    empty_res = ADAPTER.correlate_hypervisor_inventory(
        _case_by_id("hyp-esxi-empty-guests-observed")
    )
    guest_states = [
        st for st in empty_res["endpoint_states"] if st["endpoint_category"] == "guest_inventory"
    ]
    assert all(st["provider_status"] == "observed_empty" for st in guest_states)
    assert empty_res["correlated_host"]["guest_count"] == 0

    partial_res = ADAPTER.correlate_hypervisor_inventory(
        _case_by_id("hyp-partial-missing-fields")
    )
    assert partial_res["status"] == "partial"
    assert partial_res["correlated_host"]["cpu_model"] is None
    assert partial_res["correlated_host"]["memory_mb"] is None
    rel = partial_res["guest_relationships"][0]
    assert rel["relationship_status"] == "unverified"
    assert rel["relationship_verified"] is False
    assert "missing_parent_hypervisor_id" in rel["unresolved_fields"]
    assert any(
        u["reason_code"] == "missing_parent_hypervisor_link"
        for u in partial_res["unresolved_inputs"]
    )


def test_all_denied_unavailable_never_escalates_and_blocks_catalog() -> None:
    res = ADAPTER.correlate_hypervisor_inventory(
        _case_by_id("hyp-all-apis-denied-unavailable")
    )
    assert res["status"] == "unknown"
    assert res["counts_as_pass"] is False
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert res["catalog_projection"]["software_catalog"]["admissible"] is False
    for st in res["endpoint_states"]:
        assert st["elevated_attempted"] is False
        assert st["capability_state"] == "unknown"
        assert st["provider_status"] in ("denied", "unavailable")


def test_cross_tenant_isolation_fails_closed_with_zero_leaked_rows() -> None:
    res = ADAPTER.correlate_hypervisor_inventory(
        _case_by_id("hyp-rejected-cross-tenant-guest")
    )
    assert res["status"] == "rejected"
    assert res["counts_as_pass"] is False
    assert res["errors"][0]["code"] == "cross_tenant_access_denied"
    assert res["guest_relationships"] == []
    assert res["correlated_host"] is None
    assert res["observation"] is None
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert res["catalog_projection"]["software_catalog"]["admissible"] is False

    # Top-level authorized_tenants mismatch also fails closed.
    bad_tenant_case = _case_by_id("hyp-kvm-libvirt-positive")
    bad_tenant_case["authorized_tenants"] = ["99999999-0851-4000-8000-000000000099"]
    bad_res = ADAPTER.correlate_hypervisor_inventory(bad_tenant_case)
    assert bad_res["status"] == "rejected"
    assert bad_res["errors"][0]["code"] == "cross_tenant_access_denied"


def test_host_guest_collapse_and_cloned_uuid_conflicts() -> None:
    cloned = ADAPTER.correlate_hypervisor_inventory(
        _case_by_id("hyp-conflicting-cloned-guest-uuid")
    )
    assert cloned["status"] == "conflicting"
    assert cloned["counts_as_pass"] is False
    assert any(e["code"] == "cloned_guest_uuid_conflict" for e in cloned["errors"])
    assert cloned["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert cloned["catalog_projection"]["software_catalog"]["admissible"] is False

    collapse = ADAPTER.correlate_hypervisor_inventory(
        _case_by_id("hyp-conflicting-host-guest-collapse")
    )
    assert collapse["status"] == "conflicting"
    codes = {e["code"] for e in collapse["errors"]}
    assert "guest_claimed_as_host" in codes
    assert "parent_hypervisor_mismatch" in codes

    with pytest.raises(ADAPTER.HypervisorContractError) as exc_info:
        ADAPTER.assert_host_guest_separation(
            {"entity_role": "hypervisor_host", "no_implicit_host_guest_collapse": True, "hypervisor_id": "h1"},
            [{"entity_role": "hypervisor_host", "guest_id": "g1"}],
        )
    assert exc_info.value.code == "guest_claimed_as_host"


def test_cross_platform_parity_promotion_is_forbidden() -> None:
    for other in ("Virtual machines", "Containers", "Cloud-hosted infrastructure"):
        with pytest.raises(ADAPTER.HypervisorContractError) as exc_info:
            ADAPTER.assert_cross_platform_parity_forbidden("Hypervisors", other)
        assert exc_info.value.code == "cross_platform_parity_forbidden"

    with pytest.raises(ADAPTER.HypervisorContractError):
        ADAPTER.assert_cross_platform_parity_forbidden("kvm-libvirt", "vmware-esxi")

    ADAPTER.assert_cross_platform_parity_forbidden("Hypervisors", "Hypervisors")


def test_three_collection_catalog_boundary_rejects_unit_tenant_guest_and_secret_leaks() -> None:
    res = ADAPTER.correlate_hypervisor_inventory(_case_by_id("hyp-kvm-libvirt-positive"))
    host = res["correlated_host"]

    for forbidden_key in (
        "device_id",
        "tenant_id",
        "hypervisor_id",
        "host_uuid",
        "guest_id",
        "guest_uuid",
        "serial_number",
        "management_ip",
    ):
        with pytest.raises(ADAPTER.HypervisorCatalogBoundaryError):
            ADAPTER.project_hardware_catalog(
                host,
                admissible=True,
                extra_fields={forbidden_key: "synthetic-unit-leak"},
            )
        with pytest.raises(ADAPTER.HypervisorCatalogBoundaryError):
            ADAPTER.project_software_catalog(
                host,
                host_admissible=True,
                extra_fields={forbidden_key: "synthetic-unit-leak"},
            )


@pytest.mark.parametrize("passive_key", sorted(POLICY.PASSIVE_VIOLATION_KEYS))
def test_every_passive_violation_key_fails_closed(passive_key: str) -> None:
    case = _case_by_id("hyp-kvm-libvirt-positive")
    case["host_endpoints"][0]["reply"]["data"][passive_key] = True
    res = ADAPTER.correlate_hypervisor_inventory(case)
    assert res["status"] == "rejected"
    assert res["counts_as_pass"] is False
    assert res["errors"][0]["code"] == "passive_discovery_violation"


@pytest.mark.parametrize("forbidden_surface", sorted(POLICY.FORBIDDEN_SURFACES))
def test_every_forbidden_surface_refused_as_unsupported(forbidden_surface: str) -> None:
    case = _case_by_id("hyp-kvm-libvirt-positive")
    case["host_endpoints"].append(
        {
            "api_source": forbidden_surface,
            "endpoint": "forbidden-endpoint",
            "reply": {"status": "ok", "data": {}},
        }
    )
    res = ADAPTER.correlate_hypervisor_inventory(case)
    assert res["status"] == "unsupported"
    assert res["counts_as_pass"] is False
    assert f"{forbidden_surface}:forbidden-endpoint" in res["correlated_host"]["unsupported_endpoints"]


def test_secret_rejection_never_echoes_secret_value() -> None:
    case = _case_by_id("hyp-rejected-secret-present")
    sentinel = "synthetic-placeholder-test-api-token-value"
    res = ADAPTER.correlate_hypervisor_inventory(case)
    assert res["status"] == "rejected"
    assert res["errors"][0]["code"] == "secret_present"
    assert res["raw_lineage"]["raw_payload_sha256"] is None
    assert sentinel not in json.dumps(res)


def test_invalid_metadata_api_mismatch_and_arch_normalization_boundaries() -> None:
    elevated_case = _case_by_id("hyp-kvm-libvirt-positive")
    elevated_case["elevated"] = True
    assert ADAPTER.correlate_hypervisor_inventory(elevated_case)["status"] == "rejected"

    bad_role = _case_by_id("hyp-kvm-libvirt-positive")
    bad_role["privilege_role"] = "operator_rw"
    assert ADAPTER.correlate_hypervisor_inventory(bad_role)["status"] == "rejected"

    bad_time = _case_by_id("hyp-kvm-libvirt-positive")
    bad_time["ingested_at"] = "2026-12-07T17:00:00Z"
    assert ADAPTER.correlate_hypervisor_inventory(bad_time)["status"] == "rejected"

    bad_uuid = _case_by_id("hyp-kvm-libvirt-positive")
    bad_uuid["tenant_id"] = "not-a-uuid"
    assert ADAPTER.correlate_hypervisor_inventory(bad_uuid)["status"] == "rejected"

    bad_profile = _case_by_id("hyp-kvm-libvirt-positive")
    bad_profile["hypervisor_profile"] = "unknown-hypervisor"
    assert ADAPTER.correlate_hypervisor_inventory(bad_profile)["status"] == "unsupported"

    bad_arch = _case_by_id("hyp-kvm-libvirt-positive")
    bad_arch["os_arch"] = "windows/x86-64"
    assert ADAPTER.correlate_hypervisor_inventory(bad_arch)["status"] == "unsupported"

    mismatch_api = _case_by_id("hyp-kvm-libvirt-positive")
    mismatch_api["host_endpoints"].append(
        {
            "api_source": "proxmox_api_ro",
            "endpoint": "GET /api2/json/nodes/{node}/status",
            "reply": {"status": "ok", "data": {}},
        }
    )
    assert ADAPTER.correlate_hypervisor_inventory(mismatch_api)["status"] == "unsupported"

    assert ADAPTER.correlate_hypervisor_inventory(["not-a-dict"])["status"] == "rejected"

    assert POLICY.normalize_hypervisor_arch(None)["canonical_id"] == "unknown"
    assert POLICY.normalize_hypervisor_arch("")["canonical_id"] == "unknown"
    assert POLICY.normalize_hypervisor_arch("riscv64")["canonical_id"] == "unsupported"
    assert POLICY.normalize_hypervisor_arch("custom-arch-xyz")["canonical_id"] == "opaque"
    assert POLICY.normalize_hypervisor_arch("aarch64")["canonical_id"] == "arm64"
