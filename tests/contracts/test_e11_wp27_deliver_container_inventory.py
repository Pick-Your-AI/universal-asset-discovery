"""Offline contract tests for UAD-E11-WP27-T01 (#850): Container inventory.

Exercises the offline container inventory contract distinguishing container
namespace context, OCI image metadata, and bounded host context using
approved read-only sources and minimized identifiers, plus missing, conflicting,
denied, unavailable, unsupported, passive-violation, three-collection isolation,
and documentation synchronization checks.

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
CTR_DIR = ROOT / "collectors" / "containers"
POLICY_PATH = CTR_DIR / "e11_wp27_container_policy.py"
ADAPTER_PATH = CTR_DIR / "e11_wp27_container_adapter.py"
FIXTURES_PATH = CTR_DIR / "e11_wp27_container_fixtures.json"
WP_DOC_PATH = ROOT / "docs" / "work-packages" / "UAD-E11-WP27.md"
SUPPORT_DOC_PATH = ROOT / "docs" / "platform-support" / "deliver-container-inventory.md"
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


POLICY = _load_module("e11_wp27_container_policy", POLICY_PATH)
ADAPTER = _load_module("e11_wp27_container_adapter", ADAPTER_PATH)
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
        CTR_DIR,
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
    assert FIXTURE["work_item"] == "UAD-E11-WP27-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E11-WP27"
    assert FIXTURE["issue"] == 850
    assert FIXTURE["parent_issue"] == 830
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

    assert "UAD-E11-WP27" in wp_text
    assert "UAD-E11-WP27-T01" in wp_text
    assert "ctr-containerd-ns-positive" in wp_text
    assert "ctr-podman-rootless-positive" in wp_text
    assert "ctr-inside-container-opaque-host" in wp_text

    assert "UAD-E11-WP27-T01" in support_text
    for key, url in POLICY.PINNED_REFERENCES.items():
        assert key in support_text
        assert url in support_text

    assert _extract_doc_block(support_text, "SCOPE POLICY TABLE") == (
        POLICY.render_scope_policy_table()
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
    assert len(digest_matches) >= 8
    for rel_path, expected_digest in digest_matches:
        actual = "sha256:" + hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()
        assert actual == expected_digest, rel_path

    # Containers row remains honestly not-yet-verified in project/platform-matrix.yaml.
    matrix = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
    ctr_rows = [row for row in matrix["platforms"] if row["platform"] == "Containers"]
    assert len(ctr_rows) == 1
    assert ctr_rows[0]["status"] == "not-yet-verified"
    assert ctr_rows[0]["evidence"] is None


# ---------------------------------------------------------------------------
# 2. Positive cases defined in docs/work-packages/UAD-E11-WP27.md
# ---------------------------------------------------------------------------


def test_positive_containerd_namespace_image_host_separation(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("ctr-containerd-ns-positive")
    res = ADAPTER.correlate_container_inventory(case)

    assert res["status"] == "partial"
    assert res["counts_as_pass"] is True
    assert res["errors"] == []

    # 1. Container namespace context distinguishes ns-alpha vs ns-beta with minimized IDs.
    ns_records = res["namespace_records"]
    assert len(ns_records) == 2
    assert {r["k8s_namespace"] for r in ns_records} == {"ns-alpha", "ns-beta"}
    for rec in ns_records:
        assert rec["minimized_container_ref"].startswith("cid-sha256:")
        assert rec["minimized_sandbox_ref"].startswith("sbid-sha256:")
        assert rec["coverage_scope"] == "runtime_namespace_scoped"
        assert rec["host_wide_coverage_claimed"] is False

    # 2. OCI image metadata correlates running image (provider_count == 2) + cached image (1).
    imgs = res["image_records"]
    assert len(imgs) == 2
    worker_img = next(i for i in imgs if "worker:1.4.2" in (i["image_ref"] or ""))
    assert worker_img["provider_count"] == 2
    assert len(worker_img["referenced_by_containers"]) == 2
    assert worker_img["canonical_architecture"] == "x86_64"
    assert worker_img["abi_mode"] == "native"
    cache_img = next(i for i in imgs if "sidecar-cache:0.9.0" in (i["image_ref"] or ""))
    assert cache_img["provider_count"] == 1
    assert cache_img["referenced_by_containers"] == []

    # 3. Host context is bounded and retains denied privileged daemon socket explicitly.
    host = res["host_context"]
    assert host["observation_vantage"] == "unprivileged_runtime_socket_ro"
    assert host["host_visibility"] == "runtime_reported_partial"
    assert host["host_hardware_inferred"] is False
    assert host["host_wide_coverage_claimed"] is False
    assert host["denied_providers"] == ["docker_socket_privileged:daemon_host_root_sock"]

    unresolved = {(u["provider"], u["target"], u["state"]) for u in res["unresolved_inputs"]}
    assert ("docker_socket_privileged", "daemon_host_root_sock", "denied") in unresolved

    # 4. Raw container/sandbox/host/path identifiers are suppressed from normalized_value & catalogs.
    serialized_norm = json.dumps(res["observation"]["normalized_value"])
    for raw_secret_like in (
        "synthetic-cid-placeholder-alpha-0001",
        "synthetic-sbid-placeholder-alpha-0001",
        "synthetic-worker-alpha",
        "synthetic-pod-alpha",
        "/var/lib/example-data/alpha-vol",
        "10.244.0.10",
        "SYNTHETIC-NODE-01",
        "synthetic-host-01",
        "synthetic-machine-id-placeholder-01",
        "192.0.2.10",
    ):
        assert raw_secret_like not in serialized_norm

    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert "container_scope_does_not_verify_physical_hardware" in (
        res["catalog_projection"]["hardware_catalog"]["denial_reasons"]
    )
    sw_cat = res["catalog_projection"]["software_catalog"]
    assert sw_cat["admissible"] is True
    assert len(sw_cat["entries"]) == 2
    assert _block_network_and_subprocesses == []


def test_positive_podman_rootless_arm64_multi_arch_non_collapse(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("ctr-podman-rootless-positive")
    res = ADAPTER.correlate_container_inventory(case)

    assert res["status"] == "complete"
    assert res["counts_as_pass"] is True
    assert res["observation"]["quality"]["state"] == "observed"
    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)

    host = res["host_context"]
    assert host["host_arch"] == "arm64"
    assert host["runtime_name"] == "podman"
    assert host["host_wide_coverage_claimed"] is False

    assert len(res["namespace_records"]) == 1
    assert res["namespace_records"][0]["rootless"] is True

    imgs = res["image_records"]
    assert len(imgs) == 3
    agent_imgs = [i for i in imgs if "agent:2.1.0" in (i["image_ref"] or "")]
    assert len(agent_imgs) == 2
    by_arch = {i["canonical_architecture"]: i for i in agent_imgs}
    assert by_arch["arm64"]["abi_mode"] == "native"
    assert by_arch["x86_64"]["abi_mode"] == "emulated_binfmt"

    policy_img = next(i for i in imgs if "policy-bundle:1.0.0" in (i["image_ref"] or ""))
    assert policy_img["canonical_architecture"] == "noarch"
    assert policy_img["abi_mode"] == "architecture_neutral"
    assert "synthetic-arm64-host" not in json.dumps(res["observation"]["normalized_value"])
    assert _block_network_and_subprocesses == []


def test_positive_inside_container_opaque_host_never_fabricates_host(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("ctr-inside-container-opaque-host")
    res = ADAPTER.correlate_container_inventory(case)

    assert res["status"] == "partial"
    assert res["counts_as_pass"] is True
    assert res["observation"]["quality"]["state"] == "partial"
    host = res["host_context"]
    assert host["observation_vantage"] == "inside_container"
    assert host["host_visibility"] == "opaque_isolated"
    assert host["host_os"] is None
    assert host["host_arch"] is None
    assert host["kernel_release"] is None
    assert host["host_hardware_inferred"] is False
    assert host["host_wide_coverage_claimed"] is False
    assert "REDACTED_ENV" not in json.dumps(res["observation"]["normalized_value"])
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
    res = ADAPTER.correlate_container_inventory(case)
    exp = case["expected"]

    assert res["status"] == exp["status"]
    assert res["counts_as_pass"] is exp["counts_as_pass"]
    assert len(res["namespace_records"]) == exp["namespace_count"]
    assert len(res["image_records"]) == exp["image_count"]

    if res["observation"] is not None:
        _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
        assert res["observation"]["quality"]["state"] == exp["quality_state"]
        assert res["host_context"]["denied_providers"] == exp["denied_providers"]
        assert res["host_context"]["unavailable_providers"] == exp["unavailable_providers"]
    else:
        assert exp["quality_state"] == "rejected"

    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert res["passive_boundary"] == {
        "passive_only": True,
        "compute_opt_in_granted": False,
        "elevated_attempted": False,
        "privilege_changed": False,
        "zero_container_control_commands": True,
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


def test_empty_and_partial_fields_never_fabricate_or_coerce() -> None:
    empty_res = ADAPTER.correlate_container_inventory(
        _case_by_id("ctr-empty-containers-observed")
    )
    ns_img_states = [
        st for st in empty_res["provider_states"] if st["provider_category"] in ("namespace", "image")
    ]
    assert all(st["provider_status"] == "observed_empty" for st in ns_img_states)
    assert all(st["capability_state"] == "observed" for st in ns_img_states)

    partial_res = ADAPTER.correlate_container_inventory(
        _case_by_id("ctr-partial-missing-image-fields")
    )
    assert partial_res["status"] == "partial"
    assert partial_res["image_records"][0]["layer_count"] is None
    assert partial_res["image_records"][0]["image_variant"] is None
    assert partial_res["host_context"]["kernel_release"] is None
    assert len(partial_res["unresolved_inputs"]) == 2


def test_all_denied_unavailable_blocks_catalogs_without_escalation() -> None:
    res = ADAPTER.correlate_container_inventory(
        _case_by_id("ctr-all-providers-denied-unavailable")
    )
    assert res["status"] == "unknown"
    assert res["counts_as_pass"] is False
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert res["catalog_projection"]["software_catalog"]["admissible"] is False
    for st in res["provider_states"]:
        assert st["elevated_attempted"] is False
        assert st["capability_state"] == "unknown"
        assert st["provider_status"] in ("denied", "unavailable")


def test_digest_and_arch_conflicts_block_software_catalog() -> None:
    digest_res = ADAPTER.correlate_container_inventory(_case_by_id("ctr-image-digest-conflict"))
    assert digest_res["status"] == "conflicting"
    assert digest_res["counts_as_pass"] is False
    assert digest_res["catalog_projection"]["software_catalog"]["admissible"] is False
    assert digest_res["errors"][0]["code"] == "image_digest_conflict"

    arch_res = ADAPTER.correlate_container_inventory(_case_by_id("ctr-host-arch-conflict"))
    assert arch_res["status"] == "conflicting"
    assert arch_res["counts_as_pass"] is False
    assert arch_res["errors"][0]["code"] == "host_architecture_conflict"


def test_identifier_minimization_hashes_64_hex_container_ids() -> None:
    raw_hex_id = "ab" * 32
    case = _case_by_id("ctr-containerd-ns-positive")
    case["providers"][0]["reply"]["containers"][0]["container_id"] = raw_hex_id
    res = ADAPTER.correlate_container_inventory(case)
    serialized = json.dumps(res["observation"]["normalized_value"])
    assert raw_hex_id not in serialized
    assert res["namespace_records"][0]["minimized_container_ref"] == POLICY.minimize_identifier(
        raw_hex_id, prefix="cid"
    )


def test_host_container_isolation_and_catalog_boundary_guards() -> None:
    with pytest.raises(ADAPTER.ContainerInventoryContractError) as exc_info:
        ADAPTER.assert_host_container_isolation("container_namespace", "host_wide")
    assert exc_info.value.code == "host_container_parity_forbidden"

    ADAPTER.assert_host_container_isolation("container_namespace", "container_namespace")

    case = _case_by_id("ctr-podman-rootless-positive")
    res = ADAPTER.correlate_container_inventory(case)
    imgs = res["image_records"]

    for forbidden_key in (
        "device_id",
        "tenant_id",
        "container_id",
        "minimized_container_ref",
        "k8s_namespace",
        "hostname",
        "mount_source_host_path",
    ):
        with pytest.raises(ADAPTER.ContainerCatalogBoundaryError):
            ADAPTER.project_software_catalog(
                imgs,
                snapshot_admissible=True,
                extra_fields={forbidden_key: "synthetic-unit-leak"},
            )
        with pytest.raises(ADAPTER.ContainerCatalogBoundaryError):
            ADAPTER.project_hardware_catalog(
                {"host_os": "linux"},
                extra_fields={forbidden_key: "synthetic-unit-leak"},
            )


@pytest.mark.parametrize("passive_key", sorted(POLICY.PASSIVE_VIOLATION_KEYS))
def test_every_passive_violation_key_fails_closed(passive_key: str) -> None:
    case = _case_by_id("ctr-podman-rootless-positive")
    case["providers"][2]["reply"]["data"][passive_key] = True
    res = ADAPTER.correlate_container_inventory(case)
    assert res["status"] == "rejected"
    assert res["counts_as_pass"] is False
    assert res["errors"][0]["code"] == "passive_discovery_violation"


@pytest.mark.parametrize("forbidden_provider", sorted(POLICY.FORBIDDEN_PROVIDERS))
def test_every_forbidden_provider_refused_as_unsupported(forbidden_provider: str) -> None:
    case = _case_by_id("ctr-podman-rootless-positive")
    case["providers"].append(
        {
            "provider": forbidden_provider,
            "target": "forbidden-target",
            "reply": {"status": "ok", "containers": []},
        }
    )
    res = ADAPTER.correlate_container_inventory(case)
    assert res["status"] == "unsupported"
    assert res["counts_as_pass"] is False
    assert f"{forbidden_provider}:forbidden-target" in res["host_context"]["unsupported_providers"]


def test_secret_rejection_never_echoes_secret_value() -> None:
    case = _case_by_id("ctr-rejected-secret-present")
    sentinel = "synthetic-placeholder-test-registry-token-value"
    res = ADAPTER.correlate_container_inventory(case)
    assert res["status"] == "rejected"
    assert res["errors"][0]["code"] == "secret_present"
    assert sentinel not in json.dumps(res)


def test_escalation_invalid_metadata_and_arch_normalization_boundaries() -> None:
    elevated_case = _case_by_id("ctr-podman-rootless-positive")
    elevated_case["elevated"] = True
    res = ADAPTER.correlate_container_inventory(elevated_case)
    assert res["status"] == "rejected"
    assert res["errors"][0]["code"] == "privilege_escalation_forbidden"

    bad_time_case = _case_by_id("ctr-podman-rootless-positive")
    bad_time_case["ingested_at"] = "2026-12-07T17:00:00Z"
    assert ADAPTER.correlate_container_inventory(bad_time_case)["status"] == "rejected"

    bad_uuid_case = _case_by_id("ctr-podman-rootless-positive")
    bad_uuid_case["device_id"] = "not-a-uuid"
    assert ADAPTER.correlate_container_inventory(bad_uuid_case)["status"] == "rejected"

    assert ADAPTER.correlate_container_inventory(["not-a-dict"])["status"] == "rejected"

    assert POLICY.normalize_container_arch(None)["canonical_id"] == "unknown"
    assert POLICY.normalize_container_arch("")["canonical_id"] == "unknown"
    assert POLICY.normalize_container_arch("s390x")["canonical_id"] == "unsupported"
    assert POLICY.normalize_container_arch("custom-abi-xyz")["canonical_id"] == "opaque"
    assert POLICY.normalize_container_arch("aarch64", host_arch="arm64")["abi_mode"] == "native"
    assert POLICY.normalize_container_arch("amd64", host_arch="arm64")["abi_mode"] == "emulated_binfmt"
