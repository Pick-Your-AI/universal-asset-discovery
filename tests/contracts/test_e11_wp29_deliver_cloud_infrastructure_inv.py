"""Offline contract tests for UAD-E11-WP29-T01 (#852): Cloud infrastructure inventory.

Exercises the passive, least-privilege cloud infrastructure inventory collector
across independent AWS, Azure, and GCP provider profiles, validating account
scope, region/zone scope, assumed-role least-privilege bounds, denied and
unavailable capability retention, missing/conflicting/malformed/unsupported
inputs, three-collection separation, passive Phase 1 fail-closed boundaries, and
documentation synchronization.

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
CLOUD_DIR = ROOT / "collectors" / "cloud" / "infrastructure"
POLICY_PATH = CLOUD_DIR / "e11_wp29_cloud_policy.py"
COLLECTOR_PATH = CLOUD_DIR / "e11_wp29_cloud_collector.py"
FIXTURES_PATH = CLOUD_DIR / "e11_wp29_cloud_fixtures.json"
WP_DOC_PATH = ROOT / "docs" / "work-packages" / "UAD-E11-WP29.md"
SUPPORT_DOC_PATH = ROOT / "docs" / "platform-support" / "deliver-cloud-infrastructure-inv.md"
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


POLICY = _load_module("e11_wp29_cloud_policy", POLICY_PATH)
COLLECTOR = _load_module("e11_wp29_cloud_collector", COLLECTOR_PATH)
FIXTURE: dict[str, Any] = COLLECTOR.load_fixture(FIXTURES_PATH)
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
        ROOT / "collectors" / "cloud",
        CLOUD_DIR,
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
        "boto3",
        "botocore",
        "azure",
        "google",
    }
    for path in (POLICY_PATH, COLLECTOR_PATH):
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
    assert FIXTURE["work_item"] == "UAD-E11-WP29-T01"
    assert FIXTURE["parent_work_item"] == "UAD-E11-WP29"
    assert FIXTURE["issue"] == 852
    assert FIXTURE["parent_issue"] == 832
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

    assert "UAD-E11-WP29" in wp_text
    assert "UAD-E11-WP29-T01" in wp_text
    assert "cloud-aws-readonly-positive" in wp_text
    assert "cloud-gcp-readonly-positive" in wp_text

    assert "UAD-E11-WP29-T01" in support_text
    for key, url in POLICY.PINNED_REFERENCES.items():
        assert key in support_text
        assert url in support_text

    assert _extract_doc_block(support_text, "CLOUD PROFILE TABLE") == (
        POLICY.render_cloud_profile_table()
    )
    assert _extract_doc_block(support_text, "PROVIDER POLICY TABLE") == (
        POLICY.render_provider_policy_table()
    )
    assert _extract_doc_block(support_text, "CASE MATRIX TABLE") == (
        COLLECTOR.render_case_matrix_table(FIXTURE)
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
    cloud_row = next(
        row for row in matrix["platforms"] if row["platform"] == "Cloud-hosted infrastructure"
    )
    assert cloud_row["status"] == "not-yet-verified"
    assert cloud_row["evidence"] is None


# ---------------------------------------------------------------------------
# 2. Positive cases defined in docs/work-packages/UAD-E11-WP29.md
# ---------------------------------------------------------------------------


def test_positive_aws_least_privilege_inventory_and_correlation(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("cloud-aws-readonly-positive")
    res = COLLECTOR.collect_cloud_infrastructure_inventory(case)

    assert res["status"] == "partial"
    assert res["counts_as_pass"] is True
    assert res["errors"] == []

    scope = res["scope_validation"]
    assert scope["provider_profile"] == "aws"
    assert scope["account_scope"]["declared_account_id"] == "111122223333"
    assert scope["account_scope"]["validated"] is True
    assert scope["region_scope"]["allowed_regions"] == ["us-east-1"]
    assert scope["region_scope"]["validated"] is True
    assert scope["assumed_role"]["status"] == "validated"
    assert scope["assumed_role"]["read_only_scoped"] is True
    assert scope["assumed_role"]["escalation_attempted"] is False

    # Denied IAM capability is explicitly retained in provider_states and unresolved_inputs.
    assert res["denied_providers"] == ["aws_iam:GetAccountSummary"]
    unresolved_keys = {(u["provider"], u["target"], u["state"]) for u in res["unresolved_inputs"]}
    assert ("aws_iam", "GetAccountSummary", "denied") in unresolved_keys

    # DescribeRegions retains opted-in and not-opted-in region states.
    region_map = {r["region"]: r for r in res["region_states"]}
    assert region_map["us-east-1"]["opt_in_status"] == "opt-in-not-required"
    assert region_map["ap-east-1"]["opt_in_status"] == "not-opted-in"

    # Metadata + EC2 DescribeInstances correlate i-0synthetic00000001 with provider_count == 2.
    instances = res["correlated_instances"]
    assert len(instances) == 2
    by_id = {inst["instance_id"]: inst for inst in instances}
    inst1 = by_id["i-0synthetic00000001"]
    assert inst1["provider_count"] == 2
    assert set(inst1["observed_providers"]) == {"aws_imds:imds_v2", "aws_ec2:DescribeInstances"}
    assert inst1["canonical_architecture"] == "x86_64"
    inst2 = by_id["i-0synthetic00000002"]
    assert inst2["canonical_architecture"] == "arm64"
    assert inst2["instance_type"] == "c7g.medium"

    # Sensitive network/credential fields suppressed from normalized observation and catalogs.
    suppressed = res["raw_lineage"]["suppressed_fields"]
    assert any(s.endswith(".private_ip") for s in suppressed)
    assert any(s.endswith(".mac_address") for s in suppressed)
    assert any(s.endswith(".hostname") for s in suppressed)
    assert any(s.endswith(".iam_role_credentials") for s in suppressed)
    assert any(s.endswith(".vpc_id") for s in suppressed)

    hw_cat = res["catalog_projection"]["hardware_catalog"]
    sw_cat = res["catalog_projection"]["software_catalog"]
    assert hw_cat["admissible"] is True
    assert sw_cat["admissible"] is True
    assert {e["instance_type"] for e in hw_cat["entries"]} == {"m6i.large", "c7g.medium"}
    assert "111122223333" not in json.dumps(hw_cat)
    assert "192.0.2.10" not in json.dumps(hw_cat)
    assert "i-0synthetic00000001" not in json.dumps(hw_cat)

    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
    assert _block_network_and_subprocesses == []


def test_positive_gcp_compute_viewer_complete_inventory(
    _block_network_and_subprocesses: list[str],
) -> None:
    case = _case_by_id("cloud-gcp-readonly-positive")
    res = COLLECTOR.collect_cloud_infrastructure_inventory(case)

    assert res["status"] == "complete"
    assert res["counts_as_pass"] is True
    assert res["observation"]["quality"]["state"] == "observed"
    _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)

    instances = res["correlated_instances"]
    assert len(instances) == 2
    by_id = {inst["instance_id"]: inst for inst in instances}
    assert by_id["gcp-synthetic-inst-01"]["provider_count"] == 2
    assert by_id["gcp-synthetic-inst-01"]["canonical_architecture"] == "x86_64"
    assert by_id["gcp-synthetic-inst-02"]["canonical_architecture"] == "arm64"
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is True
    assert res["catalog_projection"]["software_catalog"]["admissible"] is True
    assert _block_network_and_subprocesses == []


# ---------------------------------------------------------------------------
# 3. Parametrized fixture suite across all positive, missing, conflicting, negative cases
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
    res = COLLECTOR.collect_cloud_infrastructure_inventory(case)
    exp = case["expected"]

    assert res["status"] == exp["status"]
    assert res["counts_as_pass"] is exp["counts_as_pass"]
    assert len(res["correlated_instances"]) == exp["correlated_instance_count"]

    if res["observation"] is not None:
        _assert_matches_v1_schema(res["observation"], OBS_SCHEMA)
        assert res["observation"]["quality"]["state"] == exp["quality_state"]
        assert res["denied_providers"] == exp["denied_providers"]
        assert res["unavailable_providers"] == exp["unavailable_providers"]
    else:
        assert exp["quality_state"] == "rejected"

    assert res["passive_boundary"] == {
        "passive_only": True,
        "compute_opt_in_granted": False,
        "elevated_attempted": False,
        "privilege_changed": False,
        "zero_device_control_commands": True,
        "zero_cloud_mutations": True,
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
# 4. Missing, conflicting, unauthorized, role & scope validation controls
# ---------------------------------------------------------------------------


def test_empty_compute_and_partial_fields_never_fabricate_or_coerce() -> None:
    azure_res = COLLECTOR.collect_cloud_infrastructure_inventory(
        _case_by_id("cloud-azure-empty-region-observed")
    )
    vm_state = next(
        st for st in azure_res["provider_states"] if st["target"] == "VirtualMachines_List"
    )
    assert vm_state["provider_status"] == "observed_empty"
    assert vm_state["capability_state"] == "observed"

    partial_res = COLLECTOR.collect_cloud_infrastructure_inventory(
        _case_by_id("cloud-aws-partial-missing-fields")
    )
    assert partial_res["status"] == "partial"
    inst = partial_res["correlated_instances"][0]
    assert inst["canonical_architecture"] == "unknown"
    assert inst["os_version"] is None
    imds_state = partial_res["provider_states"][0]
    assert imds_state["missing_fields"] == ["architecture", "os_version"]


def test_all_denied_unavailable_never_escalates_and_blocks_catalog() -> None:
    res = COLLECTOR.collect_cloud_infrastructure_inventory(
        _case_by_id("cloud-aws-all-providers-denied-unavailable")
    )
    assert res["status"] == "unknown"
    assert res["counts_as_pass"] is False
    assert res["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert res["catalog_projection"]["software_catalog"]["admissible"] is False
    for st in res["provider_states"]:
        assert st["elevated_attempted"] is False
        assert st["capability_state"] == "unknown"
        assert st["provider_status"] in ("denied", "unavailable")


def test_account_and_region_scope_conflicts_block_catalog_admission() -> None:
    acct_res = COLLECTOR.collect_cloud_infrastructure_inventory(
        _case_by_id("cloud-aws-account-scope-conflict")
    )
    assert acct_res["status"] == "conflicting"
    assert acct_res["scope_validation"]["account_scope"]["validated"] is False
    assert acct_res["catalog_projection"]["hardware_catalog"]["admissible"] is False
    assert acct_res["catalog_projection"]["software_catalog"]["admissible"] is False

    reg_res = COLLECTOR.collect_cloud_infrastructure_inventory(
        _case_by_id("cloud-aws-region-zone-conflict")
    )
    assert reg_res["status"] == "conflicting"
    assert reg_res["scope_validation"]["region_scope"]["validated"] is False
    conflict_codes = {err["code"] for err in reg_res["errors"]}
    assert conflict_codes == {"region_scope_conflict", "region_zone_conflict"}
    assert reg_res["catalog_projection"]["hardware_catalog"]["admissible"] is False


def test_not_opted_in_allowed_region_is_recorded_unresolved() -> None:
    case = _case_by_id("cloud-aws-readonly-positive")
    case["region_scope"]["allowed_regions"] = ["us-east-1", "ap-east-1"]
    res = COLLECTOR.collect_cloud_infrastructure_inventory(case)
    assert any(
        u["provider"] == "region_scope"
        and u["target"] == "ap-east-1"
        and u["reason_code"] == "region_not_opted_in"
        for u in res["unresolved_inputs"]
    )


def test_assumed_role_least_privilege_and_boundary_rejections() -> None:
    for bad_policy in ("AdministratorAccess", "PowerUserAccess", "Owner", "roles/owner", "*:*"):
        case = _case_by_id("cloud-aws-readonly-positive")
        case["assumed_role"]["attached_policies"] = [bad_policy]
        res = COLLECTOR.collect_cloud_infrastructure_inventory(case)
        assert res["status"] == "rejected"
        assert res["errors"][0]["code"] == "overprivileged_role_rejected"

    root_case = _case_by_id("cloud-aws-readonly-positive")
    root_case["assumed_role"]["principal_arn_or_id"] = "arn:aws:iam::111122223333:root"
    root_res = COLLECTOR.collect_cloud_infrastructure_inventory(root_case)
    assert root_res["status"] == "rejected"
    assert root_res["errors"][0]["code"] == "root_principal_forbidden"

    dur_case = _case_by_id("cloud-aws-readonly-positive")
    dur_case["assumed_role"]["session_duration_seconds"] = 7200
    assert COLLECTOR.collect_cloud_infrastructure_inventory(dur_case)["status"] == "rejected"

    mismatch_case = _case_by_id("cloud-aws-readonly-positive")
    mismatch_case["assumed_role"]["account_id"] = "999988887777"
    mismatch_res = COLLECTOR.collect_cloud_infrastructure_inventory(mismatch_case)
    assert mismatch_res["status"] == "conflicting"
    assert any(e["code"] == "assumed_role_account_mismatch" for e in mismatch_res["errors"])

    expired_case = _case_by_id("cloud-aws-assumed-role-denied")
    expired_case["assumed_role"]["status"] = "expired"
    expired_case["providers"][0]["reply"] = {
        "status": "error",
        "kind": "auth_failed",
        "http_status": 401,
        "error_code": "ExpiredToken",
    }
    expired_res = COLLECTOR.collect_cloud_infrastructure_inventory(expired_case)
    assert expired_res["status"] == "unknown"
    assert expired_res["scope_validation"]["assumed_role"]["status"] == "expired"
    assert expired_res["provider_states"][0]["permission_state"] == "auth_failed"


def test_cross_provider_parity_and_cross_tenant_fail_closed() -> None:
    with pytest.raises(COLLECTOR.CloudInventoryContractError) as exc_info:
        COLLECTOR.assert_cross_provider_parity_forbidden("aws", "azure")
    assert exc_info.value.code == "cross_provider_parity_forbidden"

    with pytest.raises(COLLECTOR.CloudInventoryContractError):
        COLLECTOR.assert_cross_provider_parity_forbidden("gcp", "aws")

    COLLECTOR.assert_cross_provider_parity_forbidden("aws", "aws")

    # Cross-provider API on AWS case is refused as unsupported.
    cross_api_case = _case_by_id("cloud-aws-readonly-positive")
    cross_api_case["providers"].append(
        {
            "provider": "azure_arm_compute",
            "target": "VirtualMachines_List",
            "reply": {"status": "ok", "instances": []},
        }
    )
    cross_api_res = COLLECTOR.collect_cloud_infrastructure_inventory(cross_api_case)
    assert cross_api_res["status"] == "unsupported"
    assert "azure_arm_compute:VirtualMachines_List" in cross_api_res["unsupported_providers"]

    # Cross-tenant observation fails closed.
    cross_tenant_case = _case_by_id("cloud-aws-readonly-positive")
    cross_tenant_case["expected_tenant_id"] = "tenant-other-002"
    tenant_res = COLLECTOR.collect_cloud_infrastructure_inventory(cross_tenant_case)
    assert tenant_res["status"] == "rejected"
    assert tenant_res["errors"][0]["code"] == "cross_tenant_violation"


def test_three_collection_catalog_boundary_rejects_unit_account_and_secret_leaks() -> None:
    res = COLLECTOR.collect_cloud_infrastructure_inventory(
        _case_by_id("cloud-aws-readonly-positive")
    )
    instances = res["correlated_instances"]

    for forbidden_key in (
        "device_id",
        "tenant_id",
        "account_id",
        "subscription_id",
        "project_id",
        "instance_id",
        "private_ip",
        "role_arn",
    ):
        with pytest.raises(COLLECTOR.CloudCatalogBoundaryError):
            COLLECTOR.project_hardware_catalog(
                instances,
                admissible=True,
                extra_fields={forbidden_key: "synthetic-unit-leak"},
            )

        with pytest.raises(COLLECTOR.CloudCatalogBoundaryError):
            COLLECTOR.project_software_catalog(
                instances,
                admissible=True,
                extra_fields={forbidden_key: "synthetic-unit-leak"},
            )


@pytest.mark.parametrize("passive_key", sorted(POLICY.PASSIVE_VIOLATION_KEYS))
def test_every_passive_violation_key_fails_closed(passive_key: str) -> None:
    case = _case_by_id("cloud-aws-readonly-positive")
    case["providers"][0]["reply"]["data"][passive_key] = True
    res = COLLECTOR.collect_cloud_infrastructure_inventory(case)
    assert res["status"] == "rejected"
    assert res["counts_as_pass"] is False
    assert res["errors"][0]["code"] == "passive_discovery_violation"


@pytest.mark.parametrize("forbidden_provider", sorted(POLICY.FORBIDDEN_PROVIDERS))
def test_every_forbidden_provider_refused_as_unsupported(forbidden_provider: str) -> None:
    case = _case_by_id("cloud-aws-readonly-positive")
    case["providers"].append(
        {
            "provider": forbidden_provider,
            "target": "forbidden-target",
            "reply": {"status": "ok", "data": {}},
        }
    )
    res = COLLECTOR.collect_cloud_infrastructure_inventory(case)
    assert res["status"] == "unsupported"
    assert res["counts_as_pass"] is False
    assert f"{forbidden_provider}:forbidden-target" in res["unsupported_providers"]


def test_secret_rejection_never_echoes_secret_value() -> None:
    case = _case_by_id("cloud-rejected-secret-present")
    sentinel = "synthetic-placeholder-test-cloud-secret-val"
    res = COLLECTOR.collect_cloud_infrastructure_inventory(case)
    assert res["status"] == "rejected"
    assert res["errors"][0]["code"] == "secret_present"
    assert sentinel not in json.dumps(res)


def test_invalid_inputs_imds_v1_mode_and_arch_normalization_boundaries() -> None:
    imds_v1_mode_case = _case_by_id("cloud-aws-readonly-positive")
    imds_v1_mode_case["providers"][0]["reply"]["data"]["metadata_version"] = "imds_v1"
    assert COLLECTOR.collect_cloud_infrastructure_inventory(imds_v1_mode_case)["status"] == "unsupported"

    bad_acct = _case_by_id("cloud-aws-readonly-positive")
    bad_acct["account_scope"]["account_id"] = "not-12-digits"
    assert COLLECTOR.collect_cloud_infrastructure_inventory(bad_acct)["status"] == "rejected"

    bad_reg = _case_by_id("cloud-aws-readonly-positive")
    bad_reg["region_scope"]["allowed_regions"] = ["invalid region!"]
    assert COLLECTOR.collect_cloud_infrastructure_inventory(bad_reg)["status"] == "rejected"

    bad_time = _case_by_id("cloud-aws-readonly-positive")
    bad_time["ingested_at"] = "2026-12-07T17:00:00Z"
    assert COLLECTOR.collect_cloud_infrastructure_inventory(bad_time)["status"] == "rejected"

    bad_uuid = _case_by_id("cloud-aws-readonly-positive")
    bad_uuid["device_id"] = "not-a-uuid"
    assert COLLECTOR.collect_cloud_infrastructure_inventory(bad_uuid)["status"] == "rejected"

    assert COLLECTOR.collect_cloud_infrastructure_inventory(["not-a-dict"])["status"] == "rejected"

    assert POLICY.normalize_cloud_arch(None)["canonical_id"] == "unknown"
    assert POLICY.normalize_cloud_arch("")["canonical_id"] == "unknown"
    assert POLICY.normalize_cloud_arch("riscv64")["canonical_id"] == "unsupported"
    assert POLICY.normalize_cloud_arch("custom-cloud-arch")["canonical_id"] == "opaque"
    assert POLICY.normalize_cloud_arch("amd64")["canonical_id"] == "x86_64"
    assert POLICY.normalize_cloud_arch("aarch64")["canonical_id"] == "arm64"
