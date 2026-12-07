"""Offline stdlib-only contract tests for UAD-E17-WP10-T01-ST01 (#1310).

Verifies phased rollout, canary source scoping, tenant disablement, consent
revocation, and source-unavailable fail-closed behavior against the parent T01
module (``deploy/collector/e17_wp10_an_opt_in_passive_collector_rollout.py``),
``deploy/collector/manifest.yaml``, and synthetic fixture scenarios
(``tests/fixtures/release/e17-wp10-st01/phased-rollout-and-revocation-cases.json``).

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

import pytest

ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "deploy" / "collector" / "manifest.yaml"
MODULE_PATH = (
    ROOT / "deploy" / "collector" / "e17_wp10_an_opt_in_passive_collector_rollout.py"
)
FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "release"
    / "e17-wp10-st01"
    / "phased-rollout-and-revocation-cases.json"
)
DOC_PATH = ROOT / "docs" / "release" / "an-opt-in-passive-collector-rollout.md"

SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key_block"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "aws_access_key"),
    (re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"), "github_token"),
    (re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "slack_token"),
    (re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"), "stripe_live_key"),
    (re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"), "stripe_restricted_key"),
    (re.compile(r"AIza[0-9A-Za-z_-]{20,}"), "google_api_key"),
    (
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "jwt",
    ),
)


def _load_parent_module() -> Any:
    """Load parent T01 module via spec_from_file_location, registering sys.modules first."""
    mod_name = "uad_e17_wp10_t01_passive_collector_rollout_st01"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


T01 = _load_parent_module()
FIXTURE = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
MANIFEST = T01.load_manifest(MANIFEST_PATH)


@pytest.fixture
def offline_and_subprocess_spy(
    monkeypatch: pytest.MonkeyPatch,
) -> list[tuple[str, tuple, dict]]:
    """Fail-closed spy preventing any subprocess execution or live network sockets."""
    calls: list[tuple[str, tuple, dict]] = []

    def _trap(name: str):
        def _blocked(*args, **kwargs):
            calls.append((name, args, kwargs))
            raise AssertionError(f"forbidden call via {name}: {args!r}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", _trap("socket.getaddrinfo"))
    return calls


def _prepare_source_tree(base_dir: Path, mode: str) -> Path:
    """Create a synthetic source tree matching the scenario's source_tree_mode."""
    tree = base_dir / f"source-{mode}"
    if mode == "absent_dir":
        return tree

    T01.populate_synthetic_source_tree(tree)
    if mode == "valid":
        return tree
    if mode == "missing_host_info_marker":
        (tree / "boinc" / "host_info.json").unlink()
        return tree
    if mode == "empty_marker":
        (tree / "foldingathome" / "bastet_snapshot.json").write_text(
            "   \n", encoding="utf-8"
        )
        return tree
    if mode == "malformed_marker":
        (tree / "foldingathome" / "bastet_snapshot.json").write_text(
            "{malformed-synthetic-json", encoding="utf-8"
        )
        return tree
    raise ValueError(f"unsupported source_tree_mode in fixture: {mode!r}")


def _apply_lifecycle_sequence(
    ctrl: Any,
    *,
    tenant_id: str,
    device_id: str,
    source_id: str,
    steps: list[str],
) -> None:
    """Execute deterministic lifecycle steps on the T01 controller."""
    for step in steps:
        if step == "install":
            evt = ctrl.install(tenant_id, device_id, source_id, version="1.0.0")
        elif step == "grant_consent_passive":
            evt = ctrl.grant_consent(
                tenant_id,
                device_id,
                source_id,
                capability=T01.CAPABILITY_PASSIVE_DISCOVERY,
                state="active",
            )
        elif step == "grant_consent_expired":
            evt = ctrl.grant_consent(
                tenant_id,
                device_id,
                source_id,
                capability=T01.CAPABILITY_PASSIVE_DISCOVERY,
                state="expired",
            )
        elif step == "pause":
            evt = ctrl.pause(tenant_id, device_id, source_id)
        elif step == "revoke":
            evt = ctrl.revoke(tenant_id, device_id, source_id)
        elif step == "upgrade_1_0_2":
            evt = ctrl.upgrade(
                tenant_id, device_id, source_id, target_version="1.0.2"
            )
        elif step == "disable_tenant":
            ctrl.set_tenant_enabled(tenant_id, False)
            continue
        else:
            raise ValueError(f"unknown lifecycle step: {step!r}")

        assert evt["jobs_launched"] == 0
        assert evt["subprocess_calls"] == 0
        assert evt["prompt_emitted"] is False


# ---------------------------------------------------------------------------
# 1. Fixture, manifest, and release doc integrity
# ---------------------------------------------------------------------------


def test_st01_fixture_manifest_and_doc_hygiene() -> None:
    assert FIXTURE["work_item"] == "UAD-E17-WP10-T01-ST01"
    assert FIXTURE["issue_number"] == 1310
    assert FIXTURE["parent_work_item"] == "UAD-E17-WP10-T01"
    assert FIXTURE["parent_issue_number"] == 1287
    assert FIXTURE["deliverables"] == ["deploy/collector/manifest.yaml"]
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["operational_approval_granted"] is False
    assert FIXTURE["collections_boundary"] == {
        "user_data_isolated": True,
        "hardware_catalog_isolated": True,
        "software_catalog_isolated": True,
        "passive_discovery_only": True,
        "compute_opt_in_granted": False,
    }

    assert MANIFEST["subtask_work_item"] == "UAD-E17-WP10-T01-ST01"
    assert T01.validate_manifest(MANIFEST) == []
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "docs" / "__init__.py").exists()
    assert not (ROOT / "db").exists()

    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "UAD-E17-WP10-T01-ST01" in doc_text
    assert "#1310" in doc_text
    assert "phased-rollout-and-revocation-cases.json" in doc_text
    assert "test_e17_wp10_st01_phased_rollout_and_revocation.py" in doc_text

    raw_fixture = FIXTURE_PATH.read_text(encoding="utf-8")
    raw_manifest = MANIFEST_PATH.read_text(encoding="utf-8")
    for label_path, content in (
        (FIXTURE_PATH.name, raw_fixture),
        (MANIFEST_PATH.name, raw_manifest),
        (DOC_PATH.name, doc_text),
    ):
        for pattern, secret_label in SECRET_PATTERNS:
            assert not pattern.search(content), f"unexpected {secret_label} in {label_path}"


# ---------------------------------------------------------------------------
# 2. ST01 negative manifest mutations fail closed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["negative_manifest_mutations"],
    ids=lambda c: c["case_id"],
)
def test_st01_negative_manifest_mutations_fail_closed(case: dict[str, Any]) -> None:
    mutated = copy.deepcopy(MANIFEST)
    cursor: Any = mutated
    for key in case["path"][:-1]:
        cursor = cursor[key]
    cursor[case["path"][-1]] = case["value"]

    violations = T01.validate_manifest(mutated)
    assert any(case["expected_violation"] in v for v in violations), violations
    with pytest.raises(T01.ManifestValidationError):
        T01.PassiveCollectorRolloutController(mutated)


# ---------------------------------------------------------------------------
# 3. Fixture-driven canary, disabled-tenant, revocation & source-unavailable cases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "case",
    FIXTURE["canary_and_blocked_scenarios"],
    ids=lambda c: c["case_id"],
)
def test_st01_fixture_canary_and_blocked_scenarios(
    case: dict[str, Any],
    tmp_path: Path,
    offline_and_subprocess_spy: list,
) -> None:
    ctrl = T01.PassiveCollectorRolloutController(MANIFEST)
    transmissions: list[dict[str, Any]] = []
    source_root = _prepare_source_tree(tmp_path, case["source_tree_mode"])

    ctrl.register_device(
        case["tenant_id"],
        case["device_id"],
        case["platform_id"],
        tenant_enabled=case["tenant_enabled"],
        canary_permitted_sources=case["canary_permitted_sources"],
    )
    _apply_lifecycle_sequence(
        ctrl,
        tenant_id=case["tenant_id"],
        device_id=case["device_id"],
        source_id=case["source_id"],
        steps=case["lifecycle_sequence"],
    )

    result = ctrl.evaluate_and_collect(
        case["tenant_id"],
        case["device_id"],
        case["source_id"],
        source_root=source_root,
        transport_fn=transmissions.append,
        collection=case["collection"],
        prompt_if_eligible=case["prompt_if_eligible"],
    )

    expected = case["expected"]
    assert result["status"] == expected["status"]
    assert result["read_permitted"] is expected["read_permitted"]
    assert result["transmit_permitted"] is expected["transmit_permitted"]
    assert result["read_attempts"] == expected["read_attempts"]
    assert result["transmission_attempts"] == expected["transmission_attempts"]
    assert result["jobs_launched"] == expected["jobs_launched"]
    assert result["subprocess_calls"] == expected["subprocess_calls"]
    assert result["prompt_emitted"] is expected["prompt_emitted"]
    assert result["collection"] == T01.USER_DATA_SCHEMA

    if "reason_prefix" in expected:
        assert result["reason"].startswith(expected["reason_prefix"])

    if case["kind"] == "positive":
        assert len(transmissions) == 1
        obs = result["observation"]
        assert obs is not None
        assert obs["target_collection"] == expected["target_collection"]
        assert obs["catalog_id"] is expected["catalog_id"]
        assert obs["match_confidence"] is None
        assert obs["source_key"] == case["source_id"]
        assert obs["unknown_fields"] == expected["expected_unknown_fields"]
        for field in T01.REQUIRED_LINEAGE_FIELDS:
            assert field in obs
    else:
        assert transmissions == []
        assert result["observation"] is None

    assert offline_and_subprocess_spy == []


# ---------------------------------------------------------------------------
# 4. Canary single-source isolation & disabled-tenant zero-probe guarantees
# ---------------------------------------------------------------------------


def test_canary_receives_only_permitted_source_across_all_candidates(
    tmp_path: Path,
    offline_and_subprocess_spy: list,
) -> None:
    source_root = _prepare_source_tree(tmp_path, "valid")
    ctrl = T01.PassiveCollectorRolloutController(MANIFEST)
    transmissions: list[dict[str, Any]] = []

    tenant = "tenant-synthetic-canary-matrix"
    device = "00000000-0000-4000-8000-000000002101"
    ctrl.register_device(
        tenant,
        device,
        "linux-x86_64",
        tenant_enabled=True,
        canary_permitted_sources={"boinc"},
    )
    for src in ("boinc", "foldingathome", "fleet", "osquery", "apple-mdm"):
        ctrl.install(tenant, device, src)
        ctrl.grant_consent(tenant, device, src)

    results = {
        src: ctrl.evaluate_and_collect(
            tenant,
            device,
            src,
            source_root=source_root,
            transport_fn=transmissions.append,
        )
        for src in ("boinc", "foldingathome", "fleet", "osquery", "apple-mdm")
    }

    assert results["boinc"]["status"] == T01.STATUS_ALLOWED
    assert results["boinc"]["read_attempts"] == 1
    assert results["boinc"]["transmission_attempts"] == 1
    assert results["foldingathome"]["status"] == T01.STATUS_SOURCE_NOT_PERMITTED_FOR_CANARY
    assert results["foldingathome"]["read_attempts"] == 0
    assert results["foldingathome"]["transmission_attempts"] == 0
    assert results["fleet"]["status"] == T01.STATUS_ADAPTER_GATED
    assert results["osquery"]["status"] == T01.STATUS_ADAPTER_GATED
    assert results["apple-mdm"]["status"] == T01.STATUS_PLATFORM_UNSUPPORTED
    assert [t["source_key"] for t in transmissions] == ["boinc"]
    assert offline_and_subprocess_spy == []


def test_disabled_tenant_performs_zero_source_probes_and_suppresses_prompts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    offline_and_subprocess_spy: list,
) -> None:
    source_root = _prepare_source_tree(tmp_path, "valid")
    ctrl = T01.PassiveCollectorRolloutController(MANIFEST)
    transmissions: list[dict[str, Any]] = []

    probe_calls: list[str] = []
    monkeypatch.setattr(
        ctrl,
        "_probe_synthetic_source",
        lambda source_id, root: probe_calls.append(source_id)
        or (True, "should_not_probe", {}),
    )

    tenant = "tenant-synthetic-disabled-probe-guard"
    device = "00000000-0000-4000-8000-000000002201"
    ctrl.register_device(
        tenant,
        device,
        "linux-x86_64",
        tenant_enabled=False,
        canary_permitted_sources={"boinc"},
    )
    ctrl.install(tenant, device, "boinc")
    ctrl.grant_consent(tenant, device, "boinc")

    for _ in range(3):
        res = ctrl.evaluate_and_collect(
            tenant,
            device,
            "boinc",
            source_root=source_root,
            transport_fn=transmissions.append,
            prompt_if_eligible=True,
        )
        assert res["status"] == T01.STATUS_TENANT_DISABLED
        assert res["read_attempts"] == 0
        assert res["transmission_attempts"] == 0
        assert res["prompt_emitted"] is False
        assert res["jobs_launched"] == 0

    assert probe_calls == []
    assert transmissions == []
    assert offline_and_subprocess_spy == []


def test_revocation_and_prompt_suppression_and_compute_boundary(
    tmp_path: Path,
    offline_and_subprocess_spy: list,
) -> None:
    source_root = _prepare_source_tree(tmp_path, "valid")
    ctrl = T01.PassiveCollectorRolloutController(MANIFEST)
    transmissions: list[dict[str, Any]] = []

    tenant = "tenant-synthetic-revocation-cycle"
    device = "00000000-0000-4000-8000-000000002301"
    ctrl.register_device(
        tenant,
        device,
        "linux-x86_64",
        tenant_enabled=True,
        canary_permitted_sources={"boinc"},
    )
    ctrl.install(tenant, device, "boinc", version="1.0.0")

    # Separate compute opt-in cannot be granted through passive rollout.
    blocked_compute = ctrl.grant_consent(
        tenant, device, "boinc", capability=T01.CAPABILITY_COMPUTE_PARTICIPATION
    )
    assert blocked_compute["accepted"] is False
    assert blocked_compute["status"] == T01.STATUS_COMPUTE_OPT_IN_BLOCKED

    # Missing consent prompts at most once, then suppresses subsequent prompts.
    first_prompt = ctrl.evaluate_and_collect(
        tenant,
        device,
        "boinc",
        source_root=source_root,
        transport_fn=transmissions.append,
        prompt_if_eligible=True,
    )
    second_prompt = ctrl.evaluate_and_collect(
        tenant,
        device,
        "boinc",
        source_root=source_root,
        transport_fn=transmissions.append,
        prompt_if_eligible=True,
    )
    assert first_prompt["status"] == T01.STATUS_CONSENT_UNAVAILABLE
    assert first_prompt["prompt_emitted"] is True
    assert first_prompt["prompt_count"] == 1
    assert second_prompt["status"] == T01.STATUS_CONSENT_UNAVAILABLE
    assert second_prompt["prompt_emitted"] is False
    assert second_prompt["prompt_count"] == 1

    # Grant passive consent -> 1 transmission; revoke -> 0 further transmissions across upgrades.
    ctrl.grant_consent(tenant, device, "boinc", capability=T01.CAPABILITY_PASSIVE_DISCOVERY)
    allowed = ctrl.evaluate_and_collect(
        tenant,
        device,
        "boinc",
        source_root=source_root,
        transport_fn=transmissions.append,
    )
    assert allowed["status"] == T01.STATUS_ALLOWED
    assert len(transmissions) == 1

    revoked_evt = ctrl.revoke(tenant, device, "boinc", reason="synthetic_user_revoked")
    assert revoked_evt["status"] == T01.STATUS_CONSENT_REVOKED
    assert revoked_evt["prompt_suppressed"] is True

    upg_evt = ctrl.upgrade(tenant, device, "boinc", target_version="1.1.0")
    assert upg_evt["consent_state_preserved"] == "revoked"
    assert upg_evt["jobs_launched"] == 0

    # Even re-calling pause after revoke preserves terminal revoked consent state.
    ctrl.pause(tenant, device, "boinc")
    after_revoke = ctrl.evaluate_and_collect(
        tenant,
        device,
        "boinc",
        source_root=source_root,
        transport_fn=transmissions.append,
        prompt_if_eligible=True,
    )
    assert after_revoke["status"] == T01.STATUS_CONSENT_REVOKED
    assert after_revoke["read_attempts"] == 0
    assert after_revoke["transmission_attempts"] == 0
    assert after_revoke["prompt_emitted"] is False
    assert len(transmissions) == 1
    assert offline_and_subprocess_spy == []


# ---------------------------------------------------------------------------
# 5. Dry-run and CLI contract verification
# ---------------------------------------------------------------------------


def test_st01_dry_run_contract_one_allowed_and_three_blocked(
    tmp_path: Path,
    offline_and_subprocess_spy: list,
) -> None:
    report = T01.run_rollout_dry_run(MANIFEST, source_root=tmp_path)
    contract = FIXTURE["dry_run_contract"]

    assert report["dry_run"] is True
    assert report["synthetic_only"] is True
    assert report["allowed_canary"][contract["allowed_canary_source"]]["status"] == T01.STATUS_ALLOWED
    assert (
        report["allowed_canary"]["unpermitted_foldingathome"]["status"]
        == contract["blocked_canary_sources"][0]["expected_status"]
    )
    assert (
        report["allowed_canary"]["gated_fleet"]["status"]
        == contract["blocked_canary_sources"][1]["expected_status"]
    )

    blocked = report["blocked_combinations"]
    assert [item["status"] for item in blocked] == contract["blocked_combination_statuses"]
    assert len({item["status"] for item in blocked}) == 3
    assert all(item["transmission_attempts"] == 0 for item in blocked)
    assert all(item["jobs_launched"] == 0 for item in blocked)
    assert report["summary"] == contract["expected_summary"]
    assert offline_and_subprocess_spy == []


def test_st01_cli_check_manifest_and_dry_run_offline() -> None:
    check_proc = subprocess.run(
        [sys.executable, "-B", str(MODULE_PATH), "--check-manifest", "--json"],
        capture_output=True,
        text=True,
    )
    assert check_proc.returncode == 0, check_proc.stderr
    assert json.loads(check_proc.stdout) == {
        "valid": True,
        "manifest": str(MANIFEST_PATH),
        "violations": [],
    }

    dry_proc = subprocess.run(
        [sys.executable, "-B", str(MODULE_PATH), "--dry-run", "--json"],
        capture_output=True,
        text=True,
    )
    assert dry_proc.returncode == 0, dry_proc.stderr
    payload = json.loads(dry_proc.stdout)
    assert payload["summary"] == FIXTURE["dry_run_contract"]["expected_summary"]
