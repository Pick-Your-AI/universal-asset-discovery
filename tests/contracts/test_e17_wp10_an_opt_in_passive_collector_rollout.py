"""Contract and offline behavioral tests for opt-in passive collector rollout.

Covers UAD-E17-WP10-T01 (#1287), parent UAD-E17-WP10 (#1266), and subtask
UAD-E17-WP10-T01-ST01 (#1310). 100% offline, Python 3.12+ stdlib + pytest only,
synthetic source trees and subprocess spy only.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = ROOT / "deploy" / "collector" / "manifest.yaml"
MODULE_PATH = ROOT / "deploy" / "collector" / "e17_wp10_an_opt_in_passive_collector_rollout.py"
DOC_PATH = ROOT / "docs" / "release" / "an-opt-in-passive-collector-rollout.md"

_SPEC = importlib.util.spec_from_file_location(
    "e17_wp10_an_opt_in_passive_collector_rollout",
    MODULE_PATH,
)
assert _SPEC is not None and _SPEC.loader is not None
_MOD = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _MOD
_SPEC.loader.exec_module(_MOD)

ManifestValidationError = _MOD.ManifestValidationError
PassiveCollectorRolloutController = _MOD.PassiveCollectorRolloutController
RolloutBoundaryError = _MOD.RolloutBoundaryError
load_manifest = _MOD.load_manifest
populate_synthetic_source_tree = _MOD.populate_synthetic_source_tree
run_rollout_dry_run = _MOD.run_rollout_dry_run
validate_collection_target = _MOD.validate_collection_target
validate_manifest = _MOD.validate_manifest


@pytest.fixture
def subprocess_spy(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, tuple, dict]]:
    """Fail-closed spy ensuring passive lifecycle and rollout paths launch zero jobs."""
    calls: list[tuple[str, tuple, dict]] = []

    def _trap(name: str):
        def _blocked(*args, **kwargs):
            calls.append((name, args, kwargs))
            raise AssertionError(f"forbidden subprocess launch via {name}: {args!r}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    return calls


# ---------------------------------------------------------------------------
# Deliverables and manifest contract tests
# ---------------------------------------------------------------------------


def test_required_deliverables_and_repo_layout() -> None:
    assert MANIFEST_PATH.is_file(), MANIFEST_PATH
    assert MODULE_PATH.is_file(), MODULE_PATH
    assert DOC_PATH.is_file(), DOC_PATH
    assert not (ROOT / "deploy" / "collector" / "__init__.py").exists()
    assert not (ROOT / "docs" / "release" / "__init__.py").exists()
    assert not (ROOT / "db").exists()
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "deploy/collector/manifest.yaml" in doc_text
    assert "UAD-E17-WP10-T01" in doc_text


def test_manifest_passes_static_validation_and_wave_separation() -> None:
    manifest = load_manifest(MANIFEST_PATH)
    assert validate_manifest(manifest) == []

    waves = {w["wave_order"]: w for w in manifest["rollout_waves"]}
    assert set(waves[1]["sources"]) == {"boinc", "foldingathome"}
    assert waves[1]["gate_status"] == "opt_in_eligible"
    assert waves[1]["requires_separate_gate"] is False

    assert set(waves[2]["sources"]) == {"fleet", "osquery"}
    assert waves[2]["gate_status"] == "gated_separate_approval"
    assert waves[2]["requires_separate_gate"] is True

    assert set(waves[3]["sources"]) == {"apple-mdm", "android", "network"}
    assert waves[3]["gate_status"] == "gated_separate_approval"
    assert waves[3]["requires_separate_gate"] is True


def test_manifest_separates_source_permissions_and_enablement_by_platform() -> None:
    manifest = load_manifest(MANIFEST_PATH)
    for platform_id, platform_cfg in manifest["platforms"].items():
        assert platform_cfg["packaging_model"] == "separated_permissions_and_enablement", platform_id
        perms = platform_cfg["source_permissions"]
        enablement = platform_cfg["enablement"]
        assert perms is not enablement
        for src_name, en_cfg in enablement.items():
            assert en_cfg["default_enabled"] is False, (platform_id, src_name)
            assert en_cfg["opt_in_required"] is True, (platform_id, src_name)
            if src_name in perms:
                assert "allowed_read_operations" in perms[src_name]
                assert "default_enabled" not in perms[src_name]


@pytest.mark.parametrize(
    "mutator,expected_fragment",
    [
        (
            lambda m: m["rollout_policy"].__setitem__("automatic_rollout", True),
            "automatic_rollout must be false",
        ),
        (
            lambda m: m["rollout_policy"].__setitem__("compute_participation_default", True),
            "compute_participation_default must be false",
        ),
        (
            lambda m: m["rollout_policy"].__setitem__("repeated_prompts_allowed", True),
            "repeated_prompts_allowed must be false",
        ),
        (
            lambda m: m["rollout_policy"]["lifecycle_actions"]["install"].__setitem__("launch_jobs", True),
            "lifecycle_actions.install.launch_jobs must be false",
        ),
        (
            lambda m: m["rollout_policy"]["lifecycle_actions"]["pause"].__setitem__("launch_jobs", True),
            "lifecycle_actions.pause.launch_jobs must be false",
        ),
        (
            lambda m: m["rollout_policy"]["lifecycle_actions"]["upgrade"].__setitem__("preserves_revocation", False),
            "lifecycle_actions.upgrade must preserve consent/revocation",
        ),
        (
            lambda m: m["rollout_waves"][0]["sources"].append("fleet"),
            "wave 1 sources mismatch",
        ),
        (
            lambda m: m["platforms"]["linux-x86_64"]["enablement"]["boinc"].__setitem__("default_enabled", True),
            "default_enabled must be false",
        ),
        (
            lambda m: m["platforms"]["linux-x86_64"].__setitem__(
                "enablement", m["platforms"]["linux-x86_64"]["source_permissions"]
            ),
            "must be distinct",
        ),
        (
            lambda m: m["collection_boundaries"].__setitem__("unit_records_schema", "hardware_catalog"),
            "unit_records_schema must be 'user_data'",
        ),
        (
            lambda m: m["status_taxonomy"]["consent_unavailable"].__setitem__("read_permitted", True),
            "must block reads and transmissions",
        ),
    ],
)
def test_negative_manifest_mutations_fail_closed(mutator, expected_fragment: str) -> None:
    manifest = copy.deepcopy(load_manifest(MANIFEST_PATH))
    mutator(manifest)
    violations = validate_manifest(manifest)
    assert any(expected_fragment in v for v in violations), violations
    with pytest.raises(ManifestValidationError):
        PassiveCollectorRolloutController(manifest)


# ---------------------------------------------------------------------------
# Lifecycle scenarios (install, pause, revoke, upgrade) with subprocess spy
# ---------------------------------------------------------------------------


def test_install_pause_upgrade_revoke_never_launch_jobs_and_preserve_state(
    tmp_path: Path, subprocess_spy: list
) -> None:
    populate_synthetic_source_tree(tmp_path)
    manifest = load_manifest(MANIFEST_PATH)
    ctrl = PassiveCollectorRolloutController(manifest)
    transmissions: list[dict] = []

    tenant = "tenant-synthetic-test-01"
    device = "00000000-0000-4000-8000-000000000011"
    ctrl.register_device(tenant, device, "linux-x86_64", tenant_enabled=True)

    # 1. Install starts disabled and never launches jobs.
    inst = ctrl.install(tenant, device, "boinc", version="1.0.0")
    assert inst["jobs_launched"] == 0
    assert inst["subprocess_calls"] == 0
    assert inst["default_enabled"] is False

    # Before opt-in consent, collection is blocked without launching jobs.
    pre_consent = ctrl.evaluate_and_collect(
        tenant, device, "boinc", source_root=tmp_path, transport_fn=transmissions.append
    )
    assert pre_consent["status"] == _MOD.STATUS_CONSENT_UNAVAILABLE
    assert pre_consent["read_attempts"] == 0
    assert pre_consent["transmission_attempts"] == 0

    # 2. Explicit passive_discovery opt-in enables passive read-only collection.
    grant = ctrl.grant_consent(tenant, device, "boinc", capability="passive_discovery")
    assert grant["accepted"] is True
    assert grant["jobs_launched"] == 0
    ok = ctrl.evaluate_and_collect(
        tenant, device, "boinc", source_root=tmp_path, transport_fn=transmissions.append
    )
    assert ok["status"] == _MOD.STATUS_ALLOWED
    assert ok["read_attempts"] == 1
    assert ok["transmission_attempts"] == 1
    assert ok["jobs_launched"] == 0
    assert ok["observation"]["target_collection"] == "user_data"
    assert ok["observation"]["catalog_id"] is None
    assert "gpu_vram_bytes" in ok["observation"]["unknown_fields"]

    # 3. Pause suspends reads/transmissions without launching jobs or reprompting.
    paused = ctrl.pause(tenant, device, "boinc")
    assert paused["jobs_launched"] == 0
    assert paused["prompt_emitted"] is False
    while_paused = ctrl.evaluate_and_collect(
        tenant,
        device,
        "boinc",
        source_root=tmp_path,
        transport_fn=transmissions.append,
        prompt_if_eligible=True,
    )
    assert while_paused["status"] == _MOD.STATUS_PAUSED
    assert while_paused["read_attempts"] == 0
    assert while_paused["transmission_attempts"] == 0
    assert while_paused["prompt_emitted"] is False

    # 4. Upgrade preserves paused state and never launches jobs or reprompts.
    upg_paused = ctrl.upgrade(tenant, device, "boinc", target_version="1.0.1")
    assert upg_paused["jobs_launched"] == 0
    assert upg_paused["consent_state_preserved"] == "paused"
    assert upg_paused["prompt_emitted"] is False
    still_paused = ctrl.evaluate_and_collect(
        tenant, device, "boinc", source_root=tmp_path, transport_fn=transmissions.append
    )
    assert still_paused["status"] == _MOD.STATUS_PAUSED

    # 5. Revoke blocks reads/transmissions permanently across upgrades with zero prompts.
    rev = ctrl.revoke(tenant, device, "boinc")
    assert rev["status"] == _MOD.STATUS_CONSENT_REVOKED
    assert rev["jobs_launched"] == 0
    assert rev["prompt_suppressed"] is True

    upg_revoked = ctrl.upgrade(tenant, device, "boinc", target_version="1.0.2")
    assert upg_revoked["jobs_launched"] == 0
    assert upg_revoked["consent_state_preserved"] == "revoked"
    assert upg_revoked["prompt_suppressed"] is True

    after_revoke = ctrl.evaluate_and_collect(
        tenant,
        device,
        "boinc",
        source_root=tmp_path,
        transport_fn=transmissions.append,
        prompt_if_eligible=True,
    )
    assert after_revoke["status"] == _MOD.STATUS_CONSENT_REVOKED
    assert after_revoke["read_attempts"] == 0
    assert after_revoke["transmission_attempts"] == 0
    assert after_revoke["prompt_emitted"] is False
    assert len(transmissions) == 1
    assert subprocess_spy == []


# ---------------------------------------------------------------------------
# Distinct statuses & no repeated prompts
# ---------------------------------------------------------------------------


def test_unavailable_source_and_missing_consent_yield_distinct_statuses_without_reprompts(
    tmp_path: Path, subprocess_spy: list
) -> None:
    manifest = load_manifest(MANIFEST_PATH)
    ctrl = PassiveCollectorRolloutController(manifest)

    tenant = "tenant-synthetic-test-02"
    dev_consent = "00000000-0000-4000-8000-000000000021"
    dev_source = "00000000-0000-4000-8000-000000000022"
    ctrl.register_device(tenant, dev_consent, "linux-x86_64", tenant_enabled=True)
    ctrl.register_device(tenant, dev_source, "linux-x86_64", tenant_enabled=True)

    # Missing consent: at most one initial prompt, zero repeated prompts thereafter.
    ctrl.install(tenant, dev_consent, "boinc")
    first_missing = ctrl.evaluate_and_collect(
        tenant, dev_consent, "boinc", source_root=tmp_path, prompt_if_eligible=True
    )
    second_missing = ctrl.evaluate_and_collect(
        tenant, dev_consent, "boinc", source_root=tmp_path, prompt_if_eligible=True
    )
    third_missing = ctrl.evaluate_and_collect(
        tenant, dev_consent, "boinc", source_root=tmp_path, prompt_if_eligible=True
    )
    assert first_missing["status"] == _MOD.STATUS_CONSENT_UNAVAILABLE
    assert first_missing["prompt_emitted"] is True
    assert first_missing["prompt_count"] == 1
    assert second_missing["status"] == _MOD.STATUS_CONSENT_UNAVAILABLE
    assert second_missing["prompt_emitted"] is False
    assert second_missing["prompt_count"] == 1
    assert third_missing["prompt_emitted"] is False
    assert third_missing["prompt_count"] == 1

    # Active consent + absent synthetic source tree -> distinct source_unavailable, zero prompts.
    ctrl.install(tenant, dev_source, "foldingathome")
    ctrl.grant_consent(tenant, dev_source, "foldingathome", capability="passive_discovery")
    empty_root = tmp_path / "empty-tree"
    empty_root.mkdir()
    unavail_1 = ctrl.evaluate_and_collect(
        tenant, dev_source, "foldingathome", source_root=empty_root, prompt_if_eligible=True
    )
    unavail_2 = ctrl.evaluate_and_collect(
        tenant, dev_source, "foldingathome", source_root=empty_root, prompt_if_eligible=True
    )
    assert unavail_1["status"] == _MOD.STATUS_SOURCE_UNAVAILABLE
    assert unavail_1["status"] != first_missing["status"]
    assert unavail_1["transmission_attempts"] == 0
    assert unavail_1["prompt_emitted"] is False
    assert unavail_2["status"] == _MOD.STATUS_SOURCE_UNAVAILABLE
    assert unavail_2["prompt_emitted"] is False

    # Malformed marker file also yields source_unavailable without crashing or prompting.
    bad_fah_dir = tmp_path / "bad-tree" / "foldingathome"
    bad_fah_dir.mkdir(parents=True)
    (bad_fah_dir / "bastet_snapshot.json").write_text("{not-json", encoding="utf-8")
    unavail_bad = ctrl.evaluate_and_collect(
        tenant, dev_source, "foldingathome", source_root=tmp_path / "bad-tree"
    )
    assert unavail_bad["status"] == _MOD.STATUS_SOURCE_UNAVAILABLE
    assert unavail_bad["reason"].startswith("invalid_source_marker:")
    assert unavail_bad["transmission_attempts"] == 0
    assert subprocess_spy == []


# ---------------------------------------------------------------------------
# Canary scoping, disabled tenant, wave gating, platform & collection bounds
# ---------------------------------------------------------------------------


def test_canary_receives_only_permitted_source_and_disabled_tenant_has_zero_reads(
    tmp_path: Path, subprocess_spy: list
) -> None:
    populate_synthetic_source_tree(tmp_path)
    manifest = load_manifest(MANIFEST_PATH)
    ctrl = PassiveCollectorRolloutController(manifest)
    transmissions: list[dict] = []

    # Canary permitted ONLY boinc.
    ctrl.register_device(
        "tenant-synthetic-canary",
        "00000000-0000-4000-8000-000000000031",
        "linux-x86_64",
        tenant_enabled=True,
        canary_permitted_sources={"boinc"},
    )
    for src in ("boinc", "foldingathome", "fleet", "osquery"):
        ctrl.install("tenant-synthetic-canary", "00000000-0000-4000-8000-000000000031", src)
        ctrl.grant_consent("tenant-synthetic-canary", "00000000-0000-4000-8000-000000000031", src)

    res_boinc = ctrl.evaluate_and_collect(
        "tenant-synthetic-canary",
        "00000000-0000-4000-8000-000000000031",
        "boinc",
        source_root=tmp_path,
        transport_fn=transmissions.append,
    )
    res_fah = ctrl.evaluate_and_collect(
        "tenant-synthetic-canary",
        "00000000-0000-4000-8000-000000000031",
        "foldingathome",
        source_root=tmp_path,
        transport_fn=transmissions.append,
    )
    res_fleet = ctrl.evaluate_and_collect(
        "tenant-synthetic-canary",
        "00000000-0000-4000-8000-000000000031",
        "fleet",
        source_root=tmp_path,
        transport_fn=transmissions.append,
    )
    res_osquery = ctrl.evaluate_and_collect(
        "tenant-synthetic-canary",
        "00000000-0000-4000-8000-000000000031",
        "osquery",
        source_root=tmp_path,
        transport_fn=transmissions.append,
    )

    assert res_boinc["status"] == _MOD.STATUS_ALLOWED
    assert res_fah["status"] == _MOD.STATUS_SOURCE_NOT_PERMITTED_FOR_CANARY
    assert res_fah["read_attempts"] == 0
    assert res_fah["transmission_attempts"] == 0
    assert res_fleet["status"] == _MOD.STATUS_ADAPTER_GATED
    assert res_fleet["read_attempts"] == 0
    assert res_osquery["status"] == _MOD.STATUS_ADAPTER_GATED
    assert res_osquery["read_attempts"] == 0
    assert [t["source_key"] for t in transmissions] == ["boinc"]

    # Disabled tenant receives zero reads and zero transmissions even with source tree present.
    ctrl.register_device(
        "tenant-synthetic-disabled",
        "00000000-0000-4000-8000-000000000032",
        "linux-x86_64",
        tenant_enabled=False,
    )
    ctrl.install("tenant-synthetic-disabled", "00000000-0000-4000-8000-000000000032", "boinc")
    ctrl.grant_consent("tenant-synthetic-disabled", "00000000-0000-4000-8000-000000000032", "boinc")
    res_disabled = ctrl.evaluate_and_collect(
        "tenant-synthetic-disabled",
        "00000000-0000-4000-8000-000000000032",
        "boinc",
        source_root=tmp_path,
        transport_fn=transmissions.append,
        prompt_if_eligible=True,
    )
    assert res_disabled["status"] == _MOD.STATUS_TENANT_DISABLED
    assert res_disabled["read_attempts"] == 0
    assert res_disabled["transmission_attempts"] == 0
    assert res_disabled["prompt_emitted"] is False
    assert len(transmissions) == 1
    assert subprocess_spy == []


def test_collection_boundaries_compute_gate_and_platform_unknown_fail_closed(
    tmp_path: Path, subprocess_spy: list
) -> None:
    populate_synthetic_source_tree(tmp_path)
    manifest = load_manifest(MANIFEST_PATH)
    ctrl = PassiveCollectorRolloutController(manifest)

    for bad_schema in ("hardware_catalog", "software_catalog", "public"):
        with pytest.raises(RolloutBoundaryError):
            validate_collection_target(bad_schema)
        with pytest.raises(RolloutBoundaryError):
            ctrl.register_device(
                "tenant-synthetic-04",
                "00000000-0000-4000-8000-000000000041",
                "linux-x86_64",
                collection=bad_schema,
            )

    ctrl.register_device(
        "tenant-synthetic-04",
        "00000000-0000-4000-8000-000000000041",
        "linux-x86_64",
        tenant_enabled=True,
    )
    ctrl.grant_consent("tenant-synthetic-04", "00000000-0000-4000-8000-000000000041", "boinc")

    # Reject writing observation into hardware_catalog
    bad_col = ctrl.evaluate_and_collect(
        "tenant-synthetic-04",
        "00000000-0000-4000-8000-000000000041",
        "boinc",
        source_root=tmp_path,
        collection="hardware_catalog",
    )
    assert bad_col["status"] == _MOD.STATUS_INVALID_COLLECTION_BOUNDARY
    assert bad_col["read_attempts"] == 0
    assert bad_col["transmission_attempts"] == 0

    # Reject compute_participation grant via passive rollout
    compute_attempt = ctrl.grant_consent(
        "tenant-synthetic-04",
        "00000000-0000-4000-8000-000000000041",
        "boinc",
        capability="compute_participation",
    )
    assert compute_attempt["accepted"] is False
    assert compute_attempt["status"] == _MOD.STATUS_COMPUTE_OPT_IN_BLOCKED

    # Unlisted platform -> platform_unknown; unsupported platform -> platform_unsupported
    ctrl.register_device(
        "tenant-synthetic-04",
        "00000000-0000-4000-8000-000000000042",
        "freebsd-14",
        tenant_enabled=True,
    )
    unknown_plat = ctrl.evaluate_and_collect(
        "tenant-synthetic-04",
        "00000000-0000-4000-8000-000000000042",
        "boinc",
        source_root=tmp_path,
    )
    assert unknown_plat["status"] == _MOD.STATUS_PLATFORM_UNKNOWN

    ctrl.register_device(
        "tenant-synthetic-04",
        "00000000-0000-4000-8000-000000000043",
        "ios",
        tenant_enabled=True,
    )
    unsupported_plat = ctrl.evaluate_and_collect(
        "tenant-synthetic-04",
        "00000000-0000-4000-8000-000000000043",
        "boinc",
        source_root=tmp_path,
    )
    assert unsupported_plat["status"] == _MOD.STATUS_PLATFORM_UNSUPPORTED
    assert subprocess_spy == []


# ---------------------------------------------------------------------------
# Dry-run and CLI tests (ST01 #1310)
# ---------------------------------------------------------------------------


def test_dry_run_one_allowed_canary_and_three_blocked_combinations(
    tmp_path: Path, subprocess_spy: list
) -> None:
    report = run_rollout_dry_run(source_root=tmp_path)
    assert report["dry_run"] is True
    assert report["synthetic_only"] is True
    assert report["allowed_canary"]["boinc"]["status"] == _MOD.STATUS_ALLOWED
    assert report["allowed_canary"]["unpermitted_foldingathome"]["status"] == _MOD.STATUS_SOURCE_NOT_PERMITTED_FOR_CANARY
    assert report["allowed_canary"]["gated_fleet"]["status"] == _MOD.STATUS_ADAPTER_GATED

    blocked = report["blocked_combinations"]
    assert len(blocked) == 3
    assert [item["status"] for item in blocked] == [
        _MOD.STATUS_TENANT_DISABLED,
        _MOD.STATUS_CONSENT_UNAVAILABLE,
        _MOD.STATUS_SOURCE_UNAVAILABLE,
    ]
    assert blocked[0]["read_attempts"] == 0
    assert blocked[1]["read_attempts"] == 0
    assert all(item["transmission_attempts"] == 0 for item in blocked)
    assert all(item["jobs_launched"] == 0 for item in blocked)

    summary = report["summary"]
    assert summary["canary_permitted_sources_only"] is True
    assert summary["disabled_tenant_zero_reads_and_transmissions"] is True
    assert summary["all_blocked_cases_fail_closed"] is True
    assert summary["total_transmissions"] == 1
    assert summary["jobs_launched"] == 0
    assert summary["subprocess_calls"] == 0
    assert subprocess_spy == []


def test_cli_check_manifest_and_dry_run_and_failure_mode(tmp_path: Path) -> None:
    check_proc = subprocess.run(
        [sys.executable, "-B", str(MODULE_PATH), "--check-manifest", "--json"],
        capture_output=True,
        text=True,
    )
    assert check_proc.returncode == 0, check_proc.stderr
    assert json.loads(check_proc.stdout)["valid"] is True

    dry_proc = subprocess.run(
        [sys.executable, "-B", str(MODULE_PATH), "--dry-run", "--json"],
        capture_output=True,
        text=True,
    )
    assert dry_proc.returncode == 0, dry_proc.stderr
    dry_payload = json.loads(dry_proc.stdout)
    assert dry_payload["summary"]["canary_permitted_sources_only"] is True
    assert dry_payload["summary"]["all_blocked_cases_fail_closed"] is True

    bad_manifest = copy.deepcopy(load_manifest(MANIFEST_PATH))
    bad_manifest["rollout_policy"]["automatic_rollout"] = True
    bad_path = tmp_path / "bad-manifest.yaml"
    bad_path.write_text(json.dumps(bad_manifest), encoding="utf-8")
    bad_proc = subprocess.run(
        [sys.executable, "-B", str(MODULE_PATH), "--manifest", str(bad_path), "--check-manifest", "--json"],
        capture_output=True,
        text=True,
    )
    assert bad_proc.returncode == 1
    assert json.loads(bad_proc.stdout)["valid"] is False
