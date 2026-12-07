"""Offline contract tests for UAD-E02-WP09-T02 (#250) and UAD-E02-WP09-T02-ST01 (#275).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/install-links.json` against the software
installation relationships contract (`docs/data-model/software-installation-relationships/install_relationships.py`
and `docs/planning/e02/install-links.md`):
- Two versions on one device keep separate instances and catalog links
- Stale reports (sighting, empty full inventory, uninstall, inaccessible) never
  move state or dates backwards and are recorded as late
- Explicit uninstall transitions to `uninstalled` (`uninstall_event`), rejects
  duplicate uninstall, and links subsequent reinstalls via `reinstall_of`
- Inaccessible source transitions to `unverified` (`source_inaccessible`), never
  `uninstalled`, and only ends on an accessible full inventory or uninstall event
- Unknown package identity (`source_local`) is preserved as an unmatched source
  claim (`software_catalog_id=None`), while missing identity and invented catalog
  entries are refused atomically
- Separate sources keep separate instances; partial inventories never uninstall
- Cross-tenant reads/writes are refused
- Architectural boundaries (PostgreSQL three collections, source payload lineage,
  explicit unverified fields, separate compute opt-in) and ST01 separate
  input/expected/failure/observed evidence with `live_pass=False`

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "install-links.json"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e02" / "install-links.md"
PARENT_MOD_PATH = (
    ROOT
    / "docs"
    / "data-model"
    / "software-installation-relationships"
    / "install_relationships.py"
)

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
DEVICE_1 = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
SOURCE_1 = "b418a908-a91a-4e19-aea9-6313375a8a53"
SOURCE_2 = "cd62f310-20d0-4ade-8835-5ad9a3d13a7e"

FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "rk_live_",
    "AIza",
    "ssh-rsa ",
    "ssh-ed25519 ",
)

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_parent_module() -> Any:
    """Load the parent T01 contract module with sys.modules registered pre-exec."""
    mod_name = "uad_e02_wp09_t01_install_relationships"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MOD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ir = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_catalog() -> dict[str, Any]:
    fixture = _load_fixture()
    catalog_path = ROOT / fixture["catalog_source"]
    return json.loads(catalog_path.read_text(encoding="utf-8"))["catalog"]


def _scenario_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["name"]: s for s in fixture["scenarios"]}


def _observation_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c["case_id"]: c for c in fixture["case_observations"]}


def _walk_strings(node: Any) -> list[str]:
    out: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            out.append(str(k))
            out.extend(_walk_strings(v))
    elif isinstance(node, list):
        for item in node:
            out.extend(_walk_strings(item))
    elif isinstance(node, str):
        out.append(node)
    return out


def test_fixture_exists_synthetic_and_free_of_secrets_or_telemetry() -> None:
    assert FIXTURE_PATH.is_file()
    assert PLANNING_DOC_PATH.is_file()
    assert PARENT_MOD_PATH.is_file()

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text
    assert not UNDASHED_HEX_RE.search(raw_text)

    fixture = _load_fixture()
    assert fixture["fixture_id"] == "install-links.v1"
    assert fixture["work_item"] == "UAD-E02-WP09-T02"
    assert fixture["subtask"] == "UAD-E02-WP09-T02-ST01"
    assert fixture["contract"] == "uad.software-installation-relationships"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_telemetry_or_credentials"] is False

    for text in _walk_strings(fixture):
        lower = text.lower()
        assert "password" not in lower
        assert "private_key" not in lower


def test_all_fixture_scenarios_pass_and_catalog_is_unchanged() -> None:
    catalog_path = ROOT / _load_fixture()["catalog_source"]
    before_text = catalog_path.read_text(encoding="utf-8")
    failures = ir.run_fixture(FIXTURE_PATH, ROOT)
    assert failures == []
    assert catalog_path.read_text(encoding="utf-8") == before_text


@pytest.mark.parametrize(
    "scenario_name",
    [
        "two-versions-on-one-device",
        "stale-report-does-not-move-state-back",
        "explicit-uninstall-then-reinstall",
        "inaccessible-source-is-not-uninstall",
        "unknown-package-identity-kept-as-claim",
        "sources-keep-separate-instances",
        "partial-inventory-never-uninstalls",
        "tenant-guard",
        "atomic-snapshot-validation-on-bad-item",
        "stale-uninstall-and-stale-inaccessible-ignored",
        "two-versions-uninstall-one-keeps-other",
        "unsupported-platform-claim-preserved-unmatched",
    ],
)
def test_each_named_scenario_passes_individually(scenario_name: str) -> None:
    fixture = _load_fixture()
    scenarios = _scenario_map(fixture)
    assert scenario_name in scenarios
    catalog_ids = ir.catalog_ids_of(_load_catalog())
    failures = ir.run_scenarios([scenarios[scenario_name]], fixture["devices"], catalog_ids)
    assert failures == []


def test_two_versions_on_one_device_and_selective_uninstall() -> None:
    catalog_ids = ir.catalog_ids_of(_load_catalog())
    ledger = ir.InstallLedger({DEVICE_1: TENANT_A}, catalog_ids)
    ledger.report_inventory(
        TENANT_A,
        DEVICE_1,
        SOURCE_1,
        "2026-01-01T00:00:00+00:00",
        "obs-synthetic-tv-1",
        True,
        True,
        [
            {
                "identity": {"purl": "pkg:pypi/example-editor@2.1.0"},
                "name": "Example Editor",
                "version_raw": "2.1.0",
                "os": "linux",
                "arch": "x86_64",
                "resolution": {
                    "status": "resolved",
                    "subject_id": "uad-sw-rel:example-editor-community-2.1.0",
                },
            },
            {
                "identity": {"purl": "pkg:pypi/example-editor@2.0.0"},
                "name": "Example Editor",
                "version_raw": "2.0.0",
                "os": "linux",
                "arch": "x86_64",
                "resolution": {"status": "unresolved_unknown", "subject_id": None},
            },
        ],
    )
    view = ledger.view(TENANT_A, DEVICE_1)
    assert len(view) == 2
    assert view[0]["software_catalog_id"] == "uad-sw-rel:example-editor-community-2.1.0"
    assert view[0]["match_status"] == "linked"
    assert view[1]["software_catalog_id"] is None
    assert view[1]["match_status"] == "unmatched"
    assert view[1]["source_claim"]["version_raw"] == "2.0.0"

    ledger.report_uninstall(
        TENANT_A,
        DEVICE_1,
        SOURCE_1,
        {"purl": "pkg:pypi/example-editor@2.0.0"},
        "2026-01-03T00:00:00+00:00",
        "obs-synthetic-tv-2",
    )
    after = {inst["identity_key"]: inst for inst in ledger.view(TENANT_A, DEVICE_1)}
    assert after["pkg:pypi/example-editor@2.1.0"]["state"] == "installed"
    assert after["pkg:pypi/example-editor@2.1.0"]["ended_at"] is None
    assert after["pkg:pypi/example-editor@2.0.0"]["state"] == "uninstalled"
    assert after["pkg:pypi/example-editor@2.0.0"]["ended_at"] == "2026-01-03T00:00:00+00:00"


def test_stale_reports_and_stale_uninstall_never_move_state_or_dates_back() -> None:
    catalog_ids = ir.catalog_ids_of(_load_catalog())
    ledger = ir.InstallLedger({DEVICE_1: TENANT_A}, catalog_ids)
    item = {
        "identity": {"purl": "pkg:pypi/example-editor@2.1.0"},
        "name": "Example Editor",
        "version_raw": "2.1.0",
        "os": "linux",
        "arch": "x86_64",
        "resolution": {
            "status": "resolved",
            "subject_id": "uad-sw-rel:example-editor-community-2.1.0",
        },
    }
    ledger.report_inventory(
        TENANT_A, DEVICE_1, SOURCE_1, "2026-01-01T00:00:00+00:00", "obs-s1", True, True, [item]
    )
    ledger.report_inventory(
        TENANT_A, DEVICE_1, SOURCE_1, "2026-01-05T00:00:00+00:00", "obs-s2", True, True, [item]
    )
    # Stale sighting, stale empty full inventory, stale uninstall, stale inaccessible
    ledger.report_inventory(
        TENANT_A, DEVICE_1, SOURCE_1, "2026-01-03T00:00:00+00:00", "obs-s3", True, True, [item]
    )
    ledger.report_inventory(
        TENANT_A, DEVICE_1, SOURCE_1, "2026-01-04T00:00:00+00:00", "obs-s4", True, True, []
    )
    ledger.report_uninstall(
        TENANT_A,
        DEVICE_1,
        SOURCE_1,
        {"purl": "pkg:pypi/example-editor@2.1.0"},
        "2026-01-02T00:00:00+00:00",
        "obs-s5",
    )
    ledger.report_inventory(
        TENANT_A, DEVICE_1, SOURCE_1, "2026-01-04T12:00:00+00:00", "obs-s6", False, True, []
    )

    inst = ledger.view(TENANT_A, DEVICE_1)[0]
    assert inst["state"] == "installed"
    assert inst["first_seen"] == "2026-01-01T00:00:00+00:00"
    assert inst["last_seen"] == "2026-01-05T00:00:00+00:00"
    assert inst["ended_at"] is None
    assert [entry["observation_id"] for entry in ledger.late] == ["obs-s3", "obs-s5"]


def test_inaccessible_source_explicit_uninstall_and_atomic_refusal() -> None:
    catalog_ids = ir.catalog_ids_of(_load_catalog())
    ledger = ir.InstallLedger({DEVICE_1: TENANT_A}, catalog_ids)
    good_item = {
        "identity": {"purl": "pkg:pypi/example-editor@2.1.0"},
        "name": "Example Editor",
        "version_raw": "2.1.0",
        "os": "linux",
        "arch": "x86_64",
        "resolution": {
            "status": "resolved",
            "subject_id": "uad-sw-rel:example-editor-community-2.1.0",
        },
    }
    bad_item = {
        "identity": {"purl": "pkg:npm/example-missing@1.0.0"},
        "resolution": {"status": "resolved", "subject_id": "uad-sw-rel:invented"},
    }
    # Bad snapshot fails atomically before recording anything
    with pytest.raises(ir.InstallError, match="does not exist"):
        ledger.report_inventory(
            TENANT_A,
            DEVICE_1,
            SOURCE_1,
            "2026-01-01T00:00:00+00:00",
            "obs-bad",
            True,
            True,
            [good_item, bad_item],
        )
    assert ledger.instances == []

    # Good sighting followed by inaccessible report -> unverified (never uninstalled)
    ledger.report_inventory(
        TENANT_A, DEVICE_1, SOURCE_1, "2026-01-01T00:00:00+00:00", "obs-1", True, True, [good_item]
    )
    ledger.report_inventory(
        TENANT_A, DEVICE_1, SOURCE_1, "2026-01-02T00:00:00+00:00", "obs-2", False, True, []
    )
    inst = ledger.view(TENANT_A, DEVICE_1)[0]
    assert inst["state"] == "unverified"
    assert inst["ended_at"] is None
    assert inst["transitions"][-1]["evidence"] == {
        "kind": "source_inaccessible",
        "observation_id": "obs-2",
    }

    # Explicit uninstall from unverified ends the instance, and duplicate uninstall fails
    ledger.report_uninstall(
        TENANT_A,
        DEVICE_1,
        SOURCE_1,
        {"purl": "pkg:pypi/example-editor@2.1.0"},
        "2026-01-03T00:00:00+00:00",
        "obs-3",
    )
    assert inst["state"] == "uninstalled"
    assert inst["ended_at"] == "2026-01-03T00:00:00+00:00"
    assert inst["transitions"][-1]["evidence"]["kind"] == "uninstall_event"

    with pytest.raises(ir.InstallError, match="no installed instance"):
        ledger.report_uninstall(
            TENANT_A,
            DEVICE_1,
            SOURCE_1,
            {"purl": "pkg:pypi/example-editor@2.1.0"},
            "2026-01-04T00:00:00+00:00",
            "obs-4",
        )


def test_merged_catalog_resolver_integration_matches_fixture() -> None:
    from uad_catalog_resolution import build_catalog_index, resolve_observation

    software = _load_catalog()
    hardware = json.loads(
        (ROOT / "tests/fixtures/planning/e02/hardware-catalog.json").read_text(encoding="utf-8")
    )["catalog"]
    before_software = copy.deepcopy(software)
    index = build_catalog_index(hardware, software)

    items = []
    for purl in ("pkg:pypi/example-editor@2.1.0", "pkg:pypi/example-editor@2.0.0"):
        resolution = resolve_observation(
            {
                "tenant_id": TENANT_A,
                "observation_id": f"synthetic-{purl}",
                "identifiers": [{"namespace": "purl", "value": purl}],
            },
            index,
        )
        items.append(
            {
                "identity": {"purl": purl},
                "resolution": {
                    "status": resolution["status"],
                    "subject_id": resolution["subject_id"],
                },
            }
        )

    ledger = ir.InstallLedger({DEVICE_1: TENANT_A}, ir.catalog_ids_of(software))
    ledger.report_inventory(
        TENANT_A, DEVICE_1, SOURCE_1, "2026-01-01T00:00:00+00:00", "obs-res", True, True, items
    )
    assert [(i["identity_key"], i["software_catalog_id"], i["match_status"]) for i in ledger.view(TENANT_A, DEVICE_1)] == [
        ("pkg:pypi/example-editor@2.1.0", "uad-sw-rel:example-editor-community-2.1.0", "linked"),
        ("pkg:pypi/example-editor@2.0.0", None, "unmatched"),
    ]
    assert software == before_software


def test_negative_controls_catch_weakened_invariants() -> None:
    fixture = _load_fixture()
    scenarios = _scenario_map(fixture)
    catalog_ids = ir.catalog_ids_of(_load_catalog())

    def _run_one(name: str) -> list[str]:
        return ir.run_scenarios([scenarios[name]], fixture["devices"], catalog_ids)

    # 1. Treating inaccessible source as uninstall must fail
    orig_report = ir.InstallLedger.report_inventory

    def eager_uninstall(self, tenant_id, device_id, source_id, observed_at, observation_id, accessible, full, items):
        return orig_report(
            self,
            tenant_id,
            device_id,
            source_id,
            observed_at,
            observation_id,
            True,
            True if not accessible else full,
            items,
        )

    ir.InstallLedger.report_inventory = eager_uninstall
    try:
        assert _run_one("inaccessible-source-is-not-uninstall")
    finally:
        ir.InstallLedger.report_inventory = orig_report

    # 2. Disabling stale evidence check must fail
    orig_latest = ir.InstallLedger._latest_evidence
    ir.InstallLedger._latest_evidence = lambda self, instance: ir._t("2000-01-01T00:00:00+00:00")
    try:
        assert _run_one("stale-report-does-not-move-state-back")
    finally:
        ir.InstallLedger._latest_evidence = orig_latest

    # 3. Dropping version from identity key must fail two-versions-on-one-device
    orig_key = ir.identity_key
    ir.identity_key = lambda identity: orig_key(identity).split("@")[0]
    try:
        assert _run_one("two-versions-on-one-device")
    finally:
        ir.identity_key = orig_key

    # 4. Treating partial inventory as full must fail partial-inventory-never-uninstalls
    def partial_as_full(self, tenant_id, device_id, source_id, observed_at, observation_id, accessible, full, items):
        return orig_report(self, tenant_id, device_id, source_id, observed_at, observation_id, accessible, True, items)

    ir.InstallLedger.report_inventory = partial_as_full
    try:
        assert _run_one("partial-inventory-never-uninstalls")
    finally:
        ir.InstallLedger.report_inventory = orig_report


def test_architectural_constraints_and_st01_observation_ledger() -> None:
    fixture = _load_fixture()
    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schema"] == "software_catalog"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    for key in (
        "live_host_or_package_manager_scan",
        "inaccessible_source_inventory",
        "unsupported_platform_collector",
        "cross_tenant_device_access",
        "invented_software_catalog_entry",
        "compute_participation_without_separate_opt_in",
    ):
        assert key in unsupported and isinstance(unsupported[key], str) and unsupported[key]

    scenarios = _scenario_map(fixture)
    observations = fixture["case_observations"]
    assert len(observations) >= 12
    classifications = {c["classification"] for c in observations}
    assert classifications == {"positive", "negative", "boundary"}

    for case in observations:
        assert case["scenario"] in scenarios
        assert isinstance(case["input_preconditions"], dict) and case["input_preconditions"]
        assert isinstance(case["expected_outcome"], dict) and case["expected_outcome"]
        assert isinstance(case["failure_state"], dict)
        assert case["failure_state"]["not_a_live_pass"] is True
        assert isinstance(case["observed_outcome"], dict)
        assert case["observed_outcome"]["live_pass"] is False

    obs_by_id = _observation_map(fixture)
    assert obs_by_id["INST-004-INACCESSIBLE-SOURCE-NOT-UNINSTALL"]["observed_outcome"]["state_after_inaccessible"] == "unverified"
    assert obs_by_id["INST-012-UNSUPPORTED-PLATFORM-CLAIM-NO-LIVE-PASS"]["observed_outcome"]["software_catalog_id"] is None
    assert obs_by_id["INST-012-UNSUPPORTED-PLATFORM-CLAIM-NO-LIVE-PASS"]["observed_outcome"]["live_pass"] is False
