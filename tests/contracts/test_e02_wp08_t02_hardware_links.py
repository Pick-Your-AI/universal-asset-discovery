"""Offline contract tests for UAD-E02-WP08-T02 (#248) and UAD-E02-WP08-T02-ST01 (#274).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/hardware-links.json` against the hardware
relationships contract (`docs/planning/e02/hardware-links.md` and parent module
`docs/data-model/hardware-relationships/hardware_relationships.py`):
- Two identical GPUs in one device keep distinct slot links in `user_data`
- GPU upgrade preserves append-only replace history (`removed_at`, `replaced_by`,
  `ended_by`) and leaves adjacent identical slots untouched
- Component removal ends the slot link without deleting history
- Partial (product / unresolved revision) and unmatched (`needs_review`,
  `unresolved_unknown`) components are retained as source claims with zero
  invented catalog records; missing catalog subjects raise `LinkError`
- Late snapshots do not alter current state; cross-tenant and duplicate-slot
  snapshots are refused
- Structural links in `hardware_catalog` allow `integrates` / `compatible_with`
  with evidence and reject unit fields, serials, missing subjects, unknown
  relations, and missing evidence
- Separate recording of preconditions, input, expected output, failure state,
  and observed outcomes (`live_pass=False`), plus three-collections separation,
  source payload lineage, explicit unverified fields, and separate compute opt-in

Standard library only (Python 3.12+); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "hardware-links.json"
T01_FIXTURE_PATH = ROOT / "docs" / "data-model" / "hardware-relationships" / "hardware-links.json"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "hardware-links.md"
PARENT_MODULE_PATH = ROOT / "docs" / "data-model" / "hardware-relationships" / "hardware_relationships.py"
PARENT_TEST_PATH = ROOT / "docs" / "data-model" / "hardware-relationships" / "test_hardware_relationships.py"
CATALOG_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "hardware-catalog.json"
SOFTWARE_CATALOG_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "software-catalog.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_FORBIDDEN_SECRET_PATTERNS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "xoxb-",
    "sk_live_",
    "AIza",
)

_FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "token",
        "access_token",
        "auth_token",
        "client_secret",
        "api_key",
        "private_key",
    }
)


def _load_parent_module() -> Any:
    """Load the parent T01 hardware relationships module with sys.modules registered pre-exec."""
    mod_name = "uad_e02_wp08_t01_hardware_relationships"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


hr = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_catalog() -> dict[str, Any]:
    return json.loads(CATALOG_PATH.read_text(encoding="utf-8"))["catalog"]


def _scenario(fixture: dict[str, Any], name: str) -> dict[str, Any]:
    return next(s for s in fixture["scenarios"] if s["name"] == name)


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


def _structural_case(fixture: dict[str, Any], name: str) -> dict[str, Any]:
    return next(c for c in fixture["structural_cases"] if c["name"] == name)


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            keys.update(_collect_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert T01_FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert CATALOG_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs" / "data-model" / "hardware-relationships",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_is_synthetic_offline_and_free_of_secrets() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern not in raw, pattern
    fixture = json.loads(raw)
    assert fixture["synthetic"] is True
    assert fixture["live_operations"] is False
    assert fixture["issue"] == 248
    assert fixture["work_item"] == "UAD-E02-WP08-T02"
    assert fixture["subtask"] == {"id": "UAD-E02-WP08-T02-ST01", "issue": 274}
    assert fixture["preconditions"]["live_operations_allowed"] is False
    assert fixture["preconditions"]["live_pass"] is False
    assert fixture["preconditions"]["network_access"] == "disabled"
    assert not (_collect_keys(fixture) & _FORBIDDEN_CREDENTIAL_KEYS)


# ------------------------------------------------------------------ parent contract replay


def test_full_fixture_passes_parent_contract_runner_without_mutating_catalog() -> None:
    before = _load_catalog()
    failures = hr.run_fixture(FIXTURE_PATH, ROOT)
    assert failures == [], failures
    assert _load_catalog() == before


def test_t01_named_scenarios_and_structural_cases_are_preserved() -> None:
    t01_fixture = json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))
    t02_fixture = _load_fixture()
    t01_scenario_names = {s["name"] for s in t01_fixture["scenarios"]}
    t02_scenario_names = {s["name"] for s in t02_fixture["scenarios"]}
    assert t01_scenario_names <= t02_scenario_names

    t01_structural_names = {c["name"] for c in t01_fixture["structural_cases"]}
    t02_structural_names = {c["name"] for c in t02_fixture["structural_cases"]}
    assert t01_structural_names <= t02_structural_names


# ------------------------------------------------------------------ core & required cases


def test_two_identical_gpus_maintain_distinct_slots() -> None:
    fixture = _load_fixture()
    subjects = hr.catalog_subjects_of(_load_catalog())
    scenario = _scenario(fixture, "two-identical-gpus-keep-distinct-slots")
    assert hr.run_scenarios([scenario], fixture["devices"], subjects) == []

    inventory = hr.ComponentInventory(fixture["devices"], subjects)
    step0 = scenario["steps"][0]
    outcome1 = inventory.apply_snapshot(
        step0["tenant"], step0["device"], step0["observation_id"], step0["observed_at"], step0["items"]
    )
    assert outcome1 == "changed"
    active = inventory.active(step0["tenant"], step0["device"])
    assert len(active) == 2
    assert len({link["link_id"] for link in active}) == 2
    assert {link["slot"] for link in active} == {"pci:0000:01:00.0", "pci:0000:02:00.0"}
    assert {link["catalog_subject_id"] for link in active} == {"uad-hw-rev:example-silicon/model-x100/b1"}

    step3 = scenario["steps"][3]
    outcome2 = inventory.apply_snapshot(
        step3["tenant"], step3["device"], step3["observation_id"], step3["observed_at"], step3["items"]
    )
    assert outcome2 == "unchanged"
    assert len(inventory.links) == 2


def test_gpu_upgrade_keeps_append_only_replace_history() -> None:
    fixture = _load_fixture()
    subjects = hr.catalog_subjects_of(_load_catalog())
    scenario = _scenario(fixture, "gpu-upgrade-keeps-history")
    assert hr.run_scenarios([scenario], fixture["devices"], subjects) == []

    inventory = hr.ComponentInventory(fixture["devices"], subjects)
    s0 = scenario["steps"][0]
    s2 = scenario["steps"][2]
    assert inventory.apply_snapshot(s0["tenant"], s0["device"], s0["observation_id"], s0["observed_at"], s0["items"]) == "changed"
    assert inventory.apply_snapshot(s2["tenant"], s2["device"], s2["observation_id"], s2["observed_at"], s2["items"]) == "changed"

    history = inventory.slot_history(s0["tenant"], s0["device"], "pci:0000:01:00.0")
    assert len(history) == 2
    old_link, new_link = history
    assert old_link["resolution_status"] == "partial"
    assert old_link["catalog_subject_id"] == "uad-hw-prod:sample-devices/model-x100"
    assert old_link["removed_at"] == s2["observed_at"]
    assert old_link["replaced_by"] == new_link["link_id"]
    assert old_link["ended_by"] == s2["observation_id"]
    assert new_link["resolution_status"] == "resolved"
    assert new_link["catalog_subject_id"] == "uad-hw-rev:example-silicon/model-x100/b1"
    assert new_link["removed_at"] is None
    assert new_link["replaced_by"] is None


def test_upgrading_one_slot_keeps_second_identical_gpu_slot_intact() -> None:
    fixture = _load_fixture()
    subjects = hr.catalog_subjects_of(_load_catalog())
    scenario = _scenario(fixture, "upgrade-one-slot-while-second-identical-gpu-stays")
    assert hr.run_scenarios([scenario], fixture["devices"], subjects) == []

    inventory = hr.ComponentInventory(fixture["devices"], subjects)
    s0, s1 = scenario["steps"][0], scenario["steps"][1]
    inventory.apply_snapshot(s0["tenant"], s0["device"], s0["observation_id"], s0["observed_at"], s0["items"])
    slot2_initial_id = inventory.slot_history(s0["tenant"], s0["device"], "pci:0000:02:00.0")[0]["link_id"]

    inventory.apply_snapshot(s1["tenant"], s1["device"], s1["observation_id"], s1["observed_at"], s1["items"])
    slot1_hist = inventory.slot_history(s0["tenant"], s0["device"], "pci:0000:01:00.0")
    slot2_hist = inventory.slot_history(s0["tenant"], s0["device"], "pci:0000:02:00.0")
    assert len(slot1_hist) == 2
    assert slot1_hist[0]["replaced_by"] == slot1_hist[1]["link_id"]
    assert len(slot2_hist) == 1
    assert slot2_hist[0]["link_id"] == slot2_initial_id
    assert slot2_hist[0]["removed_at"] is None


def test_component_removal_preserves_history_without_replacement() -> None:
    fixture = _load_fixture()
    subjects = hr.catalog_subjects_of(_load_catalog())
    scenario = _scenario(fixture, "component-removed")
    assert hr.run_scenarios([scenario], fixture["devices"], subjects) == []

    inventory = hr.ComponentInventory(fixture["devices"], subjects)
    s0, s1 = scenario["steps"][0], scenario["steps"][1]
    inventory.apply_snapshot(s0["tenant"], s0["device"], s0["observation_id"], s0["observed_at"], s0["items"])
    inventory.apply_snapshot(s1["tenant"], s1["device"], s1["observation_id"], s1["observed_at"], s1["items"])
    slot2_hist = inventory.slot_history(s0["tenant"], s0["device"], "pci:0000:02:00.0")
    assert len(slot2_hist) == 1
    assert slot2_hist[0]["removed_at"] == s1["observed_at"]
    assert slot2_hist[0]["replaced_by"] is None
    assert slot2_hist[0]["ended_by"] == s1["observation_id"]


def test_partial_unmatched_and_missing_subject_refusal() -> None:
    fixture = _load_fixture()
    catalog = _load_catalog()
    subjects = hr.catalog_subjects_of(catalog)
    scenario = _scenario(fixture, "partial-and-unmatched-kept-as-claims")
    assert hr.run_scenarios([scenario], fixture["devices"], subjects) == []

    inventory = hr.ComponentInventory(fixture["devices"], subjects)
    s0, s2 = scenario["steps"][0], scenario["steps"][2]
    inventory.apply_snapshot(s0["tenant"], s0["device"], s0["observation_id"], s0["observed_at"], s0["items"])
    by_slot = {link["slot"]: link for link in inventory.active(s0["tenant"], s0["device"])}

    assert by_slot["pci:0000:01:00.0"]["resolution_status"] == "unmatched"
    assert by_slot["pci:0000:01:00.0"]["catalog_subject_id"] is None
    assert by_slot["pci:0000:01:00.0"]["source_claim"] == s0["items"][0]["claim"]

    assert by_slot["pci:0000:02:00.0"]["resolution_status"] == "unmatched"
    assert by_slot["pci:0000:02:00.0"]["catalog_subject_id"] is None
    assert by_slot["pci:0000:02:00.0"]["source_claim"] == s0["items"][1]["claim"]

    assert by_slot["pci:0000:03:00.0"]["resolution_status"] == "partial"
    assert by_slot["pci:0000:03:00.0"]["catalog_subject_id"] == "uad-hw-rev:example-silicon/model-x100/unresolved"

    try:
        inventory.apply_snapshot(s2["tenant"], s2["device"], s2["observation_id"], s2["observed_at"], s2["items"])
    except hr.LinkError as exc:
        assert "does not exist" in str(exc)
    else:
        raise AssertionError("missing catalog subject must raise LinkError")

    assert hr.catalog_subjects_of(_load_catalog()) == subjects


def test_late_snapshot_and_tenant_slot_guards() -> None:
    fixture = _load_fixture()
    subjects = hr.catalog_subjects_of(_load_catalog())

    late_scenario = _scenario(fixture, "late-snapshot-does-not-change-current-state")
    assert hr.run_scenarios([late_scenario], fixture["devices"], subjects) == []
    inventory = hr.ComponentInventory(fixture["devices"], subjects)
    s0, s1 = late_scenario["steps"][0], late_scenario["steps"][1]
    assert inventory.apply_snapshot(s0["tenant"], s0["device"], s0["observation_id"], s0["observed_at"], s0["items"]) == "changed"
    assert inventory.apply_snapshot(s1["tenant"], s1["device"], s1["observation_id"], s1["observed_at"], s1["items"]) == "late"
    assert inventory.events[-1]["event"] == "late_snapshot_kept"
    assert len(inventory.active(s0["tenant"], s0["device"])) == 1

    guard_scenario = _scenario(fixture, "tenant-and-snapshot-guards")
    assert hr.run_scenarios([guard_scenario], fixture["devices"], subjects) == []


def test_structural_links_enforce_catalog_boundary() -> None:
    fixture = _load_fixture()
    subjects = hr.catalog_subjects_of(_load_catalog())

    accepted = _structural_case(fixture, "integrated-and-compatible")
    assert hr.structural_link_errors(accepted["links"], subjects) == []

    rejected_names = (
        "unit-field-in-catalog-link",
        "serial-in-catalog-link",
        "tenant-id-in-catalog-link",
        "missing-subject",
        "unknown-relation",
        "missing-evidence",
    )
    for name in rejected_names:
        case = _structural_case(fixture, name)
        assert case["expect"] == "reject"
        errors = hr.structural_link_errors(case["links"], subjects)
        assert errors, f"expected structural rejection for {name}"


# ------------------------------------------------------------------ T02-ST01 boundary cases & architecture


def test_boundary_cases_record_input_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    subjects = hr.catalog_subjects_of(_load_catalog())
    cases = fixture["boundary_cases"]
    assert len(cases) == 8

    required_keys = {"case_id", "kind", "preconditions", "input", "expected", "failure_state", "observed_outcome"}
    for case in cases:
        assert required_keys <= set(case.keys()), case.get("case_id")
        assert case["preconditions"]["live_operations_allowed"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["actions_executed"] == []

    # Verify hl-04 missing catalog subject input directly
    hl04 = _boundary_case(fixture, "hl-04-missing-catalog-subject-refused")
    inv = hr.ComponentInventory(fixture["devices"], subjects)
    inp = hl04["input"]
    try:
        inv.apply_snapshot(inp["tenant_id"], inp["device_id"], inp["observation_id"], inp["observed_at"], inp["items"])
    except hr.LinkError as exc:
        assert hl04["expected"]["error_contains"] in str(exc)
        assert hl04["failure_state"]["rejected"] is True
        assert hl04["failure_state"]["bogus_product_invented"] is False
        assert hl04["observed_outcome"]["disposition"] == "refused"
    else:
        raise AssertionError("hl-04 must raise LinkError")

    # Verify hl-07 structural rejection count matches fixture structural_cases
    hl07 = _boundary_case(fixture, "hl-07-structural-unit-leak-and-missing-evidence-rejected")
    rejected_count = 0
    for name in hl07["input"]["structural_case_names"]:
        case = _structural_case(fixture, name)
        if hr.structural_link_errors(case["links"], subjects):
            rejected_count += 1
    assert rejected_count == hl07["expected"]["rejected_case_count"]
    assert hl07["observed_outcome"]["rejected_case_count"] == rejected_count

    # Verify hl-08 unsupported offline live probe and separate compute opt-in gate
    hl08 = _boundary_case(fixture, "hl-08-unsupported-live-probe-and-compute-opt-in-gate")
    unsupported = fixture["preconditions"]["unsupported_platforms_or_permissions"]
    assert unsupported["live_host_pci_smbios_probing"] == hl08["expected"]["live_probe_disposition"]
    assert hl08["preconditions"]["separate_compute_opt_in_required"] is True
    assert hl08["preconditions"]["compute_opt_in_granted"] is False
    assert hl08["expected"]["compute_participation_allowed"] is False
    assert hl08["observed_outcome"]["live_probe_executed"] is False
    assert hl08["observed_outcome"]["compute_participation_allowed"] is False


def test_architectural_constraints_three_collections_lineage_and_opt_in() -> None:
    fixture = _load_fixture()
    bounds = fixture["preconditions"]["collection_boundaries"]
    assert bounds["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert bounds["unit_specific_schema"] == "user_data"
    assert bounds["structural_catalog_schema"] == "hardware_catalog"
    assert bounds["preserve_source_payload_lineage"] is True
    assert bounds["unverified_fields_explicit"] is True
    assert bounds["separate_compute_opt_in_required"] is True
    assert bounds["compute_opt_in_granted"] is False

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in three_collections

    # Every snapshot item in every scenario carries source_id + raw_digest lineage
    for scenario in fixture["scenarios"]:
        for step in scenario["steps"]:
            if step["op"] == "snapshot":
                for item in step["items"]:
                    claim = item["claim"]
                    assert claim["source_id"]
                    assert claim["raw_digest"].startswith("sha256:")


def test_merged_catalog_resolution_integration_feeds_hardware_links() -> None:
    from uad_catalog_resolution import build_catalog_index, resolve_observation

    fixture = _load_fixture()
    catalog = _load_catalog()
    software = json.loads(SOFTWARE_CATALOG_PATH.read_text(encoding="utf-8"))["catalog"]
    subjects = hr.catalog_subjects_of(catalog)
    index = build_catalog_index(catalog, software)

    tenant_id = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
    device_id = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
    observed = [
        ("pci:0000:01:00.0", {"display_name": "Model X100", "identifiers": [{"namespace": "pci", "value": "fff0:0101"}]}),
        ("pci:0000:02:00.0", {"display_name": "Model X100", "identifiers": []}),
        ("pci:0000:03:00.0", {"display_name": "Synthetic Display Adapter Z", "identifiers": [{"namespace": "pci", "value": "fff9:0001"}]}),
    ]
    items = []
    for slot, fields in observed:
        resolution = resolve_observation(dict(fields, tenant_id=tenant_id, observation_id=slot), index)
        items.append(
            {
                "slot": slot,
                "category": "gpu",
                "resolution": {"status": resolution["status"], "subject_id": resolution["subject_id"]},
                "claim": {"source_id": "b418a908-a91a-4e19-aea9-6313375a8a53", "raw_digest": "sha256:" + "8" * 64, **fields},
            }
        )

    inventory = hr.ComponentInventory(fixture["devices"], subjects)
    inventory.apply_snapshot(tenant_id, device_id, "4521c405-f4f2-4337-860e-8249ea94fd89", "2026-01-01T00:00:00+00:00", items)
    assert sorted((link["slot"], link["resolution_status"], link["catalog_subject_id"]) for link in inventory.active(tenant_id, device_id)) == [
        ("pci:0000:01:00.0", "resolved", "uad-hw-rev:example-silicon/model-x100/b1"),
        ("pci:0000:02:00.0", "unmatched", None),
        ("pci:0000:03:00.0", "unmatched", None),
    ]


def test_negative_controls_catch_slot_merging_and_history_overwrite() -> None:
    fixture = _load_fixture()
    subjects = hr.catalog_subjects_of(_load_catalog())

    # 1. Collapsing identical GPUs by catalog_subject_id must fail two-identical-gpus-keep-distinct-slots
    original_active = hr.ComponentInventory.active

    def merge_by_subject(self: Any, tenant_id: str, device_id: str) -> list[dict]:
        seen: set[str | None] = set()
        out = []
        for link in original_active(self, tenant_id, device_id):
            if link["catalog_subject_id"] not in seen:
                seen.add(link["catalog_subject_id"])
                out.append(link)
        return out

    hr.ComponentInventory.active = merge_by_subject
    try:
        failures = hr.run_scenarios(
            [_scenario(fixture, "two-identical-gpus-keep-distinct-slots")],
            fixture["devices"],
            subjects,
        )
    finally:
        hr.ComponentInventory.active = original_active
    assert failures

    # 2. Deleting replaced links on snapshot must fail gpu-upgrade-keeps-history
    original_apply = hr.ComponentInventory.apply_snapshot

    def drop_ended(self: Any, tenant_id: str, device_id: str, observation_id: str, observed_at: str, items: list[dict]) -> str:
        outcome = original_apply(self, tenant_id, device_id, observation_id, observed_at, items)
        self.links = [link for link in self.links if link["removed_at"] is None]
        return outcome

    hr.ComponentInventory.apply_snapshot = drop_ended
    try:
        failures = hr.run_scenarios(
            [_scenario(fixture, "gpu-upgrade-keeps-history")],
            fixture["devices"],
            subjects,
        )
    finally:
        hr.ComponentInventory.apply_snapshot = original_apply
    assert failures
