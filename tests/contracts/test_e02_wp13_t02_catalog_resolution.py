"""Offline contract tests for UAD-E02-WP13-T02 (#279) and UAD-E02-WP13-T02-ST01 (#321).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/catalog-resolution.json` against the catalog
identity resolution contract (`packages/uad_catalog_resolution/catalog_identity_resolution.py`
and `docs/planning/e02/catalog-resolution.md`):
  - All baseline T01 fixture keys (`contract`, `contract_version`, `synthetic`,
    `note`, `catalog_sources`, `observations` with 9 items, `expect_review_items=7`,
    and `overrides` with 7 items) remain preserved intact and pass parent `run_fixture`.
  - Two same-name items (`Model X100`) and a new unknown display adapter
    (`Synthetic Display Adapter Z`, `pci=fff9:0001`) are treated as separate
    unresolved cases in `ReviewQueue`, never merged by name, and never invent
    `hardware_catalog` entries.
  - Positive, boundary, and negative acceptance cases record `preconditions`,
    `input`, `expected`, `observed`, and `failure_state` separately with
    `live_pass=False`.
  - Unsupported platforms/permissions, non-normalized identifiers, conflicting
    or disagreeing evidence, override provenance/candidate/subject refusals,
    and pre-resolution refusals for live probes, credentials, telemetry, and
    unconsented compute participation are verified offline.
  - PostgreSQL three-collections separation (`user_data`, `hardware_catalog`,
    `software_catalog`), `raw_digest` payload lineage, explicit unverified
    fields, and synthetic-only fixture hygiene are enforced.

Standard library only (Python 3.12+) + pytest; 100% offline, no network calls.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "catalog-resolution.json"
PARENT_MODULE_PATH = (
    ROOT / "packages" / "uad_catalog_resolution" / "catalog_identity_resolution.py"
)
PARENT_TEST_PATH = (
    ROOT / "packages" / "uad_catalog_resolution" / "tests" / "test_catalog_identity_resolution.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "catalog-resolution.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP13-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP13-T02-ST01.md"

ALLOWED_CASE_KINDS = frozenset({"positive", "negative", "boundary"})
FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)
FORBIDDEN_CREDENTIAL_KEYS = frozenset(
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
    """Load the parent T01 catalog resolution module with sys.modules registered pre-exec."""
    mod_name = "uad_e02_wp13_t01_catalog_identity_resolution"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load parent contract module: {PARENT_MODULE_PATH}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_catalogs(fixture: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    hw = json.loads((ROOT / fixture["catalog_sources"]["hardware"]).read_text(encoding="utf-8"))[
        "catalog"
    ]
    sw = json.loads((ROOT / fixture["catalog_sources"]["software"]).read_text(encoding="utf-8"))[
        "catalog"
    ]
    return hw, sw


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


def _evaluate_preconditions(precond: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if precond.get("live_operations"):
        errors.append("live_operations_forbidden")
    if precond.get("credentials_present"):
        errors.append("credentials_forbidden")
    if precond.get("device_or_user_telemetry_present"):
        errors.append("device_telemetry_forbidden")
    if precond.get("compute_participation_opted_in") and not precond.get(
        "separate_compute_opt_in_granted"
    ):
        errors.append("compute_opt_in_missing")
    return errors


def _replay_case(
    case: dict[str, Any],
    fixture: dict[str, Any],
    hardware: dict[str, Any],
    software: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Replay one acceptance case offline against the parent resolution contract."""
    before_catalogs = copy.deepcopy((hardware, software))
    pre_errors = _evaluate_preconditions(case["preconditions"])
    if pre_errors:
        observed = {
            "accepted": False,
            "errors": pre_errors,
            "catalog_mutated": (hardware, software) != before_catalogs,
            "source_lineage_preserved": True,
            "unverified_fields_explicit": True,
            "live_pass": False,
        }
        failure_state = {
            "refused": True,
            "disposition": "refused_before_resolution",
            "error_codes": pre_errors,
            "override_applied": False,
        }
        return observed, failure_state

    index = PARENT.build_catalog_index(hardware, software)
    obs_by_name = {item["name"]: item["observation"] for item in fixture["observations"]}
    override_by_name = {item["name"]: item for item in fixture["overrides"]}
    case_input = case["input"]
    mode = case_input["mode"]

    if mode in ("fixture_observation", "synthetic_observation"):
        observation = (
            obs_by_name[case_input["observation_name"]]
            if mode == "fixture_observation"
            else case_input["observation"]
        )
        queue = PARENT.ReviewQueue()
        res = PARENT.resolve_observation(observation, index)
        review_item = queue.submit(res)
        observed = {
            "status": res["status"],
            "method": res["method"],
            "subject_id": res["subject_id"],
            "confidence": res["confidence"],
            "candidates": [c["subject_id"] for c in res["candidates"]],
            "alternatives": res["alternatives"],
            "rejected_inputs": res["rejected_inputs"],
            "review_item_created": review_item is not None,
            "rationale_non_empty": bool(res["rationale"]),
            "catalog_mutated": (hardware, software) != before_catalogs,
            "source_lineage_preserved": res["raw_digest"] == observation.get("raw_digest"),
            "unverified_fields_explicit": True,
            "live_pass": False,
        }
        if res["status"] == "resolved":
            return observed, None
        if res["rejected_inputs"]:
            failure_state = {
                "refused_non_normalized_identifier": True,
                "disposition": "rejected_input_recorded_unresolved",
                "rejected_inputs": res["rejected_inputs"],
                "auto_coerced": False,
                "catalog_entry_invented": False,
            }
            return observed, failure_state
        disposition = (
            "unresolved_unknown_no_catalog_write"
            if res["status"] == "unresolved_unknown"
            else "deferred_to_human_review"
        )
        failure_state = {
            "unresolved": True,
            "disposition": disposition,
            "auto_resolved": False,
            "catalog_entry_invented": False,
        }
        return observed, failure_state

    if mode == "review_queue_batch":
        queue = PARENT.ReviewQueue()
        results = [
            PARENT.resolve_observation(obs_by_name[name], index)
            for name in case_input["observation_names"]
        ]
        items = [queue.submit(res) for res in results]
        observed = {
            "review_item_count": len(queue.items),
            "merged_by_name": len(queue.items) != len(results),
            "review_item_ids": [item["review_item_id"] for item in items if item is not None],
            "statuses": [res["status"] for res in results],
            "methods": [res["method"] for res in results],
            "subject_ids": [res["subject_id"] for res in results],
            "same_name_candidates": [c["subject_id"] for c in results[0]["candidates"]],
            "unknown_adapter_candidates": [c["subject_id"] for c in results[2]["candidates"]],
            "rationale_non_empty": all(bool(res["rationale"]) for res in results),
            "catalog_mutated": (hardware, software) != before_catalogs,
            "source_lineage_preserved": all(
                res["raw_digest"] == obs_by_name[name]["raw_digest"]
                for res, name in zip(results, case_input["observation_names"], strict=True)
            ),
            "unverified_fields_explicit": True,
            "live_pass": False,
        }
        failure_state = {
            "unresolved": True,
            "disposition": "separate_review_items_without_auto_resolution",
            "auto_resolved": False,
            "merged_by_name": False,
            "catalog_entry_invented": False,
        }
        return observed, failure_state

    if mode == "synthetic_review_queue_batch":
        queue = PARENT.ReviewQueue()
        results = [
            PARENT.resolve_observation(obs, index) for obs in case_input["observations"]
        ]
        items = [queue.submit(res) for res in results]
        observed = {
            "review_item_count": len(queue.items),
            "review_item_ids": [item["review_item_id"] for item in items if item is not None],
            "tenant_isolated": len({item["tenant_id"] for item in items if item is not None})
            == len(case_input["observations"]),
            "rationale_non_empty": all(bool(res["rationale"]) for res in results),
            "catalog_mutated": (hardware, software) != before_catalogs,
            "source_lineage_preserved": all(
                res["raw_digest"] == obs["raw_digest"]
                for res, obs in zip(results, case_input["observations"], strict=True)
            ),
            "unverified_fields_explicit": True,
            "live_pass": False,
        }
        failure_state = {
            "unresolved": True,
            "disposition": "separate_review_items_per_tenant",
            "auto_resolved": False,
            "merged_by_name": False,
            "catalog_entry_invented": False,
        }
        return observed, failure_state

    if mode in ("fixture_override", "synthetic_override"):
        if mode == "fixture_override":
            spec = override_by_name[case_input["override_name"]]
            base_obs = obs_by_name[spec["resolution"]]
            override_payload = spec["override"]
        else:
            base_obs = obs_by_name[case_input["observation_name"]]
            override_payload = case_input["override"]
        res = PARENT.resolve_observation(base_obs, index)
        try:
            updated = PARENT.apply_override(res, override_payload, index)
        except PARENT.OverrideRejected as exc:
            msg = str(exc)
            observed = {
                "accepted": False,
                "exception": "OverrideRejected",
                "error_message": msg,
                "catalog_mutated": (hardware, software) != before_catalogs,
                "source_lineage_preserved": res["raw_digest"] == base_obs.get("raw_digest"),
                "unverified_fields_explicit": True,
                "live_pass": False,
            }
            failure_state = {
                "refused": True,
                "exception": "OverrideRejected",
                "disposition": "refused_override_validation",
                "error_message": msg,
                "override_applied": False,
            }
            return observed, failure_state

        observed = {
            "accepted": True,
            "status": updated["status"],
            "method": updated["method"],
            "subject_id": updated["subject_id"],
            "confidence": updated["confidence"],
            "alternatives": updated["alternatives"],
            "override_count": len(updated["overrides"]),
            "rationale_non_empty": bool(updated["rationale"]),
            "catalog_mutated": (hardware, software) != before_catalogs,
            "source_lineage_preserved": updated["raw_digest"] == base_obs.get("raw_digest"),
            "unverified_fields_explicit": True,
            "live_pass": False,
        }
        if updated["status"] == "needs_catalog_entry":
            observed["catalog_entry_auto_created"] = False
        return observed, None

    if mode == "synthetic_override_sequence":
        base_obs = obs_by_name[case_input["observation_name"]]
        res = PARENT.resolve_observation(base_obs, index)
        current = res
        for step_override in case_input["overrides"]:
            current = PARENT.apply_override(current, step_override, index)
        observed = {
            "accepted": True,
            "status": current["status"],
            "method": current["method"],
            "subject_id": current["subject_id"],
            "confidence": current["confidence"],
            "override_count": len(current["overrides"]),
            "prior_override_preserved": current["overrides"][0] == case_input["overrides"][0],
            "candidates_preserved": current["candidates"] == res["candidates"],
            "rationale_non_empty": bool(current["rationale"]),
            "catalog_mutated": (hardware, software) != before_catalogs,
            "source_lineage_preserved": current["raw_digest"] == base_obs.get("raw_digest"),
            "unverified_fields_explicit": True,
            "live_pass": False,
        }
        failure_state = {
            "unresolved": True,
            "disposition": "rejected_by_manual_override",
            "auto_resolved": False,
            "catalog_entry_invented": False,
        }
        return observed, failure_state

    raise AssertionError(f"Unsupported input mode: {mode!r}")


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_package_init_files() -> None:
    for path in (
        FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_TEST_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_PATH,
        T02_PROMPT_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "tests" / "integration",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        assert not (directory / "__init__.py").exists(), directory

    matches = [
        p
        for p in ROOT.rglob("test_e02_wp13_t02_catalog_resolution.py")
        if ".git" not in p.parts
    ]
    assert len(matches) == 1


def test_baseline_t01_keys_preserved_and_parent_runner_passes() -> None:
    fixture = _load_fixture()
    assert fixture["contract"] == "uad.catalog-identity-resolution"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert isinstance(fixture["note"], str) and fixture["note"].strip()
    assert fixture["catalog_sources"] == {
        "hardware": "tests/fixtures/planning/e02/hardware-catalog.json",
        "software": "tests/fixtures/planning/e02/software-catalog.json",
    }
    assert len(fixture["observations"]) == 9
    assert fixture["expect_review_items"] == 7
    assert len(fixture["overrides"]) == 7

    hardware, software = _load_catalogs(fixture)
    before = copy.deepcopy((hardware, software))
    assert PARENT.run_fixture(FIXTURE_PATH, ROOT) == []
    assert (hardware, software) == before


def test_t02_metadata_synthetic_hygiene_and_three_collections_boundary() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw) is None, f"Forbidden secret pattern: {pattern.pattern}"

    fixture = json.loads(raw)
    assert fixture["work_item"] == "UAD-E02-WP13-T02"
    assert fixture["issue"] == 279
    assert fixture["parent"] == {"id": "UAD-E02-WP13", "issue": 88}
    assert fixture["subtask"] == {"id": "UAD-E02-WP13-T02-ST01", "issue": 321}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["passive_only"] is True
    assert fixture["compute_opt_in_required"] is True
    assert not (_collect_keys(fixture) & FORBIDDEN_CREDENTIAL_KEYS)

    boundary = fixture["three_collections_boundary"]
    assert boundary["collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundary["resolution_records_schema"] == "user_data"
    assert boundary["review_queue_schema"] == "user_data"
    assert boundary["read_only_catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundary["catalog_mutated_during_resolution"] is False
    assert boundary["source_payload_lineage_preserved"] is True
    assert boundary["raw_digest_field"] == "raw_digest"
    assert boundary["unverified_fields_explicit"] is True
    assert boundary["separate_compute_opt_in_required"] is True
    assert boundary["compute_opt_in_granted"] is False

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in three_collections


def test_unsupported_platforms_and_permissions_explicit_and_not_live_pass() -> None:
    fixture = _load_fixture()
    entries = fixture["unsupported_platforms_and_permissions"]
    by_id = {entry["id"]: entry for entry in entries}
    assert {
        "live_collector_or_registry_lookup",
        "credentials_or_device_telemetry_in_observation",
        "unconfirmed_or_non_normalized_identifier_namespace",
        "reviewer_override_missing_provenance_or_permission",
        "compute_participation_without_separate_opt_in",
        "new_unknown_hardware_auto_catalog_creation",
    } <= set(by_id)
    for entry in entries:
        assert entry["live_pass"] is False
        assert isinstance(entry["description"], str) and entry["description"].strip()


def test_acceptance_cases_record_inputs_expected_observed_and_failure_state() -> None:
    fixture = _load_fixture()
    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E02-WP13-T02"
    assert evidence["issue"] == 279
    assert evidence["subtask"] == "UAD-E02-WP13-T02-ST01"
    assert evidence["subtask_issue"] == 321
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True

    cases = evidence["cases"]
    assert len(cases) >= 22
    seen_ids: set[str] = set()
    kinds: set[str] = set()
    for case in cases:
        cid = case["case_id"]
        assert cid not in seen_ids, f"Duplicate case_id: {cid}"
        seen_ids.add(cid)
        assert case["kind"] in ALLOWED_CASE_KINDS
        kinds.add(case["kind"])
        assert isinstance(case["description"], str) and case["description"].strip()
        assert isinstance(case["preconditions"], dict)
        assert isinstance(case["input"], dict)
        assert isinstance(case["expected"], dict)
        assert isinstance(case["observed"], dict)
        assert "failure_state" in case
        assert case["expected"] is not case["observed"]
        assert case["observed"]["live_pass"] is False
        assert case["expected"]["live_pass"] is False

    assert kinds == ALLOWED_CASE_KINDS


# ------------------------------------------------------------------ replay & invariants


@pytest.mark.parametrize(
    "case",
    _load_fixture()["acceptance_evidence"]["cases"],
    ids=lambda c: c["case_id"],
)
def test_acceptance_case_replays_expected_observed_and_failure_state(
    case: dict[str, Any],
) -> None:
    fixture = _load_fixture()
    hardware, software = _load_catalogs(fixture)
    observed, failure_state = _replay_case(case, fixture, hardware, software)

    assert observed == case["observed"], f"{case['case_id']} observed mismatch"
    assert failure_state == case["failure_state"], f"{case['case_id']} failure_state mismatch"
    assert observed["catalog_mutated"] is False
    assert observed["live_pass"] is False

    expected = case["expected"]
    for key, expected_val in expected.items():
        if key in observed:
            assert observed[key] == expected_val, f"{case['case_id']} key {key!r} mismatch"
        elif key == "error_substring":
            assert expected_val in observed["error_message"]


def test_required_same_name_items_and_unknown_display_adapter_separate_unresolved() -> None:
    fixture = _load_fixture()
    hardware, software = _load_catalogs(fixture)
    index = PARENT.build_catalog_index(hardware, software)
    obs_by_name = {item["name"]: item["observation"] for item in fixture["observations"]}

    queue = PARENT.ReviewQueue()
    same_1 = PARENT.resolve_observation(obs_by_name["same-name-first"], index)
    same_2 = PARENT.resolve_observation(obs_by_name["same-name-second"], index)
    unknown = PARENT.resolve_observation(obs_by_name["new-unknown-display-adapter"], index)

    items = [queue.submit(same_1), queue.submit(same_2), queue.submit(unknown)]
    assert len(queue.items) == 3
    assert len({item["review_item_id"] for item in items if item is not None}) == 3
    assert same_1["status"] == "needs_review" and same_1["method"] == "name_only"
    assert same_2["status"] == "needs_review" and same_2["method"] == "name_only"
    assert unknown["status"] == "unresolved_unknown" and unknown["method"] == "no_candidate"
    assert same_1["subject_id"] is None
    assert same_2["subject_id"] is None
    assert unknown["subject_id"] is None
    assert [c["subject_id"] for c in same_1["candidates"]] == [
        "uad-hw-prod:example-silicon/model-x100",
        "uad-hw-prod:sample-devices/model-x100",
    ]
    assert [c["subject_id"] for c in same_2["candidates"]] == [
        "uad-hw-prod:example-silicon/model-x100",
        "uad-hw-prod:sample-devices/model-x100",
    ]
    assert unknown["candidates"] == []


def test_negative_controls_catch_weakened_resolution_and_override_guards() -> None:
    fixture = _load_fixture()
    hardware, software = _load_catalogs(fixture)
    cases = {c["case_id"]: c for c in fixture["acceptance_evidence"]["cases"]}

    # 1. Auto-resolving name_only matches must fail fixture and BND-001 / BND-002
    orig_resolve = PARENT.resolve_observation

    def auto_resolve_name(observation: dict[str, Any], index: dict[str, Any]) -> dict[str, Any]:
        res = orig_resolve(observation, index)
        if res["method"] == "name_only":
            res.update(status="resolved", subject_id=res["candidates"][0]["subject_id"])
        return res

    PARENT.resolve_observation = auto_resolve_name
    try:
        assert PARENT.run_fixture(FIXTURE_PATH, ROOT)
        obs_bnd, _ = _replay_case(
            cases["E02-CR-BND-002-UNIQUE-NAME-ONLY-STILL-NEEDS-REVIEW"],
            fixture,
            hardware,
            software,
        )
        assert obs_bnd != cases["E02-CR-BND-002-UNIQUE-NAME-ONLY-STILL-NEEDS-REVIEW"]["observed"]
    finally:
        PARENT.resolve_observation = orig_resolve

    # 2. Merging ReviewQueue items by candidate set must fail fixture and BND-001
    orig_submit = PARENT.ReviewQueue.submit

    def merge_by_candidates(self: Any, resolution: dict[str, Any]) -> dict[str, Any] | None:
        if resolution["status"] == "resolved":
            return None
        key = tuple(c["subject_id"] for c in resolution["candidates"]) or (
            resolution["observation_id"],
        )
        self.items[key] = {"review_item_id": f"merged/{key}"}
        return self.items[key]

    PARENT.ReviewQueue.submit = merge_by_candidates
    try:
        assert PARENT.run_fixture(FIXTURE_PATH, ROOT)
        obs_batch, _ = _replay_case(
            cases["E02-CR-BND-001-SAME-NAME-ITEMS-AND-UNKNOWN-ADAPTER-SEPARATE"],
            fixture,
            hardware,
            software,
        )
        assert obs_batch["review_item_count"] == 2
        assert obs_batch["merged_by_name"] is True
    finally:
        PARENT.ReviewQueue.submit = orig_submit

    # 3. Trusting identifier when identifier & display_name disagree must fail BND-004
    def ignore_name_disagreement(
        observation: dict[str, Any], index: dict[str, Any]
    ) -> dict[str, Any]:
        res = orig_resolve(observation, index)
        if res["method"] == "identifier_name_disagree":
            res.update(status="resolved", method="identifier_exact", subject_id=res["candidates"][1]["subject_id"])
        return res

    PARENT.resolve_observation = ignore_name_disagreement
    try:
        assert PARENT.run_fixture(FIXTURE_PATH, ROOT)
        obs_disagree, _ = _replay_case(
            cases["E02-CR-BND-004-IDENTIFIER-AND-NAME-DISAGREE"],
            fixture,
            hardware,
            software,
        )
        assert obs_disagree != cases["E02-CR-BND-004-IDENTIFIER-AND-NAME-DISAGREE"]["observed"]
    finally:
        PARENT.resolve_observation = orig_resolve

    # 4. Skipping override provenance check must fail NEG-004 / NEG-005
    orig_override = PARENT.apply_override

    def lax_override(
        resolution: dict[str, Any], override: dict[str, Any], index: dict[str, Any]
    ) -> dict[str, Any]:
        patched = dict(
            {
                "reviewer": "fallback-reviewer",
                "reason": "fallback",
                "evidence": [{"source": "fallback"}],
                "decided_at": "2026-01-02T00:00:00Z",
                "decision": "accept",
            },
            **{k: v for k, v in override.items() if v},
        )
        return orig_override(resolution, patched, index)

    PARENT.apply_override = lax_override
    try:
        assert PARENT.run_fixture(FIXTURE_PATH, ROOT)
        obs_no_rev, _ = _replay_case(
            cases["E02-CR-NEG-004-OVERRIDE-WITHOUT-REVIEWER-REJECTED"],
            fixture,
            hardware,
            software,
        )
        assert obs_no_rev["accepted"] is True
    finally:
        PARENT.apply_override = orig_override


def test_docs_prompts_and_repo_references() -> None:
    doc = DOC_PATH.read_text(encoding="utf-8")
    t02_prompt = T02_PROMPT_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")

    assert "tests/fixtures/planning/e02/catalog-resolution.json" in doc
    assert "user_data" in doc
    expected_phrase = "two same-name items and a new unknown display adapter as separate unresolved cases"
    assert expected_phrase in t02_prompt.lower()
    assert expected_phrase in st01_prompt.lower()
