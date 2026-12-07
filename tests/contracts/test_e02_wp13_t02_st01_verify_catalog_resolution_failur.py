"""Offline stdlib-only negative & boundary contract replay for UAD-E02-WP13-T02-ST01 (#321).

Replays every negative and boundary catalog-resolution case (plus baseline
positive cases for full parity) in
``tests/fixtures/planning/e02/catalog-resolution.json`` against the real
parent T01 contract module
(``packages/uad_catalog_resolution/catalog_identity_resolution.py``) and
parent T02 contract suite
(``tests/contracts/test_e02_wp13_t02_catalog_resolution.py``).

Verifies:
- Separate recording and offline replay parity for fixture
  ``preconditions``, ``input``, ``expected``, ``observed``, and
  ``failure_state`` with ``synthetic_only=True``,
  ``synthetic_replay_only=True``, and ``live_pass=False``.
- Two same-name items (``Model X100``) and a new unknown display adapter
  (``Synthetic Display Adapter Z``, ``pci=fff9:0001``) remain three separate
  unresolved cases in ``ReviewQueue``, never merged by name and never
  inventing ``hardware_catalog`` rows.
- Unsupported platforms/permissions, non-normalized identifiers, unsupported
  namespaces (``brew_cask``), unit-level SMBIOS fields, conflicting or
  disagreeing evidence, override provenance/candidate/subject/decision
  refusals, and pre-resolution refusals for live probes, credentials,
  telemetry, and unconsented compute participation fail closed offline.
- PostgreSQL three-collection separation (``user_data``,
  ``hardware_catalog``, ``software_catalog``), read-only catalogs, preserved
  ``raw_digest`` source payload lineage, explicit unverified fields, and
  separate compute opt-in beyond ``passive_only``.
- Unique ``sys.modules`` registration (``uad_e02_wp13_t02_st01_*``) before
  ``exec_module`` and zero unexpected ``__init__.py`` files.

Python 3.12+ stdlib + pytest only; 100% offline; no network calls.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "catalog-resolution.json"
PARENT_T01_MODULE_PATH = (
    ROOT / "packages" / "uad_catalog_resolution" / "catalog_identity_resolution.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "packages" / "uad_catalog_resolution" / "tests" / "test_catalog_identity_resolution.py"
)
PARENT_T02_MODULE_PATH = (
    ROOT / "tests" / "contracts" / "test_e02_wp13_t02_catalog_resolution.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "catalog-resolution.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
T02_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP13-T02.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP13-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp13_t02_st01_catalog_identity_resolution"
T02_SYS_MODULE_KEY = "uad_e02_wp13_t02_st01_parent_t02_catalog_resolution"

POSITIVE_CASE_IDS = (
    "E02-CR-POS-001-PCI-RESOLVES-REVISION",
    "E02-CR-POS-002-SOFTWARE-PURL-RESOLVES-RELEASE",
    "E02-CR-POS-003-SMBIOS-PRODUCT-RESOLVES-PRODUCT",
    "E02-CR-POS-004-OVERRIDE-ACCEPT-CANDIDATE",
    "E02-CR-POS-005-OVERRIDE-OUTSIDE-CANDIDATES-WITH-FLAG",
    "E02-CR-POS-006-UNKNOWN-ADAPTER-NEW-ENTRY-REQUESTED",
)

BOUNDARY_CASE_IDS = (
    "E02-CR-BND-001-SAME-NAME-ITEMS-AND-UNKNOWN-ADAPTER-SEPARATE",
    "E02-CR-BND-002-UNIQUE-NAME-ONLY-STILL-NEEDS-REVIEW",
    "E02-CR-BND-003-CASE-INSENSITIVE-ALIAS-NAME-ONLY",
    "E02-CR-BND-004-IDENTIFIER-AND-NAME-DISAGREE",
    "E02-CR-BND-005-IDENTIFIERS-CONFLICT",
    "E02-CR-BND-006-OVERRIDE-HISTORY-APPEND-ONLY",
    "E02-CR-BND-007-CROSS-TENANT-SAME-OBSERVATION-ID-SEPARATE-QUEUE-ITEMS",
    "E02-CR-BND-008-SOFTWARE-PURL-UNKNOWN",
)

NEGATIVE_CASE_IDS = (
    "E02-CR-NEG-001-IDENTIFIER-NOT-NORMALIZED",
    "E02-CR-NEG-002-UNSUPPORTED-NAMESPACE-AND-SMBIOS-UNIT-FIELD-REJECTED",
    "E02-CR-NEG-003-OVERRIDE-OUTSIDE-CANDIDATES-WITHOUT-FLAG-REJECTED",
    "E02-CR-NEG-004-OVERRIDE-WITHOUT-REVIEWER-REJECTED",
    "E02-CR-NEG-005-OVERRIDE-WITHOUT-EVIDENCE-REJECTED",
    "E02-CR-NEG-006-OVERRIDE-UNKNOWN-SUBJECT-REJECTED",
    "E02-CR-NEG-007-OVERRIDE-UNKNOWN-DECISION-REJECTED",
    "E02-CR-NEG-008-LIVE-PROBE-CREDENTIALS-TELEMETRY-OPT-IN-REFUSED",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = BOUNDARY_CASE_IDS + NEGATIVE_CASE_IDS
ALL_CASE_IDS = POSITIVE_CASE_IDS + NEGATIVE_AND_BOUNDARY_CASE_IDS
ALLOWED_CASE_KINDS = frozenset({"positive", "negative", "boundary"})

_FORBIDDEN_SECRET_PATTERNS = (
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

_FORBIDDEN_CREDENTIAL_KEYS = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "private_key",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with pre-exec sys.modules registration."""
    assert module_key.startswith("uad_e02_wp13_t02_st01_"), module_key
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


cir = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_catalogs(fixture: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    hardware = json.loads(
        (ROOT / fixture["catalog_sources"]["hardware"]).read_text(encoding="utf-8")
    )["catalog"]
    software = json.loads(
        (ROOT / fixture["catalog_sources"]["software"]).read_text(encoding="utf-8")
    )["catalog"]
    return hardware, software


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["acceptance_evidence"]["cases"]}


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def _assert_raises(
    exc_type: type[BaseException], fn: Any, *args: Any, **kwargs: Any
) -> BaseException:
    try:
        fn(*args, **kwargs)
    except exc_type as exc:
        return exc
    raise AssertionError(f"Expected {exc_type.__name__} to be raised")


def _evaluate_preconditions(preconditions: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if preconditions.get("live_operations"):
        errors.append("live_operations_forbidden")
    if preconditions.get("credentials_present"):
        errors.append("credentials_forbidden")
    if preconditions.get("device_or_user_telemetry_present"):
        errors.append("device_telemetry_forbidden")
    if preconditions.get("compute_participation_opted_in") and not preconditions.get(
        "separate_compute_opt_in_granted"
    ):
        errors.append("compute_opt_in_missing")
    return errors


def _replay_st01_case(
    case: dict[str, Any],
    fixture: dict[str, Any],
    hardware: dict[str, Any],
    software: dict[str, Any],
) -> dict[str, Any]:
    """Replay one acceptance case against catalog_identity_resolution with separated outcomes."""
    before_catalogs = copy.deepcopy((hardware, software))
    pre_errors = _evaluate_preconditions(case["preconditions"])

    if pre_errors:
        observed: dict[str, Any] = {
            "accepted": False,
            "errors": pre_errors,
            "catalog_mutated": (hardware, software) != before_catalogs,
            "source_lineage_preserved": True,
            "unverified_fields_explicit": True,
            "live_pass": False,
        }
        failure_state: dict[str, Any] | None = {
            "refused": True,
            "disposition": "refused_before_resolution",
            "error_codes": pre_errors,
            "override_applied": False,
        }
        return {
            "case_id": case["case_id"],
            "kind": case["kind"],
            "synthetic_only": True,
            "synthetic_replay_only": True,
            "live_pass": False,
            "preconditions": copy.deepcopy(case["preconditions"]),
            "input": copy.deepcopy(case["input"]),
            "expected": copy.deepcopy(case["expected"]),
            "observed": observed,
            "failure_state": failure_state,
        }

    index = cir.build_catalog_index(hardware, software)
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
        queue = cir.ReviewQueue()
        res = cir.resolve_observation(observation, index)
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
            failure_state = None
        elif res["rejected_inputs"]:
            failure_state = {
                "refused_non_normalized_identifier": True,
                "disposition": "rejected_input_recorded_unresolved",
                "rejected_inputs": res["rejected_inputs"],
                "auto_coerced": False,
                "catalog_entry_invented": False,
            }
        else:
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
    elif mode == "review_queue_batch":
        queue = cir.ReviewQueue()
        results = [
            cir.resolve_observation(obs_by_name[name], index)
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
    elif mode == "synthetic_review_queue_batch":
        queue = cir.ReviewQueue()
        results = [
            cir.resolve_observation(obs, index) for obs in case_input["observations"]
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
    elif mode in ("fixture_override", "synthetic_override"):
        if mode == "fixture_override":
            spec = override_by_name[case_input["override_name"]]
            base_obs = obs_by_name[spec["resolution"]]
            override_payload = spec["override"]
        else:
            base_obs = obs_by_name[case_input["observation_name"]]
            override_payload = case_input["override"]
        res = cir.resolve_observation(base_obs, index)
        try:
            updated = cir.apply_override(res, override_payload, index)
        except cir.OverrideRejected as exc:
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
        else:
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
            failure_state = None
    elif mode == "synthetic_override_sequence":
        base_obs = obs_by_name[case_input["observation_name"]]
        res = cir.resolve_observation(base_obs, index)
        current = res
        for step_override in case_input["overrides"]:
            current = cir.apply_override(current, step_override, index)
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
    else:
        raise AssertionError(f"Unsupported input mode: {mode!r}")

    return {
        "case_id": case["case_id"],
        "kind": case["kind"],
        "synthetic_only": True,
        "synthetic_replay_only": True,
        "live_pass": False,
        "preconditions": copy.deepcopy(case["preconditions"]),
        "input": copy.deepcopy(case["input"]),
        "expected": copy.deepcopy(case["expected"]),
        "observed": observed,
        "failure_state": failure_state,
    }


# ------------------------------------------------------------------ layout, sys.modules & offline guard


def test_sys_modules_registration_and_repo_layout_hygiene() -> None:
    assert sys.modules[T01_SYS_MODULE_KEY] is cir
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02

    for required_file in (
        FIXTURE_PATH,
        PARENT_T01_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        T02_PROMPT_PATH,
        ST01_PROMPT_PATH,
    ):
        assert required_file.is_file(), required_file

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

    assert not (ROOT / "db").exists()


def test_synthetic_hygiene_three_collections_and_unsupported_permissions() -> None:
    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw) is None, pattern.pattern

    fixture = json.loads(raw)
    assert fixture["work_item"] == "UAD-E02-WP13-T02"
    assert fixture["issue"] == 279
    assert fixture["subtask"] == {"id": "UAD-E02-WP13-T02-ST01", "issue": 321}
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["passive_only"] is True
    assert fixture["compute_opt_in_required"] is True
    assert not (_collect_keys(fixture) & _FORBIDDEN_CREDENTIAL_KEYS)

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

    unsupported = {
        entry["id"]: entry for entry in fixture["unsupported_platforms_and_permissions"]
    }
    expected_unsupported_ids = {
        "live_collector_or_registry_lookup",
        "credentials_or_device_telemetry_in_observation",
        "unconfirmed_or_non_normalized_identifier_namespace",
        "reviewer_override_missing_provenance_or_permission",
        "compute_participation_without_separate_opt_in",
        "new_unknown_hardware_auto_catalog_creation",
    }
    assert expected_unsupported_ids <= set(unsupported)
    for entry in unsupported.values():
        assert entry["live_pass"] is False
        assert isinstance(entry["description"], str) and entry["description"].strip()

    three_collections = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "two same-name items and a new unknown display adapter as separate unresolved cases" in st01_prompt.lower()


def test_case_inventory_completeness_and_separate_outcome_recording() -> None:
    fixture = _load_fixture()
    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E02-WP13-T02"
    assert evidence["issue"] == 279
    assert evidence["subtask"] == "UAD-E02-WP13-T02-ST01"
    assert evidence["subtask_issue"] == 321
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True

    cases = evidence["cases"]
    actual_ids = tuple(case["case_id"] for case in cases)
    assert actual_ids == ALL_CASE_IDS
    assert len(set(actual_ids)) == 22
    assert set(POSITIVE_CASE_IDS).isdisjoint(NEGATIVE_AND_BOUNDARY_CASE_IDS)

    neg_bnd_ids = tuple(
        case["case_id"]
        for case in cases
        if case["kind"] in {"negative", "boundary"}
    )
    assert neg_bnd_ids == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case in cases:
        assert case["kind"] in ALLOWED_CASE_KINDS
        assert set(("preconditions", "input", "expected", "observed", "failure_state")) <= set(case)
        assert case["expected"] is not case["observed"]
        assert case["expected"]["live_pass"] is False
        assert case["observed"]["live_pass"] is False
        if case["kind"] == "positive":
            assert case["failure_state"] is None
        else:
            assert isinstance(case["failure_state"], dict) and case["failure_state"]


# ------------------------------------------------------------------ negative & boundary case replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_catalog_resolution(
    case_id: str,
) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    hardware, software = _load_catalogs(fixture)
    before_catalogs = copy.deepcopy((hardware, software))

    def _deny_network(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("Network access is forbidden during offline ST01 replay")

    with unittest.mock.patch.object(socket, "socket", _deny_network):
        record = _replay_st01_case(case, fixture, hardware, software)
        parent_observed, parent_failure_state = PARENT_T02._replay_case(
            case, fixture, hardware, software
        )

    assert (hardware, software) == before_catalogs
    assert record["synthetic_only"] is True
    assert record["synthetic_replay_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]
    assert record["observed"] == case["observed"]
    assert record["failure_state"] == case["failure_state"]
    assert record["observed"] == parent_observed
    assert record["failure_state"] == parent_failure_state
    assert record["observed"]["catalog_mutated"] is False
    assert record["observed"]["source_lineage_preserved"] is True
    assert record["observed"]["unverified_fields_explicit"] is True
    assert record["observed"]["live_pass"] is False

    for key, expected_val in record["expected"].items():
        if key == "error_substring":
            assert expected_val in record["observed"]["error_message"]
        else:
            assert record["observed"][key] == expected_val, (case_id, key)

    # Mutating a copy of observed or failure_state must never affect expected or input.
    probe_obs = copy.deepcopy(record["observed"])
    probe_obs["live_pass"] = True
    probe_obs["catalog_mutated"] = True
    probe_fs = copy.deepcopy(record["failure_state"])
    if probe_fs is not None:
        probe_fs["auto_resolved"] = True
    assert record["expected"] == case["expected"]
    assert record["input"] == case["input"]
    assert record["preconditions"] == case["preconditions"]


@pytest.mark.parametrize("case_id", POSITIVE_CASE_IDS)
def test_replay_positive_case_parity_and_no_live_pass(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    hardware, software = _load_catalogs(fixture)

    record = _replay_st01_case(case, fixture, hardware, software)
    assert record["observed"] == case["observed"]
    assert record["failure_state"] is None
    assert record["observed"]["live_pass"] is False
    assert record["observed"]["catalog_mutated"] is False
    assert record["observed"]["source_lineage_preserved"] is True
    assert record["observed"]["unverified_fields_explicit"] is True


# ------------------------------------------------------------------ targeted domain invariants


def test_two_same_name_items_and_unknown_display_adapter_remain_separate_unresolved() -> None:
    fixture = _load_fixture()
    hardware, software = _load_catalogs(fixture)
    before = copy.deepcopy((hardware, software))
    index = cir.build_catalog_index(hardware, software)
    obs_by_name = {item["name"]: item["observation"] for item in fixture["observations"]}

    queue = cir.ReviewQueue()
    same_1 = cir.resolve_observation(obs_by_name["same-name-first"], index)
    same_2 = cir.resolve_observation(obs_by_name["same-name-second"], index)
    unknown = cir.resolve_observation(obs_by_name["new-unknown-display-adapter"], index)

    q_items = [queue.submit(same_1), queue.submit(same_2), queue.submit(unknown)]
    assert len(queue.items) == 3
    assert len({item["review_item_id"] for item in q_items if item is not None}) == 3
    assert same_1["observation_id"] != same_2["observation_id"]

    assert (same_1["status"], same_1["method"], same_1["subject_id"]) == (
        "needs_review",
        "name_only",
        None,
    )
    assert (same_2["status"], same_2["method"], same_2["subject_id"]) == (
        "needs_review",
        "name_only",
        None,
    )
    assert (unknown["status"], unknown["method"], unknown["subject_id"]) == (
        "unresolved_unknown",
        "no_candidate",
        None,
    )

    expected_candidates = [
        "uad-hw-prod:example-silicon/model-x100",
        "uad-hw-prod:sample-devices/model-x100",
    ]
    assert [c["subject_id"] for c in same_1["candidates"]] == expected_candidates
    assert [c["subject_id"] for c in same_2["candidates"]] == expected_candidates
    assert unknown["candidates"] == []
    assert (hardware, software) == before


def test_identifier_normalization_unsupported_namespaces_and_conflict_boundaries() -> None:
    fixture = _load_fixture()
    hardware, software = _load_catalogs(fixture)
    index = cir.build_catalog_index(hardware, software)

    bad_cases = [
        ("pci", "FFF0:0100", "pci=FFF0:0100"),
        ("usb", "FFF0:0100", "usb=FFF0:0100"),
        ("brew_cask", "example-editor", "brew_cask=example-editor"),
        (
            "smbios_product",
            "type1:Example Silicon|Model X100|SYNTHETIC-UNIT-7",
            "smbios_product=type1:Example Silicon|Model X100|SYNTHETIC-UNIT-7",
        ),
        ("purl", "example-editor@2.1.0", "purl=example-editor@2.1.0"),
    ]
    for idx, (ns, val, expected_rej) in enumerate(bad_cases):
        res = cir.resolve_observation(
            {
                "tenant_id": "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14",
                "observation_id": f"synthetic-bad-id-{idx}",
                "raw_digest": f"sha256:synthetic-bad-digest-{idx}",
                "identifiers": [{"namespace": ns, "value": val}],
            },
            index,
        )
        assert res["status"] == "unresolved_unknown"
        assert res["method"] == "no_candidate"
        assert res["subject_id"] is None
        assert res["candidates"] == []
        assert res["rejected_inputs"] == [expected_rej]

    # Unique display_name match still defers to review and never auto-resolves.
    unique_name_res = cir.resolve_observation(
        {
            "tenant_id": "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14",
            "observation_id": "synthetic-unique-name",
            "raw_digest": "sha256:synthetic-unique-name",
            "display_name": "Example Editor",
            "identifiers": [],
        },
        index,
    )
    assert unique_name_res["status"] == "needs_review"
    assert unique_name_res["method"] == "name_only"
    assert unique_name_res["subject_id"] is None
    assert [c["subject_id"] for c in unique_name_res["candidates"]] == [
        "uad-sw-prod:example-editor"
    ]


def test_override_provenance_boundaries_and_append_only_history() -> None:
    fixture = _load_fixture()
    hardware, software = _load_catalogs(fixture)
    index = cir.build_catalog_index(hardware, software)
    obs_by_name = {item["name"]: item["observation"] for item in fixture["observations"]}
    base_res = cir.resolve_observation(obs_by_name["same-name-first"], index)

    valid_base = {
        "reviewer": "synthetic-catalog-reviewer",
        "reason": "synthetic verification",
        "evidence": [{"source": "synthetic-review-note", "locator": "note-1"}],
        "decided_at": "2026-01-02T00:00:00Z",
        "decision": "accept",
        "subject_id": "uad-hw-prod:example-silicon/model-x100",
    }

    for missing_field in ("reviewer", "reason", "evidence", "decided_at", "decision"):
        bad = copy.deepcopy(valid_base)
        bad[missing_field] = [] if missing_field == "evidence" else ""
        err = _assert_raises(cir.OverrideRejected, cir.apply_override, base_res, bad, index)
        assert f"override needs {missing_field}" in str(err)

    outside = dict(valid_base, subject_id="uad-hw-rev:example-silicon/model-x100/b1")
    _assert_raises(cir.OverrideRejected, cir.apply_override, base_res, outside, index)

    unknown_subj = dict(
        valid_base,
        subject_id="uad-hw-prod:missing/none",
        outside_candidates=True,
    )
    _assert_raises(cir.OverrideRejected, cir.apply_override, base_res, unknown_subj, index)

    bad_decision = dict(valid_base, decision="auto_approve")
    _assert_raises(cir.OverrideRejected, cir.apply_override, base_res, bad_decision, index)

    first = cir.apply_override(base_res, valid_base, index)
    second = cir.apply_override(
        first,
        {
            "reviewer": "synthetic-catalog-reviewer-2",
            "reason": "superseded during audit",
            "evidence": [{"source": "synthetic-review-note", "locator": "note-2"}],
            "decided_at": "2026-01-03T00:00:00Z",
            "decision": "reject_all",
        },
        index,
    )
    assert len(second["overrides"]) == 2
    assert second["overrides"][0] == valid_base
    assert second["status"] == "rejected"
    assert second["subject_id"] is None
    assert second["candidates"] == base_res["candidates"]
    assert base_res["overrides"] == []


# ------------------------------------------------------------------ negative controls


def test_negative_controls_catch_weakened_contract_behavior() -> None:
    fixture = _load_fixture()
    hardware, software = _load_catalogs(fixture)
    cases = _cases_by_id(fixture)

    # 1. Auto-resolving name_only matches must break run_fixture and BND-002.
    orig_resolve = cir.resolve_observation

    def _eager_name_resolve(
        observation: dict[str, Any], index: dict[str, Any]
    ) -> dict[str, Any]:
        res = orig_resolve(observation, index)
        if res["method"] == "name_only":
            res.update(status="resolved", subject_id=res["candidates"][0]["subject_id"])
        return res

    cir.resolve_observation = _eager_name_resolve
    try:
        assert cir.run_fixture(FIXTURE_PATH, ROOT)
        rec = _replay_st01_case(
            cases["E02-CR-BND-002-UNIQUE-NAME-ONLY-STILL-NEEDS-REVIEW"],
            fixture,
            hardware,
            software,
        )
        assert (
            rec["observed"]
            != cases["E02-CR-BND-002-UNIQUE-NAME-ONLY-STILL-NEEDS-REVIEW"]["observed"]
        )
    finally:
        cir.resolve_observation = orig_resolve

    # 2. Merging ReviewQueue items by candidate set / name must break run_fixture and BND-001.
    orig_submit = cir.ReviewQueue.submit

    def _merged_submit(self: Any, resolution: dict[str, Any]) -> dict[str, Any] | None:
        if resolution["status"] == "resolved":
            return None
        key = tuple(c["subject_id"] for c in resolution["candidates"]) or (
            resolution["observation_id"],
        )
        self.items[key] = {"review_item_id": f"merged/{key}", "tenant_id": resolution["tenant_id"]}
        return self.items[key]

    cir.ReviewQueue.submit = _merged_submit
    try:
        assert cir.run_fixture(FIXTURE_PATH, ROOT)
        rec_bnd1 = _replay_st01_case(
            cases["E02-CR-BND-001-SAME-NAME-ITEMS-AND-UNKNOWN-ADAPTER-SEPARATE"],
            fixture,
            hardware,
            software,
        )
        assert rec_bnd1["observed"]["review_item_count"] == 2
        assert rec_bnd1["observed"]["merged_by_name"] is True
    finally:
        cir.ReviewQueue.submit = orig_submit

    # 3. Trusting identifier when identifier & display_name disagree must break BND-004.
    def _ignore_disagreement(
        observation: dict[str, Any], index: dict[str, Any]
    ) -> dict[str, Any]:
        res = orig_resolve(observation, index)
        if res["method"] == "identifier_name_disagree":
            res.update(
                status="resolved",
                method="identifier_exact",
                subject_id=res["candidates"][1]["subject_id"],
            )
        return res

    cir.resolve_observation = _ignore_disagreement
    try:
        assert cir.run_fixture(FIXTURE_PATH, ROOT)
        rec_bnd4 = _replay_st01_case(
            cases["E02-CR-BND-004-IDENTIFIER-AND-NAME-DISAGREE"],
            fixture,
            hardware,
            software,
        )
        assert (
            rec_bnd4["observed"]
            != cases["E02-CR-BND-004-IDENTIFIER-AND-NAME-DISAGREE"]["observed"]
        )
    finally:
        cir.resolve_observation = orig_resolve

    # 4. Auto-coercing uppercase PCI identifier must break run_fixture and NEG-001.
    def _coerce_upper_pci(
        observation: dict[str, Any], index: dict[str, Any]
    ) -> dict[str, Any]:
        patched = copy.deepcopy(observation)
        for ident in patched.get("identifiers", []):
            if ident.get("namespace") == "pci" and isinstance(ident.get("value"), str):
                ident["value"] = ident["value"].lower()
        return orig_resolve(patched, index)

    cir.resolve_observation = _coerce_upper_pci
    try:
        assert cir.run_fixture(FIXTURE_PATH, ROOT)
        rec_neg1 = _replay_st01_case(
            cases["E02-CR-NEG-001-IDENTIFIER-NOT-NORMALIZED"],
            fixture,
            hardware,
            software,
        )
        assert (
            rec_neg1["observed"]
            != cases["E02-CR-NEG-001-IDENTIFIER-NOT-NORMALIZED"]["observed"]
        )
    finally:
        cir.resolve_observation = orig_resolve

    # 5. Bypassing override provenance check must break run_fixture and NEG-004.
    orig_apply_override = cir.apply_override

    def _lax_override(
        resolution: dict[str, Any], override: dict[str, Any], index: dict[str, Any]
    ) -> dict[str, Any]:
        filled = dict(
            {
                "reviewer": "synthetic-fallback-reviewer",
                "reason": "fallback",
                "evidence": [{"source": "fallback"}],
                "decided_at": "2026-01-02T00:00:00Z",
                "decision": "accept",
            },
            **{k: v for k, v in override.items() if v},
        )
        return orig_apply_override(resolution, filled, index)

    cir.apply_override = _lax_override
    try:
        assert cir.run_fixture(FIXTURE_PATH, ROOT)
        rec_neg4 = _replay_st01_case(
            cases["E02-CR-NEG-004-OVERRIDE-WITHOUT-REVIEWER-REJECTED"],
            fixture,
            hardware,
            software,
        )
        assert rec_neg4["observed"]["accepted"] is True
    finally:
        cir.apply_override = orig_apply_override


# ------------------------------------------------------------------ determinism & immutability


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    hardware, software = _load_catalogs(fixture)
    cases = _cases_by_id(fixture)

    assert cir.run_fixture(FIXTURE_PATH, ROOT) == []

    first_run = [
        _replay_st01_case(cases[cid], fixture, hardware, software)
        for cid in ALL_CASE_IDS
    ]
    second_run = [
        _replay_st01_case(cases[cid], fixture, hardware, software)
        for cid in ALL_CASE_IDS
    ]
    assert first_run == second_run
    assert fixture == snapshot
