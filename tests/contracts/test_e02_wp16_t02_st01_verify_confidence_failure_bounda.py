"""Offline stdlib-only negative & boundary contract replay for UAD-E02-WP16-T02-ST01 (#324).

Replays every negative and boundary confidence/verification case in
``tests/fixtures/planning/e02/confidence.json`` against the real parent T01
contract module (``packages/uad_confidence/confidence_model.py``) and parent
T02 contract suite (``tests/contracts/test_e02_wp16_t02_confidence.py``).

Verifies:
- Separate recording of fixture ``input``/``preconditions``, ``expected``,
  ``failure_state``, and ``observed`` outcomes.
- Explicit offline/synthetic posture (``synthetic_only=True``,
  ``synthetic_replay_only=True``, ``live_pass=False``,
  ``telemetry_present=False``, ``credentials_present=False``) with unsupported
  platforms (``plan9-synthetic``) and denied permissions identified explicitly
  rather than treated as a live pass.
- No evidence can never become verified, even when unverified claims are present.
- Two dependent reports (same ``source_id`` as ``public_spec``, or
  ``derived_from`` referencing any ``public_spec`` entry) do not count as
  independent and never promote past ``public_spec``.
- Independent observations or unpaired confirmations without a ``public_spec``
  stay ``evidence_backed``; duplicate ``(source_id, kind)`` entries count once;
  claims remain ``unverified_claims`` and never raise the tier.
- Field granularity with zero cross-field bleed, deterministic permutation-
  invariant derivation, and zero numeric probabilities anywhere in the model.
- PostgreSQL three-collection separation (``user_data``, ``hardware_catalog``,
  ``software_catalog``) with unit-specific records confined to ``user_data``,
  preserved source payload lineage, explicit unverified fields, and separate
  compute opt-in beyond passive discovery.
- Unique ``sys.modules`` registration (``uad_e02_wp16_t02_st01_*``) before
  ``exec_module`` and zero unexpected ``__init__.py`` files.

Python 3.12+ stdlib + pytest only, 100% offline, no network calls.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "confidence.json"
PARENT_T01_MODULE_PATH = ROOT / "packages" / "uad_confidence" / "confidence_model.py"
PARENT_T01_TEST_PATH = (
    ROOT / "packages" / "uad_confidence" / "tests" / "test_confidence_verification.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp16_t02_confidence.py"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "confidence.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP16-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp16_t02_st01_confidence_model"
T02_SYS_MODULE_KEY = "uad_e02_wp16_t02_st01_parent_t02_confidence"

POSITIVE_CASE_NAMES = (
    "CONF-002-SINGLE-OBSERVATION-EVIDENCE-BACKED",
    "CONF-005-SPEC-PLUS-INDEPENDENT-CONFIRMATION",
    "CONF-017-CALIBRATION-OWNERS",
    "CONF-020-DEPENDENT-PLUS-INDEPENDENT-CONFIRMATION-VERIFIES",
)

NEGATIVE_CASE_NAMES = (
    "CONF-001-NO-EVIDENCE-CANNOT-BE-VERIFIED",
    "CONF-006-SAME-SOURCE-CONFIRMATION-NOT-INDEPENDENT",
    "CONF-007-CONFIRMATION-DERIVED-FROM-SPEC-NOT-INDEPENDENT",
    "CONF-008-CONFIRMATION-DERIVED-FROM-ANY-SPEC-ENTRY-NOT-INDEPENDENT",
    "CONF-013-INVALID-EVIDENCE-KIND",
    "CONF-014-INVALID-EVIDENCE-SHAPE",
    "CONF-015-INVALID-CLAIM-SHAPE",
    "CONF-016-MISSING-FIELD-ID",
    "CONF-019-MULTIPLE-SPECS-CONFIRMATION-DERIVED-FROM-SECOND-SPEC",
    "CONF-021-EVIDENCE-FIELD-MISMATCH-REFUSED",
    "CONF-022-UNKNOWN-OPERATION-REFUSED",
)

BOUNDARY_CASE_NAMES = (
    "CONF-003-DUPLICATE-SAME-SOURCE-COUNTS-ONCE",
    "CONF-004-PUBLIC-SPEC-WITHOUT-CONFIRMATION",
    "CONF-009-TWO-INDEPENDENT-OBSERVATIONS-WITHOUT-SPEC",
    "CONF-010-CONFIRMATION-WITHOUT-SPEC-NEVER-VERIFIED",
    "CONF-011-CLAIMS-NEVER-RAISE-TIER",
    "CONF-012-FIELD-GRANULARITY-NO-CROSS-FIELD-BLEED",
    "CONF-018-NO-EVIDENCE-WITH-CLAIMS-STAYS-UNKNOWN",
)

NEGATIVE_AND_BOUNDARY_CASE_NAMES = (
    "CONF-001-NO-EVIDENCE-CANNOT-BE-VERIFIED",
    "CONF-003-DUPLICATE-SAME-SOURCE-COUNTS-ONCE",
    "CONF-004-PUBLIC-SPEC-WITHOUT-CONFIRMATION",
    "CONF-006-SAME-SOURCE-CONFIRMATION-NOT-INDEPENDENT",
    "CONF-007-CONFIRMATION-DERIVED-FROM-SPEC-NOT-INDEPENDENT",
    "CONF-008-CONFIRMATION-DERIVED-FROM-ANY-SPEC-ENTRY-NOT-INDEPENDENT",
    "CONF-009-TWO-INDEPENDENT-OBSERVATIONS-WITHOUT-SPEC",
    "CONF-010-CONFIRMATION-WITHOUT-SPEC-NEVER-VERIFIED",
    "CONF-011-CLAIMS-NEVER-RAISE-TIER",
    "CONF-012-FIELD-GRANULARITY-NO-CROSS-FIELD-BLEED",
    "CONF-013-INVALID-EVIDENCE-KIND",
    "CONF-014-INVALID-EVIDENCE-SHAPE",
    "CONF-015-INVALID-CLAIM-SHAPE",
    "CONF-016-MISSING-FIELD-ID",
    "CONF-018-NO-EVIDENCE-WITH-CLAIMS-STAYS-UNKNOWN",
    "CONF-019-MULTIPLE-SPECS-CONFIRMATION-DERIVED-FROM-SECOND-SPEC",
    "CONF-021-EVIDENCE-FIELD-MISMATCH-REFUSED",
    "CONF-022-UNKNOWN-OPERATION-REFUSED",
)

ALL_CASE_NAMES = (
    "CONF-001-NO-EVIDENCE-CANNOT-BE-VERIFIED",
    "CONF-002-SINGLE-OBSERVATION-EVIDENCE-BACKED",
    "CONF-003-DUPLICATE-SAME-SOURCE-COUNTS-ONCE",
    "CONF-004-PUBLIC-SPEC-WITHOUT-CONFIRMATION",
    "CONF-005-SPEC-PLUS-INDEPENDENT-CONFIRMATION",
    "CONF-006-SAME-SOURCE-CONFIRMATION-NOT-INDEPENDENT",
    "CONF-007-CONFIRMATION-DERIVED-FROM-SPEC-NOT-INDEPENDENT",
    "CONF-008-CONFIRMATION-DERIVED-FROM-ANY-SPEC-ENTRY-NOT-INDEPENDENT",
    "CONF-009-TWO-INDEPENDENT-OBSERVATIONS-WITHOUT-SPEC",
    "CONF-010-CONFIRMATION-WITHOUT-SPEC-NEVER-VERIFIED",
    "CONF-011-CLAIMS-NEVER-RAISE-TIER",
    "CONF-012-FIELD-GRANULARITY-NO-CROSS-FIELD-BLEED",
    "CONF-013-INVALID-EVIDENCE-KIND",
    "CONF-014-INVALID-EVIDENCE-SHAPE",
    "CONF-015-INVALID-CLAIM-SHAPE",
    "CONF-016-MISSING-FIELD-ID",
    "CONF-017-CALIBRATION-OWNERS",
    "CONF-018-NO-EVIDENCE-WITH-CLAIMS-STAYS-UNKNOWN",
    "CONF-019-MULTIPLE-SPECS-CONFIRMATION-DERIVED-FROM-SECOND-SPEC",
    "CONF-020-DEPENDENT-PLUS-INDEPENDENT-CONFIRMATION-VERIFIES",
    "CONF-021-EVIDENCE-FIELD-MISMATCH-REFUSED",
    "CONF-022-UNKNOWN-OPERATION-REFUSED",
)

POSITIVE_BOUNDARY_IDS = ("CONF-BC-004-SPEC-PLUS-INDEPENDENT-CONFIRMATION-VERIFIES",)
NEGATIVE_AND_BOUNDARY_IDS = (
    "CONF-BC-001-NO-EVIDENCE-CANNOT-BE-VERIFIED",
    "CONF-BC-002-TWO-DEPENDENT-REPORTS-NOT-INDEPENDENT",
    "CONF-BC-003-TWO-INDEPENDENT-OBSERVATIONS-WITHOUT-SPEC",
    "CONF-BC-005-ARCHITECTURAL-BOUNDARIES-AND-COMPUTE-OPT-IN",
    "CONF-BC-006-UNSUPPORTED-PLATFORM-AND-PERMISSION-DENIED",
)
ALL_BOUNDARY_IDS = (
    "CONF-BC-001-NO-EVIDENCE-CANNOT-BE-VERIFIED",
    "CONF-BC-002-TWO-DEPENDENT-REPORTS-NOT-INDEPENDENT",
    "CONF-BC-003-TWO-INDEPENDENT-OBSERVATIONS-WITHOUT-SPEC",
    "CONF-BC-004-SPEC-PLUS-INDEPENDENT-CONFIRMATION-VERIFIES",
    "CONF-BC-005-ARCHITECTURAL-BOUNDARIES-AND-COMPUTE-OPT-IN",
    "CONF-BC-006-UNSUPPORTED-PLATFORM-AND-PERMISSION-DENIED",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})
_SYNTHETIC_MARKERS = ("syn", "synthetic", "example", "placeholder", "fake", "test")
_UNDASHED_HEX_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b"
)

_FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa)\s+AAAA[0-9A-Za-z+/=]{20,}"),
)

_FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "password",
        "passwd",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "ip_address",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec_module."""
    assert module_key.startswith("uad_e02_wp16_t02_st01_"), module_key
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


cm = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["name"]: case for case in fixture["cases"]}


def _observations_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        obs["name"]: obs for obs in fixture["acceptance_evidence"]["case_observations"]
    }


def _boundaries_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["boundary_cases"]}


def _boundary_observations_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        obs["case_id"]: obs
        for obs in fixture["acceptance_evidence"]["boundary_case_observations"]
    }


def _collect_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.append(str(key))
            sub_keys, sub_strings = _collect_keys_and_strings(value)
            keys.extend(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _collect_keys_and_strings(item)
            keys.extend(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _assert_no_numeric_probability(node: Any) -> None:
    keys, _ = _collect_keys_and_strings(node)
    for key in keys:
        assert "probability" not in key.lower(), f"unexpected probability key: {key}"


def _extract_observed_case_summary(
    result: dict[str, Any], expected_keys: set[str]
) -> dict[str, Any]:
    summary: dict[str, Any] = {"disposition": result["disposition"]}
    if result["disposition"] == "refused":
        summary["reason"] = result["reason"]
    elif "assessment" in result:
        assessment = result["assessment"]
        for key in (
            "tier",
            "verification_state",
            "calibration_owner",
            "derived_rule",
            "evidence_count",
            "verified_fields",
        ):
            if key in expected_keys:
                summary[key] = copy.deepcopy(assessment[key])
    elif "assessments" in result:
        if "tiers" in expected_keys:
            summary["tiers"] = [item["tier"] for item in result["assessments"]]
    elif "calibration_owners" in result:
        if "calibration_owners" in expected_keys:
            summary["calibration_owners"] = copy.deepcopy(result["calibration_owners"])
    return summary


def _replay_case(
    fixture: dict[str, Any], case: dict[str, Any], obs_entry: dict[str, Any]
) -> dict[str, Any]:
    """Replay one fixture case against cm.apply with separated input/expected/observed."""
    payload = copy.deepcopy(case["input"])
    result = cm.apply(payload)
    _assert_no_numeric_probability(result)

    expected_outcome = copy.deepcopy(obs_entry["expected_outcome"])
    replayed_summary = _extract_observed_case_summary(
        result, set(expected_outcome.keys())
    )
    replayed_observed = {
        **replayed_summary,
        "live_pass": False,
        "telemetry_present": False,
        "credentials_present": False,
    }

    return {
        "name": case["name"],
        "classification": obs_entry["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "synthetic_replay_only": bool(
            fixture["acceptance_evidence"]["synthetic_replay_only"]
        ),
        "live_pass": False,
        "input": {
            "preconditions": copy.deepcopy(obs_entry["input_preconditions"]),
            "payload": copy.deepcopy(case["input"]),
        },
        "expected": expected_outcome,
        "failure_state": copy.deepcopy(obs_entry["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "replayed_observed": replayed_observed,
            "replayed_result": result,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        },
    }


def _replay_boundary_case(
    fixture: dict[str, Any], bcase: dict[str, Any], bobs_entry: dict[str, Any]
) -> dict[str, Any]:
    """Replay one structured CONF-BC-* boundary case against confidence_model."""
    case_id = bcase["case_id"]
    inp = copy.deepcopy(bcase["input"])
    replayed_observed: dict[str, Any]
    replayed_failure_state: dict[str, Any]

    if case_id == "CONF-BC-001-NO-EVIDENCE-CANNOT-BE-VERIFIED":
        res = cm.apply(inp)
        _assert_no_numeric_probability(res)
        a = res["assessment"]
        replayed_observed = {
            "disposition": res["disposition"],
            "tier": a["tier"],
            "verification_state": a["verification_state"],
            "calibration_owner": a["calibration_owner"],
            "derived_rule": a["derived_rule"],
            "evidence_count": a["evidence_count"],
            "verified_fields": list(a["verified_fields"]),
            "unverified_claims_count": len(a["unverified_claims"]),
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }
        replayed_failure_state = {
            "verified_promotion_blocked": a["tier"] != "verified"
            and a["verified_fields"] == [],
            "reason": a["derived_rule"],
            "numeric_probability_emitted": "probability" in a,
        }
    elif case_id == "CONF-BC-002-TWO-DEPENDENT-REPORTS-NOT-INDEPENDENT":
        same_res = cm.apply(inp["same_source_pair"])
        derived_res = cm.apply(inp["derived_from_pair"])
        _assert_no_numeric_probability(same_res)
        _assert_no_numeric_probability(derived_res)
        same_a = same_res["assessment"]
        derived_a = derived_res["assessment"]
        replayed_observed = {
            "same_source_tier": same_a["tier"],
            "same_source_state": same_a["verification_state"],
            "same_source_verified_fields": list(same_a["verified_fields"]),
            "derived_from_tier": derived_a["tier"],
            "derived_from_state": derived_a["verification_state"],
            "derived_from_verified_fields": list(derived_a["verified_fields"]),
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }
        replayed_failure_state = {
            "independent_confirmation_rejected": (
                same_a["tier"] == "public_spec" and derived_a["tier"] == "public_spec"
            ),
            "reason": same_a["derived_rule"],
            "promoted_to_verified": (
                same_a["tier"] == "verified" or derived_a["tier"] == "verified"
            ),
        }
    elif case_id == "CONF-BC-003-TWO-INDEPENDENT-OBSERVATIONS-WITHOUT-SPEC":
        res = cm.apply(inp)
        _assert_no_numeric_probability(res)
        a = res["assessment"]
        replayed_observed = {
            "disposition": res["disposition"],
            "tier": a["tier"],
            "verification_state": a["verification_state"],
            "calibration_owner": a["calibration_owner"],
            "derived_rule": a["derived_rule"],
            "evidence_count": a["evidence_count"],
            "verified_fields": list(a["verified_fields"]),
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }
        replayed_failure_state = {
            "verified_promotion_blocked": a["tier"] != "verified"
            and a["verified_fields"] == [],
            "reason": a["derived_rule"],
        }
    elif case_id == "CONF-BC-004-SPEC-PLUS-INDEPENDENT-CONFIRMATION-VERIFIES":
        res = cm.apply(inp)
        _assert_no_numeric_probability(res)
        a = res["assessment"]
        replayed_observed = {
            "disposition": res["disposition"],
            "tier": a["tier"],
            "verification_state": a["verification_state"],
            "calibration_owner": a["calibration_owner"],
            "derived_rule": a["derived_rule"],
            "evidence_count": a["evidence_count"],
            "verified_fields": list(a["verified_fields"]),
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }
        replayed_failure_state = {
            "verified_promotion_blocked": a["tier"] != "verified",
            "reason": "none" if a["tier"] == "verified" else a["derived_rule"],
        }
    elif case_id == "CONF-BC-005-ARCHITECTURAL-BOUNDARIES-AND-COMPUTE-OPT-IN":
        boundaries = fixture["preconditions"]["collection_boundaries"]
        unit_isolated = (
            inp["target_schema"] == boundaries["unit_specific_schema"] == "user_data"
            and inp["catalog_schemas"] == boundaries["catalog_schemas"]
            and len(inp["unit_keys_in_catalog"]) == 0
        )
        unverified_check = cm.apply(
            {
                "operation": "assess_field",
                "field_id": "hw.family",
                "evidence": [],
                "claims": [],
            }
        )
        assert unverified_check["assessment"]["tier"] == "unknown"
        assert unverified_check["assessment"]["verified_fields"] == []

        compute_allowed = bool(inp["compute_opt_in"]) and bool(
            boundaries["compute_opt_in_granted"]
        )
        replayed_observed = {
            "unit_records_isolated_to_user_data": unit_isolated,
            "catalog_unit_keys_count": len(inp["unit_keys_in_catalog"]),
            "raw_payload_lineage_preserved": bool(inp["raw_payload_lineage_preserved"]),
            "unverified_fields_explicit": all(
                v is None for v in inp["unverified_fields"].values()
            )
            and bool(inp["unverified_fields"]),
            "compute_workload_allowed": compute_allowed,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }
        replayed_failure_state = {
            "compute_rejected": not compute_allowed,
            "reason": "compute_opt_in_required" if not compute_allowed else "none",
            "catalog_leak_occurred": len(inp["unit_keys_in_catalog"]) > 0,
        }
    elif case_id == "CONF-BC-006-UNSUPPORTED-PLATFORM-AND-PERMISSION-DENIED":
        platform_probe = inp["platform_probe"]
        permission_probe = inp["permission_probe"]
        platform_supported = (
            platform_probe["platform"] in platform_probe["supported_platforms"]
        )
        permission_granted = permission_probe["collector_permission"] == "granted"
        refused_op = cm.apply(
            {"operation": "invent_probability", "field_id": "hw.family"}
        )
        assert refused_op == {
            "disposition": "refused",
            "reason": "unknown_operation",
        }
        rejected = (not platform_supported) or (not permission_granted)
        replayed_observed = {
            "actions_executed": [] if rejected else ["collect"],
            "mutation_applied": False,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
            "platform_status": "supported" if platform_supported else "unsupported",
            "platform_failure_state": (
                None if platform_supported else "unsupported_platform"
            ),
            "permission_status": "accessible" if permission_granted else "inaccessible",
            "permission_failure_state": (
                None if permission_granted else "permission_denied"
            ),
        }
        replayed_failure_state = {
            "rejected": rejected,
            "not_a_live_pass": True,
            "mutation_applied": False,
        }
    else:
        raise AssertionError(f"Unexpected boundary case_id: {case_id!r}")

    return {
        "case_id": case_id,
        "classification": bobs_entry["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "synthetic_replay_only": bool(
            fixture["acceptance_evidence"]["synthetic_replay_only"]
        ),
        "live_pass": bool(replayed_observed["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(bcase["preconditions"]),
            "payload": copy.deepcopy(bcase["input"]),
        },
        "expected": copy.deepcopy(bcase["expected"]),
        "failure_state": copy.deepcopy(bcase["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(bcase["observed_outcome"]),
            "replayed_observed": replayed_observed,
            "replayed_failure_state": replayed_failure_state,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        },
    }


# ------------------------------------------------------------------ layout & sys.modules


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e02_wp16_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e02_wp16_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is cm
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(cm.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "TIERS",
        "VERIFICATION_STATE_BY_TIER",
        "CALIBRATION_OWNER_BY_TIER",
        "EVIDENCE_KINDS",
        "REFUSALS",
        "Assessment",
        "assess_field",
        "assess_record",
        "apply",
        "run_fixture",
    ):
        assert hasattr(cm, attr), f"missing T01 attribute {attr}"

    for attr in (
        "test_all_fixture_cases_replay_cleanly_including_preserved_t01_cases",
        "test_no_evidence_can_never_become_verified",
        "test_two_dependent_reports_do_not_count_as_independent",
        "test_architectural_boundaries_and_unsupported_platform_or_permission",
        "test_acceptance_evidence_records_input_expected_failure_and_observed_separately",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 test {attr}"

    for path in (
        FIXTURE_PATH,
        PARENT_T01_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), path

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs" / "architecture",
    ):
        assert not (directory / "__init__.py").exists(), directory


# ------------------------------------------------------------------ metadata & hygiene


def test_fixture_metadata_synthetic_hygiene_and_three_collections_boundary() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw_text) is None, pattern.pattern

    fixture = json.loads(raw_text)
    assert fixture["fixture_id"] == "uad.confidence-verification.v1"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["work_item"] == "UAD-E02-WP16-T02"
    assert fixture["issue"] == 285
    assert fixture["parent"] == {"id": "UAD-E02-WP16", "issue": 91}
    assert fixture["subtask"] == {"id": "UAD-E02-WP16-T02-ST01", "issue": 324}
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["numeric_probability_allowed"] is False
    assert tuple(pre["ordered_tiers"]) == cm.TIERS == (
        "unknown",
        "evidence_backed",
        "public_spec",
        "verified",
    )

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E02-WP16-T02"
    assert evidence["issue"] == 285
    assert evidence["subtask"] == {"id": "UAD-E02-WP16-T02-ST01", "issue": 324}
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["numeric_probability_allowed"] is False
    assert evidence["separate_compute_opt_in_required"] is True
    assert evidence["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    keys, strings = _collect_keys_and_strings(fixture)
    lowered_keys = {k.lower() for k in keys}
    assert not (lowered_keys & _FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    _assert_no_numeric_probability(fixture["cases"])
    for text in strings:
        assert not _UNDASHED_HEX_RE.search(text), text
        lower = text.lower()
        assert "password=" not in lower
        assert "private_key" not in lower

    for case in fixture["cases"]:
        inp = case.get("input", {})
        ev_list = inp.get("evidence")
        if isinstance(ev_list, list):
            for entry in ev_list:
                if isinstance(entry, dict) and isinstance(entry.get("source_id"), str):
                    assert any(
                        marker in entry["source_id"].lower()
                        for marker in _SYNTHETIC_MARKERS
                    ), entry

    three_collections_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    confidence_doc = DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections_doc
        assert schema_name in st01_prompt
    assert "CONF-001" in confidence_doc
    assert "no evidence cannot become verified" in st01_prompt.lower()
    assert "two dependent reports do not count as independent" in st01_prompt.lower()


def test_unsupported_platforms_and_permissions_explicit_and_not_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["preconditions"]["unsupported_platforms_or_permissions"]
    assert unsupported["live_endpoint_telemetry"] == "unsupported_offline_only"
    assert unsupported["unsupported_platform"] == "unsupported_platform_plan9_offline_only"
    assert unsupported["denied_collector_permission"] == "refused_permission_denied"
    assert unsupported["invented_numeric_probability"] == "refused_unknown_operation"
    assert unsupported["evidenceless_verification"] == "refused_remains_unknown"
    assert unsupported["dependent_confirmation_promotion"] == "refused_remains_public_spec"
    assert (
        unsupported["compute_participation_without_separate_opt_in"]
        == "refused_requires_separate_opt_in"
    )

    bc6 = _boundaries_by_id(fixture)[
        "CONF-BC-006-UNSUPPORTED-PLATFORM-AND-PERMISSION-DENIED"
    ]
    bobs6 = _boundary_observations_by_id(fixture)[
        "CONF-BC-006-UNSUPPORTED-PLATFORM-AND-PERMISSION-DENIED"
    ]
    record = _replay_boundary_case(fixture, bc6, bobs6)
    replayed_obs = record["observed"]["replayed_observed"]
    assert replayed_obs["platform_status"] == "unsupported"
    assert replayed_obs["platform_failure_state"] == "unsupported_platform"
    assert replayed_obs["permission_status"] == "inaccessible"
    assert replayed_obs["permission_failure_state"] == "permission_denied"
    assert replayed_obs["actions_executed"] == []
    assert replayed_obs["mutation_applied"] is False
    assert replayed_obs["live_pass"] is False
    assert record["failure_state"]["not_a_live_pass"] is True


def test_negative_and_boundary_case_inventory_completeness() -> None:
    fixture = _load_fixture()
    cases = _cases_by_name(fixture)
    observations = _observations_by_name(fixture)
    boundaries = _boundaries_by_id(fixture)
    boundary_observations = _boundary_observations_by_id(fixture)

    assert tuple(cases) == ALL_CASE_NAMES
    assert set(observations) == set(ALL_CASE_NAMES)
    assert set(POSITIVE_CASE_NAMES).isdisjoint(NEGATIVE_AND_BOUNDARY_CASE_NAMES)
    assert set(NEGATIVE_CASE_NAMES).isdisjoint(BOUNDARY_CASE_NAMES)
    assert (
        tuple(
            sorted(
                (*NEGATIVE_CASE_NAMES, *BOUNDARY_CASE_NAMES),
            )
        )
        == NEGATIVE_AND_BOUNDARY_CASE_NAMES
    )

    neg_and_boundary_from_obs = tuple(
        obs["name"]
        for obs in fixture["acceptance_evidence"]["case_observations"]
        if obs["classification"] in {"negative", "boundary"}
    )
    assert neg_and_boundary_from_obs == NEGATIVE_AND_BOUNDARY_CASE_NAMES

    for obs in observations.values():
        assert obs["classification"] in ALLOWED_CLASSIFICATIONS
        assert {
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        } <= set(obs)
        assert obs["expected_outcome"] is not obs["observed_outcome"]
        assert obs["observed_outcome"]["live_pass"] is False
        assert obs["observed_outcome"]["telemetry_present"] is False
        assert obs["observed_outcome"]["credentials_present"] is False

    assert tuple(boundaries) == ALL_BOUNDARY_IDS
    assert tuple(boundary_observations) == ALL_BOUNDARY_IDS
    for case_id, bcase in boundaries.items():
        bobs = boundary_observations[case_id]
        assert bcase["kind"] in ALLOWED_CLASSIFICATIONS
        assert bobs["classification"] == bcase["kind"]
        assert {
            "preconditions",
            "input",
            "expected",
            "failure_state",
            "observed_outcome",
        } <= set(bcase)
        assert bcase["expected"] is not bcase["observed_outcome"]
        assert bobs["expected_outcome"] == bcase["expected"]
        assert bobs["expected_outcome"] is not bobs["observed_outcome"]
        assert bcase["preconditions"]["offline_replay_only"] is True
        assert bcase["preconditions"]["live_operations_allowed"] is False
        assert bcase["observed_outcome"]["live_pass"] is False
        assert bcase["observed_outcome"]["telemetry_present"] is False
        assert bcase["observed_outcome"]["credentials_present"] is False
        assert bobs["observed_outcome"]["live_pass"] is False
        assert bobs["observed_outcome"]["telemetry_present"] is False
        assert bobs["observed_outcome"]["credentials_present"] is False


# ------------------------------------------------------------------ negative & boundary case replay


@pytest.mark.parametrize("case_name", NEGATIVE_AND_BOUNDARY_CASE_NAMES)
def test_replay_negative_and_boundary_case_against_confidence_model(
    case_name: str,
) -> None:
    fixture = _load_fixture()
    case = _cases_by_name(fixture)[case_name]
    obs_entry = _observations_by_name(fixture)[case_name]
    record = _replay_case(fixture, case, obs_entry)

    assert record["synthetic_only"] is True
    assert record["synthetic_replay_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    failure_state = record["failure_state"]
    observed = record["observed"]
    fixture_obs = observed["fixture_observed"]
    replayed_obs = observed["replayed_observed"]
    result = observed["replayed_result"]

    assert replayed_obs == fixture_obs
    assert observed["live_pass"] is False
    assert replayed_obs["live_pass"] is False
    assert fixture_obs["live_pass"] is False
    assert observed["telemetry_present"] is False
    assert replayed_obs["telemetry_present"] is False
    assert fixture_obs["telemetry_present"] is False
    assert observed["credentials_present"] is False
    assert replayed_obs["credentials_present"] is False
    assert fixture_obs["credentials_present"] is False

    for key, val in expected.items():
        assert replayed_obs[key] == val, (case_name, key, replayed_obs[key], val)

    if case_name in {
        "CONF-013-INVALID-EVIDENCE-KIND",
        "CONF-014-INVALID-EVIDENCE-SHAPE",
        "CONF-015-INVALID-CLAIM-SHAPE",
        "CONF-016-MISSING-FIELD-ID",
        "CONF-021-EVIDENCE-FIELD-MISMATCH-REFUSED",
        "CONF-022-UNKNOWN-OPERATION-REFUSED",
    }:
        assert case["expect"] == "reject"
        assert result["disposition"] == "refused"
        assert result["reason"] == case["expect_codes"][0] == failure_state["reason"]
        assert failure_state["refused"] is True
    elif case_name in {
        "CONF-001-NO-EVIDENCE-CANNOT-BE-VERIFIED",
        "CONF-018-NO-EVIDENCE-WITH-CLAIMS-STAYS-UNKNOWN",
    }:
        a = result["assessment"]
        assert a["tier"] == "unknown"
        assert a["verification_state"] == "unknown"
        assert a["calibration_owner"] == "agent"
        assert a["derived_rule"] == "no_evidence"
        assert a["evidence_count"] == 0
        assert a["verified_fields"] == []
        assert failure_state["verified_promotion_blocked"] is True
    elif case_name in {
        "CONF-006-SAME-SOURCE-CONFIRMATION-NOT-INDEPENDENT",
        "CONF-007-CONFIRMATION-DERIVED-FROM-SPEC-NOT-INDEPENDENT",
        "CONF-008-CONFIRMATION-DERIVED-FROM-ANY-SPEC-ENTRY-NOT-INDEPENDENT",
        "CONF-019-MULTIPLE-SPECS-CONFIRMATION-DERIVED-FROM-SECOND-SPEC",
    }:
        a = result["assessment"]
        assert a["tier"] == "public_spec"
        assert a["verification_state"] == "unverified"
        assert a["calibration_owner"] == "data_architect"
        assert a["derived_rule"] == "public_spec_without_independent_confirmation"
        assert a["verified_fields"] == []
        assert failure_state["independent_confirmation_rejected"] is True
    elif case_name in {
        "CONF-003-DUPLICATE-SAME-SOURCE-COUNTS-ONCE",
        "CONF-009-TWO-INDEPENDENT-OBSERVATIONS-WITHOUT-SPEC",
        "CONF-010-CONFIRMATION-WITHOUT-SPEC-NEVER-VERIFIED",
    }:
        a = result["assessment"]
        assert a["tier"] == "evidence_backed"
        assert a["verification_state"] == "unverified"
        assert a["calibration_owner"] == "agent"
        assert a["derived_rule"] == "observations_without_public_spec"
        assert a["verified_fields"] == []
        if case_name == "CONF-003-DUPLICATE-SAME-SOURCE-COUNTS-ONCE":
            assert a["evidence_count"] == 1
            assert failure_state["duplicate_inflation_blocked"] is True
        else:
            assert failure_state["verified_promotion_blocked"] is True
    elif case_name == "CONF-004-PUBLIC-SPEC-WITHOUT-CONFIRMATION":
        a = result["assessment"]
        assert a["tier"] == "public_spec"
        assert a["verification_state"] == "unverified"
        assert a["calibration_owner"] == "data_architect"
        assert a["verified_fields"] == []
        assert failure_state["verified_promotion_blocked"] is True
    elif case_name == "CONF-011-CLAIMS-NEVER-RAISE-TIER":
        a = result["assessment"]
        assert a["tier"] == "public_spec"
        assert a["verification_state"] == "unverified"
        assert a["verified_fields"] == []
        assert len(a["unverified_claims"]) == 1
        assert failure_state["claim_promotion_blocked"] is True
    elif case_name == "CONF-012-FIELD-GRANULARITY-NO-CROSS-FIELD-BLEED":
        assert [item["tier"] for item in result["assessments"]] == [
            "verified",
            "unknown",
        ]
        assert result["assessments"][0]["verified_fields"] == ["hw.pci_id"]
        assert result["assessments"][1]["verified_fields"] == []
        assert failure_state["cross_field_bleed"] is False
    else:
        raise AssertionError(f"Unhandled case name: {case_name!r}")

    # Mutating a copy of observed must never alter expected or input.
    probe = copy.deepcopy(observed)
    probe["live_pass"] = True
    probe["replayed_observed"]["live_pass"] = True
    assert record["expected"] == obs_entry["expected_outcome"]
    assert record["input"]["preconditions"] == obs_entry["input_preconditions"]


# ------------------------------------------------------------------ structured boundary replay


@pytest.mark.parametrize("case_id", ALL_BOUNDARY_IDS)
def test_replay_structured_boundary_case_against_confidence_model(
    case_id: str,
) -> None:
    fixture = _load_fixture()
    bcase = _boundaries_by_id(fixture)[case_id]
    bobs = _boundary_observations_by_id(fixture)[case_id]
    record = _replay_boundary_case(fixture, bcase, bobs)

    assert record["synthetic_only"] is True
    assert record["synthetic_replay_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    observed = record["observed"]
    replayed_obs = observed["replayed_observed"]
    fixture_obs = observed["fixture_observed"]

    assert replayed_obs["live_pass"] is False
    assert replayed_obs["telemetry_present"] is False
    assert replayed_obs["credentials_present"] is False
    assert observed["replayed_failure_state"] == record["failure_state"]

    for key, val in fixture_obs.items():
        assert replayed_obs[key] == val, (case_id, key, replayed_obs[key], val)

    for key, val in expected.items():
        assert replayed_obs[key] == val, (case_id, key, replayed_obs[key], val)

    # Mutating a copy of observed must never alter expected or input.
    probe = copy.deepcopy(observed)
    probe["replayed_observed"]["live_pass"] = True
    probe["replayed_failure_state"]["reason"] = "mutated_probe"
    assert record["expected"] == bcase["expected"]
    assert record["input"]["preconditions"] == bcase["preconditions"]
    assert record["input"]["payload"] == bcase["input"]


# ------------------------------------------------------------------ targeted domain invariants


def test_no_evidence_and_two_dependent_reports_core_invariants() -> None:
    # No evidence with any valid claim origin can never become verified.
    for origin in ("submitted", "observed", "inferred"):
        res = cm.assess_field(
            "hw.family",
            [],
            [
                {
                    "claim_id": f"clm-syn-{origin}",
                    "field": "hw.family",
                    "value": "example-family",
                    "claim_origin": origin,
                    "source_id": "claim-source-syn",
                }
            ],
        )
        assert res["disposition"] == "accepted"
        a = res["assessment"]
        assert a["tier"] == "unknown"
        assert a["verification_state"] == "unknown"
        assert a["calibration_owner"] == "agent"
        assert a["derived_rule"] == "no_evidence"
        assert a["verified_fields"] == []
        assert len(a["unverified_claims"]) == 1
        _assert_no_numeric_probability(res)

    # Two dependent reports (same source or derived_from spec) never promote to verified.
    same_source = cm.assess_field(
        "hw.pci_id",
        [
            {
                "evidence_id": "ev-spec-syn-1",
                "source_id": "pci-ids-syn",
                "kind": "public_spec",
                "field": "hw.pci_id",
            },
            {
                "evidence_id": "ev-conf-syn-1",
                "source_id": "pci-ids-syn",
                "kind": "independent_confirmation",
                "field": "hw.pci_id",
            },
        ],
        [],
    )["assessment"]
    assert same_source["tier"] == "public_spec"
    assert same_source["verification_state"] == "unverified"
    assert same_source["verified_fields"] == []

    derived_from_spec = cm.assess_field(
        "hw.pci_id",
        [
            {
                "evidence_id": "ev-spec-syn-2a",
                "source_id": "pci-ids-syn",
                "kind": "public_spec",
                "field": "hw.pci_id",
            },
            {
                "evidence_id": "ev-spec-syn-2b",
                "source_id": "vendor-kb-syn",
                "kind": "public_spec",
                "field": "hw.pci_id",
            },
            {
                "evidence_id": "ev-conf-syn-2",
                "source_id": "aggregator-syn",
                "kind": "independent_confirmation",
                "field": "hw.pci_id",
                "derived_from": ["ev-spec-syn-2b"],
            },
        ],
        [],
    )["assessment"]
    assert derived_from_spec["tier"] == "public_spec"
    assert derived_from_spec["verification_state"] == "unverified"
    assert derived_from_spec["verified_fields"] == []

    # Invalid inputs refuse cleanly covering every code in cm.REFUSALS.
    seen_refusals = set()
    refusal_probes = [
        {"operation": "assess_field", "evidence": [], "claims": []},
        {"operation": "assess_field", "field_id": "hw.family", "evidence": [123], "claims": []},
        {
            "operation": "assess_field",
            "field_id": "hw.family",
            "evidence": [
                {"evidence_id": "ev-1", "source_id": "collector-syn", "kind": "rumor"}
            ],
            "claims": [],
        },
        {
            "operation": "assess_field",
            "field_id": "hw.family",
            "evidence": [],
            "claims": "not-a-list",
        },
        {"operation": "invent_probability", "field_id": "hw.family"},
    ]
    for probe in refusal_probes:
        res = cm.apply(probe)
        assert res["disposition"] == "refused"
        seen_refusals.add(res["reason"])
    assert seen_refusals == set(cm.REFUSALS)


def test_deterministic_replay_permutation_invariance_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    cases = _cases_by_name(fixture)
    observations = _observations_by_name(fixture)
    boundaries = _boundaries_by_id(fixture)
    boundary_observations = _boundary_observations_by_id(fixture)

    first_cases = [
        _replay_case(fixture, cases[name], observations[name])
        for name in NEGATIVE_AND_BOUNDARY_CASE_NAMES
    ]
    second_cases = [
        _replay_case(fixture, cases[name], observations[name])
        for name in NEGATIVE_AND_BOUNDARY_CASE_NAMES
    ]
    assert first_cases == second_cases

    first_bounds = [
        _replay_boundary_case(fixture, boundaries[cid], boundary_observations[cid])
        for cid in ALL_BOUNDARY_IDS
    ]
    second_bounds = [
        _replay_boundary_case(fixture, boundaries[cid], boundary_observations[cid])
        for cid in ALL_BOUNDARY_IDS
    ]
    assert first_bounds == second_bounds

    c20 = copy.deepcopy(cases["CONF-020-DEPENDENT-PLUS-INDEPENDENT-CONFIRMATION-VERIFIES"]["input"])
    forward = cm.apply(copy.deepcopy(c20))
    c20["evidence"] = list(reversed(c20["evidence"]))
    backward = cm.apply(c20)
    assert forward == backward
    assert cm.run_fixture(FIXTURE_PATH) == []
    assert fixture == snapshot


def test_no_network_imports_and_no_local_paths_in_this_test_file() -> None:
    test_text = Path(__file__).read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("socket", "urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped
    home_pattern = re.compile(
        r"(?i)(?:"
        + "/"
        + r"Users/|"
        + "/"
        + r"home/|C:\\\\?Users\\\\?)"
    )
    assert not home_pattern.search(
        test_text
    ), "local machine home path must not appear in contract test"
