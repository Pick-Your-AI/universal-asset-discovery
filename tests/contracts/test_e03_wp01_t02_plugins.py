"""Offline contract tests for UAD-E03-WP01-T02 (#293) and UAD-E03-WP01-T02-ST01 (#328).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e03/plugins.json` against the passive collector plugin
architecture contract (`packages/uad_runtime/`, `docs/planning/e03/plugins.md`,
`schemas/observations/v1.json`, and `docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys (`contract_version`, `runtime_version`,
  `runtime`, `open_decisions`, `valid_manifests`, `negative_cases`) and all
  baseline valid/negative entries unchanged
- Replays all 12 T02/ST01 acceptance cases (`PLG-001` through `PLG-012`) through
  `uad_runtime.PluginRegistry` and asserts exact match against both
  `expected_outcome` and `observed_outcome`
- Exercises positive mock loading, undeclared permissions, duplicate plugin ID,
  contract/min/max/inverted version mismatches, implicit enrollment / remote
  execution / workload start refusals, unsupported platforms/adapter kinds,
  signature enforcement and resource ceiling boundaries, runtime action guarding,
  and three-collection output validation with raw lineage preservation
- Enforces separate recording of `preconditions`, `input`, `expected_outcome`,
  `failure_state`, and `observed_outcome` with `live_pass=False` and zero
  credentials, secrets, or real device/user telemetry.

Standard library only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

PACKAGES_DIR = ROOT / "packages"
if str(PACKAGES_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGES_DIR))

from uad_runtime import (  # noqa: E402
    PYTHON_FLOOR,
    PYTHON_FLOOR_STR,
    PluginContractError,
    PluginRegistry,
)

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "plugins.json"
DOC_PATH = ROOT / "docs" / "planning" / "e03" / "plugins.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

EXPECTED_T01_VALID_IDS = ("boinc-passive-mock", "fah-bastet-passive-mock")
EXPECTED_T01_NEGATIVE_IDS = (
    "reject_undeclared_permission",
    "reject_implicit_enrollment_flag",
    "reject_generic_remote_execution",
    "reject_workload_start",
    "reject_contract_version_mismatch",
    "reject_min_runtime_version_mismatch",
    "reject_direct_catalog_collection_write",
)
EXPECTED_T02_CASE_IDS = (
    "PLG-001-LOAD-VALID-PASSIVE-MOCKS",
    "PLG-002-REJECT-UNDECLARED-PERMISSION",
    "PLG-003-REJECT-DUPLICATE-PLUGIN-ID",
    "PLG-004-REJECT-CONTRACT-VERSION-MISMATCH",
    "PLG-005-REJECT-MIN-RUNTIME-VERSION-MISMATCH",
    "PLG-006-REJECT-MAX-RUNTIME-VERSION-MISMATCH",
    "PLG-007-BOUNDARY-VERSION-RANGE-INCLUSIVE-VS-INVERTED",
    "PLG-008-REJECT-IMPLICIT-ENROLLMENT-REMOTE-EXEC-WORKLOAD-START",
    "PLG-009-REJECT-UNSUPPORTED-PLATFORM-AND-ADAPTER-KIND",
    "PLG-010-BOUNDARY-SIGNATURE-REQUIRED-AND-RESOURCE-CEILING",
    "PLG-011-RUNTIME-ACTION-GUARD-DECLARED-VS-UNDECLARED",
    "PLG-012-OUTPUT-THREE-COLLECTIONS-AND-LINEAGE-BOUNDARY",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"ssh-(?:rsa|ed25519|ecdsa) AAAA[0-9A-Za-z+/=]{20,}"),
)

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _parse_version_tuple(version: str) -> tuple[int, int, int]:
    major, minor, patch = version.split(".")
    return (int(major), int(minor), int(patch))


def _index_by(items: list[dict[str, Any]], key: str) -> dict[str, dict[str, Any]]:
    return {item[key]: item for item in items}


def _build_manifest(
    valid_by_id: dict[str, dict[str, Any]],
    base_manifest_id: str,
    overrides: dict[str, Any],
) -> dict[str, Any]:
    manifest = deepcopy(valid_by_id[base_manifest_id])
    for k, v in overrides.items():
        manifest[k] = deepcopy(v)
    return manifest


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            sub_k, sub_s = _walk_keys_and_strings(v)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _walk_keys_and_strings(item)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _replay_acceptance_case(
    fixture: dict[str, Any],
    case: dict[str, Any],
) -> dict[str, Any]:
    """Execute one T02 acceptance case against uad_runtime.PluginRegistry."""
    valid_by_id = _index_by(fixture["valid_manifests"], "plugin_id")
    neg_by_id = _index_by(fixture["negative_cases"], "case_id")

    pre = case["preconditions"]
    runtime_ver = _parse_version_tuple(pre["runtime_version"])
    require_sig = bool(pre.get("require_signature", False))
    registry = PluginRegistry(runtime_version=runtime_ver, require_signature=require_sig)

    op = case["operation"]
    inp = case["input"]

    if op == "load_manifest":
        if "negative_case_id" in inp:
            raw_manifest = deepcopy(neg_by_id[inp["negative_case_id"]]["manifest"])
        else:
            raw_manifest = _build_manifest(valid_by_id, inp["base_manifest_id"], inp["overrides"])
        decision = registry.evaluate_load(raw_manifest)
        return {
            "decision": decision.decision,
            "code": decision.code,
            "field": decision.field,
            "registered_plugins": list(registry.list_plugins()),
        }

    if op == "load_sequence":
        if "manifest_refs" in inp:
            manifests = [deepcopy(valid_by_id[ref]) for ref in inp["manifest_refs"]]
        elif "negative_case_ids" in inp:
            manifests = [deepcopy(neg_by_id[cid]["manifest"]) for cid in inp["negative_case_ids"]]
        else:
            manifests = [
                _build_manifest(valid_by_id, step["base_manifest_id"], step["overrides"])
                for step in inp["sequence"]
            ]

        decisions: list[str] = []
        codes: list[str] = []
        fields: list[str] = []
        for raw_manifest in manifests:
            dec = registry.evaluate_load(raw_manifest)
            decisions.append(dec.decision)
            codes.append(dec.code)
            if dec.decision == "DENY" and dec.field is not None:
                fields.append(dec.field)
        return {
            "decisions": decisions,
            "codes": codes,
            "fields": fields,
            "registered_plugins": list(registry.list_plugins()),
        }

    if op == "authorize_action":
        pre_id = pre["pre_registered_manifest_id"]
        reg_decision = registry.evaluate_load(deepcopy(valid_by_id[pre_id]))
        assert reg_decision.decision == "ALLOW"
        outcomes: list[str] = []
        codes: list[str] = []
        for action in inp["actions"]:
            try:
                registry.authorize_action(inp["plugin_id"], action)
            except PluginContractError as exc:
                outcomes.append("DENY")
                codes.append(exc.code)
            else:
                outcomes.append("ALLOW")
                codes.append("ALLOWED")
        return {"outcomes": outcomes, "codes": codes}

    if op == "validate_emission":
        pre_id = pre["pre_registered_manifest_id"]
        reg_decision = registry.evaluate_load(deepcopy(valid_by_id[pre_id]))
        assert reg_decision.decision == "ALLOW"
        base_record = deepcopy(inp["synthetic_record"])
        outcomes = []
        codes = []
        for attempt in inp["attempts"]:
            rec = deepcopy(base_record)
            mutation = attempt["mutation"]
            if mutation == "null_raw_value":
                rec["raw_value"] = None
            elif mutation == "non_null_confidence":
                rec["catalog_id"] = None
                rec["match_confidence"] = 0.85
            elif mutation is not None:
                raise AssertionError(f"Unknown mutation {mutation!r}")
            try:
                registry.validate_emission(
                    inp["plugin_id"],
                    rec,
                    target_collection=attempt["target_collection"],
                )
            except PluginContractError as exc:
                outcomes.append("DENY")
                codes.append(exc.code)
            else:
                outcomes.append("ALLOW")
                codes.append("VALIDATED")
        return {"outcomes": outcomes, "codes": codes}

    raise AssertionError(f"Unsupported operation {op!r}")


def test_preserves_t01_keys_and_baseline_cases() -> None:
    fixture = _load_fixture()
    for required_key in (
        "contract_version",
        "runtime_version",
        "runtime",
        "open_decisions",
        "valid_manifests",
        "negative_cases",
    ):
        assert required_key in fixture, f"Missing preserved T01 key: {required_key}"

    assert fixture["contract_version"] == "1.0.0"
    assert fixture["runtime_version"] == "1.0.0"
    assert fixture["runtime"]["language"] == "python"
    assert fixture["runtime"]["minimum_version"] == PYTHON_FLOOR_STR
    assert PYTHON_FLOOR == (3, 12)
    assert fixture["runtime"]["implementation"] == "stdlib-only"
    assert fixture["runtime"]["runtime_dependencies"] == []
    assert fixture["open_decisions"]["m2_daemon_language"]["status"] == "open"

    valid_ids = tuple(m["plugin_id"] for m in fixture["valid_manifests"])
    assert valid_ids == EXPECTED_T01_VALID_IDS

    neg_ids = tuple(c["case_id"] for c in fixture["negative_cases"])
    assert neg_ids == EXPECTED_T01_NEGATIVE_IDS

    registry = PluginRegistry()
    for manifest in fixture["valid_manifests"]:
        dec = registry.evaluate_load(manifest)
        assert dec.decision == "ALLOW"
        assert dec.code == "LOADED"
    assert registry.list_plugins() == EXPECTED_T01_VALID_IDS

    for case in fixture["negative_cases"]:
        neg_reg = PluginRegistry()
        dec = neg_reg.evaluate_load(case["manifest"])
        assert dec.decision == "DENY"
        assert dec.code == case["expected_code"]
        assert neg_reg.list_plugins() == ()


def test_t02_and_st01_metadata_preconditions_and_architecture_constraints() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e03.plugins.v1"
    assert fixture["work_item"] == "UAD-E03-WP01-T02"
    assert fixture["issue"] == 293
    assert fixture["parent"] == {"id": "UAD-E03-WP01", "issue": 95}
    assert fixture["subtask"] == {"id": "UAD-E03-WP01-T02-ST01", "issue": 328}

    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["python_floor"] == PYTHON_FLOOR_STR

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    assert DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    three_col_text = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_text


def test_unsupported_platforms_and_permissions_explicitly_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_entries = {
        "undeclared_permission": "UNDECLARED_OR_UNKNOWN_PERMISSION",
        "implicit_enrollment": "IMPLICIT_ENROLLMENT_FORBIDDEN",
        "generic_remote_execution": "REMOTE_EXECUTION_FORBIDDEN",
        "workload_start": "WORKLOAD_START_FORBIDDEN",
        "unsupported_source_family": "UNSUPPORTED_SOURCE_FAMILY",
        "unsupported_adapter_kind": "UNSUPPORTED_ADAPTER_KIND",
        "catalog_direct_write": "FORBIDDEN_TARGET_COLLECTION",
    }
    for key, expected_code in expected_entries.items():
        entry = unsupported[key]
        assert entry["expected_code"] == expected_code
        assert entry["not_a_live_pass"] is True
    assert unsupported["live_endpoint_execution"]["not_a_live_pass"] is True


def test_acceptance_cases_have_separated_outcomes_and_expected_coverage() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    case_ids = tuple(c["case_id"] for c in cases)
    assert case_ids == EXPECTED_T02_CASE_IDS

    classifications = {c["classification"] for c in cases}
    assert classifications == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert section in case, f"{case['case_id']} missing {section}"
        assert case["preconditions"]["synthetic_only"] is True
        assert case["preconditions"]["live_operations"] is False
        assert case["failure_state"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["offline_verification"] is True
        assert case["observed_outcome"]["live_pass"] is False


@pytest.mark.parametrize("case_id", EXPECTED_T02_CASE_IDS)
def test_replay_acceptance_case_against_runtime_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _index_by(fixture["acceptance_cases"], "case_id")[case_id]
    actual = _replay_acceptance_case(fixture, case)

    expected = case["expected_outcome"]
    observed = case["observed_outcome"]
    failure = case["failure_state"]

    if case["operation"] == "load_manifest":
        assert actual["decision"] == expected["decision"] == observed["decision"]
        assert actual["code"] == expected["code"] == observed["code"]
        assert actual["field"] == expected["field"] == observed["field"]
        assert actual["registered_plugins"] == expected["registered_plugins"] == observed["registered_plugins"]
        assert failure["rejected"] is (actual["decision"] == "DENY")
        assert failure["error_code"] == actual["code"]
        assert failure["field"] == actual["field"]
    elif case["operation"] == "load_sequence":
        assert actual["decisions"] == expected["decisions"] == observed["decisions"]
        assert actual["codes"] == expected["codes"] == observed["codes"]
        assert actual["registered_plugins"] == expected["registered_plugins"] == observed["registered_plugins"]
        if "failure_field" in expected:
            assert actual["fields"] == [expected["failure_field"]]
            assert observed["failure_field"] == expected["failure_field"]
            assert failure["field"] == expected["failure_field"]
        if "failure_fields" in expected:
            assert actual["fields"] == expected["failure_fields"]
            assert observed["failure_fields"] == expected["failure_fields"]
        assert failure["rejected"] is ("DENY" in actual["decisions"])
    elif case["operation"] in ("authorize_action", "validate_emission"):
        assert actual["outcomes"] == expected["outcomes"] == observed["outcomes"]
        assert actual["codes"] == expected["codes"] == observed["codes"]
        assert failure["rejected"] is ("DENY" in actual["outcomes"])
    else:
        raise AssertionError(f"Unhandled operation {case['operation']!r}")


def test_plg012_synthetic_observation_matches_v1_envelope_schema() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    case = _index_by(fixture["acceptance_cases"], "case_id")[
        "PLG-012-OUTPUT-THREE-COLLECTIONS-AND-LINEAGE-BOUNDARY"
    ]
    record = case["input"]["synthetic_record"]
    assert set(obs_schema["required"]) <= set(record.keys())
    assert record["catalog_id"] is None
    assert record["match_confidence"] is None
    assert record["raw_value"] is not None
    assert record["quality"]["state"] == "unknown"


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)


def test_negative_controls_catch_contract_violations() -> None:
    fixture = _load_fixture()
    valid_boinc = deepcopy(fixture["valid_manifests"][0])

    # 1. Path traversal in allowed_read_paths must be denied
    traversal = deepcopy(valid_boinc)
    traversal["isolation"]["allowed_read_paths"] = ["/var/lib/../etc/shadow"]
    reg = PluginRegistry()
    dec = reg.evaluate_load(traversal)
    assert dec.decision == "DENY"
    assert dec.code == "PATH_TRAVERSAL_DISALLOWED"

    # 2. Disabling declared_unknowns must be denied
    no_unknowns = deepcopy(valid_boinc)
    no_unknowns["capabilities"]["declared_unknowns"] = False
    dec_unk = PluginRegistry().evaluate_load(no_unknowns)
    assert dec_unk.decision == "DENY"
    assert dec_unk.code == "DECLARED_UNKNOWNS_REQUIRED"

    # 3. Direct software_catalog target collection must be denied
    sw_catalog = deepcopy(valid_boinc)
    sw_catalog["capabilities"]["target_collections"] = ["software_catalog"]
    dec_sw = PluginRegistry().evaluate_load(sw_catalog)
    assert dec_sw.decision == "DENY"
    assert dec_sw.code == "FORBIDDEN_TARGET_COLLECTION"
