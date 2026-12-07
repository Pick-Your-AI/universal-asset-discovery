"""Offline ST01 contract tests for machine-readable matrix schema & negative controls
(UAD-E18-WP11-T01-ST01, #1375).

Verifies the parent T01 verifier
(`tests/contracts/e18_wp11_define_evidence_permission_matri.py`), machine-readable
schema (`schemas/quality/e18_wp11_platform_matrix_v1.json`), and parent matrix
fixture (`tests/fixtures/quality/e18-wp11-platform-matrix.json`) against the
ST01 fixture and negative-control suite in
`tests/fixtures/quality/e18-wp11-st01/add_machine_readable_matrix_sche.json`:
  - Source-platform pairs, test grades (F0/F1/F2/F3/none + evidence_grade), and
    least-privilege permissions are machine-readably encoded and validated.
  - Routes where hardware is unavailable (`not_run`) require explicit scope
    (`reason`, `next_action`, `evidence_id`, `required_permissions`,
    `scoped_evidence_refs`, and `unassigned` environment stamp).
  - Claims without an environment stamp, with non-isolated/non-synthetic stamps,
    with missing native proof, or claiming `native` / `approved-native` when
    only emulation or parser-only evidence is recorded are rejected fail-closed.
  - Uses injected frozen UTC clocks (`2026-01-15T12:00:00Z`), fixed integer
    PRNG seeds, canonical sorted JSON digests, mocked socket/process/sleep
    spies, and logical tick counters with zero `time.sleep()` or wall-clock
    thresholds.

100% offline, Python 3.12+ stdlib + pytest only, synthetic fixtures only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import re
import socket
import subprocess
import sys
import time
from typing import Any, Mapping

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

SPEC_PATH = ROOT / "prompts" / "work-items" / "UAD-E18-WP11-T01-ST01.md"
DOC_PATH = ROOT / "docs" / "quality" / "platform-matrix.md"
SCHEMA_PATH = ROOT / "schemas" / "quality" / "e18_wp11_platform_matrix_v1.json"
PARENT_VERIFIER_PATH = (
    ROOT / "tests" / "contracts" / "e18_wp11_define_evidence_permission_matri.py"
)
PARENT_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "quality" / "e18-wp11-platform-matrix.json"
PLATFORM_MATRIX_PATH = ROOT / "project" / "platform-matrix.yaml"
SOURCE_MATRIX_PATH = ROOT / "project" / "source-matrix.yaml"
ST01_FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "quality"
    / "e18-wp11-st01"
    / "add_machine_readable_matrix_sche.json"
)

LOCAL_PATH_RE = re.compile(
    r"(?i)(?:/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)"
)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def _load_parent_verifier() -> Any:
    """Load parent T01 verifier, registering unique sys.modules key before exec_module."""
    mod_name = "e18_wp11_st01_parent_verifier"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_VERIFIER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V = _load_parent_verifier()
DOC_TEXT = DOC_PATH.read_text(encoding="utf-8")
SCHEMA_TEXT = SCHEMA_PATH.read_text(encoding="utf-8")
PARENT_FIXTURE_TEXT = PARENT_FIXTURE_PATH.read_text(encoding="utf-8")
ST01_FIXTURE_TEXT = ST01_FIXTURE_PATH.read_text(encoding="utf-8")

SCHEMA = json.loads(SCHEMA_TEXT)
PARENT_FIXTURE = json.loads(PARENT_FIXTURE_TEXT)
ST01_FIXTURE = json.loads(ST01_FIXTURE_TEXT)
PLATFORM_MATRIX = json.loads(PLATFORM_MATRIX_PATH.read_text(encoding="utf-8"))
SOURCE_MATRIX = json.loads(SOURCE_MATRIX_PATH.read_text(encoding="utf-8"))

KNOWN_PLATFORMS = frozenset(p["platform"] for p in PLATFORM_MATRIX["platforms"])
KNOWN_SOURCES = frozenset(s["id"] for s in SOURCE_MATRIX["sources"])
KNOWN_DENIED_IDS = frozenset(c["case_id"] for c in PARENT_FIXTURE["denied_cases"])
FROZEN_CLOCK_UTC = ST01_FIXTURE["frozen_clock_utc"]


def _canonical_json(payload: Any) -> str:
    """Serialize payload as deterministic canonical sorted JSON."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _canonical_sha256(payload: Any) -> str:
    """Return deterministic SHA-256 hex digest over canonical sorted JSON."""
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _inject_frozen_clock(row: Mapping[str, Any], frozen_clock_utc: str) -> dict[str, Any]:
    """Return a copy of row with environment_stamp.stamped_at bound to frozen_clock_utc."""
    updated = copy.deepcopy(dict(row))
    if isinstance(updated.get("environment_stamp"), dict):
        updated["environment_stamp"]["stamped_at"] = frozen_clock_utc
    return updated


def _validate_against_json_schema_node(
    instance: Any,
    schema_node: Mapping[str, Any],
    defs: Mapping[str, Any],
    path: str = "$",
) -> list[str]:
    """Offline stdlib-only Draft 2020-12 subset validator for e18_wp11_platform_matrix_v1.json."""
    errors: list[str] = []
    if "$ref" in schema_node:
        ref = schema_node["$ref"]
        assert ref.startswith("#/$defs/"), f"unsupported $ref: {ref}"
        target = defs[ref.split("#/$defs/", 1)[1]]
        return _validate_against_json_schema_node(instance, target, defs, path)

    if "const" in schema_node and instance != schema_node["const"]:
        errors.append(f"{path}:const_mismatch:{instance!r}!={schema_node['const']!r}")
    if "enum" in schema_node and instance not in schema_node["enum"]:
        errors.append(f"{path}:enum_mismatch:{instance!r}")

    expected_type = schema_node.get("type")
    if expected_type == "object":
        if not isinstance(instance, dict):
            return errors + [f"{path}:expected_object"]
        required = set(schema_node.get("required", ()))
        for req in sorted(required - set(instance.keys())):
            errors.append(f"{path}:missing_required:{req}")
        props = schema_node.get("properties", {})
        addl = schema_node.get("additionalProperties", True)
        if addl is False:
            for extra in sorted(set(instance.keys()) - set(props.keys())):
                errors.append(f"{path}:unexpected_property:{extra}")
        if "minProperties" in schema_node and len(instance) < schema_node["minProperties"]:
            errors.append(f"{path}:minProperties")
        for key, val in instance.items():
            if key in props:
                errors.extend(
                    _validate_against_json_schema_node(val, props[key], defs, f"{path}.{key}")
                )
            elif isinstance(addl, dict):
                errors.extend(
                    _validate_against_json_schema_node(val, addl, defs, f"{path}.{key}")
                )
    elif expected_type == "array":
        if not isinstance(instance, list):
            return errors + [f"{path}:expected_array"]
        if "minItems" in schema_node and len(instance) < schema_node["minItems"]:
            errors.append(f"{path}:minItems")
        if "maxItems" in schema_node and len(instance) > schema_node["maxItems"]:
            errors.append(f"{path}:maxItems")
        item_schema = schema_node.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(instance):
                errors.extend(
                    _validate_against_json_schema_node(item, item_schema, defs, f"{path}[{idx}]")
                )
    elif expected_type == "string":
        if not isinstance(instance, str):
            return errors + [f"{path}:expected_string"]
        if "minLength" in schema_node and len(instance) < schema_node["minLength"]:
            errors.append(f"{path}:minLength")
        if "pattern" in schema_node and not re.search(schema_node["pattern"], instance):
            errors.append(f"{path}:pattern_mismatch")
    elif expected_type == "boolean":
        if not isinstance(instance, bool):
            errors.append(f"{path}:expected_boolean")

    return errors


@pytest.fixture(autouse=True)
def no_live_exec_or_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Mocked socket/process/sleep spy guaranteeing zero live exec, network, or sleeps."""
    attempted: list[str] = []

    def _trap(label: str):
        def _blocked(*args: Any, **kwargs: Any) -> Any:
            attempted.append(label)
            raise AssertionError(f"forbidden offline boundary call: {label}")

        return _blocked

    for attr in ("run", "Popen", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, attr, _trap(f"subprocess.{attr}"))
    monkeypatch.setattr(os, "system", _trap("os.system"))
    monkeypatch.setattr(socket, "create_connection", _trap("socket.create_connection"))
    monkeypatch.setattr(socket, "socket", _trap("socket.socket"))
    monkeypatch.setattr(time, "sleep", _trap("time.sleep"))
    return attempted


# ---------------------------------------------------------------------------
# 1. Deliverables, schema integrity, hygiene, and grade/permission rules
# ---------------------------------------------------------------------------


def test_st01_deliverables_hygiene_and_metadata(
    no_live_exec_or_network: list[str],
) -> None:
    assert SPEC_PATH.is_file()
    assert DOC_PATH.is_file()
    assert SCHEMA_PATH.is_file()
    assert PARENT_VERIFIER_PATH.is_file()
    assert PARENT_FIXTURE_PATH.is_file()
    assert ST01_FIXTURE_PATH.is_file()

    assert not (ROOT / "db").exists()
    assert not (ROOT / "tests" / "contracts" / "__init__.py").exists()
    assert not (ROOT / "tests" / "fixtures" / "quality" / "__init__.py").exists()

    assert ST01_FIXTURE["work_item"] == "UAD-E18-WP11-T01-ST01"
    assert ST01_FIXTURE["parent_work_item"] == "UAD-E18-WP11-T01"
    assert ST01_FIXTURE["epic_work_item"] == "UAD-E18-WP11"
    assert ST01_FIXTURE["issue"] == 1375
    assert ST01_FIXTURE["parent_issue"] == 1353
    assert ST01_FIXTURE["epic_issue"] == 1332
    assert ST01_FIXTURE["synthetic_only"] is True
    assert ST01_FIXTURE["contains_real_pii_or_serials"] is False
    assert ST01_FIXTURE["passive_discovery_only"] is True
    assert ST01_FIXTURE["compute_opt_in_granted"] is False
    assert ST01_FIXTURE["operational_approval_granted"] is False
    assert ST01_FIXTURE["frozen_clock_utc"] == "2026-01-15T12:00:00Z"
    assert isinstance(ST01_FIXTURE["prng_seed"], int)
    assert ST01_FIXTURE["logical_tick_start"] == 0

    for text in (DOC_TEXT, SCHEMA_TEXT, PARENT_FIXTURE_TEXT, ST01_FIXTURE_TEXT):
        assert LOCAL_PATH_RE.search(text) is None
        for rx in SECRET_PATTERNS:
            assert rx.search(text) is None

    assert no_live_exec_or_network == []


def test_machine_readable_schema_and_grade_rules_align_with_matrix(
    no_live_exec_or_network: list[str],
) -> None:
    assert SCHEMA["properties"]["subtask_work_item"]["const"] == "UAD-E18-WP11-T01-ST01"
    assert SCHEMA["properties"]["subtask_issue"]["const"] == 1375
    assert SCHEMA["additionalProperties"] is False

    schema_errors = _validate_against_json_schema_node(
        PARENT_FIXTURE, SCHEMA, SCHEMA["$defs"]
    )
    assert schema_errors == []

    rules = ST01_FIXTURE["grade_and_stamp_rules"]
    assert set(rules.keys()) == set(V.VALID_EXECUTION_MODES)

    for row in PARENT_FIXTURE["routes"]:
        mode = row["execution_mode"]
        rule = rules[mode]
        assert row["emulated_or_native"] == rule["emulated_or_native"]
        assert row["evidence_grade"] == rule["tier_to_grade"][row["fixture_tier"]]
        assert row["environment_stamp"]["runner_kind"] in rule["allowed_runner_kinds"]
        assert row["native_proof_present"] is rule["native_proof_present"]
        if rule.get("supported_sources_must_be_empty"):
            assert row["supported_sources"] == []
        if rule.get("scope_required_when_hardware_unavailable"):
            assert row["reason"].strip()
            assert row["next_action"].strip()
            assert row["evidence_id"].strip()
            assert len(row["required_permissions"]) >= 1
            assert len(row["scoped_evidence_refs"]) >= 1
            assert row["environment_stamp"]["runner_kind"] == "unassigned"

    assert no_live_exec_or_network == []


# ---------------------------------------------------------------------------
# 2. Positive controls with frozen UTC clock, logical ticks, sorted JSON
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["positive_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["positive_controls"]],
)
def test_st01_positive_controls_validate_with_frozen_clock_and_ticks(
    control: Mapping[str, Any],
    no_live_exec_or_network: list[str],
) -> None:
    routes_by_id = {r["route_id"]: r for r in PARENT_FIXTURE["routes"]}
    if "synthetic_override" in control:
        base = copy.deepcopy(routes_by_id[control["base_route_id"]])
        base.update(copy.deepcopy(control["synthetic_override"]))
    else:
        base = copy.deepcopy(routes_by_id[control["route_id"]])

    stamped_row = _inject_frozen_clock(base, control["frozen_clock_utc"])
    errors = V.validate_platform_row(
        stamped_row,
        known_platforms=KNOWN_PLATFORMS,
        known_sources=KNOWN_SOURCES,
        known_denied_case_ids=KNOWN_DENIED_IDS,
        root=ROOT,
    )
    assert errors == [], f"{control['control_id']} unexpected errors: {errors}"

    assert stamped_row["platform"] == control["platform"]
    assert stamped_row["os_family"] == control["os_family"]
    assert stamped_row["execution_mode"] == control["execution_mode"]
    assert stamped_row["emulated_or_native"] == control["emulated_or_native"]
    assert stamped_row["fixture_tier"] == control["fixture_tier"]
    assert stamped_row["evidence_grade"] == control["evidence_grade"]
    assert stamped_row["environment_stamp"]["runner_kind"] == control["runner_kind"]
    assert stamped_row["environment_stamp"]["stamped_at"] == FROZEN_CLOCK_UTC
    assert stamped_row["native_proof_present"] is control["native_proof_present"]
    assert stamped_row["supported_sources"] == control["expected_supported_sources"]
    assert set(control["expected_required_permissions_subset"]) <= set(
        stamped_row["required_permissions"]
    )
    assert (
        _validate_against_json_schema_node(
            stamped_row,
            SCHEMA["$defs"]["platform_route"],
            SCHEMA["$defs"],
            "$.route",
        )
        == []
    )
    assert no_live_exec_or_network == []


def test_st01_seeded_prng_and_logical_ticks_canonical_determinism(
    no_live_exec_or_network: list[str],
) -> None:
    """Fixed integer PRNG seed + logical tick counters produce identical sorted JSON."""

    def _run_seeded_sweep(seed: int) -> tuple[str, list[dict[str, Any]]]:
        rng = random.Random(seed)
        routes = [_inject_frozen_clock(r, FROZEN_CLOCK_UTC) for r in PARENT_FIXTURE["routes"]]
        rng.shuffle(routes)

        tick = ST01_FIXTURE["logical_tick_start"]
        trace: list[dict[str, Any]] = []
        for row in routes:
            errs = V.validate_platform_row(
                row,
                known_platforms=KNOWN_PLATFORMS,
                known_sources=KNOWN_SOURCES,
                known_denied_case_ids=KNOWN_DENIED_IDS,
                root=ROOT,
            )
            assert errs == []
            trace.append(
                {
                    "route_id": row["route_id"],
                    "execution_mode": row["execution_mode"],
                    "evidence_grade": row["evidence_grade"],
                    "runner_kind": row["environment_stamp"]["runner_kind"],
                    "stamped_at": row["environment_stamp"]["stamped_at"],
                    "logical_tick": tick,
                    "valid": True,
                }
            )
            tick += 1

        # Canonicalize keyed by route_id so order-independent summary digest is also fixed.
        summary_by_route = {
            item["route_id"]: {k: v for k, v in item.items() if k != "logical_tick"}
            for item in trace
        }
        return _canonical_sha256(summary_by_route), trace

    digest_a, trace_a = _run_seeded_sweep(ST01_FIXTURE["prng_seed"])
    digest_b, trace_b = _run_seeded_sweep(ST01_FIXTURE["prng_seed"])

    assert digest_a == digest_b
    assert _canonical_json(trace_a) == _canonical_json(trace_b)
    assert [row["logical_tick"] for row in trace_a] == list(range(len(PARENT_FIXTURE["routes"])))
    assert all(row["stamped_at"] == FROZEN_CLOCK_UTC for row in trace_a)
    assert no_live_exec_or_network == []


# ---------------------------------------------------------------------------
# 3. Negative controls: missing env stamp, emulation-as-native, missing scope
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["negative_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["negative_controls"]],
)
def test_st01_negative_controls_fail_closed(
    control: Mapping[str, Any],
    no_live_exec_or_network: list[str],
) -> None:
    routes_by_id = {r["route_id"]: r for r in PARENT_FIXTURE["routes"]}
    mutated = _inject_frozen_clock(routes_by_id[control["base_route_id"]], FROZEN_CLOCK_UTC)

    if "patch" in control:
        mutated.update(copy.deepcopy(control["patch"]))
    if "nested_patch" in control:
        for parent_key, sub_patch in control["nested_patch"].items():
            mutated[parent_key].update(copy.deepcopy(sub_patch))

    errors = V.validate_platform_row(
        mutated,
        known_platforms=KNOWN_PLATFORMS,
        known_sources=KNOWN_SOURCES,
        known_denied_case_ids=KNOWN_DENIED_IDS,
        root=ROOT,
    )
    for expected_err in control["expected_errors"]:
        assert expected_err in errors, (
            f"{control['control_id']}: expected {expected_err!r} in {errors!r}"
        )
    assert no_live_exec_or_network == []


def test_st01_seeded_negative_control_evaluation_is_deterministic(
    no_live_exec_or_network: list[str],
) -> None:
    routes_by_id = {r["route_id"]: r for r in PARENT_FIXTURE["routes"]}

    def _evaluate_negatives(seed: int) -> str:
        rng = random.Random(seed)
        controls = list(ST01_FIXTURE["negative_controls"])
        rng.shuffle(controls)
        results: dict[str, list[str]] = {}
        for ctrl in controls:
            mutated = _inject_frozen_clock(routes_by_id[ctrl["base_route_id"]], FROZEN_CLOCK_UTC)
            if "patch" in ctrl:
                mutated.update(copy.deepcopy(ctrl["patch"]))
            if "nested_patch" in ctrl:
                for parent_key, sub_patch in ctrl["nested_patch"].items():
                    mutated[parent_key].update(copy.deepcopy(sub_patch))
            errs = sorted(
                V.validate_platform_row(
                    mutated,
                    known_platforms=KNOWN_PLATFORMS,
                    known_sources=KNOWN_SOURCES,
                    known_denied_case_ids=KNOWN_DENIED_IDS,
                    root=ROOT,
                )
            )
            assert errs, f"{ctrl['control_id']} must not pass"
            results[ctrl["control_id"]] = errs
        return _canonical_sha256(results)

    assert _evaluate_negatives(ST01_FIXTURE["prng_seed"]) == _evaluate_negatives(
        ST01_FIXTURE["prng_seed"]
    )
    assert no_live_exec_or_network == []


# ---------------------------------------------------------------------------
# 4. Three-collection isolation, top-level schema & doc-parity negative controls
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["catalog_boundary_negative_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["catalog_boundary_negative_controls"]],
)
def test_st01_catalog_boundary_negative_controls_fail_closed(
    control: Mapping[str, Any],
    no_live_exec_or_network: list[str],
) -> None:
    errors = V.validate_catalog_boundary_record(control["target_schema"], control["record"])
    assert any(err.startswith(control["expected_error_prefix"]) for err in errors), errors
    assert V.validate_catalog_boundary_record("user_data", control["record"]) == []
    assert no_live_exec_or_network == []


@pytest.mark.parametrize(
    "control",
    ST01_FIXTURE["schema_negative_controls"],
    ids=[c["control_id"] for c in ST01_FIXTURE["schema_negative_controls"]],
)
def test_st01_top_level_schema_negative_controls_fail_closed(
    control: Mapping[str, Any],
    no_live_exec_or_network: list[str],
) -> None:
    mutated = copy.deepcopy(PARENT_FIXTURE)
    mutated[control["field"]] = control["bad_value"]
    errors = V.validate_matrix_schema_structure(mutated, SCHEMA)
    assert control["expected_error"] in errors, errors
    assert no_live_exec_or_network == []


def test_st01_denied_matrix_includes_emulator_and_stamp_enforcement(
    no_live_exec_or_network: list[str],
) -> None:
    denied_by_id = {c["case_id"]: c for c in PARENT_FIXTURE["denied_cases"]}
    emu_case = denied_by_id["DENY-EMULATOR-LABELED-NATIVE"]
    assert emu_case["disposition"] == "expected_fail_blocked"
    assert "missing_environment_stamp" in emu_case["expected_outcome"]
    assert "emulator_labeled_native" in emu_case["expected_outcome"]

    assert V.verify_doc_parity(DOC_TEXT, PARENT_FIXTURE, ROOT) == []
    assert V.verify_deliverable(ROOT)["valid"] is True
    assert no_live_exec_or_network == []
