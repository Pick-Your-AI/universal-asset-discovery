"""Offline stdlib-only negative & boundary contract replay for UAD-E02-WP12-T02-ST01 (#320).

Replays every negative and boundary schema-versioning case in
``tests/fixtures/planning/e02/schema-versions.json`` against the real parent
T01 contract module (``packages/uad_schema_versioning/schema_versioning.py``)
and parent T02 contract suite
(``tests/contracts/test_e02_wp12_t02_schema_versions.py``).

Verifies:
- Separate recording and replay parity for fixture ``input``/``preconditions``,
  ``expected``, ``failure_state``, and ``observed`` outcomes with
  ``synthetic_only=True``, ``offline_replay_only=True``, ``live_pass=False``,
  ``telemetry_present=False``, and ``credentials_present=False``.
- Mixed-queue processing rejecting ``incompatible_version``,
  ``outside_reader_window``, ``unknown_version``, ``malformed_schema_id``,
  ``type_mismatch``, and ``missing_required_field`` without losing or mutating
  queued envelopes, while applying known ``quality`` defaults on N-1/N+1 reads.
- Forward-compatible preservation of newer same-major fields in
  ``unknown_fields`` (including reader rollback to N-1) and replay of parked
  major-2 envelopes once a declared converter (``rename`` + ``default``) is
  registered.
- Refusal of envelope v1 -> v2 conversion (``incompatible_version``) without
  inventing a ``tenant_id``.
- Writer and reader half-open ``[start, end)`` window boundaries, strict
  SemVer 2.0.0 core schema identifiers (``<family>@<major>.<minor>.<patch>``),
  rejection of silent type coercion (strings, booleans, floats, null), bounded
  conversion logs (``MAX_LOG_ENTRIES == 16``), and wrong-family /
  unexpected-field rejections.
- Explicit identification of unsupported platforms (``plan9``) and denied
  permissions/opt-ins rather than a live pass, plus PostgreSQL three-collection
  boundaries (``user_data``, ``hardware_catalog``, ``software_catalog``).
- Unique ``sys.modules`` registration (``uad_e02_wp12_t02_st01_*``) before
  ``exec_module`` and zero unexpected ``__init__.py`` files.

Python 3.12+ stdlib + pytest only, 100% offline, no network calls.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import socket
import subprocess
import sys
import unittest.mock
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "schema-versions.json"
PARENT_T01_MODULE_PATH = (
    ROOT / "packages" / "uad_schema_versioning" / "schema_versioning.py"
)
PARENT_T01_TEST_PATH = (
    ROOT / "packages" / "uad_schema_versioning" / "tests" / "test_schema_versioning.py"
)
PARENT_T02_MODULE_PATH = (
    ROOT / "tests" / "contracts" / "test_e02_wp12_t02_schema_versions.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "schema-versions.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP12-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp12_t02_st01_schema_versioning"
T02_SYS_MODULE_KEY = "uad_e02_wp12_t02_st01_parent_t02_schema_versions"

POSITIVE_BOUNDARY_IDS = ("SV-002-REPLAY-PARKED-AFTER-MAJOR-2-CONVERTER",)
NEGATIVE_AND_BOUNDARY_IDS = (
    "SV-001-MIXED-QUEUE-NO-LOSS-AND-DEFAULTS",
    "SV-003-ROLLBACK-READER-N-MINUS-1-PRESERVES-UNKNOWN-FIELDS",
    "SV-004-ENVELOPE-V1-TO-V2-INCOMPATIBLE-NO-TENANT-INVENTED",
    "SV-005-WRITER-WINDOWS-ALLOWED-RETIRED-AND-UNKNOWN",
    "SV-006-NO-SILENT-TYPE-COERCION",
    "SV-007-BOUNDED-CONVERSION-LOG-LIMIT",
    "SV-008-WRONG-FAMILY-AND-UNEXPECTED-FIELDS",
    "SV-009-STRICT-SEMVER-AND-READER-WINDOW-BOUNDARIES",
    "SV-010-UNSUPPORTED-PLATFORM-PERMISSION-AND-OPT-IN-BOUNDARY",
)
ALL_BOUNDARY_IDS = (
    "SV-001-MIXED-QUEUE-NO-LOSS-AND-DEFAULTS",
    "SV-002-REPLAY-PARKED-AFTER-MAJOR-2-CONVERTER",
    "SV-003-ROLLBACK-READER-N-MINUS-1-PRESERVES-UNKNOWN-FIELDS",
    "SV-004-ENVELOPE-V1-TO-V2-INCOMPATIBLE-NO-TENANT-INVENTED",
    "SV-005-WRITER-WINDOWS-ALLOWED-RETIRED-AND-UNKNOWN",
    "SV-006-NO-SILENT-TYPE-COERCION",
    "SV-007-BOUNDED-CONVERSION-LOG-LIMIT",
    "SV-008-WRONG-FAMILY-AND-UNEXPECTED-FIELDS",
    "SV-009-STRICT-SEMVER-AND-READER-WINDOW-BOUNDARIES",
    "SV-010-UNSUPPORTED-PLATFORM-PERMISSION-AND-OPT-IN-BOUNDARY",
)

SUPPORTED_PLATFORMS = frozenset({"linux", "macos", "windows", "android"})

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
)

_UNDASHED_HEX_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b"
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec_module."""
    assert module_key.startswith("uad_e02_wp12_t02_st01_"), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


sv = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _offline_guard() -> Any:
    """Block socket connections and subprocess execution during offline replay."""

    class _Guard:
        def __enter__(self) -> None:
            self._sock_patch = unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("offline contract test: network access forbidden"),
            )
            self._subproc_patch = unittest.mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("offline contract test: subprocess forbidden"),
            )
            self._sock_patch.__enter__()
            self._subproc_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_patch.__exit__(exc_type, exc, tb)
            self._sock_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _boundary_cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["boundary_cases"]}


def _legacy_cases_by_name(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["name"]: case for case in fixture["cases"]}


def _walk_keys_and_strings(node: Any) -> tuple[list[str], list[str]]:
    keys: list[str] = []
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.append(str(key))
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.extend(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.extend(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _build_log_limit_registry(
    fixture: dict[str, Any], reader_id: str, step_count: int
) -> Any:
    """Build a synthetic major-2 converter registry with ``step_count`` default steps."""
    definition = copy.deepcopy(fixture["registries"]["reader-knows-major-2"])
    v2_entry = next(v for v in definition["versions"] if v["id"] == reader_id)
    for idx in range(step_count):
        v2_entry["fields"][f"extra_{idx}"] = {"type": "integer", "required": False}
    definition["converters"] = [
        {
            "family": "uad.synthetic-sample",
            "from_major": 1,
            "to_major": 2,
            "steps": [
                {"op": "default", "field": f"extra_{idx}", "value": idx}
                for idx in range(step_count)
            ],
        }
    ]
    return sv.Registry(definition)


def _replay_boundary_case_offline(
    fixture: dict[str, Any], case: dict[str, Any]
) -> dict[str, Any]:
    """Replay one SV-* boundary case against ``sv`` with separated input/expected/observed."""
    case_id = case["case_id"]
    pre = case["preconditions"]
    case_input = case["input"]
    replayed: dict[str, Any]

    with _offline_guard():
        if case_id in (
            "SV-001-MIXED-QUEUE-NO-LOSS-AND-DEFAULTS",
            "SV-002-REPLAY-PARKED-AFTER-MAJOR-2-CONVERTER",
            "SV-003-ROLLBACK-READER-N-MINUS-1-PRESERVES-UNKNOWN-FIELDS",
            "SV-004-ENVELOPE-V1-TO-V2-INCOMPATIBLE-NO-TENANT-INVENTED",
        ):
            reg = sv.Registry(fixture["registries"][pre["registry"]])
            queue = [
                copy.deepcopy(fixture["envelopes"][eid]) for eid in case_input["queue"]
            ]
            before = copy.deepcopy(queue)
            result = sv.process_queue(queue, reg, pre["reader"], pre["at"])
            assert queue == before
            by_id = {item["envelope_id"]: item for item in result["accepted"]}
            replayed = {
                "accepted": [item["envelope_id"] for item in result["accepted"]],
                "parked": [
                    [item["envelope_id"], item["reason"]] for item in result["parked"]
                ],
                "total_envelopes_preserved": len(result["accepted"])
                + len(result["parked"]),
                "parked_envelopes_unchanged": all(
                    p["envelope"] == fixture["envelopes"][p["envelope_id"]]
                    for p in result["parked"]
                ),
                "accepted_records": {
                    eid: {
                        "record": copy.deepcopy(item["record"]),
                        "log_ops": [entry["op"] for entry in item["log"]],
                    }
                    for eid, item in by_id.items()
                },
                "parked_envelopes": {
                    p["envelope_id"]: copy.deepcopy(p["envelope"])
                    for p in result["parked"]
                },
                "live_pass": False,
            }
        elif case_id == "SV-005-WRITER-WINDOWS-ALLOWED-RETIRED-AND-UNKNOWN":
            reg = sv.Registry(fixture["registries"][pre["registry"]])
            outcomes: list[str] = []
            for check in case_input["checks"]:
                try:
                    reg.check_write(check["schema_id"], check["at"])
                    outcomes.append("allowed")
                except sv.VersionRejected as exc:
                    outcomes.append(exc.reason)
            replayed = {"outcomes": outcomes, "live_pass": False}
        elif case_id in (
            "SV-006-NO-SILENT-TYPE-COERCION",
            "SV-008-WRONG-FAMILY-AND-UNEXPECTED-FIELDS",
        ):
            reg = sv.Registry(fixture["registries"][pre["registry"]])
            queue = copy.deepcopy(case_input["envelopes"])
            before = copy.deepcopy(queue)
            result = sv.process_queue(queue, reg, pre["reader"], pre["at"])
            assert queue == before
            replayed = {
                "accepted": [item["envelope_id"] for item in result["accepted"]],
                "parked": [
                    [item["envelope_id"], item["reason"]] for item in result["parked"]
                ],
                "parked_envelopes_unchanged": all(
                    p["envelope"] == before[idx]
                    for idx, p in enumerate(result["parked"])
                ),
                "live_pass": False,
            }
        elif case_id == "SV-007-BOUNDED-CONVERSION-LOG-LIMIT":
            env = copy.deepcopy(case_input["envelope"])
            before_env = copy.deepcopy(env)
            at_count = case_input["step_counts"]["at_limit"]
            over_count = case_input["step_counts"]["over_limit"]
            reg_ok = _build_log_limit_registry(fixture, pre["reader"], at_count)
            reg_over = _build_log_limit_registry(fixture, pre["reader"], over_count)
            res_ok = sv.process_queue(
                [copy.deepcopy(env)], reg_ok, pre["reader"], pre["at"]
            )
            res_over = sv.process_queue(
                [copy.deepcopy(env)], reg_over, pre["reader"], pre["at"]
            )
            assert env == before_env
            replayed = {
                "at_limit": {
                    "accepted": [item["envelope_id"] for item in res_ok["accepted"]],
                    "parked": [
                        [item["envelope_id"], item["reason"]]
                        for item in res_ok["parked"]
                    ],
                    "log_length": len(res_ok["accepted"][0]["log"]),
                },
                "over_limit": {
                    "accepted": [item["envelope_id"] for item in res_over["accepted"]],
                    "parked": [
                        [item["envelope_id"], item["reason"]]
                        for item in res_over["parked"]
                    ],
                    "parked_unchanged": res_over["parked"][0]["envelope"] == before_env,
                },
                "live_pass": False,
            }
        elif case_id == "SV-009-STRICT-SEMVER-AND-READER-WINDOW-BOUNDARIES":
            reg = sv.Registry(fixture["registries"][pre["registry"]])
            family, version = sv.parse_schema_id(case_input["valid_schema_id"])
            malformed_reasons: list[str] = []
            for bad_id in case_input["malformed_schema_ids"]:
                try:
                    sv.parse_schema_id(bad_id)
                except sv.VersionRejected as exc:
                    malformed_reasons.append(exc.reason)
                else:
                    raise AssertionError(f"unexpectedly accepted schema id: {bad_id!r}")
            window_outcomes: list[str] = []
            for check in case_input["reader_window_checks"]:
                env = copy.deepcopy(fixture["envelopes"][check["envelope_id"]])
                res = sv.process_queue([env], reg, pre["reader"], check["at"])
                window_outcomes.append(
                    "accepted" if res["accepted"] else res["parked"][0]["reason"]
                )
            replayed = {
                "valid_parsed": [family, list(version)],
                "malformed_reasons": malformed_reasons,
                "malformed_count_rejected": len(malformed_reasons),
                "reader_window_outcomes": window_outcomes,
                "live_pass": False,
            }
        elif case_id == "SV-010-UNSUPPORTED-PLATFORM-PERMISSION-AND-OPT-IN-BOUNDARY":
            unsupported = fixture["preconditions"][
                "unsupported_platforms_or_permissions"
            ]
            boundaries = fixture["preconditions"]["collection_boundaries"]
            platform = case_input["platform"]
            opt_in_granted = bool(case_input["compute_opt_in_granted"])
            live_allowed = bool(pre["live_operations_allowed"])
            reasons: list[str] = []
            if platform not in SUPPORTED_PLATFORMS:
                reasons.append(unsupported["unsupported_platform"])
            if "denied" in case_input["permission_state"]:
                reasons.append(unsupported["denied_registry_mutation_permission"])
            if not live_allowed:
                reasons.append(unsupported["live_registry_or_database_sync"])
            if boundaries["separate_compute_opt_in_required"] and not opt_in_granted:
                reasons.append(
                    unsupported["compute_participation_without_separate_opt_in"]
                )
            replayed = {
                "status": "refused" if reasons else "allowed",
                "reasons": reasons,
                "platform_supported": platform in SUPPORTED_PLATFORMS,
                "unit_records_schema": boundaries["unit_specific_schema"],
                "catalog_mutation": False,
                "live_pass": False,
                "telemetry_present": False,
                "credentials_present": False,
            }
        else:
            raise AssertionError(f"Unhandled boundary case_id: {case_id!r}")

    return {
        "case_id": case_id,
        "kind": case["kind"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "offline_replay_only": bool(pre["offline_replay_only"]),
        "live_pass": bool(case["observed_outcome"]["live_pass"]),
        "input": {
            "preconditions": copy.deepcopy(pre),
            "payload": copy.deepcopy(case_input),
        },
        "expected": copy.deepcopy(case["expected"]),
        "failure_state": copy.deepcopy(case["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(case["observed_outcome"]),
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_unique_sys_modules_registration_and_no_unexpected_init() -> None:
    """Register parent modules under unique uad_e02_wp12_t02_st01_* keys pre-exec."""
    keys = (T01_SYS_MODULE_KEY, T02_SYS_MODULE_KEY)
    assert len(set(keys)) == len(keys)
    for key in keys:
        assert key.startswith("uad_e02_wp12_t02_st01_")
        assert key in sys.modules

    assert sys.modules[T01_SYS_MODULE_KEY] is sv
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(sv.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "MAX_LOG_ENTRIES",
        "SCHEMA_ID",
        "TYPES",
        "VersionRejected",
        "parse_schema_id",
        "Registry",
        "process_queue",
        "run_fixture",
    ):
        assert hasattr(sv, attr), f"missing T01 attribute: {attr}"

    for attr in (
        "test_fixture_metadata_preconditions_and_synthetic_safety",
        "test_boundary_cases_record_separate_evidence_and_non_live_flags",
        "test_negative_controls_detect_weakened_schema_versioning",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute: {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_synthetic_posture_and_three_collections() -> None:
    """Fixture enforces synthetic_only=True, live_pass=False, and three-collection isolation."""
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

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern
    assert not _UNDASHED_HEX_RE.search(raw_text)

    fixture = _load_fixture()
    assert fixture["contract"] == "uad.schema-versioning"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert fixture["synthetic_only"] is True
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["live_operations"] is False
    assert fixture["subtask"] == {"id": "UAD-E02-WP12-T02-ST01", "issue": 320}

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["max_log_entries"] == sv.MAX_LOG_ENTRIES == 16
    assert pre["no_silent_coercion"] is True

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

    three_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_doc

    _, strings = _walk_keys_and_strings(fixture)
    for text_val in strings:
        lower = text_val.lower()
        assert "http://" not in lower, text_val
        assert "https://" not in lower, text_val


# ------------------------------------------------------------------ separated ledger & full replay


def test_every_boundary_case_records_separate_input_expected_and_observed() -> None:
    """Every SV-* boundary case separates input, expected, failure_state, and observed."""
    fixture = _load_fixture()
    by_id = _boundary_cases_by_id(fixture)
    assert tuple(by_id) == ALL_BOUNDARY_IDS

    for case_id in ALL_BOUNDARY_IDS:
        case = by_id[case_id]
        entry = _replay_boundary_case_offline(fixture, case)
        assert entry["synthetic_only"] is True
        assert entry["offline_replay_only"] is True
        assert entry["live_pass"] is False
        assert entry["observed"]["fixture_observed"]["live_pass"] is False
        assert entry["observed"]["fixture_observed"]["telemetry_present"] is False
        assert entry["observed"]["fixture_observed"]["credentials_present"] is False
        assert entry["observed"]["replayed"]["live_pass"] is False
        assert entry["input"] is not entry["expected"]
        assert entry["expected"] is not entry["observed"]
        assert entry["input"]["payload"] == case["input"]
        assert entry["expected"] == case["expected"]
        assert entry["failure_state"] == case["failure_state"]


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_IDS)
def test_negative_and_boundary_cases_replay_against_contract(case_id: str) -> None:
    """Replay every negative and boundary SV-* case against schema_versioning."""
    fixture = _load_fixture()
    case = _boundary_cases_by_id(fixture)[case_id]
    entry = _replay_boundary_case_offline(fixture, case)
    expected = entry["expected"]
    failure_state = entry["failure_state"]
    fixture_obs = entry["observed"]["fixture_observed"]
    replayed = entry["observed"]["replayed"]

    assert entry["synthetic_only"] is True
    assert entry["live_pass"] is False
    assert case["kind"] in {"negative", "boundary"}

    if case_id == "SV-001-MIXED-QUEUE-NO-LOSS-AND-DEFAULTS":
        assert replayed["accepted"] == expected["accepted"] == fixture_obs["accepted"]
        assert replayed["parked"] == expected["parked"] == fixture_obs["parked"]
        assert (
            replayed["total_envelopes_preserved"]
            == expected["total_envelopes_preserved"]
            == fixture_obs["total_envelopes_preserved"]
        )
        assert replayed["parked_envelopes_unchanged"] is True
        assert failure_state["envelopes_dropped"] == 0
        assert failure_state["parked_envelopes_mutated"] is False
        assert [r for _, r in replayed["parked"]] == failure_state["rejected_reasons"]

        records = replayed["accepted_records"]
        for eid, defaults_map in expected["defaults_applied"].items():
            for field, default_val in defaults_map.items():
                assert records[eid]["record"][field] == default_val
        assert (
            records["e-n-minus-1"]["record"]["converted_from"]
            == "uad.synthetic-sample@1.1.0"
        )
        assert records["e-n-minus-1"]["log_ops"] == ["default"]
        assert records["e-n"]["log_ops"] == []
        assert (
            records["e-n-plus-1"]["record"]["unknown_fields"]
            == expected["unknown_fields_preserved"]["e-n-plus-1"]
        )
        assert records["e-n-plus-1"]["log_ops"] == ["preserved_unknown_field", "default"]

    elif case_id == "SV-003-ROLLBACK-READER-N-MINUS-1-PRESERVES-UNKNOWN-FIELDS":
        assert replayed["accepted"] == expected["accepted"] == fixture_obs["accepted"]
        assert replayed["parked"] == expected["parked"] == fixture_obs["parked"] == []
        rec = replayed["accepted_records"]["e-n"]["record"]
        assert rec["unknown_fields"] == expected["unknown_fields"]["e-n"]
        assert rec["converted_from"] == "uad.synthetic-sample@1.2.0"
        assert replayed["accepted_records"]["e-n"]["log_ops"] == expected["log_ops"]
        assert failure_state["newer_fields_dropped"] is False
        assert fixture_obs["unknown_fields_preserved"] is True

    elif case_id == "SV-004-ENVELOPE-V1-TO-V2-INCOMPATIBLE-NO-TENANT-INVENTED":
        assert replayed["accepted"] == expected["accepted"] == fixture_obs["accepted"] == []
        assert replayed["parked"] == expected["parked"] == fixture_obs["parked"]
        parked_env = replayed["parked_envelopes"]["env-v1"]
        assert parked_env == fixture["envelopes"]["env-v1"]
        assert "tenant_id" not in parked_env["payload"]
        assert expected["tenant_invented"] is False
        assert fixture_obs["tenant_invented"] is False
        assert failure_state["rejected"] is True
        assert failure_state["reason"] == "incompatible_version"
        assert failure_state["envelope_preserved_unchanged"] is True

    elif case_id == "SV-005-WRITER-WINDOWS-ALLOWED-RETIRED-AND-UNKNOWN":
        assert replayed["outcomes"] == expected["outcomes"] == fixture_obs["outcomes"]
        assert failure_state["expired_or_unknown_writes_blocked"] is True

    elif case_id == "SV-006-NO-SILENT-TYPE-COERCION":
        assert replayed["accepted"] == expected["accepted"] == fixture_obs["accepted"] == []
        assert replayed["parked"] == expected["parked"] == fixture_obs["parked"]
        assert replayed["parked_envelopes_unchanged"] is True
        assert failure_state["coercion_occurred"] is False
        assert failure_state["reason"] == "type_mismatch"

    elif case_id == "SV-007-BOUNDED-CONVERSION-LOG-LIMIT":
        assert replayed["at_limit"]["accepted"] == expected["at_limit"]["accepted"]
        assert replayed["at_limit"]["parked"] == []
        assert replayed["at_limit"]["log_length"] == expected["at_limit"]["log_length"]
        assert fixture_obs["at_limit_accepted"] is True
        assert replayed["over_limit"]["accepted"] == expected["over_limit"]["accepted"] == []
        assert replayed["over_limit"]["parked"] == expected["over_limit"]["parked"]
        assert replayed["over_limit"]["parked_unchanged"] is True
        assert failure_state["truncated"] is False
        assert (
            failure_state["over_limit_reason"]
            == fixture_obs["over_limit_parked_reason"]
            == "conversion_log_limit"
        )

    elif case_id == "SV-008-WRONG-FAMILY-AND-UNEXPECTED-FIELDS":
        assert replayed["accepted"] == expected["accepted"] == fixture_obs["accepted"] == []
        assert replayed["parked"] == expected["parked"] == fixture_obs["parked"]
        assert replayed["parked_envelopes_unchanged"] is True
        assert failure_state["rejected"] is True
        assert [r for _, r in replayed["parked"]] == failure_state["reasons"]

    elif case_id == "SV-009-STRICT-SEMVER-AND-READER-WINDOW-BOUNDARIES":
        assert replayed["valid_parsed"] == expected["valid_parsed"]
        assert all(
            reason == expected["malformed_reason"]
            for reason in replayed["malformed_reasons"]
        )
        assert (
            replayed["malformed_count_rejected"]
            == fixture_obs["malformed_count_rejected"]
            == len(case["input"]["malformed_schema_ids"])
        )
        assert (
            replayed["reader_window_outcomes"]
            == expected["reader_window_outcomes"]
            == fixture_obs["reader_window_outcomes"]
        )
        assert failure_state["malformed_rejected"] is True
        assert failure_state["retired_reader_window_rejected_at_end"] is True

    elif case_id == "SV-010-UNSUPPORTED-PLATFORM-PERMISSION-AND-OPT-IN-BOUNDARY":
        assert replayed["status"] == expected["status"] == fixture_obs["status"] == "refused"
        assert replayed["reasons"] == expected["reasons"]
        assert replayed["platform_supported"] is False
        assert fixture_obs["platform_identified"] == case["input"]["platform"]
        assert (
            fixture_obs["permission_identified"] == case["input"]["permission_state"]
        )
        assert replayed["unit_records_schema"] == expected["unit_records_schema"] == "user_data"
        assert replayed["catalog_mutation"] is expected["catalog_mutation"] is False
        assert failure_state["live_operation_attempted"] is False
        assert failure_state["silent_catalog_write"] is False
        assert failure_state["compute_started_without_opt_in"] is False

    else:
        raise AssertionError(f"Unexpected case_id: {case_id!r}")


def test_positive_major2_converter_replay_and_legacy_t01_cases() -> None:
    """Replay SV-002 positive major-2 conversion and all 7 legacy T01 fixture cases."""
    fixture = _load_fixture()
    sv002 = _boundary_cases_by_id(fixture)["SV-002-REPLAY-PARKED-AFTER-MAJOR-2-CONVERTER"]
    entry = _replay_boundary_case_offline(fixture, sv002)
    replayed = entry["observed"]["replayed"]
    assert entry["live_pass"] is False
    assert replayed["accepted"] == entry["expected"]["accepted"] == entry["observed"]["fixture_observed"]["accepted"]
    assert replayed["parked"] == entry["expected"]["parked"] == entry["observed"]["fixture_observed"]["parked"] == []
    for eid, expected_rec in entry["expected"]["converted_records"].items():
        actual = replayed["accepted_records"][eid]
        assert actual["record"]["device_label"] == expected_rec["device_label"]
        assert actual["record"]["converted_from"] == expected_rec["converted_from"]
        if "quality" in expected_rec:
            assert actual["record"]["quality"] == expected_rec["quality"]
        assert actual["log_ops"] == expected_rec["log_ops"]

    # Verify T01 run_fixture passes cleanly offline on the unmodified fixture.
    with _offline_guard():
        assert sv.run_fixture(FIXTURE_PATH) == []

    # Verify all 3 write legacy cases directly against Registry.check_write.
    legacy = _legacy_cases_by_name(fixture)
    for write_name in (
        "writer-may-emit-current-version",
        "writer-past-its-window-refused",
        "writer-unknown-version-refused",
    ):
        case = legacy[write_name]
        reg = sv.Registry(fixture["registries"][case["registry"]])
        try:
            reg.check_write(case["schema_id"], case["at"])
            observed = "allowed"
        except sv.VersionRejected as exc:
            observed = exc.reason
        assert observed == case["expect"]


# ------------------------------------------------------------------ boundary & negative controls


def test_window_edges_type_guards_and_unknown_major_boundaries() -> None:
    """Half-open window bounds, numeric/boolean strictness, and unknown-version boundaries."""
    fixture = _load_fixture()
    reg = sv.Registry(fixture["registries"]["reader-knows-n-1-and-n"])

    # Writer window [2026-01-01T00:00:00+00:00, 2026-05-01T00:00:00+00:00) on 1.1.0.
    with pytest.raises(sv.VersionRejected) as before_start:
        reg.check_write("uad.synthetic-sample@1.1.0", "2025-12-31T23:59:59+00:00")
    assert before_start.value.reason == "outside_writer_window"
    reg.check_write("uad.synthetic-sample@1.1.0", "2026-01-01T00:00:00+00:00")
    reg.check_write("uad.synthetic-sample@1.1.0", "2026-04-30T23:59:59+00:00")
    with pytest.raises(sv.VersionRejected) as at_end:
        reg.check_write("uad.synthetic-sample@1.1.0", "2026-05-01T00:00:00+00:00")
    assert at_end.value.reason == "outside_writer_window"

    # Reader window before start on 1.0.0 -> outside_reader_window.
    retired_env = copy.deepcopy(fixture["envelopes"]["e-retired"])
    res_before_read = sv.process_queue(
        [retired_env], reg, "uad.synthetic-sample@1.2.0", "2025-05-31T23:59:59+00:00"
    )
    assert res_before_read["accepted"] == []
    assert res_before_read["parked"][0]["reason"] == "outside_reader_window"

    # _type_ok rejects booleans for both integer and number, and rejects null for all types.
    assert sv._type_ok(True, "integer") is False
    assert sv._type_ok(False, "number") is False
    assert sv._type_ok(None, "string") is False
    assert sv._type_ok(8, "integer") is True
    assert sv._type_ok(8.5, "number") is True

    # Unregistered major-3 version on major-1 reader fails closed as incompatible_version.
    future_major = {
        "envelope_id": "e-synth-major-3",
        "payload": {
            "schema_version": "uad.synthetic-sample@3.0.0",
            "sample_id": "synth-s-30",
            "value": 1,
        },
    }
    res_major3 = sv.process_queue(
        [future_major], reg, "uad.synthetic-sample@1.2.0", "2026-06-15T00:00:00+00:00"
    )
    assert res_major3["accepted"] == []
    assert res_major3["parked"] == [
        {
            "envelope_id": "e-synth-major-3",
            "reason": "incompatible_version",
            "envelope": future_major,
        }
    ]


def test_negative_controls_catch_weakened_contract_invariants() -> None:
    """Mutated contract behaviors (lossy queue, coercion, dropped unknown_fields, window) must fail."""
    orig_process_queue = sv.process_queue
    try:
        def lossy_queue(queue: list[dict[str, Any]], reg: Any, reader_id: str, at: str) -> dict[str, Any]:
            result = orig_process_queue(queue, reg, reader_id, at)
            result["parked"] = []
            return result

        sv.process_queue = lossy_queue
        failures = sv.run_fixture(FIXTURE_PATH)
        assert any("envelopes lost" in msg for msg in failures)
    finally:
        sv.process_queue = orig_process_queue

    orig_type_ok = sv._type_ok
    try:
        sv._type_ok = (
            lambda value, name: True if value == "8" else orig_type_ok(value, name)
        )
        failures = sv.run_fixture(FIXTURE_PATH)
        assert any("reader-n-processes-mixed-queue" in msg for msg in failures)
    finally:
        sv._type_ok = orig_type_ok

    orig_read = sv.Registry.read
    try:
        def drop_unknown(
            self: Any, record: dict[str, Any], reader_id: str, at: str
        ) -> tuple[dict[str, Any], list[Any]]:
            data, log = orig_read(self, record, reader_id, at)
            data.pop("unknown_fields", None)
            return data, log

        sv.Registry.read = drop_unknown
        failures = sv.run_fixture(FIXTURE_PATH)
        assert any("rollback-reader" in msg for msg in failures)
    finally:
        sv.Registry.read = orig_read

    orig_in_window = sv._in_window
    try:
        sv._in_window = lambda window, at: True
        failures = sv.run_fixture(FIXTURE_PATH)
        assert any("writer-past-its-window-refused" in msg for msg in failures)
    finally:
        sv._in_window = orig_in_window


def test_deterministic_replay_and_fixture_immutability() -> None:
    """Repeated offline replay yields identical outputs and leaves the fixture untouched."""
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    by_id = _boundary_cases_by_id(fixture)

    first = [_replay_boundary_case_offline(fixture, by_id[cid]) for cid in ALL_BOUNDARY_IDS]
    second = [_replay_boundary_case_offline(fixture, by_id[cid]) for cid in ALL_BOUNDARY_IDS]
    assert first == second
    assert fixture == snapshot


def test_no_network_imports_in_this_test_file() -> None:
    """This test file remains 100% offline with zero HTTP/network client imports."""
    content = Path(__file__).read_text(encoding="utf-8")
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("urllib", "requests", "httpx", "http.client", "aiohttp"):
                assert banned not in stripped, stripped
