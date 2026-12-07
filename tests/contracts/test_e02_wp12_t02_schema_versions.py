"""Offline contract tests for UAD-E02-WP12-T02 (#256) and UAD-E02-WP12-T02-ST01 (#320).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/schema-versions.json` against the schema versioning
contract (`packages/uad_schema_versioning/schema_versioning.py` and
`docs/planning/e02/schema-versions.md`):
- Preserved T01 metadata, registries (3), envelopes (10), and all 7 core cases
- Reject unknown/incompatible versions (`incompatible_version`, `unknown_version`,
  `outside_reader_window`, `malformed_schema_id`, `type_mismatch`,
  `missing_required_field`) without losing or mutating queued envelopes
- Verify known defaults (`quality`) on N-1 and N+1 reads, forward-compatible
  preservation of newer same-major fields in `unknown_fields` (including reader
  rollback to N-1), and replay of parked major-2 envelopes once a declared
  converter (`rename` + `default`) is registered
- Refuse envelope v1 -> v2 conversion (`incompatible_version`) without inventing
  a `tenant_id`
- Enforce writer/reader half-open `[start, end)` windows, no silent type
  coercion (strings, booleans, floats, null), bounded conversion logs
  (`MAX_LOG_ENTRIES == 16`), wrong-family and unexpected-field rejections, and
  strict SemVer 2.0.0 core schema IDs
- Architectural boundaries (PostgreSQL `user_data`, `hardware_catalog`,
  `software_catalog` isolation, preserved source lineage, explicit unverified
  fields, separate compute opt-in) and ST01 separate input/expected/failure/
  observed evidence with explicit non-live unsupported platform/permission
  refusals (`live_pass=False`)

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

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "schema-versions.json"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "schema-versions.md"
MODULE_PATH = ROOT / "packages" / "uad_schema_versioning" / "schema_versioning.py"
PARENT_TEST_PATH = (
    ROOT / "packages" / "uad_schema_versioning" / "tests" / "test_schema_versioning.py"
)
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

_FORBIDDEN_SECRET_PATTERNS = (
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

_UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")


def _load_schema_versioning_module() -> Any:
    """Load parent T01 schema_versioning module with sys.modules registered pre-exec."""
    mod_name = "e02_wp12_t01_schema_versioning"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


sv = _load_schema_versioning_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _boundary_case(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    return next(c for c in fixture["boundary_cases"] if c["case_id"] == case_id)


def _walk_strings(node: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            strings.append(str(key))
            strings.extend(_walk_strings(value))
    elif isinstance(node, list):
        for item in node:
            strings.extend(_walk_strings(item))
    elif isinstance(node, str):
        strings.append(node)
    return strings


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unexpected_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_DOC_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["contract"] == "uad.schema-versioning"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert fixture["fixture_id"] == "schema-versions.v1"
    assert fixture["work_item"] == "UAD-E02-WP12-T02"
    assert fixture["issue"] == 256
    assert fixture["parent"] == {"id": "UAD-E02-WP12", "issue": 87}
    assert fixture["subtask"] == {"id": "UAD-E02-WP12-T02-ST01", "issue": 320}
    assert fixture["synthetic_only"] is True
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
    assert pre["max_log_entries"] == sv.MAX_LOG_ENTRIES == 16
    assert pre["schema_id_grammar"] == "<family>@<major>.<minor>.<patch>"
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

    unsupported = pre["unsupported_platforms_or_permissions"]
    assert unsupported["live_registry_or_database_sync"] == "unsupported_offline_only"
    assert "plan9" in unsupported["unsupported_platform"]
    assert "permission_denied" in unsupported["denied_registry_mutation_permission"]
    assert "incompatible_version" in unsupported["unknown_incompatible_major_without_converter"]
    assert "no_tenant_invented" in unsupported["envelope_v1_to_v2_without_tenant_id"]
    assert "type_mismatch" in unsupported["silent_type_coercion"]
    assert "conversion_log_limit" in unsupported["conversion_log_overflow"]
    assert "separate_opt_in" in unsupported["compute_participation_without_separate_opt_in"]

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_PATTERNS:
        assert marker not in raw_text, marker
    assert not _UNDASHED_HEX_RE.search(raw_text)
    assert not re.search(
        r"(password|passwd|api_key|client_secret|private_key)\s*[:=]\s*\S+",
        raw_text,
        re.IGNORECASE,
    )
    for text_val in _walk_strings(fixture):
        lower = text_val.lower()
        assert "http://" not in lower, text_val
        assert "https://" not in lower, text_val


# ------------------------------------------------------------------ T01 preservation & doc sync


def test_t01_cases_registries_envelopes_and_docs_preserved() -> None:
    fixture = _load_fixture()
    assert list(fixture["registries"]) == [
        "reader-knows-n-1-and-n",
        "reader-knows-major-2",
        "envelope-v1-and-v2",
    ]
    assert len(fixture["envelopes"]) == 10
    assert [c["name"] for c in fixture["cases"]] == [
        "reader-n-processes-mixed-queue",
        "replay-parked-after-registry-learns-major-2",
        "rollback-reader-to-n-minus-1-preserves-newer-fields",
        "envelope-v1-cannot-become-v2",
        "writer-may-emit-current-version",
        "writer-past-its-window-refused",
        "writer-unknown-version-refused",
    ]
    assert sv.run_fixture(FIXTURE_PATH) == []

    doc = DOC_PATH.read_text(encoding="utf-8")
    for required_ref in (
        "reader-n-processes-mixed-queue",
        "rollback-reader-to-n-minus-1-preserves-newer-fields",
        "replay-parked-after-registry-learns-major-2",
        "tests/fixtures/planning/e02/schema-versions.json",
    ):
        assert required_ref in doc, required_ref


def test_boundary_cases_record_separate_evidence_and_non_live_flags() -> None:
    fixture = _load_fixture()
    cases = fixture["boundary_cases"]
    assert len(cases) == 10
    expected_ids = [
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
    ]
    assert [c["case_id"] for c in cases] == expected_ids

    required_sections = ("preconditions", "input", "expected", "failure_state", "observed_outcome")
    for case in cases:
        assert case["kind"] in {"positive", "negative", "boundary"}
        for section in required_sections:
            assert isinstance(case[section], dict) and case[section], (case["case_id"], section)
        observed = case["observed_outcome"]
        assert observed["live_pass"] is False, case["case_id"]
        assert observed["telemetry_present"] is False, case["case_id"]
        assert observed["credentials_present"] is False, case["case_id"]


# ------------------------------------------------------------------ T02 positive, negative & boundary replay


def test_sv_001_mixed_queue_rejects_incompatible_without_loss_and_applies_defaults() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SV-001-MIXED-QUEUE-NO-LOSS-AND-DEFAULTS")
    pre = case["preconditions"]
    reg = sv.Registry(fixture["registries"][pre["registry"]])
    queue = [copy.deepcopy(fixture["envelopes"][eid]) for eid in case["input"]["queue"]]
    snapshot_before = copy.deepcopy(queue)

    result = sv.process_queue(queue, reg, pre["reader"], pre["at"])
    assert queue == snapshot_before

    accepted_ids = [item["envelope_id"] for item in result["accepted"]]
    parked_pairs = [[item["envelope_id"], item["reason"]] for item in result["parked"]]
    assert accepted_ids == case["expected"]["accepted"] == case["observed_outcome"]["accepted"]
    assert parked_pairs == case["expected"]["parked"] == case["observed_outcome"]["parked"]
    assert len(result["accepted"]) + len(result["parked"]) == case["expected"]["total_envelopes_preserved"]
    assert case["failure_state"]["envelopes_dropped"] == 0

    for parked in result["parked"]:
        assert parked["envelope"] == fixture["envelopes"][parked["envelope_id"]]

    by_id = {item["envelope_id"]: item for item in result["accepted"]}
    for eid, expected_defaults in case["expected"]["defaults_applied"].items():
        for field, default_val in expected_defaults.items():
            assert by_id[eid]["record"][field] == default_val
    assert by_id["e-n-minus-1"]["record"]["converted_from"] == "uad.synthetic-sample@1.1.0"
    assert [e["op"] for e in by_id["e-n-minus-1"]["log"]] == ["default"]
    assert by_id["e-n"]["log"] == []
    assert by_id["e-n-plus-1"]["record"]["unknown_fields"] == case["expected"]["unknown_fields_preserved"]["e-n-plus-1"]
    assert [e["op"] for e in by_id["e-n-plus-1"]["log"]] == ["preserved_unknown_field", "default"]


def test_sv_002_replay_parked_after_registry_learns_major_2() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SV-002-REPLAY-PARKED-AFTER-MAJOR-2-CONVERTER")
    pre = case["preconditions"]
    reg = sv.Registry(fixture["registries"][pre["registry"]])
    queue = [copy.deepcopy(fixture["envelopes"][eid]) for eid in case["input"]["queue"]]

    result = sv.process_queue(queue, reg, pre["reader"], pre["at"])
    assert [item["envelope_id"] for item in result["accepted"]] == case["expected"]["accepted"]
    assert result["parked"] == case["expected"]["parked"] == []

    by_id = {item["envelope_id"]: item for item in result["accepted"]}
    for eid, expected_rec in case["expected"]["converted_records"].items():
        actual_rec = by_id[eid]["record"]
        assert actual_rec["device_label"] == expected_rec["device_label"]
        assert actual_rec["converted_from"] == expected_rec["converted_from"]
        if "quality" in expected_rec:
            assert actual_rec["quality"] == expected_rec["quality"]
        assert [e["op"] for e in by_id[eid]["log"]] == expected_rec["log_ops"]


def test_sv_003_rollback_reader_to_n_minus_1_preserves_unknown_fields() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SV-003-ROLLBACK-READER-N-MINUS-1-PRESERVES-UNKNOWN-FIELDS")
    pre = case["preconditions"]
    reg = sv.Registry(fixture["registries"][pre["registry"]])
    queue = [copy.deepcopy(fixture["envelopes"][eid]) for eid in case["input"]["queue"]]

    result = sv.process_queue(queue, reg, pre["reader"], pre["at"])
    assert [item["envelope_id"] for item in result["accepted"]] == case["expected"]["accepted"]
    assert result["parked"] == []

    rec = result["accepted"][0]["record"]
    assert rec["unknown_fields"] == case["expected"]["unknown_fields"]["e-n"]
    assert rec["converted_from"] == "uad.synthetic-sample@1.2.0"
    assert [e["op"] for e in result["accepted"][0]["log"]] == case["expected"]["log_ops"]
    assert case["failure_state"]["newer_fields_dropped"] is False


def test_sv_004_envelope_v1_to_v2_incompatible_without_inventing_tenant() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SV-004-ENVELOPE-V1-TO-V2-INCOMPATIBLE-NO-TENANT-INVENTED")
    pre = case["preconditions"]
    reg = sv.Registry(fixture["registries"][pre["registry"]])
    queue = [copy.deepcopy(fixture["envelopes"][eid]) for eid in case["input"]["queue"]]

    result = sv.process_queue(queue, reg, pre["reader"], pre["at"])
    assert result["accepted"] == case["expected"]["accepted"] == []
    assert [[p["envelope_id"], p["reason"]] for p in result["parked"]] == case["expected"]["parked"]
    assert result["parked"][0]["envelope"] == fixture["envelopes"]["env-v1"]
    assert "tenant_id" not in result["parked"][0]["envelope"]["payload"]
    assert case["expected"]["tenant_invented"] is False


def test_sv_005_writer_windows_and_boundary_timestamps() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SV-005-WRITER-WINDOWS-ALLOWED-RETIRED-AND-UNKNOWN")
    reg = sv.Registry(fixture["registries"][case["preconditions"]["registry"]])

    outcomes: list[str] = []
    for check in case["input"]["checks"]:
        try:
            reg.check_write(check["schema_id"], check["at"])
            outcomes.append("allowed")
        except sv.VersionRejected as exc:
            outcomes.append(exc.reason)

    assert outcomes == case["expected"]["outcomes"] == case["observed_outcome"]["outcomes"]


def test_sv_006_no_silent_type_coercion() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SV-006-NO-SILENT-TYPE-COERCION")
    pre = case["preconditions"]
    reg = sv.Registry(fixture["registries"][pre["registry"]])
    queue = copy.deepcopy(case["input"]["envelopes"])
    before = copy.deepcopy(queue)

    result = sv.process_queue(queue, reg, pre["reader"], pre["at"])
    assert queue == before
    assert result["accepted"] == []
    assert [[p["envelope_id"], p["reason"]] for p in result["parked"]] == case["expected"]["parked"]
    for idx, parked in enumerate(result["parked"]):
        assert parked["envelope"] == before[idx]
    assert case["failure_state"]["coercion_occurred"] is False


def test_sv_007_bounded_conversion_log_limit() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SV-007-BOUNDED-CONVERSION-LOG-LIMIT")
    pre = case["preconditions"]
    envelope = copy.deepcopy(case["input"]["envelope"])

    # Exactly MAX_LOG_ENTRIES (16) steps -> accepted without truncation.
    at_limit = case["input"]["step_counts"]["at_limit"]
    assert at_limit == sv.MAX_LOG_ENTRIES
    def_ok = copy.deepcopy(fixture["registries"]["reader-knows-major-2"])
    v2_ok = next(v for v in def_ok["versions"] if v["id"] == pre["reader"])
    for i in range(at_limit):
        v2_ok["fields"][f"extra_{i}"] = {"type": "integer", "required": False}
    def_ok["converters"] = [
        {
            "family": "uad.synthetic-sample",
            "from_major": 1,
            "to_major": 2,
            "steps": [{"op": "default", "field": f"extra_{i}", "value": i} for i in range(at_limit)],
        }
    ]
    res_ok = sv.process_queue([copy.deepcopy(envelope)], sv.Registry(def_ok), pre["reader"], pre["at"])
    assert [a["envelope_id"] for a in res_ok["accepted"]] == case["expected"]["at_limit"]["accepted"]
    assert len(res_ok["accepted"][0]["log"]) == case["expected"]["at_limit"]["log_length"]
    assert res_ok["parked"] == []

    # MAX_LOG_ENTRIES + 1 (17) steps -> rejected with conversion_log_limit and parked unchanged.
    over_limit = case["input"]["step_counts"]["over_limit"]
    assert over_limit == sv.MAX_LOG_ENTRIES + 1
    def_over = copy.deepcopy(fixture["registries"]["reader-knows-major-2"])
    v2_over = next(v for v in def_over["versions"] if v["id"] == pre["reader"])
    for i in range(over_limit):
        v2_over["fields"][f"extra_{i}"] = {"type": "integer", "required": False}
    def_over["converters"] = [
        {
            "family": "uad.synthetic-sample",
            "from_major": 1,
            "to_major": 2,
            "steps": [{"op": "default", "field": f"extra_{i}", "value": i} for i in range(over_limit)],
        }
    ]
    res_over = sv.process_queue([copy.deepcopy(envelope)], sv.Registry(def_over), pre["reader"], pre["at"])
    assert res_over["accepted"] == case["expected"]["over_limit"]["accepted"] == []
    assert [[p["envelope_id"], p["reason"]] for p in res_over["parked"]] == case["expected"]["over_limit"]["parked"]
    assert res_over["parked"][0]["envelope"] == envelope


def test_sv_008_wrong_family_and_unexpected_fields_rejected_without_loss() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SV-008-WRONG-FAMILY-AND-UNEXPECTED-FIELDS")
    pre = case["preconditions"]
    reg = sv.Registry(fixture["registries"][pre["registry"]])
    queue = copy.deepcopy(case["input"]["envelopes"])

    result = sv.process_queue(queue, reg, pre["reader"], pre["at"])
    assert result["accepted"] == []
    assert [[p["envelope_id"], p["reason"]] for p in result["parked"]] == case["expected"]["parked"]
    for idx, parked in enumerate(result["parked"]):
        assert parked["envelope"] == queue[idx]


def test_sv_009_strict_semver_and_reader_window_boundaries() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SV-009-STRICT-SEMVER-AND-READER-WINDOW-BOUNDARIES")
    pre = case["preconditions"]
    reg = sv.Registry(fixture["registries"][pre["registry"]])

    family, version = sv.parse_schema_id(case["input"]["valid_schema_id"])
    assert [family, list(version)] == case["expected"]["valid_parsed"]

    rejected_count = 0
    for bad_id in case["input"]["malformed_schema_ids"]:
        try:
            sv.parse_schema_id(bad_id)
        except sv.VersionRejected as exc:
            assert exc.reason == case["expected"]["malformed_reason"]
            rejected_count += 1
        else:
            raise AssertionError(f"malformed schema id unexpectedly accepted: {bad_id!r}")
    assert rejected_count == case["observed_outcome"]["malformed_count_rejected"]

    window_outcomes: list[str] = []
    for check in case["input"]["reader_window_checks"]:
        env = copy.deepcopy(fixture["envelopes"][check["envelope_id"]])
        res = sv.process_queue([env], reg, pre["reader"], check["at"])
        if res["accepted"]:
            window_outcomes.append("accepted")
        else:
            window_outcomes.append(res["parked"][0]["reason"])
    assert window_outcomes == case["expected"]["reader_window_outcomes"]


def test_sv_010_architectural_boundaries_and_unsupported_platform_or_permission() -> None:
    fixture = _load_fixture()
    case = _boundary_case(fixture, "SV-010-UNSUPPORTED-PLATFORM-PERMISSION-AND-OPT-IN-BOUNDARY")
    three_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")

    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_doc
    boundaries = fixture["preconditions"]["collection_boundaries"]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False
    assert case["preconditions"]["live_operations_allowed"] is False
    assert case["preconditions"]["compute_opt_in_granted"] is False
    assert case["input"]["platform"] == "plan9"
    assert case["expected"]["status"] == "refused"
    assert case["expected"]["live_pass"] is False
    assert case["expected"]["unit_records_schema"] == "user_data"
    assert case["expected"]["catalog_mutation"] is False
    assert case["failure_state"]["live_operation_attempted"] is False
    assert case["failure_state"]["silent_catalog_write"] is False
    assert case["failure_state"]["compute_started_without_opt_in"] is False
    assert case["observed_outcome"]["live_pass"] is False

    unsupported = fixture["preconditions"]["unsupported_platforms_or_permissions"]
    for reason in case["expected"]["reasons"]:
        assert reason in unsupported.values()


def test_negative_controls_detect_weakened_schema_versioning() -> None:
    """Dropping parked envelopes, coercing strings, or dropping unknown_fields must fail."""
    original_process_queue = sv.process_queue
    try:
        def lossy_queue(queue: list[dict[str, Any]], reg: Any, reader_id: str, at: str) -> dict[str, Any]:
            result = original_process_queue(queue, reg, reader_id, at)
            result["parked"] = []
            return result

        sv.process_queue = lossy_queue
        failures = sv.run_fixture(FIXTURE_PATH)
        assert any("envelopes lost" in f for f in failures)
    finally:
        sv.process_queue = original_process_queue

    original_type_ok = sv._type_ok
    try:
        sv._type_ok = lambda value, name: True if value == "8" else original_type_ok(value, name)
        failures = sv.run_fixture(FIXTURE_PATH)
        assert any("reader-n-processes-mixed-queue" in f for f in failures)
    finally:
        sv._type_ok = original_type_ok

    original_read = sv.Registry.read
    try:
        def drop_unknown(self: Any, record: dict[str, Any], reader_id: str, at: str) -> tuple[dict[str, Any], list[Any]]:
            data, log = original_read(self, record, reader_id, at)
            data.pop("unknown_fields", None)
            return data, log

        sv.Registry.read = drop_unknown
        failures = sv.run_fixture(FIXTURE_PATH)
        assert any("rollback-reader" in f for f in failures)
    finally:
        sv.Registry.read = original_read
