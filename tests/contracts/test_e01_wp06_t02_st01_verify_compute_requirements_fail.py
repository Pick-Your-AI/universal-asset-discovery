"""Failure and boundary contract replay tests for UAD-E01-WP06-T02-ST01 (#211).

Replays every negative and boundary compute-requirements case in
`tests/fixtures/planning/e01/compute-requirements.json` against the parent T01
contract module (`docs/planning/e01/test_e01_compute_requirements.py`), parent
contract doc (`docs/planning/e01/compute-requirements.md`), and parent T02
contract suite (`tests/contracts/test_e01_wp06_t02_compute_requirements.py`).

Verifies:
- Separate recording of fixture `input`/preconditions, `expected`, and
  `observed` outcomes (`live_pass=False`, `synthetic_only=True`).
- Separate recognition of stale driver state (`unknown` / `stale_driver_state`),
  CPU flags absent from source (`unknown` / `flags_absent_from_source`), and
  unsupported backends (`unsupported_backend`), distinct from explicit
  negative capability states (`negative`).
- Explicit reporting of unsupported platforms/backends, untracked driver
  backends, offline-only probing posture, and passive-discovery opt-in gating
  rather than claiming a live pass.
- Refusal of discovery benchmark launches (`unknown_capability`), missing
  evidence or metric (`invalid_shape`), and unrecognized states (`invalid_state`).
- Three-collections isolation (`user_data` vs `hardware_catalog` and
  `software_catalog`) and preserved source payload lineage.

Python 3.12+ stdlib + pytest only, 100% offline, zero `__init__.py`.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e01" / "compute-requirements.json"
PARENT_T01_DOC_PATH = ROOT / "docs" / "planning" / "e01" / "compute-requirements.md"
PARENT_T01_MODULE_PATH = ROOT / "docs" / "planning" / "e01" / "test_e01_compute_requirements.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e01_wp06_t02_compute_requirements.py"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

T01_SYS_MODULE_KEY = "uad_e01_wp06_t02_st01_parent_t01_compute_requirements"
T02_SYS_MODULE_KEY = "uad_e01_wp06_t02_st01_parent_t02_compute_requirements"

POSITIVE_CASE_IDS = (
    "CR-001-ISA-SUPPORT-POSITIVE",
    "CR-002-OS-DRIVER-VISIBILITY-FRESH-POSITIVE",
    "CR-003-OPERATIONAL-CAPACITY-POSITIVE",
    "CR-004-OPERATIONAL-CAPACITY-NEGATIVE",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "CR-005-STALE-DRIVER-AGED-EVIDENCE",
    "CR-006-STALE-DRIVER-BEHIND-LATEST",
    "CR-007-FRESHNESS-WINDOW-BOUNDARY-EXACT",
    "CR-008-DRIVER-UNTRACKED-BACKEND-UNKNOWN",
    "CR-009-CPU-FLAGS-ABSENT-FROM-SOURCE",
    "CR-010-UNSUPPORTED-BACKEND-SEPARATE",
    "CR-011-ACTIVE-BENCHMARKING-ALWAYS-NEGATIVE",
    "CR-012-LAUNCH-OPERATIONS-REFUSED",
    "CR-013-MISSING-EVIDENCE-OR-METRIC-REFUSED",
    "CR-014-INVALID-STATE-REFUSED",
    "CR-015-PASSIVE-OPT-IN-GATE",
)

_FORBIDDEN_SECRET_MARKERS = (
    "BEGIN PRIVATE KEY",
    "ghp_",
    "github_pat_",
    "AKIA",
    "AIza",
    "xoxb-",
    "sk_live_",
)
_FORBIDDEN_TELEMETRY_KEYS = frozenset(
    {
        "serial_number",
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
        "device_uuid",
        "device_id",
        "token",
        "access_token",
        "auth_token",
        "password",
        "client_secret",
        "api_key",
        "private_key",
    }
)
_BANNED_NETWORK_MODULES = ("socket", "urllib", "requests", "httpx", "http.client", "aiohttp")


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith("uad_e01_wp06_t02_st01_")
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_SYS_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["cases"]}


def _records_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {rec["case_id"]: rec for rec in fixture["acceptance_evidence"]["case_records"]}


def _collect_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_k, sub_s = _collect_keys_and_strings(value)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, list):
        for item in node:
            sub_k, sub_s = _collect_keys_and_strings(item)
            keys.update(sub_k)
            strings.extend(sub_s)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _replay_compute_case(
    fixture: dict[str, Any],
    case: dict[str, Any],
    evidence_record: dict[str, Any],
) -> dict[str, Any]:
    """Replay one case via T01 CapabilityClassifier/recognize_driver_state."""
    case_copy = copy.deepcopy(case)
    record_copy = copy.deepcopy(evidence_record)
    classifier = PARENT_T01.CapabilityClassifier()

    if "operations" in case_copy:
        batch_outputs = [classifier.classify(op) for op in case_copy["operations"]]
        first = batch_outputs[0]
        assert all(out == first for out in batch_outputs), case_copy["case_id"]
        replayed_outcome = dict(first)
        batch_count = len(batch_outputs)
    elif "observations" in case_copy:
        batch_outputs = [classifier.classify(obs) for obs in case_copy["observations"]]
        first = batch_outputs[0]
        assert all(out == first for out in batch_outputs), case_copy["case_id"]
        replayed_outcome = dict(first)
        batch_count = len(batch_outputs)
    else:
        replayed_outcome = dict(classifier.classify(case_copy["observation"]))
        batch_count = 1

    if "driver_check" in case_copy:
        dc = case_copy["driver_check"]
        replayed_outcome["driver_state"] = PARENT_T01.recognize_driver_state(
            dc["driver_version"],
            dc["backend"],
            dc["evidence_age_days"],
        )

    preconditions = case_copy.get("preconditions", {})
    if "compute_participation_opt_in" in preconditions and "compute_participation_allowed" in case_copy["expected"]:
        replayed_outcome["compute_participation_allowed"] = bool(
            preconditions["compute_participation_opt_in"]
            and replayed_outcome.get("disposition") == "accepted"
            and replayed_outcome.get("state") != "negative"
        )

    input_payload: dict[str, Any] = {
        "collection": case_copy["collection"],
        "input_preconditions": copy.deepcopy(record_copy["input_preconditions"]),
    }
    for field in ("observation", "observations", "operations", "driver_check", "preconditions"):
        if field in case_copy:
            input_payload[field] = copy.deepcopy(case_copy[field])

    return {
        "case_id": case_copy["case_id"],
        "kind": case_copy["kind"],
        "classification": record_copy["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "synthetic_replay_only": bool(fixture["acceptance_evidence"]["synthetic_replay_only"]),
        "live_pass": bool(record_copy["observed_outcome"]["live_pass"]),
        "batch_count": batch_count,
        "input": input_payload,
        "expected": copy.deepcopy(case_copy["expected"]),
        "observed": {
            "fixture_observed": copy.deepcopy(record_copy["observed_outcome"]),
            "replayed": replayed_outcome,
        },
    }


# ------------------------------------------------------------------ structural & safety


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e01_wp06_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e01_wp06_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "SUPPORTED_BACKENDS",
        "FRESHNESS_WINDOW_DAYS",
        "LATEST_DRIVER",
        "CapabilityClassifier",
        "recognize_driver_state",
        "load_rows",
    ):
        assert hasattr(PARENT_T01, attr), f"missing T01 attribute {attr}"
    for attr in (
        "test_acceptance_evidence_records_input_expected_observed_separately",
        "test_stale_driver_absent_flags_and_unsupported_backend_recognized_separately",
    ):
        assert hasattr(PARENT_T02, attr), f"missing T02 attribute {attr}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e01",
        ROOT / "docs" / "planning" / "e01",
        ROOT / "docs",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_offline_posture_collection_boundary_and_t01_alignment() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "compute-requirements.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E01-WP06-T02"
    assert fixture["issue"] == 187
    assert fixture["subtask"] == {"id": "UAD-E01-WP06-T02-ST01", "issue": 211}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["credentials_present"] is False
    assert fixture["live_operations"] is False

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E01-WP06-T02-ST01"
    assert evidence["issue"] == 211
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for marker in _FORBIDDEN_SECRET_MARKERS:
        assert marker not in raw, marker
    assert not re.search(
        r"(password|passwd|secret|client_secret|api_key|access_token)\s*[:=]\s*\S+",
        raw,
        re.IGNORECASE,
    )
    keys, strings = _collect_keys_and_strings(fixture)
    assert keys.isdisjoint(_FORBIDDEN_TELEMETRY_KEYS), keys & _FORBIDDEN_TELEMETRY_KEYS
    for text_val in strings:
        lowered = text_val.lower()
        assert "http://" not in lowered and "https://" not in lowered, text_val

    boundary = fixture["collection_boundary"]
    assert boundary["passive_discovery_opt_in_required_for_compute"] is True
    tc_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8").lower()
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in boundary
        assert schema_name in tc_doc

    compute_doc = PARENT_T01_DOC_PATH.read_text(encoding="utf-8").lower()
    for phrase in (
        "isa-support",
        "os-driver-visibility",
        "operational-capacity",
        "active-benchmarking",
        "stale driver state",
        "flags-absent-from-source",
        "unsupported-backend",
    ):
        assert phrase in compute_doc, phrase

    assert set(fixture["supported_backends"]) == set(PARENT_T01.SUPPORTED_BACKENDS)
    assert fixture["freshness_window_days"] == PARENT_T01.FRESHNESS_WINDOW_DAYS
    assert fixture["latest_driver_versions"] == PARENT_T01.LATEST_DRIVER


def test_negative_and_boundary_cases_record_separate_input_expected_and_observed() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    records = _records_by_id(fixture)

    assert set(POSITIVE_CASE_IDS) | set(NEGATIVE_AND_BOUNDARY_CASE_IDS) == set(cases)
    assert set(records) == set(cases)

    neg_or_boundary_ids = tuple(
        case["case_id"]
        for case in fixture["cases"]
        if case["kind"] in {"negative", "boundary"}
    )
    assert neg_or_boundary_ids == NEGATIVE_AND_BOUNDARY_CASE_IDS

    for case_id in NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        record = records[case_id]
        assert case["collection"] == "user_data", case_id
        assert record["classification"] == case["kind"], case_id
        assert isinstance(record["input_preconditions"], dict) and record["input_preconditions"]
        assert isinstance(case["expected"], dict) and case["expected"]
        assert isinstance(record["expected_outcome"], dict) and record["expected_outcome"]
        assert isinstance(record["observed_outcome"], dict) and record["observed_outcome"]
        assert case["expected"] == record["expected_outcome"], case_id
        assert record["expected_outcome"] is not record["observed_outcome"], case_id
        assert record["observed_outcome"]["live_pass"] is False, case_id
        assert record["observed_outcome"]["telemetry_present"] is False, case_id
        assert record["observed_outcome"]["credentials_present"] is False, case_id


# ------------------------------------------------------------------ full negative & boundary replay


@pytest.mark.parametrize("case_id", NEGATIVE_AND_BOUNDARY_CASE_IDS)
def test_replay_negative_and_boundary_case_against_real_contract(case_id: str) -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture)[case_id]
    evidence_record = _records_by_id(fixture)[case_id]

    record = _replay_compute_case(fixture, case, evidence_record)

    assert record["synthetic_only"] is True
    assert record["synthetic_replay_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert fixture_observed["live_pass"] is False
    assert fixture_observed["telemetry_present"] is False
    assert fixture_observed["credentials_present"] is False

    for key, expected_val in expected.items():
        assert replayed[key] == expected_val, (case_id, key)
        assert fixture_observed[key] == expected_val, (case_id, key)

    # Mutating observed copies must never alter expected or fixture expectations.
    observed_probe = copy.deepcopy(record["observed"])
    observed_probe["fixture_observed"]["live_pass"] = True
    observed_probe["replayed"]["state"] = "mutated"
    assert record["expected"] == case["expected"]


# ------------------------------------------------------------------ targeted failure & boundary checks


def test_stale_driver_absent_flags_unsupported_backend_and_negative_stay_distinct() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    records = _records_by_id(fixture)

    stale_aged = _replay_compute_case(
        fixture,
        cases["CR-005-STALE-DRIVER-AGED-EVIDENCE"],
        records["CR-005-STALE-DRIVER-AGED-EVIDENCE"],
    )
    stale_behind = _replay_compute_case(
        fixture,
        cases["CR-006-STALE-DRIVER-BEHIND-LATEST"],
        records["CR-006-STALE-DRIVER-BEHIND-LATEST"],
    )
    absent_flags = _replay_compute_case(
        fixture,
        cases["CR-009-CPU-FLAGS-ABSENT-FROM-SOURCE"],
        records["CR-009-CPU-FLAGS-ABSENT-FROM-SOURCE"],
    )
    unsupported = _replay_compute_case(
        fixture,
        cases["CR-010-UNSUPPORTED-BACKEND-SEPARATE"],
        records["CR-010-UNSUPPORTED-BACKEND-SEPARATE"],
    )
    explicit_negative = _replay_compute_case(
        fixture,
        cases["CR-004-OPERATIONAL-CAPACITY-NEGATIVE"],
        records["CR-004-OPERATIONAL-CAPACITY-NEGATIVE"],
    )

    assert stale_aged["observed"]["replayed"] == {
        "disposition": "accepted",
        "reason": "ok",
        "state": "unknown",
        "sub_state": "stale_driver_state",
        "driver_state": "stale_driver_state",
    }
    assert stale_behind["observed"]["replayed"] == {
        "disposition": "accepted",
        "reason": "ok",
        "state": "unknown",
        "sub_state": "stale_driver_state",
        "driver_state": "stale_driver_state",
    }
    assert absent_flags["observed"]["replayed"] == {
        "disposition": "accepted",
        "reason": "ok",
        "state": "unknown",
        "sub_state": "flags_absent_from_source",
    }
    assert unsupported["observed"]["replayed"] == {
        "disposition": "accepted",
        "reason": "ok",
        "state": "unsupported_backend",
    }
    assert explicit_negative["observed"]["replayed"] == {
        "disposition": "accepted",
        "reason": "ok",
        "state": "negative",
    }

    distinct = fixture["acceptance_evidence"]["distinct_failure_states"]
    assert distinct["stale_driver_state"] == {
        "state": stale_aged["observed"]["replayed"]["state"],
        "sub_state": stale_aged["observed"]["replayed"]["sub_state"],
    }
    assert distinct["flags_absent_from_source"] == {
        "state": absent_flags["observed"]["replayed"]["state"],
        "sub_state": absent_flags["observed"]["replayed"]["sub_state"],
    }
    assert distinct["unsupported_backend"] == {
        "state": unsupported["observed"]["replayed"]["state"],
    }

    signatures = {
        (res["state"], res.get("sub_state"))
        for res in (
            stale_aged["observed"]["replayed"],
            absent_flags["observed"]["replayed"],
            unsupported["observed"]["replayed"],
            explicit_negative["observed"]["replayed"],
        )
    }
    assert len(signatures) == 4, signatures


def test_driver_freshness_window_and_untracked_backend_boundaries() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    records = _records_by_id(fixture)

    exact_30 = _replay_compute_case(
        fixture,
        cases["CR-007-FRESHNESS-WINDOW-BOUNDARY-EXACT"],
        records["CR-007-FRESHNESS-WINDOW-BOUNDARY-EXACT"],
    )
    assert exact_30["observed"]["replayed"]["driver_state"] == "positive"
    assert exact_30["observed"]["replayed"]["state"] == "positive"

    untracked = _replay_compute_case(
        fixture,
        cases["CR-008-DRIVER-UNTRACKED-BACKEND-UNKNOWN"],
        records["CR-008-DRIVER-UNTRACKED-BACKEND-UNKNOWN"],
    )
    assert untracked["observed"]["replayed"]["driver_state"] == "unknown"
    assert untracked["observed"]["replayed"]["state"] == "unknown"
    assert "sub_state" not in untracked["observed"]["replayed"]

    # Boundary probes around freshness window (30 vs 31 days) and older tracked versions.
    assert PARENT_T01.recognize_driver_state("570.0", "cuda", 30) == "positive"
    assert PARENT_T01.recognize_driver_state("570.0", "cuda", 31) == "stale_driver_state"
    assert PARENT_T01.recognize_driver_state("3.1", "metal", 1) == "stale_driver_state"
    assert PARENT_T01.recognize_driver_state("2.9", "opencl", 1) == "stale_driver_state"
    for untracked_backend in fixture["acceptance_evidence"]["unsupported_platforms_or_permissions"][
        "untracked_driver_backends"
    ]:
        assert untracked_backend in PARENT_T01.SUPPORTED_BACKENDS
        assert untracked_backend not in PARENT_T01.LATEST_DRIVER
        assert PARENT_T01.recognize_driver_state("1.0", untracked_backend, 1) == "unknown"


def test_unsupported_backends_disallowed_operations_and_opt_in_gate() -> None:
    fixture = _load_fixture()
    cases = _cases_by_id(fixture)
    records = _records_by_id(fixture)
    classifier = PARENT_T01.CapabilityClassifier()
    unsupported = fixture["acceptance_evidence"]["unsupported_platforms_or_permissions"]

    assert unsupported["live_hardware_probing"] == "unsupported_offline_only"
    assert unsupported["compute_participation_without_opt_in"] == "refused_requires_separate_opt_in"

    for backend in unsupported["unsupported_backends"]:
        assert backend not in PARENT_T01.SUPPORTED_BACKENDS
        probe = copy.deepcopy(cases["CR-010-UNSUPPORTED-BACKEND-SEPARATE"]["observation"])
        probe["backend"] = backend
        assert classifier.classify(probe) == {
            "disposition": "accepted",
            "reason": "ok",
            "state": "unsupported_backend",
        }

    active_bench = _replay_compute_case(
        fixture,
        cases["CR-011-ACTIVE-BENCHMARKING-ALWAYS-NEGATIVE"],
        records["CR-011-ACTIVE-BENCHMARKING-ALWAYS-NEGATIVE"],
    )
    assert active_bench["observed"]["replayed"]["state"] == "negative"

    launch_ops = _replay_compute_case(
        fixture,
        cases["CR-012-LAUNCH-OPERATIONS-REFUSED"],
        records["CR-012-LAUNCH-OPERATIONS-REFUSED"],
    )
    assert launch_ops["batch_count"] == 3
    assert launch_ops["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "unknown_capability",
    }

    missing_shape = _replay_compute_case(
        fixture,
        cases["CR-013-MISSING-EVIDENCE-OR-METRIC-REFUSED"],
        records["CR-013-MISSING-EVIDENCE-OR-METRIC-REFUSED"],
    )
    assert missing_shape["batch_count"] == 3
    assert missing_shape["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "invalid_shape",
    }
    assert classifier.classify(
        {"capability": "isa-support", "state": "positive", "evidence": {}, "metric": {"name": "avx2"}}
    ) == {"disposition": "refused", "reason": "invalid_shape"}
    assert classifier.classify(
        {"capability": "isa-support", "state": "positive", "evidence": {"ref": "x"}, "metric": {}}
    ) == {"disposition": "refused", "reason": "invalid_shape"}

    invalid_state = _replay_compute_case(
        fixture,
        cases["CR-014-INVALID-STATE-REFUSED"],
        records["CR-014-INVALID-STATE-REFUSED"],
    )
    assert invalid_state["observed"]["replayed"] == {
        "disposition": "refused",
        "reason": "invalid_state",
    }
    probe_invalid = copy.deepcopy(cases["CR-014-INVALID-STATE-REFUSED"]["observation"])
    probe_invalid["state"] = "inferred_positive"
    assert classifier.classify(probe_invalid) == {
        "disposition": "refused",
        "reason": "invalid_state",
    }

    opt_in_gate = _replay_compute_case(
        fixture,
        cases["CR-015-PASSIVE-OPT-IN-GATE"],
        records["CR-015-PASSIVE-OPT-IN-GATE"],
    )
    assert opt_in_gate["observed"]["replayed"] == {
        "disposition": "accepted",
        "reason": "ok",
        "state": "negative",
        "compute_participation_allowed": False,
    }


def test_source_lineage_preserved_and_replay_is_deterministic() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    cases = _cases_by_id(fixture)
    records = _records_by_id(fixture)

    for case_id in POSITIVE_CASE_IDS + NEGATIVE_AND_BOUNDARY_CASE_IDS:
        case = cases[case_id]
        assert case["collection"] == "user_data", case_id
        obs = case.get("observation")
        if obs is not None:
            assert str(obs["unit_ref"]).startswith("synthetic-unit-example-"), case_id
            ev = obs["evidence"]
            assert ev["ref"], case_id
            assert str(ev["source_id"]).startswith("synthetic:"), case_id
            assert str(ev["source_record_id"]).startswith("synthetic-rec-"), case_id
            assert ev["observed_at"].endswith("Z"), case_id

    first = [
        _replay_compute_case(fixture, cases[cid], records[cid])
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    second = [
        _replay_compute_case(fixture, cases[cid], records[cid])
        for cid in NEGATIVE_AND_BOUNDARY_CASE_IDS
    ]
    assert first == second
    assert fixture == snapshot


def test_no_banned_network_imports_or_local_paths_in_this_file() -> None:
    text = Path(__file__).read_text(encoding="utf-8")
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in _BANNED_NETWORK_MODULES:
                assert banned not in stripped, stripped
    forbidden_prefixes = ("/" + "Users/", "/" + "home/", "C:" + "\\Users\\")
    for prefix in forbidden_prefixes:
        assert prefix.lower() not in text.lower(), prefix
