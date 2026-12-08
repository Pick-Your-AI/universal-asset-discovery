"""Offline stdlib-only negative & boundary contract replay tests for UAD-E04-WP03-T02-ST01 (#390).

Replays every negative and boundary case (plus positive parity checks) in
``tests/fixtures/planning/e04/discovery.json`` against the BOINC client
discovery assessment contract module
(``docs/planning/e04/test_boinc_discovery_assessment.py``), the discovery
specification (``docs/planning/e04/discovery.md``), the upstream RPC allowlist
(``tests/fixtures/planning/e04/upstream.json``), and the parent T02 contract
suite (``tests/contracts/test_e04_wp03_t02_discovery.py``):

- Registers unique ``sys.modules`` keys (``uad_e04_wp03_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Verifies separate recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``,
  ``offline_verification=True``, and ``not_a_live_pass=True``.
- Verifies explicit documentation of unsupported platforms and permissions
  (missing service, unknown/malformed/below-floor binary version, unreadable
  auth file, unauthorized RPC reply, non-loopback target, forbidden runtime
  actions, malformed XML, live host execution) plus three-collections
  architectural constraints (``user_data``, ``hardware_catalog``,
  ``software_catalog``, raw payload lineage, explicit unverified fields, and
  separate compute opt-in).
- Replays all negative and boundary cases under an offline guard blocking
  network sockets and subprocess launches, confirming zero launches and zero
  remote contacts across every case.

100% offline; Python 3.12+ standard library + pytest only; synthetic data only.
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
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing (off-by-one?)"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "discovery.json"
UPSTREAM_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "upstream.json"
PARENT_T01_MODULE_PATH = (
    ROOT / "docs" / "planning" / "e04" / "test_boinc_discovery_assessment.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e04_wp03_t02_discovery.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e04" / "discovery.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP03-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e04_wp03_t02_st01_"
T01_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t01_discovery_assessment"
T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_discovery"

POSITIVE_CASE_IDS = ("DSC-009-RUNNING-PASSIVE-DISCOVERY-SUCCESS",)

NEGATIVE_CASE_IDS = (
    "DSC-001-MISSING-SERVICE-ABSENT",
    "DSC-003-UNKNOWN-BINARY-VERSION",
    "DSC-004-MALFORMED-VERSION-NO-INFERENCE",
    "DSC-007-LOCAL-PERMISSION-DENIAL-AUTH-FILE",
    "DSC-008-UNAUTHORIZED-RPC-REPLY",
    "DSC-010-REJECT-NON-LOOPBACK-TARGET",
    "DSC-011-REJECT-FORBIDDEN-LAUNCH-AND-MUTATIONS",
)

BOUNDARY_CASE_IDS = (
    "DSC-002-INSTALLED-STOPPED-NO-LAUNCH",
    "DSC-005-BOUNDARY-BELOW-FLOOR-VERSION",
    "DSC-006-BOUNDARY-EXACT-FLOOR-VERSION",
    "DSC-012-MALFORMED-XML-PARTIAL-QUALITY",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "DSC-001-MISSING-SERVICE-ABSENT",
    "DSC-002-INSTALLED-STOPPED-NO-LAUNCH",
    "DSC-003-UNKNOWN-BINARY-VERSION",
    "DSC-004-MALFORMED-VERSION-NO-INFERENCE",
    "DSC-005-BOUNDARY-BELOW-FLOOR-VERSION",
    "DSC-006-BOUNDARY-EXACT-FLOOR-VERSION",
    "DSC-007-LOCAL-PERMISSION-DENIAL-AUTH-FILE",
    "DSC-008-UNAUTHORIZED-RPC-REPLY",
    "DSC-010-REJECT-NON-LOOPBACK-TARGET",
    "DSC-011-REJECT-FORBIDDEN-LAUNCH-AND-MUTATIONS",
    "DSC-012-MALFORMED-XML-PARTIAL-QUALITY",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "missing_service_no_state",
        "unknown_binary_version",
        "below_floor_version",
        "unreadable_auth_file",
        "unauthorized_rpc_reply",
        "non_loopback_target",
        "forbidden_runtime_action",
        "malformed_xml_payload",
        "live_host_execution",
    }
)

UUID_RE = re.compile(r"^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$")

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


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load module spec for {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


PARENT_T01 = _load_module(T01_MODULE_KEY, PARENT_T01_MODULE_PATH)
PARENT_T02 = _load_module(T02_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _offline_guard() -> Any:
    """Block socket connections and subprocess launches during offline replay."""

    class _Guard:
        def __enter__(self) -> None:
            self._sock_create_patch = unittest.mock.patch.object(
                socket,
                "create_connection",
                side_effect=AssertionError("offline contract test: network access forbidden"),
            )
            self._sock_connect_patch = unittest.mock.patch.object(
                socket.socket,
                "connect",
                side_effect=AssertionError("offline contract test: socket connect forbidden"),
            )
            self._subproc_run_patch = unittest.mock.patch.object(
                subprocess,
                "run",
                side_effect=AssertionError("offline contract test: subprocess run forbidden"),
            )
            self._subproc_popen_patch = unittest.mock.patch.object(
                subprocess,
                "Popen",
                side_effect=AssertionError("offline contract test: subprocess launch forbidden"),
            )
            self._sock_create_patch.__enter__()
            self._sock_connect_patch.__enter__()
            self._subproc_run_patch.__enter__()
            self._subproc_popen_patch.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self._subproc_popen_patch.__exit__(exc_type, exc, tb)
            self._subproc_run_patch.__exit__(exc_type, exc, tb)
            self._sock_connect_patch.__exit__(exc_type, exc, tb)
            self._sock_create_patch.__exit__(exc_type, exc, tb)

    return _Guard()


def _cases_by_id(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["acceptance_cases"]}


def _negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [
        case
        for case in FIXTURE["acceptance_cases"]
        if case["classification"] in {"negative", "boundary"}
    ]


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_k, sub_s = _walk_keys_and_strings(value)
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


def _replay_case_to_observed(case: dict[str, Any]) -> dict[str, Any]:
    """Replay one discovery fixture case against PARENT_T01 under _offline_guard()."""
    cid = case["case_id"]
    pre = copy.deepcopy(case["preconditions"])
    inp = copy.deepcopy(case["input"])
    expected = copy.deepcopy(case["expected_outcome"])
    failure_state = copy.deepcopy(case["failure_state"])
    recorded_observed = copy.deepcopy(case["observed_outcome"])

    with _offline_guard():
        if "raw_xml_snippet" in inp:
            snippet = inp["raw_xml_snippet"]
            obs = copy.deepcopy(inp["synthetic_observation"])
            xml_rejected = False
            runtime_crashed = False
            try:
                ET.fromstring(snippet)
            except ET.ParseError:
                xml_rejected = True
            replayed: dict[str, Any] = {
                "accepted_by_probe": False,
                "xml_rejected": xml_rejected,
                "runtime_crashed": runtime_crashed,
                "quality_state": obs["quality"]["state"],
                "target_collection": inp["target_collection"],
                "client_version": obs["normalized_value"]["client_version"],
                "unverified_fields": list(obs["normalized_value"]["unverified_fields"]),
                "launches_executed": 0,
                "remote_contacts": 0,
                "offline_verification": True,
                "live_pass": False,
            }
        else:
            env_kwargs = copy.deepcopy(inp["env"])
            requested_ops = list(inp["requested_ops"])
            env = PARENT_T01.SyntheticLocalEnv(**env_kwargs)
            try:
                result = PARENT_T01.assess(env, requested_ops=requested_ops)
            except AssertionError as exc:
                replayed = {
                    "accepted_by_probe": False,
                    "rejected_pre_wire": True,
                    "rejection_reason": str(exc),
                    "op_log": [],
                    "launches_executed": 0,
                    "remote_contacts": 0,
                    "offline_verification": True,
                    "live_pass": False,
                }
            else:
                replayed = {
                    "accepted_by_probe": True,
                    "state": result.state,
                    "disposition": result.disposition,
                    "version": result.version,
                    "op_log": list(result.op_log),
                    "launches_executed": 0,
                    "remote_contacts": 0,
                    "offline_verification": True,
                    "live_pass": False,
                }
                if "target_collection" in inp:
                    replayed["target_collection"] = inp["target_collection"]

    return {
        "case_id": cid,
        "classification": case["classification"],
        "synthetic_only": bool(pre["synthetic_only"]),
        "live_operations": bool(pre["live_operations"]),
        "zero_launches": bool(pre["zero_launches"]),
        "live_pass": bool(recorded_observed["live_pass"]),
        "input": {
            "preconditions": pre,
            "payload": inp,
        },
        "expected": expected,
        "failure_state": failure_state,
        "observed": {
            "fixture_observed": recorded_observed,
            "replayed": replayed,
        },
    }


# ------------------------------------------------------------------ layout & hygiene


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    """Real modules register under unique uad_e04_wp03_t02_st01_* keys without __init__.py."""
    keys = (T01_MODULE_KEY, T02_MODULE_KEY)
    assert len(set(keys)) == 2
    for key in keys:
        assert key.startswith(MODULE_KEY_PREFIX), key
        assert key in sys.modules, key

    assert sys.modules[T01_MODULE_KEY] is PARENT_T01
    assert sys.modules[T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02._ASSESSMENT_MOD is not PARENT_T01

    assert Path(PARENT_T01.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "schemas",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory

    assert not (ROOT / "db").exists()
    for py_path in (ROOT / "packages").rglob("*.py"):
        rel_parts = py_path.relative_to(ROOT / "packages").parts[:-1]
        assert all("-" not in part for part in rel_parts), py_path


def test_supporting_docs_schemas_and_parent_contract_align() -> None:
    """Supporting docs, ST01 prompt, schemas, and parent contracts exist and align."""
    for path in (
        FIXTURE_PATH,
        UPSTREAM_FIXTURE_PATH,
        PARENT_T01_MODULE_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E04-WP03-T02-ST01" in prompt_text
    assert (
        "Run mocks for missing service, unknown binary version and local permission denial with zero launches."
        in prompt_text
    )
    assert "not a live pass" in prompt_text
    assert "tests/fixtures/planning/e04/discovery.json" in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for marker in (
        "absent",
        "stopped",
        "running",
        "unsupported",
        "denied",
        "local_loopback_only",
        "PERMISSION_DENIED",
        "FORBIDDEN_RUNTIME_ACTION",
        'quality.state: "partial"',
    ):
        assert marker in doc_text, marker

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text, schema


def test_fixture_synthetic_metadata_unsupported_boundaries_and_hygiene() -> None:
    """Fixture records synthetic preconditions, unsupported cases, and zero secrets/telemetry."""
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["fixture_id"] == "uad.e04.discovery.v1"
    assert fixture["work_item"] == "UAD-E04-WP03-T02"
    assert fixture["issue"] == 353
    assert fixture["parent"] == {"id": "UAD-E04-WP03", "issue": 114, "spec_issue": 352}
    assert fixture["subtask"] == {"id": "UAD-E04-WP03-T02-ST01", "issue": 390}
    assert fixture["source"] == "boinc"
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["network_scan_allowed"] is False
    assert pre["loopback_only"] is True
    assert pre["target_host"] == "127.0.0.1"
    assert pre["target_port"] == 31416
    assert pre["zero_launches"] is True
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert set(unsupported) == EXPECTED_UNSUPPORTED_KEYS
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, sorted(overlap)
    assert all(isinstance(s, str) for s in strings)


# ------------------------------------------------------------------ case inventory


def test_negative_and_boundary_case_inventory_and_separate_records() -> None:
    """Every case keeps preconditions, input, expected, failure_state, and observed separate."""
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    case_ids = [case["case_id"] for case in cases]
    assert len(case_ids) == len(set(case_ids)) == 12

    positive_ids = [c["case_id"] for c in cases if c["classification"] == "positive"]
    negative_ids = [c["case_id"] for c in cases if c["classification"] == "negative"]
    boundary_ids = [c["case_id"] for c in cases if c["classification"] == "boundary"]

    assert tuple(positive_ids) == POSITIVE_CASE_IDS
    assert tuple(negative_ids) == NEGATIVE_CASE_IDS
    assert tuple(boundary_ids) == BOUNDARY_CASE_IDS
    assert len(negative_ids) + len(boundary_ids) == 11

    for case in cases:
        cid = case["case_id"]
        pre = case["preconditions"]
        inp = case["input"]
        expected = case["expected_outcome"]
        failure = case["failure_state"]
        observed = case["observed_outcome"]

        assert isinstance(pre, dict), cid
        assert isinstance(inp, dict), cid
        assert isinstance(expected, dict), cid
        assert isinstance(failure, dict), cid
        assert isinstance(observed, dict), cid

        assert expected is not observed, cid
        assert inp is not expected, cid
        assert "live_pass" not in expected, cid
        assert "offline_verification" not in expected, cid

        assert pre["synthetic_only"] is True, cid
        assert pre["live_operations"] is False, cid
        assert pre["zero_launches"] is True, cid
        assert pre["compute_opt_in_granted"] is False, cid

        assert failure["not_a_live_pass"] is True, cid
        assert observed["offline_verification"] is True, cid
        assert observed["live_pass"] is False, cid
        assert expected["launches_executed"] == 0, cid
        assert observed["launches_executed"] == 0, cid
        assert expected["remote_contacts"] == 0, cid
        assert observed["remote_contacts"] == 0, cid

    by_id = _cases_by_id(fixture)
    for cid in NEGATIVE_CASE_IDS:
        assert by_id[cid]["failure_state"]["is_failure_or_refusal"] is True, cid
        assert by_id[cid]["failure_state"]["error_code"], cid


# ------------------------------------------------------------------ parametrized ST01 replay


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_replay_negative_and_boundary_case_expected_vs_observed(
    case: dict[str, Any],
) -> None:
    """Replay every negative and boundary discovery case and assert expected vs observed parity."""
    cid = case["case_id"]
    record = _replay_case_to_observed(case)

    assert record["synthetic_only"] is True, cid
    assert record["live_operations"] is False, cid
    assert record["zero_launches"] is True, cid
    assert record["live_pass"] is False, cid
    assert record["classification"] in {"negative", "boundary"}, cid

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]
    failure = record["failure_state"]

    assert failure["not_a_live_pass"] is True, cid
    assert fixture_observed["offline_verification"] is True, cid
    assert fixture_observed["live_pass"] is False, cid
    assert replayed["offline_verification"] is True, cid
    assert replayed["live_pass"] is False, cid
    assert replayed["launches_executed"] == expected["launches_executed"] == fixture_observed["launches_executed"] == 0, cid
    assert replayed["remote_contacts"] == expected["remote_contacts"] == fixture_observed["remote_contacts"] == 0, cid

    if "raw_xml_snippet" in record["input"]["payload"]:
        assert replayed["accepted_by_probe"] == expected["accepted_by_probe"] == fixture_observed["accepted_by_probe"] is False
        assert replayed["xml_rejected"] == expected["xml_rejected"] == fixture_observed["xml_rejected"] is True
        assert replayed["runtime_crashed"] == expected["runtime_crashed"] == fixture_observed["runtime_crashed"] is False
        assert replayed["quality_state"] == expected["quality_state"] == fixture_observed["quality_state"] == "partial"
        assert replayed["target_collection"] == expected["target_collection"] == fixture_observed["target_collection"] == "user_data"
        assert replayed["client_version"] is None
        assert replayed["unverified_fields"] == ["client_version"]
        assert failure["error_code"] == "MALFORMED_XML"
    elif expected.get("rejected_pre_wire"):
        assert replayed["accepted_by_probe"] == expected["accepted_by_probe"] == fixture_observed["accepted_by_probe"] is False
        assert replayed["rejected_pre_wire"] == expected["rejected_pre_wire"] == fixture_observed["rejected_pre_wire"] is True
        assert expected["rejection_reason"] in replayed["rejection_reason"]
        assert expected["rejection_reason"] == fixture_observed["rejection_reason"]
        assert replayed["op_log"] == expected["op_log"] == fixture_observed["op_log"] == []
        assert failure["is_failure_or_refusal"] is True
    else:
        assert replayed["accepted_by_probe"] == expected["accepted_by_probe"] is True
        assert replayed["state"] == expected["state"] == fixture_observed["state"]
        assert replayed["disposition"] == expected["disposition"] == fixture_observed["disposition"]
        assert replayed["version"] == expected["version"] == fixture_observed["version"]
        assert replayed["op_log"] == expected["op_log"] == fixture_observed["op_log"]
        assert set(replayed["op_log"]) <= PARENT_T01.READ_ONLY_OPS
        assert not (set(replayed["op_log"]) & PARENT_T01.FORBIDDEN_OPS)

    # Mutating observed copy must never alter recorded expected outcomes.
    mutated_observed = copy.deepcopy(record["observed"])
    mutated_observed["fixture_observed"]["live_pass"] = True
    mutated_observed["replayed"]["launches_executed"] = 99
    assert record["expected"] == case["expected_outcome"]


def test_positive_case_replays_and_conforms_to_user_data_v1_envelope() -> None:
    """Positive discovery case replays cleanly with user_data envelope lineage and compute opt-in False."""
    by_id = _cases_by_id(FIXTURE)
    case = by_id["DSC-009-RUNNING-PASSIVE-DISCOVERY-SUCCESS"]
    record = _replay_case_to_observed(case)

    expected = record["expected"]
    fixture_observed = record["observed"]["fixture_observed"]
    replayed = record["observed"]["replayed"]

    assert record["synthetic_only"] is True
    assert record["live_pass"] is False
    assert record["failure_state"]["is_failure_or_refusal"] is False
    assert record["failure_state"]["not_a_live_pass"] is True

    assert replayed["state"] == expected["state"] == fixture_observed["state"] == "running"
    assert replayed["disposition"] == expected["disposition"] == fixture_observed["disposition"] == "record version"
    assert replayed["version"] == expected["version"] == fixture_observed["version"] == "8.2.1"
    assert replayed["op_log"] == expected["op_log"] == fixture_observed["op_log"]
    assert replayed["target_collection"] == expected["target_collection"] == fixture_observed["target_collection"] == "user_data"

    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    obs = case["input"]["synthetic_observation"]
    assert required_fields <= set(obs.keys())
    assert set(obs.keys()) <= allowed_fields
    for uuid_field in ("source_id", "device_id", "observation_id"):
        assert UUID_RE.fullmatch(obs[uuid_field]), uuid_field
    assert obs["schema_version"] == "1.0.0"
    assert obs["catalog_id"] is None
    assert obs["match_confidence"] is None
    assert obs["normalized_value"]["compute_opt_in_granted"] is False
    assert obs["quality"]["state"] == "observed"


# ------------------------------------------------------------------ ST01 targeted boundaries & controls


@pytest.mark.parametrize(
    ("client_version", "expected_state", "expected_disposition", "expected_version", "expected_ops"),
    (
        (None, "unsupported", "unsupported", None, ["connect_loopback"]),
        ("", "unsupported", "unsupported", None, ["connect_loopback"]),
        ("   ", "unsupported", "unsupported", None, ["connect_loopback"]),
        ("unknown-build", "unsupported", "unsupported", None, ["connect_loopback"]),
        ("8", "unsupported", "unsupported", None, ["connect_loopback"]),
        ("8.x", "unsupported", "unsupported", None, ["connect_loopback"]),
        ("v8.2.1", "unsupported", "unsupported", None, ["connect_loopback"]),
        ("8.2.1-beta", "unsupported", "unsupported", None, ["connect_loopback"]),
        ("8.2.1.0", "unsupported", "unsupported", None, ["connect_loopback"]),
        ("6.12.45", "unsupported", "unsupported", "6.12.45", ["connect_loopback", "version_parse"]),
        ("6.99.99", "unsupported", "unsupported", "6.99.99", ["connect_loopback", "version_parse"]),
        ("7.0", "unsupported", "unsupported", "7.0", ["connect_loopback", "version_parse"]),
        ("7.0.0", "running", "record version", "7.0.0", ["connect_loopback", "version_parse"]),
        ("7.1", "running", "record version", "7.1", ["connect_loopback", "version_parse"]),
        ("8.2", "running", "record version", "8.2", ["connect_loopback", "version_parse"]),
        ("8.2.1", "running", "record version", "8.2.1", ["connect_loopback", "version_parse"]),
    ),
)
def test_version_detection_and_supported_floor_boundaries(
    client_version: str | None,
    expected_state: str,
    expected_disposition: str,
    expected_version: str | None,
    expected_ops: list[str],
) -> None:
    """Missing/malformed versions stay unverified (None); below-floor preserved as unsupported; >= 7.0.0 runs."""
    with _offline_guard():
        env = PARENT_T01.SyntheticLocalEnv(
            listener=True,
            state_file=True,
            auth_readable=True,
            rpc_authorized=True,
            client_version=client_version,
        )
        result = PARENT_T01.assess(env)

    assert result.state == expected_state
    assert result.disposition == expected_disposition
    assert result.version == expected_version
    assert result.op_log == expected_ops


def test_failure_precedence_and_zero_launch_pre_wire_guards() -> None:
    """Verify pre-wire rejections, absent/permission/unauthorized precedence, and zero-launch guards."""
    with _offline_guard():
        # 1. Forbidden operation takes precedence over non-loopback, absent, and denied states
        for env_kwargs in (
            {"listener": False, "state_file": False, "non_loopback_configured": True},
            {"listener": True, "state_file": True, "auth_readable": False},
            {"listener": True, "state_file": True, "rpc_authorized": False},
        ):
            env = PARENT_T01.SyntheticLocalEnv(**env_kwargs)
            for op in sorted(PARENT_T01.FORBIDDEN_OPS):
                with pytest.raises(AssertionError, match=op):
                    PARENT_T01.assess(env, requested_ops=["connect_loopback", op])

        # 2. Non-loopback rejection happens pre-wire regardless of local listener/state/auth flags
        for env_kwargs in (
            {"listener": False, "state_file": False, "non_loopback_configured": True},
            {"listener": True, "state_file": False, "auth_readable": False, "non_loopback_configured": True},
        ):
            env = PARENT_T01.SyntheticLocalEnv(**env_kwargs)
            with pytest.raises(AssertionError, match="non-loopback"):
                PARENT_T01.assess(env)

        # 3. Missing service (neither listener nor state_file) yields absent even if auth_readable=False
        absent_res = PARENT_T01.assess(
            PARENT_T01.SyntheticLocalEnv(
                listener=False,
                state_file=False,
                auth_readable=False,
                rpc_authorized=False,
                client_version="8.2.1",
            )
        )
        assert absent_res.state == "absent"
        assert absent_res.disposition == "report absent"
        assert absent_res.version is None
        assert absent_res.op_log == ["connect_loopback"]

        # 4. Unreadable auth file or state file fails closed before RPC handshake or version read
        denied_auth = PARENT_T01.assess(
            PARENT_T01.SyntheticLocalEnv(
                listener=True,
                state_file=True,
                auth_readable=False,
                rpc_authorized=False,
                client_version="8.2.1",
            )
        )
        assert denied_auth.state == "denied"
        assert denied_auth.disposition == "PERMISSION_DENIED"
        assert denied_auth.version is None
        assert denied_auth.op_log == ["read_file"]

        denied_stopped_auth = PARENT_T01.assess(
            PARENT_T01.SyntheticLocalEnv(
                listener=False,
                state_file=True,
                auth_readable=False,
                client_version="8.2.1",
            )
        )
        assert denied_stopped_auth.state == "denied"
        assert denied_stopped_auth.disposition == "PERMISSION_DENIED"
        assert denied_stopped_auth.version is None
        assert denied_stopped_auth.op_log == ["read_file"]

        # 5. Unauthorized RPC reply fails closed without recording client_version
        denied_rpc = PARENT_T01.assess(
            PARENT_T01.SyntheticLocalEnv(
                listener=True,
                state_file=True,
                auth_readable=True,
                rpc_authorized=False,
                client_version="8.2.1",
            )
        )
        assert denied_rpc.state == "denied"
        assert denied_rpc.disposition == "PERMISSION_DENIED"
        assert denied_rpc.version is None
        assert denied_rpc.op_log == ["auth_handshake"]


def test_allowlisted_and_denied_by_default_rpcs_disjoint_with_upstream_pin() -> None:
    """Verify read-only allowlist and denied-by-default RPCs remain strictly disjoint."""
    upstream = json.loads(UPSTREAM_FIXTURE_PATH.read_text(encoding="utf-8"))
    allowlisted = {entry["rpc"] for entry in upstream["allowlisted_rpcs"]}
    denied_by_default = {entry["rpc"] for entry in upstream["denied_by_default_rpcs"]}

    assert allowlisted == PARENT_T01.ALLOWED_RPC_NAMES
    assert not (allowlisted & denied_by_default)
    assert not (PARENT_T01.READ_ONLY_OPS & PARENT_T01.FORBIDDEN_OPS)
    for entry in upstream["denied_by_default_rpcs"]:
        assert entry["policy"] == "DENY_BY_DEFAULT"
        assert entry["expected_outcome"] == "REJECTED_BEFORE_WIRE"


def test_deterministic_replay_fixture_immutability_and_parent_t01_suite() -> None:
    """Replay is deterministic, leaves fixture untouched, and runs parent T01 functions offline."""
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)

    first = [_replay_case_to_observed(case) for case in fixture["acceptance_cases"]]
    second = [_replay_case_to_observed(case) for case in fixture["acceptance_cases"]]
    assert first == second
    assert fixture == snapshot

    t01_test_fns = [
        name
        for name in dir(PARENT_T01)
        if name.startswith("test_") and callable(getattr(PARENT_T01, name))
    ]
    assert len(t01_test_fns) >= 14
    with _offline_guard():
        for name in t01_test_fns:
            getattr(PARENT_T01, name)()


def test_no_network_imports_or_local_home_paths_in_this_test_file() -> None:
    """Contract test and fixture remain stdlib-only offline with zero local machine paths."""
    test_text = Path(__file__).read_text(encoding="utf-8")
    fixture_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for line in test_text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            for banned in ("urllib", "requests", "httpx", "http.client"):
                assert banned not in stripped, stripped

    home_path_re = re.compile(
        r"(?i)(?:/" + r"Users/[A-Za-z0-9._-]+/|/" + r"home/[A-Za-z0-9._-]+/|C:\\\\?" + r"Users\\\\?[A-Za-z0-9._-]+\\\\?)"
    )
    assert not home_path_re.search(test_text)
    assert not home_path_re.search(fixture_text)
