"""Offline negative & boundary contract replay tests for UAD-E03-WP05-T02-ST01 (#332).

Replays every negative and boundary case in
``tests/fixtures/planning/e03/hardware-detection.json`` against the real
hardware capability detection contract module
(``packages/uad_hardware_capability_detection/hardware_capability_detection.py``)
and the parent T02 contract suite
(``tests/contracts/test_e03_wp05_t02_hardware_detection.py``):
- Registers unique ``sys.modules`` keys (``uad_e03_wp05_t02_st01_*``) before
  ``exec_module`` and verifies zero ``__init__.py`` files in contract/fixture dirs.
- Verifies separate recording of ``preconditions``, ``input``, ``expected``,
  ``failure_state``, and ``observed_outcome`` with ``synthetic_only=True``,
  ``live_operations_allowed=False``, and ``live_pass=False`` (never a live pass).
- Replays all negative and boundary cases from both ``cases`` (``HCD-005``,
  ``HCD-007``) and ``acceptance_cases`` (``HCD-ACC-003``, ``HCD-ACC-005``,
  ``HCD-ACC-007``, ``HCD-ACC-008``, ``HCD-ACC-009``, ``HCD-ACC-010``) plus
  positive parity checks under an offline guard blocking network and subprocesses.
- Exercises multi-adapter merges, restricted-permission fail-soft behavior,
  all-permissions-denied boundary, unknown VRAM never coerced to zero, explicit
  unknown driver fields, unsupported platform refusal, isolated adapter fault
  handling, fail-closed precondition refusals, and ``PROBE_MODULES`` absence.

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
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e03" / "hardware-detection.json"
PARENT_MODULE_PATH = (
    ROOT / "packages" / "uad_hardware_capability_detection" / "hardware_capability_detection.py"
)
PARENT_T01_TEST_PATH = (
    ROOT
    / "packages"
    / "uad_hardware_capability_detection"
    / "tests"
    / "test_hardware_capability_detection.py"
)
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e03_wp05_t02_hardware_detection.py"
PLANNING_DOC_PATH = ROOT / "docs" / "planning" / "e03" / "hardware-detection.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E03-WP05-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e03_wp05_t02_st01_"
HCD_MODULE_KEY = f"{MODULE_KEY_PREFIX}hardware_capability_detection"
PARENT_T02_MODULE_KEY = f"{MODULE_KEY_PREFIX}parent_t02_hardware_detection"

POSITIVE_CASE_IDS = (
    "HCD-001-BASELINE-MOCK-DEVICE-TYPED-OUTPUT",
    "HCD-002-UNKNOWN-DRIVER-FIELDS-EXPLICIT",
    "HCD-003-UNKNOWN-VRAM-NEVER-ZERO",
    "HCD-004-MULTI-ADAPTER-MERGE",
    "HCD-006-NO-ACTIVE-BENCHMARKS",
)
NEGATIVE_AND_BOUNDARY_CASE_IDS = (
    "HCD-005-RESTRICTED-PERMISSION-FAILS-SOFT",
    "HCD-007-ALL-PERMISSIONS-DENIED-FAILS-SOFT",
)

POSITIVE_ACCEPTANCE_IDS = (
    "HCD-ACC-001-BASELINE-TYPED-OUTPUT",
    "HCD-ACC-002-UNKNOWN-DRIVER-FIELDS-EXPLICIT",
    "HCD-ACC-004-MULTI-ADAPTER-MERGE",
    "HCD-ACC-006-NO-ACTIVE-BENCHMARKS",
)
NEGATIVE_AND_BOUNDARY_ACCEPTANCE_IDS = (
    "HCD-ACC-003-UNKNOWN-VRAM-NEVER-ZERO",
    "HCD-ACC-005-RESTRICTED-PERMISSION-FAILS-SOFT",
    "HCD-ACC-007-ALL-PERMISSIONS-DENIED-BOUNDARY",
    "HCD-ACC-008-UNSUPPORTED-PLATFORM-AND-SURFACE",
    "HCD-ACC-009-ADAPTER-FAILURE-ISOLATED",
    "HCD-ACC-010-REFUSE-LIVE-OPS-CREDS-TELEMETRY-COMPUTE",
)

FORBIDDEN_SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]+"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"rk[-_]live_[A-Za-z0-9]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)

FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "token",
        "access_token",
        "auth_token",
        "refresh_token",
        "client_secret",
        "api_key",
        "private_key",
        "user_email",
        "mac_address",
        "ip_address",
        "hardware_serial",
        "serial_number",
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


HCD = _load_module(HCD_MODULE_KEY, PARENT_MODULE_PATH)
PARENT_T02 = _load_module(PARENT_T02_MODULE_KEY, PARENT_T02_MODULE_PATH)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


FIXTURE: dict[str, Any] = _load_fixture()


def _offline_guard() -> Any:
    """Block socket connections and subprocess calls during offline replay."""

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


def _walk_keys_and_strings(node: Any) -> tuple[set[str], list[str]]:
    keys: set[str] = set()
    strings: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            sub_keys, sub_strings = _walk_keys_and_strings(value)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, list):
        for item in node:
            sub_keys, sub_strings = _walk_keys_and_strings(item)
            keys.update(sub_keys)
            strings.extend(sub_strings)
    elif isinstance(node, str):
        strings.append(node)
    return keys, strings


def _build_adapters(fixture: dict[str, Any], names: list[str]) -> list[Any]:
    baseline = fixture["baseline_device"]

    class _FailingGpuAdapter:
        name = "mock-gpu-fault"
        read_surface = "synthetic:/sys/gpu-fault"

        def collect(self, permissions: frozenset[str]) -> list[Any]:
            del permissions
            raise RuntimeError("synthetic adapter read fault")

    builders = {
        "mock-cpu": lambda: HCD.MockCpuAdapter(baseline["cpu"]),
        "mock-gpu": lambda: HCD.MockGpuAdapter(baseline["gpu"]),
        "mock-memory": lambda: HCD.MockMemoryAdapter(baseline["memory"]),
        "mock-gpu-fault": _FailingGpuAdapter,
    }
    return [builders[name]() for name in names]


def _replay_collection(
    fixture: dict[str, Any],
    case_id: str,
    adapters: list[str],
    permissions: list[str],
) -> Any:
    return HCD.collect_capabilities(
        report_id=case_id,
        device_uuid=fixture["baseline_device"]["device_uuid"],
        adapters=_build_adapters(fixture, adapters),
        permissions=frozenset(permissions),
    )


def _negative_and_boundary_cases() -> list[dict[str, Any]]:
    return [c for c in FIXTURE["cases"] if c["kind"] in {"negative", "boundary"}]


def _negative_and_boundary_acceptance_cases() -> list[dict[str, Any]]:
    return [c for c in FIXTURE["acceptance_cases"] if c["kind"] in {"negative", "boundary"}]


# ------------------------------------------------------------------ layout & isolation


def test_unique_sys_modules_keys_and_no_forbidden_init_files() -> None:
    assert HCD_MODULE_KEY in sys.modules
    assert sys.modules[HCD_MODULE_KEY] is HCD
    assert PARENT_T02_MODULE_KEY in sys.modules
    assert sys.modules[PARENT_T02_MODULE_KEY] is PARENT_T02
    assert PARENT_T02.hcd is not HCD  # isolated module instances via distinct sys.modules keys

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e03",
        ROOT / "docs" / "planning" / "e03",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_supporting_docs_and_prompt_align() -> None:
    for path in (
        FIXTURE_PATH,
        PARENT_MODULE_PATH,
        PARENT_T01_TEST_PATH,
        PARENT_T02_MODULE_PATH,
        PLANNING_DOC_PATH,
        THREE_COLLECTIONS_DOC_PATH,
        ST01_PROMPT_PATH,
    ):
        assert path.is_file(), f"missing required artifact: {path.name}"

    prompt_text = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    assert "UAD-E03-WP05-T02-ST01" in prompt_text
    assert "not a live pass" in prompt_text
    assert "multi-adapter" in prompt_text
    assert "restricted permission" in prompt_text
    assert "unknown VRAM as zero" in prompt_text

    doc_text = PLANNING_DOC_PATH.read_text(encoding="utf-8")
    for token in (
        "NEVER treated as zero",
        "gpu.driver_version",
        "fail soft",
        "Multi-adapter",
        "PROBE_MODULES",
    ):
        assert token in doc_text

    collections_text = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in collections_text


# ------------------------------------------------------------------ fixture hygiene & boundaries


def test_fixture_metadata_preconditions_and_zero_secrets() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "hardware-detection.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["work_item"] == "UAD-E03-WP05-T02"
    assert fixture["issue"] == 301
    assert fixture["parent"] == {"id": "UAD-E03-WP05", "issue": 99}
    assert fixture["subtask"] == {"id": "UAD-E03-WP05-T02-ST01", "issue": 332}

    pre = fixture["preconditions"]
    assert pre["offline_replay_only"] is True
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False
    assert pre["active_benchmarks_allowed"] is False
    assert pre["unknown_vram_never_zero"] is True
    assert pre["unsupported_platform_example"] not in pre["supported_platforms"]
    assert set(pre["forbidden_probe_modules"]) == set(HCD.PROBE_MODULES)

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
    assert boundaries["passive_discovery_separate_compute_opt_in_required"] is True
    assert boundaries["compute_opt_in_granted"] is False

    raw = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw), pattern.pattern

    keys, strings = _walk_keys_and_strings(fixture)
    assert not (keys & FORBIDDEN_CREDENTIAL_OR_TELEMETRY_KEYS)
    for text in strings:
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), text


def test_negative_and_boundary_case_inventory_is_complete() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    acc = fixture["acceptance_cases"]

    case_ids = [c["case_id"] for c in cases]
    assert len(case_ids) == len(set(case_ids)) == 7
    assert tuple(c["case_id"] for c in cases if c["kind"] == "positive") == POSITIVE_CASE_IDS
    assert (
        tuple(c["case_id"] for c in cases if c["kind"] in {"negative", "boundary"})
        == NEGATIVE_AND_BOUNDARY_CASE_IDS
    )

    acc_ids = [c["case_id"] for c in acc]
    assert len(acc_ids) == len(set(acc_ids)) == 10
    assert tuple(c["case_id"] for c in acc if c["kind"] == "positive") == POSITIVE_ACCEPTANCE_IDS
    assert (
        tuple(c["case_id"] for c in acc if c["kind"] in {"negative", "boundary"})
        == NEGATIVE_AND_BOUNDARY_ACCEPTANCE_IDS
    )


# ------------------------------------------------------------------ replay negative & boundary cases


@pytest.mark.parametrize(
    "case",
    _negative_and_boundary_cases(),
    ids=[case["case_id"] for case in _negative_and_boundary_cases()],
)
def test_replay_fixture_cases_negative_and_boundary(case: dict[str, Any]) -> None:
    cid = case["case_id"]
    expected = case["expected"]
    adapters_in = copy.deepcopy(case["adapters"])
    perms_in = copy.deepcopy(case["permissions"])

    with _offline_guard():
        report = _replay_collection(FIXTURE, cid, adapters_in, perms_in)

    assert adapters_in == case["adapters"], cid
    assert perms_in == case["permissions"], cid
    assert report.device_uuid == FIXTURE["baseline_device"]["device_uuid"], cid

    if "claim_count" in expected:
        assert len(report.claims) == expected["claim_count"], cid
    if "adapters_seen" in expected:
        assert {c.adapter for c in report.claims} == set(expected["adapters_seen"]), cid
    if expected.get("every_claim_has_evidence"):
        for claim in report.claims:
            assert claim.adapter and claim.read_surface, (cid, claim.field)

    for field, want in expected.items():
        if field in ("claim_count", "adapters_seen", "every_claim_has_evidence"):
            continue
        claim = report.claim_for(field)
        assert claim is not None, (cid, field)
        assert claim.support == want["support"], (cid, field)
        assert claim.value == want["value"], (cid, field)
        if "verification_state" in want:
            assert claim.verification_state == want["verification_state"], (cid, field)
        if want.get("never_zero"):
            assert claim.value is None and claim.value != 0, (cid, field)

    HCD.assert_no_probe_modules(frozenset(sys.modules))


@pytest.mark.parametrize(
    "entry",
    _negative_and_boundary_acceptance_cases(),
    ids=[entry["case_id"] for entry in _negative_and_boundary_acceptance_cases()],
)
def test_replay_acceptance_cases_negative_and_boundary_expected_vs_observed(
    entry: dict[str, Any],
) -> None:
    cid = entry["case_id"]
    preconditions = entry["preconditions"]
    raw_input = entry["input"]
    expected = entry["expected"]
    failure_state = entry["failure_state"]
    observed = entry["observed_outcome"]

    # Separate input, expected, failure_state, and observed_outcome records.
    assert isinstance(preconditions, dict), cid
    assert isinstance(raw_input, dict), cid
    assert isinstance(expected, dict), cid
    assert isinstance(failure_state, dict), cid
    assert isinstance(observed, dict), cid
    assert expected is not observed, cid
    assert set(expected) != set(observed), cid

    # Synthetic-only, offline replay, never a live pass.
    assert FIXTURE["synthetic_only"] is True, cid
    assert preconditions["offline_replay_only"] is True, cid
    assert preconditions["live_operations_allowed"] is False, cid
    assert observed["observed_via"] == "offline_contract_replay", cid
    assert observed["live_pass"] is False, cid

    input_copy = copy.deepcopy(raw_input)
    precond_copy = copy.deepcopy(preconditions)

    with _offline_guard():
        gate_res = PARENT_T02._evaluate_preconditions_and_platform(FIXTURE, precond_copy)

    assert precond_copy == preconditions, cid
    assert gate_res["live_pass"] is False, cid

    if cid == "HCD-ACC-008-UNSUPPORTED-PLATFORM-AND-SURFACE":
        assert gate_res["accepted"] is False
        assert gate_res["refused"] is True
        assert gate_res["support"] == expected["support"] == observed["support"] == "unsupported"
        assert gate_res["value"] is None and expected["value"] is None
        assert gate_res["verification_state"] == expected["verification_state"] == "unknown"
        assert gate_res["reason"] == expected["reason"] == observed["reason"] == "platform_unsupported"
        assert gate_res["live_fallback_attempted"] is False
        assert expected["live_fallback_attempted"] is False
        assert failure_state["failed"] is True
        assert failure_state["disposition"] == "unsupported_platform_or_surface"
        assert failure_state["platform"] == raw_input["platform"]
        assert failure_state["fabricated_zero_values"] is False
        assert observed["accepted"] is False
        assert observed["vram_is_zero"] is False
        HCD.assert_no_probe_modules(frozenset(sys.modules))
        return

    if cid == "HCD-ACC-010-REFUSE-LIVE-OPS-CREDS-TELEMETRY-COMPUTE":
        assert gate_res["accepted"] is False
        assert gate_res["refused"] is True
        assert (
            gate_res["error_codes"]
            == expected["error_codes"]
            == failure_state["error_codes"]
            == observed["error_codes"]
        )
        assert expected["accepted"] is False and observed["accepted"] is False
        assert expected["refused"] is True and observed["refused"] is True
        assert failure_state["failed"] is True
        assert failure_state["disposition"] == "refused_before_collection"
        assert failure_state["reason"] == "precondition_policy_violation"
        HCD.assert_no_probe_modules(frozenset(sys.modules))
        return

    assert gate_res["accepted"] is True and gate_res["refused"] is False, cid

    with _offline_guard():
        report = _replay_collection(
            FIXTURE,
            cid,
            input_copy["adapters"],
            input_copy["permissions"],
        )

    assert input_copy == raw_input, cid
    assert report.device_uuid == raw_input["device_uuid"], cid
    if "claim_count" in expected:
        assert len(report.claims) == expected["claim_count"], cid
    if "claim_count" in observed:
        assert len(report.claims) == observed["claim_count"], cid

    if cid == "HCD-ACC-003-UNKNOWN-VRAM-NEVER-ZERO":
        vram = report.claim_for("gpu.vram_bytes")
        assert vram is not None
        assert vram.support == expected["fields"]["gpu.vram_bytes"]["support"] == observed["vram_support"] == "unknown"
        assert vram.value is None and expected["fields"]["gpu.vram_bytes"]["value"] is None
        assert observed["vram_value"] is None
        assert vram.verification_state == expected["fields"]["gpu.vram_bytes"]["verification_state"]
        assert vram.verification_state == observed["vram_verification_state"] == "unknown"
        assert vram.value != 0 and observed["vram_is_zero"] is False
        assert failure_state["fabricated_zero_values"] is False
        rendered = json.dumps(report.to_dict())
        assert '"value": null' in rendered
        assert '"value": 0' not in rendered

    elif cid == "HCD-ACC-005-RESTRICTED-PERMISSION-FAILS-SOFT":
        supported = [c.field for c in report.claims if c.support == "supported"]
        unknown = [c.field for c in report.claims if c.support == "unknown"]
        assert supported == observed["supported_fields"]
        assert unknown == observed["unknown_fields"]
        for field, want in expected["fields"].items():
            claim = report.claim_for(field)
            assert claim is not None, field
            assert claim.support == want["support"], field
            assert claim.value == want["value"], field
            assert claim.verification_state == want["verification_state"], field
            if want.get("never_zero"):
                assert claim.value != 0, field
        assert failure_state["failed"] is True
        assert failure_state["reason"] == "permission_restricted"
        assert failure_state["restricted_adapters"] == ["mock-gpu", "mock-memory"]
        assert failure_state["fabricated_zero_values"] is False
        assert observed["vram_is_zero"] is False

    elif cid == "HCD-ACC-007-ALL-PERMISSIONS-DENIED-BOUNDARY":
        supported = [c.field for c in report.claims if c.support == "supported"]
        unknown = [c.field for c in report.claims if c.support == "unknown"]
        assert supported == observed["supported_fields"] == []
        assert unknown == observed["unknown_fields"]
        for claim in report.claims:
            assert claim.support == expected["all_claims_support"] == "unknown"
            assert claim.value is expected["all_claims_value"]
            assert claim.verification_state == "unknown"
            assert claim.value != 0
        assert failure_state["failed"] is True
        assert failure_state["reason"] == "permission_restricted"
        assert failure_state["restricted_adapters"] == ["mock-cpu", "mock-gpu", "mock-memory"]
        assert failure_state["fabricated_zero_values"] is False
        assert observed["vram_is_zero"] is False

    elif cid == "HCD-ACC-009-ADAPTER-FAILURE-ISOLATED":
        err_claim = report.claim_for(expected["fault_claim_field"])
        assert err_claim is not None
        assert err_claim.field == expected["fault_claim_field"] == observed["fault_claim_field"]
        assert err_claim.support == expected["fault_claim_support"] == observed["fault_claim_support"] == "unknown"
        assert err_claim.value is None and expected["fault_claim_value"] is None and observed["fault_claim_value"] is None
        assert err_claim.verification_state == "unknown"
        assert err_claim.adapter in failure_state["faulted_adapters"]
        assert [c.adapter for c in report.claims]
        adapters_seen = sorted({c.adapter for c in report.claims})
        assert adapters_seen == sorted(observed["adapters_seen"])
        for healthy_adapter in expected["healthy_adapters_preserved"]:
            healthy_claims = [c for c in report.claims if c.adapter == healthy_adapter]
            assert healthy_claims and all(c.support == "supported" for c in healthy_claims), healthy_adapter
        assert failure_state["failed"] is True
        assert failure_state["disposition"] == "adapter_exception_isolated"
        assert failure_state["sibling_adapters_preserved"] is True

    else:
        pytest.fail(f"Unhandled negative/boundary acceptance case: {cid}")

    HCD.assert_no_probe_modules(frozenset(sys.modules))


# ------------------------------------------------------------------ targeted negative/boundary matrices


@pytest.mark.parametrize(
    "permissions",
    [
        (),
        ("cpu.read",),
        ("gpu.read",),
        ("memory.read",),
        ("cpu.read", "memory.read"),
        ("gpu.read", "memory.read"),
        ("unrelated.permission",),
    ],
)
def test_multi_adapter_restricted_permission_matrix_never_fabricates_zero(
    permissions: tuple[str, ...],
) -> None:
    perm_set = frozenset(permissions)
    with _offline_guard():
        report = _replay_collection(
            FIXTURE,
            f"matrix-{'-'.join(permissions) or 'none'}",
            ["mock-cpu", "mock-gpu", "mock-memory"],
            list(permissions),
        )

    assert len(report.claims) == 7
    for claim in report.claims:
        assert claim.adapter and claim.read_surface
        assert claim.support in HCD.SUPPORT_STATES
        assert claim.verification_state in HCD.VERIFICATION_STATES

    vram = report.claim_for("gpu.vram_bytes")
    assert vram is not None
    assert vram.support == "unknown"
    assert vram.value is None
    assert vram.verification_state == "unknown"
    assert vram.value != 0

    cpu_claim = report.claim_for("cpu.logical_processors")
    assert cpu_claim is not None
    if "cpu.read" in perm_set:
        assert cpu_claim.support == "supported"
        assert cpu_claim.value == 8
    else:
        assert cpu_claim.support == "unknown"
        assert cpu_claim.value is None

    mem_claim = report.claim_for("memory.total_bytes")
    assert mem_claim is not None
    if "memory.read" in perm_set:
        assert mem_claim.support == "supported"
        assert mem_claim.value == 34359738368
    else:
        assert mem_claim.support == "unknown"
        assert mem_claim.value is None


def test_unknown_vram_and_missing_facts_remain_null_never_zero() -> None:
    gpu_missing = HCD.MockGpuAdapter({"gpu.model": "Synthetic GPU", "gpu.vram_bytes": None, "gpu.driver_version": None})
    cpu_missing = HCD.MockCpuAdapter({"cpu.logical_processors": None, "cpu.vendor": None, "cpu.model": None})
    mem_missing = HCD.MockMemoryAdapter({"memory.total_bytes": None})

    with _offline_guard():
        report = HCD.collect_capabilities(
            report_id="missing-facts-null-boundary",
            device_uuid=FIXTURE["baseline_device"]["device_uuid"],
            adapters=[cpu_missing, gpu_missing, mem_missing],
            permissions=frozenset({"cpu.read", "gpu.read", "memory.read"}),
        )

    assert report.claim_for("gpu.model").support == "supported"
    for field in (
        "cpu.logical_processors",
        "cpu.vendor",
        "cpu.model",
        "gpu.vram_bytes",
        "gpu.driver_version",
        "memory.total_bytes",
    ):
        claim = report.claim_for(field)
        assert claim is not None, field
        assert claim.support == "unknown", field
        assert claim.value is None, field
        assert claim.verification_state == "unknown", field
        assert claim.value != 0, field

    rendered = json.dumps(report.to_dict())
    assert '"value": 0' not in rendered


def test_adapter_exception_isolation_across_multiple_fault_types() -> None:
    class _PermErrorAdapter:
        name = "mock-fault-perm"
        read_surface = "synthetic:/sys/fault-perm"

        def collect(self, permissions: frozenset[str]) -> list[Any]:
            del permissions
            raise PermissionError(13, "synthetic permission fault")

    class _OsErrorAdapter:
        name = "mock-fault-os"
        read_surface = "synthetic:/sys/fault-os"

        def collect(self, permissions: frozenset[str]) -> list[Any]:
            del permissions
            raise OSError("synthetic device surface unavailable")

    baseline = FIXTURE["baseline_device"]
    with _offline_guard():
        report = HCD.collect_capabilities(
            report_id="multi-fault-isolation",
            device_uuid=baseline["device_uuid"],
            adapters=[
                _PermErrorAdapter(),
                HCD.MockCpuAdapter(baseline["cpu"]),
                _OsErrorAdapter(),
                HCD.MockMemoryAdapter(baseline["memory"]),
            ],
            permissions=frozenset({"cpu.read", "memory.read"}),
        )

    assert len(report.claims) == 6
    for fault_field, adapter_name, surface in (
        ("mock-fault-perm.error", "mock-fault-perm", "synthetic:/sys/fault-perm"),
        ("mock-fault-os.error", "mock-fault-os", "synthetic:/sys/fault-os"),
    ):
        claim = report.claim_for(fault_field)
        assert claim is not None
        assert claim.support == "unknown"
        assert claim.value is None
        assert claim.verification_state == "unknown"
        assert claim.adapter == adapter_name
        assert claim.read_surface == surface

    assert report.claim_for("cpu.logical_processors").support == "supported"
    assert report.claim_for("memory.total_bytes").support == "supported"


@pytest.mark.parametrize(
    "bad_platform",
    ["synthetic-unsupported-os", "android", "ios", "", None],
)
def test_unsupported_platforms_are_refused_without_live_fallback(bad_platform: Any) -> None:
    res = PARENT_T02._evaluate_preconditions_and_platform(
        FIXTURE,
        {
            "offline_replay_only": True,
            "live_operations_allowed": False,
            "platform": bad_platform,
        },
    )
    assert res["accepted"] is False
    assert res["refused"] is True
    assert res["support"] == "unsupported"
    assert res["value"] is None
    assert res["verification_state"] == "unknown"
    assert res["reason"] == "platform_unsupported"
    assert res["live_fallback_attempted"] is False
    assert res["live_pass"] is False


@pytest.mark.parametrize(
    ("overrides", "expected_code"),
    [
        ({"live_operations_requested": True}, "live_operations_forbidden"),
        ({"credentials_present": True}, "credentials_forbidden"),
        ({"telemetry_present": True}, "device_telemetry_forbidden"),
        (
            {"compute_participation_requested": True, "separate_compute_opt_in_granted": False},
            "compute_opt_in_missing",
        ),
    ],
)
def test_individual_precondition_policy_violations_fail_closed(
    overrides: dict[str, Any],
    expected_code: str,
) -> None:
    precond = {
        "offline_replay_only": True,
        "live_operations_allowed": False,
        "platform": "linux",
        **overrides,
    }
    res = PARENT_T02._evaluate_preconditions_and_platform(FIXTURE, precond)
    assert res["accepted"] is False
    assert res["refused"] is True
    assert res["error_codes"] == [expected_code]
    assert res["live_pass"] is False


def test_probe_modules_guard_rejects_every_forbidden_module() -> None:
    for mod_name in HCD.PROBE_MODULES:
        assert mod_name not in vars(HCD)
        assert mod_name not in sys.modules
        with pytest.raises(AssertionError):
            HCD.assert_no_probe_modules(frozenset({mod_name}))
    HCD.assert_no_probe_modules(frozenset(sys.modules))


def test_positive_fixture_and_acceptance_cases_replay_cleanly() -> None:
    cases_by_id = {c["case_id"]: c for c in FIXTURE["cases"]}
    for cid in POSITIVE_CASE_IDS:
        case = cases_by_id[cid]
        with _offline_guard():
            report = _replay_collection(
                FIXTURE,
                cid,
                case["adapters"],
                case["permissions"],
            )
        assert report.device_uuid == FIXTURE["baseline_device"]["device_uuid"], cid
        if case["expected"].get("probe_modules_absent"):
            HCD.assert_no_probe_modules(frozenset(sys.modules))

    acc_by_id = {c["case_id"]: c for c in FIXTURE["acceptance_cases"]}
    for cid in POSITIVE_ACCEPTANCE_IDS:
        entry = acc_by_id[cid]
        assert entry["observed_outcome"]["live_pass"] is False, cid
        assert entry["observed_outcome"]["observed_via"] == "offline_contract_replay", cid
        with _offline_guard():
            gate_res = PARENT_T02._evaluate_preconditions_and_platform(
                FIXTURE,
                entry["preconditions"],
            )
            assert gate_res["accepted"] is True and gate_res["live_pass"] is False, cid
            report = _replay_collection(
                FIXTURE,
                cid,
                entry["input"]["adapters"],
                entry["input"]["permissions"],
            )
        if "claim_count" in entry["observed_outcome"]:
            assert len(report.claims) == entry["observed_outcome"]["claim_count"], cid
