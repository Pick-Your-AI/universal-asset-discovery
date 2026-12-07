"""Offline stdlib-only negative & boundary contract replay for UAD-E02-WP11-T02-ST01 (#277).

Replays every negative and boundary provenance case in
``tests/fixtures/planning/e02/provenance.json`` against the real parent T01
contract module (``packages/uad_provenance/source_provenance.py``) and parent
T02 contract suite (``tests/contracts/test_e02_wp11_t02_provenance.py``).

Verifies:
- Separate recording of fixture ``input``/``preconditions``, ``expected``,
  ``failure_state``, and ``observed`` outcomes.
- Explicit offline/synthetic posture (``synthetic_only=True``,
  ``synthetic_replay_only=True``, ``live_pass=False``) with unsupported
  platforms (``plan9``) and missing permissions/opt-ins identified explicitly
  rather than treated as a live pass.
- Tracing normalized GPU records (``gpu.model``, ``gpu.memory_bytes``) through
  redacted projections (``host.hostname`` redacted) to the raw SHA-256 digest.
- Rejecting inaccessible evidence across tenants (``get_raw``, ``project``,
  ``claim``, ``trace``) with non-leaking ``EvidenceInaccessible`` errors
  identical to missing records.
- Enforcing disallowed role rejection, digest-only non-retained mode, immutable
  ``match_id`` on re-parse vs rotation on raw change, tamper detection
  (``LineageMismatch``), redacted/missing field claim refusal, permission
  tenant mismatch refusal, and origin validation boundaries.
- PostgreSQL three-collection separation (``user_data``, ``hardware_catalog``,
  ``software_catalog``) with unit-specific raw records confined to
  ``user_data``, explicit unverified/redacted fields, and separate compute
  opt-in beyond ``passive_discovery``.
- Unique ``sys.modules`` registration (``uad_e02_wp11_t02_st01_*``) before
  ``exec_module`` and zero unexpected ``__init__.py`` files.

Python 3.12+ stdlib + pytest only, 100% offline, no network calls.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "provenance.json"
PARENT_T01_MODULE_PATH = ROOT / "packages" / "uad_provenance" / "source_provenance.py"
PARENT_T01_TEST_PATH = ROOT / "packages" / "uad_provenance" / "tests" / "test_source_provenance.py"
PARENT_T02_MODULE_PATH = ROOT / "tests" / "contracts" / "test_e02_wp11_t02_provenance.py"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "provenance.md"
THREE_COLLECTIONS_DOC_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
ST01_PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E02-WP11-T02-ST01.md"

T01_SYS_MODULE_KEY = "uad_e02_wp11_t02_st01_source_provenance"
T02_SYS_MODULE_KEY = "uad_e02_wp11_t02_st01_parent_t02_provenance"

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
SOURCE_1 = "b418a908-a91a-4e19-aea9-6313375a8a53"
DEVICE_1 = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
CONSENT_1 = "3e8c51a9-7f06-4d2b-a4e7-19b0c6d83f52"
CONSENT_2 = "9a14e2b3-5c08-4f12-9d3e-8a6b4c2d1e0f"

RAW_GPU_TEXT = (
    "<coproc_cuda><name>Example GPU X</name>"
    "<hostname>synthetic-host-a</hostname>"
    "<globalMemSize>8589934592</globalMemSize></coproc_cuda>"
)
RAW_GPU_BYTES = RAW_GPU_TEXT.encode("utf-8")
GPU_ORIGIN = {
    "kind": "device_local",
    "tenant_id": TENANT_A,
    "device_id": DEVICE_1,
    "collector": "boinc",
    "locator": "boinc/client_state.xml",
}
PERM_A = {
    "tenant_id": TENANT_A,
    "purpose": "passive_discovery",
    "consent_event_id": CONSENT_1,
    "allowed_roles": ["provenance_auditor"],
}
PERM_B = {
    "tenant_id": TENANT_B,
    "purpose": "passive_discovery",
    "consent_event_id": CONSENT_2,
    "allowed_roles": ["provenance_auditor"],
}
SUPPORTED_PLATFORMS = frozenset({"linux", "macos", "windows", "android"})

POSITIVE_CASE_NAMES = ("trace-gpu-record-to-raw-hash",)
NEGATIVE_AND_BOUNDARY_CASE_NAMES = (
    "negative-cross-tenant-evidence-rejected",
    "negative-role-not-allowed",
    "raw-not-retained-keeps-digest-only",
    "reparse-keeps-match-id",
    "negative-redacted-field-cannot-be-claimed",
    "negative-tampered-projection-detected",
    "origin-rules",
    "negative-permission-tenant-mismatch-rejected",
    "negative-cross-tenant-project-rejected",
    "negative-missing-field-cannot-be-claimed",
    "origin-boundary-rules",
)
ALL_CASE_NAMES = (*POSITIVE_CASE_NAMES, *NEGATIVE_AND_BOUNDARY_CASE_NAMES)

POSITIVE_BOUNDARY_IDS = ("PROV-001-TRACE-GPU-TO-RAW-HASH",)
NEGATIVE_AND_BOUNDARY_IDS = (
    "PROV-002-CROSS-TENANT-EVIDENCE-REJECTED",
    "PROV-003-DISALLOWED-ROLE-AND-UNRETAINED-RAW",
    "PROV-004-REPARSE-AND-TAMPER-DETECTION",
    "PROV-005-REDACTED-AND-MISSING-FIELD-CLAIMS-REFUSED",
    "PROV-006-UNSUPPORTED-PLATFORM-PERMISSION-AND-COMPUTE-OPT-IN",
)
ALL_BOUNDARY_IDS = (*POSITIVE_BOUNDARY_IDS, *NEGATIVE_AND_BOUNDARY_IDS)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})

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

_FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
    {
        "password",
        "passwd",
        "client_secret",
        "api_key",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "serial_number",
        "hardware_serial",
        "mac_address",
        "ip_address",
        "user_email",
    }
)


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location, registering sys.modules before exec_module."""
    assert module_key.startswith("uad_e02_wp11_t02_st01_"), module_key
    if module_key in sys.modules:
        return sys.modules[module_key]
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load module at {file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = mod
    spec.loader.exec_module(mod)
    return mod


sp = _load_module(T01_SYS_MODULE_KEY, PARENT_T01_MODULE_PATH)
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


def _assert_raises(
    exc_type: type[BaseException], fn: Any, *args: Any, **kwargs: Any
) -> BaseException:
    try:
        fn(*args, **kwargs)
    except exc_type as exc:
        return exc
    raise AssertionError(f"Expected {exc_type.__name__} to be raised")


def _replay_step_case(
    fixture: dict[str, Any], case: dict[str, Any], obs_entry: dict[str, Any]
) -> dict[str, Any]:
    """Execute a step-based fixture case against ProvenanceStore with separated outcomes."""
    store = sp.ProvenanceStore()
    refs: dict[str, Any] = {}
    failures: list[str] = []
    step_errors: list[dict[str, str]] = []
    valid_checks = 0

    def resolve_ref(value: Any) -> Any:
        if isinstance(value, str) and value.startswith("$"):
            name, _, key = value[1:].partition(".")
            item = refs[name]
            return item[key] if key else item
        return value

    for index, step in enumerate(case["steps"]):
        where = f"{case['name']} step {index} ({step['op']})"
        args = {
            k: resolve_ref(v)
            for k, v in step.items()
            if k not in {"op", "as", "expect", "expect_error"}
        }
        op = step["op"]
        try:
            if op == "put_raw":
                result: Any = store.put_raw(
                    args["tenant"],
                    args["source_id"],
                    args["source_record_id"],
                    args["origin"],
                    args["raw_text"].encode("utf-8"),
                    args["permission"],
                    args["retain"],
                )
            elif op == "project":
                result = store.project(
                    args["tenant"],
                    args["raw"],
                    args["parser"],
                    args["parser_output"],
                    args["redact"],
                    args["permission"],
                )
            elif op == "claim":
                result = store.claim(args["tenant"], args["projection"], args["field"])
            elif op == "trace":
                result = store.trace(args["tenant"], args["claim"])
            elif op == "get_raw":
                result = store.get_raw(
                    args["tenant"], args["role"], args["blob"]
                ).decode("utf-8")
            elif op == "check_origin":
                result = sp.check_origin(args["origin"])
            elif op == "tamper_projection":
                store._projections[args["projection"]]["fields"][args["field"]] = args[
                    "value"
                ]
                result = None
            elif op == "sha256_of":
                result = sp.sha256(args["text"].encode("utf-8"))
            else:
                failures.append(f"{where}: unknown op")
                continue
        except sp.ProvenanceError as exc:
            err_name = type(exc).__name__
            step_errors.append({"op": op, "error": err_name, "message": str(exc)})
            if step.get("expect_error") != err_name:
                failures.append(f"{where}: unexpected {err_name}: {exc}")
            continue
        except Exception as exc:
            failures.append(f"{where}: crashed with {type(exc).__name__}: {exc}")
            continue

        if "expect_error" in step:
            failures.append(f"{where}: expected {step['expect_error']}, got success")
            continue

        if op == "check_origin":
            valid_checks += 1
        if "as" in step:
            refs[step["as"]] = result
        for key, expected in step.get("expect", {}).items():
            actual = result if key == "result" else result.get(key)
            if actual != resolve_ref(expected):
                failures.append(f"{where}: {key} {actual!r} != {resolve_ref(expected)!r}")

    parent_runner_failures = sp.run_case(copy.deepcopy(case))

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
            "steps": copy.deepcopy(case["steps"]),
        },
        "expected": copy.deepcopy(obs_entry["expected_outcome"]),
        "failure_state": copy.deepcopy(obs_entry["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(obs_entry["observed_outcome"]),
            "replayed_failures": failures,
            "parent_runner_failures": parent_runner_failures,
            "replayed_step_errors": step_errors,
            "replayed_valid_checks": valid_checks,
            "refs": copy.deepcopy(refs),
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        },
    }


def _replay_structured_boundary_case(
    fixture: dict[str, Any], bcase: dict[str, Any]
) -> dict[str, Any]:
    """Execute one structured PROV-* boundary case directly against ProvenanceStore."""
    case_id = bcase["case_id"]
    pre = bcase["input_preconditions"]
    replayed_observed: dict[str, Any]
    replayed_failure_state: dict[str, Any]

    if case_id == "PROV-001-TRACE-GPU-TO-RAW-HASH":
        store = sp.ProvenanceStore()
        raw_ref = store.put_raw(
            pre["tenant_id"],
            pre["source_id"],
            "synthetic-gpu-record-1",
            GPU_ORIGIN,
            RAW_GPU_BYTES,
            PERM_A,
            pre["retain"],
        )
        projection = store.project(
            pre["tenant_id"],
            raw_ref,
            {"id": "fixture-boinc-gpu", "version": "1.0.0"},
            {
                "gpu": {"model": "Example GPU X", "memory_bytes": 8589934592},
                "host": {"hostname": "synthetic-host-a"},
            },
            list(pre["redact"]),
            PERM_A,
        )
        claim_id = store.claim(
            pre["tenant_id"], projection["projection_id"], pre["normalized_field"]
        )
        traced = store.trace(pre["tenant_id"], claim_id)
        released = store.get_raw(
            pre["tenant_id"], pre["allowed_roles"][0], raw_ref["blob_id"]
        )
        replayed_observed = {
            "traced_value": traced["value"],
            "raw_digest_matches_sha256": traced["raw_digest"] == sp.sha256(RAW_GPU_BYTES),
            "raw_retained": traced["raw_retained"],
            "hostname_redacted_in_projection": (
                projection["fields"]["host"]["hostname"] == sp.REDACTED
                and "synthetic-host-a" not in json.dumps(projection)
            ),
            "raw_bytes_released_to_auditor": released == RAW_GPU_BYTES,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }
        replayed_failure_state = {
            "rejected": False,
            "error": None,
            "not_a_live_pass": True,
        }
    elif case_id == "PROV-002-CROSS-TENANT-EVIDENCE-REJECTED":
        store = sp.ProvenanceStore()
        owning_tenant = pre["owning_tenant_id"]
        other_tenant = pre["requesting_tenant_id"]
        role = pre["requesting_role"]
        raw_ref = store.put_raw(
            owning_tenant,
            SOURCE_1,
            "synthetic-gpu-record-1",
            GPU_ORIGIN,
            RAW_GPU_BYTES,
            PERM_A,
            True,
        )
        projection = store.project(
            owning_tenant,
            raw_ref,
            {"id": "fixture-boinc-gpu", "version": "1.0.0"},
            {
                "gpu": {"model": "Example GPU X", "memory_bytes": 8589934592},
                "host": {"hostname": "synthetic-host-a"},
            },
            ["host.hostname"],
            PERM_A,
        )
        claim_id = store.claim(owning_tenant, projection["projection_id"], "gpu.model")

        err_get_raw = _assert_raises(
            sp.EvidenceInaccessible, store.get_raw, other_tenant, role, raw_ref["blob_id"]
        )
        err_missing = _assert_raises(
            sp.EvidenceInaccessible, store.get_raw, other_tenant, role, "blob/does-not-exist"
        )
        err_project = _assert_raises(
            sp.EvidenceInaccessible,
            store.project,
            other_tenant,
            raw_ref,
            {"id": "fixture-boinc-gpu", "version": "1.0.0"},
            {"gpu": {"model": "Example GPU X"}},
            [],
            PERM_B,
        )
        err_claim = _assert_raises(
            sp.EvidenceInaccessible, store.claim, other_tenant, projection["projection_id"], "gpu.model"
        )
        err_trace = _assert_raises(
            sp.EvidenceInaccessible, store.trace, other_tenant, claim_id
        )
        same_error = (
            type(err_get_raw) is type(err_missing)
            and str(err_get_raw) == str(err_missing)
        )
        replayed_observed = {
            "get_raw_error": type(err_get_raw).__name__,
            "project_error": type(err_project).__name__,
            "claim_error": type(err_claim).__name__,
            "trace_error": type(err_trace).__name__,
            "missing_blob_error_identical": same_error,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }
        replayed_failure_state = {
            "rejected": True,
            "error": type(err_get_raw).__name__,
            "existence_leaked": not same_error,
            "not_a_live_pass": True,
        }
    elif case_id == "PROV-003-DISALLOWED-ROLE-AND-UNRETAINED-RAW":
        retained_store = sp.ProvenanceStore()
        retained_ref = retained_store.put_raw(
            pre["owning_tenant_id"],
            SOURCE_1,
            "synthetic-gpu-record-1",
            GPU_ORIGIN,
            RAW_GPU_BYTES,
            PERM_A,
            True,
        )
        err_role = _assert_raises(
            sp.EvidenceInaccessible,
            retained_store.get_raw,
            pre["owning_tenant_id"],
            pre["disallowed_role"],
            retained_ref["blob_id"],
        )

        unretained_store = sp.ProvenanceStore()
        unretained_ref = unretained_store.put_raw(
            pre["owning_tenant_id"],
            SOURCE_1,
            "synthetic-gpu-record-1",
            GPU_ORIGIN,
            RAW_GPU_BYTES,
            PERM_A,
            not pre["unretained_mode"],
        )
        projection = unretained_store.project(
            pre["owning_tenant_id"],
            unretained_ref,
            {"id": "fixture-boinc-gpu", "version": "1.0.0"},
            {"gpu": {"model": "Example GPU X", "memory_bytes": 8589934592}},
            [],
            PERM_A,
        )
        claim_id = unretained_store.claim(
            pre["owning_tenant_id"], projection["projection_id"], "gpu.memory_bytes"
        )
        traced = unretained_store.trace(pre["owning_tenant_id"], claim_id)
        err_unretained = _assert_raises(
            sp.EvidenceInaccessible,
            unretained_store.get_raw,
            pre["owning_tenant_id"],
            pre["allowed_roles"][0],
            unretained_ref["blob_id"],
        )
        replayed_observed = {
            "disallowed_role_get_raw_error": type(err_role).__name__,
            "unretained_trace_succeeds": traced["value"] == 8589934592,
            "unretained_raw_retained_flag": traced["raw_retained"],
            "unretained_get_raw_error": type(err_unretained).__name__,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }
        replayed_failure_state = {
            "rejected": True,
            "error": type(err_unretained).__name__,
            "raw_bytes_released": False,
            "not_a_live_pass": True,
        }
    elif case_id == "PROV-004-REPARSE-AND-TAMPER-DETECTION":
        store = sp.ProvenanceStore()
        raw_ref = store.put_raw(
            TENANT_A,
            SOURCE_1,
            "synthetic-gpu-record-1",
            GPU_ORIGIN,
            RAW_GPU_BYTES,
            PERM_A,
            True,
        )
        p1 = store.project(
            TENANT_A,
            raw_ref,
            pre["parser_v1"],
            {"gpu": {"model": "Example GPU X", "memory_bytes": 8589934592}},
            [],
            PERM_A,
        )
        p2 = store.project(
            TENANT_A,
            raw_ref,
            pre["parser_v2"],
            {"gpu": {"model": "Example GPU X", "memory_bytes": 8589934592}},
            [],
            PERM_A,
        )
        claim_id = store.claim(TENANT_A, p2["projection_id"], "gpu.model")
        store._projections[p2["projection_id"]]["fields"]["gpu"] = {
            "model": "Tampered GPU",
            "memory_bytes": 1,
        }
        err_tamper = _assert_raises(sp.LineageMismatch, store.trace, TENANT_A, claim_id)
        replayed_observed = {
            "reparse_match_id_unchanged": p1["match_id"] == p2["match_id"],
            "reparse_raw_digest_unchanged": p1["raw_digest"] == p2["raw_digest"],
            "reparse_projection_digest_changed": (
                p1["projection_digest"] != p2["projection_digest"]
            ),
            "tamper_trace_error": type(err_tamper).__name__,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }
        replayed_failure_state = {
            "rejected": True,
            "error": type(err_tamper).__name__,
            "not_a_live_pass": True,
        }
    elif case_id == "PROV-005-REDACTED-AND-MISSING-FIELD-CLAIMS-REFUSED":
        store = sp.ProvenanceStore()
        raw_ref = store.put_raw(
            TENANT_A,
            SOURCE_1,
            "synthetic-gpu-record-1",
            GPU_ORIGIN,
            RAW_GPU_BYTES,
            PERM_A,
            True,
        )
        projection = store.project(
            TENANT_A,
            raw_ref,
            {"id": "fixture-boinc-gpu", "version": "1.0.0"},
            {
                "gpu": {"model": "Example GPU X", "memory_bytes": 8589934592},
                "host": {"hostname": "synthetic-host-a"},
            },
            list(pre["redacted_fields"]),
            PERM_A,
        )
        err_redacted = _assert_raises(
            sp.ProvenanceError,
            store.claim,
            TENANT_A,
            projection["projection_id"],
            pre["redacted_fields"][0],
        )
        err_missing = _assert_raises(
            sp.ProvenanceError,
            store.claim,
            TENANT_A,
            projection["projection_id"],
            pre["missing_field"],
        )
        replayed_observed = {
            "redacted_projection_marker": copy.deepcopy(
                projection["fields"]["host"]["hostname"]
            ),
            "claim_redacted_error": type(err_redacted).__name__,
            "claim_missing_error": type(err_missing).__name__,
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }
        replayed_failure_state = {
            "rejected": True,
            "error": type(err_redacted).__name__,
            "placeholder_claim_created": len(store._claims) > 0,
            "not_a_live_pass": True,
        }
    elif case_id == "PROV-006-UNSUPPORTED-PLATFORM-PERMISSION-AND-COMPUTE-OPT-IN":
        platform = pre["unsupported_platform"]
        platform_supported = platform in SUPPORTED_PLATFORMS
        platform_status = "supported" if platform_supported else "unsupported"
        platform_failure_state = (
            None if platform_supported else "unsupported_platform"
        )

        store = sp.ProvenanceStore()
        err_perm = _assert_raises(
            sp.ProvenanceError,
            store.put_raw,
            TENANT_A,
            SOURCE_1,
            "synthetic-gpu-record-perm-mismatch",
            GPU_ORIGIN,
            RAW_GPU_BYTES,
            PERM_B if pre["denied_permission_tenant_mismatch"] else PERM_A,
            True,
        )
        assert len(store._blobs) == 0

        compute_allowed = bool(pre["separate_compute_opt_in_granted"])
        compute_disposition = (
            "compute_opt_in_granted" if compute_allowed else "compute_opt_in_required"
        )
        boundaries = fixture["preconditions"]["collection_boundaries"]
        replayed_observed = {
            "platform_status": platform_status,
            "platform_failure_state": platform_failure_state,
            "permission_mismatch_error": type(err_perm).__name__,
            "compute_participation_allowed": compute_allowed,
            "compute_disposition": compute_disposition,
            "unit_records_schema": boundaries["unit_specific_schema"],
            "live_pass": False,
            "telemetry_present": False,
            "credentials_present": False,
        }
        replayed_failure_state = {
            "rejected": True,
            "not_a_live_pass": True,
            "unsupported_platform": platform,
            "denied_permission": "permission_tenant_mismatch",
            "compute_opt_in_missing": not compute_allowed,
        }
    else:
        raise AssertionError(f"Unexpected boundary case_id: {case_id!r}")

    return {
        "case_id": case_id,
        "classification": bcase["classification"],
        "synthetic_only": bool(fixture["synthetic_only"]),
        "synthetic_replay_only": bool(
            fixture["acceptance_evidence"]["synthetic_replay_only"]
        ),
        "live_pass": bool(replayed_observed["live_pass"]),
        "input": copy.deepcopy(pre),
        "expected": copy.deepcopy(bcase["expected_outcome"]),
        "failure_state": copy.deepcopy(bcase["failure_state"]),
        "observed": {
            "fixture_observed": copy.deepcopy(bcase["observed_outcome"]),
            "replayed_observed": replayed_observed,
            "replayed_failure_state": replayed_failure_state,
        },
    }


# ------------------------------------------------------------------ layout & sys.modules


def test_parent_modules_loaded_with_unique_st01_sys_modules_keys() -> None:
    assert T01_SYS_MODULE_KEY.startswith("uad_e02_wp11_t02_st01_")
    assert T02_SYS_MODULE_KEY.startswith("uad_e02_wp11_t02_st01_")
    assert T01_SYS_MODULE_KEY != T02_SYS_MODULE_KEY
    assert sys.modules[T01_SYS_MODULE_KEY] is sp
    assert sys.modules[T02_SYS_MODULE_KEY] is PARENT_T02
    assert Path(sp.__file__).resolve() == PARENT_T01_MODULE_PATH.resolve()
    assert Path(PARENT_T02.__file__).resolve() == PARENT_T02_MODULE_PATH.resolve()

    for attr in (
        "ProvenanceStore",
        "ProvenanceError",
        "InvalidOrigin",
        "EvidenceInaccessible",
        "LineageMismatch",
        "check_origin",
        "sha256",
        "canonical",
        "match_id",
        "run_case",
        "run_fixture",
    ):
        assert hasattr(sp, attr), f"missing T01 attribute {attr}"

    for attr in (
        "test_t01_cases_preserved_and_full_fixture_passes_parent_runner",
        "test_three_collections_boundaries_and_separate_compute_opt_in",
        "test_st01_acceptance_evidence_separates_input_expected_failure_observed",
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
        ROOT / "docs" / "data-model",
        ROOT / "docs" / "architecture",
    ):
        assert not (directory / "__init__.py").exists(), directory


# ------------------------------------------------------------------ metadata & hygiene


def test_fixture_metadata_synthetic_hygiene_and_three_collections_boundary() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in _FORBIDDEN_SECRET_PATTERNS:
        assert pattern.search(raw_text) is None, pattern.pattern

    fixture = json.loads(raw_text)
    assert fixture["contract"] == "uad.source-provenance"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["synthetic"] is True
    assert "Synthetic only" in fixture["note"]
    assert fixture["fixture_id"] == "planning.e02.provenance.v1"
    assert fixture["work_item"] == "UAD-E02-WP11-T02"
    assert fixture["issue"] == 254
    assert fixture["parent"] == {"id": "UAD-E02-WP11", "issue": 86}
    assert fixture["subtask"] == {"id": "UAD-E02-WP11-T02-ST01", "issue": 277}
    assert fixture["synthetic_only"] is True
    assert fixture["contains_device_or_user_telemetry"] is False
    assert fixture["contains_credentials"] is False
    assert fixture["live_operations"] is False

    pre = fixture["preconditions"]
    assert pre["network_access"] == "disabled"
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["offline_replay_only"] is True
    assert pre["telemetry_present"] is False
    assert pre["credentials_present"] is False

    boundaries = pre["collection_boundaries"]
    assert boundaries["independent_schemas"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["raw_evidence_schema"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["passive_discovery_implies_compute_opt_in"] is False

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E02-WP11-T02"
    assert evidence["issue"] == 254
    assert evidence["subtask"] == {"id": "UAD-E02-WP11-T02-ST01", "issue": 277}
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert evidence["unit_records_schema"] == "user_data"
    assert evidence["preserve_source_payload_lineage"] is True
    assert evidence["unverified_fields_explicit"] is True
    assert evidence["separate_compute_opt_in_required"] is True

    keys, strings = _collect_keys_and_strings(fixture)
    lowered_keys = {k.lower() for k in keys}
    assert not (lowered_keys & _FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        lower = text.lower()
        assert "password=" not in lower
        assert "private_key" not in lower

    three_collections_doc = THREE_COLLECTIONS_DOC_PATH.read_text(encoding="utf-8")
    provenance_doc = DOC_PATH.read_text(encoding="utf-8")
    st01_prompt = ST01_PROMPT_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections_doc
        assert schema_name in st01_prompt
    assert "user_data" in provenance_doc
    assert "trace normalized gpu record to raw hash" in st01_prompt.lower()


def test_unsupported_platforms_and_permissions_explicit_and_not_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["preconditions"]["unsupported_platforms_or_permissions"]
    assert unsupported["unsupported_platform_example"] == "plan9"
    assert unsupported["unsupported_platform_disposition"] == "unsupported_platform_no_live_pass"
    assert "unsupported" in unsupported["live_object_storage_or_kms"]
    assert "unsupported" in unsupported["live_host_or_gpu_telemetry_collection"]
    assert unsupported["cross_tenant_raw_or_projection_access"] == "rejected_EvidenceInaccessible"
    assert unsupported["disallowed_role_raw_access"] == "rejected_EvidenceInaccessible"
    assert unsupported["unretained_raw_bytes_release"] == "rejected_EvidenceInaccessible_digest_only"
    assert unsupported["redacted_field_claim"] == "rejected_ProvenanceError"
    assert unsupported["permission_tenant_mismatch"] == "rejected_ProvenanceError"
    assert (
        unsupported["compute_participation_without_separate_opt_in"]
        == "rejected_requires_separate_compute_opt_in"
    )

    prov_006 = _boundaries_by_id(fixture)[
        "PROV-006-UNSUPPORTED-PLATFORM-PERMISSION-AND-COMPUTE-OPT-IN"
    ]
    assert prov_006["expected_outcome"]["platform_status"] == "unsupported"
    assert prov_006["expected_outcome"]["platform_failure_state"] == "unsupported_platform"
    assert prov_006["expected_outcome"]["compute_participation_allowed"] is False
    assert prov_006["expected_outcome"]["compute_disposition"] == "compute_opt_in_required"
    assert prov_006["expected_outcome"]["live_pass"] is False
    assert prov_006["observed_outcome"]["live_pass"] is False


def test_negative_and_boundary_case_inventory_completeness() -> None:
    fixture = _load_fixture()
    cases = _cases_by_name(fixture)
    observations = _observations_by_name(fixture)
    boundaries = _boundaries_by_id(fixture)

    assert tuple(cases) == ALL_CASE_NAMES
    assert set(observations) == set(ALL_CASE_NAMES)
    assert set(POSITIVE_CASE_NAMES).isdisjoint(NEGATIVE_AND_BOUNDARY_CASE_NAMES)

    neg_and_boundary_names = tuple(
        obs["name"]
        for obs in fixture["acceptance_evidence"]["case_observations"]
        if obs["classification"] in {"negative", "boundary"}
    )
    assert neg_and_boundary_names == NEGATIVE_AND_BOUNDARY_CASE_NAMES

    for obs in observations.values():
        assert obs["classification"] in ALLOWED_CLASSIFICATIONS
        assert set(("input_preconditions", "expected_outcome", "failure_state", "observed_outcome")) <= set(obs)
        assert obs["expected_outcome"] is not obs["observed_outcome"]
        assert obs["input_preconditions"]["offline_replay_only"] is True
        assert obs["failure_state"]["not_a_live_pass"] is True
        assert obs["observed_outcome"]["live_pass"] is False
        assert obs["observed_outcome"]["telemetry_present"] is False
        assert obs["observed_outcome"]["credentials_present"] is False

    assert tuple(boundaries) == ALL_BOUNDARY_IDS
    for bcase in boundaries.values():
        assert bcase["classification"] in ALLOWED_CLASSIFICATIONS
        assert set(("input_preconditions", "expected_outcome", "failure_state", "observed_outcome")) <= set(bcase)
        assert bcase["expected_outcome"] is not bcase["observed_outcome"]
        assert bcase["input_preconditions"]["offline_replay_only"] is True
        assert bcase["failure_state"]["not_a_live_pass"] is True
        assert bcase["observed_outcome"]["live_pass"] is False
        assert bcase["observed_outcome"]["telemetry_present"] is False
        assert bcase["observed_outcome"]["credentials_present"] is False


# ------------------------------------------------------------------ step-case replay


@pytest.mark.parametrize("case_name", NEGATIVE_AND_BOUNDARY_CASE_NAMES)
def test_replay_negative_and_boundary_step_case_against_source_provenance(
    case_name: str,
) -> None:
    fixture = _load_fixture()
    case = _cases_by_name(fixture)[case_name]
    obs_entry = _observations_by_name(fixture)[case_name]
    record = _replay_step_case(fixture, case, obs_entry)

    assert record["synthetic_only"] is True
    assert record["synthetic_replay_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    failure_state = record["failure_state"]
    observed = record["observed"]
    fixture_obs = observed["fixture_observed"]

    assert observed["replayed_failures"] == []
    assert observed["parent_runner_failures"] == []
    assert fixture_obs["failures"] == 0
    assert observed["live_pass"] is False
    assert fixture_obs["live_pass"] is False
    assert observed["telemetry_present"] is False
    assert fixture_obs["telemetry_present"] is False
    assert observed["credentials_present"] is False
    assert fixture_obs["credentials_present"] is False
    assert failure_state["not_a_live_pass"] is True

    captured_error_names = [err["error"] for err in observed["replayed_step_errors"]]
    if record["classification"] == "negative":
        assert failure_state["rejected"] is True
        assert captured_error_names
        assert all(err_name == failure_state["error"] for err_name in captured_error_names)
        assert fixture_obs["error"] == failure_state["error"]
    elif case_name == "raw-not-retained-keeps-digest-only":
        assert failure_state["raw_bytes_withheld"] is True
        assert captured_error_names == [failure_state["error"]]
        assert expected["trace_raw_retained"] is False
        assert fixture_obs["raw_retained"] is False
    elif case_name == "reparse-keeps-match-id":
        assert failure_state["rejected"] is False
        assert failure_state["error"] is None
        assert captured_error_names == []
        p1 = observed["refs"]["p1"]
        p2 = observed["refs"]["p2"]
        assert p1["match_id"] == p2["match_id"]
        assert p1["raw_digest"] == p2["raw_digest"]
        assert p1["projection_digest"] != p2["projection_digest"]
        assert fixture_obs["match_id_unchanged"] is True
    elif case_name in {"origin-rules", "origin-boundary-rules"}:
        assert failure_state["invalid_origins_rejected"] is True
        assert observed["replayed_valid_checks"] == expected["valid_checks"]
        expected_invalid_count = obs_entry["input_preconditions"]["checks"] - expected["valid_checks"]
        assert len(captured_error_names) == expected_invalid_count
        assert all(
            err_name == expected["invalid_checks_error"]
            for err_name in captured_error_names
        )
    else:
        raise AssertionError(f"Unhandled case classification for {case_name!r}")

    # Mutating a copy of observed must never alter expected or input.
    probe = copy.deepcopy(observed)
    probe["live_pass"] = True
    probe["replayed_failures"].append("mutated_probe_failure")
    assert record["expected"] == obs_entry["expected_outcome"]
    assert record["input"]["preconditions"] == obs_entry["input_preconditions"]


# ------------------------------------------------------------------ boundary-case replay


@pytest.mark.parametrize("case_id", ALL_BOUNDARY_IDS)
def test_replay_structured_boundary_case_against_source_provenance(
    case_id: str,
) -> None:
    fixture = _load_fixture()
    bcase = _boundaries_by_id(fixture)[case_id]
    record = _replay_structured_boundary_case(fixture, bcase)

    assert record["synthetic_only"] is True
    assert record["synthetic_replay_only"] is True
    assert record["live_pass"] is False
    assert record["expected"] is not record["observed"]

    expected = record["expected"]
    observed = record["observed"]
    replayed_obs = observed["replayed_observed"]
    fixture_obs = observed["fixture_observed"]

    assert replayed_obs == fixture_obs
    assert observed["replayed_failure_state"] == record["failure_state"]
    assert replayed_obs["live_pass"] is False
    assert replayed_obs["telemetry_present"] is False
    assert replayed_obs["credentials_present"] is False
    assert record["failure_state"]["not_a_live_pass"] is True

    for key, val in expected.items():
        assert replayed_obs[key] == val, (case_id, key, replayed_obs[key], val)

    # Mutating a copy of observed must never alter expected or input.
    probe = copy.deepcopy(observed)
    probe["replayed_observed"]["live_pass"] = True
    probe["replayed_failure_state"]["not_a_live_pass"] = False
    assert record["expected"] == bcase["expected_outcome"]
    assert record["input"] == bcase["input_preconditions"]


# ------------------------------------------------------------------ targeted domain contracts


def test_gpu_lineage_cross_tenant_isolation_and_non_leaking_errors() -> None:
    expected_digest = "sha256:" + hashlib.sha256(RAW_GPU_BYTES).hexdigest()
    assert sp.sha256(RAW_GPU_BYTES) == expected_digest

    store = sp.ProvenanceStore()
    raw_ref = store.put_raw(
        TENANT_A, SOURCE_1, "synthetic-gpu-record-1", GPU_ORIGIN, RAW_GPU_BYTES, PERM_A, True
    )
    projection = store.project(
        TENANT_A,
        raw_ref,
        {"id": "fixture-boinc-gpu", "version": "1.0.0"},
        {
            "gpu": {"model": "Example GPU X", "memory_bytes": 8589934592},
            "host": {"hostname": "synthetic-host-a"},
        },
        ["host.hostname"],
        PERM_A,
    )
    assert projection["fields"]["host"]["hostname"] == sp.REDACTED
    assert "synthetic-host-a" not in json.dumps(projection)
    assert "<coproc_cuda>" not in json.dumps(projection)

    model_claim = store.claim(TENANT_A, projection["projection_id"], "gpu.model")
    mem_claim = store.claim(TENANT_A, projection["projection_id"], "gpu.memory_bytes")
    traced_model = store.trace(TENANT_A, model_claim)
    traced_mem = store.trace(TENANT_A, mem_claim)
    assert traced_model["value"] == "Example GPU X"
    assert traced_model["raw_digest"] == expected_digest
    assert traced_model["match_id"] == raw_ref["match_id"]
    assert traced_mem["value"] == 8589934592
    assert traced_mem["raw_digest"] == expected_digest

    cross_err = _assert_raises(
        sp.EvidenceInaccessible,
        store.get_raw,
        TENANT_B,
        "provenance_auditor",
        raw_ref["blob_id"],
    )
    missing_err = _assert_raises(
        sp.EvidenceInaccessible,
        store.get_raw,
        TENANT_B,
        "provenance_auditor",
        "blob/does-not-exist",
    )
    assert type(cross_err) is type(missing_err)
    assert str(cross_err) == str(missing_err)

    _assert_raises(
        sp.EvidenceInaccessible,
        store.project,
        TENANT_B,
        raw_ref,
        {"id": "fixture-boinc-gpu", "version": "1.0.0"},
        {"gpu": {"model": "Example GPU X"}},
        [],
        PERM_B,
    )
    _assert_raises(
        sp.EvidenceInaccessible, store.claim, TENANT_B, projection["projection_id"], "gpu.model"
    )
    _assert_raises(sp.EvidenceInaccessible, store.trace, TENANT_B, model_claim)


def test_tampering_permission_mismatch_origin_and_raw_corruption_boundaries() -> None:
    # Permission tenant mismatch fails closed before storing any blob.
    mismatch_store = sp.ProvenanceStore()
    _assert_raises(
        sp.ProvenanceError,
        mismatch_store.put_raw,
        TENANT_A,
        SOURCE_1,
        "synthetic-gpu-record-perm-mismatch",
        GPU_ORIGIN,
        RAW_GPU_BYTES,
        PERM_B,
        True,
    )
    assert len(mismatch_store._blobs) == 0

    # Redacted/missing field claims refuse without creating placeholder claims.
    claim_store = sp.ProvenanceStore()
    ref = claim_store.put_raw(
        TENANT_A, SOURCE_1, "synthetic-gpu-record-1", GPU_ORIGIN, RAW_GPU_BYTES, PERM_A, True
    )
    proj = claim_store.project(
        TENANT_A,
        ref,
        {"id": "fixture-boinc-gpu", "version": "1.0.0"},
        {
            "gpu": {"model": "Example GPU X", "memory_bytes": 8589934592},
            "host": {"hostname": "synthetic-host-a"},
        },
        ["host.hostname"],
        PERM_A,
    )
    _assert_raises(sp.ProvenanceError, claim_store.claim, TENANT_A, proj["projection_id"], "host.hostname")
    _assert_raises(sp.ProvenanceError, claim_store.claim, TENANT_A, proj["projection_id"], "gpu.nonexistent_field")
    assert len(claim_store._claims) == 0

    # Raw byte corruption is detected on trace() in addition to projection tampering.
    corrupt_store = sp.ProvenanceStore()
    ref2 = corrupt_store.put_raw(
        TENANT_A, SOURCE_1, "synthetic-gpu-record-1", GPU_ORIGIN, RAW_GPU_BYTES, PERM_A, True
    )
    proj2 = corrupt_store.project(
        TENANT_A,
        ref2,
        {"id": "fixture-boinc-gpu", "version": "1.0.0"},
        {"gpu": {"model": "Example GPU X"}},
        [],
        PERM_A,
    )
    claim2 = corrupt_store.claim(TENANT_A, proj2["projection_id"], "gpu.model")
    corrupt_store._blobs[ref2["blob_id"]]["bytes"] = b"<coproc_cuda><name>Corrupted</name></coproc_cuda>"
    _assert_raises(sp.LineageMismatch, corrupt_store.trace, TENANT_A, claim2)

    # Missing device_local keys fail closed with InvalidOrigin.
    for required_key in ("tenant_id", "device_id", "collector", "locator"):
        bad_origin = dict(GPU_ORIGIN)
        bad_origin[required_key] = ""
        _assert_raises(sp.InvalidOrigin, sp.check_origin, bad_origin)

    # Changing raw content rotates match_id, whereas re-parsing keeps match_id.
    changed_ref = claim_store.put_raw(
        TENANT_A,
        SOURCE_1,
        "synthetic-gpu-record-1",
        GPU_ORIGIN,
        b"<coproc_cuda><name>Example GPU Y</name></coproc_cuda>",
        PERM_A,
        True,
    )
    assert changed_ref["match_id"] != ref["match_id"]


def test_deterministic_replay_and_fixture_immutability() -> None:
    fixture = _load_fixture()
    snapshot = copy.deepcopy(fixture)
    cases = _cases_by_name(fixture)
    observations = _observations_by_name(fixture)
    boundaries = _boundaries_by_id(fixture)

    first_steps = [
        _replay_step_case(fixture, cases[name], observations[name])
        for name in NEGATIVE_AND_BOUNDARY_CASE_NAMES
    ]
    second_steps = [
        _replay_step_case(fixture, cases[name], observations[name])
        for name in NEGATIVE_AND_BOUNDARY_CASE_NAMES
    ]
    assert first_steps == second_steps

    first_bounds = [
        _replay_structured_boundary_case(fixture, boundaries[cid])
        for cid in ALL_BOUNDARY_IDS
    ]
    second_bounds = [
        _replay_structured_boundary_case(fixture, boundaries[cid])
        for cid in ALL_BOUNDARY_IDS
    ]
    assert first_bounds == second_bounds
    assert fixture == snapshot
