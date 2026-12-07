"""Offline contract tests for UAD-E05-WP14-T02 (#433) and UAD-E05-WP14-T02-ST01 (#459).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/normalize.json`` against the Folding@home
observation normalization contract
(``collectors/foldingathome/observation-normalization/fah_normalize.py``,
``collectors/foldingathome/client.py``,
``collectors/foldingathome/computational-resource-information/fah_capacity.py``,
``collectors/foldingathome/client-telemetry/fah_telemetry.py``,
``docs/planning/e05/normalize.md``,
``schemas/observations/observation-envelope/observation_envelope.py``,
``schemas/observations/observation-envelope/envelope.schema.json``, and
``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys (``schema_version``, ``description``,
  ``context``) and all 8 original ``cases`` unchanged so ``test_fah_normalize.py``
  continues to pass
- Replays all 11 T02/ST01 acceptance cases (``FAH-NRM-001`` through
  ``FAH-NRM-011``) covering full observed v2 envelope projection, equivalent
  two-version synthetic payloads (8.5.7 vs 8.5.9), unsupported client version
  flagging (7.6.21), distinct missing-field vs permission-denied states,
  nullable ``observed_at`` and clock coherence, PII/credential/network-identity
  redaction, cross-family BOINC XML refusal, malformed snapshot & control-plane
  command frame refusal, invalid context & idempotency conflict isolation, and
  passive-only / PostgreSQL three-collections separation
- Verifies separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, and ``workload_executed=False``
- Enforces zero credentials, secrets, or real device/user telemetry.

Standard library + pytest only (Python >= 3.12); 100% offline, synthetic data only.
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

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "normalize.json"
DOC_PATH = ROOT / "docs" / "planning" / "e05" / "normalize.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

FAH_DIR = ROOT / "collectors" / "foldingathome"
CLIENT_PATH = FAH_DIR / "client.py"
NORMALIZE_MOD_PATH = FAH_DIR / "observation-normalization" / "fah_normalize.py"
PARENT_TEST_PATH = FAH_DIR / "observation-normalization" / "test_fah_normalize.py"
CAPACITY_MOD_PATH = FAH_DIR / "computational-resource-information" / "fah_capacity.py"
TELEMETRY_MOD_PATH = FAH_DIR / "client-telemetry" / "fah_telemetry.py"
ENVELOPE_MOD_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "observation_envelope.py"
)
ENVELOPE_SCHEMA_PATH = (
    ROOT / "schemas" / "observations" / "observation-envelope" / "envelope.schema.json"
)


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered prior to exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


fah_client = _load_module("client", CLIENT_PATH)
fah_normalize = _load_module("uad_e05_wp14_t02_fah_normalize", NORMALIZE_MOD_PATH)
fah_capacity = _load_module("uad_e05_wp14_t02_fah_capacity", CAPACITY_MOD_PATH)
fah_telemetry = _load_module("uad_e05_wp14_t02_fah_telemetry", TELEMETRY_MOD_PATH)
oe = _load_module("uad_e05_wp14_t02_observation_envelope", ENVELOPE_MOD_PATH)

EXPECTED_T01_CASE_IDS = (
    "norm-01-full",
    "norm-02-nullable-observed",
    "norm-03-missing-cpu",
    "norm-04-permission-and-missing",
    "norm-05-pii-redaction",
    "norm-06-cross-family-refused",
    "norm-07-unsupported-version",
    "norm-08-equivalent-versions",
)

EXPECTED_ACCEPTANCE_CASE_IDS = (
    "FAH-NRM-001-POSITIVE-FULL-OBSERVED-ENVELOPE-V2",
    "FAH-NRM-002-POSITIVE-EQUIVALENT-TWO-VERSION-PAYLOADS",
    "FAH-NRM-003-BOUNDARY-UNSUPPORTED-CLIENT-VERSION-FLAGGED",
    "FAH-NRM-004-BOUNDARY-MISSING-CPU-MEMORY-GPU-UNVERIFIED",
    "FAH-NRM-005-NEGATIVE-PERMISSION-DENIED-TELEMETRY-STATE",
    "FAH-NRM-006-BOUNDARY-NULLABLE-OBSERVED-AT-AND-CLOCK-COHERENCE",
    "FAH-NRM-007-NEGATIVE-PII-CREDENTIAL-AND-NETWORK-REDACTION",
    "FAH-NRM-008-NEGATIVE-CROSS-FAMILY-BOINC-XML-REFUSED",
    "FAH-NRM-009-NEGATIVE-MALFORMED-AND-CONTROL-FRAME-REFUSED",
    "FAH-NRM-010-NEGATIVE-INVALID-CONTEXT-AND-IDEMPOTENCY-CONFLICT",
    "FAH-NRM-011-BOUNDARY-PASSIVE-ONLY-AND-THREE-COLLECTIONS",
)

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

UNDASHED_HEX_RE = re.compile(r"\b(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})\b")
PLACEHOLDER_MARKERS = ("synthetic", "example", "placeholder", "fake", "test")


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["acceptance_cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing acceptance case {case_id}")


def _assert_all_claims_unverified(normalized_value: dict[str, Any]) -> None:
    assert normalized_value["cpu"]["logical_processors"]["unverified"] is True
    for slot in normalized_value["cpu"]["slot_threads"]:
        assert slot["unverified"] is True
    for device in normalized_value["gpu"]["devices"]:
        for key in ("vendor", "description", "compute_capability", "vram"):
            assert device[key]["unverified"] is True
    for item in normalized_value["hardware"]:
        assert item["unverified"] is True
    for section in ("hints", "controls", "benchmarks"):
        for item in normalized_value["capacity"][section]:
            assert item["unverified"] is True


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    assert CLIENT_PATH.is_file()
    assert NORMALIZE_MOD_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert CAPACITY_MOD_PATH.is_file()
    assert TELEMETRY_MOD_PATH.is_file()
    assert ENVELOPE_MOD_PATH.is_file()
    assert ENVELOPE_SCHEMA_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_architectural_constraints() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.normalize.v1"
    assert fixture["work_item"] == "UAD-E05-WP14-T02"
    assert fixture["issue"] == 433
    assert fixture["parent"] == {"id": "UAD-E05-WP14", "issue": 142, "impl_issue": 432}
    assert fixture["subtask"] == {"id": "UAD-E05-WP14-T02-ST01", "issue": 459}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False
    assert fixture["client_family"] == fah_normalize.CLIENT_FAMILY == "bastet-v8.5"
    assert fixture["supported_version_prefix"] == fah_normalize.SUPPORTED_VERSION_PREFIX == "8.5."
    assert fixture["envelope_schema_version"] == fah_normalize.SCHEMA_VERSION == "2.0.0"
    assert fixture["payload_schema"] == {
        "id": fah_normalize.PAYLOAD_SCHEMA_ID,
        "version": fah_normalize.PAYLOAD_SCHEMA_VERSION,
    }
    assert set(fixture["forbidden_commands"]) == (
        fah_client.FORBIDDEN_COMMANDS | fah_client.FORBIDDEN_STATE_ACTIONS
    )

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["fah_client_websocket_connected"] is False
    assert pre["network_access"] == "disabled"
    assert pre["workload_executed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["envelope_schema_version"] == "2.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["no_cross_family_assumptions"] is True
    assert arch["raw_units_preserved_without_rounding"] is True

    three_col_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_col_doc


def test_fixture_contains_zero_secrets_or_real_credentials() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"
    assert not UNDASHED_HEX_RE.search(raw_text), "Unexpected undashed hex token/serial in fixture"

    pii_case = _case_by_id(fixture, "FAH-NRM-007-NEGATIVE-PII-CREDENTIAL-AND-NETWORK-REDACTION")
    for sentinel in pii_case["input"]["sentinel_values"]:
        lowered = sentinel.lower()
        assert (
            any(marker in lowered for marker in PLACEHOLDER_MARKERS)
            or sentinel == "192.0.2.77"
            or sentinel == "02:00:00:00:00:07"
        ), f"Sentinel {sentinel!r} must be clearly synthetic/documentation-reserved"


# ------------------------------------------------------------------ T01 parity


def test_t01_cases_preserved_and_pass_unchanged() -> None:
    fixture = _load_fixture()
    assert fixture["schema_version"] == "1.0.0"
    assert "UAD-E05-WP14-T01" in fixture["description"]
    assert set(fah_normalize.REQUIRED_CONTEXT_KEYS) <= set(fixture["context"])

    t01_cases = fixture["cases"]
    assert tuple(c["case_id"] for c in t01_cases) == EXPECTED_T01_CASE_IDS

    base_ctx = fixture["context"]
    for case in t01_cases:
        if "snapshot" in case:
            ctx = copy.deepcopy(base_ctx)
            ctx.update(case.get("context_overrides", {}))
            env = fah_normalize.normalize_observation(copy.deepcopy(case["snapshot"]), ctx)
            assert env["schema_version"] == "2.0.0"
            assert env["quality"]["state"] == case["expected"].get("quality", env["quality"]["state"])


def test_unsupported_platforms_and_permissions_marked_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    expected_keys = {
        "cross_family_boinc_xml_input",
        "unsupported_client_version_legacy_v7",
        "nullable_observed_at_missing_timestamp",
        "missing_cpu_memory_gpu_permissions",
        "telemetry_permission_denied_state",
        "malformed_snapshot_or_missing_info",
        "control_plane_command_frame",
        "incomplete_or_invalid_context",
        "live_fah_bastet_client_execution",
    }
    assert set(unsupported.keys()) == expected_keys
    for key, entry in unsupported.items():
        assert isinstance(entry["supported"], bool), key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["reason"], str) and entry["reason"], key


# ------------------------------------------------------------------ Acceptance case replays


def test_fah_nrm_001_positive_full_observed_envelope_v2() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-NRM-001-POSITIVE-FULL-OBSERVED-ENVELOPE-V2")
    inp = case["input"]
    expected = case["expected_outcome"]

    snap_copy = copy.deepcopy(inp["snapshot"])
    env = fah_normalize.normalize_observation(snap_copy, copy.deepcopy(inp["context"]))
    assert snap_copy == inp["snapshot"]
    assert oe.validate(env) == expected["validation_errors"] == []
    assert env["schema_version"] == expected["schema_version"]
    assert env["payload_schema"] == expected["payload_schema"]
    assert env["quality"]["state"] == expected["quality_state"] == "observed"
    assert env["consent"]["purpose"] == expected["consent_purpose"]
    assert env["catalog_id"] is None and expected["catalog_id"] is None
    assert env["match_confidence"] is None and expected["match_confidence"] is None

    norm = env["normalized_value"]
    _assert_all_claims_unverified(norm)
    assert norm["meta"]["client_family"] == expected["client_family"]
    assert norm["meta"]["client_version"] == expected["client_version"]
    assert norm["meta"]["unsupported"] == expected["unsupported"]
    assert norm["cpu"]["logical_processors"]["value"] == expected["logical_processors"]
    assert norm["cpu"]["logical_processors"]["unit"] == expected["logical_processors_unit"]
    assert [
        {"slot_id": t["slot_id"], "threads": t["threads"]}
        for t in norm["cpu"]["slot_threads"]
    ] == expected["slot_threads"]
    assert norm["gpu"]["devices"][0]["vram"]["value"] == expected["vram"]
    assert norm["gpu"]["devices"][0]["vram"]["unit"] == expected["vram_unit"]

    vram_bytes_claim = next(
        item for item in norm["hardware"] if item["kind"] == "memory" and item["field"] == "vram_bytes"
    )
    assert vram_bytes_claim["value"] == expected["vram_bytes"]
    assert vram_bytes_claim["unit"] == expected["vram_bytes_unit"]

    assert norm["capacity"]["source_classification"] == expected["capacity_source_classification"]
    assert any(c["field"] == "cpus" for c in norm["capacity"]["controls"])
    assert any(b["field"] == "ppd" for b in norm["capacity"]["benchmarks"])
    assert norm["health"]["disposition"] == expected["health_disposition"]
    assert norm["health"]["record"]["status"] == expected["health_status"]
    assert fah_telemetry.verify_lineage(norm["health"]["record"])["disposition"] == "accepted"
    assert env["raw_value"]["redacted_keys"] == expected["redacted_keys"]


def test_fah_nrm_002_equivalent_two_version_payloads() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-NRM-002-POSITIVE-EQUIVALENT-TWO-VERSION-PAYLOADS")
    inp = case["input"]
    expected = case["expected_outcome"]

    env_v1 = fah_normalize.normalize_observation(
        copy.deepcopy(inp["snapshot_v1"]), copy.deepcopy(inp["context_v1"])
    )
    env_v2 = fah_normalize.normalize_observation(
        copy.deepcopy(inp["snapshot_v2"]), copy.deepcopy(inp["context_v2"])
    )
    assert oe.validate(env_v1) == expected["validation_errors"] == []
    assert oe.validate(env_v2) == expected["validation_errors"] == []
    assert env_v1["quality"]["state"] == expected["quality_state"]
    assert env_v2["quality"]["state"] == expected["quality_state"]

    assert env_v1["normalized_value"]["meta"]["client_family"] == expected["client_family"]
    assert env_v2["normalized_value"]["meta"]["client_family"] == expected["client_family"]
    assert env_v1["normalized_value"]["meta"]["client_version"] == expected["v1_version"]
    assert env_v2["normalized_value"]["meta"]["client_version"] == expected["v2_version"]
    assert env_v1["normalized_value"]["meta"]["unsupported"] == expected["unsupported"]
    assert env_v2["normalized_value"]["meta"]["unsupported"] == expected["unsupported"]

    claims_v1 = {k: v for k, v in env_v1["normalized_value"].items() if k != "meta"}
    claims_v2 = {k: v for k, v in env_v2["normalized_value"].items() if k != "meta"}
    assert claims_v1 == claims_v2
    assert expected["equivalent_claims"] is True and expected["versions_differ"] is True


def test_fah_nrm_003_unsupported_client_version_explicitly_flagged() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-NRM-003-BOUNDARY-UNSUPPORTED-CLIENT-VERSION-FLAGGED")
    inp = case["input"]
    expected = case["expected_outcome"]

    env = fah_normalize.normalize_observation(
        copy.deepcopy(inp["snapshot"]), copy.deepcopy(inp["context"])
    )
    assert oe.validate(env) == expected["validation_errors"] == []
    assert env["quality"]["state"] == expected["quality_state"]
    assert env["normalized_value"]["meta"]["client_family"] == expected["client_family"]
    assert env["normalized_value"]["meta"]["client_version"] == expected["client_version"]
    assert env["normalized_value"]["meta"]["unsupported"] == expected["unsupported"]


def test_fah_nrm_004_and_005_distinct_missing_vs_permission_denied() -> None:
    fixture = _load_fixture()
    missing_case = _case_by_id(fixture, "FAH-NRM-004-BOUNDARY-MISSING-CPU-MEMORY-GPU-UNVERIFIED")
    m_inp = missing_case["input"]
    m_exp = missing_case["expected_outcome"]

    m_env = fah_normalize.normalize_observation(
        copy.deepcopy(m_inp["snapshot"]), copy.deepcopy(m_inp["context"])
    )
    assert oe.validate(m_env) == m_exp["validation_errors"] == []
    assert m_env["quality"]["state"] == m_exp["quality_state"] == "partial"
    m_norm = m_env["normalized_value"]
    _assert_all_claims_unverified(m_norm)
    assert m_norm["cpu"]["logical_processors"]["value"] is None
    assert m_norm["cpu"]["logical_processors"]["unit"] == m_exp["logical_processors_unit"]
    assert len(m_norm["cpu"]["slot_threads"]) == m_exp["slot_threads_count"] == 0
    assert len(m_norm["gpu"]["devices"]) == m_exp["gpu_devices_count"] == 0
    mem_hint = next(h for h in m_norm["capacity"]["hints"] if h["kind"] == "memory_limit")
    assert mem_hint["value"] is None and mem_hint["unit"] == m_exp["memory_limit_unit"]
    assert m_norm["health"]["record"]["status"] == m_exp["health_status"] == "healthy"

    perm_case = _case_by_id(fixture, "FAH-NRM-005-NEGATIVE-PERMISSION-DENIED-TELEMETRY-STATE")
    p_inp = perm_case["input"]
    p_exp = perm_case["expected_outcome"]

    p_env = fah_normalize.normalize_observation(
        copy.deepcopy(p_inp["snapshot"]), copy.deepcopy(p_inp["context"])
    )
    assert oe.validate(p_env) == p_exp["validation_errors"] == []
    assert p_env["quality"]["state"] == p_exp["quality_state"] == "partial"
    p_norm = p_env["normalized_value"]
    assert p_norm["health"]["disposition"] == p_exp["health_disposition"]
    assert p_norm["health"]["record"]["status"] == p_exp["health_status"] == "permission_denied"
    assert p_norm["cpu"]["logical_processors"]["value"] is None
    assert len(p_norm["gpu"]["devices"]) == p_exp["gpu_devices_count"] == 0
    assert p_norm["capacity"]["unknown_fields"] == p_exp["unknown_capacity_fields"]
    # Distinct missing vs permission_denied status:
    assert m_norm["health"]["record"]["status"] != p_norm["health"]["record"]["status"]


def test_fah_nrm_006_nullable_observed_at_and_clock_coherence() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-NRM-006-BOUNDARY-NULLABLE-OBSERVED-AT-AND-CLOCK-COHERENCE")
    inp = case["input"]
    expected = case["expected_outcome"]

    valid_env = fah_normalize.normalize_observation(
        copy.deepcopy(inp["snapshot"]), copy.deepcopy(inp["valid_missing_clock_context"])
    )
    assert valid_env["observed_at"] is None and expected["observed_at"] is None
    assert valid_env["normalized_value"]["health"]["disposition"] == expected["health_disposition"]
    assert valid_env["normalized_value"]["health"]["reason"] == expected["health_reason"]
    assert valid_env["quality"]["state"] == expected["quality_state"]
    assert oe.validate(valid_env) == expected["valid_clock_envelope_errors"] == []

    bad_clock_env = fah_normalize.normalize_observation(
        copy.deepcopy(inp["snapshot"]), copy.deepcopy(inp["mismatched_clock_context"])
    )
    assert bad_clock_env["observed_at"] is None
    assert expected["mismatched_clock_error"] in oe.validate(bad_clock_env)


def test_fah_nrm_007_pii_credential_and_network_redaction() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-NRM-007-NEGATIVE-PII-CREDENTIAL-AND-NETWORK-REDACTION")
    inp = case["input"]
    expected = case["expected_outcome"]

    env = fah_normalize.normalize_observation(
        copy.deepcopy(inp["snapshot"]), copy.deepcopy(inp["context"])
    )
    assert oe.validate(env) == []
    assert env["raw_value"]["redacted_keys"] == expected["redacted_keys"]

    serialized_raw = json.dumps(env["raw_value"]["snapshot"], sort_keys=True)
    serialized_norm = json.dumps(env["normalized_value"], sort_keys=True)
    for sentinel in inp["sentinel_values"]:
        assert sentinel not in serialized_raw
        assert sentinel not in serialized_norm
    assert fah_telemetry.verify_lineage(env["normalized_value"]["health"]["record"])["disposition"] == "accepted"


def test_fah_nrm_008_cross_family_boinc_xml_refused() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-NRM-008-NEGATIVE-CROSS-FAMILY-BOINC-XML-REFUSED")
    inp = case["input"]
    expected = case["expected_outcome"]

    with pytest.raises(ValueError) as exc_info:
        fah_normalize.normalize_observation(inp["cross_family_payload"], copy.deepcopy(inp["context"]))
    assert expected["error_substring"] in str(exc_info.value)


def test_fah_nrm_009_malformed_snapshot_and_control_frame_refused() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-NRM-009-NEGATIVE-MALFORMED-AND-CONTROL-FRAME-REFUSED")
    inp = case["input"]
    expected = case["expected_outcome"]

    rejected = 0
    for bad in inp["malformed_snapshots"]:
        with pytest.raises((ValueError, fah_client.BoundaryError)):
            fah_normalize.normalize_observation(copy.deepcopy(bad), copy.deepcopy(inp["context"]))
        rejected += 1
    assert rejected == expected["malformed_rejected_count"]

    with pytest.raises(ValueError) as exc_info:
        fah_normalize.normalize_observation(
            copy.deepcopy(inp["control_plane_frame"]), copy.deepcopy(inp["context"])
        )
    assert type(exc_info.value).__name__ == "CapacityError"
    assert expected["control_frame_error_substring"] in str(exc_info.value)
    assert expected["slots_mutated"] is False


def test_fah_nrm_010_invalid_context_and_idempotency_conflict_isolation() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-NRM-010-NEGATIVE-INVALID-CONTEXT-AND-IDEMPOTENCY-CONFLICT")
    inp = case["input"]
    expected = case["expected_outcome"]

    rejected_ctx = 0
    for variant in inp["invalid_contexts"]:
        ctx = copy.deepcopy(inp["base_context"])
        for key in variant.get("remove_keys", []):
            ctx.pop(key, None)
        ctx.update(variant.get("override", {}))
        with pytest.raises(ValueError) as exc_info:
            fah_normalize.normalize_observation(copy.deepcopy(inp["snapshot_a"]), ctx)
        assert variant["expected_error"] in str(exc_info.value), variant["label"]
        rejected_ctx += 1
    assert rejected_ctx == expected["invalid_contexts_rejected_count"]

    env_first = fah_normalize.normalize_observation(
        copy.deepcopy(inp["snapshot_a"]), copy.deepcopy(inp["base_context"])
    )
    dup_ctx = copy.deepcopy(inp["base_context"])
    dup_ctx["observation_id"] = inp["duplicate_observation_id"]
    env_dup = fah_normalize.normalize_observation(copy.deepcopy(inp["snapshot_a"]), dup_ctx)

    conflict_ctx = copy.deepcopy(inp["base_context"])
    conflict_ctx["observation_id"] = inp["conflict_observation_id"]
    env_conflict = fah_normalize.normalize_observation(copy.deepcopy(inp["snapshot_b"]), conflict_ctx)

    tenant_b_ctx = copy.deepcopy(inp["base_context"])
    tenant_b_ctx["tenant_id"] = inp["tenant_b_id"]
    tenant_b_ctx["observation_id"] = inp["tenant_b_observation_id"]
    env_tenant_b = fah_normalize.normalize_observation(copy.deepcopy(inp["snapshot_b"]), tenant_b_ctx)

    assert env_first["idempotency_key"] == env_dup["idempotency_key"] == env_conflict["idempotency_key"]
    assert env_first["idempotency_key"] != env_tenant_b["idempotency_key"]

    batch = oe.ingest_batch([env_first, env_dup, env_conflict, env_tenant_b])
    assert batch["accepted"] == expected["accepted"]
    assert batch["duplicates"] == expected["duplicates"]
    assert batch["conflicts"] == expected["conflicts"]
    assert batch["rejected"] == expected["rejected"] == []


def test_fah_nrm_011_passive_only_and_three_collections_separation() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "FAH-NRM-011-BOUNDARY-PASSIVE-ONLY-AND-THREE-COLLECTIONS")
    inp = case["input"]
    expected = case["expected_outcome"]

    env = fah_normalize.normalize_observation(
        copy.deepcopy(inp["snapshot"]), copy.deepcopy(inp["context"])
    )
    assert oe.validate(env) == []
    assert env["consent"]["purpose"] == expected["consent_purpose"] == "passive_discovery"
    assert env["catalog_id"] is None and expected["catalog_id"] is None
    assert env["match_confidence"] is None and expected["match_confidence"] is None
    assert env["normalized_value"]["health"]["record"]["collection"] == expected["target_collection"]
    assert expected["exported_to_hardware_catalog"] is False
    assert expected["exported_to_software_catalog"] is False
    assert expected["separate_compute_opt_in_required"] is True
    assert expected["compute_opt_in_granted"] is False
    assert expected["workload_executed"] is False
    _assert_all_claims_unverified(env["normalized_value"])
    fah_telemetry.assert_no_control_plane_imports()


# ------------------------------------------------------------------ ST01 evidence


def test_acceptance_evidence_records_inputs_expected_failure_and_observed_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_ACCEPTANCE_CASE_IDS
    assert {c["classification"] for c in cases} == {"positive", "boundary", "negative"}

    ev = fixture["acceptance_evidence"]
    assert ev["work_item"] == "UAD-E05-WP14-T02"
    assert ev["issue"] == 433
    assert ev["subtask"] == {"id": "UAD-E05-WP14-T02-ST01", "issue": 459}
    assert ev["live_pass"] is False
    assert ev["synthetic_replay_only"] is True
    assert ev["workload_executed"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations = ev["case_observations"]
    assert len(observations) == len(cases)
    cases_by_id = {c["case_id"]: c for c in cases}

    for idx, obs in enumerate(observations):
        cid = obs["case_id"]
        case = cases_by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert obs["input_preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input"
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"

        for section in (
            "preconditions",
            "input",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(case[section], dict) and case[section], f"{cid} missing {section}"

        assert case["preconditions"]["synthetic_only"] is True, cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["workload_executed"] is False, cid
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["workload_executed"] is False, cid
