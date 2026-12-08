"""Offline ST01 negative and boundary contract tests for UAD-E05-WP15-T02-ST01 (#460).

Replays every negative and boundary case (and positive provenance/isolation
controls) in ``tests/fixtures/planning/e05/lineage.json`` and the legacy T01
fixture ``tests/fixtures/planning/e05/fah-lineage.json`` against the real
Folding@home source attribution and lineage contract
(``collectors/foldingathome/source-attribution/fah_attribution.py``):
- Registers a unique ``sys.modules`` key (``uad_e05_wp15_t02_st01_*``) before
  ``exec_module`` so module state remains isolated across contract suites
- Verifies separate recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, ``synthetic_only=True``, and
  ``workload_executed=False``
- Validates explicit ``unsupported_platforms_or_permissions`` entries (live
  daemon/websocket, live telemetry, missing compute opt-in, cross-tenant
  linkage, digest mismatch, linkage keys, tampered audit/raw, malformed inputs)
- Replays boundary cases: nullable ``observed_at=None`` preserved without
  fabrication, default ``meta`` fallback (``bastet-v8.5`` / ``unknown``),
  empty GPU devices boundary, and distinct GPU claims avoiding false candidate
  merging
- Replays negative cases: recorded digest mismatch failing closed, direct and
  nested linkage/PII keys refused fail-closed, tampered audit/raw vectors
  detected by ``verify_audit``, malformed envelopes and non-bytes raw inputs
  refused fail-closed, and passive-only boundary forbidding network/process
  imports or compute/slot mutation operations
- Confirms deterministic replay resolves identical provenance and separate
  source devices across tenants match the same ``candidate_id`` without
  cross-tenant linkage
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``schemas/observations/v1.json``
  envelope compliance, and zero secrets, credentials, or real telemetry.

Standard library + pytest only (Python >= 3.12); 100% offline.
"""

from __future__ import annotations

import ast
import copy
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "lineage.json"
T01_FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e05" / "fah-lineage.json"
PARENT_TEST_PATH = ROOT / "tests" / "contracts" / "test_e05_wp15_t02_lineage.py"
WORK_ITEM_PATH = ROOT / "prompts" / "work-items" / "UAD-E05-WP15-T02-ST01.md"
ATTR_DIR = ROOT / "collectors" / "foldingathome" / "source-attribution"
ATTR_MOD_PATH = ATTR_DIR / "fah_attribution.py"
ATTR_TEST_PATH = ATTR_DIR / "test_fah_attribution.py"
LINEAGE_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "lineage.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

ST01_ATTR_MOD_KEY = "uad_e05_wp15_t02_st01_fah_attribution"


def _load_st01_module(mod_name: str, path: Path) -> Any:
    """Load a module using a unique uad_e05_wp15_t02_st01_* sys.modules key pre-exec."""
    assert mod_name.startswith("uad_e05_wp15_t02_st01_"), mod_name
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_ATTR_MOD = _load_st01_module(ST01_ATTR_MOD_KEY, ATTR_MOD_PATH)

AUDIT_STEPS: tuple[str, ...] = _ATTR_MOD.AUDIT_STEPS
CONTRACT_VERSION_STR: str = _ATTR_MOD.CONTRACT_VERSION_STR
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _ATTR_MOD.FORBIDDEN_KEY_SUBSTRINGS
FORBIDDEN_LINKAGE_KEYS: frozenset[str] = _ATTR_MOD.FORBIDDEN_LINKAGE_KEYS
AuditEvent = _ATTR_MOD.AuditEvent
AttributionError = _ATTR_MOD.AttributionError
AttributionRecord = _ATTR_MOD.AttributionRecord
build_attribution = _ATTR_MOD.build_attribution
find_linkage_tokens = _ATTR_MOD.find_linkage_tokens
match_candidate = _ATTR_MOD.match_candidate
replay = _ATTR_MOD.replay
verify_audit = _ATTR_MOD.verify_audit

POSITIVE_CASE_IDS = (
    "LIN-001-POSITIVE-GPU-AUDIT-TRAIL",
    "LIN-002-POSITIVE-REPLAY-IDENTICAL-PROVENANCE",
    "LIN-003-POSITIVE-SEPARATE-DEVICES-MATCH-NO-CROSS-TENANT-LINKAGE",
)

BOUNDARY_CASE_IDS = (
    "LIN-004-BOUNDARY-NULL-OBSERVED-AT-AND-MISSING-META-DEFAULTS",
    "LIN-005-BOUNDARY-DISTINCT-GPU-CLAIMS-NO-FALSE-CANDIDATE-MATCH",
)

NEGATIVE_CASE_IDS = (
    "LIN-006-NEGATIVE-DIGEST-MISMATCH-FAILS-CLOSED",
    "LIN-007-NEGATIVE-LINKAGE-KEYS-AND-PII-REFUSED",
    "LIN-008-NEGATIVE-TAMPERED-AUDIT-AND-RAW-BYTES-DETECTED",
    "LIN-009-NEGATIVE-MALFORMED-ENVELOPE-AND-NON-BYTES-REFUSED",
    "LIN-010-NEGATIVE-COMPUTE-OPT-IN-AND-PASSIVE-BOUNDARY",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = BOUNDARY_CASE_IDS + NEGATIVE_CASE_IDS
ALL_ACCEPTANCE_CASE_IDS = POSITIVE_CASE_IDS + BOUNDARY_CASE_IDS + NEGATIVE_CASE_IDS

T01_NEGATIVE_CASE_IDS = (
    "lin-04-digest-mismatch",
    "lin-05-pii-refused",
)

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_fah_daemon_or_websocket_collection",
        "live_user_or_device_telemetry",
        "compute_participation_without_separate_opt_in",
        "cross_tenant_raw_evidence_or_linkage",
        "recorded_digest_mismatch",
        "linkage_keys_in_sanitized_projection",
        "tampered_audit_or_raw_reference",
        "malformed_envelope_or_non_bytes_raw",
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
        "hardware_serial",
        "mac_address",
        "hostname",
        "ip_address",
        "user_email",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _load_t01_fixture() -> dict[str, Any]:
    return json.loads(T01_FIXTURE_PATH.read_text(encoding="utf-8"))


def _cases_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    indexed: dict[str, dict[str, Any]] = {}
    for case in cases:
        cid = case["case_id"]
        assert cid not in indexed, f"duplicate case_id {cid}"
        indexed[cid] = case
    return indexed


def _resolve_ref(fixture: dict[str, Any], ref: str) -> Any:
    """Resolve a dotted/indexed ref such as 'acceptance_cases[0].input'."""
    node: Any = fixture
    for part in ref.split("."):
        match = re.fullmatch(r"([A-Za-z0-9_]+)(?:\[(\d+)\])?", part)
        assert match is not None, f"invalid ref segment: {part}"
        node = node[match.group(1)]
        if match.group(2) is not None:
            node = node[int(match.group(2))]
    return node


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


def _assert_separate_non_live_records(case: dict[str, Any]) -> None:
    """Assert preconditions, input, expected, failure_state, and observed are separate and non-live."""
    cid = case["case_id"]
    pre = case["preconditions"]
    inp = case["input"]
    expected = case["expected_outcome"]
    failure = case["failure_state"]
    observed = case["observed_outcome"]

    for section_name, section in (
        ("preconditions", pre),
        ("input", inp),
        ("expected_outcome", expected),
        ("failure_state", failure),
        ("observed_outcome", observed),
    ):
        assert isinstance(section, dict) and section, f"{cid}: empty or non-dict {section_name}"

    assert pre is not inp, cid
    assert inp is not expected, cid
    assert expected is not observed, cid
    assert failure is not observed, cid

    assert pre["synthetic_only"] is True, cid
    assert pre["live_operations"] is False, cid
    assert pre["live_pass"] is False, cid
    assert pre["compute_opt_in_granted"] is False, cid
    assert pre["target_collection"] == "user_data", cid
    assert pre["network_access"] == "disabled", cid

    assert failure["not_a_live_pass"] is True, cid
    assert failure["workload_executed"] is False, cid

    assert "live_pass" not in expected, cid
    assert "not_a_live_pass" not in expected, cid
    assert expected["workload_executed"] is False, cid

    assert observed["live_pass"] is False, cid
    assert observed["not_a_live_pass"] is True, cid
    assert observed["offline_verification"] is True, cid
    assert observed["workload_executed"] is False, cid


# ------------------------------------------------------------------ isolation & preconditions


def test_st01_module_isolation_and_repo_hygiene() -> None:
    assert ST01_ATTR_MOD_KEY.startswith("uad_e05_wp15_t02_st01_")
    assert sys.modules.get(ST01_ATTR_MOD_KEY) is _ATTR_MOD
    assert Path(_ATTR_MOD.__file__).resolve() == ATTR_MOD_PATH.resolve()

    for required_file in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
        PARENT_TEST_PATH,
        WORK_ITEM_PATH,
        ATTR_MOD_PATH,
        ATTR_TEST_PATH,
        LINEAGE_DOC_PATH,
        OBS_SCHEMA_PATH,
        THREE_COLLECTIONS_PATH,
    ):
        assert required_file.is_file(), required_file

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e05",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e05",
        ROOT / "schemas",
        ROOT / "collectors",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory
    assert not (ROOT / "db").exists()


def test_st01_fixture_metadata_preconditions_and_three_collections() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e05.lineage.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == CONTRACT_VERSION_STR == "1.0.0"
    assert fixture["source"] == "foldingathome"
    assert fixture["client_family"] == "bastet-v8.5"
    assert fixture["work_item"] == "UAD-E05-WP15-T02"
    assert fixture["issue"] == 435
    assert fixture["parent"] == {"id": "UAD-E05-WP15", "issue": 143, "impl_issue": 434}
    assert fixture["subtask"] == {"id": "UAD-E05-WP15-T02-ST01", "issue": 460}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    assert tuple(fixture["audit_steps"]) == AUDIT_STEPS
    assert frozenset(fixture["forbidden_linkage_keys"]) == FORBIDDEN_LINKAGE_KEYS
    assert tuple(fixture["forbidden_key_substrings"]) == FORBIDDEN_KEY_SUBSTRINGS

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["not_a_live_pass"] is True
    assert pre["network_access"] == "disabled"
    assert pre["fah_client_command_runs"] is False
    assert pre["workload_executed"] is False
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["default_verification_state"] == "unverified"
    assert pre["target_collection"] == "user_data"

    arch = fixture["architectural_constraints"]
    assert arch["three_collections"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert arch["unit_records_schema"] == "user_data"
    assert arch["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert arch["observation_envelope_schema_version"] == "1.0.0"
    assert arch["source_payload_lineage_preserved"] is True
    assert arch["unverified_fields_explicit"] is True
    assert arch["passive_discovery_separate_compute_opt_in"] is True
    assert arch["compute_opt_in_granted"] is False
    assert arch["zero_cross_tenant_linkage"] is True

    three_collections_doc = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in arch["three_collections"]:
        assert schema_name in three_collections_doc

    doc_text = LINEAGE_DOC_PATH.read_text(encoding="utf-8")
    for symbol in ("fah_attribution.py", "build_attribution", "verify_audit", "replay", "match_candidate"):
        assert symbol in doc_text


# ------------------------------------------------------------------ unsupported & inventory


def test_st01_unsupported_platforms_and_permissions_not_a_live_pass() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert EXPECTED_UNSUPPORTED_KEYS <= set(unsupported.keys())

    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key


def test_st01_negative_and_boundary_case_inventory_is_complete() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    by_id = _cases_by_id(cases)
    assert tuple(by_id.keys()) == ALL_ACCEPTANCE_CASE_IDS

    assert {c["case_id"] for c in cases if c["classification"] == "positive"} == set(POSITIVE_CASE_IDS)
    assert {c["case_id"] for c in cases if c["classification"] == "boundary"} == set(BOUNDARY_CASE_IDS)
    assert {c["case_id"] for c in cases if c["classification"] == "negative"} == set(NEGATIVE_CASE_IDS)


# ------------------------------------------------------------------ boundary cases


def test_st01_lin004_boundary_null_observed_at_and_missing_meta_defaults() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "LIN-004-BOUNDARY-NULL-OBSERVED-AT-AND-MISSING-META-DEFAULTS"
    ]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)

    envelope = copy.deepcopy(case["input"]["envelope"])
    before = copy.deepcopy(envelope)
    raw_bytes = case["input"]["raw"].encode("utf-8")
    expected = case["expected_outcome"]
    failure = case["failure_state"]
    observed = case["observed_outcome"]

    record = build_attribution(envelope, raw_bytes)
    assert envelope == before

    # Assert expected_outcome independently.
    assert record.attribution_id == expected["expected_attribution_id"]
    assert record.candidate_id == expected["expected_candidate_id"]
    assert record.raw_digest == expected["expected_raw_digest"]
    assert record.observed_at is expected["observed_at"] is None
    assert record.ingested_at == expected["ingested_at"]
    assert record.source_family == expected["source_family"] == "bastet-v8.5"
    assert record.source_version == expected["source_version"] == "unknown"
    assert len(record.field_evidence) == expected["field_evidence_count"] == 0
    assert len(record.sanitized_record["devices"]) == expected["sanitized_devices_count"] == 0
    assert (verify_audit(record) == []) is expected["verify_audit_clean"] is True

    identical, rebuilt = replay(record)
    assert identical is expected["replay_identical"] is True
    assert rebuilt.observed_at is None
    assert rebuilt.attribution_id == record.attribution_id
    assert rebuilt.candidate_id == record.candidate_id
    assert rebuilt.raw_digest == record.raw_digest

    # Assert failure_state and observed_outcome independently.
    assert failure["rejected"] is False
    assert failure["fabricated_observed_at"] is False
    assert record.observed_at is observed["observed_at"] is None
    assert record.source_family == observed["source_family"]
    assert record.source_version == observed["source_version"]
    assert identical is observed["replay_identical"] is True


def test_st01_lin005_boundary_distinct_gpu_claims_no_false_candidate_match() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture["acceptance_cases"])
    first_case = by_id[by_id["LIN-005-BOUNDARY-DISTINCT-GPU-CLAIMS-NO-FALSE-CANDIDATE-MATCH"]["input"]["first_ref"]]
    case = by_id["LIN-005-BOUNDARY-DISTINCT-GPU-CLAIMS-NO-FALSE-CANDIDATE-MATCH"]
    assert case["classification"] == "boundary"
    _assert_separate_non_live_records(case)

    expected = case["expected_outcome"]
    failure = case["failure_state"]
    observed = case["observed_outcome"]

    first = build_attribution(
        copy.deepcopy(first_case["input"]["envelope"]),
        first_case["input"]["raw"].encode("utf-8"),
    )
    second_input = case["input"]["second"]
    second = build_attribution(
        copy.deepcopy(second_input["envelope"]),
        second_input["raw"].encode("utf-8"),
    )

    matched = match_candidate(first, second)

    # Assert expected_outcome independently.
    assert second.attribution_id == expected["expected_second_attribution_id"]
    assert second.candidate_id == expected["expected_second_candidate_id"]
    assert second.raw_digest == expected["expected_second_raw_digest"]
    assert matched["same_candidate"] is expected["same_candidate"] is False
    assert (first.attribution_id != second.attribution_id) is expected["attributions_differ"] is True
    assert first.candidate_id != second.candidate_id
    assert verify_audit(first) == []
    assert verify_audit(second) == []

    # Assert failure_state and observed_outcome independently.
    assert failure["rejected"] is False
    assert failure["false_candidate_merge"] is False
    assert matched["same_candidate"] is observed["same_candidate"] is False
    assert (first.attribution_id != second.attribution_id) is observed["attributions_differ"] is True


# ------------------------------------------------------------------ negative cases


def test_st01_lin006_negative_digest_mismatch_fails_closed() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "LIN-006-NEGATIVE-DIGEST-MISMATCH-FAILS-CLOSED"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    envelope = copy.deepcopy(case["input"]["envelope"])
    before = copy.deepcopy(envelope)
    raw_bytes = case["input"]["raw"].encode("utf-8")
    expected = case["expected_outcome"]
    failure = case["failure_state"]
    observed = case["observed_outcome"]

    with pytest.raises(AttributionError, match=expected["error_substring"]) as exc_info:
        build_attribution(envelope, raw_bytes)

    assert envelope == before
    assert expected["error_type"] == "AttributionError"
    assert expected["record_emitted"] is False
    assert failure["rejected"] is True
    assert failure["reason"] == expected["error_substring"]
    assert observed["rejected"] is True
    assert observed["error_type"] == "AttributionError"
    assert observed["error_substring"] in str(exc_info.value)

    # Boundary check: a single flipped hex nibble in raw_value.digest also fails closed.
    valid_record = build_attribution(
        {k: v for k, v in envelope.items() if k != "raw_value"} | {"raw_value": {}},
        raw_bytes,
    )
    flipped_char = "1" if valid_record.raw_digest[-1] != "1" else "2"
    one_nibble_off = copy.deepcopy(envelope)
    one_nibble_off["raw_value"] = {"digest": valid_record.raw_digest[:-1] + flipped_char}
    with pytest.raises(AttributionError, match="digest mismatch"):
        build_attribution(one_nibble_off, raw_bytes)


def test_st01_lin007_negative_linkage_keys_and_pii_refused() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture["acceptance_cases"])
    case = by_id["LIN-007-NEGATIVE-LINKAGE-KEYS-AND-PII-REFUSED"]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    expected = case["expected_outcome"]
    failure = case["failure_state"]
    observed = case["observed_outcome"]

    assert expected["exported_to_hardware_catalog"] == []
    assert expected["exported_to_software_catalog"] == []
    assert failure["rejected"] is True
    assert failure["reason"] == expected["error_substring"] == observed["error_substring"]
    assert observed["rejected"] is True
    assert observed["error_type"] == expected["error_type"] == "AttributionError"

    for variant in case["input"]["variants"]:
        envelope = copy.deepcopy(variant["envelope"])
        before = copy.deepcopy(envelope)
        with pytest.raises(AttributionError, match=expected["error_substring"]) as exc_info:
            build_attribution(envelope, variant["raw"].encode("utf-8"))
        assert envelope == before
        assert variant["expected_leaked_token"] in str(exc_info.value), variant["variant_id"]
        assert observed["error_substring"] in str(exc_info.value), variant["variant_id"]

    # Also verify match_candidate refuses a tampered AttributionRecord with linkage keys.
    base_case = by_id["LIN-001-POSITIVE-GPU-AUDIT-TRAIL"]
    clean = build_attribution(
        copy.deepcopy(base_case["input"]["envelope"]),
        base_case["input"]["raw"].encode("utf-8"),
    )
    for forbidden_key in sorted(FORBIDDEN_LINKAGE_KEYS):
        tampered = replace(
            clean,
            sanitized_record={"devices": [{"kind": "gpu", forbidden_key: "example-placeholder"}]},
        )
        with pytest.raises(AttributionError, match=expected["error_substring"]):
            match_candidate(clean, tampered)

    # Verify case-insensitive substring detection at arbitrary nesting depth.
    for sub in FORBIDDEN_KEY_SUBSTRINGS:
        nested_payload = {"devices": [{"vendor": {"nested": [f"Synthetic_{sub.upper()}_Field"]}}]}
        # Dict key matching substring (mixed case) must be caught by find_linkage_tokens.
        leaked = find_linkage_tokens(
            {"devices": [{"vendor": {"nested": [{f"Synthetic_{sub.upper()}_Field": "example"}]}}]}
        )
        assert leaked == [f"Synthetic_{sub.upper()}_Field"], (sub, nested_payload)


def test_st01_lin008_negative_tampered_audit_and_raw_bytes_detected() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture["acceptance_cases"])
    case = by_id["LIN-008-NEGATIVE-TAMPERED-AUDIT-AND-RAW-BYTES-DETECTED"]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    base_case = by_id[case["input"]["base_case_ref"]]
    clean = build_attribution(
        copy.deepcopy(base_case["input"]["envelope"]),
        base_case["input"]["raw"].encode("utf-8"),
    )
    assert verify_audit(clean) == []

    tampered_vectors: dict[str, AttributionRecord] = {
        "mutated_raw_reference_bytes": replace(
            clean,
            raw_reference={"digest": clean.raw_digest, "bytes": b"example-tampered-raw-bytes"},
        ),
        "mismatched_raw_reference_digest": replace(
            clean,
            raw_reference={"digest": "sha256:" + "0" * 64, "bytes": clean.raw_reference["bytes"]},
        ),
        "reordered_audit_trail": replace(
            clean,
            audit_trail=(
                AuditEvent(2, "sanitized", "reordered"),
                AuditEvent(1, "normalized", "reordered"),
                clean.audit_trail[2],
                clean.audit_trail[3],
            ),
        ),
        "tenant_id_in_candidate_id": replace(
            clean,
            candidate_id=f"uad-candidate/{clean.tenant_id}",
        ),
        "unscoped_attribution_id": replace(
            clean,
            attribution_id="uad-attr-v1/other-tenant/0000",
        ),
        "linkage_key_in_sanitized_record": replace(
            clean,
            sanitized_record={"devices": [{"kind": "gpu", "tenant_id": clean.tenant_id}]},
        ),
    }

    assert set(case["input"]["tamper_vectors"]) == set(tampered_vectors.keys())

    expected = case["expected_outcome"]
    failure = case["failure_state"]
    observed = case["observed_outcome"]
    min_problems = expected["min_problems_per_vector"]

    detected_all = True
    for vector_name, tampered in tampered_vectors.items():
        problems = verify_audit(tampered)
        assert len(problems) >= min_problems, vector_name
        detected_all = detected_all and (len(problems) >= min_problems)

    assert detected_all is expected["all_tamper_vectors_detected"] is observed["all_tamper_vectors_detected"] is True
    assert failure["tamper_detected"] is True

    # Extra boundary tamper vectors: device_id in candidate_id and zero-indexed sequence.
    device_leak = replace(clean, candidate_id=f"uad-candidate/{clean.device_id}")
    assert any("tenant or device" in p for p in verify_audit(device_leak))

    zero_indexed_seq = replace(
        clean,
        audit_trail=(
            AuditEvent(0, "normalized", "zero-indexed"),
            AuditEvent(1, "sanitized", "shifted"),
            AuditEvent(2, "sealed", "shifted"),
            AuditEvent(3, "recorded", "shifted"),
        ),
    )
    assert any("ordered from 1" in p for p in verify_audit(zero_indexed_seq))


def test_st01_lin009_negative_malformed_envelope_and_non_bytes_refused() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "LIN-009-NEGATIVE-MALFORMED-ENVELOPE-AND-NON-BYTES-REFUSED"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    expected = case["expected_outcome"]
    failure = case["failure_state"]
    observed = case["observed_outcome"]

    assert expected["error_type"] == "AttributionError"
    assert expected["fabricated_records"] == failure["fabricated_records"] == observed["fabricated_records"] == 0
    assert failure["rejected"] is observed["rejected"] is True

    for item in case["input"]["invalid_inputs"]:
        raw_arg: Any = (
            item["raw"].encode("utf-8") if item["raw_mode"] == "bytes" else item["raw"]
        )
        with pytest.raises(AttributionError, match=item["expected_error_substring"]):
            build_attribution(copy.deepcopy(item["envelope"]), raw_arg)

    # Additional boundary checks on every required field and bytearray support.
    valid_envelope = {
        "tenant_id": "0d1a5d43-6c4e-4f41-9a55-1f6f0e5a0001",
        "device_id": "15941709-aeca-49bd-bad5-7bda6f21a620",
        "source_id": "cd62f310-20d0-4ade-8835-5ad9a3d13a7e",
        "source_record_id": "fah-lineage-460-boundary",
        "observed_at": None,
        "ingested_at": "2026-02-01T10:35:02Z",
        "normalized_value": {},
    }
    for required_field in ("tenant_id", "device_id", "source_id", "source_record_id", "ingested_at"):
        missing = copy.deepcopy(valid_envelope)
        missing.pop(required_field)
        with pytest.raises(AttributionError, match=f"envelope is missing {required_field}"):
            build_attribution(missing, b"example-raw")

        empty = copy.deepcopy(valid_envelope)
        empty[required_field] = ""
        with pytest.raises(AttributionError, match=f"envelope is missing {required_field}"):
            build_attribution(empty, b"example-raw")

    # bytearray is accepted and materialized as immutable bytes in raw_reference.
    rec = build_attribution(copy.deepcopy(valid_envelope), bytearray(b"example-bytearray"))
    assert type(rec.raw_reference["bytes"]) is bytes
    assert rec.raw_reference["bytes"] == b"example-bytearray"

    # replay fails closed if raw_reference.bytes is missing or non-bytes.
    with pytest.raises(AttributionError, match="raw reference bytes are missing"):
        replay(replace(rec, raw_reference={"digest": rec.raw_digest, "bytes": "not-bytes"}))


def test_st01_lin010_negative_compute_opt_in_and_passive_boundary() -> None:
    fixture = _load_fixture()
    case = _cases_by_id(fixture["acceptance_cases"])[
        "LIN-010-NEGATIVE-COMPUTE-OPT-IN-AND-PASSIVE-BOUNDARY"
    ]
    assert case["classification"] == "negative"
    _assert_separate_non_live_records(case)

    expected = case["expected_outcome"]
    failure = case["failure_state"]
    observed = case["observed_outcome"]

    forbidden_modules = set(case["input"]["forbidden_modules"]) | {"ctypes", "requests"}
    disallowed_operations = set(case["input"]["disallowed_operations"])

    source = ATTR_MOD_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(ATTR_MOD_PATH))

    imported: set[str] = set()
    defined_names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined_names.add(node.name)

    assert imported.isdisjoint(forbidden_modules), imported & forbidden_modules
    assert defined_names.isdisjoint(disallowed_operations), defined_names & disallowed_operations

    # Assert expected_outcome, failure_state, and observed_outcome separately.
    assert expected["refused"] is True
    assert expected["compute_opt_in_granted"] is False
    assert expected["passive_only"] is True
    assert expected["workload_executed"] is False
    assert failure["rejected"] is True
    assert failure["reason"] == "requires_separate_compute_opt_in_and_offline_synthetic_only"
    assert observed["refused"] is True
    assert observed["passive_only"] is True


# ------------------------------------------------------------------ positive replay & legacy T01


def test_st01_positive_replay_and_cross_tenant_device_isolation() -> None:
    fixture = _load_fixture()
    by_id = _cases_by_id(fixture["acceptance_cases"])

    # LIN-001 + LIN-002: deterministic replay resolves identical provenance.
    for cid in (
        "LIN-001-POSITIVE-GPU-AUDIT-TRAIL",
        "LIN-002-POSITIVE-REPLAY-IDENTICAL-PROVENANCE",
    ):
        case = by_id[cid]
        _assert_separate_non_live_records(case)
        env = copy.deepcopy(case["input"]["envelope"])
        raw = case["input"]["raw"].encode("utf-8")
        record = build_attribution(env, raw)
        identical, rebuilt = replay(record)
        assert identical is True
        assert rebuilt.attribution_id == record.attribution_id == case["expected_outcome"]["expected_attribution_id"]
        assert rebuilt.candidate_id == record.candidate_id == case["expected_outcome"]["expected_candidate_id"]
        assert rebuilt.raw_digest == record.raw_digest == case["expected_outcome"]["expected_raw_digest"]
        assert rebuilt.sanitized_record == record.sanitized_record
        assert verify_audit(record) == []
        assert verify_audit(rebuilt) == []

    # LIN-003: separate devices across distinct tenants match candidate without cross-tenant linkage.
    lin003 = by_id["LIN-003-POSITIVE-SEPARATE-DEVICES-MATCH-NO-CROSS-TENANT-LINKAGE"]
    _assert_separate_non_live_records(lin003)
    rec_a, rec_b = lin003["input"]["records"]
    first = build_attribution(copy.deepcopy(rec_a["envelope"]), rec_a["raw"].encode("utf-8"))
    second = build_attribution(copy.deepcopy(rec_b["envelope"]), rec_b["raw"].encode("utf-8"))
    matched = match_candidate(first, second)

    expected = lin003["expected_outcome"]
    observed = lin003["observed_outcome"]
    assert matched["same_candidate"] is expected["same_candidate"] is observed["same_candidate"] is True
    assert matched["candidate_id"] == expected["expected_candidate_id"] == observed["observed_candidate_id"]
    assert matched["first_attribution_id"] == expected["expected_first_attribution_id"]
    assert matched["second_attribution_id"] == expected["expected_second_attribution_id"]
    assert first.attribution_id != second.attribution_id
    assert first.raw_digest != second.raw_digest
    assert lin003["failure_state"]["cross_tenant_linkage"] is False

    sanitized_a = json.dumps(first.sanitized_record, sort_keys=True)
    sanitized_b = json.dumps(second.sanitized_record, sort_keys=True)
    for token in (first.tenant_id, first.device_id, second.tenant_id, second.device_id):
        assert token not in matched["candidate_id"]
        assert token not in sanitized_a
        assert token not in sanitized_b


def test_st01_legacy_t01_negative_and_positive_cases_replay() -> None:
    t01 = _load_t01_fixture()
    by_id = _cases_by_id(t01["cases"])

    for cid in T01_NEGATIVE_CASE_IDS:
        case = by_id[cid]
        with pytest.raises(AttributionError, match=case["expected"]["error"]):
            build_attribution(copy.deepcopy(case["envelope"]), case["raw"].encode("utf-8"))

    c01 = by_id["lin-01-gpu-claim-audit"]
    r01 = build_attribution(copy.deepcopy(c01["envelope"]), c01["raw"].encode("utf-8"))
    assert verify_audit(r01) == []

    c02 = by_id["lin-02-replay-identical"]
    r02 = build_attribution(copy.deepcopy(c02["envelope"]), c02["raw"].encode("utf-8"))
    identical, _ = replay(r02)
    assert identical is c02["expected"]["replay_identical"] is True

    c03 = by_id["lin-03-cross-tenant-devices-match"]
    rec0 = copy.deepcopy(c03["records"][0])
    rec1 = copy.deepcopy(c03["records"][1])
    shared_norm = copy.deepcopy(c01["envelope"]["normalized_value"])
    for r in (rec0, rec1):
        r.update(
            {
                "observed_at": "2026-02-01T10:00:00Z",
                "ingested_at": "2026-02-01T10:00:02Z",
                "raw_value": {},
                "normalized_value": copy.deepcopy(shared_norm),
            }
        )
    a = build_attribution(rec0, rec0["raw"].encode("utf-8"))
    b = build_attribution(rec1, rec1["raw"].encode("utf-8"))
    res = match_candidate(a, b)
    assert res["same_candidate"] is c03["expected"]["same_candidate"] is True
    assert a.attribution_id != b.attribution_id
    assert a.tenant_id not in res["candidate_id"] and b.tenant_id not in res["candidate_id"]
    assert a.device_id not in res["candidate_id"] and b.device_id not in res["candidate_id"]


# ------------------------------------------------------------------ evidence, envelope & safety


def test_st01_acceptance_evidence_records_separate_observed_outcomes() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    by_id = _cases_by_id(cases)
    ev = fixture["acceptance_evidence"]

    assert ev["work_item"] == "UAD-E05-WP15-T02"
    assert ev["issue"] == 435
    assert ev["subtask"] == {"id": "UAD-E05-WP15-T02-ST01", "issue": 460}
    assert ev["live_pass"] is False
    assert ev["not_a_live_pass"] is True
    assert ev["synthetic_replay_only"] is True
    assert ev["workload_executed"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["replay_resolves_identical_provenance"] is True
    assert ev["separate_devices_match_without_cross_tenant_linkage"] is True

    observations = ev["case_observations"]
    assert [obs["case_id"] for obs in observations] == list(ALL_ACCEPTANCE_CASE_IDS)

    for idx, obs in enumerate(observations):
        cid = obs["case_id"]
        case = by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert _resolve_ref(fixture, obs["preconditions_ref"]) == case["preconditions"], cid
        assert _resolve_ref(fixture, obs["input_ref"]) == case["input"], cid
        assert _resolve_ref(fixture, obs["expected_outcome_ref"]) == case["expected_outcome"], cid
        assert _resolve_ref(fixture, obs["failure_state_ref"]) == case["failure_state"], cid
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions", cid
        assert obs["input_ref"] == f"acceptance_cases[{idx}].input", cid
        assert obs["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome", cid
        assert obs["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state", cid

        ev_obs = obs["observed_outcome"]
        assert ev_obs is not case["expected_outcome"], cid
        assert ev_obs["live_pass"] is False, cid
        assert ev_obs["not_a_live_pass"] is True, cid
        assert ev_obs["workload_executed"] is False, cid
        assert ev_obs["verified_offline"] is True, cid


def test_st01_synthetic_observations_and_zero_secrets_or_telemetry() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_with_obs = [
        case for case in fixture["acceptance_cases"] if "synthetic_observation" in case["input"]
    ]
    assert [c["case_id"] for c in cases_with_obs] == [
        "LIN-001-POSITIVE-GPU-AUDIT-TRAIL",
        "LIN-002-POSITIVE-REPLAY-IDENTICAL-PROVENANCE",
        "LIN-006-NEGATIVE-DIGEST-MISMATCH-FAILS-CLOSED",
    ]
    for case in cases_with_obs:
        cid = case["case_id"]
        record = case["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), cid
        assert set(record.keys()) <= allowed_fields, cid
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{cid}: {uuid_field}"
        assert record["schema_version"] == "1.0.0", cid
        assert record["catalog_id"] is None, cid
        assert record["match_confidence"] is None, cid
        assert record["raw_value"] is not None, cid
        assert record["quality"]["state"] in allowed_quality_states, cid

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
