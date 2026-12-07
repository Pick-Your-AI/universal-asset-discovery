"""Offline contract tests for UAD-E05-WP15-T02 (#435) and UAD-E05-WP15-T02-ST01 (#460).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e05/lineage.json`` against the Folding@home source
attribution and lineage contract
(``collectors/foldingathome/source-attribution/fah_attribution.py``,
``docs/planning/e05/lineage.md``, ``schemas/observations/v1.json``, and
``docs/architecture/three-collections.md``):
- Replays all 10 positive, boundary, and negative acceptance cases
  (``LIN-001`` through ``LIN-010``):
  * Full audit trail (``normalized`` -> ``sanitized`` -> ``sealed`` -> ``recorded``)
    from normalized GPU/CPU/hardware/capacity/health claims through the
    unverified catalog-safe sanitized record to immutable synthetic raw bytes
  * Deterministic replay resolving identical provenance (``attribution_id``,
    ``candidate_id``, ``raw_digest``, ``sanitized_record``)
  * Separate source devices across distinct tenants resolving the same
    ``candidate_id`` without cross-tenant linkage (tenant-scoped
    ``attribution_id``s differ; ``candidate_id`` and ``sanitized_record`` carry
    zero tenant, device, or PII tokens)
  * Nullable ``observed_at`` preserved verbatim, default ``meta`` fallback, and
    empty GPU device list boundary
  * Distinct GPU hardware claims yielding distinct ``candidate_id``s
  * Fail-closed refusal on digest mismatch, linkage/PII keys (direct and
    nested), malformed envelopes/non-bytes raw inputs, and tampered audit/raw
    references via ``verify_audit``
  * Passive-only boundary (zero network/subprocess/socket imports, separate
    compute opt-in required)
- Verifies separated recording of ``preconditions``, ``input``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` with
  ``live_pass=False``, ``not_a_live_pass=True``, and ``workload_executed=False``
- Enforces PostgreSQL three-collection separation (``user_data`` vs
  ``hardware_catalog`` / ``software_catalog``), ``schemas/observations/v1.json``
  envelope compliance, and zero credentials, secrets, or real telemetry.

Standard library only (Python >= 3.12); 100% offline.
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
ATTR_DIR = ROOT / "collectors" / "foldingathome" / "source-attribution"
ATTR_MOD_PATH = ATTR_DIR / "fah_attribution.py"
ATTR_TEST_PATH = ATTR_DIR / "test_fah_attribution.py"
LINEAGE_DOC_PATH = ROOT / "docs" / "planning" / "e05" / "lineage.md"
OBS_SCHEMA_PATH = ROOT / "schemas" / "observations" / "v1.json"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


_ATTR_MOD = _load_module("uad_e05_wp15_t01_fah_attribution", ATTR_MOD_PATH)

AUDIT_STEPS: tuple[str, ...] = _ATTR_MOD.AUDIT_STEPS
CONTRACT_VERSION_STR: str = _ATTR_MOD.CONTRACT_VERSION_STR
FORBIDDEN_KEY_SUBSTRINGS: tuple[str, ...] = _ATTR_MOD.FORBIDDEN_KEY_SUBSTRINGS
FORBIDDEN_LINKAGE_KEYS: frozenset[str] = _ATTR_MOD.FORBIDDEN_LINKAGE_KEYS
AuditEvent = _ATTR_MOD.AuditEvent
AttributionError = _ATTR_MOD.AttributionError
AttributionRecord = _ATTR_MOD.AttributionRecord
build_attribution = _ATTR_MOD.build_attribution
match_candidate = _ATTR_MOD.match_candidate
replay = _ATTR_MOD.replay
verify_audit = _ATTR_MOD.verify_audit

EXPECTED_CASE_IDS = (
    "LIN-001-POSITIVE-GPU-AUDIT-TRAIL",
    "LIN-002-POSITIVE-REPLAY-IDENTICAL-PROVENANCE",
    "LIN-003-POSITIVE-SEPARATE-DEVICES-MATCH-NO-CROSS-TENANT-LINKAGE",
    "LIN-004-BOUNDARY-NULL-OBSERVED-AT-AND-MISSING-META-DEFAULTS",
    "LIN-005-BOUNDARY-DISTINCT-GPU-CLAIMS-NO-FALSE-CANDIDATE-MATCH",
    "LIN-006-NEGATIVE-DIGEST-MISMATCH-FAILS-CLOSED",
    "LIN-007-NEGATIVE-LINKAGE-KEYS-AND-PII-REFUSED",
    "LIN-008-NEGATIVE-TAMPERED-AUDIT-AND-RAW-BYTES-DETECTED",
    "LIN-009-NEGATIVE-MALFORMED-ENVELOPE-AND-NON-BYTES-REFUSED",
    "LIN-010-NEGATIVE-COMPUTE-OPT-IN-AND-PASSIVE-BOUNDARY",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "boundary", "negative"})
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


def _index_by_id(cases: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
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


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    for required_file in (
        FIXTURE_PATH,
        T01_FIXTURE_PATH,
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
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_metadata_contract_sync_and_three_collections() -> None:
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
    assert fixture["issue_refs"] == [
        "UAD-E05-WP15-T01",
        "UAD-E05-WP15-T02",
        "UAD-E05-WP15-T02-ST01",
    ]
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
    assert arch["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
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
    assert "fah_attribution.py" in doc_text
    assert "build_attribution" in doc_text
    assert "verify_audit" in doc_text
    assert "match_candidate" in doc_text


def test_unsupported_platforms_and_permissions_explicit_and_not_live() -> None:
    fixture = _load_fixture()
    unsupported = fixture["unsupported_platforms_or_permissions"]
    required_keys = {
        "live_fah_daemon_or_websocket_collection",
        "live_user_or_device_telemetry",
        "compute_participation_without_separate_opt_in",
        "cross_tenant_raw_evidence_or_linkage",
        "recorded_digest_mismatch",
        "linkage_keys_in_sanitized_projection",
        "tampered_audit_or_raw_reference",
        "malformed_envelope_or_non_bytes_raw",
    }
    assert required_keys <= set(unsupported.keys())
    for key, entry in unsupported.items():
        assert entry["not_a_live_pass"] is True, key
        assert isinstance(entry["disposition"], str) and entry["disposition"], key
        assert isinstance(entry["reason"], str) and entry["reason"], key


def test_st01_acceptance_evidence_and_separated_case_records() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    cases_by_id = _index_by_id(cases)
    assert tuple(cases_by_id.keys()) == EXPECTED_CASE_IDS
    assert {c["classification"] for c in cases} == ALLOWED_CLASSIFICATIONS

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
    assert [obs["case_id"] for obs in observations] == list(EXPECTED_CASE_IDS)
    for idx, obs in enumerate(observations):
        cid = obs["case_id"]
        case = cases_by_id[cid]
        assert obs["classification"] == case["classification"], cid
        assert obs["preconditions_ref"] == f"acceptance_cases[{idx}].preconditions"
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
            assert isinstance(case[section], dict) and case[section], f"{cid}: {section}"

        assert _resolve_ref(fixture, obs["preconditions_ref"]) == case["preconditions"]
        assert _resolve_ref(fixture, obs["input_ref"]) == case["input"]
        assert _resolve_ref(fixture, obs["expected_outcome_ref"]) == case["expected_outcome"]
        assert _resolve_ref(fixture, obs["failure_state_ref"]) == case["failure_state"]

        assert case["preconditions"]["synthetic_only"] is True, cid
        assert case["preconditions"]["live_operations"] is False, cid
        assert case["preconditions"]["live_pass"] is False, cid
        assert case["preconditions"]["compute_opt_in_granted"] is False, cid
        assert case["preconditions"]["target_collection"] == "user_data", cid
        assert case["failure_state"]["not_a_live_pass"] is True, cid
        assert case["failure_state"]["workload_executed"] is False, cid
        assert case["observed_outcome"]["live_pass"] is False, cid
        assert case["observed_outcome"]["not_a_live_pass"] is True, cid
        assert case["observed_outcome"]["offline_verification"] is True, cid
        assert case["observed_outcome"]["workload_executed"] is False, cid
        assert obs["observed_outcome"]["live_pass"] is False, cid
        assert obs["observed_outcome"]["not_a_live_pass"] is True, cid
        assert obs["observed_outcome"]["workload_executed"] is False, cid


# ------------------------------------------------------------------ positive & boundary cases


def test_lin001_audit_trail_and_sanitized_projection() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])["LIN-001-POSITIVE-GPU-AUDIT-TRAIL"]
    envelope = copy.deepcopy(case["input"]["envelope"])
    before = copy.deepcopy(envelope)
    raw_bytes = case["input"]["raw"].encode("utf-8")

    record = build_attribution(envelope, raw_bytes)
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    assert record.attribution_id == expected["expected_attribution_id"] == observed["observed_attribution_id"]
    assert record.candidate_id == expected["expected_candidate_id"] == observed["observed_candidate_id"]
    assert record.raw_digest == expected["expected_raw_digest"] == observed["observed_raw_digest"]
    assert record.source_family == expected["source_family"]
    assert record.source_version == expected["source_version"]
    assert record.observed_at == expected["observed_at"]
    assert record.ingested_at == expected["ingested_at"]
    assert [e.event for e in record.audit_trail] == expected["audit_steps"]
    assert [e.sequence for e in record.audit_trail] == expected["audit_sequences"]
    assert len(record.field_evidence) == expected["field_evidence_count"]
    assert all(ev.unverified is True for ev in record.field_evidence)

    gpu_dev = record.sanitized_record["devices"][0]
    assert gpu_dev["verification_state"] == expected["sanitized_verification_state"]
    assert gpu_dev["vendor"]["value"] == expected["sanitized_vendor"]
    assert gpu_dev["vram"]["value"] == expected["sanitized_vram"]
    assert gpu_dev["vram"]["unit"] == expected["sanitized_vram_unit"]

    sanitized_dump = json.dumps(record.sanitized_record, sort_keys=True)
    assert envelope["tenant_id"] not in sanitized_dump
    assert envelope["device_id"] not in sanitized_dump
    assert verify_audit(record) == observed["verify_audit_problems"] == []
    assert isinstance(record.raw_reference["bytes"], bytes)
    assert record.raw_reference["bytes"] == raw_bytes
    assert envelope == before


def test_lin002_replay_resolves_identical_provenance() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "LIN-002-POSITIVE-REPLAY-IDENTICAL-PROVENANCE"
    ]
    envelope = copy.deepcopy(case["input"]["envelope"])
    raw_bytes = case["input"]["raw"].encode("utf-8")
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    record = build_attribution(envelope, raw_bytes)
    identical, rebuilt = replay(record)
    assert identical is expected["replay_identical"] is observed["replay_identical"] is True
    assert rebuilt.attribution_id == record.attribution_id == expected["expected_attribution_id"]
    assert rebuilt.candidate_id == record.candidate_id == expected["expected_candidate_id"]
    assert rebuilt.raw_digest == record.raw_digest == expected["expected_raw_digest"]
    assert rebuilt.sanitized_record == record.sanitized_record
    assert rebuilt.source_family == record.source_family
    assert rebuilt.source_version == record.source_version
    assert rebuilt.observed_at == record.observed_at
    assert rebuilt.ingested_at == record.ingested_at
    assert verify_audit(record) == []
    assert verify_audit(rebuilt) == []

    # Building again from fresh copies produces the exact same provenance.
    again = build_attribution(copy.deepcopy(case["input"]["envelope"]), raw_bytes)
    assert again.attribution_id == record.attribution_id
    assert again.candidate_id == record.candidate_id
    assert again.raw_digest == record.raw_digest
    assert again.sanitized_record == record.sanitized_record


def test_lin003_separate_devices_match_without_cross_tenant_linkage() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "LIN-003-POSITIVE-SEPARATE-DEVICES-MATCH-NO-CROSS-TENANT-LINKAGE"
    ]
    rec_a = case["input"]["records"][0]
    rec_b = case["input"]["records"][1]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    first = build_attribution(copy.deepcopy(rec_a["envelope"]), rec_a["raw"].encode("utf-8"))
    second = build_attribution(copy.deepcopy(rec_b["envelope"]), rec_b["raw"].encode("utf-8"))

    matched = match_candidate(first, second)
    assert matched["same_candidate"] is expected["same_candidate"] is observed["same_candidate"] is True
    assert matched["candidate_id"] == expected["expected_candidate_id"] == observed["observed_candidate_id"]
    assert matched["first_attribution_id"] == expected["expected_first_attribution_id"]
    assert matched["second_attribution_id"] == expected["expected_second_attribution_id"]
    assert first.attribution_id != second.attribution_id
    assert first.raw_digest != second.raw_digest

    sanitized_a = json.dumps(first.sanitized_record, sort_keys=True)
    sanitized_b = json.dumps(second.sanitized_record, sort_keys=True)
    for token in (first.tenant_id, first.device_id, second.tenant_id, second.device_id):
        assert token not in matched["candidate_id"]
        assert token not in sanitized_a
        assert token not in sanitized_b


def test_lin004_null_observed_at_and_missing_meta_boundary() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "LIN-004-BOUNDARY-NULL-OBSERVED-AT-AND-MISSING-META-DEFAULTS"
    ]
    expected = case["expected_outcome"]
    observed = case["observed_outcome"]

    record = build_attribution(
        copy.deepcopy(case["input"]["envelope"]),
        case["input"]["raw"].encode("utf-8"),
    )
    assert record.attribution_id == expected["expected_attribution_id"]
    assert record.candidate_id == expected["expected_candidate_id"]
    assert record.raw_digest == expected["expected_raw_digest"]
    assert record.observed_at is expected["observed_at"] is observed["observed_at"] is None
    assert record.ingested_at == expected["ingested_at"]
    assert record.source_family == expected["source_family"] == observed["source_family"]
    assert record.source_version == expected["source_version"] == observed["source_version"]
    assert len(record.field_evidence) == expected["field_evidence_count"] == 0
    assert record.sanitized_record == {"devices": []}
    assert verify_audit(record) == []

    identical, rebuilt = replay(record)
    assert identical is expected["replay_identical"] is observed["replay_identical"] is True
    assert rebuilt.observed_at is None


def test_lin005_distinct_gpu_claims_do_not_false_match() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])
    first_case = cases["LIN-001-POSITIVE-GPU-AUDIT-TRAIL"]
    case = cases["LIN-005-BOUNDARY-DISTINCT-GPU-CLAIMS-NO-FALSE-CANDIDATE-MATCH"]
    expected = case["expected_outcome"]

    first = build_attribution(
        copy.deepcopy(first_case["input"]["envelope"]),
        first_case["input"]["raw"].encode("utf-8"),
    )
    second = build_attribution(
        copy.deepcopy(case["input"]["second"]["envelope"]),
        case["input"]["second"]["raw"].encode("utf-8"),
    )
    assert second.attribution_id == expected["expected_second_attribution_id"]
    assert second.candidate_id == expected["expected_second_candidate_id"]
    assert second.raw_digest == expected["expected_second_raw_digest"]

    matched = match_candidate(first, second)
    assert matched["same_candidate"] is expected["same_candidate"] is False
    assert first.attribution_id != second.attribution_id


# ------------------------------------------------------------------ negative & boundary cases


def test_lin006_digest_mismatch_fails_closed() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "LIN-006-NEGATIVE-DIGEST-MISMATCH-FAILS-CLOSED"
    ]
    with pytest.raises(AttributionError, match=case["expected_outcome"]["error_substring"]):
        build_attribution(
            copy.deepcopy(case["input"]["envelope"]),
            case["input"]["raw"].encode("utf-8"),
        )


def test_lin007_linkage_keys_and_pii_refused() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "LIN-007-NEGATIVE-LINKAGE-KEYS-AND-PII-REFUSED"
    ]
    err_sub = case["expected_outcome"]["error_substring"]
    for variant in case["input"]["variants"]:
        with pytest.raises(AttributionError, match=err_sub) as exc_info:
            build_attribution(
                copy.deepcopy(variant["envelope"]),
                variant["raw"].encode("utf-8"),
            )
        assert variant["expected_leaked_token"] in str(exc_info.value)

    # Also verify match_candidate refuses a tampered AttributionRecord with linkage keys.
    base_case = _index_by_id(fixture["acceptance_cases"])["LIN-001-POSITIVE-GPU-AUDIT-TRAIL"]
    clean = build_attribution(
        copy.deepcopy(base_case["input"]["envelope"]),
        base_case["input"]["raw"].encode("utf-8"),
    )
    tampered = replace(
        clean,
        sanitized_record={"devices": [{"kind": "gpu", "passkey": "example-placeholder-passkey"}]},
    )
    with pytest.raises(AttributionError, match=err_sub):
        match_candidate(clean, tampered)


def test_lin008_tampered_audit_and_raw_bytes_detected() -> None:
    fixture = _load_fixture()
    cases = _index_by_id(fixture["acceptance_cases"])
    base_case = cases["LIN-001-POSITIVE-GPU-AUDIT-TRAIL"]
    tamper_case = cases["LIN-008-NEGATIVE-TAMPERED-AUDIT-AND-RAW-BYTES-DETECTED"]
    clean = build_attribution(
        copy.deepcopy(base_case["input"]["envelope"]),
        base_case["input"]["raw"].encode("utf-8"),
    )
    assert verify_audit(clean) == []

    tampered_variants: dict[str, AttributionRecord] = {
        "mutated_raw_reference_bytes": replace(
            clean,
            raw_reference={"digest": clean.raw_digest, "bytes": b"tampered-example-bytes"},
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

    assert set(tamper_case["input"]["tamper_vectors"]) == set(tampered_variants.keys())
    min_problems = tamper_case["expected_outcome"]["min_problems_per_vector"]
    for vector_name, tampered in tampered_variants.items():
        problems = verify_audit(tampered)
        assert len(problems) >= min_problems, vector_name


def test_lin009_malformed_envelopes_and_non_bytes_fail_closed() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "LIN-009-NEGATIVE-MALFORMED-ENVELOPE-AND-NON-BYTES-REFUSED"
    ]
    for item in case["input"]["invalid_inputs"]:
        raw_arg: Any = (
            item["raw"].encode("utf-8") if item["raw_mode"] == "bytes" else item["raw"]
        )
        with pytest.raises(AttributionError, match=item["expected_error_substring"]):
            build_attribution(copy.deepcopy(item["envelope"]), raw_arg)


def test_lin010_passive_boundary_forbids_network_and_process_imports() -> None:
    fixture = _load_fixture()
    case = _index_by_id(fixture["acceptance_cases"])[
        "LIN-010-NEGATIVE-COMPUTE-OPT-IN-AND-PASSIVE-BOUNDARY"
    ]
    forbidden_modules = set(case["input"]["forbidden_modules"])
    source = ATTR_MOD_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(ATTR_MOD_PATH))

    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])

    assert imported.isdisjoint(forbidden_modules), imported & forbidden_modules
    assert case["expected_outcome"]["refused"] is True
    assert case["expected_outcome"]["compute_opt_in_granted"] is False
    assert case["expected_outcome"]["passive_only"] is True
    assert case["expected_outcome"]["workload_executed"] is False


def test_synthetic_observations_conform_to_v1_envelope() -> None:
    fixture = _load_fixture()
    obs_schema = json.loads(OBS_SCHEMA_PATH.read_text(encoding="utf-8"))
    required_fields = set(obs_schema["required"])
    allowed_fields = set(obs_schema["properties"].keys())
    allowed_quality_states = set(
        obs_schema["properties"]["quality"]["properties"]["state"]["enum"]
    )

    cases_by_id = _index_by_id(fixture["acceptance_cases"])
    for cid in (
        "LIN-001-POSITIVE-GPU-AUDIT-TRAIL",
        "LIN-002-POSITIVE-REPLAY-IDENTICAL-PROVENANCE",
        "LIN-006-NEGATIVE-DIGEST-MISMATCH-FAILS-CLOSED",
    ):
        record = cases_by_id[cid]["input"]["synthetic_observation"]
        assert required_fields <= set(record.keys()), cid
        assert set(record.keys()) <= allowed_fields, cid
        for uuid_field in ("source_id", "device_id", "observation_id"):
            assert UUID_RE.fullmatch(record[uuid_field]), f"{cid}: {uuid_field}"
        assert record["schema_version"] == "1.0.0", cid
        assert record["catalog_id"] is None, cid
        assert record["match_confidence"] is None, cid
        assert record["raw_value"] is not None, cid
        assert record["quality"]["state"] in allowed_quality_states, cid


def test_fixture_contains_zero_secrets_credentials_or_real_telemetry() -> None:
    fixture = _load_fixture()
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"Secret-like pattern matched: {pattern.pattern}"

    keys, strings = _walk_keys_and_strings(fixture)
    overlap = keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS
    assert not overlap, f"Forbidden credential/telemetry keys found: {sorted(overlap)}"
    assert all(isinstance(s, str) for s in strings)
