"""Offline contract tests for UAD-E04-WP13-T02 (#373) and UAD-E04-WP13-T02-ST01 (#400).

Validates the synthetic acceptance evidence fixture at
``tests/fixtures/planning/e04/attribution.json`` against the BOINC source
attribution contract (``collectors/boinc/source-attribution/boinc_attribution.py``,
``collectors/boinc/observation-normalization/boinc_normalize.py``,
``packages/uad_provenance/source_provenance.py``,
``docs/planning/e04/attribution.md``, and ``docs/architecture/three-collections.md``):
- Preserves all T01 top-level keys, pinned revision, validity windows, sensitive
  field list, and ``cases[0]`` unchanged so T01 tests continue to pass
- Verifies synthetic-only metadata, zero credentials/device telemetry, explicit
  ``live_pass=False`` / ``not_a_live_pass=True``, and PostgreSQL three-collection
  separation (``user_data``, ``hardware_catalog``, ``software_catalog``) with
  separate compute opt-in
- Replays all 9 positive, boundary, and negative acceptance cases
  (``ATTR-T02-001`` through ``ATTR-T02-009``):
  * GPU capability (``static``) and benchmark (``stale_after_seconds=7776000``)
    claims traced back to deterministic ``raw_digest`` and ``projection_digest``
  * Deterministic replay and non-overwriting ``merge_attribution`` attachment
  * Tenant-scoped ``match_id`` isolation and non-retained raw blob boundary
  * Redaction of all 12 ``SENSITIVE_FIELDS`` and refusal to bind claims on
    redacted fields or export them to catalogs
  * Partial observations keeping distinct validity windows without fabrication
  * Fail-closed rejection on unredacted sensitive fields, lineage tampering
    (``LineageMismatch``), invalid/malformed XML inputs, unauthorized roles,
    bad origins (``InvalidOrigin``), and compute RPCs without separate opt-in
- Validates ``acceptance_evidence.case_observations`` records separate
  ``input_preconditions``, ``expected_outcome``, ``failure_state``, and
  ``observed_outcome`` for every acceptance case

Standard library only (Python >= 3.12); 100% offline, synthetic data only.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "attribution.json"
ATTR_MOD_PATH = ROOT / "collectors" / "boinc" / "source-attribution" / "boinc_attribution.py"
ATTR_TEST_PATH = ROOT / "collectors" / "boinc" / "source-attribution" / "test_boinc_attribution.py"
NORM_MOD_PATH = ROOT / "collectors" / "boinc" / "observation-normalization" / "boinc_normalize.py"
PROV_MOD_PATH = ROOT / "packages" / "uad_provenance" / "source_provenance.py"
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "attribution.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"


def _load_module(mod_name: str, path: Path) -> Any:
    """Load a module from path with sys.modules registered before exec_module."""
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


attr_mod = _load_module("uad_e04_wp13_t01_boinc_attribution", ATTR_MOD_PATH)
norm_mod = _load_module("uad_e04_boinc_normalize", NORM_MOD_PATH)
prov_mod = _load_module("uad_e04_source_provenance", PROV_MOD_PATH)

EXPECTED_CASE_IDS = (
    "ATTR-T02-001-GPU-AND-BENCHMARK-DIGEST-TRACE",
    "ATTR-T02-002-REPLAY-DETERMINISM-AND-MERGE-NO-OVERWRITE",
    "ATTR-T02-003-TENANT-ISOLATION-AND-NON-RETENTION-BOUNDARY",
    "ATTR-T02-004-ALL-SENSITIVE-FIELDS-REDACTED-BOUNDARY",
    "ATTR-T02-005-DISTINCT-VALIDITY-WINDOWS-PARTIAL-CLAIMS",
    "ATTR-T02-006-UNREDACTED-SENSITIVE-FIELD-IN-CLAIMS-REFUSED",
    "ATTR-T02-007-TAMPERED-LINEAGE-DIGEST-MISMATCH-DETECTED",
    "ATTR-T02-008-INVALID-INPUT-AND-MALFORMED-XML-REJECTED",
    "ATTR-T02-009-UNAUTHORIZED-ROLE-BAD-ORIGIN-AND-NO-OPT-IN-REFUSED",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "boundary", "negative"})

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

FORBIDDEN_CREDENTIAL_KEYS = frozenset(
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
        "user_email",
        "mac_address",
        "hardware_serial",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["acceptance_cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing acceptance case {case_id}")


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            keys.add(str(key).lower())
            keys.update(_collect_keys(value))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


def _resolve_ref(fixture: dict[str, Any], ref: str) -> Any:
    """Resolve a dotted/indexed ref such as 'acceptance_cases[0].input_preconditions'."""
    node: Any = fixture
    for part in ref.split("."):
        match = re.fullmatch(r"([A-Za-z0-9_]+)(?:\[(\d+)\])?", part)
        assert match is not None, f"invalid ref segment: {part}"
        node = node[match.group(1)]
        if match.group(2) is not None:
            node = node[int(match.group(2))]
    return node


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert ATTR_MOD_PATH.is_file()
    assert ATTR_TEST_PATH.is_file()
    assert NORM_MOD_PATH.is_file()
    assert PROV_MOD_PATH.is_file()
    assert DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    fixture = _load_fixture()
    assert fixture["fixture_id"] == "uad.e04.attribution.v1"
    assert fixture["schema_version"] == "1.0.0"
    assert fixture["contract_version"] == "1.0.0"
    assert fixture["work_item"] == "UAD-E04-WP13-T02"
    assert fixture["issue"] == 373
    assert fixture["parent"] == {"id": "UAD-E04-WP13", "issue": 125}
    assert fixture["subtask"] == {"id": "UAD-E04-WP13-T02-ST01", "issue": 400}
    assert fixture["synthetic_only"] is True
    assert fixture["live_operations"] is False
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["contains_credentials_or_telemetry"] is False

    pre = fixture["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["boinc_client_command_runs"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["sensitive_fields_excluded_from_normalized_output"] is True
    assert pre["default_confidence_tier"] == "unverified"

    constraints = fixture["architectural_constraints"]
    assert constraints["three_collections"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]
    assert constraints["unit_records_schema"] == "user_data"
    assert constraints["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert constraints["source_payload_lineage_preserved"] is True
    assert constraints["unverified_fields_explicit"] is True
    assert constraints["passive_discovery_separate_compute_opt_in"] is True
    assert constraints["compute_opt_in_granted"] is False

    unsupported = fixture["unsupported_platforms_or_permissions"]
    assert unsupported["live_boinc_daemon_or_network_fetch"].startswith("unsupported")
    assert unsupported["live_device_or_user_telemetry"].startswith("unsupported")
    assert unsupported["unauthorized_role_raw_bytes_read"] == "fail_closed_evidence_inaccessible"
    assert unsupported["cross_tenant_evidence_or_claim_read"] == "fail_closed_evidence_inaccessible"
    assert unsupported["non_retained_raw_bytes_release"] == "fail_closed_digest_only_retained"
    assert (
        unsupported["sensitive_field_in_normalized_claims"]
        == "fail_closed_rejected_never_exported_to_catalogs"
    )
    assert unsupported["redacted_field_claim_binding"] == "refused_provenance_error"
    assert (
        unsupported["compute_participation_without_separate_opt_in"]
        == "refused_requires_separate_opt_in"
    )
    assert unsupported["invalid_input_or_malformed_xml"] == "rejected_no_fabricated_attribution"

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

    keys = _collect_keys(fixture)
    assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), keys & FORBIDDEN_CREDENTIAL_KEYS


# ------------------------------------------------------------------ T01 parity & doc sync


def test_t01_contract_preserved_and_matches_doc() -> None:
    fixture = _load_fixture()
    assert fixture["source"] == attr_mod.BOINC_SOURCE == "boinc"
    assert fixture["pinned_revision"] == attr_mod.BOINC_PINNED_REVISION
    assert fixture["read_method"] == "gui_rpc.get_host_info"
    assert set(fixture["sensitive_fields"]) == attr_mod.SENSITIVE_FIELDS
    assert fixture["gpu_capability_validity"] == attr_mod.GPU_CAPABILITY_VALIDITY
    assert fixture["benchmark_validity"] == attr_mod.BENCHMARK_VALIDITY
    assert len(fixture["cases"]) >= 1
    assert fixture["cases"][0]["case_id"] == "attribute_gpu_and_benchmark"

    doc = DOC_PATH.read_text(encoding="utf-8")
    assert "gui_rpc.get_host_info" in doc
    assert "host_cpid" in doc
    assert "7776000" in doc
    assert "hardware_catalog" in doc

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for collection in ("user_data", "hardware_catalog", "software_catalog"):
        assert collection in three_collections


# ------------------------------------------------------------------ ST01 acceptance evidence structure


def test_acceptance_cases_and_evidence_record_outcomes_separately() -> None:
    fixture = _load_fixture()
    cases = fixture["acceptance_cases"]
    assert tuple(case["case_id"] for case in cases) == EXPECTED_CASE_IDS

    classifications = {case["classification"] for case in cases}
    assert classifications == ALLOWED_CLASSIFICATIONS

    for case in cases:
        for section in (
            "input_preconditions",
            "expected_outcome",
            "failure_state",
            "observed_outcome",
        ):
            assert isinstance(case[section], dict), f"{case['case_id']} missing {section}"
        assert case["input_preconditions"]["synthetic_only"] is True
        assert case["input_preconditions"]["live_operations"] is False
        assert case["observed_outcome"]["live_pass"] is False
        assert case["observed_outcome"]["not_a_live_pass"] is True
        assert case["observed_outcome"]["boinc_client_command_runs"] is False

    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E04-WP13-T02"
    assert evidence["issue"] == 373
    assert evidence["subtask"] == {"id": "UAD-E04-WP13-T02-ST01", "issue": 400}
    assert evidence["live_pass"] is False
    assert evidence["not_a_live_pass"] is True
    assert evidence["synthetic_replay_only"] is True
    assert evidence["boinc_client_command_runs"] is False
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["separate_compute_opt_in_required"] is True
    assert evidence["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations = evidence["case_observations"]
    assert len(observations) == len(cases)
    for case, obs in zip(cases, observations, strict=True):
        assert obs["case_id"] == case["case_id"]
        assert obs["classification"] == case["classification"]
        assert _resolve_ref(fixture, obs["input_preconditions_ref"]) == case["input_preconditions"]
        assert _resolve_ref(fixture, obs["expected_outcome_ref"]) == case["expected_outcome"]
        assert _resolve_ref(fixture, obs["failure_state_ref"]) == case["failure_state"]
        assert obs["observed_outcome"] == case["observed_outcome"]


# ------------------------------------------------------------------ positive cases


def test_attr_t02_001_gpu_and_benchmark_trace_to_original_digests() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "ATTR-T02-001-GPU-AND-BENCHMARK-DIGEST-TRACE")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    ctx = pre["context"]

    attribution = attr_mod.attribute_boinc(
        pre["host_info"],
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method=pre["read_method"],
    )

    assert attribution["source"] == exp["source"]
    assert attribution["source_version"] == exp["pinned_source_revision"]
    assert attribution["read_method"] == exp["read_method"]
    assert attribution["confidence"] == exp["confidence"]
    assert attribution["raw_digest"] == exp["expected_raw_digest"]
    assert attribution["projection_digest"] == exp["expected_projection_digest"]
    assert attribution["match_id"] == exp["expected_match_id"]
    assert len(attribution["lineage"]) == exp["lineage_length"]
    assert attribution["lineage"] == [
        exp["expected_raw_digest"],
        exp["expected_projection_digest"],
    ]
    assert attribution["evidence_ref"]["digest"] == exp["expected_raw_digest"]

    for claim_name, claim_exp in exp["claims"].items():
        assert attribution["claims"][claim_name]["validity"] == claim_exp["validity"]
        assert attribution["claims"][claim_name]["unverified"] is claim_exp["unverified"]

    claims = norm_mod.extract_claims(pre["host_info"])
    attr_mod.assert_no_sensitive_fields(claims)
    serialized = json.dumps(claims, sort_keys=True)
    for token in exp["excluded_tokens"]:
        assert token not in serialized

    # Verify full ProvenanceStore round-trip trace for both claims.
    store = prov_mod.ProvenanceStore()
    raw_ref = store.put_raw(
        ctx["tenant_id"],
        ctx["source_id"],
        ctx["source_record_id"],
        pre["origin"],
        pre["host_info"].encode("utf-8"),
        pre["permission"],
        pre["retain"],
    )
    assert raw_ref["raw_digest"] == exp["expected_raw_digest"]
    assert raw_ref["match_id"] == exp["expected_match_id"]

    projection = store.project(
        ctx["tenant_id"],
        raw_ref,
        {"id": "boinc-attribution", "version": attribution["source_version"]},
        claims,
        [],
        pre["permission"],
    )
    assert projection["lineage"][0] == exp["expected_raw_digest"]

    gpu_claim_id = store.claim(ctx["tenant_id"], projection["projection_id"], "gpu.coprocessors")
    bench_claim_id = store.claim(ctx["tenant_id"], projection["projection_id"], "benchmarks.fpops")
    gpu_trace = store.trace(ctx["tenant_id"], gpu_claim_id)
    bench_trace = store.trace(ctx["tenant_id"], bench_claim_id)

    assert gpu_trace["raw_digest"] == exp["expected_raw_digest"]
    assert bench_trace["raw_digest"] == exp["expected_raw_digest"]
    assert gpu_trace["projection_digest"] == bench_trace["projection_digest"]
    assert gpu_trace["match_id"] == exp["expected_match_id"]
    assert bench_trace["match_id"] == exp["expected_match_id"]


def test_attr_t02_002_replay_determinism_and_merge_no_overwrite() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "ATTR-T02-002-REPLAY-DETERMINISM-AND-MERGE-NO-OVERWRITE")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    ctx = pre["context"]

    first = attr_mod.attribute_boinc(
        pre["host_info"],
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method=pre["read_method"],
    )
    second = attr_mod.attribute_boinc(
        pre["host_info"],
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method=pre["read_method"],
    )
    assert (first == second) is exp["replay_identical"]

    envelope = norm_mod.normalize_observation(pre["host_info"], ctx)
    assert envelope["catalog_id"] is exp["catalog_id"]
    assert envelope["match_confidence"] is exp["match_confidence"]

    snapshot = copy.deepcopy(envelope)
    merged = attr_mod.merge_attribution(envelope, first)
    assert envelope == snapshot  # input envelope not mutated
    assert ("attribution" in merged["normalized_value"]) is exp["attached_when_absent"]
    assert merged["normalized_value"]["attribution"] == first

    with_existing = copy.deepcopy(envelope)
    with_existing["normalized_value"]["attribution"] = copy.deepcopy(
        pre["existing_attribution_sentinel"]
    )
    merged_existing = attr_mod.merge_attribution(with_existing, first)
    assert (
        merged_existing["normalized_value"]["attribution"]
        == pre["existing_attribution_sentinel"]
    ) is exp["existing_attribution_preserved"]


# ------------------------------------------------------------------ boundary cases


def test_attr_t02_003_tenant_isolation_and_non_retention_boundary() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "ATTR-T02-003-TENANT-ISOLATION-AND-NON-RETENTION-BOUNDARY")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    ta = pre["tenant_a"]
    tb = pre["tenant_b"]

    attr_a = attr_mod.attribute_boinc(
        pre["host_info"],
        tenant_id=ta["tenant_id"],
        source_id=ta["source_id"],
        source_record_id=ta["source_record_id"],
        read_method=pre["read_method"],
    )
    attr_b = attr_mod.attribute_boinc(
        pre["host_info"],
        tenant_id=tb["tenant_id"],
        source_id=tb["source_id"],
        source_record_id=tb["source_record_id"],
        read_method=pre["read_method"],
    )

    assert (attr_a["raw_digest"] == attr_b["raw_digest"]) is exp["raw_digests_equal"]
    assert (
        attr_a["projection_digest"] == attr_b["projection_digest"]
    ) is exp["projection_digests_equal"]
    assert (attr_a["match_id"] != attr_b["match_id"]) is exp["match_ids_differ"]
    assert attr_a["match_id"].startswith(exp["match_id_a_prefix"])
    assert attr_b["match_id"].startswith(exp["match_id_b_prefix"])

    store = prov_mod.ProvenanceStore()
    origin = {"kind": "source_uri", "uri": "boinc://127.0.0.1/gui_rpc/get_host_info"}
    perm_a = {"tenant_id": ta["tenant_id"], "purpose": "passive_discovery", "allowed_roles": ["auditor"]}
    perm_b = {"tenant_id": tb["tenant_id"], "purpose": "passive_discovery", "allowed_roles": ["auditor"]}

    raw_a = store.put_raw(
        ta["tenant_id"],
        ta["source_id"],
        ta["source_record_id"],
        origin,
        pre["host_info"].encode("utf-8"),
        perm_a,
        ta["retain"],
    )
    raw_b = store.put_raw(
        tb["tenant_id"],
        tb["source_id"],
        tb["source_record_id"],
        origin,
        pre["host_info"].encode("utf-8"),
        perm_b,
        tb["retain"],
    )

    with pytest.raises(prov_mod.EvidenceInaccessible):
        store.get_raw(tb["tenant_id"], "auditor", raw_a["blob_id"])

    claims = norm_mod.extract_claims(pre["host_info"])
    proj_b = store.project(
        tb["tenant_id"],
        raw_b,
        {"id": "boinc-attribution", "version": attr_b["source_version"]},
        claims,
        [],
        perm_b,
    )
    claim_b = store.claim(tb["tenant_id"], proj_b["projection_id"], "gpu.coprocessors")
    trace_b = store.trace(tb["tenant_id"], claim_b)
    assert trace_b["raw_retained"] is exp["non_retained_trace_raw_retained"]

    with pytest.raises(prov_mod.EvidenceInaccessible):
        store.get_raw(tb["tenant_id"], "auditor", raw_b["blob_id"])


def test_attr_t02_004_all_sensitive_fields_redacted_boundary() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "ATTR-T02-004-ALL-SENSITIVE-FIELDS-REDACTED-BOUNDARY")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    payload = copy.deepcopy(pre["synthetic_claims_payload"])

    redacted, paths = attr_mod._redact_sensitive(payload)
    assert len(paths) == exp["expected_redacted_count"]
    assert len(set(paths)) == len(attr_mod.SENSITIVE_FIELDS)
    assert redacted["host"]["os_name"]["value"] == exp["non_sensitive_os_name_preserved"]

    for key in attr_mod.SENSITIVE_FIELDS:
        if key in redacted["host"]:
            assert redacted["host"][key] == exp["redacted_marker"]
        elif key in redacted["gpu"]:
            assert redacted["gpu"][key] == exp["redacted_marker"]
        else:
            raise AssertionError(f"sensitive field {key} missing from test payload")

    serialized = json.dumps(redacted)
    assert "placeholder" not in serialized
    assert "192.0.2.10" not in serialized
    assert "synthetic-host.example.invalid" not in serialized

    # ProvenanceStore must also refuse binding a claim to any redacted path.
    store = prov_mod.ProvenanceStore()
    tenant_id = "11111111-1111-4111-8111-111111111111"
    perm = {"tenant_id": tenant_id, "purpose": "passive_discovery", "allowed_roles": ["auditor"]}
    raw_ref = store.put_raw(
        tenant_id,
        "44444444-4444-4444-8444-444444444444",
        "boinc-redaction-boundary",
        {"kind": "source_uri", "uri": "boinc://127.0.0.1/gui_rpc/get_host_info"},
        b"<host_info/>",
        perm,
        True,
    )
    projection = store.project(
        tenant_id,
        raw_ref,
        {"id": "boinc-attribution", "version": "1.0.0"},
        payload,
        ["host.host_cpid", "gpu.gpu_uuid"],
        perm,
    )
    with pytest.raises(prov_mod.ProvenanceError):
        store.claim(tenant_id, projection["projection_id"], "host.host_cpid")
    with pytest.raises(prov_mod.ProvenanceError):
        store.claim(tenant_id, projection["projection_id"], "gpu.gpu_uuid")


def test_attr_t02_005_distinct_validity_windows_and_partial_claims() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "ATTR-T02-005-DISTINCT-VALIDITY-WINDOWS-PARTIAL-CLAIMS")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    ctx = pre["context"]

    envelope = norm_mod.normalize_observation(pre["host_info"], ctx)
    assert envelope["quality"]["state"] == exp["quality_state"]
    assert (envelope["normalized_value"]["benchmarks"]["fpops"]["value"] is None) is exp[
        "fpops_value_null"
    ]
    assert list(envelope["normalized_value"]["gpu"]["coprocessors"]["value"]) == exp[
        "coprocessors"
    ]

    attribution = attr_mod.attribute_boinc(
        pre["host_info"],
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method=pre["read_method"],
    )
    gpu_claim = attribution["claims"]["gpu.coprocessors"]
    bench_claim = attribution["claims"]["benchmarks.fpops"]
    assert gpu_claim["validity"] == exp["gpu_validity"]
    assert bench_claim["validity"] == exp["benchmark_validity"]
    assert (gpu_claim["validity"] != bench_claim["validity"]) is exp[
        "validity_windows_distinct"
    ]
    assert (gpu_claim["unverified"] and bench_claim["unverified"]) is exp[
        "all_claims_unverified"
    ]


# ------------------------------------------------------------------ negative cases


def test_attr_t02_006_unredacted_sensitive_field_in_claims_refused() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "ATTR-T02-006-UNREDACTED-SENSITIVE-FIELD-IN-CLAIMS-REFUSED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    with pytest.raises(ValueError) as exc_info:
        attr_mod.assert_no_sensitive_fields(pre["leaking_claims"])

    msg = str(exc_info.value)
    assert exp["error_message_contains"] in msg
    for path in exp["leaking_paths"]:
        assert path in msg


def test_attr_t02_007_tampered_lineage_digest_mismatch_detected() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "ATTR-T02-007-TAMPERED-LINEAGE-DIGEST-MISMATCH-DETECTED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]
    ctx = pre["context"]

    orig_attr = attr_mod.attribute_boinc(
        pre["host_info"],
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method=pre["read_method"],
    )
    tampered_attr = attr_mod.attribute_boinc(
        pre["tampered_host_info"],
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method=pre["read_method"],
    )

    assert (orig_attr["raw_digest"] != tampered_attr["raw_digest"]) is exp[
        "raw_digest_changes_on_tamper"
    ]
    assert (orig_attr["projection_digest"] != tampered_attr["projection_digest"]) is exp[
        "projection_digest_changes_on_tamper"
    ]
    assert (orig_attr["match_id"] != tampered_attr["match_id"]) is exp[
        "match_id_changes_on_tamper"
    ]

    store = prov_mod.ProvenanceStore()
    perm = {"tenant_id": ctx["tenant_id"], "purpose": "passive_discovery", "allowed_roles": ["auditor"]}
    raw_ref = store.put_raw(
        ctx["tenant_id"],
        ctx["source_id"],
        ctx["source_record_id"],
        {"kind": "source_uri", "uri": "boinc://127.0.0.1/gui_rpc/get_host_info"},
        pre["host_info"].encode("utf-8"),
        perm,
        True,
    )
    claims = norm_mod.extract_claims(pre["host_info"])
    projection = store.project(
        ctx["tenant_id"],
        raw_ref,
        {"id": "boinc-attribution", "version": orig_attr["source_version"]},
        claims,
        [],
        perm,
    )
    claim_id = store.claim(ctx["tenant_id"], projection["projection_id"], "benchmarks.fpops")

    # Tamper stored projection in-place and confirm trace() raises LineageMismatch.
    store._projections[projection["projection_id"]]["fields"][pre["tamper_field"]]["fpops"][
        "value"
    ] = 9999999999.0
    with pytest.raises(prov_mod.LineageMismatch):
        store.trace(ctx["tenant_id"], claim_id)


def test_attr_t02_008_invalid_input_and_malformed_xml_rejected() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "ATTR-T02-008-INVALID-INPUT-AND-MALFORMED-XML-REJECTED")
    pre = case["input_preconditions"]
    ctx = pre["context"]

    for item in pre["invalid_inputs"]:
        expected_exc = ET.ParseError if item["expected_error"] == "ParseError" else ValueError
        with pytest.raises(expected_exc):
            attr_mod.attribute_boinc(
                item["value"],
                tenant_id=ctx["tenant_id"],
                source_id=ctx["source_id"],
                source_record_id=ctx["source_record_id"],
                read_method=pre["read_method"],
            )


def test_attr_t02_009_unauthorized_role_bad_origin_and_no_opt_in_refused() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "ATTR-T02-009-UNAUTHORIZED-ROLE-BAD-ORIGIN-AND-NO-OPT-IN-REFUSED")
    pre = case["input_preconditions"]
    exp = case["expected_outcome"]

    assert exp["compute_participation_permitted"] is False
    assert exp["live_pass"] is False
    assert exp["not_a_live_pass"] is True
    assert set(pre["forbidden_compute_rpcs"]) <= norm_mod.FORBIDDEN_RPCS

    for bad_origin in pre["invalid_origins"]:
        with pytest.raises(prov_mod.InvalidOrigin):
            prov_mod.check_origin(bad_origin)

    store = prov_mod.ProvenanceStore()
    tenant_id = "11111111-1111-4111-8111-111111111111"
    perm = {"tenant_id": tenant_id, "purpose": "passive_discovery", "allowed_roles": ["auditor"]}
    raw_ref = store.put_raw(
        tenant_id,
        "44444444-4444-4444-8444-444444444444",
        "boinc-role-check",
        {"kind": "source_uri", "uri": "boinc://127.0.0.1/gui_rpc/get_host_info"},
        b"<host_info/>",
        perm,
        True,
    )
    with pytest.raises(prov_mod.EvidenceInaccessible):
        store.get_raw(tenant_id, pre["unauthorized_role"], raw_ref["blob_id"])
