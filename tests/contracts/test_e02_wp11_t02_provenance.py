"""Offline contract tests for UAD-E02-WP11-T02 (#254) and UAD-E02-WP11-T02-ST01 (#277).

Validates the synthetic acceptance evidence fixture at
`tests/fixtures/planning/e02/provenance.json` against the source provenance
contract (`packages/uad_provenance/source_provenance.py`,
`docs/planning/e02/provenance.md`, and `docs/architecture/three-collections.md`):
- Preserves all T01 top-level keys (`contract`, `contract_version`, `synthetic`,
  `note`, `cases`) and all 8 original T01 replay cases unchanged
- Traces a normalized GPU record (`gpu.model`, `gpu.memory_bytes`) through its
  sanitized projection back to the SHA-256 digest of the raw original while
  redacting `host.hostname` and isolating raw bytes in the private blob store
- Rejects cross-tenant `get_raw`, `project`, `claim`, and `trace` with
  `EvidenceInaccessible`, identical to a missing record so existence never leaks
- Enforces role authorization (`provenance_auditor` vs `analyst`), digest-only
  non-retained mode (`retain=False`), immutable `match_id` across re-parses,
  refusal of claims on redacted or missing fields (`ProvenanceError`), and
  tamper detection for both projections and retained raw bytes (`LineageMismatch`)
- Enforces origin validation boundaries for `source_uri` and `device_local`
- Verifies PostgreSQL three-collection separation (`user_data`,
  `hardware_catalog`, `software_catalog`), explicit unverified/redacted fields,
  separate compute opt-in beyond `passive_discovery`, and separate recording of
  input preconditions, expected outcomes, failure states, and observed outcomes
  with `live_pass=False` and zero credentials or telemetry.

Standard library only (Python >= 3.12); 100% offline, read-only, synthetic data.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e02" / "provenance.json"
DOC_PATH = ROOT / "docs" / "planning" / "e02" / "provenance.md"
PARENT_MODULE_PATH = ROOT / "packages" / "uad_provenance" / "source_provenance.py"
PARENT_TEST_PATH = ROOT / "packages" / "uad_provenance" / "tests" / "test_source_provenance.py"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"

TENANT_A = "7d1f0c52-3e8a-4b6e-9f21-0a5c3b7e8d14"
TENANT_B = "e2b94a17-6c03-4d58-8a7f-51c9d0e3b726"
SOURCE_1 = "b418a908-a91a-4e19-aea9-6313375a8a53"
DEVICE_1 = "5f3a9c18-d742-4e60-b1a9-8c25e7f04d3b"
CONSENT_1 = "3e8c51a9-7f06-4d2b-a4e7-19b0c6d83f52"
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

EXPECTED_T01_CASE_NAMES = (
    "trace-gpu-record-to-raw-hash",
    "negative-cross-tenant-evidence-rejected",
    "negative-role-not-allowed",
    "raw-not-retained-keeps-digest-only",
    "reparse-keeps-match-id",
    "negative-redacted-field-cannot-be-claimed",
    "negative-tampered-projection-detected",
    "origin-rules",
)

EXPECTED_ADDITIVE_CASE_NAMES = (
    "negative-permission-tenant-mismatch-rejected",
    "negative-cross-tenant-project-rejected",
    "negative-missing-field-cannot-be-claimed",
    "origin-boundary-rules",
)

ALLOWED_CLASSIFICATIONS = frozenset({"positive", "negative", "boundary"})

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

FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS = frozenset(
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


def _load_parent_module() -> Any:
    """Load packages/uad_provenance/source_provenance.py with sys.modules registered pre-exec."""
    mod_name = "uad_e02_wp11_t01_source_provenance"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, PARENT_MODULE_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


sp = _load_parent_module()


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["name"]: case for case in fixture["cases"]}


def _boundary_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {case["case_id"]: case for case in fixture["boundary_cases"]}


def _observation_map(fixture: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {obs["name"]: obs for obs in fixture["acceptance_evidence"]["case_observations"]}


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


def _assert_raises(exc_type: type[BaseException], fn: Any, *args: Any, **kwargs: Any) -> BaseException:
    try:
        fn(*args, **kwargs)
    except exc_type as exc:
        return exc
    raise AssertionError(f"Expected {exc_type.__name__} to be raised")


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unexpected_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert DOC_PATH.is_file()
    assert PARENT_MODULE_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()
    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e02",
        ROOT / "docs" / "planning" / "e02",
        ROOT / "docs" / "data-model",
    ):
        assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_preconditions_and_synthetic_safety() -> None:
    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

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

    keys, strings = _collect_keys_and_strings(fixture)
    lowered_keys = {k.lower() for k in keys}
    assert not (lowered_keys & FORBIDDEN_CREDENTIAL_AND_TELEMETRY_KEYS)
    for text in strings:
        assert "password=" not in text.lower()
        assert "private_key" not in text.lower()


# ------------------------------------------------------------------ parent replay


def test_t01_cases_preserved_and_full_fixture_passes_parent_runner() -> None:
    fixture = _load_fixture()
    case_names = [case["name"] for case in fixture["cases"]]
    for name in EXPECTED_T01_CASE_NAMES:
        assert name in case_names
    for name in EXPECTED_ADDITIVE_CASE_NAMES:
        assert name in case_names
    assert len(case_names) == len(set(case_names))

    assert sp.run_fixture(FIXTURE_PATH) == []


def test_each_named_case_passes_individually() -> None:
    fixture = _load_fixture()
    cases = _case_map(fixture)
    for name in (*EXPECTED_T01_CASE_NAMES, *EXPECTED_ADDITIVE_CASE_NAMES):
        assert sp.run_case(cases[name]) == [], name


# ------------------------------------------------------------------ GPU trace & redaction


def test_trace_normalized_gpu_record_to_raw_hash_and_redaction() -> None:
    expected_digest = "sha256:" + hashlib.sha256(RAW_GPU_BYTES).hexdigest()
    assert sp.sha256(RAW_GPU_BYTES) == expected_digest

    store = sp.ProvenanceStore()
    raw_ref = store.put_raw(TENANT_A, SOURCE_1, "synthetic-gpu-record-1", GPU_ORIGIN, RAW_GPU_BYTES, PERM_A, True)
    assert raw_ref["raw_digest"] == expected_digest
    assert raw_ref["retained"] is True
    assert raw_ref["match_id"] == sp.match_id(TENANT_A, SOURCE_1, "synthetic-gpu-record-1", expected_digest)
    assert raw_ref["match_id"].startswith(f"uad-match-v1/{TENANT_A}/")

    parser = {"id": "fixture-boinc-gpu", "version": "1.0.0"}
    projection = store.project(
        TENANT_A,
        raw_ref,
        parser,
        {"gpu": {"model": "Example GPU X", "memory_bytes": 8589934592}, "host": {"hostname": "synthetic-host-a"}},
        ["host.hostname"],
        PERM_A,
    )
    assert projection["redacted_fields"] == ["host.hostname"]
    assert projection["fields"]["host"]["hostname"] == {"redacted": True}
    assert projection["lineage"] == [expected_digest, projection["projection_digest"]]

    serialized = json.dumps(projection)
    assert "synthetic-host-a" not in serialized
    assert "<coproc_cuda>" not in serialized

    model_claim = store.claim(TENANT_A, projection["projection_id"], "gpu.model")
    mem_claim = store.claim(TENANT_A, projection["projection_id"], "gpu.memory_bytes")
    _assert_raises(sp.ProvenanceError, store.claim, TENANT_A, projection["projection_id"], "host.hostname")
    _assert_raises(sp.ProvenanceError, store.claim, TENANT_A, projection["projection_id"], "gpu.nonexistent_field")

    traced_model = store.trace(TENANT_A, model_claim)
    assert traced_model["value"] == "Example GPU X"
    assert traced_model["raw_digest"] == expected_digest
    assert traced_model["match_id"] == raw_ref["match_id"]
    assert traced_model["parser"] == parser
    assert traced_model["projection_digest"] == projection["projection_digest"]
    assert traced_model["raw_retained"] is True
    assert traced_model["origin"] == GPU_ORIGIN

    traced_mem = store.trace(TENANT_A, mem_claim)
    assert traced_mem["value"] == 8589934592
    assert traced_mem["raw_digest"] == expected_digest

    released = store.get_raw(TENANT_A, "provenance_auditor", raw_ref["blob_id"])
    assert released == RAW_GPU_BYTES
    assert sp.sha256(released) == expected_digest


# ------------------------------------------------------------------ cross-tenant & access control


def test_cross_tenant_evidence_rejected_with_non_leaking_error() -> None:
    store = sp.ProvenanceStore()
    raw_ref = store.put_raw(TENANT_A, SOURCE_1, "synthetic-gpu-record-1", GPU_ORIGIN, RAW_GPU_BYTES, PERM_A, True)
    projection = store.project(
        TENANT_A,
        raw_ref,
        {"id": "fixture-boinc-gpu", "version": "1.0.0"},
        {"gpu": {"model": "Example GPU X", "memory_bytes": 8589934592}, "host": {"hostname": "synthetic-host-a"}},
        ["host.hostname"],
        PERM_A,
    )
    claim_id = store.claim(TENANT_A, projection["projection_id"], "gpu.model")

    cross_raw_err = _assert_raises(
        sp.EvidenceInaccessible, store.get_raw, TENANT_B, "provenance_auditor", raw_ref["blob_id"]
    )
    missing_raw_err = _assert_raises(
        sp.EvidenceInaccessible, store.get_raw, TENANT_B, "provenance_auditor", "blob/does-not-exist"
    )
    assert type(cross_raw_err) is type(missing_raw_err)
    assert str(cross_raw_err) == str(missing_raw_err)

    perm_b = {
        "tenant_id": TENANT_B,
        "purpose": "passive_discovery",
        "consent_event_id": "9a14e2b3-5c08-4f12-9d3e-8a6b4c2d1e0f",
        "allowed_roles": ["provenance_auditor"],
    }
    _assert_raises(
        sp.EvidenceInaccessible,
        store.project,
        TENANT_B,
        raw_ref,
        {"id": "fixture-boinc-gpu", "version": "1.0.0"},
        {"gpu": {"model": "Example GPU X"}},
        [],
        perm_b,
    )
    _assert_raises(sp.EvidenceInaccessible, store.claim, TENANT_B, projection["projection_id"], "gpu.model")
    _assert_raises(sp.EvidenceInaccessible, store.trace, TENANT_B, claim_id)


def test_disallowed_role_permission_mismatch_and_unretained_raw() -> None:
    store = sp.ProvenanceStore()
    _assert_raises(
        sp.ProvenanceError,
        store.put_raw,
        TENANT_A,
        SOURCE_1,
        "synthetic-gpu-record-mismatch",
        GPU_ORIGIN,
        RAW_GPU_BYTES,
        {**PERM_A, "tenant_id": TENANT_B},
        True,
    )

    retained_ref = store.put_raw(TENANT_A, SOURCE_1, "synthetic-gpu-record-1", GPU_ORIGIN, RAW_GPU_BYTES, PERM_A, True)
    _assert_raises(sp.EvidenceInaccessible, store.get_raw, TENANT_A, "analyst", retained_ref["blob_id"])

    digest_only_store = sp.ProvenanceStore()
    unretained_ref = digest_only_store.put_raw(
        TENANT_A, SOURCE_1, "synthetic-gpu-record-1", GPU_ORIGIN, RAW_GPU_BYTES, PERM_A, False
    )
    assert unretained_ref["retained"] is False
    projection = digest_only_store.project(
        TENANT_A,
        unretained_ref,
        {"id": "fixture-boinc-gpu", "version": "1.0.0"},
        {"gpu": {"model": "Example GPU X", "memory_bytes": 8589934592}},
        [],
        PERM_A,
    )
    claim_id = digest_only_store.claim(TENANT_A, projection["projection_id"], "gpu.memory_bytes")
    traced = digest_only_store.trace(TENANT_A, claim_id)
    assert traced["raw_digest"] == sp.sha256(RAW_GPU_BYTES)
    assert traced["raw_retained"] is False
    assert traced["value"] == 8589934592
    _assert_raises(sp.EvidenceInaccessible, digest_only_store.get_raw, TENANT_A, "provenance_auditor", unretained_ref["blob_id"])


# ------------------------------------------------------------------ lineage & tampering


def test_reparse_preserves_match_id_and_raw_change_rotates_match_id() -> None:
    store = sp.ProvenanceStore()
    raw_ref = store.put_raw(TENANT_A, SOURCE_1, "synthetic-gpu-record-1", GPU_ORIGIN, RAW_GPU_BYTES, PERM_A, True)
    p1 = store.project(
        TENANT_A,
        raw_ref,
        {"id": "fixture-boinc-gpu", "version": "1.0.0"},
        {"gpu": {"model": "Example GPU X", "memory_bytes": 8589934592}},
        [],
        PERM_A,
    )
    p2 = store.project(
        TENANT_A,
        raw_ref,
        {"id": "fixture-boinc-gpu", "version": "1.1.0"},
        {"gpu": {"model": "Example GPU X", "memory_bytes": 8589934592}},
        [],
        PERM_A,
    )
    assert p1["match_id"] == p2["match_id"]
    assert p1["raw_digest"] == p2["raw_digest"]
    assert p1["projection_digest"] != p2["projection_digest"]

    changed_raw_ref = store.put_raw(
        TENANT_A,
        SOURCE_1,
        "synthetic-gpu-record-1",
        GPU_ORIGIN,
        b"<coproc_cuda><name>Example GPU Y</name></coproc_cuda>",
        PERM_A,
        True,
    )
    assert changed_raw_ref["match_id"] != raw_ref["match_id"]


def test_tampered_projection_and_corrupted_raw_bytes_detected() -> None:
    store = sp.ProvenanceStore()
    raw_ref = store.put_raw(TENANT_A, SOURCE_1, "synthetic-gpu-record-1", GPU_ORIGIN, RAW_GPU_BYTES, PERM_A, True)
    projection = store.project(
        TENANT_A,
        raw_ref,
        {"id": "fixture-boinc-gpu", "version": "1.0.0"},
        {"gpu": {"model": "Example GPU X", "memory_bytes": 8589934592}},
        [],
        PERM_A,
    )
    claim_id = store.claim(TENANT_A, projection["projection_id"], "gpu.model")

    store._projections[projection["projection_id"]]["fields"]["gpu"] = {"model": "Tampered GPU", "memory_bytes": 1}
    _assert_raises(sp.LineageMismatch, store.trace, TENANT_A, claim_id)

    raw_corrupt_store = sp.ProvenanceStore()
    ref2 = raw_corrupt_store.put_raw(TENANT_A, SOURCE_1, "synthetic-gpu-record-1", GPU_ORIGIN, RAW_GPU_BYTES, PERM_A, True)
    proj2 = raw_corrupt_store.project(
        TENANT_A,
        ref2,
        {"id": "fixture-boinc-gpu", "version": "1.0.0"},
        {"gpu": {"model": "Example GPU X"}},
        [],
        PERM_A,
    )
    claim2 = raw_corrupt_store.claim(TENANT_A, proj2["projection_id"], "gpu.model")
    raw_corrupt_store._blobs[ref2["blob_id"]]["bytes"] = b"<coproc_cuda><name>Corrupted</name></coproc_cuda>"
    _assert_raises(sp.LineageMismatch, raw_corrupt_store.trace, TENANT_A, claim2)


# ------------------------------------------------------------------ origin boundaries


def test_origin_validation_positive_and_negative_boundaries() -> None:
    valid_origins = (
        {"kind": "source_uri", "uri": "boinc://synthetic-host-a/projects/example"},
        {"kind": "source_uri", "uri": "fah://synthetic-client/slots/0"},
        {"kind": "source_uri", "uri": "osquery://synthetic-fleet/packs/hardware"},
        {"kind": "source_uri", "uri": "fleet://synthetic-org/hosts/1"},
        {"kind": "source_uri", "uri": "https://synthetic-source.invalid/record/1"},
        GPU_ORIGIN,
    )
    for origin in valid_origins:
        sp.check_origin(origin)

    invalid_origins = (
        {"kind": "source_uri", "uri": "https://user:pass@example.invalid/x"},
        {"kind": "source_uri", "uri": "https://example.invalid/x?token=abc"},
        {"kind": "source_uri", "uri": "https://synthetic-source.invalid/record/1#frag"},
        {"kind": "source_uri", "uri": "file:///etc/hosts"},
        {"kind": "source_uri", "uri": "ftp://synthetic-source.invalid/record/1"},
        {**GPU_ORIGIN, "locator": "/Users/synthetic/Library/BOINC/client_state.xml"},
        {**GPU_ORIGIN, "locator": "~synthetic/boinc/client_state.xml"},
        {**GPU_ORIGIN, "locator": "C:\\boinc\\client_state.xml"},
        {**GPU_ORIGIN, "locator": "home/synthetic/client_state.xml"},
        {**GPU_ORIGIN, "locator": "boinc/../../secrets"},
        {**GPU_ORIGIN, "locator": ""},
        {"kind": "unknown_origin_kind", "uri": "boinc://synthetic-host-a/x"},
    )
    for origin in invalid_origins:
        _assert_raises(sp.InvalidOrigin, sp.check_origin, origin)


# ------------------------------------------------------------------ architecture & ST01


def test_three_collections_boundaries_and_separate_compute_opt_in() -> None:
    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema in three_collections

    fixture = _load_fixture()
    boundaries = fixture["preconditions"]["collection_boundaries"]
    assert boundaries["independent_schemas"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert boundaries["unit_specific_schema"] == "user_data"
    assert boundaries["catalog_schemas"] == ["hardware_catalog", "software_catalog"]
    assert boundaries["raw_evidence_schema"] == "user_data"
    assert boundaries["preserve_source_payload_lineage"] is True
    assert boundaries["unverified_fields_explicit"] is True
    assert boundaries["separate_compute_opt_in_required"] is True
    assert boundaries["passive_discovery_implies_compute_opt_in"] is False

    unsupported = fixture["preconditions"]["unsupported_platforms_or_permissions"]
    assert unsupported["unsupported_platform_example"] == "plan9"
    assert "unsupported" in unsupported["live_object_storage_or_kms"]
    assert "unsupported" in unsupported["live_host_or_gpu_telemetry_collection"]
    assert "rejected" in unsupported["cross_tenant_raw_or_projection_access"]
    assert "rejected" in unsupported["compute_participation_without_separate_opt_in"]

    store = sp.ProvenanceStore()
    raw_ref = store.put_raw(TENANT_A, SOURCE_1, "synthetic-gpu-record-1", GPU_ORIGIN, RAW_GPU_BYTES, PERM_A, True)
    projection = store.project(
        TENANT_A,
        raw_ref,
        {"id": "fixture-boinc-gpu", "version": "1.0.0"},
        {"gpu": {"model": "Example GPU X", "memory_bytes": 8589934592}, "host": {"hostname": "synthetic-host-a"}},
        ["host.hostname"],
        PERM_A,
    )
    assert projection["tenant_id"] == TENANT_A
    assert projection["permission"]["purpose"] == "passive_discovery"
    assert projection["permission"]["purpose"] != "compute_participation"
    assert projection["fields"]["host"]["hostname"] == {"redacted": True}


def test_st01_acceptance_evidence_separates_input_expected_failure_observed() -> None:
    fixture = _load_fixture()
    evidence = fixture["acceptance_evidence"]
    assert evidence["work_item"] == "UAD-E02-WP11-T02"
    assert evidence["issue"] == 254
    assert evidence["subtask"] == {"id": "UAD-E02-WP11-T02-ST01", "issue": 277}
    assert evidence["live_pass"] is False
    assert evidence["synthetic_replay_only"] is True
    assert evidence["telemetry_present"] is False
    assert evidence["credentials_present"] is False
    assert evidence["three_collections_separation"] == ["user_data", "hardware_catalog", "software_catalog"]
    assert evidence["unit_records_schema"] == "user_data"
    assert evidence["preserve_source_payload_lineage"] is True
    assert evidence["unverified_fields_explicit"] is True
    assert evidence["separate_compute_opt_in_required"] is True

    cases = _case_map(fixture)
    observations = _observation_map(fixture)
    assert set(observations) == set(cases)

    for name, obs in observations.items():
        assert obs["classification"] in ALLOWED_CLASSIFICATIONS
        assert set(("input_preconditions", "expected_outcome", "failure_state", "observed_outcome")) <= set(obs)
        assert obs["input_preconditions"]["offline_replay_only"] is True
        assert obs["failure_state"]["not_a_live_pass"] is True
        assert obs["observed_outcome"]["live_pass"] is False
        assert obs["observed_outcome"]["telemetry_present"] is False
        assert obs["observed_outcome"]["credentials_present"] is False
        assert obs["observed_outcome"]["failures"] == 0
        assert sp.run_case(cases[name]) == []

    boundaries = _boundary_map(fixture)
    assert {
        "PROV-001-TRACE-GPU-TO-RAW-HASH",
        "PROV-002-CROSS-TENANT-EVIDENCE-REJECTED",
        "PROV-003-DISALLOWED-ROLE-AND-UNRETAINED-RAW",
        "PROV-004-REPARSE-AND-TAMPER-DETECTION",
        "PROV-005-REDACTED-AND-MISSING-FIELD-CLAIMS-REFUSED",
        "PROV-006-UNSUPPORTED-PLATFORM-PERMISSION-AND-COMPUTE-OPT-IN",
    } <= set(boundaries)

    for bcase in boundaries.values():
        assert bcase["classification"] in ALLOWED_CLASSIFICATIONS
        assert set(("input_preconditions", "expected_outcome", "failure_state", "observed_outcome")) <= set(bcase)
        assert bcase["input_preconditions"]["offline_replay_only"] is True
        assert bcase["failure_state"]["not_a_live_pass"] is True
        assert bcase["observed_outcome"]["live_pass"] is False
        assert bcase["observed_outcome"]["telemetry_present"] is False
        assert bcase["observed_outcome"]["credentials_present"] is False

    prov_006 = boundaries["PROV-006-UNSUPPORTED-PLATFORM-PERMISSION-AND-COMPUTE-OPT-IN"]
    assert prov_006["expected_outcome"]["platform_status"] == "unsupported"
    assert prov_006["expected_outcome"]["platform_failure_state"] == "unsupported_platform"
    assert prov_006["expected_outcome"]["compute_participation_allowed"] is False
    assert prov_006["expected_outcome"]["live_pass"] is False
    assert prov_006["observed_outcome"]["platform_status"] == "unsupported"
    assert prov_006["observed_outcome"]["live_pass"] is False
