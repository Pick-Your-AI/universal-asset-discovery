"""Offline stdlib-only negative and boundary contract replay tests for UAD-E04-WP13-T02-ST01 (#400).

Replays every negative and boundary case (plus positive and T01 legacy parity)
in ``tests/fixtures/planning/e04/attribution.json`` against the real BOINC source
attribution contract (``collectors/boinc/source-attribution/boinc_attribution.py``),
BOINC observation normalization contract
(``collectors/boinc/observation-normalization/boinc_normalize.py``), source
provenance contract (``packages/uad_provenance/source_provenance.py``), and the
parent T02 contract module (``tests/contracts/test_e04_wp13_t02_attribution.py``).

Verifies:
- Unique ``sys.modules`` registration (``uad_e04_wp13_t02_st01_*``) before
  ``exec_module`` and zero ``__init__.py`` files in contract/fixture directories.
- Separate recording and replay parity for ``input_preconditions``,
  ``expected_outcome``, ``failure_state``, and ``observed_outcome`` blocks with
  ``synthetic_only=True``, ``live_operations=False``, ``live_pass=False``,
  ``not_a_live_pass=True``, and ``boinc_client_command_runs=False``.
- Explicit unsupported platforms/permissions posture and PostgreSQL three-
  collections separation (``user_data`` vs. ``hardware_catalog`` and
  ``software_catalog``) with separate compute opt-in (``compute_opt_in_granted=False``).
- Boundary replay for tenant-scoped ``match_id`` isolation and non-retained raw
  blob digest-only lineage, redaction of all 12 ``SENSITIVE_FIELDS`` with refused
  claim binding, and distinct per-claim validity windows on partial observations.
- Negative fail-closed rejection for unredacted sensitive fields in normalized
  claims, lineage tampering (``LineageMismatch``), non-string / missing-tag /
  malformed XML inputs, unauthorized roles (``EvidenceInaccessible``), invalid
  origins (``InvalidOrigin``), and forbidden mutating compute RPCs without
  separate opt-in.

Python 3.12+ stdlib + pytest only; 100% offline; synthetic data only.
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
assert (ROOT / "packages").is_dir(), "repo root marker missing"

FIXTURE_PATH = ROOT / "tests" / "fixtures" / "planning" / "e04" / "attribution.json"
ATTR_MOD_PATH = ROOT / "collectors" / "boinc" / "source-attribution" / "boinc_attribution.py"
NORM_MOD_PATH = ROOT / "collectors" / "boinc" / "observation-normalization" / "boinc_normalize.py"
PROV_MOD_PATH = ROOT / "packages" / "uad_provenance" / "source_provenance.py"
PARENT_CONTRACT_PATH = ROOT / "tests" / "contracts" / "test_e04_wp13_t02_attribution.py"
DOC_PATH = ROOT / "docs" / "planning" / "e04" / "attribution.md"
THREE_COLLECTIONS_PATH = ROOT / "docs" / "architecture" / "three-collections.md"
WORK_ITEM_ST01_PATH = ROOT / "prompts" / "work-items" / "UAD-E04-WP13-T02-ST01.md"

MODULE_KEY_PREFIX = "uad_e04_wp13_t02_st01_"
ATTR_MOD_KEY = f"{MODULE_KEY_PREFIX}boinc_attribution"
NORM_MOD_KEY = f"{MODULE_KEY_PREFIX}boinc_normalize"
PROV_MOD_KEY = f"{MODULE_KEY_PREFIX}source_provenance"
PARENT_CONTRACT_MOD_KEY = f"{MODULE_KEY_PREFIX}parent_t02_attribution"

POSITIVE_CASE_IDS = (
    "ATTR-T02-001-GPU-AND-BENCHMARK-DIGEST-TRACE",
    "ATTR-T02-002-REPLAY-DETERMINISM-AND-MERGE-NO-OVERWRITE",
)

BOUNDARY_CASE_IDS = (
    "ATTR-T02-003-TENANT-ISOLATION-AND-NON-RETENTION-BOUNDARY",
    "ATTR-T02-004-ALL-SENSITIVE-FIELDS-REDACTED-BOUNDARY",
    "ATTR-T02-005-DISTINCT-VALIDITY-WINDOWS-PARTIAL-CLAIMS",
)

NEGATIVE_CASE_IDS = (
    "ATTR-T02-006-UNREDACTED-SENSITIVE-FIELD-IN-CLAIMS-REFUSED",
    "ATTR-T02-007-TAMPERED-LINEAGE-DIGEST-MISMATCH-DETECTED",
    "ATTR-T02-008-INVALID-INPUT-AND-MALFORMED-XML-REJECTED",
    "ATTR-T02-009-UNAUTHORIZED-ROLE-BAD-ORIGIN-AND-NO-OPT-IN-REFUSED",
)

NEGATIVE_AND_BOUNDARY_CASE_IDS = BOUNDARY_CASE_IDS + NEGATIVE_CASE_IDS

EXPECTED_UNSUPPORTED_KEYS = frozenset(
    {
        "live_boinc_daemon_or_network_fetch",
        "live_device_or_user_telemetry",
        "unauthorized_role_raw_bytes_read",
        "cross_tenant_evidence_or_claim_read",
        "non_retained_raw_bytes_release",
        "sensitive_field_in_normalized_claims",
        "redacted_field_claim_binding",
        "compute_participation_without_separate_opt_in",
        "invalid_input_or_malformed_xml",
    }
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


def _load_module(module_key: str, file_path: Path) -> Any:
    """Load a module via spec_from_file_location with sys.modules registered pre-exec."""
    assert module_key.startswith(MODULE_KEY_PREFIX), module_key
    existing = sys.modules.get(module_key)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(module_key, file_path)
    assert spec is not None and spec.loader is not None, f"cannot load {file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


ATTR_MOD = _load_module(ATTR_MOD_KEY, ATTR_MOD_PATH)
NORM_MOD = _load_module(NORM_MOD_KEY, NORM_MOD_PATH)
PROV_MOD = _load_module(PROV_MOD_KEY, PROV_MOD_PATH)
PARENT_CONTRACT = _load_module(PARENT_CONTRACT_MOD_KEY, PARENT_CONTRACT_PATH)

FIXTURE: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
ACCEPTANCE_CASES: list[dict[str, Any]] = FIXTURE["acceptance_cases"]
ACCEPTANCE_BY_ID: dict[str, dict[str, Any]] = {
    case["case_id"]: case for case in ACCEPTANCE_CASES
}
BOUNDARY_CASES: list[dict[str, Any]] = [
    case for case in ACCEPTANCE_CASES if case["classification"] == "boundary"
]
NEGATIVE_CASES: list[dict[str, Any]] = [
    case for case in ACCEPTANCE_CASES if case["classification"] == "negative"
]
NEGATIVE_AND_BOUNDARY_CASES: list[dict[str, Any]] = [
    case
    for case in ACCEPTANCE_CASES
    if case["classification"] in ("boundary", "negative")
]


class _OfflineGuard:
    """Block network socket connections and subprocess launches during replay."""

    def __enter__(self) -> None:
        self._sock_conn_patch = unittest.mock.patch.object(
            socket,
            "create_connection",
            side_effect=AssertionError("offline contract test: network access forbidden"),
        )
        self._subproc_run_patch = unittest.mock.patch.object(
            subprocess,
            "run",
            side_effect=AssertionError("offline contract test: subprocess.run forbidden"),
        )
        self._subproc_popen_patch = unittest.mock.patch.object(
            subprocess,
            "Popen",
            side_effect=AssertionError("offline contract test: subprocess.Popen forbidden"),
        )
        self._sock_conn_patch.__enter__()
        self._subproc_run_patch.__enter__()
        self._subproc_popen_patch.__enter__()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._subproc_popen_patch.__exit__(exc_type, exc, tb)
        self._subproc_run_patch.__exit__(exc_type, exc, tb)
        self._sock_conn_patch.__exit__(exc_type, exc, tb)


def _attribute_offline(
    raw_xml: Any,
    *,
    tenant_id: str,
    source_id: str,
    source_record_id: str,
    read_method: str,
) -> dict[str, Any]:
    with _OfflineGuard():
        return ATTR_MOD.attribute_boinc(
            raw_xml,
            tenant_id=tenant_id,
            source_id=source_id,
            source_record_id=source_record_id,
            read_method=read_method,
        )


def _normalize_offline(raw_xml: Any, context: Any) -> dict[str, Any]:
    with _OfflineGuard():
        return NORM_MOD.normalize_observation(raw_xml, context)


def _extract_claims_offline(raw_xml: Any) -> dict[str, Any]:
    with _OfflineGuard():
        return NORM_MOD.extract_claims(raw_xml)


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
    node: Any = fixture
    for part in ref.split("."):
        match = re.fullmatch(r"([A-Za-z0-9_]+)(?:\[(\d+)\])?", part)
        assert match is not None, f"invalid ref segment: {part}"
        node = node[match.group(1)]
        if match.group(2) is not None:
            node = node[int(match.group(2))]
    return node


# ------------------------------------------------------------------ module & posture checks


def test_unique_sys_modules_registration_and_layout_guards() -> None:
    """Modules register under unique uad_e04_wp13_t02_st01_* keys without __init__.py."""
    keys = (ATTR_MOD_KEY, NORM_MOD_KEY, PROV_MOD_KEY, PARENT_CONTRACT_MOD_KEY)
    assert len(set(keys)) == len(keys)
    for key in keys:
        assert key.startswith(MODULE_KEY_PREFIX)
        assert key in sys.modules

    assert sys.modules[ATTR_MOD_KEY] is ATTR_MOD
    assert sys.modules[NORM_MOD_KEY] is NORM_MOD
    assert sys.modules[PROV_MOD_KEY] is PROV_MOD
    assert sys.modules[PARENT_CONTRACT_MOD_KEY] is PARENT_CONTRACT

    assert Path(ATTR_MOD.__file__).resolve() == ATTR_MOD_PATH.resolve()
    assert Path(NORM_MOD.__file__).resolve() == NORM_MOD_PATH.resolve()
    assert Path(PROV_MOD.__file__).resolve() == PROV_MOD_PATH.resolve()
    assert Path(PARENT_CONTRACT.__file__).resolve() == PARENT_CONTRACT_PATH.resolve()

    for path in (
        FIXTURE_PATH,
        ATTR_MOD_PATH,
        NORM_MOD_PATH,
        PROV_MOD_PATH,
        PARENT_CONTRACT_PATH,
        DOC_PATH,
        THREE_COLLECTIONS_PATH,
        WORK_ITEM_ST01_PATH,
    ):
        assert path.is_file(), f"missing artifact: {path}"

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "fixtures" / "planning" / "e04",
        ROOT / "collectors" / "boinc" / "source-attribution",
        ROOT / "collectors" / "boinc" / "observation-normalization",
        ROOT / "docs",
        ROOT / "docs" / "planning" / "e04",
        ROOT / "schemas",
        ROOT / "apps",
        ROOT / "tests" / "integration",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), f"unexpected __init__.py in {directory}"

    for module_path in (ATTR_MOD_PATH, NORM_MOD_PATH, PROV_MOD_PATH):
        source_text = module_path.read_text(encoding="utf-8")
        for forbidden_import in ("import socket", "import subprocess", "import http"):
            assert forbidden_import not in source_text, f"{module_path}: {forbidden_import}"


def test_fixture_synthetic_posture_and_separate_outcome_blocks() -> None:
    """Fixture records synthetic_only=True, live_pass=False, and separate expected vs observed."""
    assert FIXTURE["fixture_id"] == "uad.e04.attribution.v1"
    assert FIXTURE["schema_version"] == "1.0.0"
    assert FIXTURE["contract_version"] == "1.0.0"
    assert FIXTURE["work_item"] == "UAD-E04-WP13-T02"
    assert FIXTURE["issue"] == 373
    assert FIXTURE["subtask"] == {"id": "UAD-E04-WP13-T02-ST01", "issue": 400}
    assert FIXTURE["synthetic_only"] is True
    assert FIXTURE["live_operations"] is False
    assert FIXTURE["contains_real_pii_or_serials"] is False
    assert FIXTURE["contains_credentials_or_telemetry"] is False

    pre = FIXTURE["preconditions"]
    assert pre["synthetic_only"] is True
    assert pre["live_operations_allowed"] is False
    assert pre["live_pass"] is False
    assert pre["boinc_client_command_runs"] is False
    assert pre["network_access"] == "disabled"
    assert pre["separate_compute_opt_in_required"] is True
    assert pre["compute_opt_in_granted"] is False
    assert pre["sensitive_fields_excluded_from_normalized_output"] is True
    assert pre["default_confidence_tier"] == "unverified"

    constraints = FIXTURE["architectural_constraints"]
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

    assert tuple(c["case_id"] for c in BOUNDARY_CASES) == BOUNDARY_CASE_IDS
    assert tuple(c["case_id"] for c in NEGATIVE_CASES) == NEGATIVE_CASE_IDS
    assert (
        tuple(c["case_id"] for c in NEGATIVE_AND_BOUNDARY_CASES)
        == NEGATIVE_AND_BOUNDARY_CASE_IDS
    )

    ev = FIXTURE["acceptance_evidence"]
    assert ev["subtask"] == {"id": "UAD-E04-WP13-T02-ST01", "issue": 400}
    assert ev["live_pass"] is False
    assert ev["not_a_live_pass"] is True
    assert ev["synthetic_replay_only"] is True
    assert ev["boinc_client_command_runs"] is False
    assert ev["telemetry_present"] is False
    assert ev["credentials_present"] is False
    assert ev["separate_compute_opt_in_required"] is True
    assert ev["three_collections_separation"] == [
        "user_data",
        "hardware_catalog",
        "software_catalog",
    ]

    observations_by_id = {obs["case_id"]: obs for obs in ev["case_observations"]}
    assert len(observations_by_id) == len(ACCEPTANCE_CASES)

    for idx, case in enumerate(ACCEPTANCE_CASES):
        case_id = case["case_id"]
        case_pre = case["input_preconditions"]
        expected = case["expected_outcome"]
        failure_state = case["failure_state"]
        observed = case["observed_outcome"]
        obs_entry = observations_by_id[case_id]

        assert expected is not observed, case_id
        assert set(expected.keys()) != set(observed.keys()), case_id
        assert case_pre["synthetic_only"] is True, case_id
        assert case_pre["live_operations"] is False, case_id
        assert observed["live_pass"] is False, case_id
        assert observed["not_a_live_pass"] is True, case_id
        assert observed["boinc_client_command_runs"] is False, case_id
        assert observed["verified_by"] == "synthetic_replay", case_id
        assert isinstance(failure_state, dict) and failure_state, case_id

        assert obs_entry["classification"] == case["classification"], case_id
        assert (
            obs_entry["input_preconditions_ref"]
            == f"acceptance_cases[{idx}].input_preconditions"
        )
        assert obs_entry["expected_outcome_ref"] == f"acceptance_cases[{idx}].expected_outcome"
        assert obs_entry["failure_state_ref"] == f"acceptance_cases[{idx}].failure_state"
        assert _resolve_ref(FIXTURE, obs_entry["input_preconditions_ref"]) == case_pre
        assert _resolve_ref(FIXTURE, obs_entry["expected_outcome_ref"]) == expected
        assert _resolve_ref(FIXTURE, obs_entry["failure_state_ref"]) == failure_state
        assert obs_entry["observed_outcome"] == observed
        assert obs_entry["observed_outcome"] is not observed, case_id

        synthetic_only = bool(FIXTURE["synthetic_only"] and case_pre["synthetic_only"])
        live_pass = bool(case_pre["live_operations"] is True and observed["live_pass"] is True)
        assert synthetic_only is True, case_id
        assert live_pass is False, case_id

    raw_text = FIXTURE_PATH.read_text(encoding="utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), f"secret-like pattern matched: {pattern.pattern}"
    keys = _collect_keys(FIXTURE)
    assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), keys & FORBIDDEN_CREDENTIAL_KEYS


def test_unsupported_platforms_and_permissions_posture() -> None:
    """Every unsupported platform/permission condition is explicit and maps to offline enforcement."""
    unsupported = FIXTURE["unsupported_platforms_or_permissions"]
    assert set(unsupported.keys()) == EXPECTED_UNSUPPORTED_KEYS

    for key, disposition in unsupported.items():
        assert isinstance(disposition, str) and disposition.strip(), key

    assert "unsupported" in unsupported["live_boinc_daemon_or_network_fetch"]
    assert "not_a_live_pass" in unsupported["live_boinc_daemon_or_network_fetch"]
    assert "unsupported" in unsupported["live_device_or_user_telemetry"]
    assert "not_a_live_pass" in unsupported["live_device_or_user_telemetry"]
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

    # Cross-check each operational unsupported category against its corresponding replay case.
    assert ACCEPTANCE_BY_ID["ATTR-T02-003-TENANT-ISOLATION-AND-NON-RETENTION-BOUNDARY"][
        "expected_outcome"
    ]["cross_tenant_get_raw_error"] == "EvidenceInaccessible"
    assert ACCEPTANCE_BY_ID["ATTR-T02-004-ALL-SENSITIVE-FIELDS-REDACTED-BOUNDARY"][
        "expected_outcome"
    ]["claim_on_redacted_field_error"] == "ProvenanceError"
    assert ACCEPTANCE_BY_ID["ATTR-T02-006-UNREDACTED-SENSITIVE-FIELD-IN-CLAIMS-REFUSED"][
        "failure_state"
    ]["catalog_leak_blocked"] is True
    assert ACCEPTANCE_BY_ID["ATTR-T02-008-INVALID-INPUT-AND-MALFORMED-XML-REJECTED"][
        "expected_outcome"
    ]["fields_fabricated"] is False
    assert ACCEPTANCE_BY_ID["ATTR-T02-009-UNAUTHORIZED-ROLE-BAD-ORIGIN-AND-NO-OPT-IN-REFUSED"][
        "expected_outcome"
    ]["compute_participation_permitted"] is False


# ------------------------------------------------------------------ Boundary case replays


def test_attr_t02_003_replay_tenant_isolation_and_non_retention_boundary() -> None:
    """ATTR-T02-003: cross-tenant isolation and non-retained digest-only boundary."""
    case = ACCEPTANCE_BY_ID["ATTR-T02-003-TENANT-ISOLATION-AND-NON-RETENTION-BOUNDARY"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "boundary"
    ta = pre["tenant_a"]
    tb = pre["tenant_b"]

    attr_a = _attribute_offline(
        pre["host_info"],
        tenant_id=ta["tenant_id"],
        source_id=ta["source_id"],
        source_record_id=ta["source_record_id"],
        read_method=pre["read_method"],
    )
    attr_b = _attribute_offline(
        pre["host_info"],
        tenant_id=tb["tenant_id"],
        source_id=tb["source_id"],
        source_record_id=tb["source_record_id"],
        read_method=pre["read_method"],
    )

    assert (attr_a["raw_digest"] == attr_b["raw_digest"]) is expected["raw_digests_equal"]
    assert (attr_a["projection_digest"] == attr_b["projection_digest"]) is expected[
        "projection_digests_equal"
    ]
    assert (attr_a["match_id"] != attr_b["match_id"]) is expected["match_ids_differ"]
    assert attr_a["match_id"].startswith(expected["match_id_a_prefix"])
    assert attr_b["match_id"].startswith(expected["match_id_b_prefix"])

    store = PROV_MOD.ProvenanceStore()
    origin = {"kind": "source_uri", "uri": "boinc://127.0.0.1/gui_rpc/get_host_info"}
    perm_a = {
        "tenant_id": ta["tenant_id"],
        "purpose": "passive_discovery",
        "allowed_roles": ["auditor"],
    }
    perm_b = {
        "tenant_id": tb["tenant_id"],
        "purpose": "passive_discovery",
        "allowed_roles": ["auditor"],
    }

    with _OfflineGuard():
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

        # Retained raw bytes accessible only to owning tenant with allowed role.
        assert store.get_raw(ta["tenant_id"], "auditor", raw_a["blob_id"]) == pre[
            "host_info"
        ].encode("utf-8")

        # Cross-tenant raw reads fail closed with EvidenceInaccessible in both directions.
        with pytest.raises(PROV_MOD.EvidenceInaccessible) as cross_err_ba:
            store.get_raw(tb["tenant_id"], "auditor", raw_a["blob_id"])
        assert type(cross_err_ba.value).__name__ == expected["cross_tenant_get_raw_error"]

        with pytest.raises(PROV_MOD.EvidenceInaccessible):
            store.get_raw(ta["tenant_id"], "auditor", raw_b["blob_id"])

        claims = _extract_claims_offline(pre["host_info"])
        ATTR_MOD.assert_no_sensitive_fields(claims)

        proj_b = store.project(
            tb["tenant_id"],
            raw_b,
            {"id": "boinc-attribution", "version": attr_b["source_version"]},
            claims,
            [],
            perm_b,
        )
        claim_b = store.claim(tb["tenant_id"], proj_b["projection_id"], "gpu.coprocessors")

        # Cross-tenant claim trace also fails closed with EvidenceInaccessible.
        with pytest.raises(PROV_MOD.EvidenceInaccessible):
            store.trace(ta["tenant_id"], claim_b)

        trace_b = store.trace(tb["tenant_id"], claim_b)
        assert trace_b["raw_retained"] is expected["non_retained_trace_raw_retained"] is False
        assert trace_b["raw_digest"] == attr_b["raw_digest"]
        assert trace_b["match_id"] == attr_b["match_id"]

        # Non-retained blob never releases raw bytes even to owning tenant & allowed role.
        with pytest.raises(PROV_MOD.EvidenceInaccessible) as non_ret_err:
            store.get_raw(tb["tenant_id"], "auditor", raw_b["blob_id"])
        assert type(non_ret_err.value).__name__ == expected["non_retained_get_raw_error"]

    assert failure_state["cross_tenant_access_blocked"] is True
    assert failure_state["non_retained_bytes_withheld"] is True
    assert observed["live_pass"] is False
    assert observed["not_a_live_pass"] is True
    assert observed["boinc_client_command_runs"] is False
    assert observed["tenant_isolation_enforced"] is True


def test_attr_t02_004_replay_all_sensitive_fields_redacted_boundary() -> None:
    """ATTR-T02-004: all 12 SENSITIVE_FIELDS are redacted, refused for claims, and withheld from catalogs."""
    case = ACCEPTANCE_BY_ID["ATTR-T02-004-ALL-SENSITIVE-FIELDS-REDACTED-BOUNDARY"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "boundary"
    payload = copy.deepcopy(pre["synthetic_claims_payload"])

    with _OfflineGuard():
        redacted, paths = ATTR_MOD._redact_sensitive(payload)

    assert len(paths) == expected["expected_redacted_count"] == observed["redacted_field_count"]
    assert len(ATTR_MOD.SENSITIVE_FIELDS) == 12
    assert set(paths) == {
        f"host.{k}" if k in payload["host"] else f"gpu.{k}" for k in ATTR_MOD.SENSITIVE_FIELDS
    }
    assert redacted["host"]["os_name"]["value"] == expected["non_sensitive_os_name_preserved"]

    for field_name in ATTR_MOD.SENSITIVE_FIELDS:
        if field_name in redacted["host"]:
            assert redacted["host"][field_name] == expected["redacted_marker"]
        else:
            assert redacted["gpu"][field_name] == expected["redacted_marker"]

    serialized = json.dumps(redacted, sort_keys=True)
    for forbidden_value in (
        "placeholder",
        "192.0.2.10",
        "synthetic-host.example.invalid",
    ):
        assert forbidden_value not in serialized

    assert expected["exported_to_hardware_catalog"] == []
    assert expected["exported_to_software_catalog"] == []

    # ProvenanceStore refuses binding a claim to every single redacted path while tracing non-sensitive claims.
    store = PROV_MOD.ProvenanceStore()
    tenant_id = "11111111-1111-4111-8111-111111111111"
    perm = {"tenant_id": tenant_id, "purpose": "passive_discovery", "allowed_roles": ["auditor"]}
    raw_bytes = b"<host_info><os_name>Linux</os_name></host_info>"
    with _OfflineGuard():
        raw_ref = store.put_raw(
            tenant_id,
            "44444444-4444-4444-8444-444444444444",
            "boinc-redaction-boundary",
            {"kind": "source_uri", "uri": "boinc://127.0.0.1/gui_rpc/get_host_info"},
            raw_bytes,
            perm,
            True,
        )
        projection = store.project(
            tenant_id,
            raw_ref,
            {"id": "boinc-attribution", "version": "1.0.0"},
            payload,
            sorted(paths),
            perm,
        )
        for redacted_path in paths:
            with pytest.raises(PROV_MOD.ProvenanceError) as claim_err:
                store.claim(tenant_id, projection["projection_id"], redacted_path)
            assert type(claim_err.value).__name__ == expected["claim_on_redacted_field_error"]

        # Non-sensitive claim binds and traces back to original raw digest.
        os_claim_id = store.claim(tenant_id, projection["projection_id"], "host.os_name")
        os_trace = store.trace(tenant_id, os_claim_id)
        assert os_trace["raw_digest"] == raw_ref["raw_digest"]
        assert os_trace["projection_digest"] == projection["projection_digest"]
        assert os_trace["value"]["value"] == expected["non_sensitive_os_name_preserved"]

    assert failure_state["redacted_claim_refused"] is True
    assert failure_state["catalog_leak_blocked"] is True
    assert observed["live_pass"] is False
    assert observed["not_a_live_pass"] is True
    assert observed["boinc_client_command_runs"] is False


def test_attr_t02_005_replay_distinct_validity_windows_and_partial_claims() -> None:
    """ATTR-T02-005: partial XML keeps distinct validity windows and null benchmark without fabrication."""
    case = ACCEPTANCE_BY_ID["ATTR-T02-005-DISTINCT-VALIDITY-WINDOWS-PARTIAL-CLAIMS"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]
    ctx = pre["context"]

    assert case["classification"] == "boundary"

    envelope = _normalize_offline(pre["host_info"], ctx)
    assert envelope["quality"]["state"] == expected["quality_state"] == observed["quality_state"]
    assert (envelope["normalized_value"]["benchmarks"]["fpops"]["value"] is None) is expected[
        "fpops_value_null"
    ]
    assert list(envelope["normalized_value"]["gpu"]["coprocessors"]["value"]) == expected[
        "coprocessors"
    ]

    attribution = _attribute_offline(
        pre["host_info"],
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method=pre["read_method"],
    )
    gpu_claim = attribution["claims"]["gpu.coprocessors"]
    bench_claim = attribution["claims"]["benchmarks.fpops"]
    assert gpu_claim["validity"] == expected["gpu_validity"]
    assert bench_claim["validity"] == expected["benchmark_validity"]
    assert (gpu_claim["validity"] != bench_claim["validity"]) is expected[
        "validity_windows_distinct"
    ]
    assert (gpu_claim["unverified"] and bench_claim["unverified"]) is expected[
        "all_claims_unverified"
    ]

    # Trace both claims through ProvenanceStore back to original synthetic digests.
    store = PROV_MOD.ProvenanceStore()
    perm = {
        "tenant_id": ctx["tenant_id"],
        "purpose": "passive_discovery",
        "allowed_roles": ["auditor"],
    }
    with _OfflineGuard():
        raw_ref = store.put_raw(
            ctx["tenant_id"],
            ctx["source_id"],
            ctx["source_record_id"],
            {"kind": "source_uri", "uri": "boinc://127.0.0.1/gui_rpc/get_host_info"},
            pre["host_info"].encode("utf-8"),
            perm,
            True,
        )
        claims = _extract_claims_offline(pre["host_info"])
        ATTR_MOD.assert_no_sensitive_fields(claims)
        projection = store.project(
            ctx["tenant_id"],
            raw_ref,
            {"id": "boinc-attribution", "version": attribution["source_version"]},
            claims,
            [],
            perm,
        )
        gpu_trace = store.trace(
            ctx["tenant_id"],
            store.claim(ctx["tenant_id"], projection["projection_id"], "gpu.coprocessors"),
        )
        bench_trace = store.trace(
            ctx["tenant_id"],
            store.claim(ctx["tenant_id"], projection["projection_id"], "benchmarks.fpops"),
        )
        assert gpu_trace["raw_digest"] == bench_trace["raw_digest"] == attribution["raw_digest"]
        assert gpu_trace["projection_digest"] == bench_trace["projection_digest"]
        assert bench_trace["value"]["value"] is None

    assert failure_state["degraded_partial_observation"] is True
    assert failure_state["fields_fabricated"] is False
    assert observed["live_pass"] is False
    assert observed["not_a_live_pass"] is True
    assert observed["boinc_client_command_runs"] is False


# ------------------------------------------------------------------ Negative case replays


def test_attr_t02_006_replay_unredacted_sensitive_field_refused() -> None:
    """ATTR-T02-006: unredacted sensitive fields in normalized claims fail closed with ValueError."""
    case = ACCEPTANCE_BY_ID["ATTR-T02-006-UNREDACTED-SENSITIVE-FIELD-IN-CLAIMS-REFUSED"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert expected["exception_type"] == "ValueError"
    assert expected["exported_to_hardware_catalog"] == []
    assert expected["exported_to_software_catalog"] == []

    with _OfflineGuard():
        with pytest.raises(ValueError) as exc_info:
            ATTR_MOD.assert_no_sensitive_fields(pre["leaking_claims"])

    msg = str(exc_info.value)
    assert expected["error_message_contains"] in msg
    for leaking_path in expected["leaking_paths"]:
        assert leaking_path in msg

    # Every individual SENSITIVE_FIELDS key is also rejected by assert_no_sensitive_fields.
    with _OfflineGuard():
        for sensitive_key in sorted(ATTR_MOD.SENSITIVE_FIELDS):
            with pytest.raises(ValueError) as single_exc:
                ATTR_MOD.assert_no_sensitive_fields({"host": {sensitive_key: "synthetic-leak"}})
            assert f"host.{sensitive_key}" in str(single_exc.value)

    assert failure_state["rejected"] is True
    assert failure_state["fail_closed"] is True
    assert failure_state["sensitive_leak_blocked"] is True
    assert failure_state["catalog_leak_blocked"] is True
    assert observed["live_pass"] is False
    assert observed["not_a_live_pass"] is True
    assert observed["boinc_client_command_runs"] is False
    assert observed["disposition"] == "sensitive_field_refused"


def test_attr_t02_007_replay_tampered_lineage_digest_mismatch_detected() -> None:
    """ATTR-T02-007: tampering raw XML, projection fields, or retained bytes raises LineageMismatch."""
    case = ACCEPTANCE_BY_ID["ATTR-T02-007-TAMPERED-LINEAGE-DIGEST-MISMATCH-DETECTED"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]
    ctx = pre["context"]

    assert case["classification"] == "negative"
    assert expected["exception_type"] == "LineageMismatch"

    orig_attr = _attribute_offline(
        pre["host_info"],
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method=pre["read_method"],
    )
    tampered_attr = _attribute_offline(
        pre["tampered_host_info"],
        tenant_id=ctx["tenant_id"],
        source_id=ctx["source_id"],
        source_record_id=ctx["source_record_id"],
        read_method=pre["read_method"],
    )

    assert (orig_attr["raw_digest"] != tampered_attr["raw_digest"]) is expected[
        "raw_digest_changes_on_tamper"
    ]
    assert (orig_attr["projection_digest"] != tampered_attr["projection_digest"]) is expected[
        "projection_digest_changes_on_tamper"
    ]
    assert (orig_attr["match_id"] != tampered_attr["match_id"]) is expected[
        "match_id_changes_on_tamper"
    ]

    store = PROV_MOD.ProvenanceStore()
    perm = {
        "tenant_id": ctx["tenant_id"],
        "purpose": "passive_discovery",
        "allowed_roles": ["auditor"],
    }
    with _OfflineGuard():
        raw_ref = store.put_raw(
            ctx["tenant_id"],
            ctx["source_id"],
            ctx["source_record_id"],
            {"kind": "source_uri", "uri": "boinc://127.0.0.1/gui_rpc/get_host_info"},
            pre["host_info"].encode("utf-8"),
            perm,
            True,
        )
        claims = _extract_claims_offline(pre["host_info"])
        projection = store.project(
            ctx["tenant_id"],
            raw_ref,
            {"id": "boinc-attribution", "version": orig_attr["source_version"]},
            claims,
            [],
            perm,
        )
        claim_id = store.claim(ctx["tenant_id"], projection["projection_id"], "benchmarks.fpops")

        # 1. Tamper stored projection field in place -> LineageMismatch.
        stored_proj = store._projections[projection["projection_id"]]
        original_fpops = stored_proj["fields"][pre["tamper_field"]]["fpops"]["value"]
        stored_proj["fields"][pre["tamper_field"]]["fpops"]["value"] = 9999999999.0
        with pytest.raises(PROV_MOD.LineageMismatch):
            store.trace(ctx["tenant_id"], claim_id)

        # Restore projection field and verify trace passes again, then tamper retained raw bytes -> LineageMismatch.
        stored_proj["fields"][pre["tamper_field"]]["fpops"]["value"] = original_fpops
        assert store.trace(ctx["tenant_id"], claim_id)["raw_digest"] == orig_attr["raw_digest"]

        store._blobs[raw_ref["blob_id"]]["bytes"] = pre["tampered_host_info"].encode("utf-8")
        with pytest.raises(PROV_MOD.LineageMismatch):
            store.trace(ctx["tenant_id"], claim_id)

    assert failure_state["rejected"] is True
    assert failure_state["fail_closed"] is True
    assert failure_state["lineage_mismatch_detected"] is True
    assert observed["live_pass"] is False
    assert observed["not_a_live_pass"] is True
    assert observed["boinc_client_command_runs"] is False
    assert observed["disposition"] == "lineage_mismatch"


def test_attr_t02_008_replay_invalid_input_and_malformed_xml_rejected() -> None:
    """ATTR-T02-008: non-string, missing <host_info>, and malformed XML fail closed without fabrication."""
    case = ACCEPTANCE_BY_ID["ATTR-T02-008-INVALID-INPUT-AND-MALFORMED-XML-REJECTED"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]
    ctx = pre["context"]

    assert case["classification"] == "negative"
    assert expected["all_rejected"] is True
    assert expected["fields_fabricated"] is False
    assert expected["attribution_emitted"] is False

    rejected = 0
    for item in pre["invalid_inputs"]:
        expected_exc = ET.ParseError if item["expected_error"] == "ParseError" else ValueError
        with pytest.raises(expected_exc):
            _attribute_offline(
                item["value"],
                tenant_id=ctx["tenant_id"],
                source_id=ctx["source_id"],
                source_record_id=ctx["source_record_id"],
                read_method=pre["read_method"],
            )
        rejected += 1

    assert rejected == len(pre["invalid_inputs"]) == 3

    # Also verify normalize_observation fails closed on non-string raw_xml without fabrication.
    with pytest.raises(ValueError):
        _normalize_offline(None, {"tenant_id": ctx["tenant_id"]})

    assert failure_state["rejected"] is True
    assert failure_state["fail_closed"] is True
    assert failure_state["fields_fabricated"] is False
    assert failure_state["attribution_emitted"] is False
    assert observed["live_pass"] is False
    assert observed["not_a_live_pass"] is True
    assert observed["boinc_client_command_runs"] is False
    assert observed["disposition"] == "invalid_input_rejected"


def test_attr_t02_009_replay_unauthorized_role_bad_origin_and_no_opt_in_refused() -> None:
    """ATTR-T02-009: unauthorized roles, invalid origins, and compute RPCs without opt-in fail closed."""
    case = ACCEPTANCE_BY_ID["ATTR-T02-009-UNAUTHORIZED-ROLE-BAD-ORIGIN-AND-NO-OPT-IN-REFUSED"]
    pre = case["input_preconditions"]
    expected = case["expected_outcome"]
    failure_state = case["failure_state"]
    observed = case["observed_outcome"]

    assert case["classification"] == "negative"
    assert pre["compute_opt_in_granted"] is False
    assert expected["compute_participation_permitted"] is False
    assert expected["live_pass"] is False
    assert expected["not_a_live_pass"] is True
    assert set(pre["forbidden_compute_rpcs"]) == set(NORM_MOD.FORBIDDEN_RPCS)

    store = PROV_MOD.ProvenanceStore()
    tenant_id = "11111111-1111-4111-8111-111111111111"
    perm = {"tenant_id": tenant_id, "purpose": "passive_discovery", "allowed_roles": ["auditor"]}

    with _OfflineGuard():
        for bad_origin in pre["invalid_origins"]:
            with pytest.raises(PROV_MOD.InvalidOrigin) as origin_err:
                PROV_MOD.check_origin(bad_origin)
            assert type(origin_err.value).__name__ == expected["origin_errors"]

            # put_raw must reject bad origins before writing to the blob store.
            with pytest.raises(PROV_MOD.InvalidOrigin):
                store.put_raw(
                    tenant_id,
                    "44444444-4444-4444-8444-444444444444",
                    "boinc-bad-origin",
                    bad_origin,
                    b"<host_info/>",
                    perm,
                    True,
                )
        assert store._blobs == {}

        # Mismatched permission tenant_id fails closed with ProvenanceError.
        with pytest.raises(PROV_MOD.ProvenanceError):
            store.put_raw(
                tenant_id,
                "44444444-4444-4444-8444-444444444444",
                "boinc-perm-mismatch",
                {"kind": "source_uri", "uri": "boinc://127.0.0.1/gui_rpc/get_host_info"},
                b"<host_info/>",
                {"tenant_id": "99999999-9999-4999-8999-999999999999", "allowed_roles": ["auditor"]},
                True,
            )

        raw_ref = store.put_raw(
            tenant_id,
            "44444444-4444-4444-8444-444444444444",
            "boinc-role-check",
            {"kind": "source_uri", "uri": "boinc://127.0.0.1/gui_rpc/get_host_info"},
            b"<host_info/>",
            perm,
            True,
        )
        with pytest.raises(PROV_MOD.EvidenceInaccessible) as role_err:
            store.get_raw(tenant_id, pre["unauthorized_role"], raw_ref["blob_id"])
        assert type(role_err.value).__name__ == expected["role_denied_error"]

    assert failure_state["rejected"] is True
    assert failure_state["fail_closed"] is True
    assert failure_state["compute_started"] is False
    assert failure_state["raw_bytes_released"] is False
    assert observed["live_pass"] is False
    assert observed["not_a_live_pass"] is True
    assert observed["boinc_client_command_runs"] is False
    assert observed["disposition"] == "unsupported_permission_or_origin"


# ------------------------------------------------------------------ Positive & T01 legacy parity


def test_positive_and_t01_legacy_cases_replay_offline_with_digest_trace() -> None:
    """Positive T02 cases and T01 legacy case replay cleanly with separate expected vs observed."""
    assert tuple(c["case_id"] for c in ACCEPTANCE_CASES[:2]) == POSITIVE_CASE_IDS

    case_001 = ACCEPTANCE_BY_ID["ATTR-T02-001-GPU-AND-BENCHMARK-DIGEST-TRACE"]
    pre_001 = case_001["input_preconditions"]
    exp_001 = case_001["expected_outcome"]
    ctx_001 = pre_001["context"]

    attr_001 = _attribute_offline(
        pre_001["host_info"],
        tenant_id=ctx_001["tenant_id"],
        source_id=ctx_001["source_id"],
        source_record_id=ctx_001["source_record_id"],
        read_method=pre_001["read_method"],
    )
    assert attr_001["raw_digest"] == exp_001["expected_raw_digest"]
    assert attr_001["projection_digest"] == exp_001["expected_projection_digest"]
    assert attr_001["match_id"] == exp_001["expected_match_id"]
    assert attr_001["confidence"] == exp_001["confidence"] == "unverified"
    assert case_001["observed_outcome"]["live_pass"] is False
    assert case_001["observed_outcome"]["not_a_live_pass"] is True

    case_002 = ACCEPTANCE_BY_ID["ATTR-T02-002-REPLAY-DETERMINISM-AND-MERGE-NO-OVERWRITE"]
    pre_002 = case_002["input_preconditions"]
    exp_002 = case_002["expected_outcome"]
    ctx_002 = pre_002["context"]

    attr_002 = _attribute_offline(
        pre_002["host_info"],
        tenant_id=ctx_002["tenant_id"],
        source_id=ctx_002["source_id"],
        source_record_id=ctx_002["source_record_id"],
        read_method=pre_002["read_method"],
    )
    env_002 = _normalize_offline(pre_002["host_info"], ctx_002)
    merged_002 = ATTR_MOD.merge_attribution(env_002, attr_002)
    assert merged_002["normalized_value"]["attribution"] == attr_002
    assert (env_002.get("normalized_value", {}).get("attribution") is None) is exp_002[
        "input_envelope_not_mutated"
    ]

    # T01 legacy fixture case parity.
    t01_case = FIXTURE["cases"][0]
    assert t01_case["case_id"] == "attribute_gpu_and_benchmark"
    t01_ctx = t01_case["context"]
    t01_attr = _attribute_offline(
        t01_case["host_info"],
        tenant_id=t01_ctx["tenant_id"],
        source_id=t01_ctx["source_id"],
        source_record_id=t01_ctx["source_record_id"],
        read_method=t01_case["expected"]["read_method"],
    )
    assert t01_attr["source"] == t01_case["expected"]["source"]
    assert t01_attr["source_version"] == t01_case["expected"]["source_revision"]
    assert t01_attr["confidence"] == t01_case["expected"]["confidence"]
    assert t01_attr["claims"]["gpu.coprocessors"]["validity"] == t01_case["expected"]["gpu_validity"]
    assert (
        t01_attr["claims"]["benchmarks.fpops"]["validity"]
        == t01_case["expected"]["benchmark_validity"]
    )
