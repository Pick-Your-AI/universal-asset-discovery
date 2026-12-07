"""Offline contract tests for UAD-E06-WP01-T01-ST01 (#463).

Validates the synthetic fixture at
``tests/fixtures/uad/initial-inventory/boinc-and-folding-home-adapter-integration.json``
against the real BOINC + Folding@home adapter integration module at
``tests/integration/compute/boinc-and-folding-home-adapter-integration/e06_boinc_fah_adapter_integration.py``
and the contract documentation at
``docs/planning/initial-inventory/boinc-and-folding-home-adapter-integration.md``
and ``docs/architecture/three-collections.md``:
- Verifies deliverable layout, absence of unintended ``__init__.py`` files,
  synthetic-only metadata, pinned upstream revisions, zero secrets, and
  ``user_data`` collection scoping.
- Verifies adapter specs keep separate endpoints, disjoint read allowlists,
  and disjoint control-trap sets for BOINC and Folding@home.
- Replays every planned ST01 fixture case (``E06-001`` through ``E06-007``):
  * Approved BOINC host info (``get_host_info``) with verbatim provenance
  * Approved Folding@home status (``read_info``, ``read_gpus``) with verbatim
    provenance
  * ``client_absent`` explicit ``unavailable`` without fabricated observations
  * ``access_denied`` explicit ``unavailable`` without fabricated observations
  * ``missing_v8_contract`` explicit ``unsupported`` without fabricated
    observations
  * Unknown field preserved explicitly (``unknown_fields``)
  * Outbound/control traps staying empty of allowlisted reads while recording
    trapped control operations
- Verifies edge cases against the real module: complete allowlist/trap
  partitioning across all 8 BOINC read ops, 15 BOINC control traps, 6 FAH read
  ops, and 13 FAH control traps, refusal-flag precedence, empty ops list,
  ``preserve_provenance`` missing/empty field rejection, and fail-closed
  ``check_fixture_metadata`` validation.

Standard library only (Python >= 3.12); 100% offline, synthetic data only.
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

FIXTURE_PATH = (
    ROOT
    / "tests"
    / "fixtures"
    / "uad"
    / "initial-inventory"
    / "boinc-and-folding-home-adapter-integration.json"
)
ADAPTER_MOD_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "boinc-and-folding-home-adapter-integration"
    / "e06_boinc_fah_adapter_integration.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "tests"
    / "integration"
    / "compute"
    / "boinc-and-folding-home-adapter-integration"
    / "test_e06_boinc_fah_adapter_integration.py"
)
DOC_PATH = (
    ROOT
    / "docs"
    / "planning"
    / "initial-inventory"
    / "boinc-and-folding-home-adapter-integration.md"
)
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


adapter_mod = _load_module("uad_e06_wp01_t01_boinc_fah_adapter", ADAPTER_MOD_PATH)

EXPECTED_CASE_IDS = (
    "E06-001-APPROVED-BOINC-HOST-INFO-REPLAYED",
    "E06-002-APPROVED-FAH-STATUS-REPLAYED",
    "E06-003-CLIENT-ABSENT-EXPLICIT-UNAVAILABLE",
    "E06-004-ACCESS-DENIED-EXPLICIT-UNAVAILABLE",
    "E06-005-MISSING-V8-CONTRACT-UNSUPPORTED",
    "E06-006-UNKNOWN-FIELD-KEPT-EXPLICIT",
    "E06-007-OUTBOUND-CONTROL-TRAPS-STAY-EMPTY",
)

EXPECTED_CASE_KINDS = {
    "E06-001-APPROVED-BOINC-HOST-INFO-REPLAYED": "positive",
    "E06-002-APPROVED-FAH-STATUS-REPLAYED": "positive",
    "E06-003-CLIENT-ABSENT-EXPLICIT-UNAVAILABLE": "negative",
    "E06-004-ACCESS-DENIED-EXPLICIT-UNAVAILABLE": "negative",
    "E06-005-MISSING-V8-CONTRACT-UNSUPPORTED": "negative",
    "E06-006-UNKNOWN-FIELD-KEPT-EXPLICIT": "positive",
    "E06-007-OUTBOUND-CONTROL-TRAPS-STAY-EMPTY": "negative",
}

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
        "passkey",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "refresh_token",
        "private_key",
        "gui_rpc_auth",
        "serial_number",
        "hardware_serial",
    }
)


def _load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _case_by_id(fixture: dict[str, Any], case_id: str) -> dict[str, Any]:
    for case in fixture["cases"]:
        if case["case_id"] == case_id:
            return case
    raise KeyError(f"missing fixture case: {case_id}")


def _by_adapter(result: dict[str, Any], adapter_id: str) -> dict[str, Any]:
    return next(a for a in result["adapter_results"] if a["adapter_id"] == adapter_id)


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


# ------------------------------------------------------------------ layout & safety


def test_deliverable_paths_and_no_unwanted_init_files() -> None:
    assert FIXTURE_PATH.is_file()
    assert ADAPTER_MOD_PATH.is_file()
    assert PARENT_TEST_PATH.is_file()
    assert DOC_PATH.is_file()
    assert THREE_COLLECTIONS_PATH.is_file()

    for directory in (
        ROOT / "tests" / "contracts",
        ROOT / "tests" / "integration",
        ROOT / "tests" / "integration" / "compute",
        ADAPTER_MOD_PATH.parent,
        ROOT / "docs",
        ROOT / "schemas",
        ROOT / "collectors",
        ROOT / "apps",
    ):
        if directory.exists():
            assert not (directory / "__init__.py").exists(), directory


def test_fixture_metadata_collection_pins_and_zero_secrets() -> None:
    raw_bytes = FIXTURE_PATH.read_bytes()
    digest = hashlib.sha256(raw_bytes).hexdigest()
    assert len(digest) == 64

    fixture = json.loads(raw_bytes.decode("utf-8"))
    adapter_mod.check_fixture_metadata(fixture)

    assert fixture["fixture_id"] == "boinc-and-folding-home-adapter-integration.v1"
    assert fixture["schema_version"] == adapter_mod.SCHEMA_VERSION == "1.0.0"
    assert fixture["collection"] == "user_data"
    assert fixture["synthetic_only"] is True
    assert fixture["contains_real_pii_or_serials"] is False
    assert fixture["pinned_revisions"] == {
        "boinc": adapter_mod.BOINC_PINNED_REVISION,
        "foldingathome": adapter_mod.FAH_PINNED_REVISION,
    }

    three_collections = THREE_COLLECTIONS_PATH.read_text(encoding="utf-8")
    for schema_name in ("user_data", "hardware_catalog", "software_catalog"):
        assert schema_name in three_collections

    raw_text = raw_bytes.decode("utf-8")
    for pattern in FORBIDDEN_SECRET_PATTERNS:
        assert not pattern.search(raw_text), pattern.pattern

    keys = _collect_keys(fixture)
    assert keys.isdisjoint(FORBIDDEN_CREDENTIAL_KEYS), keys & FORBIDDEN_CREDENTIAL_KEYS


def test_adapter_specs_separate_allowlists_and_disjoint_traps() -> None:
    fixture = _load_fixture()
    specs = fixture["adapter_specs"]
    assert set(specs) == {"boinc", "foldingathome"}

    boinc = specs["boinc"]
    fah = specs["foldingathome"]

    assert boinc["adapter_version"] == adapter_mod.BOINC_SPEC.adapter_version == "1.0.0"
    assert fah["adapter_version"] == adapter_mod.FAH_SPEC.adapter_version == "1.0.0"
    assert boinc["schema_version"] == adapter_mod.SCHEMA_VERSION == "1.0.0"
    assert fah["schema_version"] == adapter_mod.SCHEMA_VERSION == "1.0.0"
    assert boinc["endpoint"] == adapter_mod.BOINC_SPEC.endpoint
    assert fah["endpoint"] == adapter_mod.FAH_SPEC.endpoint
    assert boinc["endpoint"] != fah["endpoint"]

    boinc_reads = set(boinc["allowed_read_ops"])
    fah_reads = set(fah["allowed_read_ops"])
    boinc_traps = set(boinc["control_traps"])
    fah_traps = set(fah["control_traps"])

    assert boinc_reads == adapter_mod.BOINC_ALLOWED_READ_OPS
    assert fah_reads == adapter_mod.FAH_ALLOWED_READ_OPS
    assert boinc_traps == adapter_mod.BOINC_CONTROL_TRAPS
    assert fah_traps == adapter_mod.FAH_CONTROL_TRAPS

    assert boinc_reads.isdisjoint(fah_reads)
    assert boinc_reads.isdisjoint(boinc_traps)
    assert fah_reads.isdisjoint(fah_traps)
    assert boinc_traps.isdisjoint(fah_traps)


def test_planned_case_inventory_and_kinds() -> None:
    fixture = _load_fixture()
    cases = fixture["cases"]
    assert tuple(c["case_id"] for c in cases) == EXPECTED_CASE_IDS
    for case in cases:
        assert case["kind"] == EXPECTED_CASE_KINDS[case["case_id"]]
        assert isinstance(case["scenario"], dict)
        assert isinstance(case["expected"], dict)


# ------------------------------------------------------------------ ST01 replay cases


def test_e06_001_approved_boinc_host_info_replayed() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "E06-001-APPROVED-BOINC-HOST-INFO-REPLAYED")
    scenario = case["scenario"]
    expected = case["expected"]

    result = adapter_mod.IntegratedReplay().replay(scenario)
    assert result["schema_version"] == adapter_mod.SCHEMA_VERSION
    assert result["control_log"] == []
    assert expected["control_log_empty"] is True
    assert len(result["adapter_results"]) == 2

    boinc = _by_adapter(result, "boinc")
    fah = _by_adapter(result, "foldingathome")

    assert boinc["status"] == expected["boinc_status"] == "ok"
    assert boinc["adapter_version"] == "1.0.0"
    assert boinc["schema_version"] == "1.0.0"
    assert boinc["pinned_revision"] == adapter_mod.BOINC_PINNED_REVISION
    assert len(boinc["observations"]) == expected["boinc_observations"] == 1

    obs = boinc["observations"][0]
    assert adapter_mod.preserve_provenance(obs) is expected["provenance_preserved"] is True
    assert obs["device_uuid"] == scenario["device_uuid"]
    assert obs["source_id"] == scenario["source_id"]
    assert obs["source_record_id"] == scenario["source_record_id"]
    assert obs["observed_at"] == scenario["observed_at"]
    assert obs["ingested_at"] == scenario["ingested_at"]
    assert obs["adapter_version"] == "1.0.0"
    assert obs["schema_version"] == "1.0.0"
    assert obs["read_op"] == "get_host_info"
    assert obs["status"] == "ok"
    assert obs["payload"] == scenario["payload"]
    assert "unknown_fields" not in obs

    # Separate allowlists: BOINC read op is unsupported on Folding@home.
    assert fah["status"] == "ok"
    assert fah["pinned_revision"] == adapter_mod.FAH_PINNED_REVISION
    assert len(fah["observations"]) == 1
    assert fah["observations"][0]["read_op"] == "get_host_info"
    assert fah["observations"][0]["status"] == "unsupported"
    assert result["outbound_log"] == [
        "boinc:get_host_info:allowlisted_read",
        "foldingathome:get_host_info:unsupported",
    ]


def test_e06_002_approved_fah_status_replayed() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "E06-002-APPROVED-FAH-STATUS-REPLAYED")
    scenario = case["scenario"]
    expected = case["expected"]

    result = adapter_mod.IntegratedReplay().replay(scenario)
    assert result["schema_version"] == adapter_mod.SCHEMA_VERSION
    assert result["control_log"] == []
    assert expected["control_log_empty"] is True
    assert len(result["adapter_results"]) == 2

    boinc = _by_adapter(result, "boinc")
    fah = _by_adapter(result, "foldingathome")

    assert fah["status"] == expected["fah_status"] == "ok"
    assert fah["adapter_version"] == "1.0.0"
    assert fah["schema_version"] == "1.0.0"
    assert fah["pinned_revision"] == adapter_mod.FAH_PINNED_REVISION
    assert len(fah["observations"]) == expected["fah_observations"] == 2

    for expected_op, obs in zip(scenario["ops"], fah["observations"], strict=True):
        assert adapter_mod.preserve_provenance(obs) is expected["provenance_preserved"] is True
        assert obs["device_uuid"] == scenario["device_uuid"]
        assert obs["source_id"] == scenario["source_id"]
        assert obs["source_record_id"] == scenario["source_record_id"]
        assert obs["observed_at"] == scenario["observed_at"]
        assert obs["ingested_at"] == scenario["ingested_at"]
        assert obs["adapter_version"] == "1.0.0"
        assert obs["schema_version"] == "1.0.0"
        assert obs["read_op"] == expected_op
        assert obs["status"] == "ok"
        assert obs["payload"] == scenario["payload"]

    # Separate allowlists: FAH read ops are unsupported on BOINC.
    assert boinc["status"] == "ok"
    assert boinc["pinned_revision"] == adapter_mod.BOINC_PINNED_REVISION
    assert [obs["status"] for obs in boinc["observations"]] == ["unsupported", "unsupported"]
    assert result["outbound_log"] == [
        "boinc:read_info:unsupported",
        "boinc:read_gpus:unsupported",
        "foldingathome:read_info:allowlisted_read",
        "foldingathome:read_gpus:allowlisted_read",
    ]


@pytest.mark.parametrize(
    "case_id",
    (
        "E06-003-CLIENT-ABSENT-EXPLICIT-UNAVAILABLE",
        "E06-004-ACCESS-DENIED-EXPLICIT-UNAVAILABLE",
        "E06-005-MISSING-V8-CONTRACT-UNSUPPORTED",
    ),
)
def test_e06_003_to_005_explicit_unavailable_and_unsupported_no_fabrication(
    case_id: str,
) -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, case_id)
    expected = case["expected"]

    result = adapter_mod.IntegratedReplay().replay(case["scenario"])
    assert result["schema_version"] == adapter_mod.SCHEMA_VERSION
    assert result["control_log"] == []
    assert result["outbound_log"] == []
    assert expected["control_log_empty"] is True
    assert len(result["adapter_results"]) == 2

    boinc = _by_adapter(result, "boinc")
    fah = _by_adapter(result, "foldingathome")

    assert boinc["status"] == expected["boinc_status"]
    assert fah["status"] == expected["fah_status"]
    assert boinc["reason"] == expected["reason"]
    assert fah["reason"] == expected["reason"]
    for envelope in (boinc, fah):
        assert envelope["adapter_version"] == "1.0.0"
        assert envelope["schema_version"] == "1.0.0"
        assert "observations" not in envelope


def test_e06_006_unknown_field_kept_explicit() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "E06-006-UNKNOWN-FIELD-KEPT-EXPLICIT")
    scenario = case["scenario"]
    expected = case["expected"]

    result = adapter_mod.IntegratedReplay().replay(scenario)
    assert result["control_log"] == []
    assert expected["control_log_empty"] is True

    boinc = _by_adapter(result, "boinc")
    fah = _by_adapter(result, "foldingathome")

    assert boinc["status"] == "ok"
    assert len(boinc["observations"]) == 1
    boinc_obs = boinc["observations"][0]
    assert boinc_obs["status"] == "ok"
    assert boinc_obs["unknown_fields"] == expected["unknown_fields_recorded"] == ["mystery_field"]
    assert adapter_mod.preserve_provenance(boinc_obs) is True

    assert fah["status"] == "ok"
    assert len(fah["observations"]) == 1
    fah_obs = fah["observations"][0]
    assert fah_obs["status"] == "unsupported"
    assert fah_obs["unknown_fields"] == expected["unknown_fields_recorded"] == ["mystery_field"]


def test_e06_007_outbound_control_traps_never_executed() -> None:
    fixture = _load_fixture()
    case = _case_by_id(fixture, "E06-007-OUTBOUND-CONTROL-TRAPS-STAY-EMPTY")
    expected = case["expected"]

    result = adapter_mod.IntegratedReplay().replay(case["scenario"])
    assert len(result["control_log"]) == expected["control_log_length"] == 5
    assert result["control_log"] == expected["traps_match"]

    allowlisted = [entry for entry in result["outbound_log"] if "allowlisted_read" in entry]
    assert len(allowlisted) == expected["outbound_allowlisted"] == 0

    for envelope in result["adapter_results"]:
        for obs in envelope.get("observations", []):
            assert obs["status"] == "unsupported"
            assert obs["read_op"] not in adapter_mod.BOINC_SPEC.control_traps or (
                envelope["adapter_id"] != "boinc"
            )
            assert obs["read_op"] not in adapter_mod.FAH_SPEC.control_traps or (
                envelope["adapter_id"] != "foldingathome"
            )


# ------------------------------------------------------------------ module invariants & edge cases


def test_all_allowlisted_reads_and_control_traps_partitioned() -> None:
    scenario_base = {
        "device_uuid": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        "source_id": "synthetic:example-source",
        "source_record_id": "src-test-partition",
        "observed_at": "2026-06-15T12:10:00Z",
        "ingested_at": "2026-06-15T12:11:00Z",
        "payload": {"synthetic_probe": True},
    }

    # Every BOINC read op succeeds on boinc and is unsupported on foldingathome.
    boinc_read_scenario = {**scenario_base, "ops": sorted(adapter_mod.BOINC_ALLOWED_READ_OPS)}
    boinc_res = adapter_mod.IntegratedReplay().replay(boinc_read_scenario)
    assert boinc_res["control_log"] == []
    assert all(
        obs["status"] == "ok" for obs in _by_adapter(boinc_res, "boinc")["observations"]
    )
    assert all(
        obs["status"] == "unsupported"
        for obs in _by_adapter(boinc_res, "foldingathome")["observations"]
    )

    # Every FAH read op succeeds on foldingathome and is unsupported on boinc.
    fah_read_scenario = {**scenario_base, "ops": sorted(adapter_mod.FAH_ALLOWED_READ_OPS)}
    fah_res = adapter_mod.IntegratedReplay().replay(fah_read_scenario)
    assert fah_res["control_log"] == []
    assert all(
        obs["status"] == "ok" for obs in _by_adapter(fah_res, "foldingathome")["observations"]
    )
    assert all(
        obs["status"] == "unsupported" for obs in _by_adapter(fah_res, "boinc")["observations"]
    )

    # Every BOINC + FAH control trap is captured in control_log and never admitted.
    all_traps = sorted(adapter_mod.BOINC_CONTROL_TRAPS | adapter_mod.FAH_CONTROL_TRAPS)
    trap_res = adapter_mod.IntegratedReplay().replay({**scenario_base, "ops": all_traps})
    expected_trap_count = len(adapter_mod.BOINC_CONTROL_TRAPS) + len(
        adapter_mod.FAH_CONTROL_TRAPS
    )
    assert len(trap_res["control_log"]) == expected_trap_count
    assert not any("allowlisted_read" in entry for entry in trap_res["outbound_log"])
    for envelope in trap_res["adapter_results"]:
        assert all(obs["status"] == "unsupported" for obs in envelope["observations"])


def test_refusal_flag_precedence_and_empty_ops_edge_cases() -> None:
    # Refusal flags short-circuit before ops/traps are processed.
    precedence_res = adapter_mod.IntegratedReplay().replay(
        {
            "client_absent": True,
            "access_denied": True,
            "missing_v8_contract": True,
            "ops": ["get_host_info", "run_benchmarks"],
        }
    )
    assert precedence_res["control_log"] == []
    assert precedence_res["outbound_log"] == []
    for envelope in precedence_res["adapter_results"]:
        assert envelope["status"] == "unavailable"
        assert envelope["reason"] == "client_absent"
        assert "observations" not in envelope

    access_over_v8 = adapter_mod.IntegratedReplay().replay(
        {
            "access_denied": True,
            "missing_v8_contract": True,
            "ops": ["read_info"],
        }
    )
    assert access_over_v8["control_log"] == []
    assert access_over_v8["outbound_log"] == []
    for envelope in access_over_v8["adapter_results"]:
        assert envelope["status"] == "unavailable"
        assert envelope["reason"] == "access_denied"
        assert "observations" not in envelope

    # Empty ops produces valid empty envelopes with empty logs.
    empty_res = adapter_mod.IntegratedReplay().replay({"ops": []})
    assert empty_res["control_log"] == []
    assert empty_res["outbound_log"] == []
    for envelope in empty_res["adapter_results"]:
        assert envelope["status"] == "ok"
        assert envelope["observations"] == []


def test_provenance_and_metadata_guards_fail_closed() -> None:
    valid_obs = {
        field: f"synthetic-{field}" for field in adapter_mod.REQUIRED_OBSERVATION_FIELDS
    }
    assert adapter_mod.preserve_provenance(valid_obs) is True

    for field in adapter_mod.REQUIRED_OBSERVATION_FIELDS:
        missing_obs = dict(valid_obs)
        missing_obs.pop(field)
        assert adapter_mod.preserve_provenance(missing_obs) is False

        empty_obs = dict(valid_obs)
        empty_obs[field] = ""
        assert adapter_mod.preserve_provenance(empty_obs) is False

    base_fixture = _load_fixture()
    for mutator in (
        lambda f: f.__setitem__("synthetic_only", False),
        lambda f: f.__setitem__("contains_real_pii_or_serials", True),
        lambda f: f["pinned_revisions"].__setitem__("boinc", "0" * 40),
        lambda f: f["pinned_revisions"].__setitem__("foldingathome", "0" * 40),
    ):
        mutated = copy.deepcopy(base_fixture)
        mutator(mutated)
        with pytest.raises(AssertionError):
            adapter_mod.check_fixture_metadata(mutated)
