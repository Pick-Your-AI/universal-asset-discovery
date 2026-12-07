"""Offline contract tests for UAD-E07-WP10-T01-ST01 (#547).

Replays every planned synthetic case in
``tests/fixtures/uad/tenant-device/hardware-observations.json`` against
``schemas/user-data/hardware-observations/hardware_observations.py`` and
validates positive, negative/refusal, and boundary/edge behaviors:

- All 8 documented ST01 cases (``HW-001-EXACT-CATALOG-MATCH`` through
  ``HW-008-CROSS-TENANT-READ-ISOLATED``) replay cleanly with exact admission
  dispositions, refusal reasons, catalog pointer statuses, provenance,
  optional confidence, slot lineage, and tenant isolation
- Exact catalog matches attach ``catalog_revision_id`` and
  ``match_confidence`` while preserving slot/component lineage
- Unmatched and ambiguous catalog lookups keep ``catalog_revision_id``
  and ``match_confidence`` null while observations survive in ``user_data``
- Missing model values (``null`` / ``""``) are accepted only under explicit
  ``verification_state == "unknown"`` and refused otherwise
- Serial-like and unit-identifying fields are excluded at admission
  (``serial_like_field_excluded``) and redacted at the catalog boundary
  (``to_catalog_projection``), never leaking unit or tenant identifiers
- Known typed hardware fields enforce strict value types
  (``fact_type_mismatch``) while unknown fields stay uncoerced
- Missing required fields, malformed fact shapes, missing fact provenance,
  invalid verification states, and duplicate observation IDs fail closed
- Cross-tenant and cross-device reads remain strictly isolated

Python >= 3.12 standard library only (plus pytest); 100% offline; synthetic only.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
assert (ROOT / "packages").is_dir(), "repo root marker missing"
assert (ROOT / "schemas" / "user-data").is_dir(), "schemas/user-data marker missing"

FIXTURE_PATH = (
    ROOT / "tests" / "fixtures" / "uad" / "tenant-device" / "hardware-observations.json"
)
MODULE_PATH = (
    ROOT / "schemas" / "user-data" / "hardware-observations" / "hardware_observations.py"
)
PARENT_TEST_PATH = (
    ROOT
    / "schemas"
    / "user-data"
    / "hardware-observations"
    / "test_hardware_observations.py"
)
DOC_PATH = ROOT / "docs" / "planning" / "tenant-device" / "hardware-observations.md"
PROMPT_PATH = ROOT / "prompts" / "work-items" / "UAD-E07-WP10-T01-ST01.md"

EXPECTED_CASE_IDS = (
    "HW-001-EXACT-CATALOG-MATCH",
    "HW-002-NO-MATCH-SURVIVES-WITH-NULL-POINTER",
    "HW-003-AMBIGUOUS-MATCH-KEEPS-NULL-POINTER",
    "HW-004-MISSING-MODEL-FACT-KEPT-UNKNOWN",
    "HW-005-SERIAL-REDACTED-AT-CATALOG-BOUNDARY",
    "HW-006-PER-FIELD-PROVENANCE-AND-CONFIDENCE",
    "HW-007-TYPE-MISMATCH-REFUSED",
    "HW-008-CROSS-TENANT-READ-ISOLATED",
)

TENANT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
TENANT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
DEVICE_A = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
DEVICE_B = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"

FORBIDDEN_OFFLINE_IMPORTS = frozenset(
    {"socket", "urllib", "http", "requests", "httpx", "subprocess"}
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


_HW_MOD = _load_module("uad_e07_wp10_t01_hardware_observations", MODULE_PATH)

CatalogPointer = _HW_MOD.CatalogPointer
HardwareFact = _HW_MOD.HardwareFact
HardwareObservationStore = _HW_MOD.HardwareObservationStore
SERIAL_LIKE_FIELDS: frozenset[str] = _HW_MOD.SERIAL_LIKE_FIELDS
SERIAL_LIKE_SUBSTRINGS: tuple[str, ...] = _HW_MOD.SERIAL_LIKE_SUBSTRINGS
TYPED_FIELDS: dict[str, str] = _HW_MOD.TYPED_FIELDS
VALID_MATCH_STATUSES: frozenset[str] = _HW_MOD.VALID_MATCH_STATUSES
VALID_VERIFICATION_STATES: frozenset[str] = _HW_MOD.VALID_VERIFICATION_STATES
check_fixture_metadata = _HW_MOD.check_fixture_metadata

FIXTURE_DATA: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
CATALOG: dict[str, dict[str, Any]] = FIXTURE_DATA["catalog"]
CASES: list[dict[str, Any]] = FIXTURE_DATA["cases"]
CASES_BY_ID: dict[str, dict[str, Any]] = {case["case_id"]: case for case in CASES}


def _make_synthetic_fact(**overrides: Any) -> dict[str, Any]:
    fact: dict[str, Any] = {
        "field": "cpu.model",
        "value": "Synthetic Example CPU 9000",
        "verification_state": "verified",
        "source_id": "synthetic:example-collector",
        "source_record_id": "src-synthetic-example-1",
        "observed_at": "2026-06-01T12:00:00Z",
    }
    fact.update(overrides)
    return fact


def _make_synthetic_observation(**overrides: Any) -> dict[str, Any]:
    obs: dict[str, Any] = {
        "observation_id": "hw-obs-synthetic-example-1",
        "tenant_id": TENANT_A,
        "device_uuid": DEVICE_A,
        "facts": [_make_synthetic_fact()],
    }
    obs.update(overrides)
    return obs


def _replay_case(case: dict[str, Any]) -> dict[str, Any]:
    """Replay one fixture case against a fresh HardwareObservationStore."""
    store = HardwareObservationStore()
    payload = copy.deepcopy(case["input"])
    disposition, reason = store.admit(payload)
    summary: dict[str, Any] = {
        "case_id": case["case_id"],
        "disposition": disposition,
        "reason": reason,
    }
    if disposition == "accepted":
        obs_id = payload["observation_id"]
        pointers = store.resolve_catalog(obs_id, CATALOG)
        summary["pointers"] = [p.to_dict() for p in pointers]
        summary["facts"] = store.facts_for(payload["tenant_id"], payload["device_uuid"])
        summary["projection"] = store.to_catalog_projection(obs_id)
    return summary


# ------------------------------------------------------------ fixture & metadata


def test_fixture_structure_and_documented_st01_cases_present() -> None:
    check_fixture_metadata(FIXTURE_DATA)
    assert FIXTURE_DATA["fixture_id"] == "hardware-observations.v1"
    assert FIXTURE_DATA["schema_version"] == "1.0.0"
    assert FIXTURE_DATA["collection"] == "user_data"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False

    assert set(CATALOG.keys()) == {"rev-001", "rev-002a", "rev-002b"}
    case_ids = [case["case_id"] for case in CASES]
    assert len(case_ids) == len(set(case_ids)), "duplicate case_id in fixture"
    assert tuple(case_ids) == EXPECTED_CASE_IDS

    for case in CASES:
        assert case["kind"] in {"positive", "negative"}
        assert isinstance(case["input"], dict)
        assert isinstance(case["expected"], dict)

    prompt_text = PROMPT_PATH.read_text(encoding="utf-8")
    assert "hardware-observations.json" in prompt_text
    doc_text = DOC_PATH.read_text(encoding="utf-8")
    assert "hardware-observations.json" in doc_text
    assert PARENT_TEST_PATH.is_file()


def test_fixture_digest_and_replay_determinism() -> None:
    digest_1 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    digest_2 = hashlib.sha256(FIXTURE_PATH.read_bytes()).hexdigest()
    assert digest_1 == digest_2
    assert len(digest_1) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest_1)

    first = [_replay_case(case) for case in CASES]
    second = [_replay_case(case) for case in CASES]
    assert first == second


# ----------------------------------------------------------- parametrized replay


@pytest.mark.parametrize("case", CASES, ids=[case["case_id"] for case in CASES])
def test_fixture_case_replay_against_module(case: dict[str, Any]) -> None:
    store = HardwareObservationStore()
    payload = copy.deepcopy(case["input"])
    expected = case["expected"]

    disposition, reason = store.admit(payload)
    assert disposition == expected["admission"], (case["case_id"], reason)

    if expected["admission"] == "refused":
        assert reason == expected["reason"], case["case_id"]
        assert payload["observation_id"] not in store.observations
        assert store.facts_for(payload["tenant_id"], payload["device_uuid"]) == []
        return

    assert reason == "ok", case["case_id"]
    observation_id = payload["observation_id"]
    assert observation_id in store.observations

    pointers = store.resolve_catalog(observation_id, CATALOG)
    facts = store.facts_for(payload["tenant_id"], payload["device_uuid"])
    assert len(pointers) == len(payload["facts"])

    if "match_status" in expected:
        statuses = {p.match_status for p in pointers}
        assert statuses <= VALID_MATCH_STATUSES
        assert expected["match_status"] in statuses, case["case_id"]

    if "catalog_revision_id" in expected:
        if expected["catalog_revision_id"] is not None:
            assert any(
                p.catalog_revision_id == expected["catalog_revision_id"] for p in pointers
            ), case["case_id"]
        else:
            assert all(p.catalog_revision_id is None for p in pointers), case["case_id"]

    if "match_confidence" in expected:
        if expected["match_confidence"] is not None:
            assert any(
                p.match_confidence == expected["match_confidence"] for p in pointers
            ), case["case_id"]
        else:
            assert all(p.match_confidence is None for p in pointers), case["case_id"]

    if expected.get("slot_preserved"):
        assert any(f.get("slot") == expected["slot_preserved"] for f in facts), case["case_id"]

    if expected.get("observation_survives"):
        assert len(facts) == len(payload["facts"]), case["case_id"]

    if "verification_state" in expected:
        assert any(
            f["verification_state"] == expected["verification_state"] for f in facts
        ), case["case_id"]

    if expected.get("value_null"):
        assert any(f["value"] is None for f in facts), case["case_id"]

    if "fact_count" in expected:
        assert len(facts) == expected["fact_count"], case["case_id"]

    if "provenance_source_ids" in expected:
        source_ids = sorted({f["provenance"]["source_id"] for f in facts})
        assert source_ids == sorted(expected["provenance_source_ids"]), case["case_id"]

    if expected.get("confidence_present"):
        assert any("match_confidence" in f for f in facts), case["case_id"]

    if "tenant_a_visible_count" in expected:
        assert len(store.facts_for(TENANT_A, DEVICE_A)) == expected["tenant_a_visible_count"]
    if "tenant_b_visible_count" in expected:
        assert len(store.facts_for(TENANT_B, DEVICE_B)) == expected["tenant_b_visible_count"]


# -------------------------------------------------------- detailed case invariants


def test_exact_no_and_ambiguous_catalog_matches() -> None:
    store = HardwareObservationStore()
    for case_id in (
        "HW-001-EXACT-CATALOG-MATCH",
        "HW-002-NO-MATCH-SURVIVES-WITH-NULL-POINTER",
        "HW-003-AMBIGUOUS-MATCH-KEEPS-NULL-POINTER",
    ):
        disposition, reason = store.admit(copy.deepcopy(CASES_BY_ID[case_id]["input"]))
        assert (disposition, reason) == ("accepted", "ok")

    p_exact = store.resolve_catalog("hw-obs-001", CATALOG)
    assert len(p_exact) == 1
    assert isinstance(p_exact[0], CatalogPointer)
    assert p_exact[0].to_dict() == {
        "field": "cpu.model",
        "catalog_revision_id": "rev-001",
        "match_status": "exact",
        "match_confidence": 0.99,
    }

    p_none = store.resolve_catalog("hw-obs-002", CATALOG)
    assert [p.to_dict() for p in p_none] == [
        {
            "field": "cpu.model",
            "catalog_revision_id": None,
            "match_status": "no_match",
            "match_confidence": None,
        }
    ]
    # Unmatched observation survives in user_data with explicit unverified state
    stored_facts = store.facts_for(TENANT_A, DEVICE_A)
    unmatched_facts = [f for f in stored_facts if f["value"] == "Synthetic Unknown Model X"]
    assert len(unmatched_facts) == 1
    assert unmatched_facts[0]["verification_state"] == "unverified"

    p_ambig = store.resolve_catalog("hw-obs-003", CATALOG)
    assert [p.to_dict() for p in p_ambig] == [
        {
            "field": "gpu.model",
            "catalog_revision_id": None,
            "match_status": "ambiguous",
            "match_confidence": None,
        }
    ]

    # Exact catalog match with omitted match_confidence in catalog defaults to 1.0
    default_conf_catalog = {
        "rev-default": {"revision_id": "rev-default", "fact_field": "cpu.model", "value": "Synthetic 8600X"}
    }
    p_default = store.resolve_catalog("hw-obs-001", default_conf_catalog)
    assert p_default[0].match_status == "exact"
    assert p_default[0].match_confidence == 1.0


def test_missing_model_and_null_value_rules() -> None:
    store = HardwareObservationStore()
    case = CASES_BY_ID["HW-004-MISSING-MODEL-FACT-KEPT-UNKNOWN"]
    assert store.admit(copy.deepcopy(case["input"])) == ("accepted", "ok")

    facts = store.facts_for(TENANT_A, DEVICE_A)
    assert len(facts) == 1
    assert facts[0]["field"] == "gpu.model"
    assert facts[0]["value"] is None
    assert facts[0]["verification_state"] == "unknown"

    pointers = store.resolve_catalog("hw-obs-004", CATALOG)
    assert pointers == [
        CatalogPointer(
            field="gpu.model",
            catalog_revision_id=None,
            match_status="no_match",
            match_confidence=None,
        )
    ]

    # Empty string value under verification_state == "unknown" is also allowed
    empty_unknown = _make_synthetic_observation(
        observation_id="hw-obs-empty-unknown",
        facts=[_make_synthetic_fact(field="gpu.model", value="", verification_state="unknown")],
    )
    assert store.admit(empty_unknown) == ("accepted", "ok")

    # Null or empty value under verified/unverified MUST be refused
    for bad_state in ("verified", "unverified"):
        for bad_value in (None, ""):
            refused_obs = _make_synthetic_observation(
                observation_id=f"hw-obs-bad-{bad_state}-{bad_value!r}",
                facts=[
                    _make_synthetic_fact(
                        field="gpu.model",
                        value=bad_value,
                        verification_state=bad_state,
                    )
                ],
            )
            assert store.admit(refused_obs) == ("refused", "missing_fact_provenance")


def test_serial_exclusion_and_catalog_boundary_redaction() -> None:
    store = HardwareObservationStore()

    # HW-005 has valid cpu.model first and serial_number second; whole observation is refused
    hw005 = copy.deepcopy(CASES_BY_ID["HW-005-SERIAL-REDACTED-AT-CATALOG-BOUNDARY"]["input"])
    assert store.admit(hw005) == ("refused", "serial_like_field_excluded")
    assert "hw-obs-005" not in store.observations
    assert store.facts_for(TENANT_A, DEVICE_A) == []

    # All SERIAL_LIKE_FIELDS and case-insensitive substrings are refused at admission
    forbidden_field_names = sorted(SERIAL_LIKE_FIELDS) + [
        "Motherboard_Serial",
        "chassis_serial_tag",
        "NIC_MAC_ADDRESS",
        "management_ip_addr",
    ]
    for idx, bad_field in enumerate(forbidden_field_names):
        obs = _make_synthetic_observation(
            observation_id=f"hw-obs-serial-like-{idx}",
            facts=[_make_synthetic_fact(field=bad_field, value="synthetic-placeholder-val")],
        )
        assert store.admit(obs) == ("refused", "serial_like_field_excluded"), bad_field

    # Admitted observation projection contains only product-level fields
    hw001 = copy.deepcopy(CASES_BY_ID["HW-001-EXACT-CATALOG-MATCH"]["input"])
    assert store.admit(hw001) == ("accepted", "ok")
    projection = store.to_catalog_projection("hw-obs-001")
    assert projection == [
        {
            "field": "cpu.model",
            "value": "Synthetic 8600X",
            "verification_state": "verified",
            "match_confidence": 0.99,
        }
    ]
    serialized = json.dumps(projection)
    for forbidden_token in (*SERIAL_LIKE_FIELDS, *SERIAL_LIKE_SUBSTRINGS, "source_id", "source_record_id", "observed_at", "slot", TENANT_A, DEVICE_A):
        assert forbidden_token not in serialized, forbidden_token

    # Defensive redaction: even if store holds a pre-existing serial-like fact,
    # to_catalog_projection strips it out completely.
    store.observations["hw-obs-synthetic-seeded"] = {
        "observation_id": "hw-obs-synthetic-seeded",
        "tenant_id": TENANT_A,
        "device_uuid": DEVICE_A,
        "facts": [
            _make_synthetic_fact(field="cpu.model", value="Synthetic 8600X", unit="model"),
            _make_synthetic_fact(field="board_serial", value="synthetic-redacted-serial"),
            _make_synthetic_fact(field="mac_address", value="02:00:00:00:00:01"),
        ],
    }
    defensive_projection = store.to_catalog_projection("hw-obs-synthetic-seeded")
    assert defensive_projection == [
        {
            "field": "cpu.model",
            "value": "Synthetic 8600X",
            "unit": "model",
            "verification_state": "verified",
        }
    ]


def test_per_field_provenance_optional_confidence_and_slot_lineage() -> None:
    store = HardwareObservationStore()
    hw001 = copy.deepcopy(CASES_BY_ID["HW-001-EXACT-CATALOG-MATCH"]["input"])
    hw006 = copy.deepcopy(CASES_BY_ID["HW-006-PER-FIELD-PROVENANCE-AND-CONFIDENCE"]["input"])

    assert store.admit(hw001) == ("accepted", "ok")
    assert store.admit(hw006) == ("accepted", "ok")

    facts = store.facts_for(TENANT_A, DEVICE_A)
    assert len(facts) == 3

    by_field = {f["field"]: f for f in facts}
    assert by_field["cpu.model"]["slot"] == {"slot_id": "cpu0", "component": "cpu"}
    assert by_field["cpu.model"]["match_confidence"] == 0.99
    assert by_field["cpu.logical_processors"]["match_confidence"] == 1.0
    assert by_field["cpu.logical_processors"]["verification_state"] == "verified"
    assert by_field["cpu.logical_processors"]["provenance"] == {
        "source_id": "synthetic:boinc",
        "source_record_id": "src-6",
        "observed_at": "2026-06-01T10:25:00Z",
    }

    # memory.bytes omits match_confidence and slot; HardwareFact.to_dict omits unset optionals
    mem_fact = by_field["memory.bytes"]
    assert mem_fact["verification_state"] == "unverified"
    assert "match_confidence" not in mem_fact
    assert "slot" not in mem_fact
    assert "unit" not in mem_fact

    # Direct HardwareFact dataclass round-trip with optional unit
    fact_obj = HardwareFact(
        field="memory.bytes",
        value=17179869184,
        verification_state="verified",
        source_id="synthetic:boinc",
        source_record_id="src-unit-test",
        observed_at="2026-06-01T10:25:00Z",
        unit="bytes",
        match_confidence=0.95,
        slot={"slot_id": "dimm0", "component": "memory"},
    )
    assert fact_obj.to_dict() == {
        "field": "memory.bytes",
        "value": 17179869184,
        "verification_state": "verified",
        "provenance": {
            "source_id": "synthetic:boinc",
            "source_record_id": "src-unit-test",
            "observed_at": "2026-06-01T10:25:00Z",
        },
        "unit": "bytes",
        "match_confidence": 0.95,
        "slot": {"slot_id": "dimm0", "component": "memory"},
    }


def test_type_enforcement_and_unknown_field_handling() -> None:
    store = HardwareObservationStore()

    # HW-007 fixture case
    hw007 = copy.deepcopy(CASES_BY_ID["HW-007-TYPE-MISMATCH-REFUSED"]["input"])
    assert store.admit(hw007) == ("refused", "fact_type_mismatch")

    # Every TYPED_FIELDS type boundary
    bad_typed_cases = [
        ("cpu.vendor", 123),
        ("cpu.model", 8600),
        ("cpu.logical_processors", "8"),
        ("cpu.logical_processors", 8.5),
        ("cpu.fpops", "1.2e9"),
        ("memory.bytes", "16GiB"),
        ("gpu.vendor", 42),
        ("gpu.model", ["Synthetic GPU"]),
        ("gpu.vram_bytes", 8.0),
        ("disk.total_bytes", "512GB"),
    ]
    for idx, (field_name, bad_val) in enumerate(bad_typed_cases):
        assert field_name in TYPED_FIELDS
        obs = _make_synthetic_observation(
            observation_id=f"hw-obs-bad-type-{idx}",
            facts=[_make_synthetic_fact(field=field_name, value=bad_val)],
        )
        assert store.admit(obs) == ("refused", "fact_type_mismatch"), (field_name, bad_val)

    # float field accepts both int and float; unknown fields stay uncoerced
    valid_mixed = _make_synthetic_observation(
        observation_id="hw-obs-valid-mixed",
        facts=[
            _make_synthetic_fact(field="cpu.fpops", value=4200000000),
            _make_synthetic_fact(
                field="custom.firmware_tag",
                value={"rev": "synthetic-1"},
                verification_state="unverified",
            ),
        ],
    )
    assert store.admit(valid_mixed) == ("accepted", "ok")
    facts = store.facts_for(TENANT_A, DEVICE_A)
    assert len(facts) == 2
    assert facts[0]["value"] == 4200000000
    assert facts[1]["value"] == {"rev": "synthetic-1"}


def test_cross_tenant_and_cross_device_isolation() -> None:
    store = HardwareObservationStore()
    hw008 = copy.deepcopy(CASES_BY_ID["HW-008-CROSS-TENANT-READ-ISOLATED"]["input"])
    assert store.admit(hw008) == ("accepted", "ok")

    assert store.facts_for(TENANT_A, DEVICE_A) == []
    assert store.facts_for(TENANT_A, DEVICE_B) == []
    assert store.facts_for(TENANT_B, DEVICE_A) == []
    tenant_b_facts = store.facts_for(TENANT_B, DEVICE_B)
    assert len(tenant_b_facts) == 1
    assert tenant_b_facts[0]["value"] == "Synthetic Other CPU"


def test_edge_refusals_and_duplicate_observation_ids() -> None:
    store = HardwareObservationStore()

    # Missing or blank required top-level fields
    for required_key in ("observation_id", "tenant_id", "device_uuid", "facts"):
        missing = _make_synthetic_observation()
        del missing[required_key]
        assert store.admit(missing) == ("refused", "missing_required_field")

        for blank_val in (None, ""):
            blanked = _make_synthetic_observation(**{required_key: blank_val})
            assert store.admit(blanked) == ("refused", "missing_required_field")

    # Non-dict fact shape
    bad_shape = _make_synthetic_observation(
        observation_id="hw-obs-bad-fact-shape",
        facts=["not-a-dict"],
    )
    assert store.admit(bad_shape) == ("refused", "invalid_fact_shape")

    # Missing provenance keys or missing value key
    for prov_key in ("source_id", "source_record_id", "observed_at"):
        no_prov = _make_synthetic_fact()
        del no_prov[prov_key]
        assert store.admit(
            _make_synthetic_observation(observation_id=f"hw-obs-no-{prov_key}", facts=[no_prov])
        ) == ("refused", "missing_fact_provenance")

        blank_prov = _make_synthetic_fact(**{prov_key: ""})
        assert store.admit(
            _make_synthetic_observation(observation_id=f"hw-obs-blank-{prov_key}", facts=[blank_prov])
        ) == ("refused", "missing_fact_provenance")

    no_value = _make_synthetic_fact()
    del no_value["value"]
    assert store.admit(
        _make_synthetic_observation(observation_id="hw-obs-no-value", facts=[no_value])
    ) == ("refused", "missing_fact_provenance")

    # Invalid verification_state
    bad_verif = _make_synthetic_observation(
        observation_id="hw-obs-bad-verif",
        facts=[_make_synthetic_fact(verification_state="plausible")],
    )
    assert store.admit(bad_verif) == ("refused", "invalid_verification_state")

    # Omitted verification_state defaults to "unknown" in facts_for
    omitted_verif_fact = _make_synthetic_fact()
    del omitted_verif_fact["verification_state"]
    assert set(VALID_VERIFICATION_STATES) == {"verified", "unverified", "unknown"}
    assert store.admit(
        _make_synthetic_observation(
            observation_id="hw-obs-omitted-verif",
            facts=[omitted_verif_fact],
        )
    ) == ("accepted", "ok")
    assert store.facts_for(TENANT_A, DEVICE_A)[0]["verification_state"] == "unknown"

    # Duplicate observation_id refused without overwriting first record
    assert store.admit(_make_synthetic_observation(observation_id="hw-obs-dup")) == (
        "accepted",
        "ok",
    )
    assert store.admit(
        _make_synthetic_observation(
            observation_id="hw-obs-dup",
            facts=[_make_synthetic_fact(value="Synthetic Altered CPU")],
        )
    ) == ("refused", "duplicate_observation_id")
    assert any(
        f["value"] == "Synthetic Example CPU 9000" for f in store.facts_for(TENANT_A, DEVICE_A)
    )
    assert all(
        f["value"] != "Synthetic Altered CPU" for f in store.facts_for(TENANT_A, DEVICE_A)
    )

    # Empty facts list is accepted as an observation with zero facts
    assert store.admit(
        _make_synthetic_observation(observation_id="hw-obs-empty-facts", facts=[])
    ) == ("accepted", "ok")
    assert store.resolve_catalog("hw-obs-empty-facts", CATALOG) == []
    assert store.to_catalog_projection("hw-obs-empty-facts") == []

    # Unknown observation_id raises KeyError on resolve/projection
    with pytest.raises(KeyError):
        store.resolve_catalog("hw-obs-does-not-exist", CATALOG)
    with pytest.raises(KeyError):
        store.to_catalog_projection("hw-obs-does-not-exist")


# ------------------------------------------------ offline / stdlib / no-secrets


def test_module_and_contract_tests_are_offline_stdlib_only() -> None:
    for path in (MODULE_PATH, Path(__file__)):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert not (imported & FORBIDDEN_OFFLINE_IMPORTS), (
            f"forbidden offline import(s) in {path}: {sorted(imported & FORBIDDEN_OFFLINE_IMPORTS)}"
        )


def test_fixture_docs_and_module_commit_no_secrets() -> None:
    for path in (FIXTURE_PATH, DOC_PATH, PROMPT_PATH, MODULE_PATH):
        text = path.read_text(encoding="utf-8")
        for pattern in FORBIDDEN_SECRET_PATTERNS:
            assert not pattern.search(text), f"secret-like pattern {pattern.pattern!r} in {path}"
    assert FIXTURE_DATA["synthetic_only"] is True
    assert FIXTURE_DATA["contains_real_pii_or_serials"] is False
